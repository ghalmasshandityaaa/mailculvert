//! No secret appears twice, and nothing private reaches the log. Alone in its file because it captures
//! the log of the whole process.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{
    io,
    sync::{Arc, Mutex},
};

use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{Browser, Reply, site};
use tracing_subscriber::fmt::MakeWriter;

const UPSTREAM: &str = "canary-upstream-password";

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Log {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

/// Every answer after the one that may show a secret.
struct Watch {
    browser: Browser,
    answers: Vec<String>,
}

impl Watch {
    async fn call(&mut self, method: Method, path: &str, body: Option<&Value>) -> Reply {
        let reply = self.browser.call(method, path, body).await;
        self.answers.push(format!("{path} {reply:?}"));
        reply
    }
}

#[tokio::test]
async fn secrets_appear_once_and_never_in_the_log() {
    let log = Log::default();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(log.clone())
        .init();
    let site = site().await;
    site.furnish(1);
    let tenant = fixture::tenant(1);
    let code = site.identity.issue_setup_code().await.unwrap();
    let owner = site
        .user(1, BuiltinRole::SuperAdmin, Scope::Instance, None)
        .await;
    let session = owner.cookie.clone().unwrap();
    let csrf = owner.csrf.clone().unwrap();
    let mut watch = Watch {
        browser: owner,
        answers: Vec::new(),
    };

    let account = |change: &dyn Fn(&mut Value)| {
        let mut body = json!({
            "provider": "smtp", "name": "Relay", "workspace_id": tenant.workspace,
            "settings": { "host": "mx.example.com", "port": 465, "tls": "implicit", "username": "relay" },
            "secrets": { "password": UPSTREAM }, "senders": ["@example.com"], "max_concurrency": 5,
            "allow_internal_destination": false,
        });
        change(&mut body);
        body
    };
    let created = watch
        .call(Method::POST, "/api/v1/accounts", Some(&account(&|_| {})))
        .await
        .is(201)
        .json();
    assert_eq!(created["secrets_set"], json!(["password"]));
    let id = created["id"].as_str().unwrap().to_owned();
    // The secret in every wrong place.
    let wrong: [&dyn Fn(&mut Value); 7] = [
        &|body| body["settings"]["password"] = json!(UPSTREAM),
        &|body| body["settings"]["host"] = json!([UPSTREAM]),
        &|body| body["settings"]["tls"] = json!(UPSTREAM),
        &|body| body["max_concurrency"] = json!(UPSTREAM),
        &|body| body["secrets"] = json!(UPSTREAM),
        &|body| body["secrets"] = json!({ UPSTREAM: "x" }),
        &|body| body[UPSTREAM] = json!(1),
    ];
    for change in wrong {
        let body = account(change);
        let reply = watch
            .call(Method::POST, "/api/v1/accounts", Some(&body))
            .await;
        reply.problem(422, "validation_failed");
    }

    let mut secrets = vec![UPSTREAM.to_owned()];
    let setup_code = code.expose().clone();
    let mut keys = Vec::new();
    for kind in ["api", "smtp"] {
        let body = json!({
            "project_id": tenant.project, "environment": "production", "kind": kind, "name": "app",
            "allowed_senders": ["@example.com"], "allowed_classes": ["otp"], "allowed_networks": [],
            "delivery_mode": "durable", "expires_at": null,
        });
        // The one answer that may show it; so it is not kept.
        let issued = watch.browser.post("/api/v1/credentials", &body).await;
        let issued = issued.is(201).json();
        let secret = issued["secret"].as_str().unwrap().to_owned();
        assert_eq!(issued.to_string().matches(&secret).count(), 1);
        secrets.push(secret);
        keys.push(issued["credential"]["id"].as_str().unwrap().to_owned());
    }

    let mail = json!({ "from": { "address": "app@example.com" }, "to": [{ "address": "private-ann@example.net" }],
        "subject": "private-subject", "text": "private-body" });
    let application = site.application(secrets[1].clone());
    for path in [
        "/v1/messages",
        "/v1/messages?private-query=1",
        "/v1/nothing",
    ] {
        let reply = application.post(path, &mail).await;
        watch.answers.push(format!("{reply:?}"));
    }
    let wrong_kind = site.application(secrets[2].clone());
    let reply = wrong_kind.post("/v1/messages", &mail).await;
    watch.answers.push(format!("{reply:?}"));

    let paths = [
        "/api/v1/setup".to_owned(),
        "/api/v1/projects".to_owned(),
        "/api/v1/providers".to_owned(),
        "/api/v1/accounts".to_owned(),
        "/api/v1/credentials".to_owned(),
        "/api/v1/messages?recipient=private-ann@example.net".to_owned(),
        "/readyz".to_owned(),
    ];
    for path in &paths {
        watch.call(Method::GET, path, None).await.is(200);
    }
    let test = format!("/api/v1/accounts/{id}/test");
    watch.call(Method::POST, &test, None).await.is(200);
    let state = json!({ "state": "enabled", "acknowledge_last_account": false });
    let path = format!("/api/v1/accounts/{id}/state");
    watch.call(Method::POST, &path, Some(&state)).await.is(200);
    for key in keys {
        let path = format!("/api/v1/credentials/{key}");
        watch.call(Method::DELETE, &path, None).await.is(204);
    }
    let sign_in = json!({ "email": "private-nobody@example.com", "password": "private-password" });
    let path = "/api/v1/session";
    watch.call(Method::POST, path, Some(&sign_in)).await.is(401);
    watch.call(Method::DELETE, path, None).await.is(204);

    let token = session.split_once('=').unwrap().1.to_owned();
    secrets.extend([token, csrf, setup_code]);
    let audit = format!("{:?}", site.admin.rows().audit);
    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("http.request"), "the log was captured");
    // The test's own client logs its URLs; only what the gateway logs counts.
    let own: Vec<_> = log
        .lines()
        .filter(|line| line.contains("mailculvert"))
        .collect();
    let own = own.join("\n");
    assert!(own.contains("account.created") && own.contains("credential.created"));
    for secret in &secrets {
        assert!(!log.contains(secret), "a secret is in the log");
        assert!(!audit.contains(secret), "a secret is in the audit entries");
        for answer in &watch.answers {
            assert!(!answer.contains(secret), "a secret appears again: {answer}");
        }
    }
    for private in ["private-", "canary", "@example"] {
        assert!(!own.contains(private), "the log has {private}: {own}");
    }
}
