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

use mailculvert_app::ports::Clock as _;
use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_testkit::{factor::totp_code, fixture, oidc::CLIENT_SECRET};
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
    // A source and an alert channel with secrets, right and wrong, and a contact.
    site.found(tenant).await;
    let changing = async |watch: &mut Watch, (path, version): (&str, &str), changes: Value| {
        let request = watch.browser.request(Method::PATCH, path);
        let request = request.header("if-match", version);
        let request = request.json(&json!({ "changes": [changes] }));
        let reply = watch.browser.send(request).await;
        watch.answers.push(format!("{path} {reply:?}"));
        reply
    };
    let source = |port: Value| {
        json!({ "action": "create", "project_id": tenant.project, "environment": "production", "enabled": false,
            "source": { "kind": "rabbitmq", "name": "Orders", "settings": { "host": "mq.example.com",
                "port": port, "tls": "verify", "username": "app", "queue": "mail" },
                "secrets": { "password": UPSTREAM }, "senders": ["private-app@example.com"],
                "classes": ["otp"], "max_size": 1000, "max_recipients": 1, "concurrency": 1, "prefetch": 1 } })
    };
    let inputs = ("/api/v1/inputs", "\"1\"");
    let wrong = changing(&mut watch, inputs, source(json!(UPSTREAM))).await;
    wrong.problem(422, "validation_failed");
    let added = changing(&mut watch, inputs, source(json!(5671))).await;
    added.is(200);
    let channel = |secrets: Value| {
        json!({ "action": "put_channel", "kind": "webhook", "name": "On call", "settings": {},
            "secrets": secrets })
    };
    let secret = format!("whsec_{UPSTREAM}");
    let wrong = json!({ "url": secret, "secret": secret });
    let wrong = changing(&mut watch, ("/api/v1/alerts", "\"0\""), channel(wrong)).await;
    wrong.problem(422, "validation_failed");
    let test = json!({ "address": "private-contact@example.net" });
    let path = format!(
        "/api/v1/alert-channels/{}/test",
        support::inputs::channel_id(1)
    );
    watch.call(Method::POST, &path, Some(&test)).await.is(404);
    // Everything about members that is shown once.
    let once = async |watch: &Watch, path: &str, body: &Value, status: u16| {
        watch.browser.post(path, body).await.is(status).json()
    };
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let body =
        json!({ "email": "private-new@example.com", "role": "viewer", "workspace_id": null });
    let invited = once(&watch, "/api/v1/invitations", &body, 201).await;
    let token = text(&invited["link"]).split_once('#').unwrap().1.to_owned();
    let body = json!({ "workspace_id": null, "name": "Robot" });
    let robot = once(&watch, "/api/v1/service-accounts", &body, 201).await;
    let robot = format!("/api/v1/service-accounts/{}", text(&robot["id"]));
    let end = "2026-06-01T00:00:00Z";
    let body = json!({ "name": "token", "allowed_networks": [], "expires_at": end });
    let issued = once(&watch, &format!("{robot}/tokens"), &body, 201).await;
    secrets.push(text(&issued["secret"]));
    let body = json!({ "name": "Company", "issuer": site.idp.issuer, "client_id": "mailculvert",
        "client_secret": CLIENT_SECRET, "groups_claim": "groups", "domains": [], "rules": [],
        "satisfies_second_factor": false, "allow_internal_destination": false, "enabled": true });
    let path = "/api/v1/identity-providers";
    let provider = watch.call(Method::POST, path, Some(&body)).await;
    let provider = provider.is(201).json()["id"].clone();
    let body = json!({ "identity_provider_id": provider });
    let left = watch.browser.post("/api/v1/session/oidc", &body).await;
    let left = left.is(200);
    let flow = left
        .header("set-cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let link = text(&left.json()["authorization_url"]).parse().unwrap();
    let answer = site.idp.sign_in(&link, json!({ "sub": "private-subject" }));
    let mut stranger = site.browser();
    stranger.cookie = Some(flow.clone());
    let body = json!({ "identity_provider_id": answer.provider, "state": answer.state, "code": answer.code });
    let refused = stranger.post("/api/v1/session/oidc/complete", &body).await;
    watch.answers.push(format!("{:?}", refused.is(401)));
    let started = once(&watch, "/api/v1/session/totp", &Value::Null, 200).await;
    let app = text(&started["secret"]);
    let code = totp_code(&app, site.clock.now());
    let body = json!({ "challenge": started["challenge"], "code": code });
    let enrolled = once(&watch, "/api/v1/session/totp/confirm", &body, 200).await;
    let codes = enrolled["recovery_codes"].as_array().unwrap().iter();
    secrets.extend(codes.map(text));
    let recovery = site
        .directory
        .issue_admin_recovery("user1@example.com")
        .await;
    let recovery = recovery.unwrap().code.expose().clone();
    let mut fresh = site.browser();
    for (path, field, value) in [
        ("/api/v1/invitations/accept", "token", &token),
        ("/api/v1/recovery", "code", &recovery),
    ] {
        // The first one is refused, for its password.
        for (password, status) in [
            ("short", 422),
            ("private-new-password", 201),
            ("private-again-password", 422),
        ] {
            let body = json!({ field: value, "display_name": "New", "password": password });
            let reply = fresh.post(path, &body).await.is(status);
            if status == 201 {
                fresh.remember(&reply);
                watch.answers.push(reply.text);
            } else {
                watch.answers.push(format!("{reply:?}"));
            }
        }
    }
    // The recovery ended the session of the owner, and this is the new one.
    let cookie = fresh.cookie.clone().unwrap();
    secrets.extend([
        cookie.split_once('=').unwrap().1.to_owned(),
        fresh.csrf.clone().unwrap(),
        flow.split_once('=').unwrap().1.to_owned(),
    ]);
    secrets.extend([app, token, recovery, answer.code, CLIENT_SECRET.to_owned()]);
    let answers = std::mem::take(&mut watch.answers);
    let mut watch = Watch {
        browser: fresh,
        // The session itself shows its CSRF token.
        answers: answers
            .into_iter()
            .filter(|a| !a.contains("csrf_token"))
            .collect(),
    };
    for path in [
        "/api/v1/members",
        "/api/v1/invitations",
        "/api/v1/service-accounts",
        &robot,
        path,
        "/api/v1/session/factors",
        "/api/v1/sessions",
        "/api/v1/session/history",
        "/api/v1/session/options",
        "/api/v1/credentials/expiring",
    ] {
        watch.call(Method::GET, path, None).await.is(200);
    }
    let sign_in = json!({ "email": "private-nobody@example.com", "password": "private-password" });
    let path = "/api/v1/session";
    watch.call(Method::POST, path, Some(&sign_in)).await.is(401);
    watch.call(Method::DELETE, path, None).await.is(204);

    let token = session.split_once('=').unwrap().1.to_owned();
    secrets.extend([token, csrf, setup_code]);
    let entries = "SELECT action || resource || COALESCE(before_value, '') || COALESCE(after_value, '') AS value
                   FROM audit_entries";
    let entries = site.texts(entries).await;
    let audit = format!("{:?} {entries:?}", site.admin.rows().audit);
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
