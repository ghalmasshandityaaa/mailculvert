//! First run, sign-in, sessions, and what protects a request that changes something.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::time::Duration;

use mailculvert_domain::permission::{BuiltinRole, Scope};
use reqwest::Method;
use serde_json::{Value, json};
use support::{PASSWORD, Reply, Site, site, site_with, workspace};

fn administrator(code: &str) -> Value {
    json!({ "code": code, "email": "ada@example.com", "display_name": "Ada", "password": PASSWORD })
}

async fn state(site: &Site) -> Value {
    let setup = site.browser().get("/api/v1/setup").await.is(200);
    setup.json()["state"].clone()
}

#[tokio::test]
async fn setup_goes_from_a_code_to_the_dashboard() {
    let site = site().await;
    assert_eq!(state(&site).await, "needs_admin");
    let code = site.identity.issue_setup_code().await.unwrap();
    let mut browser = site.browser();
    let body = administrator(code.expose());
    let created = browser.post("/api/v1/setup/admin", &body).await.is(201);
    let cookie = created.header("set-cookie");
    for part in [
        "mc_session=",
        "; HttpOnly",
        "; SameSite=Strict",
        "; Path=/;",
    ] {
        assert!(cookie.contains(part), "{cookie}");
    }
    assert!(!cookie.contains("Secure"), "the request was plain HTTP");
    browser.remember(&created);

    let session = browser.get("/api/v1/session").await.is(200).json();
    assert_eq!(session["user"]["email"], "ada@example.com");
    assert_eq!(session["grants"][0]["role"], "super_admin");
    assert_eq!(session["grants"][0]["scope"], json!({}));
    let own = browser.get("/api/v1/setup").await.json();
    assert_eq!(own["state"], "needs_account");
    assert_eq!(state(&site).await, "complete", "without a session");

    let again = browser.post("/api/v1/setup/admin", &body).await;
    again.problem(409, "conflict");
}

#[tokio::test]
async fn two_setups_with_one_code_make_one_administrator() {
    for _ in 0..20 {
        let site = site().await;
        let code = site.identity.issue_setup_code().await.unwrap();
        let body = administrator(code.expose());
        let (one, two) = (site.browser(), site.browser());
        let (first, second) = tokio::join!(
            one.post("/api/v1/setup/admin", &body),
            two.post("/api/v1/setup/admin", &body)
        );
        let mut statuses = [first.status.as_u16(), second.status.as_u16()];
        statuses.sort_unstable();
        assert!(matches!(statuses, [201, 409 | 422]), "{statuses:?}");
        let users = site.texts("SELECT id AS value FROM users").await;
        assert_eq!(users.len(), 1);
    }
}

#[tokio::test]
async fn expired_used_and_guessed_codes_fail() {
    let refused = |reply: Reply| {
        let reply = reply.problem(422, "validation_failed");
        assert_eq!(reply.paths(), ["code"]);
    };
    let site = site().await;
    let browser = site.browser();
    let send = |code: String| {
        let browser = browser.clone();
        async move {
            let body = administrator(&code);
            browser.post("/api/v1/setup/admin", &body).await
        }
    };
    refused(send("guess".to_owned()).await);
    let old = site.identity.issue_setup_code().await.unwrap();
    site.clock.jump(Duration::from_secs(15 * 60));
    refused(send(old.expose().clone()).await);

    let code = site.identity.issue_setup_code().await.unwrap();
    let near = &code.expose()[..code.expose().len() - 1];
    let last = if code.expose().ends_with('0') {
        "1"
    } else {
        "0"
    };
    for _ in 0..5 {
        refused(send(format!("{near}{last}")).await);
    }
    refused(send(code.expose().clone()).await);

    let code = site.identity.issue_setup_code().await.unwrap();
    send(code.expose().clone()).await.is(201);
    send(code.expose().clone()).await.problem(409, "conflict");
}

#[tokio::test]
async fn a_change_needs_the_token_and_the_right_origin() {
    let site = site().await;
    site.furnish(1);
    let good = site.user(1, BuiltinRole::Admin, workspace(1), None).await;
    let other = site.user(2, BuiltinRole::Admin, workspace(1), None).await;
    let path = format!("/api/v1/credentials/{}", support::credential_id(1));
    let foreign = [
        None,
        Some("null".to_owned()),
        Some("https://evil.example".to_owned()),
        Some(format!("{}.evil.example", good.base)),
        Some(format!("http://127.0.0.1:{}", site.address.port() ^ 1)),
    ];
    for origin in foreign {
        let mut bad = good.clone();
        bad.origin = origin;
        bad.delete(&path).await.problem(403, "permission_denied");
        let sign_in = json!({ "email": "user1@example.com", "password": PASSWORD });
        let reply = bad.post("/api/v1/session", &sign_in).await;
        reply.problem(403, "permission_denied");
    }
    for token in [None, Some(String::new()), other.csrf.clone()] {
        let mut bad = good.clone();
        bad.csrf = token;
        bad.delete(&path).await.problem(403, "permission_denied");
    }
    let revoked = |site: &Site| {
        let rows = site.admin.rows();
        rows.credentials[&support::credential_id(1)].0.revoked_at
    };
    assert!(revoked(&site).is_none());
    good.delete(&path).await.is(204);
    assert!(revoked(&site).is_some());
}

#[tokio::test]
async fn every_failed_sign_in_gets_the_same_answer_until_the_limit() {
    let site = site().await;
    let known = site
        .user(1, BuiltinRole::Viewer, Scope::Instance, None)
        .await;
    let browser = site.browser();
    let mut answers = Vec::new();
    for (email, password) in [
        ("user1@example.com", "wrong"),
        ("nobody@example.com", PASSWORD),
        ("not an address", PASSWORD),
    ] {
        let body = json!({ "email": email, "password": password });
        let reply = browser.post("/api/v1/session", &body).await;
        let mut problem = reply.problem(401, "authentication_failed").json();
        problem["request_id"] = Value::Null;
        answers.push(problem);
    }
    assert!(answers.windows(2).all(|pair| pair[0] == pair[1]));
    let guess = json!({ "email": "user1@example.com", "password": "wrong" });
    for _ in 0..7 {
        browser.post("/api/v1/session", &guess).await.is(401);
    }
    let reply = browser.post("/api/v1/session", &guess).await;
    let reply = reply.problem(429, "rate_limited");
    let wait: u64 = reply.header("retry-after").parse().unwrap();
    assert!((1..=900).contains(&wait));

    // The owner's browser, at the same address, still gets in, also after signing out.
    known.delete("/api/v1/session").await.is(204);
    known
        .get("/api/v1/session")
        .await
        .problem(401, "authentication_required");
    let own = json!({ "email": "user1@example.com", "password": PASSWORD });
    known.post("/api/v1/session", &own).await.is(200);
}

#[tokio::test]
async fn sensitive_actions_ask_for_the_password_after_ten_minutes() {
    let site = site().await;
    site.furnish(1);
    let browser = site.user(1, BuiltinRole::Admin, workspace(1), None).await;
    let body = json!({
        "project_id": mailculvert_testkit::fixture::tenant(1).project, "environment": "staging",
        "kind": "smtp", "name": "app", "allowed_senders": ["@example.com"],
        "allowed_classes": ["transactional"], "allowed_networks": [], "delivery_mode": "durable",
        "expires_at": null,
    });
    site.clock.jump(Duration::from_secs(600));
    let reply = browser.post("/api/v1/credentials", &body).await;
    reply.problem(403, "verification_required");
    let verify = async |password: &str| {
        let body = json!({ "password": password });
        browser.post("/api/v1/session/verify", &body).await
    };
    verify("wrong").await.problem(401, "authentication_failed");
    verify(PASSWORD).await.is(204);
    let issued = browser.post("/api/v1/credentials", &body).await;
    let issued = issued.is(201).json();
    assert_eq!(issued["smtp_endpoint"]["host"], "mx.example.com");
    assert_eq!(issued["username"], issued["credential"]["username"]);
}

#[tokio::test]
async fn a_trusted_proxy_makes_the_cookie_secure() {
    let site = site_with(
        |config| config.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()],
        None,
    )
    .await;
    site.user(1, BuiltinRole::Viewer, Scope::Instance, None)
        .await;
    let mut browser = site.browser();
    let body = json!({ "email": "user1@example.com", "password": PASSWORD });
    let send = |browser: &support::Browser| {
        let request = browser.request(Method::POST, "/api/v1/session").json(&body);
        request
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-for", "198.51.100.7")
    };
    // The browser used https, so an origin with http is another site.
    let reply = browser.send(send(&browser)).await;
    reply.problem(403, "permission_denied");
    browser.origin = Some(browser.base.replace("http", "https"));
    let reply = browser.send(send(&browser)).await.is(200);
    assert!(reply.header("set-cookie").ends_with("; Secure"));
    assert!(!reply.header("strict-transport-security").is_empty());
    let sources = site.texts("SELECT source_ip AS value FROM login_events ORDER BY id");
    let sources = sources.await;
    assert!(
        sources.iter().any(|source| source == "198.51.100.7"),
        "{sources:?}"
    );
}
