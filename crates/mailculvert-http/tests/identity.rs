//! Second factors, passkeys, identity providers, invitations and service accounts, as a browser or a
//! program sees them. Their rules are tested in mailculvert-store, on every database.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::time::Duration;

use mailculvert_app::ports::Clock as _;
use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_testkit::{
    factor::{SoftPasskey, totp_code},
    fixture,
    oidc::{CLIENT, CLIENT_SECRET},
};
use reqwest::Method;
use serde_json::{Value, json};
use support::{Browser, ORIGIN, PASSWORD, Site, service, site, workspace};
use url::Url;

async fn owner(site: &Site) -> Browser {
    site.user(1, BuiltinRole::SuperAdmin, Scope::Instance, None)
        .await
}

/// Sets up an authenticator app. Returns its secret and the recovery codes.
async fn enroll(site: &Site, browser: &Browser) -> (String, Vec<String>) {
    let started = browser.post("/api/v1/session/totp", &Value::Null).await;
    let started = started.is(200).json();
    let secret = started["secret"].as_str().unwrap().to_owned();
    let url = started["url"].as_str().unwrap();
    assert!(url.starts_with("otpauth://totp/") && url.contains(&secret));
    let confirm = async |code: &str| {
        let body = json!({ "challenge": started["challenge"], "code": code });
        browser.post("/api/v1/session/totp/confirm", &body).await
    };
    let refused = confirm("000000").await.problem(422, "validation_failed");
    assert_eq!(refused.paths(), ["code"]);
    let done = confirm(&totp_code(&secret, site.clock.now())).await;
    let done = done.is(200).json();
    let codes = done["recovery_codes"].as_array().unwrap().iter();
    let codes = codes.map(|code| code.as_str().unwrap().to_owned());
    site.clock.jump(Duration::from_secs(60));
    (secret, codes.collect())
}

#[tokio::test]
async fn a_second_factor_is_asked_for_without_saying_so() {
    let site = site().await;
    let one = owner(&site).await;
    let (secret, codes) = enroll(&site, &one).await;
    assert_eq!(codes.len(), 10);
    let factors = one.get("/api/v1/session/factors").await.is(200).json();
    assert_eq!(
        (&factors["totp"], &factors["recovery_codes_left"]),
        (&json!(true), &json!(10))
    );

    let mut browser = site.browser();
    let sign_in = async |browser: &Browser, more: Value| {
        let mut body = json!({ "email": "user1@example.com", "password": PASSWORD });
        for (name, value) in more.as_object().unwrap() {
            body[name] = value.clone();
        }
        browser.post("/api/v1/session", &body).await
    };
    let mut answers = Vec::new();
    for wrong in [
        json!({ "password": "wrong" }),
        json!({}),
        json!({ "code": "000000" }),
        json!({ "password": "wrong", "code": totp_code(&secret, site.clock.now()) }),
    ] {
        let reply = sign_in(&browser, wrong).await;
        let mut problem = reply.problem(401, "authentication_failed").json();
        problem["request_id"] = Value::Null;
        answers.push(problem);
    }
    assert!(answers.windows(2).all(|pair| pair[0] == pair[1]));
    let code = json!({ "code": totp_code(&secret, site.clock.now()) });
    let entered = sign_in(&browser, code).await.is(200);
    assert_eq!(entered.json()["second_factor"], Value::Null);
    browser.remember(&entered);
    let recovered = sign_in(&site.browser(), json!({ "code": codes[0] })).await;
    recovered.is(200);

    // After ten minutes the password alone does not confirm anything either.
    site.clock.jump(Duration::from_secs(600));
    let late = browser.post("/api/v1/session/recovery-codes", &Value::Null);
    late.await.problem(403, "verification_required");
    let verify = async |body: Value| browser.post("/api/v1/session/verify", &body).await;
    let refused = verify(json!({ "password": PASSWORD })).await;
    refused.problem(401, "authentication_failed");
    let code = totp_code(&secret, site.clock.now());
    verify(json!({ "code": code })).await.is(204);
    let renewed = browser.post("/api/v1/session/recovery-codes", &Value::Null);
    renewed.await.is(200);
}

#[tokio::test]
async fn whoever_must_have_a_second_factor_is_led_to_one() {
    let site = site().await;
    let one = owner(&site).await;
    let member = site.user(2, BuiltinRole::Viewer, workspace(1), None).await;
    let current = one.get("/api/v1/security").await.is(200);
    let body = json!({ "require_second_factor": true, "password_sign_in": true });
    let version = current.json()["version"].clone();
    let change = one.request(Method::PUT, "/api/v1/security").json(&body);
    let change = change.header("if-match", format!("\"{version}\""));
    one.send(change).await.is(200);
    let session = member.get("/api/v1/session").await.is(200).json();
    assert_eq!(
        (&session["second_factor"], &session["grants"]),
        (&json!("enroll"), &json!([]))
    );
    let refused = member.get("/api/v1/messages").await;
    refused.problem(403, "permission_denied");
    enroll(&site, &member).await;
    let session = member.get("/api/v1/session").await.is(200).json();
    assert_eq!(session["second_factor"], Value::Null);
    member.get("/api/v1/messages").await.is(200);
}

#[tokio::test]
async fn a_passkey_goes_through_the_api_unchanged() {
    let site = site().await;
    let one = owner(&site).await;
    let mut passkey = SoftPasskey::new(ORIGIN);
    let challenge = one.post("/api/v1/session/passkeys/challenge", &Value::Null);
    let challenge = challenge.await.is(200).json();
    let answer = json!({ "name": "Laptop", "passkey": {
        "challenge": challenge["challenge"], "credential": passkey.create(&challenge["options"]) } });
    let added = one.post("/api/v1/session/passkeys", &answer).await;
    assert_eq!(
        added.is(201).json()["recovery_codes"]
            .as_array()
            .unwrap()
            .len(),
        10
    );

    let mut browser = site.browser();
    let challenge = browser.post("/api/v1/session/passkey/challenge", &Value::Null);
    let challenge = challenge.await.is(200).json();
    let answer = json!({ "challenge": challenge["challenge"], "credential": passkey.get(&challenge["options"]) });
    let entered = browser
        .post("/api/v1/session/passkey", &answer)
        .await
        .is(200);
    browser.remember(&entered);
    browser.get("/api/v1/members").await.is(200);
    let again = browser.post("/api/v1/session/passkey", &answer).await;
    again.problem(401, "authentication_failed");
}

#[tokio::test]
async fn a_provider_signs_in_only_the_browser_that_left() {
    let site = site().await;
    let one = owner(&site).await;
    let body = json!({ "name": "Company", "issuer": site.idp.issuer, "client_id": CLIENT,
        "client_secret": CLIENT_SECRET, "groups_claim": "groups", "domains": ["corp.example"],
        "rules": [{ "group": null, "role": "viewer", "workspace_id": null, "project_id": null, "environment": null }],
        "satisfies_second_factor": false, "allow_internal_destination": false, "enabled": true });
    let provider = one.post("/api/v1/identity-providers", &body).await;
    let provider = provider.is(201).json();
    assert_eq!(provider["client_secret_set"], true);
    let options = site.browser().get("/api/v1/session/options").await;
    let offered = options.is(200).json()["identity_providers"].clone();
    assert_eq!(
        offered,
        json!([{ "id": provider["id"], "name": "Company" }])
    );

    let leave = async |browser: &mut Browser| {
        let body = json!({ "identity_provider_id": provider["id"] });
        let departure = browser.post("/api/v1/session/oidc", &body).await.is(200);
        let cookie = departure.header("set-cookie").to_owned();
        for part in [
            "mc_flow=",
            "; HttpOnly",
            "; SameSite=Strict",
            "; Path=/api/v1/session;",
        ] {
            assert!(cookie.contains(part), "{cookie}");
        }
        browser.cookie = Some(cookie.split(';').next().unwrap().to_owned());
        let link = departure.json()["authorization_url"].clone();
        let link = Url::parse(link.as_str().unwrap()).unwrap();
        let person = json!({ "sub": "s1", "email": "ann@corp.example", "email_verified": true, "name": "Ann" });
        let answer = site.idp.sign_in(&link, person);
        json!({ "identity_provider_id": answer.provider, "state": answer.state, "code": answer.code })
    };
    let path = "/api/v1/session/oidc/complete";
    // Somebody sends the victim a link that would sign them in as the attacker.
    let (mut attacker, mut victim) = (site.browser(), site.browser());
    let answer = leave(&mut attacker).await;
    let refused = victim.post(path, &answer).await;
    refused.problem(401, "authentication_failed");
    leave(&mut victim).await;
    let refused = victim.post(path, &answer).await;
    refused.problem(401, "authentication_failed");

    let mut browser = site.browser();
    let answer = leave(&mut browser).await;
    let entered = browser.post(path, &answer).await.is(200);
    browser.remember(&entered);
    let session = browser.get("/api/v1/session").await.is(200).json();
    assert_eq!(session["user"]["email"], "ann@corp.example");
    assert_eq!(session["grants"][0]["role"], "viewer");
}

#[tokio::test]
async fn an_invitation_shows_its_link_once() {
    let site = site().await;
    site.furnish(1);
    site.found(fixture::tenant(1)).await;
    let one = owner(&site).await;
    let place = fixture::tenant(1).workspace;
    let body = json!({ "email": "new@example.com", "role": "developer", "workspace_id": place });
    let invited = one.post("/api/v1/invitations", &body).await.is(201).json();
    let link = invited["link"].as_str().unwrap();
    // The part after `#` is not sent to any server, so it is in no access log.
    let token = link
        .strip_prefix("http://localhost:8080/invitation#")
        .unwrap();
    let listed = one.get("/api/v1/invitations").await.is(200);
    assert!(listed.text.contains("new@example.com") && !listed.text.contains(token));

    let body = json!({ "token": token, "display_name": "New", "password": PASSWORD });
    let mut browser = site.browser();
    let entered = browser.post("/api/v1/invitations/accept", &body).await;
    browser.remember(&entered.is(201));
    browser.get("/api/v1/credentials").await.is(200);
    let again = site
        .browser()
        .post("/api/v1/invitations/accept", &body)
        .await;
    assert_eq!(again.problem(422, "validation_failed").paths(), ["token"]);
}

#[tokio::test]
async fn the_last_administrator_gets_a_code_of_their_own() {
    let site = site().await;
    let one = owner(&site).await;
    let me = one.get("/api/v1/session").await.json()["user"]["id"].clone();
    let path = format!("/api/v1/members/{}", me.as_str().unwrap());
    let refused = one.delete(&path).await;
    refused.problem(409, "last_administrator");
    let member = one.get(&path).await.is(200).json();
    let grant = member["grants"][0]["id"].as_str().unwrap();
    let refused = one.delete(&format!("/api/v1/grants/{grant}")).await;
    refused.problem(409, "last_administrator");
}

#[tokio::test]
async fn a_token_needs_no_csrf_token_and_tolerates_no_cookie() {
    let site = site().await;
    site.furnish(1);
    let one = owner(&site).await;
    let robot = service(&site, &one, BuiltinRole::Admin, &["127.0.0.0/8"]).await;
    assert!(robot.origin.is_none() && robot.csrf.is_none());
    robot.get("/api/v1/messages").await.is(200);
    let project = fixture::tenant(1).project;
    let body = json!({
        "project_id": project, "environment": "production", "kind": "api", "name": "app",
        "allowed_senders": ["@example.com"], "allowed_classes": ["transactional"],
        "allowed_networks": [], "delivery_mode": "durable", "expires_at": null,
    });
    robot.post("/api/v1/credentials", &body).await.is(201);
    let refused = robot.get("/api/v1/members").await;
    refused.problem(403, "permission_denied");
    for path in ["/api/v1/session", "/api/v1/events", "/api/v1/sessions"] {
        let refused = robot.get(path).await;
        refused.problem(403, "permission_denied");
    }

    // With both, it would be unclear who acts; also when each of them is good.
    let mut both = one.clone();
    both.bearer.clone_from(&robot.bearer);
    for path in ["/api/v1/messages", "/api/v1/session"] {
        let refused = both.get(path).await;
        refused.problem(401, "authentication_failed");
    }
    // A session does not work as a token, nor a token as a session or for submission.
    let mut session = site.browser();
    session.bearer = one.cookie.as_ref().map(|cookie| cookie[11..].to_owned());
    let refused = session.get("/api/v1/messages").await;
    refused.problem(401, "authentication_failed");
    let refused = robot.get("/v1/messages/x").await;
    refused.problem(401, "authentication_failed");
    let elsewhere = service(&site, &one, BuiltinRole::Admin, &["192.0.2.0/24"]).await;
    let refused = elsewhere.get("/api/v1/messages").await;
    refused.problem(401, "authentication_failed");
}
