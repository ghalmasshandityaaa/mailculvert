//! What an application hands over and what it hears afterwards, with the real program and a real Mailpit. Needs
//! Docker.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in their helpers"
)]

mod support;

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU32, Ordering},
};

use aws_lc_rs::hmac;
use axum::{Router, body::Bytes, extract::State, http::HeaderMap, http::StatusCode, routing::post};
use serde_json::{Value, json};
use support::{
    Api, Installation, Login, Mailpit, RECIPIENT, SENDER, Smtp, base64, eventually, message, set_up,
};

const TARGETS: &str = "/api/v1/outcome-targets";
const OPERATOR: &str = "canary-operator@example.com";
const KEY: &[u8] = b"canary-canary-canary-canary-0123";

/// An application that is broken for the first call.
#[derive(Default)]
struct Application {
    asked: AtomicU32,
    /// Whether the signature was right, the ID of the call, and its body.
    calls: Mutex<Vec<(bool, String, Value)>>,
}

async fn receive(
    State(application): State<Arc<Application>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let text = |name: &str| headers[name].to_str().unwrap().to_owned();
    // As the specification of Standard Webhooks tells receivers to do it.
    let id = text("webhook-id");
    let mut signed = format!("{id}.{}.", text("webhook-timestamp")).into_bytes();
    signed.extend_from_slice(&body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, KEY);
    let expected = format!("v1,{}", base64(hmac::sign(&key, &signed).as_ref()));
    let is_genuine = text("webhook-signature") == expected;
    let body = serde_json::from_slice(&body).unwrap();
    application
        .calls
        .lock()
        .unwrap()
        .push((is_genuine, id, body));
    match application.asked.fetch_add(1, Ordering::Relaxed) {
        0 => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::NO_CONTENT,
    }
}

async fn issue(installation: &mut Installation, api: &mut Api, kind: &str) -> (String, String) {
    let project = api.get("/api/v1/projects").await["items"][0]["id"].clone();
    let new = json!({ "project_id": project, "environment": "development", "kind": kind, "name": kind,
        "allowed_senders": ["@example.com"], "allowed_classes": ["transactional", "notification"],
        "allowed_networks": [], "delivery_mode": "durable", "expires_at": null });
    let issued = api.post("/api/v1/credentials", new, 201).await;
    let secret = issued["secret"].as_str().unwrap().to_owned();
    installation.secrets.push(secret.clone());
    let name = issued["username"].as_str().unwrap_or_default().to_owned();
    (name, secret)
}

async fn arrived(mailpit: &Mailpit, token: &str) -> String {
    let id = eventually("the message", async || {
        Some(mailpit.messages().await.get(token)?[0].clone())
    })
    .await;
    String::from_utf8_lossy(&mailpit.raw(&id).await).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn files_and_fields_for_the_gateway_arrive_as_they_should() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("attachments");
    let gateway = installation.start().await;
    let (mut api, _) = set_up(&mut installation, &gateway, &mailpit).await;

    let (_, key) = issue(&mut installation, &mut api, "api").await;
    let mail = json!({ "from": { "address": SENDER }, "to": [{ "address": RECIPIENT }],
        "bcc": [{ "address": "canary-hidden@example.net" }], "subject": "canary-files",
        "text": "canary-body", "html": "<img src=\"cid:logo\">",
        "headers": [], "attachments": [
            { "name": "M\u{e4}rz.pdf", "content_type": "application/pdf", "content": base64(b"canary-pdf") },
            { "name": "logo.png", "content_type": "image/png", "content": base64(b"canary-png"),
              "content_id": "logo" } ] });
    let request = api.client.post(format!("{}/v1/messages", api.base));
    let reply = request.bearer_auth(&key).json(&mail).send().await.unwrap();
    assert_eq!(reply.status().as_u16(), 202);
    let accepted: Value = reply.json().await.unwrap();
    let raw = arrived(&mailpit, accepted["message_id"].as_str().unwrap()).await;
    for part in [base64(b"canary-pdf"), base64(b"canary-png")] {
        assert_eq!(raw.matches(&part).count(), 1, "{raw}");
    }
    assert!(raw.contains("filename*=UTF-8''M%C3%A4rz.pdf"), "{raw}");
    assert!(raw.contains("Content-ID: <logo>"), "{raw}");
    // Mailpit writes recipients whom the message does not name into a `Bcc` field above its own trace.
    let (_, ours) = raw.split_once("(Mailpit) with").unwrap();
    assert!(!ours.contains("canary-hidden"), "{ours}");

    let (username, password) = issue(&mut installation, &mut api, "smtp").await;
    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&Login { username, password }).await.unwrap();
    let with = |token: &str, fields: &str| format!("{fields}{}", message(token));
    let fields =
        "X-Mailculvert-Class: notification\r\nX-Mailculvert-Expires: 2099-01-01T00:00:00Z\r\n";
    let reply = smtp.send(&with("classed", fields)).await.unwrap();
    assert!(reply.starts_with("250"), "{reply}");
    let id = reply.split_whitespace().last().unwrap().to_owned();
    let stored = api.get(&format!("/api/v1/messages/{id}")).await;
    assert_eq!(stored["class"], "notification", "{stored}");
    let raw = arrived(&mailpit, "classed").await;
    assert!(!raw.contains("X-Mailculvert"), "{raw}");
    assert!(raw.ends_with(&message("classed").rsplit_once("\r\n\r\n").unwrap().1));
    for (token, fields) in [
        ("not-allowed", "X-Mailculvert-Class: otp\r\n"),
        ("unknown", "X-Mailculvert-Class: urgent\r\n"),
        ("late", "X-Mailculvert-Expires: 2020-01-01T00:00:00Z\r\n"),
        (
            "twice",
            "X-Mailculvert-Class: notification\r\nX-Mailculvert-Class: notification\r\n",
        ),
    ] {
        let reply = smtp.send(&with(token, fields)).await.unwrap();
        assert!(reply.starts_with('5'), "{token}: {reply}");
    }
    assert_eq!(mailpit.count().await, 2);
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_final_failure_is_told_to_the_application_and_to_nobody_else() {
    let application = Arc::new(Application::default());
    let receiver = Router::new()
        .route("/outcomes", post(receive))
        .with_state(Arc::clone(&application));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, receiver).await });

    let mailpit = Mailpit::start_for(OPERATOR).await;
    let mut installation = Installation::new("outcomes");
    let secret = format!("whsec_{}", base64(KEY));
    for secret in [secret.clone(), OPERATOR.to_owned()] {
        installation.secrets.push(secret);
    }
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let place = api.get("/api/v1/projects").await["items"][0].clone();
    let target = |destination: Value| {
        json!({ "project_id": place["id"], "environment": "development", "destination": destination,
            "events": ["failed"], "enabled": true })
    };
    let webhook = json!({ "kind": "webhook", "url": format!("http://{address}/outcomes"), "secret": secret,
        "allow_internal_destination": true });
    let webhook = api.post(TARGETS, target(webhook), 201).await;
    assert_eq!(webhook["secret"], Value::Null, "it is ours");
    let mail = json!({ "kind": "mail", "from": SENDER, "to": OPERATOR });
    let mail = api.post(TARGETS, target(mail), 201).await;
    let mail = format!("{TARGETS}/{}", mail["target"]["id"].as_str().unwrap());
    api.post(&format!("{mail}/code"), json!({}), 202).await;
    let text = eventually("the code", async || {
        let messages = mailpit.messages().await;
        let id = messages.values().next()?.first()?.clone();
        Some(String::from_utf8_lossy(&mailpit.raw(&id).await).into_owned())
    })
    .await;
    let (_, code) = text.split_once("Code: ").unwrap();
    let confirm = json!({ "code": code[..8] });
    api.post(&format!("{mail}/confirm"), confirm, 200).await;

    // The gateway says yes, and the provider says no afterwards.
    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    let reply = smtp.send(&message("lost")).await.unwrap();
    assert!(reply.starts_with("250"), "{reply}");
    let id = reply.split_whitespace().last().unwrap().to_owned();

    // The first call failed, and the second one half a minute later says the same.
    let calls = eventually("both calls", async || {
        let calls = application.calls.lock().unwrap();
        (calls.len() >= 2).then(|| calls.clone())
    })
    .await;
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|(is_genuine, ..)| *is_genuine));
    assert_eq!(calls[0].1, calls[1].1, "the same events have the same ID");
    let events = calls[1].2["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["message_id"], json!(id));
    assert_eq!(events[0]["external_message_id"], "<lost@example.com>");
    assert_eq!(events[0]["state"], "rejected");
    assert_eq!(events[0]["smtp_code"], 550);
    assert_eq!(events[0]["recipient"], "c***@example.net");

    let report = support::within(
        std::time::Duration::from_secs(120),
        "the report",
        async || {
            let subjects = mailpit.subjects().await;
            let mut subjects = subjects.into_keys();
            subjects.find(|subject| subject.contains("not delivered"))
        },
    )
    .await;
    assert!(report.starts_with("[Mailculvert] 1 message"), "{report}");
    let mut all = String::new();
    for id in mailpit.messages().await.into_values().flatten() {
        all.push_str(&String::from_utf8_lossy(&mailpit.raw(&id).await));
    }
    // The code and the report, both to the operator, and nothing to the sender.
    assert_eq!(mailpit.count().await, 2, "{all}");
    assert_eq!(
        all.matches(&format!("To: <{OPERATOR}>")).count(),
        2,
        "{all}"
    );
    for private in [RECIPIENT, support::SUBJECT, support::BODY] {
        assert!(!all.contains(private), "{private}: {all}");
    }
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}
