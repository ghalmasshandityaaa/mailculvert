//! REST submission through the real submit facade.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::time::Duration;

use mailculvert_domain::{
    settings::Settings,
    state::RecipientOutcome,
    submission::{DeliveryMode, MessageClass},
};
use mailculvert_testkit::{Turn, fixture};
use reqwest::Method;
use serde_json::{Value, json};
use support::{Browser, Reply, Site, message_id, site, site_with};

const RAW: &str =
    "From: app@example.com\r\nMessage-ID: <one@example.com>\r\nSubject: Hi\r\n\r\nHello\r\n";

fn mail(to: &str) -> Value {
    json!({ "from": { "name": "App", "address": "app@example.com" }, "to": [{ "address": to }],
        "subject": "Hello", "text": "Hello\n", "html": "<p>Hello</p>" })
}

async fn raw(app: &Browser, path: &str, headers: &[(&str, &str)], body: String) -> Reply {
    let mut request = app.request(Method::POST, path);
    request = request.header("content-type", "message/rfc822");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    app.send(request.body(body)).await
}

const ENVELOPE: [(&str, &str); 2] = [
    ("x-envelope-from", "app@example.com"),
    ("x-envelope-to", "ann@example.net, bob@example.net"),
];

async fn with_key(app: &Browser, path: &str, key: &str, body: &Value) -> Reply {
    let request = app.request(Method::POST, path).json(body);
    app.send(request.header("idempotency-key", key)).await
}

fn ids(reply: &Reply) -> (Value, Value) {
    let result = reply.json();
    assert!(result["message_id"].as_str().unwrap().starts_with("msg_"));
    (
        result["submission_id"].clone(),
        result["message_id"].clone(),
    )
}

fn small() -> Settings {
    let mut settings = Settings::default();
    settings.delivery.max_message_bytes = 2000;
    settings
}

fn synchronous(site: &Site) -> Browser {
    let key = site.api_key(20, 1, |c| c.delivery_mode = DeliveryMode::Synchronous);
    site.application(key)
}

#[tokio::test]
async fn structured_and_raw_mail_is_stored_and_answered_with_its_ids() {
    let site = site().await;
    let app = site.application(site.api_key(1, 1, |_| {}));
    let reply = app.post("/v1/messages", &mail("ann@example.net")).await;
    ids(&reply.is(202));
    let path = "/v1/messages?class=otp";
    ids(&raw(&app, path, &ENVELOPE, RAW.to_owned()).await.is(202));
    let jobs = site.mail.jobs();
    let mut recipients: Vec<_> = jobs.iter().map(|job| job.recipients.len()).collect();
    recipients.sort_unstable();
    assert_eq!(recipients, [1, 2]);
}

#[tokio::test]
async fn a_synchronous_key_reports_what_the_provider_said() {
    let site = site().await;
    let app = synchronous(&site);
    let body = json!({ "from": { "address": "app@example.com" }, "to": [{ "address": "a@example.net" }],
        "bcc": [{ "address": "b@example.net" }], "subject": "S", "text": "T" });
    let sent = app.post("/v1/messages", &body).await.is(200).json();
    assert_eq!(sent["delivery"]["verdict"], "sent");
    let recipients = sent["delivery"]["recipients"].as_array().unwrap();
    assert_eq!(recipients.len(), 2);
    assert_eq!(recipients[0]["state"], "provider_accepted");
    assert_eq!(recipients[0]["smtp_code"], 250);

    let last = || {
        let body = site.providers.delivered().pop().unwrap().body;
        String::from_utf8(body.to_vec()).unwrap()
    };
    let text = last();
    for field in [
        "Received: ",
        "\r\nDate: ",
        "\r\nMessage-ID: <",
        "\r\nFrom: ",
    ] {
        assert_eq!(text.matches(field).count(), 1, "{field}: {text}");
    }
    assert!(!text.contains("b@example.net"), "bcc stays hidden");
    assert!(!text.contains("127.0.0.1"), "so does the client");

    let reply = raw(&app, "/v1/messages", &ENVELOPE, RAW.to_owned()).await;
    let request = reply.header("x-request-id").to_owned();
    reply.is(200);
    let trace = format!(
        "Received: by mx.example.com\r\n\twith HTTP id {request};\r\n\tThu, 01 Jan 2026 00:00:"
    );
    let text = last();
    assert!(text.starts_with(&trace), "{text}");
    assert!(
        text.ends_with(&format!(" +0000\r\n{RAW}")),
        "not a byte changed: {text}"
    );

    let refuse = [
        RecipientOutcome::Accepted,
        RecipientOutcome::PermanentRejection,
    ];
    let turn = Turn::PerRecipient(refuse.to_vec());
    site.providers.script(fixture::account_id(1), [turn]);
    let partial = app.post("/v1/messages", &body).await.is(207).json();
    assert_eq!(partial["delivery"]["verdict"], "partial");
    assert_eq!(partial["delivery"]["recipients"][1]["state"], "rejected");
}

#[tokio::test]
async fn a_repeated_key_returns_the_first_ids_and_other_content_is_refused() {
    let site = site().await;
    let app = site.application(site.api_key(1, 1, |_| {}));
    let first = with_key(&app, "/v1/messages", "order-1", &mail("ann@example.net")).await;
    let first = ids(&first.is(202));
    // Later, so Date and Message-ID differ. The quoted form is the same key.
    site.clock.jump(Duration::from_secs(5));
    for key in ["order-1", "\"order-1\""] {
        let again = with_key(&app, "/v1/messages", key, &mail("ann@example.net")).await;
        assert_eq!(ids(&again.is(202)), first);
    }
    let other = with_key(&app, "/v1/messages", "order-1", &mail("bob@example.net")).await;
    other.problem(422, "idempotency_conflict");

    let headers = [ENVELOPE[0], ENVELOPE[1], ("idempotency-key", "raw-1")];
    let send = |body: String| raw(&app, "/v1/messages", &headers, body);
    let first = ids(&send(RAW.to_owned()).await.is(202));
    assert_eq!(ids(&send(RAW.to_owned()).await.is(202)), first);
    let other = send(RAW.replace("Hello", "Hullo")).await;
    other.problem(422, "idempotency_conflict");
    assert_eq!(site.mail.jobs().len(), 2);
}

#[tokio::test]
async fn a_batch_reports_each_message() {
    let site = site().await;
    let app = site.application(site.api_key(1, 1, |_| {}));
    let mut foreign = mail("ann@example.net");
    foreign["from"]["address"] = json!("app@example.org");
    let batch = json!({ "messages": [mail("a@example.net"), mail("nonsense"), foreign, mail("b@example.net")] });
    let send = async || with_key(&app, "/v1/messages/batch", "batch-1", &batch).await;
    let result = send().await.is(207).json();
    let items = result["items"].as_array().unwrap();
    let statuses: Vec<_> = items
        .iter()
        .map(|i| i["status"].as_u64().unwrap())
        .collect();
    assert_eq!(statuses, [202, 422, 403, 202]);
    assert_eq!(items[1]["error"]["errors"][0]["path"], "to[0].address");
    assert_eq!(items[2]["error"]["code"], "sender_not_authorized");
    assert!(items[1]["result"].is_null() && items[0]["error"].is_null());
    let again = send().await.is(207).json();
    assert_eq!(again["items"][0], items[0]);
    assert_eq!(again["items"][3], items[3]);
    assert_eq!(site.mail.jobs().len(), 2);

    let many = json!({ "messages": vec![mail("a@example.net"); 101] });
    for bad in [json!({ "messages": [] }), many] {
        let reply = app.post("/v1/messages/batch", &bad).await;
        assert_eq!(
            reply.problem(422, "validation_failed").paths(),
            ["messages"]
        );
    }
}

#[tokio::test]
async fn raw_mail_follows_the_same_rules_as_smtp() {
    let site = site_with(|config| config.settings.set(small()), None).await;
    let app = site.application(site.api_key(1, 1, |c| {
        c.allowed_classes = vec![MessageClass::Transactional];
    }));
    let send = |body: String| raw(&app, "/v1/messages", &ENVELOPE, body);
    let malformed = "message_malformed";
    for (body, status, code) in [
        (
            RAW.replace("Subject: Hi", "X-SMTPAPI: {}"),
            403,
            "policy_denied",
        ),
        (
            RAW.replace("Subject: Hi", "Sender: ceo@example.org"),
            403,
            "from_not_authorized",
        ),
        (RAW.replace("\r\n", "\n"), 422, malformed),
        (RAW.replace("From", "Fram"), 422, malformed),
        (
            RAW.replace("Subject: Hi", "From: b@example.com"),
            422,
            malformed,
        ),
        (format!("{RAW}{}\r\n", "x".repeat(999)), 422, malformed),
        (
            format!("{RAW}{}", "xy\r\n".repeat(600)),
            413,
            "message_too_large",
        ),
        (String::new(), 422, malformed),
    ] {
        send(body).await.problem(status, code);
    }
    let headers = |from, to| [("x-envelope-from", from), ("x-envelope-to", to)];
    for (from, to, status, code) in [
        (
            "app@example.org",
            "ann@example.net",
            403,
            "sender_not_authorized",
        ),
        ("<>", "ann@example.net", 403, "sender_not_authorized"),
        ("nonsense", "ann@example.net", 422, "validation_failed"),
        (
            "app@example.com",
            "ann@example.net, nonsense",
            422,
            "validation_failed",
        ),
        ("app@example.com", "", 422, "validation_failed"),
    ] {
        let reply = raw(&app, "/v1/messages", &headers(from, to), RAW.to_owned()).await;
        let reply = reply.problem(status, code);
        assert!(!reply.text.contains("nonsense"), "{}", reply.text);
    }
    let bouncing = site.application(site.api_key(2, 1, |c| c.null_sender = true));
    let null = headers("<>", "ann@example.net");
    let foreign = RAW.replace("Subject: Hi", "Sender: ceo@example.org");
    let reply = raw(&bouncing, "/v1/messages", &null, foreign).await;
    reply.problem(403, "from_not_authorized");
    let reply = raw(&app, "/v1/messages?class=otp", &ENVELOPE, RAW.to_owned()).await;
    reply.problem(403, "permission_denied");
    let reply = raw(&app, "/v1/messages?klass=otp", &ENVELOPE, RAW.to_owned()).await;
    reply.problem(422, "validation_failed");
    assert!(site.mail.jobs().is_empty());
    let reply = raw(&bouncing, "/v1/messages", &null, RAW.to_owned()).await;
    reply.is(202);
}

#[tokio::test]
async fn structured_mail_names_every_wrong_field() {
    let site = site().await;
    let app = site.application(site.api_key(1, 1, |_| {}));
    let body = json!({
        "from": { "address": "secret-canary" }, "cc": [{ "name": "a\nb", "address": "a@example.net" }],
        "subject": "a\r\nBcc: x", "headers": [{ "name": "Bcc", "value": "secret-canary" }],
    });
    let reply = app.post("/v1/messages", &body).await;
    let reply = reply.problem(422, "validation_failed");
    let expected = [
        "from.address",
        "cc[0].name",
        "subject",
        "headers[0]",
        "text",
    ];
    assert_eq!(reply.paths(), expected);
    assert!(!reply.text.contains("canary"));

    let mut control = mail("ann@example.net");
    control["headers"] = json!([{ "name": "X-Mailgun-Tag", "value": "x" }]);
    let reply = app.post("/v1/messages", &control).await;
    reply.problem(403, "policy_denied");
    let mut unknown = mail("ann@example.net");
    unknown["attachment"] = json!("x");
    let reply = app.post("/v1/messages", &unknown).await;
    assert_eq!(
        reply.problem(422, "validation_failed").paths(),
        ["attachment"]
    );
    let mut late = mail("ann@example.net");
    late["expires_at"] = json!("2020-01-01T00:00:00Z");
    let reply = app.post("/v1/messages", &late).await;
    reply.problem(422, "validation_failed");
}

/// For whoever cannot set a query parameter. SMTP has the same two fields.
#[tokio::test]
async fn raw_mail_names_its_class_in_the_header_unless_the_query_does() {
    let site = site().await;
    let app = synchronous(&site);
    let own = |field: &str| RAW.replace("Subject: Hi", &format!("{field}\r\nSubject: Hi"));
    let otp = own("X-Mailculvert-Class: otp");
    for (path, class) in [
        ("/v1/messages", MessageClass::Otp),
        ("/v1/messages?class=reset", MessageClass::Reset),
    ] {
        let reply = raw(&app, path, &ENVELOPE, otp.clone()).await.is(200);
        let id = reply.json()["message_id"].clone();
        let jobs = site.mail.jobs();
        let job = jobs.iter().find(|job| json!(job.message) == id).unwrap();
        assert_eq!(job.class, class, "{path}");
        let body = site.providers.delivered().pop().unwrap().body;
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(!body.contains("Mailculvert"), "{body}");
    }
    let count = site.mail.jobs().len();
    let twice = "X-Mailculvert-Class: otp\r\nX-Mailculvert-Class: otp";
    for (field, status) in [
        ("X-Mailculvert-Class: urgent", 422),
        ("X-Mailculvert-Expires: soon", 422),
        ("X-Mailculvert-Expires: 2020-01-01T00:00:00Z", 422),
        (twice, 422),
        ("X-Mailculvert-Mode: x", 403),
    ] {
        let reply = raw(&app, "/v1/messages", &ENVELOPE, own(field)).await;
        assert_eq!(reply.status.as_u16(), status, "{field}: {}", reply.text);
    }
    let narrow = site.application(site.api_key(21, 1, |c| {
        c.allowed_classes = vec![MessageClass::Transactional];
    }));
    let reply = raw(&narrow, "/v1/messages", &ENVELOPE, otp).await;
    reply.problem(403, "permission_denied");
    assert_eq!(site.mail.jobs().len(), count);
}

fn attached(files: &Value) -> Value {
    let mut message = mail("ann@example.net");
    message["attachments"] = files.clone();
    message
}

#[tokio::test]
async fn attachments_arrive_and_each_wrong_field_is_named() {
    let site = site_with(|config| config.settings.set(small()), None).await;
    let app = synchronous(&site);
    let picture = json!({ "name": "logo.png", "content_type": "image/png", "content": "iVBO",
        "content_id": "logo" });
    let bill = json!({ "name": "Rechnung März.pdf", "content_type": "application/pdf", "content": "JVBERi0=" });
    let good = attached(&json!([bill, picture]));
    app.post("/v1/messages", &good).await.is(200);
    let body = site.providers.delivered().pop().unwrap().body;
    let body = String::from_utf8(body.to_vec()).unwrap();
    for part in [
        "Content-ID: <logo>",
        "filename*=UTF-8''Rechnung%20M%C3%A4rz.pdf",
        "\r\nJVBERi0=\r\n",
        "\r\niVBO\r\n",
    ] {
        assert!(body.contains(part), "{part}: {body}");
    }

    let wrong = json!([
        { "name": "../canary", "content_type": "text", "content": "canary" },
        picture,
        { "name": "a", "content_type": "image/png", "content": "AAEC", "content_id": "<canary>" },
        picture,
    ]);
    let reply = app.post("/v1/messages", &attached(&wrong)).await;
    let reply = reply.problem(422, "validation_failed");
    let expected = [
        "attachments[0].name",
        "attachments[0].content_type",
        "attachments[0].content",
        "attachments[2].content_id",
        "attachments[3].content_id",
    ];
    assert_eq!(reply.paths(), expected);
    assert!(!reply.text.contains("canary"));

    let many = vec![bill.clone(); 51];
    let reply = app.post("/v1/messages", &attached(&json!(many))).await;
    let reply = reply.problem(422, "validation_failed");
    assert_eq!(reply.paths(), ["attachments"]);

    // The limit is 2000 bytes for the finished message.
    let large = json!([{ "name": "a.bin", "content_type": "application/octet-stream",
        "content": "AAAA".repeat(500) }]);
    let batch = json!({ "messages": [good, attached(&large)] });
    let reply = app.post("/v1/messages/batch", &batch).await.is(207).json();
    let statuses: Vec<_> = reply["items"].as_array().unwrap().iter().collect();
    assert_eq!(statuses[0]["status"], 200);
    assert_eq!(statuses[1]["error"]["code"], "message_too_large");
}

#[tokio::test]
async fn keys_stop_working_and_status_hides_addresses() {
    let site = site().await;
    site.furnish(1);
    let end = fixture::START.plus(Duration::from_secs(60));
    let app = site.application(site.api_key(9, 1, |c| c.expires_at = Some(end)));
    let path = format!("/v1/messages/{}", message_id(1));
    let status = app.get(&path).await.is(200).json();
    assert_eq!(status["state"], "provider_accepted");
    assert_eq!(status["recipients"][0]["address"], "c***@example.net");
    site.clock.jump(Duration::from_secs(60));
    app.get(&path).await.problem(401, "authentication_failed");
    let nobody = site.browser();
    let reply = nobody.get(&path).await;
    reply.problem(401, "authentication_required");
}

#[tokio::test]
async fn a_failed_store_says_whether_the_message_may_exist() {
    use mailculvert_testkit::{Operation, StoreFault};
    let site = site().await;
    let app = site.application(site.api_key(1, 1, |_| {}));
    site.mail
        .fail(Operation::Accept, [StoreFault::FailAfterCommit]);
    let reply = app.post("/v1/messages", &mail("ann@example.net")).await;
    let reply = reply.problem(503, "storage_unavailable");
    let detail = reply.json()["detail"].as_str().unwrap().to_owned();
    assert!(detail.contains("Idempotency-Key"), "{detail}");
}
