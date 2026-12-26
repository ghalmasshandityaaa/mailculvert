use mailculvert_app::{
    admin::{ALLOW_INTERNAL, FieldKind, PROVIDERS, ProviderManifest},
    ports::{CommitPoint, LeaseError, TestStatus, TestStep, TransportKind},
};
use mailculvert_domain::state::RecipientOutcome;
use serde_json::json;

use super::{
    conformance::{account_id, registry, smtp_server, stored, stored as stored_account},
    *,
};
use crate::testing::{Script, Stored, World, addresses};

async fn connect(account: StoredAccount, egress: Egress) -> Result<Arc<dyn Transport>, ErrorCode> {
    let registry = registry(account, egress, &[]);
    registry
        .connect(account_id(), 1)
        .await
        .map_err(DomainError::code)
}

fn problem(account: StoredAccount) -> Option<InvalidSettings> {
    let kind = find(&account.provider).unwrap();
    let registry = registry(account.clone(), Script::new().egress(), &[]);
    let context = registry.context((account_id(), 1), account.max_connections);
    super::connect(kind, account, &context).err()
}

/// Every vendor that takes fields instead of MIME gets every file whole, under the name and with the
/// content ID that the HTML uses.
#[tokio::test]
async fn files_reach_a_provider_that_takes_json() {
    let shown: Vec<u8> = (0..=255).collect();
    let other = b"%PDF-1".as_slice();
    let empty = b"".as_slice();
    let both = Stored::with_files(&[
        ("logo.png", "image/png", Some("logo@x"), &shown),
        ("Rechnung März.pdf", "application/pdf", None, other),
        ("empty.txt", "text/plain", None, empty),
    ]);
    let alone = Stored::with_files(&[("Rechnung März.pdf", "application/pdf", None, other)]);
    let encode = mailculvert_smtp::base64::encode;
    let (shown, name) = (encode(&shown), "Rechnung März.pdf");
    let other = encode(other);
    for (kind, secrets, host, answer, stored, expected) in [
        (
            "resend",
            &[("api_key", "k")][..],
            "api.resend.com",
            r#"{"id":"1"}"#,
            &both,
            json!({ "attachments": [
                { "filename": "logo.png", "content_type": "image/png", "content_id": "logo@x", "content": shown },
                { "filename": name, "content_type": "application/pdf", "content": other },
                { "filename": "empty.txt", "content_type": "text/plain", "content": "" },
            ] }),
        ),
        (
            "brevo",
            &[("api_key", "k")],
            "api.brevo.com",
            r#"{"messageId":"<1>"}"#,
            &alone,
            json!({ "attachment": [{ "name": name, "content": other }] }),
        ),
        (
            "postmark",
            &[("server_token", "k")],
            "api.postmarkapp.com",
            r#"{"ErrorCode":0,"MessageID":"1","Message":"OK"}"#,
            &both,
            json!({ "Attachments": [
                { "Name": "logo.png", "ContentType": "image/png", "ContentID": "cid:logo@x", "Content": shown },
                { "Name": name, "ContentType": "application/pdf", "Content": other },
                { "Name": "empty.txt", "ContentType": "text/plain", "Content": "" },
            ] }),
        ),
        (
            "mailjet",
            &[("api_key", "k"), ("secret_key", "s")],
            "api.mailjet.com",
            r#"{"Messages":[{"Status":"success","To":[{"Email":"a@x.test","MessageID":1}]}]}"#,
            &both,
            json!({
                "InlinedAttachments": [{ "Filename": "logo.png", "ContentType": "image/png",
                    "ContentID": "logo@x", "Base64Content": shown }],
                "Attachments": [
                    { "Filename": name, "ContentType": "application/pdf", "Base64Content": other },
                    { "Filename": "empty.txt", "ContentType": "text/plain", "Base64Content": "" },
                ],
            }),
        ),
        (
            "mailersend",
            &[("api_token", "k")],
            "api.mailersend.com",
            "",
            &both,
            json!({ "attachments": [
                { "filename": "logo.png", "disposition": "inline", "id": "logo@x", "content": shown },
                { "filename": name, "disposition": "attachment", "content": other },
                { "filename": "empty.txt", "disposition": "attachment", "content": "" },
            ] }),
        ),
        (
            "sendgrid",
            &[("api_key", "k")],
            "api.sendgrid.com",
            "",
            &alone,
            json!({ "attachments": [{ "filename": name, "type": "application/pdf", "disposition": "attachment",
                "content": other }] }),
        ),
    ] {
        let world = crate::testing::World::new(&[(host, "8.8.8.8")]);
        let server = world
            .serve("8.8.8.8", move |_| crate::testing::ok(answer))
            .await;
        let mut settings = json!({ "transport": "http" });
        if kind == "sendgrid" {
            settings["region"] = "global".into();
        }
        let account = stored_account(kind, settings, secrets);
        let registry = registry(
            account,
            world.script.egress(),
            std::slice::from_ref(&world.authority),
        );
        let transport = registry.connect(account_id(), 1).await.unwrap();
        let recipients = addresses(&["a@x.test"]);
        let mut commit = crate::testing::Commit::new();
        transport
            .send(stored.message(&recipients), &mut commit)
            .await;
        let request = server.requests().remove(0);
        let (_, body) = request.split_once("\r\n\r\n").unwrap();
        let body: Value = serde_json::from_str(body).unwrap();
        let mail = body["Messages"].get(0).unwrap_or(&body);
        for (field, files) in expected.as_object().unwrap() {
            assert_eq!(&mail[field], files, "{kind} {field}");
        }
    }
}

/// The form and the transport are defined in two crates and must stay together.
#[tokio::test]
async fn every_form_that_can_be_filled_in_makes_a_transport() {
    let forms: Vec<_> = PROVIDERS.iter().map(|form| form.kind).collect();
    let mut kinds: Vec<_> = KINDS.iter().map(|kind| kind.code).collect();
    kinds.sort_by_key(|code| forms.iter().position(|form| form == code));
    assert_eq!(kinds, forms);
    let egress = Script::new().egress();
    for form in PROVIDERS {
        let provider = form.kind.parse().unwrap();
        let registry = registry(stored(form.kind, json!({}), &[]), egress.clone(), &[]);
        for (transport, name) in [(TransportKind::Http, "http"), (TransportKind::Smtp, "smtp")] {
            let manifest = registry.manifest(&provider, transport);
            let is_offered = form.transports.contains(&name);
            assert_eq!(manifest.is_some(), is_offered, "{} {name}", form.kind);
            let Some(manifest) = manifest else { continue };
            assert_eq!(manifest.capture_only, form.capture_only, "{}", form.kind);
            let is_webhook = |name| matches!(name, "webhook_secret" | "sns_topics");
            let takes_events = form.fields.iter().any(|field| is_webhook(field.name));
            assert_eq!(manifest.reports_delivery, takes_events, "{}", form.kind);
            // Which of its fields are needed depends on the sign-in; gmail.rs covers them.
            if form.kind == "gmail" {
                continue;
            }
            for optional in [false, true] {
                for account in filled(form, name, optional) {
                    let shown = Value::Object(account.settings.clone());
                    let connected = connect(account, egress.clone()).await;
                    assert!(connected.is_ok(), "{} {shown}", form.kind);
                }
            }
        }
    }
}

fn pem(certificate: &CertificateDer<'_>) -> String {
    let body = mailculvert_smtp::base64::encode(certificate);
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
}

/// The certificate of the server is from no public authority.
#[tokio::test]
async fn an_smtp_account_trusts_the_authorities_it_names() {
    let world = World::new(&[("smtp.example", "8.8.8.8")]);
    let other = World::new(&[("smtp.example", "8.8.8.8")]);
    let _talk = smtp_server(&world, |_| None).await;
    for (authorities, is_trusted) in [
        (Some(pem(&world.authority)), true),
        (Some(pem(&other.authority) + &pem(&world.authority)), true),
        (Some(pem(&other.authority)), false),
        (None, false),
    ] {
        let mut settings = json!({ "host": "smtp.example", "port": 465, "tls": "implicit" });
        if let Some(authorities) = authorities {
            settings["certificate_authorities"] = authorities.into();
        }
        let account = stored("smtp", settings, &[]);
        let transport = connect(account, world.script.egress()).await.unwrap();
        let steps: Vec<TestStep> = transport.test().await;
        let failed = steps.iter().any(|step| step.status == TestStatus::Failed);
        assert_eq!(!failed, is_trusted, "{steps:?}");
    }
}

/// The form with every combination of options, without or with what is optional.
fn filled(form: &ProviderManifest, transport: &str, optional: bool) -> Vec<StoredAccount> {
    let mut all = vec![stored(form.kind, json!({ ALLOW_INTERNAL: true }), &[])];
    if form.kind != "smtp" && form.kind != "mailpit" {
        all[0].settings.remove(ALLOW_INTERNAL);
    }
    let exists = |field: &&mailculvert_app::admin::Field| {
        (field.required || optional) && field.transport.is_none_or(|only| only == transport)
    };
    for field in form.fields.iter().filter(exists) {
        if field.secret {
            // Sign-in needs encryption.
            let is_plain = |account: &&mut StoredAccount| account.settings["tls"] == "none";
            all.retain_mut(|account| form.kind != "smtp" || !is_plain(&account));
            for account in &mut all {
                account
                    .secrets
                    .push((field.name.to_owned(), "Sample1".to_owned().into()));
            }
            continue;
        }
        let values = match (field.name, field.kind) {
            ("transport", _) => vec![json!(transport)],
            ("host" | "domain", _) => vec![json!("mx.example.com")],
            ("sns_topics", _) => vec![json!("arn:aws:sns:us-east-1:123456789012:events")],
            (_, FieldKind::Certificates) => vec![json!(pem(&World::new(&[]).authority))],
            (_, FieldKind::Text) => vec![json!("Sample1")],
            (_, FieldKind::Port) => vec![json!(2525)],
            (_, FieldKind::Select(options)) => options.iter().map(|(v, _)| json!(v)).collect(),
        };
        let with = |value: &Value| {
            let mut all = all.clone();
            for account in &mut all {
                account
                    .settings
                    .insert(field.name.to_owned(), value.clone());
            }
            all
        };
        all = values.iter().flat_map(with).collect();
    }
    all
}

#[test]
fn problems_name_the_field_and_never_a_value() {
    let good = json!({ "host": "mx.example", "port": 465, "tls": "implicit" });
    let with = |name: &str, value: Value| {
        let mut settings = good.clone();
        settings[name] = value;
        settings
    };
    let without = |name: &str| {
        let mut settings = good.clone();
        settings.as_object_mut().unwrap().remove(name);
        settings
    };
    let user = with("username", json!("canary"));
    let plain_user = json!({
        "host": "10.0.0.5", "port": 25, "tls": "none", "username": "canary", ALLOW_INTERNAL: true,
    });
    let password = &[("password", "canary")][..];
    assert_eq!(problem(stored("smtp", good.clone(), &[])), None);
    assert_eq!(problem(stored("smtp", user.clone(), password)), None);
    assert_eq!(
        problem(stored("mailpit", json!({ "tls": "none" }), &[])),
        None
    );
    for (kind, settings, secrets, field) in [
        ("smtp", without("host"), &[][..], "settings.host"),
        (
            "smtp",
            with("host", json!("canary host")),
            &[],
            "settings.host",
        ),
        (
            "smtp",
            with("host", json!(["canary"])),
            &[],
            "settings.host",
        ),
        ("smtp", without("port"), &[], "settings.port"),
        ("smtp", with("port", json!("canary")), &[], "settings.port"),
        ("smtp", with("port", json!(0)), &[], "settings.port"),
        ("smtp", with("port", json!(65_536)), &[], "settings.port"),
        ("smtp", without("tls"), &[], "settings.tls"),
        ("smtp", with("tls", json!("canary")), &[], "settings.tls"),
        ("smtp", user, &[], "secrets.password"),
        ("smtp", good.clone(), password, "settings.username"),
        // Also to an allowed internal destination.
        ("smtp", plain_user, password, "settings.tls"),
        (
            "smtp",
            with(ALLOW_INTERNAL, json!("canary")),
            &[],
            "settings.allow_internal_destination",
        ),
        (
            "smtp",
            with("certificate_authorities", json!("canary")),
            &[],
            "settings.certificate_authorities",
        ),
        ("smtp", with("canary", json!(1)), &[], "settings"),
        ("smtp", with("password", json!("canary")), &[], "settings"),
        ("smtp", good.clone(), &[("canary", "canary")], "secrets"),
        ("mailpit", json!({ "username": "canary" }), &[], "settings"),
        ("mailpit", json!({ "tls": "implicit" }), &[], "settings.tls"),
        ("mailpit", json!({}), password, "secrets"),
    ] {
        let shown = settings.to_string();
        let problem = problem(stored(kind, settings, secrets)).expect(&shown);
        assert_eq!(problem.field, field, "{shown}");
        assert!(!format!("{problem} {problem:?}").contains("canary"));
    }
}

#[tokio::test]
async fn an_account_that_cannot_be_used_is_an_error() {
    let egress = Script::new().egress();
    let bad = stored("smtp", json!({}), &[]);
    let error = connect(bad, egress.clone()).await.err();
    assert_eq!(error, Some(ErrorCode::ValidationFailed));
    let unknown = stored("pigeon", json!({}), &[]);
    let error = connect(unknown.clone(), egress.clone()).await.err();
    assert_eq!(error, Some(ErrorCode::ValidationFailed));
    let registry = registry(unknown, egress, &[]);
    assert!(
        registry
            .manifest(&"pigeon".parse().unwrap(), TransportKind::Smtp)
            .is_none()
    );
    let changed = registry.connect(account_id(), 2).await;
    assert_eq!(changed.err().unwrap().code(), ErrorCode::Conflict);
}

// Through the policy --------------------------------------------------------------------------

struct Never;
impl CommitPoint for Never {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        panic!("nothing was connected")
    }
}

/// Sends and tests; both must fail at the first step. Returns what the test says about it.
async fn refusal(transport: &dyn Transport) -> String {
    let recipients = addresses(&["b@example.net"]);
    let stored = Stored::raw(b"To: b@example.net\r\n\r\n");
    let report = transport
        .send(stored.message(&recipients), &mut Never)
        .await;
    let outcome = RecipientOutcome::PreSubmissionFailure;
    assert_eq!(report.recipients[0].0, outcome);
    let TestStep {
        name,
        status,
        detail,
        ..
    } = transport.test().await.remove(0);
    assert_eq!((name, status), ("connect", TestStatus::Failed));
    detail
}

#[tokio::test]
async fn plaintext_without_an_allowance_never_connects() {
    let script = Script::new();
    script.name("mailpit", &[&["10.0.0.5"]]);
    script.name("mx.example", &[&["8.8.8.8"]]);
    for account in [
        stored("mailpit", json!({}), &[]),
        stored(
            "smtp",
            json!({ "host": "mailpit", "port": 25, "tls": "none" }),
            &[],
        ),
        // The allowance is for internal addresses, and this host has none.
        stored(
            "smtp",
            json!({ "host": "mx.example", "port": 25, "tls": "none", ALLOW_INTERNAL: true }),
            &[],
        ),
    ] {
        let transport = connect(account, script.egress()).await.unwrap();
        let detail = refusal(&*transport).await;
        assert!(detail.contains("without encryption"), "{detail}");
    }
    assert!(script.dialed().is_empty());
}

#[tokio::test]
async fn an_allowance_belongs_to_one_account() {
    let script = Script::new();
    script.name("mailpit", &[&["10.0.0.5"]]);
    let egress = script.egress();
    let settings = json!({ ALLOW_INTERNAL: true });
    let allowed = connect(stored("mailpit", settings, &[]), egress.clone()).await;
    let detail = refusal(&*allowed.unwrap()).await;
    assert!(detail.contains("connection refused"), "{detail}");
    // Once to send and once to test, at the default port.
    assert_eq!(script.dialed(), ["10.0.0.5:1025"; 2]);
    let settings = json!({ "host": "mailpit", "port": 1025, "tls": "implicit" });
    let other = connect(stored("smtp", settings, &[]), egress).await;
    let detail = refusal(&*other.unwrap()).await;
    assert!(detail.contains("a private address"), "{detail}");
    assert_eq!(script.dialed().len(), 2);
}

// Usage ---------------------------------------------------------------------------------------

struct Counting {
    kind: &'static str,
    host: &'static str,
    settings: Value,
    secrets: &'static [(&'static str, &'static str)],
    /// The begin of the request.
    asks: &'static str,
    /// A documented answer, and what it says.
    answer: &'static str,
    used: Option<u64>,
    left: Option<u64>,
    /// Refusals for a missing permission.
    forbidden: (u16, &'static str),
}

/// The answers are those of the vendors' documentation, see docs/providers.md.
fn counting() -> [Counting; 5] {
    [
        Counting {
            kind: "ses",
            host: "email.us-east-1.amazonaws.com",
            settings: json!({ "transport": "http", "region": "us-east-1", "access_key_id": "AKIDEXAMPLE" }),
            secrets: &[("secret_access_key", "canary-key")],
            asks: "GET /v2/email/account ",
            answer: r#"{"SendQuota":{"Max24HourSend":200.0,"MaxSendRate":1.0,"SentLast24Hours":40.0}}"#,
            used: Some(40),
            left: Some(160),
            forbidden: (
                403,
                r#"{"message":"not authorized to perform ses:GetAccount canary-key"}"#,
            ),
        },
        Counting {
            kind: "brevo",
            host: "api.brevo.com",
            settings: json!({ "transport": "http" }),
            secrets: &[("api_key", "canary-key")],
            asks: "GET /v3/account ",
            answer: r#"{"plan":[{"credits":250,"creditsType":"sendLimit","type":"free"}]}"#,
            used: None,
            left: Some(250),
            forbidden: (401, r#"{"code":"unauthorized","message":"canary-key"}"#),
        },
        Counting {
            kind: "smtp2go",
            host: "api.smtp2go.com",
            settings: json!({ "transport": "http" }),
            secrets: &[("api_key", "canary-key")],
            asks: "POST /v3/stats/email_cycle ",
            answer: r#"{"data":{"cycle_start":"2026-12-01T00:00:00Z","cycle_end":"2027-01-01T00:00:00Z",
                "cycle_used":15,"cycle_remaining":985,"cycle_max":1000}}"#,
            used: Some(15),
            left: Some(985),
            forbidden: (
                400,
                r#"{"data":{"error":"canary-key","error_code":"E_ApiResponseCodes.ENDPOINT_PERMISSION_DENIED"}}"#,
            ),
        },
        Counting {
            kind: "sendgrid",
            host: "api.sendgrid.com",
            settings: json!({ "transport": "http", "region": "global" }),
            secrets: &[("api_key", "canary-key")],
            asks: "GET /v3/user/credits ",
            answer: r#"{"remain":200,"total":300,"overage":0,"used":100,"last_reset":"2026-12-01",
                "next_reset":"2027-01-01","reset_frequency":"monthly"}"#,
            used: Some(100),
            left: Some(200),
            forbidden: (
                403,
                r#"{"errors":[{"message":"access forbidden canary-key"}]}"#,
            ),
        },
        Counting {
            kind: "mailersend",
            host: "api.mailersend.com",
            settings: json!({ "transport": "http" }),
            secrets: &[("api_token", "canary-key")],
            asks: "GET /v1/api-quota ",
            answer: r#"{"quota":1000,"remaining":999,"reset":"2026-12-27T00:00:00Z"}"#,
            used: None,
            left: Some(999),
            forbidden: (
                403,
                r#"{"message":"This action is unauthorized. canary-key"}"#,
            ),
        },
    ]
}

#[tokio::test]
async fn a_provider_tells_its_count_or_why_not() {
    use mailculvert_app::ports::Unread;

    use crate::testing::{Do, World, ok};

    let slow: u16 = 0;
    for case in counting() {
        let (denied, text) = case.forbidden;
        let answers = [
            (200, case.answer),
            (denied, text),
            (429, "{}"),
            (503, "<html>"),
            (200, "<html>"),
            (200, "[]"),
            (200, "{}"),
            (404, "{}"),
            (slow, ""),
        ];
        for (status, body) in answers {
            let world = World::new(&[(case.host, "8.8.8.8")]);
            let server = world
                .serve("8.8.8.8", move |_| match status {
                    0 => Do::Hang,
                    200 => ok(body),
                    status => super::conformance::answer(status, "", body),
                })
                .await;
            let account = stored(case.kind, case.settings.clone(), case.secrets);
            let registry = registry(
                account,
                world.script.egress(),
                std::slice::from_ref(&world.authority),
            );
            let transport = registry.connect(account_id(), 1).await.unwrap();
            let asking = tokio::spawn(async move { transport.usage().await });
            if status == slow {
                while server.requests().is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                tokio::time::pause();
            }
            let told = asking.await.unwrap();
            let name = format!("{} {status} {body}: {told:?}", case.kind);
            assert!(server.requests()[0].starts_with(case.asks), "{name}");
            assert!(!name.contains("Forbidden(") || !format!("{told:?}").contains("canary-key"));
            if body == case.answer {
                let figures = told.unwrap();
                let told: Vec<_> = figures.iter().map(|f| (f.used, f.left)).collect();
                assert_eq!(told, [(case.used, case.left)], "{name}");
            } else if body == text {
                assert!(matches!(told, Err(Unread::Forbidden(_))), "{name}");
            } else if matches!(status, 0 | 429 | 503) {
                assert!(matches!(told, Err(Unread::Unreachable(_))), "{name}");
            } else {
                assert!(matches!(told, Err(Unread::Unreadable)), "{name}");
            }
            if status == slow {
                tokio::time::resume();
            }
        }
    }
}

/// Also with a refusal, which is when it matters most.
#[tokio::test]
async fn the_headers_of_an_answer_tell_what_is_left() {
    use mailculvert_domain::{
        quota::{Counted, Span},
        time::Timestamp,
    };

    use crate::testing::World;

    const RESET: i64 = 4_102_444_800; // 2100-01-01
    let at = Some(Timestamp::from_micros(RESET * 1_000_000));
    // `None` where the header says how long it takes from now on.
    for (kind, secret, host, headers, until) in [
        (
            "brevo",
            "api_key",
            "api.brevo.com",
            "x-sib-ratelimit-remaining: 7\r\nx-sib-ratelimit-reset: 30\r\n",
            None,
        ),
        (
            "resend",
            "api_key",
            "api.resend.com",
            "ratelimit-remaining: 7\r\nratelimit-reset: 30\r\n",
            None,
        ),
        (
            "sendgrid",
            "api_key",
            "api.sendgrid.com",
            "x-ratelimit-remaining: 7\r\nx-ratelimit-reset: 4102444800\r\n",
            at,
        ),
        (
            "mailersend",
            "api_token",
            "api.mailersend.com",
            "x-ratelimit-remaining: 7\r\nx-ratelimit-reset: 4102444800\r\n",
            at,
        ),
    ] {
        for headers in [
            headers,
            "x-ratelimit-remaining: soon\r\nratelimit-remaining: -1\r\n",
        ] {
            let world = World::new(&[(host, "8.8.8.8")]);
            let server = world.serve("8.8.8.8", move |_| {
                super::conformance::answer(429, headers, "{}")
            });
            server.await;
            let mut settings = json!({ "transport": "http" });
            if kind == "sendgrid" {
                settings["region"] = "global".into();
            }
            let account = stored(kind, settings, &[(secret, "k")]);
            let registry = registry(
                account,
                world.script.egress(),
                std::slice::from_ref(&world.authority),
            );
            let transport = registry.connect(account_id(), 1).await.unwrap();
            let recipients = addresses(&["a@x.test"]);
            let message = Stored::with_files(&[]);
            let mut commit = crate::testing::Commit::new();
            let report = transport
                .send(message.message(&recipients), &mut commit)
                .await;
            if !headers.contains(": 7") {
                assert_eq!(report.figures, [], "{kind}");
                continue;
            }
            let [figure] = report.figures.as_slice() else {
                panic!("{kind}: {:?}", report.figures);
            };
            assert_eq!((figure.counted, figure.left), (Counted::Requests, Some(7)));
            let Span::Between { until: told, .. } = figure.span else {
                panic!("{kind}: {figure:?}");
            };
            assert!(
                told.is_some() && (until.is_none() || told == until),
                "{kind}"
            );
        }
    }
}
