use mailculvert_app::{
    admin::{ALLOW_INTERNAL, FieldKind, PROVIDERS, ProviderManifest},
    ports::{CommitPoint, LeaseError, TestStatus, TestStep, TransportKind},
};
use mailculvert_domain::state::RecipientOutcome;
use serde_json::json;

use super::{
    conformance::{account_id, registry, stored},
    *,
};
use crate::testing::{Script, Stored, addresses};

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
