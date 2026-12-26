use std::sync::Mutex;

use mailculvert_domain::{
    id::{ProjectId, RequestId, UserId, WorkspaceId},
    permission::{BuiltinRole, Grant, Principal, Role},
    submission::Environment,
};
use proptest::prelude::*;

use super::*;
use crate::admin::ChangeError;

const NOW: Timestamp = Timestamp::from_micros(1_000);

fn tenant(n: u8) -> TenantScope {
    TenantScope {
        workspace: WorkspaceId::new(NOW, [n; 10]),
        project: ProjectId::new(NOW, [n; 10]),
        environment: Environment::Production,
    }
}

fn id(n: u8) -> SourceId {
    SourceId::new(NOW, [n; 10])
}

fn record(n: u8, enabled: bool) -> SourceRecord {
    SourceRecord {
        id: id(n),
        tenant: tenant(1),
        kind: "rabbitmq".to_owned(),
        name: "orders".to_owned().try_into().unwrap(),
        settings: json!({ "host": "mq.example.com", "queue": format!("q{n}"), "tls": "verify" })
            .as_object()
            .unwrap()
            .clone(),
        secrets_set: vec!["password".to_owned()],
        senders: vec!["@example.com".parse().unwrap()],
        null_sender: false,
        classes: [MessageClass::Transactional].into(),
        max_size: 1024,
        max_recipients: 10,
        concurrency: 4,
        prefetch: 8,
        rate_per_second: None,
        enabled,
        paused: false,
        version: 1,
    }
}

fn set(smtp: bool, rest: bool, sources: Vec<SourceRecord>) -> InputSet {
    InputSet {
        version: 7,
        smtp,
        rest,
        sources,
    }
}

// The rule for the set ------------------------------------------------------------------------

#[test]
fn the_last_input_cannot_go() {
    let only_source = set(false, false, vec![record(1, true), record(2, false)]);
    for (set, order) in [
        (set(true, false, vec![]), SetOrder::Smtp(false)),
        (
            set(false, true, vec![record(1, false)]),
            SetOrder::Rest(false),
        ),
        (only_source.clone(), SetOrder::Enable(id(1), false)),
        (only_source, SetOrder::Remove(id(1))),
    ] {
        assert_eq!(set.apply(vec![order]), Err(SetRefusal::NoInputLeft));
    }
}

#[test]
fn a_change_is_judged_by_its_result() {
    let before = set(true, false, vec![record(1, false)]);
    let swapped = before.apply(vec![SetOrder::Smtp(false), SetOrder::Enable(id(1), true)]);
    let swapped = swapped.unwrap();
    assert!(!swapped.smtp && swapped.sources[0].enabled);
    assert_eq!(swapped.version, 8);
    // One bad order refuses the good ones with it.
    let orders = vec![SetOrder::Rest(true), SetOrder::Enable(id(9), true)];
    assert_eq!(before.apply(orders), Err(SetRefusal::UnknownSource(id(9))));
}

#[test]
fn a_paused_source_is_still_an_input() {
    let before = set(false, false, vec![record(1, true)]);
    let paused = before.apply(vec![SetOrder::Pause(id(1), true)]).unwrap();
    assert!(paused.sources[0].paused && paused.sources[0].enabled);
    assert_eq!(paused.sources[0].version, 1);
}

#[test]
fn a_source_stays_in_its_project_and_alone_at_its_place() {
    let before = set(true, true, vec![record(1, true)]);
    let moved = SourceRecord {
        tenant: tenant(2),
        ..record(1, true)
    };
    let refused = before.apply(vec![SetOrder::Put(Box::new(moved))]);
    assert_eq!(refused, Err(SetRefusal::OtherTenant(id(1))));

    let mut twin = record(2, false);
    twin.settings = before.sources[0].settings.clone();
    // The same place, although one spells out the default port.
    twin.settings.insert("port".to_owned(), json!(5671));
    let refused = before.apply(vec![SetOrder::Put(Box::new(twin.clone()))]);
    assert_eq!(refused, Err(SetRefusal::SamePlace(vec![id(1), id(2)])));
    // Another workspace learns nothing of it and cannot be kept out.
    twin.tenant = tenant(2);
    assert_ne!(twin.tenant.workspace, before.sources[0].tenant.workspace);
    let both = before.apply(vec![SetOrder::Put(Box::new(twin))]);
    assert_eq!(both.unwrap().sources.len(), 2);

    let edited = before.apply(vec![SetOrder::Put(Box::new(record(1, true)))]);
    assert_eq!(edited.unwrap().sources[0].version, 2);
}

#[test]
fn a_workspace_has_a_limited_number_of_sources() {
    let put = |n, tenant_number| {
        let tenant = tenant(tenant_number);
        SetOrder::Put(Box::new(SourceRecord {
            tenant,
            ..record(n, true)
        }))
    };
    let full = set(true, true, (1..=50).map(|n| record(n, true)).collect());
    let refused = full.apply(vec![put(51, 1), put(52, 1)]);
    assert_eq!(refused, Err(SetRefusal::TooMany(vec![id(51), id(52)])));
    assert!(full.apply(vec![put(51, 2)]).is_ok(), "another workspace");
    assert!(full.apply(vec![put(50, 1)]).is_ok(), "an edit");
    let swapped = full.apply(vec![put(51, 1), SetOrder::Remove(id(1))]);
    assert!(swapped.is_ok(), "only the result counts");
}

fn order() -> impl Strategy<Value = SetOrder> {
    let source = 1..5_u8;
    prop_oneof![
        any::<bool>().prop_map(SetOrder::Smtp),
        any::<bool>().prop_map(SetOrder::Rest),
        (source.clone(), any::<bool>()).prop_map(|(n, on)| SetOrder::Put(Box::new(record(n, on)))),
        (source.clone(), any::<bool>()).prop_map(|(n, on)| SetOrder::Enable(id(n), on)),
        (source.clone(), any::<bool>()).prop_map(|(n, on)| SetOrder::Pause(id(n), on)),
        source.prop_map(|n| SetOrder::Remove(id(n))),
    ]
}

proptest! {
    #[test]
    fn no_change_ever_leaves_the_gateway_without_an_input(
        changes in prop::collection::vec(prop::collection::vec(order(), 0..4), 0..20),
    ) {
        let mut current = set(true, false, vec![]);
        for orders in changes {
            if let Ok(next) = current.apply(orders) {
                prop_assert!(next.has_enabled());
                prop_assert_eq!(next.version, current.version + 1);
                current = next;
            }
        }
    }
}

// Forms ---------------------------------------------------------------------------------------

#[test]
fn every_form_is_consistent() {
    for (index, form) in SOURCES.iter().enumerate() {
        assert!(SOURCES[..index].iter().all(|other| other.kind != form.kind));
        for (index, field) in form.fields.iter().enumerate() {
            let before = &form.fields[..index];
            assert!(before.iter().all(|other| other.name != field.name));
            assert!(
                !(field.required && field.default.is_some()),
                "{}",
                field.name
            );
            if let Some(default) = field.default {
                let number = default.parse::<u64>().map(Value::from);
                let value = match field.kind {
                    SourceFieldKind::Port | SourceFieldKind::Seconds { .. } => number.unwrap(),
                    _ => Value::from(default),
                };
                assert!(field.accepts(&value), "{}.{}", form.kind, field.name);
            }
        }
        for name in form.place.iter().chain(form.distinct) {
            assert!(form.fields.iter().any(|field| field.name == *name));
        }
    }
}

#[test]
fn a_sql_name_cannot_carry_sql() {
    for good in ["outbox", "_a1", "Mail_Outbox", "public.outbox"] {
        assert!(is_table_name(good), "{good}");
    }
    let long = "a".repeat(64);
    for bad in [
        "",
        "1a",
        "a b",
        "a;b",
        "a\"b",
        "a`b",
        "a'b",
        "a-b",
        "a.b.c",
        ".a",
        "a.",
        "a\0",
        "tabl\u{e9}",
        &long,
    ] {
        assert!(!is_table_name(bad), "{bad}");
    }
    assert!(!is_column_name("a.b"));
}

// Use cases -----------------------------------------------------------------------------------

struct Memory {
    set: Mutex<InputSet>,
    saved: Mutex<Vec<(InputSetChange, Vec<AuditEntry>)>>,
}

impl SourceStore for Memory {
    fn inputs(&self) -> Reading<'_, InputSet> {
        Box::pin(async { Ok(self.set.lock().unwrap().clone()) })
    }

    fn save_inputs(&self, change: InputSetChange, audit: Vec<AuditEntry>) -> Changing<'_, ()> {
        Box::pin(async move {
            let mut set = self.set.lock().unwrap();
            if set.version != change.replaces {
                return Err(ChangeError::Stale);
            }
            *set = change.set.clone();
            self.saved.lock().unwrap().push((change, audit));
            Ok(())
        })
    }

    fn source_secrets(&self, id: SourceId, _: i64) -> Reading<'_, Option<StoredSecrets>> {
        let saved = self.saved.lock().unwrap();
        let mut all = saved.iter().rev().flat_map(|(change, _)| &change.secrets);
        let own = all.find(|(source, _)| *source == id).map(|(_, own)| {
            let own = own.iter();
            own.map(|(name, secret)| ((*name).to_owned(), Secret::new(secret.expose().clone())))
                .collect()
        });
        Box::pin(async { Ok(Some(own.unwrap_or_default())) })
    }
}

impl SourceKinds for Memory {
    fn test(&self, _: StoredSource) -> BoxFuture<'_, Result<Vec<TestStep>, DomainError>> {
        Box::pin(async { Err(ErrorCode::ValidationFailed.into()) })
    }

    fn health(&self) -> Vec<SourceHealth> {
        Vec::new()
    }

    fn refresh(&self) {}
}

impl QuarantineStore for Memory {
    fn quarantined<'a>(
        &'a self,
        _: &'a [Scope],
        _: Option<SourceId>,
        _: Option<EventId>,
        _: u32,
    ) -> Reading<'a, Vec<QuarantinedMessage>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

struct Zeros;

impl Entropy for Zeros {
    fn fill(&self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}

fn world(set: InputSet) -> (Arc<Memory>, Sources) {
    let memory = Arc::new(Memory {
        set: Mutex::new(set),
        saved: Mutex::default(),
    });
    let sources = Sources::new(
        memory.clone(),
        memory.clone(),
        memory.clone(),
        Arc::new(Zeros),
    );
    (memory, sources)
}

fn caller(role: BuiltinRole, scope: Scope) -> Caller {
    let principal = Principal::User(UserId::new(NOW, [1; 10]));
    let grant = Grant::new(principal, Role::Builtin(role), scope, None).unwrap();
    let request = RequestId::new(NOW, [1; 10]);
    Caller::new(
        principal,
        [grant].into(),
        request,
        [127, 0, 0, 1].into(),
        NOW,
    )
}

fn workspace_admin() -> Caller {
    let workspace = tenant(1).workspace;
    caller(BuiltinRole::Admin, Scope::Workspace { workspace })
}

fn draft() -> SourceDraft {
    SourceDraft {
        kind: "rabbitmq".to_owned(),
        name: "orders".to_owned(),
        settings:
            json!({ "host": "mq.example.com", "tls": "verify", "username": "u", "queue": "mail" })
                .as_object()
                .unwrap()
                .clone(),
        secrets: vec![(
            "password".to_owned(),
            Some(Secret::new("canary-secret".to_owned())),
        )],
        senders: vec!["@example.com".to_owned()],
        null_sender: false,
        classes: [MessageClass::Transactional].into(),
        max_size: 1024,
        max_recipients: 10,
        concurrency: 4,
        prefetch: 8,
        rate_per_second: Some(5),
        allow_internal_destination: false,
    }
}

fn paths(refusal: Refusal) -> Vec<String> {
    match refusal {
        Refusal::Invalid(errors) => errors.into_iter().map(|error| error.path).collect(),
        other => panic!("{other:?}"),
    }
}

fn create(n: u8, tenant: TenantScope, draft: SourceDraft) -> InputChange {
    InputChange::Create {
        id: id(n),
        tenant,
        enabled: true,
        draft,
    }
}

#[tokio::test]
async fn a_new_source_can_replace_the_last_input_in_one_change() {
    let (memory, sources) = world(set(true, false, vec![]));
    let admin = caller(BuiltinRole::SuperAdmin, Scope::Instance);
    let changes = vec![create(1, tenant(1), draft()), InputChange::Smtp(false)];
    let after = sources.change(&admin, 7, changes).await.unwrap();
    assert!(!after.smtp && after.sources[0].enabled);
    let saved = memory.saved.lock().unwrap();
    let (change, audit) = &saved[0];
    let actions: Vec<_> = audit.iter().map(|entry| entry.action).collect();
    assert_eq!(actions, ["source.create", "input.smtp"]);
    assert_eq!(change.secrets[0].1[0].1.expose(), "canary-secret");
    assert!(!format!("{change:?} {audit:?}").contains("canary"));
}

#[tokio::test]
async fn refusing_to_remove_the_last_input_changes_nothing() {
    let before = set(false, false, vec![record(1, true)]);
    let (memory, sources) = world(before.clone());
    let admin = workspace_admin();
    for change in [
        InputChange::Remove(id(1)),
        InputChange::Enable(id(1), false),
    ] {
        let refused = sources.change(&admin, 7, vec![change]).await;
        assert_eq!(refused, Err(Refusal::LastInput));
    }
    assert_eq!(*memory.set.lock().unwrap(), before);
    assert!(memory.saved.lock().unwrap().is_empty());
}

#[tokio::test]
async fn only_what_the_caller_may_manage_can_be_seen_or_changed() {
    let mut foreign = record(2, true);
    foreign.tenant = tenant(2);
    let (_, sources) = world(set(true, true, vec![record(1, true), foreign]));
    let admin = workspace_admin();
    let seen = sources.inputs(&admin).await.unwrap();
    assert_eq!(seen.sources.len(), 1);
    for change in [
        InputChange::Remove(id(2)),
        InputChange::Pause(id(2), true),
        create(3, tenant(2), draft()),
    ] {
        let refused = sources.change(&admin, 7, vec![change]).await.unwrap_err();
        assert_eq!(refused, ErrorCode::NotFound.into());
    }
    let refused = sources.change(&admin, 7, vec![InputChange::Smtp(false)]);
    assert_eq!(
        refused.await.unwrap_err(),
        ErrorCode::PermissionDenied.into()
    );
    let viewer = caller(BuiltinRole::Viewer, Scope::Instance);
    let seen = sources.inputs(&viewer).await.unwrap();
    assert_eq!(seen.sources.len(), 2);
    let refused = sources.change(&viewer, 7, vec![InputChange::Pause(id(1), true)]);
    assert_eq!(
        refused.await.unwrap_err(),
        ErrorCode::PermissionDenied.into()
    );
    let stale = sources.change(&admin, 6, vec![]).await.unwrap_err();
    assert_eq!(stale, Refusal::Stale);
}

#[tokio::test]
async fn validation_names_the_field_and_never_its_value() {
    let (_, sources) = world(set(true, true, vec![]));
    let admin = workspace_admin();
    let mut bad = draft();
    bad.name = String::new();
    bad.senders = vec!["canary".to_owned()];
    bad.prefetch = 1;
    bad.settings.insert("port".to_owned(), json!("canary"));
    bad.settings
        .insert("dead_letter_queue".to_owned(), json!("MAIL"));
    bad.settings.insert("canary".to_owned(), json!(1));
    bad.secrets = vec![("canary".to_owned(), Some(Secret::new("x".to_owned())))];
    let refused = sources.change(&admin, 7, vec![create(1, tenant(1), bad)]);
    let refused = refused.await.unwrap_err();
    assert!(!format!("{refused:?}").contains("canary"));
    let expected = [
        "name",
        "senders[0]",
        "prefetch",
        "settings.port",
        "settings.dead_letter_queue",
        "settings",
        "secrets",
        "secrets.password",
    ];
    let expected = expected.map(|path| format!("changes[0].source.{path}"));
    assert_eq!(paths(refused), expected);
}

#[tokio::test]
async fn one_answer_names_the_problems_of_all_changes() {
    let (memory, sources) = world(set(true, true, vec![record(1, true)]));
    let admin = workspace_admin();
    let mut nameless = draft();
    nameless.name = String::new();
    let mut without_classes = draft();
    without_classes.classes.clear();
    let changes = vec![
        create(2, tenant(1), nameless),
        InputChange::Pause(id(1), true),
        create(3, tenant(1), without_classes),
    ];
    let refused = sources.change(&admin, 7, changes).await.unwrap_err();
    assert_eq!(
        paths(refused),
        ["changes[0].source.name", "changes[2].source.classes"]
    );

    let twins = vec![
        create(2, tenant(1), draft()),
        InputChange::Pause(id(1), true),
        create(3, tenant(1), draft()),
    ];
    let refused = sources.change(&admin, 7, twins).await.unwrap_err();
    assert_eq!(
        paths(refused),
        ["changes[0].source.settings", "changes[2].source.settings"]
    );
    assert!(memory.saved.lock().unwrap().is_empty());
}

#[tokio::test]
async fn less_protection_needs_an_instance_administrator() {
    let (_, sources) = world(set(true, true, vec![]));
    let admin = workspace_admin();
    let mut plain = draft();
    plain.settings.insert("tls".to_owned(), json!("none"));
    let file = SourceDraft {
        kind: "sqlite_outbox".to_owned(),
        settings: json!({ "file": "shop.db", "table": "outbox" })
            .as_object()
            .unwrap()
            .clone(),
        secrets: vec![],
        ..draft()
    };
    for draft in [plain, file] {
        let refused = sources.change(&admin, 7, vec![create(1, tenant(1), draft)]);
        let path = format!("changes[0].source.{ALLOW_INTERNAL}");
        assert_eq!(paths(refused.await.unwrap_err()), [path]);
    }
    let mut internal = draft();
    internal.allow_internal_destination = true;
    let refused = sources.change(&admin, 7, vec![create(1, tenant(1), internal)]);
    assert_eq!(
        refused.await.unwrap_err(),
        ErrorCode::PermissionDenied.into()
    );
}

#[tokio::test]
async fn a_stored_password_never_follows_a_source_to_another_server() {
    let (memory, sources) = world(set(true, true, vec![]));
    let admin = workspace_admin();
    let created = sources.change(&admin, 7, vec![create(1, tenant(1), draft())]);
    created.await.unwrap();
    let edit = |change: fn(&mut SourceDraft)| {
        let mut draft = draft();
        draft.secrets.clear();
        change(&mut draft);
        vec![InputChange::Edit { id: id(1), draft }]
    };
    let kept = sources.change(&admin, 8, edit(|draft| draft.concurrency = 2));
    assert_eq!(kept.await.unwrap().sources[0].secrets_set, ["password"]);
    assert!(memory.saved.lock().unwrap()[1].0.secrets.is_empty());
    let moved = edit(|draft| {
        draft
            .settings
            .insert("host".to_owned(), json!("evil.example"));
    });
    let refused = sources.change(&admin, 9, moved).await.unwrap_err();
    assert_eq!(paths(refused), ["changes[0].source.secrets.password"]);
}

#[tokio::test]
async fn a_stored_secret_goes_only_when_told_to() {
    let (memory, sources) = world(set(true, true, vec![]));
    let admin = workspace_admin();
    let webhook = |tolerance: u32, secrets: &[(&str, Option<&str>)]| {
        let secrets = secrets.iter();
        SourceDraft {
            kind: "webhook".to_owned(),
            settings: json!({ "tolerance_seconds": tolerance })
                .as_object()
                .unwrap()
                .clone(),
            secrets: secrets
                .map(|(name, value)| ((*name).to_owned(), value.map(|v| Secret::new(v.to_owned()))))
                .collect(),
            ..draft()
        }
    };
    let edit = |draft| vec![InputChange::Edit { id: id(1), draft }];
    let stored = || {
        let saved = memory.saved.lock().unwrap();
        let (change, _) = saved.last().unwrap();
        let (_, secrets) = change.secrets.last().unwrap();
        let mut all: Vec<_> = secrets
            .iter()
            .map(|(n, s)| (*n, s.expose().clone()))
            .collect();
        all.sort();
        all
    };
    let both = webhook(
        300,
        &[("secret", Some("one")), ("previous_secret", Some("old"))],
    );
    let created = sources.change(&admin, 7, vec![create(1, tenant(1), both)]);
    created.await.unwrap();

    // Other settings: each stored one is asked about, also the optional one.
    let refused = sources.change(&admin, 8, edit(webhook(60, &[("secret", Some("two"))])));
    let Refusal::Invalid(errors) = refused.await.unwrap_err() else {
        panic!("not a problem with a field");
    };
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].path, "changes[0].source.secrets.previous_secret");
    assert_eq!(errors[0].code, "secret_required");

    // The same settings: what is not named stays.
    let one = sources.change(&admin, 8, edit(webhook(300, &[("secret", Some("two"))])));
    let mut names = one.await.unwrap().sources[0].secrets_set.clone();
    names.sort();
    assert_eq!(names, ["previous_secret", "secret"]);
    let expected = [
        ("previous_secret", "old".to_owned()),
        ("secret", "two".to_owned()),
    ];
    assert_eq!(stored(), expected);

    let removed = sources.change(&admin, 9, edit(webhook(300, &[("previous_secret", None)])));
    assert_eq!(removed.await.unwrap().sources[0].secrets_set, ["secret"]);
    assert_eq!(stored(), [("secret", "two".to_owned())]);
    // One that is needed cannot go.
    let refused = sources.change(&admin, 10, edit(webhook(300, &[("secret", None)])));
    assert_eq!(
        paths(refused.await.unwrap_err()),
        ["changes[0].source.secrets.secret"]
    );
}
