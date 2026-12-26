//! The use cases, with callers that signed in.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

#[path = "../../mailculvert-app/tests/memory/mod.rs"]
mod memory;

use std::sync::{Arc, Mutex};

use mailculvert_alerts::*;
use mailculvert_app::{
    identity::{Actor, Caller, Identity, Refusal, Visit},
    operate::Reason,
    ports::BoxFuture,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{AccountId, AlertChannelId, AlertRuleId, RequestId, UserId},
    permission::{BuiltinRole, Principal, Scope},
    state::{AccountHealth, BreakerState},
    submission::TenantScope,
};
use mailculvert_providers::egress::Egress;
use mailculvert_testkit::{SeededEntropy, TestClock, fixture};
use memory::{MemoryAdmin, PlainPasswords, keyring};
use serde_json::{Value, json};

const CANARY: &str = "canary7f3a";

#[derive(Default)]
struct Gateway(Mutex<Vec<String>>);

impl GatewayMail for Gateway {
    fn submit<'a>(&'a self, message: GatewayMessage<'a>) -> BoxFuture<'a, Result<(), DomainError>> {
        let to = message.to.as_str().to_owned();
        self.0.lock().unwrap().push(to);
        Box::pin(async { Ok(()) })
    }
}

struct World {
    alerts: Alerts,
    store: Arc<MemoryAlertStore>,
    gateway: Arc<Gateway>,
    admin: Caller,
    tenant_admin: Caller,
    operator: Caller,
    viewer: Caller,
    stranger: Caller,
}

fn user(n: u8) -> UserId {
    UserId::new(fixture::START, [n; 10])
}

fn of_workspace(tenant: TenantScope) -> Scope {
    Scope::Workspace {
        workspace: tenant.workspace,
    }
}

fn of_project(tenant: TenantScope) -> Scope {
    Scope::Project {
        workspace: tenant.workspace,
        project: tenant.project,
    }
}

async fn world() -> World {
    let clock = Arc::new(TestClock::new(fixture::START));
    let entropy = Arc::new(SeededEntropy::new(1));
    let users = MemoryAdmin::default();
    let one = fixture::tenant(1);
    let roles = [
        (BuiltinRole::SuperAdmin, Scope::Instance),
        (BuiltinRole::Admin, of_workspace(one)),
        (BuiltinRole::Operator, of_project(one)),
        (BuiltinRole::Viewer, of_project(one)),
        (BuiltinRole::Admin, of_workspace(fixture::tenant(2))),
    ];
    for ((role, scope), n) in roles.into_iter().zip(1..) {
        users.add_user(
            user(n),
            &format!("u{n}@example.com"),
            "x",
            role,
            scope,
            None,
        );
    }
    let identity = Identity::new(
        Arc::new(users),
        keyring(),
        Arc::new(PlainPasswords::default()),
        clock.clone(),
        entropy.clone(),
    );
    let visit = Visit {
        request: RequestId::new(fixture::START, [1; 10]),
        source: [127, 0, 0, 1].into(),
        user_agent: String::new(),
    };
    let mut callers = Vec::new();
    for n in 1..=5 {
        let email = format!("u{n}@example.com");
        let password = Secret::new("x".to_owned());
        let signed_in = identity.sign_in(&email, password, None, &visit).await;
        callers.push(signed_in.unwrap().session.caller);
    }
    let mut callers = callers.into_iter();
    let mut next = || callers.next().unwrap();
    let store = Arc::new(MemoryAlertStore::default());
    let gateway = Arc::new(Gateway::default());
    let egress = Egress::from_system().unwrap();
    let hello = "gateway.example.com".parse().unwrap();
    let outbound = Outbound::new(egress, hello, gateway.clone()).unwrap();
    World {
        alerts: Alerts::new(store.clone(), outbound, clock, entropy),
        store,
        gateway,
        admin: next(),
        tenant_admin: next(),
        operator: next(),
        viewer: next(),
        stranger: next(),
    }
}

fn channel(n: u8) -> AlertChannelId {
    AlertChannelId::new(fixture::START, [n; 10])
}

fn rule(n: u8, scope: Scope, condition: Condition, notify: Vec<Target>) -> Rule {
    Rule {
        id: AlertRuleId::new(fixture::START, [n; 10]),
        scope,
        name: format!("rule {n}").try_into().unwrap(),
        enabled: true,
        severity: Severity::Critical,
        condition,
        hold_seconds: 0,
        clear_seconds: 0,
        notify,
        escalate_after_seconds: None,
        escalate_to: Vec::new(),
        remind_every_seconds: None,
    }
}

fn put_rule(rule: Rule) -> AlertChange {
    AlertChange::PutRule(Box::new(rule))
}

fn put(
    n: u8,
    scope: Scope,
    kind: ChannelKind,
    settings: Value,
    secrets: &[(&str, &str)],
) -> AlertChange {
    let secrets = secrets.iter();
    let secrets = secrets.map(|(n, v)| ((*n).to_owned(), Some(Secret::new((*v).to_owned()))));
    AlertChange::PutChannel {
        id: channel(n),
        scope,
        draft: ChannelDraft {
            kind,
            name: format!("channel {n}"),
            settings: serde_json::from_value(settings).unwrap(),
            secrets: secrets.collect(),
            allow_internal_destination: false,
        },
    }
}

fn put_gateway(n: u8, scope: Scope, tenant: TenantScope) -> AlertChange {
    let settings = json!({
        "workspace_id": tenant.workspace, "project_id": tenant.project,
        "environment": "production", "from": "alerts@example.com",
    });
    put(n, scope, ChannelKind::Gateway, settings, &[])
}

fn smtp(host: &str) -> Value {
    json!({
        "host": host, "port": 465, "tls": "implicit", "username": "alerts",
        "from": "alerts@example.org",
    })
}

fn contact(n: u8) -> Target {
    Target::Contact {
        channel: channel(n),
        address: "ops@example.net".parse().unwrap(),
    }
}

/// The code of the first field that was refused.
fn code(result: Result<Overview, Refusal>) -> &'static str {
    match result.unwrap_err() {
        Refusal::Invalid(errors) => errors[0].code,
        Refusal::Error(error) => error.code().as_str(),
        Refusal::Stale => "stale",
        Refusal::ChannelInUse(_) => "channel_in_use",
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_delivery_rule_needs_more_than_the_gateway() {
    let world = world().await;
    let all = Scope::Instance;
    let tenant = fixture::tenant(1);
    let route = |notify| put_rule(rule(1, all, Condition::NoEligibleRoute, notify));
    let only = vec![put_gateway(1, all, tenant), route(vec![contact(1)])];
    let refused = world.alerts.change(&world.admin, 0, only).await;
    assert_eq!(code(refused), "only_through_gateway");
    // With the dashboard as well it is possible, and flagged.
    let both = vec![
        put_gateway(1, all, tenant),
        route(vec![Target::InApp, contact(1)]),
    ];
    let saved = world.alerts.change(&world.admin, 0, both).await.unwrap();
    let id = AlertRuleId::new(fixture::START, [1; 10]);
    let flagged = Concern::OnlyThroughGateway {
        rule: id,
        in_app: true,
    };
    assert_eq!(saved.concerns, [flagged]);
    // A connector has nothing to do with delivery.
    let trouble = Condition::ConnectorTrouble { lag: 1 };
    let other = put_rule(rule(2, all, trouble, vec![contact(1)]));
    let saved = world
        .alerts
        .change(&world.admin, 1, vec![other])
        .await
        .unwrap();
    assert_eq!(saved.concerns.len(), 1);
    // An independent server ends the concern, and cannot be taken away again.
    let password = [("password", CANARY)];
    let independent = vec![
        put(
            2,
            all,
            ChannelKind::Smtp,
            smtp("mail.example.org"),
            &password,
        ),
        route(vec![contact(1), contact(2)]),
    ];
    let saved = world
        .alerts
        .change(&world.admin, 2, independent)
        .await
        .unwrap();
    assert!(saved.concerns.is_empty());
    let remove = vec![AlertChange::RemoveChannel(channel(2))];
    let refused = world.alerts.change(&world.admin, 3, remove).await;
    let users = rule(1, all, Condition::NoEligibleRoute, vec![]).name;
    let users = vec![users.as_str().to_owned()];
    assert_eq!(refused.unwrap_err(), Refusal::ChannelInUse(users));
    let remove = vec![
        AlertChange::RemoveChannel(channel(2)),
        route(vec![contact(1)]),
    ];
    let refused = world.alerts.change(&world.admin, 3, remove).await;
    assert_eq!(code(refused), "only_through_gateway");
}

#[tokio::test]
async fn an_independent_server_is_not_one_that_sends_the_mail() {
    let world = world().await;
    let server = |host: &str| SendingServer {
        host: host.to_owned(),
        username: Some("alerts".to_owned()),
    };
    world
        .store
        .set_sending_servers(vec![server("MAIL.example.org.")]);
    let password = [("password", CANARY)];
    for host in ["mail.example.org", "gateway.example.com"] {
        let change = put(1, Scope::Instance, ChannelKind::Smtp, smtp(host), &password);
        let refused = world.alerts.change(&world.admin, 0, vec![change]).await;
        assert_eq!(code(refused), "shares_delivery");
    }
    let change = put(
        1,
        Scope::Instance,
        ChannelKind::Smtp,
        smtp("other.example.org"),
        &password,
    );
    world
        .alerts
        .change(&world.admin, 0, vec![change])
        .await
        .unwrap();
    // An account that comes later is flagged, and blocks nothing else.
    world
        .store
        .set_sending_servers(vec![server("other.example.org")]);
    let overview = world.alerts.overview(&world.admin).await.unwrap();
    assert_eq!(
        overview.concerns,
        [Concern::SharesDelivery {
            channel: channel(1)
        }]
    );
    world
        .alerts
        .change(&world.admin, 1, Vec::new())
        .await
        .unwrap();
}

#[tokio::test]
async fn secrets_stay_where_they_were_entered() {
    let world = world().await;
    let put = |host: &str, secrets: &[(&str, &str)]| {
        vec![put(
            1,
            Scope::Instance,
            ChannelKind::Smtp,
            smtp(host),
            secrets,
        )]
    };
    let password = [("password", CANARY)];
    let saved = world
        .alerts
        .change(&world.admin, 0, put("a.example.org", &password))
        .await;
    assert_eq!(
        saved.unwrap().configuration.channels[0].secrets_set,
        ["password"]
    );
    world
        .alerts
        .change(&world.admin, 1, put("a.example.org", &[]))
        .await
        .unwrap();
    let secrets = world.store.channel_secrets(2).await.unwrap().unwrap();
    assert_eq!(secrets[0].1[0].1.expose(), CANARY);
    let moved = world
        .alerts
        .change(&world.admin, 2, put("evil.example.org", &[]))
        .await;
    assert_eq!(code(moved), "secret_required");
    let stale = world.alerts.change(&world.admin, 1, Vec::new()).await;
    assert_eq!(code(stale), "stale");
    let audit = format!("{:?}", world.store.audit());
    let overview = format!("{:?}", world.alerts.overview(&world.admin).await);
    assert!(!audit.contains(CANARY) && !overview.contains(CANARY));
    assert!(!audit.contains("example.org"));
    assert_eq!(world.store.audit().len(), 2);
}

#[tokio::test]
async fn a_stored_secret_goes_only_when_told_to() {
    let world = world().await;
    // The password of a mail server is optional, but it belongs together with the user name.
    let open = json!({ "host": "a.example.org", "port": 465, "tls": "implicit", "from": "alerts@example.org" });
    let change = |settings: Value, removes: bool| {
        let mut change = put(1, Scope::Instance, ChannelKind::Smtp, settings, &[]);
        if let AlertChange::PutChannel { draft, .. } = &mut change
            && removes
        {
            draft.secrets = vec![("password".to_owned(), None)];
        }
        vec![change]
    };
    let password = [("password", CANARY)];
    let first = put(
        1,
        Scope::Instance,
        ChannelKind::Smtp,
        smtp("a.example.org"),
        &password,
    );
    let saved = world.alerts.change(&world.admin, 0, vec![first]).await;
    saved.unwrap();
    let forgotten = world
        .alerts
        .change(&world.admin, 1, change(open.clone(), false));
    let Refusal::Invalid(errors) = forgotten.await.unwrap_err() else {
        panic!("not a problem with a field");
    };
    assert_eq!(
        (errors[0].path.as_str(), errors[0].code),
        ("changes[0].secrets.password", "secret_required")
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    let removed = world
        .alerts
        .change(&world.admin, 1, change(open, true))
        .await;
    assert!(
        removed.unwrap().configuration.channels[0]
            .secrets_set
            .is_empty()
    );
    let secrets = world.store.channel_secrets(2).await.unwrap().unwrap();
    assert!(secrets.iter().all(|(_, secrets)| secrets.is_empty()));
}

#[tokio::test]
async fn a_tenant_manages_only_its_own_alerts() {
    let world = world().await;
    let (one, two) = (fixture::tenant(1), fixture::tenant(2));
    let own = of_workspace(one);
    let caller = &world.tenant_admin;
    let refused = |changes| world.alerts.change(caller, 0, changes);
    let in_app = || vec![Target::InApp];
    let unhealthy = Condition::AccountUnhealthy;
    let foreign = put_rule(rule(1, of_workspace(two), unhealthy, in_app()));
    assert_eq!(code(refused(vec![foreign]).await), "not_found");
    let everywhere = put_rule(rule(1, Scope::Instance, unhealthy, in_app()));
    assert_eq!(code(refused(vec![everywhere]).await), "permission_denied");
    let elsewhere = put_gateway(1, own, two);
    assert_eq!(code(refused(vec![elsewhere]).await), "invalid");
    // Taking over a rule of the instance by its ID.
    let mut taken = rule(1, own, unhealthy, in_app());
    taken.id = default_rules()[0].id;
    assert_eq!(
        code(refused(vec![put_rule(taken)]).await),
        "permission_denied"
    );

    let shared = vec![put_gateway(1, Scope::Instance, one)];
    world.alerts.change(&world.admin, 0, shared).await.unwrap();
    let trouble = Condition::ConnectorTrouble { lag: 1 };
    let uses_it = put_rule(rule(1, own, trouble, vec![contact(1)]));
    let result = world.alerts.change(caller, 1, vec![uses_it]).await;
    assert_eq!(code(result), "wrong_target");
    let mine = vec![
        put_gateway(2, own, one),
        put_rule(rule(1, own, trouble, vec![contact(2)])),
    ];
    let saved = world.alerts.change(caller, 1, mine).await.unwrap();
    assert_eq!(
        (
            saved.configuration.rules.len(),
            saved.configuration.channels.len()
        ),
        (1, 1)
    );
    assert!(world.alerts.overview(&world.viewer).await.is_err());
    let foreign = world
        .alerts
        .overview(&world.stranger)
        .await
        .unwrap()
        .configuration;
    assert!(foreign.rules.is_empty() && foreign.channels.is_empty());
}

#[tokio::test]
async fn rules_that_make_no_sense_are_refused() {
    let world = world().await;
    let good = || {
        rule(
            1,
            Scope::Instance,
            Condition::NoEligibleRoute,
            vec![Target::InApp],
        )
    };
    let zero = Condition::QueueDepth { messages: 0 };
    for bad in [
        Rule {
            condition: zero,
            ..good()
        },
        Rule {
            notify: Vec::new(),
            ..good()
        },
        Rule {
            escalate_after_seconds: Some(600),
            ..good()
        },
        Rule {
            escalate_to: vec![Target::InApp],
            ..good()
        },
        Rule {
            remind_every_seconds: Some(1),
            ..good()
        },
        Rule {
            hold_seconds: u32::MAX,
            ..good()
        },
    ] {
        let result = world
            .alerts
            .change(&world.admin, 0, vec![put_rule(bad)])
            .await;
        assert_eq!(code(result), "invalid");
    }
    let missing = Rule {
        notify: vec![contact(9)],
        ..good()
    };
    let result = world
        .alerts
        .change(&world.admin, 0, vec![put_rule(missing)])
        .await;
    assert_eq!(code(result), "wrong_target");
}

fn facts(scope: Scope, shared_with: Vec<mailculvert_domain::id::WorkspaceId>) -> Snapshot {
    Snapshot {
        storage_available: true,
        accounts: Some(vec![AccountFact {
            about: About {
                subject: Subject::Account(AccountId::new(fixture::START, [1; 10])),
                scope,
                shared_with,
                name: "vendor".to_owned(),
            },
            health: AccountHealth::Unhealthy,
            breaker: BreakerState::Open,
        }]),
        ..Snapshot::default()
    }
}

#[tokio::test]
async fn an_operator_acknowledges_and_closes() {
    let world = world().await;
    let scope = of_project(fixture::tenant(1));
    let watched = rule(
        1,
        Scope::Instance,
        Condition::AccountUnhealthy,
        vec![Target::InApp],
    );
    let mut changes: Vec<_> = default_rules()
        .into_iter()
        .map(|r| AlertChange::RemoveRule(r.id))
        .collect();
    changes.push(put_rule(watched));
    world.alerts.change(&world.admin, 0, changes).await.unwrap();
    world.alerts.evaluate(&facts(scope, Vec::new())).await;
    let list = |caller| {
        world
            .alerts
            .incidents(caller, IncidentFilter::default(), None, 50)
    };
    let incident = list(&world.viewer).await.unwrap().remove(0);
    assert_eq!(
        (&*incident.name, incident.state),
        ("vendor", IncidentState::Open)
    );
    // Nobody from elsewhere sees it, in any way.
    let stranger = &world.stranger;
    assert!(list(stranger).await.unwrap().is_empty());
    assert!(
        world
            .alerts
            .in_app(stranger, None, 50)
            .await
            .unwrap()
            .is_empty()
    );
    let not_found = Refusal::from(ErrorCode::NotFound);
    let refused = world
        .alerts
        .incident(stranger, incident.id)
        .await
        .unwrap_err();
    assert_eq!(refused, not_found);
    let refused = world.alerts.acknowledge(stranger, incident.id, None).await;
    assert_eq!(refused, Err(not_found));

    let denied = world
        .alerts
        .acknowledge(&world.viewer, incident.id, None)
        .await;
    assert_eq!(denied, Err(ErrorCode::PermissionDenied.into()));
    let note = Some(Reason::parse("calling the vendor").unwrap());
    world
        .alerts
        .acknowledge(&world.operator, incident.id, note)
        .await
        .unwrap();
    let again = world
        .alerts
        .acknowledge(&world.operator, incident.id, None)
        .await;
    assert_eq!(again, Err(ErrorCode::Conflict.into()));
    world
        .alerts
        .close(&world.admin, incident.id, None)
        .await
        .unwrap();
    let again = world.alerts.close(&world.admin, incident.id, None).await;
    assert_eq!(again, Err(ErrorCode::Conflict.into()));

    let detail = world
        .alerts
        .incident(&world.viewer, incident.id)
        .await
        .unwrap();
    let history: Vec<_> = detail
        .history
        .iter()
        .map(|e| (e.kind, e.actor, e.note.as_deref()))
        .collect();
    let by = |n| Some(Actor::Principal(Principal::User(user(n))));
    let expected = [
        (EventKind::Opened, None, None),
        (EventKind::Acknowledged, by(3), Some("calling the vendor")),
        (EventKind::Closed, by(1), None),
    ];
    assert_eq!(history, expected);
    let audit = world.store.audit();
    let actions: Vec<_> = audit
        .iter()
        .rev()
        .take(2)
        .map(|entry| entry.action)
        .collect();
    assert_eq!(actions, ["incident.close", "incident.acknowledge"]);
    let feed = world.alerts.in_app(&world.viewer, None, 50).await.unwrap();
    let kinds: Vec<_> = feed
        .iter()
        .map(|notice| (notice.kind, notice.count))
        .collect();
    assert!(kinds.contains(&(EventKind::Opened, 1)) && kinds.contains(&(EventKind::Closed, 1)));

    world.store.set_down(true);
    let failed = world
        .alerts
        .acknowledge(&world.operator, incident.id, None)
        .await;
    assert_eq!(failed, Err(ErrorCode::StorageUnavailable.into()));
}

#[tokio::test]
async fn a_shared_account_has_no_name_in_the_dashboard_of_a_tenant() {
    let world = world().await;
    let watched = rule(
        1,
        Scope::Instance,
        Condition::AccountUnhealthy,
        vec![Target::InApp],
    );
    world
        .alerts
        .change(&world.admin, 0, vec![put_rule(watched)])
        .await
        .unwrap();
    let shared = vec![fixture::tenant(1).workspace];
    world.alerts.evaluate(&facts(Scope::Instance, shared)).await;
    let all = IncidentFilter::default();
    let seen = world
        .alerts
        .incidents(&world.viewer, all, None, 50)
        .await
        .unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].name, "A shared sending account");
    assert_eq!(
        (seen[0].subject, &seen[0].detail, &seen[0].rule),
        (None, &None, &None)
    );
    let detail = world
        .alerts
        .incident(&world.viewer, seen[0].id)
        .await
        .unwrap();
    assert!(detail.history.is_empty() && detail.deliveries.is_empty());
    assert!(
        world
            .alerts
            .incidents(&world.stranger, all, None, 50)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_test_notice_goes_out_at_once() {
    let world = world().await;
    let tenant = fixture::tenant(1);
    let change = vec![put_gateway(1, of_workspace(tenant), tenant)];
    world
        .alerts
        .change(&world.tenant_admin, 0, change)
        .await
        .unwrap();
    let to = || Some("me@example.net".parse().unwrap());
    let sent = world
        .alerts
        .test_channel(&world.tenant_admin, channel(1), to())
        .await;
    assert_eq!(sent, Ok(None));
    assert_eq!(*world.gateway.0.lock().unwrap(), ["me@example.net"]);
    let refused = world
        .alerts
        .test_channel(&world.stranger, channel(1), to())
        .await;
    assert_eq!(refused, Err(ErrorCode::NotFound.into()));
    assert!(
        world
            .alerts
            .test_channel(&world.tenant_admin, channel(1), None)
            .await
            .is_err()
    );
    let entry = world.store.audit().pop().unwrap();
    assert_eq!(entry.action, "alert.channel.test");
    assert!(!format!("{entry:?}").contains("me@"));
}
