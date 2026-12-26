//! The engine with a store that fails and real local servers.

use std::{sync::Arc, time::Duration};

use mailculvert_crypto::Secret;
use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_testkit::{SeededEntropy, TestClock};
use serde_json::json;

use super::support::*;
use crate::*;

struct World {
    server: Arc<Server>,
    gateway: Arc<FakeGateway>,
    store: Arc<MemoryAlertStore>,
    clock: Arc<TestClock>,
    alerts: Alerts,
}

const SIGNING: &str = "canary7f3a-signing-secret";

/// Channel 1 is a webhook at the server, channel 2 mail through the gateway.
async fn world(rules: Vec<Rule>) -> World {
    let server = Server::start().await;
    let gateway = Arc::new(FakeGateway::default());
    let store = Arc::new(MemoryAlertStore::default());
    let clock = Arc::new(TestClock::new(at(0)));
    let channel = |n, kind, settings: serde_json::Value| Channel {
        id: channel_id(n),
        scope: Scope::Instance,
        kind,
        name: format!("channel {n}").try_into().unwrap(),
        settings: serde_json::from_value(settings).unwrap(),
        secrets_set: Vec::new(),
    };
    let tenant = tenant(1, 1);
    let configuration = Configuration {
        version: 1,
        rules,
        channels: vec![
            channel(
                1,
                ChannelKind::Webhook,
                json!({ "url": server.url("/hook"), "allow_internal_destination": true }),
            ),
            channel(
                2,
                ChannelKind::Gateway,
                json!({
                    "workspace_id": tenant.workspace, "project_id": tenant.project,
                    "environment": "production", "from": "alerts@example.com",
                }),
            ),
        ],
        windows: Vec::new(),
    };
    let change = ConfigurationChange {
        replaces: 0,
        configuration,
        secrets: vec![(
            channel_id(1),
            vec![("signing_secret", Secret::new(SIGNING.to_owned()))],
        )],
    };
    store.save_configuration(change, Vec::new()).await.unwrap();
    let alerts = instance(&server, &gateway, &store, &clock, 1);
    World {
        server,
        gateway,
        store,
        clock,
        alerts,
    }
}

fn instance(
    server: &Server,
    gateway: &Arc<FakeGateway>,
    store: &Arc<MemoryAlertStore>,
    clock: &Arc<TestClock>,
    seed: u64,
) -> Alerts {
    let entropy = Arc::new(SeededEntropy::new(seed));
    Alerts::new(
        store.clone(),
        server.outbound(gateway.clone()),
        clock.clone(),
        entropy,
    )
}

impl World {
    async fn after(&self, seconds: u64, facts: &Snapshot) {
        self.clock.jump(Duration::from_secs(seconds));
        self.alerts.evaluate(facts).await;
        self.alerts.deliver().await;
    }

    fn told(&self) -> Vec<(String, String)> {
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let requests = self.server.requests();
        let notices = requests.iter().map(|r| r.json()["notice"].clone());
        notices
            .map(|n| (text(&n["kind"]), text(&n["condition"])))
            .collect()
    }
}

fn now(rule: Rule) -> Rule {
    Rule {
        hold_seconds: 0,
        clear_seconds: 0,
        ..rule
    }
}

fn storage_rule() -> Rule {
    now(rule(1, Condition::StorageUnavailable, vec![to_channel(1)]))
}

fn account_rule() -> Rule {
    Rule {
        severity: Severity::Warning,
        ..now(rule(2, Condition::AccountUnhealthy, vec![to_channel(1)]))
    }
}

fn no_storage() -> Snapshot {
    Snapshot::default()
}

fn pair(kind: &str, condition: &str) -> (String, String) {
    (kind.to_owned(), condition.to_owned())
}

#[tokio::test]
async fn without_a_database_a_critical_notice_still_goes_out() {
    let world = world(vec![storage_rule(), account_rule()]).await;
    world.after(1, &healthy()).await;
    world.store.set_down(true);
    // The account is known to be broken, but only a warning.
    let both = Snapshot {
        accounts: broken_accounts(vec![broken_account(1, Scope::Instance, "main")]).accounts,
        ..no_storage()
    };
    world.after(10, &both).await;
    assert_eq!(world.told(), [pair("opened", "storage_unavailable")]);
    assert!(world.store.all_incidents().is_empty());
    for _ in 0..10 {
        world.after(10, &both).await;
    }
    assert_eq!(world.told().len(), 1);

    world.store.set_down(false);
    world
        .after(
            10,
            &broken_accounts(vec![broken_account(1, Scope::Instance, "main")]),
        )
        .await;
    let mut told = world.told();
    told[1..].sort();
    assert_eq!(
        told,
        [
            pair("opened", "storage_unavailable"),
            pair("opened", "account_unhealthy"),
            pair("recovered", "storage_unavailable"),
        ]
    );
    let incidents = world.store.all_incidents();
    assert_eq!(incidents.len(), 2);
    let deliveries = world.store.all_deliveries();
    assert!(deliveries.iter().all(|d| d.state == DeliveryState::Sent));
    assert_eq!(deliveries.len(), 3);
}

#[tokio::test]
async fn a_lost_reply_of_the_database_repeats_nothing() {
    let world = world(vec![storage_rule()]).await;
    world.after(1, &healthy()).await;
    world.store.lose_replies(true);
    world.after(10, &no_storage()).await;
    world.after(10, &no_storage()).await;
    world.store.lose_replies(false);
    world.after(10, &no_storage()).await;
    assert_eq!(world.told(), [pair("opened", "storage_unavailable")]);
    assert_eq!(world.store.all_incidents().len(), 1);
    assert_eq!(world.store.all_deliveries()[0].state, DeliveryState::Sent);
}

#[tokio::test]
async fn two_instances_tell_once() {
    let world = world(vec![account_rule()]).await;
    let other = instance(&world.server, &world.gateway, &world.store, &world.clock, 2);
    let facts = broken_accounts(vec![broken_account(1, Scope::Instance, "main")]);
    for facts in [healthy(), facts, healthy()] {
        world.clock.jump(Duration::from_secs(10));
        tokio::join!(world.alerts.evaluate(&facts), other.evaluate(&facts));
        tokio::join!(world.alerts.deliver(), other.deliver());
    }
    let expected = [
        pair("opened", "account_unhealthy"),
        pair("recovered", "account_unhealthy"),
    ];
    assert_eq!(world.told(), expected);
    assert_eq!(world.store.all_incidents().len(), 1);
}

#[tokio::test]
async fn a_failed_notice_is_repeated_for_a_while_and_makes_no_incident() {
    let world = world(vec![account_rule()]).await;
    let facts = broken_accounts(vec![broken_account(1, Scope::Instance, "main")]);
    world
        .server
        .script((0..1000).map(|_| answer(500, "", CANARY)));
    world.after(1, &facts).await;
    assert_eq!(world.server.requests().len(), 1);
    world.after(28, &facts).await;
    assert_eq!(world.server.requests().len(), 1);
    world.after(2, &facts).await;
    assert_eq!(world.server.requests().len(), 2);
    // Every ten seconds for five hours.
    for _ in 0..1800 {
        world.after(10, &facts).await;
    }
    let tries = world.server.requests().len();
    assert!((40..60).contains(&tries), "{tries}");
    assert_eq!(world.store.all_incidents().len(), 1);
    let deliveries = world.store.all_deliveries();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].state, DeliveryState::Failed);
    assert_eq!(
        deliveries[0].trouble.as_deref(),
        Some("The service answered 500.")
    );
    // The incident leads to it.
    let history = world
        .store
        .history(world.store.all_incidents()[0].id)
        .await
        .unwrap();
    assert_eq!(history[0].group, deliveries[0].group);
    let ids: Vec<_> = world
        .server
        .requests()
        .iter()
        .map(|r| r.header("mailculvert-notice-id").unwrap().to_owned())
        .collect();
    assert!(ids.iter().all(|id| *id == ids[0]));
}

#[tokio::test]
async fn a_rate_limit_is_waited_out() {
    let world = world(vec![account_rule()]).await;
    let facts = broken_accounts(vec![broken_account(1, Scope::Instance, "main")]);
    world
        .server
        .script([answer(429, "Retry-After: 100\r\n", "")]);
    world.after(1, &facts).await;
    world.after(95, &facts).await;
    assert_eq!(world.server.requests().len(), 1);
    world.after(6, &facts).await;
    assert_eq!(world.server.requests().len(), 2);
    assert_eq!(world.store.all_deliveries()[0].state, DeliveryState::Sent);
}

#[tokio::test]
async fn access_that_ended_stops_a_waiting_notice() {
    use mailculvert_domain::error::ErrorCode;
    let members = Target::Members {
        channel: channel_id(2),
        role: RoleChoice::Builtin(BuiltinRole::Viewer),
    };
    let world = world(vec![Rule {
        notify: vec![members],
        ..account_rule()
    }])
    .await;
    let viewer = |scope| vec![member(1, BuiltinRole::Viewer, scope, None)];
    world.store.set_members(viewer(in_workspace(1)));
    *world.gateway.refusal.lock().unwrap() = Some(ErrorCode::RateLimited);
    let facts = broken_accounts(vec![broken_account(1, in_workspace(1), "main")]);
    world.after(1, &facts).await;
    assert_eq!(
        world.store.all_deliveries()[0].state,
        DeliveryState::Pending
    );
    *world.gateway.refusal.lock().unwrap() = None;
    world.store.set_members(viewer(in_workspace(2)));
    world.after(60, &facts).await;
    assert!(world.gateway.mails.lock().unwrap().is_empty());
    assert_eq!(world.store.all_deliveries()[0].state, DeliveryState::Failed);
}

/// Everything that this process logs.
#[derive(Clone, Default)]
struct Log(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn secrets_and_addresses_stay_out_of_logs_and_notices() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // With a single subscriber, tracing asks the thread that first reaches an event whether anybody
    // listens, and remembers the answer for all. A second one makes it ask the subscribers instead.
    let _second = tracing::Dispatch::new(tracing_subscriber::registry());
    let contact = Target::Contact {
        channel: channel_id(2),
        address: "ops@example.net".parse().unwrap(),
    };
    let world = world(vec![Rule {
        notify: vec![to_channel(1), contact],
        ..account_rule()
    }])
    .await;
    world.server.script([answer(500, "", CANARY)]);
    let facts = broken_accounts(vec![broken_account(1, Scope::Instance, "main")]);
    world.after(1, &facts).await;
    world.after(60, &facts).await;
    world.store.set_down(true);
    world.after(60, &no_storage()).await;
    let logged = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(logged.contains("alerts.notice_failed") && logged.contains("alerts.store_unavailable"));
    for text in [logged, format!("{:?}", world.store.all_deliveries())] {
        assert!(!text.contains(CANARY), "{text}");
        assert!(!text.contains("ops@"), "{text}");
    }
    for request in world.server.requests() {
        assert!(!format!("{request:?}").contains(CANARY));
    }
    assert!(!world.gateway.mails.lock().unwrap()[0].1.contains(CANARY));
}

#[tokio::test(start_paused = true)]
async fn a_database_that_hangs_counts_as_unavailable() {
    use mailculvert_app::ports::StoreError;
    let hanging = std::future::pending::<Result<(), StoreError>>();
    let result = crate::alerts::within(hanging).await;
    assert!(matches!(result, Err(StoreError::Unavailable(_))));
}
