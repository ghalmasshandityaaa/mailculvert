//! One set of scenarios for every kind of source.

use std::time::Duration;

use mailculvert_app::sources::SourceState;
use mailculvert_domain::error::ErrorCode;
use mailculvert_testkit::fixture;
use serde_json::json;

use crate::{
    kit::{Harness, Process, document, message, messages},
    world::{Installation, Mood, World, assert_clean_logs, until},
};

/// All of them, one after the other.
pub async fn run(source: &dyn Harness) {
    macro_rules! scenarios {
        ($($name:ident)+) => {$(
            println!("scenario {}", stringify!($name));
            let installation = Installation::create().await;
            source.clear(&installation).await;
            $name(source, &installation).await;
        )+};
    }
    scenarios! {
        crash_before_accept
        crash_between_commit_and_acknowledgement
        duplicate_delivery
        poison
        a_failing_gateway_leaves_messages_at_the_source
        one_message_that_always_fails
        failed_deliveries_are_counted_across_restarts
        reconnect
        pause
        drain
        shutdown_has_a_deadline
        two_instances_compete
        an_accepted_message_is_never_refused_later
    }
    assert_clean_logs();
}

/// Everything at the source is settled, and this many messages are stored, each once.
async fn settled(source: &dyn Harness, installation: &Installation, messages: i64) {
    until("all messages stored", async || {
        installation.messages().await >= messages
    })
    .await;
    until("the source is empty", async || source.left().await == 0).await;
    installation.assert_consistent(messages).await;
}

async fn crash_before_accept(source: &dyn Harness, installation: &Installation) {
    source.publish(&[message("a")]).await;
    let process = Process::start(installation, &source.connection(), "before");
    process.expect("before");
    process.kill();
    assert_eq!(installation.messages().await, 0);
    assert_eq!(source.left().await, 1);
    let world = installation.start(&source.connection(), Mood::Normal).await;
    settled(source, installation, 1).await;
    assert_eq!(world.health().accepted, 1);
    world.stop().await;
}

async fn crash_between_commit_and_acknowledgement(
    source: &dyn Harness,
    installation: &Installation,
) {
    source.publish(&[message("a")]).await;
    let process = Process::start(installation, &source.connection(), "after");
    process.expect("after");
    process.kill();
    installation.assert_consistent(1).await;
    assert_eq!(source.left().await, 1);
    let world = installation.start(&source.connection(), Mood::Normal).await;
    settled(source, installation, 1).await;
    let health = world.health();
    assert_eq!((health.accepted, health.duplicates), (0, 1));
    world.stop().await;
}

async fn duplicate_delivery(source: &dyn Harness, installation: &Installation) {
    let first = message("a");
    source.publish(std::slice::from_ref(&first)).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    settled(source, installation, 1).await;
    source.deliver_again(&first).await;
    until("the duplicate is noticed", async || {
        world.health().duplicates == 1
    })
    .await;
    settled(source, installation, 1).await;
    source.publish(&[message("b")]).await;
    settled(source, installation, 2).await;
    world.stop().await;
}

async fn poison(source: &dyn Harness, installation: &Installation) {
    let with = |name: &str, field: &str, value| {
        let mut document = document(name);
        document[field] = value;
        (name.to_owned(), document.to_string())
    };
    let foreign = fixture::tenant(2);
    let mut stranger = document("stranger");
    stranger["sender"] = json!("canary@other.example");
    stranger["content"]["from"]["address"] = json!("canary@other.example");
    let bad = [
        ("text".to_owned(), "canary, not JSON".to_owned()),
        with("project", "project", json!(foreign.project)),
        with("workspace", "workspace_id", json!(foreign.workspace)),
        with("environment", "environment", json!("staging")),
        ("stranger".to_owned(), stranger.to_string()),
        with("class", "class", json!("otp")),
        with("large", "mime_base64", json!("A".repeat(2 * 1024 * 1024))),
        with("late", "expires_at", json!("2001-01-01T00:00:00Z")),
        with(
            "many",
            "recipients",
            json!(
                (0..6)
                    .map(|n| format!("canary{n}@example.net"))
                    .collect::<Vec<_>>()
            ),
        ),
    ];
    source.publish(&bad).await;
    source.publish(&[message("good")]).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("all bad ones are refused", async || {
        world.health().refused == bad.len() as u64
    })
    .await;
    settled(source, installation, 1).await;
    world.stop().await;
    let mut codes = source.refused().await;
    codes.sort();
    let mut expected = [
        ErrorCode::ValidationFailed,
        ErrorCode::PermissionDenied,
        ErrorCode::PermissionDenied,
        ErrorCode::PermissionDenied,
        ErrorCode::SenderNotAuthorized,
        ErrorCode::PermissionDenied,
        // The outbox sees the size before it reads the message; elsewhere it has both contents.
        if source.connection().kind == "rabbitmq" {
            ErrorCode::ValidationFailed
        } else {
            ErrorCode::MessageTooLarge
        },
        ErrorCode::ValidationFailed,
        ErrorCode::TooManyRecipients,
    ]
    .map(|code| code.to_string());
    expected.sort();
    assert_eq!(codes, expected);
}

async fn a_failing_gateway_leaves_messages_at_the_source(
    source: &dyn Harness,
    installation: &Installation,
) {
    source.publish(&messages("m", 20)).await;
    let mood = Mood::Fail(ErrorCode::StorageUnavailable);
    let world = installation.start(&source.connection(), mood).await;
    until("the source waits", async || {
        world.state() == Some(SourceState::Waiting)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let health = world.health();
    assert_eq!((health.accepted, health.refused, health.retried), (0, 0, 0));
    assert_eq!(source.left().await, 20);
    world.set_mood(Mood::Normal);
    settled(source, installation, 20).await;
    assert_eq!(world.state(), Some(SourceState::Running));
    // It fails for a moment with an error that says nothing about the message.
    world.set_mood(Mood::Panic);
    source.publish(&[message("again")]).await;
    until("the message is retried", async || {
        world.health().retried > 0
    })
    .await;
    world.set_mood(Mood::Normal);
    settled(source, installation, 21).await;
    assert_eq!(world.health().refused, 0);
    world.stop().await;
}

async fn one_message_that_always_fails(source: &dyn Harness, installation: &Installation) {
    let world = installation
        .start(&source.connection(), Mood::FailFor("bad".to_owned()))
        .await;
    source.publish(&[message("bad")]).await;
    source.publish(&messages("m", 10)).await;
    until("the others pass", async || {
        installation.messages().await == 10
    })
    .await;
    until("it is given up", async || world.health().refused == 1).await;
    settled(source, installation, 10).await;
    assert_eq!(source.refused().await, ["internal"]);
    world.stop().await;
}

/// Otherwise a message that breaks the gateway would come back for ever.
async fn failed_deliveries_are_counted_across_restarts(
    source: &dyn Harness,
    installation: &Installation,
) {
    source.publish(&[message("bad")]).await;
    let mood = || Mood::FailFor("bad".to_owned());
    let world = installation.start(&source.connection(), mood()).await;
    until("it fails some times", async || world.health().retried >= 6).await;
    world.stop().await;
    let world = installation.start(&source.connection(), mood()).await;
    until("it is given up", async || world.health().refused == 1).await;
    // 10 in all.
    assert!(world.health().retried <= 4, "{:?}", world.health());
    world.stop().await;
    assert_eq!(source.refused().await, ["internal"]);
}

async fn reconnect(source: &dyn Harness, installation: &Installation) {
    let world = installation
        .start(&source.connection(), Mood::Slow(Duration::from_millis(5)))
        .await;
    for round in 1..=4 {
        source.publish(&messages(&format!("r{round}-"), 100)).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        source.disconnect().await;
        settled(source, installation, round * 100).await;
    }
    assert_eq!(world.health().refused, 0);
    world.stop().await;
}

async fn pause(source: &dyn Harness, installation: &Installation) {
    let world = installation.start(&source.connection(), Mood::Normal).await;
    source.publish(&[message("a")]).await;
    settled(source, installation, 1).await;
    world.change(|record| record.paused = true);
    until("the source pauses", async || {
        world.state() == Some(SourceState::Paused)
    })
    .await;
    source.publish(&messages("m", 5)).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(installation.messages().await, 1);
    assert_eq!(source.left().await, 5);
    world.change(|record| record.paused = false);
    settled(source, installation, 6).await;
    world.stop().await;
}

async fn drain(source: &dyn Harness, installation: &Installation) {
    source.publish(&messages("m", 60)).await;
    let slow = Mood::Slow(Duration::from_millis(100));
    let world = installation.start(&source.connection(), slow).await;
    until("some are stored", async || {
        installation.messages().await > 0
    })
    .await;
    world.stop().await;
    let stored = installation.messages().await;
    assert!(stored < 60, "it stopped too late to show anything");
    // What was stored was also acknowledged, and the rest was given back.
    assert_eq!(source.left().await, 60 - stored as u64);
    let world = installation.start(&source.connection(), Mood::Normal).await;
    settled(source, installation, 60).await;
    assert_eq!(world.health().duplicates, 0);
    world.stop().await;
}

async fn shutdown_has_a_deadline(source: &dyn Harness, installation: &Installation) {
    source.publish(&[message("a")]).await;
    let world = installation
        .start(&source.connection(), Mood::Slow(Duration::from_secs(600)))
        .await;
    until("it is in work", async || world.health().in_flight == 1).await;
    let started = tokio::time::Instant::now();
    world.instances[0]
        .shutdown(Duration::from_millis(300))
        .await;
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(installation.messages().await, 0);
    assert_eq!(source.left().await, 1);
    drop(world);
    // The spool has one owner at a time, and the hanging submission must be gone.
    let world = installation.start(&source.connection(), Mood::Normal).await;
    settled(source, installation, 1).await;
    world.stop().await;
}

async fn two_instances_compete(source: &dyn Harness, installation: &Installation) {
    source.publish(&messages("m", 600)).await;
    let slow = Mood::Slow(Duration::from_millis(5));
    let mut world: World = installation.start(&source.connection(), slow).await;
    world.add_instance();
    settled(source, installation, 600).await;
    let accepted: Vec<_> = world
        .instances
        .iter()
        .map(|i| i.health()[0].accepted)
        .collect();
    assert_eq!(accepted.iter().sum::<u64>(), 600);
    assert!(accepted.iter().all(|count| *count > 0), "{accepted:?}");
    world.stop().await;
}

/// It was stored, but the acknowledgement got lost, and when it comes again it is no longer valid.
async fn an_accepted_message_is_never_refused_later(
    source: &dyn Harness,
    installation: &Installation,
) {
    let first = message("a");
    source.publish(std::slice::from_ref(&first)).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    settled(source, installation, 1).await;
    world.change(|record| {
        record.senders = vec!["@elsewhere.example".parse().unwrap()];
        record.version += 1;
    });
    until("the change arrives", async || world.health().version == 2).await;
    source.deliver_again(&first).await;
    until("the duplicate is noticed", async || {
        world.health().duplicates == 1
    })
    .await;
    settled(source, installation, 1).await;
    assert_eq!(world.health().refused, 0);
    world.stop().await;
    assert!(source.refused().await.is_empty());
}

/// Kills the gateway again and again while it works through a long queue, and cuts its connections.
pub async fn ten_thousand(source: &dyn Harness) {
    const MESSAGES: usize = 10_000;
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&messages("m", MESSAGES)).await;
    let random = mailculvert_testkit::SeededEntropy::new(42);
    let next = |limit: u64| {
        let mut bytes = [0; 8];
        mailculvert_app::ports::Entropy::fill(&random, &mut bytes);
        u64::from_le_bytes(bytes) % limit
    };
    let mut kills = 0;
    let mut cuts = 0;
    while kills < 15 {
        let before = installation.messages().await;
        let process = Process::start(&installation, &source.connection(), "run");
        // Counted from the first message, however long the start takes.
        until("the process works", async || {
            installation.messages().await > before
        })
        .await;
        tokio::time::sleep(Duration::from_millis(next(3000))).await;
        if next(2) == 0 {
            source.disconnect().await;
            cuts += 1;
            tokio::time::sleep(Duration::from_millis(next(3000))).await;
        }
        process.kill();
        kills += 1;
        if installation.messages().await as usize >= MESSAGES {
            break;
        }
    }
    let stored = installation.messages().await;
    println!("{kills} crashes, {cuts} cut connections, {stored} stored before the last start");
    let world = installation.start(&source.connection(), Mood::Normal).await;
    let started = tokio::time::Instant::now();
    while source.left().await > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(400),
            "the queue does not end"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    installation.assert_consistent(MESSAGES as i64).await;
    let health = world.health();
    println!(
        "{} duplicates recognized after the last start",
        health.duplicates
    );
    assert_eq!(health.refused, 0);
    assert!(source.refused().await.is_empty());
    world.stop().await;
    assert_clean_logs();
}
