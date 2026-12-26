//! Signed webhooks, tested through the port that the HTTP layer calls.
//!
//! A webhook has no connection and nothing that the gateway reads from, so these guarantee scenarios do not
//! apply: `reconnect`, `two_instances_compete` and `failed_deliveries_are_counted_across_restarts` (there is
//! no count of deliveries: the sender repeats, and the gateway counts while it runs). The others have their
//! counterpart here; `drain` and `shutdown_has_a_deadline` are the answer 503.

use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::hmac;
use mailculvert_app::sources::{SourceState, WebhookAnswer, WebhookRequest, Webhooks};
use mailculvert_domain::{error::ErrorCode, id::SourceId};
use mailculvert_testkit::fixture;
use serde_json::json;

use crate::{
    kit::document,
    world::{
        Connection, Installation, Mood, World, assert_clean_logs, assert_no_canary, source_id,
        until,
    },
};

/// 32 bytes.
const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
const PATH: &str = "MAILCULVERT_WEBHOOK_PATH";
const MODE: &str = "MAILCULVERT_WEBHOOK_MODE";

fn connection() -> Connection {
    let secret = format!("whsec_{}", mailculvert_smtp::base64::encode(KEY));
    Connection {
        kind: "webhook",
        settings: json!({}),
        password: Some(secret),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_at(key: &[u8], id: &str, at: u64, body: &str) -> WebhookRequest {
    let content = format!("{id}.{at}.{body}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, content.as_bytes());
    let signature = mailculvert_smtp::base64::encode(tag.as_ref());
    WebhookRequest {
        id: Some(id.to_owned()),
        timestamp: Some(at.to_string()),
        signature: Some(format!("v1,{signature}")),
        body: body.as_bytes().to_vec(),
    }
}

fn request(id: &str, body: &str) -> WebhookRequest {
    signed_at(KEY, id, now(), body)
}

async fn deliver(world: &World, request: WebhookRequest) -> WebhookAnswer {
    deliver_to(&*world.instances[0], source_id(), request).await
}

/// As the HTTP layer does it.
async fn deliver_to(
    instance: &dyn Webhooks,
    source: SourceId,
    request: WebhookRequest,
) -> WebhookAnswer {
    match instance.admit(source).await {
        Ok(admitted) => admitted.receive(request).await,
        Err(answer) => answer,
    }
}

async fn start(installation: &Installation, mood: Mood) -> World {
    let world = installation.start(&connection(), mood).await;
    until("the source runs", async || {
        world.state() == Some(SourceState::Running)
    })
    .await;
    world
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answered_after_the_commit_and_a_repetition_like_the_first() {
    let installation = Installation::create().await;
    let world = start(&installation, Mood::Normal).await;
    let body = document("a").to_string();
    let first = request("evt-1", &body);
    let again = request("evt-1", &body);
    assert_eq!(deliver(&world, first).await, WebhookAnswer::Accepted);
    installation.assert_consistent(1).await;
    assert_eq!(deliver(&world, again).await, WebhookAnswer::Accepted);
    installation.assert_consistent(1).await;
    let health = world.health();
    assert_eq!((health.accepted, health.duplicates), (1, 1));
    assert_eq!(health.loss, None);

    let refused = WebhookAnswer::Refused(ErrorCode::ValidationFailed);
    for _ in 0..2 {
        let bad = request("evt-bad", "canary, not JSON");
        assert_eq!(deliver(&world, bad).await, refused);
    }
    assert_eq!(refused.status(), 422);
    assert_eq!(installation.messages().await, 1);
    let large = request(
        "evt-large",
        &json!({ "large": "a".repeat(100_000) }).to_string(),
    );
    let answer = deliver(&world, large).await;
    assert!(matches!(answer, WebhookAnswer::Refused(_)), "{answer:?}");
    {
        let quarantined = world.journal.quarantined.lock().unwrap();
        assert!(quarantined.iter().all(|entry| entry.position.is_some()));
        assert_eq!(quarantined.len(), 3);
    }
    world.stop().await;
    assert_clean_logs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_tell_nothing_and_store_nothing() {
    let installation = Installation::create().await;
    let world = start(&installation, Mood::Normal).await;
    let body = document("a").to_string();
    let mut altered = request("evt-1", &body);
    altered.body = document("b").to_string().into_bytes();
    let mut renamed = request("evt-1", &body);
    renamed.id = Some("evt-2".to_owned());
    let old = signed_at(KEY, "evt-1", now() - 301, &body);
    let future = signed_at(KEY, "evt-1", now() + 302, &body);
    let stranger = signed_at(b"ffffffffffffffffffffffffffffffff", "evt-1", now(), &body);
    let unsigned = WebhookRequest {
        signature: None,
        ..request("evt-1", &body)
    };
    for bad in [altered, renamed, old, future, stranger, unsigned] {
        assert_eq!(deliver(&world, bad).await, WebhookAnswer::Unauthorized);
    }
    let elsewhere = SourceId::new(fixture::START, [9; 10]);
    // Refused before there is a body.
    let answer = deliver_to(&*world.instances[0], elsewhere, request("evt-1", &body)).await;
    assert_eq!(answer, WebhookAnswer::Unauthorized);
    let refused = world.instances[0].admit(elsewhere).await.err();
    assert_eq!(refused, Some(WebhookAnswer::Unauthorized));

    let limit = usize::try_from(world.instances[0].max_body()).unwrap();
    let oversize = WebhookRequest {
        body: vec![b' '; limit + 1],
        ..WebhookRequest::default()
    };
    let answer = deliver(&world, oversize).await;
    assert_eq!((answer, answer.status()), (WebhookAnswer::TooLarge, 413));
    assert_eq!(installation.messages().await, 0);

    // Paused: only who can sign learns that the source is there.
    world.change(|record| record.paused = true);
    until("the source pauses", async || {
        world.state() == Some(SourceState::Paused)
    })
    .await;
    let answer = deliver(&world, request("evt-1", &body)).await;
    assert_eq!((answer, answer.status()), (WebhookAnswer::Unavailable, 503));
    let forged = signed_at(b"ffffffffffffffffffffffffffffffff", "evt-1", now(), &body);
    assert_eq!(deliver(&world, forged).await, WebhookAnswer::Unauthorized);

    world.change(|record| record.enabled = false);
    until("the source is gone", async || {
        world.instances[0].health().is_empty()
    })
    .await;
    let refused = world.instances[0].admit(source_id()).await.err();
    assert_eq!(refused, Some(WebhookAnswer::Unauthorized));
    world.stop().await;
    assert_clean_logs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_gateway_cannot_store_the_sender_keeps() {
    let installation = Installation::create().await;
    let mood = Mood::Fail(ErrorCode::StorageUnavailable);
    let world = start(&installation, mood).await;
    let body = document("a").to_string();
    let answer = deliver(&world, request("evt-1", &body)).await;
    assert_eq!(answer, WebhookAnswer::Unavailable);
    assert_eq!(installation.messages().await, 0);
    world.set_mood(Mood::Normal);
    let answer = deliver(&world, request("evt-1", &body)).await;
    assert_eq!(answer, WebhookAnswer::Accepted);
    until("it is stored once", async || {
        installation.messages().await == 1
    })
    .await;
    installation.assert_consistent(1).await;

    // A message that the gateway keeps failing on is given up after 10 deliveries.
    world.set_mood(Mood::FailFor("bad".to_owned()));
    let body = document("bad").to_string();
    for _ in 1..10 {
        let answer = deliver(&world, request("evt-bad", &body)).await;
        assert_eq!(answer, WebhookAnswer::Unavailable);
    }
    let answer = deliver(&world, request("evt-bad", &body)).await;
    assert_eq!(answer, WebhookAnswer::Refused(ErrorCode::Internal));
    world.stop().await;
    assert_clean_logs();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child process of the test with crashes"]
async fn child() {
    let Ok(path) = std::env::var(PATH) else {
        return;
    };
    let mood = match std::env::var(MODE).unwrap().as_str() {
        "before" => Mood::StopBefore,
        _ => Mood::StopAfter,
    };
    let installation = Installation::open(path.into()).await;
    let world = start(&installation, mood).await;
    let answer = deliver(&world, request("evt-1", &document("a").to_string())).await;
    crate::world::say(&format!("answered {}", answer.status()));
}

/// A gateway in a process of its own that gets the request, and is killed where it stops.
fn crash(installation: &Installation, mode: &str) {
    let mut gateway = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "webhook::child", "--ignored", "--nocapture"])
        .env(PATH, &installation.path)
        .env(MODE, mode)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(gateway.stdout.take().unwrap()).lines();
    let stopped = format!("@{mode}");
    loop {
        let line = lines.next().expect("the gateway never got there").unwrap();
        assert_no_canary(&line);
        assert!(!line.starts_with("@answered"), "{line}");
        if line == stopped {
            break;
        }
    }
    gateway.kill().unwrap();
    gateway.wait().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_before_the_answer_loses_nothing_and_stores_nothing_twice() {
    for (mode, stored, duplicates) in [("before", 0, 0), ("after", 1, 1)] {
        let installation = Installation::create().await;
        crash(&installation, mode);
        assert_eq!(installation.messages().await, stored, "{mode}");
        // The sender got no answer, so it repeats.
        let world = start(&installation, Mood::Normal).await;
        let body = document("a").to_string();
        let answer = deliver(&world, request("evt-1", &body)).await;
        assert_eq!(answer, WebhookAnswer::Accepted, "{mode}");
        installation.assert_consistent(1).await;
        assert_eq!(world.health().duplicates, duplicates, "{mode}");
        world.stop().await;
    }
}
