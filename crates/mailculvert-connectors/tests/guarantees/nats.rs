//! NATS Core promises no delivery, so the guarantee scenarios do not apply. What it does promise is tested
//! here, against nats-server: nothing twice for one idempotency key, an answer only after the commit, and
//! loss that is counted or shown.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use futures_util::StreamExt;
use mailculvert_app::sources::SourceState;
use mailculvert_domain::error::ErrorCode;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    jetstream::Server,
    kit::document,
    world::{Connection, Installation, Mood, World, assert_clean_logs, until},
};

const SUBJECT: &str = "mail";

async fn running(world: &World) {
    until("the source runs", async || {
        world.state() == Some(SourceState::Running)
    })
    .await;
}

fn keyed(name: &str, key: &str) -> String {
    let mut document = document(name);
    document["idempotency_key"] = json!(key);
    document.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_nats_core_promises() {
    let server = Server::start().await;
    let connection = server.connection("nats", json!({ "subject": SUBJECT, "reply": "yes" }));
    let application = server.client().await;
    once_per_idempotency_key(&connection, &application).await;
    answered_only_after_the_commit(&connection, &application).await;
    a_message_that_is_too_large(&connection, &application).await;
    loss_is_counted_or_shown(&server, &connection, &application).await;
    assert_clean_logs();
}

async fn send(application: &async_nats::Client, body: String) {
    application.publish(SUBJECT, body.into()).await.unwrap();
    application.flush().await.unwrap();
}

async fn once_per_idempotency_key(connection: &Connection, application: &async_nats::Client) {
    let installation = Installation::create().await;
    let world = installation.start(connection, Mood::Normal).await;
    running(&world).await;
    send(application, keyed("a", "one")).await;
    send(application, keyed("a", "one")).await;
    send(application, document("b").to_string()).await;
    send(application, document("b").to_string()).await;
    until("all are in", async || {
        let health = world.health();
        health.accepted + health.duplicates == 4
    })
    .await;
    // Without a key nothing tells a repetition apart.
    let health = world.health();
    assert_eq!((health.accepted, health.duplicates), (3, 1));
    assert_eq!(installation.messages().await, 3);
    world.stop().await;
}

async fn answered_only_after_the_commit(connection: &Connection, application: &async_nats::Client) {
    let installation = Installation::create().await;
    let world = installation
        .start(connection, Mood::Fail(ErrorCode::StorageUnavailable))
        .await;
    running(&world).await;
    let inbox = application.new_inbox();
    let mut answers = application.subscribe(inbox.clone()).await.unwrap();
    let request = async |body: String| {
        let body = body.into();
        let sent = application.publish_with_reply(SUBJECT, inbox.clone(), body);
        sent.await.unwrap();
    };
    request(keyed("a", "request")).await;
    let early = timeout(Duration::from_secs(1), answers.next()).await;
    assert!(early.is_err(), "answered before it was stored");
    world.set_mood(Mood::Normal);
    let mut answer = async || {
        let answer = timeout(Duration::from_secs(20), answers.next()).await;
        serde_json::from_slice::<Value>(&answer.unwrap().unwrap().payload).unwrap()
    };
    assert_eq!(answer().await, json!({ "status": "accepted" }));
    assert_eq!(installation.messages().await, 1);
    // As after a lost answer.
    request(keyed("a", "request")).await;
    assert_eq!(answer().await, json!({ "status": "accepted" }));
    assert_eq!(installation.messages().await, 1);
    request("canary, not JSON".to_owned()).await;
    let refused = json!({ "status": "refused", "code": "validation_failed" });
    assert_eq!(answer().await, refused);
    assert_eq!(world.journal.quarantined.lock().unwrap().len(), 1);

    // A requester must not steer the gateway into the server's own subjects.
    let mut system = application.subscribe("$probe.reply").await.unwrap();
    let body = keyed("c", "system").into();
    let sent = application.publish_with_reply(SUBJECT, "$probe.reply", body);
    sent.await.unwrap();
    until("it is stored", async || installation.messages().await == 2).await;
    let answered = timeout(Duration::from_millis(500), system.next()).await;
    assert!(answered.is_err());

    // The gateway keeps what it fails on, and gives it up like any other source.
    world.set_mood(Mood::FailFor("bad".to_owned()));
    request(keyed("bad", "bad")).await;
    let given_up = json!({ "status": "refused", "code": "internal" });
    assert_eq!(answer().await, given_up);
    world.stop().await;
}

async fn a_message_that_is_too_large(connection: &Connection, application: &async_nats::Client) {
    const SIZE: usize = 2 * 1024 * 1024;
    let installation = Installation::create().await;
    let world = installation.start(connection, Mood::Normal).await;
    running(&world).await;
    let inbox = application.new_inbox();
    let mut answers = application.subscribe(inbox.clone()).await.unwrap();
    for (body, expected) in [
        (
            "A".repeat(SIZE),
            json!({ "status": "refused", "code": "message_too_large" }),
        ),
        (keyed("a", "small"), json!({ "status": "accepted" })),
    ] {
        let sent = application.publish_with_reply(SUBJECT, inbox.clone(), body.into());
        sent.await.unwrap();
        let answer = timeout(Duration::from_secs(20), answers.next()).await;
        let answer = answer.unwrap().unwrap();
        let answer: Value = serde_json::from_slice(&answer.payload).unwrap();
        assert_eq!(answer, expected);
    }
    assert_eq!(installation.messages().await, 1);
    assert_eq!(
        world.journal.quarantined.lock().unwrap()[0].size,
        SIZE as u64
    );
    assert_eq!(world.health().loss.unwrap().counted, 0);
    world.stop().await;
}

async fn loss_is_counted_or_shown(
    server: &Server,
    connection: &Connection,
    application: &async_nats::Client,
) {
    let installation = Installation::create().await;
    let world = installation.start(connection, Mood::Normal).await;
    running(&world).await;
    let loss = world.health().loss.unwrap();
    assert!(loss.warning.contains("JetStream"), "{}", loss.warning);

    // While paused nobody listens: lost, and nobody can count it.
    world.change(|record| record.paused = true);
    until("the source pauses", async || {
        world.state() == Some(SourceState::Paused)
    })
    .await;
    send(application, document("paused").to_string()).await;
    world.change(|record| record.paused = false);
    running(&world).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(installation.messages().await, 0);

    // A lost connection comes back by a new session.
    server.disconnect_gateway().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    running(&world).await;
    send(application, document("after").to_string()).await;
    until("it is stored", async || installation.messages().await == 1).await;

    // More than the gateway holds while it cannot store: counted.
    world.set_mood(Mood::Fail(ErrorCode::StorageUnavailable));
    for n in 0..1500 {
        let body = document(&format!("busy{n}")).to_string().into();
        application.publish(SUBJECT, body).await.unwrap();
    }
    application.flush().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    world.set_mood(Mood::Normal);
    until("every message is stored or counted", async || {
        let lost = world.health().loss.unwrap().counted;
        lost > 0 && installation.messages().await as u64 + lost == 1 + 1500
    })
    .await;
    world.stop().await;
}

/// Speaks enough of the protocol to announce another server, and then hangs up.
async fn announcing_server(listener: TcpListener, announced: u16, connections: Arc<AtomicU32>) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        connections.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(announce(stream, announced));
    }
}

async fn announce(mut stream: TcpStream, announced: u16) {
    let info = json!({
        "server_id": "fake", "server_name": "fake", "version": "2.11.0", "proto": 1,
        "host": "127.0.0.1", "port": 4222, "max_payload": 1_048_576,
        "connect_urls": [format!("127.0.0.1:{announced}")],
    });
    let _ = stream
        .write_all(format!("INFO {info}\r\n").as_bytes())
        .await;
    let (read, mut write) = stream.split();
    let mut lines = BufReader::new(read).lines();
    let hang_up = tokio::time::sleep(Duration::from_millis(400));
    tokio::pin!(hang_up);
    loop {
        tokio::select! {
            () = &mut hang_up => return,
            line = lines.next_line() => match line {
                Ok(Some(line)) if line.starts_with("PING") => {
                    let _ = write.write_all(b"PONG\r\n").await;
                }
                Ok(Some(_)) => {}
                _ => return,
            },
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_a_cluster_announces_is_never_contacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let announced = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let other = announced.local_addr().unwrap().port();
    let connections = Arc::new(AtomicU32::new(0));
    tokio::spawn(announcing_server(listener, other, Arc::clone(&connections)));
    let connection = Connection {
        kind: "nats",
        settings: json!({
            "host": "127.0.0.1", "port": port, "tls": "none", "username": "shop",
            "subject": SUBJECT, "allow_internal_destination": true,
        }),
        password: Some("canary".to_owned()),
    };
    let installation = Installation::create().await;
    let world = installation.start(&connection, Mood::Normal).await;
    // Each time the server hangs up, the source connects again.
    until("it reconnects often", async || {
        connections.load(Ordering::Relaxed) >= 12
    })
    .await;
    let contacted = timeout(Duration::from_millis(100), announced.accept()).await;
    assert!(contacted.is_err());
    world.stop().await;
}
