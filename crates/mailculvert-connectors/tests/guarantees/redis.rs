//! Redis 8 with everything on disk, over TLS.

use std::{collections::HashMap, process::Command, time::Duration};

use mailculvert_app::{
    ports::{BoxFuture, TestStatus, TestStep},
    sources::{SourceKinds, SourceState, StoredSource},
};
use mailculvert_domain::error::ErrorCode;
use redis::{
    AsyncConnectionConfig,
    aio::MultiplexedConnection,
    cmd, pipe,
    streams::{StreamInfoGroupsReply, StreamRangeReply},
};
use serde_json::json;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use crate::{
    kit::{Harness, document, message, messages},
    rabbitmq::certificate,
    relay::{Relay, STARTUP, limit},
    scenarios,
    world::{
        CANARY, Connection, Installation, Mood, World, assert_clean_logs, assert_no_canary, until,
    },
};

const PASSWORD: &str = "canary-broker-password";
const STREAM: &str = "mail";
const GROUP: &str = "gateway";
const REFUSED: &str = "mail-refused";

struct Redis {
    container: ContainerAsync<GenericImage>,
    /// The gateway's way in.
    secure: Relay,
    /// The application's, without encryption.
    app: Relay,
    certificate: String,
}

impl Redis {
    async fn start() -> Self {
        let (certificate, key) = certificate();
        let container = GenericImage::new("redis", "8.12.2-alpine")
            .with_exposed_port(6379.tcp())
            .with_exposed_port(6380.tcp())
            .with_wait_for(WaitFor::message_on_stdout(
                "Ready to accept connections tls",
            ))
            .with_cmd(
                format!(
                    "redis-server --port 6379 --tls-port 6380 --tls-cert-file /cert.pem \
                     --tls-key-file /key.pem --tls-ca-cert-file /cert.pem --tls-auth-clients no \
                     --requirepass {PASSWORD} --appendonly yes --appendfsync always"
                )
                .split_whitespace(),
            )
            .with_copy_to("/cert.pem", certificate.clone().into_bytes())
            .with_copy_to("/key.pem", key.into_bytes())
            .with_host_config_modifier(limit(256))
            .with_startup_timeout(STARTUP)
            .start()
            .await
            .unwrap();
        let source = Self {
            container,
            secure: Relay::start().await,
            app: Relay::start().await,
            certificate,
        };
        source.find_ports().await;
        source
    }

    async fn find_ports(&self) {
        let port = async |port: u16| self.container.get_host_port_ipv4(port).await.unwrap();
        self.app.lead_to(port(6379).await);
        self.secure.lead_to(port(6380).await);
    }

    /// A new connection each time, because `disconnect` ends all of them.
    async fn app(&self) -> MultiplexedConnection {
        let url = format!("redis://:{PASSWORD}@127.0.0.1:{}", self.app.port);
        let client = redis::Client::open(url).unwrap();
        let patient = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(STARTUP))
            .set_response_timeout(Some(STARTUP));
        let connecting = client.get_multiplexed_async_connection_with_config(&patient);
        connecting.await.unwrap()
    }

    async fn run(&self, command: &str) -> redis::Value {
        let mut words = command.split(' ');
        let mut command = cmd(words.next().unwrap());
        for word in words {
            command.arg(word);
        }
        command.query_async(&mut self.app().await).await.unwrap()
    }

    async fn entries(&self, stream: &str) -> Vec<(String, HashMap<String, String>)> {
        let all = cmd("XRANGE").arg(stream).arg("-").arg("+").take();
        let all: StreamRangeReply = all.query_async(&mut self.app().await).await.unwrap();
        let entries = all.ids.into_iter().map(|entry| {
            let fields = entry.map.into_iter();
            let fields =
                fields.map(|(name, value)| (name, redis::from_redis_value(value).unwrap()));
            (entry.id, fields.collect())
        });
        entries.collect()
    }

    /// As an outage of power does it.
    async fn crash(&self) {
        let killed = Command::new("docker")
            .args(["kill", self.container.id()])
            .output();
        assert!(killed.unwrap().status.success());
        self.container.start().await.unwrap();
        self.find_ports().await;
    }
}

impl Harness for Redis {
    fn connection(&self) -> Connection {
        Connection {
            kind: "redis_stream",
            settings: json!({
                "host": "127.0.0.1", "port": self.secure.port, "tls": "verify",
                "certificate_authorities": self.certificate, "stream": STREAM, "group": GROUP,
                "dead_letter_stream": REFUSED, "claim_seconds": 10,
                "allow_internal_destination": true,
            }),
            password: Some(PASSWORD.to_owned()),
        }
    }

    fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
        Box::pin(async {
            self.run("FLUSHALL").await;
            self.run("XGROUP CREATE mail gateway 0 MKSTREAM").await;
        })
    }

    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            for messages in messages.chunks(1000) {
                let mut adding = pipe();
                for (name, body) in messages {
                    let add = adding.cmd("XADD").arg(STREAM).arg("*");
                    add.arg("name").arg(name).arg("payload").arg(body).ignore();
                }
                let () = adding.query_async(&mut self.app().await).await.unwrap();
            }
        })
    }

    /// Sets the group back to just before the entry, as an operator does.
    fn deliver_again<'a>(&'a self, (name, _): &'a (String, String)) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let entries = self.entries(STREAM).await;
            let mut found = entries.iter().filter(|(_, fields)| fields["name"] == *name);
            let (time, _) = found.next().unwrap().0.split_once('-').unwrap();
            let before = time.parse::<u64>().unwrap() - 1;
            self.run(&format!("XGROUP SETID mail gateway {before}"))
                .await;
        })
    }

    fn left(&self) -> BoxFuture<'_, u64> {
        Box::pin(async {
            let groups = cmd("XINFO").arg("GROUPS").arg(STREAM).take();
            let groups: StreamInfoGroupsReply =
                groups.query_async(&mut self.app().await).await.unwrap();
            let group = &groups.groups[0];
            let unread = cmd("XRANGE")
                .arg(STREAM)
                .arg(format!("({}", group.last_delivered_id))
                .arg("+")
                .take();
            let unread: StreamRangeReply = unread.query_async(&mut self.app().await).await.unwrap();
            (group.pending + unread.ids.len()) as u64
        })
    }

    fn refused(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async {
            let refused = self.entries(REFUSED).await;
            let codes = refused
                .into_iter()
                .map(|(_, mut fields)| fields.remove("x-mailculvert-refusal").unwrap());
            codes.collect()
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {
            self.run("CLIENT KILL TYPE normal").await;
        })
    }
}

mod containers {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn redis() {
        scenarios::run(&Redis::start().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn redis_ten_thousand_with_crashes() {
        scenarios::ten_thousand(&Redis::start().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_particular_to_redis() {
        let source = Redis::start().await;
        weak_connections(&source).await;
        fields_of_an_entry(&source).await;
        an_entry_that_is_too_large_never_leaves_redis(&source).await;
        without_a_dead_letter_stream(&source).await;
        a_dead_letter_stream_that_does_not_work(&source).await;
        trimmed_entries(&source).await;
        a_stream_that_is_created_again(&source).await;
        a_claim_outlives_a_slow_gateway(&source).await;
        a_crash_of_redis(&source).await;
        assert_clean_logs();
    }
}

async fn test(world: &World, connection: &Connection) -> Vec<TestStep> {
    let stored = StoredSource {
        record: connection.record(),
        secrets: connection.secrets(),
    };
    let steps = world.instances[0].test(stored).await.unwrap();
    assert_no_canary(&format!("{steps:?}"));
    steps
}

async fn weak_connections(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("a")]).await;
    let good = source.connection();
    let mut wrong_password = good.clone();
    wrong_password.password = Some(format!("{CANARY}-wrong"));
    let world = installation.start(&wrong_password, Mood::Normal).await;
    until("the refusal is known", async || {
        world.health().credentials_refused
    })
    .await;
    until("the source fails", async || {
        world.state() == Some(SourceState::Failing)
    })
    .await;
    let steps = test(&world, &good).await;
    assert!(steps.iter().all(|step| step.status == TestStatus::Passed));
    assert_eq!(
        steps[2].detail,
        "Redis writes every message to disk at once."
    );
    source.run("CONFIG SET appendfsync everysec").await;
    let steps = test(&world, &good).await;
    assert!(steps[2].detail.contains("can lose the last second"));
    source.run("CONFIG SET appendfsync always").await;
    source.run("SET text x").await;
    for (bad, expected) in [
        (wrong_password, "the sign-in failed"),
        (
            good.clone().with("certificate_authorities", json!(null)),
            "the TLS handshake failed",
        ),
        (
            good.clone().with("host", json!("localhost")),
            "the TLS handshake failed",
        ),
        (
            good.clone().with("allow_internal_destination", json!(null)),
            "the host has",
        ),
        (
            good.clone().with("stream", json!("nowhere")),
            "the stream or its consumer group cannot be used",
        ),
        (
            good.clone().with("group", json!("nobody")),
            "the stream has no such consumer group",
        ),
        (
            good.clone().with("dead_letter_stream", json!("text")),
            "the stream for refused",
        ),
    ] {
        let steps = test(&world, &bad).await;
        let failed = steps.iter().find(|step| step.status == TestStatus::Failed);
        let problem = &failed.unwrap().detail;
        assert!(problem.starts_with(expected), "{expected}: {problem}");
    }
    assert_eq!(source.left().await, 1);
    world.stop().await;
}

async fn fields_of_an_entry(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let envelope = json!({
        "version": "v1", "sender": "shop@example.com", "recipients": ["ann@example.net"],
    });
    let mime =
        "From: shop@example.com\r\nMessage-ID: <1@example.com>\r\nSubject: canary\r\n\r\nHello\r\n";
    let mut adding = pipe();
    let add = adding.cmd("XADD").arg(STREAM).arg("*");
    add.arg("mailculvert-envelope").arg(envelope.to_string());
    add.arg("payload").arg(mime).ignore();
    let add = adding.cmd("XADD").arg(STREAM).arg("*");
    add.arg("body").arg("canary").arg("order").arg("7").ignore();
    let () = adding.query_async(&mut source.app().await).await.unwrap();
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("one is stored", async || installation.messages().await == 1).await;
    until("one is refused", async || world.health().refused == 1).await;
    let sql = "SELECT COUNT(*) FROM messages WHERE external_message_id = '<1@example.com>'";
    assert_eq!(installation.count(sql).await, 1);
    world.stop().await;
    let refused = source.entries(REFUSED).await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].1["order"], "7");
    assert_eq!(refused[0].1["x-mailculvert-refusal"], "validation_failed");
}

async fn an_entry_that_is_too_large_never_leaves_redis(source: &Redis) {
    const SIZE: usize = 20 * 1024 * 1024;
    let sent_by_redis = async || {
        let stats = cmd("INFO").arg("stats").take();
        let stats: String = stats.query_async(&mut source.app().await).await.unwrap();
        let mut lines = stats.lines();
        let bytes = lines.find_map(|line| line.strip_prefix("total_net_output_bytes:"));
        bytes.unwrap().parse::<usize>().unwrap()
    };
    let huge = ("huge".to_owned(), "A".repeat(SIZE));
    for dead_letters in [json!(REFUSED), json!(null)] {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        // Large ones at both ends, which is where Redis shows entries in its description of a stream.
        source
            .publish(&[huge.clone(), message("good"), huge.clone()])
            .await;
        let before = sent_by_redis().await;
        let connection = source
            .connection()
            .with("dead_letter_stream", dead_letters.clone());
        let world = installation.start(&connection, Mood::Normal).await;
        until("both are refused", async || world.health().refused == 2).await;
        until("the good one is stored", async || {
            installation.messages().await == 1
        })
        .await;
        world.change(|record| record.paused = true);
        until("the source pauses", async || {
            world.state() == Some(SourceState::Paused)
        })
        .await;
        let sent = sent_by_redis().await - before;
        assert!(sent < SIZE / 4, "Redis sent {sent} bytes");
        if dead_letters.is_null() {
            let quarantined = world.journal.quarantined.lock().unwrap();
            assert_eq!(quarantined.len(), 2);
            assert_eq!(quarantined[0].code, ErrorCode::MessageTooLarge);
            assert!(quarantined[0].size > SIZE as u64);
        } else {
            let kept = source.entries(REFUSED).await;
            assert_eq!(kept.len(), 2);
            assert_eq!(kept[0].1["payload"].len(), SIZE);
            assert_eq!(kept[0].1["x-mailculvert-refusal"], "message_too_large");
        }
        world.stop().await;
        assert_eq!(source.left().await, 0);
    }
}

async fn without_a_dead_letter_stream(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let bad = ("bad".to_owned(), "canary, not JSON".to_owned());
    source.publish(&[bad, message("good")]).await;
    let connection = source.connection().with("dead_letter_stream", json!(null));
    let world = installation.start(&connection, Mood::Normal).await;
    until("one is refused", async || world.health().refused == 1).await;
    until("the stream is empty", async || source.left().await == 0).await;
    assert_eq!(installation.messages().await, 1);
    assert_eq!(world.journal.quarantined.lock().unwrap().len(), 1);
    world.stop().await;
    assert!(source.entries(REFUSED).await.is_empty());
}

async fn a_dead_letter_stream_that_does_not_work(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("it runs", async || {
        world.state() == Some(SourceState::Running)
    })
    .await;
    source.run(&format!("SET {REFUSED} x")).await;
    let bad = ("bad".to_owned(), "canary, not JSON".to_owned());
    source.publish(&[bad]).await;
    source.publish(&messages("m", 5)).await;
    until("the others are stored", async || {
        installation.messages().await == 5
    })
    .await;
    until("it is reported", async || {
        let problem = world.health().problem;
        problem.is_some_and(|text| text.contains("refused messages"))
    })
    .await;
    assert_eq!((source.left().await, world.health().refused), (1, 0));
    source.run(&format!("DEL {REFUSED}")).await;
    until("it is refused", async || world.health().refused == 1).await;
    until("the stream is empty", async || source.left().await == 0).await;
    world.stop().await;
    assert_eq!(source.refused().await, ["validation_failed"]);
}

async fn trimmed_entries(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&messages("m", 10)).await;
    // Read already, but not acknowledged by a consumer that is gone.
    source
        .run("XREADGROUP GROUP gateway gone COUNT 3 STREAMS mail >")
        .await;
    source.run("XTRIM mail MAXLEN 4").await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    let counted = || world.health().loss.map_or(0, |loss| loss.counted);
    until("the rest is stored", async || {
        installation.messages().await == 4
    })
    .await;
    // 3 were never read, and 3 were pending.
    until("they are counted", async || counted() == 6).await;
    // Everything is deleted while the gateway reads nothing.
    world.change(|record| record.paused = true);
    until("the source pauses", async || {
        world.state() == Some(SourceState::Paused)
    })
    .await;
    source.publish(&messages("n", 5)).await;
    source.run("XTRIM mail MAXLEN 0").await;
    world.change(|record| record.paused = false);
    until("they are counted", async || counted() == 11).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    source.publish(&[message("last")]).await;
    until("the next is stored", async || {
        installation.messages().await == 5
    })
    .await;
    assert_eq!(counted(), 11);
    world.stop().await;
}

/// With the same entry ID. A restart alone changes nothing.
async fn a_stream_that_is_created_again(source: &Redis) {
    let installation = Installation::create().await;
    let add = async |name: &str| {
        let add = cmd("XADD")
            .arg(STREAM)
            .arg("5-1")
            .arg("name")
            .arg(name)
            .take();
        let mut add = add;
        add.arg("payload").arg(document(name).to_string());
        let _: String = add.query_async(&mut source.app().await).await.unwrap();
    };
    source.clear(&installation).await;
    add("a").await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("it is stored", async || installation.messages().await == 1).await;
    world.stop().await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    source.run("XGROUP SETID mail gateway 0").await;
    until("the duplicate is noticed", async || {
        world.health().duplicates == 1
    })
    .await;
    source.run("DEL mail").await;
    until("the source fails", async || {
        world.state() == Some(SourceState::Failing)
    })
    .await;
    source.run("XGROUP CREATE mail gateway 0 MKSTREAM").await;
    add("b").await;
    until("the new one is stored", async || {
        installation.messages().await == 2
    })
    .await;
    assert_eq!(world.health().duplicates, 1);
    world.stop().await;
}

/// Longer than the claim, which must therefore be renewed: nobody else takes the entry.
async fn a_claim_outlives_a_slow_gateway(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("a")]).await;
    let slow = Mood::Slow(Duration::from_secs(14));
    let mut world = installation.start(&source.connection(), slow).await;
    world.add_instance();
    until("it is stored", async || installation.messages().await == 1).await;
    until("it is settled", async || source.left().await == 0).await;
    let health = world.instances.iter().map(|instance| instance.health());
    let (accepted, duplicates) = health.fold((0, 0), |(accepted, duplicates), health| {
        (
            accepted + health[0].accepted,
            duplicates + health[0].duplicates,
        )
    });
    assert_eq!((accepted, duplicates), (1, 0));
    world.stop().await;
}

/// With `appendfsync always` nothing that Redis has confirmed is lost, the mark of the stream included.
async fn a_crash_of_redis(source: &Redis) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let slow = Mood::Slow(Duration::from_millis(20));
    let world = installation.start(&source.connection(), slow).await;
    source.publish(&messages("m", 400)).await;
    until("some are stored", async || {
        installation.messages().await > 50
    })
    .await;
    source.crash().await;
    until("all are stored", async || {
        installation.messages().await >= 400
    })
    .await;
    until("the stream is empty", async || source.left().await == 0).await;
    installation.assert_consistent(400).await;
    world.stop().await;
}

/// A node of a cluster that sends everybody to another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_is_never_followed() {
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = other.local_addr().unwrap();
    let node = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = node.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = node.accept().await {
            tokio::spawn(async move {
                let mut bytes = vec![0; 4096];
                while let Ok(count @ 1..) = stream.read(&mut bytes).await {
                    let said = String::from_utf8_lossy(&bytes[..count]).into_owned();
                    for command in said.split('*').skip(1) {
                        let is_setup = ["AUTH", "SELECT", "CLIENT", "HELLO"]
                            .iter()
                            .any(|word| command.contains(word));
                        let answer = match is_setup {
                            true => "+OK\r\n".to_owned(),
                            false => format!("-MOVED 1 {target}\r\n"),
                        };
                        stream.write_all(answer.as_bytes()).await.unwrap();
                    }
                }
            });
        }
    });
    let installation = Installation::create().await;
    let connection = Connection {
        kind: "redis_stream",
        settings: json!({
            "host": "127.0.0.1", "port": port, "tls": "none", "stream": STREAM, "group": GROUP,
            "allow_internal_destination": true,
        }),
        password: None,
    };
    let world = installation.start(&connection, Mood::Normal).await;
    until("it is reported", async || {
        let problem = world.health().problem;
        problem.is_some_and(|text| text.contains("another node of the Redis cluster"))
    })
    .await;
    let contacted = tokio::time::timeout(Duration::from_millis(500), other.accept()).await;
    assert!(contacted.is_err());
    world.stop().await;
}
