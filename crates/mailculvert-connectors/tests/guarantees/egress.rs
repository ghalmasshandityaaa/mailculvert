//! No source connects to an address that the policy does not permit.

use std::time::Duration;

use mailculvert_app::{
    ports::TestStatus,
    sources::{SourceKinds, StoredSource},
};
use serde_json::json;
use tokio::{net::TcpListener, time::timeout};

use crate::world::{Connection, Installation, Mood, assert_no_canary};

fn connection(kind: &'static str, host: &str, port: u16) -> Connection {
    let mut settings = json!({ "host": host, "port": port, "tls": "verify", "username": "canary" });
    let more = match kind {
        "rabbitmq" => json!({ "queue": "mail" }),
        "nats" => json!({ "subject": "mail" }),
        "jetstream" => json!({ "stream": "MAIL", "consumer": "gateway" }),
        "kafka" => json!({ "topic": "mail", "group": "gateway" }),
        "redis_stream" => json!({ "stream": "mail", "group": "gateway" }),
        "sqs" => json!({
            "region": "eu-central-1", "account": "1", "queue": "mail", "access_key_id": "canary",
        }),
        "mqtt" => json!({ "client_id": "gateway", "topic": "mail" }),
        _ => json!({ "database": "shop", "table": "mail_outbox" }),
    };
    for (name, value) in more.as_object().unwrap() {
        settings[name] = value.clone();
    }
    Connection {
        kind,
        settings,
        password: Some("canary".to_owned()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_address_without_an_allowance_is_never_contacted() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let installation = Installation::create().await;
    for kind in [
        "rabbitmq",
        "postgres_outbox",
        "mysql_outbox",
        "nats",
        "jetstream",
        "mqtt",
        "kafka",
        "redis_stream",
        "sqs",
    ] {
        for host in ["127.0.0.1", "localhost", "2130706433", "::ffff:127.0.0.1"] {
            let connection = connection(kind, host, port);
            let world = installation.start(&connection, Mood::Normal).await;
            let test = async |connection: &Connection| {
                let stored = StoredSource {
                    record: connection.record(),
                    secrets: connection.secrets(),
                };
                let steps = world.instances[0].test(stored).await.unwrap();
                assert_no_canary(&format!("{steps:?}"));
                assert_eq!(steps[0].status, TestStatus::Failed);
                steps[0].detail.clone()
            };
            let problem = test(&connection).await;
            assert!(
                problem.contains("no instance administrator has allowed"),
                "{kind} {host}: {problem}"
            );
            // Neither the test nor the running source.
            let contacted = timeout(Duration::from_millis(300), listener.accept()).await;
            assert!(contacted.is_err(), "{kind} {host}");

            // No allowance makes an unencrypted connection to a public address possible.
            let public = connection_to_public(kind);
            let problem = test(&public).await;
            assert!(
                problem.starts_with("a connection without encryption"),
                "{problem}"
            );
            world.stop().await;
        }
        // The same source reaches the listener once it is allowed, so the test above means something.
        let allowed =
            connection(kind, "127.0.0.1", port).with("allow_internal_destination", json!(true));
        let world = installation.start(&allowed, Mood::Normal).await;
        let contacted = timeout(Duration::from_secs(10), listener.accept()).await;
        assert!(contacted.is_ok(), "{kind}");
        // Stops in time, although the server never answers.
        world.instances[0]
            .shutdown(Duration::from_millis(200))
            .await;
        while timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_ok()
        {}
    }
}

fn connection_to_public(kind: &'static str) -> Connection {
    connection(kind, "8.8.8.8", 5432)
        .with("tls", json!("none"))
        .with("allow_internal_destination", json!(true))
}
