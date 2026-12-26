//! NATS JetStream against nats-server, the gateway over TLS. Also starts the server for NATS Core.

use std::{collections::HashMap, sync::Mutex, time::Duration};

use async_nats::{
    HeaderMap,
    jetstream::{self, consumer::pull, stream},
};
use mailculvert_app::{
    ports::{BoxFuture, TestStatus},
    sources::{SourceKinds, SourceState, StoredSource},
};
use mailculvert_domain::error::ErrorCode;
use serde_json::{Value, json};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};

use crate::{
    kit::{Harness, message},
    rabbitmq::certificate,
    relay::limit,
    scenarios,
    world::{CANARY, Connection, Installation, Mood, assert_clean_logs, assert_no_canary, until},
};

const PASSWORD: &str = "canary-broker-password";
const STREAM: &str = "MAIL";
const REFUSED: &str = "REFUSED";
const CONSUMER: &str = "gateway";
const ACK_WAIT: Duration = Duration::from_secs(5);
/// TLS for who asks for it, on the same port. The second account may disconnect others.
const CONFIGURATION: &str = r#"port: 4222
server_name: test
max_payload: 8MB
jetstream { store_dir: "/data" }
tls { cert_file: "/cert.pem", key_file: "/key.pem" }
allow_non_tls: true
accounts {
  APP { jetstream: enabled, users: [ { user: shop, password: canary-broker-password } ] }
  SYS { users: [ { user: sys, password: sys } ] }
}
system_account: SYS
"#;

pub struct Server {
    _container: ContainerAsync<GenericImage>,
    pub port: u16,
    /// PEM, for 127.0.0.1.
    pub certificate: String,
}

impl Server {
    pub async fn start() -> Self {
        let (certificate, key) = certificate();
        let container = GenericImage::new("nats", "2-alpine")
            .with_exposed_port(4222.tcp())
            .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
            .with_copy_to("/cert.pem", certificate.clone().into_bytes())
            .with_copy_to("/key.pem", key.into_bytes())
            .with_copy_to("/test.conf", CONFIGURATION.as_bytes().to_vec())
            .with_cmd(["nats-server", "-c", "/test.conf"])
            .with_host_config_modifier(limit(256))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(4222).await.unwrap();
        Self {
            _container: container,
            port,
            certificate,
        }
    }

    /// For the application, without encryption.
    pub async fn client(&self) -> async_nats::Client {
        self.client_of("shop", PASSWORD).await
    }

    async fn client_of(&self, user: &str, password: &str) -> async_nats::Client {
        let options =
            async_nats::ConnectOptions::with_user_and_password(user.into(), password.into());
        options
            .connect(format!("127.0.0.1:{}", self.port))
            .await
            .unwrap()
    }

    pub fn connection(&self, kind: &'static str, more: Value) -> Connection {
        let mut settings = json!({
            "host": "127.0.0.1", "port": self.port, "tls": "verify", "username": "shop",
            "certificate_authorities": self.certificate, "allow_internal_destination": true,
        });
        for (name, value) in more.as_object().unwrap() {
            settings[name] = value.clone();
        }
        Connection {
            kind,
            settings,
            password: Some(PASSWORD.to_owned()),
        }
    }

    /// Ends every connection that the gateway has.
    pub async fn disconnect_gateway(&self) {
        let system = self.client_of("sys", "sys").await;
        let answer = system
            .request("$SYS.REQ.SERVER.PING.CONNZ", "{}".into())
            .await
            .unwrap();
        let answer: Value = serde_json::from_slice(&answer.payload).unwrap();
        let server = answer["server"]["id"].as_str().unwrap();
        for connection in answer["data"]["connections"].as_array().unwrap() {
            if connection["name"] == "mailculvert" {
                let subject = format!("$SYS.REQ.SERVER.{server}.KICK");
                let order = json!({ "cid": connection["cid"] }).to_string();
                system.request(subject, order.into()).await.unwrap();
            }
        }
    }
}

struct JetStream {
    server: Server,
    context: jetstream::Context,
    /// Where each name was published last.
    sequences: Mutex<HashMap<String, u64>>,
}

fn consumer(policy: jetstream::consumer::DeliverPolicy) -> pull::Config {
    pull::Config {
        durable_name: Some(CONSUMER.to_owned()),
        deliver_policy: policy,
        ack_wait: ACK_WAIT,
        max_deliver: -1,
        ..pull::Config::default()
    }
}

impl JetStream {
    async fn start() -> Self {
        let server = Server::start().await;
        let context = jetstream::new(server.client().await);
        Self {
            server,
            context,
            sequences: Mutex::default(),
        }
    }

    async fn declare(&self) {
        for (name, subject) in [(STREAM, "mail"), (REFUSED, "refused")] {
            let _ = self.context.delete_stream(name).await;
            let config = stream::Config {
                name: name.to_owned(),
                subjects: vec![subject.to_owned()],
                ..stream::Config::default()
            };
            self.context.create_stream(config).await.unwrap();
        }
        self.declare_consumer(consumer(jetstream::consumer::DeliverPolicy::All))
            .await;
        self.sequences.lock().unwrap().clear();
    }

    async fn declare_consumer(&self, config: pull::Config) {
        let stream = self.context.get_stream(STREAM).await.unwrap();
        let _ = stream.delete_consumer(CONSUMER).await;
        stream.create_consumer(config).await.unwrap();
    }

    async fn send(&self, headers: HeaderMap, body: &str) -> u64 {
        let body = body.to_owned().into();
        let sent = self.context.publish_with_headers("mail", headers, body);
        sent.await.unwrap().await.unwrap().sequence
    }

    async fn info(&self) -> jetstream::consumer::Info {
        let stream = self.context.get_stream(STREAM).await.unwrap();
        stream.consumer_info(CONSUMER).await.unwrap()
    }

    /// Takes the refused messages out and returns them.
    async fn take_refused(&self) -> Vec<(HeaderMap, Vec<u8>)> {
        let mut stream = self.context.get_stream(REFUSED).await.unwrap();
        let state = stream.info().await.unwrap().state.clone();
        let mut taken = Vec::new();
        if state.messages > 0 {
            for sequence in state.first_sequence..=state.last_sequence {
                let found = stream.get_raw_message(sequence).await.unwrap();
                taken.push((found.headers, found.payload.to_vec()));
            }
            stream.purge().await.unwrap();
        }
        taken
    }

    fn connection_with(&self, dead_letters: Option<&str>) -> Connection {
        let mut more = json!({ "stream": STREAM, "consumer": CONSUMER });
        if let Some(subject) = dead_letters {
            more["dead_letter_subject"] = json!(subject);
        }
        self.server.connection("jetstream", more)
    }
}

impl Harness for JetStream {
    fn connection(&self) -> Connection {
        self.connection_with(Some("refused"))
    }

    fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
        Box::pin(self.declare())
    }

    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            // The client lets only some thousand publishes wait for their confirmation.
            for batch in messages.chunks(1000) {
                let mut confirmations = Vec::with_capacity(batch.len());
                for (name, body) in batch {
                    let body = body.clone().into();
                    let sent = self.context.publish("mail", body).await.unwrap();
                    confirmations.push((name, sent));
                }
                for (name, sent) in confirmations {
                    let sequence = sent.await.unwrap().sequence;
                    self.sequences
                        .lock()
                        .unwrap()
                        .insert(name.clone(), sequence);
                }
            }
        })
    }

    /// A new consumer that starts at the message delivers it again, under the same sequence.
    fn deliver_again<'a>(&'a self, message: &'a (String, String)) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let start_sequence = self.sequences.lock().unwrap()[&message.0];
            let policy = jetstream::consumer::DeliverPolicy::ByStartSequence { start_sequence };
            self.declare_consumer(consumer(policy)).await;
        })
    }

    fn left(&self) -> BoxFuture<'_, u64> {
        Box::pin(async {
            let info = self.info().await;
            info.num_pending + info.num_ack_pending as u64
        })
    }

    fn refused(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async {
            let taken = self.take_refused().await;
            let codes = taken.iter().map(|(headers, _)| {
                let code = headers.get("mailculvert-refusal").unwrap();
                code.as_str().to_owned()
            });
            codes.collect()
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.server.disconnect_gateway())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jetstream() {
    scenarios::run(&JetStream::start().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jetstream_ten_thousand_with_crashes() {
    scenarios::ten_thousand(&JetStream::start().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_particular_to_jetstream() {
    let source = JetStream::start().await;
    weak_connections(&source).await;
    progress_keeps_a_slow_message(&source).await;
    a_stream_made_again_is_another_one(&source).await;
    envelope_and_refusal_without_a_dead_letter_subject(&source).await;
    a_refused_copy_keeps_the_message(&source).await;
    assert_clean_logs();
}

async fn weak_connections(source: &JetStream) {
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
    let test = async |connection: &Connection| {
        let stored = StoredSource {
            record: connection.record(),
            secrets: connection.secrets(),
        };
        let steps = world.instances[0].test(stored).await.unwrap();
        assert_no_canary(&format!("{steps:?}"));
        let failed = steps
            .into_iter()
            .find(|step| step.status == TestStatus::Failed);
        failed.map(|step| step.detail)
    };
    assert_eq!(test(&good).await, None);
    for (bad, expected) in [
        (wrong_password, "the sign-in to NATS failed"),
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
            good.clone().with("stream", json!("NOWHERE")),
            "the stream cannot be used",
        ),
        (
            good.clone().with("consumer", json!("nobody")),
            "the consumer cannot be used",
        ),
        (
            good.clone().with("dead_letter_subject", json!("nowhere")),
            "no other stream stores",
        ),
        (
            good.clone().with("dead_letter_subject", json!("mail")),
            "no other stream stores",
        ),
    ] {
        let problem = test(&bad).await.unwrap();
        assert!(problem.starts_with(expected), "{problem}");
    }
    let limited = pull::Config {
        max_deliver: 20,
        ..consumer(jetstream::consumer::DeliverPolicy::All)
    };
    source.declare_consumer(limited).await;
    let problem = test(&good).await.unwrap();
    assert!(problem.contains("max_deliver -1"), "{problem}");
    // Nothing was taken.
    assert_eq!(source.info().await.num_pending, 1);
    world.stop().await;
}

async fn progress_keeps_a_slow_message(source: &JetStream) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("a")]).await;
    let mood = Mood::Slow(ACK_WAIT * 2 + Duration::from_secs(1));
    let world = installation.start(&source.connection(), mood).await;
    until("it is stored", async || installation.messages().await == 1).await;
    until("it is acknowledged", async || source.left().await == 0).await;
    assert_eq!(source.info().await.num_redelivered, 0);
    assert_eq!(world.health().duplicates, 0);
    world.stop().await;
}

async fn a_stream_made_again_is_another_one(source: &JetStream) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("a")]).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("it is stored", async || installation.messages().await == 1).await;
    // Sequence 1 once more, with another message.
    source.declare().await;
    source.publish(&[message("b")]).await;
    assert_eq!(source.sequences.lock().unwrap()["b"], 1);
    until("it is stored too", async || {
        installation.messages().await == 2
    })
    .await;
    until("the stream is empty", async || source.left().await == 0).await;
    world.stop().await;
}

async fn envelope_and_refusal_without_a_dead_letter_subject(source: &JetStream) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let envelope = json!({
        "version": "v1", "sender": "shop@example.com", "recipients": ["ann@example.net"],
    });
    let mut headers = HeaderMap::new();
    headers.insert("mailculvert-envelope", envelope.to_string());
    let mime =
        "From: shop@example.com\r\nMessage-ID: <1@example.com>\r\nSubject: canary\r\n\r\nHello\r\n";
    source.send(headers, mime).await;
    source.send(HeaderMap::new(), "canary, not JSON").await;
    let world = installation
        .start(&source.connection_with(None), Mood::Normal)
        .await;
    until("one is refused", async || world.health().refused == 1).await;
    until("one is stored", async || installation.messages().await == 1).await;
    until("the stream is empty", async || source.left().await == 0).await;
    {
        let quarantined = world.journal.quarantined.lock().unwrap();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].code, ErrorCode::ValidationFailed);
        assert!(quarantined[0].position.is_some());
    }
    assert_eq!(world.health().loss, None);
    // Measured from time to time.
    until("nothing waits any more", async || {
        world.health().lag.unwrap_or(0) == 0
    })
    .await;
    world.stop().await;
}

async fn a_refused_copy_keeps_the_message(source: &JetStream) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let mut headers = HeaderMap::new();
    headers.insert("Nats-Msg-Id", "first");
    headers.insert("x-order", "1001");
    source.send(headers, "canary, not JSON").await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("it is refused", async || world.health().refused == 1).await;
    until("the stream is empty", async || source.left().await == 0).await;
    world.stop().await;
    let refused = source.take_refused().await;
    let [(headers, body)] = refused.as_slice() else {
        panic!("{} copies", refused.len());
    };
    assert_eq!(body, b"canary, not JSON");
    assert_eq!(headers.get("x-order").map(|v| v.as_str()), Some("1001"));
    // A second copy, after a crash before the acknowledgement, would be dropped by this.
    let id = headers.get("Nats-Msg-Id").unwrap().as_str();
    assert!(id.starts_with("[\"MAIL\""), "{id}");
}
