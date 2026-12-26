//! MQTT 5 and 3.1.1 against Mosquitto, over TLS.
//!
//! Mosquitto has no way to ask how many messages a client still owes, so [`Harness::left`] reads its log:
//! what was published, less the `PUBACK`s and `PUBREC`s that the gateway sent.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    ports::{BoxFuture, TestStatus},
    sources::{SourceKinds, SourceState, StoredSource},
};
use mailculvert_domain::error::ErrorCode;
use rumqttc_v5::{
    self as v5, AckMode, BrokerSessionResumePolicy, QoS, mqttbytes::v5::PublishProperties,
};
use serde_json::{Value, json};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};

use crate::{
    kit::{Harness, document, message},
    rabbitmq::certificate,
    relay::limit,
    scenarios,
    world::{CANARY, Connection, Installation, Mood, assert_clean_logs, assert_no_canary, until},
};

const PASSWORD: &str = "canary-broker-password";
/// The gateway's.
const CLIENT_ID: &str = "gateway";
const TOPIC: &str = "mail/in";
const REFUSED: &str = "refused";
const KEY: &str = "mailculvert-idempotency-key";
const CONFIGURATION: &str = "allow_anonymous false
password_file /mosquitto/passwords
max_queued_messages 0
max_packet_size 8388608
log_dest stdout
log_type all
listener 1883
listener 8883
certfile /cert.pem
keyfile /key.pem
";

struct Mosquitto {
    container: ContainerAsync<GenericImage>,
    port: u16,
    encrypted: u16,
    certificate: String,
    /// The application, which publishes without encryption.
    app: v5::AsyncClient,
}

impl Mosquitto {
    async fn start() -> Arc<Self> {
        let (certificate, key) = certificate();
        let start = "mosquitto_passwd -b -c /mosquitto/passwords shop canary-broker-password \
                     && chown mosquitto /mosquitto/passwords && exec mosquitto -c /test.conf";
        let container = GenericImage::new("eclipse-mosquitto", "2")
            .with_exposed_port(1883.tcp())
            .with_exposed_port(8883.tcp())
            .with_wait_for(WaitFor::message_on_stdout(" running"))
            .with_copy_to("/cert.pem", certificate.clone().into_bytes())
            .with_copy_to("/key.pem", key.into_bytes())
            .with_copy_to("/test.conf", CONFIGURATION.as_bytes().to_vec())
            .with_cmd(["sh", "-c", start])
            .with_host_config_modifier(limit(256))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(1883).await.unwrap();
        let encrypted = container.get_host_port_ipv4(8883).await.unwrap();
        let (app, mut events) = client(options(port, "app"));
        tokio::spawn(async move {
            loop {
                if events.poll().await.is_err() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        });
        Arc::new(Self {
            container,
            port,
            encrypted,
            certificate,
            app,
        })
    }

    async fn publish(&self, topic: &str, qos: QoS, retain: bool, key: Option<&str>, body: &str) {
        let user_properties = key.map(|key| (KEY.to_owned(), key.to_owned()));
        let properties = PublishProperties {
            user_properties: user_properties.into_iter().collect(),
            ..PublishProperties::default()
        };
        self.publish_with(topic, qos, retain, properties, body)
            .await;
    }

    async fn publish_with(
        &self,
        topic: &str,
        qos: QoS,
        retain: bool,
        properties: PublishProperties,
        body: &str,
    ) {
        let options = v5::PublishOptions::new(qos)
            .retain(retain)
            .properties(properties);
        let sent = self
            .app
            .publish_tracked(topic, body.to_owned(), options)
            .await;
        sent.unwrap().wait_async().await.unwrap();
    }

    async fn log(&self) -> String {
        String::from_utf8_lossy(&self.container.stdout_to_vec().await.unwrap()).into_owned()
    }

    /// How often the gateway has taken responsibility for a message, as the broker saw it.
    async fn acknowledged(&self) -> u64 {
        let puback = format!("Received PUBACK from {CLIENT_ID} ");
        let pubrec = format!("Received PUBREC from {CLIENT_ID} ");
        let log = self.log().await;
        let lines = log.lines();
        lines
            .filter(|line| line.contains(&puback) || line.contains(&pubrec))
            .count() as u64
    }

    /// Connects under the gateway's ID, which the broker then takes from whoever has it. Acknowledges
    /// nothing. Returns once connected, or once subscribed.
    async fn as_gateway(&self, clean: bool, subscribe: Option<QoS>) {
        let mut options = options(self.port, CLIENT_ID);
        options.set_ack_mode(AckMode::Manual);
        options.set_clean_start(clean);
        if !clean {
            options.set_session_expiry_interval(Some(u32::MAX));
            // It only connects, or subscribes for the first time.
            options.set_broker_session_resume_policy(BrokerSessionResumePolicy::AllowBrokerOnly);
        }
        let (client, mut events) = client(options);
        if let Some(qos) = subscribe {
            client.subscribe(TOPIC, qos).await.unwrap();
        }
        loop {
            match events.poll().await.unwrap() {
                v5::Event::Incoming(v5::Packet::ConnAck(_)) if subscribe.is_none() => break,
                v5::Event::Incoming(v5::Packet::SubAck(_)) => break,
                _ => {}
            }
        }
    }

    /// Takes the retained messages below a topic, and removes them: topic and body.
    async fn take_retained(&self, below: &str) -> Vec<(String, Vec<u8>)> {
        let (reader, mut events) = client(options(self.port, "reader"));
        let filter = format!("{below}/#");
        reader.subscribe(filter, QoS::AtLeastOnce).await.unwrap();
        let mut taken = Vec::new();
        loop {
            let event = tokio::time::timeout(Duration::from_millis(500), events.poll()).await;
            let Ok(event) = event else { break };
            if let v5::Event::Incoming(v5::Packet::Publish(publish)) = event.unwrap() {
                let topic = String::from_utf8(publish.topic.to_vec()).unwrap();
                taken.push((topic, publish.payload.to_vec()));
            }
        }
        for (topic, _) in &taken {
            self.publish(topic, QoS::AtLeastOnce, true, None, "").await;
        }
        taken
    }

    fn connection(&self, version: &str, qos: &str) -> Connection {
        Connection {
            kind: "mqtt",
            settings: json!({
                "host": "127.0.0.1", "port": self.encrypted, "tls": "verify", "username": "shop",
                "certificate_authorities": self.certificate, "version": version,
                "client_id": CLIENT_ID, "topic": TOPIC, "qos": qos,
                "dead_letter_topic": REFUSED, "allow_internal_destination": true,
            }),
            password: Some(PASSWORD.to_owned()),
        }
    }
}

fn options(port: u16, id: &str) -> v5::MqttOptions {
    let mut options = v5::MqttOptions::new(id, ("127.0.0.1", port));
    options.set_credentials("shop", PASSWORD);
    options.set_incoming_packet_size_limit(v5::IncomingPacketSizeLimit::Unlimited);
    options
}

fn client(options: v5::MqttOptions) -> (v5::AsyncClient, v5::EventLoop) {
    v5::AsyncClient::builder(options)
        .unbounded()
        .try_build()
        .unwrap()
}

/// One source: a protocol version and a quality of service.
struct Source {
    broker: Arc<Mosquitto>,
    version: &'static str,
    qos: QoS,
    published: AtomicU64,
    /// Acknowledged before the last `clear`.
    before: AtomicU64,
}

impl Source {
    fn new(broker: &Arc<Mosquitto>, version: &'static str, qos: QoS) -> Self {
        Self {
            broker: Arc::clone(broker),
            version,
            qos,
            published: AtomicU64::new(0),
            before: AtomicU64::new(0),
        }
    }

    /// With the key where the version has room for it.
    fn keyed(&self, name: &str, body: &str) -> (PublishProperties, String) {
        let mut properties = PublishProperties::default();
        let mut body = body.to_owned();
        if self.version == "5" {
            properties.user_properties = vec![(KEY.to_owned(), name.to_owned())];
        } else if let Ok(Value::Object(mut document)) = serde_json::from_str(&body) {
            document.insert("idempotency_key".to_owned(), json!(name));
            body = Value::Object(document).to_string();
        }
        (properties, body)
    }
}

impl Harness for Source {
    fn connection(&self) -> Connection {
        let qos = (self.qos as u8).to_string();
        self.broker.connection(self.version, &qos)
    }

    /// A new session with the subscription: the broker keeps messages only for one that it knows.
    fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
        Box::pin(async {
            self.broker.as_gateway(true, None).await;
            self.broker.as_gateway(false, Some(self.qos)).await;
            self.broker.take_retained(REFUSED).await;
            self.published.store(0, Ordering::Relaxed);
            let acknowledged = self.broker.acknowledged().await;
            self.before.store(acknowledged, Ordering::Relaxed);
        })
    }

    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut confirmations = Vec::with_capacity(messages.len());
            for (name, body) in messages {
                let (properties, body) = self.keyed(name, body);
                let options = v5::PublishOptions::new(self.qos).properties(properties);
                let sent = self.broker.app.publish_tracked(TOPIC, body, options).await;
                confirmations.push(sent.unwrap());
            }
            for sent in confirmations {
                sent.wait_async().await.unwrap();
            }
            let count = messages.len() as u64;
            self.published.fetch_add(count, Ordering::Relaxed);
        })
    }

    /// As a producer does that saw no confirmation.
    fn deliver_again<'a>(&'a self, message: &'a (String, String)) -> BoxFuture<'a, ()> {
        self.publish(std::slice::from_ref(message))
    }

    fn left(&self) -> BoxFuture<'_, u64> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let acknowledged = self.broker.acknowledged().await;
            let since = acknowledged - self.before.load(Ordering::Relaxed);
            self.published.load(Ordering::Relaxed).saturating_sub(since)
        })
    }

    fn refused(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async {
            let taken = self.broker.take_retained(REFUSED).await;
            let codes = taken.iter().map(|(topic, _)| {
                let code = topic.split('/').nth(1).unwrap();
                code.to_owned()
            });
            codes.collect()
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.broker.as_gateway(false, None))
    }

    fn counts_deliveries(&self) -> bool {
        false
    }
}

async fn all_scenarios(version: &'static str, qos: QoS) {
    let broker = Mosquitto::start().await;
    scenarios::run(&Source::new(&broker, version, qos)).await;
}

async fn ten_thousand(version: &'static str, qos: QoS) {
    let broker = Mosquitto::start().await;
    scenarios::ten_thousand(&Source::new(&broker, version, qos)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_5_qos_1() {
    all_scenarios("5", QoS::AtLeastOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_5_qos_2() {
    all_scenarios("5", QoS::ExactlyOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_311_qos_1() {
    all_scenarios("3.1.1", QoS::AtLeastOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_311_qos_2() {
    all_scenarios("3.1.1", QoS::ExactlyOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_5_qos_1_ten_thousand_with_crashes() {
    ten_thousand("5", QoS::AtLeastOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_5_qos_2_ten_thousand_with_crashes() {
    ten_thousand("5", QoS::ExactlyOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_311_qos_1_ten_thousand_with_crashes() {
    ten_thousand("3.1.1", QoS::AtLeastOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mqtt_311_qos_2_ten_thousand_with_crashes() {
    ten_thousand("3.1.1", QoS::ExactlyOnce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_particular_to_mqtt() {
    let broker = Mosquitto::start().await;
    for version in ["5", "3.1.1"] {
        let source = Source::new(&broker, version, QoS::AtLeastOnce);
        weak_connections(&source).await;
        messages_without_a_key(&source).await;
        retained_messages_are_not_mail(&source).await;
        refused_messages(&source).await;
        a_message_above_every_limit(&source).await;
        qos_0_loses_and_says_so(&Source::new(&broker, version, QoS::AtMostOnce)).await;
    }
    what_only_mqtt_5_has(&broker).await;
    assert_clean_logs();
}

async fn running(world: &crate::world::World) {
    until("the source runs", async || {
        world.state() == Some(SourceState::Running)
    })
    .await;
}

async fn weak_connections(source: &Source) {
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
        (wrong_password, "the MQTT broker refused"),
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
            good.clone().with("topic", json!("a/#/b")),
            "topic: This is not",
        ),
        (
            good.clone().with("dead_letter_topic", json!("refused/#")),
            "dead_letter_topic",
        ),
        (good.clone().with("topic", json!("#")), "dead_letter_topic"),
    ] {
        let problem = test(&bad).await.unwrap();
        assert!(problem.starts_with(expected), "{problem}");
    }
    assert_eq!(source.left().await, 1);
    world.stop().await;
}

async fn messages_without_a_key(source: &Source) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let body = document("a").to_string();
    let broker = &source.broker;
    broker
        .publish(TOPIC, QoS::AtLeastOnce, false, None, &body)
        .await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("it is refused", async || world.health().refused == 1).await;
    assert_eq!(installation.messages().await, 0);
    world.stop().await;
    let refused = broker.take_retained(REFUSED).await;
    let [(topic, kept)] = refused.as_slice() else {
        panic!("{} copies", refused.len());
    };
    assert!(topic.starts_with("refused/validation_failed/"), "{topic}");
    assert_eq!(kept, body.as_bytes());

    // Accepted on purpose: the same bytes twice are then two messages.
    let accepting = source.connection().with("without_key", json!("accept"));
    let world = installation.start(&accepting, Mood::Normal).await;
    running(&world).await;
    for _ in 0..2 {
        broker
            .publish(TOPIC, QoS::AtLeastOnce, false, None, &body)
            .await;
    }
    until("both are stored", async || {
        installation.messages().await == 2
    })
    .await;
    world.stop().await;
}

async fn retained_messages_are_not_mail(source: &Source) {
    let installation = Installation::create().await;
    // No session yet, so that the subscription of the gateway is a new one.
    source.broker.as_gateway(true, None).await;
    let broker = &source.broker;
    let (properties, body) = source.keyed("old", &document("old").to_string());
    broker
        .publish_with(TOPIC, QoS::AtLeastOnce, true, properties, &body)
        .await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    running(&world).await;
    let (properties, body) = source.keyed("new", &document("new").to_string());
    broker
        .publish_with(TOPIC, QoS::AtLeastOnce, false, properties, &body)
        .await;
    until("the new one is stored", async || {
        installation.messages().await == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(installation.messages().await, 1);
    let health = world.health();
    assert_eq!((health.accepted, health.refused), (1, 0));
    world.stop().await;
    broker
        .publish(TOPIC, QoS::AtLeastOnce, true, None, "")
        .await;
}

async fn refused_messages(source: &Source) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source
        .publish(&[
            ("bad".to_owned(), "canary, not JSON".to_owned()),
            message("good"),
        ])
        .await;
    let connection = source.connection().with("dead_letter_topic", json!(null));
    let world = installation.start(&connection, Mood::Normal).await;
    until("one is refused", async || world.health().refused == 1).await;
    until("one is stored", async || installation.messages().await == 1).await;
    // With 3.1.1 the key was in the document, so this one has none.
    if source.version == "5" {
        until("nothing is owed", async || source.left().await == 0).await;
    }
    {
        let quarantined = world.journal.quarantined.lock().unwrap();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].code, ErrorCode::ValidationFailed);
    }
    assert_eq!(world.health().loss, None);
    world.stop().await;
}

/// The gateway of the tests takes packets of up to about 3 MiB.
async fn a_message_above_every_limit(source: &Source) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let huge = ("huge".to_owned(), "A".repeat(4 * 1024 * 1024));
    source.publish(&[huge, message("good")]).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    if source.version == "5" {
        // The broker knows the limit and does not send it.
        until("the good one is stored", async || {
            installation.messages().await == 1
        })
        .await;
        assert_eq!(world.state(), Some(SourceState::Running));
        world.stop().await;
        return;
    }
    until("the source stops", async || {
        let problem = world.health().problem;
        problem.is_some_and(|problem| problem.contains("larger than the gateway takes"))
    })
    .await;
    let connected = async || source.broker.log().await.matches(" as gateway ").count();
    let before = connected().await;
    assert!(before > 0);
    // Four times the longest pause before another connection.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(connected().await, before);
    assert_eq!(world.state(), Some(SourceState::Failing));

    // A new session no longer has it.
    source.clear(&installation).await;
    world.change(|record| record.paused = true);
    until("the source pauses", async || {
        world.state() == Some(SourceState::Paused)
    })
    .await;
    let before = installation.messages().await;
    world.change(|record| record.paused = false);
    running(&world).await;
    source.publish(&[message("later")]).await;
    until("it works again", async || {
        installation.messages().await == before + 1
    })
    .await;
    world.stop().await;
}

async fn qos_0_loses_and_says_so(source: &Source) {
    let installation = Installation::create().await;
    source.broker.as_gateway(true, None).await;
    let broker = &source.broker;
    let send = async |name: &str| {
        let (properties, body) = source.keyed(name, &document(name).to_string());
        broker
            .publish_with(TOPIC, QoS::AtMostOnce, false, properties, &body)
            .await;
    };
    let world = installation.start(&source.connection(), Mood::Normal).await;
    running(&world).await;
    let loss = world.health().loss.unwrap();
    assert!(loss.warning.contains("lost"), "{}", loss.warning);
    send("a").await;
    send("a").await;
    until("it is stored once", async || world.health().duplicates == 1).await;
    assert_eq!(installation.messages().await, 1);

    // Not delivered while the source is paused: lost, and nobody can count it.
    world.change(|record| record.paused = true);
    until("the source pauses", async || {
        world.state() == Some(SourceState::Paused)
    })
    .await;
    send("while-paused").await;
    world.change(|record| record.paused = false);
    running(&world).await;

    // More than the gateway holds while it cannot store: counted.
    world.set_mood(Mood::Fail(ErrorCode::StorageUnavailable));
    for n in 0..1500 {
        send(&format!("busy{n}")).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    world.set_mood(Mood::Normal);
    until("every message is stored or counted", async || {
        let lost = world.health().loss.unwrap().counted;
        lost > 0 && installation.messages().await as u64 + lost == 1 + 1500
    })
    .await;
    world.stop().await;
}

async fn what_only_mqtt_5_has(broker: &Arc<Mosquitto>) {
    let source = Source::new(broker, "5", QoS::AtLeastOnce);
    let installation = Installation::create().await;
    broker.as_gateway(true, None).await;
    let shared = source
        .connection()
        .with("topic", json!("$share/gateways/mail/in"));
    let world = installation.start(&shared, Mood::Normal).await;
    running(&world).await;
    let envelope = json!({
        "version": "v1", "sender": "shop@example.com", "recipients": ["ann@example.net"],
    });
    let properties = PublishProperties {
        user_properties: vec![
            (KEY.to_owned(), "raw".to_owned()),
            ("mailculvert-envelope".to_owned(), envelope.to_string()),
        ],
        ..PublishProperties::default()
    };
    let mime =
        "From: shop@example.com\r\nMessage-ID: <1@example.com>\r\nSubject: canary\r\n\r\nHello\r\n";
    broker
        .publish_with(TOPIC, QoS::AtLeastOnce, false, properties, mime)
        .await;
    until("it is stored", async || installation.messages().await == 1).await;
    let sql = "SELECT COUNT(*) FROM messages WHERE external_message_id = '<1@example.com>'";
    assert_eq!(installation.count(sql).await, 1);
    world.stop().await;
}
