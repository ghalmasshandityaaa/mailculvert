//! Kafka 4.3 with its new group protocol and Kafka 3.9 with the classic one, over TLS with SCRAM.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use krafka::{
    Kafka, Record,
    admin::{
        AdminClient, AlterConsumerGroupOffsetsOptions, ConsumerGroupLagOptions,
        CreateTopicsOptions, DeleteTopicsOptions, DescribeClusterOptions,
        DescribeConsumerGroupsOptions, NewTopic,
    },
    consumer::{AutoOffsetReset, TopicPartition},
};
use mailculvert_app::{
    ports::{BoxFuture, TestStatus},
    sources::{SourceKinds, SourceState, StoredSource},
};
use mailculvert_domain::error::ErrorCode;
use serde_json::json;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ExecCommand, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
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
const PARTITIONS: i32 = 4;
const KAFKA_4: &str = "4.3.1";
const KAFKA_3: &str = "3.9.1";

struct Broker {
    _container: ContainerAsync<GenericImage>,
    /// The gateway's way in, which the broker announces.
    secure: Relay,
    /// The application's, without encryption.
    app: Kafka,
    admin: AdminClient,
    certificate: String,
    round: AtomicU32,
}

fn configuration(app: u16, secure: u16) -> String {
    format!(
        "process.roles=broker,controller
node.id=1
controller.quorum.voters=1@localhost:29093
listeners=APP://:9092,SECURE://:9093,BROKER://:19092,CONTROLLER://:29093
advertised.listeners=APP://127.0.0.1:{app},SECURE://127.0.0.1:{secure},BROKER://localhost:19092
listener.security.protocol.map=APP:PLAINTEXT,SECURE:SASL_SSL,BROKER:PLAINTEXT,CONTROLLER:PLAINTEXT
inter.broker.listener.name=BROKER
controller.listener.names=CONTROLLER
listener.name.secure.sasl.enabled.mechanisms=SCRAM-SHA-512
listener.name.secure.scram-sha-512.sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required;
ssl.keystore.type=PEM
ssl.keystore.location=/server.pem
log.dirs=/tmp/kraft-combined-logs
offsets.topic.replication.factor=1
offsets.topic.num.partitions=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
message.max.bytes=4194304
replica.fetch.max.bytes=4194304
auto.create.topics.enable=false
"
    )
}

/// How soon the broker gives up a member that is gone. The gateway asks for 10 seconds, but in the new
/// protocol the broker decides, and its default is 45.
const NEW_PROTOCOL: &str = "group.consumer.session.timeout.ms=10000
group.consumer.min.session.timeout.ms=10000
group.consumer.heartbeat.interval.ms=1000
group.consumer.min.heartbeat.interval.ms=1000
";

impl Broker {
    async fn start(version: &str) -> Self {
        let (certificate, key) = certificate();
        let secure = Relay::start().await;
        let app = Relay::start().await;
        let mut properties = configuration(app.port, secure.port);
        if version == KAFKA_4 {
            properties.push_str(NEW_PROTOCOL);
        }
        let container = GenericImage::new("apache/kafka", version)
            .with_exposed_port(9092.tcp())
            .with_exposed_port(9093.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Kafka Server started"))
            .with_copy_to(
                "/mnt/shared/config/server.properties",
                properties.into_bytes(),
            )
            .with_copy_to("/server.pem", format!("{key}{certificate}").into_bytes())
            .with_env_var("KAFKA_HEAP_OPTS", "-Xmx400m -Xms256m")
            .with_host_config_modifier(limit(1200))
            .with_startup_timeout(STARTUP)
            .start()
            .await
            .unwrap();
        app.lead_to(container.get_host_port_ipv4(9092).await.unwrap());
        secure.lead_to(container.get_host_port_ipv4(9093).await.unwrap());
        let credentials = format!("SCRAM-SHA-512=[password={PASSWORD}]");
        let mut created = container
            .exec(ExecCommand::new([
                "/opt/kafka/bin/kafka-configs.sh",
                "--bootstrap-server",
                "localhost:19092",
                "--alter",
                "--add-config",
                credentials.as_str(),
                "--entity-type",
                "users",
                "--entity-name",
                "shop",
            ]))
            .await
            .unwrap();
        let said = String::from_utf8(created.stdout_to_vec().await.unwrap()).unwrap();
        assert!(said.contains("Completed"), "{said}");
        let app = Kafka::builder(format!("127.0.0.1:{}", app.port)).connect();
        let app = app.await.unwrap();
        Self {
            _container: container,
            secure,
            admin: app.admin(),
            app,
            certificate,
            round: AtomicU32::new(0),
        }
    }

    /// Every scenario has topics and a group of its own, because deleting them takes Kafka a while.
    fn topic(&self) -> String {
        format!("mail-{}", self.round.load(Ordering::SeqCst))
    }

    fn refusals(&self) -> String {
        format!("{}-refused", self.topic())
    }

    fn group(&self) -> String {
        format!("gateway-{}", self.round.load(Ordering::SeqCst))
    }

    async fn create_topic(&self, name: &str, partitions: i32) {
        let topic = NewTopic::new(name, partitions, 1).unwrap();
        let created = self
            .admin
            .create_topics([topic], CreateTopicsOptions::default());
        for (_, result) in created.await.unwrap() {
            result.unwrap();
        }
    }

    async fn delete_topic(&self, name: &str) {
        let deleted = self
            .admin
            .delete_topics([name], DeleteTopicsOptions::default());
        for (_, result) in deleted.await.unwrap() {
            result.unwrap();
        }
    }

    async fn send(&self, records: Vec<Record>) {
        let producer = self.app.producer().build().await.unwrap();
        let mut sent = Vec::with_capacity(records.len());
        for record in records {
            sent.push(producer.enqueue(record).await.unwrap());
        }
        for sent in sent {
            assert!(sent.await.unwrap().is_persisted());
        }
        producer.close().await.unwrap();
    }

    /// Partition, committed offset and end.
    async fn offsets(&self) -> Vec<(i32, i64, i64)> {
        let topic = self.topic();
        let partitions = (0..PARTITIONS).map(|n| TopicPartition::new(&topic, n));
        let options = ConsumerGroupLagOptions::default().partitions(partitions.collect::<Vec<_>>());
        let lag = self
            .admin
            .consumer_group_lag(self.group(), options)
            .await
            .unwrap();
        let lag = lag.into_iter().map(|(partition, lag)| {
            let lag = lag.unwrap();
            let committed = lag.committed_offset.unwrap_or(0);
            (partition.partition, committed, lag.end_offset)
        });
        lag.collect()
    }

    async fn members(&self) -> usize {
        let group = self.group();
        let options = DescribeConsumerGroupsOptions::default();
        let known = self.admin.describe_consumer_groups([&group], options);
        match known.await.unwrap().remove(&group) {
            Some(Ok(group)) => group.members.len(),
            _ => 0,
        }
    }

    /// All records of the topic for refused messages.
    async fn take_refused(&self) -> Vec<krafka::ConsumerRecord> {
        let reader = self
            .app
            .consumer_without_group()
            .auto_offset_reset(AutoOffsetReset::Earliest)
            .build()
            .await
            .unwrap();
        let topic = self.refusals();
        reader.assign(&topic, vec![0]).await.unwrap();
        let (_, end) = reader.fetch_watermarks(&topic, 0).await.unwrap();
        let mut taken = Vec::new();
        while (taken.len() as i64) < end {
            taken.extend(reader.poll(Duration::from_secs(1)).await.unwrap());
        }
        reader.close().await.unwrap();
        taken
    }
}

impl Harness for Broker {
    fn connection(&self) -> Connection {
        Connection {
            kind: "kafka",
            settings: json!({
                "host": "127.0.0.1", "port": self.secure.port, "tls": "verify", "username": "shop",
                "certificate_authorities": self.certificate, "topic": self.topic(),
                "group": self.group(), "dead_letter_topic": self.refusals(),
                "allow_internal_destination": true,
            }),
            password: Some(PASSWORD.to_owned()),
        }
    }

    fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
        Box::pin(async {
            self.round.fetch_add(1, Ordering::SeqCst);
            self.create_topic(&self.topic(), PARTITIONS).await;
            self.create_topic(&self.refusals(), 1).await;
        })
    }

    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let topic = self.topic();
            let records = messages.iter().zip(0..).map(|((name, body), n)| {
                Record::new(&topic, body.clone())
                    .key(name.clone())
                    .partition(n % PARTITIONS)
            });
            self.send(records.collect()).await;
        })
    }

    /// Kafka does this only from a committed offset, and lets it be set back only while the group has no
    /// member. So the gateway is cut off until the broker gives it up, as in a long network failure.
    fn deliver_again<'a>(&'a self, (name, _): &'a (String, String)) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.secure.block(true);
            while self.members().await > 0 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            // The last message of partition 0: the scenarios have sent only this one.
            assert_eq!(name, "a");
            let back = [(TopicPartition::new(self.topic(), 0), 0)];
            let options = AlterConsumerGroupOffsetsOptions::default();
            let altered = self
                .admin
                .alter_consumer_group_offsets(self.group(), back, options);
            for (_, result) in altered.await.unwrap() {
                result.unwrap();
            }
            self.secure.block(false);
        })
    }

    fn left(&self) -> BoxFuture<'_, u64> {
        Box::pin(async {
            let offsets = self.offsets().await;
            offsets
                .iter()
                .map(|(_, committed, end)| (end - committed) as u64)
                .sum()
        })
    }

    fn refused(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async {
            let taken = self.take_refused().await;
            let code = |record: &krafka::ConsumerRecord| {
                record
                    .headers
                    .get_str("x-mailculvert-refusal")
                    .unwrap()
                    .to_owned()
            };
            taken.iter().map(code).collect()
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async { self.secure.cut() })
    }

    fn settles_in_order(&self) -> bool {
        true
    }
}

mod containers {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kafka() {
        scenarios::run(&Broker::start(KAFKA_4).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kafka_with_the_classic_protocol() {
        scenarios::run(&Broker::start(KAFKA_3).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kafka_ten_thousand_with_crashes() {
        scenarios::ten_thousand(&Broker::start(KAFKA_4).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kafka_rebalances() {
        rebalances(&Broker::start(KAFKA_4).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kafka_rebalances_with_the_classic_protocol() {
        rebalances(&Broker::start(KAFKA_3).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_particular_to_kafka() {
        let source = Broker::start(KAFKA_4).await;
        weak_connections(&source).await;
        announced_brokers(&source).await;
        records_with_headers_and_keys(&source).await;
        without_a_dead_letter_topic(&source).await;
        a_missing_dead_letter_topic(&source).await;
        aborted_transactions(&source).await;
        a_topic_that_is_created_again(&source).await;
        assert_clean_logs();
    }
}

/// Instances come and go while they work, and one message cannot be stored for a while. At no moment does a
/// committed offset cover a message that is neither stored nor refused.
async fn rebalances(source: &Broker) {
    const MESSAGES: usize = 6000;
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&messages("m", MESSAGES)).await;
    let cluster = source
        .admin
        .describe_cluster(DescribeClusterOptions::default());
    let cluster = cluster.await.unwrap().cluster_id;
    let reader = source.app.consumer_without_group().build().await.unwrap();
    let topic = reader.fetch_metadata(Some(&source.topic())).await.unwrap();
    let topic_id = u128::from_be_bytes(topic.topics[0].topic_id).to_string();
    reader.close().await.unwrap();
    // The receipt of each message, by partition and offset.
    let receipt = |partition: i32, offset: i64| {
        let position = json!([cluster, source.topic(), topic_id, partition, offset, 0]).to_string();
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, position.as_bytes());
        let hex = digest.as_ref().iter().map(|byte| format!("{byte:02x}"));
        hex.collect::<String>()
    };
    let expected: HashMap<_, _> = (0..PARTITIONS)
        .flat_map(|partition| (0..MESSAGES as i64 / 4).map(move |offset| (partition, offset)))
        .map(|(partition, offset)| ((partition, offset), receipt(partition, offset)))
        .collect();
    let mut checks = 0;
    let mut check = async || {
        // In this order: what is committed first was stored before.
        let offsets = source.offsets().await;
        let sql = "SELECT position_sha256 FROM source_receipts WHERE submission_id IS NOT NULL";
        let stored = sqlx::query_scalar::<_, String>(sql).fetch_all(&installation.rows);
        let stored: HashSet<_> = stored.await.unwrap().into_iter().collect();
        for (partition, committed, _) in offsets {
            for offset in 0..committed {
                assert!(
                    stored.contains(&expected[&(partition, offset)]),
                    "{partition}: {committed} is committed, but {offset} is not stored"
                );
            }
        }
        checks += 1;
        stored.len()
    };
    // Message 401 is in partition 1 at offset 100. It fails less often than it takes to be refused.
    let mood = || Mood::FailFor("m401".to_owned());
    let mut world: World = installation.start(&source.connection(), mood()).await;
    world.add_instance();
    until("work has begun behind the one that fails", async || {
        check().await;
        world.instances[0].health()[0].retried + world.instances[1].health()[0].retried > 0
    })
    .await;
    world.set_mood(Mood::Slow(Duration::from_millis(200)));
    for round in 0..6 {
        let before = installation.messages().await;
        let joining = world.instances.len();
        world.add_instance();
        until("the new instance has taken work over", async || {
            check().await;
            let health = world.instances[joining].health();
            health.first().is_some_and(|health| health.accepted > 0)
        })
        .await;
        // In turn: an instance that leaves in good order, and one that is cut off.
        if round % 2 == 0 {
            world.instances[joining]
                .shutdown(Duration::from_secs(5))
                .await;
        } else {
            world.instances[joining].shutdown(Duration::ZERO).await;
            source.secure.cut();
        }
        println!(
            "round {round}: {before} stored before, {} after",
            installation.messages().await
        );
    }
    world.set_mood(Mood::Normal);
    // For as long as it goes on: a loaded machine takes longer than `until` waits.
    let mut stored = 0;
    while stored < MESSAGES {
        let before = stored;
        until("more are stored", async || {
            stored = check().await;
            stored > before
        })
        .await;
    }
    until("all are committed", async || source.left().await == 0).await;
    installation.assert_consistent(MESSAGES as i64).await;
    let share = world.instances.iter().filter_map(|instance| {
        let health = instance.health().into_iter().next()?;
        Some((health.accepted, health.duplicates))
    });
    let share: Vec<_> = share.collect();
    println!("{checks} checks; accepted and duplicates by instance: {share:?}");
    assert!(share.iter().all(|(accepted, _)| *accepted > 0));
    world.stop().await;
    assert!(source.refused().await.is_empty());
    assert_clean_logs();
}

/// The first thing that the connection test finds wrong.
async fn problem(world: &World, connection: &Connection) -> Option<String> {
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
}

async fn weak_connections(source: &Broker) {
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
    assert_eq!(problem(&world, &good).await, None);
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
            good.clone().with("topic", json!("nowhere")),
            "the topic cannot be used",
        ),
        (
            good.clone().with("dead_letter_topic", json!("nowhere")),
            "the topic for refused",
        ),
    ] {
        let found = problem(&world, &bad).await.unwrap();
        assert!(found.starts_with(expected), "{expected}: {found}");
    }
    assert_eq!(source.left().await, 1);
    world.stop().await;
}

/// The settings name a permitted address, and the cluster then announces another one.
async fn announced_brokers(source: &Broker) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("a")]).await;
    let door = Relay::start().await;
    door.lead_to(source._container.get_host_port_ipv4(9093).await.unwrap());
    let connection = source.connection().with("port", json!(door.port));
    let before = source.secure.accepted();
    let world = installation.start(&connection, Mood::Normal).await;
    until("it is reported", async || {
        let problem = world.health().problem;
        problem.is_some_and(|text| text.contains("names a broker at an address"))
    })
    .await;
    assert_eq!(source.secure.accepted(), before, "the broker was contacted");
    assert!(door.accepted() > 0);
    assert_eq!(installation.messages().await, 0);
    world.stop().await;
    let listed = connection.with(
        "brokers",
        json!(format!("127.0.0.1:{}", source.secure.port)),
    );
    let world = installation.start(&listed, Mood::Normal).await;
    until("it is stored", async || installation.messages().await == 1).await;
    world.stop().await;
}

async fn records_with_headers_and_keys(source: &Broker) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let envelope = json!({
        "version": "v1", "sender": "shop@example.com", "recipients": ["ann@example.net"],
    });
    let mime =
        "From: shop@example.com\r\nMessage-ID: <1@example.com>\r\nSubject: canary\r\n\r\nHello\r\n";
    let topic = source.topic();
    source
        .send(vec![
            Record::new(&topic, mime).header("mailculvert-envelope", envelope.to_string()),
            Record::new(&topic, "canary, not JSON")
                .key("order-1")
                .header("trace", "t1"),
            Record::tombstone(&topic, "order-2"),
        ])
        .await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("one is stored", async || installation.messages().await == 1).await;
    until("two are refused", async || world.health().refused == 2).await;
    until("all are committed", async || source.left().await == 0).await;
    let sql = "SELECT COUNT(*) FROM messages WHERE external_message_id = '<1@example.com>'";
    assert_eq!(installation.count(sql).await, 1);
    world.stop().await;
    let mut refused = source.take_refused().await;
    refused.sort_by_key(|record| record.key.clone());
    assert_eq!(refused.len(), 2);
    assert_eq!(refused[0].key_str(), Some("order-1"));
    assert_eq!(refused[0].value_str(), Some("canary, not JSON"));
    assert_eq!(refused[0].headers.get_str("trace"), Some("t1"));
    assert!(refused[0].headers.get_str("x-mailculvert-reason").is_some());
    assert!(refused[1].is_tombstone());
}

async fn without_a_dead_letter_topic(source: &Broker) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let bad = ("bad".to_owned(), "canary, not JSON".to_owned());
    source.publish(&[bad, message("good")]).await;
    let connection = source.connection().with("dead_letter_topic", json!(null));
    let world = installation.start(&connection, Mood::Normal).await;
    until("one is refused", async || world.health().refused == 1).await;
    until("all are committed", async || source.left().await == 0).await;
    assert_eq!(installation.messages().await, 1);
    {
        let quarantined = world.journal.quarantined.lock().unwrap();
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].code, ErrorCode::ValidationFailed);
        assert!(quarantined[0].position.is_some());
    }
    world.stop().await;
}

/// The message is not passed, the others are stored, and the dashboard says why.
async fn a_missing_dead_letter_topic(source: &Broker) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("it runs", async || {
        world.state() == Some(SourceState::Running)
    })
    .await;
    source.delete_topic(&source.refusals()).await;
    let topic = source.topic();
    let mut records = vec![Record::new(&topic, "canary, not JSON").partition(0)];
    records.extend((0..5).map(|n| {
        let body = document(&format!("m{n}")).to_string();
        Record::new(&topic, body).partition(0)
    }));
    source.send(records).await;
    until("the others are stored", async || {
        installation.messages().await == 5
    })
    .await;
    until("it is reported", async || {
        let problem = world.health().problem;
        problem.is_some_and(|text| text.contains("refused messages"))
    })
    .await;
    assert_eq!((source.left().await, world.health().refused), (6, 0));
    source.create_topic(&source.refusals(), 1).await;
    until("it is refused", async || world.health().refused == 1).await;
    until("all are committed", async || source.left().await == 0).await;
    world.stop().await;
    assert_eq!(source.refused().await, ["validation_failed"]);
}

async fn aborted_transactions(source: &Broker) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let producer = source.app.producer().build_transactional("shop").await;
    let producer = producer.unwrap();
    let topic = source.topic();
    for (name, is_kept) in [("canceled", false), ("kept", true)] {
        producer.begin().unwrap();
        let record = Record::new(&topic, document(name).to_string()).partition(0);
        assert!(producer.send(record).await.unwrap().is_persisted());
        if is_kept {
            producer.commit().await.unwrap();
        } else {
            producer.abort().await.unwrap();
        }
    }
    producer.close().await.unwrap();
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("one is stored", async || installation.messages().await == 1).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(installation.messages().await, 1);
    world.stop().await;
}

/// Its offsets start at 0 again, which must not make its messages look like the old ones.
async fn a_topic_that_is_created_again(source: &Broker) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&messages("m", 8)).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("all are stored", async || {
        installation.messages().await == 8
    })
    .await;
    until("all are committed", async || source.left().await == 0).await;
    source.delete_topic(&source.topic()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    source.create_topic(&source.topic(), PARTITIONS).await;
    source.publish(&messages("n", 8)).await;
    until("the new ones are stored", async || {
        installation.messages().await == 16
    })
    .await;
    assert_eq!(world.health().duplicates, 0);
    world.stop().await;
}
