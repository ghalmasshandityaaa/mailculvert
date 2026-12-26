//! Kafka topics, read by a consumer group.
//!
//! **Identity:** cluster ID, topic, partition and offset. The ID of the topic belongs to it, because a topic
//! that was deleted and created again starts at offset 0, and so does the leader epoch, because after an
//! unclean election an offset can be given to another message. A producer that sends a message twice makes two
//! messages; an `idempotency_key` tells that they are one. Kafka's idempotent producer avoids it for its own
//! retries.
//!
//! **Acknowledgement:** the committed offset of the partition, which settles everything before it. It is the
//! offset of the first message that is not finished, so a crash brings back some messages that were finished
//! behind that one, and their receipts are found. A refused message is written to the dead-letter topic by all
//! in-sync replicas before its offset can be passed.
//!
//! **Rebalance:** before a partition is given up, what is finished is committed, and all commits run under one
//! lock with that, so none follows for a partition that has another owner. Work on its messages stops within a
//! second. A partition that was lost without notice is dropped without a commit.
//!
//! **Egress:** see `tunnel`.

mod progress;
mod tunnel;

use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    fmt::Write,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use krafka::{
    Kafka, KrafkaError, ProxyConfig, Record,
    admin::{AdminClient, DescribeClusterOptions, ListConsumerGroupOffsetsOptions},
    auth::{AuthConfig, TlsConfig},
    consumer::{
        AutoOffsetReset, Consumer, ConsumerRebalanceListener, IsolationLevel, OffsetAndMetadata,
        PartitionAssignmentStrategy, TopicPartition,
    },
    error::ErrorCode as KafkaCode,
    producer::{Acks, Producer},
};
use mailculvert_app::{
    ports::{BoxFuture, TestStep},
    sources::StoredSource,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::{Egress, EgressError};
use tokio::sync::Notify;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    connectors::{Shared, step},
    message::ENVELOPE_ATTRIBUTE,
    runner::lock,
    settings::{Server, Settings, TLS_FAILED},
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};
use progress::Progress;
use tunnel::Tunnel;

const REFUSAL_CODE: &str = "x-mailculvert-refusal";
const REFUSAL_REASON: &str = "x-mailculvert-reason";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(20);
/// After a crash, other members get the partitions after this time. With the protocol of Kafka 4 the broker
/// decides instead.
const SESSION_TIMEOUT: Duration = Duration::from_secs(10);
/// The group does not wait longer than this for a member that has to give up partitions.
const POLL_LIMIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(500);
const FULL_POLL: Duration = Duration::from_millis(100);
/// Messages that finish within this time share a commit.
const COMMIT_PAUSE: Duration = Duration::from_millis(100);
/// Work on a partition that was taken away stops after a third of this.
const OWNERSHIP_CHECK: Duration = Duration::from_secs(3);
/// No more is read from a partition while so many messages wait for an unfinished one. A restart would deliver
/// all of them again.
const MAX_AHEAD: usize = 10_000;

const LOST: SourceError = SourceError::Failed("the connection to Kafka was lost");
/// The topic, the group or the cluster does not permit it, or the sign-in failed.
const NOT_PERMITTED: [i16; 4] = [29, 30, 31, 58];
const RECREATED: SourceError = SourceError::Failed("the topic was deleted and created again");
const ANNOUNCED: SourceError = SourceError::Failed(
    "the cluster names a broker at an address that is not permitted; brokers in your own network must be listed \
     in the settings and approved",
);

struct KafkaTopic {
    server: Server,
    /// Other brokers that may be internal.
    brokers: Vec<(String, u16)>,
    mechanism: String,
    username: Option<String>,
    password: Option<Secret<String>>,
    topic: Arc<str>,
    group: String,
    dead_letters: Option<Arc<str>>,
    prefetch: usize,
    limit: u64,
    egress: Egress,
    tunnel_password: String,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    let mechanism = settings.text("sasl")?;
    let signs_in = mechanism != "none";
    let invalid = SourceError::Settings {
        field: "brokers",
        problem: "This is a list such as kafka-1.internal:9093, kafka-2.internal:9093.",
    };
    let brokers = settings.optional("brokers")?.unwrap_or_default();
    let brokers = brokers.split(',').map(str::trim);
    let brokers = brokers.filter(|broker| !broker.is_empty()).map(|broker| {
        let (host, port) = broker.rsplit_once(':')?;
        Some((host.to_owned(), port.parse().ok()?))
    });
    let mut tunnel_password = String::with_capacity(64);
    for byte in shared.random::<32>() {
        let _ = write!(tunnel_password, "{byte:02x}");
    }
    Ok(Box::new(KafkaTopic {
        server: settings.server()?,
        brokers: brokers.collect::<Option<_>>().ok_or(invalid)?,
        mechanism,
        username: signs_in.then(|| settings.text("username")).transpose()?,
        password: signs_in.then(|| settings.secret("password")).transpose()?,
        topic: settings.text("topic")?.into(),
        group: settings.text("group")?,
        dead_letters: settings.optional("dead_letter_topic")?.map(Arc::from),
        prefetch: shared.at_once(&source.record),
        limit: shared.limit(&source.record),
        egress: shared.egress.clone(),
        tunnel_password,
    }))
}

/// Only the code: the texts name topics, groups and addresses.
fn failed(what: &'static str) -> impl Fn(KrafkaError) -> SourceError {
    move |error| match &error {
        KrafkaError::Broker { code, .. } if NOT_PERMITTED.contains(&code.to_i16()) => {
            SourceError::SignIn(what)
        }
        KrafkaError::Broker { code, .. } => SourceError::Refused(what, code.to_i16().to_string()),
        // Only TLS has a cause of this kind.
        KrafkaError::Auth {
            source: Some(cause),
            ..
        } if cause
            .source()
            .is_some_and(|cause| cause.is::<std::io::Error>()) =>
        {
            SourceError::Failed(TLS_FAILED)
        }
        KrafkaError::Auth { .. } => SourceError::SignIn("the sign-in failed"),
        _ => SourceError::Failed(what),
    }
}

/// The offsets belong to a membership that is ending or changing.
fn is_membership_change(error: &KrafkaError) -> bool {
    matches!(
        error,
        KrafkaError::IllegalState { .. }
            | KrafkaError::Broker {
                code: KafkaCode::UnknownMemberId
                    | KafkaCode::IllegalGeneration
                    | KafkaCode::RebalanceInProgress
                    | KafkaCode::FencedMemberEpoch
                    | KafkaCode::StaleMemberEpoch,
                ..
            }
    )
}

struct Connected {
    kafka: Kafka,
    tunnel: Tunnel,
    /// Host and port of the settings.
    server: (String, u16),
}

impl Connected {
    /// The policy's reason, if it has kept the client from a broker. A broker that is only down does not count.
    fn refusal(&self) -> Option<SourceError> {
        refusal(&self.tunnel, &self.server)
    }
}

fn refusal(tunnel: &Tunnel, (host, port): &(String, u16)) -> Option<SourceError> {
    let (to_host, to_port, error) = tunnel.failure()?;
    match error {
        EgressError::Unreachable(_) | EgressError::Unresolved | EgressError::LookupTimeout => None,
        _ if to_host == *host && to_port == *port => Some(error.into()),
        _ => Some(ANNOUNCED),
    }
}

impl KafkaTopic {
    async fn connect(&self) -> Outcome<Connected> {
        // Gives the reason without any connection.
        self.server.check(&self.egress).await?;
        let mut policy = self.server.policy(&self.egress)?;
        if self.server.allows_internal {
            for (host, port) in &self.brokers {
                policy = policy.allowing(host, *port)?;
            }
        }
        let password = self.tunnel_password.clone();
        let tunnel = Tunnel::open(policy, !self.server.encrypted, password.clone()).await;
        let tunnel = tunnel.map_err(|_| SourceError::Failed("no local port is free"))?;
        let host = match self.server.host.contains(':') && !self.server.host.starts_with('[') {
            true => format!("[{}]", self.server.host),
            false => self.server.host.clone(),
        };
        let proxy =
            ProxyConfig::with_credentials(tunnel.address.to_string(), tunnel::USER, password);
        let connecting = Kafka::builder(format!("{host}:{}", self.server.port))
            .client_id("mailculvert")
            .security(self.security())
            .connect_timeout(CONNECT_TIMEOUT)
            .request_timeout(REQUEST_TIMEOUT)
            .proxy(proxy)
            .connect();
        let server = (self.server.host.clone(), self.server.port);
        match connecting.await {
            Ok(kafka) => Ok(Connected {
                kafka,
                tunnel,
                server,
            }),
            Err(error) if error.is_authentication_error() => {
                Err(failed("the sign-in failed")(error))
            }
            Err(error) => {
                let reason = refusal(&tunnel, &server);
                let reason = reason.or(tunnel.failure().map(|(.., error)| error.into()));
                Err(reason.unwrap_or_else(|| failed("Kafka cannot be reached")(error)))
            }
        }
    }

    fn security(&self) -> AuthConfig {
        let username = self.username.as_deref().unwrap_or_default();
        let password = self.password.as_ref();
        let password = password.map_or("", |password| password.expose().as_str());
        let security = match self.mechanism.as_str() {
            "plain" => AuthConfig::sasl_plain(username, password),
            "scram-sha-256" => AuthConfig::sasl_scram_sha256(username, password),
            "scram-sha-512" => AuthConfig::sasl_scram_sha512(username, password),
            _ => AuthConfig::plaintext(),
        };
        if !self.server.encrypted {
            return security;
        }
        let mut tls = TlsConfig::new().with_native_roots();
        if let Some(authorities) = &self.server.authorities {
            tls = tls.with_ca_cert_pem(authorities.as_bytes());
        }
        security.with_tls(tls)
    }

    /// Fails unless the topics exist and the offsets of the group can be read. Returns the ID of the topic.
    async fn check(&self, kafka: &Kafka) -> Outcome<[u8; 16]> {
        // Without a group it reads nothing until it is told to.
        let reader = kafka.consumer_without_group().metrics_push(false).build();
        let reader = reader.await.map_err(failed("no consumer can be made"))?;
        let found = async {
            let missing = SourceError::Failed("the topic cannot be used");
            let topic = topic_id(&reader, &self.topic, true, missing).await?;
            if let Some(topic) = &self.dead_letters {
                let missing = SourceError::Failed("the topic for refused messages cannot be used");
                topic_id(&reader, topic, true, missing).await?;
            }
            Outcome::Ok(topic)
        };
        let found = found.await;
        let _ = reader.close().await;
        let topic_id = found?;
        let topic = TopicPartition::new(&*self.topic, 0);
        offsets(&kafka.admin(), &self.group, vec![topic]).await?;
        Ok(topic_id)
    }

    async fn consume(&self) -> Outcome<KafkaSession> {
        let connected = self.connect().await?;
        let result = self.join(&connected.kafka).await;
        match result {
            Ok((consumer, producer, group)) => Ok(KafkaSession::start(
                self, connected, consumer, producer, group,
            )),
            Err(error) => Err(connected.refusal().unwrap_or(error)),
        }
    }

    async fn join(
        &self,
        kafka: &Kafka,
    ) -> Outcome<(Arc<Consumer>, Option<Arc<Producer>>, Arc<Group>)> {
        let topic_id = self.check(kafka).await?;
        let admin = kafka.admin();
        let cluster = admin.describe_cluster(DescribeClusterOptions::default());
        let cluster = cluster
            .await
            .map_err(failed("the cluster does not say its ID"))?;
        let group = Arc::new(Group {
            name: self.group.clone(),
            topic: Arc::clone(&self.topic),
            topic_id,
            cluster_id: cluster.cluster_id,
            admin,
            consumer: OnceLock::new(),
            partitions: Mutex::default(),
            ready: Mutex::default(),
            failure: Mutex::default(),
            arrived: Notify::new(),
            taken: Notify::new(),
            finished: Notify::new(),
            committing: tokio::sync::Mutex::default(),
        });
        let consumer = kafka
            .consumer(&self.group)
            .enable_auto_commit(false)
            // A group without offsets has read nothing yet.
            .auto_offset_reset(AutoOffsetReset::Earliest)
            .isolation_level(IsolationLevel::ReadCommitted)
            .partition_assignment_strategy(PartitionAssignmentStrategy::CooperativeSticky)
            .session_timeout(SESSION_TIMEOUT)
            .max_poll_interval(POLL_LIMIT)
            .max_poll_records(self.prefetch)
            .max_buffered_records(Some(self.prefetch))
            .metrics_push(false)
            .rebalance_listener(Arc::clone(&group))
            .build();
        let consumer = Arc::new(consumer.await.map_err(failed("no consumer can be made"))?);
        let _ = group.consumer.set(Arc::downgrade(&consumer));
        let subscribed = consumer.subscribe([&*self.topic]).await;
        subscribed.map_err(failed("the topic cannot be read"))?;
        let producer = match self.dead_letters {
            None => None,
            Some(_) => {
                let producer = kafka
                    .producer()
                    .acks(Acks::All)
                    .delivery_timeout(DELIVERY_TIMEOUT)
                    .max_block(CONNECT_TIMEOUT)
                    .metrics_push(false)
                    .build();
                let producer = producer.await;
                Some(Arc::new(
                    producer.map_err(failed("no producer can be made"))?,
                ))
            }
        };
        Ok((consumer, producer, group))
    }
}

/// Asks the cluster, or only what is known already.
async fn topic_id(
    consumer: &Consumer,
    topic: &str,
    ask: bool,
    missing: SourceError,
) -> Outcome<[u8; 16]> {
    let known = consumer.fetch_metadata(ask.then_some(topic)).await;
    let known = known.map_err(|_| missing.clone())?;
    let mut topics = known.topics.iter();
    let found = topics.find(|known| known.name == topic);
    Ok(found.ok_or(missing)?.topic_id)
}

/// The commits of these partitions, or an error if the group may not be used.
async fn offsets(
    admin: &AdminClient,
    group: &str,
    partitions: Vec<TopicPartition>,
) -> Outcome<HashMap<i32, String>> {
    let options = ListConsumerGroupOffsetsOptions::default()
        .partitions(partitions)
        .timeout(CONNECT_TIMEOUT);
    let known = admin.list_consumer_group_offsets(group, options).await;
    let mut metadata = HashMap::new();
    let unusable = "the consumer group cannot be used";
    for (partition, committed) in known.map_err(failed(unusable))? {
        let committed = committed.map_err(failed(unusable))?;
        if let Some(text) = committed.metadata {
            metadata.insert(partition.partition, text);
        }
    }
    Ok(metadata)
}

impl Client for KafkaTopic {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async { Ok(Box::new(self.consume().await?) as Box<dyn Session>) })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let connected = step(
                &mut steps,
                "connection",
                "Connected and signed in.",
                self.connect(),
            );
            if let Some(connected) = connected.await {
                let topics = async {
                    let checked = self.check(&connected.kafka).await;
                    checked.map_err(|error| connected.refusal().unwrap_or(error))
                };
                let passed = "The topics exist and the consumer group can be used.";
                step(&mut steps, "topics", passed, topics).await;
            }
            steps
        })
    }
}

/// A partition while this member has it.
struct Partition {
    number: i32,
    progress: Mutex<Progress>,
    /// It has another owner, or none.
    is_gone: AtomicBool,
    is_paused: AtomicBool,
}

impl Partition {
    fn new(number: i32, metadata: Option<&str>) -> Arc<Self> {
        Arc::new(Self {
            number,
            progress: Mutex::new(Progress::resume(metadata)),
            is_gone: AtomicBool::new(false),
            is_paused: AtomicBool::new(false),
        })
    }

    fn is_gone(&self) -> bool {
        self.is_gone.load(Ordering::Acquire)
    }
}

struct Item {
    partition: Arc<Partition>,
    record: Arc<krafka::ConsumerRecord>,
    failures: u32,
}

/// The membership in the consumer group, and what it has received.
struct Group {
    name: String,
    topic: Arc<str>,
    topic_id: [u8; 16],
    cluster_id: String,
    admin: AdminClient,
    /// Weak, because the consumer owns this as its listener.
    consumer: OnceLock<Weak<Consumer>>,
    partitions: Mutex<HashMap<i32, Arc<Partition>>>,
    ready: Mutex<VecDeque<Item>>,
    failure: Mutex<Option<SourceError>>,
    /// Something is ready, or has failed.
    arrived: Notify,
    taken: Notify,
    finished: Notify,
    /// Held during a commit and while partitions are given up.
    committing: tokio::sync::Mutex<()>,
}

impl Group {
    fn fail(&self, error: SourceError) {
        lock(&self.failure).get_or_insert(error);
        self.arrived.notify_one();
    }

    /// Gives a message to `receive`, unless its partition is gone.
    fn offer(&self, item: Item, is_first: bool) {
        let mut ready = lock(&self.ready);
        if item.partition.is_gone() {
            return;
        }
        match is_first {
            true => ready.push_front(item),
            false => ready.push_back(item),
        }
        drop(ready);
        self.arrived.notify_one();
    }

    fn partition(&self, number: i32) -> Arc<Partition> {
        let mut partitions = lock(&self.partitions);
        let partition = partitions.entry(number);
        Arc::clone(partition.or_insert_with(|| Partition::new(number, None)))
    }

    /// Nothing is known about it any more, and work on it stops.
    fn forget(&self, numbers: impl IntoIterator<Item = i32>) {
        let mut partitions = lock(&self.partitions);
        for number in numbers {
            if let Some(partition) = partitions.remove(&number) {
                partition.is_gone.store(true, Ordering::Release);
            }
        }
        lock(&self.ready).retain(|item| !item.partition.is_gone());
    }

    fn receive(&self, record: krafka::ConsumerRecord) {
        let mut partition = self.partition(record.partition);
        let start = |partition: &Partition| {
            lock(&partition.progress).start(record.offset, record.leader_epoch)
        };
        let mut failures = start(&partition);
        if failures.is_none() {
            self.forget([record.partition]);
            partition = self.partition(record.partition);
            failures = start(&partition);
        }
        let item = Item {
            partition,
            failures: failures.unwrap_or(0),
            record: Arc::new(record),
        };
        self.offer(item, false);
    }

    /// Whether the topic is still the one that was opened. Its ID is what the messages were fetched with, so
    /// messages of another one can never pass as those of this one, nor their offsets be mixed up.
    async fn is_same_topic(&self, consumer: &Consumer) -> bool {
        let known = topic_id(consumer, &self.topic, false, LOST).await;
        known.map_or(true, |id| id == self.topic_id)
    }

    /// Commits what is finished.
    async fn commit(&self) -> Outcome {
        let _turn = self.committing.lock().await;
        let Some(consumer) = self.consumer.get().and_then(Weak::upgrade) else {
            return Ok(());
        };
        let due: Vec<_> = {
            let partitions = lock(&self.partitions);
            let due = partitions.values().filter_map(|partition| {
                let due = lock(&partition.progress).due()?;
                Some((Arc::clone(partition), due))
            });
            due.collect()
        };
        if due.is_empty() {
            return Ok(());
        }
        if !self.is_same_topic(&consumer).await {
            return Err(RECREATED);
        }
        let offsets = due.iter().map(|(partition, due)| {
            let mut offset = OffsetAndMetadata::new(due.offset);
            offset.leader_epoch = due.epoch;
            offset.metadata = Some(due.metadata.clone());
            (TopicPartition::new(&*self.topic, partition.number), offset)
        });
        match consumer.commit_offsets(offsets).await {
            Ok(()) => {
                for (partition, due) in due {
                    lock(&partition.progress).committed(due);
                }
            }
            // Either the next try succeeds, or the partitions are taken away.
            Err(error) if is_membership_change(&error) => self.finished.notify_one(),
            Err(error) => return Err(failed("the offsets cannot be committed")(error)),
        }
        Ok(())
    }

    async fn keep_committing(&self) {
        loop {
            self.finished.notified().await;
            if let Err(error) = self.commit().await {
                self.fail(error);
            }
            tokio::time::sleep(COMMIT_PAUSE).await;
        }
    }

    /// Polls also while nothing more can be taken: that is how the member takes part in rebalances.
    async fn keep_polling(&self, consumer: &Consumer, prefetch: usize) -> Outcome {
        loop {
            let is_full = lock(&self.ready).len() >= prefetch;
            let is_paused = self.pause(consumer, is_full).await;
            let wait = if is_full { Duration::ZERO } else { POLL };
            let polled = consumer.poll(wait).await;
            let records = polled.map_err(failed("the topic cannot be read"))?;
            if !records.is_empty() && !self.is_same_topic(consumer).await {
                return Err(RECREATED);
            }
            let is_empty = records.is_empty();
            for record in records {
                self.receive(record);
            }
            if is_full || (is_paused && is_empty) {
                let _ = tokio::time::timeout(FULL_POLL, self.taken.notified()).await;
            }
        }
    }

    /// Stops the reading of all partitions, or of those with too much behind an unfinished message.
    async fn pause(&self, consumer: &Consumer, all: bool) -> bool {
        let partitions: Vec<_> = lock(&self.partitions).values().cloned().collect();
        let mut any = false;
        for partition in partitions {
            let pause = all || lock(&partition.progress).ahead() >= MAX_AHEAD;
            any |= pause;
            if partition.is_paused.swap(pause, Ordering::Relaxed) == pause {
                continue;
            }
            match pause {
                true => consumer.pause(&self.topic, &[partition.number]).await,
                false => consumer.resume(&self.topic, &[partition.number]).await,
            }
        }
        any
    }
}

impl ConsumerRebalanceListener for Group {
    async fn on_partitions_assigned(&self, partitions: &[TopicPartition]) {
        if partitions.is_empty() {
            return;
        }
        let known = offsets(&self.admin, &self.name, partitions.to_vec()).await;
        let known = known.unwrap_or_else(|error| {
            self.fail(error);
            HashMap::new()
        });
        let mut owned = lock(&self.partitions);
        for TopicPartition { partition, .. } in partitions {
            let metadata = known.get(partition).map(String::as_str);
            owned.insert(*partition, Partition::new(*partition, metadata));
        }
    }

    async fn on_partitions_revoked(&self, partitions: &[TopicPartition]) {
        // What cannot be committed comes again to the next owner, who finds the receipts.
        if let Err(error) = self.commit().await {
            tracing::debug!(event = "source.commit_failed", %error);
        }
        self.on_partitions_lost(partitions).await;
    }

    async fn on_partitions_lost(&self, partitions: &[TopicPartition]) {
        let _turn = self.committing.lock().await;
        self.forget(partitions.iter().map(|partition| partition.partition));
    }
}

struct KafkaSession {
    group: Arc<Group>,
    consumer: Arc<Consumer>,
    /// With the topic for refused messages.
    refusals: Option<(Arc<Producer>, Arc<str>)>,
    limit: u64,
    /// Before the tunnel, which they use.
    tasks: Vec<AbortOnDropHandle<()>>,
    _connected: Arc<Connected>,
}

impl KafkaSession {
    fn start(
        client: &KafkaTopic,
        connected: Connected,
        consumer: Arc<Consumer>,
        producer: Option<Arc<Producer>>,
        group: Arc<Group>,
    ) -> Self {
        let connected = Arc::new(connected);
        let committing = Arc::clone(&group);
        let polling = Arc::clone(&group);
        let reader = Arc::clone(&consumer);
        let prefetch = client.prefetch;
        let watched = Arc::clone(&connected);
        let tasks = vec![
            tokio::spawn(async move { committing.keep_committing().await }),
            tokio::spawn(async move {
                let watch = async {
                    loop {
                        tokio::time::sleep(POLL).await;
                        // krafka would go on without the broker, and nobody would know why its partitions
                        // are not read.
                        if let Some(error) = watched.refusal() {
                            return error;
                        }
                    }
                };
                let error = tokio::select! {
                    error = watch => error,
                    polled = polling.keep_polling(&reader, prefetch) => polled.err().unwrap_or(LOST),
                };
                polling.fail(error);
            }),
        ];
        Self {
            group,
            consumer,
            refusals: producer.zip(client.dead_letters.clone()),
            limit: client.limit,
            tasks: tasks.into_iter().map(AbortOnDropHandle::new).collect(),
            _connected: connected,
        }
    }

    fn arrival(&self, item: Item) -> Arrival {
        let record = &item.record;
        // A header without a value is refused with everything else that is not JSON.
        let envelope = record.headers.get(ENVELOPE_ATTRIBUTE);
        let envelope = envelope.map(|value| value.map(|bytes| &bytes[..]).unwrap_or_default());
        let body = record.value.as_deref().unwrap_or_default();
        let position = serde_json::to_string(&(
            &self.group.cluster_id,
            &*self.group.topic,
            u128::from_be_bytes(self.group.topic_id).to_string(),
            record.partition,
            record.offset,
            record.leader_epoch,
        ));
        let position = position
            .ok()
            .and_then(|text| SourcePosition::try_from(text).ok());
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The message has no usable position.",
            )),
            size: body.len() as u64,
            message: Payload::copy(envelope, body, self.limit),
            attempt: item.failures.saturating_add(1),
            receipt: Box::new(KafkaReceipt {
                group: Arc::clone(&self.group),
                refusals: self.refusals.clone(),
                partition: item.partition,
                record: item.record,
                attempt: item.failures.saturating_add(1),
            }),
        }
    }
}

impl Session for KafkaSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            loop {
                if let Some(error) = lock(&self.group.failure).clone() {
                    return Err(error);
                }
                let items: Vec<Item> = {
                    let mut ready = lock(&self.group.ready);
                    let count = ready.len().min(max);
                    ready.drain(..count).collect()
                };
                if !items.is_empty() {
                    self.group.taken.notify_one();
                    return Ok(items.into_iter().map(|item| self.arrival(item)).collect());
                }
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return Ok(Vec::new()),
                    () = self.group.arrived.notified() => {}
                }
            }
        })
    }

    /// Of the partitions that this member has.
    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async {
            let lag = self.consumer.lag().await;
            let known = lag.values().filter_map(|partition| partition.lag);
            Ok(known.reduce(|sum, lag| sum + lag))
        })
    }

    fn close(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            for task in self.tasks.drain(..) {
                task.abort();
                let _ = task.await;
            }
            // Reports the partitions as revoked, which commits, and leaves the group.
            let _ = self.consumer.close().await;
            if let Some((producer, _)) = self.refusals.take() {
                let _ = producer.close().await;
            }
        })
    }
}

struct KafkaReceipt {
    group: Arc<Group>,
    refusals: Option<(Arc<Producer>, Arc<str>)>,
    partition: Arc<Partition>,
    record: Arc<krafka::ConsumerRecord>,
    attempt: u32,
}

impl Receipt for KafkaReceipt {
    /// The commit follows shortly, together with others, and at the latest when the session closes.
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            lock(&self.partition.progress).finish(self.record.offset);
            self.group.finished.notify_one();
            Ok(())
        })
    }

    fn keeps_refused(&self) -> bool {
        self.refusals.is_some()
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let Some((producer, topic)) = &self.refusals else {
                return Ok(false);
            };
            let mut headers = self.record.headers.clone();
            for (name, value) in [
                (REFUSAL_CODE, refusal.code.as_str()),
                (REFUSAL_REASON, refusal.reason),
            ] {
                headers.remove(name);
                headers.append(name, Some(value.as_bytes().to_vec().into()));
            }
            let value = self.record.value.clone();
            let mut copy = Record::new(&**topic, value.clone().unwrap_or_default())
                .headers(headers)
                .timestamp(self.record.timestamp);
            if let Some(key) = &self.record.key {
                copy = copy.key(key.clone());
                if value.is_none() {
                    copy = copy.without_value();
                }
            }
            match producer.send(copy).await {
                Ok(written) if written.is_persisted() => {}
                // When Kafka itself is gone, the reading fails as well.
                _ => return Ok(false),
            }
            self.accept().await?;
            Ok(true)
        })
    }

    /// Kafka cannot take a message back, so it waits here. Those behind it go on.
    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(async move {
            lock(&self.partition.progress).fail(self.record.offset, self.attempt);
            self.group.finished.notify_one();
            tokio::time::sleep(after).await;
            let item = Item {
                partition: Arc::clone(&self.partition),
                record: Arc::clone(&self.record),
                failures: self.attempt,
            };
            self.group.offer(item, true);
            Ok(())
        })
    }

    /// Its offset stays uncommitted.
    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async { Ok(()) })
    }

    /// Kafka has no lease. This is how work ends on a partition that was taken away.
    fn lease(&self) -> Option<Duration> {
        Some(OWNERSHIP_CHECK)
    }

    fn renew(&mut self) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async { Ok(!self.partition.is_gone()) })
    }
}
