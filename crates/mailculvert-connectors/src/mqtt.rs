//! MQTT 5 and 3.1.1, one client library for each.
//!
//! **Identity:** the topic and the key that the producer gives: the user property
//! `mailculvert-idempotency-key` (MQTT 5), else `idempotency_key` in the document. The packet identifier is
//! used again and is no identity. A QoS 1 or 2 message without a key is refused, unless the source accepts
//! that a redelivery sends the mail twice. A QoS 0 message is never delivered again and needs none.
//!
//! **Acknowledgement:** by hand, after the commit: `PUBACK` for QoS 1, `PUBREC` for QoS 2. The session is
//! persistent and the client ID fixed, so what is not acknowledged comes again after a new connection. MQTT
//! cannot give a message back and counts no deliveries: a retry waits in the gateway, and the count of
//! failed deliveries starts again when it restarts.
//!
//! **One connection per client ID:** a second gateway instance takes the session over, and the first one
//! takes it back later. Nothing is lost or stored twice, but only one of them works at a time.
//!
//! **Loss:** QoS 0 messages are gone while nobody is connected. Those that the gateway drops because
//! [`BUFFER`] wait, or holds when it stops, are counted.
//!
//! **Size:** packets are taken up to the largest message of the gateway, so that one that is too large only for
//! the source is refused with a reason. An MQTT 5 broker hears of the limit and drops larger ones without a
//! word. With 3.1.1 it sends them, again after each connection, so the source stops and says why. [`Pump`]
//! reads no further while too much waits.
//!
//! **Retained** messages are old news that a broker repeats at each subscription. They are not mail.
//!
//! **Refused:** published as a retained message to `<dead letter topic>/<code>/<random>`, so that the broker
//! keeps it with no subscriber. With MQTT 3.1.1 a broker cannot say that it did not permit the publish.
//!
//! **Egress:** the socket connector below dials only checked addresses; the host of the settings stays the
//! name in the certificate. MQTT announces no other servers, and a redirect ends the session.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use mailculvert_app::{
    ports::{BoxFuture, Entropy, TestStep},
    sources::StoredSource,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::Egress;
use rumqttc_v4::{self as v4, Transport as Transport4};
use rumqttc_v5::{self as v5, QoS, TlsConfiguration, Transport};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Shared, step},
    inbox::{Inbox, Load, Sender},
    message::{ENVELOPE_ATTRIBUTE, max_source_size},
    runner::lock,
    settings::{Server, Settings, TLS_FAILED},
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};

const KEEP_ALIVE_SECONDS: u16 = 30;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// QoS 0 messages that wait for the runner. The broker does not hold back, so more are dropped.
const BUFFER: usize = 1024;
/// The largest packet of the protocol.
const MAX_PACKET: u32 = 268_435_455;
/// For the topic and the properties, next to the message. Each has up to 64 KiB.
const HEADER_ROOM: u64 = 256 * 1024;
/// The longest time without a look at the connection, which must be kept alive.
const PUMP_PAUSE: Duration = Duration::from_secs(5);
const KEY_PROPERTY: &str = "mailculvert-idempotency-key";

const LOST: SourceError = SourceError::Failed("the connection to the MQTT broker was lost");

struct Mqtt {
    server: Server,
    username: String,
    password: Secret<String>,
    is_v5: bool,
    client_id: String,
    topic: String,
    qos: QoS,
    refuses_keyless: bool,
    dead_letters: Option<Arc<str>>,
    /// Told to an MQTT 5 broker. With 3.1.1 only the broker's own limit holds.
    prefetch: u16,
    /// Bytes that may wait for the runner.
    share: u64,
    limit: u64,
    /// The largest packet that is taken.
    max_packet: u32,
    egress: Egress,
    entropy: Arc<dyn Entropy>,
}

/// The filter without the group of a shared subscription.
fn plain_filter(topic: &str) -> &str {
    let shared = topic.strip_prefix("$share/");
    let filter = shared.and_then(|rest| rest.split_once('/'));
    filter.map_or(topic, |(_, filter)| filter)
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    let invalid = |field, problem| SourceError::Settings { field, problem };
    let is_v5 = settings.text("version")? == "5";
    let topic = settings.text("topic")?;
    if !v5::valid_filter(plain_filter(&topic)) {
        return Err(invalid("topic", "This is not a valid topic filter."));
    }
    if !is_v5 && topic.starts_with("$share/") {
        return Err(invalid("topic", "MQTT 3.1.1 has no shared subscriptions."));
    }
    let dead_letters = settings.optional("dead_letter_topic")?;
    if let Some(dead_letters) = &dead_letters
        && (!v5::valid_topic(dead_letters)
            || v5::matches(&format!("{dead_letters}/x/x"), plain_filter(&topic)))
    {
        return Err(invalid(
            "dead_letter_topic",
            "This is a topic without wildcards that the source does not read.",
        ));
    }
    let max_packet = max_source_size(shared.config.max_size).saturating_add(HEADER_ROOM);
    Ok(Box::new(Mqtt {
        server: settings.server()?,
        username: settings.text("username")?,
        password: settings.secret("password")?,
        is_v5,
        client_id: settings.text("client_id")?,
        topic,
        qos: match settings.text("qos")?.as_str() {
            "0" => QoS::AtMostOnce,
            "2" => QoS::ExactlyOnce,
            _ => QoS::AtLeastOnce,
        },
        refuses_keyless: settings.text("without_key")? != "accept",
        dead_letters: dead_letters.map(Arc::from),
        prefetch: u16::try_from(shared.at_once_of(&source.record, max_packet)).unwrap_or(u16::MAX),
        share: shared.memory.share(),
        limit: shared.limit(&source.record),
        max_packet: u32::try_from(max_packet).map_or(MAX_PACKET, |size| size.min(MAX_PACKET)),
        egress: shared.egress.clone(),
        entropy: Arc::clone(&shared.entropy),
    }))
}

#[derive(Clone)]
enum Link {
    V5(v5::AsyncClient),
    V4(v4::AsyncClient),
}

/// Boxed: each is some kilobytes.
enum Events {
    V5(Box<v5::EventLoop>),
    V4(Box<v4::EventLoop>),
}

enum Ack {
    V5(v5::ManualAck),
    V4(v4::ManualAck),
}

impl Link {
    async fn subscribe(&self, topic: &str, qos: QoS) -> Outcome {
        let queued = match self {
            Self::V5(client) => {
                let mut filter = v5::SubscribeFilter::new(topic, qos);
                filter.retain_forward_rule = v5::RetainForwardRule::Never;
                client.subscribe_many([filter]).await.is_ok()
            }
            Self::V4(client) => client.subscribe(topic, qos).await.is_ok(),
        };
        let failed = SourceError::Failed("the topic cannot be subscribed");
        queued.then_some(()).ok_or(failed)
    }

    /// Queued for the connection. If that breaks first, the message comes again.
    async fn acknowledge(&self, ack: Ack) -> Outcome {
        let queued = match (self, ack) {
            (Self::V5(client), Ack::V5(ack)) => client.manual_ack(ack).await.is_ok(),
            (Self::V4(client), Ack::V4(ack)) => client.manual_ack(ack).await.is_ok(),
            _ => false,
        };
        queued.then_some(()).ok_or(LOST)
    }

    /// Whether the broker took it.
    async fn publish_retained(&self, topic: String, payload: Bytes) -> bool {
        match self {
            Self::V5(client) => {
                let options = v5::PublishOptions::new(QoS::AtLeastOnce).retained();
                let Ok(notice) = client.publish_tracked(topic, payload, options).await else {
                    return false;
                };
                matches!(
                    notice.wait_async().await,
                    Ok(v5::PublishResult::Qos1(ack)) if matches!(
                        ack.reason,
                        v5::PubAckReason::Success | v5::PubAckReason::NoMatchingSubscribers
                    )
                )
            }
            Self::V4(client) => {
                let options = v4::PublishOptions::new(QoS::AtLeastOnce).retained();
                let Ok(notice) = client.publish_tracked(topic, payload, options).await else {
                    return false;
                };
                notice.wait_async().await.is_ok()
            }
        }
    }

    async fn disconnect(&self) {
        match self {
            Self::V5(client) => drop(client.disconnect().await),
            Self::V4(client) => drop(client.disconnect().await),
        }
    }
}

/// After a restart only the broker knows the session. rumqttc then either refuses it, or, if told to accept
/// it, sends nothing that needs a packet identifier: no SUBSCRIBE and no publish. So it is told that it
/// restored a session with nothing in it. The gateway needs nothing from before: a `PUBREL` that comes again is
/// answered all the same, and an own publish that was not confirmed comes again with its message.
#[derive(Debug)]
struct NothingKept;

type Stored<'a, T> = Pin<Box<dyn Future<Output = Result<T, v5::SessionStoreError>> + Send + 'a>>;

impl v5::SessionStore for NothingKept {
    fn load<'a>(
        &'a self,
        key: &'a v5::SessionStoreKey,
    ) -> Stored<'a, Option<v5::PersistedSession>> {
        Box::pin(async move {
            Ok(Some(v5::PersistedSession {
                format_version: 1,
                client_id: key.client_id().to_owned(),
                clean_start: false,
                session_expiry_interval: Some(u32::MAX),
                outgoing_inflight_upper_limit: None,
                ack_mode: v5::PersistedAckMode::Manual,
                last_pkid: 0,
                last_puback: 0,
                replay: Vec::new(),
                incoming_qos2: Vec::new(),
            }))
        })
    }

    fn save<'a>(
        &'a self,
        _: &'a v5::SessionStoreKey,
        _: &'a v5::PersistedSession,
    ) -> Stored<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn clear<'a>(&'a self, _: &'a v5::SessionStoreKey) -> Stored<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

async fn dial(addresses: Arc<[SocketAddr]>) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(&*addresses).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

impl Mqtt {
    /// Nothing is sent before the events are polled.
    async fn connect(&self, client_id: String, keeps_session: bool) -> Outcome<(Link, Events)> {
        let tls = match self.server.encrypted {
            true => Some(TlsConfiguration::Rustls(self.server.tls_config()?)),
            false => None,
        };
        let addresses: Arc<[SocketAddr]> = self.server.check(&self.egress).await?.into();
        let name = self.server.host.trim_start_matches('[');
        let broker = (name.trim_end_matches(']').to_owned(), self.server.port);
        let user = self.username.clone();
        let password = self.password.expose().clone();
        let invalid = SourceError::Failed("the MQTT settings are not valid");
        if self.is_v5 {
            let mut options = v5::MqttOptions::new(client_id, broker);
            options.set_keep_alive(KEEP_ALIVE_SECONDS);
            options.set_credentials(user, password);
            options.set_ack_mode(v5::AckMode::Manual);
            options.set_receive_maximum(Some(self.prefetch));
            options.set_connect_timeout(CONNECT_TIMEOUT);
            if keeps_session {
                options.set_clean_start(false);
                options.set_session_expiry_interval(Some(u32::MAX));
                options.set_session_store(NothingKept);
            }
            // After the other properties: setting those puts the limit of 10 KiB back.
            let limit = v5::IncomingPacketSizeLimit::Bytes(self.max_packet);
            options.set_incoming_packet_size_limit(limit);
            if let Some(tls) = tls {
                options.set_transport(Transport::tls_with_config(tls));
            }
            options.set_socket_connector(move |_, _| dial(Arc::clone(&addresses)));
            let built = v5::AsyncClient::builder(options).unbounded().try_build();
            let (client, events) = built.map_err(|_| invalid)?;
            Ok((Link::V5(client), Events::V5(Box::new(events))))
        } else {
            let mut options = v4::MqttOptions::new(client_id, broker);
            options.set_keep_alive(KEEP_ALIVE_SECONDS);
            options.set_credentials(user, password);
            options.set_ack_mode(v4::AckMode::Manual);
            options.set_max_packet_size(self.max_packet as usize, MAX_PACKET as usize);
            options.set_clean_session(!keeps_session);
            if let Some(tls) = tls {
                options.set_transport(Transport4::tls_with_config(tls));
            }
            options.set_socket_connector(move |_, _| dial(Arc::clone(&addresses)));
            let built = v4::AsyncClient::builder(options).unbounded().try_build();
            let (client, events) = built.map_err(|_| invalid)?;
            Ok((Link::V4(client), Events::V4(Box::new(events))))
        }
    }

    async fn consume(&self) -> Outcome<MqttSession> {
        let (link, events) = self.connect(self.client_id.clone(), true).await?;
        link.subscribe(&self.topic, self.qos).await?;
        let (sender, inbox) = Inbox::new();
        let (ready, subscribed) = oneshot::channel();
        let broken = CancellationToken::new();
        let dropped = Arc::new(AtomicU64::new(0));
        let problem = Arc::new(Mutex::new(LOST));
        let pump = Pump {
            link: link.clone(),
            sender: sender.clone(),
            qos: self.qos,
            share: self.share,
            ready: Some(ready),
            broken: broken.clone(),
            dropped: Arc::clone(&dropped),
            problem: Arc::clone(&problem),
        };
        // From here on, dropping the session ends the connection.
        let session = MqttSession {
            link,
            inbox,
            again: sender,
            pump: tokio::spawn(pump.run(events)),
            broken,
            dropped,
            problem,
            qos: self.qos,
            refuses_keyless: self.refuses_keyless,
            dead_letters: self.dead_letters.clone(),
            limit: self.limit,
            entropy: Arc::clone(&self.entropy),
        };
        subscribed.await.map_err(|_| LOST)??;
        Ok(session)
    }

    /// Connects with a session of its own that is forgotten, so that it takes no message.
    async fn reach(&self) -> Outcome {
        let mut id = [0; 4];
        self.entropy.fill(&mut id);
        let id = format!("{}-test-{:08x}", self.client_id, u32::from_le_bytes(id));
        let (_link, events) = self.connect(id, false).await?;
        match events {
            Events::V5(mut events) => loop {
                match events.poll().await {
                    Ok(v5::Event::Incoming(v5::Packet::ConnAck(_))) => return Ok(()),
                    Ok(_) => {}
                    Err(error) => return Err(problem_v5(&error)),
                }
            },
            Events::V4(mut events) => loop {
                match events.poll().await {
                    Ok(v4::Event::Incoming(v4::Packet::ConnAck(_))) => return Ok(()),
                    Ok(_) => {}
                    Err(error) => return Err(problem_v4(&error)),
                }
            },
        }
    }
}

const REFUSED: SourceError =
    SourceError::Failed("the MQTT broker refused the connection or the client ID");
const SIGN_IN: SourceError = SourceError::SignIn("the MQTT broker refused the sign-in");
const TAKEN_OVER: SourceError =
    SourceError::Failed("another client connected with the same client ID");
const TOO_LARGE: SourceError = SourceError::Final(
    "the broker sends a message that is larger than the gateway takes, and would send it again after each \
     connection; remove it from the session at the broker, then pause and resume the source",
);
const NO_CONNECTION: SourceError =
    SourceError::Failed("the connection to the MQTT broker was lost or could not be made");

fn problem_io(error: &io::Error) -> SourceError {
    match error.kind() {
        io::ErrorKind::InvalidData => SourceError::Failed(TLS_FAILED),
        _ => NO_CONNECTION,
    }
}

/// Fixed texts: a broker may send a reason of its own.
fn problem_v5(error: &v5::ConnectionError) -> SourceError {
    match error {
        v5::ConnectionError::ConnectionRefused(
            v5::ConnectReturnCode::BadUserNamePassword
            | v5::ConnectReturnCode::NotAuthorized
            | v5::ConnectReturnCode::Banned
            | v5::ConnectReturnCode::BadAuthenticationMethod,
        ) => SIGN_IN,
        v5::ConnectionError::ConnectionRefused(_) => REFUSED,
        v5::ConnectionError::Tls(_) => SourceError::Failed(TLS_FAILED),
        v5::ConnectionError::Io(error) => problem_io(error),
        v5::ConnectionError::MqttState(v5::StateError::ServerDisconnect {
            reason_code: v5::DisconnectReasonCode::SessionTakenOver,
            ..
        }) => TAKEN_OVER,
        v5::ConnectionError::MqttState(v5::StateError::Deserialization(
            v5::mqttbytes::Error::PayloadSizeLimitExceeded { .. },
        )) => TOO_LARGE,
        _ => NO_CONNECTION,
    }
}

fn problem_v4(error: &v4::ConnectionError) -> SourceError {
    match error {
        v4::ConnectionError::ConnectionRefused(
            v4::ConnectReturnCode::BadUserNamePassword | v4::ConnectReturnCode::NotAuthorized,
        ) => SIGN_IN,
        v4::ConnectionError::ConnectionRefused(_) => REFUSED,
        v4::ConnectionError::Tls(_) => SourceError::Failed(TLS_FAILED),
        v4::ConnectionError::MqttState(v4::StateError::Deserialization(
            v4::mqttbytes::Error::PayloadSizeLimitExceeded(_),
        )) => TOO_LARGE,
        v4::ConnectionError::Io(error) => problem_io(error),
        _ => NO_CONNECTION,
    }
}

/// A publish that the broker delivered.
struct Received {
    topic: String,
    payload: Bytes,
    /// From the user properties of MQTT 5.
    key: Option<String>,
    envelope: Option<Vec<u8>>,
    /// `None` for QoS 0, which nothing acknowledges.
    ack: Option<Ack>,
    attempt: u32,
}

/// Polls the connection all the time: that sends the acknowledgements and keeps the connection alive, also
/// while the runner takes no messages.
struct Pump {
    link: Link,
    sender: Sender<Received>,
    qos: QoS,
    share: u64,
    /// Answered once the subscription is.
    ready: Option<oneshot::Sender<Outcome>>,
    broken: CancellationToken,
    dropped: Arc<AtomicU64>,
    problem: Arc<Mutex<SourceError>>,
}

impl Pump {
    async fn run(mut self, events: Events) {
        let error = match events {
            Events::V5(events) => self.run_v5(*events).await,
            Events::V4(events) => self.run_v4(*events).await,
        };
        *lock(&self.problem) = error.clone();
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(Err(error));
        }
        self.broken.cancel();
    }

    async fn run_v5(&mut self, mut events: v5::EventLoop) -> SourceError {
        loop {
            match events.poll().await {
                Ok(v5::Event::Incoming(v5::Packet::SubAck(ack))) => {
                    let granted = match ack.return_codes.first() {
                        Some(v5::SubscribeReasonCode::Success(qos)) => Some(*qos),
                        _ => None,
                    };
                    self.subscribed(granted);
                }
                Ok(v5::Event::Incoming(v5::Packet::Publish(publish))) => {
                    let Link::V5(client) = &self.link else {
                        return NO_CONNECTION;
                    };
                    let ack = client.prepare_ack(&publish).map(Ack::V5);
                    let properties = publish.properties.as_ref();
                    let property = |name: &str| {
                        let mut all = properties.into_iter().flat_map(|p| &p.user_properties);
                        all.find(|(found, _)| found == name)
                            .map(|(_, value)| value.as_str())
                    };
                    let received = Received {
                        topic: String::from_utf8_lossy(&publish.topic).into_owned(),
                        key: property(KEY_PROPERTY).map(str::to_owned),
                        envelope: property(ENVELOPE_ATTRIBUTE).map(|text| text.into()),
                        payload: publish.payload,
                        ack,
                        attempt: 1,
                    };
                    self.deliver(received, publish.retain).await;
                }
                Ok(_) => {}
                Err(error) => return problem_v5(&error),
            }
        }
    }

    async fn run_v4(&mut self, mut events: v4::EventLoop) -> SourceError {
        loop {
            match events.poll().await {
                Ok(v4::Event::Incoming(v4::Packet::SubAck(ack))) => {
                    let granted = match ack.return_codes.first() {
                        Some(v4::SubscribeReasonCode::Success(qos)) => Some(*qos),
                        _ => None,
                    };
                    self.subscribed(granted);
                }
                Ok(v4::Event::Incoming(v4::Packet::Publish(publish))) => {
                    let Link::V4(client) = &self.link else {
                        return NO_CONNECTION;
                    };
                    let ack = client.prepare_ack(&publish).map(Ack::V4);
                    let received = Received {
                        topic: String::from_utf8_lossy(&publish.topic).into_owned(),
                        key: None,
                        envelope: None,
                        payload: publish.payload,
                        ack,
                        attempt: 1,
                    };
                    self.deliver(received, publish.retain).await;
                }
                Ok(_) => {}
                Err(error) => return problem_v4(&error),
            }
        }
    }

    fn subscribed(&mut self, granted: Option<QoS>) {
        let result = match granted {
            Some(granted) if granted as u8 >= self.qos as u8 => Ok(()),
            Some(_) => Err(SourceError::Failed(
                "the broker grants a lower quality of service than the source asks for",
            )),
            None => Err(SourceError::Failed("the broker refused the subscription")),
        };
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(result);
        }
    }

    async fn deliver(&self, received: Received, retained: bool) {
        let size = received.payload.len() as u64;
        let buffer = Load {
            items: BUFFER,
            bytes: self.share,
        };
        if retained {
            if let Some(ack) = received.ack {
                let _ = self.link.acknowledge(ack).await;
            }
        } else if received.ack.is_some() {
            // The broker holds back once enough are not acknowledged, but does not look at their size.
            self.sender.send(received, size);
            let _ = tokio::time::timeout(PUMP_PAUSE, self.sender.room(self.share)).await;
        } else if !self.sender.offer(received, size, buffer) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Client for Mqtt {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async { Ok(Box::new(self.consume().await?) as Box<dyn Session>) })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let reach = self.reach();
            step(&mut steps, "connection", "Connected and signed in.", reach).await;
            steps
        })
    }
}

struct MqttSession {
    link: Link,
    inbox: Inbox<Received>,
    again: Sender<Received>,
    pump: JoinHandle<()>,
    broken: CancellationToken,
    dropped: Arc<AtomicU64>,
    /// Why the connection ended.
    problem: Arc<Mutex<SourceError>>,
    qos: QoS,
    refuses_keyless: bool,
    dead_letters: Option<Arc<str>>,
    limit: u64,
    entropy: Arc<dyn Entropy>,
}

impl Drop for MqttSession {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

impl Session for MqttSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            let taken = self.inbox.take(max, stop, &self.broken).await;
            let taken = taken.ok_or_else(|| lock(&self.problem).clone())?;
            Ok(taken
                .into_iter()
                .map(|received| self.arrival(received))
                .collect())
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async { Ok(None) })
    }

    fn lost(&self, last: bool) -> u64 {
        let dropped = self.dropped.swap(0, Ordering::Relaxed);
        match last && matches!(self.qos, QoS::AtMostOnce) {
            true => dropped + self.inbox.len() as u64,
            false => dropped,
        }
    }

    fn close(mut self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            // After the acknowledgements, on the same queue.
            self.link.disconnect().await;
            let _ = tokio::time::timeout(DISCONNECT_TIMEOUT, &mut self.pump).await;
        })
    }
}

/// `idempotency_key` of a document, if it is one.
fn document_key(document: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Keyed {
        idempotency_key: Option<String>,
    }
    serde_json::from_slice::<Keyed>(document)
        .ok()?
        .idempotency_key
}

impl MqttSession {
    /// `None` when nothing would tell a redelivery of the message apart. `message` is `None` when it is too
    /// large to be read.
    fn position(&self, received: &Received, message: Option<&Payload>) -> Option<SourcePosition> {
        let document = || {
            let message = message?;
            document_key(message.envelope.as_deref().unwrap_or(&message.body))
        };
        let key = received.key.clone().or_else(document);
        let text = match key.filter(|key| !key.is_empty()) {
            Some(key) => serde_json::to_string(&(&received.topic, key)).ok()?,
            None if received.ack.is_none() || !self.refuses_keyless => {
                let mut id = [0; 16];
                self.entropy.fill(&mut id);
                format!("[\"mqtt\",null,\"{:032x}\"]", u128::from_le_bytes(id))
            }
            None => return None,
        };
        SourcePosition::try_from(text).ok()
    }

    fn arrival(&self, received: Received) -> Arrival {
        let envelope = received.envelope.as_deref();
        let message = Payload::copy(envelope, &received.payload, self.limit);
        let position = self.position(&received, message.as_ref().ok());
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The message has no usable idempotency key, so a redelivery could not be recognized.",
            )),
            size: received.payload.len() as u64,
            message,
            attempt: received.attempt,
            receipt: Box::new(MqttReceipt {
                link: self.link.clone(),
                received: Some(received),
                again: self.again.clone(),
                dead_letters: self.dead_letters.clone(),
                dropped: Arc::clone(&self.dropped),
                entropy: Arc::clone(&self.entropy),
            }),
        }
    }
}

struct MqttReceipt {
    link: Link,
    /// `None` once it is settled.
    received: Option<Received>,
    again: Sender<Received>,
    dead_letters: Option<Arc<str>>,
    dropped: Arc<AtomicU64>,
    entropy: Arc<dyn Entropy>,
}

impl Drop for MqttReceipt {
    fn drop(&mut self) {
        // With an acknowledgement still owed, the broker delivers it again. Without one it is gone.
        if self
            .received
            .as_ref()
            .is_some_and(|held| held.ack.is_none())
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl MqttReceipt {
    async fn settle(&mut self) -> Outcome {
        match self.received.take().and_then(|received| received.ack) {
            Some(ack) => self.link.acknowledge(ack).await,
            None => Ok(()),
        }
    }
}

impl Receipt for MqttReceipt {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(self.settle())
    }

    fn keeps_refused(&self) -> bool {
        self.dead_letters.is_some()
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let (Some(dead_letters), Some(received)) = (&self.dead_letters, &self.received) else {
                return Ok(false);
            };
            let mut id = [0; 16];
            self.entropy.fill(&mut id);
            let code = refusal.code.as_str();
            let id = u128::from_le_bytes(id);
            let topic = format!("{dead_letters}/{code}/{id:032x}");
            if !self
                .link
                .publish_retained(topic, received.payload.clone())
                .await
            {
                return Ok(false);
            }
            self.settle().await?;
            Ok(true)
        })
    }

    /// MQTT gives nothing back, so the message waits here, unacknowledged.
    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(async move {
            tokio::time::sleep(after).await;
            if let Some(mut received) = self.received.take() {
                received.attempt = received.attempt.saturating_add(1);
                let size = received.payload.len() as u64;
                self.again.send(received, size);
            }
            Ok(())
        })
    }

    /// The broker delivers it again to the next connection.
    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async { Ok(()) })
    }
}
