//! RabbitMQ queues.
//!
//! **Identity:** virtual host, queue and the `message_id` that the producer sets. The same ID twice in one
//! queue is one message, also when the producer published it twice because it saw no confirm. A message
//! without an ID is refused: RabbitMQ itself gives a message nothing that would survive a redelivery.
//!
//! **Acknowledgement:** by hand, after the commit. RabbitMQ does not confirm it; if it is lost, the message
//! comes again and its receipt is found. A refused message is published to the dead-letter queue, and
//! acknowledged only after RabbitMQ has confirmed that copy.
//!
//! **Egress:** lapin lets us open the connection ourselves. The closure below gets an address that the
//! policy has checked, and the host of the settings serves only as the name in the certificate.

use std::{collections::VecDeque, net::SocketAddr, sync::Arc, time::Duration};

use futures_util::{FutureExt, StreamExt};
use lapin::{
    AsyncTcpStream, BasicProperties, Channel, Confirmation, Connection, ConnectionProperties,
    Consumer, ErrorKind,
    message::Delivery,
    options::{
        BasicAckOptions, BasicCancelOptions, BasicConsumeOptions, BasicNackOptions,
        BasicPublishOptions, BasicQosOptions, ConfirmSelectOptions, QueueDeclareOptions,
    },
    tcp::{RustlsConnector, RustlsConnectorConfig},
    types::{AMQPValue, FieldTable},
    uri::{AMQPAuthority, AMQPQueryString, AMQPScheme, AMQPUri, AMQPUserInfo},
};
use mailculvert_app::{
    ports::{BoxFuture, TestStep},
    sources::StoredSource,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::Egress;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Shared, step},
    memory::Memory,
    message::ENVELOPE_ATTRIBUTE,
    settings::{Server, Settings, TLS_FAILED},
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT_SECONDS: u16 = 30;
/// Set by quorum queues, from the second delivery on. The first one leaves out messages that were given back,
/// since RabbitMQ 4.3, which has the second one for all deliveries.
const DELIVERY_COUNTS: [&str; 2] = ["x-delivery-count", "x-acquired-count"];
const REFUSAL_CODE: &str = "x-mailculvert-refusal";
const REFUSAL_REASON: &str = "x-mailculvert-reason";
/// RabbitMQ would send a copy of the refused message to every queue that these name.
const ROUTING_HEADERS: [&str; 2] = ["CC", "BCC"];

const LOST: SourceError = SourceError::Failed("the connection to RabbitMQ was lost");

struct RabbitMq {
    server: Server,
    username: String,
    password: Secret<String>,
    virtual_host: String,
    queue: String,
    dead_letters: Option<String>,
    prefetch: u16,
    limit: u64,
    memory: Arc<Memory>,
    egress: Egress,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    Ok(Box::new(RabbitMq {
        server: settings.server()?,
        username: settings.text("username")?,
        password: settings.secret("password")?,
        virtual_host: settings.text("virtual_host")?,
        queue: settings.text("queue")?,
        dead_letters: settings.optional("dead_letter_queue")?,
        prefetch: u16::try_from(source.record.prefetch).unwrap_or(u16::MAX),
        limit: shared.limit(&source.record),
        memory: Arc::clone(&shared.memory),
        egress: shared.egress.clone(),
    }))
}

/// Only the code: the text of RabbitMQ names queues and users.
fn failed(what: &'static str) -> impl Fn(lapin::Error) -> SourceError {
    /// Also given for a queue that somebody reads exclusively, which only the text tells.
    const ACCESS_REFUSED: u16 = 403;
    move |error| match error.kind() {
        ErrorKind::ProtocolError(error)
            if error.get_id() == ACCESS_REFUSED
                && !error.get_message().as_str().contains("exclusive") =>
        {
            SourceError::SignIn(what)
        }
        ErrorKind::ProtocolError(error) => SourceError::Refused(what, error.get_id().to_string()),
        _ => SourceError::Failed(what),
    }
}

impl RabbitMq {
    async fn connect(&self) -> Outcome<Connection> {
        let tls = self.tls()?;
        let mut last = SourceError::Failed("RabbitMQ cannot be reached");
        for address in self.server.check(&self.egress).await? {
            let attempt = self.connect_to(address, tls.clone());
            match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
                Ok(Ok(connection)) => return Ok(connection),
                Ok(Err(error)) => last = error,
                Err(_) => last = SourceError::Failed("RabbitMQ did not answer in time"),
            }
        }
        Err(last)
    }

    fn tls(&self) -> Outcome<Option<Arc<RustlsConnector>>> {
        if !self.server.encrypted {
            return Ok(None);
        }
        let invalid = SourceError::Settings {
            field: "certificate_authorities",
            problem: "This is not a list of valid certificates.",
        };
        let pem = self.server.authorities.as_deref().unwrap_or_default();
        let authorities = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>();
        let authorities = authorities.map_err(|_| invalid.clone())?;
        let connector = RustlsConnectorConfig::new_with_platform_verifier()
            .with_parsable_certificates(authorities)
            .connector_with_no_client_auth();
        Ok(Some(Arc::new(connector.map_err(|_| invalid)?)))
    }

    async fn connect_to(
        &self,
        address: SocketAddr,
        tls: Option<Arc<RustlsConnector>>,
    ) -> Outcome<Connection> {
        let uri = AMQPUri {
            scheme: match tls {
                Some(_) => AMQPScheme::AMQPS,
                None => AMQPScheme::AMQP,
            },
            authority: AMQPAuthority {
                userinfo: AMQPUserInfo {
                    username: self.username.clone(),
                    password: self.password.expose().clone(),
                },
                host: self.server.host.clone(),
                port: self.server.port,
            },
            vhost: self.virtual_host.clone(),
            query: AMQPQueryString {
                heartbeat: Some(HEARTBEAT_SECONDS),
                ..AMQPQueryString::default()
            },
        };
        let runtime = lapin::runtime::default_runtime().map_err(failed("no runtime"))?;
        let connect = async move |uri: AMQPUri, runtime| {
            let stream = AsyncTcpStream::connect(&runtime, address).await?;
            Ok(match &tls {
                Some(tls) => stream.into_rustls(tls, &uri.authority.host).await?,
                None => stream,
            })
        };
        let options = ConnectionProperties::default().with_connection_name("mailculvert".into());
        Connection::connector(uri, runtime, connect, options)
            .await
            .map_err(|error| match error.kind() {
                ErrorKind::IOError(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    SourceError::Failed(TLS_FAILED)
                }
                _ => failed("the connection or the sign-in failed")(error),
            })
    }

    /// Fails unless the queue exists. Takes nothing from it. An error ends the channel.
    async fn look(channel: &Channel, queue: &str, missing: &'static str) -> Outcome<u32> {
        let options = QueueDeclareOptions::default().passive();
        let found = channel.queue_declare(queue.into(), options, FieldTable::default());
        Ok(found.await.map_err(failed(missing))?.message_count())
    }

    async fn check_queues(&self, connection: &Connection) -> Outcome<Channel> {
        let channel = channel(connection).await?;
        Self::look(&channel, &self.queue, "the queue cannot be used").await?;
        if let Some(queue) = &self.dead_letters {
            Self::look(
                &channel,
                queue,
                "the queue for refused messages cannot be used",
            )
            .await?;
        }
        Ok(channel)
    }

    async fn consume(&self) -> Outcome<RabbitSession> {
        let connection = self.connect().await?;
        let control = self.check_queues(&connection).await?;
        let refusals = match &self.dead_letters {
            None => None,
            Some(queue) => {
                let channel = channel(&connection).await?;
                let confirms = channel.confirm_select(ConfirmSelectOptions::default());
                confirms
                    .await
                    .map_err(failed("publisher confirms cannot be turned on"))?;
                Some((channel, Arc::from(queue.as_str())))
            }
        };
        let deliveries = channel(&connection).await?;
        let session = RabbitSession {
            connection,
            control,
            refusals,
            deliveries,
            reading: Mutex::new(Reading {
                consumers: VecDeque::new(),
                prefetch: 0,
                sources: self.memory.sources(),
            }),
            place: (self.virtual_host.clone(), self.queue.clone()),
            prefetch: self.prefetch,
            limit: self.limit,
            memory: Arc::clone(&self.memory),
        };
        session.follow(&mut *session.reading.lock().await).await?;
        Ok(session)
    }
}

async fn channel(connection: &Connection) -> Outcome<Channel> {
    let channel = connection.create_channel().await;
    channel.map_err(failed("a channel cannot be opened"))
}

impl Client for RabbitMq {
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
            if let Some(connection) = connected.await {
                let queues = self.check_queues(&connection);
                step(&mut steps, "queues", "The queues exist.", queues).await;
                let _ = connection.close(200, "".into()).await;
            }
            steps
        })
    }
}

struct RabbitSession {
    connection: Connection,
    control: Channel,
    refusals: Option<(Channel, Arc<str>)>,
    deliveries: Channel,
    reading: Mutex<Reading>,
    /// Virtual host and queue.
    place: (String, String),
    prefetch: u16,
    limit: u64,
    memory: Arc<Memory>,
}

struct Reading {
    /// The last one is read. Those before it were canceled and have messages left.
    consumers: VecDeque<Consumer>,
    /// Of the last one.
    prefetch: u16,
    sources: watch::Receiver<usize>,
}

impl Session for RabbitSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            let mut reading = self.reading.lock().await;
            let first = loop {
                self.follow(&mut reading).await?;
                let Reading {
                    consumers, sources, ..
                } = &mut *reading;
                let consumer = consumers.front_mut().ok_or(LOST)?;
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return Ok(Vec::new()),
                    Ok(()) = sources.changed() => {}
                    next = consumer.next() => match next {
                        Some(delivery) => break delivery.map_err(|_| LOST)?,
                        None if consumers.len() > 1 => drop(consumers.pop_front()),
                        None => return Err(LOST),
                    },
                }
            };
            let mut arrivals = vec![self.arrival(first)];
            // What has arrived already. An error comes again at the next call.
            while arrivals.len() < max
                && let Some(consumer) = reading.consumers.front_mut()
            {
                match consumer.next().now_or_never() {
                    Some(Some(Ok(delivery))) => arrivals.push(self.arrival(delivery)),
                    Some(None) if reading.consumers.len() > 1 => {
                        reading.consumers.pop_front();
                    }
                    _ => break,
                }
            }
            Ok(arrivals)
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async {
            let count = RabbitMq::look(&self.control, &self.place.1, "the queue cannot be used");
            Ok(Some(u64::from(count.await?)))
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            // The acknowledgements were sent before it on the same connection.
            let _ = self.connection.close(200, "".into()).await;
        })
    }
}

impl RabbitSession {
    /// Reads with the prefetch that the memory allows now. RabbitMQ takes a new one for a new consumer only.
    async fn follow(&self, reading: &mut Reading) -> Outcome {
        let allowed = u16::try_from(self.memory.at_once(self.limit)).unwrap_or(u16::MAX);
        let prefetch = allowed.min(self.prefetch);
        if prefetch == reading.prefetch {
            return Ok(());
        }
        if let Some(consumer) = reading.consumers.back() {
            let options = BasicCancelOptions::default();
            let canceled = self.deliveries.basic_cancel(consumer.tag(), options);
            canceled.await.map_err(|_| LOST)?;
        }
        let qos = BasicQosOptions::default();
        let qos = self.deliveries.basic_qos(prefetch, qos).await;
        qos.map_err(failed("the prefetch cannot be set"))?;
        let consumer = self.deliveries.basic_consume(
            self.place.1.as_str().into(),
            "".into(),
            BasicConsumeOptions::default(),
            FieldTable::default(),
        );
        let consumer = consumer.await.map_err(failed("the queue cannot be read"))?;
        reading.consumers.push_back(consumer);
        reading.prefetch = prefetch;
        Ok(())
    }

    fn arrival(&self, mut delivery: Delivery) -> Arrival {
        let headers = delivery
            .properties
            .headers()
            .as_ref()
            .map(FieldTable::inner);
        let header = |name: &str| headers.and_then(|headers| headers.get(name));
        let envelope = header(ENVELOPE_ATTRIBUTE).map(|value| match value {
            AMQPValue::LongString(text) => text.as_bytes().to_vec(),
            AMQPValue::ByteArray(bytes) => bytes.as_slice().to_vec(),
            // Refused with everything else that is not JSON.
            _ => Vec::new(),
        });
        let earlier = DELIVERY_COUNTS
            .iter()
            .filter_map(|name| header(name))
            .filter_map(count);
        let earlier = earlier.max().unwrap_or(0);
        let (host, queue) = &self.place;
        let id = delivery.properties.message_id().as_ref();
        let position = id.filter(|id| !id.is_empty()).and_then(|id| {
            let text = serde_json::to_string(&(host, queue, id.as_str())).ok()?;
            SourcePosition::try_from(text).ok()
        });
        let size = delivery.data.len() as u64;
        // The dead-letter queue gets an exact copy, so only without one the body can be moved.
        let message = match self.refusals {
            Some(_) => Payload::copy(envelope.as_deref(), &delivery.data, self.limit),
            None => Ok(Payload {
                envelope,
                body: std::mem::take(&mut delivery.data),
            }),
        };
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The message has no usable message_id, so a repeated delivery could not be recognized.",
            )),
            size,
            message,
            attempt: earlier.saturating_add(1),
            receipt: Box::new(RabbitReceipt {
                delivery,
                refusals: self.refusals.clone(),
            }),
        }
    }
}

fn count(value: &AMQPValue) -> Option<u32> {
    match value {
        AMQPValue::LongLongInt(count) => u32::try_from(*count).ok(),
        AMQPValue::LongInt(count) => u32::try_from(*count).ok(),
        AMQPValue::LongUInt(count) => Some(*count),
        _ => None,
    }
}

struct RabbitReceipt {
    delivery: Delivery,
    refusals: Option<(Channel, Arc<str>)>,
}

/// Keeps what the producer set, except what would lose the copy, send it elsewhere, or be refused.
fn refused_properties(original: &BasicProperties, refusal: Refusal) -> BasicProperties {
    let original_headers = original.headers().as_ref().map(FieldTable::inner);
    let mut headers = FieldTable::default();
    for (name, value) in original_headers.into_iter().flatten() {
        let name_text = name.as_str();
        if !ROUTING_HEADERS.contains(&name_text) && !DELIVERY_COUNTS.contains(&name_text) {
            headers.insert(name.clone(), value.clone());
        }
    }
    let text = |text: &str| AMQPValue::LongString(text.into());
    headers.insert(REFUSAL_CODE.into(), text(refusal.code.as_str()));
    headers.insert(REFUSAL_REASON.into(), text(refusal.reason));
    let mut kept = BasicProperties::default()
        .with_headers(headers)
        // Persistent.
        .with_delivery_mode(2);
    macro_rules! keep {
        ($($get:ident $set:ident)+) => {$(
            if let Some(value) = original.$get().clone() {
                kept = kept.$set(value);
            }
        )+};
    }
    // Not `expiration`, which would delete the copy, nor `user_id`, which must be that of the publisher.
    keep! {
        content_type with_content_type
        content_encoding with_content_encoding
        correlation_id with_correlation_id
        message_id with_message_id
        timestamp with_timestamp
        kind with_type
        app_id with_app_id
    }
    kept
}

impl Receipt for RabbitReceipt {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            let acknowledged = self.delivery.ack(BasicAckOptions::default()).await;
            acknowledged.map(|_| ()).map_err(|_| LOST)
        })
    }

    fn keeps_refused(&self) -> bool {
        self.refusals.is_some()
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let Some((channel, queue)) = &self.refusals else {
                return Ok(false);
            };
            let published = channel.basic_publish(
                "".into(),
                (&**queue).into(),
                BasicPublishOptions {
                    mandatory: true,
                    ..BasicPublishOptions::default()
                },
                &self.delivery.data,
                refused_properties(&self.delivery.properties, refusal),
            );
            let confirmed = published.await.map_err(|_| LOST)?.await.map_err(|_| LOST)?;
            // A message that was returned found no queue, although it is confirmed.
            if !matches!(confirmed, Confirmation::Ack(None)) {
                return Ok(false);
            }
            self.accept().await?;
            Ok(true)
        })
    }

    /// RabbitMQ has no delay of its own, so the message waits here, unacknowledged.
    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(async move {
            tokio::time::sleep(after).await;
            let options = BasicNackOptions {
                requeue: true,
                ..BasicNackOptions::default()
            };
            let returned = self.delivery.nack(options).await;
            returned.map(|_| ()).map_err(|_| LOST)
        })
    }

    /// Closing the connection gives it back. Doing it now would only bring it here again.
    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_message_keeps_its_properties_but_cannot_get_lost() {
        let mut headers = FieldTable::default();
        for name in [
            "CC",
            "BCC",
            "x-order",
            "x-delivery-count",
            "x-acquired-count",
        ] {
            headers.insert(name.into(), AMQPValue::LongString("1".into()));
        }
        let original = BasicProperties::default()
            .with_headers(headers)
            .with_message_id("m1".into())
            .with_type("mail".into())
            .with_user_id("shop".into())
            .with_expiration("1000".into())
            .with_delivery_mode(1);
        let kept = refused_properties(&original, ErrorCode::PolicyDenied.into());
        assert_eq!(kept.message_id(), original.message_id());
        assert_eq!(kept.kind(), original.kind());
        assert_eq!(*kept.delivery_mode(), Some(2));
        assert!(kept.expiration().is_none() && kept.user_id().is_none());
        let headers = kept.headers().clone().unwrap();
        let names: Vec<_> = headers.inner().keys().map(|name| name.as_str()).collect();
        assert_eq!(names, [REFUSAL_REASON, REFUSAL_CODE, "x-order"]);
    }
}
