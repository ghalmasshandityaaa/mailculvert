//! NATS Core subjects, read in a queue group. **At most once**: NATS keeps nothing. What is published while
//! the gateway is down, disconnected, paused or busy is gone. JetStream is the source that keeps messages.
//!
//! **Identity:** none. Every delivery is a new message, and only its `idempotency_key` recognizes a
//! repetition, for 24 hours. `Nats-Msg-Id` means something to JetStream only and is ignored.
//!
//! **Acknowledgement:** NATS has none. With replies on, a request is answered after the commit, so that a
//! requester without an answer publishes again, with the same key. A refused message is quarantined.
//!
//! **Loss:** what arrives while [`BUFFER`] messages wait, and what the gateway holds when it stops, is counted.
//! What the server never delivered cannot be.
//!
//! **Egress:** async-nats gets one checked address and takes the host only as the name in the certificate. It
//! does not follow the servers that a cluster announces, and a lost connection ends the session, so that the
//! next one is checked again.

use std::{
    error::Error,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_nats::{ConnectErrorKind, ConnectOptions, Event, Subject};
use futures_util::StreamExt;
use mailculvert_app::{
    ports::{BoxFuture, Entropy, TestStep},
    sources::StoredSource,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::Egress;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Shared, step},
    inbox::{Inbox, Load, Sender},
    message::ENVELOPE_ATTRIBUTE,
    settings::{Server, Settings, TLS_FAILED},
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(20);
/// Messages that wait for the runner. NATS does not hold back, so more are dropped.
const BUFFER: usize = 1024;

pub(crate) const LOST: SourceError = SourceError::Failed("the connection to NATS was lost");

/// The way to a NATS server, for both kinds.
pub(crate) struct Access {
    server: Server,
    username: String,
    password: Secret<String>,
    egress: Egress,
}

impl Access {
    pub fn new(settings: &Settings<'_>, egress: &Egress) -> Outcome<Self> {
        Ok(Self {
            server: settings.server()?,
            username: settings.text("username")?,
            password: settings.secret("password")?,
            egress: egress.clone(),
        })
    }

    /// The token is cancelled once the connection is of no more use. With `publishes_to_others`, a publish
    /// that the server does not permit is no reason for that: whoever sent a request chose the subject.
    pub async fn connect(
        &self,
        publishes_to_others: bool,
    ) -> Outcome<(async_nats::Client, CancellationToken)> {
        let tls = match self.server.encrypted {
            true => Some(self.server.tls_config()?),
            false => None,
        };
        let mut last = SourceError::Failed("NATS cannot be reached");
        for address in self.server.check(&self.egress).await? {
            let broken = CancellationToken::new();
            let options = self.options(tls.as_deref(), broken.clone(), publishes_to_others);
            match tokio::time::timeout(CONNECT_TIMEOUT, connect(options, address)).await {
                Ok(Ok(client)) => return Ok((client, broken)),
                Ok(Err(error)) => last = error,
                Err(_) => last = SourceError::Failed("NATS did not answer in time"),
            }
        }
        Err(last)
    }

    fn options(
        &self,
        tls: Option<&rustls::ClientConfig>,
        broken: CancellationToken,
        publishes_to_others: bool,
    ) -> ConnectOptions {
        let user = self.username.clone();
        let password = self.password.expose().clone();
        let options = ConnectOptions::with_user_and_password(user, password)
            .name("mailculvert")
            .ignore_discovered_servers()
            // One try of its own, to the same checked address. `0` would mean for ever.
            .max_reconnects(1)
            .connection_timeout(CONNECT_TIMEOUT)
            .ping_interval(PING_INTERVAL)
            .event_callback(move |event| {
                let is_broken = match event {
                    Event::Disconnected | Event::Closed => true,
                    Event::ServerError(error) => {
                        !(publishes_to_others && error.to_string().contains("for Publish"))
                    }
                    _ => false,
                };
                if is_broken {
                    broken.cancel();
                }
                std::future::ready(())
            });
        let Some(tls) = tls else { return options };
        let name = self.server.host.trim_start_matches('[');
        options
            .require_tls(true)
            .tls_server_name(name.trim_end_matches(']'))
            .tls_client_config(tls.clone())
    }
}

async fn connect(options: ConnectOptions, address: SocketAddr) -> Outcome<async_nats::Client> {
    let connected = options.connect(format!("nats://{address}")).await;
    connected.map_err(|error| match error.kind() {
        ConnectErrorKind::Authentication | ConnectErrorKind::AuthorizationViolation => {
            SourceError::SignIn("the sign-in to NATS failed")
        }
        ConnectErrorKind::Tls => SourceError::Failed(TLS_FAILED),
        _ if is_invalid_data(&error) => SourceError::Failed(TLS_FAILED),
        _ => SourceError::Failed("the connection to NATS failed"),
    })
}

/// How rustls reports a bad certificate through a stream.
fn is_invalid_data(error: &(dyn Error + 'static)) -> bool {
    let io = error.downcast_ref::<io::Error>();
    io.is_some_and(|io| io.kind() == io::ErrorKind::InvalidData)
        || error.source().is_some_and(is_invalid_data)
}

struct Core {
    access: Access,
    subject: String,
    queue_group: String,
    replies: bool,
    /// What may wait for the runner.
    buffer: Load,
    limit: u64,
    entropy: Arc<dyn Entropy>,
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    Ok(Box::new(Core {
        access: Access::new(&settings, &shared.egress)?,
        subject: settings.text("subject")?,
        queue_group: settings.text("queue_group")?,
        replies: settings.text("reply")? == "yes",
        buffer: Load {
            items: BUFFER,
            bytes: shared.memory.share(),
        },
        limit: shared.limit(&source.record),
        entropy: Arc::clone(&shared.entropy),
    }))
}

struct Received {
    message: async_nats::Message,
    /// Made up: NATS has no identity. The same as long as the gateway holds the message.
    position: String,
    attempt: u32,
}

impl Core {
    async fn subscribe(&self) -> Outcome<CoreSession> {
        let (client, broken) = self.access.connect(self.replies).await?;
        let failed = SourceError::Failed("the subject cannot be subscribed");
        let subscriber = client.queue_subscribe(self.subject.clone(), self.queue_group.clone());
        let mut subscriber = subscriber.await.map_err(|_| failed.clone())?;
        // The server has the subscription once this is answered.
        client.flush().await.map_err(|_| failed)?;
        let (sender, inbox) = Inbox::new();
        let again = sender.clone();
        let dropped = Arc::new(AtomicU64::new(0));
        let pump = {
            let (dropped, broken) = (Arc::clone(&dropped), broken.clone());
            let entropy = Arc::clone(&self.entropy);
            let buffer = self.buffer;
            tokio::spawn(async move {
                while let Some(message) = subscriber.next().await {
                    let mut id = [0; 16];
                    entropy.fill(&mut id);
                    let size = message.payload.len() as u64;
                    let received = Received {
                        message,
                        position: format!("[\"nats\",\"{:032x}\"]", u128::from_le_bytes(id)),
                        attempt: 1,
                    };
                    if !sender.offer(received, size, buffer) {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                broken.cancel();
            })
        };
        Ok(CoreSession {
            client,
            broken,
            inbox,
            again,
            dropped,
            pump,
            replies: self.replies,
            limit: self.limit,
        })
    }
}

impl Client for Core {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async { Ok(Box::new(self.subscribe().await?) as Box<dyn Session>) })
    }

    /// Does not subscribe: it could take a message.
    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let connect = self.access.connect(self.replies);
            step(
                &mut steps,
                "connection",
                "Connected and signed in.",
                connect,
            )
            .await;
            steps
        })
    }
}

struct CoreSession {
    client: async_nats::Client,
    broken: CancellationToken,
    inbox: Inbox<Received>,
    again: Sender<Received>,
    dropped: Arc<AtomicU64>,
    pump: JoinHandle<()>,
    replies: bool,
    limit: u64,
}

impl Session for CoreSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            let taken = self.inbox.take(max, stop, &self.broken).await;
            let taken = taken.ok_or(LOST)?;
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
        if !last {
            return dropped;
        }
        self.pump.abort();
        dropped + self.inbox.len() as u64
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            self.pump.abort();
            // Sends the replies first.
            let _ = self.client.flush().await;
            let _ = self.client.drain().await;
        })
    }
}

impl CoreSession {
    fn arrival(&self, received: Received) -> Arrival {
        let message = &received.message;
        let headers = message.headers.as_ref();
        let envelope = headers.and_then(|headers| headers.get(ENVELOPE_ATTRIBUTE));
        let position = SourcePosition::try_from(received.position.clone());
        // A requester must not make the gateway publish to the server's own subjects.
        let reply = message
            .reply
            .clone()
            .filter(|subject| self.replies && !subject.starts_with('$'));
        Arrival {
            position: position.map_err(|_| Refusal::from(ErrorCode::Internal)),
            message: Payload::copy(
                envelope.map(|value| value.as_str().as_bytes()),
                &message.payload,
                self.limit,
            ),
            size: message.payload.len() as u64,
            attempt: received.attempt,
            receipt: Box::new(CoreReceipt {
                reply: reply.map(|subject| (self.client.clone(), subject)),
                refusal: None,
                received: Some(received),
                again: self.again.clone(),
                dropped: Arc::clone(&self.dropped),
            }),
        }
    }
}

struct CoreReceipt {
    reply: Option<(async_nats::Client, Subject)>,
    refusal: Option<ErrorCode>,
    /// `None` once it is settled. Dropping it before that loses the message.
    received: Option<Received>,
    again: Sender<Received>,
    dropped: Arc<AtomicU64>,
}

impl Drop for CoreReceipt {
    fn drop(&mut self) {
        if self.received.is_some() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Receipt for CoreReceipt {
    /// The answer to a request. Nothing else tells NATS anything.
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            self.received = None;
            let Some((client, subject)) = &self.reply else {
                return Ok(());
            };
            let answer = match self.refusal {
                None => r#"{"status":"accepted"}"#.to_owned(),
                Some(code) => format!(r#"{{"status":"refused","code":"{}"}}"#, code.as_str()),
            };
            let published = client.publish(subject.clone(), answer.into()).await;
            published.map_err(|_| LOST)
        })
    }

    fn keeps_refused(&self) -> bool {
        false
    }

    fn refusing(&mut self, refusal: Refusal) {
        self.refusal = Some(refusal.code);
    }

    fn refuse(&mut self, _: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async { Ok(false) })
    }

    /// NATS delivers nothing again, so the gateway keeps the message.
    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(async move {
            tokio::time::sleep(after).await;
            if let Some(mut received) = self.received.take() {
                received.attempt = received.attempt.saturating_add(1);
                let size = received.message.payload.len() as u64;
                self.again.send(received, size);
            }
            Ok(())
        })
    }

    /// There is nowhere to give it back to. Dropping it counts the loss.
    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async { Ok(()) })
    }
}
