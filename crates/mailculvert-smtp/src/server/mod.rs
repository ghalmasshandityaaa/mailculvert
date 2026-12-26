//! The submission server.

mod answer;
mod command;
mod gate;
mod received;
mod session;

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use ipnet::IpNet;
use mailculvert_app::header::Scan;
use mailculvert_app::ports::{Clock, Entropy, Reply};
use mailculvert_domain::{
    error::DomainError,
    id::{CredentialId, MessageId, SmtpSessionId},
    rules::SenderPattern,
    state::RecipientState,
    submission::{
        DeliveryMode, DomainName, EmailAddress, EnvelopeSender, MessageClass, TenantScope,
    },
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use crate::wire::BoxStream;
use gate::Gate;

/// Whether a line is a valid command, for [`crate::fuzzing`].
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn parses(line: &[u8]) -> bool {
    command::parse(line).is_ok()
}

// Configuration ---------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Used in the greeting, the EHLO reply and the `Received` header.
    pub hostname: DomainName,
    pub max_sessions: usize,
    /// An IPv6 address counts as its /64 network, here and for failed sign-ins.
    pub max_sessions_per_address: usize,
    /// Without CRLF. Covers sign-in data, for which RFC 4954 section 4 suggests 12288.
    pub max_command_line: usize,
    /// Without CRLF. RFC 5322 section 2.1.1 allows 998.
    pub max_data_line: usize,
    pub max_header_size: usize,
    pub max_message_size: u64,
    pub max_recipients: u32,
    /// Permanent errors in a row, without an accepted message, before the session is closed.
    pub max_errors: u32,
    pub max_auth_failures: u32,
    /// Within `auth_failure_window`. Clients behind one NAT or container gateway share this.
    pub max_auth_failures_per_address: u32,
    pub auth_failure_window: Duration,
    pub auth_failure_delay: Duration,
    /// Messages with this many `Received` headers are loops. RFC 5321 section 6.3 asks for 100.
    pub max_hops: usize,
    pub tls_timeout: Duration,
    /// From the connection to a successful sign-in, whatever the client sends in between. A place is
    /// taken all that time, and nobody knows yet by whom.
    pub sign_in_timeout: Duration,
    /// For one complete command, and for the client to take a reply.
    pub command_timeout: Duration,
    /// Between two pieces of message data.
    pub data_timeout: Duration,
    /// For the whole message data.
    pub message_timeout: Duration,
    /// How long running transactions may go on after a shutdown began.
    pub shutdown_grace: Duration,
}

impl ServerConfig {
    pub fn new(hostname: DomainName) -> Self {
        const MINUTE: Duration = Duration::from_secs(60);
        Self {
            hostname,
            max_sessions: 512,
            max_sessions_per_address: 64,
            max_command_line: 12 * 1024,
            max_data_line: 998,
            max_header_size: 128 * 1024,
            max_message_size: 32 * 1024 * 1024,
            max_recipients: 1000,
            max_errors: 20,
            max_auth_failures: 3,
            max_auth_failures_per_address: 20,
            auth_failure_window: 10 * MINUTE,
            auth_failure_delay: Duration::from_secs(2),
            max_hops: 100,
            tls_timeout: Duration::from_secs(30),
            sign_in_timeout: MINUTE,
            command_timeout: 5 * MINUTE,
            data_timeout: 3 * MINUTE,
            message_timeout: 30 * MINUTE,
            shutdown_grace: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    StartTls,
    Implicit,
}

// Ports -----------------------------------------------------------------------------

/// Deliberately without `Debug`.
pub struct Credentials<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub client: IpAddr,
}

/// What a credential may do. The session enforces everything here except `classes` and `mode`,
/// which it hands to the sink.
#[derive(Clone, Debug)]
pub struct Identity {
    pub credential: CredentialId,
    pub tenant: TenantScope,
    /// A sender must match one of them.
    pub senders: Vec<SenderPattern>,
    pub allows_null_sender: bool,
    pub classes: Vec<MessageClass>,
    /// `None` when the credential works from everywhere.
    pub networks: Option<Vec<IpNet>>,
    pub max_message_size: Option<u64>,
    pub max_recipients: Option<u32>,
    pub mode: DeliveryMode,
    /// Whether the project shows these in the `Received` header.
    pub trace_client: bool,
    pub trace_credential: bool,
}

pub trait Authenticator: Send + Sync + 'static {
    /// A retryable error tells the client to come back later. Any other error counts as a failed
    /// sign-in and looks the same to the client whatever its code, so it cannot probe for names.
    fn authenticate(
        &self,
        credentials: Credentials<'_>,
    ) -> impl Future<Output = Result<Identity, DomainError>> + Send;
}

#[derive(Clone, Debug)]
pub struct SessionInfo {
    pub id: SmtpSessionId,
    pub client: IpAddr,
    pub identity: Arc<Identity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodySummary {
    /// Bytes from the client, without the `Received` header.
    pub size: u64,
    pub scan: Scan,
    pub has_eight_bit: bool,
}

#[derive(Clone, Debug)]
pub enum Completion {
    /// Durable, and delivered later.
    Stored(MessageId),
    /// Synchronous mode: durable, with the state of every recipient after the attempt.
    ///
    /// SMTP has one reply for all recipients, and a client that gets an error sends the whole
    /// message again. So the reply is
    ///
    /// - `250` as soon as one recipient was accepted, may have been accepted (`unknown`) or is
    ///   still pending here. Its text counts the recipients that failed; their details are in the
    ///   message's timeline.
    /// - `451` if all failed and at least one for a reason that can pass (`dead`, `expired`,
    ///   `cancelled`).
    /// - `554` if every recipient was rejected or suppressed.
    ///
    /// The sink must therefore not keep a message pending and report it as failed.
    Attempted {
        id: MessageId,
        recipients: Vec<(RecipientState, Option<Reply>)>,
    },
}

pub trait SubmissionSink: Send + Sync + 'static {
    type Transaction: Transaction;

    /// Decides MAIL. The session has already checked the sender against the identity.
    fn begin(
        &self,
        session: &SessionInfo,
        sender: EnvelopeSender,
        declared_size: Option<u64>,
    ) -> impl Future<Output = Result<Self::Transaction, DomainError>> + Send;
}

/// One message. Dropping it, at any point before `finish` returned, is the order to discard it.
pub trait Transaction: Send {
    /// Decides one RCPT. An error leaves the recipients accepted before in place.
    fn recipient(
        &mut self,
        address: EmailAddress,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// `received` is the gateway's own header. It belongs in front of the stored body, but not in
    /// the idempotency fingerprint.
    fn begin_body(
        &mut self,
        received: &str,
    ) -> impl Future<Output = Result<(), DomainError>> + Send;

    fn write(&mut self, chunk: &[u8]) -> impl Future<Output = Result<(), DomainError>> + Send;

    /// Returns success only when the message is durable. The session waits as long as it takes and
    /// does not stop this when the client disconnects, so a synchronous delivery must limit its
    /// own time: RFC 6409 section 5.3 asks for a reply within two minutes.
    fn finish(
        self,
        body: BodySummary,
    ) -> impl Future<Output = Result<Completion, DomainError>> + Send;
}

// Listener --------------------------------------------------------------------------

pub struct Server<A, S> {
    /// Each session keeps the one that it began with.
    config: RwLock<Arc<ServerConfig>>,
    tls: TlsAcceptor,
    authenticator: A,
    sink: S,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    gate: Arc<Gate>,
}

impl<A: Authenticator, S: SubmissionSink> Server<A, S> {
    /// Certificates can change while the server runs if `tls` has a resolver that reloads them.
    pub fn new(
        config: ServerConfig,
        tls: Arc<rustls::ServerConfig>,
        authenticator: A,
        sink: S,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            gate: Arc::new(Gate::new(&config)),
            config: RwLock::new(Arc::new(config)),
            tls: tls.into(),
            authenticator,
            sink,
            clock,
            entropy,
        }
    }

    fn config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.config.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Changes the configuration for the sessions that begin from now on. Those that are open go on.
    pub fn configure(&self, change: impl FnOnce(&mut ServerConfig)) {
        let mut current = self.config.write().unwrap_or_else(PoisonError::into_inner);
        change(Arc::make_mut(&mut current));
        self.gate.configure(&current);
    }

    /// How many sessions are open, over all listeners.
    pub fn sessions(&self) -> usize {
        self.gate.sessions()
    }

    /// Accepts connections until `shutdown`, then waits for running transactions within the grace
    /// period. Listeners that share one `Server` share its limits.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mode: TlsMode,
        shutdown: CancellationToken,
    ) {
        let mut sessions = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(ended) = sessions.join_next() => {
                    if ended.is_err() {
                        tracing::error!(event = "smtp.server.session_failed");
                    }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, peer)) => self.admit(stream, peer, mode, &shutdown, &mut sessions),
                Err(error) => {
                    // Out of file descriptors, most likely: closing sessions will free some.
                    tracing::error!(event = "smtp.server.accept_failed", kind = %error.kind());
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
        drop(listener);
        let all_ended = async { while sessions.join_next().await.is_some() {} };
        if timeout(self.config().shutdown_grace, all_ended)
            .await
            .is_err()
        {
            tracing::warn!(
                event = "smtp.server.sessions_aborted",
                sessions = sessions.len()
            );
            sessions.shutdown().await;
        }
    }

    fn admit(
        self: &Arc<Self>,
        mut stream: TcpStream,
        peer: SocketAddr,
        mode: TlsMode,
        shutdown: &CancellationToken,
        sessions: &mut JoinSet<()>,
    ) {
        let client = peer.ip().to_canonical();
        let Some(slot) = self.gate.enter(client) else {
            tracing::warn!(event = "smtp.server.connection_refused");
            // Inside implicit TLS there is nobody to tell yet.
            if mode == TlsMode::StartTls {
                // These tasks end within a second, so they need no slot.
                sessions.spawn(async move {
                    let reply = b"421 4.3.2 Too many connections, try again later\r\n";
                    let _ = timeout(Duration::from_secs(1), stream.write_all(reply)).await;
                });
            }
            return;
        };
        // Replies are written whole; waiting to fill a packet only adds delay.
        let _ = stream.set_nodelay(true);
        let server = Arc::clone(self);
        let shutdown = shutdown.clone();
        sessions.spawn(async move {
            let _slot = slot;
            server
                .session(Box::new(stream), client, mode, &shutdown)
                .await;
        });
    }

    /// Runs one session to its end. Connection limits apply only in [`Server::serve`].
    pub async fn session(
        &self,
        stream: BoxStream,
        client: IpAddr,
        mode: TlsMode,
        shutdown: &CancellationToken,
    ) {
        let mut random = [0; 10];
        self.entropy.fill(&mut random);
        let id = SmtpSessionId::new(self.clock.now(), random);
        tracing::debug!(event = "smtp.server.session_opened", session = %id);
        let end = session::run(self, &self.config(), stream, client, id, mode, shutdown).await;
        tracing::debug!(event = "smtp.server.session_closed", session = %id, end = ?end);
    }
}
