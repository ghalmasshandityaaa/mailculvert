//! Shared by the test binaries; each uses only a part of it.
#![allow(dead_code)]

use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use mailculvert_app::ports::{Clock, Entropy};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{CredentialId, MessageId, ProjectId, WorkspaceId},
    submission::{
        DeliveryMode, EmailAddress, EnvelopeSender, Environment, MessageClass, TenantScope,
    },
    time::Timestamp,
};
use mailculvert_smtp::{
    BoxStream,
    server::{
        Authenticator, BodySummary, Completion, Credentials, Identity, Server, ServerConfig,
        SessionInfo, SubmissionSink, TlsMode, Transaction,
    },
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

pub const NOW: Timestamp = Timestamp::from_micros(1_798_185_600_000_000);

pub struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        NOW
    }
}

#[derive(Default)]
pub struct Counter(AtomicU64);
impl Entropy for Counter {
    fn fill(&self, bytes: &mut [u8]) {
        let next = self.0.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        for (byte, value) in bytes.iter_mut().rev().zip(next.iter().rev()) {
            *byte = *value;
        }
    }
}

// Certificates ------------------------------------------------------------------------

pub struct Certificate {
    pub der: CertificateDer<'static>,
    pub pem: String,
    pub key_pem: String,
    pub server: Arc<rustls::ServerConfig>,
}

pub fn certificate(names: &[&str]) -> Certificate {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let made = rcgen::generate_simple_self_signed(names).unwrap();
    let der = made.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key.into())
        .unwrap();
    Certificate {
        pem: made.cert.pem(),
        key_pem: made.signing_key.serialize_pem(),
        der,
        server: Arc::new(server),
    }
}

pub fn tls_connector(certificate: &Certificate) -> TlsConnector {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.der.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

// Ports of the server -----------------------------------------------------------------

pub fn identity() -> Identity {
    Identity {
        credential: CredentialId::new(NOW, [1; 10]),
        tenant: TenantScope {
            workspace: WorkspaceId::new(NOW, [1; 10]),
            project: ProjectId::new(NOW, [1; 10]),
            environment: Environment::Development,
        },
        senders: vec!["@example.com".parse().unwrap()],
        allows_null_sender: false,
        classes: vec![MessageClass::Transactional],
        networks: None,
        max_message_size: None,
        max_recipients: None,
        mode: DeliveryMode::Durable,
        trace_client: false,
        trace_credential: false,
    }
}

/// Knows `app` with `secret`. `down` meets an unavailable store.
pub struct Auth {
    pub identity: Identity,
    pub calls: Arc<AtomicU64>,
}
impl Authenticator for Auth {
    async fn authenticate(&self, given: Credentials<'_>) -> Result<Identity, DomainError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        match (given.username, given.password) {
            ("app", "secret") => Ok(self.identity.clone()),
            ("down", _) => Err(ErrorCode::StorageUnavailable.into()),
            // The client must not see the difference.
            ("ghost", _) => Err(ErrorCode::NotFound.into()),
            _ => Err(ErrorCode::AuthenticationFailed.into()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Message {
    pub sender: String,
    pub declared: Option<u64>,
    pub recipients: Vec<String>,
    pub received: String,
    pub body: Vec<u8>,
    pub summary: Option<BodySummary>,
}

#[derive(Default)]
pub struct SinkLog {
    pub begun: usize,
    pub accepted: Vec<Message>,
    pub discarded: Vec<Message>,
}

#[derive(Clone)]
pub struct Sink {
    pub log: Arc<Mutex<SinkLog>>,
    /// `finish` takes one permit. Close to none to hold it.
    pub finish: Arc<Semaphore>,
    /// Signals that `finish` was called.
    pub finishing: Arc<Semaphore>,
    pub completion: Arc<Mutex<Option<Result<Completion, ErrorCode>>>>,
    /// Off for measurements.
    pub keep_body: bool,
}
impl Default for Sink {
    fn default() -> Self {
        Self {
            log: Arc::default(),
            finish: Arc::new(Semaphore::new(1_000_000)),
            finishing: Arc::new(Semaphore::new(0)),
            completion: Arc::default(),
            keep_body: true,
        }
    }
}

pub struct Tx {
    sink: Sink,
    message: Option<Message>,
}
impl Drop for Tx {
    fn drop(&mut self) {
        if let Some(message) = self.message.take() {
            self.sink.log.lock().unwrap().discarded.push(message);
        }
    }
}
impl SubmissionSink for Sink {
    type Transaction = Tx;
    async fn begin(
        &self,
        _: &SessionInfo,
        sender: EnvelopeSender,
        declared: Option<u64>,
    ) -> Result<Tx, DomainError> {
        self.log.lock().unwrap().begun += 1;
        let sender = match sender {
            EnvelopeSender::Null => "<>".to_owned(),
            EnvelopeSender::Mailbox(a) if a.local_part() == "quota" => {
                return Err(ErrorCode::QuotaExhausted.into());
            }
            EnvelopeSender::Mailbox(a) => a.as_str().to_owned(),
        };
        Ok(Tx {
            sink: self.clone(),
            message: Some(Message {
                sender,
                declared,
                ..Message::default()
            }),
        })
    }
}
impl Transaction for Tx {
    async fn recipient(&mut self, address: EmailAddress) -> Result<(), DomainError> {
        if address.local_part() == "suppressed" {
            return Err(ErrorCode::RecipientSuppressed.into());
        }
        let message = self.message.as_mut().unwrap();
        message.recipients.push(address.as_str().to_owned());
        Ok(())
    }
    async fn begin_body(&mut self, received: &str) -> Result<(), DomainError> {
        self.message.as_mut().unwrap().received = received.to_owned();
        Ok(())
    }
    async fn write(&mut self, chunk: &[u8]) -> Result<(), DomainError> {
        if self.sink.keep_body {
            self.message.as_mut().unwrap().body.extend_from_slice(chunk);
        }
        Ok(())
    }
    async fn finish(mut self, body: BodySummary) -> Result<Completion, DomainError> {
        self.sink.finishing.add_permits(1);
        self.sink.finish.acquire().await.unwrap().forget();
        let completion = self.sink.completion.lock().unwrap().clone();
        if let Some(Err(code)) = completion {
            return Err(code.into());
        }
        let mut message = self.message.take().unwrap();
        message.summary = Some(body);
        self.sink.log.lock().unwrap().accepted.push(message);
        match completion {
            Some(Ok(completion)) => Ok(completion),
            _ => Ok(Completion::Stored(MessageId::new(NOW, [7; 10]))),
        }
    }
}

// Server under test ---------------------------------------------------------------------

pub struct Fixture {
    pub server: Arc<Server<Auth, Sink>>,
    pub sink: Sink,
    pub auth_calls: Arc<AtomicU64>,
    pub certificate: Certificate,
    pub shutdown: CancellationToken,
}

pub fn fixture() -> Fixture {
    fixture_with(|_, _| {})
}

pub fn fixture_with(edit: impl FnOnce(&mut ServerConfig, &mut Identity)) -> Fixture {
    build(Sink::default(), edit)
}

pub fn build(sink: Sink, edit: impl FnOnce(&mut ServerConfig, &mut Identity)) -> Fixture {
    let certificate = certificate(&["localhost", "127.0.0.1"]);
    let mut config = ServerConfig::new("mx.example.com".parse().unwrap());
    let mut identity = identity();
    edit(&mut config, &mut identity);
    let auth_calls = Arc::<AtomicU64>::default();
    let server = Server::new(
        config,
        Arc::clone(&certificate.server),
        Auth {
            identity,
            calls: Arc::clone(&auth_calls),
        },
        sink.clone(),
        Arc::new(FixedClock),
        Arc::new(Counter::default()),
    );
    Fixture {
        server: Arc::new(server),
        sink,
        auth_calls,
        certificate,
        shutdown: CancellationToken::new(),
    }
}

pub const CLIENT: &str = "192.0.2.7";

impl Fixture {
    /// A session over memory. The task ends when the session does.
    pub fn open(&self, mode: TlsMode) -> (BoxStream, JoinHandle<()>) {
        let (ours, theirs) = duplex(64 * 1024);
        let server = Arc::clone(&self.server);
        let shutdown = self.shutdown.clone();
        let client: IpAddr = CLIENT.parse().unwrap();
        let session = tokio::spawn(async move {
            server
                .session(Box::new(theirs), client, mode, &shutdown)
                .await;
        });
        (Box::new(ours), session)
    }

    pub async fn plain(&self) -> Client {
        let (stream, session) = self.open(TlsMode::StartTls);
        let mut client = Client::new(stream, Some(session));
        client.expect(220).await;
        client
    }

    pub async fn handshake(&self, stream: BoxStream) -> BoxStream {
        let name = ServerName::try_from("localhost").unwrap();
        let connector = tls_connector(&self.certificate);
        Box::new(connector.connect(name, stream).await.unwrap())
    }

    pub async fn tls(&self) -> Client {
        let (stream, session) = self.open(TlsMode::Implicit);
        let mut client = Client::new(self.handshake(stream).await, Some(session));
        client.expect(220).await;
        client
    }

    pub async fn signed_in(&self) -> Client {
        let mut client = self.tls().await;
        client.ask("EHLO app.example.com", 250).await;
        client.ask(AUTH, 235).await;
        client
    }

    /// Signed in, with one recipient accepted.
    pub async fn with_recipient(&self) -> Client {
        let mut client = self.signed_in().await;
        client.ask("MAIL FROM:<a@example.com>", 250).await;
        client.ask("RCPT TO:<b@example.net>", 250).await;
        client
    }

    pub fn accepted(&self) -> Vec<Message> {
        self.sink.log.lock().unwrap().accepted.clone()
    }

    pub fn discarded(&self) -> usize {
        self.sink.log.lock().unwrap().discarded.len()
    }

    pub fn begun(&self) -> usize {
        self.sink.log.lock().unwrap().begun
    }
}

/// `\0app\0secret`
pub const AUTH: &str = "AUTH PLAIN AGFwcABzZWNyZXQ=";
pub const MAIL: &str = "From: a@example.com\r\nSubject: hi\r\n\r\nHello\r\n";

/// A client that sends exactly what it is told.
pub struct Client {
    pub stream: BoxStream,
    pub input: Vec<u8>,
    pub session: Option<JoinHandle<()>>,
}

impl Client {
    pub fn new(stream: BoxStream, session: Option<JoinHandle<()>>) -> Self {
        Self {
            stream,
            input: vec![],
            session,
        }
    }

    pub async fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.stream.write_all(bytes.as_ref()).await.unwrap();
        self.stream.flush().await.unwrap();
    }

    /// One reply of any number of lines, or `None` when the server closed.
    pub async fn reply(&mut self) -> Option<String> {
        loop {
            let mut end = 0;
            for line in self.input.split_inclusive(|b| *b == b'\n') {
                end += line.len();
                if line.ends_with(b"\r\n") && line[3] == b' ' {
                    let reply = self.input.drain(..end).collect();
                    return Some(String::from_utf8(reply).unwrap());
                }
            }
            let mut buffer = [0; 4096];
            match self.stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.input.extend_from_slice(&buffer[..n]),
            }
        }
    }

    #[track_caller]
    pub fn expect(&mut self, code: u16) -> impl Future<Output = String> {
        let caller = std::panic::Location::caller();
        async move {
            let reply = self.reply().await;
            let reply = reply.unwrap_or_else(|| panic!("closed instead of {code} at {caller}"));
            assert!(
                reply.starts_with(&code.to_string()),
                "{reply:?} instead of {code} at {caller}"
            );
            reply
        }
    }

    #[track_caller]
    pub fn ask(&mut self, line: &str, code: u16) -> impl Future<Output = String> {
        let caller = std::panic::Location::caller();
        let line = line.to_owned();
        async move {
            self.send(format!("{line}\r\n")).await;
            let reply = self.reply().await;
            let reply = reply.unwrap_or_else(|| panic!("closed after {line:?} at {caller}"));
            assert!(
                reply.starts_with(&code.to_string()),
                "{reply:?} instead of {code} after {line:?} at {caller}"
            );
            reply
        }
    }

    /// Data that is already dot-stuffed, up to and including the final dot.
    pub async fn data(&mut self, content: impl AsRef<[u8]>, code: u16) -> String {
        self.ask("DATA", 354).await;
        self.send(content).await;
        self.send(".\r\n").await;
        self.expect(code).await
    }

    /// No further reply, and the session ended.
    pub async fn expect_closed(mut self) {
        assert_eq!(self.reply().await, None);
        drop(self.stream);
        if let Some(session) = self.session {
            session.await.unwrap();
        }
    }

    /// Disconnects without a word and waits for the server to notice.
    pub async fn vanish(self) {
        drop(self.stream);
        self.session.unwrap().await.unwrap();
    }
}
