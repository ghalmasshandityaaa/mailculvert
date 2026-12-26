//! What every provider must do right. An adapter hands over its own answers from the vendor's
//! documentation, and [`HttpKit::run`] or [`SmtpKit::run`] plays every scenario against it.

use std::sync::{Mutex, atomic::AtomicUsize};

use mailculvert_app::ports::{LeaseError, SendReport, TestStatus};
use mailculvert_domain::{
    routing::HiddenRecipients,
    state::RecipientOutcome as Outcome,
    submission::{Content, EmailAddress},
    time::Timestamp,
};
use mailculvert_smtp::BoxStream;
use mailculvert_testkit::TestClock;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tracing_subscriber::fmt::MakeWriter;

use super::*;
use crate::testing::{Commit, Do, Server, Stored, World, addresses, ok};

/// 2026-12-25T12:00:00Z
pub const NOW: Timestamp = Timestamp::from_micros(1_798_200_000_000_000);
/// Two that the header names and one that it hides.
pub const TO: [&str; 2] = ["b@example.net", "c@example.net"];
pub const HIDDEN: &str = "hidden@example.net";
pub const RAW: &[u8] = b"From: shop@example.com\r\nTo: b@example.net\r\nCc: c@example.net\r\n\
    Bcc: hidden@example.net\r\nSubject: canary-subject\r\n\r\ncanary-body\r\n";

pub fn account_id() -> AccountId {
    AccountId::new(Timestamp::from_micros(0), [1; 10])
}

// Accounts ------------------------------------------------------------------------------------

/// One account at version 1.
pub struct One {
    account: StoredAccount,
    pub saved: Arc<Mutex<Vec<String>>>,
    /// How often saving fails first.
    pub failures: AtomicUsize,
}

impl One {
    pub fn new(account: StoredAccount) -> Self {
        Self {
            account,
            saved: Arc::default(),
            failures: AtomicUsize::new(0),
        }
    }
}

impl AccountSource for One {
    fn load(
        &self,
        _: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Option<StoredAccount>, StoreError>> {
        let found = (version == 1).then(|| self.account.clone());
        Box::pin(async { Ok(found) })
    }

    fn save_secret(
        &self,
        _: SecretUpdate,
        value: Zeroizing<String>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        use std::sync::atomic::Ordering::SeqCst;
        let fails = self
            .failures
            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if !fails {
            self.saved.lock().unwrap().push(value.to_string());
        }
        Box::pin(async move { if fails { Err(StoreError::Full) } else { Ok(()) } })
    }
}

pub fn stored(provider: &str, settings: Value, secrets: &[(&str, &str)]) -> StoredAccount {
    let Value::Object(settings) = settings else {
        panic!("not an object")
    };
    let secret = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned().into());
    StoredAccount {
        provider: provider.parse().unwrap(),
        settings,
        secrets: secrets.iter().map(secret).collect(),
        max_connections: NonZeroUsize::MIN,
    }
}

pub fn registry(
    account: StoredAccount,
    egress: Egress,
    authorities: &[CertificateDer<'static>],
) -> ProviderRegistry {
    let hello = "gateway.example.com".parse().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let mut registry = ProviderRegistry::new(One::new(account), egress, hello, clock);
    registry.authorities = authorities.to_vec();
    registry
}

/// The path of a call to an unsigned webhook through the registry: the secret in the URL, as basic
/// authentication or as a bearer token opens it, and nothing else does. Returns the events.
pub async fn unsigned_receive(kind: &str, settings: Value, body: &str) -> Vec<WebhookEvent> {
    const SECRET: &str = "wh-Canary";
    let egress = crate::testing::Script::new().egress();
    let account = stored(kind, settings.clone(), &[("webhook_secret", SECRET)]);
    let with_secret = registry(account, egress.clone(), &[]);
    let without_secret = registry(stored(kind, settings, &[]), egress, &[]);
    let call = async |registry: &ProviderRegistry, authorization: Option<&str>, path| {
        let headers = match authorization {
            Some(value) => crate::testing::headers(&[("authorization", value)]),
            None => crate::testing::headers(&[]),
        };
        let call = WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: path,
        };
        registry.receive(account_id(), 1, call).await
    };
    let basic = |pair: &str| {
        let pair = mailculvert_smtp::base64::encode(pair.as_bytes());
        format!("Basic {pair}")
    };
    let events = call(&with_secret, None, Some(SECRET)).await.unwrap();
    for header in [format!("Bearer {SECRET}"), basic(&format!("any:{SECRET}"))] {
        let again = call(&with_secret, Some(&header), None).await;
        assert_eq!(again.as_ref(), Ok(&events), "{header}");
    }
    let refused = Err(WebhookRefusal::NotAuthentic);
    for (header, path) in [
        (None, None),
        (None, Some("wh-canary")),
        (Some("Bearer other".to_owned()), None),
        (Some(basic(&format!("{SECRET}:other"))), None),
    ] {
        let result = call(&with_secret, header.as_deref(), path).await;
        assert_eq!(result, refused, "{header:?} {path:?}");
    }
    let result = call(&without_secret, None, Some(SECRET)).await;
    assert_eq!(result, Err(WebhookRefusal::NotConfigured));
    events
}

// Logs ----------------------------------------------------------------------------------------

/// Everything that is logged on this thread until it is dropped, on every level.
pub struct Logs {
    text: Arc<Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
    // With a single subscriber, tracing asks the thread that first reaches an event whether anybody
    // listens, and remembers the answer for all. A second one makes it ask the subscribers instead.
    _second: tracing::Dispatch,
}

#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Sink {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

impl Logs {
    pub fn capture() -> Self {
        let text = Arc::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(Sink(Arc::clone(&text)))
            .finish();
        let logs = Self {
            text,
            _guard: tracing::subscriber::set_default(subscriber),
            _second: tracing::Dispatch::new(tracing_subscriber::registry()),
        };
        tracing::trace!("the log is captured");
        assert!(logs.text().contains("the log is captured"));
        logs
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.text.lock().unwrap()).into_owned()
    }
}

// The account under test ----------------------------------------------------------------------

#[derive(Clone)]
pub struct Subject {
    pub kind: &'static str,
    pub settings: Value,
    /// Must be recognizable: the kit searches for the values in everything it gets to see.
    pub secrets: &'static [(&'static str, &'static str)],
    pub host: &'static str,
}

/// Token endpoints of vendors with OAuth. Every `connect` puts a server behind them that issues
/// the same token each time.
const TOKEN_HOSTS: [&str; 2] = ["oauth2.googleapis.com", "login.microsoftonline.com"];
const TOKEN_ADDRESS: &str = "9.9.9.9";
/// Kinds whose API connection test is the token request and nothing else.
const SIGN_IN_ONLY: [&str; 2] = ["gmail", "microsoft365"];

impl Subject {
    fn world(&self) -> World {
        let [google, microsoft] = TOKEN_HOSTS;
        World::new(&[
            (self.host, "8.8.8.8"),
            (google, TOKEN_ADDRESS),
            (microsoft, TOKEN_ADDRESS),
        ])
    }

    async fn connect(&self, world: &World) -> Arc<dyn Transport> {
        let account = stored(self.kind, self.settings.clone(), self.secrets);
        let authorities = [world.authority.clone()];
        let registry = registry(account, world.script.egress(), &authorities);
        let token = r#"{"access_token":"kit-token","expires_in":3600}"#;
        world.serve(TOKEN_ADDRESS, move |_| ok(token)).await;
        registry.connect(account_id(), 1).await.unwrap()
    }

    /// What routing is told about recipients whom the header does not name.
    fn hidden(&self, transport: TransportKind) -> HiddenRecipients {
        let mut kinds = KINDS.iter().filter(|kind| kind.code == self.kind);
        let manifest = kinds.next().and_then(|kind| (kind.manifest)(transport));
        manifest.unwrap().hidden
    }

    /// Nothing that a person can read may hold a secret, an address, or content.
    fn assert_clean(&self, text: &str, context: &str) {
        let content = [
            TO[0],
            TO[1],
            HIDDEN,
            "bounce@example.com",
            "canary-subject",
            "canary-body",
        ];
        let secrets = self.secrets.iter().map(|(_, value)| *value);
        for secret in secrets.chain(content) {
            let shown = text
                .to_ascii_lowercase()
                .contains(&secret.to_ascii_lowercase());
            assert!(!shown, "{context} shows {secret:?}: {text}");
        }
    }
}

fn outcomes(report: &SendReport) -> Vec<Outcome> {
    report
        .recipients
        .iter()
        .map(|(outcome, _)| *outcome)
        .collect()
}

fn is_final(outcome: Outcome) -> bool {
    matches!(outcome, Outcome::PermanentRejection | Outcome::PolicyDenied)
}

pub fn answer(status: u16, headers: &str, body: &str) -> Do {
    let length = body.len();
    Do::Reply(format!(
        "HTTP/1.1 {status} X\r\n{headers}Content-Length: {length}\r\n\r\n{body}"
    ))
}

// HTTP ----------------------------------------------------------------------------------------

/// A documented refusal: where it is documented, the status, the body, and what it must become.
pub type Documented = (&'static str, u16, &'static str, Outcome);

pub struct HttpKit {
    pub subject: Subject,
    /// The start of the request line that sends mail.
    pub sends: &'static str,
    /// Raw MIME or structured, whatever the adapter takes; to [`TO`] and [`HIDDEN`].
    pub message: Stored,
    /// The success of the documentation: status, header lines, body, and the message ID in it.
    pub accepted: (u16, &'static str, &'static str, &'static str),
    pub refusals: &'static [Documented],
    /// The same shape with any text: a vendor may repeat what it was sent.
    pub refusal_saying: fn(&str) -> (u16, String),
    /// Answers to the connection test, and whether it passes.
    pub probes: &'static [(u16, &'static str, bool)],
    /// Checks the request of a successful send: authorization, recipients, content.
    pub check: fn(&str),
}

impl HttpKit {
    async fn send(&self, transport: &dyn Transport, commit: &mut Commit) -> SendReport {
        let recipients = addresses(&[TO[0], TO[1], HIDDEN]);
        let report = transport
            .send(self.message.message(&recipients), commit)
            .await;
        assert_eq!(report.recipients.len(), recipients.len());
        self.subject
            .assert_clean(&format!("{report:?}"), "the report");
        report
    }

    /// One send to a server that always answers the same.
    async fn answered(&self, reply: impl Fn() -> Do + Send + Sync + 'static) -> SendReport {
        let world = self.subject.world();
        let server = world.serve("8.8.8.8", move |_| reply()).await;
        let transport = self.subject.connect(&world).await;
        let mut commit = Commit::new();
        let report = self.send(&*transport, &mut commit).await;
        assert_eq!((commit.calls, server.requests().len()), (1, 1));
        report
    }

    /// For a vendor that documents no answer for a used-up allowance.
    pub async fn run_without_quota(self) {
        self.run_all(false).await;
    }

    async fn expect(&self, context: &str, expected: Outcome, reply: Do) -> SendReport {
        let reply = Mutex::new(Some(reply));
        let next = move || reply.lock().unwrap().take().unwrap();
        let report = self.answered(next).await;
        assert_eq!(outcomes(&report), [expected; 3], "{context}: {report:?}");
        report
    }

    pub async fn run(self) {
        self.run_all(true).await;
    }

    async fn run_all(self, documents_quota: bool) {
        let logs = Logs::capture();
        self.accepts().await;
        self.hides_what_the_manifest_says().await;
        self.explains_refusals(documents_quota).await;
        self.survives_nonsense().await;
        self.keeps_the_commit_point().await;
        self.tests_without_sending().await;
        self.takes_only_its_own_content().await;
        let logs = logs.text();
        assert!(
            logs.contains("provider.http.answered"),
            "nothing was captured"
        );
        self.subject.assert_clean(&logs, "the log");
    }

    async fn accepts(&self) {
        let (status, headers, body, id) = self.accepted;
        let world = self.subject.world();
        let server = world
            .serve("8.8.8.8", move |_| answer(status, headers, body))
            .await;
        let transport = self.subject.connect(&world).await;
        for round in 1..=2 {
            let mut commit = Commit::new();
            let report = self.send(&*transport, &mut commit).await;
            assert_eq!(outcomes(&report), [Outcome::Accepted; 3]);
            // Empty for a vendor that gives no ID.
            assert_eq!(
                report.upstream_id.as_deref(),
                Some(id).filter(|id| !id.is_empty())
            );
            assert_eq!((commit.calls, server.requests().len()), (1, round));
        }
        assert_eq!(server.connections(), 1, "the connection is reused");
        let requests = server.requests();
        assert!(requests[0].starts_with(self.sends), "{}", requests[0]);
        assert_eq!(
            requests[0], requests[1],
            "a repetition must be byte for byte the same"
        );
        (self.check)(&requests[0]);
    }

    /// The manifest promises exactly what the adapter does, or routing would pick an account that then
    /// refuses the message, or pass over one that could send it.
    async fn hides_what_the_manifest_says(&self) {
        let (status, headers, body, _) = self.accepted;
        let world = self.subject.world();
        let server = world
            .serve("8.8.8.8", move |_| answer(status, headers, body))
            .await;
        let transport = self.subject.connect(&world).await;
        let hidden = self.subject.hidden(TransportKind::Http);
        for (recipients, goes_out) in [
            (&[TO[0], HIDDEN][..], hidden != HiddenRecipients::Refused),
            (&[HIDDEN], hidden != HiddenRecipients::Refused),
            (
                &[HIDDEN, "other@example.net"],
                hidden == HiddenRecipients::Taken,
            ),
        ] {
            let before = server.requests().len();
            let to = addresses(recipients);
            let mut commit = Commit::new();
            let report = transport.send(self.message.message(&to), &mut commit).await;
            let count = server.requests().len() - before;
            assert_eq!(count, usize::from(goes_out), "{recipients:?}: {report:?}");
        }
    }

    async fn explains_refusals(&self, documents_quota: bool) {
        for (source, status, body, expected) in self.refusals {
            let context = format!("{source} {status} {body}");
            let report = self
                .expect(&context, *expected, answer(*status, "", body))
                .await;
            if *expected != Outcome::Unknown {
                let reply = report.reply.unwrap();
                assert_eq!(reply.code, *status);
                assert!(
                    !reply.text.is_empty(),
                    "{context}: the operator learns nothing"
                );
            }
            assert_eq!(report.retry_after, None, "{context}");
            let waiting = answer(*status, "Retry-After: 7\r\n", body);
            let report = self.expect(&context, *expected, waiting).await;
            assert_eq!(
                report.retry_after,
                Some(std::time::Duration::from_secs(7)),
                "{context}"
            );
        }
        let throttled = |(_, _, _, expected): &&Documented| *expected == Outcome::Throttled;
        assert!(
            self.refusals.iter().any(|r| throttled(&r)),
            "no documented throttling"
        );
        assert_eq!(
            self.refusals
                .iter()
                .any(|(.., e)| *e == Outcome::QuotaExhausted),
            documents_quota
        );
        assert!(
            self.refusals
                .iter()
                .any(|(.., e)| *e == Outcome::AuthFailure)
        );
        // `send` searches the report for all of this.
        let secrets: Vec<&str> = self
            .subject
            .secrets
            .iter()
            .map(|(_, value)| *value)
            .collect();
        let said = format!("no {} for {} via {}", TO[0], HIDDEN, secrets.join(" "));
        let (status, body) = (self.refusal_saying)(&said);
        self.answered(move || answer(status, "", &body)).await;
    }

    async fn survives_nonsense(&self) {
        let (accepted, _, _, id) = self.accepted;
        for body in [
            "",
            "{}",
            "[]",
            "null",
            "<html>",
            "{\"id\":",
            "{\"id\":7,\"MessageId\":[]}",
        ] {
            // Without an ID to miss, the status with an empty body is the documented success.
            if id.is_empty() && body.is_empty() {
                continue;
            }
            let reply = answer(accepted, "", body);
            self.expect(&format!("success with {body:?}"), Outcome::Unknown, reply)
                .await;
        }
        let huge = "x".repeat(super::api::LIMITS.body + 1);
        self.expect(
            "a huge success",
            Outcome::Unknown,
            answer(accepted, "", &huge),
        )
        .await;
        let endless = format!("HTTP/1.1 {accepted} X\r\n\r\n");
        self.expect("an endless success", Outcome::Unknown, Do::Endless(endless))
            .await;
        // No answer that the vendor does not document may end a message.
        for status in [
            302, 400, 401, 403, 404, 408, 413, 418, 422, 429, 500, 502, 503, 504,
        ] {
            for body in ["", "<html>", &huge] {
                let body = body.to_owned();
                let report = self.answered(move || answer(status, "", &body)).await;
                let all = outcomes(&report);
                assert!(all.iter().all(|o| !is_final(*o)), "{status}: {report:?}");
                let is_unclear = matches!(status, 500 | 502 | 504);
                assert_eq!(
                    all.contains(&Outcome::Unknown),
                    is_unclear,
                    "{status}: {report:?}"
                );
            }
        }
    }

    async fn keeps_the_commit_point(&self) {
        // Nobody listens.
        let world = self.subject.world();
        let transport = self.subject.connect(&world).await;
        let mut commit = Commit::new();
        let report = self.send(&*transport, &mut commit).await;
        assert_eq!(outcomes(&report), [Outcome::PreSubmissionFailure; 3]);
        assert_eq!(commit.calls, 0);
        // Somebody else answers.
        let stranger = self.subject.world();
        let server = stranger.serve("8.8.8.8", |_| Do::Close).await;
        world.script.route("8.8.8.8", server.address);
        let report = self.send(&*transport, &mut commit).await;
        assert_eq!(outcomes(&report), [Outcome::PreSubmissionFailure; 3]);
        assert_eq!((commit.calls, server.requests().len()), (0, 0));
        // The lease was lost.
        let server = world.serve("8.8.8.8", |_| Do::Close).await;
        let mut lost = Commit::doing(async || Err(LeaseError::Lost));
        let report = self.send(&*transport, &mut lost).await;
        assert_eq!(outcomes(&report), [Outcome::PreSubmissionFailure; 3]);
        assert_eq!((lost.calls, server.requests().len()), (1, 0));
        // The server takes the request and disappears.
        let report = self.send(&*transport, &mut commit).await;
        assert_eq!(outcomes(&report), [Outcome::Unknown; 3]);
        assert_eq!((commit.calls, server.requests().len()), (1, 1));
    }

    async fn tests_without_sending(&self) {
        // Where the answers to the test come from.
        let sign_in_only = SIGN_IN_ONLY.contains(&self.subject.kind);
        let at = if sign_in_only {
            TOKEN_ADDRESS
        } else {
            "8.8.8.8"
        };
        let world = self.subject.world();
        let transport = self.subject.connect(&world).await;
        if sign_in_only {
            world.serve(at, |_| Do::Close).await;
        }
        let steps = transport.test().await;
        assert_eq!(steps[0].status, TestStatus::Failed, "{steps:?}");
        for (status, body, passes) in self.probes {
            let transport = self.subject.connect(&world).await;
            let server = world.serve(at, move |_| answer(*status, "", body)).await;
            let steps = transport.test().await;
            let failed = steps.iter().any(|step| step.status == TestStatus::Failed);
            assert_eq!(!failed, *passes, "{status} {body}: {steps:?}");
            self.subject
                .assert_clean(&format!("{steps:?}"), "the connection test");
            self.assert_nothing_sent(&server);
        }
        let secrets: Vec<&str> = self
            .subject
            .secrets
            .iter()
            .map(|(_, value)| *value)
            .collect();
        let (status, body) = (self.refusal_saying)(&secrets.join(" "));
        let transport = self.subject.connect(&world).await;
        let server = world.serve(at, move |_| answer(status, "", &body)).await;
        let steps = transport.test().await;
        self.subject
            .assert_clean(&format!("{steps:?}"), "the connection test");
        self.assert_nothing_sent(&server);
        if sign_in_only {
            let dialed = world.script.dialed();
            assert!(!dialed.iter().any(|to| to.starts_with("8.8.8.8")));
        }
    }

    fn assert_nothing_sent(&self, server: &Server) {
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].starts_with(self.sends), "the test sent mail");
    }

    async fn takes_only_its_own_content(&self) {
        let provider = self.subject.kind.parse().unwrap();
        let account = stored(self.subject.kind, self.subject.settings.clone(), &[]);
        let registry = registry(account, self.subject.world().script.egress(), &[]);
        let manifest = registry.manifest(&provider, TransportKind::Http).unwrap();
        let takes_raw = matches!(self.message.content, Content::RawMime(_));
        assert_eq!(manifest.features.contains(&Feature::RawMime), takes_raw);
        let other = if takes_raw {
            Stored::structured("t", "h", &TO, &[])
        } else {
            Stored::raw(RAW)
        };
        let world = self.subject.world();
        let transport = self.subject.connect(&world).await;
        let recipients = addresses(&TO);
        let mut commit = Commit::new();
        let report = transport
            .send(other.message(&recipients), &mut commit)
            .await;
        assert_eq!(outcomes(&report), [Outcome::TransientRejection; 2]);
        assert_eq!((commit.calls, world.script.dialed().len()), (0, 0));
    }
}

// SMTP ----------------------------------------------------------------------------------------

/// A documented reply: where, the first word of the command it answers (`DOT` is the end of the
/// message), the reply, and what it must become.
pub type DocumentedReply = (&'static str, &'static str, &'static str, Outcome);

pub struct SmtpKit {
    pub subject: Subject,
    /// The documented reply to a complete message, and the message ID in it.
    pub accepted: (&'static str, Option<&'static str>),
    pub refusals: &'static [DocumentedReply],
    /// Whether the adapter refuses recipients that the header does not name.
    pub recipients_from_header: bool,
    /// Checks the sign-in and the message: every command, and the content.
    pub check: fn(&[String], &str),
}

#[derive(Default)]
pub struct Talk {
    pub commands: Vec<String>,
    pub content: String,
}

/// Answers every command as usual, except the ones that `script` knows. An empty text closes.
pub async fn smtp_server(
    world: &World,
    script: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) -> Arc<Mutex<Talk>> {
    listen(world, false, script).await
}

/// With `starttls`, TLS starts after a plain `STARTTLS`, as on port 587.
async fn listen(
    world: &World,
    starttls: bool,
    script: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) -> Arc<Mutex<Talk>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    world
        .script
        .route("8.8.8.8", listener.local_addr().unwrap());
    let (talk, acceptor) = (
        Arc::new(Mutex::new(Talk::default())),
        world.acceptor.clone(),
    );
    let heard = Arc::clone(&talk);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            if starttls && upgrade(&mut stream).await.is_err() {
                continue;
            }
            if let Ok(stream) = acceptor.accept(stream).await {
                let _ = serve_smtp(Box::new(stream), !starttls, &script, &heard).await;
            }
        }
    });
    talk
}

/// The plain part before TLS. The client sends nothing ahead of a reply.
async fn upgrade(stream: &mut tokio::net::TcpStream) -> std::io::Result<()> {
    for reply in ["220 ready", "250-ready\r\n250 STARTTLS", "220 go"] {
        stream.write_all(format!("{reply}\r\n").as_bytes()).await?;
        if reply != "220 go" {
            let mut buffer = [0; 512];
            if stream.read(&mut buffer).await? == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
    Ok(())
}

async fn serve_smtp(
    mut stream: BoxStream,
    greets: bool,
    script: &(impl Fn(&str) -> Option<String> + Send + Sync),
    heard: &Mutex<Talk>,
) -> std::io::Result<()> {
    let mut input = String::new();
    // Empty after `STARTTLS`: the client speaks first.
    let mut command = if greets { "GREETING" } else { "" }.to_owned();
    loop {
        let usual = match command.split([' ', ':']).next().unwrap() {
            "GREETING" => "220 ready",
            "EHLO" => "250-ready\r\n250-8BITMIME\r\n250 AUTH PLAIN LOGIN XOAUTH2",
            "AUTH" => "235 welcome",
            "DATA" => "354 go",
            "QUIT" => "221 bye",
            _ => "250 ok",
        };
        if !command.is_empty() {
            let reply = script(&command).unwrap_or_else(|| usual.to_owned());
            if reply.is_empty() {
                return Ok(());
            }
            stream.write_all(format!("{reply}\r\n").as_bytes()).await?;
            stream.flush().await?;
        }
        let end = if command == "DATA" {
            "\r\n.\r\n"
        } else {
            "\r\n"
        };
        let found = loop {
            if let Some(at) = input.find(end) {
                let found = input[..at].to_owned();
                input.drain(..at + end.len());
                break found;
            }
            let mut buffer = [0; 4096];
            match stream.read(&mut buffer).await? {
                0 => return Ok(()),
                n => input.push_str(&String::from_utf8_lossy(&buffer[..n])),
            }
        };
        let mut heard = heard.lock().unwrap();
        if command == "DATA" {
            heard.content = found;
            command = "DOT".to_owned();
        } else {
            command = found;
        }
        heard.commands.push(command.clone());
    }
}

impl SmtpKit {
    fn recipients(&self) -> Vec<EmailAddress> {
        if self.recipients_from_header {
            addresses(&TO)
        } else {
            addresses(&[TO[0], TO[1], HIDDEN])
        }
    }

    async fn send(
        &self,
        starttls: bool,
        script: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> (SendReport, usize, Arc<Mutex<Talk>>) {
        let world = self.subject.world();
        let talk = listen(&world, starttls, script).await;
        let transport = self.subject.connect(&world).await;
        let (recipients, message) = (self.recipients(), Stored::raw(RAW));
        let mut commit = Commit::new();
        let report = transport
            .send(message.message(&recipients), &mut commit)
            .await;
        self.subject
            .assert_clean(&format!("{report:?}"), "the report");
        (report, commit.calls, talk)
    }

    pub async fn run(self) {
        self.run_all(false).await;
    }

    /// For a server without a port for implicit TLS.
    pub async fn run_starttls(self) {
        self.run_all(true).await;
    }

    async fn run_all(self, starttls: bool) {
        let logs = Logs::capture();
        let refuses = self.subject.hidden(TransportKind::Smtp) == HiddenRecipients::Refused;
        assert_eq!(refuses, self.recipients_from_header);
        let count = self.recipients().len();
        let (accepted, id) = self.accepted;
        let to = |command: &str, stage: &str| command.split([' ', ':']).next() == Some(stage);

        let (report, commits, talk) = self
            .send(starttls, move |c| to(c, "DOT").then(|| accepted.to_owned()))
            .await;
        assert_eq!(outcomes(&report), vec![Outcome::Accepted; count]);
        assert_eq!((report.upstream_id.as_deref(), commits), (id, 1));
        {
            let talk = talk.lock().unwrap();
            assert!(!talk.content.contains(HIDDEN), "{}", talk.content);
            assert!(talk.content.contains("canary-body"));
            (self.check)(&talk.commands, &talk.content);
        }

        // One recipient of several is refused.
        let refuse =
            move |c: &str| (to(c, "RCPT") && c.contains(TO[1])).then(|| "550 5.1.1 no".into());
        let (report, commits, _) = self.send(starttls, refuse).await;
        let mut expected = vec![Outcome::Accepted; count];
        expected[1] = Outcome::PermanentRejection;
        assert_eq!((outcomes(&report), commits), (expected, 1));

        for (source, stage, reply, expected) in self.refusals {
            let refuse = move |c: &str| to(c, stage).then(|| (*reply).to_owned());
            let (report, commits, _) = self.send(starttls, refuse).await;
            let context = format!("{source} {stage} {reply}: {report:?}");
            assert_eq!(outcomes(&report), vec![*expected; count], "{context}");
            assert_eq!(commits, usize::from(*stage == "DOT"), "{context}");
        }
        // Repeats what it was told. With OAuth that is the token, never what the token is made of.
        let is_oauth = self
            .subject
            .secrets
            .iter()
            .any(|(name, _)| *name == "client_secret");
        let secrets: Vec<&str> = if is_oauth {
            vec!["kit-token"]
        } else {
            let secrets = self.subject.secrets.iter();
            secrets.map(|(_, value)| *value).collect()
        };
        let said = format!("550 no {} for {} via {}", TO[0], HIDDEN, secrets.join(" "));
        let (report, ..) = self
            .send(starttls, move |c| to(c, "DOT").then(|| said.clone()))
            .await;
        assert!(!format!("{report:?}").contains("kit-token"), "{report:?}");

        for (stage, reply, expected, commits) in [
            ("AUTH", "", Outcome::PreSubmissionFailure, 0),
            ("RCPT", "", Outcome::PreSubmissionFailure, 0),
            ("DATA", "nonsense", Outcome::PreSubmissionFailure, 0),
            ("DOT", "", Outcome::Unknown, 1),
            ("DOT", "nonsense", Outcome::Unknown, 1),
        ] {
            let (report, called, _) = self
                .send(starttls, move |c| to(c, stage).then(|| reply.into()))
                .await;
            assert_eq!(
                outcomes(&report),
                vec![expected; count],
                "{stage} {reply}: {report:?}"
            );
            assert_eq!(called, commits, "{stage} {reply}");
        }

        self.tests_without_sending(starttls).await;
        if self.recipients_from_header {
            let world = self.subject.world();
            let transport = self.subject.connect(&world).await;
            for recipients in [&[TO[0]][..], &[TO[0], TO[1], HIDDEN]] {
                let (recipients, message) = (addresses(recipients), Stored::raw(RAW));
                let mut commit = Commit::new();
                let report = transport
                    .send(message.message(&recipients), &mut commit)
                    .await;
                assert_eq!(report.recipients[0].0, Outcome::TransientRejection);
            }
            assert!(world.script.dialed().is_empty());
        }
        self.subject.assert_clean(&logs.text(), "the log");
    }

    async fn tests_without_sending(&self, starttls: bool) {
        let world = self.subject.world();
        let talk = listen(&world, starttls, |_| None).await;
        let steps = self.subject.connect(&world).await.test().await;
        assert!(
            steps.iter().all(|step| step.status == TestStatus::Passed),
            "{steps:?}"
        );
        let commands = talk.lock().unwrap().commands.clone();
        assert!(commands.iter().any(|c| c.starts_with("AUTH")));
        assert!(
            !commands.iter().any(|c| c.starts_with("MAIL")),
            "{commands:?}"
        );
        let refuse = |c: &str| c.starts_with("AUTH").then(|| format!("535 not {c}"));
        listen(&world, starttls, refuse).await;
        let steps = self.subject.connect(&world).await.test().await;
        assert!(
            steps.iter().any(|step| step.status == TestStatus::Failed),
            "{steps:?}"
        );
        self.subject
            .assert_clean(&format!("{steps:?}"), "the connection test");
    }
}
