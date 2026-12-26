//! A scripted upstream server and what a client needs to send to it.
#![allow(dead_code)]

use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use mailculvert_app::ports::{
    BoxFuture, CommitPoint, LeaseError, OutboundMessage, PayloadReader, PayloadSource, SendReport,
    StoreError, Transport,
};
use mailculvert_domain::{
    id::{AttemptId, MessageId},
    submission::{BodyRef, Content, EmailAddress, EnvelopeSender, RawContent},
};
use mailculvert_smtp::{
    BoxStream,
    client::{Connector, Destination, Login, Security, SmtpAccount, SmtpTransport},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    sync::{Notify, Semaphore},
};
use tokio_rustls::TlsAcceptor;

use super::{Certificate, NOW, certificate};

pub enum Do {
    Say(String),
    Close,
    SayAndClose(String),
    /// Neither reply nor close.
    Hang,
}

pub fn say(text: &str) -> Do {
    Do::Say(format!("{text}\r\n"))
}

/// Decides on `GREETING`, every command line, `BODY` (its first bytes arrived) and `DOT`.
/// The number counts connections from zero. `None` stands for the usual reply.
pub type Script = dyn Fn(&str, usize) -> Option<Do> + Send + Sync;

pub struct Upstream {
    pub certificate: Certificate,
    pub security: Security,
    pub extensions: Mutex<Vec<&'static str>>,
    script: Box<Script>,
    connections: AtomicUsize,
    /// Commands of the client, `DOT`, `COMMIT` and `CLOSED`, in the order they happened.
    pub log: Mutex<Vec<String>>,
    /// Bodies as sent, with stuffed dots.
    pub bodies: Mutex<Vec<Vec<u8>>>,
    pub destinations: Mutex<Vec<(String, u16, bool)>>,
    /// One permit per connection that ended.
    pub closed: Semaphore,
    die: Notify,
    /// Text that follows the 220 to STARTTLS in the same packet.
    pub injected: Mutex<&'static str>,
}

impl Upstream {
    pub fn new(
        security: Security,
        script: impl Fn(&str, usize) -> Option<Do> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            certificate: certificate(&["smtp.example.net"]),
            security,
            extensions: Mutex::new(vec![
                "PIPELINING",
                "SIZE 1000000",
                "8BITMIME",
                "AUTH PLAIN LOGIN XOAUTH2",
            ]),
            script: Box::new(script),
            connections: AtomicUsize::new(0),
            log: Mutex::default(),
            bodies: Mutex::default(),
            destinations: Mutex::default(),
            closed: Semaphore::new(0),
            die: Notify::new(),
            injected: Mutex::new(""),
        })
    }

    pub fn note(&self, what: &str) {
        self.log.lock().unwrap().push(what.to_owned());
    }

    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// How often a command that starts like this was received.
    pub fn count(&self, start: &str) -> usize {
        self.log().iter().filter(|l| l.starts_with(start)).count()
    }

    pub fn account(&self) -> SmtpAccount {
        SmtpAccount {
            host: "smtp.example.net".into(),
            port: 465,
            security: self.security,
            authorities: vec![self.certificate.der.clone()],
            login: None,
            hello: "gateway.example.com".parse().unwrap(),
            max_connections: 2.try_into().unwrap(),
        }
    }

    pub fn transport(self: &Arc<Self>) -> SmtpTransport {
        self.transport_with(|_| {})
    }

    pub fn transport_with(self: &Arc<Self>, edit: impl FnOnce(&mut SmtpAccount)) -> SmtpTransport {
        let mut account = self.account();
        edit(&mut account);
        SmtpTransport::new(account, Arc::new(To(Arc::clone(self)))).unwrap()
    }

    async fn tls(&self, stream: BoxStream) -> io::Result<BoxStream> {
        let acceptor = TlsAcceptor::from(Arc::clone(&self.certificate.server));
        Ok(Box::new(acceptor.accept(stream).await?))
    }

    async fn serve(&self, stream: BoxStream, number: usize) {
        tokio::select! {
            _ = self.talk(stream, number) => {}
            () = self.die.notified() => {}
        }
        self.note("CLOSED");
        self.closed.add_permits(1);
    }

    async fn talk(&self, mut stream: BoxStream, number: usize) -> io::Result<()> {
        let mut secure = self.security == Security::ImplicitTls;
        if secure {
            stream = self.tls(stream).await?;
        }
        let mut input = Vec::new();
        let mut step = "GREETING".to_owned();
        loop {
            let usual = match step.split(' ').next().unwrap_or_default() {
                "GREETING" => "220 smtp.example.net\r\n".to_owned(),
                "EHLO" => {
                    let mut lines = vec!["smtp.example.net"];
                    lines.extend(self.extensions.lock().unwrap().iter());
                    if self.security == Security::StartTls && !secure {
                        lines.push("STARTTLS");
                    }
                    let last = lines.len() - 1;
                    let line = |(i, l)| format!("250{}{l}\r\n", if i == last { ' ' } else { '-' });
                    lines.into_iter().enumerate().map(line).collect()
                }
                "STARTTLS" => format!("220 go\r\n{}", self.injected.lock().unwrap()),
                "AUTH" => "235 2.7.0 ok\r\n".to_owned(),
                "DATA" => "354 go\r\n".to_owned(),
                "BODY" => String::new(),
                "QUIT" => "221 bye\r\n".to_owned(),
                "DOT" => "250 2.0.0 Ok: queued as 42\r\n".to_owned(),
                _ => "250 2.0.0 ok\r\n".to_owned(),
            };
            let reply = match (self.script)(&step, number) {
                None => usual,
                Some(Do::Say(text)) => text,
                Some(Do::Close) => return Ok(()),
                Some(Do::SayAndClose(text)) => {
                    stream.write_all(text.as_bytes()).await?;
                    return stream.flush().await;
                }
                Some(Do::Hang) => std::future::pending().await,
            };
            stream.write_all(reply.as_bytes()).await?;
            stream.flush().await?;
            if step == "STARTTLS" && reply.starts_with("220") {
                input.clear();
                stream = self.tls(stream).await?;
                secure = true;
            }
            if step == "QUIT" {
                return Ok(());
            }
            let in_body = (step == "DATA" && reply.starts_with("354")) || step == "BODY";
            step = loop {
                if in_body {
                    if input.starts_with(b".\r\n") || find(&input, b"\r\n.\r\n").is_some() {
                        let end = find(&input, b"\r\n.\r\n").map_or(0, |at| at + 2);
                        self.bodies.lock().unwrap().push(input[..end].to_vec());
                        input.drain(..end + 3);
                        break "DOT".to_owned();
                    }
                    if step == "DATA" && !input.is_empty() {
                        break "BODY".to_owned();
                    }
                } else if let Some(end) = find(&input, b"\r\n") {
                    let line = String::from_utf8(input.drain(..end + 2).collect()).unwrap();
                    break line.trim_end().to_owned();
                }
                let mut buffer = [0; 4096];
                match stream.read(&mut buffer).await? {
                    0 => return Ok(()),
                    n => input.extend_from_slice(&buffer[..n]),
                }
            };
            if step != "BODY" {
                self.note(&step);
            }
        }
    }
}

fn find(text: &[u8], what: &[u8]) -> Option<usize> {
    text.windows(what.len()).position(|part| part == what)
}

pub struct To(pub Arc<Upstream>);
impl Connector for To {
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let upstream = Arc::clone(&self.0);
            let mut destinations = upstream.destinations.lock().unwrap();
            destinations.push((to.host.to_owned(), to.port, to.internal_only));
            drop(destinations);
            let number = upstream.connections.fetch_add(1, Ordering::SeqCst);
            let (ours, theirs) = duplex(64 * 1024);
            tokio::spawn(async move { upstream.serve(Box::new(theirs), number).await });
            Ok(Box::new(ours) as BoxStream)
        })
    }
}

// What is sent -----------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct Body {
    pub chunks: Vec<Bytes>,
    /// Before the last chunk, wait until the upstream closed its connection.
    pub pause: Option<Arc<Upstream>>,
    /// Report damage instead of the last chunk.
    pub damaged: bool,
}

impl From<&[u8]> for Body {
    fn from(content: &[u8]) -> Self {
        Self {
            chunks: content.chunks(7).map(Bytes::copy_from_slice).collect(),
            ..Self::default()
        }
    }
}

struct Reader {
    body: Body,
    next: usize,
}
impl PayloadReader for Reader {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async move {
            if self.next + 1 == self.body.chunks.len() {
                if self.body.damaged {
                    return Err(StoreError::Corrupt("payload"));
                }
                if let Some(upstream) = &self.body.pause {
                    upstream.closed.acquire().await.unwrap().forget();
                }
            }
            self.next += 1;
            Ok(self.body.chunks.get(self.next - 1).cloned())
        })
    }
}
impl PayloadSource for Body {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        let body = self.clone();
        Box::pin(async move { Ok(Box::new(Reader { body, next: 0 }) as Box<dyn PayloadReader>) })
    }
    fn plain_size(&self) -> u64 {
        self.chunks.iter().map(|c| c.len() as u64).sum()
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
pub enum OnCommit {
    #[default]
    Succeed,
    /// The lease was lost.
    Fail,
    /// The upstream disappears just before `commit` returns.
    UpstreamDies,
}

pub struct Commit {
    pub upstream: Arc<Upstream>,
    pub calls: usize,
    pub on: OnCommit,
}
impl CommitPoint for Commit {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        Box::pin(async move {
            self.calls += 1;
            self.upstream.note("COMMIT");
            match self.on {
                OnCommit::Succeed => Ok(()),
                OnCommit::Fail => Err(LeaseError::Lost),
                OnCommit::UpstreamDies => {
                    self.upstream.die.notify_one();
                    self.upstream.closed.acquire().await.unwrap().forget();
                    Ok(())
                }
            }
        })
    }
}

pub fn addresses(list: &[&str]) -> Vec<EmailAddress> {
    list.iter().map(|a| a.parse().unwrap()).collect()
}

/// Sends and returns the report with the number of calls to `commit`.
pub async fn send(
    upstream: &Arc<Upstream>,
    transport: &dyn Transport,
    recipients: &[&str],
    body: &Body,
    on: OnCommit,
) -> (SendReport, usize) {
    let recipients = addresses(recipients);
    let mut commit = Commit {
        upstream: Arc::clone(upstream),
        calls: 0,
        on,
    };
    let message = OutboundMessage {
        message: MessageId::new(NOW, [1; 10]),
        attempt: AttemptId::new(NOW, [1; 10]),
        sender: &EnvelopeSender::Mailbox("a@example.com".parse().unwrap()),
        recipients: &recipients,
        content: &Content::RawMime(RawContent {
            body: BodyRef {
                sha256: [0; 32],
                size: body.plain_size(),
            },
            authors: "a@example.com".parse::<EmailAddress>().unwrap().into(),
        }),
        body,
        idempotency_key: None,
    };
    let report = transport.send(message, &mut commit).await;
    assert_eq!(report.recipients.len(), recipients.len());
    (report, commit.calls)
}

pub fn password() -> Option<Login> {
    Some(Login::Password {
        username: "user".into(),
        password: "hunter22".to_owned().into(),
    })
}
