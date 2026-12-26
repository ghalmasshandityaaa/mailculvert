//! A scripted network: names resolve and addresses answer as a test says. Local servers stand in
//! for the ones behind public addresses.

use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use hyper::header::{HeaderName, HeaderValue};
use mailculvert_app::ports::{
    BoxFuture, CommitPoint, LeaseError, OutboundMessage, PayloadReader, PayloadSource, StoreError,
};
use mailculvert_domain::{
    id::{AttemptId, MessageId},
    submission::{
        Attachment, Attachments, BodyRef, Content, EmailAddress, EnvelopeSender, HeaderMailbox,
        Headers, RawContent, StructuredBody, StructuredContent,
    },
    time::Timestamp,
};
use mailculvert_smtp::BoxStream;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
};
use tokio_rustls::TlsAcceptor;

use crate::{
    dns::{DnsFailed, DnsKind, DnsRecord},
    egress::{Egress, Network},
    http::HeaderMap,
};

#[derive(Default)]
pub struct Script {
    /// One answer per lookup; the last one stays.
    names: Mutex<HashMap<String, VecDeque<Vec<IpAddr>>>>,
    /// Where a listener of the test stands in for an address.
    routes: Mutex<HashMap<IpAddr, SocketAddr>>,
    dialed: Mutex<Vec<SocketAddr>>,
    zone: Mutex<HashMap<String, Vec<(DnsKind, DnsRecord)>>>,
    /// Names whose server fails, and names whose server never answers.
    broken: Mutex<HashMap<String, bool>>,
    asked: Mutex<Vec<(String, DnsKind)>>,
}

/// Never answers.
pub const SILENT: &str = "1.2.3.4";

pub fn ips(list: &[&str]) -> Vec<IpAddr> {
    list.iter().map(|text| text.parse().unwrap()).collect()
}

impl Script {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn egress(self: &Arc<Self>) -> Egress {
        Egress::with_network(Arc::clone(self) as Arc<dyn Network>)
    }

    pub fn name(&self, name: &str, answers: &[&[&str]]) {
        let answers = answers.iter().map(|list| ips(list)).collect();
        self.names.lock().unwrap().insert(name.to_owned(), answers);
    }

    pub fn record(&self, name: &str, kind: DnsKind, record: DnsRecord) {
        let mut zone = self.zone.lock().unwrap();
        zone.entry(name.to_owned())
            .or_default()
            .push((kind, record));
    }

    /// The server of this name fails, or never answers when `silent`.
    pub fn broken(&self, name: &str, silent: bool) {
        self.broken.lock().unwrap().insert(name.to_owned(), silent);
    }

    /// Every question for records, in order.
    pub fn asked(&self) -> Vec<(String, DnsKind)> {
        self.asked.lock().unwrap().clone()
    }

    pub fn route(&self, address: &str, to: SocketAddr) {
        let mut routes = self.routes.lock().unwrap();
        routes.insert(address.parse().unwrap(), to);
    }

    /// Every address that anything tried to connect to.
    pub fn dialed(&self) -> Vec<String> {
        let dialed = self.dialed.lock().unwrap();
        dialed.iter().map(SocketAddr::to_string).collect()
    }
}

impl Network for Script {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Option<Vec<IpAddr>>> {
        Box::pin(async move {
            if name == "slow.example" {
                std::future::pending::<()>().await;
            }
            let mut names = self.names.lock().unwrap();
            let answers = names.get_mut(name)?;
            if answers.len() > 1 {
                answers.pop_front()
            } else {
                answers.front().cloned()
            }
        })
    }

    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: DnsKind,
    ) -> BoxFuture<'a, Result<Vec<DnsRecord>, DnsFailed>> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((name.to_owned(), kind));
            let mut name = name.to_owned();
            // As a recursive resolver does, it follows aliases, up to a limit.
            for _ in 0..8 {
                let broken = self.broken.lock().unwrap().get(&name).copied();
                match broken {
                    Some(true) => std::future::pending::<()>().await,
                    Some(false) => return Err(DnsFailed),
                    None => {}
                }
                let zone = self.zone.lock().unwrap();
                let records = zone.get(&name).map(Vec::as_slice).unwrap_or_default();
                let alias = records.iter().find_map(|(_, record)| match record {
                    DnsRecord::Cname(target) if kind != DnsKind::Cname => Some(target.clone()),
                    _ => None,
                });
                let Some(alias) = alias else {
                    let of_kind = records.iter().filter(|(k, _)| *k == kind);
                    return Ok(of_kind.map(|(_, record)| record.clone()).collect());
                };
                drop(zone);
                name = alias;
            }
            Err(DnsFailed)
        })
    }

    fn dial(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            self.dialed.lock().unwrap().push(address);
            if address.ip().to_string() == SILENT {
                std::future::pending::<()>().await;
            }
            let route = self.routes.lock().unwrap().get(&address.ip()).copied();
            match route {
                Some(to) => TcpStream::connect(to).await,
                None => Err(io::ErrorKind::ConnectionRefused.into()),
            }
        })
    }
}

// Servers -------------------------------------------------------------------------------------

pub enum Do {
    Reply(String),
    ReplyAndClose(String),
    /// Then `x` without end.
    Endless(String),
    /// Then one byte every 20 milliseconds.
    Drip(String),
    Hang,
    Close,
}

pub fn ok(body: &str) -> Do {
    let length = body.len();
    Do::Reply(format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}"
    ))
}

pub fn redirect(status: u16, location: &str) -> Do {
    let head = format!("HTTP/1.1 {status} Moved\r\nLocation: {location}");
    Do::Reply(format!("{head}\r\nContent-Length: 0\r\n\r\n"))
}

pub type Answer = dyn Fn(&str) -> Do + Send + Sync;

pub struct Server {
    pub address: SocketAddr,
    answer: Box<Answer>,
    /// Complete requests, as received.
    requests: Mutex<Vec<String>>,
    connections: AtomicUsize,
    /// One permit per connection that ended.
    pub closed: Semaphore,
    /// Closes the connection that waits for a request.
    pub close: Notify,
}

impl Server {
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub async fn wait_closed(&self, count: u32) {
        let closed = tokio::time::timeout(Duration::from_secs(5), self.closed.acquire_many(count));
        closed.await.expect("still open").unwrap().forget();
    }

    async fn talk(&self, mut stream: BoxStream) -> std::io::Result<()> {
        let mut input = Vec::new();
        loop {
            let request = loop {
                if let Some(request) = take_request(&mut input) {
                    break request;
                }
                let mut buffer = [0; 4096];
                tokio::select! {
                    read = stream.read(&mut buffer) => match read? {
                        0 => return Ok(()),
                        n => input.extend_from_slice(&buffer[..n]),
                    },
                    () = self.close.notified() => return Ok(()),
                }
            };
            let action = (self.answer)(&request);
            self.requests.lock().unwrap().push(request);
            match action {
                Do::Reply(text) => stream.write_all(text.as_bytes()).await?,
                Do::ReplyAndClose(text) => {
                    stream.write_all(text.as_bytes()).await?;
                    return stream.shutdown().await;
                }
                Do::Endless(text) => {
                    stream.write_all(text.as_bytes()).await?;
                    loop {
                        stream.write_all(&[b'x'; 4096]).await?;
                    }
                }
                Do::Drip(text) => {
                    stream.write_all(text.as_bytes()).await?;
                    loop {
                        stream.write_all(b"x").await?;
                        stream.flush().await?;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
                Do::Hang => {}
                Do::Close => return Ok(()),
            }
            stream.flush().await?;
        }
    }
}

fn take_request(input: &mut Vec<u8>) -> Option<String> {
    let head = input.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = String::from_utf8(input[..head].to_vec()).unwrap();
    let length = text
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "));
    let end = head + length.map_or(0, |n| n.parse().unwrap());
    let request = String::from_utf8(input.get(..end)?.to_vec()).unwrap();
    input.drain(..end);
    Some(request)
}

/// Names that lead to public addresses, all covered by one trusted certificate.
pub struct World {
    pub script: Arc<Script>,
    pub authority: CertificateDer<'static>,
    pub acceptor: TlsAcceptor,
}

impl World {
    pub fn new(names: &[(&str, &str)]) -> Self {
        let hosts: Vec<String> = names.iter().map(|(name, _)| (*name).to_owned()).collect();
        let CertifiedKey { cert, signing_key } = generate_simple_self_signed(hosts).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                signing_key.serialize_der().try_into().unwrap(),
            )
            .unwrap();
        let script = Script::new();
        for (name, address) in names {
            script.name(name, &[&[*address]]);
        }
        Self {
            script,
            authority: cert.der().clone(),
            acceptor: TlsAcceptor::from(Arc::new(config)),
        }
    }

    /// A server behind this public address.
    pub async fn serve(
        &self,
        address: &str,
        answer: impl Fn(&str) -> Do + Send + Sync + 'static,
    ) -> Arc<Server> {
        let server = serve(Some(self.acceptor.clone()), answer).await;
        self.script.route(address, server.address);
        server
    }
}

pub async fn serve(
    tls: Option<TlsAcceptor>,
    answer: impl Fn(&str) -> Do + Send + Sync + 'static,
) -> Arc<Server> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Arc::new(Server {
        address: listener.local_addr().unwrap(),
        answer: Box::new(answer),
        requests: Mutex::default(),
        connections: AtomicUsize::new(0),
        closed: Semaphore::new(0),
        close: Notify::new(),
    });
    let accepting = Arc::clone(&server);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (server, tls) = (Arc::clone(&accepting), tls.clone());
            server.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let stream: Option<BoxStream> = match tls {
                    Some(tls) => tls.accept(stream).await.ok().map(|s| Box::new(s) as _),
                    None => Some(Box::new(stream)),
                };
                if let Some(stream) = stream {
                    let _ = server.talk(stream).await;
                }
                server.closed.add_permits(1);
            });
        }
    });
    server
}

// What is sent --------------------------------------------------------------------------------

/// Counts, and does something while the attempt is being recorded.
pub struct Commit {
    pub calls: usize,
    act: Box<dyn FnMut() -> BoxFuture<'static, Result<(), LeaseError>> + Send>,
}

impl Commit {
    pub fn new() -> Self {
        Self::doing(async || Ok(()))
    }

    pub fn doing<F>(mut act: impl FnMut() -> F + Send + 'static) -> Self
    where
        F: Future<Output = Result<(), LeaseError>> + Send + 'static,
    {
        Self {
            calls: 0,
            act: Box::new(move || Box::pin(act())),
        }
    }
}

impl CommitPoint for Commit {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        self.calls += 1;
        (self.act)()
    }
}

pub fn addresses(list: &[&str]) -> Vec<EmailAddress> {
    list.iter().map(|text| text.parse().unwrap()).collect()
}

pub fn headers(list: &[(&str, &str)]) -> HeaderMap {
    let pairs = list.iter().map(|(name, value)| {
        let name: HeaderName = name.parse().unwrap();
        (name, HeaderValue::from_str(value).unwrap())
    });
    pairs.collect()
}

/// A stored body with its content.
pub struct Stored {
    chunks: Vec<Bytes>,
    pub content: Content,
    pub sender: EnvelopeSender,
}

impl Stored {
    pub fn in_chunks(body: &[u8], size: usize) -> Self {
        Self {
            chunks: body.chunks(size).map(Bytes::copy_from_slice).collect(),
            content: Content::RawMime(RawContent {
                body: part(body),
                authors: "shop@example.com".parse::<EmailAddress>().unwrap().into(),
            }),
            sender: EnvelopeSender::Mailbox("bounce@example.com".parse().unwrap()),
        }
    }

    pub fn raw(body: &[u8]) -> Self {
        Self::in_chunks(body, 7)
    }

    pub fn structured(text: &str, html: &str, to: &[&str], cc: &[&str]) -> Self {
        let mailboxes = |list: &[&str]| -> Vec<HeaderMailbox> {
            let mailbox = |address| HeaderMailbox {
                name: None,
                address,
            };
            addresses(list).into_iter().map(mailbox).collect()
        };
        let mut stored = Self::raw(format!("{text}{html}").as_bytes());
        let (text, html) = (part(text.as_bytes()), part(html.as_bytes()));
        stored.content = Content::Structured(Box::new(StructuredContent {
            from: HeaderMailbox {
                name: Some("Shop".parse().unwrap()),
                address: "shop@example.com".parse().unwrap(),
            },
            authors: "shop@example.com".parse::<EmailAddress>().unwrap().into(),
            reply_to: Vec::new(),
            to: mailboxes(to),
            cc: mailboxes(cc),
            subject: "canary-subject".parse().unwrap(),
            headers: Headers::default(),
            body: StructuredBody::TextAndHtml { text, html },
            attachments: Attachments::default(),
        }));
        stored
    }

    /// A structured message with these files: name, type, content ID and content.
    pub fn with_files(files: &[(&str, &str, Option<&str>, &[u8])]) -> Self {
        let mut stored = Self::structured("t", "h", &["a@x.test"], &[]);
        let contents = files
            .iter()
            .map(|(.., content)| Bytes::copy_from_slice(content));
        // Neither chunks nor groups of three bytes end where a file does.
        let all: Vec<u8> = stored.chunks.drain(..).chain(contents).flatten().collect();
        stored.chunks = all.chunks(7).map(Bytes::copy_from_slice).collect();
        let files = files.iter().map(|(name, kind, id, content)| Attachment {
            name: name.parse().unwrap(),
            media_type: kind.parse().unwrap(),
            content_id: id.map(|id| id.parse().unwrap()),
            body: part(content),
        });
        let Content::Structured(content) = &mut stored.content else {
            panic!("not structured");
        };
        content.attachments = files.collect::<Vec<_>>().try_into().unwrap();
        stored
    }

    pub fn message<'a>(&'a self, recipients: &'a [EmailAddress]) -> OutboundMessage<'a> {
        OutboundMessage {
            message: MessageId::new(Timestamp::from_micros(0), [1; 10]),
            attempt: AttemptId::new(Timestamp::from_micros(0), [1; 10]),
            sender: &self.sender,
            recipients,
            content: &self.content,
            body: self,
            idempotency_key: None,
        }
    }
}

fn part(body: &[u8]) -> BodyRef {
    BodyRef {
        sha256: [0; 32],
        size: body.len() as u64,
    }
}

struct Chunks(std::vec::IntoIter<Bytes>);

impl PayloadReader for Chunks {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        let next = self.0.next();
        Box::pin(async { Ok(next) })
    }
}

impl PayloadSource for Stored {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        let chunks = Chunks(self.chunks.clone().into_iter());
        Box::pin(async { Ok(Box::new(chunks) as Box<dyn PayloadReader>) })
    }

    fn plain_size(&self) -> u64 {
        self.chunks.iter().map(|chunk| chunk.len() as u64).sum()
    }
}
