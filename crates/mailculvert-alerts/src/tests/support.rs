//! Facts, rules, and local servers that answer as a test says.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use mailculvert_app::ports::BoxFuture;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{AccountId, AlertChannelId, AlertRuleId, ProjectId, UserId, WorkspaceId},
    permission::{BuiltinRole, Grant, Principal, Role, Scope},
    state::{AccountHealth, BreakerState},
    submission::{Environment, TenantScope},
    time::Timestamp,
};
use mailculvert_providers::egress::Egress;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::CertificateDer;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

use crate::*;

/// In every secret, and nowhere else.
pub const CANARY: &str = "canary7f3a";
/// 1 January 2026, 00:00 UTC.
pub const START: i64 = 1_767_225_600;

pub fn at(seconds: i64) -> Timestamp {
    Timestamp::from_micros((START + seconds) * 1_000_000)
}

pub fn utc(text: &str) -> Timestamp {
    Timestamp::from_micros(text.parse::<jiff::Timestamp>().unwrap().as_microsecond())
}

pub fn workspace(n: u8) -> WorkspaceId {
    WorkspaceId::new(at(0), [n; 10])
}

pub fn in_workspace(n: u8) -> Scope {
    Scope::Workspace {
        workspace: workspace(n),
    }
}

/// Project `n` of workspace `w`.
pub fn tenant(w: u8, n: u8) -> TenantScope {
    TenantScope {
        workspace: workspace(w),
        project: ProjectId::new(at(0), [n; 10]),
        environment: Environment::Production,
    }
}

pub fn in_project(w: u8, n: u8) -> Scope {
    Scope::Project {
        workspace: workspace(w),
        project: tenant(w, n).project,
    }
}

pub fn channel_id(n: u8) -> AlertChannelId {
    AlertChannelId::new(at(0), [n; 10])
}

pub fn rule(n: u8, condition: Condition, notify: Vec<Target>) -> Rule {
    Rule {
        id: AlertRuleId::new(at(0), [n; 10]),
        scope: Scope::Instance,
        name: format!("rule {n}").try_into().unwrap(),
        enabled: true,
        severity: Severity::Critical,
        condition,
        hold_seconds: 60,
        clear_seconds: 300,
        notify,
        escalate_after_seconds: None,
        escalate_to: Vec::new(),
        remind_every_seconds: None,
    }
}

pub fn to_channel(n: u8) -> Target {
    Target::Channel {
        channel: channel_id(n),
    }
}

pub fn healthy() -> Snapshot {
    Snapshot {
        storage_available: true,
        accounts: Some(Vec::new()),
        routes: Some(Vec::new()),
        ..Snapshot::default()
    }
}

pub fn broken_account(n: u32, scope: Scope, name: &str) -> AccountFact {
    let mut random = [0; 10];
    random[6..].copy_from_slice(&n.to_be_bytes());
    AccountFact {
        about: About {
            subject: Subject::Account(AccountId::new(at(0), random)),
            scope,
            shared_with: Vec::new(),
            name: name.to_owned(),
        },
        health: AccountHealth::Unhealthy,
        breaker: BreakerState::Closed,
    }
}

pub fn broken_accounts(accounts: Vec<AccountFact>) -> Snapshot {
    Snapshot {
        accounts: Some(accounts),
        ..healthy()
    }
}

pub fn member(n: u8, role: BuiltinRole, scope: Scope, end: Option<Timestamp>) -> Member {
    let user = UserId::new(at(0), [n; 10]);
    let grant = Grant::new(Principal::User(user), Role::Builtin(role), scope, end);
    Member {
        user,
        address: format!("member{n}@example.com").parse().unwrap(),
        grants: vec![grant.unwrap()],
    }
}

// Gateway -----------------------------------------------------------------------------------

/// Takes every mail, or refuses with a code.
#[derive(Default)]
pub struct FakeGateway {
    pub mails: Mutex<Vec<(String, String)>>,
    pub refusal: Mutex<Option<ErrorCode>>,
}

impl GatewayMail for FakeGateway {
    fn submit<'a>(&'a self, message: GatewayMessage<'a>) -> BoxFuture<'a, Result<(), DomainError>> {
        let refusal = *self.refusal.lock().unwrap();
        if refusal.is_none() {
            let text = String::from_utf8(message.mime).unwrap();
            let mail = (message.to.as_str().to_owned(), text);
            self.mails.lock().unwrap().push(mail);
        }
        Box::pin(async move { refusal.map_or(Ok(()), |code| Err(code.into())) })
    }
}

// HTTPS -------------------------------------------------------------------------------------

/// Status, headers and body.
pub type Answer = (u16, String, String);

pub fn answer(status: u16, headers: &str, body: &str) -> Answer {
    (status, headers.to_owned(), body.to_owned())
}

#[derive(Clone, Debug)]
pub struct Request {
    /// Method and target.
    pub line: String,
    /// `name: value`
    pub headers: Vec<String>,
    pub body: String,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut headers = self.headers.iter();
        headers.find_map(|h| h.strip_prefix(name)?.strip_prefix(": "))
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

/// A server on 127.0.0.1 with a certificate that only [`Server::outbound`] trusts.
pub struct Server {
    pub address: SocketAddr,
    pub authority: CertificateDer<'static>,
    requests: Mutex<Vec<Request>>,
    /// One for each request; without any, 200.
    answers: Mutex<VecDeque<Answer>>,
}

fn certificate() -> (CertificateDer<'static>, TlsAcceptor) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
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
    (cert.der().clone(), TlsAcceptor::from(Arc::new(config)))
}

impl Server {
    pub async fn start() -> Arc<Self> {
        let (authority, tls) = certificate();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Arc::new(Self {
            address: listener.local_addr().unwrap(),
            authority,
            requests: Mutex::default(),
            answers: Mutex::default(),
        });
        let accepting = Arc::clone(&server);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (server, tls) = (Arc::clone(&accepting), tls.clone());
                tokio::spawn(async move {
                    let mut stream = BufReader::new(tls.accept(stream).await.ok()?);
                    loop {
                        let request = read_request(&mut stream).await?;
                        server.requests.lock().unwrap().push(request);
                        let next = server.answers.lock().unwrap().pop_front();
                        let (status, headers, body) = next.unwrap_or_else(|| answer(200, "", "ok"));
                        let length = body.len();
                        let reply = format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: {length}\r\n{headers}\r\n{body}"
                        );
                        stream.write_all(reply.as_bytes()).await.ok()?;
                        stream.flush().await.ok()?;
                    }
                    #[allow(unreachable_code)]
                    Some(())
                });
            }
        });
        server
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://{}{path}", self.address)
    }

    pub fn script(&self, answers: impl IntoIterator<Item = Answer>) {
        self.answers.lock().unwrap().extend(answers);
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// May reach this server, also without the approval in a channel.
    pub fn outbound(&self, gateway: Arc<FakeGateway>) -> Outbound {
        let egress = Egress::from_system().unwrap();
        let egress = egress.allowing("127.0.0.1", self.address.port()).unwrap();
        let hello = "gateway.example.com".parse().unwrap();
        Outbound::trusting(egress, hello, gateway, vec![self.authority.clone()]).unwrap()
    }
}

async fn read_request(
    stream: &mut (impl AsyncBufReadExt + AsyncReadExt + Unpin),
) -> Option<Request> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        match line.trim_end() {
            "" => break,
            line => lines.push(line.to_owned()),
        }
    }
    let mut request = Request {
        line: lines.remove(0).trim_end_matches(" HTTP/1.1").to_owned(),
        headers: lines,
        body: String::new(),
    };
    let length = request.header("content-length")?.parse().unwrap();
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    request.body = String::from_utf8(body).unwrap();
    Some(request)
}

// SMTP --------------------------------------------------------------------------------------

/// A mail server with implicit TLS that takes one message per connection. Returns what it was told.
pub async fn mail_server(replies: Replies) -> (SocketAddr, CertificateDer<'static>, Transcript) {
    let (authority, tls) = certificate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let transcript = Transcript::default();
    let heard = Arc::clone(&transcript);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(tls.accept(stream).await.unwrap());
            stream.write_all(b"220 mail.example\r\n").await.unwrap();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                heard.lock().unwrap().push_str(&line);
                let word = line.split([' ', '\r']).next().unwrap();
                let reply = match word {
                    "." => {
                        in_data = false;
                        "250 ok"
                    }
                    _ if in_data => continue,
                    "EHLO" => "250-mail.example\r\n250-8BITMIME\r\n250 AUTH PLAIN",
                    "AUTH" => replies.auth,
                    "RCPT" => replies.recipient,
                    "DATA" => {
                        in_data = true;
                        "354 go"
                    }
                    "QUIT" => "221 bye",
                    _ => "250 ok",
                };
                let reply = format!("{reply}\r\n");
                stream.write_all(reply.as_bytes()).await.unwrap();
                stream.flush().await.unwrap();
            }
        }
    });
    (address, authority, transcript)
}

pub type Transcript = Arc<Mutex<String>>;

#[derive(Clone, Copy)]
pub struct Replies {
    pub auth: &'static str,
    pub recipient: &'static str,
}
