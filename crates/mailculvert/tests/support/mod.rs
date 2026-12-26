//! Starts the real program as a child process and talks to it as its users do.
// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(dead_code, reason = "each test file uses a part of it")]

pub mod world;

use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    io::{BufRead, BufReader},
    net::SocketAddr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use reqwest::{Client, Method, StatusCode};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde_json::{Value, json};
use testcontainers::{
    ContainerAsync, ContainerRequest, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls};

use rustls::pki_types as rustls_pki_types;

pub const PASSWORD: &str = "canary-password-8841";
pub const ADMIN: &str = "canary-admin@example.com";
pub const SENDER: &str = "canary-sender@example.com";
pub const RECIPIENT: &str = "canary-recipient@example.net";
pub const SUBJECT: &str = "canary-subject";
pub const BODY: &str = "canary-body";

const PATIENCE: Duration = Duration::from_secs(60);

pub async fn eventually<T>(what: &str, check: impl AsyncFnMut() -> Option<T>) -> T {
    within(PATIENCE, what, check).await
}

pub async fn within<T>(
    patience: Duration,
    what: &str,
    mut check: impl AsyncFnMut() -> Option<T>,
) -> T {
    let started = Instant::now();
    loop {
        if let Some(found) = check().await {
            return found;
        }
        assert!(started.elapsed() < patience, "gave up waiting for {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

// The program ----------------------------------------------------------------------------

/// Directories and settings that outlive one process, and everything that was logged.
pub struct Installation {
    pub directory: PathBuf,
    pub program: PathBuf,
    /// A command that starts the program as its own process, such as in another mount namespace.
    pub through: Vec<OsString>,
    /// Where this process finds the directory of the program.
    pub seen: PathBuf,
    settings: HashMap<String, OsString>,
    output: Arc<Mutex<String>>,
    /// While it is set, nobody reads the output of the processes.
    pub stalled: Arc<AtomicBool>,
    /// Stands in for /etc/hosts, in a mount namespace of its own.
    pub hosts: Option<PathBuf>,
    /// Must not appear in the output.
    pub secrets: Vec<String>,
}

impl Installation {
    pub fn new(name: &str) -> Self {
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&directory);
        let mut private = fs::DirBuilder::new();
        private
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let mut this = Self {
            program: env!("CARGO_BIN_EXE_mailculvert").into(),
            through: Vec::new(),
            seen: directory.clone(),
            settings: HashMap::new(),
            output: Arc::default(),
            stalled: Arc::default(),
            hosts: None,
            secrets: [PASSWORD, ADMIN, SENDER, RECIPIENT, SUBJECT, BODY, "canary"]
                .map(str::to_owned)
                .into(),
            directory,
        };
        this.set("DATA_DIR", this.directory.join("data"));
        this.set("KEY_DIR", this.directory.join("keys"));
        for listener in ["HTTP", "SMTP", "SMTPS"] {
            this.set(&format!("{listener}_LISTEN"), "127.0.0.1:0");
        }
        this.set("LOG_LEVEL", "trace");
        this
    }

    pub fn set(&mut self, key: &str, value: impl Into<OsString>) {
        self.settings
            .insert(format!("MAILCULVERT_{key}"), value.into());
    }

    /// A variable that does not belong to the gateway.
    pub fn set_variable(&mut self, name: &str, value: impl Into<OsString>) {
        self.settings.insert(name.to_owned(), value.into());
    }

    /// The arguments are separated by spaces.
    fn command(&self, arguments: &str) -> Command {
        // Every step replaces the one before, so the process stays the child of the test.
        let mut words: Vec<OsString> = Vec::new();
        if let Some(hosts) = &self.hosts {
            let mount = "/bin/mount --bind \"$0\" /etc/hosts && exec \"$@\"";
            words.extend(["/usr/bin/unshare", "-rm", "/bin/sh", "-c", mount].map(Into::into));
            words.push(hosts.into());
        }
        words.extend(self.through.iter().cloned());
        words.push(self.program.clone().into());
        let mut command = Command::new(&words[0]);
        command.args(&words[1..]);
        command.env_clear().envs(&self.settings);
        command.args(arguments.split(' '));
        command
    }

    /// Runs a command to its end.
    pub fn run(&self, arguments: &str) -> Output {
        self.command(arguments).output().unwrap()
    }

    /// Starts the gateway without waiting for anything.
    pub fn launch(&self) -> Child {
        let mut command = self.command("serve");
        let command = command.stdout(Stdio::null()).stderr(Stdio::null());
        command.spawn().unwrap()
    }

    /// Expects that the server refuses to start, and returns what it says about that.
    pub fn refusal(&self) -> String {
        let output = self.run("serve");
        assert!(!output.status.success());
        let mut all = self.output.lock().unwrap();
        all.push_str(&String::from_utf8_lossy(&output.stdout));
        let text = String::from_utf8(output.stderr).unwrap();
        all.push_str(&text);
        text
    }

    pub async fn start(&self) -> Gateway {
        let started = Instant::now();
        let mut child = self
            .command("serve")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let own = Arc::new(Mutex::new(String::new()));
        let copy = |stream: Box<dyn std::io::Read + Send>| {
            let (own, all) = (Arc::clone(&own), Arc::clone(&self.output));
            let stalled = Arc::clone(&self.stalled);
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines() {
                    let line = line.unwrap() + "\n";
                    own.lock().unwrap().push_str(&line);
                    all.lock().unwrap().push_str(&line);
                    while stalled.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            })
        };
        let readers = vec![
            copy(Box::new(child.stdout.take().unwrap())),
            copy(Box::new(child.stderr.take().unwrap())),
        ];
        let addresses = eventually("the gateway to start", async || {
            let text = own.lock().unwrap().clone();
            assert!(child.try_wait().unwrap().is_none(), "it ended: {text}");
            let events = text
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok());
            let events: Vec<Value> = events.collect();
            events.iter().find(|e| e["event"] == "process.ready")?;
            // An input that is switched off opens no listener.
            let address = |key: &str| -> SocketAddr {
                let opened = events.iter().find(|e| e["key"] == key);
                let address = opened.map_or("0.0.0.0:0", |e| e["address"].as_str().unwrap());
                address.parse().unwrap()
            };
            Some([
                address("http_listen"),
                address("smtp_listen"),
                address("smtps_listen"),
                address("https_listen"),
            ])
        })
        .await;
        let [http, smtp, smtps, https] = addresses;
        Gateway {
            child,
            readers,
            http,
            smtp,
            smtps,
            https,
            started_in: started.elapsed(),
        }
    }

    /// The generated certificate, which a careful client pins.
    pub fn certificate(&self) -> CertificateDer<'static> {
        let path = self.seen.join("data/tls/mailculvert.localhost.pem");
        CertificateDer::from_pem_file(path).unwrap()
    }

    pub fn output(&self) -> String {
        self.output.lock().unwrap().clone()
    }

    pub fn assert_no_secret_was_logged(&self) {
        let output = self.output();
        assert!(output.contains("process.ready"));
        for secret in &self.secrets {
            let line = output.lines().find(|line| line.contains(secret.as_str()));
            assert_eq!(line, None, "{secret:?} was logged");
        }
    }
}

impl Drop for Installation {
    /// What the program said explains a test that failed.
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = fs::write(self.directory.join("output.log"), self.output());
        }
    }
}

pub struct Gateway {
    pub child: Child,
    readers: Vec<JoinHandle<()>>,
    pub http: SocketAddr,
    pub smtp: SocketAddr,
    pub smtps: SocketAddr,
    /// Port 0 when it is off.
    pub https: SocketAddr,
    pub started_in: Duration,
}

impl Drop for Gateway {
    /// A test that fails must not leave its gateway running.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Gateway {
    pub fn signal(&self, name: &str) {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill").args([name, &pid]).status().unwrap();
        assert!(sent.success());
    }

    pub async fn ended(mut self) -> ExitStatus {
        let status = eventually("the process to end", async || {
            self.child.try_wait().unwrap()
        })
        .await;
        for reader in std::mem::take(&mut self.readers) {
            reader.join().unwrap();
        }
        status
    }

    pub async fn terminate(self) -> (ExitStatus, Duration) {
        let started = Instant::now();
        self.signal("-TERM");
        (self.ended().await, started.elapsed())
    }

    pub async fn kill(self) {
        self.signal("-KILL");
        self.ended().await;
    }
}

// The API --------------------------------------------------------------------------------

#[derive(Clone)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
}

pub struct Api {
    pub client: Client,
    pub base: String,
    pub session: Option<Session>,
}

impl Api {
    pub fn new(gateway: &Gateway, session: Option<Session>) -> Self {
        Self {
            client: Client::new(),
            base: format!("http://{}", gateway.http),
            session,
        }
    }

    pub async fn call(&mut self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        self.try_call(method, path, body).await.unwrap()
    }

    /// Fails when the gateway ends the connection, such as when it starts again.
    pub async fn try_call(
        &mut self,
        method: Method,
        path: &str,
        body: Value,
    ) -> reqwest::Result<(StatusCode, Value)> {
        let mut request = self
            .client
            .request(method.clone(), format!("{}{path}", self.base));
        if method != Method::GET {
            request = request.header("origin", &self.base);
        }
        if !body.is_null() {
            request = request.json(&body);
        }
        if let Some(session) = &self.session {
            request = request
                .header("cookie", &session.cookie)
                .header("x-csrf-token", &session.csrf);
        }
        let response = request.send().await?;
        let status = response.status();
        let cookie = response.headers().get("set-cookie").map(|cookie| {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            pair.to_owned()
        });
        let body: Value = serde_json::from_slice(&response.bytes().await?).unwrap_or_default();
        if let Some(cookie) = cookie {
            let csrf = body["csrf_token"].as_str().unwrap().to_owned();
            self.session = Some(Session { cookie, csrf });
        }
        Ok((status, body))
    }

    pub async fn get(&mut self, path: &str) -> Value {
        let (status, body) = self.call(Method::GET, path, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    pub async fn post(&mut self, path: &str, body: Value, expected: u16) -> Value {
        let (status, body) = self.call(Method::POST, path, body).await;
        assert_eq!(status.as_u16(), expected, "{path}: {body}");
        body
    }

    /// A `PUT` for this version.
    pub async fn change(&mut self, url: &str, version: &Value, body: Value) -> Value {
        let request = self.client.put(url).header("origin", &self.base);
        let request = request
            .header("if-match", format!("\"{version}\""))
            .json(&body);
        let reply = self.signed(request).send().await.unwrap();
        let status = reply.status();
        let body: Value = reply.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{url}: {body}");
        body
    }

    fn signed(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let session = self.session.as_ref().unwrap();
        request
            .header("cookie", &session.cookie)
            .header("x-csrf-token", &session.csrf)
    }

    /// The headers and the text of a file.
    pub async fn download(&self, url: &str) -> (String, String) {
        let reply = self.signed(self.client.get(url)).send().await.unwrap();
        assert_eq!(reply.status(), StatusCode::OK, "{url}");
        (
            format!("{:?}", reply.headers()),
            reply.text().await.unwrap(),
        )
    }

    /// An event stream that is read when somebody asks for what it said.
    pub async fn stream(&self, url: &str) -> EventStream {
        let reply = self.signed(self.client.get(url)).send().await.unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        EventStream(reply)
    }

    /// Changes inputs or alerts, based on this version.
    pub async fn patch(&mut self, path: &str, version: &Value, changes: Value) -> (u16, Value) {
        let session = self.session.as_ref().unwrap();
        let request = self
            .client
            .patch(format!("{}{path}", self.base))
            .header("origin", &self.base)
            .header("cookie", &session.cookie)
            .header("x-csrf-token", &session.csrf)
            .header("if-match", format!("\"{version}\""))
            .json(&json!({ "changes": changes }));
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap())
    }

    /// All pages of a list.
    pub async fn list(&mut self, path: &str) -> Vec<Value> {
        let mut items = Vec::new();
        let mut cursor = String::new();
        loop {
            let page = self.get(&format!("{path}{cursor}")).await;
            items.extend(page["items"].as_array().unwrap().iter().cloned());
            let Some(next) = page["next_cursor"].as_str() else {
                return items;
            };
            cursor = format!("&cursor={next}");
        }
    }
}

pub struct EventStream(reqwest::Response);

impl EventStream {
    pub async fn heard(&mut self) -> String {
        let mut heard = String::new();
        while let Ok(Ok(Some(part))) = timeout(Duration::from_millis(200), self.0.chunk()).await {
            heard.push_str(&String::from_utf8_lossy(&part));
        }
        heard
    }
}

#[derive(Clone)]
pub struct Login {
    pub username: String,
    pub password: String,
}

/// Goes through the first installation up to an enabled Mailpit account and an SMTP credential.
pub async fn set_up(
    installation: &mut Installation,
    gateway: &Gateway,
    mailpit: &Mailpit,
) -> (Api, Login) {
    let output = installation.run("setup-code");
    assert!(output.status.success(), "{output:?}");
    let code = String::from_utf8(output.stdout).unwrap().trim().to_owned();
    installation.secrets.push(code.clone());
    let mut api = Api::new(gateway, None);
    let state = api.get("/api/v1/setup").await;
    assert_eq!(state["state"], "needs_admin");
    let admin =
        json!({ "code": code, "email": ADMIN, "display_name": "Ann", "password": PASSWORD });
    api.post("/api/v1/setup/admin", admin, 201).await;
    let session = api.session.clone().unwrap();
    installation.secrets.extend([
        session.cookie.split_once('=').unwrap().1.to_owned(),
        session.csrf,
    ]);

    let account = json!({
        "provider": "mailpit", "name": "Mailpit", "workspace_id": null, "secrets": {},
        "settings": { "host": "127.0.0.1", "port": mailpit.smtp.port() },
        "senders": ["@example.com"], "max_concurrency": 10, "allow_internal_destination": true,
    });
    let account = api.post("/api/v1/accounts", account, 201).await;
    let path = format!("/api/v1/accounts/{}", account["id"].as_str().unwrap());
    let report = api.post(&format!("{path}/test"), Value::Null, 200).await;
    assert_eq!(report["ok"], true, "{report}");
    let enable = json!({ "state": "enabled", "acknowledge_last_account": false });
    let enabled = api.post(&format!("{path}/state"), enable, 200).await;
    assert_eq!(enabled["state"], "enabled");
    let login = credential(installation, &mut api, "durable").await;
    (api, login)
}

pub async fn credential(installation: &mut Installation, api: &mut Api, mode: &str) -> Login {
    let projects = api.get("/api/v1/projects").await;
    let credential = json!({
        "project_id": projects["items"][0]["id"], "environment": "development", "kind": "smtp",
        "name": mode, "allowed_senders": ["@example.com"], "allowed_classes": ["transactional"],
        "allowed_networks": [], "delivery_mode": mode, "expires_at": null, "null_sender": true,
    });
    let issued = api.post("/api/v1/credentials", credential, 201).await;
    assert_eq!(issued["credential"]["null_sender"], true);
    assert_eq!(issued["smtp_endpoint"]["starttls_port"], 2525);
    let text = |key: &str| issued[key].as_str().unwrap().to_owned();
    let login = Login {
        username: text("username"),
        password: text("secret"),
    };
    installation.secrets.push(login.password.clone());
    login
}

// SMTP -----------------------------------------------------------------------------------

type Lines<S> = tokio::io::BufReader<S>;

pub struct Smtp(Lines<TlsStream<TcpStream>>);

/// All lines of the reply.
async fn reply<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut Lines<S>,
    text: &str,
) -> std::io::Result<String> {
    stream.write_all(text.as_bytes()).await?;
    stream.flush().await?;
    let mut reply = String::new();
    loop {
        let start = reply.len();
        if stream.read_line(&mut reply).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if reply.as_bytes().get(start + 3) == Some(&b' ') {
            return Ok(reply);
        }
    }
}

/// The last line of the reply.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut Lines<S>,
    text: &str,
) -> std::io::Result<String> {
    let reply = reply(stream, text).await?;
    Ok(reply
        .split_inclusive('\n')
        .next_back()
        .unwrap_or_default()
        .to_owned())
}

pub fn base64(data: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in data.chunks(3) {
        let bits = (0..3).fold(0, |bits, i| {
            bits << 8 | u32::from(chunk.get(i).copied().unwrap_or(0))
        });
        for i in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * i) & 63) as usize];
            text.push(if i <= chunk.len() { digit.into() } else { '=' });
        }
    }
    text
}

impl Smtp {
    /// Trusts exactly this certificate, and checks the name in it.
    pub async fn start_tls(
        address: SocketAddr,
        certificate: &CertificateDer<'static>,
    ) -> std::io::Result<Self> {
        Self::start_tls_as("localhost", address, certificate).await
    }

    /// What the gateway has shown in the handshake.
    pub fn certificate(&self) -> CertificateDer<'static> {
        let (_, tls) = self.0.get_ref().get_ref();
        tls.peer_certificates().unwrap()[0].clone().into_owned()
    }

    pub async fn start_tls_as(
        name: &str,
        address: SocketAddr,
        certificate: &CertificateDer<'static>,
    ) -> std::io::Result<Self> {
        let mut plain = Lines::new(TcpStream::connect(address).await?);
        ask(&mut plain, "").await?;
        ask(&mut plain, "EHLO client\r\n").await?;
        let ready = ask(&mut plain, "STARTTLS\r\n").await?;
        // 421 from a gateway that is just shutting down.
        if !ready.starts_with("220") {
            return Err(std::io::Error::other(ready));
        }
        let stream = encrypt(name, plain.into_inner(), certificate).await?;
        let mut this = Self(Lines::new(stream));
        this.ask("EHLO client").await?;
        Ok(this)
    }

    pub async fn implicit_tls(
        address: SocketAddr,
        certificate: &CertificateDer<'static>,
    ) -> std::io::Result<Self> {
        let stream = TcpStream::connect(address).await?;
        let mut this = Self(Lines::new(encrypt("localhost", stream, certificate).await?));
        ask(&mut this.0, "").await?;
        this.ask("EHLO client").await?;
        Ok(this)
    }

    /// The last line of the reply.
    pub async fn ask(&mut self, command: &str) -> std::io::Result<String> {
        ask(&mut self.0, &format!("{command}\r\n")).await
    }

    /// What the gateway offers, one extension in each line.
    pub async fn offers(&mut self) -> std::io::Result<String> {
        reply(&mut self.0, "EHLO client.example\r\n").await
    }

    pub async fn sign_in(&mut self, login: &Login) -> std::io::Result<()> {
        self.try_sign_in(login).await.unwrap();
        Ok(())
    }

    /// Fails while the gateway cannot answer, such as in the pause of a move.
    pub async fn try_sign_in(&mut self, login: &Login) -> std::io::Result<()> {
        let secret = format!("\0{}\0{}", login.username, login.password);
        let reply = self
            .ask(&format!("AUTH PLAIN {}", base64(secret.as_bytes())))
            .await?;
        if reply.starts_with("235") {
            Ok(())
        } else {
            Err(std::io::Error::other(reply))
        }
    }

    /// Sends one message and returns the reply after the final dot.
    pub async fn send(&mut self, message: &str) -> std::io::Result<String> {
        for (command, code) in [
            (format!("MAIL FROM:<{SENDER}>"), "250"),
            (format!("RCPT TO:<{RECIPIENT}>"), "250"),
            ("DATA".to_owned(), "354"),
        ] {
            let reply = self.ask(&command).await?;
            if !reply.starts_with(code) {
                return Err(std::io::Error::other(reply));
            }
        }
        let stuffed = message.replace("\r\n.", "\r\n..");
        self.ask(&format!("{stuffed}.")).await
    }
}

async fn encrypt(
    name: &str,
    stream: TcpStream,
    certificate: &CertificateDer<'static>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(name.to_owned()).unwrap();
    TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
}

/// Ends with CR LF. The token becomes the `Message-ID`.
pub fn message(token: &str) -> String {
    format!(
        "From: {SENDER}\r\nTo: {RECIPIENT}\r\nMessage-ID: <{token}@example.com>\r\n\
         Subject: {SUBJECT}  {token}\r\n\r\n.{BODY}\r\n..\r\n\r\n{}\r\n b\u{fc}cher \r\n",
        "x".repeat(900)
    )
}

/// An authority that nobody knows, and a certificate of it for `localhost` with its key.
pub fn authority() -> [String; 3] {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let name = rcgen::DnType::CommonName;
    params
        .distinguished_name
        .push(name, "Authority of the test");
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let server = server.signed_by(&key, &issuer).unwrap();
    [issuer.pem(), server.pem(), key.serialize_pem()]
}

/// Free a moment ago, for something that needs to know its port before it starts.
pub fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

// Mailpit --------------------------------------------------------------------------------

pub struct Mailpit {
    pub container: ContainerAsync<GenericImage>,
    pub smtp: SocketAddr,
    http: SocketAddr,
}

impl Mailpit {
    pub async fn start() -> Self {
        Self::start_with(|request| request).await
    }

    /// On these ports of the host, which it has again after it was stopped.
    pub async fn start_on(smtp: u16, http: u16) -> Self {
        let on = |request: ContainerRequest<GenericImage>| {
            request
                .with_mapped_port(smtp, 1025.tcp())
                .with_mapped_port(http, 8025.tcp())
        };
        Self::start_with(on).await
    }

    /// Refuses every recipient but this one with 550.
    pub async fn start_for(recipient: &str) -> Self {
        let only = format!("^{}$", recipient.replace('.', "\\."));
        Self::start_with(|request| request.with_env_var("MP_SMTP_ALLOWED_RECIPIENTS", only)).await
    }

    async fn start_with(
        change: impl FnOnce(ContainerRequest<GenericImage>) -> ContainerRequest<GenericImage>,
    ) -> Self {
        let request = GenericImage::new("axllent/mailpit", "v1.35.1")
            .with_exposed_port(1025.tcp())
            .with_exposed_port(8025.tcp())
            .with_wait_for(WaitFor::message_on_either_std("accessible via"))
            // It would delete older messages.
            .with_env_var("MP_MAX_MESSAGES", "0")
            .with_startup_timeout(PATIENCE);
        let container = change(request).start().await.unwrap();
        let local = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let this = Self {
            smtp: local(container.get_host_port_ipv4(1025).await.unwrap()),
            http: local(container.get_host_port_ipv4(8025).await.unwrap()),
            container,
        };
        // Docker accepts connections before Mailpit does.
        eventually("Mailpit", async || {
            let mut stream = Lines::new(TcpStream::connect(this.smtp).await.ok()?);
            let greeting = timeout(Duration::from_secs(1), ask(&mut stream, ""));
            greeting.await.ok()?.ok()
        })
        .await;
        this
    }

    async fn get(&self, path: &str) -> Vec<u8> {
        let response = reqwest::get(format!("http://{}/api/v1/{path}", self.http)).await;
        response.unwrap().bytes().await.unwrap().to_vec()
    }

    /// The identifiers of all messages, by token.
    pub async fn messages(&self) -> HashMap<String, Vec<String>> {
        let list: Value = serde_json::from_slice(&self.get("messages?limit=100000").await).unwrap();
        let mut found: HashMap<String, Vec<String>> = HashMap::new();
        for message in list["messages"].as_array().unwrap() {
            let token = message["MessageID"].as_str().unwrap();
            let token = token.strip_suffix("@example.com").unwrap().to_owned();
            let id = message["ID"].as_str().unwrap().to_owned();
            found.entry(token).or_default().push(id);
        }
        found
    }

    /// How often each subject arrived.
    pub async fn subjects(&self) -> HashMap<String, u32> {
        let list: Value = serde_json::from_slice(&self.get("messages?limit=100000").await).unwrap();
        let mut found = HashMap::new();
        for message in list["messages"].as_array().unwrap() {
            let subject = message["Subject"].as_str().unwrap().to_owned();
            *found.entry(subject).or_default() += 1;
        }
        found
    }

    pub async fn count(&self) -> u64 {
        let page: Value = serde_json::from_slice(&self.get("messages?limit=1").await).unwrap();
        page["total"].as_u64().unwrap()
    }

    pub async fn raw(&self, id: &str) -> Vec<u8> {
        self.get(&format!("message/{id}/raw")).await
    }
}
