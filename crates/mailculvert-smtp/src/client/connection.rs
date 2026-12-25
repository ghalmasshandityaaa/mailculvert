//! One connection to an upstream server.

use std::{io, time::Duration};

use mailculvert_app::ports::{PayloadReader, TestStatus, TestStep};
use mailculvert_domain::submission::{EmailAddress, EnvelopeSender};
use rustls::pki_types::ServerName;
use smtp_proto::{
    AUTH_LOGIN, AUTH_PLAIN, AUTH_XOAUTH2, EXT_8BIT_MIME, EXT_PIPELINING, EXT_SIZE, EXT_START_TLS,
    EhloResponse,
};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::{
    Login, Security, SmtpAccount,
    classify::Stage,
    connector::{Connector, Destination},
    next_chunk,
};
use crate::{
    base64,
    data::DotStuffer,
    reply::{RawReply, Secrets},
    wire::{BoxStream, LineReader, Wire},
};

const MINUTE: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TLS_TIMEOUT: Duration = Duration::from_secs(30);
const QUIT_TIMEOUT: Duration = Duration::from_secs(5);
/// The rest are the minimums of RFC 5321 section 4.5.3.2.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const DATA_START_TIMEOUT: Duration = Duration::from_secs(2 * 60);
const DATA_BLOCK_TIMEOUT: Duration = Duration::from_secs(3 * 60);
/// Giving up earlier leaves more messages in doubt.
const FINAL_REPLY_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const _: () = assert!(FINAL_REPLY_TIMEOUT.as_secs() >= 10 * MINUTE.as_secs());

/// Eight times what the RFC allows.
const MAX_REPLY_LINE: usize = 4096;
const MAX_REPLY_SIZE: usize = 64 * 1024;
/// How many RCPT commands go out before their replies are read. Small enough that neither side
/// can fill the other's socket buffers and block.
const PIPELINED_RECIPIENTS: usize = 100;
/// One TLS record.
const BLOCK_SIZE: usize = 16 * 1024;

pub(crate) const STEPS: [&str; 4] = ["connect", "tls", "greeting", "sign_in"];

/// The message was not accepted, for certain.
#[derive(Debug)]
pub(crate) enum Failure {
    Refused(Stage, RawReply),
    /// No usable reply, with a stable reason and a detail that may hold text from the server.
    Broken(&'static str, String),
    /// This server cannot take this message.
    Unsuitable(&'static str),
    /// The content would break the protocol.
    Unsendable,
}

impl Failure {
    fn lost(error: &io::Error) -> Self {
        Self::Broken("connection_lost", error.to_string())
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::Refused(Stage::Connection, _) => "connection_refused",
            Self::Refused(Stage::SignIn, _) => "sign_in_refused",
            Self::Refused(..) => "message_refused",
            Self::Broken(reason, _) | Self::Unsuitable(reason) => reason,
            Self::Unsendable => "bare_newline_in_content",
        }
    }

    pub fn is_disconnect(&self) -> bool {
        match self {
            Self::Refused(_, reply) => reply.code == 421,
            Self::Broken(..) => true,
            Self::Unsuitable(_) | Self::Unsendable => false,
        }
    }

    /// For the administrator who tests the account.
    pub fn describe(&self, secrets: &Secrets<'_>) -> String {
        match self {
            Self::Refused(_, reply) => {
                let reply = reply.sanitized(secrets);
                format!("{}: {} {}", self.reason(), reply.code, reply.text)
            }
            Self::Broken(reason, detail) if !detail.is_empty() => {
                format!("{reason}: {}", secrets.remove(detail))
            }
            _ => self.reason().to_owned(),
        }
    }
}

pub(crate) struct Connection {
    wire: Wire,
    lines: LineReader,
    extensions: EhloResponse<String>,
    /// MAIL was accepted and neither RSET nor the end of the data came after it.
    in_transaction: bool,
    /// Cleared while a command has no reply yet, so that a future dropped halfway or an error
    /// leaves a connection that is never used again.
    in_step: bool,
}

/// Runs one step of [`Connection::open`] and records how long it took.
async fn step<T>(
    steps: &mut Vec<TestStep>,
    name: &'static str,
    work: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    let started = Instant::now();
    let result = work.await;
    steps.push(TestStep {
        name,
        status: TestStatus::Passed,
        detail: String::new(),
        duration: started.elapsed(),
    });
    result
}

impl Connection {
    /// Opens, secures and signs in. On an error, the last step is the one that failed.
    pub async fn open(
        account: &SmtpAccount,
        tls: Option<&(TlsConnector, ServerName<'static>)>,
        connector: &dyn Connector,
        steps: &mut Vec<TestStep>,
    ) -> Result<Self, Failure> {
        let destination = Destination {
            host: &account.host,
            port: account.port,
            internal_only: tls.is_none(),
        };
        let stream = step(steps, "connect", async {
            match timeout(CONNECT_TIMEOUT, connector.connect(destination)).await {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(error)) => Err(Failure::Broken("connect_failed", error.to_string())),
                Err(_) => Err(Failure::Broken("connect_timeout", String::new())),
            }
        })
        .await?;
        let mut connection = Self {
            wire: Wire::new(stream),
            lines: LineReader::default(),
            extensions: EhloResponse::default(),
            in_transaction: false,
            in_step: true,
        };
        if let (Security::ImplicitTls, Some(tls)) = (account.security, tls) {
            step(steps, "tls", connection.handshake(tls)).await?;
        }
        step(steps, "greeting", async {
            let greeting = connection.reply(COMMAND_TIMEOUT).await?;
            if greeting.code != 220 {
                return Err(Failure::Refused(Stage::Connection, greeting));
            }
            connection.ehlo(account).await
        })
        .await?;
        if let (Security::StartTls, Some(tls)) = (account.security, tls) {
            step(steps, "tls", async {
                connection.start_tls(tls).await?;
                connection.ehlo(account).await
            })
            .await?;
        }
        if let Some(login) = &account.login {
            step(steps, "sign_in", connection.sign_in(login)).await?;
        }
        Ok(connection)
    }

    // Commands and replies -----------------------------------------------------------

    async fn send(&mut self, bytes: &[u8], limit: Duration) -> Result<(), Failure> {
        self.in_step = false;
        match timeout(limit, self.wire.send(bytes)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(Failure::lost(&error)),
            Err(_) => Err(Failure::Broken("write_timeout", String::new())),
        }
    }

    /// One complete reply. The limit is for all of it, so a slow server cannot stretch it.
    async fn reply(&mut self, limit: Duration) -> Result<RawReply, Failure> {
        self.in_step = false;
        let read = async {
            let mut reply = RawReply::default();
            loop {
                let garbled = || Failure::Broken("not_an_smtp_reply", String::new());
                match self.lines.next(&mut self.wire.input, MAX_REPLY_LINE) {
                    Some(Ok(line)) => {
                        if reply.push(&line).map_err(|_| garbled())? {
                            return Ok(reply);
                        }
                        if reply.bytes.len() > MAX_REPLY_SIZE {
                            return Err(garbled());
                        }
                    }
                    Some(Err(_)) => return Err(garbled()),
                    None => self.wire.fill().await.map_err(|e| Failure::lost(&e))?,
                }
            }
        };
        let reply = timeout(limit, read)
            .await
            .unwrap_or_else(|_| Err(Failure::Broken("reply_timeout", String::new())))?;
        // After 421 the server closes.
        self.in_step = reply.code != 421;
        Ok(reply)
    }

    async fn ask(&mut self, command: &str, limit: Duration) -> Result<RawReply, Failure> {
        self.send(command.as_bytes(), limit).await?;
        self.reply(limit).await
    }

    /// A command that must succeed with exactly this code.
    async fn expect(
        &mut self,
        stage: Stage,
        command: &str,
        code: u16,
        limit: Duration,
    ) -> Result<RawReply, Failure> {
        let reply = self.ask(command, limit).await?;
        if reply.code == code {
            Ok(reply)
        } else {
            Err(unexpected(stage, reply))
        }
    }

    // Opening ------------------------------------------------------------------------

    async fn handshake(
        &mut self,
        tls: &(TlsConnector, ServerName<'static>),
    ) -> Result<(), Failure> {
        let (connector, name) = tls;
        let stream = self.wire.take_stream();
        let stream = match timeout(TLS_TIMEOUT, connector.connect(name.clone(), stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(Failure::Broken("tls_failed", error.to_string())),
            Err(_) => return Err(Failure::Broken("tls_timeout", String::new())),
        };
        self.wire = Wire::new(Box::new(stream) as BoxStream);
        self.lines = LineReader::default();
        self.extensions = EhloResponse::default();
        Ok(())
    }

    async fn start_tls(
        &mut self,
        tls: &(TlsConnector, ServerName<'static>),
    ) -> Result<(), Failure> {
        if !self.extensions.has_capability(EXT_START_TLS) {
            return Err(Failure::Broken("starttls_not_offered", String::new()));
        }
        self.expect(Stage::Connection, "STARTTLS\r\n", 220, COMMAND_TIMEOUT)
            .await?;
        // Whatever follows in plaintext would be read as if it came from inside TLS.
        if !self.wire.input.is_empty() {
            return Err(Failure::Broken("plaintext_after_starttls", String::new()));
        }
        self.handshake(tls).await
    }

    async fn ehlo(&mut self, account: &SmtpAccount) -> Result<(), Failure> {
        let command = format!("EHLO {}\r\n", account.hello.as_str());
        let reply = self
            .expect(Stage::Connection, &command, 250, COMMAND_TIMEOUT)
            .await?;
        self.extensions = EhloResponse::parse(&mut reply.bytes.iter())
            .map_err(|_| Failure::Broken("not_an_smtp_reply", String::new()))?;
        Ok(())
    }

    async fn sign_in(&mut self, login: &Login) -> Result<(), Failure> {
        const SIGN_IN: Stage = Stage::SignIn;
        let offered = self.extensions.auth();
        let encode = |text: String| Zeroizing::new(base64::encode(Zeroizing::new(text).as_bytes()));
        match login {
            Login::Password { username, password } if offered & AUTH_PLAIN != 0 => {
                let response = encode(format!("\0{username}\0{}", **password));
                let command = Zeroizing::new(format!("AUTH PLAIN {}\r\n", *response));
                self.expect(SIGN_IN, &command, 235, COMMAND_TIMEOUT).await?;
            }
            Login::Password { username, password } if offered & AUTH_LOGIN != 0 => {
                self.expect(SIGN_IN, "AUTH LOGIN\r\n", 334, COMMAND_TIMEOUT)
                    .await?;
                let line = format!("{}\r\n", base64::encode(username.as_bytes()));
                self.expect(SIGN_IN, &line, 334, COMMAND_TIMEOUT).await?;
                let password = Zeroizing::new(base64::encode(password.as_bytes()));
                let line = Zeroizing::new(format!("{}\r\n", *password));
                self.expect(SIGN_IN, &line, 235, COMMAND_TIMEOUT).await?;
            }
            Login::OAuth2 { username, token } if offered & AUTH_XOAUTH2 != 0 => {
                let response = encode(format!(
                    "user={username}\x01auth=Bearer {}\x01\x01",
                    **token
                ));
                let command = Zeroizing::new(format!("AUTH XOAUTH2 {}\r\n", *response));
                let mut reply = self.ask(&command, COMMAND_TIMEOUT).await?;
                if reply.code == 334 {
                    // The challenge describes the error; an empty response gets the real reply.
                    reply = self.ask("\r\n", COMMAND_TIMEOUT).await?;
                }
                if reply.code != 235 {
                    return Err(unexpected(SIGN_IN, reply));
                }
            }
            _ => {
                // Never go on without signing in. Not a transient fault: someone must fix it.
                let mut reply = RawReply::default();
                let _ = reply.push(b"504 5.5.4 The server offers no usable sign-in method\r\n");
                return Err(Failure::Refused(SIGN_IN, reply));
            }
        }
        Ok(())
    }

    // Message ------------------------------------------------------------------------

    pub fn max_size(&self) -> Option<u64> {
        // Zero means no fixed limit (RFC 1870 section 4).
        (self.extensions.has_capability(EXT_SIZE) && self.extensions.size > 0)
            .then_some(self.extensions.size as u64)
    }

    pub fn takes_eight_bit(&self) -> bool {
        self.extensions.has_capability(EXT_8BIT_MIME)
    }

    pub fn has_transaction(&self) -> bool {
        self.in_transaction
    }

    pub fn is_reusable(&self) -> bool {
        self.in_step && !self.in_transaction
    }

    pub async fn is_quiet(&mut self) -> bool {
        self.wire.is_quiet().await
    }

    /// Sends MAIL and every RCPT, and returns the replies to the latter.
    pub async fn envelope(
        &mut self,
        sender: &EnvelopeSender,
        recipients: &[EmailAddress],
        size: u64,
    ) -> Result<Vec<RawReply>, Failure> {
        let path = match sender {
            EnvelopeSender::Null => "",
            EnvelopeSender::Mailbox(address) => address.as_str(),
        };
        let mut commands = format!("MAIL FROM:<{path}>");
        if self.extensions.has_capability(EXT_SIZE) {
            commands.push_str(&format!(" SIZE={size}"));
        }
        if self.takes_eight_bit() {
            commands.push_str(" BODY=8BITMIME");
        }
        commands.push_str("\r\n");
        let pipelining = self.extensions.has_capability(EXT_PIPELINING);
        if !pipelining {
            self.expect(Stage::Message, &commands, 250, COMMAND_TIMEOUT)
                .await?;
            self.in_transaction = true;
            commands.clear();
        }
        let mut replies = Vec::with_capacity(recipients.len());
        for group in recipients.chunks(if pipelining { PIPELINED_RECIPIENTS } else { 1 }) {
            for recipient in group {
                commands.push_str("RCPT TO:<");
                commands.push_str(recipient.as_str());
                commands.push_str(">\r\n");
            }
            self.send(commands.as_bytes(), COMMAND_TIMEOUT).await?;
            commands.clear();
            if !self.in_transaction {
                let reply = self.reply(COMMAND_TIMEOUT).await?;
                if reply.code != 250 {
                    // The replies to the recipients still arrive, and say nothing new.
                    for _ in group {
                        if !self.in_step || self.reply(COMMAND_TIMEOUT).await.is_err() {
                            break;
                        }
                    }
                    return Err(unexpected(Stage::Message, reply));
                }
                self.in_transaction = true;
            }
            for _ in group {
                let reply = self.reply(COMMAND_TIMEOUT).await?;
                match reply.code {
                    421 => return Err(Failure::Refused(Stage::Message, reply)),
                    300..=399 => return Err(unexpected(Stage::Message, reply)),
                    _ => replies.push(reply),
                }
            }
        }
        Ok(replies)
    }

    /// DATA goes out alone: if it followed the recipients at once, a server that refused all of
    /// them could still ask for the message.
    pub async fn start_data(&mut self) -> Result<(), Failure> {
        self.expect(Stage::Message, "DATA\r\n", 354, DATA_START_TIMEOUT)
            .await?;
        self.in_step = false;
        Ok(())
    }

    /// Everything but the final dot. An error leaves no way back: the connection must be dropped,
    /// which makes the server discard the message.
    pub async fn send_body(&mut self, body: &mut dyn PayloadReader) -> Result<(), Failure> {
        let sent = self.write_body(body).await;
        // A server that already gave up is found out here, while the outcome is still certain.
        let gave_up = match &sent {
            Ok(()) => !self.wire.is_quiet().await,
            Err(failure) => matches!(failure, Failure::Broken("connection_lost", _)),
        };
        if !gave_up {
            return sent;
        }
        // It may have said why before it closed.
        match self.reply(Duration::from_secs(1)).await {
            Ok(reply) => Err(unexpected(Stage::Message, reply)),
            Err(failure) => Err(failure),
        }
    }

    async fn write_body(&mut self, body: &mut dyn PayloadReader) -> Result<(), Failure> {
        let mut stuffer = DotStuffer::new();
        let mut block = Vec::with_capacity(BLOCK_SIZE + BLOCK_SIZE / 8);
        while let Some(chunk) = next_chunk(body).await? {
            for piece in chunk.chunks(BLOCK_SIZE) {
                stuffer
                    .push(piece, &mut block)
                    .map_err(|_| Failure::Unsendable)?;
                if block.len() >= BLOCK_SIZE {
                    self.send(&block, DATA_BLOCK_TIMEOUT).await?;
                    block.clear();
                }
            }
        }
        stuffer
            .finish(&mut block)
            .map_err(|_| Failure::Unsendable)?;
        self.send(&block, DATA_BLOCK_TIMEOUT).await
    }

    /// The final dot. Every error from here on means that the outcome is unknown.
    pub async fn finish_data(&mut self) -> Result<RawReply, Failure> {
        self.send(b".\r\n", DATA_BLOCK_TIMEOUT).await?;
        let reply = self.reply(FINAL_REPLY_TIMEOUT).await?;
        if reply.code / 100 == 3 {
            self.in_step = false;
            return Err(unexpected(Stage::Message, reply));
        }
        self.in_transaction = false;
        Ok(reply)
    }

    pub async fn reset(&mut self) -> Result<(), Failure> {
        if !self.in_step {
            return Err(Failure::Broken("connection_lost", String::new()));
        }
        self.expect(Stage::Message, "RSET\r\n", 250, COMMAND_TIMEOUT)
            .await?;
        self.in_transaction = false;
        Ok(())
    }

    pub async fn quit(mut self) {
        let _ = self.ask("QUIT\r\n", QUIT_TIMEOUT).await;
    }
}

/// A refusal says something; any other reply out of place says that the two sides are out of step.
fn unexpected(stage: Stage, reply: RawReply) -> Failure {
    if reply.code >= 400 {
        Failure::Refused(stage, reply)
    } else {
        Failure::Broken("unexpected_reply", String::new())
    }
}
