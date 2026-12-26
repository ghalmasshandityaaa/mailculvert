//! One session: the order of commands, sign-in and message data.

use std::{net::IpAddr, sync::Arc, time::Duration};

use bytes::BytesMut;
use ipnet::IpNet;
use mailculvert_app::header::{HeaderFault, HeaderScanner};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::SmtpSessionId,
    submission::{EmailAddress, EnvelopeSender},
};
use tokio::{
    io::AsyncWriteExt,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use zeroize::{Zeroize, Zeroizing};

use super::{
    Authenticator, BodySummary, Credentials, Identity, Server, ServerConfig, SessionInfo,
    SubmissionSink, TlsMode, Transaction,
    answer::Answer,
    command::{self, Command, Mechanism},
    received::Received,
};
use crate::{
    base64,
    data::{DataDecoder, DataFault, Step},
    wire::{BoxStream, LineFault, LineReader, Wire},
};

/// Why a session is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Quit,
    /// The client is gone, or stopped taking replies.
    Lost,
    TlsFailed,
    Timeout,
    /// The client broke a rule or used up a limit.
    Refused,
    Shutdown,
}

/// For the client to read the last reply and close.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

struct Open<T> {
    transaction: T,
    recipients: u32,
    refused: u32,
}

struct Session<'s, A, S: SubmissionSink> {
    server: &'s Server<A, S>,
    config: &'s ServerConfig,
    shutdown: &'s CancellationToken,
    id: SmtpSessionId,
    client: IpAddr,
    wire: Wire,
    lines: LineReader,
    /// Replies not sent yet. Sent at the latest before waiting for input (RFC 2920 section 3.2).
    out: Vec<u8>,
    in_tls: bool,
    cipher: Option<&'static str>,
    /// The name from the last EHLO or HELO.
    hello: Option<String>,
    info: Option<SessionInfo>,
    open: Option<Open<S::Transaction>>,
    errors: u32,
    auth_failures: u32,
    sign_in_by: Instant,
}

pub(crate) async fn run<A: Authenticator, S: SubmissionSink>(
    server: &Server<A, S>,
    config: &ServerConfig,
    stream: BoxStream,
    client: IpAddr,
    id: SmtpSessionId,
    mode: TlsMode,
    shutdown: &CancellationToken,
) -> End {
    let mut session = Session {
        server,
        config,
        shutdown,
        id,
        client,
        wire: Wire::new(stream),
        lines: LineReader::default(),
        out: Vec::new(),
        in_tls: false,
        cipher: None,
        hello: None,
        info: None,
        open: None,
        errors: 0,
        auth_failures: 0,
        sign_in_by: Instant::now() + config.sign_in_timeout,
    };
    match session.converse(mode).await {
        Ok(never) => match never {},
        Err(end) => end,
    }
}

const SIGN_IN_TIMEOUT: Answer = Answer::fixed(421, "4.7.0", "Sign in sooner after connecting.");

const fn sequence(text: &'static str) -> Answer {
    Answer::fixed(503, "5.5.1", text)
}

impl<A: Authenticator, S: SubmissionSink> Session<'_, A, S> {
    async fn converse(&mut self, mode: TlsMode) -> Result<std::convert::Infallible, End> {
        if mode == TlsMode::Implicit {
            self.start_tls().await?;
        }
        let greeting = format!("220 {} ESMTP\r\n", self.config.hostname.as_str());
        self.out.extend_from_slice(greeting.as_bytes());
        loop {
            if let Some(line) = self.read_line().await? {
                self.handle(line).await?;
            }
        }
    }

    // Input and output ---------------------------------------------------------------

    /// When to give up on the client, which has `limit` for this step.
    fn deadline(&self, limit: Duration) -> Instant {
        let deadline = Instant::now() + limit;
        if self.info.is_none() {
            deadline.min(self.sign_in_by)
        } else {
            deadline
        }
    }

    async fn flush(&mut self) -> Result<(), End> {
        if self.out.is_empty() {
            return Ok(());
        }
        let deadline = self.deadline(self.config.command_timeout);
        let sent = timeout_at(deadline, self.wire.send(&self.out)).await;
        self.out.clear();
        match sent {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(End::Lost),
            Err(_) => Err(End::Timeout),
        }
    }

    /// Queues a reply. Permanent errors count towards the limit, and 421 always ends the session.
    async fn reply(&mut self, answer: Answer) -> Result<(), End> {
        if answer.code() == 421 {
            return Err(self.close(answer, End::Refused).await);
        }
        if answer.code() >= 500 {
            self.errors += 1;
            if self.errors >= self.config.max_errors {
                let answer = Answer::fixed(421, "4.7.0", "Too many errors.");
                return Err(self.close(answer, End::Refused).await);
            }
        }
        answer.write(&mut self.out);
        Ok(())
    }

    /// Sends a last reply. The reason to close stays the same if it cannot be sent.
    async fn close(&mut self, answer: Answer, end: End) -> End {
        self.open = None;
        answer.write(&mut self.out);
        if self.flush().await.is_ok() {
            // Closing a socket with unread input resets it, which can destroy the reply.
            let _ = timeout(CLOSE_TIMEOUT, async {
                self.wire.stream.shutdown().await?;
                while self.wire.fill().await.is_ok() {
                    self.wire.input.clear();
                }
                std::io::Result::Ok(())
            })
            .await;
        }
        end
    }

    /// `None` after a line that was refused, with the reply queued.
    async fn read_line(&mut self) -> Result<Option<BytesMut>, End> {
        let config = self.config;
        let mut deadline = None;
        loop {
            // Also between lines that are here already, or a flood of them would never end.
            if self.info.is_none() && Instant::now() >= self.sign_in_by {
                return Err(self.close(SIGN_IN_TIMEOUT, End::Timeout).await);
            }
            match self
                .lines
                .next(&mut self.wire.input, config.max_command_line)
            {
                Some(Ok(line)) => return Ok(Some(line)),
                Some(Err(LineFault::TooLong)) => {
                    self.reply(Answer::fixed(500, "5.5.2", "The line is too long."))
                        .await?;
                    return Ok(None);
                }
                Some(Err(LineFault::BareNewline)) => {
                    let answer = Answer::fixed(500, "5.5.2", "Lines must end with CR LF.");
                    return Err(self.close(answer, End::Refused).await);
                }
                None => {}
            }
            self.flush().await?;
            let deadline = *deadline.get_or_insert_with(|| self.deadline(config.command_timeout));
            let filled = tokio::select! {
                biased;
                () = self.shutdown.cancelled() => {
                    return Err(self.close(ErrorCode::ShuttingDown.into(), End::Shutdown).await);
                }
                filled = timeout_at(deadline, self.wire.fill()) => filled,
            };
            match filled {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(End::Lost),
                // The start of the loop says so.
                Err(_) if self.info.is_none() && Instant::now() >= self.sign_in_by => {}
                Err(_) => {
                    let answer = Answer::fixed(421, "4.4.2", "Timeout waiting for a command.");
                    return Err(self.close(answer, End::Timeout).await);
                }
            }
        }
    }

    /// Some commands must be the last of a group (RFC 2920 section 3.1). Input that is already
    /// here was sent without knowing the reply, so nobody can say what it was meant to be.
    async fn expect_no_input(&mut self) -> Result<(), End> {
        if self.wire.input.is_empty() {
            return Ok(());
        }
        let answer = Answer::fixed(554, "5.5.1", "Wait for the reply before you send more.");
        Err(self.close(answer, End::Refused).await)
    }

    async fn start_tls(&mut self) -> Result<(), End> {
        let stream = self.wire.take_stream();
        let deadline = self.deadline(self.config.tls_timeout);
        let accepted = timeout_at(deadline, self.server.tls.accept(stream));
        let Ok(Ok(stream)) = accepted.await else {
            tracing::info!(event = "smtp.server.tls_failed", session = %self.id);
            return Err(End::TlsFailed);
        };
        self.in_tls = true;
        self.cipher = stream
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .and_then(|suite| suite.suite().as_str());
        self.wire = Wire::new(Box::new(stream));
        // Everything learned in plaintext is void (RFC 3207 section 4.2).
        self.lines = LineReader::default();
        self.hello = None;
        Ok(())
    }

    // Commands -----------------------------------------------------------------------

    async fn handle(&mut self, mut line: BytesMut) -> Result<(), End> {
        let command = match command::parse(&line) {
            Ok(command) => command,
            Err(answer) => {
                self.reply(answer).await?;
                return self.flush().await;
            }
        };
        let allowed_in_plaintext = matches!(
            command,
            Command::Ehlo(_) | Command::StartTls | Command::Noop | Command::Quit
        );
        if !self.in_tls && !allowed_in_plaintext {
            line.zeroize();
            self.reply(ErrorCode::EncryptionRequired.into()).await?;
            return self.flush().await;
        }
        match command {
            Command::Ehlo(name) => self.ehlo(name).await?,
            Command::Helo(name) => {
                self.expect_no_input().await?;
                self.open = None;
                self.hello = Some(name.to_owned());
                let reply = format!("250 {}\r\n", self.config.hostname.as_str());
                self.out.extend_from_slice(reply.as_bytes());
            }
            Command::StartTls => {
                if self.in_tls {
                    self.reply(sequence("TLS is already active.")).await?;
                } else if self.hello.is_none() {
                    self.reply(sequence("Send EHLO first.")).await?;
                } else {
                    self.reply(Answer::fixed(220, "2.0.0", "Ready to start TLS"))
                        .await?;
                    self.flush().await?;
                    return self.start_tls().await;
                }
            }
            Command::Auth { mechanism, initial } => {
                let initial = initial.map(|text| Zeroizing::new(text.to_owned()));
                line.zeroize();
                self.auth(mechanism, initial).await?;
            }
            Command::Quit => {
                let answer = Answer::fixed(221, "2.0.0", "Goodbye");
                return Err(self.close(answer, End::Quit).await);
            }
            Command::Noop => self.reply(Answer::fixed(250, "2.0.0", "OK")).await?,
            Command::Reset => {
                self.open = None;
                return self.reply(Answer::fixed(250, "2.0.0", "OK")).await;
            }
            Command::Chunk => {
                // The bytes of the chunk would be read as commands.
                let answer = Answer::fixed(502, "5.5.1", "BDAT is not supported.");
                return Err(self.close(answer, End::Refused).await);
            }
            _ if self.info.is_none() => {
                self.reply(ErrorCode::AuthenticationRequired.into()).await?;
            }
            // These two may be answered together with the commands that follow.
            Command::Mail { sender, size } => return self.mail(sender, size).await,
            Command::Rcpt(address) => return self.rcpt(address).await,
            Command::Data => self.data().await?,
            Command::Verify => {
                self.reply(Answer::fixed(252, "2.0.0", "Addresses are not verified"))
                    .await?;
            }
            Command::Help => {
                self.reply(Answer::fixed(214, "2.0.0", "See RFC 5321 and RFC 6409"))
                    .await?;
            }
            Command::Unimplemented => {
                self.reply(Answer::fixed(502, "5.5.1", "The command is not supported."))
                    .await?;
            }
        }
        self.flush().await
    }

    fn max_message_size(&self) -> u64 {
        let own = self.info.as_ref().and_then(|i| i.identity.max_message_size);
        let limit = self.config.max_message_size;
        own.map_or(limit, |own| own.min(limit))
    }

    async fn ehlo(&mut self, name: &str) -> Result<(), End> {
        self.expect_no_input().await?;
        self.open = None;
        self.hello = Some(name.to_owned());
        let reply = format!(
            "250-{}\r\n250-SIZE {}\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250 {}\r\n",
            self.config.hostname.as_str(),
            self.max_message_size(),
            if self.in_tls {
                "AUTH PLAIN LOGIN"
            } else {
                "STARTTLS"
            },
        );
        self.out.extend_from_slice(reply.as_bytes());
        Ok(())
    }

    async fn mail(&mut self, sender: EnvelopeSender, size: Option<u64>) -> Result<(), End> {
        let Some(info) = &self.info else {
            return self.reply(ErrorCode::AuthenticationRequired.into()).await;
        };
        // Signing in took an EHLO, so there is no need to ask for one here.
        if self.open.is_some() {
            return self.reply(sequence("A message is already open.")).await;
        }
        if size.is_some_and(|size| size > self.max_message_size()) {
            return self.reply(ErrorCode::MessageTooLarge.into()).await;
        }
        let identity = &info.identity;
        let allowed = match &sender {
            EnvelopeSender::Null => identity.allows_null_sender,
            EnvelopeSender::Mailbox(_) => identity.senders.iter().any(|p| p.matches(&sender)),
        };
        if !allowed {
            return self.reply(ErrorCode::SenderNotAuthorized.into()).await;
        }
        match self.server.sink.begin(info, sender, size).await {
            Ok(transaction) => {
                self.open = Some(Open {
                    transaction,
                    recipients: 0,
                    refused: 0,
                });
                self.reply(Answer::fixed(250, "2.1.0", "Sender OK")).await
            }
            Err(error) => self.reply(error.into()).await,
        }
    }

    async fn rcpt(&mut self, address: EmailAddress) -> Result<(), End> {
        let own = self.info.as_ref().and_then(|i| i.identity.max_recipients);
        let limit = self.config.max_recipients;
        let limit = own.map_or(limit, |own| own.min(limit));
        let Some(open) = &mut self.open else {
            return self.reply(sequence("Send MAIL first.")).await;
        };
        if open.recipients >= limit {
            return self.reply(ErrorCode::TooManyRecipients.into()).await;
        }
        match open.transaction.recipient(address).await {
            Ok(()) => {
                open.recipients += 1;
                self.reply(Answer::fixed(250, "2.1.5", "Recipient OK"))
                    .await
            }
            Err(error) => {
                open.refused += 1;
                let answer = Answer::from(error);
                // A long list may hold many suppressed addresses. That is no error of the client,
                // and ending the session for it would stop the message at every retry.
                if answer.code() != 421 && open.refused <= limit {
                    answer.write(&mut self.out);
                    return Ok(());
                }
                self.reply(answer).await
            }
        }
    }

    // Sign-in -----------------------------------------------------------------------

    async fn auth(
        &mut self,
        mechanism: Mechanism,
        initial: Option<Zeroizing<String>>,
    ) -> Result<(), End> {
        if self.info.is_some() {
            return self.reply(sequence("Already signed in.")).await;
        }
        if self.hello.is_none() {
            return self.reply(sequence("Send EHLO first.")).await;
        }
        if !self.server.gate.may_sign_in(self.client) {
            tracing::warn!(event = "smtp.server.auth_blocked", session = %self.id);
            let answer = Answer::fixed(421, "4.7.0", "Too many failed sign-ins, try again later.");
            return self.reply(answer).await;
        }
        // Only PLAIN with an initial response completes in one step (RFC 4954 section 4).
        if mechanism == Mechanism::Login || initial.is_none() {
            self.expect_no_input().await?;
        }
        let initial = match initial {
            // A single `=` stands for an empty response.
            Some(text) if text.as_str() == "=" => Some(Zeroizing::new(Vec::new())),
            Some(text) => match base64::decode(text.as_bytes()) {
                Some(bytes) => Some(bytes),
                None => return self.reply(NOT_BASE64).await,
            },
            None => None,
        };
        let checked = match mechanism {
            Mechanism::Unsupported => {
                let answer = Answer::fixed(504, "5.5.4", "Use AUTH PLAIN or AUTH LOGIN.");
                return self.reply(answer).await;
            }
            Mechanism::Plain => {
                let Some(response) = self.response(initial, "").await? else {
                    return Ok(());
                };
                let mut parts = response.split(|b| *b == 0);
                match (parts.next(), parts.next(), parts.next(), parts.next()) {
                    // Acting for someone else is not supported, so only the same name may be given.
                    (Some(other), Some(username), Some(password), None)
                        if other.is_empty() || other == username =>
                    {
                        check(self.server, self.client, username, password).await
                    }
                    _ => Err(ErrorCode::AuthenticationFailed.into()),
                }
            }
            Mechanism::Login => {
                // "Username:" and "Password:", the forms deployed clients expect.
                let Some(username) = self.response(initial, "VXNlcm5hbWU6").await? else {
                    return Ok(());
                };
                let Some(password) = self.response(None, "UGFzc3dvcmQ6").await? else {
                    return Ok(());
                };
                check(self.server, self.client, &username, &password).await
            }
        };
        match checked {
            Ok(identity) => {
                tracing::info!(event = "smtp.server.signed_in", session = %self.id, credential = %identity.credential);
                self.info = Some(SessionInfo {
                    id: self.id,
                    client: self.client,
                    identity: Arc::new(identity),
                });
                self.reply(Answer::fixed(235, "2.7.0", "Signed in")).await
            }
            Err(error) if error.code().is_retryable() => {
                tracing::warn!(event = "smtp.server.auth_unavailable", session = %self.id, code = %error.code());
                let text = "Sign-in is not possible at the moment.";
                self.reply(Answer::fixed(454, "4.7.0", text)).await
            }
            Err(_) => self.auth_failed().await,
        }
    }

    /// One response of the client: the initial one, or the answer to a challenge. `None` if the
    /// exchange ended, with the reply queued.
    async fn response(
        &mut self,
        initial: Option<Zeroizing<Vec<u8>>>,
        challenge: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, End> {
        if initial.is_some() {
            return Ok(initial);
        }
        self.out
            .extend_from_slice(format!("334 {challenge}\r\n").as_bytes());
        let Some(mut line) = self.read_line().await? else {
            return Ok(None);
        };
        let text = line.strip_suffix(b"\r\n").unwrap_or(&line);
        let cancelled = text == b"*";
        let decoded = base64::decode(text);
        line.zeroize();
        if decoded.is_none() || cancelled {
            self.reply(if cancelled {
                Answer::fixed(501, "5.7.0", "Sign-in cancelled.")
            } else {
                NOT_BASE64
            })
            .await?;
            return Ok(None);
        }
        Ok(decoded)
    }

    async fn auth_failed(&mut self) -> Result<(), End> {
        // Counted before the delay, so parallel sessions cannot outrun the limit.
        self.server.gate.record_failure(self.client);
        self.auth_failures += 1;
        tracing::warn!(event = "smtp.server.auth_failed", session = %self.id);
        sleep(self.config.auth_failure_delay).await;
        if self.auth_failures >= self.config.max_auth_failures {
            let answer = Answer::fixed(421, "4.7.0", "Too many failed sign-ins.");
            return self.reply(answer).await;
        }
        self.reply(ErrorCode::AuthenticationFailed.into()).await
    }

    // Message data ------------------------------------------------------------------

    fn received(&self, info: &SessionInfo) -> String {
        let identity = &info.identity;
        // rustls names TLS 1.3 suites TLS13_*, IANA names them TLS_*.
        let cipher = self.cipher.map(|name| name.replacen("TLS13_", "TLS_", 1));
        Received {
            hello: self.hello.as_deref().unwrap_or_default(),
            client: identity.trace_client.then_some(self.client),
            credential: identity.trace_credential.then_some(identity.credential),
            by: &self.config.hostname,
            cipher: cipher.as_deref(),
            session: self.id,
            at: self.server.clock.now(),
        }
        .render()
    }

    async fn data(&mut self) -> Result<(), End> {
        let Some(info) = &self.info else {
            return self.reply(ErrorCode::AuthenticationRequired.into()).await;
        };
        let recipients = self.open.as_ref().map(|open| open.recipients);
        match recipients {
            None => return self.reply(sequence("Send MAIL first.")).await,
            Some(0) => {
                let answer = Answer::fixed(554, "5.5.1", "No valid recipients.");
                return self.reply(answer).await;
            }
            Some(_) => {}
        }
        let received = self.received(info);
        self.expect_no_input().await?;
        let Some(Open {
            mut transaction, ..
        }) = self.open.take()
        else {
            return Ok(());
        };
        if let Err(error) = transaction.begin_body(&received).await {
            return self.reply(error.into()).await;
        }
        self.out
            .extend_from_slice(b"354 End the message with a line that holds only a dot\r\n");
        self.flush().await?;
        match self.receive(transaction).await? {
            Ok((transaction, body)) => {
                let size = body.size;
                // From here on the client may be gone: what is accepted stays accepted.
                match transaction.finish(body).await {
                    Ok(completion) => {
                        self.errors = 0;
                        tracing::info!(event = "smtp.server.message_accepted", session = %self.id, size);
                        self.reply(completion.into()).await
                    }
                    Err(error) => {
                        tracing::info!(event = "smtp.server.message_refused", session = %self.id, code = %error.code());
                        self.reply(error.into()).await
                    }
                }
            }
            Err(answer) => {
                tracing::info!(event = "smtp.server.message_refused", session = %self.id, reply = answer.code());
                self.reply(answer).await
            }
        }
    }

    /// Reads up to the final dot. A message that breaks a rule is discarded at once, but read to
    /// its end, because only then does the client expect a reply.
    async fn receive(
        &mut self,
        transaction: S::Transaction,
    ) -> Result<Result<(S::Transaction, BodySummary), Answer>, End> {
        let config = self.config;
        let max_size = self.max_message_size();
        let last_call = Instant::now() + config.message_timeout;
        let mut decoder = DataDecoder::new(config.max_data_line);
        let mut headers = HeaderScanner::new(config.max_header_size, config.max_hops);
        let mut size = 0_u64;
        let mut has_eight_bit = false;
        let mut state = Ok(transaction);
        loop {
            match decoder.step(&mut self.wire.input) {
                Step::Chunk(chunk) => {
                    let Ok(transaction) = &mut state else {
                        continue;
                    };
                    size += chunk.len() as u64;
                    let checked = if let Some(fault) = decoder.fault() {
                        Err(data_fault(fault))
                    } else if size > max_size {
                        Err(ErrorCode::MessageTooLarge.into())
                    } else {
                        headers.push(&chunk).map_err(header_fault)
                    };
                    has_eight_bit |= !chunk.is_ascii();
                    let written = match checked {
                        Ok(()) => transaction.write(&chunk).await.map_err(Answer::from),
                        Err(answer) => Err(answer),
                    };
                    if let Err(answer) = written {
                        state = Err(answer);
                    }
                }
                Step::NeedInput => {
                    // Bound first: a borrow of the transaction must not live across the await.
                    let refusal = state.as_ref().err();
                    self.more_data(last_call, refusal).await?;
                }
                Step::End => break,
            }
        }
        Ok(state.and_then(|transaction| {
            let scan = headers.finish().map_err(header_fault)?;
            let body = BodySummary {
                size,
                scan,
                has_eight_bit,
            };
            Ok((transaction, body))
        }))
    }

    async fn more_data(&mut self, last_call: Instant, refusal: Option<&Answer>) -> Result<(), End> {
        let deadline = last_call.min(Instant::now() + self.config.data_timeout);
        match timeout_at(deadline, self.wire.fill()).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(End::Lost),
            Err(_) => {
                // A client that ends lines with LF waits here for a reply; tell it what is wrong.
                let timeout = Answer::fixed(421, "4.4.2", "Timeout waiting for message data.");
                let answer = refusal.cloned().unwrap_or(timeout);
                Err(self.close(answer, End::Timeout).await)
            }
        }
    }
}

async fn check<A: Authenticator, S: SubmissionSink>(
    server: &Server<A, S>,
    client: IpAddr,
    username: &[u8],
    password: &[u8],
) -> Result<Identity, DomainError> {
    let failed = || DomainError::from(ErrorCode::AuthenticationFailed);
    let username = str::from_utf8(username).map_err(|_| failed())?;
    let password = str::from_utf8(password).map_err(|_| failed())?;
    if username.is_empty() || password.is_empty() {
        return Err(failed());
    }
    let credentials = Credentials {
        username,
        password,
        client,
    };
    let identity = server.authenticator.authenticate(credentials).await?;
    let contains_client = |network: &IpNet| network.contains(&client);
    match &identity.networks {
        Some(networks) if !networks.iter().any(contains_client) => Err(failed()),
        _ => Ok(identity),
    }
}

const NOT_BASE64: Answer = Answer::fixed(501, "5.5.2", "The response is not valid base64.");

fn data_fault(fault: DataFault) -> Answer {
    Answer::because(
        ErrorCode::MessageMalformed,
        match fault {
            DataFault::BareNewline => {
                "The message has a CR or LF on its own; lines must end with CR LF."
            }
            DataFault::LineTooLong => "A line of the message is too long.",
        },
    )
}

fn header_fault(fault: HeaderFault) -> Answer {
    match fault {
        HeaderFault::Malformed(text) => Answer::because(ErrorCode::MessageMalformed, text),
        HeaderFault::Forbidden => Answer::because(
            ErrorCode::PolicyDenied,
            "The message has a header field that controls the provider.",
        ),
        HeaderFault::Loop => Answer::fixed(554, "5.4.6", "The message is in a mail loop."),
    }
}
