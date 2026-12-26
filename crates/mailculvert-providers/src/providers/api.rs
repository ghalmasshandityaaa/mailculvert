//! What all HTTP adapters share. An adapter implements [`Api`]: it writes a request and reads an
//! answer, and does no I/O.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use hyper::header::{AUTHORIZATION, HeaderName, HeaderValue, RETRY_AFTER};
use mailculvert_app::ports::{
    BoxFuture, Clock, CommitPoint, OutboundMessage, PayloadSource, Reply, SendReport, StoreError,
    TestStatus, TestStep, Transport, Unread,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    retry::RejectionLevel,
    state::RecipientOutcome,
    submission::{EmailAddress, EnvelopeSender, StructuredContent},
    time::Timestamp,
};
use mailculvert_smtp::{Secrets, base64};
use serde_json::Value;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use super::{
    aws,
    content::{Base64Stream, Texts, WithoutBcc, fill_in, header_names_all, read_structured},
    oauth::{TokenCache, TokenError},
};
use crate::http::{BodyError, HeaderMap, HttpClient, HttpLimits, HttpRequest, Method};

/// A vendor that is slow to answer has probably accepted; giving up early leaves more in doubt.
pub const LIMITS: HttpLimits = HttpLimits {
    time: Duration::from_secs(60),
    body: 256 * 1024,
};
/// A longer wait than any vendor documents. Beyond it, the value is not believed.
const MAX_RETRY_AFTER: u64 = 86_400;
/// Characters of a vendor's text that are kept with the state of a reading.
const MAX_EXPLANATION: usize = 300;

/// Why a vendor refused, in the terms of docs/research/providers-a.md.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Too fast. Goes away by itself.
    Throttled,
    /// The allowance of a day or a month is used up.
    Quota,
    /// Wrong or revoked credentials, or an account that may not send at all.
    Auth,
    Transient,
    /// This account cannot send this message, but another may: the sender is not verified there,
    /// the message is too large for it. Also every refusal that nobody documented, because it
    /// must not end a message for good.
    Unsuitable,
    /// The recipient is wrong for every account.
    Recipient,
    /// The message is wrong for every account.
    Malformed,
    /// The vendor does not want this content.
    Policy,
}

impl Class {
    pub const fn outcome(self) -> (RecipientOutcome, RejectionLevel) {
        use RecipientOutcome as Outcome;
        use RejectionLevel::{Account, Recipient};
        match self {
            Self::Throttled => (Outcome::Throttled, Account),
            Self::Quota => (Outcome::QuotaExhausted, Account),
            Self::Auth => (Outcome::AuthFailure, Account),
            Self::Transient => (Outcome::TransientRejection, Account),
            Self::Unsuitable => (Outcome::TransientRejection, Recipient),
            Self::Recipient | Self::Malformed => (Outcome::PermanentRejection, Recipient),
            Self::Policy => (Outcome::PolicyDenied, Recipient),
        }
    }
}

/// `text` is the vendor's; the transport removes addresses and secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub class: Class,
    pub text: String,
    /// When the vendor names it anywhere but in `Retry-After`.
    pub retry_after: Option<Duration>,
}

impl Refusal {
    pub const fn new(class: Class, text: String) -> Self {
        Self {
            class,
            text,
            retry_after: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Everybody, with the vendor's message ID.
    Accepted(String),
    /// One result per recipient of the attempt, in its order.
    Mixed(Option<String>, Vec<Result<(), Refusal>>),
    Refused(Refusal),
    /// Not what the vendor documents, after a status that does not exclude success.
    Unclear,
}

/// A complete answer; without its body when that was too large or broke off.
pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    /// `Null` when the body is not JSON, so that every lookup in it finds nothing.
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    /// For an answer without anything that the vendor documents. Nothing here ends a message: only
    /// a documented code may do that.
    pub fn by_status(&self) -> Verdict {
        let class = match self.status {
            401 | 403 => Class::Auth,
            408 | 503 | 300..=399 => Class::Transient,
            429 => Class::Throttled,
            400..=499 => Class::Unsuitable,
            // 500, 502 and 504 can come after the message was taken.
            _ => return Verdict::Unclear,
        };
        Verdict::Refused(Refusal::new(class, String::new()))
    }

    /// A header that holds one whole number.
    pub fn number(&self, name: &str) -> Option<u64> {
        self.header(name)?.trim().parse().ok()
    }

    /// The calls that the vendor still takes until `until`, from the header `name`.
    pub fn calls_left(&self, name: &str, until: Option<Timestamp>) -> Option<Figure> {
        Some(Figure {
            span: Span::Between { since: None, until },
            counted: Counted::Requests,
            used: None,
            left: Some(self.number(name)?),
        })
    }

    /// Why an answer other than 200 says nothing about usage. `text` is the vendor's.
    pub fn unread(&self, text: &str) -> Unread {
        let text = || format!("HTTP {} {text}", self.status).trim_end().to_owned();
        match self.status {
            401 | 403 => Unread::Forbidden(text()),
            408 | 421 | 429 | 500..=599 => Unread::Unreachable(text()),
            _ => Unread::Unreadable,
        }
    }

    fn retry_after(&self) -> Option<Duration> {
        let seconds = self
            .header(RETRY_AFTER.as_str())?
            .trim()
            .parse::<u64>()
            .ok()?;
        Some(Duration::from_secs(seconds.min(MAX_RETRY_AFTER)))
    }
}

/// A count that a vendor writes as a decimal number, rounded up. `None` for a negative one, which means no
/// limit, and for nonsense.
pub fn whole(number: Option<f64>) -> Option<u64> {
    const MOST: f64 = 9_007_199_254_740_992.0;
    let number = number.filter(|number| (0.0..=MOST).contains(number))?;
    Some(number.ceil() as u64)
}

/// Half a minute after `now`, if a header says 30. A wait beyond a month is not believed.
pub fn seconds_after(now: Timestamp, seconds: Option<u64>) -> Option<Timestamp> {
    let seconds = seconds.filter(|seconds| *seconds <= 31 * 86_400)?;
    Some(now.plus(Duration::from_secs(seconds)))
}

/// A moment that a header writes as a number of units since 1970.
pub fn epoch(count: Option<u64>, unit: Duration) -> Option<Timestamp> {
    let micros = u128::from(count?).checked_mul(unit.as_micros())?;
    i64::try_from(micros).ok().map(Timestamp::from_micros)
}

/// This account cannot send this message, with a reason for the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unsuitable(pub &'static str);

/// What the adapter gets to send. It sees raw MIME only if its manifest has that feature.
pub enum Stored<'a> {
    Raw,
    Structured(&'a StructuredContent, Texts),
}

pub enum Encoding {
    Plain,
    Base64,
}

pub enum DraftBody {
    /// The fields of a structured message, with [`file_mark`] in place of the content of each file.
    ///
    /// [`file_mark`]: super::content::file_mark
    Json(String),
    /// The stored raw message, without `Bcc`, between two fixed parts. It is encoded while it is
    /// read, so that only the finished body is in memory.
    ///
    /// shortcut: a body of 40 MB is in memory once per running attempt, stream it from the spool
    /// when accounts with large mail need many connections.
    Around(Vec<u8>, Encoding, Vec<u8>),
}

/// A `POST` without authorization, which the transport adds.
pub struct Draft {
    pub url: Url,
    pub headers: HeaderMap,
    pub body: DraftBody,
}

/// See [`header_names_all`].
pub const OTHER_RECIPIENTS: Unsuitable = Unsuitable("recipients_differ_from_header");
/// For an adapter that takes JSON fields only. Its manifest must not have the raw MIME feature.
pub const NOT_STRUCTURED: Unsuitable = Unsuitable("raw_mime_not_supported");

pub trait Api: Send + Sync + 'static {
    /// The vendor takes the recipients of raw MIME from its header, or does not say otherwise.
    const RECIPIENTS_FROM_HEADER: bool = false;
    /// The credentials allow no request that proves more than the sign-in. The connection test of
    /// [`SignIn::OAuth`] then only asks for a new token, and neither `probe` nor `probed` is used.
    const SIGN_IN_IS_THE_PROOF: bool = false;

    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable>;
    /// Must read a success that can hide failures per recipient.
    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict;
    /// A request that proves the credentials and sends nothing.
    fn probe(&self) -> Result<HttpRequest, Unsuitable>;
    /// What the administrator reads about the answer to the probe.
    fn probed(&self, answer: &Answer) -> Result<String, String>;
    /// What the answer to a message says about the vendor's own count. `sent_at` is from before the request.
    fn figures(&self, _answer: &Answer, _sent_at: Timestamp) -> Vec<Figure> {
        Vec::new()
    }
    /// Asks for the vendor's own count. `None` when the vendor documents no such request.
    fn ask_usage(&self) -> Option<Result<HttpRequest, Unsuitable>> {
        None
    }
    fn usage(&self, _answer: &Answer) -> Result<Vec<Figure>, Unread> {
        Err(Unread::NotOffered)
    }
}

pub enum SignIn {
    /// The complete value of one header.
    Header(HeaderName, Zeroizing<String>),
    Aws(aws::Credentials),
    OAuth(Arc<TokenCache>),
}

impl SignIn {
    pub fn basic(username: &str, password: &str) -> Self {
        let pair = Zeroizing::new(format!("{username}:{password}"));
        let value = format!("Basic {}", base64::encode(pair.as_bytes()));
        Self::Header(AUTHORIZATION, Zeroizing::new(value))
    }

    pub fn bearer(token: &str) -> Self {
        Self::Header(AUTHORIZATION, Zeroizing::new(format!("Bearer {token}")))
    }

    async fn apply(&self, request: &mut HttpRequest, clock: &dyn Clock) -> Result<(), TokenError> {
        let (name, value) = match self {
            Self::Header(name, value) => (name.clone(), Zeroizing::clone(value)),
            Self::Aws(credentials) => {
                return aws::sign(request, credentials, clock.now())
                    .map_err(|_| TokenError::Refused);
            }
            Self::OAuth(tokens) => {
                let token = tokens.token().await?;
                let value = Zeroizing::new(format!("Bearer {}", *token));
                (AUTHORIZATION, value)
            }
        };
        let mut value = HeaderValue::from_str(&value).map_err(|_| TokenError::Refused)?;
        value.set_sensitive(true);
        request.headers.insert(name, value);
        Ok(())
    }
}

pub struct HttpTransport<A> {
    pub api: A,
    pub sign_in: SignIn,
    pub client: HttpClient,
    pub clock: Arc<dyn Clock>,
    /// Never shown, wherever the vendor repeats them.
    pub secrets: Vec<Zeroizing<String>>,
}

/// Nothing was sent.
enum Unsent {
    Unsuitable(Unsuitable),
    Payload,
    Token(TokenError),
}

impl From<StoreError> for Unsent {
    fn from(_: StoreError) -> Self {
        Self::Payload
    }
}

impl<A: Api> HttpTransport<A> {
    async fn prepare(&self, message: &OutboundMessage<'_>) -> Result<HttpRequest, Unsent> {
        let mut files = None;
        let content = match read_structured(message).await? {
            Some((content, texts, stored)) => {
                files = Some((content.attachments.as_slice(), stored));
                Stored::Structured(content, texts)
            }
            None if A::RECIPIENTS_FROM_HEADER && !header_names_all(message).await? => {
                return Err(Unsent::Unsuitable(OTHER_RECIPIENTS));
            }
            None => Stored::Raw,
        };
        let draft = self
            .api
            .draft(message, content)
            .map_err(Unsent::Unsuitable)?;
        let body = match draft.body {
            DraftBody::Json(json) => match files {
                Some((files, stored)) => fill_in(json, message, files, stored).await?,
                None => json.into_bytes(),
            },
            DraftBody::Around(before, encoding, after) => {
                let source = WithoutBcc {
                    source: message.body,
                    prefix: "",
                };
                encode(&source, before, &encoding, &after).await?
            }
        };
        let mut request = HttpRequest {
            method: Method::POST,
            url: draft.url,
            headers: draft.headers,
            body: body.into(),
        };
        let applied = self.sign_in.apply(&mut request, &*self.clock).await;
        applied.map_err(Unsent::Token)?;
        Ok(request)
    }

    async fn deliver(
        &self,
        message: &OutboundMessage<'_>,
        commit: &mut dyn CommitPoint,
    ) -> SendReport {
        let all = |outcome, level| SendReport {
            recipients: vec![(outcome, None); message.recipients.len()],
            level,
            upstream_id: None,
            reply: None,
            retry_after: None,
            figures: Vec::new(),
        };
        let request = match self.prepare(message).await {
            Ok(request) => request,
            Err(unsent) => {
                let (reason, (outcome, level)) = match unsent {
                    Unsent::Unsuitable(Unsuitable(reason)) => (reason, Class::Unsuitable.outcome()),
                    Unsent::Payload => ("payload_unreadable", NOT_SENT),
                    Unsent::Token(TokenError::Refused) => {
                        ("credentials_refused", Class::Auth.outcome())
                    }
                    Unsent::Token(TokenError::Unavailable) => ("token_unavailable", NOT_SENT),
                };
                tracing::info!(event = "provider.http.not_sent", attempt = %message.attempt, reason);
                return all(outcome, level);
            }
        };
        // A token is a secret too, and only the request knows which one it went with.
        let token = match self.sign_in {
            SignIn::OAuth(_) => request.headers.get(AUTHORIZATION).cloned(),
            _ => None,
        };
        let sent_at = self.clock.now();
        let response = match self.client.send(request, commit).await {
            Ok(response) => response,
            Err(error) => {
                // The text names a rule or a kind of failure, never an address or a URL.
                tracing::info!(event = "provider.http.failed", attempt = %message.attempt, reason = %error);
                return all(error.outcome(), RejectionLevel::Account);
            }
        };
        let status = response.status.as_u16();
        let headers = response.headers.clone();
        let (body, is_complete) = match response.body().await {
            Ok(body) => (body, true),
            Err(BodyError::TooLarge | BodyError::Timeout | BodyError::Interrupted) => {
                (Bytes::new(), false)
            }
        };
        let answer = Answer {
            status,
            headers,
            body,
        };
        let verdict = if is_complete {
            self.api.verdict(&answer, message.recipients)
        } else {
            answer.by_status()
        };
        if let Verdict::Refused(Refusal {
            class: Class::Auth, ..
        }) = &verdict
            && let SignIn::OAuth(tokens) = &self.sign_in
        {
            tokens.discard().await;
        }
        tracing::info!(event = "provider.http.answered", attempt = %message.attempt, status);
        let token = token.as_ref().and_then(|value| value.to_str().ok());
        let token = token.and_then(|value| value.strip_prefix("Bearer "));
        let mut report = self.report(message, &answer, verdict, token);
        report.figures = self.api.figures(&answer, sent_at);
        report
    }

    fn report(
        &self,
        message: &OutboundMessage<'_>,
        answer: &Answer,
        verdict: Verdict,
        token: Option<&str>,
    ) -> SendReport {
        let mut addresses: Vec<&str> = message.recipients.iter().map(|r| r.as_str()).collect();
        if let EnvelopeSender::Mailbox(sender) = message.sender {
            addresses.push(sender.as_str());
        }
        let secrets = Secrets {
            account: &self.secrets,
            message: &addresses,
        };
        let reply = |text: &str| {
            Some(Reply {
                code: answer.status,
                enhanced: None,
                text: secrets.remove(&match token {
                    Some(token) => text.replace(token, "[redacted]").into(),
                    None => std::borrow::Cow::Borrowed(text),
                }),
            })
        };
        let count = message.recipients.len();
        let mut report = SendReport {
            recipients: Vec::new(),
            level: RejectionLevel::Account,
            upstream_id: None,
            reply: reply(""),
            retry_after: answer.retry_after(),
            figures: Vec::new(),
        };
        match verdict {
            Verdict::Accepted(id) => {
                report.recipients = vec![(RecipientOutcome::Accepted, None); count];
                report.upstream_id = Some(id);
                report.retry_after = None;
            }
            Verdict::Refused(refusal) => {
                let (outcome, level) = refusal.class.outcome();
                report.level = level;
                report.reply = reply(&refusal.text);
                report.recipients = vec![(outcome, report.reply.clone()); count];
                report.retry_after = refusal.retry_after.or(report.retry_after);
            }
            Verdict::Mixed(id, results) if results.len() == count => {
                report.upstream_id = id;
                report.level = RejectionLevel::Recipient;
                for result in results {
                    report.recipients.push(match result {
                        Ok(()) => (RecipientOutcome::Accepted, None),
                        Err(refusal) => {
                            let (outcome, level) = refusal.class.outcome();
                            if level == RejectionLevel::Account {
                                report.level = level;
                            }
                            report.retry_after = refusal.retry_after.or(report.retry_after);
                            (outcome, reply(&refusal.text))
                        }
                    });
                }
            }
            Verdict::Mixed(..) | Verdict::Unclear => {
                report.recipients = vec![(RecipientOutcome::Unknown, None); count];
            }
        }
        report
    }

    async fn check(&self) -> Vec<TestStep> {
        let started = Instant::now();
        let step = |name, result: Result<String, String>, since: Instant| {
            let (status, detail) = match result {
                Ok(detail) => (TestStatus::Passed, detail),
                Err(detail) => (TestStatus::Failed, detail),
            };
            TestStep {
                name,
                status,
                detail,
                duration: since.elapsed(),
            }
        };
        let secrets = Secrets {
            account: &self.secrets,
            message: &[],
        };
        if A::SIGN_IN_IS_THE_PROOF
            && let SignIn::OAuth(tokens) = &self.sign_in
        {
            // A token from before would hide a revoked grant.
            tokens.discard().await;
            let result = tokens.token().await.map(|_| {
                "The provider issued an access token. These credentials allow no request that \
                    would prove more."
                    .to_owned()
            });
            let result = result.map_err(|error| error.to_string());
            return vec![step("sign_in", result, started)];
        }
        let mut request = match self.api.probe() {
            Ok(request) => request,
            Err(Unsuitable(reason)) => {
                return vec![step("connect", Err(reason.to_owned()), started)];
            }
        };
        if let Err(error) = self.sign_in.apply(&mut request, &*self.clock).await {
            return vec![step("sign_in", Err(error.to_string()), started)];
        }
        let response = match self.client.fetch(request).await {
            Ok(response) => response,
            Err(error) => {
                return vec![step(
                    "connect",
                    Err(secrets.remove(&error.to_string())),
                    started,
                )];
            }
        };
        let connected = step("connect", Ok(String::new()), started);
        let answered = Instant::now();
        let (status, headers) = (response.status.as_u16(), response.headers.clone());
        let result = match response.body().await {
            Ok(body) => self.api.probed(&Answer {
                status,
                headers,
                body,
            }),
            Err(error) => Err(error.to_string()),
        };
        let result = result
            .map(|text| secrets.remove(&text))
            .map_err(|text| secrets.remove(&text));
        vec![connected, step("sign_in", result, answered)]
    }
}

impl<A: Api> HttpTransport<A> {
    async fn ask_usage(&self) -> Result<Vec<Figure>, Unread> {
        let secrets = Secrets {
            account: &self.secrets,
            message: &[],
        };
        let hidden = |text: &str| {
            let text = secrets.remove(text);
            text.chars().take(MAX_EXPLANATION).collect::<String>()
        };
        let request = self.api.ask_usage().ok_or(Unread::NotOffered)?;
        let mut request = request.map_err(|_| Unread::Unreadable)?;
        let applied = self.sign_in.apply(&mut request, &*self.clock).await;
        applied.map_err(|error| match error {
            TokenError::Refused => Unread::Forbidden(hidden(&error.to_string())),
            TokenError::Unavailable => Unread::Unreachable(hidden(&error.to_string())),
        })?;
        let response = self.client.fetch(request).await;
        let response = response.map_err(|error| Unread::Unreachable(hidden(&error.to_string())))?;
        let (status, headers) = (response.status.as_u16(), response.headers.clone());
        let body = response.body().await;
        let body = body.map_err(|error| Unread::Unreachable(hidden(&error.to_string())))?;
        let answer = Answer {
            status,
            headers,
            body,
        };
        self.api.usage(&answer).map_err(|unread| match unread {
            Unread::Forbidden(text) => Unread::Forbidden(hidden(&text)),
            Unread::Unreachable(text) => Unread::Unreachable(hidden(&text)),
            other => other,
        })
    }
}

const NOT_SENT: (RecipientOutcome, RejectionLevel) = (
    RecipientOutcome::PreSubmissionFailure,
    RejectionLevel::Account,
);

impl<A: Api> Transport for HttpTransport<A> {
    fn send<'a>(
        &'a self,
        message: OutboundMessage<'a>,
        commit: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(async move { self.deliver(&message, commit).await })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(self.check())
    }

    fn usage(&self) -> BoxFuture<'_, Result<Vec<Figure>, Unread>> {
        Box::pin(self.ask_usage())
    }
}

/// Reads a raw message into the request around it.
async fn encode(
    source: &dyn PayloadSource,
    before: Vec<u8>,
    encoding: &Encoding,
    after: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let size = usize::try_from(source.plain_size()).unwrap_or(0);
    let mut out = before;
    out.reserve_exact(match encoding {
        Encoding::Plain => size + after.len(),
        Encoding::Base64 => size.div_ceil(3) * 4 + after.len(),
    });
    let mut encoder = Base64Stream::default();
    let mut reader = source.open().await?;
    while let Some(chunk) = reader.next_chunk().await? {
        match encoding {
            Encoding::Plain => out.extend_from_slice(&chunk),
            Encoding::Base64 => {
                encoder.push(&chunk, &mut |text| out.extend_from_slice(text.as_bytes()));
            }
        }
    }
    encoder.finish(&mut |text| out.extend_from_slice(text.as_bytes()));
    out.extend_from_slice(after);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Stored as StoredBody;

    /// Answers 200 with one result per recipient, as Mailjet and SMTP2GO do.
    struct Lists;

    impl Api for Lists {
        fn draft(&self, _: &OutboundMessage<'_>, _: Stored<'_>) -> Result<Draft, Unsuitable> {
            Ok(Draft {
                url: Url::parse("https://api.example/send").map_err(|_| Unsuitable("url"))?,
                headers: HeaderMap::new(),
                body: DraftBody::Around(b"[".to_vec(), Encoding::Plain, b"]".to_vec()),
            })
        }

        fn verdict(&self, answer: &Answer, _: &[EmailAddress]) -> Verdict {
            let results = answer.json().as_array().cloned().unwrap_or_default();
            let read = |result: &Value| match result.as_str().unwrap_or_default() {
                "ok" => Ok(()),
                "slow" => Err(Refusal {
                    retry_after: Some(Duration::from_secs(9)),
                    ..Refusal::new(Class::Throttled, "slow down b@example.net".to_owned())
                }),
                _ => Err(Refusal::new(Class::Recipient, "no such user".to_owned())),
            };
            Verdict::Mixed(Some("id".to_owned()), results.iter().map(read).collect())
        }

        fn probe(&self) -> Result<HttpRequest, Unsuitable> {
            Err(Unsuitable("no probe"))
        }

        fn probed(&self, _: &Answer) -> Result<String, String> {
            Ok(String::new())
        }
    }

    async fn listed(answer: &'static str) -> SendReport {
        use crate::testing::{Commit, World, addresses, ok};
        let world = World::new(&[("api.example", "8.8.8.8")]);
        let server = world.serve("8.8.8.8", |_| ok(answer)).await;
        let authorities = vec![world.authority.clone()];
        let transport = HttpTransport {
            api: Lists,
            sign_in: SignIn::basic("user", "pass"),
            client: HttpClient::new(world.script.egress(), authorities, LIMITS).unwrap(),
            clock: Arc::new(mailculvert_testkit::TestClock::new(
                mailculvert_domain::time::Timestamp::from_micros(0),
            )),
            secrets: Vec::new(),
        };
        let stored = StoredBody::raw(b"To: a\r\n\r\nx");
        let recipients = addresses(&["a@example.net", "b@example.net", "c@example.net"]);
        let report = transport
            .send(stored.message(&recipients), &mut Commit::new())
            .await;
        let request = server.requests().remove(0);
        assert!(
            request.contains("authorization: Basic dXNlcjpwYXNz\r\n"),
            "{request}"
        );
        assert!(request.ends_with("[To: a\r\n\r\nx]"), "{request}");
        report
    }

    #[tokio::test]
    async fn a_success_can_hold_failures_of_single_recipients() {
        use RecipientOutcome::{Accepted, PermanentRejection, Throttled, Unknown};
        let report = listed(r#"["ok","slow","gone"]"#).await;
        let outcomes: Vec<_> = report.recipients.iter().map(|(o, _)| *o).collect();
        assert_eq!(outcomes, [Accepted, Throttled, PermanentRejection]);
        assert_eq!(report.level, RejectionLevel::Account);
        assert_eq!(report.retry_after, Some(Duration::from_secs(9)));
        let reply = report.recipients[1].1.as_ref().unwrap();
        assert_eq!(reply.text, "slow down [address]");
        assert_eq!(
            listed(r#"["ok","gone","ok"]"#).await.level,
            RejectionLevel::Recipient
        );
        // A result is missing: nobody knows whose.
        let report = listed(r#"["ok","ok"]"#).await;
        assert!(
            report.recipients.iter().all(|(o, _)| *o == Unknown),
            "{report:?}"
        );
    }

    #[tokio::test]
    async fn the_body_is_encoded_the_same_in_any_chunks() {
        let content: Vec<u8> = (0..=255).cycle().take(1000).collect();
        let whole = format!("<{}>", base64::encode(&content));
        for chunk in [1, 2, 3, 4, 5, 100, 1000] {
            let source = StoredBody::in_chunks(&content, chunk);
            for (encoding, expected) in [
                (Encoding::Base64, whole.as_bytes()),
                (Encoding::Plain, &[b"<", &content[..], b">"].concat()),
            ] {
                let out = encode(&source, b"<".to_vec(), &encoding, b">")
                    .await
                    .unwrap();
                assert_eq!(out, expected, "by {chunk}");
            }
        }
    }
}
