//! REST submission. Everything goes through the one submit facade, like SMTP.

use std::{borrow::Cow, sync::Arc, time::Duration};

use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    admin::{Credential, Subject},
    base64::Base64Text,
    dispatch::{Delivery, Dispatcher, Verdict},
    header::Scan,
    identity::{FieldError, right},
    ports::{BoxFuture, DispatchStore, PayloadStore, SubmissionStore},
    runtime::Providers,
    submit::{Body, Draft, Envelope, File, Structured, SubmitError, Submitted, Submitter},
};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::MessageId,
    permission::Scope,
    state::RecipientState,
    submission::{
        Attachments, DeliveryMode, EmailAddress, EnvelopeSender, Header, HeaderMailbox, HeaderText,
        Headers, IdempotencyKey, MessageClass,
    },
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App, Config,
    access::{Key, Memory},
    edge::Arrival,
    extract::{Id, Query, announces_more_than, has_type, next_chunk, parse, parse_time, read_text},
    mime::{self, MimeCheck},
    problem::{Failure, Problem},
    views::{self, Addresses, code},
};

/// Everything in a JSON message but its files.
const MAX_STRUCTURED: usize = 4 * 1024 * 1024;

/// JSON has to be read completely before it can be understood. A file takes less room in it than on the
/// wire, where its Base64 is broken into lines.
pub fn max_json(config: &Config) -> usize {
    let files = usize::try_from(config.max_message_size()).unwrap_or(usize::MAX);
    files.saturating_add(MAX_STRUCTURED)
}

const MAX_BATCH: usize = 100;
const ENVELOPE_FROM: &str = "x-envelope-from";
const ENVELOPE_TO: &str = "x-envelope-to";
const IDEMPOTENCY_KEY: &str = "idempotency-key";

// The facade without its type parameters -------------------------------------------------

/// The submit facade as the HTTP layer sees it.
pub trait Intake: Send + Sync + 'static {
    fn begin<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        trace: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Incoming>, SubmitError>>;

    /// For a message in parts, which is complete already.
    fn structured<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        message: Structured<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>>;
}

/// A message whose body is still arriving. Dropping it leaves nothing behind.
pub trait Incoming: Send {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>>;
    fn finish(self: Box<Self>, scan: Scan) -> BoxFuture<'static, Result<Submitted, SubmitError>>;
}

impl<S, P, A> Intake for Arc<Dispatcher<S, P, A>>
where
    S: SubmissionStore + DispatchStore,
    P: PayloadStore,
    A: Providers,
{
    fn begin<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        trace: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Incoming>, SubmitError>> {
        Box::pin(async move {
            let draft = self.submit(submitter, envelope, trace).await?;
            Ok(Box::new(draft) as Box<dyn Incoming>)
        })
    }

    fn structured<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        message: Structured<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>> {
        Box::pin(self.submit_structured(submitter, envelope, message))
    }
}

impl<S, P, A> Incoming for Draft<S, P, A>
where
    S: SubmissionStore + DispatchStore,
    P: PayloadStore,
    A: Providers,
{
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(self.write(chunk))
    }

    fn finish(self: Box<Self>, scan: Scan) -> BoxFuture<'static, Result<Submitted, SubmitError>> {
        Box::pin((*self).finish(scan))
    }
}

// Requests -------------------------------------------------------------------------------

// Does not derive `Debug`: addresses and content must not reach a log.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
    name: Option<String>,
    address: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HeaderField {
    name: String,
    value: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AttachedFile<'a> {
    /// With its extension and without a path.
    name: String,
    /// Such as `application/pdf`, without parameters.
    content_type: String,
    /// Base64 in one line, with padding.
    #[serde(borrow)]
    #[schema(value_type = String, format = Byte)]
    content: Cow<'a, str>,
    /// For a picture that `html` shows with `<img src="cid:...">`.
    content_id: Option<String>,
}

/// The envelope is taken from `from`, `to`, `cc` and `bcc`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StructuredMessage<'a> {
    from: Mailbox,
    #[serde(default)]
    to: Vec<Mailbox>,
    #[serde(default)]
    cc: Vec<Mailbox>,
    /// Gets the message, but is not named in it.
    #[serde(default)]
    bcc: Vec<Mailbox>,
    #[serde(default)]
    reply_to: Vec<Mailbox>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    #[serde(default)]
    headers: Vec<HeaderField>,
    /// The size limit counts them as Base64.
    #[serde(borrow, default)]
    #[schema(max_items = 50)]
    attachments: Vec<AttachedFile<'a>>,
    /// Defaults to `transactional`, or to the only class of the key.
    #[schema(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
    send_at: Option<String>,
    expires_at: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Batch<'a> {
    #[serde(borrow)]
    #[schema(min_items = 1, max_items = 100)]
    messages: Vec<StructuredMessage<'a>>,
}

/// For raw MIME, whose body has no place for them.
#[derive(Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RawOptions {
    #[param(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
    send_at: Option<String>,
    expires_at: Option<String>,
}

// Responses ------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryVerdict {
    Sent,
    Partial,
    Rejected,
    /// The provider may have it. Sending again risks a duplicate.
    Uncertain,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveredRecipient {
    pub id: String,
    #[schema(value_type = code::RecipientState)]
    pub state: RecipientState,
    #[schema(required)]
    pub smtp_code: Option<u16>,
    #[schema(required)]
    pub enhanced_code: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeliveryReport {
    pub verdict: DeliveryVerdict,
    /// In the order of the request; a repeated address appears once.
    pub recipients: Vec<DeliveredRecipient>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SubmissionResult {
    pub submission_id: String,
    pub message_id: String,
    /// Only in synchronous mode, and not when an idempotency key was repeated.
    #[schema(required)]
    pub delivery: Option<DeliveryReport>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BatchItem {
    /// What the message alone would have got.
    pub status: u16,
    #[schema(required)]
    pub result: Option<SubmissionResult>,
    #[schema(required)]
    pub error: Option<Problem>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BatchResult {
    /// In the order of the request.
    pub items: Vec<BatchItem>,
}

impl From<Delivery> for DeliveryReport {
    fn from(delivery: Delivery) -> Self {
        let recipients = delivery.recipients.into_iter().map(|recipient| {
            let (code, enhanced) = recipient
                .reply
                .map_or((None, None), |reply| (Some(reply.code), reply.enhanced));
            DeliveredRecipient {
                id: recipient.id.to_string(),
                state: recipient.state,
                smtp_code: code,
                enhanced_code: enhanced,
            }
        });
        Self {
            verdict: match delivery.verdict {
                Verdict::Sent => DeliveryVerdict::Sent,
                Verdict::Partial => DeliveryVerdict::Partial,
                Verdict::Rejected(_) => DeliveryVerdict::Rejected,
                Verdict::Uncertain => DeliveryVerdict::Uncertain,
            },
            recipients: recipients.collect(),
        }
    }
}

type Answer = (StatusCode, axum::Json<SubmissionResult>);

impl From<SubmitError> for Failure {
    fn from(error: SubmitError) -> Self {
        match error {
            SubmitError::NotAccepted(error) => error.into(),
            SubmitError::Unconfirmed(error) => Self::with_detail(
                error.code(),
                "Storage failed while it accepted the message, so it may be delivered. \
                 Repeat the request only with the same Idempotency-Key.",
            ),
        }
    }
}

// Handlers -------------------------------------------------------------------------------

/// What all messages of one request share.
struct Sender<'a> {
    app: &'a App,
    credential: &'a Credential,
    arrival: &'a Arrival,
}

struct Options<'a> {
    class: Option<MessageClass>,
    send_at: Option<&'a str>,
    expires_at: Option<&'a str>,
    idempotency_key: Option<IdempotencyKey>,
}

impl Sender<'_> {
    /// The credential's authorization for its own environment, by the same path as every other.
    fn submitter(&self) -> Result<Submitter, Failure> {
        let app = self.app;
        let credential = self.credential;
        let caller =
            credential.caller(self.arrival.request, self.arrival.source, app.clock.now())?;
        caller.authorize(right::MessageSubmit, Scope::Environment(credential.tenant))?;
        Ok(credential.submitter(app.config.max_message_size(), app.config.max_recipients))
    }

    fn envelope(
        &self,
        sender: EnvelopeSender,
        recipients: Vec<EmailAddress>,
        options: Options<'_>,
    ) -> Result<Envelope, Failure> {
        let time = |path, text: Option<&str>| text.map(|text| parse_time(path, text)).transpose();
        let usual = match self.credential.allowed_classes.as_slice() {
            [only] => *only,
            _ => MessageClass::Transactional,
        };
        let is_synchronous = self.credential.delivery_mode == DeliveryMode::Synchronous;
        Ok(Envelope {
            request_id: self.arrival.request,
            external_request_id: self.arrival.external.clone(),
            smtp_session_id: None,
            client: Some(self.arrival.source),
            sender,
            recipients,
            class: options.class,
            usual_class: usual,
            send_at: time("send_at", options.send_at)?,
            expires_at: time("expires_at", options.expires_at)?,
            idempotency_key: options.idempotency_key,
            synchronous: is_synchronous.then_some(self.app.config.synchronous_timeout),
        })
    }

    async fn send(
        &self,
        message: StructuredMessage<'_>,
        idempotency_key: Option<IdempotencyKey>,
    ) -> Result<Answer, Failure> {
        let options = Options {
            class: message.class,
            send_at: message.send_at.as_deref(),
            expires_at: message.expires_at.as_deref(),
            idempotency_key,
        };
        let (parts, recipients) = check(&message).await?;
        let sender = EnvelopeSender::Mailbox(parts.from.address.clone());
        let envelope = self.envelope(sender, recipients, options)?;
        submit_structured(self.app, self.submitter()?, envelope, parts).await
    }
}

pub async fn submit_structured(
    app: &App,
    submitter: Submitter,
    envelope: Envelope,
    message: Structured<'_>,
) -> Result<Answer, Failure> {
    let scope = Scope::Environment(submitter.tenant);
    let submitted = app.intake.structured(submitter, envelope, message);
    answer(app, scope, submitted.await?)
}

fn answer(app: &App, scope: Scope, submitted: Submitted) -> Result<Answer, Failure> {
    let (submission, message, delivery) = match submitted {
        Submitted::Created {
            submission,
            message,
            delivery,
        } => {
            app.admin
                .changes()
                .publish(scope, Subject::Message(message));
            (submission, message, delivery)
        }
        Submitted::Existing {
            submission,
            message,
        } => (submission, message, None),
        Submitted::Conflict => return Err(ErrorCode::IdempotencyConflict.into()),
    };
    let status = match delivery.as_ref().map(|delivery| delivery.verdict) {
        None => StatusCode::ACCEPTED,
        Some(Verdict::Sent) => StatusCode::OK,
        Some(_) => StatusCode::MULTI_STATUS,
    };
    let result = SubmissionResult {
        submission_id: submission.to_string(),
        message_id: message.to_string(),
        delivery: delivery.map(Into::into),
    };
    Ok((status, axum::Json(result)))
}

/// Accepts one message, as JSON or as raw MIME.
///
/// Raw MIME has the content type `message/rfc822` and its envelope in `X-Envelope-From` and
/// `X-Envelope-To`; it is stored while it arrives. A repeated `Idempotency-Key` returns the first result.
#[utoipa::path(post, path = "/v1/messages", tag = "submission",
    request_body(content((StructuredMessage = "application/json"), (String = "message/rfc822"))),
    params(RawOptions, ("Idempotency-Key" = Option<String>, Header),
        ("X-Envelope-From" = Option<String>, Header), ("X-Envelope-To" = Option<String>, Header)),
    responses((status = 202, body = SubmissionResult, description = "Stored; delivery follows"),
        (status = 200, body = SubmissionResult, description = "Synchronous mode: accepted for every recipient"),
        (status = 207, body = SubmissionResult, description = "Synchronous mode: not accepted for everybody"),
        (status = 401, body = Problem), (status = 403, body = Problem), (status = 413, body = Problem),
        (status = 422, body = Problem), (status = 503, body = Problem)),
    security(("api_key" = [])))]
pub async fn submit(
    State(app): State<App>,
    Key(credential): Key,
    arrival: Arrival,
    Memory(memory): Memory,
    Query(options): Query<RawOptions>,
    request: Request,
) -> Result<Answer, Failure> {
    app.takes_submissions()?;
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;
    let sender = Sender {
        app: &app,
        credential: &credential,
        arrival: &arrival,
    };
    let key = idempotency_key(headers)?;
    let idle = app.config.body_idle_timeout;
    if !has_type(headers, "message/rfc822") {
        if options.class.is_some() || options.send_at.is_some() || options.expires_at.is_some() {
            return Err(Failure::with_detail(
                ErrorCode::ValidationFailed,
                "For JSON these options belong into the body, not into the query.",
            ));
        }
        let limit = max_json(&app.config);
        let text = read_text(headers, body, limit, idle, Some(&memory)).await?;
        return sender.send(parse(&text)?, key).await;
    }

    if announces_more_than(headers, app.config.max_message_size()) {
        return Err(ErrorCode::MessageTooLarge.into());
    }
    let (from, to) = raw_envelope(headers)?;
    let options = Options {
        class: options.class,
        send_at: options.send_at.as_deref(),
        expires_at: options.expires_at.as_deref(),
        idempotency_key: key,
    };
    let envelope = sender.envelope(from, to, options)?;
    let trace = mime::trace(&app, &envelope);
    let submitter = sender.submitter()?;
    let mut incoming = app
        .intake
        .begin(submitter, envelope, trace.as_bytes())
        .await?;
    let mut check = MimeCheck::new();
    let mut body = body.into_data_stream();
    while let Some(chunk) = next_chunk(&mut body, idle).await? {
        check.push(&chunk)?;
        incoming.write(&chunk).await?;
    }
    let submitted = incoming.finish(check.finish()?).await?;
    answer(&app, Scope::Environment(credential.tenant), submitted)
}

/// Accepts up to 100 messages, each on its own.
///
/// One that fails does not stop the others. With an `Idempotency-Key`, a repeated batch returns the
/// first result of every message that was accepted.
#[utoipa::path(post, path = "/v1/messages/batch", tag = "submission", request_body = Batch,
    params(("Idempotency-Key" = Option<String>, Header)),
    responses((status = 202, body = BatchResult, description = "All were stored"),
        (status = 207, body = BatchResult, description = "See the status of each message"),
        (status = 401, body = Problem), (status = 422, body = Problem)),
    security(("api_key" = [])))]
pub async fn submit_batch(
    State(app): State<App>,
    Key(credential): Key,
    arrival: Arrival,
    Memory(memory): Memory,
    request: Request,
) -> Result<(StatusCode, axum::Json<BatchResult>), Failure> {
    app.takes_submissions()?;
    let (parts, body) = request.into_parts();
    let key = idempotency_key(&parts.headers)?;
    let idle = app.config.body_idle_timeout;
    let limit = max_json(&app.config);
    let text = read_text(&parts.headers, body, limit, idle, Some(&memory)).await?;
    let batch: Batch<'_> = parse(&text)?;
    if !(1..=MAX_BATCH).contains(&batch.messages.len()) {
        let message = "Send 1 to 100 messages.";
        return Err(Failure::field("messages", "invalid", message));
    }
    let sender = Sender {
        app: &app,
        credential: &credential,
        arrival: &arrival,
    };
    let mut items = Vec::with_capacity(batch.messages.len());
    for (index, message) in batch.messages.into_iter().enumerate() {
        let key = key.as_ref().map(|key| {
            let key = format!("{}#{index}", key.as_str());
            IdempotencyKey::try_from(key).map_err(|_| bad_key())
        });
        let result = match key.transpose() {
            Ok(key) => sender.send(message, key).await,
            Err(failure) => Err(failure),
        };
        items.push(match result {
            Ok((status, axum::Json(result))) => BatchItem {
                status: status.as_u16(),
                result: Some(result),
                error: None,
            },
            Err(failure) => BatchItem {
                status: failure.status().as_u16(),
                result: None,
                error: Some(failure.problem(arrival.request)),
            },
        });
    }
    let accepted = StatusCode::ACCEPTED;
    let all_stored = items.iter().all(|item| item.status == accepted.as_u16());
    let status = if all_stored {
        accepted
    } else {
        StatusCode::MULTI_STATUS
    };
    Ok((status, axum::Json(BatchResult { items })))
}

/// The state of a message that was submitted to the key's project environment.
#[utoipa::path(get, path = "/v1/messages/{id}", tag = "submission", params(("id" = String, Path)),
    responses((status = 200, body = views::Message), (status = 401, body = Problem), (status = 404, body = Problem)),
    security(("api_key" = [])))]
pub async fn status(
    State(app): State<App>,
    Key(credential): Key,
    arrival: Arrival,
    Id(id): Id<MessageId>,
) -> Result<axum::Json<views::Message>, Failure> {
    let caller = credential.caller(arrival.request, arrival.source, app.clock.now())?;
    let own = Scope::Environment(credential.tenant);
    let reach = caller.reach(right::MessageRead, own)?;
    let message = app.admin.message(&reach, id).await?;
    Ok(axum::Json(views::Message::new(message, Addresses::Masked)))
}

// Checks ---------------------------------------------------------------------------------

fn bad_key() -> Failure {
    let message = "A key has 1 to 255 printable ASCII characters.";
    Failure::field("Idempotency-Key", "invalid", message)
}

/// With or without the quotes of the draft standard, where a backslash escapes a quote or itself.
fn idempotency_key(headers: &HeaderMap) -> Result<Option<IdempotencyKey>, Failure> {
    let mut values = headers.get_all(IDEMPOTENCY_KEY).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let text = value.to_str().map_err(|_| bad_key())?.trim();
    if values.next().is_some() {
        return Err(bad_key());
    }
    let quoted = text.strip_prefix('"').and_then(|t| t.strip_suffix('"'));
    let key = match quoted {
        None => text.to_owned(),
        Some(quoted) => {
            let mut key = String::with_capacity(quoted.len());
            let mut chars = quoted.chars();
            while let Some(c) = chars.next() {
                key.push(match c {
                    '\\' => chars.next().ok_or_else(bad_key)?,
                    '"' => return Err(bad_key()),
                    c => c,
                });
            }
            key
        }
    };
    IdempotencyKey::try_from(key)
        .map(Some)
        .map_err(|_| bad_key())
}

fn raw_envelope(headers: &HeaderMap) -> Result<(EnvelopeSender, Vec<EmailAddress>), Failure> {
    let mut errors = Vec::new();
    let mut senders = headers.get_all(ENVELOPE_FROM).iter();
    let sender = match (senders.next(), senders.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    };
    let sender = sender.and_then(|text| EnvelopeSender::try_from(text.trim().to_owned()).ok());
    if sender.is_none() {
        errors.push(FieldError::new(
            "X-Envelope-From",
            "invalid",
            "Send one address.",
        ));
    }
    let mut recipients = Vec::new();
    let lines = headers.get_all(ENVELOPE_TO).iter();
    let texts = lines.flat_map(|line| split_addresses(line.to_str().unwrap_or("?")));
    for (index, text) in texts.enumerate() {
        match text.trim().parse() {
            Ok(address) => recipients.push(address),
            Err(_) => errors.push(FieldError::new(
                format!("X-Envelope-To[{index}]"),
                "recipient_invalid",
                "This is not a valid address.",
            )),
        }
    }
    if recipients.is_empty() && errors.is_empty() {
        let message = "Send at least one address; separate several with commas.";
        errors.push(FieldError::new("X-Envelope-To", "required", message));
    }
    match (sender, errors.is_empty()) {
        (Some(sender), true) => Ok((sender, recipients)),
        _ => Err(Failure::fields(errors)),
    }
}

/// At commas outside of a quoted local part.
fn split_addresses(line: &str) -> Vec<&str> {
    let (mut quoted, mut escaped) = (false, false);
    line.split(move |c| {
        let was_escaped = std::mem::replace(&mut escaped, false);
        match c {
            '\\' if quoted && !was_escaped => escaped = true,
            '"' if !was_escaped => quoted = !quoted,
            _ => {}
        }
        c == ',' && !quoted
    })
    .collect()
}

/// Names every wrong field at once, and never repeats a value.
async fn check<'a>(
    message: &'a StructuredMessage<'_>,
) -> Result<(Structured<'a>, Vec<EmailAddress>), Failure> {
    let mut errors = Vec::new();
    let from = mailbox("from", &message.from, &mut errors);
    let mut list = |name: &str, mailboxes: &[Mailbox]| -> Vec<HeaderMailbox> {
        let checked = mailboxes.iter().enumerate();
        checked
            .filter_map(|(i, m)| mailbox(&format!("{name}[{i}]"), m, &mut errors))
            .collect()
    };
    let to = list("to", &message.to);
    let cc = list("cc", &message.cc);
    let bcc = list("bcc", &message.bcc);
    let reply_to = list("reply_to", &message.reply_to);
    let subject = message.subject.parse::<HeaderText>().ok();
    if subject.is_none() {
        errors.push(FieldError::new(
            "subject",
            "invalid",
            "A subject has at most 998 bytes and no control characters.",
        ));
    }
    let mut headers = Vec::with_capacity(message.headers.len());
    for (index, field) in message.headers.iter().enumerate() {
        let value = field.value.parse::<HeaderText>().ok();
        match value.and_then(|value| Header::new(field.name.clone(), value).ok()) {
            Some(header) => headers.push(header),
            None => errors.push(FieldError::new(
                format!("headers[{index}]"),
                "invalid",
                "The header is not valid, or the gateway sets it itself.",
            )),
        }
    }
    let headers = Headers::try_from(headers).ok();
    if headers.is_none() {
        errors.push(FieldError::new(
            "headers",
            "repeated",
            "A header is given more than once.",
        ));
    }
    let body = match (message.text.as_deref(), message.html.as_deref()) {
        (Some(text), Some(html)) => Some(Body::TextAndHtml { text, html }),
        (Some(text), None) => Some(Body::Text(text)),
        (None, Some(html)) => Some(Body::Html(html)),
        (None, None) => None,
    };
    if body.is_none() {
        errors.push(FieldError::new(
            "text",
            "required",
            "Give text, html or both.",
        ));
    }
    let attachments = files(message, &mut errors).await;
    if message.to.is_empty() && message.cc.is_empty() && message.bcc.is_empty() {
        errors.push(FieldError::new(
            "to",
            "required",
            "Give at least one recipient.",
        ));
    }
    let (Some(from), Some(subject), Some(headers), Some(body), true) =
        (from, subject, headers, body, errors.is_empty())
    else {
        return Err(Failure::fields(errors));
    };
    let all = to.iter().chain(&cc).chain(&bcc);
    let recipients = all.map(|mailbox| mailbox.address.clone()).collect();
    let parts = Structured {
        from,
        reply_to,
        to,
        cc,
        subject,
        headers,
        body,
        attachments,
    };
    Ok((parts, recipients))
}

async fn files<'a>(
    message: &'a StructuredMessage<'_>,
    errors: &mut Vec<FieldError>,
) -> Vec<File<'a>> {
    let mut files: Vec<File<'a>> =
        Vec::with_capacity(message.attachments.len().min(Attachments::MAX));
    if message.attachments.len() > Attachments::MAX {
        let text = "A message has at most 50 attachments.";
        errors.push(FieldError::new("attachments", "invalid", text));
        return files;
    }
    for (index, file) in message.attachments.iter().enumerate() {
        let mut wrong = |field: &str, text: &'static str| {
            let path = format!("attachments[{index}].{field}");
            errors.push(FieldError::new(path, "invalid", text));
        };
        let name = file.name.parse();
        if name.is_err() {
            wrong(
                "name",
                "A file name has 1 to 200 bytes and none of < > : \" / \\ | ? *.",
            );
        }
        let media_type = file.content_type.parse();
        if media_type.is_err() {
            wrong(
                "content_type",
                "Write a type such as application/pdf, without parameters.",
            );
        }
        let content = Base64Text::check(&file.content).await;
        if content.is_none() {
            wrong("content", "This is not Base64 in one line, with padding.");
        }
        let content_id = file.content_id.as_deref().map(str::parse).transpose();
        if content_id.is_err() {
            wrong(
                "content_id",
                "A content ID has 1 to 127 letters, digits or characters of .-_@+.",
            );
        }
        if let Ok(Some(id)) = &content_id {
            if files
                .iter()
                .any(|file| file.content_id.as_ref() == Some(id))
            {
                wrong("content_id", "Another attachment has this content ID.");
            }
            if message.html.is_none() {
                wrong(
                    "content_id",
                    "Only html can show an attachment by its content ID.",
                );
            }
        }
        if let (Ok(name), Ok(media_type), Ok(content_id), Some(content)) =
            (name, media_type, content_id, content)
        {
            files.push(File {
                name,
                media_type,
                content_id,
                content,
            });
        }
    }
    files
}

fn mailbox(path: &str, mailbox: &Mailbox, errors: &mut Vec<FieldError>) -> Option<HeaderMailbox> {
    let name = mailbox.name.as_deref().map(str::parse::<HeaderText>);
    let Ok(name) = name.transpose() else {
        errors.push(FieldError::new(
            format!("{path}.name"),
            "invalid",
            "The name is too long or has control characters.",
        ));
        return None;
    };
    let Ok(address) = mailbox.address.trim().parse() else {
        errors.push(FieldError::new(
            format!("{path}.address"),
            "recipient_invalid",
            "This is not a valid address.",
        ));
        return None;
    };
    Some(HeaderMailbox { name, address })
}

/// Long enough for a provider, and below the two minutes that clients commonly wait.
pub const SYNCHRONOUS_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn keys_are_taken_with_and_without_quotes() {
        for (value, expected) in [
            ("abc", Some("abc")),
            ("\"abc\"", Some("abc")),
            (r#""a\"b\\c""#, Some(r#"a"b\c"#)),
            (r#""a"b""#, None),
            (r#""a\""#, None),
            ("", None),
            ("\"\"", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(IDEMPOTENCY_KEY, HeaderValue::from_str(value).unwrap());
            let key = idempotency_key(&headers);
            match expected {
                Some(expected) => assert_eq!(key.unwrap().unwrap().as_str(), expected),
                None => assert!(key.is_err(), "{value}"),
            }
        }
        assert!(idempotency_key(&HeaderMap::new()).unwrap().is_none());
    }

    #[test]
    fn a_comma_inside_quotes_does_not_separate() {
        let split = split_addresses(r#"a@x.test, "b,\"c"@x.test,d@x.test"#);
        assert_eq!(split, ["a@x.test", r#" "b,\"c"@x.test"#, "d@x.test"]);
    }
}
