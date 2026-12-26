//! The one way into the gateway. Every input authenticates its caller, then submits through here
//! (architecture section 4).

use std::{collections::BTreeSet, net::IpAddr, sync::Arc, time::Duration};

use aws_lc_rs::digest;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{JobId, MessageId, PayloadId, RecipientId, RequestId, SmtpSessionId, SubmissionId},
    rules::SenderPattern,
    submission::{
        self, Attachment, Attachments, BodyRef, Content, ContentId, ContractVersion, DeliveryMode,
        EmailAddress, EnvelopeSender, FileName, HeaderMailbox, HeaderText, Headers, IdempotencyKey,
        MediaType, MessageClass, Origin, RawContent, Recipients, StructuredBody, StructuredContent,
        Submission, SubmissionParts, TenantScope,
    },
    time::Timestamp,
};
use serde::Serialize;
use tokio::time::Instant;

use crate::{
    base64::Base64Text,
    dispatch::{Delivery, Dispatcher},
    header::{self, Scan, WithoutOwn},
    ports::{
        AcceptRequest, Accepted, DispatchStore, PayloadStore, PayloadWriter, StoreError,
        SubmissionStore,
    },
    render,
    runtime::Providers,
};

const IDEMPOTENCY_WINDOW: Duration = Duration::from_secs(24 * 3600);
const MAX_EXTERNAL_REQUEST_ID: usize = 128;
/// One header line, RFC 5322 section 2.1.1.
const MAX_EXTERNAL_MESSAGE_ID: usize = 998;
/// The header of a structured message, once written. Raw messages have the same limit.
const MAX_HEADER_SIZE: usize = 128 * 1024;
const CHUNK: usize = 64 * 1024;

/// What an authenticated credential or source may do. Built from its stored record. The tenant
/// comes from here and never from the request, so a caller cannot name another one.
#[derive(Clone, Debug)]
pub struct Submitter {
    pub tenant: TenantScope,
    pub origin: Origin,
    pub senders: Vec<SenderPattern>,
    /// Whether the null sender `<>` is allowed.
    pub null_sender: bool,
    pub classes: BTreeSet<MessageClass>,
    /// Bytes of the body as the client sends it.
    pub max_size: u64,
    pub max_recipients: u32,
}

impl Submitter {
    pub fn check_sender(&self, sender: &EnvelopeSender) -> Result<(), DomainError> {
        let allowed = match sender {
            EnvelopeSender::Null => self.null_sender,
            EnvelopeSender::Mailbox(_) => self.senders.iter().any(|p| p.matches(sender)),
        };
        if allowed {
            Ok(())
        } else {
            Err(ErrorCode::SenderNotAuthorized.into())
        }
    }
}

/// Whom readers see as the author. The null sender is no exception: it says where bounces go, not
/// who wrote.
fn check_authors(senders: &[SenderPattern], authors: &[EmailAddress]) -> Result<(), DomainError> {
    let is_allowed = |author| senders.iter().any(|p| p.matches_address(author));
    if authors.iter().all(is_allowed) {
        Ok(())
    } else {
        Err(ErrorCode::FromNotAuthorized.into())
    }
}

/// What the caller asks for, apart from the body.
#[derive(Clone, Debug)]
pub struct Envelope {
    pub request_id: RequestId,
    pub external_request_id: Option<String>,
    pub smtp_session_id: Option<SmtpSessionId>,
    /// The address of whoever holds the credential, which may be limited to some networks.
    pub client: Option<IpAddr>,
    pub sender: EnvelopeSender,
    pub recipients: Vec<EmailAddress>,
    /// As asked for outside of the message. A raw message can name one in its header instead.
    pub class: Option<MessageClass>,
    /// When nobody asks for one.
    pub usual_class: MessageClass,
    pub send_at: Option<Timestamp>,
    /// Like `class`.
    pub expires_at: Option<Timestamp>,
    pub idempotency_key: Option<IdempotencyKey>,
    /// Synchronous mode: deliver before answering, within this time.
    pub synchronous: Option<Duration>,
}

/// A message in parts instead of MIME. Bodies are UTF-8 by their type; their line ends may be of any
/// kind. Recipients that are only in the envelope get the message without being named in it.
#[derive(Clone, Debug)]
pub struct Structured<'a> {
    /// Must be the envelope sender, for which permission is checked: it is what readers see.
    pub from: HeaderMailbox,
    pub reply_to: Vec<HeaderMailbox>,
    pub to: Vec<HeaderMailbox>,
    pub cc: Vec<HeaderMailbox>,
    pub subject: HeaderText,
    pub headers: Headers,
    pub body: Body<'a>,
    pub attachments: Vec<File<'a>>,
}

/// An attachment on its way in.
#[derive(Clone)]
pub struct File<'a> {
    pub name: FileName,
    pub media_type: MediaType,
    pub content_id: Option<ContentId>,
    pub content: Base64Text<'a>,
}

impl std::fmt::Debug for File<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[file of {} bytes]", self.content.size())
    }
}

#[derive(Clone, Copy)]
pub enum Body<'a> {
    Text(&'a str),
    Html(&'a str),
    TextAndHtml { text: &'a str, html: &'a str },
}

impl std::fmt::Debug for Body<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[body of {} bytes]", self.size())
    }
}

impl<'a> Body<'a> {
    /// In the order in which they are stored.
    fn texts(&self) -> impl Iterator<Item = &'a str> {
        let (first, second) = match *self {
            Self::Text(only) | Self::Html(only) => (only, None),
            Self::TextAndHtml { text, html } => (text, Some(html)),
        };
        std::iter::once(first).chain(second)
    }

    fn size(&self) -> u64 {
        self.texts().map(|text| text.len() as u64).sum()
    }
}

#[derive(Clone, Debug)]
pub enum Submitted {
    Created {
        submission: SubmissionId,
        message: MessageId,
        /// Present in synchronous mode.
        delivery: Option<Delivery>,
    },
    /// The same idempotency key and content as an earlier submission, which these IDs name.
    Existing {
        submission: SubmissionId,
        message: MessageId,
    },
    /// The same idempotency key with other content. Nothing was stored.
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SubmitError {
    /// Nothing was accepted and nothing will be sent.
    #[error("{0}")]
    NotAccepted(DomainError),
    /// Storage failed while it was accepting. The message may exist and be delivered; only a
    /// retry with the same idempotency key is safe from duplicates.
    #[error("{0}")]
    Unconfirmed(DomainError),
}

impl SubmitError {
    pub const fn error(self) -> DomainError {
        match self {
            Self::NotAccepted(error) | Self::Unconfirmed(error) => error,
        }
    }
}

impl From<DomainError> for SubmitError {
    fn from(error: DomainError) -> Self {
        Self::NotAccepted(error)
    }
}

impl From<ErrorCode> for SubmitError {
    fn from(code: ErrorCode) -> Self {
        Self::NotAccepted(code.into())
    }
}

/// A message whose body is still arriving. Dropping it leaves nothing behind.
pub struct Draft<S, P: PayloadStore, A> {
    dispatcher: Arc<Dispatcher<S, P, A>>,
    writer: P::Writer,
    body: digest::Context,
    size: u64,
    max_size: u64,
    senders: Vec<SenderPattern>,
    classes: BTreeSet<MessageClass>,
    own_fields: WithoutOwn,
    /// Of the header, kept for its memory.
    kept: Vec<u8>,
    parts: Parts,
}

/// The checked envelope. The body completes it.
struct Parts {
    tenant: TenantScope,
    origin: Origin,
    recipients: Recipients,
    envelope: Envelope,
    message: MessageId,
    received_at: Timestamp,
}

/// Exactly what makes two submissions the same. The order of recipients does not matter.
#[derive(Serialize)]
struct Canonical<'a> {
    version: ContractVersion,
    tenant: TenantScope,
    sender: &'a EnvelopeSender,
    recipients: BTreeSet<&'a str>,
    class: MessageClass,
    mode: DeliveryMode,
    send_at: Option<Timestamp>,
    expires_at: Option<Timestamp>,
    /// With the digest of each body, as the client sent it.
    content: &'a Content,
}

impl<S, P, A> Dispatcher<S, P, A>
where
    S: SubmissionStore + DispatchStore,
    P: PayloadStore,
    A: Providers,
{
    /// Checks everything that does not need the body. `trace` is stored in front of the body and
    /// must consist of complete header lines; the fingerprint does not cover it.
    pub async fn submit(
        self: &Arc<Self>,
        submitter: Submitter,
        envelope: Envelope,
        trace: &[u8],
    ) -> Result<Draft<S, P, A>, SubmitError> {
        let parts = self.check(&submitter, envelope)?;
        let mut writer = self.begin(&parts).await?;
        if !trace.is_empty() {
            writer.write(trace).await.map_err(DomainError::from)?;
        }
        Ok(Draft {
            dispatcher: Arc::clone(self),
            writer,
            body: digest::Context::new(&digest::SHA256),
            size: 0,
            max_size: submitter.max_size,
            senders: submitter.senders,
            classes: submitter.classes,
            own_fields: WithoutOwn::default(),
            kept: Vec::new(),
            parts,
        })
    }

    /// Submits a message that is not MIME yet. The gateway writes its MIME form, with `Received`,
    /// `Date` and `Message-ID`, whenever a transport needs one. When this returns `Created`, the
    /// message is durable; if the caller drops the future before that, no message exists.
    pub async fn submit_structured(
        self: &Arc<Self>,
        submitter: Submitter,
        mut envelope: Envelope,
        message: Structured<'_>,
    ) -> Result<Submitted, SubmitError> {
        let Structured {
            from,
            reply_to,
            to,
            cc,
            subject,
            headers,
            body,
            mut attachments,
        } = message;
        // JSON transports send as `from`, but accounts are chosen by the envelope sender.
        if !matches!(&envelope.sender, EnvelopeSender::Mailbox(sender) if *sender == from.address) {
            return Err(ErrorCode::SenderNotAuthorized.into());
        }
        let is_forbidden =
            |field: &submission::Header| header::is_forbidden(field.name().as_bytes());
        if headers.as_slice().iter().any(is_forbidden) {
            return Err(ErrorCode::PolicyDenied.into());
        }
        // Allowed inside of quotes, but some readers end the address there and show the rest, which
        // lets a caller forge what they display.
        let mut named = std::iter::once(&from)
            .chain(&reply_to)
            .chain(&to)
            .chain(&cc);
        if named.any(|mailbox| mailbox.address.as_str().contains(['<', '>'])) {
            return Err(ErrorCode::ValidationFailed.into());
        }
        // The name can spell out another address than the one behind it.
        submitter.check_sender(&envelope.sender)?;
        let authors = header::author::of_mailbox(&from).map_err(|_| ErrorCode::ValidationFailed)?;
        check_authors(&submitter.senders, &authors)?;
        let is_shown = |file: &File<'_>| file.content_id.is_some();
        if attachments.iter().any(is_shown) && matches!(body, Body::Text(_)) {
            return Err(ErrorCode::ValidationFailed.into());
        }
        // As it goes over the wire, like the size of a raw message.
        let files = attachments.iter();
        let files: u64 = files.map(|f| render::encoded_len(f.content.size())).sum();
        if body.size() + files > submitter.max_size {
            return Err(ErrorCode::MessageTooLarge.into());
        }
        envelope.class.get_or_insert(envelope.usual_class);
        let parts = self.check(&submitter, envelope)?;
        let mut writer = self.begin(&parts).await?;
        let mut stored = Vec::with_capacity(2);
        for text in body.texts() {
            let mut hash = digest::Context::new(&digest::SHA256);
            for chunk in text.as_bytes().chunks(CHUNK) {
                hash.update(chunk);
                writer.write(chunk).await.map_err(DomainError::from)?;
                tokio::task::consume_budget().await;
            }
            stored.push(BodyRef {
                sha256: sha256(hash)?,
                size: text.len() as u64,
            });
        }
        let body = match (body, stored.as_slice()) {
            (Body::Text(_), &[text]) => StructuredBody::Text { text },
            (Body::Html(_), &[html]) => StructuredBody::Html { html },
            (Body::TextAndHtml { .. }, &[text, html]) => StructuredBody::TextAndHtml { text, html },
            _ => return Err(ErrorCode::Internal.into()),
        };
        // In the order that `Attachments` gives them.
        attachments.sort_by_key(|file| file.content_id.is_none());
        let mut files = Vec::with_capacity(attachments.len());
        let mut piece = Vec::new();
        for file in attachments {
            let mut hash = digest::Context::new(&digest::SHA256);
            for decode in file.content.pieces() {
                decode(&mut piece);
                hash.update(&piece);
                writer.write(&piece).await.map_err(DomainError::from)?;
                tokio::task::consume_budget().await;
            }
            files.push(Attachment {
                name: file.name,
                media_type: file.media_type,
                content_id: file.content_id,
                body: BodyRef {
                    sha256: sha256(hash)?,
                    size: file.content.size(),
                },
            });
        }
        let attachments = Attachments::try_from(files).map_err(|_| ErrorCode::ValidationFailed)?;
        let content = StructuredContent {
            authors: authors.try_into().map_err(|_| ErrorCode::Internal)?,
            from,
            reply_to,
            to,
            cc,
            subject,
            headers,
            body,
            attachments,
        };
        self.accept(parts, Content::Structured(Box::new(content)), writer, None)
            .await
    }

    fn check(&self, submitter: &Submitter, mut envelope: Envelope) -> Result<Parts, SubmitError> {
        if self.stopping.is_cancelled() {
            return Err(ErrorCode::ShuttingDown.into());
        }
        submitter.check_sender(&envelope.sender)?;
        let is_forbidden = |class| !submitter.classes.contains(class);
        if envelope.class.as_ref().is_some_and(is_forbidden) {
            return Err(ErrorCode::PermissionDenied.into());
        }
        if envelope.recipients.len() > submitter.max_recipients as usize {
            return Err(ErrorCode::TooManyRecipients.into());
        }
        let too_long = |id: &String| {
            !(1..=MAX_EXTERNAL_REQUEST_ID).contains(&id.len())
                || !id.bytes().all(|b| b.is_ascii_graphic())
        };
        if envelope.external_request_id.as_ref().is_some_and(too_long) {
            return Err(ErrorCode::ValidationFailed.into());
        }
        let recipients = Recipients::try_from(std::mem::take(&mut envelope.recipients))
            .map_err(|_| ErrorCode::ValidationFailed)?;
        let received_at = self.clock.now();
        Ok(Parts {
            tenant: submitter.tenant,
            origin: submitter.origin.clone(),
            recipients,
            envelope,
            message: MessageId::new(received_at, self.random()),
            received_at,
        })
    }

    async fn begin(&self, parts: &Parts) -> Result<P::Writer, SubmitError> {
        let id = PayloadId::new(parts.received_at, self.random());
        let begun = self.payloads.begin(id, parts.tenant).await;
        Ok(begun.map_err(DomainError::from)?)
    }

    /// Commits a message whose body is complete, and in synchronous mode delivers it.
    async fn accept(
        self: &Arc<Self>,
        parts: Parts,
        content: Content,
        writer: P::Writer,
        external_message_id: Option<String>,
    ) -> Result<Submitted, SubmitError> {
        let Parts {
            tenant,
            origin,
            recipients,
            envelope,
            message: message_id,
            received_at,
        } = parts;
        if envelope.synchronous.is_some() && self.stopping.is_cancelled() {
            return Err(ErrorCode::ShuttingDown.into());
        }
        let deadline = envelope.synchronous.map(|within| Instant::now() + within);
        let mode = if deadline.is_some() {
            DeliveryMode::Synchronous
        } else {
            DeliveryMode::Durable
        };
        let class = envelope.class.unwrap_or(envelope.usual_class);

        let canonical = serde_json::to_vec(&Canonical {
            version: ContractVersion::V1,
            tenant,
            sender: &envelope.sender,
            recipients: recipients.as_slice().iter().map(|r| r.as_str()).collect(),
            class,
            mode,
            send_at: envelope.send_at,
            expires_at: envelope.expires_at,
            content: &content,
        });
        let canonical = canonical.map_err(|_| ErrorCode::Internal)?;
        let mut fingerprint = digest::Context::new(&digest::SHA256);
        fingerprint.update(&canonical);
        let fingerprint = sha256(fingerprint)?;

        let send_at = envelope.send_at;
        let count = recipients.as_slice().len();
        let submission = Submission::try_from(SubmissionParts {
            version: ContractVersion::V1,
            tenant,
            origin,
            sender: envelope.sender,
            recipients,
            class,
            mode,
            received_at,
            send_at,
            expires_at: envelope.expires_at,
            idempotency_key: envelope.idempotency_key,
            content,
        })
        .map_err(|_| ErrorCode::ValidationFailed)?;
        if let Content::Structured(content) = &submission.parts().content {
            let host = self.hostname();
            let header = render::header(message_id, submission.parts(), content, host);
            if header.len() > MAX_HEADER_SIZE {
                return Err(ErrorCode::MessageTooLarge.into());
            }
        }
        let payload = writer.finish().await.map_err(DomainError::from)?;

        let now = self.clock.now();
        let submission_id = SubmissionId::new(now, self.random());
        let size = payload.plain_size;
        let file = payload.inline.is_none().then_some(payload.id);
        let accepted = SubmissionStore::accept(
            &*self.store,
            AcceptRequest {
                submission_id,
                message_id,
                job_id: JobId::new(now, self.random()),
                recipient_ids: (0..count)
                    .map(|_| RecipientId::new(now, self.random()))
                    .collect(),
                request_id: envelope.request_id,
                external_request_id: envelope.external_request_id,
                external_message_id,
                smtp_session_id: envelope.smtp_session_id,
                client: envelope.client,
                parent_message_id: None,
                submission,
                payload,
                fingerprint,
                idempotency_expires_at: now.plus(IDEMPOTENCY_WINDOW),
                lease: deadline.map(|_| self.lease_request(now)),
            },
        )
        .await;
        // Refused and repeated messages must not fill the disk until the regular clean-up.
        let may_be_stored = matches!(
            accepted,
            Ok(Accepted::Created { .. }) | Err(StoreError::Unavailable(_))
        );
        if let Some(file) = file.filter(|_| !may_be_stored)
            && let Err(error) = self.payloads.discard(file).await
        {
            tracing::warn!(event = "payload.not_discarded", %error);
        }
        let accepted = accepted.map_err(|error| match error {
            // The commit may have gone through before the connection broke.
            StoreError::Unavailable(_) => SubmitError::Unconfirmed(error.into()),
            error => SubmitError::NotAccepted(error.into()),
        })?;
        match accepted {
            Accepted::Created { job } => {
                tracing::info!(
                    event = "submission.accepted",
                    message = %message_id,
                    request = %envelope.request_id,
                    recipients = count,
                    size,
                );
                let delivery = match (job, deadline) {
                    (Some(job), Some(deadline)) => Some(self.deliver_now(*job, deadline).await),
                    _ => {
                        match send_at {
                            Some(at) => self.expect_due(at),
                            None => self.wake(),
                        }
                        None
                    }
                };
                Ok(Submitted::Created {
                    submission: submission_id,
                    message: message_id,
                    delivery,
                })
            }
            Accepted::Existing {
                submission_id,
                message_id,
            } => Ok(Submitted::Existing {
                submission: submission_id,
                message: message_id,
            }),
            Accepted::Conflict => Ok(Submitted::Conflict),
            Accepted::Suppressed => Err(ErrorCode::RecipientSuppressed.into()),
            Accepted::Closed | Accepted::NotAllowed => Err(ErrorCode::PermissionDenied.into()),
        }
    }
}

impl<S, P, A> Draft<S, P, A>
where
    S: SubmissionStore + DispatchStore,
    P: PayloadStore,
    A: Providers,
{
    /// Takes the next part of the raw MIME message. After an error the draft is of no more use.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), DomainError> {
        self.size = self.size.saturating_add(chunk.len() as u64);
        if self.size > self.max_size {
            return Err(ErrorCode::MessageTooLarge.into());
        }
        self.body.update(chunk);
        self.kept.clear();
        let body = self.own_fields.push(chunk, &mut self.kept);
        for part in [&self.kept[..], body] {
            if !part.is_empty() {
                self.writer.write(part).await.map_err(DomainError::from)?;
            }
        }
        Ok(())
    }

    /// Accepts the message. When this returns `Created`, the message is durable. `scan` is of the
    /// header of the same body.
    ///
    /// If the caller drops the future before the commit, no message exists. A body that was
    /// already moved to the spool is then an orphan, which the regular cleanup deletes.
    pub async fn finish(mut self, scan: Scan) -> Result<Submitted, SubmitError> {
        let Scan {
            message_id: external_message_id,
            authors,
            class,
            expires_at,
        } = scan;
        check_authors(&self.senders, authors.as_slice())?;
        if self.size == 0 {
            return Err(ErrorCode::MessageMalformed.into());
        }
        let is_valid =
            |id: &String| id.len() <= MAX_EXTERNAL_MESSAGE_ID && !id.chars().any(char::is_control);
        if !external_message_id.as_ref().is_none_or(is_valid) {
            return Err(ErrorCode::MessageMalformed.into());
        }
        let envelope = &mut self.parts.envelope;
        envelope.class = envelope.class.or(class);
        envelope.expires_at = envelope.expires_at.or(expires_at);
        let class = envelope.class.unwrap_or(envelope.usual_class);
        if !self.classes.contains(&class) {
            return Err(ErrorCode::PermissionDenied.into());
        }
        let rest = self.own_fields.finish();
        if !rest.is_empty() {
            let written = self.writer.write(&rest).await;
            written.map_err(DomainError::from)?;
        }
        let content = Content::RawMime(RawContent {
            body: BodyRef {
                sha256: sha256(self.body)?,
                size: self.size,
            },
            authors,
        });
        self.dispatcher
            .accept(self.parts, content, self.writer, external_message_id)
            .await
    }
}

fn sha256(context: digest::Context) -> Result<[u8; 32], ErrorCode> {
    let digest = context.finish();
    digest.as_ref().try_into().map_err(|_| ErrorCode::Internal)
}
