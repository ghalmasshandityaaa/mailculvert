//! Alert mail. Through its own SMTP server it uses nothing of the gateway but the SMTP client: no
//! queue, no account, no store.

use bytes::Bytes;
use mail_builder::{
    MessageBuilder,
    headers::{date::Date, raw::Raw},
};
use mailculvert_app::ports::{
    BoxFuture, CommitPoint, LeaseError, OutboundMessage, PayloadReader, PayloadSource, StoreError,
    Transport,
};
use mailculvert_domain::{
    id::{AttemptId, MessageId, NoticeId},
    state::RecipientOutcome,
    submission::{
        BodyRef, Content, EmailAddress, EnvelopeSender, Environment, RawContent, TenantScope,
    },
    time::Timestamp,
};
use mailculvert_smtp::client::{Login, Security, SmtpTransport};
use zeroize::Zeroizing;

use super::{GatewayMail, GatewayMessage, Trouble, fields::Fields};
use crate::notice::{Markup, Notice};

const ADDRESS: &str = "This is not a valid address.";

pub(crate) struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub login: Option<Login>,
    pub from: EmailAddress,
    pub allows_internal: bool,
}

pub(crate) struct GatewaySettings {
    pub tenant: TenantScope,
    from: EmailAddress,
}

impl SmtpSettings {
    pub(super) fn parse(fields: &mut Fields) -> Option<Self> {
        let host = fields.text("host");
        let port = fields.port();
        let security = match fields.text("tls").as_deref() {
            Some("implicit") => Some(Security::ImplicitTls),
            Some("starttls") => Some(Security::StartTls),
            Some(_) => Some(Security::InternalPlaintext),
            None => None,
        };
        let from = fields.parsed("from", ADDRESS);
        let allows_internal = super::allows_internal(fields);
        let login = match (fields.text("username"), fields.secret("password")) {
            (Some(username), Some(password)) => Some(Login::Password {
                username,
                password: Zeroizing::new(password.expose().clone()),
            }),
            (None, None) => None,
            (Some(_), None) => {
                fields.error("secrets.password", "required", TOGETHER);
                None
            }
            (None, Some(_)) => {
                fields.error("settings.username", "required", TOGETHER);
                None
            }
        };
        if security == Some(Security::InternalPlaintext) {
            if login.is_some() {
                fields.invalid("tls", "Sign-in needs an encrypted connection.");
            }
            if !allows_internal {
                fields.invalid(
                    "tls",
                    "Without encryption, only an approved address in your own network can be used.",
                );
            }
        }
        Some(Self {
            host: host?,
            port: port?,
            security: security?,
            login,
            from: from?,
            allows_internal,
        })
    }
}

const TOGETHER: &str = "Username and password belong together.";

impl GatewaySettings {
    pub(super) fn parse(fields: &mut Fields) -> Option<Self> {
        const ID: &str = "This is not a valid ID.";
        let workspace = fields.parsed("workspace_id", ID);
        let project = fields.parsed("project_id", ID);
        let environment =
            fields.parsed::<Environment>("environment", "This is not an environment.");
        let from = fields.parsed("from", ADDRESS);
        let tenant = TenantScope {
            workspace: workspace?,
            project: project?,
            environment: environment?,
        };
        Some(Self {
            tenant,
            from: from?,
        })
    }
}

/// Plain text only, so a name cannot be markup.
fn mime(notice: &Notice, from: &EmailAddress, to: &EmailAddress) -> Result<Vec<u8>, Trouble> {
    const PLAIN: Markup = Markup {
        name: str::to_owned,
        strong: ("", ""),
        limit: usize::MAX,
    };
    // The same at every attempt, so that a mailbox can recognize a repetition.
    let id = format!("{}@{}", notice.id, from.domain());
    MessageBuilder::new()
        .from(from.as_str())
        .to(to.as_str())
        .subject(format!("[Mailculvert] {}", notice.title()))
        .date(Date::new(notice.at.as_micros().div_euclid(1_000_000)))
        .message_id(id)
        // RFC 3834: nobody's vacation notice should answer.
        .header("Auto-Submitted", Raw::new("auto-generated"))
        .text_body(notice.write(&PLAIN).replace('\n', "\r\n"))
        .write_to_vec()
        .map_err(|_| Trouble::give_up("The mail cannot be written."))
}

pub(super) async fn send_gateway(
    gateway: &dyn GatewayMail,
    settings: &GatewaySettings,
    to: &EmailAddress,
    notice: &Notice,
) -> Result<(), Trouble> {
    let message = GatewayMessage {
        key: notice.id,
        tenant: settings.tenant,
        from: &settings.from,
        to,
        mime: mime(notice, &settings.from, to)?,
    };
    gateway.submit(message).await.map_err(|error| {
        let text = format!("The gateway did not take the mail: {error}");
        if error.code().is_retryable() {
            Trouble::retry(text)
        } else {
            Trouble::give_up(text)
        }
    })
}

struct Body(Bytes);

struct Once(Option<Bytes>);

impl PayloadSource for Body {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        let reader = Once(Some(self.0.clone()));
        Box::pin(async { Ok(Box::new(reader) as Box<dyn PayloadReader>) })
    }

    fn plain_size(&self) -> u64 {
        self.0.len() as u64
    }
}

impl PayloadReader for Once {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        let chunk = self.0.take();
        Box::pin(async { Ok(chunk) })
    }
}

/// An alert has no attempt to record: when the outcome is unknown, a second mail is better than none.
struct NoCommit;

impl CommitPoint for NoCommit {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The SMTP client names these in its log only.
fn log_ids(id: NoticeId, at: Timestamp) -> (MessageId, AttemptId) {
    let mut bytes = [0; 10];
    let text = id.to_string();
    let end = &text.as_bytes()[text.len() - bytes.len()..];
    bytes.copy_from_slice(end);
    (MessageId::new(at, bytes), AttemptId::new(at, bytes))
}

pub(super) async fn send_smtp(
    transport: &SmtpTransport,
    from: &EmailAddress,
    to: &EmailAddress,
    notice: &Notice,
) -> Result<(), Trouble> {
    let body = Body(mime(notice, from, to)?.into());
    let content = Content::RawMime(RawContent {
        body: BodyRef {
            // Nothing on this path compares it.
            sha256: [0; 32],
            size: body.plain_size(),
        },
        authors: from.clone().into(),
    });
    let (message, attempt) = log_ids(notice.id, notice.at);
    let sender = EnvelopeSender::Mailbox(from.clone());
    let message = OutboundMessage {
        message,
        attempt,
        sender: &sender,
        recipients: std::slice::from_ref(to),
        content: &content,
        body: &body,
        idempotency_key: None,
    };
    let report = transport.send(message, &mut NoCommit).await;
    let (outcome, reply) = report
        .recipients
        .into_iter()
        .next()
        .unwrap_or((RecipientOutcome::Unknown, None));
    // The code alone: the text of the reply may name addresses.
    let text = match reply {
        Some(reply) => format!("The mail server answered {}.", reply.code),
        None => "The mail server cannot be reached, or gave no answer.".to_owned(),
    };
    match outcome {
        RecipientOutcome::Accepted => Ok(()),
        // Repeating a refused sign-in can lock the account.
        RecipientOutcome::AuthFailure => {
            Err(Trouble::give_up("The mail server refused the sign-in."))
        }
        RecipientOutcome::PermanentRejection | RecipientOutcome::PolicyDenied => {
            Err(Trouble::give_up(text))
        }
        _ => Err(Trouble::retry(text)),
    }
}
