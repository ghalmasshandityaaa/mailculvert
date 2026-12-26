//! The form of signed webhooks, and the port that the HTTP layer calls for them.

use mailculvert_domain::{error::ErrorCode, id::SourceId};

use super::form::{SourceField, SourceFieldKind, SourceForm, required};
use crate::ports::BoxFuture;

pub(super) const FORM: SourceForm = SourceForm {
    kind: "webhook",
    name: "Signed webhook",
    fields: &[TOLERANCE, SECRET, PREVIOUS_SECRET],
    // Each source has a URL of its own.
    place: &[],
    distinct: &[],
    advice: "Sign as in the Standard Webhooks specification: HMAC-SHA256 over \"id.timestamp.body\", with a \
             secret of at least 24 random bytes in base64 (whsec_...). The sender repeats a delivery until it \
             gets a 2xx status, with the same id. To change the secret, enter the old one as the previous \
             secret until every sender uses the new one.",
    reads_local_file: false,
};

const TOLERANCE: SourceField = required(
    "tolerance_seconds",
    "Accepted age of a signature, in seconds",
    SourceFieldKind::Seconds { min: 30, max: 3600 },
)
.or("300");
const SECRET: SourceField = required("secret", "Signing secret", SourceFieldKind::Text).secret();
const PREVIOUS_SECRET: SourceField = required(
    "previous_secret",
    "Previous signing secret",
    SourceFieldKind::Text,
)
.optional()
.secret();

/// A request as it arrived. Nothing is checked yet. Deliberately without `Debug`.
#[derive(Default)]
pub struct WebhookRequest {
    /// The header `webhook-id`.
    pub id: Option<String>,
    /// The header `webhook-timestamp`, in Unix seconds.
    pub timestamp: Option<String>,
    /// The header `webhook-signature`.
    pub signature: Option<String>,
    /// The bytes as received.
    pub body: Vec<u8>,
}

/// What to answer. Holds nothing about any source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebhookAnswer {
    /// Stored now, or before.
    Accepted,
    /// The signature is good, but the message can never be accepted.
    Refused(ErrorCode),
    /// The same for a missing or wrong signature, an old timestamp and a source that does not exist.
    Unauthorized,
    TooLarge,
    /// Not stored as far as we know. The sender repeats it.
    Unavailable,
}

impl WebhookAnswer {
    pub const fn status(self) -> u16 {
        match self {
            Self::Accepted => 200,
            Self::Unauthorized => 401,
            Self::TooLarge => 413,
            Self::Refused(_) => 422,
            Self::Unavailable => 503,
        }
    }
}

/// The signed webhooks of this build.
pub trait Webhooks: Send + Sync + 'static {
    /// Read no more of a body than this. The same for every source, so that it tells nothing about one.
    fn max_body(&self) -> u64;

    /// Finds the source before anything of the body is read. `Unauthorized`, after the same work, when it does
    /// not exist, is disabled or cannot check a signature.
    fn admit(
        &self,
        source: SourceId,
    ) -> BoxFuture<'_, Result<Box<dyn AdmittedWebhook>, WebhookAnswer>>;
}

/// A source that takes one request, with its secrets as they were when the request began.
pub trait AdmittedWebhook: Send {
    /// Answers `Accepted` only after the message is committed.
    fn receive(self: Box<Self>, request: WebhookRequest) -> BoxFuture<'static, WebhookAnswer>;
}
