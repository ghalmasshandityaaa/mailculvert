//! What a kind of source implements.

use std::time::Duration;

use mailculvert_app::ports::{BoxFuture, TestStep};
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::EgressError;
use tokio_util::sync::CancellationToken;

/// Why a source cannot be used now. The text is shown to operators, so it never holds a value from the
/// settings, from the server or from a message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("{field}: {problem}")]
    Settings {
        field: &'static str,
        problem: &'static str,
    },
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("{0}")]
    Failed(&'static str),
    /// With the code that the server gave.
    #[error("{0} (code {1})")]
    Refused(&'static str, String),
}

pub type Outcome<T = ()> = Result<T, SourceError>;

/// Why a message can never be accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    /// Never a part of the message.
    pub reason: &'static str,
}

impl Refusal {
    pub const fn new(code: ErrorCode, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

impl From<ErrorCode> for Refusal {
    fn from(code: ErrorCode) -> Self {
        Self::new(code, code.message())
    }
}

/// One configured source.
pub trait Client: Send + Sync {
    /// Connects and gets ready to receive. Changes nothing at the source.
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>>;

    /// Checks everything that `open` needs, and takes no message.
    fn test(&self) -> BoxFuture<'_, Vec<TestStep>>;
}

/// One connection. After an error the runner closes it and opens another one.
pub trait Session: Send + Sync {
    /// Waits for messages and returns up to `max`. Returns early, with what it has, once `stop` is
    /// cancelled. The runner never drops this future before it is done, so it may commit a claim.
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>>;

    /// How many messages wait at the source, if it can tell.
    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>>;

    /// Called when no receipt is in use any more. Whatever was not settled goes back to the source.
    fn close(self: Box<Self>) -> BoxFuture<'static, ()>;
}

/// A message as the source hands it over.
pub struct Arrival {
    /// The most stable identity that the source offers. A refusal when this message has none.
    pub position: Result<SourcePosition, Refusal>,
    pub message: Result<Payload, Refusal>,
    pub size: u64,
    /// How often the source has delivered it, this time included. 1 when the source does not count.
    pub attempt: u32,
    pub receipt: Box<dyn Receipt>,
}

pub struct Payload {
    /// From the headers or attributes of the source message. The body is then raw MIME.
    pub envelope: Option<Vec<u8>>,
    pub body: Vec<u8>,
}

/// Tells the source what became of one message. Exactly one of `accept`, `refuse`, `retry` and `release`
/// ends it; dropping it without any must lead to a redelivery.
///
/// A receipt that another instance has taken over meanwhile succeeds without effect.
pub trait Receipt: Send {
    /// The message is stored, or needs no copy at the source.
    fn accept(&mut self) -> BoxFuture<'_, Outcome>;

    /// Whether `refuse` keeps the message at the source for people to look at. If not, the runner
    /// quarantines its description first and then calls `accept`.
    fn keeps_refused(&self) -> bool;

    /// Moves the message to where the source keeps refused ones. `false` when that place does not take it,
    /// and then the message must still be at the source.
    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>>;

    /// Gives the message back, to be delivered again after about this time. May be dropped while it waits.
    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome>;

    /// Gives the message back at once, because this process stops working on it.
    fn release(&mut self) -> BoxFuture<'_, Outcome>;

    /// How long the source leaves the message alone without [`Receipt::renew`].
    fn lease(&self) -> Option<Duration> {
        None
    }

    /// `false` when the message is no longer ours.
    fn renew(&mut self) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async { Ok(true) })
    }
}
