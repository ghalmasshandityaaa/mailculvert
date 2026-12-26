//! Ports of the delivery path. `docs/architecture.md` sections 4 to 8 define their semantics.

use std::{error::Error, future::Future, net::IpAddr, pin::Pin, time::Duration};

use bytes::Bytes;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{
        AccountId, AttemptId, InstanceId, JobId, MessageId, PayloadId, PolicyId, RecipientId,
        RequestId, SmtpSessionId, SubmissionId,
    },
    quota::{Figure, Limit, Load, Settlement},
    retry::RejectionLevel,
    routing::{AccountIdentity, AccountKind, Cursors, Decision, Policy},
    state::{AccountState, AttemptOutcome, JobState, RecipientOutcome, RecipientState},
    submission::{Content, EmailAddress, EnvelopeSender, Submission, TenantScope},
    time::Timestamp,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Timestamp;
}

/// Cryptographically secure random bytes.
pub trait Entropy: Send + Sync + 'static {
    fn fill(&self, bytes: &mut [u8]);
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("storage is unavailable")]
    Unavailable(#[source] Box<dyn Error + Send + Sync>),
    #[error("the disk reserve is reached")]
    Full,
    /// This instance is attached to a database that has been replaced.
    #[error("this database has been retired")]
    Retired,
    /// Nothing can be changed for a moment, because the database is about to be replaced.
    #[error("the database is being moved")]
    Paused,
    /// Stored data failed an integrity check. Never retried, never skipped.
    #[error("stored data is damaged: {0}")]
    Corrupt(&'static str),
}

impl From<StoreError> for DomainError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Unavailable(_)
            | StoreError::Full
            | StoreError::Retired
            | StoreError::Paused => ErrorCode::StorageUnavailable.into(),
            StoreError::Corrupt(_) => ErrorCode::Internal.into(),
        }
    }
}

// Payloads ------------------------------------------------------------------------

/// A finished, encrypted body. It becomes reachable only when a submission that refers to it commits.
#[derive(Clone, Debug)]
pub struct SealedPayload {
    pub id: PayloadId,
    /// Present for inline bodies, absent when the ciphertext is already durable in the spool.
    pub inline: Option<Bytes>,
    pub wrapped_key: Bytes,
    pub key_version: u32,
    pub ciphertext_sha256: [u8; 32],
    pub plain_size: u64,
}

pub trait PayloadStore: Send + Sync + 'static {
    type Writer: PayloadWriter;

    fn begin(
        &self,
        id: PayloadId,
        tenant: TenantScope,
    ) -> impl Future<Output = Result<Self::Writer, StoreError>> + Send;

    /// The returned source checks integrity while it streams: a damaged chunk is an error, never short data.
    fn source(&self, payload: SealedPayload, tenant: TenantScope) -> impl PayloadSource + 'static;

    /// Removes the body of a submission that is certainly not stored. If the answer to a commit was lost, the
    /// message may exist, and its body must stay.
    fn discard(&self, id: PayloadId) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Removes spool files that no payload row refers to and that are older than the grace period.
    fn remove_orphans(
        &self,
        older_than: Timestamp,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// Dropping an unfinished writer discards everything written.
pub trait PayloadWriter: Send {
    fn write(&mut self, chunk: &[u8]) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Returns only after a spooled body is durable.
    fn finish(self) -> impl Future<Output = Result<SealedPayload, StoreError>> + Send;
}

/// Can be opened again for another attempt.
pub trait PayloadSource: Send + Sync {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>>;
    fn plain_size(&self) -> u64;
}

pub trait PayloadReader: Send {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>>;
}

// Acceptance ------------------------------------------------------------------------

/// Everything one acceptance commits together. Success means the job is recoverable.
#[derive(Debug)]
pub struct AcceptRequest {
    pub submission_id: SubmissionId,
    pub message_id: MessageId,
    pub job_id: JobId,
    pub recipient_ids: Vec<RecipientId>,
    pub request_id: RequestId,
    /// Validated and length-limited, but chosen by the client.
    pub external_request_id: Option<String>,
    pub external_message_id: Option<String>,
    pub smtp_session_id: Option<SmtpSessionId>,
    /// Where the holder of a credential connected from. The credential may have been limited to other
    /// networks since it was checked.
    pub client: Option<IpAddr>,
    pub parent_message_id: Option<MessageId>,
    pub submission: Submission,
    pub payload: SealedPayload,
    /// SHA-256 over canonical envelope, options and the body as the client sent it, before trace headers.
    pub fingerprint: [u8; 32],
    pub idempotency_expires_at: Timestamp,
    /// Synchronous mode: the job is created already leased, so no other worker can take it.
    pub lease: Option<LeaseRequest>,
}

#[derive(Debug)]
pub enum Accepted {
    Created {
        job: Option<Box<ClaimedJob>>,
    },
    /// The same key and the same content: the original result.
    Existing {
        submission_id: SubmissionId,
        message_id: MessageId,
    },
    /// The same key with different content.
    Conflict,
    /// Every recipient is suppressed. Nothing was stored.
    Suppressed,
    /// The project is archived, or does not use this environment. Nothing was stored.
    Closed,
    /// The credential was revoked, has expired or allows less than when it was checked. Nothing was
    /// stored.
    NotAllowed,
}

pub trait SubmissionStore: Send + Sync + 'static {
    /// Recipients that are suppressed at this moment are recorded as such and get nothing.
    fn accept(
        &self,
        request: AcceptRequest,
    ) -> impl Future<Output = Result<Accepted, StoreError>> + Send;
}

// Dispatch --------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct LeaseRequest {
    pub owner: InstanceId,
    pub until: Timestamp,
}

/// Proof of ownership. Every write by a worker carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub job: JobId,
    pub fence: i64,
}

#[derive(Debug, thiserror::Error)]
pub enum LeaseError {
    /// Another worker owns the job now. Stop, and record nothing.
    #[error("the lease was lost")]
    Lost,
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Clone, Debug)]
pub struct JobRecipient {
    pub id: RecipientId,
    pub address: EmailAddress,
    pub state: RecipientState,
    pub suppressed: bool,
}

#[derive(Clone, Debug)]
pub struct PastAttemptRow {
    pub account: AccountId,
    pub outcome: AttemptOutcome,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct ClaimedJob {
    pub lease: Lease,
    pub message_id: MessageId,
    pub submission: Submission,
    pub payload: SealedPayload,
    pub recipients: Vec<JobRecipient>,
    pub attempts: Vec<PastAttemptRow>,
    pub failed_attempts: u32,
    pub first_attempt_at: Option<Timestamp>,
}

/// What an operator asked for while the job was leased.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobOrder {
    Proceed,
    Pause,
    Cancel,
    /// This part of the queue is paused: give the job back as it is.
    Requeue,
}

/// What may have changed since the claim. Read immediately before every attempt.
#[derive(Clone, Debug)]
pub struct Recheck {
    pub order: JobOrder,
    /// The credential or source is still active and may still use this sender.
    pub sender_allowed: bool,
    pub suppressed: Vec<RecipientId>,
}

/// How many jobs of each class a worker may take now. The order is the order of preference.
#[derive(Clone, Debug)]
pub struct ClaimRequest {
    pub lease: LeaseRequest,
    pub now: Timestamp,
    pub quota: Vec<(mailculvert_domain::submission::MessageClass, u32)>,
}

/// How an account reaches its provider. What a provider can do depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TransportKind {
    Http,
    Smtp,
}

impl TransportKind {
    /// From the account setting `transport`: `smtp` when absent, `None` for anything unknown.
    pub fn from_settings(settings: &serde_json::Map<String, serde_json::Value>) -> Option<Self> {
        match settings.get("transport").map(serde_json::Value::as_str) {
            None | Some(Some("smtp")) => Some(Self::Smtp),
            Some(Some("http")) => Some(Self::Http),
            Some(_) => None,
        }
    }
}

/// Whether an account is set up to receive events: it has a webhook secret, or names SNS topics.
pub fn takes_events(
    settings: &serde_json::Map<String, serde_json::Value>,
    secrets_set: &[String],
) -> bool {
    let topics = settings
        .get("sns_topics")
        .and_then(|topics| topics.as_str());
    topics.is_some_and(|topics| !topics.trim().is_empty())
        || secrets_set.iter().any(|name| name == "webhook_secret")
}

/// Stored facts about one account. The application adds capabilities and live measurements.
#[derive(Clone, Debug)]
pub struct AccountRecord {
    pub id: AccountId,
    pub kind: AccountKind,
    pub provider: mailculvert_domain::quota::Provider,
    pub transport: TransportKind,
    pub state: AccountState,
    pub version: i64,
    /// `None` when every workspace may use the account.
    pub workspaces: Option<Vec<mailculvert_domain::id::WorkspaceId>>,
    /// Verified ones, of all workspaces. `may_send_as` says who may use which.
    pub senders: Vec<AccountIdentity>,
    pub max_concurrency: u32,
    /// Set up to receive the events of its provider, see [`takes_events`].
    pub takes_events: bool,
    /// Only limits that are enforced.
    pub limits: Vec<mailculvert_domain::routing::LimitUsage>,
    pub cost: Option<mailculvert_domain::routing::Cost>,
    /// What is left of the vendor's free allowance, zero without one.
    pub free_allowance: u64,
}

#[derive(Clone, Debug)]
pub struct RoutingInputs {
    /// `None` when the project environment has no policy yet.
    pub policy: Option<Policy>,
    pub cursors: Cursors,
    pub accounts: Vec<AccountRecord>,
}

/// Reserves quota and records the intent to send, in one transaction.
#[derive(Clone, Debug)]
pub struct PrepareAttempt<'a> {
    pub lease: Lease,
    pub attempt: AttemptId,
    pub account: AccountId,
    /// A changed version means the account was edited after the decision was made.
    pub account_version: i64,
    pub decision: &'a Decision,
    pub recipients: &'a [RecipientId],
    pub load: Load,
    pub charging: mailculvert_domain::quota::ChargingRule,
    /// The provider reports deliveries, and the account is set up to receive that.
    pub reports_delivery: bool,
    pub now: Timestamp,
}

#[derive(Debug)]
pub enum Prepared {
    /// Every limit reserved with its amount. Settlement must cover exactly these.
    Ready {
        reserved: Vec<(Limit, u64)>,
    },
    /// Nothing was reserved. Evaluate again without this account.
    QuotaExhausted(Box<Limit>),
    AccountChanged,
}

#[derive(Clone, Debug)]
pub struct RecipientSettlement {
    pub id: RecipientId,
    pub outcome: RecipientOutcome,
    pub state: RecipientState,
    pub reply: Option<Reply>,
}

/// Results, quota settlement, the next job state and metric events, in one transaction.
#[derive(Clone, Debug)]
pub struct SettleAttempt {
    pub lease: Lease,
    pub attempt: AttemptId,
    pub outcome: AttemptOutcome,
    pub quota: Vec<(mailculvert_domain::id::LimitId, Settlement)>,
    pub recipients: Vec<RecipientSettlement>,
    pub upstream_id: Option<String>,
    pub reply: Option<Reply>,
    pub now: Timestamp,
}

/// Ends the lease. A job that continues with its next batch keeps the lease and skips this.
#[derive(Clone, Debug)]
pub struct ReleaseJob {
    pub lease: Lease,
    pub state: JobState,
    pub reason: Option<&'static str>,
    pub run_at: Timestamp,
    pub failed_attempts: u32,
    /// Recipients whose state changes without an attempt: suppressed, expired, cancelled or given up.
    pub recipients: Vec<(RecipientId, RecipientState, &'static str)>,
    pub now: Timestamp,
}

pub trait DispatchStore: Send + Sync + 'static {
    /// Within a class, project environments take turns, and the turn moves on between claims, so that a
    /// small project is not starved. Inside of one, jobs go by `run_at`. Paused parts are passed over. Also takes `held` jobs whose
    /// `run_at` is due: an idempotent replay, whose recipients stay `unknown`. An ordinary hold is released
    /// with `run_at` at the maximum, so it is never due.
    fn claim(
        &self,
        request: ClaimRequest,
    ) -> impl Future<Output = Result<Vec<ClaimedJob>, StoreError>> + Send;
    fn renew(
        &self,
        lease: Lease,
        until: Timestamp,
    ) -> impl Future<Output = Result<(), LeaseError>> + Send;
    fn routing_inputs(
        &self,
        tenant: TenantScope,
        now: Timestamp,
    ) -> impl Future<Output = Result<RoutingInputs, StoreError>> + Send;
    fn save_cursors(
        &self,
        policy: PolicyId,
        cursors: &Cursors,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    fn prepare_attempt(
        &self,
        request: PrepareAttempt<'_>,
    ) -> impl Future<Output = Result<Prepared, LeaseError>> + Send;
    /// Durable before it returns. After this, a lost connection means the outcome is unknown.
    fn mark_committing(
        &self,
        lease: Lease,
        attempt: AttemptId,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), LeaseError>> + Send;
    fn recheck(
        &self,
        lease: Lease,
        now: Timestamp,
    ) -> impl Future<Output = Result<Recheck, LeaseError>> + Send;
    /// Repeating it with the same lease and attempt after it committed succeeds and changes nothing, so the
    /// worker can retry when it did not see the reply.
    fn settle_attempt(
        &self,
        request: SettleAttempt,
    ) -> impl Future<Output = Result<(), LeaseError>> + Send;
    fn release(&self, request: ReleaseJob) -> impl Future<Output = Result<(), LeaseError>> + Send;
    /// The provider's own count, from its answer to an attempt that began at `read_at` and is settled. It only
    /// takes away from what is left: an answer that says less than another one may be the older of the two.
    fn note_usage(
        &self,
        account: AccountId,
        figures: &[Figure],
        read_at: Timestamp,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Applies `recover_expired_lease` to jobs whose worker disappeared. Returns how many it recovered.
    fn recover_expired(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> impl Future<Output = Result<u32, StoreError>> + Send;
}

// Transports --------------------------------------------------------------------------

/// A provider's answer. `text` has addresses and secrets removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub enhanced: Option<String>,
    pub text: String,
}

pub struct OutboundMessage<'a> {
    pub message: MessageId,
    pub attempt: AttemptId,
    pub sender: &'a EnvelopeSender,
    pub recipients: &'a [EmailAddress],
    pub content: &'a Content,
    pub body: &'a dyn PayloadSource,
    /// Set only for providers with documented idempotency keys.
    pub idempotency_key: Option<&'a str>,
}

/// The transport calls `commit` once, immediately before the bytes that can make the provider accept the
/// message, and gives up as a pre-submission failure if it returns an error.
pub trait CommitPoint: Send {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>>;
}

#[derive(Clone, Debug)]
pub struct SendReport {
    /// One entry per recipient, in the order of `OutboundMessage::recipients`.
    pub recipients: Vec<(RecipientOutcome, Option<Reply>)>,
    pub level: RejectionLevel,
    pub upstream_id: Option<String>,
    pub reply: Option<Reply>,
    pub retry_after: Option<Duration>,
    /// What the answer says about the provider's own count.
    pub figures: Vec<Figure>,
}

/// Why a provider did not say what is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unread {
    /// Nothing is documented to ask for.
    NotOffered,
    /// The credentials may not ask. Only a person can change that.
    Forbidden(String),
    Unreachable(String),
    /// Not what the provider documents.
    Unreadable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Clone, Debug)]
pub struct TestStep {
    pub name: &'static str,
    pub status: TestStatus,
    pub detail: String,
    pub duration: Duration,
}

/// One configured account. Holds its own connections, so a slow account cannot use up another's.
pub trait Transport: Send + Sync {
    fn send<'a>(
        &'a self,
        message: OutboundMessage<'a>,
        commit: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport>;
    /// Checks destination, TLS and sign-in. Sends no mail.
    fn test(&self) -> BoxFuture<'_, Vec<TestStep>>;
    /// Asks the provider how much it counts as used. Sends no mail.
    fn usage(&self) -> BoxFuture<'_, Result<Vec<Figure>, Unread>> {
        Box::pin(std::future::ready(Err(Unread::NotOffered)))
    }
}
