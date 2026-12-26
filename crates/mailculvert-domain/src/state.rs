//! Entity states and the only transitions between them (architecture sections 3 and 5).
//!
//! The `*State` enums are plain codes for storage and display. A `*Lifecycle` value is what a
//! transition needs, and it is obtained from an initial state, a transition or `from_storage`.

use crate::{error::codes, time::Timestamp};

codes! {
    SubmissionState {
        Received = "received",
        Validated = "validated",
        Accepted = "accepted",
        Rejected = "rejected",
    }

    JobState {
        Scheduled = "scheduled",
        Queued = "queued",
        Leased = "leased",
        Deferred = "deferred",
        Held = "held",
        Paused = "paused",
        Done = "done",
        Dead = "dead",
        Cancelled = "cancelled",
        Expired = "expired",
    }

    RecipientState {
        Queued = "queued",
        Sending = "sending",
        Deferred = "deferred",
        ProviderAccepted = "provider_accepted",
        Delivered = "delivered",
        Bounced = "bounced",
        Complained = "complained",
        Rejected = "rejected",
        Suppressed = "suppressed",
        Unknown = "unknown",
        Expired = "expired",
        Cancelled = "cancelled",
        Dead = "dead",
    }

    /// What an operator can ask for one message.
    OperatorOrder {
        Pause = "pause",
        Resume = "resume",
        Cancel = "cancel",
    }

    /// Always derived from the recipients, see [`MessageState::derive`].
    MessageState {
        Queued = "queued",
        Sending = "sending",
        Deferred = "deferred",
        ProviderAccepted = "provider_accepted",
        Delivered = "delivered",
        Bounced = "bounced",
        Complained = "complained",
        Rejected = "rejected",
        Suppressed = "suppressed",
        Unknown = "unknown",
        Expired = "expired",
        Cancelled = "cancelled",
        Dead = "dead",
        /// Some recipients were accepted upstream and some failed.
        Partial = "partial",
        /// Every recipient failed, for different reasons.
        Failed = "failed",
    }

    AttemptPhase {
        Prepared = "prepared",
        Committing = "committing",
        Finished = "finished",
    }

    #[derive(PartialOrd, Ord)]
    AttemptOutcome {
        Accepted = "accepted",
        /// Accepted for some recipients and refused for others.
        Partial = "partial",
        PreSubmissionFailure = "pre_submission_failure",
        TransientRejection = "transient_rejection",
        Throttled = "throttled",
        QuotaExhausted = "quota_exhausted",
        AuthFailure = "auth_failure",
        PermanentRejection = "permanent_rejection",
        PolicyDenied = "policy_denied",
        Unknown = "unknown",
    }

    /// The result of one attempt for one recipient: an [`AttemptOutcome`] that cannot be partial.
    RecipientOutcome {
        Accepted = "accepted",
        PreSubmissionFailure = "pre_submission_failure",
        TransientRejection = "transient_rejection",
        Throttled = "throttled",
        QuotaExhausted = "quota_exhausted",
        AuthFailure = "auth_failure",
        PermanentRejection = "permanent_rejection",
        PolicyDenied = "policy_denied",
        Unknown = "unknown",
    }

    /// Verified provider events that can change a recipient. Any other event is history only.
    ProviderEvent {
        ProviderAccepted = "provider_accepted",
        Delivered = "delivered",
        Bounced = "bounced",
        Complained = "complained",
    }

    #[derive(PartialOrd, Ord)]
    AccountState {
        Draft = "draft",
        Tested = "tested",
        Enabled = "enabled",
        Draining = "draining",
        Disabled = "disabled",
    }

    #[derive(PartialOrd, Ord)]
    AccountHealth {
        Healthy = "healthy",
        Degraded = "degraded",
        Unhealthy = "unhealthy",
    }

    /// The machine itself is [`crate::retry::Breaker`].
    #[derive(PartialOrd, Ord)]
    BreakerState {
        Closed = "closed",
        Open = "open",
        HalfOpen = "half_open",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{entity} in state {from} cannot {action}")]
pub struct InvalidTransition {
    entity: &'static str,
    from: &'static str,
    action: &'static str,
}

macro_rules! lifecycles {
    ($($name:ident($state:ident) = $entity:literal, starts $($initial:ident as $variant:ident),+;)+) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name($state);

        impl $name {
            $(pub const fn $initial() -> Self {
                Self($state::$variant)
            })+

            /// Only for a state read back from the store; every other change is a transition.
            pub const fn from_storage(state: $state) -> Self {
                Self(state)
            }

            pub const fn state(self) -> $state {
                self.0
            }

            const fn refuse(self, action: &'static str) -> InvalidTransition {
                InvalidTransition { entity: $entity, from: self.0.as_str(), action }
            }
        }
    )+};
}

lifecycles! {
    SubmissionLifecycle(SubmissionState) = "submission", starts received as Received;
    JobLifecycle(JobState) = "job", starts queued as Queued, scheduled as Scheduled;
    RecipientLifecycle(RecipientState) = "recipient", starts queued as Queued;
    AccountLifecycle(AccountState) = "account", starts draft as Draft;
}

impl SubmissionLifecycle {
    pub fn validate(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            SubmissionState::Received => Ok(Self(SubmissionState::Validated)),
            _ => Err(self.refuse("be validated")),
        }
    }

    pub fn accept(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            SubmissionState::Validated => Ok(Self(SubmissionState::Accepted)),
            _ => Err(self.refuse("be accepted")),
        }
    }

    pub fn reject(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            SubmissionState::Received | SubmissionState::Validated => {
                Ok(Self(SubmissionState::Rejected))
            }
            _ => Err(self.refuse("be rejected")),
        }
    }
}

impl AccountState {
    /// A draining account finishes what it has and takes no new message.
    pub const fn takes_new_mail(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

impl AccountLifecycle {
    /// A disabled account needs a new test: its credentials may have changed since.
    pub fn pass_test(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            AccountState::Draft | AccountState::Tested | AccountState::Disabled => {
                Ok(Self(AccountState::Tested))
            }
            _ => Err(self.refuse("return to tested")),
        }
    }

    /// Another destination or sign-in makes the last test worthless. An account that sends gets one only
    /// after it passed the test, so its state stays.
    #[must_use]
    pub const fn change_connection(self) -> Self {
        match self.0 {
            AccountState::Tested => Self(AccountState::Draft),
            _ => self,
        }
    }

    pub fn enable(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            AccountState::Tested | AccountState::Draining => Ok(Self(AccountState::Enabled)),
            _ => Err(self.refuse("be enabled")),
        }
    }

    pub fn drain(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            AccountState::Enabled => Ok(Self(AccountState::Draining)),
            _ => Err(self.refuse("be drained")),
        }
    }

    pub fn disable(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            AccountState::Disabled => Err(self.refuse("be disabled")),
            _ => Ok(Self(AccountState::Disabled)),
        }
    }
}

impl RecipientState {
    /// Zero for every state without evidence that the upstream accepted the message.
    const fn rank(self) -> u8 {
        match self {
            Self::ProviderAccepted => 1,
            Self::Delivered => 2,
            Self::Bounced => 3,
            Self::Complained => 4,
            _ => 0,
        }
    }

    /// In the job's pending set: a later attempt may include this recipient.
    pub const fn is_pending(self) -> bool {
        matches!(self, Self::Queued | Self::Deferred)
    }

    /// `provider_accepted` or higher: no attempt may ever include this recipient again.
    pub const fn is_accepted(self) -> bool {
        self.rank() > 0
    }
}

impl RecipientOutcome {
    /// The recipient stays pending. Exactly the outcomes for which section 7 allows a fallback.
    pub fn is_retryable(self) -> bool {
        AttemptOutcome::from(self).allows_fallback()
    }
}

impl From<RecipientOutcome> for AttemptOutcome {
    fn from(outcome: RecipientOutcome) -> Self {
        match outcome {
            RecipientOutcome::Accepted => Self::Accepted,
            RecipientOutcome::PreSubmissionFailure => Self::PreSubmissionFailure,
            RecipientOutcome::TransientRejection => Self::TransientRejection,
            RecipientOutcome::Throttled => Self::Throttled,
            RecipientOutcome::QuotaExhausted => Self::QuotaExhausted,
            RecipientOutcome::AuthFailure => Self::AuthFailure,
            RecipientOutcome::PermanentRejection => Self::PermanentRejection,
            RecipientOutcome::PolicyDenied => Self::PolicyDenied,
            RecipientOutcome::Unknown => Self::Unknown,
        }
    }
}

impl AttemptOutcome {
    /// Section 7. False for `partial`: there the outcome of each remaining recipient decides.
    pub const fn allows_fallback(self) -> bool {
        matches!(
            self,
            Self::PreSubmissionFailure
                | Self::TransientRejection
                | Self::Throttled
                | Self::QuotaExhausted
                | Self::AuthFailure
        )
    }

    /// `None` without recipients. One unknown recipient makes the attempt unknown, because the
    /// job must then be held and the quota stays consumed.
    pub fn summarize(outcomes: &[RecipientOutcome]) -> Option<Self> {
        let first = *outcomes.first()?;
        let has = |wanted| outcomes.contains(&wanted);
        Some(if has(RecipientOutcome::Unknown) {
            Self::Unknown
        } else if outcomes.iter().all(|outcome| *outcome == first) {
            first.into()
        } else if has(RecipientOutcome::Accepted) {
            Self::Partial
        } else {
            let retryable = outcomes.iter().find(|outcome| outcome.is_retryable());
            (*retryable.unwrap_or(&first)).into()
        })
    }
}

/// An operator's statement that sending again may reach the recipient twice.
/// Deliberately neither `Clone`, `Default` nor deserializable: one confirmation, one message.
#[derive(Debug)]
pub struct DuplicateRiskAcknowledged(());

impl DuplicateRiskAcknowledged {
    /// Call only where an operator explicitly confirmed the risk; the caller audits it.
    pub const fn confirmed_by_operator() -> Self {
        Self(())
    }
}

#[derive(Debug)]
pub enum UnknownResolution {
    Accepted,
    Resend(DuplicateRiskAcknowledged),
}

impl RecipientLifecycle {
    pub fn start_sending(self) -> Result<Self, InvalidTransition> {
        self.leave_pending(RecipientState::Sending, "be sent")
    }

    /// Records what an attempt achieved for this recipient.
    ///
    /// Acceptance counts from any state. Any other result leaves an accepted recipient alone (an
    /// event can arrive before the result), and leaves an `unknown` one unknown: a failed
    /// idempotent replay says nothing about the first request.
    pub fn record(self, outcome: RecipientOutcome) -> Result<Self, InvalidTransition> {
        match (self.0, outcome) {
            (_, RecipientOutcome::Accepted) => Ok(self.observe(ProviderEvent::ProviderAccepted)),
            (RecipientState::Unknown, _) => Ok(self),
            (state, _) if state.is_accepted() => Ok(self),
            (RecipientState::Sending, RecipientOutcome::Unknown) => {
                Ok(Self(RecipientState::Unknown))
            }
            (
                RecipientState::Sending,
                RecipientOutcome::PermanentRejection | RecipientOutcome::PolicyDenied,
            ) => Ok(Self(RecipientState::Rejected)),
            (
                RecipientState::Sending,
                RecipientOutcome::PreSubmissionFailure
                | RecipientOutcome::TransientRejection
                | RecipientOutcome::Throttled
                | RecipientOutcome::QuotaExhausted
                | RecipientOutcome::AuthFailure,
            ) => Ok(Self(RecipientState::Deferred)),
            _ => Err(self.refuse("record an attempt result")),
        }
    }

    /// Applies a verified provider event. Late, repeated and out-of-order events never lower the
    /// rank; a pending recipient leaves the pending set, since an earlier attempt did arrive.
    pub fn observe(self, event: ProviderEvent) -> Self {
        let next = match event {
            ProviderEvent::ProviderAccepted => RecipientState::ProviderAccepted,
            ProviderEvent::Delivered => RecipientState::Delivered,
            ProviderEvent::Bounced => RecipientState::Bounced,
            ProviderEvent::Complained => RecipientState::Complained,
        };
        if next.rank() > self.0.rank() {
            Self(next)
        } else {
            self
        }
    }

    /// One confirmation covers the unknown recipients of one message.
    pub fn resolve(self, resolution: &UnknownResolution) -> Result<Self, InvalidTransition> {
        match (self.0, resolution) {
            (RecipientState::Unknown, UnknownResolution::Accepted) => {
                Ok(Self(RecipientState::ProviderAccepted))
            }
            (RecipientState::Unknown, UnknownResolution::Resend(_)) => {
                Ok(Self(RecipientState::Queued))
            }
            _ => Err(self.refuse("be resolved by an operator")),
        }
    }

    pub fn suppress(self) -> Result<Self, InvalidTransition> {
        self.leave_pending(RecipientState::Suppressed, "be suppressed")
    }

    /// A policy or sender permission refuses the message before it is sent.
    pub fn reject(self) -> Result<Self, InvalidTransition> {
        self.leave_pending(RecipientState::Rejected, "be rejected")
    }

    pub fn expire(self) -> Result<Self, InvalidTransition> {
        self.leave_pending(RecipientState::Expired, "expire")
    }

    pub fn cancel(self) -> Result<Self, InvalidTransition> {
        self.leave_pending(RecipientState::Cancelled, "be cancelled")
    }

    /// Retries are used up, or the payload cannot be read.
    pub fn give_up(self) -> Result<Self, InvalidTransition> {
        self.leave_pending(RecipientState::Dead, "be given up")
    }

    fn leave_pending(
        self,
        next: RecipientState,
        action: &'static str,
    ) -> Result<Self, InvalidTransition> {
        if self.0.is_pending() {
            Ok(Self(next))
        } else {
            Err(self.refuse(action))
        }
    }

    fn recover(self, phase: Option<AttemptPhase>) -> Self {
        match (self.0, phase) {
            (RecipientState::Sending, Some(AttemptPhase::Prepared)) => Self(RecipientState::Queued),
            // Without proof that nothing was sent, assume the upstream may have the message.
            (RecipientState::Sending, _) => Self(RecipientState::Unknown),
            _ => self,
        }
    }
}

impl From<RecipientState> for MessageState {
    fn from(state: RecipientState) -> Self {
        match state {
            RecipientState::Queued => Self::Queued,
            RecipientState::Sending => Self::Sending,
            RecipientState::Deferred => Self::Deferred,
            RecipientState::ProviderAccepted => Self::ProviderAccepted,
            RecipientState::Delivered => Self::Delivered,
            RecipientState::Bounced => Self::Bounced,
            RecipientState::Complained => Self::Complained,
            RecipientState::Rejected => Self::Rejected,
            RecipientState::Suppressed => Self::Suppressed,
            RecipientState::Unknown => Self::Unknown,
            RecipientState::Expired => Self::Expired,
            RecipientState::Cancelled => Self::Cancelled,
            RecipientState::Dead => Self::Dead,
        }
    }
}

impl MessageState {
    /// `None` without recipients.
    ///
    /// Unfinished work wins, most urgent first: unknown, sending, deferred, queued. After that a
    /// message counts as delivered only when every recipient is.
    pub fn derive(recipients: impl IntoIterator<Item = RecipientState>) -> Option<Self> {
        use RecipientState as R;

        let seen = recipients
            .into_iter()
            .fold(0_u16, |seen, state| seen | 1 << state as u16);
        let has = |state: &R| seen & 1 << *state as u16 != 0;

        let unfinished = [R::Unknown, R::Sending, R::Deferred, R::Queued];
        if let Some(state) = unfinished.iter().find(|state| has(state)) {
            return Some((*state).into());
        }
        let least_progress = [R::ProviderAccepted, R::Delivered, R::Complained]
            .into_iter()
            .find(has);
        let failures = [
            R::Bounced,
            R::Rejected,
            R::Suppressed,
            R::Expired,
            R::Cancelled,
            R::Dead,
        ];
        let mut failures = failures.into_iter().filter(has);
        match (least_progress, failures.next(), failures.next()) {
            (Some(state), None, _) | (None, Some(state), None) => Some(state.into()),
            (Some(_), Some(_), _) => Some(Self::Partial),
            (None, Some(_), Some(_)) => Some(Self::Failed),
            (None, None, _) => None,
        }
    }
}

/// How long a provider documents that a repeated idempotency key is not sent twice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdempotencyWindow {
    ends_at: Timestamp,
}

impl IdempotencyWindow {
    /// `first_sent_at` is when the attempt that used the key first entered `committing`.
    pub fn new(first_sent_at: Timestamp, documented: std::time::Duration) -> Self {
        Self {
            ends_at: first_sent_at.plus(documented),
        }
    }

    pub fn is_open(self, now: Timestamp) -> bool {
        now < self.ends_at
    }
}

/// What a job's recipients still need. `None` from [`Remaining::of`] means the job cannot change
/// state: it has no recipients, or an attempt result is not recorded yet.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Remaining {
    Unknown,
    Pending,
    Nothing,
}

impl Remaining {
    pub(crate) fn of(recipients: impl IntoIterator<Item = RecipientState>) -> Option<Self> {
        let mut remaining = None;
        for state in recipients {
            remaining = Some(match (state, remaining) {
                (RecipientState::Sending, _) => return None,
                (RecipientState::Unknown, _) | (_, Some(Self::Unknown)) => Self::Unknown,
                (state, _) if state.is_pending() => Self::Pending,
                (_, Some(Self::Pending)) => Self::Pending,
                _ => Self::Nothing,
            });
        }
        remaining
    }

    const fn job_state(self) -> JobState {
        match self {
            Self::Unknown => JobState::Held,
            Self::Pending => JobState::Queued,
            Self::Nothing => JobState::Done,
        }
    }
}

/// How the holder of a lease gives it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseEnd {
    Requeue,
    Defer,
    Pause,
    Hold,
    Done,
    Dead,
    Expire,
    Cancel,
}

impl JobState {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Dead | Self::Cancelled | Self::Expired
        )
    }
}

/// How a job takes an operator's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ordered {
    /// Nothing has the job, so it changes now. For a cancellation, cancel the pending recipients first.
    Now(JobState),
    /// A worker has the job, or an unknown outcome holds it. Whoever continues with it finds this order
    /// before the next attempt. `None` withdraws an earlier one.
    Later(Option<OperatorOrder>),
    /// It already is as asked.
    Unchanged,
}

/// Methods that take `recipients` need the current state of every recipient of the job. They
/// refuse a change that would drop a pending recipient or send to an unknown one again.
impl JobLifecycle {
    /// The caller has checked that the job is due.
    pub fn claim(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            JobState::Scheduled | JobState::Queued | JobState::Deferred => {
                Ok(Self(JobState::Leased))
            }
            _ => Err(self.refuse("be claimed")),
        }
    }

    /// Claims a held job to repeat its unknown request with the same idempotency key, the same
    /// account and the same recipients. Recipients stay `unknown` until the replay is accepted.
    pub fn claim_replay(
        self,
        window: IdempotencyWindow,
        now: Timestamp,
    ) -> Result<Self, InvalidTransition> {
        if self.0 == JobState::Held && window.is_open(now) {
            Ok(Self(JobState::Leased))
        } else {
            Err(self.refuse("be claimed for an idempotent replay"))
        }
    }

    /// Only the lease holder calls this, after it has recorded every recipient.
    pub fn settle(
        self,
        end: LeaseEnd,
        recipients: impl IntoIterator<Item = RecipientState>,
    ) -> Result<Self, InvalidTransition> {
        if self.0 != JobState::Leased {
            return Err(self.refuse("be settled"));
        }
        let next = match (end, Remaining::of(recipients)) {
            (LeaseEnd::Hold, Some(Remaining::Unknown)) => JobState::Held,
            (LeaseEnd::Requeue, Some(Remaining::Pending)) => JobState::Queued,
            (LeaseEnd::Defer, Some(Remaining::Pending)) => JobState::Deferred,
            (LeaseEnd::Pause, Some(Remaining::Pending)) => JobState::Paused,
            (LeaseEnd::Done, Some(Remaining::Nothing)) => JobState::Done,
            (LeaseEnd::Dead, Some(Remaining::Nothing)) => JobState::Dead,
            (LeaseEnd::Expire, Some(Remaining::Nothing)) => JobState::Expired,
            (LeaseEnd::Cancel, Some(Remaining::Nothing)) => JobState::Cancelled,
            _ => return Err(self.refuse("be settled this way with its recipient states")),
        };
        Ok(Self(next))
    }

    /// `requested` is the earlier order that has not been honored yet. A requested cancellation was
    /// promised to somebody, so nothing replaces it.
    pub fn take_order(
        self,
        requested: Option<OperatorOrder>,
        order: OperatorOrder,
    ) -> Result<Ordered, InvalidTransition> {
        use OperatorOrder as Order;
        let is_busy = matches!(self.0, JobState::Leased | JobState::Held);
        match order {
            Order::Pause if is_busy && requested != Some(Order::Cancel) => {
                Ok(Ordered::Later(Some(Order::Pause)))
            }
            Order::Pause if self.0 == JobState::Paused => Ok(Ordered::Unchanged),
            Order::Pause => Ok(Ordered::Now(self.pause()?.0)),
            Order::Resume if is_busy && requested == Some(Order::Pause) => Ok(Ordered::Later(None)),
            Order::Resume => Ok(Ordered::Now(self.resume()?.0)),
            Order::Cancel if is_busy => Ok(Ordered::Later(Some(Order::Cancel))),
            Order::Cancel if self.is_waiting() => Ok(Ordered::Now(JobState::Cancelled)),
            Order::Cancel => Err(self.refuse("be cancelled")),
        }
    }

    /// An operator decides about every unknown recipient of a held job. `recipients` are all of its
    /// recipients, updated in place; nothing changes on error.
    pub fn resolve_unknown(
        self,
        recipients: &mut [RecipientLifecycle],
        resolution: &UnknownResolution,
        requested: Option<OperatorOrder>,
        is_expired: bool,
    ) -> Result<Self, InvalidTransition> {
        if self.0 != JobState::Held {
            return Err(self.refuse("have its outcome resolved"));
        }
        if matches!(resolution, UnknownResolution::Resend(_)) {
            if is_expired {
                return Err(self.refuse("be sent again after it expired"));
            }
            if requested == Some(OperatorOrder::Cancel) {
                return Err(self.refuse("be sent again after a cancellation was requested"));
            }
        }
        let mut resolved = recipients.to_vec();
        for recipient in &mut resolved {
            if recipient.state() == RecipientState::Unknown {
                *recipient = recipient.resolve(resolution)?;
            }
        }
        let next = self.resolve_hold(resolved.iter().map(|r| r.state()))?;
        recipients.copy_from_slice(&resolved);
        Ok(next)
    }

    /// Refused while leased: the message may be on the wire. The worker sees the pause itself.
    pub fn pause(self) -> Result<Self, InvalidTransition> {
        if self.is_waiting() && self.0 != JobState::Paused {
            Ok(Self(JobState::Paused))
        } else {
            Err(self.refuse("be paused"))
        }
    }

    /// The job keeps its due time, so a resumed scheduled job still waits for it.
    pub fn resume(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            JobState::Paused => Ok(Self(JobState::Queued)),
            _ => Err(self.refuse("be resumed")),
        }
    }

    /// Cancel the pending recipients first.
    pub fn cancel(
        self,
        recipients: impl IntoIterator<Item = RecipientState>,
    ) -> Result<Self, InvalidTransition> {
        self.close(JobState::Cancelled, recipients, "be cancelled")
    }

    /// Expire the pending recipients first.
    pub fn expire(
        self,
        recipients: impl IntoIterator<Item = RecipientState>,
    ) -> Result<Self, InvalidTransition> {
        self.close(JobState::Expired, recipients, "expire")
    }

    /// Call after an event, a provider lookup or an operator changed a recipient of a held job.
    /// The job stays held while any recipient is still unknown.
    pub fn resolve_hold(
        self,
        recipients: impl IntoIterator<Item = RecipientState>,
    ) -> Result<Self, InvalidTransition> {
        match (self.0, Remaining::of(recipients)) {
            (JobState::Held, Some(remaining)) => Ok(Self(remaining.job_state())),
            _ => Err(self.refuse("leave its hold")),
        }
    }

    const fn is_waiting(self) -> bool {
        matches!(
            self.0,
            JobState::Scheduled | JobState::Queued | JobState::Deferred | JobState::Paused
        )
    }

    fn close(
        self,
        next: JobState,
        recipients: impl IntoIterator<Item = RecipientState>,
        action: &'static str,
    ) -> Result<Self, InvalidTransition> {
        if self.is_waiting() && Remaining::of(recipients) == Some(Remaining::Nothing) {
            Ok(Self(next))
        } else {
            Err(self.refuse(action))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempt {
    Prepared,
    Committing,
    Finished(AttemptOutcome),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptLifecycle(Attempt);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an attempt has an outcome exactly when it is finished")]
pub struct InconsistentAttempt;

impl AttemptLifecycle {
    pub const fn prepared() -> Self {
        Self(Attempt::Prepared)
    }

    /// Only for values read back from the store.
    pub fn from_storage(
        phase: AttemptPhase,
        outcome: Option<AttemptOutcome>,
    ) -> Result<Self, InconsistentAttempt> {
        match (phase, outcome) {
            (AttemptPhase::Prepared, None) => Ok(Self(Attempt::Prepared)),
            (AttemptPhase::Committing, None) => Ok(Self(Attempt::Committing)),
            (AttemptPhase::Finished, Some(outcome)) => Ok(Self(Attempt::Finished(outcome))),
            _ => Err(InconsistentAttempt),
        }
    }

    pub const fn phase(self) -> AttemptPhase {
        match self.0 {
            Attempt::Prepared => AttemptPhase::Prepared,
            Attempt::Committing => AttemptPhase::Committing,
            Attempt::Finished(_) => AttemptPhase::Finished,
        }
    }

    pub const fn outcome(self) -> Option<AttemptOutcome> {
        match self.0 {
            Attempt::Finished(outcome) => Some(outcome),
            _ => None,
        }
    }

    /// Must be durable before the final dot, or before the first byte of an HTTP send.
    pub fn commit(self) -> Result<Self, InvalidTransition> {
        match self.0 {
            Attempt::Prepared => Ok(Self(Attempt::Committing)),
            _ => Err(self.refuse("start committing")),
        }
    }

    /// Before `committing` nothing can be accepted or unknown; after it, a failure can no longer
    /// claim that nothing was submitted, because that would release quota and allow a resend.
    pub fn finish(self, outcome: AttemptOutcome) -> Result<Self, InvalidTransition> {
        let possible = match self.0 {
            Attempt::Prepared => !matches!(
                outcome,
                AttemptOutcome::Accepted | AttemptOutcome::Partial | AttemptOutcome::Unknown
            ),
            Attempt::Committing => outcome != AttemptOutcome::PreSubmissionFailure,
            Attempt::Finished(_) => false,
        };
        if possible {
            Ok(Self(Attempt::Finished(outcome)))
        } else {
            Err(self.refuse("finish with this outcome"))
        }
    }

    const fn refuse(self, action: &'static str) -> InvalidTransition {
        InvalidTransition {
            entity: "attempt",
            from: self.phase().as_str(),
            action,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseRecovery {
    pub job: JobLifecycle,
    /// The interrupted attempt, now finished. Its outcome settles the quota: released for
    /// `pre_submission_failure`, consumed for `unknown`. `None` when no attempt was open.
    pub closed_attempt: Option<AttemptLifecycle>,
}

/// Recovers a job whose lease expired, from the phase of its latest attempt (section 5).
/// `recipients` are all recipients of the job, updated in place; nothing changes on error.
pub fn recover_expired_lease(
    job: JobLifecycle,
    latest_attempt: Option<AttemptLifecycle>,
    recipients: &mut [RecipientLifecycle],
) -> Result<LeaseRecovery, InvalidTransition> {
    if job.state() != JobState::Leased {
        return Err(job.refuse("recover an expired lease"));
    }
    let phase = latest_attempt.map(AttemptLifecycle::phase);
    let Some(remaining) = Remaining::of(recipients.iter().map(|r| r.recover(phase).state())) else {
        return Err(job.refuse("recover without recipients"));
    };
    for recipient in recipients {
        *recipient = recipient.recover(phase);
    }
    let closed_attempt = match phase {
        Some(AttemptPhase::Prepared) => Some(AttemptOutcome::PreSubmissionFailure),
        Some(AttemptPhase::Committing) => Some(AttemptOutcome::Unknown),
        Some(AttemptPhase::Finished) | None => None,
    }
    .map(|outcome| AttemptLifecycle(Attempt::Finished(outcome)));
    Ok(LeaseRecovery {
        job: JobLifecycle(remaining.job_state()),
        closed_attempt,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::{prelude::*, sample::select};

    use super::*;
    use RecipientState as R;

    fn recipient_states() -> impl Strategy<Value = R> {
        select(R::ALL)
    }

    fn events() -> impl Strategy<Value = Vec<ProviderEvent>> {
        prop::collection::vec(select(ProviderEvent::ALL), 0..8)
    }

    #[derive(Clone, Copy, Debug)]
    enum Step {
        StartSending,
        Record(RecipientOutcome),
        Observe(ProviderEvent),
        MarkAccepted,
        Resend,
        Suppress,
        Reject,
        Expire,
        Cancel,
        GiveUp,
        Recover(Option<AttemptPhase>),
    }

    fn steps() -> impl Strategy<Value = Step> {
        prop_oneof![
            4 => Just(Step::StartSending),
            4 => select(RecipientOutcome::ALL).prop_map(Step::Record),
            2 => select(ProviderEvent::ALL).prop_map(Step::Observe),
            1 => Just(Step::MarkAccepted),
            2 => Just(Step::Resend),
            1 => select(vec![Step::Suppress, Step::Reject, Step::Expire, Step::Cancel, Step::GiveUp]),
            1 => prop::option::of(select(AttemptPhase::ALL)).prop_map(Step::Recover),
        ]
    }

    fn apply(recipient: RecipientLifecycle, step: Step) -> RecipientLifecycle {
        match step {
            Step::StartSending => recipient.start_sending(),
            Step::Record(outcome) => recipient.record(outcome),
            Step::Observe(event) => Ok(recipient.observe(event)),
            Step::MarkAccepted => recipient.resolve(&UnknownResolution::Accepted),
            Step::Resend => recipient.resolve(&UnknownResolution::Resend(
                DuplicateRiskAcknowledged::confirmed_by_operator(),
            )),
            Step::Suppress => recipient.suppress(),
            Step::Reject => recipient.reject(),
            Step::Expire => recipient.expire(),
            Step::Cancel => recipient.cancel(),
            Step::GiveUp => recipient.give_up(),
            Step::Recover(phase) => Ok(recipient.recover(phase)),
        }
        .unwrap_or(recipient)
    }

    proptest! {
        #[test]
        fn an_accepted_recipient_never_becomes_pending(
            start in recipient_states(),
            steps in prop::collection::vec(steps(), 0..40),
        ) {
            let mut recipient = RecipientLifecycle::from_storage(start);
            let mut accepted = start.is_accepted();
            for step in steps {
                let before = recipient.state();
                recipient = apply(recipient, step);
                accepted |= recipient.state().is_accepted();
                if accepted {
                    prop_assert!(recipient.state().rank() >= before.rank());
                    prop_assert!(recipient.state().is_accepted());
                    prop_assert!(recipient.start_sending().is_err());
                }
            }
        }

        #[test]
        fn an_unknown_recipient_needs_an_operator_to_be_sent_again(
            steps in prop::collection::vec(steps(), 0..40),
        ) {
            let mut recipient = RecipientLifecycle::from_storage(R::Unknown);
            for step in steps {
                if !matches!(step, Step::Resend) {
                    recipient = apply(recipient, step);
                    prop_assert!(!recipient.state().is_pending());
                    prop_assert!(recipient.state() != R::Sending);
                }
            }
        }

        #[test]
        fn event_order_and_repetition_do_not_matter(
            start in recipient_states(),
            (events, shuffled) in events().prop_flat_map(|e| (Just(e.clone()), Just(e).prop_shuffle())),
        ) {
            let run = |events: &[ProviderEvent]| {
                events.iter().fold(RecipientLifecycle::from_storage(start), |r, e| r.observe(*e))
            };
            prop_assert_eq!(run(&events), run(&shuffled));
            let twice: Vec<_> = events.iter().chain(&shuffled).copied().collect();
            prop_assert_eq!(run(&events), run(&twice));
        }

        #[test]
        fn message_state_ignores_order_and_never_overstates(
            (states, shuffled) in prop::collection::vec(recipient_states(), 1..12)
                .prop_flat_map(|s| (Just(s.clone()), Just(s).prop_shuffle())),
        ) {
            let derived = MessageState::derive(states.iter().copied()).unwrap();
            prop_assert_eq!(Some(derived), MessageState::derive(shuffled));
            if derived == MessageState::Delivered {
                prop_assert!(states.iter().all(|s| matches!(s, R::Delivered | R::Complained)));
            }
            let open = states.iter().any(|s| {
                s.is_pending() || matches!(s, R::Sending | R::Unknown)
            });
            let shown_open = matches!(
                derived,
                MessageState::Queued | MessageState::Deferred | MessageState::Sending | MessageState::Unknown
            );
            prop_assert_eq!(open, shown_open);
        }

        #[test]
        fn a_job_never_drops_pending_or_requeues_unknown_recipients(
            start in select(JobState::ALL),
            end in select(vec![
                LeaseEnd::Requeue, LeaseEnd::Defer, LeaseEnd::Pause, LeaseEnd::Hold,
                LeaseEnd::Done, LeaseEnd::Dead, LeaseEnd::Expire, LeaseEnd::Cancel,
            ]),
            states in prop::collection::vec(recipient_states(), 0..6),
        ) {
            let job = JobLifecycle::from_storage(start);
            let all = || states.iter().copied();
            let results = [
                job.settle(end, all()), job.cancel(all()), job.expire(all()), job.resolve_hold(all()),
            ];
            for next in results.into_iter().flatten().map(JobLifecycle::state) {
                prop_assert!(!start.is_terminal());
                if next.is_terminal() {
                    prop_assert!(all().all(|s| !s.is_pending() && s != R::Unknown && s != R::Sending));
                }
                if all().any(|s| s == R::Unknown) {
                    prop_assert_eq!(next, JobState::Held);
                }
            }
        }

        #[test]
        fn lease_recovery_resends_only_what_was_never_committed(
            attempt in prop::option::of(select(vec![
                AttemptLifecycle::prepared(),
                AttemptLifecycle(Attempt::Committing),
                AttemptLifecycle(Attempt::Finished(AttemptOutcome::Throttled)),
            ])),
            states in prop::collection::vec(recipient_states(), 1..6),
        ) {
            let mut recipients: Vec<_> =
                states.iter().map(|s| RecipientLifecycle::from_storage(*s)).collect();
            let job = JobLifecycle::from_storage(JobState::Leased);
            let recovery = recover_expired_lease(job, attempt, &mut recipients).unwrap();
            let prepared = attempt == Some(AttemptLifecycle::prepared());
            for (before, after) in states.iter().zip(&recipients) {
                let expected = match before {
                    R::Sending if prepared => R::Queued,
                    R::Sending => R::Unknown,
                    other => *other,
                };
                prop_assert_eq!(after.state(), expected);
            }
            if recipients.iter().any(|r| r.state() == R::Unknown) {
                prop_assert_eq!(recovery.job.state(), JobState::Held);
            }
        }
    }

    #[test]
    fn mixed_recipients_derive_one_message_state() {
        let derive = |states: &[R]| MessageState::derive(states.iter().copied());
        assert_eq!(derive(&[]), None);
        assert_eq!(
            derive(&[R::Delivered, R::ProviderAccepted]),
            Some(MessageState::ProviderAccepted)
        );
        assert_eq!(
            derive(&[R::Delivered, R::Bounced]),
            Some(MessageState::Partial)
        );
        assert_eq!(
            derive(&[R::Rejected, R::Suppressed]),
            Some(MessageState::Failed)
        );
        assert_eq!(derive(&[R::Dead, R::Dead]), Some(MessageState::Dead));
        assert_eq!(
            derive(&[R::Delivered, R::Queued, R::Unknown]),
            Some(MessageState::Unknown)
        );
        for state in R::ALL {
            assert_eq!(derive(&[*state]).unwrap().as_str(), state.as_str());
        }
    }

    #[test]
    fn attempt_outcome_summarizes_its_recipients() {
        use RecipientOutcome as O;
        assert_eq!(AttemptOutcome::summarize(&[]), None);
        assert_eq!(
            AttemptOutcome::summarize(&[O::Accepted, O::PermanentRejection]),
            Some(AttemptOutcome::Partial)
        );
        assert_eq!(
            AttemptOutcome::summarize(&[O::Accepted, O::PermanentRejection, O::Unknown]),
            Some(AttemptOutcome::Unknown)
        );
        assert_eq!(
            AttemptOutcome::summarize(&[O::PermanentRejection, O::Throttled]),
            Some(AttemptOutcome::Throttled)
        );
        for outcome in O::ALL {
            let summary = AttemptOutcome::summarize(&[*outcome, *outcome]).unwrap();
            assert_eq!(summary.as_str(), outcome.as_str());
        }
    }

    #[test]
    fn attempt_outcomes_respect_the_commit_point() {
        let prepared = AttemptLifecycle::prepared();
        let committing = prepared.commit().unwrap();
        for outcome in [
            AttemptOutcome::Accepted,
            AttemptOutcome::Partial,
            AttemptOutcome::Unknown,
        ] {
            assert!(prepared.finish(outcome).is_err());
            assert!(committing.finish(outcome).is_ok());
        }
        let failure = AttemptOutcome::PreSubmissionFailure;
        assert!(committing.finish(failure).is_err());
        let finished = prepared.finish(failure).unwrap();
        assert!(finished.commit().is_err());
        assert!(finished.finish(failure).is_err());
        assert!(AttemptLifecycle::from_storage(AttemptPhase::Finished, None).is_err());
        assert!(AttemptLifecycle::from_storage(AttemptPhase::Committing, Some(failure)).is_err());
    }

    #[test]
    fn interrupted_attempt_settles_quota_by_phase() {
        let leased = JobLifecycle::queued().claim().unwrap();
        let sending = RecipientLifecycle::queued().start_sending().unwrap();
        let prepared = AttemptLifecycle::prepared();
        let recover = |attempt| recover_expired_lease(leased, attempt, &mut [sending]).unwrap();

        let released = recover(Some(prepared));
        assert_eq!(released.job.state(), JobState::Queued);
        assert_eq!(
            released.closed_attempt.unwrap().outcome(),
            Some(AttemptOutcome::PreSubmissionFailure)
        );
        let consumed = recover(Some(prepared.commit().unwrap()));
        assert_eq!(consumed.job.state(), JobState::Held);
        assert_eq!(
            consumed.closed_attempt.unwrap().outcome(),
            Some(AttemptOutcome::Unknown)
        );
        assert!(recover_expired_lease(leased, None, &mut []).is_err());
        assert!(recover_expired_lease(JobLifecycle::queued(), None, &mut [sending]).is_err());
    }

    #[test]
    fn a_held_job_is_replayed_only_inside_the_documented_window() {
        let sent_at = Timestamp::from_micros(0);
        let window = IdempotencyWindow::new(sent_at, Duration::from_secs(60));
        let held = JobLifecycle::from_storage(JobState::Held);
        let inside = Timestamp::from_micros(59_999_999);
        let end = Timestamp::from_micros(60_000_000);
        assert!(held.claim().is_err());
        assert!(held.claim_replay(window, inside).is_ok());
        assert!(held.claim_replay(window, end).is_err());
        assert!(JobLifecycle::queued().claim_replay(window, inside).is_err());
    }

    #[test]
    fn an_operator_cannot_pause_or_cancel_a_message_on_the_wire() {
        let leased = JobLifecycle::scheduled().claim().unwrap();
        assert!(leased.pause().is_err());
        assert!(leased.cancel([R::Cancelled]).is_err());
        let paused = JobLifecycle::scheduled().pause().unwrap();
        assert!(paused.pause().is_err());
        assert!(paused.claim().is_err());
        assert_eq!(paused.resume().unwrap().state(), JobState::Queued);
    }

    #[test]
    fn only_a_tested_account_can_be_enabled() {
        let draft = AccountLifecycle::draft();
        assert!(draft.enable().is_err());
        let enabled = draft.pass_test().unwrap().enable().unwrap();
        assert!(enabled.state().takes_new_mail());
        let draining = enabled.drain().unwrap();
        assert!(!draining.state().takes_new_mail());
        assert!(draining.enable().is_ok());
        assert!(draining.disable().unwrap().enable().is_err());
    }

    #[test]
    fn a_submission_is_accepted_only_after_validation() {
        let received = SubmissionLifecycle::received();
        assert!(received.accept().is_err());
        let accepted = received.validate().unwrap().accept().unwrap();
        assert!(accepted.reject().is_err());
        assert!(received.reject().unwrap().validate().is_err());
    }

    #[test]
    fn an_order_waits_for_whoever_has_the_job_and_never_undoes_a_cancellation() {
        use OperatorOrder::{Cancel, Pause, Resume};
        for state in JobState::ALL {
            let job = JobLifecycle::from_storage(*state);
            let waiting = matches!(
                state,
                JobState::Scheduled | JobState::Queued | JobState::Deferred
            );
            let busy = matches!(state, JobState::Leased | JobState::Held);
            let paused = *state == JobState::Paused;
            let expect = |when: bool, result| if when { Some(result) } else { None };
            assert_eq!(
                job.take_order(None, Pause).ok(),
                expect(waiting, Ordered::Now(JobState::Paused))
                    .or(expect(busy, Ordered::Later(Some(Pause))))
                    .or(expect(paused, Ordered::Unchanged)),
                "{state}"
            );
            assert_eq!(
                job.take_order(None, Cancel).ok(),
                expect(waiting || paused, Ordered::Now(JobState::Cancelled))
                    .or(expect(busy, Ordered::Later(Some(Cancel)))),
                "{state}"
            );
            assert_eq!(
                job.take_order(None, Resume).ok(),
                expect(paused, Ordered::Now(JobState::Queued)),
                "{state}"
            );
            assert_eq!(
                job.take_order(Some(Pause), Resume).ok(),
                expect(paused, Ordered::Now(JobState::Queued))
                    .or(expect(busy, Ordered::Later(None))),
                "{state}"
            );
            if busy {
                assert!(job.take_order(Some(Cancel), Pause).is_err(), "{state}");
                assert!(job.take_order(Some(Cancel), Resume).is_err(), "{state}");
            }
        }
    }

    #[test]
    fn only_a_held_job_is_resolved_and_a_resend_respects_expiry_and_cancellation() {
        let of = |states: &[RecipientState]| -> Vec<_> {
            states
                .iter()
                .map(|s| RecipientLifecycle::from_storage(*s))
                .collect()
        };
        let resend =
            || UnknownResolution::Resend(DuplicateRiskAcknowledged::confirmed_by_operator());
        let start = of(&[R::Unknown, R::Queued, R::ProviderAccepted]);
        let held = JobLifecycle::from_storage(JobState::Held);

        let mut recipients = start.clone();
        let job = held
            .resolve_unknown(&mut recipients, &resend(), None, false)
            .unwrap();
        assert_eq!(job.state(), JobState::Queued);
        assert_eq!(recipients, of(&[R::Queued, R::Queued, R::ProviderAccepted]));

        let mut recipients = of(&[R::Unknown, R::Unknown]);
        let job = held
            .resolve_unknown(
                &mut recipients,
                &UnknownResolution::Accepted,
                Some(OperatorOrder::Cancel),
                true,
            )
            .unwrap();
        assert_eq!(job.state(), JobState::Done);

        for (state, requested, expired) in [
            (JobState::Leased, None, false),
            (JobState::Done, None, false),
            (JobState::Held, None, true),
            (JobState::Held, Some(OperatorOrder::Cancel), false),
        ] {
            let mut recipients = start.clone();
            let job = JobLifecycle::from_storage(state);
            assert!(
                job.resolve_unknown(&mut recipients, &resend(), requested, expired)
                    .is_err()
            );
            assert_eq!(recipients, start);
        }
    }
}
