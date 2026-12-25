//! Looking at the queue, orders for one message or a part of the queue, and unknown outcomes.

use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, AttemptId, JobId, MessageId},
    permission::Scope,
    replay::ReplayTerms,
    state::{JobState, OperatorOrder, UnknownResolution},
    submission::{MessageClass, TenantScope},
    time::Timestamp,
};
use serde_json::{Value, json};

use super::{Operations, Reason, ReplayOrder, Replayed, StoredMessage};
use crate::{
    admin::{Changing, Reading, Subject},
    identity::{AuditEntry, FieldError, Proof, Reach, Refusal, right},
};

/// Jobs that are alike.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueDepth {
    pub tenant: TenantScope,
    pub class: MessageClass,
    pub state: JobState,
    /// This part of the queue is paused.
    pub paused: bool,
    pub jobs: u64,
    /// When the oldest of them was accepted.
    pub oldest_at: Timestamp,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct JobFilter {
    /// Without it, every job that has not ended.
    pub state: Option<JobState>,
    pub class: Option<MessageClass>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedJob {
    pub id: JobId,
    pub message: MessageId,
    pub tenant: TenantScope,
    pub class: MessageClass,
    pub state: JobState,
    pub reason: Option<String>,
    /// `None` while nothing is planned.
    pub run_at: Option<Timestamp>,
    pub expires_at: Timestamp,
    pub first_attempt_at: Option<Timestamp>,
    /// Attempts that left something to retry.
    pub attempt_count: u32,
    /// Asked for, and not honored yet.
    pub requested: Option<OperatorOrder>,
    pub paused: bool,
    pub created_at: Timestamp,
}

/// A message whose last attempt may or may not have arrived.
#[derive(Clone, Debug)]
pub struct HeldMessage {
    pub job: JobId,
    pub message: MessageId,
    pub tenant: TenantScope,
    pub class: MessageClass,
    pub held_since: Timestamp,
    pub expires_at: Timestamp,
    /// When the gateway repeats the request by itself, with the same idempotency key.
    pub repeats_at: Option<Timestamp>,
    pub attempt: AttemptId,
    pub account: AccountId,
    pub account_name: String,
    pub upstream_id: Option<String>,
    pub unknown_recipients: u32,
    /// Not sent yet, and waiting for the resolution.
    pub waiting_recipients: u32,
}

/// What a pause covers: a project environment, a class, or one class of one environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuePart {
    pub tenant: Option<TenantScope>,
    pub class: Option<MessageClass>,
}

impl QueuePart {
    pub fn scope(&self) -> Scope {
        self.tenant.map_or(Scope::Instance, Scope::Environment)
    }

    fn describe(&self) -> String {
        let place = self.tenant.map_or_else(
            || "instance".to_owned(),
            |tenant| format!("{}/{}", tenant.project, tenant.environment),
        );
        match self.class {
            Some(class) => format!("{place}/{class}"),
            None => place,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuePause {
    pub part: QueuePart,
    pub reason: String,
    pub paused_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct NewQueuePause {
    pub part: QueuePart,
    pub reason: Reason,
    pub now: Timestamp,
}

#[derive(Clone, Copy, Debug)]
pub struct MessagePlace {
    pub tenant: TenantScope,
    pub parent: Option<MessageId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderOutcome {
    pub state: JobState,
    /// False when a worker or an unknown outcome has the job: the order counts before the next attempt.
    pub in_effect: bool,
    /// An attempt has handed the message to a provider for some recipient, or may be doing so now.
    pub may_have_been_sent: bool,
}

#[derive(Debug)]
pub struct ResolveUnknown {
    /// The message must lie in it.
    pub scope: Scope,
    pub message: MessageId,
    pub resolution: UnknownResolution,
    pub now: Timestamp,
}

/// Every change of a message that an operator can ask for. Each is one transaction with its audit entry,
/// and none is applied to a job that a worker holds.
pub trait MessageControl: Send + Sync + 'static {
    fn place<'a>(&'a self, scopes: &'a [Scope], id: MessageId)
    -> Reading<'a, Option<MessagePlace>>;
    /// Applies `JobLifecycle::take_order`.
    fn order(
        &self,
        scope: Scope,
        id: MessageId,
        order: OperatorOrder,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, OrderOutcome>;
    /// Applies `JobLifecycle::resolve_unknown` and returns the next state of the job.
    fn resolve(&self, request: ResolveUnknown, audit: AuditEntry) -> Changing<'_, JobState>;
    /// From the commit on, no job of this part is claimed, and a worker that already has one gives it
    /// back before its next attempt. Returns how many jobs workers have at this moment. Pausing again
    /// replaces the reason.
    fn pause_queue(&self, pause: NewQueuePause, audit: AuditEntry) -> Changing<'_, u64>;
    /// `NotFound` when exactly this part is not paused.
    fn resume_queue(&self, part: QueuePart, audit: AuditEntry) -> Changing<'_, ()>;
    /// The message as a replay or a simulation needs it.
    fn stored_message<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        now: Timestamp,
    ) -> Reading<'a, Option<StoredMessage>>;
    /// Asks `replay::check` in the transaction that creates the new message. There is at most one replay
    /// per message, whoever asks and however often. The payload row is shared, not copied.
    fn replay<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        terms: ReplayTerms,
        order: ReplayOrder,
        audit: AuditEntry,
    ) -> Changing<'a, Replayed>;
}

pub trait QueueViews: Send + Sync + 'static {
    /// Jobs that have not ended, grouped.
    fn depths<'a>(&'a self, scopes: &'a [Scope]) -> Reading<'a, Vec<QueueDepth>>;
    /// Oldest first.
    fn jobs<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: JobFilter,
        after: Option<JobId>,
        limit: u32,
    ) -> Reading<'a, Vec<QueuedJob>>;
    /// Pauses inside the scopes, and those that cover them from outside.
    fn pauses<'a>(&'a self, scopes: &'a [Scope]) -> Reading<'a, Vec<QueuePause>>;
    /// Oldest first.
    fn held<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<JobId>,
        limit: u32,
    ) -> Reading<'a, Vec<HeldMessage>>;
    /// Latest first.
    fn dead_letters<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a super::DeadLetterFilter,
        after: Option<super::DeadLetterCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<super::DeadLetter>>;
}

impl Operations {
    pub async fn queue_depths(
        &self,
        reach: &Reach<'_, right::MessageRead>,
    ) -> Result<Vec<QueueDepth>, Refusal> {
        Ok(self.store.depths(reach.scopes()).await?)
    }

    pub async fn queue_jobs(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        filter: JobFilter,
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Vec<QueuedJob>, Refusal> {
        let jobs = self.store.jobs(reach.scopes(), filter, after, limit);
        Ok(jobs.await?)
    }

    pub async fn queue_pauses(
        &self,
        reach: &Reach<'_, right::MessageRead>,
    ) -> Result<Vec<QueuePause>, Refusal> {
        Ok(self.store.pauses(reach.scopes()).await?)
    }

    pub async fn held_messages(
        &self,
        reach: &Reach<'_, right::MessageResolveUnknown>,
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Vec<HeldMessage>, Refusal> {
        Ok(self.store.held(reach.scopes(), after, limit).await?)
    }

    pub async fn order_message(
        &self,
        proof: Proof<'_, right::QueueControl>,
        id: MessageId,
        order: OperatorOrder,
    ) -> Result<OrderOutcome, Refusal> {
        let action = match order {
            OperatorOrder::Pause => "message.pause",
            OperatorOrder::Resume => "message.resume",
            OperatorOrder::Cancel => "message.cancel",
        };
        self.give_order(&proof, id, order, action).await
    }

    /// Only for a message that is itself a replay; any other is `not_found` here.
    pub async fn cancel_replay(
        &self,
        proof: Proof<'_, right::MessageReplay>,
        id: MessageId,
    ) -> Result<OrderOutcome, Refusal> {
        let place = self.store.place(&[proof.scope()], id).await?;
        place
            .and_then(|place| place.parent)
            .ok_or(ErrorCode::NotFound)?;
        self.give_order(&proof, id, OperatorOrder::Cancel, "replay.cancel")
            .await
    }

    async fn give_order<R>(
        &self,
        proof: &Proof<'_, R>,
        id: MessageId,
        order: OperatorOrder,
        action: &'static str,
    ) -> Result<OrderOutcome, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        let audit = self.audit(proof, action, id.to_string(), (None, None));
        let outcome = self.store.order(scope, id, order, caller.now(), audit);
        let outcome = outcome.await?;
        tracing::info!(event = "operator.order", message = %id, %order, in_effect = outcome.in_effect);
        self.message_changed(scope, id);
        if order == OperatorOrder::Resume {
            self.engine.announce(None);
        }
        Ok(outcome)
    }

    pub(super) fn audit<R>(
        &self,
        proof: &Proof<'_, R>,
        action: &'static str,
        resource: String,
        change: (Option<Value>, Option<Value>),
    ) -> AuditEntry {
        AuditEntry::by(
            proof.caller(),
            &*self.entropy,
            proof.scope(),
            action,
            resource,
            change,
        )
    }

    /// For every unknown recipient of the message. The resolution itself proves that whoever wants to
    /// send again accepted the risk of a duplicate.
    pub async fn resolve_unknown(
        &self,
        proof: Proof<'_, right::MessageResolveUnknown>,
        id: MessageId,
        resolution: UnknownResolution,
        reason: Reason,
    ) -> Result<JobState, Refusal> {
        let resend = matches!(resolution, UnknownResolution::Resend(_));
        let after = json!({
            "resolution": if resend { "resend" } else { "accepted" },
            "duplicate_risk_acknowledged": resend,
            "reason": reason,
        });
        let scope = proof.scope();
        let audit = self.audit(
            &proof,
            "message.resolve_unknown",
            id.to_string(),
            (None, Some(after)),
        );
        let request = ResolveUnknown {
            scope,
            message: id,
            resolution,
            now: proof.caller().now(),
        };
        let state = self.store.resolve(request, audit).await?;
        tracing::info!(event = "operator.unknown_resolved", message = %id, resend, %state);
        self.message_changed(scope, id);
        self.engine.announce(None);
        Ok(state)
    }

    /// `part` must lie in the scope of the proof. Returns how many jobs workers had at that moment: their
    /// current attempts go on.
    pub async fn pause_queue(
        &self,
        proof: Proof<'_, right::QueueControl>,
        part: QueuePart,
        reason: Reason,
    ) -> Result<u64, Refusal> {
        check_part(&proof, part)?;
        let change = (None, Some(json!({ "reason": reason })));
        let audit = self.audit(&proof, "queue.pause", part.describe(), change);
        let pause = NewQueuePause {
            part,
            reason,
            now: proof.caller().now(),
        };
        let in_progress = self.store.pause_queue(pause, audit).await?;
        tracing::info!(event = "queue.paused", part = part.describe(), in_progress);
        self.changes.publish(part.scope(), Subject::Queue);
        Ok(in_progress)
    }

    pub async fn resume_queue(
        &self,
        proof: Proof<'_, right::QueueControl>,
        part: QueuePart,
    ) -> Result<(), Refusal> {
        check_part(&proof, part)?;
        let audit = self.audit(&proof, "queue.resume", part.describe(), (None, None));
        self.store.resume_queue(part, audit).await?;
        tracing::info!(event = "queue.resumed", part = part.describe());
        self.changes.publish(part.scope(), Subject::Queue);
        self.engine.announce(None);
        Ok(())
    }
}

fn check_part(proof: &Proof<'_, right::QueueControl>, part: QueuePart) -> Result<(), Refusal> {
    if part.tenant.is_none() && part.class.is_none() {
        return Err(Refusal::Invalid(vec![FieldError::new(
            "class",
            "required",
            "Name a project environment, a class, or both.",
        )]));
    }
    if !proof.scope().contains(part.scope()) {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(())
}
