//! Messages that ended without reaching everybody, and sending them again as new messages.

use std::time::Duration;

use mailculvert_domain::{
    error::ErrorCode,
    id::{JobId, MessageId, PolicyId, RecipientId, RequestId, SubmissionId},
    permission::Scope,
    quota::Provider,
    replay::{self, Replay, ReplayRecipient, ReplayRefusal, ReplaySource, ReplayTerms},
    routing::Route,
    state::{JobState, RecipientState},
    submission::{MessageClass, Submission, TenantScope},
    time::Timestamp,
};
use serde_json::json;

use super::{Operations, Reason, SimulatedMessage, Simulation, SimulationError, message_scope};
use crate::{
    admin::AttemptRecord,
    identity::{AuditEntry, Caller, FieldError, Reach, Refusal, random, right, storage},
    operate::MessagePlace,
    ports::{JobRecipient, PastAttemptRow, SealedPayload, StoreError},
};

/// How long the body of a message is kept after its last use.
pub const PAYLOAD_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);
/// Messages per request, for a preview as well as for a replay.
pub const MAX_REPLAYS: usize = 200;

#[derive(Clone, Debug, Default)]
pub struct DeadLetterFilter {
    pub reason: Option<String>,
    /// With an attempt through an account of this provider.
    pub provider: Option<Provider>,
    pub class: Option<MessageClass>,
    /// Ended at or after.
    pub from: Option<Timestamp>,
    /// Ended before.
    pub to: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadLetterCursor {
    pub ended_at: Timestamp,
    pub message: MessageId,
}

#[derive(Clone, Debug)]
pub struct DeadLetter {
    pub message: MessageId,
    pub tenant: TenantScope,
    pub class: MessageClass,
    pub reason: String,
    pub created_at: Timestamp,
    pub ended_at: Timestamp,
    pub expires_at: Timestamp,
    /// Recipients that were refused, expired or given up.
    pub failed_recipients: u32,
    pub recipient_count: u32,
    /// Of the last attempt.
    pub policy: Option<(PolicyId, u32)>,
    /// When the body is deleted. `None` while a message that uses it is on its way.
    pub payload_kept_until: Option<Timestamp>,
    pub payload_deleted: bool,
    pub replayed_by: Option<MessageId>,
    pub attempts: Vec<AttemptRecord>,
}

/// Everything about a message that decides whether and where it can be sent.
#[derive(Clone, Debug)]
pub struct StoredMessage {
    pub id: MessageId,
    pub submission: Submission,
    pub payload: SealedPayload,
    pub payload_deleted: bool,
    /// The last job ended because the body or the envelope failed its check.
    pub payload_damaged: bool,
    pub job: JobState,
    /// With `suppressed` as of now.
    pub recipients: Vec<JobRecipient>,
    /// Those for which an attempt ever ended as accepted or unknown.
    pub handed_over: Vec<RecipientId>,
    /// Finished ones, oldest first.
    pub attempts: Vec<PastAttemptRow>,
    pub sender_allowed: bool,
    /// Its project takes new mail in this environment.
    pub project_open: bool,
    pub replayed_by: Option<MessageId>,
}

impl StoredMessage {
    pub fn replay_source(&self) -> ReplaySource {
        ReplaySource {
            job: self.job,
            class: self.submission.parts().class,
            expires_at: self.submission.expires_at(),
            has_replay: self.replayed_by.is_some(),
            payload_deleted: self.payload_deleted,
            payload_damaged: self.payload_damaged,
            sender_allowed: self.sender_allowed,
            project_open: self.project_open,
            recipients: self
                .recipients
                .iter()
                .map(|recipient| ReplayRecipient {
                    state: recipient.state,
                    was_handed_over: self.handed_over.contains(&recipient.id),
                    suppressed: recipient.suppressed,
                })
                .collect(),
        }
    }

    /// The submission of the replay. Its origin stays, so that every later check of the sender asks
    /// about the credential that was used first.
    pub fn replayed_submission(
        &self,
        replay: &Replay,
        now: Timestamp,
    ) -> Result<Submission, ErrorCode> {
        let mut parts = self.submission.parts().clone();
        let addresses = replay.recipients.iter();
        let addresses: Vec<_> = addresses
            .map(|position| self.recipients[*position].address.clone())
            .collect();
        parts.recipients = addresses.try_into().map_err(|_| ErrorCode::Internal)?;
        parts.mode = mailculvert_domain::submission::DeliveryMode::Durable;
        parts.received_at = now;
        parts.send_at = replay.send_at;
        parts.expires_at = Some(replay.expires_at);
        parts.idempotency_key = None;
        Submission::try_from(parts).map_err(|_| ErrorCode::Internal)
    }
}

/// Identifiers for the new rows.
#[derive(Clone, Debug)]
pub struct ReplayIds {
    pub submission: SubmissionId,
    pub message: MessageId,
    pub job: JobId,
    /// One for every recipient of the original. The store uses as many as it needs.
    pub recipients: Vec<RecipientId>,
}

#[derive(Clone, Debug)]
pub struct ReplayOrder {
    pub ids: ReplayIds,
    pub request: RequestId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replayed {
    Created,
    /// Nothing was written. The message that already is the replay, if that is why.
    Refused(ReplayRefusal, Option<MessageId>),
}

#[derive(Clone, Debug)]
pub enum Selection {
    Messages(Vec<MessageId>),
    /// The first [`MAX_REPLAYS`] behind the cursor.
    Filter(DeadLetterFilter, Option<DeadLetterCursor>),
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ReplayOptions {
    pub send_at: Option<Timestamp>,
    /// Needed for a message that has expired.
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayOutcome {
    pub message: MessageId,
    /// How many recipients the new message has or would have; those that are suppressed get nothing.
    pub recipients: u32,
    pub refusal: Option<ReplayRefusal>,
    /// The new message, or the one that already replaces this one.
    pub replay: Option<MessageId>,
}

impl ReplayOutcome {
    const fn refused(
        message: MessageId,
        refusal: ReplayRefusal,
        replay: Option<MessageId>,
    ) -> Self {
        Self {
            message,
            recipients: 0,
            refusal: Some(refusal),
            replay,
        }
    }
}

type Outcomes = (Vec<ReplayOutcome>, Option<DeadLetterCursor>);

impl Operations {
    pub async fn dead_letters(
        &self,
        reach: &Reach<'_, right::MessageReplay>,
        filter: &DeadLetterFilter,
        after: Option<DeadLetterCursor>,
        limit: u32,
    ) -> Result<Vec<DeadLetter>, Refusal> {
        let found = self
            .store
            .dead_letters(reach.scopes(), filter, after, limit);
        Ok(found.await?)
    }

    /// What [`Operations::replay`] would do. With a filter, the cursor leads to the next part.
    pub async fn preview_replay(
        &self,
        reach: &Reach<'_, right::MessageReplay>,
        selection: Selection,
        options: ReplayOptions,
    ) -> Result<Outcomes, Refusal> {
        let (messages, next) = self.select(reach, selection).await?;
        let terms = terms(reach.caller(), options);
        let mut outcomes = Vec::with_capacity(messages.len());
        for id in messages {
            outcomes.push(match self.judge(reach.scopes(), id, terms).await? {
                Ok((_, replay)) => ReplayOutcome {
                    message: id,
                    recipients: count(replay.recipients.len()),
                    refusal: None,
                    replay: None,
                },
                Err(refused) => refused,
            });
        }
        Ok((outcomes, next))
    }

    /// Creates one new message for each, in a transaction of its own. Asking again creates nothing more:
    /// the answer then names the replay that exists.
    pub async fn replay(
        &self,
        reach: &Reach<'_, right::MessageReplay>,
        selection: Selection,
        options: ReplayOptions,
        reason: Reason,
    ) -> Result<Outcomes, Refusal> {
        let (messages, next) = self.select(reach, selection).await?;
        let caller = reach.caller();
        let terms = terms(caller, options);
        let mut outcomes = Vec::with_capacity(messages.len());
        for id in messages {
            let (message, replay) = match self.judge(reach.scopes(), id, terms).await? {
                Ok(judged) => judged,
                Err(refused) => {
                    outcomes.push(refused);
                    continue;
                }
            };
            let place = MessagePlace {
                tenant: message.submission.parts().tenant,
                parent: None,
            };
            let ids = self.replay_ids(caller, message.recipients.len());
            let new = ids.message;
            let after = json!({ "replay": new, "reason": reason, "send_at": replay.send_at });
            let audit = AuditEntry::by(
                caller,
                &*self.entropy,
                message_scope(&place, id),
                "message.replay",
                id.to_string(),
                (None, Some(after)),
            );
            let order = ReplayOrder {
                ids,
                request: caller.request(),
            };
            let created = self.store.replay(reach.scopes(), id, terms, order, audit);
            outcomes.push(match created.await? {
                Replayed::Refused(refusal, existing) => {
                    ReplayOutcome::refused(id, refusal, existing)
                }
                Replayed::Created => {
                    tracing::info!(event = "message.replayed", message = %id, replay = %new);
                    self.message_changed(message_scope(&place, id), id);
                    self.message_changed(message_scope(&place, new), new);
                    self.engine.announce(replay.send_at);
                    ReplayOutcome {
                        message: id,
                        recipients: count(replay.recipients.len()),
                        refusal: None,
                        replay: Some(new),
                    }
                }
            });
        }
        Ok((outcomes, next))
    }

    fn replay_ids(&self, caller: &Caller, recipients: usize) -> ReplayIds {
        let (now, entropy) = (caller.now(), &*self.entropy);
        ReplayIds {
            submission: SubmissionId::new(now, random(entropy)),
            message: MessageId::new(now, random(entropy)),
            job: JobId::new(now, random(entropy)),
            recipients: (0..recipients)
                .map(|_| RecipientId::new(now, random(entropy)))
                .collect(),
        }
    }

    async fn select(
        &self,
        reach: &Reach<'_, right::MessageReplay>,
        selection: Selection,
    ) -> Result<(Vec<MessageId>, Option<DeadLetterCursor>), Refusal> {
        match selection {
            Selection::Messages(mut messages) => {
                if messages.is_empty() || messages.len() > MAX_REPLAYS {
                    return Err(Refusal::Invalid(vec![FieldError::new(
                        "message_ids",
                        "invalid",
                        "Give 1 to 200 messages.",
                    )]));
                }
                messages.sort_unstable();
                messages.dedup();
                Ok((messages, None))
            }
            Selection::Filter(filter, after) => {
                let limit = count(MAX_REPLAYS);
                let found = self.dead_letters(reach, &filter, after, limit).await?;
                let last = found.last().filter(|_| found.len() == MAX_REPLAYS);
                let next = last.map(|letter| DeadLetterCursor {
                    ended_at: letter.ended_at,
                    message: letter.message,
                });
                Ok((found.iter().map(|letter| letter.message).collect(), next))
            }
        }
    }

    async fn judge(
        &self,
        scopes: &[Scope],
        id: MessageId,
        terms: ReplayTerms,
    ) -> Result<Result<(StoredMessage, Replay), ReplayOutcome>, Refusal> {
        let message = match self.store.stored_message(scopes, id, terms.now).await {
            // One damaged message must not keep the others of the request from being answered.
            Err(StoreError::Corrupt(_)) => {
                let damaged = ReplayRefusal::PayloadDamaged;
                return Ok(Err(ReplayOutcome::refused(id, damaged, None)));
            }
            message => message?,
        };
        let Some(message) = message else {
            return Ok(Err(ReplayOutcome::refused(
                id,
                ReplayRefusal::NotFound,
                None,
            )));
        };
        let refused = |refusal| {
            Ok(Err(ReplayOutcome::refused(
                id,
                refusal,
                message.replayed_by,
            )))
        };
        let replay = match replay::check(&message.replay_source(), terms) {
            Ok(replay) => replay,
            Err(refusal) => return refused(refusal),
        };
        match self.is_denied(&message, &replay).await {
            Ok(false) => Ok(Ok((message, replay))),
            Ok(true) => refused(ReplayRefusal::PolicyDenied),
            Err(SimulationError::PayloadUnreadable) => refused(ReplayRefusal::PayloadDamaged),
            Err(SimulationError::Store(error)) => Err(storage(error).into()),
            // It waits for a policy, like any new message.
            Err(SimulationError::NoPolicy) => Ok(Ok((message, replay))),
        }
    }

    /// Whether the current policy would send it to nobody. Accounts that are busy or out of quota do not
    /// count: the replay waits for them like any message.
    async fn is_denied(
        &self,
        message: &StoredMessage,
        replay: &Replay,
    ) -> Result<bool, SimulationError> {
        let mut message = message.clone();
        for (position, recipient) in message.recipients.iter_mut().enumerate() {
            recipient.state = if recipient.suppressed || !replay.recipients.contains(&position) {
                RecipientState::Suppressed
            } else {
                RecipientState::Queued
            };
        }
        message.attempts.clear();
        let simulation = Simulation {
            policy: None,
            message: SimulatedMessage::Stored(Box::new(message)),
            seed: 0,
        };
        let decisions = self.engine.simulate(simulation).await?;
        let refuses = |route: &Route| matches!(route, Route::Deny | Route::Capture);
        Ok(decisions.iter().all(|decision| refuses(&decision.route)))
    }
}

const fn terms(caller: &Caller, options: ReplayOptions) -> ReplayTerms {
    ReplayTerms {
        now: caller.now(),
        send_at: options.send_at,
        expires_at: options.expires_at,
    }
}

fn count(items: usize) -> u32 {
    u32::try_from(items).unwrap_or(u32::MAX)
}
