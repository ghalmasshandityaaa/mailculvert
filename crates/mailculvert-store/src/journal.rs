//! The timeline of a message, and events for other stores.
//!
//! Kinds and their detail:
//!
//! | Kind | Detail |
//! |---|---|
//! | `accepted` | `ingress`, `recipients`, `size`, `replay_of` for a replay |
//! | `job_state` | `from`, `to`, `reason`, `fence` |
//! | `attempt_prepared` | `account`, `ordinal`, `recipients`: they are `sending` from here on |
//! | `attempt_committing` | |
//! | `attempt_finished` | `outcome`, `recipients`, `accepted`, `smtp_code`, `enhanced_code` |
//! | `recipient_state` | `from`, `to`, `reason`, `smtp_code`, `enhanced_code` |
//! | `order_requested` | `order`, which the next attempt will find; `resume` withdraws a pause |
//! | `unknown_resolved` | `resolution`: `accepted` or `resend` |
//! | `replayed` | `replay`: the new message |
//!
//! A detail holds codes, numbers and identifiers. Text from a provider or a client never gets in.

use mailculvert_app::ports::Entropy;
use mailculvert_domain::{
    id::{AttemptId, EventId, MessageId, OutboxId, RecipientId, ReservationId},
    state::{JobState, RecipientState},
    time::Timestamp,
};
use serde_json::{Value, json};

use crate::{
    dialect::{Arg, Tx, args},
    error::Fault,
};

/// New identifiers for one transaction. They sort in the order they were made: the 12 bits after the
/// time hold a counter, as RFC 9562 section 6.2 allows, and 62 random bits follow.
pub(crate) struct Ids<'a> {
    entropy: &'a dyn Entropy,
    now: Timestamp,
    made: u16,
}

impl<'a> Ids<'a> {
    pub fn new(entropy: &'a dyn Entropy, now: Timestamp) -> Self {
        Self {
            entropy,
            now,
            made: 0,
        }
    }

    fn tail(&mut self) -> [u8; 10] {
        let mut tail = [0; 10];
        self.entropy.fill(&mut tail);
        // Events beyond the 4096th of one transaction lose only their order among each other.
        tail[..2].copy_from_slice(&self.made.min(0xFFF).to_be_bytes());
        self.made = self.made.saturating_add(1);
        tail
    }

    pub fn adjustment(&mut self) -> EventId {
        EventId::new(self.now, self.tail())
    }

    pub fn reservation(&mut self) -> ReservationId {
        ReservationId::new(self.now, self.tail())
    }
}

struct Event {
    message: MessageId,
    recipient: Option<RecipientId>,
    attempt: Option<AttemptId>,
    kind: &'static str,
    detail: Value,
}

/// Collects what a transaction did to a message and writes it with one statement.
pub(crate) struct Journal {
    message: MessageId,
    events: Vec<Event>,
    metrics: Vec<Value>,
}

/// What the provider said about a result, without its text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplyCodes {
    pub smtp: Option<i64>,
    pub enhanced: Option<String>,
}

impl Journal {
    pub const fn new(message: MessageId) -> Self {
        Self {
            message,
            events: Vec::new(),
            metrics: Vec::new(),
        }
    }

    /// The events that follow belong to another message.
    pub const fn turn_to(&mut self, message: MessageId) {
        self.message = message;
    }

    pub fn accepted(
        &mut self,
        ingress: &str,
        recipients: usize,
        size: u64,
        replay_of: Option<MessageId>,
    ) {
        let mut detail = json!({ "ingress": ingress, "recipients": recipients, "size": size });
        if let Some(original) = replay_of {
            detail["replay_of"] = json!(original);
        }
        self.push(None, None, "accepted", detail);
    }

    pub fn job(&mut self, from: JobState, to: JobState, reason: Option<&str>, fence: i64) {
        let detail = json!({ "from": from, "to": to, "reason": reason, "fence": fence });
        self.push(None, None, "job_state", detail);
    }

    /// What an operator did with the message.
    pub fn operator(&mut self, kind: &'static str, detail: Value) {
        self.push(None, None, kind, detail);
    }

    pub fn attempt(&mut self, attempt: AttemptId, kind: &'static str, detail: Value) {
        self.push(None, Some(attempt), kind, detail);
    }

    pub fn recipient(
        &mut self,
        recipient: RecipientId,
        attempt: Option<AttemptId>,
        (from, to): (RecipientState, RecipientState),
        reason: Option<&str>,
        codes: &ReplyCodes,
    ) {
        let detail = json!({
            "from": from, "to": to, "reason": reason,
            "smtp_code": codes.smtp, "enhanced_code": codes.enhanced,
        });
        self.push(Some(recipient), attempt, "recipient_state", detail);
    }

    /// An event for the metrics store.
    pub fn metric(&mut self, body: Value) {
        self.metrics.push(body);
    }

    fn push(
        &mut self,
        recipient: Option<RecipientId>,
        attempt: Option<AttemptId>,
        kind: &'static str,
        detail: Value,
    ) {
        self.events.push(Event {
            message: self.message,
            recipient,
            attempt,
            kind,
            detail,
        });
    }

    pub async fn write(self, tx: &mut Tx, ids: &mut Ids<'_>) -> Result<(), Fault> {
        let now = ids.now;
        let events: Vec<[Arg<'_>; 7]> = self
            .events
            .iter()
            .map(|event| {
                args![
                    EventId::new(now, ids.tail()),
                    event.message,
                    event.recipient,
                    event.attempt,
                    event.kind,
                    event.detail.to_string(),
                    now,
                ]
            })
            .collect();
        tx.insert(
            "message_events (id, message_id, recipient_id, attempt_id, kind, detail, at)",
            &events,
        )
        .await?;
        let metrics: Vec<[Arg<'_>; 4]> = self
            .metrics
            .iter()
            .map(|body| {
                args![
                    OutboxId::new(now, ids.tail()),
                    "metrics",
                    body.to_string(),
                    now
                ]
            })
            .collect();
        tx.insert("outbox (id, topic, body, created_at)", &metrics)
            .await
    }
}
