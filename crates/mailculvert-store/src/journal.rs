//! The timeline of a message, and the events for the metrics store. `mailculvert-metrics` defines the latter.
//!
//! Kinds and their detail:
//!
//! | Kind | Detail |
//! |---|---|
//! | `accepted` | `ingress`, `recipients`, `size`, `replay_of` for a replay, `source` and `source_name` for a connector |
//! | `job_state` | `from`, `to`, `reason`, `fence` |
//! | `attempt_prepared` | `account`, `ordinal`, `recipients`: they are `sending` from here on |
//! | `attempt_committing` | |
//! | `attempt_finished` | `outcome`, `recipients`, `accepted`, `smtp_code`, `enhanced_code` |
//! | `recipient_state` | `from`, `to`, `reason`, `smtp_code`, `enhanced_code` |
//! | `order_requested` | `order`, which the next attempt will find; `resume` withdraws a pause |
//! | `unknown_resolved` | `resolution`: `accepted` or `resend` |
//! | `replayed` | `replay`: the new message |
//! | `personal_data_erased` | |
//!
//! A detail holds codes, numbers and identifiers. Text from a provider or a client never gets in.

use std::{borrow::Cow, collections::HashSet};

use mailculvert_app::ports::Entropy;
use mailculvert_domain::{
    id::{
        AccountId, AttemptId, EventId, MessageId, OutboxId, RecipientId, ReservationId, SourceId,
        SuppressionId,
    },
    outcome::OutcomeEvent,
    state::{JobState, RecipientState},
    submission::{MessageClass, TenantScope},
    time::Timestamp,
};
use serde_json::{Value, json};

use crate::{
    dialect::{Arg, Row, Tx, args},
    error::Fault,
    outcomes,
    recipients::Change,
};

pub(crate) const METRICS: &str = "metrics";
/// The ingress of mail that the gateway writes itself.
pub(crate) const ALERT: &str = "alert";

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

    pub fn event(&mut self) -> EventId {
        EventId::new(self.now, self.tail())
    }

    pub fn outbox(&mut self) -> OutboxId {
        OutboxId::new(self.now, self.tail())
    }

    pub fn suppression(&mut self) -> SuppressionId {
        SuppressionId::new(self.now, self.tail())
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

/// What metric events say about the message they belong to.
#[derive(Clone, Debug)]
pub(crate) struct Subject {
    pub message: MessageId,
    pub tenant: TenantScope,
    pub class: MessageClass,
    pub ingress: Cow<'static, str>,
    /// The later one of acceptance and the requested send time.
    pub ready_at: Timestamp,
}

/// The account of an attempt, as metric events name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Through {
    pub account: AccountId,
    pub provider: String,
    /// Whether the account would have reported a delivery at the time of the attempt.
    pub reports_delivery: bool,
}

impl Through {
    /// `row` has the columns `account_id`, `provider` and `reports_delivery`.
    pub fn read(row: &Row) -> Result<Self, Fault> {
        Ok(Self {
            account: row.parse("account_id")?,
            provider: row.text("provider")?.to_owned(),
            reports_delivery: row.flag("reports_delivery")?,
        })
    }
}

/// Collects what a transaction did to a message and writes it with one statement.
pub(crate) struct Journal {
    message: MessageId,
    events: Vec<Event>,
    metrics: Vec<Metric>,
    outcomes: Vec<Told>,
}

/// An [`OutcomeEvent`] for the targets of a project environment.
struct Told {
    tenant: TenantScope,
    event: OutcomeEvent,
    body: Value,
}

struct Metric {
    message: MessageId,
    /// Without the number of recipients.
    body: Value,
    recipients: usize,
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
            outcomes: Vec::new(),
        }
    }

    /// The events that follow belong to another message.
    pub const fn turn_to(&mut self, message: MessageId) {
        self.message = message;
    }

    pub fn accepted(
        &mut self,
        subject: &Subject,
        source: Option<(SourceId, Option<String>)>,
        recipients: usize,
        size: u64,
        replay_of: Option<MessageId>,
        now: Timestamp,
    ) {
        let mut detail =
            json!({ "ingress": subject.ingress, "recipients": recipients, "size": size });
        if let Some(original) = replay_of {
            detail["replay_of"] = json!(original);
        }
        if let Some((source, name)) = source {
            detail["source"] = json!(source);
            detail["source_name"] = json!(name);
        }
        self.push(None, None, "accepted", detail);
        let detail = json!({ "replay": replay_of.is_some(), "at": now });
        self.metric("message_accepted", subject, None, detail, recipients);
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

    /// For [`crate::recipients::change`] alone.
    pub fn recipients(&mut self, subject: &Subject, change: &Change<'_>, now: Timestamp) {
        let none = ReplyCodes::default();
        let codes = change.codes.unwrap_or(&none);
        let mut moved = 0;
        self.message = subject.message;
        for (id, from) in change.recipients {
            if *from == change.to {
                continue;
            }
            moved += 1;
            // `attempt_prepared` says it for all of them.
            if change.to == RecipientState::Sending {
                continue;
            }
            let detail = json!({
                "from": from, "to": change.to, "reason": change.reason,
                "smtp_code": codes.smtp, "enhanced_code": codes.enhanced,
            });
            self.push(Some(*id), change.attempt, "recipient_state", detail);
            // Nobody is told about mail of the gateway itself, so no notice causes another one.
            if let Some(event) = OutcomeEvent::of(change.to)
                && subject.ingress != ALERT
            {
                let accepted = change.accepted.map(|accepted| accepted.at);
                let accepted = accepted.filter(|_| change.to == RecipientState::ProviderAccepted);
                let at = change.occurred_at.or(accepted).unwrap_or(now);
                let body = outcomes::body(subject, *id, change, codes, at);
                self.outcomes.push(Told {
                    tenant: subject.tenant,
                    event,
                    body,
                });
            }
        }
        if moved > 0 {
            let accepted = change.accepted.filter(|_| change.to.is_accepted());
            let detail = json!({
                "state": change.to,
                "at": accepted.map_or(now, |accepted| accepted.at),
                "ready_at": subject.ready_at,
                "occurred_at": change.occurred_at,
            });
            let through = accepted.map(|accepted| &accepted.through);
            self.metric("recipients_changed", subject, through, detail, moved);
        }
    }

    /// An event for the metrics store. Equal ones of one message become one, with the recipients of all.
    pub fn metric(
        &mut self,
        kind: &'static str,
        subject: &Subject,
        through: Option<&Through>,
        mut detail: Value,
        recipients: usize,
    ) {
        detail["kind"] = json!(kind);
        detail["workspace"] = json!(subject.tenant.workspace);
        detail["project"] = json!(subject.tenant.project);
        detail["environment"] = json!(subject.tenant.environment);
        detail["class"] = json!(subject.class);
        detail["ingress"] = json!(subject.ingress);
        if let Some(through) = through {
            detail["account"] = json!(through.account);
            detail["provider"] = json!(through.provider);
            detail["reports_delivery"] = json!(through.reports_delivery);
        }
        let mut known = self.metrics.iter_mut();
        match known.find(|known| known.message == subject.message && known.body == detail) {
            Some(known) => known.recipients += recipients,
            None => self.metrics.push(Metric {
                message: subject.message,
                body: detail,
                recipients,
            }),
        }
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
                    ids.event(),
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
        let mut rows: Vec<[Arg<'_>; 4]> = self
            .metrics
            .into_iter()
            .map(|mut metric| {
                metric.body["recipients"] = json!(metric.recipients);
                args![ids.outbox(), METRICS, metric.body.to_string(), now]
            })
            .collect();
        let tenants: HashSet<TenantScope> = self.outcomes.iter().map(|told| told.tenant).collect();
        for tenant in tenants {
            for (target, events) in outcomes::listeners(tx, tenant).await? {
                let told = self.outcomes.iter();
                let told = told.filter(|t| t.tenant == tenant && events.contains(&t.event));
                rows.extend(told.map(|t| args![ids.outbox(), target, t.body.to_string(), now]));
            }
        }
        tx.insert("outbox (id, topic, body, created_at)", &rows)
            .await
    }
}
