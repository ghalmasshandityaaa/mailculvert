//! One incident as a state machine. It gets the time from outside and does nothing by itself.

use std::time::Duration;

use mailculvert_app::identity::Actor;
use mailculvert_domain::{
    id::{AlertRuleId, EventId, IncidentId, MaintenanceId},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{
    facts::About,
    rule::{ConditionKind, Rule, Severity},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentState {
    Open,
    Acknowledged,
    Resolved,
}

/// Rule, condition and severity stay as they were when it opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incident {
    pub id: IncidentId,
    pub rule: AlertRuleId,
    pub rule_name: String,
    pub condition: ConditionKind,
    pub severity: Severity,
    pub about: About,
    /// As of the last change of the incident.
    pub detail: String,
    pub state: IncidentState,
    pub opened_at: Timestamp,
    /// When people were first told. Later than `opened_at` after a maintenance window.
    pub announced_at: Option<Timestamp>,
    pub reminded_at: Option<Timestamp>,
    pub escalated_at: Option<Timestamp>,
    pub acknowledged_at: Option<Timestamp>,
    pub resolved_at: Option<Timestamp>,
    /// A maintenance window holds notices back, and the history says so.
    pub muted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "window", rename_all = "snake_case")]
pub enum EventKind {
    Opened,
    /// Told only now, after a maintenance window.
    Announced,
    /// A notice was due in this maintenance window and was not sent.
    Suppressed(MaintenanceId),
    Reminded,
    Escalated,
    Acknowledged,
    /// The condition stayed clear.
    Resolved,
    /// Resolved by the actor, whatever the condition said.
    Closed,
    /// Its rule was disabled or removed.
    RuleEnded,
}

/// One entry of the history, never changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentEvent {
    pub id: EventId,
    pub incident: IncidentId,
    pub at: Timestamp,
    pub kind: EventKind,
    /// `None` for the gateway itself.
    pub actor: Option<Actor>,
    /// Checked by `mailculvert_app::operate::Reason`.
    pub note: Option<String>,
    /// Shared by all events that were told in the same notices. A [`crate::Delivery`] names it too.
    pub group: Option<EventId>,
    /// Shown as a notice in the dashboard.
    pub in_app: bool,
}

/// What people must be told now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Due {
    Announce,
    Escalate,
    Remind,
}

/// The incident is in a state that does not allow the step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotNow;

const fn seconds(n: u32) -> Duration {
    Duration::from_secs(n as u64)
}

impl Incident {
    pub(crate) fn open(
        id: IncidentId,
        rule: &Rule,
        about: About,
        detail: String,
        now: Timestamp,
    ) -> Self {
        Self {
            id,
            rule: rule.id,
            rule_name: rule.name.as_str().to_owned(),
            condition: rule.condition.kind(),
            severity: rule.severity,
            about,
            detail,
            state: IncidentState::Open,
            opened_at: now,
            announced_at: None,
            reminded_at: None,
            escalated_at: None,
            acknowledged_at: None,
            resolved_at: None,
            muted: false,
        }
    }

    /// Times count from the first notice: before it nobody could acknowledge.
    pub(crate) fn due(&self, rule: &Rule, now: Timestamp) -> Option<Due> {
        if self.state != IncidentState::Open {
            return None;
        }
        let Some(announced) = self.announced_at else {
            return Some(Due::Announce);
        };
        let has_passed = |since: Timestamp, period: Option<u32>| {
            period.is_some_and(|period| now >= since.plus(seconds(period)))
        };
        if self.escalated_at.is_none() && has_passed(announced, rule.escalate_after_seconds) {
            return Some(Due::Escalate);
        }
        let last = [self.reminded_at, self.escalated_at].into_iter().flatten();
        let last = last.fold(announced, Timestamp::max);
        has_passed(last, rule.remind_every_seconds).then_some(Due::Remind)
    }

    pub(crate) fn told(&mut self, due: Due, now: Timestamp) {
        match due {
            Due::Announce => self.announced_at = Some(now),
            Due::Escalate => self.escalated_at = Some(now),
            Due::Remind => self.reminded_at = Some(now),
        }
    }

    pub(crate) fn acknowledge(&mut self, now: Timestamp) -> Result<(), NotNow> {
        if self.state != IncidentState::Open {
            return Err(NotNow);
        }
        self.state = IncidentState::Acknowledged;
        self.acknowledged_at = Some(now);
        Ok(())
    }

    pub(crate) fn resolve(&mut self, now: Timestamp) -> Result<(), NotNow> {
        if self.state == IncidentState::Resolved {
            return Err(NotNow);
        }
        self.state = IncidentState::Resolved;
        self.resolved_at = Some(now);
        Ok(())
    }
}

/// How long a condition has held or stayed clear. Kept in memory: after a restart the time starts again.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Watch {
    failing_since: Option<Timestamp>,
    clear_since: Option<Timestamp>,
}

impl Watch {
    /// Whether it has now held long enough to open an incident.
    pub fn fails(&mut self, hold_seconds: u32, now: Timestamp) -> bool {
        self.clear_since = None;
        let since = *self.failing_since.get_or_insert(now);
        now.since(since) >= seconds(hold_seconds)
    }

    /// Whether it has now stayed clear long enough to resolve one.
    pub fn is_clear(&mut self, clear_seconds: u32, now: Timestamp) -> bool {
        self.failing_since = None;
        let since = *self.clear_since.get_or_insert(now);
        now.since(since) >= seconds(clear_seconds)
    }

    /// Not knowing is not a sign of recovery.
    pub const fn is_unknown(&mut self) {
        self.clear_since = None;
    }

    /// After an operator closed the incident, the condition must hold again from now on.
    pub fn restart(&mut self, now: Timestamp) {
        self.failing_since = self.failing_since.map(|_| now);
    }
}
