//! Conditions with their thresholds, and the rules that a new installation has.

use std::time::Duration;

use mailculvert_domain::{
    id::AlertRuleId,
    permission::Scope,
    rules::Name,
    state::{AccountHealth, BreakerState},
    submission::MessageClass,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{
    config::Target,
    facts::{About, Snapshot, Subject},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Bounce,
    Complaint,
}

/// Everything a rule can watch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// Either is enough.
    QuotaLow {
        remaining_percent: u8,
        runs_out_within_minutes: Option<u32>,
    },
    OldestQueued {
        class: MessageClass,
        seconds: u32,
    },
    QueueDepth {
        messages: u64,
    },
    AccountUnhealthy,
    NoEligibleRoute,
    /// Above so many per thousand messages, once there are `min_sample` of them.
    FailureRate {
        failure: FailureKind,
        per_mille: u16,
        min_sample: u64,
    },
    UnknownOutcomes {
        waiting: u64,
    },
    DeadLettersGrowing {
        per_hour: u64,
    },
    /// Down, or with more than `lag` messages waiting at the source.
    ConnectorTrouble {
        lag: u64,
    },
    /// Less than this much free space above the reserve, in percent of the reserve.
    DiskReserveNear {
        margin_percent: u16,
    },
    StorageUnavailable,
    /// Refused, or ending within so many days.
    CredentialTrouble {
        days: u16,
    },
    AuditChainBroken,
    MetricsGap {
        minutes: u32,
    },
    BudgetReached {
        percent: u16,
    },
    /// The latest backup failed, or a scheduled one is overdue.
    BackupTrouble,
}

/// A [`Condition`] without its thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionKind {
    QuotaLow,
    OldestQueued,
    QueueDepth,
    AccountUnhealthy,
    NoEligibleRoute,
    FailureRate,
    UnknownOutcomes,
    DeadLettersGrowing,
    ConnectorTrouble,
    DiskReserveNear,
    StorageUnavailable,
    CredentialTrouble,
    AuditChainBroken,
    MetricsGap,
    BudgetReached,
    BackupTrouble,
}

impl ConditionKind {
    pub const fn title(self) -> &'static str {
        match self {
            Self::QuotaLow => "Sending quota is running low",
            Self::OldestQueued => "Mail is waiting too long",
            Self::QueueDepth => "The queue is too long",
            Self::AccountUnhealthy => "A sending account is not healthy",
            Self::NoEligibleRoute => "No account can take the mail",
            Self::FailureRate => "Too many bounces or complaints",
            Self::UnknownOutcomes => "Messages with an unknown outcome are waiting",
            Self::DeadLettersGrowing => "Dead letters are growing",
            Self::ConnectorTrouble => "A connector is stopped or behind",
            Self::DiskReserveNear => "The disk is almost full",
            Self::StorageUnavailable => "The database is not available",
            Self::CredentialTrouble => "A credential is ending or was refused",
            Self::AuditChainBroken => "The audit trail does not verify",
            Self::MetricsGap => "Metrics are missing",
            Self::BudgetReached => "A budget is reached",
            Self::BackupTrouble => "Backups are missing",
        }
    }

    /// Whether the trouble can keep the gateway from delivering its own mail, so that a notice about it
    /// must not depend on that mail.
    pub const fn affects_delivery(self) -> bool {
        !matches!(
            self,
            Self::ConnectorTrouble
                | Self::AuditChainBroken
                | Self::MetricsGap
                | Self::BackupTrouble
        )
    }
}

/// A subject for which the condition holds now.
pub(crate) struct Finding {
    pub about: About,
    /// Numbers and fixed words only.
    pub detail: String,
}

fn found<'a, T: 'a>(
    facts: Option<&'a Vec<T>>,
    about: fn(&T) -> &About,
    detail: impl Fn(&T) -> Option<String>,
) -> Option<Vec<Finding>> {
    let findings = facts?.iter().filter_map(|fact| {
        let detail = detail(fact)?;
        let about = about(fact).clone();
        Some(Finding { about, detail })
    });
    Some(findings.collect())
}

/// For what exists once per installation.
fn single(holds: bool, subject: Subject, name: &str, detail: String) -> Vec<Finding> {
    let about = About {
        subject,
        scope: Scope::Instance,
        shared_with: Vec::new(),
        name: name.to_owned(),
    };
    holds
        .then_some(Finding { about, detail })
        .into_iter()
        .collect()
}

/// Rounded down.
fn share(part: u64, whole: u64, of: u128) -> u128 {
    u128::from(part) * of / u128::from(whole.max(1))
}

fn spoken(time: Duration) -> String {
    let (value, unit) = match time.as_secs() {
        s @ 0..120 => (s, "seconds"),
        s @ 120..7200 => (s / 60, "minutes"),
        s @ 7200..172_800 => (s / 3600, "hours"),
        s => (s / 86_400, "days"),
    };
    format!("{value} {unit}")
}

impl Condition {
    pub const fn kind(&self) -> ConditionKind {
        match self {
            Self::QuotaLow { .. } => ConditionKind::QuotaLow,
            Self::OldestQueued { .. } => ConditionKind::OldestQueued,
            Self::QueueDepth { .. } => ConditionKind::QueueDepth,
            Self::AccountUnhealthy => ConditionKind::AccountUnhealthy,
            Self::NoEligibleRoute => ConditionKind::NoEligibleRoute,
            Self::FailureRate { .. } => ConditionKind::FailureRate,
            Self::UnknownOutcomes { .. } => ConditionKind::UnknownOutcomes,
            Self::DeadLettersGrowing { .. } => ConditionKind::DeadLettersGrowing,
            Self::ConnectorTrouble { .. } => ConditionKind::ConnectorTrouble,
            Self::DiskReserveNear { .. } => ConditionKind::DiskReserveNear,
            Self::StorageUnavailable => ConditionKind::StorageUnavailable,
            Self::CredentialTrouble { .. } => ConditionKind::CredentialTrouble,
            Self::AuditChainBroken => ConditionKind::AuditChainBroken,
            Self::MetricsGap { .. } => ConditionKind::MetricsGap,
            Self::BudgetReached { .. } => ConditionKind::BudgetReached,
            Self::BackupTrouble => ConditionKind::BackupTrouble,
        }
    }

    /// Whether every threshold can be crossed and none is crossed always.
    pub(crate) const fn is_valid(&self) -> bool {
        match *self {
            Self::QuotaLow {
                remaining_percent,
                runs_out_within_minutes,
            } => remaining_percent <= 100 && !matches!(runs_out_within_minutes, Some(0)),
            Self::OldestQueued { seconds, .. } => seconds > 0,
            Self::QueueDepth { messages } => messages > 0,
            Self::FailureRate {
                per_mille,
                min_sample,
                ..
            } => per_mille < 1000 && min_sample > 0,
            Self::UnknownOutcomes { waiting } => waiting > 0,
            Self::DeadLettersGrowing { per_hour } => per_hour > 0,
            Self::ConnectorTrouble { lag } => lag > 0,
            Self::MetricsGap { minutes } => minutes > 0,
            Self::BudgetReached { percent } => percent > 0,
            Self::AccountUnhealthy
            | Self::NoEligibleRoute
            | Self::DiskReserveNear { .. }
            | Self::StorageUnavailable
            | Self::CredentialTrouble { .. }
            | Self::AuditChainBroken
            | Self::BackupTrouble => true,
        }
    }

    /// `None` when the snapshot does not say.
    pub(crate) fn findings(&self, facts: &Snapshot, now: Timestamp) -> Option<Vec<Finding>> {
        match *self {
            Self::QuotaLow {
                remaining_percent,
                runs_out_within_minutes,
            } => found(
                facts.quotas.as_ref(),
                |f| &f.about,
                |f| {
                    let limit = u128::from(f.cap) * u128::from(remaining_percent);
                    let within = runs_out_within_minutes.map(|m| minutes(m.into()));
                    let left = f.runs_out_at.map(|at| at.since(now));
                    let soon = left.filter(|left| within.is_some_and(|within| *left <= within));
                    let is_low = u128::from(f.remaining) * 100 <= limit;
                    let percent = share(f.remaining, f.cap, 100);
                    match soon {
                        Some(left) => Some(format!(
                            "{percent} % left, used up in about {}",
                            spoken(left)
                        )),
                        None => is_low.then(|| format!("{percent} % left")),
                    }
                },
            ),
            Self::OldestQueued { class, seconds } => found(
                facts.queues.as_ref(),
                |f| &f.about,
                |f| {
                    let age = now.since(f.oldest_at);
                    let holds = f.class == class
                        && f.messages > 0
                        && age > Duration::from_secs(seconds.into());
                    holds.then(|| {
                        format!(
                            "{} waiting for class {class}, the oldest for {}",
                            f.messages,
                            spoken(age)
                        )
                    })
                },
            ),
            Self::QueueDepth { messages } => found(
                facts.queues.as_ref(),
                |f| &f.about,
                |f| {
                    (f.messages > messages)
                        .then(|| format!("{} waiting for class {}", f.messages, f.class))
                },
            ),
            Self::AccountUnhealthy => found(
                facts.accounts.as_ref(),
                |f| &f.about,
                |f| match (f.breaker, f.health) {
                    (BreakerState::Open, _) => {
                        Some("paused by the gateway after repeated failures".to_owned())
                    }
                    (_, AccountHealth::Unhealthy) => Some("unhealthy".to_owned()),
                    _ => None,
                },
            ),
            Self::NoEligibleRoute => found(
                facts.routes.as_ref(),
                |f| &f.about,
                |f| (f.eligible_accounts == 0).then(|| "no eligible account".to_owned()),
            ),
            Self::FailureRate {
                failure,
                per_mille,
                min_sample,
            } => found(
                facts.failures.as_ref(),
                |f| &f.about,
                |f| {
                    let (count, what) = match failure {
                        FailureKind::Bounce => (f.bounced, "bounced"),
                        FailureKind::Complaint => (f.complained, "complained"),
                    };
                    let is_above =
                        u128::from(count) * 1000 > u128::from(f.sent) * u128::from(per_mille);
                    (f.sent >= min_sample && is_above).then(|| {
                        let rate = share(count, f.sent, 1000);
                        format!("{}.{} % of {} {what}", rate / 10, rate % 10, f.sent)
                    })
                },
            ),
            Self::UnknownOutcomes { waiting } => found(
                facts.unknown_outcomes.as_ref(),
                |f| &f.about,
                |f| (f.waiting >= waiting).then(|| format!("{} waiting", f.waiting)),
            ),
            Self::DeadLettersGrowing { per_hour } => found(
                facts.dead_letters.as_ref(),
                |f| &f.about,
                |f| {
                    let new = f.added_in_last_hour;
                    (new >= per_hour).then(|| format!("{new} new within an hour"))
                },
            ),
            Self::ConnectorTrouble { lag } => found(
                facts.connectors.as_ref(),
                |f| &f.about,
                |f| match f.lag {
                    _ if f.is_down => Some("not running".to_owned()),
                    Some(behind) if behind > lag => Some(format!("{behind} waiting at the source")),
                    _ => None,
                },
            ),
            Self::DiskReserveNear { margin_percent } => {
                let disk = facts.disk?;
                let margin = share(disk.reserve_bytes, 100, margin_percent.into());
                let threshold = u128::from(disk.reserve_bytes) + margin;
                let detail = format!(
                    "{} MiB free, {} MiB reserved",
                    disk.free_bytes >> 20,
                    disk.reserve_bytes >> 20
                );
                let is_near = u128::from(disk.free_bytes) <= threshold;
                Some(single(is_near, Subject::Disk, "Data volume", detail))
            }
            Self::StorageUnavailable => Some(single(
                !facts.storage_available,
                Subject::Storage,
                "Database",
                "does not answer".to_owned(),
            )),
            Self::CredentialTrouble { days } => found(
                facts.credentials.as_ref(),
                |f| &f.about,
                |f| {
                    if f.refused {
                        return Some("refused".to_owned());
                    }
                    let end = f.expires_at?;
                    let left = end.since(now);
                    match left.is_zero() {
                        true => Some("expired".to_owned()),
                        false => (left <= Duration::from_secs(u64::from(days) * 86_400))
                            .then(|| format!("ends in {}", spoken(left))),
                    }
                },
            ),
            Self::AuditChainBroken => Some(single(
                !facts.audit_chain_intact?,
                Subject::AuditChain,
                "Audit trail",
                "an entry was changed, added or removed".to_owned(),
            )),
            Self::MetricsGap { minutes: allowed } => {
                let gap = now.since(facts.metrics_until?);
                let detail = format!("nothing for {}", spoken(gap));
                let is_gap = gap > minutes(allowed.into());
                Some(single(is_gap, Subject::Metrics, "Metrics", detail))
            }
            Self::BudgetReached { percent } => found(
                facts.budgets.as_ref(),
                |f| &f.about,
                |f| {
                    let reached =
                        u128::from(f.spent) * 100 >= u128::from(f.budget) * u128::from(percent);
                    reached.then(|| format!("{} % spent", share(f.spent, f.budget, 100)))
                },
            ),
            Self::BackupTrouble => {
                let backup = facts.backup?;
                let detail = if backup.failed {
                    "the latest one failed"
                } else {
                    "the last good one is older than the schedule allows"
                };
                let holds = backup.failed || backup.overdue;
                Some(single(holds, Subject::Backup, "Backups", detail.to_owned()))
            }
        }
    }
}

const fn minutes(n: u64) -> Duration {
    Duration::from_secs(n * 60)
}

/// One condition, how long it must hold, and who hears of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: AlertRuleId,
    /// It watches what lies in this scope, and what is shared with it.
    pub scope: Scope,
    pub name: Name,
    pub enabled: bool,
    pub severity: Severity,
    pub condition: Condition,
    /// How long the condition must hold before an incident opens.
    pub hold_seconds: u32,
    /// How long it must stay clear before the incident is resolved.
    pub clear_seconds: u32,
    pub notify: Vec<Target>,
    /// Told when nobody has acknowledged the incident so long after the first notice.
    pub escalate_after_seconds: Option<u32>,
    pub escalate_to: Vec<Target>,
    /// Repeated until somebody acknowledges.
    pub remind_every_seconds: Option<u32>,
}

/// The rules of a new installation. They tell nobody outside the dashboard, because nothing is known
/// yet that could reach anybody.
pub fn default_rules() -> Vec<Rule> {
    use Severity::{Critical, Warning};
    const MINUTE: u32 = 60;
    const HOUR: u32 = 3600;
    let list = [
        (
            "Quota running low",
            Warning,
            Condition::QuotaLow {
                remaining_percent: 10,
                runs_out_within_minutes: Some(60),
            },
            MINUTE,
            10 * MINUTE,
        ),
        (
            "One-time codes waiting",
            Critical,
            Condition::OldestQueued {
                class: MessageClass::Otp,
                seconds: 60,
            },
            30,
            5 * MINUTE,
        ),
        (
            "Long queue",
            Warning,
            Condition::QueueDepth { messages: 10_000 },
            5 * MINUTE,
            5 * MINUTE,
        ),
        (
            "Account unhealthy",
            Warning,
            Condition::AccountUnhealthy,
            2 * MINUTE,
            5 * MINUTE,
        ),
        (
            "No route",
            Critical,
            Condition::NoEligibleRoute,
            MINUTE,
            5 * MINUTE,
        ),
        (
            "High bounce rate",
            Warning,
            Condition::FailureRate {
                failure: FailureKind::Bounce,
                per_mille: 50,
                min_sample: 200,
            },
            0,
            HOUR,
        ),
        (
            "High complaint rate",
            Warning,
            Condition::FailureRate {
                failure: FailureKind::Complaint,
                per_mille: 1,
                min_sample: 1000,
            },
            0,
            HOUR,
        ),
        (
            "Unknown outcomes",
            Warning,
            Condition::UnknownOutcomes { waiting: 1 },
            5 * MINUTE,
            5 * MINUTE,
        ),
        (
            "Dead letters",
            Warning,
            Condition::DeadLettersGrowing { per_hour: 10 },
            0,
            10 * MINUTE,
        ),
        (
            "Connector trouble",
            Warning,
            Condition::ConnectorTrouble { lag: 10_000 },
            2 * MINUTE,
            5 * MINUTE,
        ),
        (
            "Disk almost full",
            Critical,
            Condition::DiskReserveNear { margin_percent: 50 },
            MINUTE,
            10 * MINUTE,
        ),
        (
            "Database unavailable",
            Critical,
            Condition::StorageUnavailable,
            30,
            2 * MINUTE,
        ),
        (
            "Credential ending or refused",
            Warning,
            Condition::CredentialTrouble { days: 14 },
            0,
            5 * MINUTE,
        ),
        (
            "Audit trail broken",
            Critical,
            Condition::AuditChainBroken,
            0,
            5 * MINUTE,
        ),
        (
            "Metrics gap",
            Warning,
            Condition::MetricsGap { minutes: 15 },
            0,
            5 * MINUTE,
        ),
        (
            "Budget reached",
            Warning,
            Condition::BudgetReached { percent: 100 },
            0,
            HOUR,
        ),
        (
            "Backup missing",
            Warning,
            Condition::BackupTrouble,
            0,
            5 * MINUTE,
        ),
    ];
    let rules = list.into_iter().zip(1..).filter_map(|(rule, n)| {
        let (name, severity, condition, hold_seconds, clear_seconds) = rule;
        Some(Rule {
            // The same on every installation, so that each instance of one knows the same rules.
            id: AlertRuleId::new(Timestamp::from_micros(0), [n; 10]),
            scope: Scope::Instance,
            name: Name::try_from(name.to_owned()).ok()?,
            enabled: true,
            severity,
            condition,
            hold_seconds,
            clear_seconds,
            notify: vec![Target::InApp],
            escalate_after_seconds: None,
            escalate_to: Vec::new(),
            remind_every_seconds: None,
        })
    });
    rules.collect()
}
