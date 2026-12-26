//! What people see of alerting. The types that only describe are at the end; the contract test compares
//! them with what the alerting crate writes.

use std::collections::BTreeMap;

use mailculvert_alerts::{
    ChannelForm, ChannelKind, Concern, ConditionKind, Delivery, DeliveryState, EventKind,
    InAppView, IncidentDetail, IncidentEvent, IncidentState, IncidentView, Maintenance, Overview,
    Schedule, Severity, Subject,
};
use mailculvert_app::{
    admin::{ALLOW_INTERNAL, Field, FieldKind},
    identity::Actor,
};
use mailculvert_domain::permission::Scope;
use serde::Serialize;
use serde_json::Value;
use utoipa::ToSchema;

use super::{directory::place, time};

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelSettingKind {
    Text,
    Port,
    Select,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelOption {
    pub value: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelSetting {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: ChannelSettingKind,
    pub required: bool,
    /// Goes into `secrets` and is never returned.
    pub secret: bool,
    /// For `select`.
    pub options: Vec<ChannelOption>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AlertChannelKind {
    #[schema(value_type = schema::ChannelKind)]
    pub kind: ChannelKind,
    pub name: &'static str,
    pub fields: Vec<ChannelSetting>,
    pub advice: &'static str,
    /// An instance administrator can allow a destination in the internal network.
    pub may_be_internal: bool,
    /// Targets need an address or a role. The other kinds lead to one place.
    pub is_email: bool,
}

impl From<&Field> for ChannelSetting {
    fn from(field: &Field) -> Self {
        let (kind, options) = match field.kind {
            // No channel asks for certificates.
            FieldKind::Text | FieldKind::Certificates => (ChannelSettingKind::Text, &[][..]),
            FieldKind::Port => (ChannelSettingKind::Port, &[][..]),
            FieldKind::Select(options) => (ChannelSettingKind::Select, options),
        };
        let options = options
            .iter()
            .map(|(value, label)| ChannelOption { value, label });
        Self {
            name: field.name,
            label: field.label,
            kind,
            required: field.required,
            secret: field.secret,
            options: options.collect(),
        }
    }
}

impl From<&ChannelForm> for AlertChannelKind {
    fn from(form: &ChannelForm) -> Self {
        Self {
            kind: form.kind,
            name: form.name,
            fields: form.fields.iter().map(Into::into).collect(),
            advice: form.advice,
            may_be_internal: form.may_be_internal,
            is_email: form.kind.is_email(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AlertRule {
    pub id: String,
    /// Empty for the whole instance; otherwise `workspace_id`, `project_id` and `environment`.
    pub scope: BTreeMap<&'static str, String>,
    pub name: String,
    pub enabled: bool,
    #[schema(value_type = schema::Severity)]
    pub severity: Severity,
    #[schema(value_type = schema::AlertCondition)]
    pub condition: mailculvert_alerts::Condition,
    pub hold_seconds: u32,
    pub clear_seconds: u32,
    #[schema(value_type = Vec<schema::AlertTarget>)]
    pub notify: Vec<mailculvert_alerts::Target>,
    #[schema(required)]
    pub escalate_after_seconds: Option<u32>,
    #[schema(value_type = Vec<schema::AlertTarget>)]
    pub escalate_to: Vec<mailculvert_alerts::Target>,
    #[schema(required)]
    pub remind_every_seconds: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AlertChannel {
    pub id: String,
    /// As for a rule. Only rules of exactly this scope can use the channel.
    pub scope: BTreeMap<&'static str, String>,
    #[schema(value_type = schema::ChannelKind)]
    pub kind: ChannelKind,
    pub name: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    pub settings: Value,
    /// Names of the secrets that are stored. Their values are never returned.
    pub secrets_set: Vec<String>,
    pub allow_internal_destination: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MaintenanceWindow {
    pub id: String,
    /// As for a rule.
    pub scope: BTreeMap<&'static str, String>,
    pub name: String,
    pub zone: String,
    #[schema(value_type = schema::MaintenanceSchedule)]
    pub schedule: Schedule,
}

/// A configuration that may stay silent when it matters.
#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlertConcern {
    /// The rule is about delivery, and outside of the dashboard only the gateway's own mail tells of it.
    OnlyThroughGateway { rule_id: String },
    /// The channel uses the server of a sending account, or the gateway itself.
    SharesDelivery { channel_id: String },
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Alerting {
    /// For `If-Match`. It counts changes of everything here.
    pub version: i64,
    pub rules: Vec<AlertRule>,
    pub channels: Vec<AlertChannel>,
    pub windows: Vec<MaintenanceWindow>,
    pub concerns: Vec<AlertConcern>,
}

impl From<Maintenance> for MaintenanceWindow {
    fn from(window: Maintenance) -> Self {
        Self {
            id: window.id.to_string(),
            scope: place(window.scope),
            name: window.name.as_str().to_owned(),
            zone: window.zone.as_str().to_owned(),
            schedule: window.schedule,
        }
    }
}

impl From<Overview> for Alerting {
    fn from(overview: Overview) -> Self {
        let configuration = overview.configuration;
        let rules = configuration.rules.into_iter().map(|rule| AlertRule {
            id: rule.id.to_string(),
            scope: place(rule.scope),
            name: rule.name.as_str().to_owned(),
            enabled: rule.enabled,
            severity: rule.severity,
            condition: rule.condition,
            hold_seconds: rule.hold_seconds,
            clear_seconds: rule.clear_seconds,
            notify: rule.notify,
            escalate_after_seconds: rule.escalate_after_seconds,
            escalate_to: rule.escalate_to,
            remind_every_seconds: rule.remind_every_seconds,
        });
        let channels = configuration.channels.into_iter().map(|mut channel| {
            let is_internal = channel.settings.remove(ALLOW_INTERNAL).is_some();
            AlertChannel {
                id: channel.id.to_string(),
                scope: place(channel.scope),
                kind: channel.kind,
                name: channel.name.as_str().to_owned(),
                settings: Value::Object(channel.settings),
                secrets_set: channel.secrets_set,
                allow_internal_destination: is_internal,
            }
        });
        let concerns = overview.concerns.into_iter().map(|concern| match concern {
            Concern::OnlyThroughGateway { rule, .. } => AlertConcern::OnlyThroughGateway {
                rule_id: rule.to_string(),
            },
            Concern::SharesDelivery { channel } => AlertConcern::SharesDelivery {
                channel_id: channel.to_string(),
            },
        });
        Self {
            version: configuration.version,
            rules: rules.collect(),
            channels: channels.collect(),
            windows: configuration.windows.into_iter().map(Into::into).collect(),
            concerns: concerns.collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AlertChannelTest {
    pub arrived: bool,
    /// Why it did not arrive.
    #[schema(required)]
    pub trouble: Option<String>,
}

// Incidents -----------------------------------------------------------------------------------

/// What an incident is about, with what it takes to link to it.
#[derive(Debug, Serialize, ToSchema)]
pub struct IncidentSubject {
    /// `limit`, `queue`, `account`, `environment`, `source`, `credential`, `service_token`, `budget`, `disk`,
    /// `storage`, `audit_chain`, `metrics`, `backup` or `certificate`.
    pub kind: &'static str,
    /// Of the limit, account, source, credential, token or budget.
    #[schema(required)]
    pub id: Option<String>,
    /// Of a queue or an environment.
    pub scope: BTreeMap<&'static str, String>,
    /// Of a queue.
    #[schema(required)]
    pub class: Option<String>,
}

impl From<Subject> for IncidentSubject {
    fn from(subject: Subject) -> Self {
        let (kind, id, scope) = match subject {
            Subject::Limit(id) => ("limit", Some(id.to_string()), None),
            Subject::Queue { tenant, .. } => ("queue", None, Some(Scope::Environment(tenant))),
            Subject::Account(id) => ("account", Some(id.to_string()), None),
            Subject::Environment(tenant) => ("environment", None, Some(Scope::Environment(tenant))),
            Subject::Source(id) => ("source", Some(id.to_string()), None),
            Subject::Credential(id) => ("credential", Some(id.to_string()), None),
            Subject::ServiceToken(id) => ("service_token", Some(id.to_string()), None),
            Subject::Budget(id) => ("budget", Some(id.to_string()), None),
            Subject::Disk => ("disk", None, None),
            Subject::Storage => ("storage", None, None),
            Subject::AuditChain => ("audit_chain", None, None),
            Subject::Metrics => ("metrics", None, None),
            Subject::Backup => ("backup", None, None),
            Subject::Certificate => ("certificate", None, None),
        };
        let class = match subject {
            Subject::Queue { class, .. } => Some(class.to_string()),
            _ => None,
        };
        Self {
            kind,
            id,
            scope: scope.map(place).unwrap_or_default(),
            class,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Incident {
    pub id: String,
    #[schema(value_type = schema::ConditionKind)]
    pub condition: ConditionKind,
    /// The condition in words.
    pub title: &'static str,
    #[schema(value_type = schema::Severity)]
    pub severity: Severity,
    #[schema(value_type = schema::IncidentState)]
    pub state: IncidentState,
    /// Fixed words for something shared whose name the caller may not see. Then `subject`, `detail` and
    /// `rule` are null.
    pub name: String,
    #[schema(required)]
    pub subject: Option<IncidentSubject>,
    #[schema(required)]
    pub detail: Option<String>,
    #[schema(required)]
    pub rule: Option<String>,
    pub opened_at: String,
    #[schema(required)]
    pub acknowledged_at: Option<String>,
    #[schema(required)]
    pub escalated_at: Option<String>,
    #[schema(required)]
    pub resolved_at: Option<String>,
}

impl From<IncidentView> for Incident {
    fn from(incident: IncidentView) -> Self {
        Self {
            id: incident.id.to_string(),
            condition: incident.condition,
            title: incident.condition.title(),
            severity: incident.severity,
            state: incident.state,
            name: incident.name,
            subject: incident.subject.map(Into::into),
            detail: incident.detail,
            rule: incident.rule,
            opened_at: time(incident.opened_at),
            acknowledged_at: incident.acknowledged_at.map(time),
            escalated_at: incident.escalated_at.map(time),
            resolved_at: incident.resolved_at.map(time),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStep {
    Opened,
    /// Told only now, after a maintenance window.
    Announced,
    /// A notice was due in a maintenance window and was not sent.
    Suppressed,
    Reminded,
    Escalated,
    Acknowledged,
    /// The condition stayed clear.
    Resolved,
    /// Resolved by a person, whatever the condition said.
    Closed,
    /// Its rule was disabled or removed.
    RuleEnded,
}

impl From<EventKind> for IncidentStep {
    fn from(kind: EventKind) -> Self {
        match kind {
            EventKind::Opened => Self::Opened,
            EventKind::Announced => Self::Announced,
            EventKind::Suppressed(_) => Self::Suppressed,
            EventKind::Reminded => Self::Reminded,
            EventKind::Escalated => Self::Escalated,
            EventKind::Acknowledged => Self::Acknowledged,
            EventKind::Resolved => Self::Resolved,
            EventKind::Closed => Self::Closed,
            EventKind::RuleEnded => Self::RuleEnded,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IncidentHistoryEntry {
    pub id: String,
    pub at: String,
    pub kind: IncidentStep,
    /// The identifier of who did it. Null for the gateway itself.
    #[schema(required)]
    pub actor: Option<String>,
    #[schema(required)]
    pub reason: Option<String>,
}

impl From<IncidentEvent> for IncidentHistoryEntry {
    fn from(event: IncidentEvent) -> Self {
        Self {
            id: event.id.to_string(),
            at: time(event.at),
            kind: event.kind.into(),
            actor: event.actor.map(|actor| match actor {
                Actor::Principal(principal) => principal.to_string(),
                Actor::Console => "console".to_owned(),
            }),
            reason: event.note,
        }
    }
}

/// One notice on its way to one destination.
#[derive(Debug, Serialize, ToSchema)]
pub struct AlertDelivery {
    pub id: String,
    pub channel_id: String,
    /// Always masked: it can be the address of any member.
    #[schema(required)]
    pub address: Option<String>,
    #[schema(value_type = schema::DeliveryState)]
    pub state: DeliveryState,
    pub created_at: String,
    pub attempts: u32,
    /// Why the last attempt failed.
    #[schema(required)]
    pub trouble: Option<String>,
}

impl From<Delivery> for AlertDelivery {
    fn from(delivery: Delivery) -> Self {
        let address = delivery.to.address.as_ref();
        Self {
            id: delivery.id.to_string(),
            channel_id: delivery.to.channel.to_string(),
            address: address.map(|address| address.masked().to_string()),
            state: delivery.state,
            created_at: time(delivery.created_at),
            attempts: delivery.attempts,
            trouble: delivery.trouble,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IncidentReport {
    pub incident: Incident,
    /// Oldest first. Empty when the caller may not see the name.
    pub history: Vec<IncidentHistoryEntry>,
    /// What became of its notices. Only for those who manage alerts in the scope of the rule.
    pub deliveries: Vec<AlertDelivery>,
}

impl From<IncidentDetail> for IncidentReport {
    fn from(detail: IncidentDetail) -> Self {
        Self {
            incident: detail.incident.into(),
            history: detail.history.into_iter().map(Into::into).collect(),
            deliveries: detail.deliveries.into_iter().map(Into::into).collect(),
        }
    }
}

/// A notice in the dashboard.
#[derive(Debug, Serialize, ToSchema)]
pub struct InAppNotice {
    pub id: String,
    pub at: String,
    pub kind: IncidentStep,
    /// Incidents of this notice that the caller may see.
    pub count: u64,
    /// One of them.
    pub incident: Incident,
}

impl From<InAppView> for InAppNotice {
    fn from(notice: InAppView) -> Self {
        Self {
            id: notice.group.to_string(),
            at: time(notice.at),
            kind: notice.kind.into(),
            count: notice.count,
            incident: notice.example.into(),
        }
    }
}

/// Schemas of the alerting crate's types, which know nothing about OpenAPI.
pub mod schema {
    #![allow(dead_code, reason = "they only describe")]

    use utoipa::ToSchema;

    use super::super::code;

    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case", as = AlertChannelKindCode)]
    pub enum ChannelKind {
        Smtp,
        Gateway,
        Telegram,
        Discord,
        Slack,
        Webhook,
    }

    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case", as = AlertSeverity)]
    pub enum Severity {
        Warning,
        Critical,
    }

    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case")]
    pub enum IncidentState {
        Open,
        Acknowledged,
        Resolved,
    }

    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case", as = AlertDeliveryState)]
    pub enum DeliveryState {
        Pending,
        Sent,
        Failed,
        /// Never tried, because of the hourly limit.
        Withheld,
    }

    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case", as = AlertConditionKind)]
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

    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case")]
    pub enum FailureKind {
        Bounce,
        Complaint,
    }

    #[derive(ToSchema)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum AlertCondition {
        /// Either is enough.
        QuotaLow {
            remaining_percent: u8,
            runs_out_within_minutes: Option<u32>,
        },
        OldestQueued {
            class: code::MessageClass,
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
        BackupTrouble,
    }

    /// A builtin role by its code, or a custom one by its name and the workspace that defines it.
    #[derive(ToSchema)]
    #[schema(rename_all = "snake_case")]
    pub enum AlertRole {
        Builtin(String),
        Custom {
            workspace: Option<String>,
            name: String,
        },
    }

    #[derive(ToSchema)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum AlertTarget {
        /// Everybody who may see the incident, in the dashboard.
        InApp,
        /// The one place that the channel leads to.
        Channel { channel: String },
        /// One address, through an email channel.
        Contact { channel: String, address: String },
        /// Whoever holds the role where the subject lies, through an email channel.
        Members { channel: String, role: AlertRole },
    }

    /// Local times. The end does not belong to the window.
    #[derive(ToSchema)]
    #[serde(tag = "repeats", rename_all = "snake_case")]
    pub enum MaintenanceSchedule {
        /// Such as `2026-03-01T22:00:00`.
        Once { from: String, to: String },
        /// Such as `22:00:00`. With `to` not after `from` it ends on the next day.
        Weekly {
            days: Vec<code::Weekday>,
            from: String,
            to: String,
        },
    }
}
