//! What people see of inputs and sources.

use mailculvert_app::{
    admin::ALLOW_INTERNAL,
    sources::{
        InputSet, QuarantinedMessage, SourceField, SourceFieldKind, SourceForm, SourceHealth,
        SourceRecord, SourceState,
    },
};
use mailculvert_domain::submission::{Environment, MessageClass};
use serde::Serialize;
use serde_json::Value;
use utoipa::ToSchema;

use super::{code, time};

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceSettingKind {
    Text,
    Port,
    Seconds,
    Select,
    /// PEM, with more than one line.
    Certificates,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SourceOption {
    pub value: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SourceSetting {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: SourceSettingKind,
    pub required: bool,
    /// Goes into `secrets` and is never returned.
    pub secret: bool,
    /// What applies when it is left out.
    #[schema(required)]
    pub default: Option<&'static str>,
    /// For `seconds`.
    #[schema(required)]
    pub min: Option<u64>,
    #[schema(required)]
    pub max: Option<u64>,
    /// For `select`.
    pub options: Vec<SourceOption>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SourceKind {
    pub kind: &'static str,
    pub name: &'static str,
    pub fields: Vec<SourceSetting>,
    pub advice: &'static str,
    /// It reads from the disk of the gateway, which an instance administrator has to approve.
    pub reads_local_file: bool,
}

impl From<&SourceField> for SourceSetting {
    fn from(field: &SourceField) -> Self {
        let (kind, range) = match field.kind {
            SourceFieldKind::Text | SourceFieldKind::Table | SourceFieldKind::Column => {
                (SourceSettingKind::Text, None)
            }
            SourceFieldKind::Port => (SourceSettingKind::Port, None),
            SourceFieldKind::Seconds { min, max } => (SourceSettingKind::Seconds, Some((min, max))),
            SourceFieldKind::Select(_) => (SourceSettingKind::Select, None),
            SourceFieldKind::Certificates => (SourceSettingKind::Certificates, None),
        };
        let options = match field.kind {
            SourceFieldKind::Select(options) => options,
            _ => &[],
        };
        let options = options
            .iter()
            .map(|(value, label)| SourceOption { value, label });
        Self {
            name: field.name,
            label: field.label,
            kind,
            required: field.required,
            secret: field.secret,
            default: field.default,
            min: range.map(|(min, _)| min),
            max: range.map(|(_, max)| max),
            options: options.collect(),
        }
    }
}

impl From<&SourceForm> for SourceKind {
    fn from(form: &SourceForm) -> Self {
        Self {
            kind: form.kind,
            name: form.name,
            fields: form.fields.iter().map(Into::into).collect(),
            advice: form.advice,
            reads_local_file: form.reads_local_file,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    /// Switched off. It is no input any more.
    Disabled,
    /// Enabled, and this instance has not started it yet.
    Starting,
    Connecting,
    Running,
    /// Stopped for maintenance. It still counts as an enabled input.
    Paused,
    /// The gateway cannot store messages now, so they stay at the source.
    Waiting,
    /// The source cannot be used now. The gateway keeps trying.
    Failing,
    Stopped,
}

/// As the instance that answers sees it. Counters start with the process.
#[derive(Debug, Serialize, ToSchema)]
pub struct SourceCounters {
    pub since: String,
    /// Why the source is failing.
    #[schema(required)]
    pub problem: Option<String>,
    /// Messages waiting at the source, where it can tell.
    #[schema(required)]
    pub lag: Option<u64>,
    pub in_flight: u32,
    pub accepted: u64,
    /// Received before, and acknowledged without a second message.
    pub duplicates: u64,
    pub refused: u64,
    /// Given back to be tried again later.
    pub retried: u64,
    #[schema(required)]
    pub last_accepted_at: Option<String>,
    /// Messages that are known to be lost. Null for a source that keeps each until it is acknowledged.
    #[schema(required)]
    pub lost: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Source {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    pub kind: String,
    pub name: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    pub settings: Value,
    /// Names of the secrets that are stored. Their values are never returned.
    pub secrets_set: Vec<String>,
    pub allow_internal_destination: bool,
    pub senders: Vec<String>,
    pub null_sender: bool,
    #[schema(value_type = Vec<code::MessageClass>)]
    pub classes: Vec<MessageClass>,
    pub max_size: u64,
    pub max_recipients: u32,
    pub concurrency: u32,
    pub prefetch: u32,
    #[schema(required)]
    pub rate_per_second: Option<u32>,
    pub enabled: bool,
    pub paused: bool,
    /// Where senders of a signed webhook send to.
    #[schema(required)]
    pub endpoint: Option<String>,
    /// When a source with these settings loses messages.
    #[schema(required)]
    pub loss_warning: Option<&'static str>,
    pub status: SourceStatus,
    #[schema(required)]
    pub health: Option<SourceCounters>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Inputs {
    /// For `If-Match`. It counts changes of the whole set.
    pub version: i64,
    pub smtp: bool,
    pub rest: bool,
    /// Those that the caller may see.
    pub sources: Vec<Source>,
}

impl Source {
    fn new(record: SourceRecord, health: Option<SourceHealth>) -> Self {
        let status = match &health {
            _ if !record.enabled => SourceStatus::Disabled,
            _ if record.paused => SourceStatus::Paused,
            None => SourceStatus::Starting,
            Some(health) => match health.state {
                SourceState::Connecting => SourceStatus::Connecting,
                SourceState::Running => SourceStatus::Running,
                SourceState::Paused => SourceStatus::Paused,
                SourceState::Waiting => SourceStatus::Waiting,
                SourceState::Failing => SourceStatus::Failing,
                SourceState::Stopped => SourceStatus::Stopped,
            },
        };
        let form = SourceForm::find(&record.kind);
        let loss_warning = form.and_then(|form| form.loss_warning(&record.settings));
        let is_webhook = record.kind == "webhook";
        let mut settings = record.settings;
        let is_internal = settings.remove(ALLOW_INTERNAL).is_some();
        Self {
            endpoint: is_webhook.then(|| format!("/v1/sources/{}/messages", record.id)),
            id: record.id.to_string(),
            workspace_id: record.tenant.workspace.to_string(),
            project_id: record.tenant.project.to_string(),
            environment: record.tenant.environment,
            kind: record.kind,
            name: record.name.as_str().to_owned(),
            settings: Value::Object(settings),
            secrets_set: record.secrets_set,
            allow_internal_destination: is_internal,
            senders: record.senders.into_iter().map(String::from).collect(),
            null_sender: record.null_sender,
            classes: record.classes.into_iter().collect(),
            max_size: record.max_size,
            max_recipients: record.max_recipients,
            concurrency: record.concurrency,
            prefetch: record.prefetch,
            rate_per_second: record.rate_per_second.map(std::num::NonZeroU32::get),
            enabled: record.enabled,
            paused: record.paused,
            loss_warning,
            status,
            health: health.map(|health| SourceCounters {
                since: time(health.since),
                problem: health.problem,
                lag: health.lag,
                in_flight: health.in_flight,
                accepted: health.accepted,
                duplicates: health.duplicates,
                refused: health.refused,
                retried: health.retried,
                last_accepted_at: health.last_accepted_at.map(time),
                lost: health.loss.map(|loss| loss.counted),
            }),
        }
    }
}

impl Inputs {
    /// `health` is in the order of the sources.
    pub fn new(set: InputSet, health: Vec<Option<SourceHealth>>) -> Self {
        let sources = set.sources.into_iter().zip(health);
        Self {
            version: set.version,
            smtp: set.smtp,
            rest: set.rest,
            sources: sources
                .map(|(one, health)| Source::new(one, health))
                .collect(),
        }
    }
}

/// A message that was refused, whose source has no place for such ones. Nothing of its content is kept.
#[derive(Debug, Serialize, ToSchema)]
pub struct QuarantineEntry {
    pub id: String,
    pub source_id: String,
    pub source_name: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    pub code: &'static str,
    pub reason: String,
    pub size_bytes: u64,
    pub at: String,
}

impl From<QuarantinedMessage> for QuarantineEntry {
    fn from(message: QuarantinedMessage) -> Self {
        Self {
            id: message.id.to_string(),
            source_id: message.source.to_string(),
            source_name: message.source_name,
            project_id: message.tenant.project.to_string(),
            environment: message.tenant.environment,
            code: message.code.as_str(),
            reason: message.reason,
            size_bytes: message.size,
            at: time(message.at),
        }
    }
}
