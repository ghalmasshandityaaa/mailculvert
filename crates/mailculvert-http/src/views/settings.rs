//! Settings, the start-up configuration, and the file with the configuration.

use mailculvert_app::{
    configuration::{ImportPlan, Planned, PlannedAction, PlannedKind},
    settings::{
        Effect, EffectKind, SettingsPreview, Startup, StartupChange, StartupSource, StoredSettings,
    },
};
use mailculvert_domain::settings::Settings;
use serde::Serialize;
use utoipa::ToSchema;

use super::{operate::PolicyDifference, time};

#[derive(Debug, Serialize, ToSchema)]
pub struct RetentionSettings {
    pub body_days: u32,
    pub history_days: u32,
    pub quarantine_days: u32,
    pub sign_in_days: u32,
    pub log_days: u32,
    /// Null keeps the audit trail for ever.
    #[schema(required)]
    pub audit_days: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DeliverySettings {
    pub workers: u32,
    pub attempt_timeout_seconds: u32,
    pub connect_timeout_seconds: u32,
    /// For routing policies that name none. So is the next one.
    pub default_max_attempts: u32,
    pub default_max_elapsed_seconds: u32,
    pub max_message_bytes: u64,
    /// 0 turns the check off.
    pub disk_reserve_mb: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SmtpSettings {
    pub max_sessions: u32,
    pub max_sessions_per_address: u32,
    pub sign_in_timeout_seconds: u32,
    pub command_timeout_seconds: u32,
    pub data_timeout_seconds: u32,
    pub message_timeout_seconds: u32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DashboardSettings {
    pub session_idle_minutes: u32,
    pub session_hours: u32,
    /// Such as `Asia/Jakarta`. Only for showing times.
    pub time_zone: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsDocument {
    pub retention: RetentionSettings,
    pub delivery: DeliverySettings,
    pub smtp: SmtpSettings,
    pub dashboard: DashboardSettings,
}

impl From<&Settings> for SettingsDocument {
    fn from(settings: &Settings) -> Self {
        let Settings {
            retention,
            delivery,
            smtp,
            dashboard,
        } = settings;
        Self {
            retention: RetentionSettings {
                body_days: retention.body_days,
                history_days: retention.history_days,
                quarantine_days: retention.quarantine_days,
                sign_in_days: retention.sign_in_days,
                log_days: retention.log_days,
                audit_days: retention.audit_days,
            },
            delivery: DeliverySettings {
                workers: delivery.workers,
                attempt_timeout_seconds: delivery.attempt_timeout_seconds,
                connect_timeout_seconds: delivery.connect_timeout_seconds,
                default_max_attempts: delivery.default_max_attempts.get(),
                default_max_elapsed_seconds: delivery.default_max_elapsed_seconds.get(),
                max_message_bytes: delivery.max_message_bytes,
                disk_reserve_mb: delivery.disk_reserve_mb,
            },
            smtp: SmtpSettings {
                max_sessions: smtp.max_sessions,
                max_sessions_per_address: smtp.max_sessions_per_address,
                sign_in_timeout_seconds: smtp.sign_in_timeout_seconds,
                command_timeout_seconds: smtp.command_timeout_seconds,
                data_timeout_seconds: smtp.data_timeout_seconds,
                message_timeout_seconds: smtp.message_timeout_seconds,
            },
            dashboard: DashboardSettings {
                session_idle_minutes: dashboard.session_idle_minutes,
                session_hours: dashboard.session_hours,
                time_zone: dashboard.time_zone.as_str().to_owned(),
            },
        }
    }
}

/// A stored setting that a start-up key of this gateway goes before.
#[derive(Debug, Serialize, ToSchema)]
pub struct PinnedSetting {
    /// Such as `delivery.workers`.
    pub path: &'static str,
    /// What counts in this gateway.
    pub value: u32,
    /// The start-up key.
    pub key: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CurrentSettings {
    /// For `If-Match`. 0 while these are the defaults.
    pub version: i64,
    pub settings: SettingsDocument,
    /// A user or service account. Null for the defaults.
    #[schema(required)]
    pub changed_by: Option<String>,
    #[schema(required)]
    pub changed_at: Option<String>,
    #[schema(required)]
    pub reason: Option<String>,
    pub pinned: Vec<PinnedSetting>,
}

impl CurrentSettings {
    pub fn new(stored: StoredSettings, startup: &Startup) -> Self {
        let pinned = startup.pinned().into_iter().map(|pinned| PinnedSetting {
            path: pinned.path,
            value: pinned.value,
            key: pinned.key,
        });
        Self {
            version: stored.version,
            settings: (&stored.settings).into(),
            changed_by: stored.changed_by,
            changed_at: stored.changed_at.map(time),
            reason: stored.reason,
            pinned: pinned.collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsVersion {
    pub version: i64,
    pub settings: SettingsDocument,
    pub changed_by: String,
    #[schema(required)]
    pub changed_at: Option<String>,
    pub reason: String,
    /// Against the version before.
    pub differences: Vec<PolicyDifference>,
}

impl From<(StoredSettings, Vec<mailculvert_app::operate::Difference>)> for SettingsVersion {
    fn from(
        (stored, differences): (StoredSettings, Vec<mailculvert_app::operate::Difference>),
    ) -> Self {
        Self {
            version: stored.version,
            settings: (&stored.settings).into(),
            changed_by: stored.changed_by.unwrap_or_default(),
            changed_at: stored.changed_at.map(time),
            reason: stored.reason.unwrap_or_default(),
            differences: differences.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EffectName {
    BodiesDeleted,
    MessagesDeleted,
    QuarantineDeleted,
    SignInsDeleted,
    AuditEntriesDeleted,
    SessionsEnded,
}

/// Of what is there now, and would go within the hour.
#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsEffect {
    pub kind: EffectName,
    pub count: u64,
}

impl From<Effect> for SettingsEffect {
    fn from(effect: Effect) -> Self {
        Self {
            kind: match effect.kind {
                EffectKind::BodiesDeleted => EffectName::BodiesDeleted,
                EffectKind::MessagesDeleted => EffectName::MessagesDeleted,
                EffectKind::QuarantineDeleted => EffectName::QuarantineDeleted,
                EffectKind::SignInsDeleted => EffectName::SignInsDeleted,
                EffectKind::AuditEntriesDeleted => EffectName::AuditEntriesDeleted,
                EffectKind::SessionsEnded => EffectName::SessionsEnded,
            },
            count: effect.count,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SettingsEffects {
    pub differences: Vec<PolicyDifference>,
    /// Without what nothing happens to.
    pub effects: Vec<SettingsEffect>,
}

impl From<SettingsPreview> for SettingsEffects {
    fn from(preview: SettingsPreview) -> Self {
        Self {
            differences: preview.differences.into_iter().map(Into::into).collect(),
            effects: preview.effects.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartupSourceName {
    Default,
    File,
    Variable,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StartupChangeName {
    Restart,
    /// In Docker the published port has to follow as well.
    RestartAndPorts,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StartupValue {
    pub key: &'static str,
    /// Null when it is not set. `set` for what is not shown, such as a database address.
    #[schema(required)]
    pub value: Option<String>,
    pub source: StartupSourceName,
    pub change: StartupChangeName,
}

impl From<&mailculvert_app::settings::StartupSetting> for StartupValue {
    fn from(setting: &mailculvert_app::settings::StartupSetting) -> Self {
        Self {
            key: setting.key,
            value: setting.value.clone(),
            source: match setting.source {
                StartupSource::Default => StartupSourceName::Default,
                StartupSource::File => StartupSourceName::File,
                StartupSource::Variable => StartupSourceName::Variable,
            },
            change: match setting.change {
                StartupChange::Restart => StartupChangeName::Restart,
                StartupChange::RestartAndPorts => StartupChangeName::RestartAndPorts,
            },
        }
    }
}

// Import ----------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportedKind {
    Settings,
    Account,
    Policy,
    Limit,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportAction {
    Create,
    Change,
    /// It is here already. An account stays as it is, also when it differs.
    Keep,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImportItem {
    pub kind: ImportedKind,
    pub action: ImportAction,
    /// What it is or belongs to, such as `Shop / Main relay`. Empty for the settings.
    pub name: String,
    pub differences: Vec<PolicyDifference>,
}

impl From<Planned> for ImportItem {
    fn from(item: Planned) -> Self {
        Self {
            kind: match item.kind {
                PlannedKind::Settings => ImportedKind::Settings,
                PlannedKind::Account => ImportedKind::Account,
                PlannedKind::Policy => ImportedKind::Policy,
                PlannedKind::Limit => ImportedKind::Limit,
            },
            action: match item.action {
                PlannedAction::Create => ImportAction::Create,
                PlannedAction::Change => ImportAction::Change,
                PlannedAction::Keep => ImportAction::Keep,
            },
            name: item.name,
            differences: item.differences.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImportedConfiguration {
    /// Stands for the file and for what is here. The import wants the one of its preview.
    pub fingerprint: String,
    pub items: Vec<ImportItem>,
    /// What the settings of the file do.
    pub effects: Vec<SettingsEffect>,
}

impl From<ImportPlan> for ImportedConfiguration {
    fn from(plan: ImportPlan) -> Self {
        Self {
            fingerprint: plan.fingerprint,
            items: plan.items.into_iter().map(Into::into).collect(),
            effects: plan.effects.into_iter().map(Into::into).collect(),
        }
    }
}
