//! Settings that change while the gateways run. The rules for their values are in
//! [`mailculvert_domain::settings`]. Every change makes a new version, and going back does too.

use std::sync::{Arc, PoisonError, RwLock};

use mailculvert_domain::{
    error::ErrorCode,
    permission::Scope,
    settings::{SettingProblem, Settings},
    time::Timestamp,
};
use serde_json::{Map, Value, json};

use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, FieldError, Proof, RECENT, Refusal, right},
    operate::{Difference, Reason, difference},
    ports::Entropy,
};

/// What counts in this process now. Whoever uses a value reads it here each time. Clones share it.
#[derive(Clone, Debug, Default)]
pub struct LiveSettings(Arc<RwLock<Arc<Settings>>>);

impl From<Settings> for LiveSettings {
    fn from(settings: Settings) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(settings))))
    }
}

impl LiveSettings {
    pub fn get(&self) -> Arc<Settings> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn set(&self, settings: Settings) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(settings);
    }
}

// Start-up configuration ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupSource {
    Default,
    File,
    Variable,
}

/// What it takes to change a value that only counts at the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupChange {
    Restart,
    /// In Docker the published port has to follow as well.
    RestartAndPorts,
}

/// One key of the configuration of this gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupSetting {
    pub key: &'static str,
    /// `None` when it is not set. A secret is never here, only the word `set`.
    pub value: Option<String>,
    pub source: StartupSource,
    pub change: StartupChange,
}

/// The configuration of this gateway. Two of its keys go before the stored settings: they get a machine
/// going again whose stored value does not fit it.
#[derive(Clone, Debug, Default)]
pub struct Startup {
    pub settings: Vec<StartupSetting>,
    pub workers: Option<u32>,
    pub disk_reserve_mb: Option<u32>,
}

/// A stored setting that a start-up key of this gateway overrides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub path: &'static str,
    pub value: u32,
    pub key: &'static str,
}

impl Startup {
    pub fn pinned(&self) -> Vec<Pinned> {
        let pin = |path, key, value: Option<u32>| value.map(|value| Pinned { path, value, key });
        let workers = pin("delivery.workers", "workers", self.workers);
        let reserve = pin(
            "delivery.disk_reserve_mb",
            "disk_reserve_mb",
            self.disk_reserve_mb,
        );
        workers.into_iter().chain(reserve).collect()
    }

    /// The stored settings as they count in this gateway.
    pub fn apply(&self, mut stored: Settings) -> Settings {
        let delivery = &mut stored.delivery;
        delivery.workers = self.workers.unwrap_or(delivery.workers);
        delivery.disk_reserve_mb = self.disk_reserve_mb.unwrap_or(delivery.disk_reserve_mb);
        stored
    }
}

// Port ------------------------------------------------------------------------------------

/// Version 0 are the defaults, which nobody has changed yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredSettings {
    pub version: i64,
    pub settings: Settings,
    pub changed_by: Option<String>,
    pub changed_at: Option<Timestamp>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct NewSettings {
    /// The version that the change is based on.
    pub based_on: i64,
    pub settings: Settings,
    pub changed_by: String,
    pub reason: Reason,
    pub now: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectKind {
    BodiesDeleted,
    MessagesDeleted,
    QuarantineDeleted,
    SignInsDeleted,
    AuditEntriesDeleted,
    SessionsEnded,
}

/// What a set of settings does to what is there now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Effect {
    pub kind: EffectKind,
    pub count: u64,
}

pub trait SettingsStore: Send + Sync + 'static {
    fn settings(&self) -> Reading<'_, StoredSettings>;
    fn settings_version(&self, version: i64) -> Reading<'_, Option<StoredSettings>>;
    /// Newest first.
    fn settings_versions(
        &self,
        before: Option<i64>,
        limit: u32,
    ) -> Reading<'_, Vec<StoredSettings>>;
    /// `Stale` unless `based_on` is the latest version.
    fn save_settings(&self, new: NewSettings, audit: AuditEntry) -> Changing<'_, StoredSettings>;
    /// Counts with the conditions that the clean-up deletes by. Leaves out what is zero.
    fn effects<'a>(&'a self, settings: &'a Settings, now: Timestamp) -> Reading<'a, Vec<Effect>>;
    /// Whether the database takes a message of this size in one statement.
    fn takes_body_of(&self, bytes: u64) -> Reading<'_, bool>;
}

// Use cases -------------------------------------------------------------------------------

/// What somebody wants the settings to become.
pub enum SettingsChange {
    /// Only what is named, in the form of the document. `null` is a value.
    Values(Map<String, Value>),
    /// The settings of an earlier version, 0 for the defaults.
    Version(i64),
}

#[derive(Debug)]
pub struct SettingsPreview {
    pub differences: Vec<Difference>,
    pub effects: Vec<Effect>,
}

/// All that is wrong with a complete set.
pub(crate) async fn check<S: SettingsStore + ?Sized>(
    store: &S,
    wanted: &Settings,
    now: &Settings,
) -> Result<Vec<FieldError>, Refusal> {
    let errors = wanted.problems().into_iter().map(FieldError::from);
    let mut errors: Vec<_> = errors.collect();
    let size = wanted.delivery.max_message_bytes;
    if errors.is_empty()
        && size > now.delivery.max_message_bytes
        && !store.takes_body_of(size).await?
    {
        errors.push(FieldError::new(
            "delivery.max_message_bytes",
            "above_database",
            "The database takes no statement of this size. Raise max_allowed_packet first.",
        ));
    }
    Ok(errors)
}

pub struct SettingsControl {
    store: Arc<dyn SettingsStore>,
    startup: Startup,
    entropy: Arc<dyn Entropy>,
}

type Allowed<'a> = Proof<'a, right::SettingsManage>;

impl SettingsControl {
    pub fn new(store: Arc<dyn SettingsStore>, startup: Startup, entropy: Arc<dyn Entropy>) -> Self {
        Self {
            store,
            startup,
            entropy,
        }
    }

    pub async fn current(&self, _: &Allowed<'_>) -> Result<StoredSettings, Refusal> {
        Ok(self.store.settings().await?)
    }

    pub const fn startup(&self, _: &Allowed<'_>) -> &Startup {
        &self.startup
    }

    /// Each with what it changed. Newest first.
    pub async fn versions(
        &self,
        _: &Allowed<'_>,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<(StoredSettings, Vec<Difference>)>, Refusal> {
        let found = self.store.settings_versions(before, limit).await?;
        let mut versions = Vec::with_capacity(found.len());
        let mut found = found.into_iter().peekable();
        while let Some(version) = found.next() {
            let older = match found.peek() {
                Some(older) => older.settings.clone(),
                None => self.version(version.version - 1).await?.settings,
            };
            let differences = compare(&older, &version.settings);
            versions.push((version, differences));
        }
        Ok(versions)
    }

    async fn version(&self, version: i64) -> Result<StoredSettings, Refusal> {
        let found = self.store.settings_version(version).await?;
        found.ok_or(ErrorCode::NotFound.into())
    }

    async fn wanted(&self, change: SettingsChange, now: &Settings) -> Result<Settings, Refusal> {
        let wanted = match change {
            SettingsChange::Values(values) => merge(now, &values)?,
            SettingsChange::Version(version) => self.version(version).await?.settings,
        };
        let errors = check(&*self.store, &wanted, now).await?;
        if errors.is_empty() {
            Ok(wanted)
        } else {
            Err(Refusal::Invalid(errors))
        }
    }

    /// What a change would do now. Changes nothing.
    pub async fn preview(
        &self,
        proof: &Allowed<'_>,
        change: SettingsChange,
    ) -> Result<SettingsPreview, Refusal> {
        let now = self.store.settings().await?.settings;
        let wanted = self.wanted(change, &now).await?;
        Ok(SettingsPreview {
            differences: compare(&now, &wanted),
            effects: self.store.effects(&wanted, proof.caller().now()).await?,
        })
    }

    /// Every gateway uses them within seconds.
    pub async fn change(
        &self,
        proof: &Allowed<'_>,
        based_on: i64,
        change: SettingsChange,
        reason: Reason,
    ) -> Result<StoredSettings, Refusal> {
        let caller = proof.caller();
        // It can delete what nobody brings back.
        caller.verified_within(RECENT)?;
        let before = self.store.settings().await?;
        if before.version != based_on {
            return Err(Refusal::Stale);
        }
        let settings = self.wanted(change, &before.settings).await?;
        let differences = compare(&before.settings, &settings);
        if differences.is_empty() {
            let message = "This changes nothing.";
            let error = FieldError::new("changes", "no_change", message);
            return Err(Refusal::Invalid(vec![error]));
        }
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            Scope::Instance,
            "settings.change",
            format!("settings/{}", based_on + 1),
            summary(&differences, &reason),
        );
        let new = NewSettings {
            based_on,
            settings,
            changed_by: caller.principal().to_string(),
            reason,
            now: caller.now(),
        };
        let saved = self.store.save_settings(new, audit).await?;
        tracing::info!(event = "settings.changed", version = saved.version);
        Ok(saved)
    }
}

/// Before and after for the audit trail: only what differs.
pub(crate) fn summary(
    differences: &[Difference],
    reason: &Reason,
) -> (Option<Value>, Option<Value>) {
    let side = |value: fn(&Difference) -> &Option<Value>| {
        let values = differences
            .iter()
            .map(|d| (d.path.clone(), value(d).clone().unwrap_or_default()));
        values.collect::<Map<_, _>>()
    };
    let after = json!({ "values": side(|d| &d.after), "reason": reason });
    (Some(side(|d| &d.before).into()), Some(after))
}

pub(crate) fn compare(before: &Settings, after: &Settings) -> Vec<Difference> {
    difference(&document(before), &document(after))
}

fn document(settings: &Settings) -> Value {
    // Numbers and texts only, which always have a JSON form.
    serde_json::to_value(settings).unwrap_or_default()
}

impl From<SettingProblem> for FieldError {
    fn from(problem: SettingProblem) -> Self {
        Self::new(problem.path, problem.code, problem.message)
    }
}

/// Puts single values into the settings. Each one is tried alone, so that the answer names all that are wrong.
fn merge(now: &Settings, values: &Map<String, Value>) -> Result<Settings, Refusal> {
    let (before, mut after) = (document(now), document(now));
    let mut errors = Vec::new();
    for (section, values) in values {
        let Some(values) = values.as_object().filter(|_| before.get(section).is_some()) else {
            errors.push(FieldError::new(
                "changes",
                "unknown_field",
                "This has the sections retention, delivery, smtp and dashboard.",
            ));
            continue;
        };
        for (name, value) in values {
            if before[section].get(name).is_none() {
                // The name comes from the client, so it is not repeated.
                let message = "There is a setting that does not exist.";
                errors.push(FieldError::new(section.clone(), "unknown_field", message));
                continue;
            }
            let mut tried = before.clone();
            tried[section][name] = value.clone();
            if serde_json::from_value::<Settings>(tried).is_ok() {
                after[section][name] = value.clone();
            } else {
                let path = format!("{section}.{name}");
                errors.push(FieldError::new(path, "invalid", "This value does not fit."));
            }
        }
    }
    if !errors.is_empty() {
        return Err(Refusal::Invalid(errors));
    }
    serde_json::from_value(after).map_err(|_| ErrorCode::Internal.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(result: Result<Settings, Refusal>) -> Vec<String> {
        match result {
            Err(Refusal::Invalid(errors)) => errors.into_iter().map(|e| e.path).collect(),
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn only_named_values_change_and_every_wrong_one_is_named() {
        let now = Settings::default();
        let merged = |values: Value| merge(&now, values.as_object().unwrap());
        let changed = merged(json!({ "retention": { "body_days": 7, "audit_days": null } }));
        let changed = changed.unwrap();
        assert_eq!(changed.retention.body_days, 7);
        assert_eq!(changed.retention.audit_days, None);
        assert_eq!(changed.delivery, now.delivery);
        let wrong = json!({
            "retention": { "body_days": -1, "log_days": "x", "canary": 1 },
            "dashboard": { "time_zone": "Mars/Base" },
            "canary": {},
        });
        let mut wrong = paths(merged(wrong));
        wrong.sort();
        let expected = [
            "changes",
            "dashboard.time_zone",
            "retention",
            "retention.body_days",
            "retention.log_days",
        ];
        assert_eq!(wrong, expected);
    }

    #[test]
    fn a_start_up_key_goes_before_the_stored_value() {
        let startup = Startup {
            workers: Some(4),
            ..Startup::default()
        };
        let live = startup.apply(Settings::default());
        assert_eq!(live.delivery.workers, 4);
        assert_eq!(live.delivery.disk_reserve_mb, 512);
        let pinned = startup.pinned();
        assert_eq!(pinned.len(), 1);
        assert_eq!(
            (pinned[0].path, pinned[0].key),
            ("delivery.workers", "workers")
        );
    }
}
