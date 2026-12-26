//! Backups, and what is left to decide after a restore. `docs/backup.md` is for operators.

use std::{sync::Arc, time::Duration};

use mailculvert_domain::{
    error::ErrorCode,
    id::{BackupId, InstallationId},
    permission::Scope,
    time::Timestamp,
};
use serde_json::json;

use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, FieldError, Proof, RECENT, Refusal, random, right},
    operate::Reason,
    ports::Entropy,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupSettings {
    /// `None` makes backups only on request.
    pub every_hours: Option<u32>,
    /// How many files stay.
    pub keep: u32,
    pub version: i64,
}

#[derive(Clone, Debug)]
pub struct BackupRecord {
    pub id: BackupId,
    /// `schedule`, `request`, `command` or `upgrade`.
    pub cause: String,
    /// `running`, `done` or `failed`.
    pub state: String,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    /// `None` also when retention has removed it.
    pub file: Option<String>,
    pub bytes: Option<u64>,
    pub messages: Option<u64>,
    /// Bodies that the gateway itself did not have any more.
    pub bodies_missing: Option<u64>,
    /// The master key that opens the file.
    pub key_version: Option<u32>,
    pub problem: Option<String>,
}

/// What an alert needs to know.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupHealth {
    pub last_done_at: Option<Timestamp>,
    /// The latest attempt failed, for this reason.
    pub failed: Option<String>,
    /// There is a schedule, and the last good backup is older than it allows.
    pub overdue: bool,
}

impl BackupHealth {
    /// `records` are the newest first.
    pub fn new(settings: &BackupSettings, records: &[BackupRecord], now: Timestamp) -> Self {
        let done = records.iter().find(|record| record.state == "done");
        let last_done_at = done.and_then(|record| record.finished_at);
        let ended = records.iter().find(|record| record.state != "running");
        let failed = ended.filter(|record| record.state == "failed");
        // Half a period more, for a backup that takes long or is tried again.
        let overdue = settings.every_hours.is_some_and(|hours| {
            let allowed = Duration::from_secs(u64::from(hours) * 5400);
            let since = last_done_at.or(records.last().map(|first| first.started_at));
            since.is_some_and(|since| now.since(since) > allowed)
        });
        Self {
            last_done_at,
            failed: failed.map(|record| record.problem.clone().unwrap_or_default()),
            overdue,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BackupOverview {
    pub settings: BackupSettings,
    /// On the server that answers.
    pub directory: String,
    pub health: BackupHealth,
    /// Newest first.
    pub backups: Vec<BackupRecord>,
}

/// Mail that was not finished when the backup was made. It may have been sent since.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UndecidedMail {
    /// Paused by the restore. A release sends them, a cancellation ends them.
    pub paused: u64,
    /// Paused by an operator before the backup. They stay as they are.
    pub paused_before: u64,
    /// The outcome was unknown already. Each needs its own decision.
    pub held: u64,
}

#[derive(Clone, Debug)]
pub struct Restoration {
    pub id: InstallationId,
    pub backup_at: Timestamp,
    pub restored_at: Timestamp,
    pub quotas_marked_at: Option<Timestamp>,
    pub decided_at: Option<Timestamp>,
    pub undecided: UndecidedMail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoredMail {
    /// Send it. Whatever was sent after the backup is sent a second time.
    Release,
    Cancel,
}

pub trait BackupStore: Send + Sync + 'static {
    fn overview(&self, now: Timestamp) -> Reading<'_, BackupOverview>;
    /// `Stale` when the settings have another version by now.
    fn change_settings(&self, settings: BackupSettings, audit: AuditEntry) -> Changing<'_, ()>;
    /// Starts a backup and returns at once. `Duplicate` while one is running.
    fn request(&self, id: BackupId, now: Timestamp, audit: AuditEntry) -> Changing<'_, ()>;
    /// `None` when this installation was never restored.
    fn restoration(&self) -> Reading<'_, Option<Restoration>>;
    /// For every message that the restore paused. Returns how many.
    fn decide_restored(
        &self,
        what: RestoredMail,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, u64>;
    /// Uses up the current window of every limit that is enforced. Returns how many limits.
    fn mark_quotas_used(&self, now: Timestamp, audit: AuditEntry) -> Changing<'_, u64>;
}

pub struct Backups {
    store: Arc<dyn BackupStore>,
    entropy: Arc<dyn Entropy>,
}

type Allowed<'a> = Proof<'a, right::BackupManage>;

impl Backups {
    pub fn new(store: Arc<dyn BackupStore>, entropy: Arc<dyn Entropy>) -> Self {
        Self { store, entropy }
    }

    pub async fn overview(&self, proof: Allowed<'_>) -> Result<BackupOverview, Refusal> {
        Ok(self.store.overview(proof.caller().now()).await?)
    }

    pub async fn change_settings(
        &self,
        proof: Allowed<'_>,
        settings: BackupSettings,
    ) -> Result<BackupOverview, Refusal> {
        let mut errors = Vec::new();
        if settings
            .every_hours
            .is_some_and(|hours| !(1..=24 * 31).contains(&hours))
        {
            let message = "This must be from 1 hour to 31 days, or null.";
            errors.push(FieldError::new("every_hours", "out_of_range", message));
        }
        if !(1..=1000).contains(&settings.keep) {
            let message = "This must be from 1 to 1000.";
            errors.push(FieldError::new("keep", "out_of_range", message));
        }
        if !errors.is_empty() {
            return Err(Refusal::Invalid(errors));
        }
        let after = json!({ "every_hours": settings.every_hours, "keep": settings.keep });
        let audit = self.audit(&proof, "backup.settings", "backup".to_owned(), Some(after));
        self.store.change_settings(settings, audit).await?;
        self.overview(proof).await
    }

    pub async fn request(&self, proof: Allowed<'_>) -> Result<BackupId, Refusal> {
        let now = proof.caller().now();
        let id = BackupId::new(now, random(&*self.entropy));
        let audit = self.audit(&proof, "backup.create", id.to_string(), None);
        self.store.request(id, now, audit).await?;
        Ok(id)
    }

    pub async fn restoration(&self, _: Allowed<'_>) -> Result<Option<Restoration>, Refusal> {
        Ok(self.store.restoration().await?)
    }

    /// `acknowledged` says that the caller knows that a release can send mail a second time.
    pub async fn decide_restored(
        &self,
        proof: Allowed<'_>,
        what: RestoredMail,
        acknowledged: bool,
        reason: Reason,
    ) -> Result<u64, Refusal> {
        proof.caller().verified_within(RECENT)?;
        if what == RestoredMail::Release && !acknowledged {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "acknowledge_duplicate_risk",
                "required",
                "Mail that was sent after the backup is sent again. Confirm that with true.",
            )]));
        }
        let restoration = self.store.restoration().await?.ok_or(ErrorCode::NotFound)?;
        let action = match what {
            RestoredMail::Release => "backup.release_restored",
            RestoredMail::Cancel => "backup.cancel_restored",
        };
        let after = json!({ "messages": restoration.undecided.paused, "reason": reason });
        let audit = self.audit(&proof, action, restoration.id.to_string(), Some(after));
        let decided = self
            .store
            .decide_restored(what, proof.caller().now(), audit);
        Ok(decided.await?)
    }

    pub async fn mark_quotas_used(
        &self,
        proof: Allowed<'_>,
        reason: Reason,
    ) -> Result<u64, Refusal> {
        let restoration = self.store.restoration().await?.ok_or(ErrorCode::NotFound)?;
        let after = json!({ "reason": reason });
        let id = restoration.id.to_string();
        let audit = self.audit(&proof, "backup.mark_quotas_used", id, Some(after));
        let marked = self.store.mark_quotas_used(proof.caller().now(), audit);
        Ok(marked.await?)
    }

    fn audit(
        &self,
        proof: &Allowed<'_>,
        action: &'static str,
        resource: String,
        after: Option<serde_json::Value>,
    ) -> AuditEntry {
        let (caller, change) = (proof.caller(), (None, after));
        AuditEntry::by(
            caller,
            &*self.entropy,
            Scope::Instance,
            action,
            resource,
            change,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3_600_000_000;

    fn record(state: &str, hour: i64) -> BackupRecord {
        BackupRecord {
            id: BackupId::new(Timestamp::from_micros(0), [1; 10]),
            cause: "schedule".to_owned(),
            state: state.to_owned(),
            started_at: Timestamp::from_micros(hour * HOUR),
            finished_at: (state != "running").then_some(Timestamp::from_micros(hour * HOUR)),
            file: None,
            bytes: None,
            messages: None,
            bodies_missing: None,
            key_version: None,
            problem: (state == "failed").then(|| "disk_full".to_owned()),
        }
    }

    #[test]
    fn health_tells_failed_and_overdue_apart() {
        let settings = BackupSettings {
            every_hours: Some(24),
            keep: 7,
            version: 1,
        };
        let health = |records: &[BackupRecord], hour: i64| {
            let health = BackupHealth::new(&settings, records, Timestamp::from_micros(hour * HOUR));
            (health.failed.is_some(), health.overdue)
        };
        assert_eq!(
            health(&[], 1000),
            (false, false),
            "the first one comes at once"
        );
        assert_eq!(health(&[record("done", 0)], 36), (false, false));
        assert_eq!(health(&[record("done", 0)], 37), (false, true));
        let failing = [
            record("running", 30),
            record("failed", 25),
            record("done", 1),
        ];
        assert_eq!(health(&failing, 30), (true, false));
        assert_eq!(health(&failing, 38), (true, true));
        assert_eq!(
            health(&[record("failed", 0)], 40),
            (true, true),
            "never one"
        );
        let manual = BackupSettings {
            every_hours: None,
            ..settings
        };
        let late = Timestamp::from_micros(1000 * HOUR);
        assert!(!BackupHealth::new(&manual, &[record("done", 0)], late).overdue);
    }
}
