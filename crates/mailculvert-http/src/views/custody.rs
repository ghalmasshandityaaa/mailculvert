//! What administrators see of storage, backups and keys.

use std::collections::BTreeMap;

use mailculvert_app::{backup, keys, storage};
use serde::Serialize;
use utoipa::ToSchema;

use super::time;

/// Something that goes on by itself.
#[derive(Debug, Serialize, ToSchema)]
pub struct Started {
    pub id: String,
}

// Storage -------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StorageMoveState {
    Copying,
    Ready,
    Draining,
    Finishing,
    Done,
    Failed,
    Cancelled,
    Undone,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StorageMove {
    pub id: String,
    pub state: StorageMoveState,
    /// Names of the databases, without a secret.
    pub source: String,
    pub target: String,
    pub started_by: String,
    pub started_at: String,
    /// Somebody asked for the switch.
    #[schema(required)]
    pub switch_requested_at: Option<String>,
    #[schema(required)]
    pub switched_at: Option<String>,
    #[schema(required)]
    pub finished_at: Option<String>,
    /// When the data in the database that this move left was deleted.
    #[schema(required)]
    pub source_deleted_at: Option<String>,
    pub rows_total: u64,
    /// Of the round that runs. Every round compares all rows.
    pub rows_done: u64,
    /// How long nothing will be accepted, measured with this database.
    #[schema(required)]
    pub expected_pause_ms: Option<u64>,
    #[schema(required)]
    pub pause_started_at: Option<String>,
    #[schema(required)]
    pub pause_ms: Option<u64>,
    /// Why it failed, or why a pause was given up.
    #[schema(required)]
    pub problem: Option<String>,
    /// Rows, states, quota units and the end of the audit chain, equal on both sides at the switch.
    #[schema(required)]
    pub verified: Option<BTreeMap<String, u64>>,
    /// Bodies that the old database had lost before.
    #[schema(required)]
    pub bodies_missing: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Storage {
    /// The database in use, without a secret.
    pub active: String,
    /// False when the configuration names a database that only points to this one.
    pub is_configured: bool,
    /// Newest first.
    pub moves: Vec<StorageMove>,
}

fn millis(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl From<storage::MoveRecord> for StorageMove {
    fn from(record: storage::MoveRecord) -> Self {
        use storage::MoveState as State;
        let report = record.report.unwrap_or_default();
        let sums = report["sums"].as_object().map(|sums| {
            let numbers = sums.iter();
            let numbers = numbers.filter_map(|(name, n)| Some((name.clone(), n.as_u64()?)));
            numbers.collect()
        });
        Self {
            id: record.id.to_string(),
            state: match record.state {
                State::Copying => StorageMoveState::Copying,
                State::Ready => StorageMoveState::Ready,
                State::Draining => StorageMoveState::Draining,
                State::Finishing => StorageMoveState::Finishing,
                State::Done => StorageMoveState::Done,
                State::Failed => StorageMoveState::Failed,
                State::Cancelled => StorageMoveState::Cancelled,
                State::Undone => StorageMoveState::Undone,
            },
            source: record.source,
            target: record.target,
            started_by: record.started_by,
            started_at: time(record.started_at),
            switch_requested_at: record.confirmed_at.map(time),
            switched_at: record.switched_at.map(time),
            finished_at: record.finished_at.map(time),
            source_deleted_at: record.source_deleted_at.map(time),
            rows_total: record.rows_total,
            rows_done: record.rows_done,
            expected_pause_ms: record.pause_expected.map(millis),
            pause_started_at: record.pause_started_at.map(time),
            pause_ms: record.pause.map(millis),
            problem: record.problem,
            verified: sums,
            bodies_missing: report["bodies_missing"].as_u64(),
        }
    }
}

impl From<storage::StorageStatus> for Storage {
    fn from(status: storage::StorageStatus) -> Self {
        Self {
            active: status.active,
            is_configured: status.is_configured,
            moves: status.moves.into_iter().map(Into::into).collect(),
        }
    }
}

// Backups -------------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct Backup {
    pub id: String,
    /// `schedule`, `request`, `command` or `upgrade`.
    pub cause: String,
    /// `running`, `done` or `failed`.
    pub state: String,
    pub started_at: String,
    #[schema(required)]
    pub finished_at: Option<String>,
    /// Null also when retention has removed it.
    #[schema(required)]
    pub file: Option<String>,
    #[schema(required)]
    pub bytes: Option<u64>,
    #[schema(required)]
    pub messages: Option<u64>,
    /// Bodies that the gateway itself did not have any more.
    #[schema(required)]
    pub bodies_missing: Option<u64>,
    /// The master key that opens the file.
    #[schema(required)]
    pub key_version: Option<u32>,
    #[schema(required)]
    pub problem: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Backups {
    /// On the server that answers.
    pub directory: String,
    #[schema(required)]
    pub every_hours: Option<u32>,
    pub keep: u32,
    /// For `If-Match`.
    pub version: i64,
    #[schema(required)]
    pub last_done_at: Option<String>,
    /// Why the latest one failed, if it did.
    #[schema(required)]
    pub failed: Option<String>,
    /// The last good backup is older than the schedule allows.
    pub overdue: bool,
    /// Newest first, at most 100.
    pub backups: Vec<Backup>,
}

impl From<backup::BackupRecord> for Backup {
    fn from(record: backup::BackupRecord) -> Self {
        Self {
            id: record.id.to_string(),
            cause: record.cause,
            state: record.state,
            started_at: time(record.started_at),
            finished_at: record.finished_at.map(time),
            file: record.file,
            bytes: record.bytes,
            messages: record.messages,
            bodies_missing: record.bodies_missing,
            key_version: record.key_version,
            problem: record.problem,
        }
    }
}

impl From<backup::BackupOverview> for Backups {
    fn from(overview: backup::BackupOverview) -> Self {
        Self {
            directory: overview.directory,
            every_hours: overview.settings.every_hours,
            keep: overview.settings.keep,
            version: overview.settings.version,
            last_done_at: overview.health.last_done_at.map(time),
            failed: overview.health.failed,
            overdue: overview.health.overdue,
            backups: overview.backups.into_iter().map(Into::into).collect(),
        }
    }
}

/// Mail of the backup that may have been sent since.
#[derive(Debug, Serialize, ToSchema)]
pub struct Restoration {
    pub backup_at: String,
    pub restored_at: String,
    /// Paused by the restore. A decision covers exactly these.
    pub paused: u64,
    /// Paused by an operator before the backup.
    pub paused_before: u64,
    /// The outcome was unknown already: see `/api/v1/unknown-outcomes`.
    pub held: u64,
    #[schema(required)]
    pub quotas_marked_at: Option<String>,
    #[schema(required)]
    pub decided_at: Option<String>,
}

impl From<backup::Restoration> for Restoration {
    fn from(found: backup::Restoration) -> Self {
        Self {
            backup_at: time(found.backup_at),
            restored_at: time(found.restored_at),
            paused: found.undecided.paused,
            paused_before: found.undecided.paused_before,
            held: found.undecided.held,
            quotas_marked_at: found.quotas_marked_at.map(time),
            decided_at: found.decided_at.map(time),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Decided {
    pub messages: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MarkedQuotas {
    pub limits: u64,
}

// Keys ----------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MasterKeyState {
    Active,
    /// Opens data and seals nothing.
    Available,
    /// Only verifies audit entries.
    Retired,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MasterKey {
    pub version: u32,
    pub state: MasterKeyState,
    /// Encrypted values that need it.
    pub values: u64,
    /// Backup files that need it.
    pub backups: u64,
    /// Running instances that must restart before it can be retired.
    pub in_use_by: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Keys {
    pub versions: Vec<MasterKey>,
    /// When the values were counted. Null until the first count after a start.
    #[schema(required)]
    pub counted_at: Option<String>,
    /// Values that are still to be wrapped again under the active version.
    pub remaining: u64,
    /// Values that no key opens.
    pub unreadable: u64,
}

impl From<keys::KeyOverview> for Keys {
    fn from(overview: keys::KeyOverview) -> Self {
        let versions = overview.versions.into_iter().map(|key| MasterKey {
            version: key.version,
            state: match key.state {
                keys::KeyState::Active => MasterKeyState::Active,
                keys::KeyState::Available => MasterKeyState::Available,
                keys::KeyState::Retired => MasterKeyState::Retired,
            },
            values: key.values,
            backups: key.backups,
            in_use_by: key.in_use_by,
        });
        Self {
            versions: versions.collect(),
            counted_at: overview.counted_at.map(time),
            remaining: overview.remaining,
            unreadable: overview.unreadable,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AddedKey {
    pub version: u32,
}
