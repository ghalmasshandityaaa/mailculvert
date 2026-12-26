//! Makes backups by schedule and on request, and what is left to decide after a restore.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use mailculvert_app::{
    admin::{Changing, Reading},
    backup::{
        BackupHealth, BackupOverview, BackupRecord, BackupSettings, BackupStore, Restoration,
        RestoredMail, UndecidedMail,
    },
    identity::AuditEntry,
    ports::{Clock, Entropy, StoreError},
};
use mailculvert_crypto::Keyring;
use mailculvert_domain::{
    id::{BackupId, InstanceId, LimitId, MessageId},
    permission::Scope,
    state::OperatorOrder,
    time::Timestamp,
};
use tokio::{fs, sync::Notify, time::sleep};

use crate::{
    ReadBody, Store,
    archive::{self, ArchiveError, HasRoom, NewArchive, Written},
    audit::audited,
    catalog::Catalog,
    db::{Db, End, transact},
    dialect::{Dialect, Row, args},
    error::Fault,
    limits,
    migrate::{MIGRATIONS, Migration, upgrade},
    quota, signed,
};

const LOOK: Duration = Duration::from_secs(60);
/// After a failure of a scheduled backup.
const RETRY: Duration = Duration::from_secs(3600);
/// An instance without a heartbeat for this long has died.
const DEAD_AFTER: Duration = Duration::from_secs(120);
/// A command has no heartbeat, so its record counts as interrupted after a time that no backup takes.
const COMMAND_ENDS_WITHIN: Duration = Duration::from_secs(24 * 3600);
const SHOWN: i64 = 100;
const BATCH: i64 = 100;

/// Where the files go, and where bodies come from.
#[derive(Clone)]
pub struct BackupPlace {
    pub directory: PathBuf,
    pub bodies: ReadBody,
    pub has_room: HasRoom,
}

struct Inner {
    store: Store,
    instance: InstanceId,
    place: BackupPlace,
    clock: Arc<dyn Clock>,
    /// Somebody asked for a backup.
    asked: Notify,
}

/// Clones share everything.
#[derive(Clone)]
pub struct Keeper(Arc<Inner>);

fn record(row: &Row) -> Result<BackupRecord, Fault> {
    let number = |column| Ok::<_, Fault>(row.opt_int(column)?.map(i64::unsigned_abs));
    Ok(BackupRecord {
        id: row.parse("id")?,
        cause: row.text("cause")?.to_owned(),
        state: row.text("state")?.to_owned(),
        started_at: row.time("started_at")?,
        finished_at: row.opt_time("finished_at")?,
        file: row.opt_text("file")?.map(str::to_owned),
        bytes: number("bytes")?,
        messages: number("messages")?,
        bodies_missing: number("bodies_missing")?,
        key_version: number("key_version")?.and_then(|version| u32::try_from(version).ok()),
        problem: row.opt_text("problem")?.map(str::to_owned),
    })
}

/// Before a newer version of the gateway changes the schema. Returns the path and the record for the list,
/// which [`Store::note_upgrade`] adds afterwards.
pub async fn back_up_before_upgrade(
    db: &Db,
    keyring: Arc<Keyring>,
    entropy: Arc<dyn Entropy>,
    place: &BackupPlace,
    now: Timestamp,
) -> Result<UpgradeBackup, ArchiveError> {
    back_up_with(db, keyring, entropy, place, now, MIGRATIONS).await
}

pub(crate) async fn back_up_with(
    db: &Db,
    keyring: Arc<Keyring>,
    entropy: Arc<dyn Entropy>,
    place: &BackupPlace,
    now: Timestamp,
    known: &[Migration],
) -> Result<UpgradeBackup, ArchiveError> {
    let applied = upgrade(db, known).await;
    let applied = applied.map_err(|error| StoreError::Unavailable(Box::new(error)))?;
    let store = Store::open(db.clone(), keyring, Arc::clone(&entropy)).await?;
    let mut random = [0; 10];
    entropy.fill(&mut random);
    let id = BackupId::new(now, random);
    let written = place.write(&store, id, now, &known[..applied]).await?;
    Ok(UpgradeBackup { id, now, written })
}

/// A backup whose record waits for the new schema.
pub struct UpgradeBackup {
    id: BackupId,
    now: Timestamp,
    written: Written,
}

impl UpgradeBackup {
    pub fn file(&self) -> &str {
        &self.written.name
    }
}

impl BackupPlace {
    /// Writes one file, for the gateway, a command, or the start of a newer version.
    pub(crate) async fn write(
        &self,
        store: &Store,
        id: BackupId,
        now: Timestamp,
        migrations: &[Migration],
    ) -> Result<Written, ArchiveError> {
        let mut private = fs::DirBuilder::new();
        private.recursive(true).mode(0o700);
        private.create(&self.directory).await?;
        let catalog = Catalog::of(migrations).await?;
        let new = NewArchive {
            id,
            now,
            db: &store.db,
            keyring: &store.keyring,
            catalog: &catalog,
            migrations,
            bodies: &self.bodies,
            has_room: &self.has_room,
        };
        archive::write(new, &self.directory).await
    }
}

impl Store {
    async fn begin_backup(
        &self,
        id: BackupId,
        cause: &'static str,
        runner: Option<InstanceId>,
        now: Timestamp,
        tx: &mut crate::dialect::Tx,
    ) -> Result<(), Fault> {
        let sql = "INSERT INTO backups (id, cause, state, runner, key_version, started_at)
                   VALUES (?, ?, 'running', ?, ?, ?)";
        let key = i64::from(self.keyring.active_version());
        tx.execute(sql, &args![id, cause, runner, key, now]).await?;
        Ok(())
    }

    async fn end_backup(
        &self,
        id: BackupId,
        ended: &Result<Written, ArchiveError>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let recorded: Result<(), Fault> = transact!(self.db, |tx| {
            match ended {
                Ok(written) => {
                    let sql =
                        "UPDATE backups SET state = 'done', finished_at = ?, file = ?, bytes = ?,
                                 messages = ?, bodies_missing = ? WHERE id = ?";
                    let numbers = [written.bytes, written.messages, written.bodies_missing];
                    let [bytes, messages, missing] = numbers.map(signed);
                    let values = args![now, &written.name, bytes?, messages?, missing?, id];
                    tx.execute(sql, &values).await?;
                }
                Err(error) => {
                    let sql = "UPDATE backups SET state = 'failed', finished_at = ?, problem = ? WHERE id = ?";
                    tx.execute(sql, &args![now, error.code(), id]).await?;
                }
            }
            Ok(End::Commit(()))
        });
        Ok(recorded?)
    }

    pub async fn note_upgrade(&self, backup: UpgradeBackup) -> Result<(), StoreError> {
        let UpgradeBackup { id, now, written } = backup;
        let begun: Result<(), Fault> = transact!(self.db, |tx| {
            self.begin_backup(id, "upgrade", None, now, tx).await?;
            Ok(End::Commit(()))
        });
        begun?;
        self.end_backup(id, &Ok(written), now).await
    }

    /// Makes one backup now, for a command that runs next to the gateway. Returns the path of the file.
    pub async fn back_up(
        &self,
        id: BackupId,
        place: &BackupPlace,
        clock: &dyn Clock,
        audit: AuditEntry,
    ) -> Result<(PathBuf, u64), ArchiveError> {
        let begun: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
            self.begin_backup(id, "command", None, clock.now(), tx)
                .await?;
            End::Commit(())
        });
        begun?;
        let written = place.write(self, id, clock.now(), MIGRATIONS).await;
        self.end_backup(id, &written, clock.now()).await?;
        let written = written?;
        Ok((place.directory.join(written.name), written.bytes))
    }
}

impl Keeper {
    pub fn new(
        store: Store,
        instance: InstanceId,
        place: BackupPlace,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self(Arc::new(Inner {
            store,
            instance,
            place,
            clock,
            asked: Notify::new(),
        }))
    }

    /// Makes the backups that are due or asked for. A failure is recorded and never ends this.
    pub async fn run(&self) {
        let this = &self.0;
        loop {
            match this.next().await {
                Ok(Some(id)) => {
                    this.make(id).await;
                    continue;
                }
                Ok(None) => {}
                Err(Fault::Store(StoreError::Paused | StoreError::Retired)) => {}
                Err(fault) => tracing::warn!(event = "backup.not_scheduled", error = ?fault),
            }
            tokio::select! {
                () = this.asked.notified() => {}
                () = sleep(LOOK) => {}
            }
        }
    }
}

impl Inner {
    /// Ends the records of processes that died, and takes the backup that comes next.
    async fn next(&self) -> Result<Option<BackupId>, Fault> {
        let now = self.clock.now();
        let dead = Timestamp::from_micros(
            now.as_micros() - i64::try_from(DEAD_AFTER.as_micros()).unwrap_or(0),
        );
        let forgotten = Timestamp::from_micros(
            now.as_micros() - i64::try_from(COMMAND_ENDS_WITHIN.as_micros()).unwrap_or(0),
        );
        let single = self.store.db.dialect() == Dialect::Sqlite;
        let store = &self.store;
        let mut random = [0; 10];
        store.entropy.fill(&mut random);
        let (id, abandoned) = transact!(store.db, |tx| {
            // One instance at a time.
            let lock = "UPDATE backup_settings SET version = version WHERE id = 1";
            tx.execute(lock, &[]).await?;
            let mut abandoned = Vec::new();
            let mut own = None;
            let sql = "SELECT b.id, b.runner, b.started_at, i.heartbeat_at FROM backups b
                       LEFT JOIN instances i ON i.id = b.runner
                       WHERE b.state = 'running' ORDER BY b.started_at";
            let mut is_busy = false;
            for row in tx.rows(sql, &[]).await? {
                let runner: Option<InstanceId> = row.opt_parse("runner")?;
                let alive = row.opt_time("heartbeat_at")?.is_some_and(|at| at >= dead);
                if runner == Some(self.instance) {
                    // Asked for and not begun, because this task makes one after the other.
                    own = own.or(Some(row.parse("id")?));
                } else if runner.is_none() && row.time("started_at")? >= forgotten {
                    // A command. Nobody can say whether it still runs, so it blocks nothing.
                } else if alive && !single {
                    is_busy = true;
                } else {
                    abandoned.push(row.parse::<BackupId>("id")?);
                }
            }
            for id in &abandoned {
                let sql =
                    "UPDATE backups SET state = 'failed', problem = 'interrupted', finished_at = ?
                           WHERE id = ? AND state = 'running'";
                tx.execute(sql, &args![now, *id]).await?;
            }
            if own.is_none() && !is_busy && is_due(tx, now).await? {
                let id = BackupId::new(now, random);
                store
                    .begin_backup(id, "schedule", Some(self.instance), now, tx)
                    .await?;
                own = Some(id);
            }
            Ok::<_, Fault>(End::Commit((own, abandoned)))
        })?;
        for id in abandoned {
            let _ = fs::remove_file(archive::partial(&self.place.directory, id)).await;
        }
        Ok(id)
    }

    async fn make(&self, id: BackupId) {
        let now = self.clock.now();
        let written = self.place.write(&self.store, id, now, MIGRATIONS).await;
        match &written {
            Ok(written) => tracing::info!(
                event = "backup.done", backup = %id, bytes = written.bytes, messages = written.messages,
                bodies_missing = written.bodies_missing
            ),
            Err(error) => tracing::error!(event = "backup.failed", backup = %id, %error),
        }
        // A backup that nobody knows of is no use, so this waits for the database.
        while let Err(error) = self.store.end_backup(id, &written, self.clock.now()).await {
            if matches!(error, StoreError::Retired) {
                return;
            }
            tracing::warn!(event = "backup.not_recorded", %error);
            sleep(Duration::from_secs(1)).await;
        }
        if let Err(fault) = self.expire().await {
            tracing::warn!(event = "backup.retention_failed", error = ?fault);
        }
    }

    /// Removes the files that are more than the settings keep. Only files that this list names are touched.
    async fn expire(&self) -> Result<(), Fault> {
        let mut tx = self.store.db.read().await?;
        let keep = settings(&mut tx).await?.keep;
        let sql = "SELECT id, file FROM backups WHERE state = 'done' AND file IS NOT NULL AND cause <> 'command'
                   ORDER BY started_at DESC, id DESC";
        let rows = tx.rows(sql, &[]).await?;
        drop(tx);
        for row in rows.iter().skip(keep as usize) {
            let (id, file): (BackupId, _) = (row.parse("id")?, row.text("file")?);
            // A name, never a path.
            if Path::new(file).file_name().is_none_or(|name| name != file) {
                return Err(Fault::corrupt("backup file"));
            }
            let path = self.place.directory.join(file);
            match fs::remove_file(&path).await {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                    return Err(StoreError::Unavailable(Box::new(error)).into());
                }
                _ => {}
            }
            transact!(self.store.db, |tx| {
                let sql = "UPDATE backups SET file = NULL WHERE id = ?";
                tx.execute(sql, &args![id]).await?;
                Ok::<_, Fault>(End::Commit(()))
            })?;
        }
        Ok(())
    }

    async fn records(&self) -> Result<(BackupSettings, Vec<BackupRecord>), Fault> {
        let mut tx = self.store.db.read().await?;
        let sql = "SELECT * FROM backups ORDER BY started_at DESC, id DESC LIMIT ?";
        let rows = tx.rows(sql, &args![SHOWN]).await?;
        let records = rows.iter().map(record).collect::<Result<_, _>>()?;
        Ok((settings(&mut tx).await?, records))
    }

    async fn undecided(&self) -> Result<UndecidedMail, Fault> {
        let mut tx = self.store.db.read().await?;
        let mut count = UndecidedMail::default();
        let sql = "SELECT state, CASE WHEN reason = 'restored' THEN 'restored' ELSE '' END AS why, COUNT(*) AS n
                   FROM jobs WHERE state IN ('paused', 'held') GROUP BY state, CASE WHEN reason = 'restored' THEN 'restored' ELSE '' END";
        for row in tx.rows(sql, &[]).await? {
            let slot = match (row.text("state")?, row.text("why")?) {
                ("held", _) => &mut count.held,
                (_, "restored") => &mut count.paused,
                _ => &mut count.paused_before,
            };
            *slot += row.number::<u64>("n")?;
        }
        Ok(count)
    }

    async fn restoration(&self) -> Result<Option<Restoration>, Fault> {
        let mut tx = self.store.db.read().await?;
        let sql = "SELECT * FROM restorations ORDER BY restored_at DESC LIMIT 1";
        let Some(row) = tx.row(sql, &[]).await? else {
            return Ok(None);
        };
        drop(tx);
        Ok(Some(Restoration {
            id: row.parse("id")?,
            backup_at: row.time("backup_at")?,
            restored_at: row.time("restored_at")?,
            quotas_marked_at: row.opt_time("quotas_marked_at")?,
            decided_at: row.opt_time("decided_at")?,
            undecided: self.undecided().await?,
        }))
    }

    /// In parts, so that sending goes on. After an interruption the rest is still paused and counted.
    async fn decide(
        &self,
        what: RestoredMail,
        now: Timestamp,
        audit: &AuditEntry,
    ) -> Result<u64, Fault> {
        let order = match what {
            RestoredMail::Release => OperatorOrder::Resume,
            RestoredMail::Cancel => OperatorOrder::Cancel,
        };
        let store = &self.store;
        let mut total = 0;
        loop {
            let entries = if total == 0 {
                std::slice::from_ref(audit)
            } else {
                &[]
            };
            let done: u64 = audited!(store, entries, |tx| {
                let sql =
                    "SELECT message_id FROM jobs WHERE state = 'paused' AND reason = 'restored'
                           ORDER BY id LIMIT ?";
                let rows = tx.rows(sql, &args![BATCH]).await?;
                for row in &rows {
                    let message: MessageId = row.parse("message_id")?;
                    let place = (Scope::Instance, message);
                    store.take_order(tx, place, order, now).await?;
                }
                if rows.is_empty() {
                    let sql = "UPDATE restorations SET decided_at = ? WHERE decided_at IS NULL";
                    tx.execute(sql, &args![now]).await?;
                }
                End::Commit(rows.len() as u64)
            })?;
            if done == 0 {
                return Ok(total);
            }
            total += done;
        }
    }

    async fn mark_quotas(&self, now: Timestamp, audit: &AuditEntry) -> Result<u64, Fault> {
        let store = &self.store;
        audited!(store, std::slice::from_ref(audit), |tx| {
            // In the order in which reservations lock them.
            let sql = "SELECT id FROM quota_limits WHERE deleted_at IS NULL AND purpose = 'cap' ORDER BY id";
            let ids = tx.rows(sql, &[]).await?;
            let mut marked = 0;
            let mut made = store.ids(now);
            for row in &ids {
                let id: LimitId = row.parse("id")?;
                let limit = limits::lock(tx, Scope::Instance, id).await?.limit;
                let usage = quota::usage(tx, &[&limit], now).await?;
                let used = usage
                    .first()
                    .map_or(0, |usage| usage.consumed + usage.reserved);
                let left = signed(limit.cap().saturating_sub(used))?;
                if left == 0 {
                    continue;
                }
                let bucket = limit.period().window(now)?.bucket();
                limits::add_use(tx, id, bucket, (left, 0)).await?;
                let sql = "INSERT INTO quota_adjustments (id, limit_id, bucket_at, delta, source, reason, actor, at)
                           VALUES (?, ?, ?, ?, 'restore', 'use since the backup is not known', ?, ?)";
                let actor = crate::audit::actor_parts(audit.actor).1;
                tx.execute(sql, &args![made.event(), id, bucket, left, &actor, now])
                    .await?;
                marked += 1;
            }
            let sql = "UPDATE restorations SET quotas_marked_at = ?";
            tx.execute(sql, &args![now]).await?;
            End::Commit(marked)
        })
    }
}

async fn settings(tx: &mut crate::dialect::Tx) -> Result<BackupSettings, Fault> {
    let sql = "SELECT every_hours, keep, version FROM backup_settings WHERE id = 1";
    let row = tx.row(sql, &[]).await?;
    let row = row.ok_or(Fault::corrupt("backup_settings"))?;
    Ok(BackupSettings {
        every_hours: match row.opt_int("every_hours")? {
            Some(_) => Some(row.number("every_hours")?),
            None => None,
        },
        keep: row.number("keep")?,
        version: row.int("version")?,
    })
}

async fn is_due(tx: &mut crate::dialect::Tx, now: Timestamp) -> Result<bool, Fault> {
    let Some(hours) = settings(tx).await?.every_hours else {
        return Ok(false);
    };
    let sql = "SELECT state, MAX(started_at) AS at FROM backups WHERE state IN ('done', 'failed') GROUP BY state";
    let (mut done, mut failed) = (None, None);
    for row in tx.rows(sql, &[]).await? {
        match row.text("state")? {
            "done" => done = row.opt_time("at")?,
            _ => failed = row.opt_time("at")?,
        }
    }
    let every = Duration::from_secs(u64::from(hours) * 3600);
    let is_time = done.is_none_or(|at| now.since(at) >= every);
    Ok(is_time && failed.is_none_or(|at| now.since(at) >= RETRY.min(every)))
}

impl BackupStore for Keeper {
    fn overview(&self, now: Timestamp) -> Reading<'_, BackupOverview> {
        Box::pin(async move {
            let (settings, backups) = self.0.records().await?;
            Ok(BackupOverview {
                settings,
                directory: self.0.place.directory.display().to_string(),
                health: BackupHealth::new(&settings, &backups, now),
                backups,
            })
        })
    }

    fn change_settings(&self, new: BackupSettings, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let changed: Result<(), Fault> = audited!(
                self.0.store,
                std::slice::from_ref(&audit),
                |tx| {
                    let sql = "UPDATE backup_settings SET every_hours = ?, keep = ?, version = version + 1
                           WHERE id = 1 AND version = ?";
                    let hours = new.every_hours.map(i64::from);
                    let values = args![hours, i64::from(new.keep), new.version];
                    if tx.execute(sql, &values).await? == 0 {
                        return Err(Fault::Stale);
                    }
                    End::Commit(())
                }
            );
            changed?;
            self.0.asked.notify_one();
            Ok(())
        })
    }

    fn request(&self, id: BackupId, now: Timestamp, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let store = &self.0.store;
            let begun: Result<(), Fault> = audited!(store, std::slice::from_ref(&audit), |tx| {
                let lock = "UPDATE backup_settings SET version = version WHERE id = 1";
                tx.execute(lock, &[]).await?;
                let sql = "SELECT id FROM backups WHERE state = 'running' AND runner = ?";
                if tx.row(sql, &args![self.0.instance]).await?.is_some() {
                    return Err(Fault::Duplicate("a backup is running".into()));
                }
                store
                    .begin_backup(id, "request", Some(self.0.instance), now, tx)
                    .await?;
                End::Commit(())
            });
            begun?;
            self.0.asked.notify_one();
            Ok(())
        })
    }

    fn restoration(&self) -> Reading<'_, Option<Restoration>> {
        Box::pin(async { Ok(self.0.restoration().await?) })
    }

    fn decide_restored(
        &self,
        what: RestoredMail,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, u64> {
        Box::pin(async move { Ok(self.0.decide(what, now, &audit).await?) })
    }

    fn mark_quotas_used(&self, now: Timestamp, audit: AuditEntry) -> Changing<'_, u64> {
        Box::pin(async move { Ok(self.0.mark_quotas(now, &audit).await?) })
    }
}
