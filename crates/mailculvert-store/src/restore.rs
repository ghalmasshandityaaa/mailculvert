//! Restores a backup into an empty database of any kind.
//!
//! The file is read completely first, so that a damaged one changes nothing. The database is a `copy` until
//! the last transaction, and no gateway serves it before. A restore that was interrupted starts over.
//!
//! Mail that was not finished in the backup may have been sent since. All of it is paused.

use std::{path::Path, sync::Arc};

use mailculvert_app::{
    backup::UndecidedMail,
    identity::AuditEntry,
    ports::{Entropy, StoreError},
};
use mailculvert_crypto::Keyring;
use mailculvert_domain::{
    id::{InstallationId, MessageId},
    permission::Scope,
    state::OperatorOrder,
    time::Timestamp,
};

use crate::{
    AuditCheck, Store,
    archive::{ArchiveError, Item, Manifest, Reader, Totals},
    audit::Head,
    catalog::{Catalog, Rows},
    copy::{self, Body},
    db::{Db, End, transact},
    dialect::{Arg, Tx, args, marks},
    dispatch::NEVER,
    error::Fault,
    migrate::{MIGRATIONS, MigrateError, Migration, migrate},
    role::{Role, RoleRow},
};

/// Rows and bytes in one transaction.
const BATCH_ROWS: usize = 1000;
const BATCH_BYTES: usize = 4 * 1024 * 1024;
const JOBS: i64 = 100;

#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error("the database is not empty; a restore never overwrites an installation")]
    NotEmpty,
    #[error("the schema cannot be created")]
    Schema(#[from] MigrateError),
}

impl From<Fault> for RestoreError {
    fn from(fault: Fault) -> Self {
        Self::Archive(fault.into())
    }
}

impl From<StoreError> for RestoreError {
    fn from(error: StoreError) -> Self {
        Self::Archive(error.into())
    }
}

#[derive(Debug)]
pub struct Restored {
    pub manifest: Manifest,
    pub totals: Totals,
    pub undecided: UndecidedMail,
    /// The trail in the backup verified. A broken one is restored as it was.
    pub audit_intact: bool,
}

/// `entry` describes the restore in the audit trail. `id` is new: the old installation may still exist, and
/// the two must never take each other for the same.
pub async fn restore(
    path: &Path,
    to: &Db,
    keyring: &Arc<Keyring>,
    entropy: Arc<dyn Entropy>,
    id: InstallationId,
    now: Timestamp,
    entry: AuditEntry,
) -> Result<Restored, RestoreError> {
    let (to, manifest, totals) = load(path, to, keyring, id, now, MIGRATIONS).await?;
    let store = Store {
        db: to,
        keyring: Arc::clone(keyring),
        entropy,
        last_served: Arc::default(),
    };
    store.settle_backup(now).await?;
    boundary().await;
    let audit = store.walk_audit().await?;
    let finished: Result<(), Fault> = transact!(store.db, |tx| {
        for sql in [
            // Of the old host.
            "DELETE FROM storage_moves",
            "DELETE FROM restorations",
            // A session that was ended after the backup would be open again.
            "DELETE FROM sessions",
            "UPDATE backups SET file = NULL",
            "UPDATE backups SET state = 'failed', problem = 'interrupted' WHERE state = 'running'",
            // The metrics are not in the backup. The gateway starts new ones.
            "UPDATE metrics_consumer SET database_id = NULL, batch = 0",
        ] {
            tx.execute(sql, &[]).await?;
        }
        let sql = "INSERT INTO restorations (id, backup_at, restored_at) VALUES (?, ?, ?)";
        tx.execute(sql, &args![id, manifest.created_at(), now])
            .await?;
        let head = Head::lock(tx, keyring).await?;
        head.append(tx, keyring, std::slice::from_ref(&entry))
            .await?;
        let sql = "UPDATE storage_role SET role = 'active', gate = 'open', epoch = epoch + 1 WHERE id = 1";
        tx.execute(sql, &[]).await?;
        Ok(End::Commit(()))
    });
    finished?;
    boundary().await;
    let mut tx = store.db.read().await?;
    let mut undecided = UndecidedMail::default();
    let sql = "SELECT state, reason FROM jobs WHERE state IN ('paused', 'held')";
    for row in tx.rows(sql, &[]).await? {
        let slot = match (row.text("state")?, row.opt_text("reason")?) {
            ("held", _) => &mut undecided.held,
            (_, Some(RESTORED)) => &mut undecided.paused,
            _ => &mut undecided.paused_before,
        };
        *slot += 1;
    }
    Ok(Restored {
        manifest,
        totals,
        undecided,
        audit_intact: matches!(audit, AuditCheck::Intact { .. }),
    })
}

const RESTORED: &str = "restored";

#[cfg(not(test))]
async fn boundary() {}
#[cfg(test)]
use crate::tests::crash::boundary;

/// Creates the schema that the backup had, in an empty database or in one that an interrupted restore left.
async fn prepare(
    to: &Db,
    migrations: &[Migration],
    id: InstallationId,
    now: Timestamp,
) -> Result<(), RestoreError> {
    let is_ours = |role: &RoleRow| {
        role.move_id.is_none()
            && !role.has_peer()
            && match role.role {
                Role::Copy => true,
                // Nobody has used it: a schema without an installation.
                Role::Active => role.installation.is_none(),
                Role::Retired => false,
            }
    };
    match to.role().await? {
        Some(role) if is_ours(&role) => {}
        Some(_) => return Err(RestoreError::NotEmpty),
        None => {
            let content = crate::probe::content(to, None).await?;
            if content != crate::probe::Content::Empty {
                return Err(RestoreError::NotEmpty);
            }
        }
    }
    migrate(to, migrations, now).await?;
    boundary().await;
    let marked: Result<bool, Fault> = transact!(to, |tx| {
        let role = RoleRow::lock(tx).await?;
        if !is_ours(&role) {
            return Ok(End::Rollback(false));
        }
        // Whoever else is restoring here stops at the new epoch.
        let sql = "UPDATE storage_role SET role = 'copy', installation = ?, epoch = epoch + 1 WHERE id = 1";
        tx.execute(sql, &args![id]).await?;
        Ok(End::Commit(true))
    });
    if marked? {
        Ok(())
    } else {
        Err(RestoreError::NotEmpty)
    }
}

/// Collects rows until they are worth a transaction.
struct Load<'a> {
    db: &'a Db,
    table: usize,
    rows: Rows,
    /// By the place of their row.
    bodies: Vec<(usize, Vec<u8>)>,
    body_bytes: usize,
}

impl Load<'_> {
    async fn take(&mut self, catalog: &Catalog, item: Item) -> Result<(), RestoreError> {
        match item {
            Item::Table(at) => {
                self.flush(catalog).await?;
                self.table = at;
            }
            Item::Row(row) => {
                // Here and not after the row, because its body may follow.
                let bytes = self.rows.bytes.len() + self.body_bytes;
                if self.rows.len() >= BATCH_ROWS || bytes >= BATCH_BYTES {
                    self.flush(catalog).await?;
                }
                self.rows.bytes.extend_from_slice(&row);
                self.rows.ends.push(self.rows.bytes.len());
            }
            Item::Body(body) => {
                self.body_bytes += body.len();
                self.bodies.push((self.rows.len().saturating_sub(1), body));
            }
            Item::End => self.flush(catalog).await?,
        }
        Ok(())
    }

    async fn flush(&mut self, catalog: &Catalog) -> Result<(), RestoreError> {
        if self.rows.len() == 0 {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.rows);
        let bodies = std::mem::take(&mut self.bodies);
        self.body_bytes = 0;
        let table = catalog
            .tables
            .get(self.table)
            .ok_or(Fault::corrupt("table"))?;
        let bodies = bodies.into_iter().map(|(at, body)| {
            let row = Body::of(table, rows.get(at))?;
            Ok::<_, Fault>((row.id, body))
        });
        let bodies = bodies.collect::<Result<_, _>>()?;
        let mut tx: Tx = self.db.begin().await?;
        self.db.admit(&mut tx).await?;
        // The migration has put a row into some tables.
        copy::write(&mut tx, table, rows.iter(), true).await?;
        copy::store_bodies(&mut tx, &bodies).await?;
        tx.commit().await?;
        Ok(())
    }
}

impl Store {
    /// Makes sure that nothing from the backup is sent by itself.
    async fn settle_backup(&self, now: Timestamp) -> Result<(), Fault> {
        let released: Result<(), Fault> = transact!(self.db, |tx| {
            // The workers do not exist any more. What they had goes back, or is held if it may have been sent.
            let sql = "UPDATE jobs SET lease_expires_at = ? WHERE state = 'leased'";
            tx.execute(sql, &args![now]).await?;
            // A repetition with an idempotency key would happen by itself, and its window is over by now.
            let sql = "UPDATE jobs SET run_at = ? WHERE state = 'held'";
            tx.execute(sql, &args![NEVER]).await?;
            Ok(End::Commit(()))
        });
        released?;
        while self.recover(now, 100).await? > 0 {}
        loop {
            let paused = transact!(self.db, |tx| {
                let sql = "SELECT id, message_id FROM jobs WHERE state IN ('scheduled', 'queued', 'deferred')
                           ORDER BY id LIMIT ?";
                let rows = tx.rows(sql, &args![JOBS]).await?;
                let mut ids = Vec::with_capacity(rows.len());
                for row in &rows {
                    let message: MessageId = row.parse("message_id")?;
                    let place = (Scope::Instance, message);
                    self.take_order(tx, place, OperatorOrder::Pause, now)
                        .await?;
                    ids.push(Arg::from(row.text("id")?));
                }
                if !ids.is_empty() {
                    let sql = format!(
                        "UPDATE jobs SET reason = 'restored', requested_order = NULL WHERE id IN ({})",
                        marks(ids.len())
                    );
                    tx.execute(sql, &ids).await?;
                }
                Ok::<_, Fault>(End::Commit(rows.len()))
            })?;
            boundary().await;
            if paused == 0 {
                break;
            }
        }
        // Damaged jobs that recovery passed over. Nobody may send those either.
        transact!(self.db, |tx| {
            let sql = "UPDATE jobs SET state = 'held', reason = 'restored', run_at = ?, lease_owner = NULL,
                         lease_expires_at = NULL WHERE state = 'leased'";
            tx.execute(sql, &args![NEVER]).await?;
            Ok(End::Commit(()))
        })
    }
}

/// Reads the whole file before it writes anything. The rows go into the schema that they came from, and the
/// migrations that followed it then change them like those of any installation.
pub(crate) async fn load(
    path: &Path,
    to: &Db,
    keyring: &Keyring,
    id: InstallationId,
    now: Timestamp,
    known: &'static [Migration],
) -> Result<(Db, Manifest, Totals), RestoreError> {
    let reader = Reader::open(path, keyring, known).await?;
    reader
        .read_all(async |_, _| Ok::<_, ArchiveError>(()))
        .await?;

    let reader = Reader::open(path, keyring, known).await?;
    prepare(to, reader.migrations, id, now).await?;
    boundary().await;
    let role = to
        .role()
        .await?
        .ok_or(StoreError::Corrupt("storage_role"))?;
    let to = to.fenced(role.epoch);
    // An earlier restore was interrupted.
    copy::clear_retired(&to, &reader.catalog).await?;
    let mut load = Load {
        db: &to,
        table: 0,
        rows: Rows::default(),
        bodies: Vec::new(),
        body_bytes: 0,
    };
    let loaded = reader.read_all(async |catalog, item| load.take(catalog, item).await);
    let (manifest, totals) = loaded.await?;
    boundary().await;
    migrate(&to, known, now).await?;
    Ok((to, manifest, totals))
}
