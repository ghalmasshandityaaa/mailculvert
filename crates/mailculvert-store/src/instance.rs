//! The registry of running instances.

use std::{
    fs::{File, TryLockError},
    path::PathBuf,
};

use mailculvert_app::ports::StoreError;
use mailculvert_domain::{id::InstanceId, time::Timestamp};

use crate::{
    Store,
    db::{End, transact},
    dialect::args,
    error::Fault,
};

/// Rows of instances that died without leaving are dropped after a day.
const FORGET_AFTER_MICROS: i64 = 24 * 3600 * 1_000_000;

#[derive(Debug, thiserror::Error)]
pub enum InstanceError {
    /// SQLite serves one instance. Several need PostgreSQL or MySQL.
    #[error("another instance is using this database")]
    AlreadyRunning,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// A registered instance. On SQLite it holds a lock on `<database>.lock`, which the operating system
/// releases when the process ends in any way, so a crash never blocks the next start.
#[must_use = "dropping it lets another instance start on the same SQLite database"]
pub struct Instance {
    store: Store,
    id: InstanceId,
    _lock: Option<File>,
}

impl Store {
    /// Call before the first claim. Command line tools that run next to the server do not register.
    pub async fn register(
        &self,
        id: InstanceId,
        now: Timestamp,
    ) -> Result<Instance, InstanceError> {
        let path = self.db.lock_file();
        let single = path.is_some();
        let lock = match path {
            Some(path) => tokio::task::spawn_blocking(move || lock(path))
                .await
                .map_err(|error| StoreError::Unavailable(Box::new(error)))??,
            None => None,
        };
        // Holding the lock proves that every other row on SQLite belongs to a dead process.
        let forget = if single {
            i64::MAX
        } else {
            now.as_micros() - FORGET_AFTER_MICROS
        };
        let registered = transact!(self.db, |tx| {
            self.check_epoch(tx).await?;
            tx.execute(
                "DELETE FROM instances WHERE heartbeat_at < ?",
                &args![forget],
            )
            .await?;
            if single {
                // The next recovery then takes their jobs at once, not when the leases run out.
                tx.execute(
                    "UPDATE jobs SET lease_expires_at = ? WHERE state = 'leased' AND lease_expires_at > ?",
                    &args![now, now],
                )
                .await?;
            }
            tx.execute(
                "INSERT INTO instances (id, store_epoch, started_at, heartbeat_at) VALUES (?, ?, ?, ?)",
                &args![id, self.epoch, now, now],
            )
            .await?;
            Ok(End::Commit(()))
        });
        registered.map_err(StoreError::from)?;
        Ok(Instance {
            store: self.clone(),
            id,
            _lock: lock,
        })
    }

    /// Instances with a heartbeat at or after `since`.
    pub async fn instances(
        &self,
        since: Timestamp,
    ) -> Result<Vec<(InstanceId, Timestamp)>, StoreError> {
        let load = async {
            let mut tx = self.db.read().await?;
            let rows = tx
                .rows(
                    "SELECT id, heartbeat_at FROM instances WHERE heartbeat_at >= ? ORDER BY id",
                    &args![since],
                )
                .await?;
            rows.iter()
                .map(|row| Ok((row.parse("id")?, row.time("heartbeat_at")?)))
                .collect::<Result<Vec<_>, Fault>>()
        };
        Ok(load.await?)
    }
}

fn lock(path: PathBuf) -> Result<Option<File>, InstanceError> {
    let unavailable =
        |error: std::io::Error| InstanceError::Store(StoreError::Unavailable(Box::new(error)));
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(unavailable)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Err(InstanceError::AlreadyRunning),
        Err(TryLockError::Error(error)) => Err(unavailable(error)),
    }
}

impl Instance {
    pub const fn id(&self) -> InstanceId {
        self.id
    }

    /// Fails with `Retired` when the database was replaced; the instance must then stop.
    pub async fn heartbeat(&self, now: Timestamp) -> Result<(), StoreError> {
        let beat = transact!(self.store.db, |tx| {
            self.store.check_epoch(tx).await?;
            tx.execute(
                "UPDATE instances SET heartbeat_at = ? WHERE id = ?",
                &args![now, self.id],
            )
            .await?;
            Ok(End::Commit(()))
        });
        Ok(beat?)
    }

    /// Removes the instance at an orderly shutdown.
    pub async fn leave(self) -> Result<(), StoreError> {
        let left = transact!(self.store.db, |tx| {
            tx.execute("DELETE FROM instances WHERE id = ?", &args![self.id])
                .await?;
            Ok(End::Commit(()))
        });
        Ok(left?)
    }
}
