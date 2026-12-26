//! The registry of running instances.

use mailculvert_app::{keys::InstanceKeys, ports::StoreError};
use mailculvert_domain::{id::InstanceId, time::Timestamp};

use crate::{
    Store,
    db::{End, transact},
    dialect::{Dialect, args},
    error::Fault,
};

/// Rows of instances that died without leaving are dropped after a day.
const FORGET_AFTER_MICROS: i64 = 24 * 3600 * 1_000_000;

/// A registered instance.
pub struct Instance {
    store: Store,
    id: InstanceId,
}

impl Store {
    /// Call after `Db::migrate` and before the first claim. Command line tools that run next to the server
    /// do not register.
    pub async fn register(&self, id: InstanceId, now: Timestamp) -> Result<Instance, StoreError> {
        if !self.db.is_held() {
            let reason = "the database was not migrated by this process";
            return Err(StoreError::Unavailable(reason.into()));
        }
        let single = self.db.dialect() == Dialect::Sqlite;
        // Holding the lock proves that every other row on SQLite belongs to a dead process.
        let forget = if single {
            i64::MAX
        } else {
            now.as_micros() - FORGET_AFTER_MICROS
        };
        // Also while a move that was interrupted keeps the database frozen: going on with it comes next.
        let db = self.db.unfenced();
        let registered = transact!(db, |tx| {
            let epoch = self.db.check_epoch(tx).await?;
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
                "INSERT INTO instances (id, store_epoch, started_at, heartbeat_at, key_versions)
                 VALUES (?, ?, ?, ?, ?)",
                &args![id, epoch, now, now, self.instance_keys()],
            )
            .await?;
            Ok(End::Commit(()))
        });
        registered?;
        Ok(Instance {
            store: self.clone(),
            id,
        })
    }

    /// For the other instances, which must not retire a version that this one uses.
    fn instance_keys(&self) -> String {
        serde_json::to_string(&InstanceKeys::of(&self.keyring)).unwrap_or_default()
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

impl Instance {
    pub const fn id(&self) -> InstanceId {
        self.id
    }

    /// Fails with `Retired` when the database was replaced; the instance must then stop.
    pub async fn heartbeat(&self, now: Timestamp) -> Result<(), StoreError> {
        let db = self.store.db.unfenced();
        let beat = transact!(db, |tx| {
            self.store.db.check_epoch(tx).await?;
            tx.execute(
                "UPDATE instances SET heartbeat_at = ?, key_versions = ? WHERE id = ?",
                &args![now, self.store.instance_keys(), self.id],
            )
            .await?;
            Ok(End::Commit(()))
        });
        Ok(beat?)
    }

    /// Removes the instance at an orderly shutdown.
    pub async fn leave(self) -> Result<(), StoreError> {
        let db = self.store.db.unfenced();
        let left = transact!(db, |tx| {
            tx.execute("DELETE FROM instances WHERE id = ?", &args![self.id])
                .await?;
            Ok(End::Commit(()))
        });
        Ok(left?)
    }
}
