//! Wraps everything again under the active master key.
//!
//! There is no list of what is done: a value says itself which key it needs. So an interruption costs nothing,
//! and the work is over when a count finds no other version. A value is replaced only if it is still the one
//! that was read.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use mailculvert_app::{
    admin::Reading,
    identity::AuditEntry,
    keys::{InstanceKeys, KeyCount, KeyStore},
    ports::{Clock, StoreError},
};
use mailculvert_crypto::{BodyContext, CryptoError, FieldContext, Tenant};
use mailculvert_domain::{
    id::{InstanceId, PayloadId},
    time::Timestamp,
};
use tokio::{sync::Notify, time::sleep};

use crate::{
    Store,
    audit::audited,
    db::{End, transact},
    dialect::{Arg, Row, args},
    error::Fault,
    keys::{Owner, SEALED},
};

const BATCH: i64 = 200;
/// Between two batches, so that mail goes first.
const PAUSE: Duration = Duration::from_millis(5);
const RETRY: Duration = Duration::from_secs(10);
const ALIVE: Duration = Duration::from_secs(60);

struct Inner {
    store: Store,
    instance: InstanceId,
    /// The start does not go through another database.
    is_configured: bool,
    clock: Arc<dyn Clock>,
    count: Mutex<KeyCount>,
    changed: Notify,
}

/// Clones share everything.
#[derive(Clone)]
pub struct Rotation(Arc<Inner>);

/// What became of one batch.
#[derive(Default)]
struct Batch {
    last: Option<String>,
    wrapped: u64,
    unreadable: u64,
}

impl Rotation {
    pub fn new(
        store: Store,
        instance: InstanceId,
        is_configured: bool,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self(Arc::new(Inner {
            store,
            instance,
            is_configured,
            clock,
            count: Mutex::default(),
            changed: Notify::new(),
        }))
    }

    /// Works whenever there is something under another version than the active one.
    pub async fn run(&self) {
        loop {
            match self.wrap_all().await {
                Ok(()) => self.0.changed.notified().await,
                Err(StoreError::Retired) => return,
                Err(error) => {
                    if !matches!(error, StoreError::Paused) {
                        tracing::warn!(event = "keys.rotation_interrupted", %error);
                    }
                    sleep(RETRY).await;
                }
            }
        }
    }

    /// Returns when every value that can be opened is under the active version.
    pub async fn wrap_all(&self) -> Result<(), StoreError> {
        let this = &self.0;
        let mut unreadable = 0;
        loop {
            let remaining = this.count_values(unreadable).await?;
            if remaining <= unreadable {
                if unreadable > 0 {
                    tracing::error!(event = "keys.values_unreadable", count = unreadable);
                }
                return Ok(());
            }
            tracing::info!(event = "keys.rotation_running", remaining);
            unreadable = this.pass().await?;
        }
    }
}

impl Inner {
    fn count(&self) -> MutexGuard<'_, KeyCount> {
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many values are not under the active version.
    async fn count_values(&self, unreadable: u64) -> Result<u64, StoreError> {
        let values = self.store.db.values_by_key().await?;
        let active = self.store.keyring.active_version();
        let others = values.iter().filter(|(version, _)| **version != active);
        let remaining = others.map(|(_, count)| count).sum();
        *self.count() = KeyCount {
            counted_at: Some(self.clock.now()),
            values: values.into_iter().collect(),
            unreadable,
        };
        Ok(remaining)
    }

    /// Goes through every table once. Returns how many values could not be opened.
    async fn pass(&self) -> Result<u64, Fault> {
        let mut unreadable = 0;
        for column in SEALED {
            // The row of the active database has no value there.
            if column.0 != "storage_role" {
                unreadable += self.column(Some(column)).await?;
            }
        }
        Ok(unreadable + self.column(None).await?)
    }

    /// `None` stands for the keys of bodies.
    async fn column(
        &self,
        column: Option<(&'static str, &'static str, Owner)>,
    ) -> Result<u64, Fault> {
        let mut unreadable = 0;
        let mut last = String::new();
        loop {
            let batch = match column {
                Some(column) => self.fields(column, &last).await?,
                None => self.bodies(&last).await?,
            };
            unreadable += batch.unreadable;
            {
                let active = self.store.keyring.active_version();
                let mut count = self.count();
                let mut left = batch.wrapped;
                for (version, values) in &mut count.values {
                    if *version == active {
                        *values += batch.wrapped;
                    } else {
                        let done = left.min(*values);
                        *values -= done;
                        left -= done;
                    }
                }
            }
            match batch.last {
                Some(id) => last = id,
                None => return Ok(unreadable),
            }
            boundary().await;
            sleep(PAUSE).await;
        }
    }

    async fn fields(
        &self,
        (table, column, owner): (&'static str, &'static str, Owner),
        after: &str,
    ) -> Result<Batch, Fault> {
        let owner_columns = match owner {
            Owner::Instance => "",
            Owner::Workspace => ", t.workspace_id",
            Owner::Project => ", t.workspace_id, t.project_id",
            Owner::Message => ", m.workspace_id, m.project_id",
        };
        let join = match owner {
            Owner::Message => "JOIN messages m ON m.id = t.message_id",
            _ => "",
        };
        let sql = format!(
            "SELECT t.id, t.{column} AS sealed{owner_columns} FROM {table} t {join}
             WHERE t.id > ? AND t.{column} IS NOT NULL AND SUBSTR(t.{column}, 2, 4) <> ? ORDER BY t.id LIMIT ?"
        );
        let active = self.store.keyring.active_version().to_be_bytes();
        let mut tx = self.store.db.read().await?;
        let rows = tx.rows(sql, &args![after, &active[..], BATCH]).await?;
        drop(tx);
        let mut batch = Batch::default();
        let mut changes = Vec::with_capacity(rows.len());
        for row in &rows {
            let id = row.text("id")?;
            batch.last = Some(id.to_owned());
            let context = FieldContext {
                table,
                column,
                row: &id,
                tenant: tenant(row, owner)?,
            };
            let sealed = row.bytes("sealed")?;
            match self.store.keyring.rewrap_field(&context, sealed) {
                Ok(Some(new)) => changes.push((id, sealed, new)),
                Ok(None) => {}
                Err(error) => batch.unreadable += self.skip(table, id, error)?,
            }
        }
        let update = format!("UPDATE {table} SET {column} = ? WHERE id = ? AND {column} = ?");
        if !changes.is_empty() {
            batch.wrapped = transact!(self.store.db, |tx| {
                let mut wrapped = 0;
                for (id, old, new) in &changes {
                    wrapped += tx.execute(update.clone(), &args![new, *id, *old]).await?;
                }
                Ok::<_, Fault>(End::Commit(wrapped))
            })?;
        }
        Ok(batch)
    }

    async fn bodies(&self, after: &str) -> Result<Batch, Fault> {
        let active = i64::from(self.store.keyring.active_version());
        let sql = "SELECT id, workspace_id, project_id, data_key_enc FROM payloads
                   WHERE id > ? AND key_version <> ? AND deleted_at IS NULL ORDER BY id LIMIT ?";
        let mut tx = self.store.db.read().await?;
        let rows = tx.rows(sql, &args![after, active, BATCH]).await?;
        drop(tx);
        let mut batch = Batch::default();
        let mut changes = Vec::with_capacity(rows.len());
        for row in &rows {
            let id = row.text("id")?;
            batch.last = Some(id.to_owned());
            let context = BodyContext {
                payload: row.parse::<PayloadId>("id")?,
                workspace: row.parse("workspace_id")?,
                project: row.parse("project_id")?,
            };
            let sealed = row.bytes("data_key_enc")?;
            match self.store.keyring.rewrap_body_key(&context, sealed) {
                Ok(Some((new, version))) => changes.push((id, sealed, new, i64::from(version))),
                Ok(None) => {}
                Err(error) => batch.unreadable += self.skip("payloads", id, error)?,
            }
        }
        if !changes.is_empty() {
            batch.wrapped = transact!(self.store.db, |tx| {
                let mut wrapped = 0;
                for (id, old, new, version) in &changes {
                    let sql = "UPDATE payloads SET data_key_enc = ?, key_version = ?
                               WHERE id = ? AND data_key_enc = ?";
                    wrapped += tx.execute(sql, &args![new, *version, *id, *old]).await?;
                }
                Ok::<_, Fault>(End::Commit(wrapped))
            })?;
        }
        Ok(batch)
    }

    /// A damaged value is counted and passed over. A missing key ends the work, because it can come back.
    fn skip(&self, table: &'static str, id: &str, error: CryptoError) -> Result<u64, Fault> {
        match Fault::from(error) {
            Fault::Store(StoreError::Corrupt(_)) => {
                tracing::warn!(event = "keys.value_unreadable", table, id);
                Ok(1)
            }
            fault => Err(fault),
        }
    }

    async fn others(&self, now: Timestamp) -> Result<Vec<InstanceKeys>, Fault> {
        let since = now.as_micros() - i64::try_from(ALIVE.as_micros()).unwrap_or(0);
        let mut tx = self.store.db.read().await?;
        let sql = "SELECT key_versions FROM instances WHERE heartbeat_at >= ? AND id <> ?";
        let rows = tx.rows(sql, &args![since, self.instance]).await?;
        rows.iter().map(|row| row.json("key_versions")).collect()
    }
}

fn tenant(row: &Row, owner: Owner) -> Result<Tenant, Fault> {
    Ok(match owner {
        Owner::Instance => Tenant::Instance,
        Owner::Workspace => match row.opt_parse("workspace_id")? {
            Some(workspace) => Tenant::Workspace(workspace),
            None => Tenant::Instance,
        },
        Owner::Project | Owner::Message => {
            Tenant::Project(row.parse("workspace_id")?, row.parse("project_id")?)
        }
    })
}

#[cfg(not(test))]
async fn boundary() {}
#[cfg(test)]
use crate::tests::crash::boundary;

impl KeyStore for Rotation {
    fn counted(&self) -> KeyCount {
        self.0.count().clone()
    }

    fn references(&self, version: u32) -> Reading<'_, u64> {
        Box::pin(self.0.store.db.key_references(version))
    }

    fn others(&self, now: Timestamp) -> Reading<'_, Vec<InstanceKeys>> {
        Box::pin(async move { Ok(self.0.others(now).await?) })
    }

    fn backups(&self) -> Reading<'_, Vec<(u32, u64)>> {
        Box::pin(async {
            let load = async {
                let mut tx = self.0.store.db.read().await?;
                let sql = "SELECT key_version, COUNT(*) AS n FROM backups
                           WHERE file IS NOT NULL AND key_version IS NOT NULL GROUP BY key_version";
                let rows = tx.rows(sql, &[]).await?;
                let counts = rows.iter();
                let counts = counts.map(|row| Ok((row.number("key_version")?, row.number("n")?)));
                counts.collect::<Result<Vec<_>, Fault>>()
            };
            Ok(load.await?)
        })
    }

    fn needs_older_database(&self) -> Reading<'_, bool> {
        Box::pin(async {
            if !self.0.is_configured {
                return Ok(true);
            }
            let mut tx = self.0.store.db.read().await?;
            let sql = "SELECT id FROM storage_moves WHERE state = 'done' AND source_deleted_at IS NULL LIMIT 1";
            Ok(tx.row(sql, &[] as &[Arg<'_>]).await?.is_some())
        })
    }

    fn record(&self, entry: AuditEntry) -> Reading<'_, ()> {
        Box::pin(async move {
            let store = &self.0.store;
            let recorded: Result<(), Fault> =
                audited!(store, std::slice::from_ref(&entry), |_tx| End::Commit(()));
            Ok(recorded?)
        })
    }

    fn wrap_again(&self) {
        self.0.changed.notify_one();
    }
}
