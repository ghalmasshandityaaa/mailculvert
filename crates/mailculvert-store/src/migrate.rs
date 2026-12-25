//! Schema migrations of the critical store.

use std::time::Duration;

use mailculvert_app::ports::StoreError;
use mailculvert_domain::time::Timestamp;

use crate::{
    db::Db,
    dialect::{Dialect, Tx, args},
    error::Fault,
    hex, sha256,
};

struct Migration {
    version: i64,
    source: &'static str,
}

/// In ascending order. A released migration never changes: its checksum is stored.
const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    source: include_str!("../../../migrations/critical/0001_core.sql"),
}];

/// How long an instance waits for another one that is migrating.
const LOCK_TIMEOUT: Duration = Duration::from_secs(300);
/// An arbitrary constant that only this program uses.
const POSTGRES_LOCK: i64 = 0x6d61_696c_6375_6c76;

#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error("the database has schema version {found}, but this program knows only {supported}")]
    NewerDatabase { found: i64, supported: i64 },
    #[error("migration {version} was changed after it was applied")]
    ChecksumMismatch { version: i64 },
    /// MySQL cannot undo DDL. Restore the backup, or drop the database if it was new.
    #[error("migration {version} was interrupted and left the database incomplete")]
    Interrupted { version: i64 },
    #[error("another instance is still migrating the database")]
    Locked,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<Fault> for MigrateError {
    fn from(fault: Fault) -> Self {
        Self::Store(fault.into())
    }
}

impl Db {
    /// Brings the schema up to date. Safe to call from several instances at once: one migrates, the
    /// others wait and then find nothing to do.
    pub async fn migrate(&self, now: Timestamp) -> Result<(), MigrateError> {
        migrate(self, MIGRATIONS, now).await
    }
}

async fn migrate(db: &Db, migrations: &[Migration], now: Timestamp) -> Result<(), MigrateError> {
    // On SQLite this holds the write lock, and everything below is one transaction.
    let mut tx = db.begin().await?;
    match db.dialect() {
        Dialect::Sqlite => {}
        Dialect::Postgres => {
            tx.raw(format!(
                "SET LOCAL lock_timeout = {}",
                LOCK_TIMEOUT.as_millis()
            ))
            .await?;
            tx.rows(
                "SELECT 1 FROM (SELECT pg_advisory_xact_lock(?)) held",
                &args![POSTGRES_LOCK],
            )
            .await?;
        }
        // Belongs to the connection, not to the transaction: DDL commits.
        Dialect::MySql => {
            let locked = tx
                .row(
                    "SELECT CAST(GET_LOCK(CONCAT('mailculvert:', SHA1(DATABASE())), ?) AS SIGNED) AS held",
                    &args![i64::try_from(LOCK_TIMEOUT.as_secs()).unwrap_or(i64::MAX)],
                )
                .await?;
            if !locked.is_some_and(|row| row.int("held").is_ok_and(|held| held == 1)) {
                return Err(MigrateError::Locked);
            }
        }
    }
    let result = apply(&mut tx, migrations, now).await;
    if db.dialect() == Dialect::MySql {
        // A lost connection releases the lock as well.
        let _ = tx
            .rows(
                "SELECT RELEASE_LOCK(CONCAT('mailculvert:', SHA1(DATABASE()))) AS released",
                &[],
            )
            .await;
    }
    result?;
    Ok(tx.commit().await?)
}

async fn apply(tx: &mut Tx, migrations: &[Migration], now: Timestamp) -> Result<(), MigrateError> {
    let create = "CREATE TABLE IF NOT EXISTS schema_migrations (
                    version BIGINT NOT NULL PRIMARY KEY,
                    checksum {KEY} NOT NULL,
                    started_at BIGINT NOT NULL,
                    finished_at BIGINT
                  ) {TABLE}";
    for statement in tx.dialect().ddl(create) {
        tx.raw(statement).await?;
    }
    let applied = tx
        .rows(
            "SELECT version, checksum, finished_at FROM schema_migrations ORDER BY version",
            &[],
        )
        .await?;
    let supported = migrations.last().map_or(0, |last| last.version);
    // Look at everything before changing anything.
    for row in &applied {
        let version = row.int("version")?;
        let Some(known) = migrations.iter().find(|m| m.version == version) else {
            return Err(MigrateError::NewerDatabase {
                found: version,
                supported,
            });
        };
        if row.text("checksum")? != checksum(known) {
            return Err(MigrateError::ChecksumMismatch { version });
        }
        if row.opt_int("finished_at")?.is_none() {
            return Err(MigrateError::Interrupted { version });
        }
    }
    for migration in &migrations[applied.len().min(migrations.len())..] {
        let version = migration.version;
        tx.execute(
            "INSERT INTO schema_migrations (version, checksum, started_at) VALUES (?, ?, ?)",
            &args![version, checksum(migration), now],
        )
        .await?;
        for statement in tx.dialect().ddl(migration.source) {
            tx.raw(statement).await?;
        }
        tx.execute(
            "UPDATE schema_migrations SET finished_at = ? WHERE version = ?",
            &args![now, version],
        )
        .await?;
        tracing::info!(event = "store.migrated", version);
    }
    Ok(())
}

fn checksum(migration: &Migration) -> String {
    hex(&sha256(migration.source.as_bytes()))
}
