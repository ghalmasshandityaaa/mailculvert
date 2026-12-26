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

#[derive(Clone, Copy)]
pub struct Migration {
    pub version: i64,
    pub source: &'static str,
}

/// In ascending order. A released migration never changes: its checksum is stored.
pub(crate) const MIGRATIONS: &[Migration] = &[Migration {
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
    #[error("the database has schema version {found}, but this program needs {supported}")]
    OlderDatabase { found: i64, supported: i64 },
    /// SQLite serves one process. Several need PostgreSQL or MySQL.
    #[error("another process is using this database")]
    InUse,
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
    /// Brings the schema up to date. On SQLite this first takes the database for this process alone, and
    /// keeps it until the process ends: a newer version that is started by mistake must not change the
    /// schema under a running one. On the others several instances may call it at once: one migrates, the
    /// others wait and then find nothing to do.
    pub async fn migrate(&self, now: Timestamp) -> Result<(), MigrateError> {
        migrate(self, MIGRATIONS, now).await
    }

    /// What [`Self::migrate`] would do.
    pub async fn upgrade(&self) -> Result<Upgrade, MigrateError> {
        Ok(match upgrade(self, MIGRATIONS).await? {
            0 => Upgrade::New,
            count if count == MIGRATIONS.len() => Upgrade::Nothing,
            count => Upgrade::Needed {
                from: MIGRATIONS[count - 1].version,
                to: supported(MIGRATIONS),
            },
        })
    }

    /// For commands that run next to a server: fails unless the schema is exactly the one of this program.
    /// Takes no lock and changes nothing.
    pub async fn check_schema(&self) -> Result<(), MigrateError> {
        let mut tx = self.read().await?;
        let supported = supported(MIGRATIONS);
        let older = |found| Err(MigrateError::OlderDatabase { found, supported });
        let table = tx.dialect().find_table();
        if tx.row(table, &args!["schema_migrations"]).await?.is_none() {
            return older(0);
        }
        let applied = applied(&mut tx, MIGRATIONS).await?;
        if applied.len() < MIGRATIONS.len() {
            return older(applied.last().copied().unwrap_or(0));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Upgrade {
    /// There is no schema yet.
    New,
    Nothing,
    Needed {
        from: i64,
        to: i64,
    },
}

/// How many of the migrations are in the database.
pub(crate) async fn upgrade(db: &Db, migrations: &[Migration]) -> Result<usize, MigrateError> {
    let mut tx = db.read().await?;
    let table = tx.dialect().find_table();
    if tx.row(table, &args!["schema_migrations"]).await?.is_none() {
        return Ok(0);
    }
    Ok(applied(&mut tx, migrations).await?.len())
}

fn supported(migrations: &[Migration]) -> i64 {
    migrations.last().map_or(0, |last| last.version)
}

/// The versions in the database. Fails when one of them is not exactly as this program knows it.
async fn applied(tx: &mut Tx, migrations: &[Migration]) -> Result<Vec<i64>, MigrateError> {
    let rows = tx
        .rows(
            "SELECT version, checksum, finished_at FROM schema_migrations ORDER BY version",
            &[],
        )
        .await?;
    let mut versions = Vec::with_capacity(rows.len());
    for row in &rows {
        let version = row.int("version")?;
        let Some(known) = migrations.iter().find(|m| m.version == version) else {
            return Err(MigrateError::NewerDatabase {
                found: version,
                supported: supported(migrations),
            });
        };
        if row.text("checksum")? != checksum(known) {
            return Err(MigrateError::ChecksumMismatch { version });
        }
        if row.opt_int("finished_at")?.is_none() {
            return Err(MigrateError::Interrupted { version });
        }
        versions.push(version);
    }
    Ok(versions)
}

pub async fn migrate(
    db: &Db,
    migrations: &[Migration],
    now: Timestamp,
) -> Result<(), MigrateError> {
    db.hold().await?;
    // On SQLite everything below is one transaction.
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
    // Looks at everything before changing anything.
    let applied = applied(tx, migrations).await?;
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

pub(crate) fn checksum(migration: &Migration) -> String {
    hex(&sha256(migration.source.as_bytes()))
}
