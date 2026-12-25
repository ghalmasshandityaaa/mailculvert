//! Connections and transactions.

use std::{
    fs::{File, TryLockError},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use mailculvert_app::ports::StoreError;
use sqlx::{
    Executor as _, MySql, MySqlPool, PgPool, Pool, Postgres, Sqlite, SqlitePool,
    pool::PoolOptions,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use tokio::sync::OnceCell;

use crate::{
    dialect::{Dialect, Tx},
    error::Fault,
    migrate::MigrateError,
};

const SQLITE_READERS: u32 = 4;
/// Runs of one transaction, the first included.
const MAX_RUNS: u32 = 10;
const RETRY_STEP: Duration = Duration::from_millis(5);

/// The critical database. Clones share its connections.
#[derive(Clone, Debug)]
pub struct Db(Pools);

#[derive(Clone, Debug)]
enum Pools {
    /// SQLite has one writer at a time. With one writing connection, writers wait in the pool, in order,
    /// and never fail with a busy database.
    Sqlite {
        writer: SqlitePool,
        readers: SqlitePool,
        /// Marks the one process that may migrate and serve this file. The operating system releases it when
        /// the process ends in any way, so a crash never blocks the next start.
        lock: Arc<OnceCell<File>>,
        lock_path: Arc<Path>,
    },
    Postgres(PgPool),
    MySql(MySqlPool),
}

/// How a transaction ends when nothing went wrong.
pub(crate) enum End<T> {
    Commit(T),
    /// Undo everything and still return a result.
    Rollback(T),
}

fn connect_error(error: sqlx::Error) -> StoreError {
    match error {
        // The text can quote the connection URL, which holds a password.
        sqlx::Error::Configuration(_) => {
            StoreError::Unavailable("the database URL is not valid".into())
        }
        other => Fault::from(other).into(),
    }
}

impl Db {
    /// Opens or creates a database file. Every commit is durable before it returns.
    pub async fn sqlite(path: &Path) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true);
        let writer = PoolOptions::<Sqlite>::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options.clone())
            .await
            .map_err(connect_error)?;
        let readers = PoolOptions::<Sqlite>::new()
            .max_connections(SQLITE_READERS)
            .connect_with(options.pragma("query_only", "ON"))
            .await
            .map_err(connect_error)?;
        let mut lock_path = path.as_os_str().to_owned();
        lock_path.push(".lock");
        let lock_path = PathBuf::from(lock_path);
        Ok(Self(Pools::Sqlite {
            writer,
            readers,
            lock: Arc::default(),
            lock_path: lock_path.into(),
        }))
    }

    pub async fn postgres(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let pool = PoolOptions::<Postgres>::new()
            .max_connections(max_connections)
            .connect(url)
            .await
            .map_err(connect_error)?;
        Ok(Self(Pools::Postgres(pool)))
    }

    pub async fn mysql(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let pool = PoolOptions::<MySql>::new()
            .max_connections(max_connections)
            // MySQL's default, REPEATABLE READ, would sum quota buckets from a snapshot taken before the
            // limit was locked, and so oversell. PostgreSQL already defaults to READ COMMITTED.
            .after_connect(|connection, _| {
                Box::pin(async move {
                    connection
                        .execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
                        .await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .map_err(connect_error)?;
        Ok(Self(Pools::MySql(pool)))
    }

    pub async fn close(&self) {
        match &self.0 {
            Pools::Sqlite {
                writer, readers, ..
            } => {
                readers.close().await;
                writer.close().await;
            }
            Pools::Postgres(pool) => pool.close().await,
            Pools::MySql(pool) => pool.close().await,
        }
    }

    pub const fn dialect(&self) -> Dialect {
        match &self.0 {
            Pools::Sqlite { .. } => Dialect::Sqlite,
            Pools::Postgres(_) => Dialect::Postgres,
            Pools::MySql(_) => Dialect::MySql,
        }
    }

    /// Takes a SQLite database for this process alone, until the last clone of this `Db` is gone. The others
    /// may have several instances.
    pub(crate) async fn hold(&self) -> Result<(), MigrateError> {
        let Pools::Sqlite {
            lock, lock_path, ..
        } = &self.0
        else {
            return Ok(());
        };
        let take = || async {
            let path = Arc::clone(lock_path);
            let taken = tokio::task::spawn_blocking(move || take_lock(&path)).await;
            taken.map_err(|error| StoreError::Unavailable(Box::new(error)))?
        };
        lock.get_or_try_init(take).await.map(|_| ())
    }

    /// Whether no other process can be serving this database, as far as that matters.
    pub(crate) fn is_held(&self) -> bool {
        match &self.0 {
            Pools::Sqlite { lock, .. } => lock.initialized(),
            Pools::Postgres(_) | Pools::MySql(_) => true,
        }
    }

    pub async fn begin(&self) -> Result<Tx, Fault> {
        Ok(match &self.0 {
            // Taking the write lock first avoids the deadlock of two readers that both want to write.
            Pools::Sqlite { writer, .. } => Tx::Sqlite(writer.begin_with("BEGIN IMMEDIATE").await?),
            Pools::Postgres(pool) => Tx::Postgres(begin(pool).await?),
            Pools::MySql(pool) => Tx::MySql(begin(pool).await?),
        })
    }

    /// A transaction for reading only. Dropping it is enough.
    pub async fn read(&self) -> Result<Tx, Fault> {
        match &self.0 {
            Pools::Sqlite { readers, .. } => Ok(Tx::Sqlite(begin(readers).await?)),
            _ => self.begin().await,
        }
    }

    /// Ends one run of a transaction. `None` asks for another run.
    pub(crate) async fn finish<T>(
        tx: Tx,
        result: Result<End<T>, Fault>,
        run: &mut u32,
    ) -> Result<Option<T>, Fault> {
        let fault = match result {
            Ok(End::Commit(value)) => match tx.commit().await {
                Ok(()) => return Ok(Some(value)),
                Err(fault) => fault,
            },
            Ok(End::Rollback(value)) => {
                tx.rollback().await?;
                return Ok(Some(value));
            }
            Err(fault) => {
                // The first error says more than a failed rollback, which the database does by itself
                // when the connection closes.
                let _ = tx.rollback().await;
                fault
            }
        };
        if *run == MAX_RUNS || !matches!(fault, Fault::Contention(_)) {
            return Err(fault);
        }
        tracing::debug!(event = "store.transaction_retried", run = *run);
        tokio::time::sleep(RETRY_STEP * *run).await;
        *run += 1;
        Ok(None)
    }
}

/// Runs the body in one transaction, and again after a deadlock or serialization failure.
///
/// The body may run several times, so it must have no effect outside the transaction. It stands in a loop,
/// so the compiler already refuses to move a captured value out. A connection that breaks during the
/// commit is not retried: the commit may have succeeded.
///
/// This is a macro because the futures of the ports must be `Send`, which the compiler cannot prove yet
/// for an `async` closure that borrows its argument.
macro_rules! transact {
    ($db:expr, |$tx:ident| $body:expr) => {
        async {
            let mut run = 1;
            loop {
                let mut open = $db.begin().await?;
                let result = async {
                    let $tx = &mut open;
                    $body
                }
                .await;
                if let Some(value) = $crate::db::Db::finish(open, result, &mut run).await? {
                    break Ok::<_, $crate::error::Fault>(value);
                }
            }
        }
        .await
    };
}
pub(crate) use transact;

fn take_lock(path: &Path) -> Result<File, MigrateError> {
    let unavailable = |error: std::io::Error| StoreError::Unavailable(Box::new(error));
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(unavailable)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(MigrateError::InUse),
        Err(TryLockError::Error(error)) => Err(unavailable(error).into()),
    }
}

async fn begin<DB: sqlx::Database>(
    pool: &Pool<DB>,
) -> Result<sqlx::Transaction<'static, DB>, sqlx::Error> {
    pool.begin().await
}
