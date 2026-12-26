//! Connections and transactions.

use std::{
    borrow::Cow,
    fs::{File, TryLockError},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr as _,
    sync::Arc,
    time::Duration,
};

use mailculvert_app::{
    ports::StoreError,
    storage::{Engine, ServerAddress},
};
use sqlx::{
    Connection as _, Executor as _, MySql, MySqlPool, PgPool, Pool, Postgres, SqlSafeStr as _,
    Sqlite, SqlitePool,
    mysql::{MySqlConnectOptions, MySqlDatabaseError, MySqlSslMode},
    pool::PoolOptions,
    postgres::{PgConnectOptions, PgSslMode},
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous},
};
use tokio::sync::OnceCell;
use url::Url;

use crate::{
    dialect::{Dialect, Row, Tx},
    error::Fault,
    migrate::MigrateError,
};

const SQLITE_READERS: u32 = 4;
/// Runs of one transaction, the first included.
const MAX_RUNS: u32 = 10;
const RETRY_STEP: Duration = Duration::from_millis(5);

/// The critical database. Clones share its connections.
#[derive(Clone, Debug)]
pub struct Db {
    pools: Pools,
    /// Every transaction that writes fails unless the database still has this epoch and is not frozen.
    epoch: Option<i64>,
}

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

/// Why there is no connection. The text holds no address, name or password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConnectError(Cow<'static, str>);

impl ConnectError {
    pub fn new(text: impl Into<Cow<'static, str>>) -> Self {
        Self(text.into())
    }
}

impl From<StoreError> for ConnectError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Unavailable(cause) => match cause.downcast::<Self>() {
                Ok(known) => *known,
                Err(_) => Self::new("the database does not answer"),
            },
            other => Self::new(other.to_string()),
        }
    }
}

const POSTGRES_ADVICE: &str = "for a certificate authority of your own, add sslrootcert=/path/to/ca.pem to the \
     URL; to do without this check on a private network, write sslmode=require, or sslmode=disable for a \
     server without TLS";
const MYSQL_ADVICE: &str = "for a certificate authority of your own, add ssl-ca=/path/to/ca.pem to the URL; to \
     do without this check on a private network, write ssl-mode=REQUIRED, or ssl-mode=PREFERRED for a server \
     that may have no TLS";

/// Says what to write when the server is not the one that the URL asks for.
fn server_error(error: sqlx::Error, advice: &str) -> StoreError {
    if let sqlx::Error::Configuration(_) = error {
        return connect_error(error);
    }
    let known = ConnectError::from(error);
    if known.0 == TLS_FAILED {
        let text = format!("{known}, or the server has no TLS; {advice}");
        return StoreError::Unavailable(Box::new(ConnectError::new(text)));
    }
    StoreError::Unavailable(Box::new(known))
}

/// sqlx would fall back to plain text and take any certificate. Whoever wants that has to write it.
fn postgres_options(url: &str) -> Result<PgConnectOptions, StoreError> {
    let options = PgConnectOptions::from_str(url).map_err(connect_error)?;
    let is_here = options.get_socket().is_some() || is_loopback(options.get_host());
    // This one decides where the connection goes, whatever the host says.
    let mut elsewhere = values(url, &["hostaddr"])?;
    let is_elsewhere =
        std::env::var_os("PGHOSTADDR").is_some() || elsewhere.any(|address| !is_loopback(&address));
    let is_chosen = values(url, &TLS_MODE)?.next().is_some();
    Ok(if is_chosen || is_here && !is_elsewhere {
        options
    } else {
        options.ssl_mode(PgSslMode::VerifyFull)
    })
}

fn mysql_options(url: &str) -> Result<MySqlConnectOptions, StoreError> {
    let options = MySqlConnectOptions::from_str(url).map_err(connect_error)?;
    let is_here = options.get_socket().is_some() || is_loopback(options.get_host());
    let is_chosen = values(url, &TLS_MODE)?.next().is_some();
    Ok(if is_chosen || is_here {
        options
    } else {
        options.ssl_mode(MySqlSslMode::VerifyIdentity)
    })
}

/// Both names work for both databases.
const TLS_MODE: [&str; 2] = ["sslmode", "ssl-mode"];

fn values(url: &str, names: &[&str]) -> Result<std::vec::IntoIter<String>, StoreError> {
    let url = Url::parse(url);
    let url = url.map_err(|error| connect_error(sqlx::Error::Configuration(error.into())))?;
    let pairs = url.query_pairs();
    let pairs = pairs.filter(|(name, _)| names.contains(&&**name));
    let values: Vec<_> = pairs.map(|(_, value)| value.into_owned()).collect();
    Ok(values.into_iter())
}

fn is_loopback(host: &str) -> bool {
    let address = host.trim_start_matches('[').trim_end_matches(']');
    let address = address.parse::<IpAddr>();
    address.map_or(host == "localhost", |address| address.is_loopback())
}

fn note_connection(host: &str, is_verified: bool) {
    if is_verified {
        return;
    }
    if is_loopback(host) || host.starts_with('/') {
        tracing::info!(event = "storage.server_not_verified", host);
    } else {
        tracing::warn!(
            event = "storage.server_not_verified",
            host,
            "whoever can intercept this connection can read and change everything in the database"
        );
    }
}

impl From<sqlx::Error> for ConnectError {
    fn from(error: sqlx::Error) -> Self {
        Self::new(match &error {
            sqlx::Error::Database(database) => {
                let number = database.try_downcast_ref::<MySqlDatabaseError>();
                let number = number.map_or(0, MySqlDatabaseError::number);
                match (database.code().as_deref(), number) {
                    (Some("28P01" | "28000"), 0) | (_, 1045) => {
                        "the database refused the username or the password"
                    }
                    (Some("3D000"), 0) | (_, 1049) => "there is no database with this name",
                    (Some("42501"), 0) | (_, 1044) => "the user may not use this database",
                    (Some("53300"), 0) | (_, 1040) => "the database has no free connection",
                    _ => "the database refused the connection",
                }
            }
            sqlx::Error::Tls(_) => TLS_FAILED,
            // This is how a refused certificate arrives here.
            sqlx::Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidData => TLS_FAILED,
            _ => "the database does not answer",
        })
    }
}

const TLS_FAILED: &str =
    "the TLS handshake failed; the certificate may not be trusted or not be for this host";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For a MySQL connection to get ready after its last query was dropped, by a timeout or the shutdown.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

fn mysql_pool(max_connections: u32) -> PoolOptions<MySql> {
    PoolOptions::<MySql>::new()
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
        // sqlx notes that it waits for a result before it has prepared the statement. When the query is dropped
        // in between, no result ever comes: the connection would be lost to the pool, and closing the pool
        // would not end. The server rolls back what was open when the connection closes.
        .after_release(|connection, _| {
            Box::pin(async move {
                let ready = tokio::time::timeout(RELEASE_TIMEOUT, connection.flush()).await;
                Ok(ready.is_ok_and(|flushed| flushed.is_ok()))
            })
        })
}

impl Db {
    const fn over(pools: Pools) -> Self {
        Self { pools, epoch: None }
    }

    /// The same database, for writing only as long as it has this epoch.
    pub(crate) fn fenced(&self, epoch: i64) -> Self {
        Self {
            pools: self.pools.clone(),
            epoch: Some(epoch),
        }
    }

    /// For what must go on while the database is frozen. The caller checks the role itself.
    pub(crate) fn unfenced(&self) -> Self {
        Self::over(self.pools.clone())
    }

    /// The first step of every transaction that writes. The shared lock makes a change of role or gate wait
    /// for the transactions that passed.
    pub(crate) async fn admit(&self, tx: &mut Tx) -> Result<(), Fault> {
        if self.epoch.is_some() && self.fence(tx).await?.text("gate")? == "frozen" {
            return Err(StoreError::Paused.into());
        }
        Ok(())
    }

    /// The part of [`Self::admit`] that also holds while the database is frozen.
    pub(crate) async fn check_epoch(&self, tx: &mut Tx) -> Result<i64, Fault> {
        self.fence(tx).await?.int("epoch")
    }

    async fn fence(&self, tx: &mut Tx) -> Result<Row, Fault> {
        let row = tx.row(tx.dialect().admission(), &[]).await?;
        let row = row.ok_or(Fault::corrupt("storage_role"))?;
        if Some(row.int("epoch")?) != self.epoch {
            return Err(StoreError::Retired.into());
        }
        Ok(row)
    }

    /// Whether commits of SQLite wait for the disk. Off, a measurement prepares its data in minutes.
    #[cfg(all(test, feature = "containers"))]
    pub(crate) async fn sync(&self, on: bool) -> Result<(), StoreError> {
        if let Pools::Sqlite { writer, .. } = &self.pools {
            let sql = if on {
                "PRAGMA synchronous = FULL"
            } else {
                "PRAGMA synchronous = OFF"
            };
            sqlx::query(sql)
                .execute(writer)
                .await
                .map_err(connect_error)?;
        }
        Ok(())
    }

    /// Opens or creates a database file. Every commit is durable before it returns.
    pub async fn sqlite(path: &Path) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            // What is deleted is overwritten, so that it does not stay readable in free pages.
            .pragma("secure_delete", "ON");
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
        Ok(Self::over(Pools::Sqlite {
            writer,
            readers,
            lock: Arc::default(),
            lock_path: lock_path.into(),
        }))
    }

    /// Connects to an address that was checked. The host of `server` is only what the certificate must name.
    pub async fn server(
        address: SocketAddr,
        server: &ServerAddress,
        max_connections: u32,
    ) -> Result<Self, ConnectError> {
        note_connection(&server.host, server.encrypted);
        let pools = match server.engine {
            Engine::Postgres => {
                let mode = if server.encrypted {
                    PgSslMode::VerifyFull
                } else {
                    // Encrypts when the server can, but nobody proves who that is.
                    PgSslMode::Prefer
                };
                let mut options = PgConnectOptions::new_without_pgpass()
                    .host(&server.host)
                    .hostaddr(address.ip())
                    .port(address.port())
                    .username(&server.username)
                    .password(server.password.expose())
                    .database(&server.database)
                    .application_name("mailculvert")
                    .ssl_mode(mode);
                if let Some(pem) = &server.authorities {
                    options = options.ssl_root_cert_from_pem(pem.clone().into_bytes());
                }
                let pool = PoolOptions::new()
                    .max_connections(max_connections)
                    .acquire_timeout(CONNECT_TIMEOUT);
                Pools::Postgres(pool.connect_with(options).await?)
            }
            Engine::MySql => {
                let mode = if server.encrypted {
                    MySqlSslMode::VerifyIdentity
                } else {
                    MySqlSslMode::Preferred
                };
                let mut options = MySqlConnectOptions::new()
                    .host(&address.ip().to_string())
                    .tls_sni_servername(&server.host)
                    .port(address.port())
                    .username(&server.username)
                    .password(server.password.expose())
                    .database(&server.database)
                    .ssl_mode(mode);
                if let Some(pem) = &server.authorities {
                    options = options.ssl_ca_from_pem(pem.clone().into_bytes());
                }
                let pool = mysql_pool(max_connections).acquire_timeout(CONNECT_TIMEOUT);
                Pools::MySql(pool.connect_with(options).await?)
            }
        };
        Ok(Self::over(pools))
    }

    /// Verifies the server, unless the URL names a weaker mode or an address of this machine.
    pub async fn postgres(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let options = postgres_options(url)?;
        let is_verified = matches!(options.get_ssl_mode(), PgSslMode::VerifyFull);
        note_connection(options.get_host(), is_verified);
        let pool = PoolOptions::<Postgres>::new()
            .max_connections(max_connections)
            .connect_with(options)
            .await
            .map_err(|error| server_error(error, POSTGRES_ADVICE))?;
        Ok(Self::over(Pools::Postgres(pool)))
    }

    /// As [`Self::postgres`].
    pub async fn mysql(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let options = mysql_options(url)?;
        let is_verified = matches!(options.get_ssl_mode(), MySqlSslMode::VerifyIdentity);
        note_connection(options.get_host(), is_verified);
        let pool = mysql_pool(max_connections).connect_with(options).await;
        let pool = pool.map_err(|error| server_error(error, MYSQL_ADVICE))?;
        Ok(Self::over(Pools::MySql(pool)))
    }

    pub async fn close(&self) {
        match &self.pools {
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

    /// Takes earlier versions of changed pages out of the write-ahead log of SQLite. Does nothing for the others,
    /// which clean up by their own schedule.
    pub(crate) async fn empty_log(&self) -> Result<(), Fault> {
        let Pools::Sqlite { writer, .. } = &self.pools else {
            return Ok(());
        };
        for run in 1..=MAX_RUNS {
            let sql = "PRAGMA wal_checkpoint(TRUNCATE)";
            let row = sqlx::query(sql).fetch_one(writer).await?;
            if Row::Sqlite(row).int("busy")? == 0 {
                return Ok(());
            }
            // Somebody still reads from it.
            tokio::time::sleep(RETRY_STEP * 20 * run).await;
        }
        tracing::warn!(event = "store.log_not_emptied");
        Ok(())
    }

    /// Open connections, and how many of them are idle.
    pub fn connections(&self) -> (u32, usize) {
        match &self.pools {
            Pools::Sqlite {
                writer, readers, ..
            } => (
                writer.size() + readers.size(),
                writer.num_idle() + readers.num_idle(),
            ),
            Pools::Postgres(pool) => (pool.size(), pool.num_idle()),
            Pools::MySql(pool) => (pool.size(), pool.num_idle()),
        }
    }

    pub const fn dialect(&self) -> Dialect {
        match &self.pools {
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
        } = &self.pools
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
        match &self.pools {
            Pools::Sqlite { lock, .. } => lock.initialized(),
            Pools::Postgres(_) | Pools::MySql(_) => true,
        }
    }

    pub async fn begin(&self) -> Result<Tx, Fault> {
        Ok(match &self.pools {
            // Taking the write lock first avoids the deadlock of two readers that both want to write.
            Pools::Sqlite { writer, .. } => Tx::Sqlite(writer.begin_with("BEGIN IMMEDIATE").await?),
            Pools::Postgres(pool) => Tx::Postgres(begin(pool).await?),
            Pools::MySql(pool) => Tx::MySql(begin(pool).await?),
        })
    }

    /// A transaction for reading only. Dropping it is enough.
    pub async fn read(&self) -> Result<Tx, Fault> {
        match &self.pools {
            Pools::Sqlite { readers, .. } => Ok(Tx::Sqlite(begin(readers).await?)),
            _ => self.begin().await,
        }
    }

    /// A transaction that reads the whole database as it was at one moment, for as long as it takes. Writers go
    /// on meanwhile. Dropping it is enough.
    pub(crate) async fn snapshot(&self) -> Result<Tx, Fault> {
        match &self.pools {
            Pools::Sqlite { readers, .. } => {
                let mut tx = Tx::Sqlite(begin(readers).await?);
                // SQLite takes the snapshot at the first read, not at BEGIN.
                tx.rows("SELECT id FROM storage_role", &[]).await?;
                Ok(tx)
            }
            Pools::Postgres(pool) => {
                let begin = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
                let mut tx = Tx::Postgres(pool.begin_with(begin).await?);
                tx.rows("SELECT id FROM storage_role", &[]).await?;
                Ok(tx)
            }
            Pools::MySql(pool) => {
                let mut connection = pool.acquire().await?;
                // For the next transaction only.
                connection
                    .execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                    .await?;
                let begin = "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY";
                let begin = Some(begin.into_sql_str());
                Ok(Tx::MySql(
                    sqlx::Transaction::begin(connection, begin).await?,
                ))
            }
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
                    $db.admit(&mut open).await?;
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

#[cfg(test)]
mod tls {
    use super::*;

    #[test]
    fn a_server_elsewhere_is_verified_unless_the_url_says_otherwise() {
        for (url, mode) in [
            ("postgres://u:p@db.example.com/d", PgSslMode::VerifyFull),
            (
                "postgres://u:p@10.0.0.5/d?sslrootcert=/ca.pem",
                PgSslMode::VerifyFull,
            ),
            (
                "postgres://u:p@localhost.example.com/d",
                PgSslMode::VerifyFull,
            ),
            (
                "postgres://u:p@localhost/d?hostaddr=10.0.0.5",
                PgSslMode::VerifyFull,
            ),
            ("postgres://u:p@db/d?host=10.0.0.5", PgSslMode::VerifyFull),
            (
                "postgres://u:p@db.example.com/d?sslmode=require",
                PgSslMode::Require,
            ),
            (
                "postgres://u:p@db.example.com/d?ssl-mode=disable",
                PgSslMode::Disable,
            ),
            (
                "postgres://u:p@db.example.com/d?ssl%6Dode=prefer",
                PgSslMode::Prefer,
            ),
        ] {
            let found = postgres_options(url).unwrap().get_ssl_mode();
            assert_eq!(format!("{found:?}"), format!("{mode:?}"), "{url}");
        }
        for (url, mode) in [
            ("mysql://u:p@db.example.com/d", MySqlSslMode::VerifyIdentity),
            (
                "mysql://u:p@10.0.0.5/d?ssl-ca=/ca.pem",
                MySqlSslMode::VerifyIdentity,
            ),
            (
                "mysql://u:p@db.example.com/d?ssl-mode=REQUIRED",
                MySqlSslMode::Required,
            ),
            (
                "mysql://u:p@db.example.com/d?sslmode=DISABLED",
                MySqlSslMode::Disabled,
            ),
        ] {
            let found = mysql_options(url).unwrap().get_ssl_mode();
            assert_eq!(format!("{found:?}"), format!("{mode:?}"), "{url}");
        }
    }

    #[test]
    fn an_address_of_this_machine_may_do_without() {
        for url in [
            "postgres://u:p@localhost/d",
            "postgres://u:p@127.0.0.1/d",
            "postgres://u:p@[::1]/d",
            "postgres://u:p@db.example.com/d?host=/run/postgresql",
        ] {
            let found = postgres_options(url).unwrap().get_ssl_mode();
            assert!(!matches!(found, PgSslMode::VerifyFull), "{url}");
        }
        for url in [
            "mysql://u:p@127.0.0.1/d",
            "mysql://u:p@db/d?socket=/run/mysqld.sock",
        ] {
            let found = mysql_options(url).unwrap().get_ssl_mode();
            assert!(!matches!(found, MySqlSslMode::VerifyIdentity), "{url}");
        }
    }

    #[test]
    fn a_url_that_is_not_valid_is_not_quoted() {
        let error = postgres_options("postgres://u:canary@h/d?sslmode=canary").unwrap_err();
        let StoreError::Unavailable(cause) = error else {
            panic!("{error}");
        };
        assert!(!format!("{cause} {cause:?}").contains("canary"));
    }
}
