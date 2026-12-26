//! A transactional outbox: an application writes a row in the transaction of its own change, and this
//! connector turns the row into a message. For PostgreSQL, MySQL and SQLite.
//!
//! **Identity:** server, database, table and key. A second row with the key of an earlier one is the same
//! message, even when the earlier row is gone, so the key column must be unique and never reuse a value.
//!
//! **Acknowledgement:** a claim sets the status `claimed` and a time after which others may take the row again,
//! in one short transaction. While a message is in work the claim is renewed. The row becomes `sent` or
//! `failed` after the commit, and only if the claim is still ours.
//!
//! **Egress:** sqlx opens its own sockets, so it gets the checked address itself and has no name to look up
//! again: `hostaddr` for PostgreSQL, and the address as the host for MySQL. The certificate must still be for
//! the host of the settings. A connection that the pool replaces goes to the same checked address; when that
//! one stops answering, the source starts over with a new check.

mod sql;

use std::{
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use mailculvert_app::{
    ports::{BoxFuture, TestStep},
    sources::StoredSource,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, submission::SourcePosition};
use mailculvert_providers::egress::Egress;
use sqlx::{
    AssertSqlSafe, ConnectOptions, Executor, MySqlConnection, MySqlPool, PgPool, Row, SqlitePool,
    mysql::{MySqlConnectOptions, MySqlSslMode},
    pool::PoolOptions,
    postgres::{PgConnectOptions, PgSslMode},
    sqlite::SqliteConnectOptions,
};
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Shared, step},
    settings::{Server, Settings, TLS_FAILED},
    source::{Arrival, Client, Outcome, Payload, Receipt, Refusal, Session, SourceError},
};
use sql::{Dialect, Names, Statements};

const CONNECTIONS: u32 = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Runs of one statement that lost against another transaction.
const MAX_RUNS: u32 = 5;
const MAX_REASON: usize = 255;

struct Outbox {
    place: Place,
    names: Names,
    /// What makes the keys of this table different from those of another one.
    identity: Vec<String>,
    poll: Duration,
    claim: Duration,
    max_payload: i64,
}

enum Place {
    Server {
        dialect: Dialect,
        server: Server,
        username: String,
        password: Secret<String>,
        database: String,
        egress: Egress,
    },
    File(PathBuf),
}

pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    let settings = Settings::new(source)?;
    let names = Names {
        table: settings.text("table")?,
        key: settings.text("key_column")?,
        payload: settings.text("payload_column")?,
        status: settings.text("status_column")?,
        attempts: settings.text("attempts_column")?,
        available_at: settings.text("available_at_column")?,
        reason: settings.text("reason_column")?,
    };
    names.check()?;
    let (place, mut identity) = if source.record.kind == "sqlite_outbox" {
        let file = settings.text("file")?;
        let place = Place::File(source_file(
            shared.config.source_directory.as_deref(),
            &file,
        )?);
        (place, vec![file])
    } else {
        let server = settings.server()?;
        let database = settings.text("database")?;
        let identity = vec![
            server.host.clone(),
            server.port.to_string(),
            database.clone(),
        ];
        let place = Place::Server {
            dialect: match source.record.kind.as_str() {
                "mysql_outbox" => Dialect::MySql,
                _ => Dialect::Postgres,
            },
            server,
            username: settings.text("username")?,
            password: settings.secret("password")?,
            database,
            egress: shared.egress.clone(),
        };
        (place, identity)
    };
    identity.push(names.table.clone());
    Ok(Box::new(Outbox {
        place,
        names,
        identity,
        poll: Duration::from_secs(settings.number("poll_seconds")?),
        claim: Duration::from_secs(settings.number("claim_seconds")?),
        max_payload: i64::try_from(shared.limit(&source.record)).unwrap_or(i64::MAX),
    }))
}

fn source_file(directory: Option<&Path>, file: &str) -> Outcome<PathBuf> {
    let directory = directory.ok_or(SourceError::Failed(
        "this gateway has no directory for source databases",
    ))?;
    let mut parts = Path::new(file).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(name)), None) if name == file => Ok(directory.join(name)),
        _ => Err(SourceError::Settings {
            field: "file",
            problem: "This is a file name without a directory.",
        }),
    }
}

// Database ------------------------------------------------------------------------------------

#[derive(Clone)]
enum Db {
    Postgres(PgPool),
    MySql(MySqlPool),
    Sqlite(SqlitePool),
}

/// The same code for each of the three pools, whose types have nothing in common.
macro_rules! each {
    ($db:expr, |$pool:ident| $body:expr) => {
        match $db {
            Db::Postgres($pool) => $body,
            Db::MySql($pool) => $body,
            Db::Sqlite($pool) => $body,
        }
    };
}

macro_rules! query {
    ($sql:expr, $values:expr) => {{
        let mut query = sqlx::query(AssertSqlSafe($sql));
        for value in $values {
            query = match value {
                Value::Integer(number) => query.bind(*number),
                Value::Text(text) => query.bind(text.clone()),
            };
        }
        query
    }};
}

enum Value {
    Integer(i64),
    Text(String),
}

impl From<i64> for Value {
    fn from(number: i64) -> Self {
        Self::Integer(number)
    }
}

impl From<&str> for Value {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

/// MySQL has the same general code for a missing right, an expired password and a wrong statement.
fn is_denied_by_mysql(error: &(dyn sqlx::error::DatabaseError + 'static)) -> bool {
    let error = error.try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>();
    error.is_some_and(|error| matches!(error.number(), 1044 | 1142 | 1143 | 1820 | 1862))
}

/// Only the code: the texts of databases quote values, users and addresses.
fn failed(what: &'static str) -> impl Fn(sqlx::Error) -> SourceError {
    move |error| match error {
        sqlx::Error::Database(error) => match error.code() {
            Some(code) if matches!(&*code, "28000" | "28P01") => {
                SourceError::SignIn("the sign-in was refused")
            }
            Some(code) if &*code == "42501" || is_denied_by_mysql(&*error) => {
                SourceError::SignIn(what)
            }
            Some(code) => {
                let code = code.chars().filter(char::is_ascii_alphanumeric).take(8);
                SourceError::Refused(what, code.collect())
            }
            None => SourceError::Failed(what),
        },
        sqlx::Error::Tls(_) => SourceError::Failed(TLS_FAILED),
        // This is how a refused certificate arrives here.
        sqlx::Error::Io(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            SourceError::Failed(TLS_FAILED)
        }
        _ => SourceError::Failed(what),
    }
}

/// Another transaction was in the way: a deadlock, or SQLite's one writer.
fn is_contention(error: &sqlx::Error) -> bool {
    let code = error.as_database_error().and_then(|error| error.code());
    code.is_some_and(|code| matches!(&*code, "40001" | "40P01" | "5" | "6" | "261" | "517"))
}

async fn in_time<T>(work: impl Future<Output = Result<T, sqlx::Error>>) -> Result<T, sqlx::Error> {
    let done = tokio::time::timeout(STATEMENT_TIMEOUT, work).await;
    done.unwrap_or(Err(sqlx::Error::PoolTimedOut))
}

impl Db {
    async fn execute(&self, sql: &str, values: &[Value]) -> Result<u64, sqlx::Error> {
        let mut run = 1;
        loop {
            let work = async {
                each!(self, |pool| Ok(query!(sql.to_owned(), values)
                    .execute(pool)
                    .await?
                    .rows_affected()))
            };
            match in_time(work).await {
                Err(error) if is_contention(&error) && run < MAX_RUNS => run += 1,
                result => return result,
            }
        }
    }

    /// The first column of the first row.
    async fn number(&self, sql: &str, values: &[Value]) -> Result<Option<i64>, sqlx::Error> {
        in_time(async {
            each!(self, |pool| {
                let row = query!(sql.to_owned(), values).fetch_optional(pool).await?;
                row.map(|row| row.try_get(0)).transpose()
            })
        })
        .await
    }

    async fn text(&self, sql: &str, values: &[Value]) -> Result<Option<String>, sqlx::Error> {
        in_time(async {
            each!(self, |pool| {
                let row = query!(sql.to_owned(), values).fetch_optional(pool).await?;
                Ok(row.map(|row| row.try_get(0)).transpose()?.flatten())
            })
        })
        .await
    }

    async fn close(&self) {
        each!(self, |pool| pool.close().await);
    }
}

fn postgres(
    address: SocketAddr,
    (server, username, password, database): (&Server, &str, &Secret<String>, &str),
) -> PgConnectOptions {
    let mode = if server.encrypted {
        PgSslMode::VerifyFull
    } else {
        PgSslMode::Disable
    };
    let options = PgConnectOptions::new_without_pgpass()
        .host(&server.host)
        .hostaddr(address.ip())
        .port(address.port())
        .username(username)
        .password(password.expose())
        .database(database)
        .application_name("mailculvert")
        .ssl_mode(mode)
        .disable_statement_logging();
    match &server.authorities {
        Some(pem) => options.ssl_root_cert_from_pem(pem.clone().into_bytes()),
        None => options,
    }
}

fn mysql(
    address: SocketAddr,
    (server, username, password, database): (&Server, &str, &Secret<String>, &str),
) -> MySqlConnectOptions {
    let mode = if server.encrypted {
        MySqlSslMode::VerifyIdentity
    } else {
        MySqlSslMode::Disabled
    };
    let options = MySqlConnectOptions::new()
        .host(&address.ip().to_string())
        .tls_sni_servername(&server.host)
        .port(address.port())
        .username(username)
        .password(password.expose())
        .database(database)
        .ssl_mode(mode)
        .disable_statement_logging();
    match &server.authorities {
        Some(pem) => options.ssl_ca_from_pem(pem.clone().into_bytes()),
        None => options,
    }
}

impl Place {
    const fn dialect(&self) -> Dialect {
        match self {
            Self::Server { dialect, .. } => *dialect,
            Self::File(_) => Dialect::Sqlite,
        }
    }

    async fn connect(&self) -> Outcome<Db> {
        let (dialect, server, login, egress) = match self {
            Self::File(path) => return sqlite(path).await,
            Self::Server {
                dialect,
                server,
                username,
                password,
                database,
                egress,
            } => {
                let login = (server, username.as_str(), password, database.as_str());
                (*dialect, server, login, egress)
            }
        };
        let failed = failed("the connection to the database failed");
        let mut last = SourceError::Failed("the database cannot be reached");
        for address in server.check(egress).await? {
            let connected = if dialect == Dialect::MySql {
                let pool = PoolOptions::new()
                    .max_connections(CONNECTIONS)
                    .acquire_timeout(CONNECT_TIMEOUT)
                    // The default would lock gaps between rows and block the application's inserts.
                    .after_connect(|connection: &mut MySqlConnection, _| {
                        Box::pin(async move {
                            let level = "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED";
                            connection.execute(level).await.map(|_| ())
                        })
                    });
                pool.connect_with(mysql(address, login))
                    .await
                    .map(Db::MySql)
            } else {
                let pool = PoolOptions::new()
                    .max_connections(CONNECTIONS)
                    .acquire_timeout(CONNECT_TIMEOUT);
                pool.connect_with(postgres(address, login))
                    .await
                    .map(Db::Postgres)
            };
            match connected {
                Ok(db) => return Ok(db),
                Err(error) => last = failed(error),
            }
        }
        Err(last)
    }
}

async fn sqlite(path: &Path) -> Outcome<Db> {
    // The journal mode belongs to the application, so it stays as it is.
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false)
        // The file comes from somewhere else, and its schema may call functions.
        .pragma("trusted_schema", "OFF")
        .disable_statement_logging();
    let pool = PoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECT_TIMEOUT);
    let pool = pool.connect_with(options).await;
    Ok(Db::Sqlite(
        pool.map_err(failed("the database file cannot be opened"))?,
    ))
}

// Checks --------------------------------------------------------------------------------------

impl Outbox {
    /// Checks columns, key and permissions, and changes nothing. A key that is not unique, or whose values
    /// come back, would lose messages without a trace.
    async fn check(&self, db: &Db) -> Outcome<Statements> {
        let dialect = self.place.dialect();
        let unreadable = failed("the table cannot be read");
        let column_type = self.key_type(db).await.map_err(&unreadable)?;
        let column_type = column_type.ok_or(SourceError::Settings {
            field: "key_column",
            problem: "The table or this column does not exist, or the user may not see it.",
        })?;
        let parameter = dialect.key_parameter(&column_type);
        let parameter = parameter.ok_or(SourceError::Settings {
            field: "key_column",
            problem: "This column is neither an integer nor text nor, in PostgreSQL, a UUID.",
        })?;
        let is_unique = self.is_key_unique(db).await.map_err(&unreadable)?;
        if is_unique != Some(1) {
            return Err(SourceError::Settings {
                field: "key_column",
                problem: "This column is not unique by itself, or SQLite would use its values again: an \
                          integer key needs AUTOINCREMENT.",
            });
        }
        let statements = Statements::new(dialect, &self.names, parameter);
        let dry_run = in_time(async {
            each!(db, |pool| {
                let mut transaction = pool.begin_with(dialect.begin()).await?;
                let values = [Value::from(0), Value::from(0)];
                query!(statements.find.clone(), &values)
                    .fetch_all(&mut *transaction)
                    .await?;
                let values = [Value::from(0), Value::from("")];
                query!(statements.dry_run(&self.names), &values)
                    .execute(&mut *transaction)
                    .await?;
                transaction.rollback().await
            })
        });
        dry_run
            .await
            .map_err(failed("a column is missing or the user may not use it"))?;
        Ok(statements)
    }

    async fn key_type(&self, db: &Db) -> Result<Option<String>, sqlx::Error> {
        let (schema, table) = self.names.table_parts();
        let key = self.names.key.as_str();
        match db {
            Db::Postgres(_) => {
                let table = self.names.quoted_table(Dialect::Postgres);
                let sql = "SELECT format_type(atttypid, NULL) FROM pg_attribute
                           WHERE attrelid = to_regclass($1) AND attname = $2 AND NOT attisdropped";
                db.text(sql, &[table.as_str().into(), key.into()]).await
            }
            Db::MySql(_) => {
                let sql = "SELECT CAST(COLUMN_TYPE AS CHAR) FROM information_schema.COLUMNS
                           WHERE TABLE_SCHEMA = COALESCE(NULLIF(?, ''), DATABASE()) AND TABLE_NAME = ?
                             AND COLUMN_NAME = ?";
                db.text(
                    sql,
                    &[schema.unwrap_or_default().into(), table.into(), key.into()],
                )
                .await
            }
            Db::Sqlite(_) => {
                let sql = "SELECT type FROM pragma_table_info(?, ?) WHERE name = ? COLLATE NOCASE";
                db.text(
                    sql,
                    &[table.into(), schema.unwrap_or("main").into(), key.into()],
                )
                .await
            }
        }
    }

    async fn is_key_unique(&self, db: &Db) -> Result<Option<i64>, sqlx::Error> {
        let (schema, table) = self.names.table_parts();
        let key = self.names.key.as_str();
        match db {
            Db::Postgres(_) => {
                let table = self.names.quoted_table(Dialect::Postgres);
                let sql = "SELECT CAST(1 AS BIGINT) FROM pg_index i
                           JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                           WHERE i.indrelid = to_regclass($1) AND a.attname = $2 AND i.indisunique
                             AND i.indisvalid AND i.indpred IS NULL AND i.indnkeyatts = 1 LIMIT 1";
                db.number(sql, &[table.as_str().into(), key.into()]).await
            }
            Db::MySql(_) => {
                let sql = "SELECT 1 FROM information_schema.STATISTICS
                           WHERE TABLE_SCHEMA = COALESCE(NULLIF(?, ''), DATABASE()) AND TABLE_NAME = ?
                           GROUP BY INDEX_NAME
                           HAVING COUNT(*) = 1 AND MAX(NON_UNIQUE) = 0 AND MAX(COLUMN_NAME = ?) = 1
                             AND COUNT(SUB_PART) = 0 LIMIT 1";
                db.number(
                    sql,
                    &[schema.unwrap_or_default().into(), table.into(), key.into()],
                )
                .await
            }
            Db::Sqlite(_) => {
                // An integer primary key is SQLite's own row number, and that of a deleted last row is given
                // out again, unless the table says AUTOINCREMENT.
                let sql = "SELECT CASE
                             WHEN c.pk = 1 AND upper(c.type) = 'INTEGER' THEN
                               (SELECT upper(sql) LIKE '%AUTOINCREMENT%' FROM sqlite_schema WHERE name = ?1)
                             WHEN c.pk = 1 THEN 1
                             ELSE EXISTS (
                               SELECT 1 FROM pragma_index_list(?1) l
                               WHERE l.\"unique\" = 1 AND l.partial = 0
                                 AND (SELECT group_concat(i.name) FROM pragma_index_info(l.name) i)
                                   = c.name)
                           END
                           FROM pragma_table_info(?1) c
                           WHERE c.name = ?2 COLLATE NOCASE
                             AND (SELECT count(*) FROM pragma_table_info(?1) WHERE pk > 0) <= 1";
                db.number(sql, &[table.into(), key.into()]).await
            }
        }
    }
}

impl Client for Outbox {
    fn open(&self) -> BoxFuture<'_, Outcome<Box<dyn Session>>> {
        Box::pin(async {
            let db = self.place.connect().await?;
            let statements = self.check(&db).await?;
            Ok(Box::new(OutboxSession {
                table: Arc::new(Table {
                    db,
                    statements,
                    claim: self.claim,
                }),
                identity: self.identity.clone(),
                poll: self.poll,
                max_payload: self.max_payload,
            }) as Box<dyn Session>)
        })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            let mut steps = Vec::new();
            let connect = self.place.connect();
            let connected = step(
                &mut steps,
                "connection",
                "Connected and signed in.",
                connect,
            )
            .await;
            if let Some(db) = connected {
                let passed = "The table, its key and the permissions fit.";
                step(&mut steps, "table", passed, self.check(&db)).await;
                db.close().await;
            }
            steps
        })
    }
}

// Work ----------------------------------------------------------------------------------------

/// What a session shares with its receipts.
struct Table {
    db: Db,
    statements: Statements,
    claim: Duration,
}

struct OutboxSession {
    table: Arc<Table>,
    identity: Vec<String>,
    poll: Duration,
    max_payload: i64,
}

/// Key, attempts before this one, size, and the payload unless it is missing or too large.
type FoundRow = (String, i64, Option<i64>, Option<String>);

fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis().div_ceil(1000)).unwrap_or(i64::MAX)
}

impl OutboxSession {
    async fn claim(&self, max: usize) -> Result<Vec<FoundRow>, sqlx::Error> {
        let Table {
            db,
            statements,
            claim,
        } = &*self.table;
        let begin = statements.begin();
        let limit = i64::try_from(max).unwrap_or(i64::MAX);
        in_time(async {
            each!(db, |pool| {
                let mut transaction = pool.begin_with(begin).await?;
                let values = [Value::from(self.max_payload), Value::from(limit)];
                let found = query!(statements.find.clone(), &values);
                let found = found.fetch_all(&mut *transaction).await?;
                let rows = found.iter().map(|row| {
                    Ok((
                        row.try_get(0)?,
                        row.try_get(1)?,
                        row.try_get(2)?,
                        row.try_get(3)?,
                    ))
                });
                let rows = rows.collect::<Result<Vec<FoundRow>, sqlx::Error>>()?;
                if rows.is_empty() {
                    transaction.rollback().await?;
                    return Ok(rows);
                }
                let mut values = vec![Value::from(seconds(*claim))];
                values.extend(rows.iter().map(|(key, ..)| Value::from(key.as_str())));
                let claimed = query!(statements.claim(rows.len()), &values);
                claimed.execute(&mut *transaction).await?;
                transaction.commit().await?;
                Ok(rows)
            })
        })
        .await
    }

    fn arrival(&self, (key, attempts, size, payload): FoundRow) -> Arrival {
        let identity = serde_json::to_string(&(&self.identity, &key)).ok();
        let position = identity.and_then(|text| SourcePosition::try_from(text).ok());
        let size = size.and_then(|size| u64::try_from(size).ok());
        let message = match payload {
            Some(text) => Ok(Payload {
                envelope: None,
                body: text.into_bytes(),
            }),
            None if size.is_some() => Err(ErrorCode::MessageTooLarge.into()),
            None => Err(Refusal::new(
                ErrorCode::ValidationFailed,
                "The row holds no message.",
            )),
        };
        let attempts = attempts.saturating_add(1);
        Arrival {
            position: position.ok_or(Refusal::new(
                ErrorCode::ValidationFailed,
                "The key of the row is too long.",
            )),
            message,
            size: size.unwrap_or(0),
            attempt: u32::try_from(attempts).unwrap_or(u32::MAX),
            receipt: Box::new(Claim {
                table: Arc::clone(&self.table),
                key,
                attempts,
            }),
        }
    }
}

impl Session for OutboxSession {
    fn receive<'a>(
        &'a self,
        max: usize,
        stop: &'a CancellationToken,
    ) -> BoxFuture<'a, Outcome<Vec<Arrival>>> {
        Box::pin(async move {
            while !stop.is_cancelled() {
                match self.claim(max).await {
                    Ok(rows) if !rows.is_empty() => {
                        return Ok(rows.into_iter().map(|row| self.arrival(row)).collect());
                    }
                    Ok(_) => {}
                    Err(error) if is_contention(&error) => {}
                    Err(error) => return Err(failed("the rows cannot be claimed")(error)),
                }
                stop.run_until_cancelled(tokio::time::sleep(self.poll))
                    .await;
            }
            Ok(Vec::new())
        })
    }

    fn lag(&self) -> BoxFuture<'_, Outcome<Option<u64>>> {
        Box::pin(async {
            let count = self.table.db.number(&self.table.statements.lag, &[]).await;
            let count = count.map_err(failed("the waiting rows cannot be counted"))?;
            Ok(count.and_then(|count| u64::try_from(count).ok()))
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move { self.table.db.close().await })
    }
}

struct Claim {
    table: Arc<Table>,
    key: String,
    /// Raised by every claim, so it also tells this claim from a later one.
    attempts: i64,
}

impl Claim {
    /// `false` when the row was claimed again meanwhile.
    async fn change(&self, sql: &str, value: Option<Value>) -> Outcome<bool> {
        let mut values: Vec<_> = value.into_iter().collect();
        values.extend([Value::from(self.key.as_str()), Value::from(self.attempts)]);
        let changed = self.table.db.execute(sql, &values).await;
        Ok(changed.map_err(failed("the row cannot be changed"))? > 0)
    }

    async fn give_back(&self, after: i64) -> Outcome {
        let retry = &self.table.statements.retry;
        self.change(retry, Some(after.into())).await.map(|_| ())
    }
}

impl Receipt for Claim {
    fn accept(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(async {
            self.change(&self.table.statements.accept, None)
                .await
                .map(|_| ())
        })
    }

    /// The row itself is what is kept.
    fn keeps_refused(&self) -> bool {
        true
    }

    fn refuse(&mut self, refusal: Refusal) -> BoxFuture<'_, Outcome<bool>> {
        Box::pin(async move {
            let mut reason = format!("{}: {}", refusal.code, refusal.reason);
            reason.truncate(MAX_REASON);
            let refuse = &self.table.statements.refuse;
            self.change(refuse, Some(Value::Text(reason))).await?;
            Ok(true)
        })
    }

    fn retry(&mut self, after: Duration) -> BoxFuture<'_, Outcome> {
        Box::pin(self.give_back(seconds(after).max(1)))
    }

    fn release(&mut self) -> BoxFuture<'_, Outcome> {
        Box::pin(self.give_back(0))
    }

    fn lease(&self) -> Option<Duration> {
        Some(self.table.claim)
    }

    fn renew(&mut self) -> BoxFuture<'_, Outcome<bool>> {
        let claim = seconds(self.table.claim);
        Box::pin(async move {
            self.change(&self.table.statements.renew, Some(claim.into()))
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_file_cannot_leave_its_directory() {
        let directory = Some(Path::new("/data/sources"));
        assert_eq!(
            source_file(directory, "shop.db").unwrap(),
            Path::new("/data/sources/shop.db")
        );
        for file in [
            "../mailculvert.db",
            "/etc/passwd",
            "a/b.db",
            "..",
            ".",
            "a/",
            "",
        ] {
            assert!(source_file(directory, file).is_err(), "{file}");
        }
        assert!(source_file(None, "shop.db").is_err());
    }

    #[test]
    fn the_clients_get_the_checked_address_and_no_name() {
        let server = Server::for_test("db.example.com", 5432, true);
        let password = Secret::new("p".to_owned());
        let login = (&server, "u", &password, "d");
        let address = "203.0.113.7:5432".parse().unwrap();
        let url = postgres(address, login).to_url_lossy();
        assert!(
            url.query_pairs()
                .any(|(name, value)| name == "hostaddr" && value == "203.0.113.7")
        );
        let mysql = mysql(address, login);
        assert_eq!(mysql.get_host(), "203.0.113.7");
        assert!(matches!(mysql.get_ssl_mode(), MySqlSslMode::VerifyIdentity));
    }
}
