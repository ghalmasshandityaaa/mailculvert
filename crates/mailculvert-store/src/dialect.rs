//! Every difference between SQLite, PostgreSQL and MySQL. No other module names one of them in SQL.
//!
//! Statements are written once, with `?` placeholders and these tokens:
//!
//! | Token | SQLite | PostgreSQL | MySQL |
//! |---|---|---|---|
//! | `{INT}` (cast target) | `BIGINT` | `BIGINT` | `SIGNED` |
//! | `{SKIP_LOCKED}` | | `FOR UPDATE SKIP LOCKED` | `FOR UPDATE SKIP LOCKED` |
//! | `{SHARE}` | | `FOR SHARE` | `FOR SHARE` |
//! | `{FORCE name}` | | | `FORCE INDEX (name)` |
//!
//! SQLite needs no locking clause: a writing transaction holds the only write lock.

use std::{borrow::Cow, fmt::Write as _, str::FromStr};

use mailculvert_app::ports::StoreError;
use mailculvert_domain::{id, time::Timestamp};
use sqlx::{
    AssertSqlSafe, ColumnIndex, MySql, Postgres, SqlSafeStr as _, SqlStr, Sqlite, Transaction,
    mysql::{MySqlDatabaseError, MySqlRow},
    postgres::PgRow,
    sqlite::SqliteRow,
};

use crate::error::Fault;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Sqlite,
    Postgres,
    MySql,
}

impl Dialect {
    /// The only place where SQL text that is not a literal reaches sqlx. The text is assembled from
    /// literals of this crate; values always travel as arguments.
    pub fn render(self, sql: Cow<'static, str>) -> SqlStr {
        if self != Self::Postgres && !sql.contains('{') {
            return AssertSqlSafe(sql).into_sql_str();
        }
        let mut out = String::with_capacity(sql.len() + 32);
        let mut placeholders = 0_u32;
        let mut quoted = false;
        let mut rest = &*sql;
        while let Some(at) = rest.find(['?', '{', '\'']) {
            out.push_str(&rest[..at]);
            let found = rest.as_bytes()[at];
            rest = &rest[at + 1..];
            match found {
                b'\'' => {
                    quoted = !quoted;
                    out.push('\'');
                }
                b'?' if self == Self::Postgres && !quoted => {
                    placeholders += 1;
                    // Writing to a String cannot fail.
                    let _ = write!(out, "${placeholders}");
                }
                b'{' if !quoted => {
                    let (token, after) = rest.split_once('}').unwrap_or((rest, ""));
                    self.token(token, &mut out);
                    rest = after;
                }
                other => out.push(char::from(other)),
            }
        }
        out.push_str(rest);
        AssertSqlSafe(out).into_sql_str()
    }

    fn token(self, token: &str, out: &mut String) {
        if let Some(index) = token.strip_prefix("FORCE ") {
            if self == Self::MySql {
                let _ = write!(out, "FORCE INDEX ({index})");
            }
            return;
        }
        let [sqlite, postgres, mysql] = match token {
            "INT" => ["BIGINT", "BIGINT", "SIGNED"],
            "SKIP_LOCKED" => ["", "FOR UPDATE SKIP LOCKED", "FOR UPDATE SKIP LOCKED"],
            "SHARE" => ["", "FOR SHARE", "FOR SHARE"],
            "KEY" => ["TEXT", "VARCHAR(191)", "VARCHAR(191)"],
            "ADDRESS" => ["TEXT", "VARCHAR(255)", "VARCHAR(255)"],
            "TEXT" => ["TEXT", "TEXT", "LONGTEXT"],
            "BLOB" => ["BLOB", "BYTEA", "LONGBLOB"],
            "TABLE" => [
                "STRICT",
                "",
                "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
            ],
            // Left as it is, the database rejects the statement and names the token.
            _ => return out.push_str(token),
        };
        out.push_str(match self {
            Self::Sqlite => sqlite,
            Self::Postgres => postgres,
            Self::MySql => mysql,
        });
    }

    /// Splits a migration into statements. Comments must stand on their own lines.
    pub fn ddl(self, source: &str) -> Vec<String> {
        let code: String = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .flat_map(|line| [line, "\n"])
            .collect();
        code.split(';')
            .map(str::trim)
            .filter(|statement| !statement.is_empty())
            .map(|statement| match self {
                Self::Sqlite => statement.replace("BIGINT", "INTEGER"),
                Self::Postgres | Self::MySql => statement.to_owned(),
            })
            .collect()
    }

    /// Finds a table of the current database. Argument: its name.
    pub const fn find_table(self) -> &'static str {
        match self {
            Self::Sqlite => "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            Self::Postgres => {
                "SELECT table_name FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_name = ?"
            }
            Self::MySql => {
                "SELECT table_name FROM information_schema.tables
                 WHERE table_schema = DATABASE() AND table_name = ?"
            }
        }
    }

    /// Lanes with due work of one class, in ID order starting behind a given lane. Arguments: class (as
    /// often as the returned number says), now, class, that lane, limit. Paused lanes are left out.
    ///
    /// The cost grows with the number of lanes, not with the backlog. MySQL has a loose index scan
    /// for `GROUP BY`; the others jump from lane to lane with a recursive query.
    pub fn due_lanes(self) -> (&'static str, usize) {
        match self {
            Self::Sqlite | Self::Postgres => (
                "WITH RECURSIVE turns (lane) AS (
                   SELECT MIN(due_lane) FROM jobs WHERE class = ?
                   UNION ALL
                   SELECT (SELECT MIN(j.due_lane) FROM jobs j WHERE j.class = ? AND j.due_lane > turns.lane)
                   FROM turns WHERE turns.lane IS NOT NULL
                 )
                 SELECT lane FROM (
                   SELECT lane, (SELECT MIN(j.due_at) FROM jobs j WHERE j.class = ? AND j.due_lane = turns.lane) AS head
                   FROM turns WHERE lane IS NOT NULL
                 ) heads WHERE head <= ?
                   AND NOT EXISTS (SELECT 1 FROM queue_pauses p WHERE p.lane IN ('', heads.lane) AND p.class IN ('', ?))
                 ORDER BY (lane > ?) DESC, lane LIMIT ?",
                3,
            ),
            Self::MySql => (
                "SELECT lane FROM (
                   SELECT due_lane AS lane, MIN(due_at) AS head FROM jobs FORCE INDEX (jobs_due)
                   WHERE class = ? AND due_lane > '' GROUP BY due_lane
                 ) heads WHERE head <= ?
                   AND NOT EXISTS (SELECT 1 FROM queue_pauses p WHERE p.lane IN ('', heads.lane) AND p.class IN ('', ?))
                 ORDER BY (lane > ?) DESC, lane LIMIT ?",
                1,
            ),
        }
    }
}

/// One statement argument. Columns are integers, text or bytes, and so are arguments; a NULL keeps its
/// type because PostgreSQL asks for it.
#[derive(Clone, Debug)]
pub enum Arg<'a> {
    Int(Option<i64>),
    Text(Option<Cow<'a, str>>),
    Bytes(Option<&'a [u8]>),
}

macro_rules! arg_from {
    ($($from:ty => $variant:ident($value:ident => $into:expr);)+) => {$(
        impl<'a> From<$from> for Arg<'a> {
            fn from($value: $from) -> Self {
                Self::$variant(Some($into))
            }
        }

        impl<'a> From<Option<$from>> for Arg<'a> {
            fn from(value: Option<$from>) -> Self {
                Self::$variant(value.map(|$value| $into))
            }
        }
    )+};
}

arg_from! {
    i64 => Int(value => value);
    Timestamp => Int(value => value.as_micros());
    bool => Int(value => i64::from(value));
    &'a str => Text(value => Cow::Borrowed(value));
    &'a String => Text(value => Cow::Borrowed(value.as_str()));
    String => Text(value => Cow::Owned(value));
    &'a [u8] => Bytes(value => value);
    &'a Vec<u8> => Bytes(value => value.as_slice());
    id::WorkspaceId => Text(value => Cow::Owned(value.to_string()));
    id::ProjectId => Text(value => Cow::Owned(value.to_string()));
    id::UserId => Text(value => Cow::Owned(value.to_string()));
    id::CredentialId => Text(value => Cow::Owned(value.to_string()));
    id::SourceId => Text(value => Cow::Owned(value.to_string()));
    id::SubmissionId => Text(value => Cow::Owned(value.to_string()));
    id::MessageId => Text(value => Cow::Owned(value.to_string()));
    id::RecipientId => Text(value => Cow::Owned(value.to_string()));
    id::JobId => Text(value => Cow::Owned(value.to_string()));
    id::AttemptId => Text(value => Cow::Owned(value.to_string()));
    id::AccountId => Text(value => Cow::Owned(value.to_string()));
    id::QuotaGroupId => Text(value => Cow::Owned(value.to_string()));
    id::LimitId => Text(value => Cow::Owned(value.to_string()));
    id::ReservationId => Text(value => Cow::Owned(value.to_string()));
    id::PoolId => Text(value => Cow::Owned(value.to_string()));
    id::PolicyId => Text(value => Cow::Owned(value.to_string()));
    id::RequestId => Text(value => Cow::Owned(value.to_string()));
    id::PayloadId => Text(value => Cow::Owned(value.to_string()));
    id::EventId => Text(value => Cow::Owned(value.to_string()));
    id::OutboxId => Text(value => Cow::Owned(value.to_string()));
    id::InstanceId => Text(value => Cow::Owned(value.to_string()));
    id::SessionId => Text(value => Cow::Owned(value.to_string()));
    id::SmtpSessionId => Text(value => Cow::Owned(value.to_string()));
    id::SuppressionId => Text(value => Cow::Owned(value.to_string()));
}

/// Builds the argument list of a statement.
macro_rules! args {
    ($($value:expr),* $(,)?) => { [$($crate::dialect::Arg::from($value)),*] };
}
pub(crate) use args;

pub enum Tx {
    Sqlite(Transaction<'static, Sqlite>),
    Postgres(Transaction<'static, Postgres>),
    MySql(Transaction<'static, MySql>),
}

macro_rules! bound {
    ($db:ty, $sql:expr, $args:expr) => {{
        let mut query = sqlx::query::<$db>($sql);
        for arg in $args {
            query = match arg {
                Arg::Int(value) => query.bind(*value),
                Arg::Text(value) => query.bind(value.as_deref()),
                Arg::Bytes(value) => query.bind(*value),
            };
        }
        query
    }};
}

impl Tx {
    pub fn dialect(&self) -> Dialect {
        match self {
            Self::Sqlite(_) => Dialect::Sqlite,
            Self::Postgres(_) => Dialect::Postgres,
            Self::MySql(_) => Dialect::MySql,
        }
    }

    /// Returns the number of rows the condition matched, also when a value did not change.
    pub async fn execute(
        &mut self,
        sql: impl Into<Cow<'static, str>>,
        args: &[Arg<'_>],
    ) -> Result<u64, Fault> {
        #[cfg(test)]
        crate::tests::crash::boundary().await;
        let sql = self.dialect().render(sql.into());
        Ok(match self {
            Self::Sqlite(tx) => bound!(Sqlite, sql, args)
                .execute(&mut **tx)
                .await?
                .rows_affected(),
            Self::Postgres(tx) => bound!(Postgres, sql, args)
                .execute(&mut **tx)
                .await?
                .rows_affected(),
            Self::MySql(tx) => bound!(MySql, sql, args)
                .execute(&mut **tx)
                .await?
                .rows_affected(),
        })
    }

    pub async fn rows(
        &mut self,
        sql: impl Into<Cow<'static, str>>,
        args: &[Arg<'_>],
    ) -> Result<Vec<Row>, Fault> {
        let sql = self.dialect().render(sql.into());
        Ok(match self {
            Self::Sqlite(tx) => wrap(
                bound!(Sqlite, sql, args).fetch_all(&mut **tx).await?,
                Row::Sqlite,
            ),
            Self::Postgres(tx) => wrap(
                bound!(Postgres, sql, args).fetch_all(&mut **tx).await?,
                Row::Postgres,
            ),
            Self::MySql(tx) => wrap(
                bound!(MySql, sql, args).fetch_all(&mut **tx).await?,
                Row::MySql,
            ),
        })
    }

    /// The first row, for statements that return at most one.
    pub async fn row(
        &mut self,
        sql: impl Into<Cow<'static, str>>,
        args: &[Arg<'_>],
    ) -> Result<Option<Row>, Fault> {
        Ok(self.rows(sql, args).await?.into_iter().next())
    }

    /// Runs DDL and other statements that databases do not prepare.
    pub async fn raw(&mut self, sql: String) -> Result<(), Fault> {
        let sql = self.dialect().render(sql.into());
        match self {
            Self::Sqlite(tx) => {
                sqlx::raw_sql(sql).execute(&mut **tx).await?;
            }
            Self::Postgres(tx) => {
                sqlx::raw_sql(sql).execute(&mut **tx).await?;
            }
            Self::MySql(tx) => {
                sqlx::raw_sql(sql).execute(&mut **tx).await?;
            }
        }
        Ok(())
    }

    /// `into` is a table with its column list.
    pub async fn insert<const N: usize>(
        &mut self,
        into: &'static str,
        rows: &[[Arg<'_>; N]],
    ) -> Result<(), Fault> {
        // Below every parameter limit: SQLite allows 32,766, the others 65,535.
        for chunk in rows.chunks(100) {
            let sql = format!(
                "INSERT INTO {into} VALUES {}",
                repeat(&format!("({})", marks(N)), chunk.len())
            );
            self.execute(sql, chunk.as_flattened()).await?;
        }
        Ok(())
    }

    pub async fn commit(self) -> Result<(), Fault> {
        #[cfg(test)]
        crate::tests::crash::boundary().await;
        match self {
            Self::Sqlite(tx) => tx.commit().await?,
            Self::Postgres(tx) => tx.commit().await?,
            Self::MySql(tx) => tx.commit().await?,
        }
        #[cfg(test)]
        crate::tests::crash::boundary().await;
        Ok(())
    }

    pub async fn rollback(self) -> Result<(), Fault> {
        match self {
            Self::Sqlite(tx) => tx.rollback().await?,
            Self::Postgres(tx) => tx.rollback().await?,
            Self::MySql(tx) => tx.rollback().await?,
        }
        Ok(())
    }
}

/// `?, ?, ?`
pub fn marks(count: usize) -> String {
    repeat("?", count)
}

fn repeat(item: &str, count: usize) -> String {
    let mut list = String::with_capacity((item.len() + 2) * count);
    for i in 0..count {
        list.push_str(if i == 0 { "" } else { ", " });
        list.push_str(item);
    }
    list
}

fn wrap<R>(rows: Vec<R>, row: fn(R) -> Row) -> Vec<Row> {
    rows.into_iter().map(row).collect()
}

pub enum Row {
    Sqlite(SqliteRow),
    Postgres(PgRow),
    MySql(MySqlRow),
}

macro_rules! getters {
    ($($name:ident -> $type:ty;)+) => {$(
        /// Fails when the column holds NULL or another type.
        pub fn $name(&self, column: &'static str) -> Result<$type, Fault> {
            match self {
                Self::Sqlite(row) => get(row, column),
                Self::Postgres(row) => get(row, column),
                Self::MySql(row) => get(row, column),
            }
        }
    )+};
}

fn get<'r, R, T>(row: &'r R, column: &'static str) -> Result<T, Fault>
where
    R: sqlx::Row,
    &'static str: ColumnIndex<R>,
    T: sqlx::Decode<'r, R::Database> + sqlx::Type<R::Database>,
{
    row.try_get(column).map_err(|_| Fault::corrupt(column))
}

impl Row {
    getters! {
        int -> i64;
        opt_int -> Option<i64>;
        text -> &str;
        opt_text -> Option<&str>;
        bytes -> &[u8];
        opt_bytes -> Option<&[u8]>;
    }

    pub fn flag(&self, column: &'static str) -> Result<bool, Fault> {
        Ok(self.int(column)? != 0)
    }

    pub fn time(&self, column: &'static str) -> Result<Timestamp, Fault> {
        self.int(column).map(Timestamp::from_micros)
    }

    pub fn opt_time(&self, column: &'static str) -> Result<Option<Timestamp>, Fault> {
        Ok(self.opt_int(column)?.map(Timestamp::from_micros))
    }

    /// An unsigned number of any width.
    pub fn number<T: TryFrom<i64>>(&self, column: &'static str) -> Result<T, Fault> {
        T::try_from(self.int(column)?).map_err(|_| Fault::corrupt(column))
    }

    /// An identifier or a code.
    pub fn parse<T: FromStr>(&self, column: &'static str) -> Result<T, Fault> {
        self.text(column)?
            .parse()
            .map_err(|_| Fault::corrupt(column))
    }

    pub fn opt_parse<T: FromStr>(&self, column: &'static str) -> Result<Option<T>, Fault> {
        self.opt_text(column)?
            .map(str::parse)
            .transpose()
            .map_err(|_| Fault::corrupt(column))
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self, column: &'static str) -> Result<T, Fault> {
        serde_json::from_str(self.text(column)?).map_err(|_| Fault::corrupt(column))
    }
}

/// A database error without its message, which can quote stored values.
#[derive(Debug, thiserror::Error)]
#[error("database error {code} {constraint}")]
struct DatabaseFault {
    code: String,
    constraint: String,
}

impl From<sqlx::Error> for Fault {
    fn from(error: sqlx::Error) -> Self {
        let sqlx::Error::Database(database) = error else {
            return Self::Store(StoreError::Unavailable(Box::new(error)));
        };
        // MySQL reports most conditions under the SQLSTATE HY000, so its own number decides.
        let code = match database.try_downcast_ref::<MySqlDatabaseError>() {
            Some(mysql) => format!("mysql {}", mysql.number()),
            None => database.code().unwrap_or_default().into_owned(),
        };
        let kind = match code.as_str() {
            // SQLite: busy, recovery, snapshot, timeout. PostgreSQL: serialization failure, deadlock.
            // MySQL: lock wait timeout, deadlock.
            "5" | "261" | "517" | "773" | "40001" | "40P01" | "mysql 1205" | "mysql 1213" => {
                Self::Contention
            }
            _ if database.is_unique_violation() => Self::Duplicate,
            // SQLITE_FULL, disk_full, ER_DISK_FULL, ER_RECORD_FILE_FULL.
            "13" | "53100" | "mysql 1021" | "mysql 1114" => return Self::Store(StoreError::Full),
            _ => |source| Self::Store(StoreError::Unavailable(source)),
        };
        #[cfg(test)]
        let code = format!("{code}: {}", database.message());
        kind(Box::new(DatabaseFault {
            code,
            constraint: database.constraint().unwrap_or_default().to_owned(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_placeholders_and_tokens_but_not_quoted_text() {
        let sql = "SELECT '?{INT}', CAST(a AS {INT}) FROM t {FORCE i} WHERE b = ? AND c = ? {SKIP_LOCKED}";
        let render = |dialect: Dialect| dialect.render(sql.into()).as_str().to_owned();
        assert_eq!(
            render(Dialect::Postgres),
            "SELECT '?{INT}', CAST(a AS BIGINT) FROM t  WHERE b = $1 AND c = $2 FOR UPDATE SKIP LOCKED"
        );
        assert_eq!(
            render(Dialect::MySql),
            "SELECT '?{INT}', CAST(a AS SIGNED) FROM t FORCE INDEX (i) WHERE b = ? AND c = ? FOR UPDATE SKIP LOCKED"
        );
        assert_eq!(
            render(Dialect::Sqlite),
            "SELECT '?{INT}', CAST(a AS BIGINT) FROM t  WHERE b = ? AND c = ? "
        );
    }

    #[test]
    fn splits_migrations_at_statements_and_not_inside_comments() {
        let source =
            "-- one; two\nCREATE TABLE a (x BIGINT);\n  -- three;\nCREATE INDEX i ON a (x);\n";
        assert_eq!(
            Dialect::Sqlite.ddl(source),
            ["CREATE TABLE a (x INTEGER)", "CREATE INDEX i ON a (x)"]
        );
    }
}
