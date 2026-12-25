//! The statements for one table. Everything that differs between the databases is here.
//!
//! The names come from settings that passed `is_table_name` and `is_column_name`, so quoting them is enough.
//! Values are always bound.

use mailculvert_app::sources::{is_column_name, is_table_name};

use crate::source::{Outcome, SourceError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dialect {
    Postgres,
    MySql,
    Sqlite,
}

impl Dialect {
    fn quote(self, name: &str) -> String {
        // SQLite takes an unknown name in double quotes for a string, so a wrong column would go unnoticed.
        let mark = match self {
            Self::Postgres => '"',
            Self::MySql | Self::Sqlite => '`',
        };
        format!("{mark}{name}{mark}")
    }

    /// Seconds since the epoch by the clock of the database, which all instances share.
    const fn now(self) -> &'static str {
        match self {
            Self::Postgres => "CAST(EXTRACT(EPOCH FROM clock_timestamp()) AS BIGINT)",
            Self::MySql => "UNIX_TIMESTAMP()",
            Self::Sqlite => "unixepoch()",
        }
    }

    const fn text(self) -> &'static str {
        match self {
            Self::MySql => "CHAR",
            Self::Postgres | Self::Sqlite => "TEXT",
        }
    }

    const fn integer(self) -> &'static str {
        match self {
            Self::Postgres => "BIGINT",
            Self::MySql => "SIGNED",
            Self::Sqlite => "INTEGER",
        }
    }

    /// SQLite has one writer, so `BEGIN IMMEDIATE` is its lock.
    pub const fn begin(self) -> &'static str {
        match self {
            Self::Postgres | Self::MySql => "BEGIN",
            Self::Sqlite => "BEGIN IMMEDIATE",
        }
    }

    /// The key comes back from the table as text. This turns the parameter into the type of the column again,
    /// without which the index would not be used. `None` for a type that has no exact text form.
    pub fn key_parameter(self, column_type: &str) -> Option<&'static str> {
        let column_type = column_type.to_ascii_lowercase();
        let base = column_type.split(['(', ' ']).next().unwrap_or_default();
        Some(match (self, base) {
            (Self::Postgres, "bigint" | "integer" | "smallint") => "CAST(? AS BIGINT)",
            (Self::Postgres, "uuid") => "CAST(? AS UUID)",
            (Self::Postgres, "text" | "character") => "?",
            (Self::MySql, "tinyint" | "smallint" | "mediumint" | "int" | "bigint") => {
                if column_type.contains("unsigned") {
                    "CAST(? AS UNSIGNED)"
                } else {
                    "CAST(? AS SIGNED)"
                }
            }
            (Self::MySql, "char" | "varchar") => "?",
            (Self::Sqlite, "integer" | "int" | "bigint") => "CAST(? AS INTEGER)",
            (Self::Sqlite, "text" | "varchar" | "char") => "?",
            _ => return None,
        })
    }
}

/// PostgreSQL numbers its parameters. No name and no literal here contains a question mark.
pub(super) fn placeholders(dialect: Dialect, sql: &str) -> String {
    if dialect != Dialect::Postgres {
        return sql.to_owned();
    }
    let mut numbered = String::with_capacity(sql.len() + 16);
    for (number, part) in sql.split('?').enumerate() {
        if number > 0 {
            numbered.push_str(&format!("${number}"));
        }
        numbered.push_str(part);
    }
    numbered
}

#[derive(Clone)]
pub(super) struct Names {
    pub table: String,
    pub key: String,
    pub payload: String,
    pub status: String,
    pub attempts: String,
    pub available_at: String,
    pub reason: String,
}

impl Names {
    /// The settings were checked when they were saved. This is the last look before they become SQL.
    pub fn check(&self) -> Outcome {
        let columns = [
            &self.key,
            &self.payload,
            &self.status,
            &self.attempts,
            &self.available_at,
            &self.reason,
        ];
        if is_table_name(&self.table) && columns.into_iter().all(|name| is_column_name(name)) {
            Ok(())
        } else {
            Err(SourceError::Settings {
                field: "table",
                problem: "A table or column has a name that is not allowed.",
            })
        }
    }

    /// Schema and table.
    pub fn table_parts(&self) -> (Option<&str>, &str) {
        match self.table.split_once('.') {
            Some((schema, table)) => (Some(schema), table),
            None => (None, &self.table),
        }
    }

    pub fn quoted_table(&self, dialect: Dialect) -> String {
        let parts = self.table.split('.').map(|part| dialect.quote(part));
        parts.collect::<Vec<_>>().join(".")
    }
}

pub(super) struct Statements {
    dialect: Dialect,
    key: String,
    key_parameter: &'static str,
    /// Largest payload in bytes, number of rows.
    pub find: String,
    set_claimed: String,
    /// Key, attempts.
    pub accept: String,
    /// Reason, key, attempts.
    pub refuse: String,
    /// Seconds, key, attempts.
    pub retry: String,
    pub renew: String,
    pub lag: String,
}

impl Statements {
    pub fn new(dialect: Dialect, names: &Names, key_parameter: &'static str) -> Self {
        let quote = |name: &str| dialect.quote(name);
        let table = names.quoted_table(dialect);
        let (key, status, attempts) = (
            quote(&names.key),
            quote(&names.status),
            quote(&names.attempts),
        );
        let (at, reason) = (quote(&names.available_at), quote(&names.reason));
        let (now, text, integer) = (dialect.now(), dialect.text(), dialect.integer());
        let payload = format!("CAST({} AS {text})", quote(&names.payload));
        let lock = match dialect {
            Dialect::Postgres | Dialect::MySql => " FOR UPDATE SKIP LOCKED",
            Dialect::Sqlite => "",
        };
        // Whoever claims a row next raises the attempts, so an instance that lost its claim changes nothing.
        let mine = format!("{key} = {key_parameter} AND {attempts} = ? AND {status} = 'claimed'");
        let sql = |sql: String| placeholders(dialect, &sql);
        Self {
            // Finished rows have no time, so an index on it alone finds the open ones in order.
            find: sql(format!(
                "SELECT CAST({key} AS {text}), CAST({attempts} AS {integer}),
                   CAST(octet_length({payload}) AS {integer}),
                   CASE WHEN octet_length({payload}) <= ? THEN {payload} END
                 FROM {table} WHERE {at} <= {now} AND {status} IN ('pending', 'claimed')
                 ORDER BY {at}, {key} LIMIT ?{lock}"
            )),
            set_claimed: format!(
                "UPDATE {table} SET {status} = 'claimed', {attempts} = {attempts} + 1, {at} = {now} + ?"
            ),
            accept: sql(format!(
                "UPDATE {table} SET {status} = 'sent', {at} = NULL, {reason} = NULL WHERE {mine}"
            )),
            refuse: sql(format!(
                "UPDATE {table} SET {status} = 'failed', {at} = NULL, {reason} = ? WHERE {mine}"
            )),
            retry: sql(format!(
                "UPDATE {table} SET {status} = 'pending', {at} = {now} + ? WHERE {mine}"
            )),
            renew: sql(format!("UPDATE {table} SET {at} = {now} + ? WHERE {mine}")),
            lag: format!(
                "SELECT COUNT(*) FROM (SELECT 1 AS due FROM {table} WHERE {at} <= {now} LIMIT 100000) AS w"
            ),
            dialect,
            key,
            key_parameter,
        }
    }

    /// Seconds, then each key.
    pub fn claim(&self, rows: usize) -> String {
        let keys = vec![self.key_parameter; rows].join(", ");
        let sql = format!("{} WHERE {} IN ({keys})", self.set_claimed, self.key);
        placeholders(self.dialect, &sql)
    }

    /// Needs the permission for every column that is ever changed, and changes nothing. Seconds, reason.
    pub fn dry_run(&self, names: &Names) -> String {
        let reason = self.dialect.quote(&names.reason);
        let sql = format!("{}, {reason} = ? WHERE 1 = 0", self.set_claimed);
        placeholders(self.dialect, &sql)
    }

    pub const fn begin(&self) -> &'static str {
        self.dialect.begin()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(table: &str, key: &str) -> Names {
        Names {
            table: table.to_owned(),
            key: key.to_owned(),
            payload: "payload".to_owned(),
            status: "status".to_owned(),
            attempts: "attempts".to_owned(),
            available_at: "available_at".to_owned(),
            reason: "reason".to_owned(),
        }
    }

    #[test]
    fn names_are_quoted_and_parameters_numbered() {
        let names = names("shop.outbox", "order");
        let postgres = Statements::new(Dialect::Postgres, &names, "CAST(? AS UUID)");
        assert_eq!(
            postgres.accept,
            "UPDATE \"shop\".\"outbox\" SET \"status\" = 'sent', \"available_at\" = NULL, \"reason\" = NULL \
             WHERE \"order\" = CAST($1 AS UUID) AND \"attempts\" = $2 AND \"status\" = 'claimed'"
        );
        assert!(
            postgres
                .claim(2)
                .ends_with("+ $1 WHERE \"order\" IN (CAST($2 AS UUID), CAST($3 AS UUID))")
        );
        let mysql = Statements::new(Dialect::MySql, &names, "?");
        assert!(
            mysql
                .renew
                .starts_with("UPDATE `shop`.`outbox` SET `available_at` = ")
        );
        assert!(mysql.find.ends_with("LIMIT ? FOR UPDATE SKIP LOCKED"));
    }

    #[test]
    fn a_name_that_carries_sql_never_becomes_a_statement() {
        assert!(names("outbox", "id").check().is_ok());
        for (table, key) in [
            ("outbox; DROP TABLE x", "id"),
            ("outbox", "id\" = 1 --"),
            ("a.b.c", "id"),
        ] {
            assert!(names(table, key).check().is_err());
        }
    }

    #[test]
    fn only_keys_with_an_exact_text_form_are_taken() {
        for (dialect, column_type, parameter) in [
            (Dialect::Postgres, "character varying", Some("?")),
            (Dialect::Postgres, "uuid", Some("CAST(? AS UUID)")),
            (Dialect::Postgres, "bytea", None),
            (Dialect::Postgres, "double precision", None),
            (
                Dialect::MySql,
                "bigint unsigned",
                Some("CAST(? AS UNSIGNED)"),
            ),
            (Dialect::MySql, "varchar(64)", Some("?")),
            (Dialect::MySql, "binary(16)", None),
            (Dialect::Sqlite, "INTEGER", Some("CAST(? AS INTEGER)")),
            (Dialect::Sqlite, "", None),
        ] {
            assert_eq!(
                dialect.key_parameter(column_type),
                parameter,
                "{column_type}"
            );
        }
    }
}
