//! Whether a database can take the installation, step by step, like the test of an account.

use std::time::{Duration, Instant};

use mailculvert_app::ports::{TestStatus, TestStep};
use mailculvert_domain::{id::InstallationId, time::Timestamp};

use crate::{
    db::Db,
    dialect::{Dialect, Tx, args},
    error::Fault,
    role::{Role, RoleRow},
};

/// Clocks that differ by more than this make leases end too early or too late.
const MAX_CLOCK_DIFFERENCE: Duration = Duration::from_secs(60);
const PROBE: &str = "mailculvert_probe";

/// What the target is to this installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Content {
    Empty,
    /// A copy that was not finished, or the database of an earlier move.
    Ours,
    /// The one in use.
    Same,
    Foreign,
}

type Checked = Result<String, String>;

fn failed(_: Fault) -> String {
    "The database refused the query.".to_owned()
}

pub(crate) async fn content(db: &Db, ours: Option<InstallationId>) -> Result<Content, Fault> {
    let mut tx = db.read().await?;
    let find = tx.dialect().find_table();
    if tx.row(find, &args!["storage_role"]).await?.is_some() {
        let role = RoleRow::load(&mut tx).await?;
        return Ok(match (role.role, role.installation) {
            (_, theirs) if theirs.is_none() || theirs != ours => Content::Foreign,
            (Role::Active, _) => Content::Same,
            (Role::Copy | Role::Retired, _) => Content::Ours,
        });
    }
    let others = tx.dialect().foreign_tables();
    let others = tx.row(others, &args![PROBE]).await?;
    let others = others.ok_or(Fault::corrupt("tables"))?.int("n")?;
    Ok(if others == 0 {
        Content::Empty
    } else {
        Content::Foreign
    })
}

async fn version(tx: &mut Tx) -> Checked {
    let (sql, oldest) = match tx.dialect() {
        Dialect::Sqlite => return Ok("SQLite is part of the gateway.".to_owned()),
        Dialect::Postgres => (
            "SELECT current_setting('server_version') AS version",
            [14, 0, 0],
        ),
        Dialect::MySql => ("SELECT VERSION() AS version", [8, 0, 19]),
    };
    let row = tx.row(sql, &[]).await.map_err(failed)?;
    let row = row.ok_or("The database does not tell its version.")?;
    let text = row.text("version").map_err(failed)?;
    if text.contains("MariaDB") {
        return Err("This is MariaDB, which is not supported.".to_owned());
    }
    let mut found = [0_u32; 3];
    let numbers = text.split(|c: char| !c.is_ascii_digit());
    for (part, number) in found.iter_mut().zip(numbers) {
        *part = number.parse().unwrap_or(0);
    }
    let shown: String = text.chars().take(40).collect();
    let [a, b, c] = oldest;
    if found < oldest {
        return Err(format!(
            "Version {shown} is too old. {a}.{b}.{c} is needed."
        ));
    }
    Ok(format!("Version {shown}."))
}

/// Everything that a migration and the gateway do, on a table that is removed again.
async fn permissions(db: &Db) -> Checked {
    let work = async {
        let mut tx = db.begin().await?;
        for sql in [
            "DROP TABLE IF EXISTS mailculvert_probe_child",
            "DROP TABLE IF EXISTS mailculvert_probe",
            "CREATE TABLE mailculvert_probe (id {KEY} NOT NULL PRIMARY KEY, n BIGINT NOT NULL) {TABLE}",
            "CREATE INDEX mailculvert_probe_n ON mailculvert_probe (n)",
            "CREATE TABLE mailculvert_probe_child (id {KEY} NOT NULL PRIMARY KEY,
               FOREIGN KEY (id) REFERENCES mailculvert_probe (id)) {TABLE}",
            "INSERT INTO mailculvert_probe (id, n) VALUES ('a', 1)",
            "UPDATE mailculvert_probe SET n = 2",
            "DELETE FROM mailculvert_probe",
            "DROP TABLE mailculvert_probe_child",
            "DROP TABLE mailculvert_probe",
        ] {
            for sql in tx.dialect().ddl(sql) {
                tx.raw(sql).await?;
            }
        }
        tx.rollback().await
    };
    match work.await {
        Ok(()) => Ok("The user may create, change and remove tables.".to_owned()),
        Err(Fault::Store(mailculvert_app::ports::StoreError::Full)) => {
            Err("The database has no space left.".to_owned())
        }
        Err(_) => Err("The user may not create, change and remove tables here.".to_owned()),
    }
}

async fn character_set(tx: &mut Tx) -> Checked {
    let sql = match tx.dialect() {
        Dialect::Sqlite | Dialect::MySql => "SELECT ? AS text",
        Dialect::Postgres => "SELECT CAST(? AS TEXT) AS text",
    };
    // Four bytes in UTF-8, which the older character set of MySQL cannot hold.
    let sample = "\u{1f4e8}";
    let row = tx.row(sql, &args![sample]).await.ok().flatten();
    let is_kept = row.is_some_and(|row| row.text("text").is_ok_and(|text| text == sample));
    let is_unicode = match tx.dialect() {
        Dialect::Postgres => {
            let sql = "SELECT current_setting('server_encoding') AS name";
            let row = tx.row(sql, &[]).await.map_err(failed)?;
            row.is_some_and(|row| row.text("name").is_ok_and(|name| name == "UTF8"))
        }
        Dialect::Sqlite | Dialect::MySql => true,
    };
    if is_kept && is_unicode {
        Ok("Unicode.".to_owned())
    } else {
        Err("The database does not store Unicode. Create it with UTF-8.".to_owned())
    }
}

async fn clock(tx: &mut Tx, now: Timestamp) -> Checked {
    let sql = match tx.dialect() {
        Dialect::Sqlite => return Ok("The same clock.".to_owned()),
        Dialect::Postgres => {
            "SELECT CAST(EXTRACT(EPOCH FROM clock_timestamp()) * 1000000 AS BIGINT) AS now"
        }
        Dialect::MySql => "SELECT CAST(UNIX_TIMESTAMP(NOW(6)) * 1000000 AS SIGNED) AS now",
    };
    let row = tx.row(sql, &[]).await.map_err(failed)?;
    let row = row.ok_or("The database does not tell the time.")?;
    let theirs = row.int("now").map_err(failed)?;
    let difference = Duration::from_micros(theirs.abs_diff(now.as_micros()));
    let text = format!("The clocks differ by {} seconds.", difference.as_secs());
    if difference > MAX_CLOCK_DIFFERENCE {
        Err(text + " Set both by the same time server.")
    } else {
        Ok(text)
    }
}

pub(crate) async fn largest_value(tx: &mut Tx, needed: u64) -> Checked {
    let sql = "SELECT CAST(@@max_allowed_packet AS SIGNED) AS bytes";
    let row = tx.row(sql, &[]).await.map_err(failed)?;
    let row = row.ok_or("The database does not tell max_allowed_packet.")?;
    let found: u64 = row.number("bytes").map_err(failed)?;
    let mib = |bytes: u64| bytes.div_ceil(1024 * 1024);
    if found < needed {
        return Err(format!(
            "max_allowed_packet is {} MiB. The largest message needs {} MiB.",
            found / (1024 * 1024),
            mib(needed)
        ));
    }
    Ok(format!("max_allowed_packet is {} MiB.", mib(found)))
}

fn push(steps: &mut Vec<TestStep>, name: &'static str, began: Instant, checked: Checked) -> bool {
    let (status, detail) = match checked {
        Ok(detail) => (TestStatus::Passed, detail),
        Err(detail) => (TestStatus::Failed, detail),
    };
    steps.push(TestStep {
        name,
        status,
        detail,
        duration: began.elapsed(),
    });
    status == TestStatus::Passed
}

/// Adds the steps that follow the connection. The first one that fails ends the check.
pub(crate) async fn check(
    db: &Db,
    ours: Option<InstallationId>,
    largest_body: u64,
    now: Timestamp,
    steps: &mut Vec<TestStep>,
) {
    let began = Instant::now();
    let content = match content(db, ours).await {
        Ok(Content::Empty) => Ok("The database is empty.".to_owned()),
        Ok(Content::Ours) => {
            Ok("It holds an older state of this installation, which is replaced.".to_owned())
        }
        Ok(Content::Same) => Err("This is the database in use.".to_owned()),
        Ok(Content::Foreign) => Err("The database holds other data. Use an empty one.".to_owned()),
        Err(fault) => Err(failed(fault)),
    };
    if !push(steps, "content", began, content) {
        return;
    }
    let began = Instant::now();
    let mut tx = match db.read().await {
        Ok(tx) => tx,
        Err(fault) => {
            push(steps, "version", began, Err(failed(fault)));
            return;
        }
    };
    let found = version(&mut tx).await;
    if !push(steps, "version", began, found) {
        return;
    }
    let began = Instant::now();
    let found = character_set(&mut tx).await;
    if !push(steps, "character_set", began, found) {
        return;
    }
    let began = Instant::now();
    let found = clock(&mut tx, now).await;
    if !push(steps, "clock", began, found) {
        return;
    }
    if db.dialect() == Dialect::MySql {
        let began = Instant::now();
        // The body travels in one statement with a few other values.
        let found = largest_value(&mut tx, largest_body + 64 * 1024).await;
        if !push(steps, "max_allowed_packet", began, found) {
            return;
        }
    }
    drop(tx);
    let began = Instant::now();
    push(steps, "permissions", began, permissions(db).await);
}
