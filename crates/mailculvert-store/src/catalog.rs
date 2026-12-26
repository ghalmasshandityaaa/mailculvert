//! The tables of the schema, for whatever has to treat all of them: the storage copy, backup and restore.
//!
//! They are read from the migrations themselves, by running them in memory. So a table or column that is added
//! later is there without anybody remembering it.

use sqlx::{Connection as _, SqliteConnection};
use tokio::sync::OnceCell;

use crate::{
    dialect::{Arg, Dialect, Row},
    error::Fault,
    migrate::{MIGRATIONS, Migration},
};

/// They describe one database and not the installation, so they are never copied.
pub(crate) const OWN: [&str; 2] = ["storage_role", "instances"];
/// Changes until the last moment of a move, and is copied then.
pub(crate) const MOVES: &str = "storage_moves";
/// Its bodies can be somewhere else.
pub(crate) const PAYLOADS: &str = "payloads";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Int,
    Text,
    Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Column {
    pub name: String,
    pub kind: Kind,
}

#[derive(Clone, Debug)]
pub(crate) struct Table {
    pub name: String,
    /// Without generated ones. For `payloads`, without `location` and `body_enc`.
    pub columns: Vec<Column>,
    /// Places in `columns`, in the order of the primary key.
    pub key: Vec<usize>,
}

impl Table {
    pub fn is_payloads(&self) -> bool {
        self.name == PAYLOADS
    }

    pub fn column_list(&self) -> String {
        let names: Vec<_> = self.columns.iter().map(|c| c.name.as_str()).collect();
        names.join(", ")
    }

    pub fn key_names(&self) -> Vec<&str> {
        let key = self.key.iter();
        key.map(|at| self.columns[*at].name.as_str()).collect()
    }
}

/// Every table but [`OWN`], and a table always after those that it refers to.
#[derive(Debug)]
pub(crate) struct Catalog {
    pub tables: Vec<Table>,
}

impl Catalog {
    /// Of the schema that this program uses.
    pub async fn current() -> Result<&'static Self, Fault> {
        static CURRENT: OnceCell<Catalog> = OnceCell::const_new();
        CURRENT.get_or_try_init(|| Self::of(MIGRATIONS)).await
    }

    pub async fn of(migrations: &[Migration]) -> Result<Self, Fault> {
        let mut memory = SqliteConnection::connect("sqlite::memory:").await?;
        for migration in migrations {
            for statement in Dialect::Sqlite.ddl(migration.source) {
                let statement = Dialect::Sqlite.render(statement.into());
                sqlx::raw_sql(statement).execute(&mut memory).await?;
            }
        }
        let mut names = Vec::new();
        let sql = "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                   ORDER BY rowid";
        for row in sqlx::query(sql).fetch_all(&mut memory).await? {
            names.push(Row::Sqlite(row).text("name")?.to_owned());
        }
        let mut waiting = Vec::new();
        for name in names {
            if OWN.contains(&name.as_str()) {
                continue;
            }
            let sql =
                "SELECT name, type, pk FROM pragma_table_xinfo(?) WHERE hidden = 0 ORDER BY cid";
            let found = sqlx::query(sql).bind(&name).fetch_all(&mut memory).await?;
            let mut columns = Vec::new();
            let mut key = Vec::new();
            for row in found {
                let row = Row::Sqlite(row);
                let column = row.text("name")?;
                if name == PAYLOADS && matches!(column, "location" | "body_enc") {
                    continue;
                }
                let kind = match row.text("type")? {
                    "INTEGER" => Kind::Int,
                    "TEXT" => Kind::Text,
                    "BLOB" => Kind::Bytes,
                    _ => return Err(Fault::corrupt("column type")),
                };
                let place = row.int("pk")?;
                if place > 0 {
                    key.push((place, columns.len()));
                }
                columns.push(Column {
                    name: column.to_owned(),
                    kind,
                });
            }
            if key.is_empty() {
                return Err(Fault::corrupt("table without a primary key"));
            }
            key.sort_unstable();
            let sql = "SELECT DISTINCT \"table\" AS parent FROM pragma_foreign_key_list(?)";
            let parents = sqlx::query(sql).bind(&name).fetch_all(&mut memory).await?;
            let parents = parents
                .into_iter()
                .map(|row| Ok(Row::Sqlite(row).text("parent")?.to_owned()));
            let parents = parents.collect::<Result<Vec<String>, Fault>>()?;
            let key = key.into_iter().map(|(_, at)| at).collect();
            waiting.push((Table { name, columns, key }, parents));
        }
        let mut tables: Vec<Table> = Vec::with_capacity(waiting.len());
        while !waiting.is_empty() {
            let ready = waiting.iter().position(|(table, parents)| {
                let mut parents = parents.iter();
                parents.all(|p| *p == table.name || tables.iter().any(|done| done.name == *p))
            });
            let ready = ready.ok_or(Fault::corrupt("tables that refer to each other"))?;
            tables.push(waiting.remove(ready).0);
        }
        Ok(Self { tables })
    }
}

/// Rows of one table, each cell as a tag and its value. This is also the format of a backup, so it is fixed.
///
/// `0` NULL, `1` integer in 8 bytes, `2` text and `3` bytes, both with a length in 4 bytes. Big endian.
#[derive(Clone, Debug, Default)]
pub(crate) struct Rows {
    pub bytes: Vec<u8>,
    /// Where each row ends.
    pub ends: Vec<usize>,
}

impl Rows {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn get(&self, at: usize) -> &[u8] {
        let start = at.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.bytes[start..self.ends[at]]
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len()).map(|at| self.get(at))
    }

    /// `row` begins with the columns of `table`.
    pub fn push(&mut self, table: &Table, row: &Row) -> Result<(), Fault> {
        for (at, column) in table.columns.iter().enumerate() {
            encode(&row.arg(at, column.kind)?, &mut self.bytes)?;
        }
        self.ends.push(self.bytes.len());
        Ok(())
    }
}

pub(crate) fn encode(cell: &Arg<'_>, out: &mut Vec<u8>) -> Result<(), Fault> {
    let mut sized = |tag, bytes: &[u8]| {
        let len = u32::try_from(bytes.len()).map_err(|_| Fault::corrupt("value too long"))?;
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
        Ok(())
    };
    match cell {
        Arg::Int(Some(value)) => {
            out.push(1);
            out.extend_from_slice(&value.to_be_bytes());
            Ok(())
        }
        Arg::Text(Some(text)) => sized(2, text.as_bytes()),
        Arg::Bytes(Some(bytes)) => sized(3, bytes),
        Arg::Int(None) | Arg::Text(None) | Arg::Bytes(None) => {
            out.push(0);
            Ok(())
        }
    }
}

/// Reads one cell and leaves the rest in `bytes`.
pub(crate) fn decode<'a>(kind: Kind, bytes: &mut &'a [u8]) -> Result<Arg<'a>, Fault> {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8], Fault> {
        let (taken, rest) = bytes
            .split_at_checked(len)
            .ok_or(Fault::corrupt("row ends early"))?;
        *bytes = rest;
        Ok(taken)
    }
    fn sized<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], Fault> {
        let len = take(bytes, 4)?.try_into();
        let len = u32::from_be_bytes(len.map_err(|_| Fault::corrupt("row"))?);
        take(bytes, len as usize)
    }
    Ok(match (take(bytes, 1)?[0], kind) {
        (0, Kind::Int) => Arg::Int(None),
        (0, Kind::Text) => Arg::Text(None),
        (0, Kind::Bytes) => Arg::Bytes(None),
        (1, Kind::Int) => {
            let value = take(bytes, 8)?.try_into();
            Arg::Int(Some(i64::from_be_bytes(
                value.map_err(|_| Fault::corrupt("row"))?,
            )))
        }
        (2, Kind::Text) => {
            let text = std::str::from_utf8(sized(bytes)?);
            Arg::from(text.map_err(|_| Fault::corrupt("row"))?)
        }
        (3, Kind::Bytes) => Arg::from(sized(bytes)?),
        _ => return Err(Fault::corrupt("row has other columns")),
    })
}

impl Table {
    pub fn cells<'a>(&self, mut row: &'a [u8]) -> Result<Vec<Arg<'a>>, Fault> {
        let cells = self.columns.iter().map(|c| decode(c.kind, &mut row));
        let cells = cells.collect::<Result<Vec<_>, _>>()?;
        if row.is_empty() {
            Ok(cells)
        } else {
            Err(Fault::corrupt("row has other columns"))
        }
    }

    /// The cells of the primary key.
    pub fn key_of(&self, row: &[u8]) -> Result<Vec<u8>, Fault> {
        let cells = self.cells(row)?;
        let mut key = Vec::new();
        for at in &self.key {
            encode(&cells[*at], &mut key)?;
        }
        Ok(key)
    }

    pub fn key_cells<'a>(&self, mut key: &'a [u8]) -> Result<Vec<Arg<'a>>, Fault> {
        let kinds = self.key.iter().map(|at| self.columns[*at].kind);
        kinds.map(|kind| decode(kind, &mut key)).collect()
    }
}
