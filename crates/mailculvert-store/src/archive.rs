//! The backup file: everything of an installation as it was at one moment.
//!
//! The encryption is `begin_archive` of mailculvert-crypto. Inside there is:
//!
//! ```text
//! length 4 | manifest as JSON
//! T | number of the table 4            the rows that follow belong to it
//! R | length 4 | row                   the format of catalog::Rows
//! B | length 4 | encrypted body        after a row of payloads, unless the body is gone
//! E | length 4 | sums as JSON          the end
//! ```

use std::{
    collections::HashMap,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use aws_lc_rs::digest;
use mailculvert_app::ports::StoreError;
use mailculvert_crypto::{
    ARCHIVE_CHUNK, ARCHIVE_FRAME, ARCHIVE_HEADER, ArchiveOpener, ArchiveSealer, CryptoError,
    Keyring,
};
use mailculvert_domain::{
    id::{BackupId, InstallationId, PayloadId},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use tokio::{
    fs::{self, File},
    io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader, BufWriter},
};

use crate::{
    ReadBody,
    catalog::{Catalog, Table},
    copy::{BODY_PAGE, Body, PAGE, load_bodies, portions, read, read_with_bodies},
    db::Db,
    dialect::args,
    error::Fault,
    hex,
    migrate::{Migration, checksum},
    sha256,
};

const FORMAT: u32 = 1;
const LAST: u32 = 1 << 31;
const IO_BUFFER: usize = 256 * 1024;
/// How much is written between two looks at the free space.
const ROOM_STEP: u64 = 16 * 1024 * 1024;
/// Above every row and every body.
const LARGEST: usize = 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("the file cannot be used")]
    File(#[source] std::io::Error),
    #[error("the disk is full, or its reserve is reached")]
    Full,
    #[error("this is not a backup of Mailculvert, or one of a newer version")]
    NotABackup,
    #[error("the backup needs master key version {0}, which is not in the key directory")]
    KeyMissing(u32),
    #[error(
        "the backup was made with other keys: master key version {0} is not the one of this key directory"
    )]
    WrongKey(u32),
    #[error("the backup is damaged: {0}")]
    Damaged(&'static str),
    #[error("the backup ends early")]
    CutOff,
    #[error("the backup has schema version {0}, which this program does not know")]
    UnknownSchema(i64),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<Fault> for ArchiveError {
    fn from(fault: Fault) -> Self {
        match StoreError::from(fault) {
            StoreError::Full => Self::Full,
            error => Self::Store(error),
        }
    }
}

impl From<std::io::Error> for ArchiveError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => Self::Full,
            ErrorKind::UnexpectedEof => Self::CutOff,
            _ => Self::File(error),
        }
    }
}

impl From<CryptoError> for ArchiveError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Malformed => Self::NotABackup,
            CryptoError::KeyMissing { version } | CryptoError::KeyRetired { version } => {
                Self::KeyMissing(version)
            }
            CryptoError::WrongKey { version } => Self::WrongKey(version),
            CryptoError::Entropy => Self::Store(StoreError::Unavailable(Box::new(error))),
            _ => Self::Damaged("its content was changed"),
        }
    }
}

impl ArchiveError {
    /// For `backups.problem`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::Full => "disk_full",
            Self::KeyMissing(_) | Self::WrongKey(_) => "keys",
            Self::NotABackup | Self::Damaged(_) | Self::CutOff | Self::UnknownSchema(_) => {
                "damaged"
            }
            Self::Store(_) => "database",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    format: u32,
    pub backup: BackupId,
    /// In microseconds.
    created_at: i64,
    pub program: String,
    pub database: String,
    pub installation: Option<InstallationId>,
    /// Version and checksum of every migration.
    pub(crate) schema: Vec<(i64, String)>,
    /// Versions of the master key that the content needs.
    pub data_keys: Vec<u32>,
    pub audit_keys: Vec<u32>,
    tables: Vec<Columns>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Columns {
    table: String,
    columns: Vec<String>,
}

impl Manifest {
    pub const fn created_at(&self) -> Timestamp {
        Timestamp::from_micros(self.created_at)
    }

    /// The time in words.
    pub fn made_at(&self) -> String {
        let at = jiff::Timestamp::from_microsecond(self.created_at).unwrap_or_default();
        at.strftime("%Y-%m-%d %H:%M UTC").to_string()
    }

    fn layout(catalog: &Catalog) -> Vec<Columns> {
        let tables = catalog.tables.iter().map(|table| Columns {
            table: table.name.clone(),
            columns: table.columns.iter().map(|c| c.name.clone()).collect(),
        });
        tables.collect()
    }
}

/// What was in a backup.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    /// Name, rows and SHA-256 of each table.
    pub tables: Vec<(String, u64, String)>,
    pub bodies: u64,
    /// Bodies that the gateway did not have any more when it made the backup.
    pub bodies_missing: u64,
}

impl Totals {
    pub fn rows(&self, table: &str) -> u64 {
        let found = self.tables.iter().find(|(name, ..)| name == table);
        found.map_or(0, |(_, rows, _)| *rows)
    }
}

/// Counts and hashes the rows of one table after the other.
struct Sums {
    totals: Totals,
    rows: u64,
    context: digest::Context,
}

impl Sums {
    fn new() -> Self {
        Self {
            totals: Totals::default(),
            rows: 0,
            context: digest::Context::new(&digest::SHA256),
        }
    }

    fn row(&mut self, row: &[u8]) {
        self.rows += 1;
        self.context.update(row);
    }

    fn end(&mut self, table: &Table) {
        let context = digest::Context::new(&digest::SHA256);
        let context = std::mem::replace(&mut self.context, context);
        let sum = hex(context.finish().as_ref());
        let rows = std::mem::take(&mut self.rows);
        self.totals.tables.push((table.name.clone(), rows, sum));
    }
}

// Writing -----------------------------------------------------------------------------------------

/// False when the reserve of the disk is reached.
pub type HasRoom = Arc<dyn Fn() -> bool + Send + Sync>;

struct Writer {
    file: BufWriter<File>,
    sealer: ArchiveSealer,
    chunk: Vec<u8>,
    bytes: u64,
    checked: u64,
    has_room: HasRoom,
}

impl Writer {
    async fn put(&mut self, mut bytes: &[u8]) -> Result<(), ArchiveError> {
        while !bytes.is_empty() {
            // The last chunk must be known as such, so a full one waits until more follows.
            if self.chunk.len() == ARCHIVE_CHUNK {
                self.seal(false).await?;
            }
            let taken = bytes.len().min(ARCHIVE_CHUNK - self.chunk.len());
            let (now, later) = bytes.split_at(taken);
            self.chunk.extend_from_slice(now);
            bytes = later;
        }
        Ok(())
    }

    async fn sized(&mut self, tag: u8, bytes: &[u8]) -> Result<(), ArchiveError> {
        let len =
            u32::try_from(bytes.len()).map_err(|_| ArchiveError::Damaged("a value is too long"))?;
        let mut head = [tag, 0, 0, 0, 0];
        head[1..].copy_from_slice(&len.to_be_bytes());
        self.put(&head).await?;
        self.put(bytes).await
    }

    async fn seal(&mut self, last: bool) -> Result<(), ArchiveError> {
        if self.bytes - self.checked >= ROOM_STEP {
            self.checked = self.bytes;
            if !(self.has_room)() {
                return Err(ArchiveError::Full);
            }
        }
        self.sealer.seal(&mut self.chunk, last)?;
        let len = u32::try_from(self.chunk.len()).unwrap_or(u32::MAX);
        let mark = if last { LAST } else { 0 };
        self.file.write_all(&(len | mark).to_be_bytes()).await?;
        self.file.write_all(&self.chunk).await?;
        self.bytes += 4 + self.chunk.len() as u64;
        self.chunk.clear();
        Ok(())
    }
}

pub(crate) struct Written {
    pub name: String,
    pub bytes: u64,
    pub messages: u64,
    pub bodies_missing: u64,
}

pub(crate) struct NewArchive<'a> {
    pub id: BackupId,
    pub now: Timestamp,
    pub db: &'a Db,
    pub keyring: &'a Keyring,
    pub catalog: &'a Catalog,
    pub migrations: &'a [Migration],
    pub bodies: &'a ReadBody,
    pub has_room: &'a HasRoom,
}

/// `mailculvert-<date>-<id>.mcbackup`, so that files sort by age.
fn file_name(id: BackupId, now: Timestamp) -> String {
    let date = jiff::Timestamp::from_microsecond(now.as_micros()).unwrap_or_default();
    format!("mailculvert-{}-{id}.mcbackup", date.strftime("%Y%m%d-%H%M"))
}

pub(crate) fn partial(directory: &Path, id: BackupId) -> PathBuf {
    directory.join(format!("{id}.partial"))
}

/// Writes a backup while the gateway runs. The file has its final name only once it is complete and durable.
pub(crate) async fn write(new: NewArchive<'_>, directory: &Path) -> Result<Written, ArchiveError> {
    let path = partial(directory, new.id);
    let written = fill(&new, &path).await;
    let done = async {
        let mut written = written?;
        fs::rename(&path, directory.join(&written.name)).await?;
        File::open(directory).await?.sync_all().await?;
        let metadata = fs::metadata(directory.join(&written.name)).await?;
        written.bytes = metadata.len();
        Ok(written)
    };
    let done = done.await;
    if done.is_err() {
        // What is left has a name that nobody takes for a backup.
        let _ = fs::remove_file(&path).await;
    }
    done
}

async fn fill(new: &NewArchive<'_>, path: &Path) -> Result<Written, ArchiveError> {
    if !(new.has_room)() {
        return Err(ArchiveError::Full);
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .await?;
    let (header, sealer) = new.keyring.begin_archive(new.id)?;
    let mut out = Writer {
        file: BufWriter::with_capacity(IO_BUFFER, file),
        sealer,
        chunk: Vec::with_capacity(ARCHIVE_FRAME),
        bytes: 0,
        checked: 0,
        has_room: Arc::clone(new.has_room),
    };
    out.file.write_all(&header).await?;

    // Around the snapshot, because a rotation may move values from one version to the next meanwhile.
    let started = Instant::now();
    let before = new.db.load_key_usage(Some(new.catalog)).await?;
    let mut tx = new.db.snapshot().await?;
    let after = new.db.load_key_usage(Some(new.catalog)).await?;
    let both = |a: Vec<u32>, b: Vec<u32>| {
        let mut all = [a, b].concat();
        all.sort_unstable();
        all.dedup();
        all
    };
    tracing::debug!(
        event = "backup.keys_found",
        millis = started.elapsed().as_millis()
    );
    let role = crate::role::RoleRow::load(&mut tx).await?;
    let schema = new.migrations.iter();
    let manifest = Manifest {
        format: FORMAT,
        backup: new.id,
        created_at: new.now.as_micros(),
        program: env!("CARGO_PKG_VERSION").to_owned(),
        database: format!("{:?}", new.db.dialect()),
        installation: role.installation,
        schema: schema.map(|m| (m.version, checksum(m))).collect(),
        data_keys: both(before.data, after.data),
        audit_keys: both(before.audit, after.audit),
        tables: Manifest::layout(new.catalog),
    };
    let json = serde_json::to_vec(&manifest).map_err(|_| Fault::corrupt("manifest"))?;
    out.put(&(json.len() as u32).to_be_bytes()).await?;
    out.put(&json).await?;

    let mut sums = Sums::new();
    for (at, table) in new.catalog.tables.iter().enumerate() {
        let mut head = [b'T', 0, 0, 0, 0];
        head[1..].copy_from_slice(&(at as u32).to_be_bytes());
        out.put(&head).await?;
        let started = Instant::now();
        let mut from: Option<Vec<u8>> = None;
        loop {
            let from_here = from.as_deref();
            let (found, mut inline, page) = if table.is_payloads() {
                let (found, bodies) = read_with_bodies(&mut tx, table, from_here).await?;
                (found, bodies, BODY_PAGE)
            } else {
                let found = read(&mut tx, table, (from_here, None), Some(PAGE)).await?;
                (found, HashMap::new(), PAGE)
            };
            if table.is_payloads() {
                let bodies = found.rows.iter().map(|row| Body::of(table, row));
                let bodies = bodies.collect::<Result<Vec<_>, _>>()?;
                let mut rows = found.rows.iter();
                for part in portions(&bodies) {
                    let mut loaded = load_bodies(&mut tx, part, new.bodies, &mut inline).await?;
                    for (body, row) in part.iter().zip(&mut rows) {
                        sums.row(row);
                        out.sized(b'R', row).await?;
                        if let Some(bytes) = loaded.remove(&body.id) {
                            sums.totals.bodies += 1;
                            out.sized(b'B', &bytes).await?;
                        } else if !body.deleted && !is_deleted(new.db, body.id).await? {
                            sums.totals.bodies_missing += 1;
                        }
                    }
                }
            } else {
                for row in found.rows.iter() {
                    sums.row(row);
                    out.sized(b'R', row).await?;
                }
            }
            if found.rows.len() < page {
                break;
            }
            from = Some(table.key_of(found.rows.get(found.rows.len() - 1))?);
        }
        let rows = sums.rows;
        sums.end(table);
        let millis = started.elapsed().as_millis();
        tracing::debug!(event = "backup.table_written", table = %table.name, rows, millis);
    }
    drop(tx);
    let totals = sums.totals;
    let json = serde_json::to_vec(&totals).map_err(|_| Fault::corrupt("totals"))?;
    out.sized(b'E', &json).await?;
    out.seal(true).await?;
    out.file.flush().await?;
    out.file.get_ref().sync_all().await?;
    Ok(Written {
        name: file_name(new.id, new.now),
        bytes: 0,
        messages: totals.rows("messages"),
        bodies_missing: totals.bodies_missing,
    })
}

/// Retention may remove a body after the snapshot was taken. Then nobody misses it.
async fn is_deleted(db: &Db, id: PayloadId) -> Result<bool, Fault> {
    let sql = "SELECT id FROM payloads WHERE id = ? AND deleted_at IS NOT NULL";
    Ok(db.read().await?.row(sql, &args![id]).await?.is_some())
}

// Reading -----------------------------------------------------------------------------------------

pub(crate) struct Reader {
    file: BufReader<File>,
    opener: ArchiveOpener,
    chunk: Vec<u8>,
    at: usize,
    is_last: bool,
    pub manifest: Manifest,
    /// Of the migrations that the backup had.
    pub migrations: &'static [Migration],
    pub catalog: Catalog,
}

pub(crate) enum Item {
    /// Rows of this table follow.
    Table(usize),
    Row(Vec<u8>),
    /// Belongs to the row before.
    Body(Vec<u8>),
    End,
}

impl Reader {
    /// Reads and checks the header, the keys and the manifest.
    pub async fn open(
        path: &Path,
        keyring: &Keyring,
        known: &'static [Migration],
    ) -> Result<Self, ArchiveError> {
        let file = File::open(path).await?;
        let mut file = BufReader::with_capacity(IO_BUFFER, file);
        let mut header = [0; ARCHIVE_HEADER];
        let read = file.read_exact(&mut header).await;
        read.map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => ArchiveError::NotABackup,
            _ => error.into(),
        })?;
        let (id, opener) = keyring.open_archive(&header)?;
        let mut this = Self {
            file,
            opener,
            chunk: Vec::new(),
            at: 0,
            is_last: false,
            manifest: Manifest {
                format: 0,
                backup: id,
                created_at: 0,
                program: String::new(),
                database: String::new(),
                installation: None,
                schema: Vec::new(),
                data_keys: Vec::new(),
                audit_keys: Vec::new(),
                tables: Vec::new(),
            },
            migrations: &[],
            catalog: Catalog { tables: Vec::new() },
        };
        let len = this.number().await?;
        let json = this.take(len).await?;
        let manifest: Manifest = serde_json::from_slice(&json)
            .map_err(|_| ArchiveError::Damaged("its manifest cannot be read"))?;
        if manifest.format != FORMAT {
            return Err(ArchiveError::NotABackup);
        }
        if manifest.backup != id {
            return Err(ArchiveError::Damaged(
                "its manifest belongs to another backup",
            ));
        }
        let live = keyring.versions();
        if let Some(missing) = manifest.data_keys.iter().find(|v| !live.contains(v)) {
            return Err(ArchiveError::KeyMissing(*missing));
        }
        let all = keyring.versions_with_retired();
        if let Some(missing) = manifest.audit_keys.iter().find(|v| !all.contains(v)) {
            return Err(ArchiveError::KeyMissing(*missing));
        }
        for (at, (version, sum)) in manifest.schema.iter().enumerate() {
            let same = known.get(at);
            let same = same.is_some_and(|m| m.version == *version && checksum(m) == *sum);
            if !same {
                return Err(ArchiveError::UnknownSchema(*version));
            }
        }
        this.migrations = &known[..manifest.schema.len()];
        this.catalog = Catalog::of(this.migrations).await?;
        if Manifest::layout(&this.catalog) != manifest.tables {
            return Err(ArchiveError::Damaged(
                "its tables are not those of its schema",
            ));
        }
        this.manifest = manifest;
        Ok(this)
    }

    async fn next_frame(&mut self) -> Result<(), ArchiveError> {
        if self.is_last {
            return Err(ArchiveError::CutOff);
        }
        let mut head = [0; 4];
        self.file.read_exact(&mut head).await?;
        let head = u32::from_be_bytes(head);
        self.is_last = head & LAST != 0;
        let len = (head & !LAST) as usize;
        if len > ARCHIVE_FRAME {
            return Err(ArchiveError::Damaged("its content was changed"));
        }
        self.chunk.resize(len, 0);
        self.file.read_exact(&mut self.chunk).await?;
        self.opener.open(&mut self.chunk, self.is_last)?;
        self.at = 0;
        Ok(())
    }

    async fn take(&mut self, len: usize) -> Result<Vec<u8>, ArchiveError> {
        if len > LARGEST {
            return Err(ArchiveError::Damaged("a value is too long"));
        }
        // Grows with what really arrives.
        let mut out = Vec::with_capacity(len.min(IO_BUFFER));
        while out.len() < len {
            if self.at == self.chunk.len() {
                self.next_frame().await?;
                continue;
            }
            let taken = (len - out.len()).min(self.chunk.len() - self.at);
            out.extend_from_slice(&self.chunk[self.at..self.at + taken]);
            self.at += taken;
        }
        Ok(out)
    }

    async fn number(&mut self) -> Result<usize, ArchiveError> {
        let bytes = self.take(4).await?;
        let bytes = bytes.try_into().map_err(|_| ArchiveError::CutOff)?;
        Ok(u32::from_be_bytes(bytes) as usize)
    }

    async fn item(&mut self, totals: &mut Option<Totals>) -> Result<Item, ArchiveError> {
        let tag = self.take(1).await?[0];
        let number = self.number().await?;
        Ok(match tag {
            b'T' => Item::Table(number),
            b'R' => Item::Row(self.take(number).await?),
            b'B' => Item::Body(self.take(number).await?),
            b'E' => {
                let json = self.take(number).await?;
                let sums = serde_json::from_slice(&json);
                *totals = Some(sums.map_err(|_| ArchiveError::Damaged("its sums cannot be read"))?);
                let mut rest = [0];
                let is_end = self.at == self.chunk.len()
                    && self.is_last
                    && self.file.read(&mut rest).await? == 0;
                if !is_end {
                    return Err(ArchiveError::Damaged("something follows its end"));
                }
                Item::End
            }
            _ => return Err(ArchiveError::Damaged("it holds something unknown")),
        })
    }

    /// Hands out everything to the end, and compares it with the sums that were written.
    pub async fn read_all<E: From<ArchiveError>>(
        mut self,
        mut take: impl AsyncFnMut(&Catalog, Item) -> Result<(), E>,
    ) -> Result<(Manifest, Totals), E> {
        let damaged = |what| E::from(ArchiveError::Damaged(what));
        let mut sums = Sums::new();
        let mut totals = None;
        let mut table: Option<usize> = None;
        let mut expected: Option<Body> = None;
        loop {
            let item = self.item(&mut totals).await?;
            match &item {
                Item::Table(at) => {
                    let next = table.map_or(0, |table| table + 1);
                    if *at != next || *at >= self.catalog.tables.len() {
                        return Err(damaged("its tables are out of order"));
                    }
                    if let Some(table) = table {
                        sums.end(&self.catalog.tables[table]);
                    }
                    table = Some(*at);
                }
                Item::Row(row) => {
                    let table = table.ok_or_else(|| damaged("a row belongs to no table"))?;
                    let table = &self.catalog.tables[table];
                    let unreadable = |_| damaged("a row cannot be read");
                    table.cells(row).map_err(unreadable)?;
                    if table.is_payloads() {
                        expected = Some(Body::of(table, row).map_err(unreadable)?);
                    }
                    sums.row(row);
                }
                Item::Body(body) => {
                    let row = expected.take();
                    if !row.is_some_and(|row| !row.deleted && sha256(body) == row.sha256) {
                        return Err(damaged("a body does not belong to its message"));
                    }
                    sums.totals.bodies += 1;
                }
                Item::End => {
                    if let Some(table) = table {
                        sums.end(&self.catalog.tables[table]);
                    }
                }
            }
            let is_end = matches!(item, Item::End);
            take(&self.catalog, item).await?;
            if is_end {
                break;
            }
        }
        let totals = totals.ok_or_else(|| E::from(ArchiveError::CutOff))?;
        sums.totals.bodies_missing = totals.bodies_missing;
        if sums.totals != totals || totals.tables.len() != self.catalog.tables.len() {
            return Err(damaged("its content does not add up"));
        }
        Ok((self.manifest, totals))
    }
}

/// Reads a backup completely, and changes nothing.
pub async fn verify_backup(
    path: &Path,
    keyring: &Keyring,
) -> Result<(Manifest, Totals), ArchiveError> {
    let reader = Reader::open(path, keyring, crate::migrate::MIGRATIONS).await?;
    reader.read_all(async |_, _| Ok(())).await
}
