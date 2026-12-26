//! Makes one database hold what another one holds, by comparing.
//!
//! A round goes through every table in pages by primary key. It reads a page of the source, compares it with
//! the same range of the target, writes what differs, and reads the target again to check it. The digest of a
//! page that was equal is kept in memory. The next round reads only the source and passes over every page with
//! the same digest. So a round needs no list of changes that could be incomplete, an interrupted one is simply
//! repeated, and the last one, in which nobody writes, proves that every row is equal.
//!
//! While mail flows a round reads one snapshot. Rows therefore always find the rows they refer to.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use mailculvert_app::ports::{BoxFuture, StoreError};
use mailculvert_domain::id::PayloadId;

use crate::{
    catalog::{Catalog, MOVES, PAYLOADS, Rows, Table},
    db::Db,
    dialect::{Arg, KeyOrder, Tx, args, marks},
    error::Fault,
    sha256,
};

/// Rows compared at once.
pub(crate) const PAGE: usize = 1000;
/// Rows of `payloads` read at once with their bodies, each of which is at most this large.
pub(crate) const BODY_PAGE: usize = 200;
const SMALL_BODY: u32 = 64 * 1024;
/// Rows and bytes in one statement. The latter is far below what any server refuses.
const BATCH_ROWS: usize = 200;
const BATCH_BYTES: usize = 1024 * 1024;
/// Bodies in memory at once, unless a single one is larger.
const BODY_BYTES: u64 = 4 * 1024 * 1024;
/// Pages read at the same time when nobody writes. SQLite has four readers, and the dashboard needs one.
const SCANNERS: usize = 3;

/// Reads the encrypted body of a payload that is not in the database. `None` when there is none.
pub type ReadBody =
    Arc<dyn Fn(PayloadId) -> BoxFuture<'static, Result<Option<Vec<u8>>, StoreError>> + Send + Sync>;

/// Called with the number of rows that were compared.
pub(crate) type Progress<'a> = &'a (dyn Fn(u64) + Sync);

#[derive(Debug)]
pub(crate) enum CopyFault {
    Source(Fault),
    Target(Fault),
    /// What the target returns is not what was written.
    Differs(String),
}

type Bounds<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

#[derive(Clone, Debug)]
struct Page {
    /// The last key.
    upto: Vec<u8>,
    digest: [u8; 32],
    rows: u64,
}

/// What the target is known to hold: the pages of each table, in the order of the catalog.
#[derive(Debug, Default)]
pub(crate) struct Known(Vec<Vec<Page>>);

impl Known {
    pub fn rows(&self) -> u64 {
        self.0.iter().flatten().map(|page| page.rows).sum()
    }
}

/// A page in the target that has to be read again.
struct Touched {
    table: usize,
    from: Option<Vec<u8>>,
    upto: Option<Vec<u8>>,
    digest: [u8; 32],
}

pub(crate) struct Found {
    pub rows: Rows,
    /// Of payloads: the body is in this database, or was deleted.
    pub placed: Vec<bool>,
}

/// The rows of `table` in a range, in the order of the key.
pub(crate) async fn read(
    tx: &mut Tx,
    table: &Table,
    (from, upto): Bounds<'_>,
    limit: Option<usize>,
) -> Result<Found, Fault> {
    Ok(select(tx, table, (from, upto), limit, false).await?.0)
}

/// The next rows of `payloads` with their bodies, except the large ones. A cold file is read from front to back
/// like this. First the rows and then the bodies would jump through it, and take several times as long.
pub(crate) async fn read_with_bodies(
    tx: &mut Tx,
    table: &Table,
    from: Option<&[u8]>,
) -> Result<(Found, HashMap<PayloadId, Vec<u8>>), Fault> {
    select(tx, table, (from, None), Some(BODY_PAGE), true).await
}

async fn select(
    tx: &mut Tx,
    table: &Table,
    (from, upto): Bounds<'_>,
    limit: Option<usize>,
    with_bodies: bool,
) -> Result<(Found, HashMap<PayloadId, Vec<u8>>), Fault> {
    let key = table.key_names();
    let mut arguments = Vec::new();
    let mut conditions = Vec::new();
    for (bound, order) in [(from, KeyOrder::After), (upto, KeyOrder::UpTo)] {
        if let Some(bound) = bound {
            let values = table.key_cells(bound)?;
            conditions.push(
                tx.dialect()
                    .compare_key(&key, order, &values, &mut arguments),
            );
        }
    }
    let mut sql = format!("SELECT {}", table.column_list());
    if table.is_payloads() {
        sql.push_str(
            ", CAST(CASE WHEN deleted_at IS NOT NULL OR (location = 'inline' AND body_enc IS NOT NULL)
               THEN 1 ELSE 0 END AS {INT}) AS placed",
        );
    }
    if with_bodies {
        sql.push_str(&format!(
            ", CASE WHEN plain_size <= {SMALL_BODY} THEN body_enc END AS small_body"
        ));
    }
    sql.push_str(&format!(" FROM {}", table.name));
    if !conditions.is_empty() {
        sql.push_str(&format!(" WHERE {}", conditions.join(" AND ")));
    }
    sql.push_str(&format!(" ORDER BY {}", key.join(", ")));
    if let Some(limit) = limit {
        sql.push_str(" LIMIT ?");
        arguments.push(Arg::from(crate::signed(limit as u64)?));
    }
    let found = tx.rows(sql, &arguments).await?;
    let mut rows = Rows::default();
    let mut placed = Vec::new();
    let mut bodies = HashMap::new();
    for row in &found {
        rows.push(table, row)?;
        if table.is_payloads() {
            placed.push(row.flag("placed")?);
        }
        if with_bodies && let Some(body) = row.opt_bytes("small_body")? {
            bodies.insert(row.parse("id")?, body.to_vec());
        }
    }
    Ok((Found { rows, placed }, bodies))
}

/// Writes rows in as few statements as their size allows.
pub(crate) async fn write<'a>(
    tx: &mut Tx,
    table: &Table,
    rows: impl IntoIterator<Item = &'a [u8]>,
    replace: bool,
) -> Result<(), Fault> {
    let columns: Vec<&str> = table.columns.iter().map(|c| c.name.as_str()).collect();
    let (mut names, mut row_marks) = (columns.join(", "), marks(columns.len()));
    if table.is_payloads() {
        // The body follows.
        names.push_str(", location");
        row_marks.push_str(", 'spool'");
    }
    let mut end = String::new();
    if replace {
        let key = table.key_names();
        let others: Vec<&str> = columns
            .iter()
            .copied()
            .filter(|c| !key.contains(c))
            .collect();
        // A table that is all key has nothing to replace.
        let others = if others.is_empty() { &key } else { &others };
        end = tx.dialect().replace_rows(&key, others);
    }
    let mut arguments: Vec<Arg<'a>> = Vec::new();
    let (mut count, mut bytes) = (0, 0);
    let mut rows = rows.into_iter().peekable();
    while let Some(row) = rows.next() {
        arguments.extend(table.cells(row)?);
        count += 1;
        bytes += row.len();
        let next = rows.peek().map(|next| next.len());
        if count < BATCH_ROWS && next.is_some_and(|next| bytes + next <= BATCH_BYTES) {
            continue;
        }
        let values = vec![format!("({row_marks})"); count].join(", ");
        let sql = format!("INSERT INTO {} ({names}) VALUES {values} {end}", table.name);
        tx.execute(sql, &arguments).await?;
        arguments.clear();
        (count, bytes) = (0, 0);
    }
    Ok(())
}

async fn delete(tx: &mut Tx, table: &Table, keys: &[Vec<u8>]) -> Result<(), Fault> {
    let key = table.key_names();
    let same = key.iter().map(|column| format!("{column} = ?"));
    let same = format!("({})", same.collect::<Vec<_>>().join(" AND "));
    for keys in keys.chunks(BATCH_ROWS) {
        let mut arguments = Vec::new();
        for key in keys {
            arguments.extend(table.key_cells(key)?);
        }
        let any = vec![same.as_str(); keys.len()].join(" OR ");
        let sql = format!("DELETE FROM {} WHERE {any}", table.name);
        tx.execute(sql, &arguments).await?;
    }
    Ok(())
}

/// Deletes every row of the installation from a database that is not in use, the later tables first.
pub(crate) async fn clear_retired(db: &Db, catalog: &Catalog) -> Result<(), Fault> {
    for table in catalog.tables.iter().rev() {
        loop {
            let mut tx = db.begin().await?;
            // Its gate is closed for good, so only the epoch is checked.
            db.check_epoch(&mut tx).await?;
            let found = read(&mut tx, table, (None, None), Some(PAGE)).await?;
            let keys = found.rows.iter().map(|row| table.key_of(row));
            let keys = keys.collect::<Result<Vec<_>, _>>()?;
            delete(&mut tx, table, &keys).await?;
            tx.commit().await?;
            if keys.len() < PAGE {
                break;
            }
        }
    }
    Ok(())
}

pub(crate) async fn count(db: &Db, catalog: &Catalog) -> Result<u64, Fault> {
    let mut tx = db.read().await?;
    let mut total = 0;
    for table in &catalog.tables {
        let sql = format!("SELECT COUNT(*) AS n FROM {}", table.name);
        for row in tx.rows(sql, &[]).await? {
            total += row.number::<u64>("n")?;
        }
    }
    Ok(total)
}

/// What the columns of a payload say about its body.
pub(crate) struct Body {
    pub id: PayloadId,
    pub sha256: [u8; 32],
    /// Of the ciphertext, or zero when the body was deleted.
    pub size: u64,
    pub deleted: bool,
}

impl Body {
    pub fn of(table: &Table, row: &[u8]) -> Result<Self, Fault> {
        let cells = table.cells(row)?;
        let cell = |name| {
            let at = table.columns.iter().position(|c| c.name == name);
            at.and_then(|at| cells.get(at))
                .ok_or(Fault::corrupt("payloads"))
        };
        let (Arg::Text(Some(id)), Arg::Bytes(Some(sha256))) =
            (cell("id")?, cell("ciphertext_sha256")?)
        else {
            return Err(Fault::corrupt("payloads"));
        };
        let (Arg::Int(Some(plain)), Arg::Int(deleted)) = (cell("plain_size")?, cell("deleted_at")?)
        else {
            return Err(Fault::corrupt("payloads"));
        };
        let deleted = deleted.is_some();
        Ok(Self {
            id: id.parse().map_err(|_| Fault::corrupt("payloads"))?,
            sha256: (*sha256)
                .try_into()
                .map_err(|_| Fault::corrupt("payloads"))?,
            size: if deleted {
                0
            } else {
                mailculvert_crypto::ciphertext_len(plain.unsigned_abs())
            },
            deleted,
        })
    }
}

/// Splits bodies into parts that fit into memory.
pub(crate) fn portions(bodies: &[Body]) -> impl Iterator<Item = &[Body]> {
    let mut rest = bodies;
    std::iter::from_fn(move || {
        let mut size = 0_u64;
        let fits = rest.iter().take(100).take_while(|body| {
            size += body.size;
            size <= BODY_BYTES
        });
        let len = fits.count();
        let (part, after) = rest.split_at_checked(len.max(1))?;
        rest = after;
        Some(part)
    })
}

/// The genuine bodies among those asked for. `inline` holds what was read before.
/// One that is missing or damaged is left out.
pub(crate) async fn load_bodies(
    tx: &mut Tx,
    wanted: &[Body],
    elsewhere: &ReadBody,
    inline: &mut HashMap<PayloadId, Vec<u8>>,
) -> Result<HashMap<PayloadId, Vec<u8>>, Fault> {
    let ids = wanted.iter().map(|body| body.id);
    let ids = ids.filter(|id| !inline.contains_key(id));
    let ids: Vec<Arg<'_>> = ids.map(Arg::from).collect();
    if !ids.is_empty() {
        let sql = format!(
            "SELECT id, body_enc FROM payloads WHERE id IN ({})",
            marks(ids.len())
        );
        for row in tx.rows(sql, &ids).await? {
            if let Some(body) = row.opt_bytes("body_enc")? {
                inline.insert(row.parse::<PayloadId>("id")?, body.to_vec());
            }
        }
    }
    let mut bodies = HashMap::with_capacity(wanted.len());
    for body in wanted.iter().filter(|body| !body.deleted) {
        let found = match inline.remove(&body.id) {
            Some(found) => Some(found),
            None => elsewhere(body.id).await?,
        };
        match found {
            Some(found) if sha256(&found) == body.sha256 => {
                bodies.insert(body.id, found);
            }
            found => tracing::error!(
                event = "store.body_not_copied",
                payload = %body.id,
                damaged = found.is_some()
            ),
        }
    }
    Ok(bodies)
}

pub(crate) struct Copier {
    pub source: Db,
    pub target: Db,
    pub catalog: &'static Catalog,
    pub bodies: ReadBody,
    pub known: Known,
    /// Bodies that the source itself does not have, or not as they were written.
    pub missing: HashSet<PayloadId>,
}

impl Copier {
    pub fn new(source: Db, target: Db, catalog: &'static Catalog, bodies: ReadBody) -> Self {
        Self {
            source,
            target,
            catalog,
            bodies,
            known: Known::default(),
            missing: HashSet::new(),
        }
    }

    /// Pages that did not change. Only while nobody writes: every page is read by itself.
    pub async fn unchanged(
        &self,
        progress: Progress<'_>,
    ) -> Result<HashSet<(usize, usize)>, CopyFault> {
        let mut places = Vec::new();
        for (table, pages) in self.known.0.iter().enumerate() {
            places.extend((0..pages.len()).map(|page| (table, page)));
        }
        let next = AtomicUsize::new(0);
        let scan = async || {
            let mut same = Vec::new();
            let mut tx = self.source.read().await?;
            while let Some(&(table, page)) = places.get(next.fetch_add(1, Ordering::Relaxed)) {
                let pages = &self.known.0[table];
                let from = page.checked_sub(1).map(|before| &pages[before].upto[..]);
                let bounds = (from, Some(&pages[page].upto[..]));
                let found = read(&mut tx, &self.catalog.tables[table], bounds, None).await?;
                if sha256(&found.rows.bytes) == pages[page].digest {
                    progress(pages[page].rows);
                    same.push((table, page));
                }
            }
            Ok::<_, Fault>(same)
        };
        const { assert!(SCANNERS == 3) };
        let (a, b, c) = tokio::try_join!(scan(), scan(), scan()).map_err(CopyFault::Source)?;
        Ok(a.into_iter().chain(b).chain(c).collect())
    }

    /// Makes the target equal to the source and proves it. `frozen` says that nobody can change the source.
    /// Returns how long the rows took that differed, or `None` when there were none.
    pub async fn round(
        &mut self,
        frozen: bool,
        progress: Progress<'_>,
    ) -> Result<Option<Duration>, CopyFault> {
        let unchanged = if frozen {
            self.unchanged(progress).await?
        } else {
            HashSet::new()
        };
        let mut source = if frozen {
            self.source.read().await
        } else {
            self.source.snapshot().await
        }
        .map_err(CopyFault::Source)?;
        let mut took = Duration::ZERO;
        let before = std::mem::take(&mut self.known).0;
        let mut after = Vec::with_capacity(self.catalog.tables.len());
        let mut touched = Vec::new();
        let mut surplus = Vec::new();
        let mut before = before.into_iter();
        for (at, table) in self.catalog.tables.iter().enumerate() {
            let mut pages = Vec::new();
            let mut gone = Vec::new();
            let known = before.next().unwrap_or_default();
            if table.name != MOVES {
                let mut from: Option<Vec<u8>> = None;
                for (index, page) in known.into_iter().enumerate() {
                    let upto = page.upto.clone();
                    if unchanged.contains(&(at, index)) {
                        pages.push(page);
                    } else {
                        let bounds = (from.as_deref(), Some(&upto[..]));
                        let found = read(&mut source, table, bounds, None).await;
                        let found = found.map_err(CopyFault::Source)?;
                        progress(found.rows.len() as u64);
                        if sha256(&found.rows.bytes) == page.digest {
                            pages.push(page);
                        } else {
                            let range = (from.clone(), Some(upto.clone()));
                            let started = Instant::now();
                            self.page(
                                &mut source,
                                at,
                                range,
                                &found,
                                (&mut pages, &mut gone, &mut touched),
                            )
                            .await?;
                            took += started.elapsed();
                        }
                    }
                    from = Some(upto);
                }
                loop {
                    let bounds = (from.as_deref(), None);
                    let found = read(&mut source, table, bounds, Some(PAGE)).await;
                    let found = found.map_err(CopyFault::Source)?;
                    progress(found.rows.len() as u64);
                    let is_last = found.rows.len() < PAGE;
                    let upto = match found.rows.len().checked_sub(1) {
                        Some(last) if !is_last => {
                            let key = table.key_of(found.rows.get(last));
                            Some(key.map_err(CopyFault::Source)?)
                        }
                        _ => None,
                    };
                    let range = (from.take(), upto.clone());
                    let started = Instant::now();
                    self.page(
                        &mut source,
                        at,
                        range,
                        &found,
                        (&mut pages, &mut gone, &mut touched),
                    )
                    .await?;
                    took += started.elapsed();
                    if is_last {
                        break;
                    }
                    from = upto;
                }
            }
            after.push(pages);
            surplus.push(gone);
        }
        drop(source);
        let started = Instant::now();
        // Rows that are gone take the rows that refer to them along, so those go first.
        for (table, keys) in self.catalog.tables.iter().zip(&surplus).rev() {
            if !keys.is_empty() {
                let mut tx = self.begin().await?;
                let deleted = delete(&mut tx, table, keys).await;
                deleted.map_err(CopyFault::Target)?;
                tx.commit().await.map_err(CopyFault::Target)?;
            }
        }
        for page in &touched {
            self.check(page).await?;
        }
        self.known = Known(after);
        took += started.elapsed();
        let differed = !touched.is_empty() || surplus.iter().any(|keys| !keys.is_empty());
        Ok(differed.then_some(took))
    }

    async fn begin(&self) -> Result<Tx, CopyFault> {
        let begin = async {
            let mut tx = self.target.begin().await?;
            self.target.admit(&mut tx).await?;
            Ok(tx)
        };
        begin.await.map_err(CopyFault::Target)
    }

    /// Writes one range. Rows that only the target has are deleted at the end of the round.
    async fn page(
        &mut self,
        source: &mut Tx,
        at: usize,
        (from, upto): (Option<Vec<u8>>, Option<Vec<u8>>),
        wanted: &Found,
        (pages, gone, touched): (&mut Vec<Page>, &mut Vec<Vec<u8>>, &mut Vec<Touched>),
    ) -> Result<(), CopyFault> {
        let table = &self.catalog.tables[at];
        let present = async {
            let mut tx = self.target.read().await?;
            read(&mut tx, table, (from.as_deref(), upto.as_deref()), None).await
        };
        let present = present.await.map_err(CopyFault::Target)?;
        let mut old = HashMap::with_capacity(present.rows.len());
        for (index, row) in present.rows.iter().enumerate() {
            let key = table.key_of(row).map_err(CopyFault::Target)?;
            let placed = present.placed.get(index).copied().unwrap_or(true);
            old.insert(key, (row, placed));
        }
        let (mut new, mut changed, mut bodies) = (Vec::new(), Vec::new(), Vec::new());
        // Bodies that retention removed at the source since the last round.
        let mut emptied = Vec::new();
        for row in wanted.rows.iter() {
            let key = table.key_of(row).map_err(CopyFault::Source)?;
            let is_placed = match old.remove(&key) {
                Some((same, placed)) => {
                    if same != row {
                        changed.push(row);
                        if table.is_payloads() {
                            let body = Body::of(table, row).map_err(CopyFault::Source)?;
                            emptied.extend(body.deleted.then_some(body.id));
                        }
                    }
                    placed
                }
                None => {
                    new.push(row);
                    !table.is_payloads()
                }
            };
            if !is_placed {
                let body = Body::of(table, row).map_err(CopyFault::Source)?;
                if !body.deleted {
                    bodies.push(body);
                }
            }
        }
        let is_equal = new.is_empty() && changed.is_empty() && old.is_empty() && bodies.is_empty();
        gone.extend(old.into_keys());
        if !new.is_empty() || !changed.is_empty() {
            let mut tx = self.begin().await?;
            let written = async {
                write(&mut tx, table, new, false).await?;
                write(&mut tx, table, changed, true).await?;
                for id in &emptied {
                    let sql = "UPDATE payloads SET body_enc = NULL WHERE id = ?";
                    tx.execute(sql, &args![*id]).await?;
                }
                tx.commit().await
            };
            written.await.map_err(CopyFault::Target)?;
        }
        for bodies in portions(&bodies) {
            self.place(source, bodies).await?;
        }

        // An insert in the middle can make a page larger, so it may become several.
        let count = wanted.rows.len();
        let parts = (count / PAGE).max(1);
        let mut start = 0;
        let mut below = from;
        for part in 1..=parts {
            let is_last = part == parts;
            let end = if is_last { count } else { part * PAGE };
            let mut bytes = Vec::new();
            for index in start..end {
                bytes.extend_from_slice(wanted.rows.get(index));
            }
            let digest = sha256(&bytes);
            let last = match end.checked_sub(1) {
                Some(last) => Some(
                    table
                        .key_of(wanted.rows.get(last))
                        .map_err(CopyFault::Source)?,
                ),
                None => None,
            };
            let limit = if is_last { upto.clone() } else { last.clone() };
            if !is_equal {
                touched.push(Touched {
                    table: at,
                    from: below.clone(),
                    upto: limit.clone(),
                    digest,
                });
            }
            if let Some(key) = limit.or(last) {
                below = Some(key.clone());
                pages.push(Page {
                    upto: key,
                    digest,
                    rows: (end - start) as u64,
                });
            }
            start = end;
        }
        Ok(())
    }

    /// Puts bodies into rows of the target, and reads them again.
    async fn place(&mut self, source: &mut Tx, wanted: &[Body]) -> Result<(), CopyFault> {
        let bodies = load_bodies(source, wanted, &self.bodies, &mut HashMap::new()).await;
        let bodies = bodies.map_err(CopyFault::Source)?;
        for body in wanted {
            if bodies.contains_key(&body.id) {
                self.missing.remove(&body.id);
            } else {
                self.missing.insert(body.id);
            }
        }
        if bodies.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        let written = async {
            store_bodies(&mut tx, &bodies).await?;
            tx.commit().await
        };
        written.await.map_err(CopyFault::Target)?;
        let ids: Vec<Arg<'_>> = bodies.keys().map(|id| Arg::from(*id)).collect();
        let read = async {
            let sql = format!(
                "SELECT id, body_enc FROM payloads WHERE id IN ({}) AND location = 'inline'",
                marks(ids.len())
            );
            let mut equal = 0;
            for row in self.target.read().await?.rows(sql, &ids).await? {
                let id: PayloadId = row.parse("id")?;
                let stored = row.opt_bytes("body_enc")?;
                equal += usize::from(stored == bodies.get(&id).map(Vec::as_slice));
            }
            Ok(equal)
        };
        if read.await.map_err(CopyFault::Target)? != bodies.len() {
            return Err(CopyFault::Differs(PAYLOADS.to_owned()));
        }
        Ok(())
    }

    async fn check(&self, page: &Touched) -> Result<(), CopyFault> {
        let table = &self.catalog.tables[page.table];
        let load = async {
            let mut tx = self.target.read().await?;
            let bounds = (page.from.as_deref(), page.upto.as_deref());
            read(&mut tx, table, bounds, None).await
        };
        let found = load.await.map_err(CopyFault::Target)?;
        let mut is_equal = sha256(&found.rows.bytes) == page.digest;
        for (row, placed) in found.rows.iter().zip(&found.placed) {
            if !placed {
                let body = Body::of(table, row).map_err(CopyFault::Target)?;
                is_equal &= self.missing.contains(&body.id);
            }
        }
        if is_equal {
            Ok(())
        } else {
            Err(CopyFault::Differs(table.name.clone()))
        }
    }
}

pub(crate) async fn store_bodies(
    tx: &mut Tx,
    bodies: &HashMap<PayloadId, Vec<u8>>,
) -> Result<(), Fault> {
    for (id, body) in bodies {
        let sql = "UPDATE payloads SET location = 'inline', body_enc = ? WHERE id = ?";
        tx.execute(sql, &args![body, *id]).await?;
    }
    Ok(())
}

/// Sums that say in words what the digests prove: rows by table, jobs and recipients by state, quota
/// balances, identities, and the end of the audit chain.
pub(crate) async fn tally(
    db: &Db,
    catalog: &Catalog,
) -> Result<serde_json::Map<String, serde_json::Value>, Fault> {
    let mut tx = db.read().await?;
    let mut found = serde_json::Map::new();
    for table in catalog.tables.iter().filter(|table| table.name != MOVES) {
        let sql = format!("SELECT COUNT(*) AS n FROM {}", table.name);
        for row in tx.rows(sql, &[]).await? {
            found.insert(format!("rows.{}", table.name), row.int("n")?.into());
        }
    }
    for (name, sql) in [
        ("jobs", "SELECT state, COUNT(*) AS n FROM jobs GROUP BY state"),
        ("recipients", "SELECT state, COUNT(*) AS n FROM recipients GROUP BY state"),
        (
            "quota",
            "SELECT 'consumed' AS state, CAST(COALESCE(SUM(consumed), 0) AS {INT}) AS n FROM quota_buckets
             UNION ALL
             SELECT 'reserved' AS state, CAST(COALESCE(SUM(reserved), 0) AS {INT}) AS n FROM quota_buckets
             UNION ALL
             SELECT 'elsewhere' AS state, CAST(COALESCE(SUM(elsewhere), 0) AS {INT}) AS n FROM quota_buckets",
        ),
        ("audit", "SELECT 'last' AS state, seq AS n FROM audit_head"),
    ] {
        for row in tx.rows(sql, &[]).await? {
            found.insert(format!("{name}.{}", row.text("state")?), row.int("n")?.into());
        }
    }
    Ok(found)
}

/// Copies a whole table without comparing, for the few rows that change until the end.
pub(crate) async fn replace_all(from: &mut Tx, to: &mut Tx, table: &Table) -> Result<(), Fault> {
    let found = read(from, table, (None, None), None).await?;
    write(to, table, found.rows.iter(), true).await
}
