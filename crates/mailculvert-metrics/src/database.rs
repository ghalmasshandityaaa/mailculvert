//! The metrics database: schema, the consumer's position, and writing a batch.

use std::collections::HashMap;

use mailculvert_app::metrics::DatabaseId;
use mailculvert_app::ports::{Entropy, StoreError};
use mailculvert_domain::{id::OutboxId, quota::Zone, time::Timestamp};
use mailculvert_store::{
    Db, MigrateError,
    sql::{Arg, Dialect, Fault, Migration, Row, Tx, marks, migrate},
};

use crate::{
    calendar::{Calendar, DAY, Level, at},
    series::Series,
    sketch::Sketch,
    tally::{Cell, Tally},
    tests_boundary as boundary,
};

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    source: include_str!("../../../migrations/metrics/0001_metrics.sql"),
}];

/// Rows in one statement. Seven arguments each stay far below every parameter limit.
const ROWS: usize = 500;

/// How long each level is kept, in days.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    pub minutes: u32,
    pub hours: u32,
    pub days: u32,
}

impl Default for Retention {
    /// The anomaly indicator reads eight weeks of hours.
    fn default() -> Self {
        Self {
            minutes: 3,
            hours: 100,
            days: 800,
        }
    }
}

/// One metrics database. Clones share its connections.
#[derive(Clone, Debug)]
pub struct MetricsStore {
    pub(crate) db: Db,
    id: DatabaseId,
    zone: Zone,
}

/// The row of table `consumer`.
#[derive(Clone, Debug)]
pub(crate) struct State {
    pub batch: i64,
    /// What the last batch was made of. The outbox may not know yet that it was added.
    pub events: Vec<OutboxId>,
    pub hold_until: Timestamp,
    pub complete_from: Option<Timestamp>,
    pub complete_to: Option<Timestamp>,
    /// By level: older rows are deleted.
    pub kept_from: [Timestamp; 3],
    pub next_series: i64,
    pub copied_from: Option<String>,
}

pub(crate) struct Gap {
    pub id: OutboxId,
    pub reason: &'static str,
    pub from: Timestamp,
    pub to: Timestamp,
    pub events: u64,
}

/// Everything one transaction adds.
pub(crate) struct Batch<'a> {
    pub events: Vec<OutboxId>,
    pub complete_from: Timestamp,
    pub complete_to: Timestamp,
    pub next_series: i64,
    pub new_series: &'a [(i64, Series)],
    pub tally: Tally,
    pub gaps: Vec<Gap>,
}

pub(crate) fn args<'a, const N: usize>(values: [Arg<'a>; N]) -> [Arg<'a>; N] {
    values
}

impl State {
    pub async fn load(tx: &mut Tx) -> Result<Self, Fault> {
        let row = tx.row("SELECT * FROM consumer WHERE id = 1", &[]).await?;
        Self::read(&row.ok_or(Fault::corrupt("consumer"))?)
    }

    fn read(row: &Row) -> Result<Self, Fault> {
        Ok(Self {
            batch: row.int("batch")?,
            events: row.json("batch_events")?,
            hold_until: row.time("hold_until")?,
            complete_from: row.opt_time("complete_from")?,
            complete_to: row.opt_time("complete_to")?,
            kept_from: [
                row.time("minute_from")?,
                row.time("hour_from")?,
                row.time("day_from")?,
            ],
            next_series: row.int("next_series")?,
            copied_from: row.opt_text("copied_from")?.map(str::to_owned),
        })
    }
}

fn json(events: &[OutboxId]) -> Result<String, Fault> {
    serde_json::to_string(events).map_err(|_| Fault::corrupt("batch_events"))
}

pub(crate) fn signed(value: u64) -> Result<i64, Fault> {
    i64::try_from(value).map_err(|_| Fault::corrupt("number out of range"))
}

/// How an existing row takes a new one.
#[derive(Clone, Copy)]
pub(crate) enum Merge {
    Add,
    Replace,
}

/// The columns behind the key, in table order.
pub(crate) const COUNTERS: (&str, &[&str]) = ("counters", &["value", "changed"]);
pub(crate) const SKETCHES: (&str, &[&str]) = ("sketches", &["samples", "sketch", "changed"]);

/// Writes rows of `counters` or `sketches`. [`Merge::Add`] adds up the first value.
pub(crate) async fn upsert<const N: usize>(
    tx: &mut Tx,
    (table, values): (&'static str, &[&'static str]),
    merge: Merge,
    rows: &[[Arg<'_>; N]],
) -> Result<(), Fault> {
    let (action, fresh) = match tx.dialect() {
        Dialect::Sqlite | Dialect::Postgres => (
            "ON CONFLICT (level, metric, bucket_at, series_id) DO UPDATE SET",
            "excluded",
        ),
        Dialect::MySql => ("AS fresh ON DUPLICATE KEY UPDATE", "fresh"),
    };
    let set = values.iter().enumerate().map(|(i, column)| match merge {
        Merge::Add if i == 0 => format!("{column} = {table}.{column} + {fresh}.{column}"),
        _ => format!("{column} = {fresh}.{column}"),
    });
    let set = set.collect::<Vec<_>>().join(", ");
    let columns = values.join(", ");
    let row = format!("({})", marks(N));
    for chunk in rows.chunks(ROWS) {
        let rows = vec![row.as_str(); chunk.len()].join(", ");
        let sql = format!(
            "INSERT INTO {table} (level, metric, bucket_at, series_id, {columns}) VALUES {rows} {action} {set}"
        );
        boundary().await;
        tx.execute(sql, chunk.as_flattened()).await?;
    }
    Ok(())
}

impl MetricsStore {
    /// Sets up or updates the schema. `zone` decides where the stored days begin; it counts only for a new
    /// database, an old one keeps its own.
    ///
    /// The database must be a separate one: in that of the critical store this fails with
    /// [`MigrateError::ChecksumMismatch`].
    pub async fn open(
        db: Db,
        zone: &Zone,
        entropy: &dyn Entropy,
        now: Timestamp,
    ) -> Result<Self, MigrateError> {
        migrate(&db, MIGRATIONS, now).await?;
        let row = "SELECT database_id, zone FROM consumer WHERE id = 1";
        let mut found = db.read().await?.row(row, &[]).await?;
        if found.is_none() {
            let mut tx = db.begin().await?;
            let created = tx
                .execute(
                    "INSERT INTO consumer (id, database_id, zone, batch, batch_events, hold_until, minute_from,
                       hour_from, day_from, next_series) VALUES (1, ?, ?, 0, '[]', 0, 0, 0, 0, 1)",
                    &args([DatabaseId::new(entropy).to_string().into(), zone.as_str().into()]),
                )
                .await;
            match created {
                Ok(_) => tx.commit().await?,
                // Another instance was faster.
                Err(Fault::Duplicate(_)) => tx.rollback().await?,
                Err(fault) => return Err(fault.into()),
            }
            found = db.read().await?.row(row, &[]).await?;
        }
        let row = found.ok_or(StoreError::Corrupt("consumer"))?;
        let (id, zone) = (row.parse("database_id")?, row.parse("zone")?);
        drop(row);
        Ok(Self { db, id, zone })
    }

    pub const fn id(&self) -> DatabaseId {
        self.id
    }

    /// Where the stored days begin.
    pub const fn zone(&self) -> &Zone {
        &self.zone
    }

    pub async fn close(&self) {
        self.db.close().await;
    }

    pub(crate) async fn state(&self) -> Result<State, Fault> {
        State::load(&mut self.db.read().await?).await
    }

    /// Adds a batch on top of `state`. False when the position has moved or is held: nothing was written.
    pub(crate) async fn add(
        &self,
        state: &State,
        batch: Batch<'_>,
        now: Timestamp,
    ) -> Result<bool, Fault> {
        let mut tx = self.db.begin().await?;
        boundary().await;
        let number = state.batch + 1;
        let moved = tx
            .execute(
                "UPDATE consumer SET batch = ?, batch_events = ?, complete_from = ?, complete_to = ?,
                   next_series = ?, copied_from = NULL WHERE id = 1 AND batch = ? AND hold_until <= ?",
                &args([
                    number.into(),
                    json(&batch.events)?.into(),
                    batch.complete_from.into(),
                    batch.complete_to.into(),
                    batch.next_series.into(),
                    state.batch.into(),
                    now.into(),
                ]),
            )
            .await?;
        if moved == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        insert_series(&mut tx, batch.new_series.iter().map(|(id, s)| (*id, s))).await?;
        let counters = batch.tally.counters.iter();
        let counters = counters.map(|(cell, value)| {
            let [level, metric, bucket, series] = cell.key();
            Ok(args([
                level,
                metric,
                bucket,
                series,
                signed(*value)?.into(),
                number.into(),
            ]))
        });
        let counters = counters.collect::<Result<Vec<_>, Fault>>()?;
        upsert(&mut tx, COUNTERS, Merge::Add, &counters).await?;
        merge_sketches(&mut tx, &batch.tally.timings, number).await?;
        let gaps = batch.gaps.iter().map(|gap| {
            let (from, to) = (gap.from.into(), gap.to.into());
            Ok(args([
                gap.id.into(),
                gap.reason.into(),
                from,
                to,
                signed(gap.events)?.into(),
            ]))
        });
        let gaps = gaps.collect::<Result<Vec<_>, Fault>>()?;
        boundary().await;
        tx.insert("gaps (id, reason, from_at, to_at, events)", &gaps)
            .await?;
        boundary().await;
        tx.commit().await?;
        boundary().await;
        Ok(true)
    }

    /// There was nothing to add, so the numbers are complete until now.
    pub(crate) async fn confirm_complete(
        &self,
        batch: i64,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<(), Fault> {
        let mut tx = self.db.begin().await?;
        tx.execute(
            "UPDATE consumer SET complete_from = COALESCE(complete_from, ?), complete_to = ?
             WHERE id = 1 AND batch = ? AND (complete_to IS NULL OR complete_to < ?)",
            &args([from.into(), to.into(), batch.into(), to.into()]),
        )
        .await?;
        tx.commit().await
    }

    /// Deletes what is older than the retention of its level. The coarser levels already hold the same
    /// numbers, because every batch adds to all of them. False when the position is held.
    pub(crate) async fn expire(&self, retention: Retention, now: Timestamp) -> Result<bool, Fault> {
        let mut calendar = Calendar::new(self.zone.clone());
        let mut tx = self.db.begin().await?;
        // Counts as a change of position: whoever read the old one has to look again.
        let moved = tx
            .execute(
                "UPDATE consumer SET batch = batch + 1 WHERE id = 1 AND hold_until <= ?",
                &args([now.into()]),
            )
            .await?;
        if moved == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        let state = State::load(&mut tx).await?;
        let mut kept_from = state.kept_from;
        let days = [retention.minutes, retention.hours, retention.days];
        for level in Level::ALL {
            let oldest = at(now.as_micros() - i64::from(days[level as usize]) * DAY);
            let kept = &mut kept_from[level as usize];
            *kept = calendar.bucket(level, oldest)?.start.max(*kept);
        }
        tx.execute(
            "UPDATE consumer SET minute_from = ?, hour_from = ?, day_from = ? WHERE id = 1",
            &args(kept_from.map(Arg::from)),
        )
        .await?;
        delete_expired(&mut tx, kept_from).await?;
        let used = tx.row("SELECT COUNT(*) AS n FROM series", &[]).await?;
        let used: u64 = used.ok_or(Fault::corrupt("series"))?.number("n")?;
        // Reads the whole table, and matters only when the places run out.
        if used > crate::series::Caps::default().series as u64 / 2 {
            tx.execute(
                "DELETE FROM series WHERE id NOT IN (SELECT series_id FROM counters)",
                &[],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }
}

pub(crate) async fn delete_expired(tx: &mut Tx, kept_from: [Timestamp; 3]) -> Result<(), Fault> {
    for level in Level::ALL {
        let kept = kept_from[level as usize];
        for sql in [
            "DELETE FROM counters WHERE level = ? AND bucket_at < ?",
            "DELETE FROM sketches WHERE level = ? AND bucket_at < ?",
        ] {
            tx.execute(sql, &args([(level as i64).into(), kept.into()]))
                .await?;
        }
    }
    let kept = kept_from[Level::Day as usize];
    tx.execute("DELETE FROM gaps WHERE to_at < ?", &args([kept.into()]))
        .await?;
    Ok(())
}

pub(crate) async fn insert_series<'a>(
    tx: &mut Tx,
    series: impl Iterator<Item = (i64, &'a Series)>,
) -> Result<(), Fault> {
    let rows: Vec<_> = series
        .map(|(id, series)| {
            let [
                workspace,
                project,
                environment,
                class,
                ingress,
                provider,
                account,
                outcome,
            ] = series.values.each_ref().map(|value| Arg::from(&**value));
            let place = (workspace, project, environment, class);
            args([
                id.into(),
                place.0,
                place.1,
                place.2,
                place.3,
                ingress,
                provider,
                account,
                outcome,
                series.reports.into(),
            ])
        })
        .collect();
    boundary().await;
    tx.insert(
        "series (id, workspace, project, environment, class, ingress, provider, account, outcome, reports)",
        &rows,
    )
    .await
}

async fn merge_sketches(
    tx: &mut Tx,
    timings: &HashMap<Cell, Vec<(u64, u64)>>,
    number: i64,
) -> Result<(), Fault> {
    let mut buckets = HashMap::<_, Vec<_>>::new();
    for (cell, samples) in timings {
        let key = (cell.level, cell.metric, cell.bucket);
        buckets.entry(key).or_default().push((cell, samples));
    }
    let mut merged = Vec::with_capacity(timings.len());
    for cells in buckets.values() {
        for cells in cells.chunks(ROWS) {
            let [level, metric, bucket, _] = cells[0].0.key();
            let mut wanted = vec![level, metric, bucket];
            wanted.extend(cells.iter().map(|(cell, _)| Arg::from(cell.series)));
            let sql = format!(
                "SELECT series_id, sketch FROM sketches
                 WHERE level = ? AND metric = ? AND bucket_at = ? AND series_id IN ({})",
                marks(cells.len())
            );
            let rows = tx.rows(sql, &wanted).await?;
            let mut stored = HashMap::with_capacity(rows.len());
            for row in &rows {
                stored.insert(row.int("series_id")?, row.bytes("sketch")?);
            }
            for (cell, samples) in cells {
                let mut sketch = match stored.get(&cell.series) {
                    Some(bytes) => Sketch::decode(bytes)?,
                    None => Sketch::new()?,
                };
                for (millis, times) in *samples {
                    sketch.record(*millis, *times);
                }
                merged.push((*cell, signed(sketch.samples())?, sketch.encode()?));
            }
        }
    }
    let rows: Vec<_> = merged
        .iter()
        .map(|(cell, samples, sketch)| {
            let [level, metric, bucket, series] = cell.key();
            let (samples, sketch) = ((*samples).into(), sketch.into());
            args([
                level,
                metric,
                bucket,
                series,
                samples,
                sketch,
                number.into(),
            ])
        })
        .collect();
    upsert(tx, SKETCHES, Merge::Replace, &rows).await
}
