//! Moves the metrics to another database while mail flows.
//!
//! The critical store names the active database, and only that one may delete events from the outbox. The
//! switch is one conditional change of that name: it succeeds only if the old database confirmed nothing
//! that the new one does not have. Until then the old database stays active and complete, so a failure or
//! crash at any step costs nothing but the copy. Events that the old one added but did not get to
//! confirm are still in the outbox, and the new one adds them itself.

use std::{collections::BTreeMap, time::Duration};

use mailculvert_app::metrics::{Activation, DatabaseId, Outbox};
use mailculvert_app::ports::{Clock, StoreError};
use mailculvert_store::sql::{Arg, Fault, Tx};
use serde::Serialize;

use crate::{
    database::{
        COUNTERS, Merge, MetricsStore, SKETCHES, State, args, delete_expired, insert_series, upsert,
    },
    series, tests_boundary as boundary,
};

/// Rows read and written at once.
const PAGE: i64 = 2000;
/// How long the consumer is asked to wait for the last part. If that takes longer, the switch is refused
/// and tried again.
const HOLD: Duration = Duration::from_secs(120);
const TRIES: u32 = 5;
/// Copies made while the consumer goes on, before it is asked to wait.
const ROUNDS: u32 = 3;

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("the database to move from is not the active one")]
    NotActive,
    #[error("the new database already holds other numbers: use an empty one")]
    NotEmpty,
    #[error("the new database was set up for another time zone")]
    ZoneDiffers,
    #[error("the copy does not add up to the same numbers")]
    Mismatch,
    #[error("the old database kept changing until the end of every try")]
    Unsettled,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<Fault> for MoveError {
    fn from(fault: Fault) -> Self {
        Self::Store(fault.into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Moved {
    pub from: DatabaseId,
    pub to: DatabaseId,
    /// The position at which the consumer changed over.
    pub batch: i64,
    pub counters: u64,
    pub sketches: u64,
}

/// Row counts and sums by table, level and metric.
type Sums = BTreeMap<(&'static str, i64, i64), [i64; 3]>;

async fn sums(tx: &mut Tx) -> Result<Sums, Fault> {
    let mut sums = Sums::new();
    for (table, sql) in [
        (
            "counters",
            "SELECT level, metric, COUNT(*) AS n, CAST(SUM(value) AS {INT}) AS total,
               CAST(SUM(series_id) AS {INT}) AS extra FROM counters GROUP BY level, metric",
        ),
        (
            "sketches",
            "SELECT level, metric, COUNT(*) AS n, CAST(SUM(samples) AS {INT}) AS total,
               CAST(SUM(LENGTH(sketch)) AS {INT}) AS extra FROM sketches GROUP BY level, metric",
        ),
        (
            "gaps",
            "SELECT 0 AS level, 0 AS metric, COUNT(*) AS n, CAST(SUM(events) AS {INT}) AS total,
               0 AS extra FROM gaps HAVING COUNT(*) > 0",
        ),
    ] {
        // A literal has no BIGINT type everywhere.
        let sql = sql.replace("0 AS", "CAST(0 AS {INT}) AS");
        for row in tx.rows(sql, &[]).await? {
            let key = (table, row.int("level")?, row.int("metric")?);
            let values = [row.int("n")?, row.int("total")?, row.int("extra")?];
            sums.insert(key, values);
        }
    }
    Ok(sums)
}

impl MetricsStore {
    async fn hold(&self, until: mailculvert_domain::time::Timestamp) -> Result<(), Fault> {
        let mut tx = self.db.begin().await?;
        let sql = "UPDATE consumer SET hold_until = ? WHERE id = 1";
        tx.execute(sql, &args([until.into()])).await?;
        tx.commit().await
    }

    /// Empties a database for a copy of `from`. What an earlier try left behind may go; anything else
    /// may not.
    async fn prepare_copy(&self, from: DatabaseId) -> Result<(), MoveError> {
        let mut tx = self.db.begin().await?;
        let state = State::load(&mut tx).await?;
        let is_ours = state.copied_from == Some(from.to_string());
        if !is_ours && (state.copied_from.is_some() || state.batch != 0) {
            return Err(MoveError::NotEmpty);
        }
        for sql in [
            "DELETE FROM counters",
            "DELETE FROM sketches",
            "DELETE FROM series",
            "DELETE FROM gaps",
        ] {
            tx.execute(sql, &[]).await?;
        }
        let sql = "UPDATE consumer SET copied_from = ?, batch = 0 WHERE id = 1";
        tx.execute(sql, &args([from.to_string().into()])).await?;
        Ok(tx.commit().await?)
    }

    /// Copies the rows that were written after batch `after`.
    async fn copy_rows(&self, to: &Self, after: i64) -> Result<(), Fault> {
        let metrics = |sql| async move {
            let rows = self.db.read().await?.rows(sql, &[]).await?;
            let read = rows
                .iter()
                .map(|row| Ok((row.int("level")?, row.int("metric")?)));
            read.collect::<Result<Vec<_>, Fault>>()
        };
        for (level, metric) in metrics("SELECT DISTINCT level, metric FROM counters").await? {
            let mut last = (i64::MIN, 0);
            loop {
                let rows = self
                    .page(
                        "SELECT bucket_at, series_id, value, changed FROM counters",
                        (level, metric, after),
                        last,
                    )
                    .await?;
                let Some(end) = rows.last() else { break };
                last = (end.int("bucket_at")?, end.int("series_id")?);
                let copies = rows.iter().map(|row| {
                    let (bucket, series) = (row.int("bucket_at")?, row.int("series_id")?);
                    let (value, changed) = (row.int("value")?, row.int("changed")?);
                    Ok([level, metric, bucket, series, value, changed].map(Arg::from))
                });
                let copies = copies.collect::<Result<Vec<_>, Fault>>()?;
                let mut tx = to.db.begin().await?;
                upsert(&mut tx, COUNTERS, Merge::Replace, &copies).await?;
                tx.commit().await?;
                boundary().await;
            }
        }
        for (level, metric) in metrics("SELECT DISTINCT level, metric FROM sketches").await? {
            let mut last = (i64::MIN, 0);
            loop {
                let rows = self
                    .page(
                        "SELECT bucket_at, series_id, samples, sketch, changed FROM sketches",
                        (level, metric, after),
                        last,
                    )
                    .await?;
                let Some(end) = rows.last() else { break };
                last = (end.int("bucket_at")?, end.int("series_id")?);
                let copies = rows.iter().map(|row| {
                    let (bucket, series) = (row.int("bucket_at")?, row.int("series_id")?);
                    let (samples, sketch) = (row.int("samples")?, row.bytes("sketch")?);
                    let place = [level, metric, bucket, series].map(Arg::from);
                    let [level, metric, bucket, series] = place;
                    let changed = row.int("changed")?.into();
                    Ok([
                        level,
                        metric,
                        bucket,
                        series,
                        samples.into(),
                        sketch.into(),
                        changed,
                    ])
                });
                let copies = copies.collect::<Result<Vec<_>, Fault>>()?;
                let mut tx = to.db.begin().await?;
                upsert(&mut tx, SKETCHES, Merge::Replace, &copies).await?;
                tx.commit().await?;
                boundary().await;
            }
        }
        Ok(())
    }

    /// The next rows behind `last` in the order of the primary key.
    async fn page(
        &self,
        select: &'static str,
        (level, metric, after): (i64, i64, i64),
        (bucket, series): (i64, i64),
    ) -> Result<Vec<mailculvert_store::sql::Row>, Fault> {
        // Written so that every database starts at the right place of the index.
        let sql = format!(
            "{select} WHERE level = ? AND metric = ? AND bucket_at >= ? AND (bucket_at > ? OR series_id > ?)
               AND changed > ? ORDER BY bucket_at, series_id LIMIT ?"
        );
        let arguments = [level, metric, bucket, bucket, series, after, PAGE].map(Arg::from);
        self.db.read().await?.rows(sql, &arguments).await
    }

    /// Copies the small tables and the position of `state`.
    async fn finish_copy(&self, to: &Self, state: &State) -> Result<(), Fault> {
        let mut source = self.db.read().await?;
        let all = series::read(&mut source).await?;
        let gaps = source
            .rows("SELECT id, reason, from_at, to_at, events FROM gaps", &[])
            .await?;
        drop(source);
        let mut tx = to.db.begin().await?;
        tx.execute("DELETE FROM series", &[]).await?;
        insert_series(&mut tx, all.iter().map(|(id, series)| (*id, series))).await?;
        tx.execute("DELETE FROM gaps", &[]).await?;
        let gaps = gaps.iter().map(|row| {
            let (from, to) = (row.int("from_at")?.into(), row.int("to_at")?.into());
            let events = row.int("events")?.into();
            Ok(args([
                row.text("id")?.into(),
                row.text("reason")?.into(),
                from,
                to,
                events,
            ]))
        });
        let gaps = gaps.collect::<Result<Vec<_>, Fault>>()?;
        tx.insert("gaps (id, reason, from_at, to_at, events)", &gaps)
            .await?;
        delete_expired(&mut tx, state.kept_from).await?;
        let events = serde_json::to_string(&state.events);
        let events = events.map_err(|_| Fault::corrupt("batch_events"))?;
        let [minute, hour, day] = state.kept_from;
        tx.execute(
            "UPDATE consumer SET batch = ?, batch_events = ?, complete_from = ?, complete_to = ?,
               minute_from = ?, hour_from = ?, day_from = ?, next_series = ? WHERE id = 1",
            &args([
                state.batch.into(),
                events.into(),
                state.complete_from.into(),
                state.complete_to.into(),
                minute.into(),
                hour.into(),
                day.into(),
                state.next_series.into(),
            ]),
        )
        .await?;
        boundary().await;
        tx.commit().await?;
        boundary().await;
        Ok(())
    }

    /// Copies everything to `to`, checks the sums, and makes `to` the active database. The settings that
    /// open `to` must already be stored under its ID: from the switch on a restart needs them.
    pub(crate) async fn move_to(
        &self,
        to: &Self,
        outbox: &dyn Outbox,
        clock: &dyn Clock,
    ) -> Result<Moved, MoveError> {
        if outbox.active().await? != Some(self.id()) || self.id() == to.id() {
            return Err(MoveError::NotActive);
        }
        if self.zone() != to.zone() {
            return Err(MoveError::ZoneDiffers);
        }
        to.prepare_copy(self.id()).await?;
        boundary().await;
        let mut copied = -1;
        for _ in 0..ROUNDS {
            // Read before the copy: what is written meanwhile is copied again in the next round.
            let batch = self.state().await?.batch;
            self.copy_rows(to, copied).await?;
            copied = batch;
        }
        let result = self.switch(to, copied, outbox, clock).await;
        // Without this the consumer would go on by itself once the time is over.
        let released = self.hold(mailculvert_domain::time::Timestamp::from_micros(0));
        if let Err(fault) = released.await {
            let error = StoreError::from(fault);
            tracing::warn!(event = "metrics.hold_not_released", %error);
        }
        result
    }

    async fn switch(
        &self,
        to: &Self,
        mut copied: i64,
        outbox: &dyn Outbox,
        clock: &dyn Clock,
    ) -> Result<Moved, MoveError> {
        for _ in 0..TRIES {
            self.hold(clock.now().plus(HOLD)).await?;
            boundary().await;
            let state = self.state().await?;
            self.copy_rows(to, copied).await?;
            copied = state.batch;
            self.finish_copy(to, &state).await?;
            let (mut old, mut new) = (self.db.read().await?, to.db.read().await?);
            let (expected, found) = (sums(&mut old).await?, sums(&mut new).await?);
            let is_settled = State::load(&mut old).await?.batch == state.batch;
            drop((old, new));
            if !is_settled {
                continue;
            }
            if expected != found {
                return Err(MoveError::Mismatch);
            }
            boundary().await;
            let change = Activation {
                from: Some(self.id()),
                at_batch: Some(state.batch),
                to: to.id(),
            };
            if outbox.activate(change).await? {
                boundary().await;
                let rows = |table| {
                    let of_table = expected
                        .iter()
                        .filter(move |((name, ..), _)| *name == table);
                    of_table.map(|(_, [n, ..])| n.unsigned_abs()).sum()
                };
                return Ok(Moved {
                    from: self.id(),
                    to: to.id(),
                    batch: state.batch,
                    counters: rows("counters"),
                    sketches: rows("sketches"),
                });
            }
            if outbox.active().await? != Some(self.id()) {
                return Err(MoveError::NotActive);
            }
        }
        Err(MoveError::Unsettled)
    }
}
