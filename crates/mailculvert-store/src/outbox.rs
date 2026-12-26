//! The metric events in the outbox, for the consumer in `mailculvert-metrics`.
//!
//! No event is skipped, also when transactions commit in another order than that of their IDs. There is no
//! reading position that could pass an event by: the consumer always reads the oldest rows there are, and only
//! what it confirmed by ID is deleted. A row that is committed late is read next. This needs nothing from the
//! database but that a committed row is visible to the next transaction, which all three guarantee.

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    metrics::{
        Activation, Backlog, BacklogLimit, Confirmation, DatabaseId, MetricsPlaces, Outbox,
        OutboxEvent,
    },
    ports::{BoxFuture, StoreError},
    storage::Address,
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{id::OutboxId, time::Timestamp};
use serde::Deserialize;
use serde_json::json;

use crate::{
    Store,
    audit::audited,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    journal::METRICS,
};

/// The one row that stands for dropped events. A topic of its own finds it at once.
const GAP: &str = "metrics.gap";
/// Events dropped in one transaction, because on SQLite it blocks every other writer.
const TRIM: u64 = 5000;

#[derive(Deserialize)]
struct Gap {
    from: Timestamp,
    to: Timestamp,
    events: u64,
}

fn event(row: &Row) -> Result<OutboxEvent, Fault> {
    Ok(OutboxEvent {
        id: row.parse("id")?,
        created_at: row.time("created_at")?,
        body: row.text("body")?.to_owned(),
    })
}

pub(crate) async fn delete(tx: &mut Tx, ids: impl Iterator<Item = OutboxId>) -> Result<(), Fault> {
    let ids: Vec<Arg<'_>> = ids.map(Arg::from).collect();
    for chunk in ids.chunks(500) {
        let sql = format!("DELETE FROM outbox WHERE id IN ({})", marks(chunk.len()));
        tx.execute(sql, chunk).await?;
    }
    Ok(())
}

impl Store {
    async fn oldest_events(&self, limit: u32) -> Result<Vec<OutboxEvent>, Fault> {
        let mut tx = self.db.read().await?;
        let mut events = Vec::new();
        // One statement for both topics would have to sort the whole backlog.
        for topic in [METRICS, GAP] {
            let sql = "SELECT id, created_at, body FROM outbox WHERE topic = ? ORDER BY id LIMIT ?";
            for row in tx.rows(sql, &args![topic, i64::from(limit)]).await? {
                events.push(event(&row)?);
            }
        }
        events.sort_unstable_by_key(|event| event.id);
        events.truncate(limit as usize);
        Ok(events)
    }

    /// The newest event that is too old, or has too many behind it.
    async fn last_excess(
        &self,
        limit: BacklogLimit,
        now: Timestamp,
    ) -> Result<Option<OutboxId>, Fault> {
        let age = i64::try_from(limit.max_age.as_micros()).unwrap_or(i64::MAX);
        // An ID begins with the time of its event.
        let kept_from = Timestamp::from_micros(now.as_micros().saturating_sub(age).max(0));
        let kept_from = OutboxId::new(kept_from, [0; 10]);
        let offset = i64::try_from(limit.max_events).unwrap_or(i64::MAX);
        let mut tx = self.db.read().await?;
        let old = "SELECT id FROM outbox WHERE topic = ? AND id < ? ORDER BY id DESC LIMIT 1";
        let old = tx.row(old, &args![METRICS, kept_from]).await?;
        let more = "SELECT id FROM outbox WHERE topic = ? ORDER BY id DESC LIMIT 1 OFFSET ?";
        let more = tx.row(more, &args![METRICS, offset]).await?;
        let ids = [old, more].into_iter().flatten().map(|row| row.parse("id"));
        Ok(ids.collect::<Result<Vec<_>, Fault>>()?.into_iter().max())
    }

    /// Drops events up to `last` and leaves one gap for them and for the gap before.
    async fn drop_until(&self, tx: &mut Tx, last: OutboxId) -> Result<End<u64>, Fault> {
        // Another instance may be doing the same. What it holds is not counted here.
        let sql = "SELECT id, created_at FROM outbox WHERE topic = ? AND id <= ? ORDER BY id LIMIT ? {SKIP_LOCKED}";
        let limit = i64::try_from(TRIM).unwrap_or(i64::MAX);
        let rows = tx.rows(sql, &args![METRICS, last, limit]).await?;
        let mut dropped = Vec::with_capacity(rows.len());
        for row in &rows {
            dropped.push((row.parse::<OutboxId>("id")?, row.time("created_at")?));
        }
        let times = || dropped.iter().map(|(_, at)| *at);
        let (Some(first), Some(newest)) = (times().min(), times().max()) else {
            return Ok(End::Rollback(0));
        };
        let lost = dropped.len() as u64;
        let mut gap = Gap {
            from: first,
            to: newest,
            events: lost,
        };
        let sql = "SELECT id, body FROM outbox WHERE topic = ? {SKIP_LOCKED}";
        for row in tx.rows(sql, &args![GAP]).await? {
            let before: Gap = row.json("body")?;
            gap.from = gap.from.min(before.from);
            gap.to = gap.to.max(before.to);
            gap.events += before.events;
            dropped.push((row.parse("id")?, before.to));
        }
        delete(tx, dropped.iter().map(|(id, _)| *id)).await?;
        let body = json!({ "kind": "gap", "from": gap.from, "to": gap.to, "events": gap.events });
        // Not the ID of a dropped event: a consumer that has counted that one may still confirm it.
        let id = self.ids(newest).outbox();
        let row = args![id, GAP, body.to_string(), newest];
        tx.insert("outbox (id, topic, body, created_at)", &[row])
            .await?;
        Ok(End::Commit(lost))
    }

    async fn trim_outbox(&self, limit: BacklogLimit, now: Timestamp) -> Result<u64, Fault> {
        let Some(last) = self.last_excess(limit, now).await? else {
            return Ok(0);
        };
        let mut lost = 0;
        loop {
            let dropped = transact!(self.db, |tx| self.drop_until(tx, last).await)?;
            lost += dropped;
            if dropped < TRIM {
                return Ok(lost);
            }
        }
    }
}

impl Outbox for Store {
    fn active(&self) -> BoxFuture<'_, Result<Option<DatabaseId>, StoreError>> {
        Box::pin(async {
            let sql = "SELECT database_id FROM metrics_consumer WHERE id = 1";
            let row = self.db.read().await?.row(sql, &[]).await?;
            let row = row.ok_or(StoreError::Corrupt("metrics_consumer"))?;
            Ok(row.opt_parse("database_id")?)
        })
    }

    fn read(&self, limit: u32) -> BoxFuture<'_, Result<Vec<OutboxEvent>, StoreError>> {
        Box::pin(async move { Ok(self.oldest_events(limit).await?) })
    }

    fn confirm<'a>(
        &'a self,
        by: DatabaseId,
        batch: i64,
        events: &'a [OutboxId],
    ) -> BoxFuture<'a, Result<Confirmation, StoreError>> {
        Box::pin(async move {
            let confirmed: Result<_, Fault> = transact!(self.db, |tx| {
                let sql =
                    "UPDATE metrics_consumer SET batch = CASE WHEN batch < ? THEN ? ELSE batch END
                           WHERE id = 1 AND database_id = ?";
                let arguments = args![batch, batch, by.to_string()];
                if tx.execute(sql, &arguments).await? == 0 {
                    return Ok(End::Rollback(Confirmation::Superseded));
                }
                delete(tx, events.iter().copied()).await?;
                Ok(End::Commit(Confirmation::Done))
            });
            Ok(confirmed?)
        })
    }

    fn activate(&self, change: Activation) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            let from = change.from.map(|id| id.to_string()).unwrap_or_default();
            let known = change.at_batch.unwrap_or(i64::MAX);
            let activated: Result<_, Fault> = transact!(self.db, |tx| {
                let sql = "UPDATE metrics_consumer SET database_id = ?, batch = ?
                           WHERE id = 1 AND COALESCE(database_id, '') = ? AND batch <= ?";
                let batch = change.at_batch.unwrap_or(0);
                let arguments = args![change.to.to_string(), batch, &from, known];
                Ok(End::Commit(tx.execute(sql, &arguments).await? == 1))
            });
            Ok(activated?)
        })
    }

    fn trim(&self, limit: BacklogLimit, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move { Ok(self.trim_outbox(limit, now).await?) })
    }

    fn backlog(&self) -> BoxFuture<'_, Result<Backlog, StoreError>> {
        Box::pin(async {
            let mut tx = self.db.read().await?;
            let count = "SELECT COUNT(*) AS n FROM outbox WHERE topic = ?";
            let count = tx.row(count, &args![METRICS]).await?;
            let oldest = "SELECT created_at FROM outbox WHERE topic = ? ORDER BY id LIMIT 1";
            let oldest = tx.row(oldest, &args![METRICS]).await?;
            Ok(Backlog {
                events: count.ok_or(StoreError::Corrupt("outbox"))?.number("n")?,
                oldest_at: oldest.map(|row| row.time("created_at")).transpose()?,
            })
        })
    }
}

impl MetricsPlaces for Store {
    fn metrics_place(&self, id: DatabaseId) -> Reading<'_, Option<Address>> {
        Box::pin(async move {
            let name = id.to_string();
            let sql = "SELECT address_enc FROM metrics_databases WHERE id = ?";
            let row = self.db.read().await?.row(sql, &args![&name]).await?;
            let Some(row) = row else { return Ok(None) };
            let sealed = row.bytes("address_enc")?;
            let plain = self.keyring.open_field(&place_context(&name), sealed);
            Address::from_bytes(plain.map_err(Fault::from)?.expose()).map(Some)
        })
    }

    fn keep_metrics_place<'a>(
        &'a self,
        id: DatabaseId,
        address: &'a Address,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, ()> {
        Box::pin(async move {
            let name = id.to_string();
            let plain = address.to_bytes()?;
            let sealed = self
                .keyring
                .seal_field(&place_context(&name), plain.expose());
            let sealed = sealed.map_err(Fault::from)?;
            let kept: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let old = "DELETE FROM metrics_databases WHERE id = ?";
                tx.execute(old, &args![&name]).await?;
                tx.execute(
                    "INSERT INTO metrics_databases (id, label, address_enc, created_at) VALUES (?, ?, ?, ?)",
                    &args![&name, address.to_string(), &sealed, now],
                )
                .await?;
                End::Commit(())
            });
            Ok(kept?)
        })
    }
}

const fn place_context(name: &String) -> FieldContext<'_> {
    FieldContext {
        table: "metrics_databases",
        column: "address_enc",
        row: name,
        tenant: Tenant::Instance,
    }
}
