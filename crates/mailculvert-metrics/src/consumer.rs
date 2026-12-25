//! Moves metric events from the outbox into the metrics database, each exactly once.
//!
//! The two databases share no transaction. The position therefore lies next to the numbers: every batch
//! writes its number and the IDs of its events in the transaction that adds them. Only then are the
//! events deleted from the outbox. After a crash in between, the next run finds the IDs and deletes them
//! before it reads anything new.
//!
//! Several instances may run this at once. A batch is added only on top of the batch it was made for, so
//! one of them wins and the others look again.

use std::{sync::Arc, time::Duration};

use mailculvert_app::metrics::{Confirmation, Outbox, OutboxEvent};
use mailculvert_app::ports::{Clock, StoreError};
use mailculvert_domain::time::Timestamp;
use mailculvert_store::sql::Fault;

use crate::{
    calendar::at,
    database::{Batch, Gap, MetricsStore},
    event::MetricEvent,
    series::{Book, Caps},
    tally::Counting,
    tests_boundary as boundary,
};

const BATCH: u32 = 2000;
/// A transaction of the critical store takes its time stamp before it commits. An event younger than this
/// may therefore still be on its way.
const IN_FLIGHT: Duration = Duration::from_secs(10);
/// While nothing happens, this often the database learns that it is still complete.
const REFRESH: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// So many events were added. There may be more.
    Added(usize),
    Idle,
    /// Another instance was faster, or a move holds the position.
    Busy,
    /// Another database is active now.
    Superseded,
}

pub(crate) struct Consumer {
    store: MetricsStore,
    outbox: Arc<dyn Outbox>,
    clock: Arc<dyn Clock>,
    caps: Caps,
    /// Events in one transaction.
    pub batch: u32,
    /// The batch the series in memory belong to.
    book: Option<(i64, Book)>,
    /// The last batch that the outbox confirmed to this process.
    confirmed: Option<i64>,
    refreshed_at: Option<Timestamp>,
}

fn before(moment: Timestamp, by: Duration) -> Timestamp {
    let by = i64::try_from(by.as_micros()).unwrap_or(i64::MAX);
    at(moment.as_micros().saturating_sub(by))
}

impl Consumer {
    pub fn new(
        store: MetricsStore,
        outbox: Arc<dyn Outbox>,
        clock: Arc<dyn Clock>,
        caps: Caps,
    ) -> Self {
        Self {
            store,
            outbox,
            clock,
            caps,
            batch: BATCH,
            book: None,
            confirmed: None,
            refreshed_at: None,
        }
    }

    /// One batch. After an error or a crash at any point it is safe to call it again.
    pub async fn step(&mut self) -> Result<Progress, StoreError> {
        match self.advance().await {
            Ok(progress) => Ok(progress),
            Err(fault) => {
                // The commit may have gone through or not. The next call finds out.
                self.book = None;
                match fault {
                    Fault::Contention(_) => Ok(Progress::Busy),
                    other => Err(other.into()),
                }
            }
        }
    }

    async fn advance(&mut self) -> Result<Progress, Fault> {
        let mut tx = self.store.db.read().await?;
        let state = crate::database::State::load(&mut tx).await?;
        if state.hold_until > self.clock.now() {
            return Ok(Progress::Busy);
        }
        if self.book.as_ref().is_none_or(|(at, _)| *at != state.batch) {
            let book = Book::load(&mut tx, state.next_series, self.caps).await?;
            self.book = Some((state.batch, book));
        }
        drop(tx);
        if self.confirmed != Some(state.batch) {
            // Also the first thing a new process does, because it tells whether this database counts.
            let confirmed = self.confirm(state.batch, &state.events).await?;
            if confirmed == Confirmation::Superseded {
                return Ok(Progress::Superseded);
            }
        }

        let read_at = self.clock.now();
        let events = self.outbox.read(self.batch).await?;
        let first = events.first().map(|event| event.created_at);
        let complete_from = first.map_or(read_at, |first| first.min(read_at));
        let complete_from = state.complete_from.unwrap_or(complete_from);
        // With a full batch there is more, and all of it is newer than the last event of this one.
        let known = match events.last() {
            Some(last) if events.len() == self.batch as usize => last.created_at.min(read_at),
            _ => read_at,
        };
        let complete_to = before(known, IN_FLIGHT);
        let complete_to = state
            .complete_to
            .map_or(complete_to, |to| to.max(complete_to));
        if events.is_empty() {
            let is_due = |last| read_at.since(last) >= REFRESH || read_at < last;
            if self.refreshed_at.is_none_or(is_due) {
                let refreshed =
                    self.store
                        .confirm_complete(state.batch, complete_from, complete_to);
                refreshed.await?;
                self.refreshed_at = Some(read_at);
            }
            return Ok(Progress::Idle);
        }

        let Some((position, book)) = &mut self.book else {
            return Ok(Progress::Busy);
        };
        let zone = self.store.zone().clone();
        let mut counting = Counting::new(book, zone, state.kept_from);
        let gaps = count(&mut counting, &events);
        let tally = counting.tally;
        let ids: Vec<_> = events.iter().map(|event| event.id).collect();
        let new_series = std::mem::take(&mut book.fresh);
        let batch = Batch {
            events: ids.clone(),
            complete_from,
            complete_to,
            next_series: book.next,
            new_series: &new_series,
            tally,
            gaps,
        };
        boundary().await;
        if !self.store.add(&state, batch, self.clock.now()).await? {
            self.book = None;
            return Ok(Progress::Busy);
        }
        *position = state.batch + 1;
        match self.confirm(state.batch + 1, &ids).await? {
            Confirmation::Done => Ok(Progress::Added(events.len())),
            Confirmation::Superseded => Ok(Progress::Superseded),
        }
    }

    async fn confirm(
        &mut self,
        batch: i64,
        events: &[mailculvert_domain::id::OutboxId],
    ) -> Result<Confirmation, Fault> {
        boundary().await;
        let confirmation = self.outbox.confirm(self.store.id(), batch, events).await?;
        boundary().await;
        if confirmation == Confirmation::Done {
            self.confirmed = Some(batch);
        }
        Ok(confirmation)
    }
}

/// Returns the gaps: those the outbox reported, and one for the events of this batch that made no sense.
fn count(counting: &mut Counting<'_>, events: &[OutboxEvent]) -> Vec<Gap> {
    let mut gaps = Vec::new();
    let mut unusable: Option<Gap> = None;
    for event in events {
        let result = match serde_json::from_str(&event.body) {
            Ok(MetricEvent::Gap { from, to, events }) => {
                gaps.push(Gap {
                    id: event.id,
                    reason: "dropped",
                    from,
                    to,
                    events,
                });
                continue;
            }
            Ok(readable) => counting.count(&readable).is_ok(),
            Err(_) => false,
        };
        if !result {
            let gap = unusable.get_or_insert(Gap {
                id: event.id,
                reason: "unusable",
                from: event.created_at,
                to: event.created_at,
                events: 0,
            });
            gap.from = gap.from.min(event.created_at);
            gap.to = gap.to.max(event.created_at);
            gap.events += 1;
        }
    }
    if let Some(gap) = &unusable {
        tracing::warn!(event = "metrics.events_unusable", events = gap.events);
    }
    gaps.extend(unusable);
    gaps
}
