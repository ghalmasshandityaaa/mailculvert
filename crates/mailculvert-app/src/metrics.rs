//! What the metrics store needs from the critical store: the metric events in its outbox, and the name of the
//! active metrics database.

use std::{fmt, str::FromStr};

use crate::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    ports::{BoxFuture, Entropy, StoreError},
    storage::Address,
};
use mailculvert_domain::{id::OutboxId, time::Timestamp};
use serde::{Serialize, Serializer};

/// Names one metrics database for as long as it exists. Made when the database is set up.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DatabaseId(u128);

impl DatabaseId {
    pub fn new(entropy: &dyn Entropy) -> Self {
        let mut bytes = [0; 16];
        entropy.fill(&mut bytes);
        Self(u128::from_be_bytes(bytes))
    }
}

impl fmt::Display for DatabaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl fmt::Debug for DatabaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a metrics database is named by 32 hexadecimal digits")]
pub struct InvalidDatabaseId;

impl FromStr for DatabaseId {
    type Err = InvalidDatabaseId;

    fn from_str(text: &str) -> Result<Self, InvalidDatabaseId> {
        let digits = |c: u8| matches!(c, b'0'..=b'9' | b'a'..=b'f');
        if text.len() != 32 || !text.bytes().all(digits) {
            return Err(InvalidDatabaseId);
        }
        u128::from_str_radix(text, 16)
            .map(Self)
            .map_err(|_| InvalidDatabaseId)
    }
}

impl Serialize for DatabaseId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// One row of the outbox with the topic of metrics.
#[derive(Clone, Debug)]
pub struct OutboxEvent {
    pub id: OutboxId,
    pub created_at: Timestamp,
    pub body: String,
}

/// Which metrics database counts, as the critical store keeps it: its ID, and the last batch that it
/// confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activation {
    /// `None` when no database was ever active.
    pub from: Option<DatabaseId>,
    /// The last batch of `from` that `to` has a copy of. `None` gives up the history of `from`.
    pub at_batch: Option<i64>,
    pub to: DatabaseId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmation {
    Done,
    /// Another database is active. Nothing was deleted, so that one gets the events.
    Superseded,
}

/// How much may wait in the outbox while the metrics store is away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BacklogLimit {
    pub max_events: u64,
    pub max_age: std::time::Duration,
}

impl Default for BacklogLimit {
    /// About 250 MB.
    fn default() -> Self {
        Self {
            max_events: 500_000,
            max_age: std::time::Duration::from_secs(3 * 86_400),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Backlog {
    pub events: u64,
    pub oldest_at: Option<Timestamp>,
}

/// The metric events in the critical store. Every method is one transaction there.
pub trait Outbox: Send + Sync + 'static {
    fn active(&self) -> BoxFuture<'_, Result<Option<DatabaseId>, StoreError>>;

    /// The oldest events by ID. There is no "after": an ID is made before its transaction commits, so an
    /// event can appear behind one that was already read. What was confirmed is gone, and that is enough.
    fn read(&self, limit: u32) -> BoxFuture<'_, Result<Vec<OutboxEvent>, StoreError>>;

    /// If `by` is active: records `batch` as its last one, unless a later one is recorded, and deletes
    /// exactly these events. Some of them may be gone already.
    fn confirm<'a>(
        &'a self,
        by: DatabaseId,
        batch: i64,
        events: &'a [OutboxId],
    ) -> BoxFuture<'a, Result<Confirmation, StoreError>>;

    /// Makes `to` the active database with `at_batch`, or 0, as its last batch, provided that `from` is
    /// the active one and has confirmed nothing after `at_batch`. False if not.
    fn activate(&self, change: Activation) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Deletes the oldest events beyond the limit. In the same transaction it adds one event with the body
    /// `{"kind":"gap","from","to","events"}`: the first and last `created_at` and the number of the
    /// rows that were in fact deleted. A waiting gap is merged into the new one and counts toward no limit.
    /// The gap gets a new ID with the time of the last dropped event: a consumer may still confirm the
    /// events that are gone, and must not delete the gap with them.
    /// Returns the number of events lost.
    fn trim(&self, limit: BacklogLimit, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>>;

    fn backlog(&self) -> BoxFuture<'_, Result<Backlog, StoreError>>;
}

/// Where metrics databases are that somebody chose in the dashboard. The configured one is not among them.
pub trait MetricsPlaces: Send + Sync + 'static {
    fn metrics_place(&self, id: DatabaseId) -> Reading<'_, Option<Address>>;
    /// Durable before the database becomes the active one: from then on a restart needs it.
    fn keep_metrics_place<'a>(
        &'a self,
        id: DatabaseId,
        address: &'a Address,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, ()>;
}
