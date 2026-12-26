//! Metrics of the gateway: what happened, how fast, and how much is left. `docs/metrics.md` defines the
//! numbers.
//!
//! Metric events are written to the outbox of the critical store together with what they describe.
//! [`Metrics`] moves them into a database of its own. Nothing on the way of a message waits for that
//! database: while it is away the outbox keeps the events up to a limit, and what is dropped after that
//! shows up as a gap.

mod admin;
mod analytics;
mod calendar;
mod catalogue;
mod consumer;
mod database;
mod event;
mod export;
mod query;
mod relocate;
mod runtime;
mod series;
mod service;
mod sketch;
mod tally;
#[cfg(test)]
mod tests;

pub use admin::{
    CostQuery, Databases, ExportQuery, Gauges, MetricsAccess, MetricsParts, MetricsRefusal,
    MetricsStatus, MoveProgress, MoveStep, MoveTarget, OpenError,
};
pub use analytics::{
    AccountCost, AccountPrice, Anomaly, Confidence, CostReport, Doubt, Money, PriceSource,
    QuotaStatus, Saving, Verdict,
};
pub use calendar::{Level, Step};
pub use catalogue::{
    Count, Dimension, Ingress, Measure, Quantile, Ratio, Timing, Unit, UnknownCode,
};
pub use database::{MetricsStore, Retention};
pub use export::{Format, cell};
pub use mailculvert_app::metrics::{
    Activation, Backlog, BacklogLimit, Confirmation, DatabaseId, InvalidDatabaseId, Outbox,
    OutboxEvent,
};
pub use mailculvert_domain::quota::Zone;
pub use query::{
    Answer, Compare, DEFAULT_MIN_SAMPLE, Line, LostEvents, MAX_GROUPING, MAX_POINTS,
    MAX_RANGE_DAYS, MAX_SERIES, Note, Order, Point, Query, QueryError, Reporting,
};
pub use relocate::{MoveError, Moved};
pub use runtime::{Application, Gauge, Meter, Origin, Reading};
pub use service::{Metrics, Trouble, lost};

/// Where a test can stop the process. Outside of tests this is nothing.
#[cfg(not(test))]
async fn tests_boundary() {}
#[cfg(test)]
use tests::crash::boundary as tests_boundary;
