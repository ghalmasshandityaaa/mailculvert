//! What the management API does with metrics. As elsewhere, a use case takes the proof of a right, and the
//! numbers are those of the caller's scopes.

use std::{
    ops::Range,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use bytes::Bytes;
use futures_util::Stream;
use mailculvert_app::{
    admin::{Account, AdminStore},
    identity::{Actor, AuditEntry, Caller, FieldError, Proof, RECENT, Reach, Refusal, right},
    metrics::{DatabaseId, MetricsPlaces, Outbox},
    ports::{BoxFuture, Clock, Entropy, StoreError, TransportKind},
    runtime::Providers,
    storage::Address,
};
use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, AuditId},
    permission::Scope,
    quota::Zone,
    time::Timestamp,
};
use serde_json::json;
use tokio::sync::Notify;

use crate::{
    analytics::{AccountPrice, Anomaly, CostReport, PriceSource},
    catalogue::{Count, Dimension},
    database::MetricsStore,
    export::Format,
    query::{Answer, Query, QueryError},
    runtime::{Application, Meter, Reading},
    service::{Metrics, Trouble},
};

const PAGE: u32 = 200;

/// What the program knows about itself.
pub trait Gauges: Send + Sync + 'static {
    fn read(&self) -> BoxFuture<'_, Application>;
}

/// Why a database cannot be used. The text says what to do and holds no address or password.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct OpenError(pub &'static str);

/// Where the metrics can go.
#[derive(Debug)]
pub enum MoveTarget {
    /// A new file in the data directory.
    File,
    Address(Address),
}

pub trait Databases: Send + Sync + 'static {
    /// Connects, sets the schema up, and returns the address under which the database is found again.
    fn prepare<'a>(
        &'a self,
        target: &'a MoveTarget,
        zone: &'a Zone,
    ) -> BoxFuture<'a, Result<(MetricsStore, Address), OpenError>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveStep {
    Running,
    Done,
    Failed,
}

/// A move lives in this process. One that is interrupted needs no repair: the old database is still the
/// active one, and the move is started again.
#[derive(Clone, Debug)]
pub struct MoveProgress {
    pub step: MoveStep,
    pub target: String,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub rows_total: u64,
    pub rows_done: u64,
    pub problem: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MetricsStatus {
    pub database: Option<DatabaseId>,
    pub trouble: Option<(Timestamp, Trouble)>,
    /// Metric events that wait in the critical store.
    pub waiting_events: u64,
    pub oldest_waiting_at: Option<Timestamp>,
    pub latest_move: Option<MoveProgress>,
}

/// What [`MetricsAccess`] is made of.
pub struct MetricsParts {
    pub metrics: Arc<Metrics>,
    pub outbox: Arc<dyn Outbox>,
    pub places: Arc<dyn MetricsPlaces>,
    pub databases: Arc<dyn Databases>,
    pub accounts: Arc<dyn AdminStore>,
    pub providers: Arc<dyn Providers>,
    pub gauges: Arc<dyn Gauges>,
    /// Where days begin in a new database.
    pub zone: Zone,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
}

struct Moving {
    progress: MoveProgress,
    to: MetricsStore,
}

/// Clones share everything.
#[derive(Clone)]
pub struct MetricsAccess(Arc<Shared>);

struct Shared {
    parts: MetricsParts,
    meter: Arc<Mutex<Meter>>,
    moving: Mutex<Option<Moving>>,
    ordered: Notify,
}

/// What a cost report is about.
pub struct CostQuery {
    pub range: Range<Timestamp>,
    pub zone: Zone,
    pub filter: Vec<(Dimension, Vec<String>)>,
    /// Compares with what the same mail would have cost through this account.
    pub reference: Option<AccountId>,
}

/// What goes into a file.
pub struct ExportQuery {
    pub query: Query,
    pub format: Format,
    /// The part of the installation that was asked for.
    pub within: Scope,
}

/// The caller hears that there are no numbers now, which is not zero.
const NO_NUMBERS: ErrorCode = ErrorCode::StorageUnavailable;

impl MetricsAccess {
    /// Keep `meter` for the life of the process.
    pub fn new(parts: MetricsParts, meter: Meter) -> Self {
        Self(Arc::new(Shared {
            parts,
            meter: Arc::new(Mutex::new(meter)),
            moving: Mutex::default(),
            ordered: Notify::new(),
        }))
    }

    fn store(&self) -> Result<MetricsStore, Refusal> {
        self.0.parts.metrics.store().ok_or(NO_NUMBERS.into())
    }

    pub fn trouble(&self) -> Option<(Timestamp, Trouble)> {
        self.0.parts.metrics.trouble()
    }

    pub async fn query(
        &self,
        reach: &Reach<'_, right::MetricsRead>,
        query: &Query,
    ) -> Result<Answer, MetricsRefusal> {
        Ok(self.store()?.query(reach.scopes(), query).await?)
    }

    /// Compares the hour that contains `moment` with the same hour of the weeks before.
    pub async fn anomaly(
        &self,
        reach: &Reach<'_, right::MetricsRead>,
        count: Count,
        filter: &[(Dimension, Vec<String>)],
        zone: &Zone,
        moment: Timestamp,
    ) -> Result<Anomaly, MetricsRefusal> {
        let store = self.store()?;
        let found = store.anomaly(reach.scopes(), count, filter, zone, moment);
        Ok(found.await?)
    }

    /// Only accounts inside of `prices` have a price here. Traffic through others is listed without one.
    pub async fn cost(
        &self,
        reach: &Reach<'_, right::MetricsRead>,
        prices: Option<&Reach<'_, right::ProviderRead>>,
        query: CostQuery,
    ) -> Result<CostReport, MetricsRefusal> {
        let store = self.store()?;
        let mut known = Vec::new();
        if let Some(prices) = prices {
            let mut after = None;
            loop {
                let accounts = &self.0.parts.accounts;
                let page = accounts.accounts(prices.scopes(), after, PAGE).await;
                let page = page.map_err(Refusal::from)?;
                after = page.last().map(|account| account.id);
                known.extend(page.iter().filter_map(|account| self.price(account)));
                if page.len() < PAGE as usize {
                    break;
                }
            }
        }
        let place = (query.range, &query.zone);
        let report = store.cost(
            reach.scopes(),
            &query.filter,
            place,
            &known,
            query.reference,
        );
        Ok(report.await?)
    }

    fn price(&self, account: &Account) -> Option<AccountPrice> {
        let transport = TransportKind::from_settings(account.settings.as_object()?)?;
        let manifest = self
            .0
            .parts
            .providers
            .manifest(&account.provider, transport)?;
        Some(AccountPrice {
            account: account.id,
            cost: account.cost?,
            charging: manifest.charging,
            source: PriceSource::Operator,
            since: None,
        })
    }

    /// Of this process and the machine around it, so for those who may see the whole instance.
    pub async fn runtime(&self, _: Proof<'_, right::MetricsRead>) -> Result<Vec<Reading>, Refusal> {
        let application = self.0.parts.gauges.read().await;
        let (meter, now) = (Arc::clone(&self.0.meter), self.0.parts.clock.now());
        let read = move || {
            let mut meter = meter.lock().unwrap_or_else(PoisonError::into_inner);
            meter.read(&application, now)
        };
        let read = tokio::task::spawn_blocking(read).await;
        Ok(read.map_err(|_| ErrorCode::Internal)?)
    }

    fn audit(
        &self,
        caller: &Caller,
        scope: Scope,
        action: &'static str,
        what: Entry,
    ) -> AuditEntry {
        let mut random = [0; 10];
        self.0.parts.entropy.fill(&mut random);
        AuditEntry {
            id: AuditId::new(caller.now(), random),
            at: caller.now(),
            actor: Actor::Principal(caller.principal()),
            scope,
            action,
            resource: what.0,
            before: None,
            after: Some(what.1),
            source: Some(caller.source()),
            request: Some(caller.request()),
        }
    }

    /// Writes down who takes which numbers, and returns the file while it is made.
    pub async fn export(
        &self,
        reach: &Reach<'_, right::MetricsRead>,
        export: &Reach<'_, right::ExportCreate>,
        order: ExportQuery,
    ) -> Result<impl Stream<Item = Result<Bytes, QueryError>> + Send + use<>, MetricsRefusal> {
        let scopes = reach.also(export).map_err(Refusal::from)?;
        let ExportQuery {
            query,
            format,
            within,
        } = order;
        let what = json!({
            "measure": query.measure, "group_by": query.group_by,
            "from": query.range.start.as_micros(), "to": query.range.end.as_micros(),
        });
        let file = self.store()?.export(scopes, query, format).await?;
        let entry = Entry("metrics".to_owned(), what);
        let audit = self.audit(reach.caller(), within, "metrics.export", entry);
        let recorded = self.0.parts.accounts.record(vec![audit]).await;
        recorded.map_err(Refusal::from)?;
        Ok(file)
    }
}

struct Entry(String, serde_json::Value);

/// A query that makes no sense is the mistake of the caller, and has its own words.
#[derive(Debug, thiserror::Error)]
pub enum MetricsRefusal {
    #[error(transparent)]
    Query(QueryError),
    #[error(transparent)]
    Refused(#[from] Refusal),
}

impl From<QueryError> for MetricsRefusal {
    fn from(error: QueryError) -> Self {
        match error {
            QueryError::Store(error) => {
                tracing::warn!(event = "metrics.query_failed", %error);
                Self::Refused(NO_NUMBERS.into())
            }
            other => Self::Query(other),
        }
    }
}

// The database ----------------------------------------------------------------------------

impl MoveTarget {
    fn name(&self) -> String {
        match self {
            Self::File => "SQLite".to_owned(),
            Self::Address(address) => address.to_string(),
        }
    }
}

type Allowed<'a> = Proof<'a, right::StorageManage>;

impl MetricsAccess {
    pub async fn status(&self, _: Allowed<'_>) -> Result<MetricsStatus, Refusal> {
        let outbox = &self.0.parts.outbox;
        let waiting = outbox.backlog().await?;
        let found = {
            let moving = self.moving();
            moving.as_ref().map(|m| (m.progress.clone(), m.to.clone()))
        };
        let latest_move = match found {
            Some((mut progress, to)) => {
                if progress.step == MoveStep::Running {
                    // Only a view: a copy that cannot be counted now is still a copy.
                    progress.rows_done = to.rows().await.unwrap_or(0);
                    if let Some(from) = self.0.parts.metrics.store() {
                        progress.rows_total = from.rows().await.unwrap_or(0);
                    }
                }
                Some(progress)
            }
            None => None,
        };
        Ok(MetricsStatus {
            database: outbox.active().await?,
            trouble: self.trouble(),
            waiting_events: waiting.events,
            oldest_waiting_at: waiting.oldest_at,
            latest_move,
        })
    }

    fn moving(&self) -> MutexGuard<'_, Option<Moving>> {
        self.0.moving.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn zone(&self) -> Zone {
        let store = self.0.parts.metrics.store();
        store.map_or_else(|| self.0.parts.zone.clone(), |store| store.zone().clone())
    }

    async fn prepare(&self, target: &MoveTarget) -> Result<(MetricsStore, Address), Refusal> {
        let zone = self.zone();
        let prepared = self.0.parts.databases.prepare(target, &zone).await;
        let (store, address) = prepared.map_err(|OpenError(reason)| {
            tracing::warn!(event = "metrics.target_refused", reason);
            Refusal::Invalid(vec![FieldError::new("target", "unsuitable", reason)])
        })?;
        if *store.zone() != zone {
            let reason = "The days of this database begin in another time zone.";
            let error = FieldError::new("target", "zone_differs", reason);
            return Err(Refusal::Invalid(vec![error]));
        }
        Ok((store, address))
    }

    /// Whether the metrics can go there. Sets up the empty tables in a database server.
    pub async fn check_target(
        &self,
        proof: Allowed<'_>,
        target: &MoveTarget,
    ) -> Result<(), Refusal> {
        proof.caller().verified_within(RECENT)?;
        if let MoveTarget::Address(_) = target {
            self.prepare(target).await?.0.close().await;
        }
        Ok(())
    }

    /// The work is done by [`MetricsAccess::run_moves`].
    pub async fn start_move(&self, proof: Allowed<'_>, target: &MoveTarget) -> Result<(), Refusal> {
        const BUSY: Refusal = Refusal::Blocked("The metrics are being moved already.");
        let caller = proof.caller();
        caller.verified_within(RECENT)?;
        let is_running = |moving: &Option<Moving>| {
            let progress = moving.as_ref().map(|moving| moving.progress.step);
            progress == Some(MoveStep::Running)
        };
        if is_running(&self.moving()) {
            return Err(BUSY);
        }
        if self.0.parts.metrics.store().is_none() {
            return Err(Refusal::Blocked(
                "The metrics database does not answer, so nothing can be copied. Start over instead.",
            ));
        }
        let (to, address) = self.prepare(target).await?;
        let name = target.name();
        self.keep_place(caller, &to, &address, "metrics.move", &name)
            .await?;
        let mut moving = self.moving();
        if is_running(&moving) {
            return Err(BUSY);
        }
        *moving = Some(Moving {
            progress: MoveProgress {
                step: MoveStep::Running,
                target: name,
                started_at: caller.now(),
                finished_at: None,
                rows_total: 0,
                rows_done: 0,
                problem: None,
            },
            to,
        });
        drop(moving);
        self.0.ordered.notify_one();
        Ok(())
    }

    async fn keep_place(
        &self,
        caller: &Caller,
        store: &MetricsStore,
        address: &Address,
        action: &'static str,
        name: &str,
    ) -> Result<(), Refusal> {
        let entry = Entry(store.id().to_string(), json!({ "target": name }));
        let audit = self.audit(caller, Scope::Instance, action, entry);
        let places = &self.0.parts.places;
        let kept = places.keep_metrics_place(store.id(), address, caller.now(), audit);
        Ok(kept.await?)
    }

    /// Goes on with an empty database after the active one was lost. The numbers so far are given up.
    pub async fn start_over(&self, proof: Allowed<'_>, target: &MoveTarget) -> Result<(), Refusal> {
        let caller = proof.caller();
        caller.verified_within(RECENT)?;
        if self.trouble().is_none() {
            return Err(Refusal::Blocked(
                "The metrics database works. Move the metrics instead, which keeps the numbers.",
            ));
        }
        let parts = &self.0.parts;
        let lost = parts.outbox.active().await?;
        let lost = lost.ok_or(Refusal::Blocked("There never was a metrics database."))?;
        let (to, address) = self.prepare(target).await?;
        let new = to.id();
        if new == lost {
            return Err(Refusal::Blocked("This is the database that is in use."));
        }
        self.keep_place(caller, &to, &address, "metrics.start_over", &target.name())
            .await?;
        // It is opened again by whoever feeds it.
        to.close().await;
        if !parts.metrics.start_over(lost, new).await? {
            return Err(Refusal::Blocked("Another database is active by now."));
        }
        tracing::warn!(event = "metrics.started_over", from = %lost, to = %new);
        parts.metrics.disconnect();
        Ok(())
    }

    /// Moves the metrics whenever somebody asks for it. It can be dropped at any point.
    pub async fn run_moves(&self) {
        loop {
            self.0.ordered.notified().await;
            let to = self.moving().as_ref().map(|moving| moving.to.clone());
            let Some(to) = to else { continue };
            let moved = self.0.parts.metrics.move_to(to.clone()).await;
            let mut moving = self.moving();
            let Some(moving) = moving.as_mut() else {
                continue;
            };
            let progress = &mut moving.progress;
            progress.finished_at = Some(self.0.parts.clock.now());
            match moved {
                Ok(moved) => {
                    progress.step = MoveStep::Done;
                    progress.rows_total = moved.counters + moved.sketches;
                    progress.rows_done = progress.rows_total;
                    tracing::info!(event = "metrics.moved", from = %moved.from, to = %moved.to);
                }
                Err(error) => {
                    progress.step = MoveStep::Failed;
                    progress.problem = Some(error.to_string());
                    tracing::warn!(event = "metrics.move_failed", %error);
                }
            }
        }
    }
}

impl MetricsStore {
    /// How many rows of numbers there are.
    async fn rows(&self) -> Result<u64, StoreError> {
        let sql = "SELECT (SELECT COUNT(*) FROM counters) + (SELECT COUNT(*) FROM sketches) AS n";
        let row = self.db.read().await?.row(sql, &[]).await?;
        Ok(row.ok_or(StoreError::Corrupt("counters"))?.number("n")?)
    }
}
