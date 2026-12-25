//! Databases, an outbox, and generated events.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU32, Ordering},
    },
};

use mailculvert_app::ports::{BoxFuture, Clock, Entropy as _, StoreError};
use mailculvert_domain::{
    id::{AccountId, OutboxId, ProjectId, WorkspaceId},
    permission::Scope,
    quota::Zone,
    state::{AttemptOutcome, RecipientState},
    submission::{Environment, MessageClass, TenantScope},
    time::Timestamp,
};
use mailculvert_store::{
    Db,
    sql::{Arg, Fault, Migration, marks, migrate},
};
use mailculvert_testkit::SeededEntropy;

use crate::{
    Activation, Backlog, BacklogLimit, Confirmation, DatabaseId, Ingress, MetricsStore, Outbox,
    OutboxEvent,
    consumer::{Consumer, Progress},
    event::{MetricEvent, Place, Through, Trigger},
    series::Caps,
    tests::crash::boundary,
};

pub const INSTANCE: &[Scope] = &[Scope::Instance];
pub const NEW_YORK: &str = "America/New_York";

pub fn at(text: &str) -> Timestamp {
    let instant: jiff::Timestamp = text.parse().unwrap();
    Timestamp::from_micros(instant.as_microsecond())
}

pub fn seconds(moment: Timestamp, seconds: i64) -> Timestamp {
    Timestamp::from_micros(moment.as_micros() + seconds * 1_000_000)
}

pub fn zone(name: &str) -> Zone {
    name.parse().unwrap()
}

/// Shows the time it was last set to.
pub struct FixedClock(AtomicI64);

impl FixedClock {
    pub fn new(now: Timestamp) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(now.as_micros())))
    }

    pub fn set(&self, now: Timestamp) {
        self.0.store(now.as_micros(), Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_micros(self.0.load(Ordering::SeqCst))
    }
}

/// Below the build directory, because /tmp may be held in memory. Removed at the end.
pub struct Directory(PathBuf);

impl Directory {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let executable = std::env::current_exe().unwrap();
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{next}", std::process::id());
        let path = executable.parent().unwrap();
        let path = path.join("metrics-test-data").join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `sqlite:<path>` or the URL of a server.
pub async fn connect(url: &str) -> Db {
    if let Some(path) = url.strip_prefix("sqlite:") {
        Db::sqlite(Path::new(path)).await.unwrap()
    } else if url.starts_with("mysql:") {
        Db::mysql(url, 6).await.unwrap()
    } else {
        Db::postgres(url, 6).await.unwrap()
    }
}

pub enum Backend {
    Sqlite(Directory),
    #[cfg(feature = "containers")]
    Postgres {
        url: String,
        admin: sqlx::PgPool,
        _container: testcontainers::ContainerAsync<testcontainers_modules::postgres::Postgres>,
    },
    #[cfg(feature = "containers")]
    MySql {
        url: String,
        admin: sqlx::MySqlPool,
        _container: testcontainers::ContainerAsync<testcontainers_modules::mysql::Mysql>,
    },
}

impl Backend {
    pub fn sqlite() -> Self {
        Self::Sqlite(Directory::new())
    }

    #[cfg(feature = "containers")]
    pub async fn postgres() -> Self {
        use testcontainers::{ImageExt as _, runners::AsyncRunner as _};
        let container = testcontainers_modules::postgres::Postgres::default()
            .with_tag("18")
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let url = format!("postgres://postgres:postgres@127.0.0.1:{port}");
        let admin = format!("{url}/postgres");
        let admin = sqlx::PgPool::connect(&admin);
        Self::Postgres {
            admin: admin.await.unwrap(),
            url,
            _container: container,
        }
    }

    #[cfg(feature = "containers")]
    pub async fn mysql() -> Self {
        use testcontainers::{ImageExt as _, runners::AsyncRunner as _};
        let container = testcontainers_modules::mysql::Mysql::default()
            .with_tag("8.4")
            // No test here is about a crash of MySQL.
            .with_cmd([
                "--skip-log-bin",
                "--innodb-flush-log-at-trx-commit=0",
                "--innodb-flush-method=nosync",
                "--innodb-doublewrite=OFF",
            ])
            .with_startup_timeout(std::time::Duration::from_secs(180))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(3306).await.unwrap();
        let url = format!("mysql://root@127.0.0.1:{port}");
        let admin = format!("{url}/test");
        let admin = sqlx::MySqlPool::connect(&admin);
        Self::MySql {
            admin: admin.await.unwrap(),
            url,
            _container: container,
        }
    }

    /// The URL of a new, empty database.
    pub async fn empty(&self) -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("case_{}", NEXT.fetch_add(1, Ordering::Relaxed));
        #[cfg(feature = "containers")]
        let create = sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"));
        match self {
            Self::Sqlite(directory) => {
                format!("sqlite:{}", directory.path().join(name).display())
            }
            #[cfg(feature = "containers")]
            Self::Postgres { admin, url, .. } => {
                sqlx::raw_sql(create).execute(admin).await.unwrap();
                format!("{url}/{name}")
            }
            #[cfg(feature = "containers")]
            Self::MySql { admin, url, .. } => {
                sqlx::raw_sql(create).execute(admin).await.unwrap();
                format!("{url}/{name}")
            }
        }
    }
}

pub async fn open(url: &str, zone_name: &str, seed: u64, now: Timestamp) -> MetricsStore {
    let entropy = SeededEntropy::new(seed);
    let db = connect(url).await;
    MetricsStore::open(db, &zone(zone_name), &entropy, now)
        .await
        .unwrap()
}

// The outbox ----------------------------------------------------------------------------

/// The port over two tables of a SQLite file, as the critical store will have them.
pub struct SqlOutbox(Db);

const OUTBOX: Migration = Migration {
    version: 1,
    source: "CREATE TABLE outbox (
               id {KEY} NOT NULL PRIMARY KEY, topic {KEY} NOT NULL, body {TEXT} NOT NULL,
               created_at BIGINT NOT NULL
             ) {TABLE};
             CREATE INDEX outbox_topic ON outbox (topic, id);
             CREATE TABLE metrics_database (
               id BIGINT NOT NULL PRIMARY KEY CHECK (id = 1), database_id {KEY} NOT NULL,
               batch BIGINT NOT NULL
             ) {TABLE};",
};

impl SqlOutbox {
    pub async fn open(path: &Path, now: Timestamp) -> Arc<Self> {
        let db = Db::sqlite(path).await.unwrap();
        migrate(&db, &[OUTBOX], now).await.unwrap();
        Arc::new(Self(db))
    }

    pub async fn write(&self, events: &[(OutboxId, Timestamp, String)]) {
        let rows: Vec<[Arg<'_>; 4]> = events
            .iter()
            .map(|(id, at, body)| [(*id).into(), "metrics".into(), body.into(), (*at).into()])
            .collect();
        let mut tx = self.0.begin().await.unwrap();
        tx.insert("outbox (id, topic, body, created_at)", &rows)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn do_confirm(
        &self,
        by: DatabaseId,
        batch: i64,
        events: &[OutboxId],
    ) -> Result<Confirmation, Fault> {
        let mut tx = self.0.begin().await?;
        let sql = "UPDATE metrics_database SET batch = CASE WHEN batch < ? THEN ? ELSE batch END
                   WHERE database_id = ?";
        let updated = tx
            .execute(sql, &[batch.into(), batch.into(), by.to_string().into()])
            .await?;
        if updated == 0 {
            return Ok(Confirmation::Superseded);
        }
        boundary().await;
        for events in events.chunks(500) {
            let sql = format!("DELETE FROM outbox WHERE id IN ({})", marks(events.len()));
            let ids: Vec<Arg<'_>> = events.iter().map(|id| Arg::from(*id)).collect();
            tx.execute(sql, &ids).await?;
        }
        tx.commit().await?;
        Ok(Confirmation::Done)
    }

    async fn do_activate(&self, change: Activation) -> Result<bool, Fault> {
        let mut tx = self.0.begin().await?;
        let batch = change.at_batch.unwrap_or(0);
        let to = change.to.to_string();
        let changed = match change.from {
            None => {
                let sql = "INSERT INTO metrics_database (id, database_id, batch)
                           SELECT 1, ?, ? WHERE NOT EXISTS (SELECT 1 FROM metrics_database)";
                tx.execute(sql, &[to.into(), batch.into()]).await?
            }
            Some(from) => {
                let sql = "UPDATE metrics_database SET database_id = ?, batch = ?
                           WHERE database_id = ? AND batch <= ?";
                let known = change.at_batch.unwrap_or(i64::MAX);
                let from = from.to_string();
                tx.execute(sql, &[to.into(), batch.into(), from.into(), known.into()])
                    .await?
            }
        };
        tx.commit().await?;
        Ok(changed == 1)
    }

    async fn do_trim(&self, limit: BacklogLimit, now: Timestamp) -> Result<u64, Fault> {
        let mut tx = self.0.begin().await?;
        let count = "SELECT COUNT(*) AS n FROM outbox WHERE topic = 'metrics'";
        let waiting: u64 = tx.row(count, &[]).await?.unwrap().number("n")?;
        let excess = i64::try_from(waiting.saturating_sub(limit.max_events)).unwrap();
        let oldest = now.as_micros() - i64::try_from(limit.max_age.as_micros()).unwrap();
        let sql = "SELECT id, created_at FROM outbox WHERE topic = 'metrics' AND (created_at < ? OR id IN
                     (SELECT id FROM outbox WHERE topic = 'metrics' ORDER BY id LIMIT ?)) ORDER BY id";
        let rows = tx.rows(sql, &[oldest.into(), excess.into()]).await?;
        if rows.is_empty() {
            return Ok(0);
        }
        let mut lost = 0;
        let (mut from, mut to) = (i64::MAX, i64::MIN);
        for row in &rows {
            let id: OutboxId = row.parse("id")?;
            let sql = "DELETE FROM outbox WHERE id = ?";
            if tx.execute(sql, &[id.into()]).await? == 1 {
                lost += 1;
                let created = row.int("created_at")?;
                (from, to) = (from.min(created), to.max(created));
            }
        }
        let mut events = lost;
        let gaps = "SELECT id, body FROM outbox WHERE topic = 'metrics.gap'";
        for row in tx.rows(gaps, &[]).await? {
            let body: serde_json::Value = row.json("body")?;
            events += body["events"].as_u64().unwrap();
            from = from.min(body["from"].as_i64().unwrap());
            to = to.max(body["to"].as_i64().unwrap());
            let id: OutboxId = row.parse("id")?;
            tx.execute("DELETE FROM outbox WHERE id = ?", &[id.into()])
                .await?;
        }
        let body = serde_json::json!({ "kind": "gap", "from": from, "to": to, "events": events });
        let sql =
            "INSERT INTO outbox (id, topic, body, created_at) VALUES (?, 'metrics.gap', ?, ?)";
        // The time keeps the gap in its place in the order. The ID is new: the consumer may still confirm
        // the events that are gone, and must not delete the gap with them.
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut tail = [0xFF; 10];
        tail[6..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        let id = OutboxId::new(Timestamp::from_micros(to), tail);
        let arguments = [id.into(), body.to_string().into(), to.into()];
        tx.execute(sql, &arguments).await?;
        tx.commit().await?;
        Ok(lost)
    }
}

impl Outbox for SqlOutbox {
    fn active(&self) -> BoxFuture<'_, Result<Option<DatabaseId>, StoreError>> {
        Box::pin(async {
            let sql = "SELECT database_id FROM metrics_database";
            let row = self.0.read().await?.row(sql, &[]).await?;
            Ok(row.map(|row| row.parse("database_id")).transpose()?)
        })
    }

    fn read(&self, limit: u32) -> BoxFuture<'_, Result<Vec<OutboxEvent>, StoreError>> {
        Box::pin(async move {
            let sql =
                "SELECT id, created_at, body FROM outbox WHERE topic IN ('metrics', 'metrics.gap')
                       ORDER BY id LIMIT ?";
            let mut tx = self.0.read().await?;
            let mut events = Vec::new();
            for row in tx.rows(sql, &[i64::from(limit).into()]).await? {
                events.push(OutboxEvent {
                    id: row.parse("id")?,
                    created_at: row.time("created_at")?,
                    body: row.text("body")?.to_owned(),
                });
            }
            Ok(events)
        })
    }

    fn confirm<'a>(
        &'a self,
        by: DatabaseId,
        batch: i64,
        events: &'a [OutboxId],
    ) -> BoxFuture<'a, Result<Confirmation, StoreError>> {
        Box::pin(async move { Ok(self.do_confirm(by, batch, events).await?) })
    }

    fn activate(&self, change: Activation) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.do_activate(change).await?) })
    }

    fn trim(&self, limit: BacklogLimit, now: Timestamp) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(async move { Ok(self.do_trim(limit, now).await?) })
    }

    fn backlog(&self) -> BoxFuture<'_, Result<Backlog, StoreError>> {
        Box::pin(async {
            let sql = "SELECT COUNT(*) AS n, MIN(created_at) AS oldest FROM outbox";
            let row = self.0.read().await?.row(sql, &[]).await?.unwrap();
            Ok(Backlog {
                events: row.number("n")?,
                oldest_at: row.opt_time("oldest")?,
            })
        })
    }
}

// Events --------------------------------------------------------------------------------

/// A few tenants that share accounts, and random mail between them.
pub struct World {
    random: mailculvert_testkit::SeededEntropy,
    pub tenants: Vec<TenantScope>,
    /// The first two are shared by all tenants. The last one never reports deliveries.
    pub accounts: Vec<(AccountId, &'static str)>,
}

impl World {
    pub fn new(seed: u64) -> Self {
        let random = SeededEntropy::new(seed);
        let bytes = || {
            let mut bytes = [0; 10];
            random.fill(&mut bytes);
            bytes
        };
        let start = Timestamp::from_micros(0);
        let mut tenants = Vec::new();
        for _ in 0..3 {
            let workspace = WorkspaceId::new(start, bytes());
            for environment in [Environment::Production, Environment::Staging] {
                let project = ProjectId::new(start, bytes());
                tenants.push(TenantScope {
                    workspace,
                    project,
                    environment,
                });
            }
        }
        let providers = ["ses", "resend", "smtp", "gmail"];
        let accounts = providers.map(|provider| (AccountId::new(start, bytes()), provider));
        Self {
            tenants,
            accounts: accounts.to_vec(),
            random,
        }
    }

    pub fn below(&self, limit: u64) -> u64 {
        let mut bytes = [0; 8];
        self.random.fill(&mut bytes);
        u64::from_le_bytes(bytes) % limit
    }

    pub fn pick<T: Copy>(&self, from: &[T]) -> T {
        from[usize::try_from(self.below(from.len() as u64)).unwrap()]
    }

    pub fn outbox_id(&self, now: Timestamp) -> OutboxId {
        let mut bytes = [0; 10];
        self.random.fill(&mut bytes);
        OutboxId::new(now, bytes)
    }

    pub fn place(&self, tenant: usize) -> Place {
        let tenant = self.tenants[tenant];
        Place {
            workspace: tenant.workspace,
            project: tenant.project,
            environment: tenant.environment,
            class: MessageClass::Transactional,
            ingress: Ingress::Rest,
        }
    }

    pub fn through(&self, account: usize) -> Through {
        let (id, provider) = self.accounts[account];
        Through {
            account: id,
            provider: provider.parse().unwrap(),
            reports_delivery: account + 1 < self.accounts.len(),
        }
    }

    pub fn random_place(&self) -> Place {
        let tenant = usize::try_from(self.below(self.tenants.len() as u64)).unwrap();
        Place {
            class: self.pick(MessageClass::ALL),
            ingress: self.pick(Ingress::ALL),
            ..self.place(tenant)
        }
    }

    /// Anything that can happen at `moment`.
    pub fn event(&self, moment: Timestamp) -> MetricEvent {
        let place = self.random_place();
        let through = self.through(usize::try_from(self.below(4)).unwrap());
        let before = |world: &Self, limit| {
            Timestamp::from_micros(
                moment.as_micros() - i64::try_from(world.below(limit) + 1).unwrap(),
            )
        };
        let recipients = u32::try_from(self.below(5) + 1).unwrap();
        match self.below(10) {
            0..3 => MetricEvent::MessageAccepted {
                place,
                recipients,
                replay: self.below(20) == 0,
                at: moment,
            },
            3..7 => {
                let outcome = if self.below(3) > 0 {
                    AttemptOutcome::Accepted
                } else {
                    self.pick(AttemptOutcome::ALL)
                };
                let accepted = match outcome {
                    AttemptOutcome::Accepted => recipients,
                    AttemptOutcome::Partial => 1,
                    _ => 0,
                };
                let started_at = before(self, 9_000_000);
                let due_at = Timestamp::from_micros(
                    started_at.as_micros() - i64::try_from(self.below(4_000_000)).unwrap(),
                );
                let trigger = [
                    Trigger::First,
                    Trigger::First,
                    Trigger::Batch,
                    Trigger::Retry,
                    Trigger::Fallback,
                ];
                let trigger = self.pick(&trigger);
                MetricEvent::AttemptFinished {
                    place,
                    through,
                    outcome,
                    trigger,
                    recipients,
                    accepted,
                    due_at: (trigger != Trigger::Batch).then_some(due_at),
                    ready_at: due_at,
                    started_at,
                    finished_at: moment,
                }
            }
            _ => {
                let states = [
                    RecipientState::ProviderAccepted,
                    RecipientState::ProviderAccepted,
                    RecipientState::Delivered,
                    RecipientState::Bounced,
                    RecipientState::Complained,
                    RecipientState::Suppressed,
                    RecipientState::Unknown,
                ];
                let state = self.pick(&states);
                let is_reported = state.is_accepted() && state != RecipientState::ProviderAccepted;
                MetricEvent::RecipientsChanged {
                    place,
                    through: state.is_accepted().then_some(through),
                    state,
                    recipients,
                    at: moment,
                    ready_at: before(self, 5_000_000),
                    occurred_at: is_reported
                        .then(|| seconds(moment, i64::try_from(self.below(600)).unwrap())),
                }
            }
        }
    }

    pub fn row(&self, event: &MetricEvent, created: Timestamp) -> (OutboxId, Timestamp, String) {
        let body = serde_json::to_string(event).unwrap();
        (self.outbox_id(created), created, body)
    }
}

/// An outbox with a consumer in front of one metrics database.
pub struct Bench {
    _directory: Directory,
    pub outbox: Arc<SqlOutbox>,
    pub clock: Arc<FixedClock>,
    pub store: MetricsStore,
    pub world: World,
}

impl Bench {
    pub async fn new(backend: &Backend, zone_name: &str, now: Timestamp) -> Self {
        static SEED: AtomicU32 = AtomicU32::new(100);
        let seed = SEED.fetch_add(1, Ordering::Relaxed).into();
        let directory = Directory::new();
        let outbox = SqlOutbox::open(&directory.path().join("critical"), now).await;
        let store = open(&backend.empty().await, zone_name, seed, now).await;
        activate_first(&*outbox, &store).await;
        Self {
            _directory: directory,
            outbox,
            clock: FixedClock::new(now),
            store,
            world: World::new(1),
        }
    }

    pub fn consumer(&self) -> Consumer {
        consumer(&self.store, &self.outbox, &self.clock)
    }

    /// Writes the events to the outbox as of now.
    pub async fn send(&self, events: &[MetricEvent]) {
        let now = self.clock.now();
        let rows = events.iter().map(|event| self.world.row(event, now));
        self.outbox.write(&rows.collect::<Vec<_>>()).await;
    }

    pub async fn drain(&self) {
        drain(&mut self.consumer()).await;
    }
}

pub async fn activate_first(outbox: &dyn Outbox, store: &MetricsStore) {
    let first = Activation {
        from: None,
        at_batch: Some(0),
        to: store.id(),
    };
    assert!(outbox.activate(first).await.unwrap());
}

pub fn consumer(
    store: &MetricsStore,
    outbox: &Arc<SqlOutbox>,
    clock: &Arc<FixedClock>,
) -> Consumer {
    let (outbox, clock) = (outbox.clone(), clock.clone());
    Consumer::new(store.clone(), outbox, clock, Caps::default())
}

/// Until the outbox is empty.
pub async fn drain(consumer: &mut Consumer) {
    loop {
        match consumer.step().await.unwrap() {
            Progress::Added(_) => {}
            Progress::Idle => return,
            Progress::Busy => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
            Progress::Superseded => panic!("another database is active"),
        }
    }
}

/// Everything the database says, without the numbers it gives its rows.
pub async fn contents(store: &MetricsStore) -> Vec<String> {
    let mut tx = store.db.read().await.unwrap();
    let series: std::collections::HashMap<_, _> = crate::series::read(&mut tx)
        .await
        .unwrap()
        .into_iter()
        .collect();
    let mut lines = Vec::new();
    for row in tx.rows("SELECT * FROM counters", &[]).await.unwrap() {
        let key = ["level", "metric", "bucket_at", "value"].map(|name| row.int(name).unwrap());
        lines.push(format!(
            "{key:?} {:?}",
            series[&row.int("series_id").unwrap()]
        ));
    }
    for row in tx.rows("SELECT * FROM sketches", &[]).await.unwrap() {
        let key = ["level", "metric", "bucket_at", "samples"].map(|name| row.int(name).unwrap());
        let sketch = row.bytes("sketch").unwrap();
        let series = &series[&row.int("series_id").unwrap()];
        lines.push(format!("{key:?} {sketch:?} {series:?}"));
    }
    for row in tx.rows("SELECT * FROM gaps", &[]).await.unwrap() {
        lines.push(format!("gap {:?}", row.int("events").unwrap()));
    }
    lines.sort_unstable();
    lines
}
