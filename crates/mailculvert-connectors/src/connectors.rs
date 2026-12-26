//! Keeps one supervised task per enabled source, and follows the stored set of inputs.

use std::{
    collections::BTreeMap,
    panic::AssertUnwindSafe,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures_util::FutureExt;
use mailculvert_app::{
    ports::{BoxFuture, Clock, Entropy, TestStatus, TestStep},
    settings::LiveSettings,
    sources::{
        InputSet, SourceHealth, SourceJournal, SourceKinds, SourceRecord, SourceState, SourceStore,
        StoredSource,
    },
};
use mailculvert_domain::{error::DomainError, id::SourceId, submission::DomainName};
use mailculvert_providers::egress::Egress;
use tokio::sync::{Notify, watch};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    intake::Intake,
    memory::Memory,
    message::max_source_size,
    runner::{Gauge, Runner, lock},
    source::{Client, Outcome, SourceError},
};

#[derive(Clone, Debug)]
pub struct Config {
    /// Named in the `Received` field of raw messages.
    pub hostname: DomainName,
    /// Followed while they run: what the gateway accepts at all. A source may have lower limits.
    pub settings: LiveSettings,
    pub max_recipients: u32,
    /// The only directory whose SQLite files can be sources. `None` turns that kind off.
    pub source_directory: Option<PathBuf>,
    /// How often to look for changes that another instance made.
    pub poll: Duration,
    /// Retries, of connections and of messages, start with about this pause and end with the longer one.
    pub first_retry: Duration,
    pub last_retry: Duration,
}

pub(crate) struct Shared {
    pub store: Arc<dyn SourceStore>,
    pub journal: Arc<dyn SourceJournal>,
    pub intake: Arc<dyn Intake>,
    pub egress: Egress,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub config: Config,
    pub memory: Arc<Memory>,
    /// How many are enabled.
    pub sources: AtomicUsize,
    /// No new messages. Those in work are finished.
    pub stopping: CancellationToken,
    #[cfg(feature = "webhook")]
    pub webhooks: crate::webhook::Endpoints,
}

impl Shared {
    pub fn random<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        self.entropy.fill(&mut bytes);
        bytes
    }

    /// The largest message that the gateway accepts.
    pub fn max_size(&self) -> u64 {
        self.config.settings.get().delivery.max_message_bytes
    }

    /// The largest message of this source that is worth reading.
    pub fn limit(&self, record: &SourceRecord) -> u64 {
        max_source_size(record.max_size.min(self.max_size()))
    }

    /// Bytes that one source may leave waiting in the gateway.
    pub fn share(&self) -> u64 {
        self.memory.share(self.sources.load(Ordering::Relaxed))
    }

    /// How many messages the source may be asked for in one go: its prefetch, or what the memory allows.
    pub fn at_once(&self, record: &SourceRecord) -> usize {
        self.at_once_of(record, self.limit(record))
    }

    /// The same for a source that may send messages of up to `size` bytes.
    pub fn at_once_of(&self, record: &SourceRecord, size: u64) -> usize {
        let sources = self.sources.load(Ordering::Relaxed);
        let allowed = self.memory.at_once(sources, size);
        allowed.min(record.prefetch as usize)
    }

    /// Doubles with every try. A random part keeps many sources from trying in step.
    pub fn backoff(&self, tries: u32) -> Duration {
        let factor = 1_u32 << tries.saturating_sub(1).min(16);
        let delay = self.config.first_retry.saturating_mul(factor);
        let [random] = self.random();
        delay.min(self.config.last_retry) * (256 + u32::from(random)) / 512
    }
}

/// The client for a source. Checks its settings and connects to nothing.
pub(crate) fn client(source: &StoredSource, shared: &Shared) -> Outcome<Box<dyn Client>> {
    match source.record.kind.as_str() {
        #[cfg(feature = "rabbitmq")]
        "rabbitmq" => crate::rabbitmq::client(source, shared),
        #[cfg(feature = "nats")]
        "nats" => crate::nats::client(source, shared),
        #[cfg(feature = "jetstream")]
        "jetstream" => crate::jetstream::client(source, shared),
        #[cfg(feature = "mqtt")]
        "mqtt" => crate::mqtt::client(source, shared),
        #[cfg(feature = "webhook")]
        "webhook" => crate::webhook::client(source, shared),
        #[cfg(feature = "kafka")]
        "kafka" => crate::kafka::client(source, shared),
        #[cfg(feature = "redis")]
        "redis_stream" => crate::redis::client(source, shared),
        #[cfg(feature = "sqs")]
        "sqs" => crate::sqs::client(source, shared),
        #[cfg(feature = "outbox")]
        "postgres_outbox" | "mysql_outbox" | "sqlite_outbox" => {
            crate::outbox::client(source, shared)
        }
        _ => Err(SourceError::Failed(
            "this build has no connector for this kind of source",
        )),
    }
}

struct Running {
    desired: watch::Sender<Option<SourceRecord>>,
    gauge: Arc<Gauge>,
}

pub struct Connectors {
    pub(crate) shared: Arc<Shared>,
    running: std::sync::Mutex<BTreeMap<SourceId, Running>>,
    tasks: TaskTracker,
    refresh: Notify,
    /// Set at the deadline of the shutdown.
    aborting: CancellationToken,
}

impl Connectors {
    pub fn new(
        store: Arc<dyn SourceStore>,
        journal: Arc<dyn SourceJournal>,
        intake: Arc<dyn Intake>,
        egress: Egress,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        config: Config,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                store,
                journal,
                intake,
                egress,
                clock,
                entropy,
                memory: Arc::new(Memory::new(config.settings.clone())),
                sources: AtomicUsize::new(0),
                config,
                stopping: CancellationToken::new(),
                #[cfg(feature = "webhook")]
                webhooks: Default::default(),
            }),
            running: std::sync::Mutex::default(),
            tasks: TaskTracker::new(),
            refresh: Notify::new(),
            aborting: CancellationToken::new(),
        }
    }

    /// Follows the stored set until [`Connectors::shutdown`].
    pub async fn run(&self) {
        while !self.shared.stopping.is_cancelled() {
            match self.shared.store.inputs().await {
                Ok(set) => self.follow(&set),
                Err(error) => tracing::error!(event = "store.failed", %error),
            }
            tokio::select! {
                () = self.shared.stopping.cancelled() => {}
                () = self.refresh.notified() => {}
                () = tokio::time::sleep(self.shared.config.poll) => {}
            }
        }
    }

    /// Call it after a change of the set, so that the change does not wait for the next poll.
    pub fn refresh(&self) {
        self.refresh.notify_one();
    }

    /// Starts, changes and stops sources to match the set. A source that did not change is left alone.
    fn follow(&self, set: &InputSet) {
        let mut running = lock(&self.running);
        if self.shared.stopping.is_cancelled() {
            return;
        }
        running.retain(|id, source| {
            let stays = set.source(*id).is_some_and(|record| record.enabled);
            if !stays {
                source.desired.send_replace(None);
            }
            stays
        });
        let enabled = set.sources.iter().filter(|record| record.enabled);
        let count = enabled.clone().count();
        self.shared.sources.store(count, Ordering::Relaxed);
        for record in enabled {
            if let Some(source) = running.get(&record.id) {
                source.desired.send_if_modified(|current| {
                    let changed = current.as_ref() != Some(record);
                    if changed {
                        *current = Some(record.clone());
                    }
                    changed
                });
                continue;
            }
            let (desired, receiver) = watch::channel(Some(record.clone()));
            let gauge = Arc::new(Gauge::new(record, self.shared.clock.now()));
            let task = supervise(Arc::clone(&self.shared), receiver, Arc::clone(&gauge));
            let aborting = self.aborting.clone();
            self.tasks
                .spawn(async move { aborting.run_until_cancelled(task).await });
            running.insert(record.id, Running { desired, gauge });
        }
    }

    /// The configuration of an enabled source, as it was last seen.
    #[cfg(feature = "webhook")]
    pub(crate) fn record(&self, id: SourceId) -> Option<SourceRecord> {
        lock(&self.running).get(&id)?.desired.borrow().clone()
    }

    /// The enabled sources, in the order of their IDs.
    pub fn health(&self) -> Vec<SourceHealth> {
        let running = lock(&self.running);
        running.values().map(|source| source.gauge.read()).collect()
    }

    /// Takes no more messages and finishes those in work, for up to `grace`. What is left then stays at its
    /// source. Call it while the gateway can still store messages.
    pub async fn shutdown(&self, grace: Duration) {
        {
            // Under the lock, so that `follow` cannot start another one afterwards.
            let _running = lock(&self.running);
            self.shared.stopping.cancel();
        }
        self.tasks.close();
        if tokio::time::timeout(grace, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(event = "sources.aborted", sources = self.tasks.len());
            self.aborting.cancel();
            self.tasks.wait().await;
        }
    }
}

async fn supervise(
    shared: Arc<Shared>,
    mut desired: watch::Receiver<Option<SourceRecord>>,
    gauge: Arc<Gauge>,
) {
    while !shared.stopping.is_cancelled() {
        let Some(record) = desired.borrow_and_update().clone() else {
            break;
        };
        let id = record.id;
        let runner = Arc::new(Runner::new(Arc::clone(&shared), record, Arc::clone(&gauge)));
        let run = AssertUnwindSafe(runner.run(&mut desired)).catch_unwind();
        if run.await.is_err() {
            tracing::error!(event = "source.panicked", source = %id);
            let problem = "the connector failed for an unknown reason".to_owned();
            gauge.enter(SourceState::Failing, Some(problem), shared.clock.now());
            let pause = tokio::time::sleep(shared.config.last_retry);
            shared.stopping.run_until_cancelled(pause).await;
        }
    }
    gauge.enter(SourceState::Stopped, None, shared.clock.now());
}

impl SourceKinds for Connectors {
    fn test(&self, source: StoredSource) -> BoxFuture<'_, Result<Vec<TestStep>, DomainError>> {
        Box::pin(async move {
            Ok(match client(&source, &self.shared) {
                Ok(client) => client.test().await,
                Err(error) => vec![TestStep {
                    name: "settings",
                    status: TestStatus::Failed,
                    detail: error.to_string(),
                    duration: Duration::ZERO,
                }],
            })
        })
    }

    fn health(&self) -> Vec<SourceHealth> {
        Self::health(self)
    }

    fn refresh(&self) {
        Self::refresh(self);
    }
}

/// Runs one step of a connection test.
pub(crate) async fn step<T>(
    steps: &mut Vec<TestStep>,
    name: &'static str,
    passed: &str,
    work: impl Future<Output = Outcome<T>>,
) -> Option<T> {
    let started = tokio::time::Instant::now();
    let result = work.await;
    let (status, detail) = match &result {
        Ok(_) => (TestStatus::Passed, passed.to_owned()),
        Err(error) => (TestStatus::Failed, error.to_string()),
    };
    steps.push(TestStep {
        name,
        status,
        detail,
        duration: started.elapsed(),
    });
    result.ok()
}
