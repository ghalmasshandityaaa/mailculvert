//! Runs the consumer, keeps the outbox within its limit, and moves to another database.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use mailculvert_app::metrics::{Activation, BacklogLimit, DatabaseId, Outbox};
use mailculvert_app::ports::{BoxFuture, Clock, StoreError};
use mailculvert_domain::time::Timestamp;
use mailculvert_store::MigrateError;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    consumer::{Consumer, Progress},
    database::{MetricsStore, Retention},
    relocate::{MoveError, Moved},
    series::Caps,
};

const POLL: Duration = Duration::from_secs(1);
/// After a failure.
const RETRY: Duration = Duration::from_secs(5);
/// A database that does not answer for so long is treated as gone.
const PATIENCE: Duration = Duration::from_secs(60);
const TRIM_EVERY: Duration = Duration::from_secs(30);
/// How an opener says that the active database does not exist any more.
const GONE: &str = "the metrics database is gone";
const EXPIRE_EVERY: Duration = Duration::from_secs(3600);

/// Why there are no numbers. Mail goes on without them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// It does not answer, or cannot be opened.
    Unavailable,
    /// Its file is gone, or it is not the database that holds the numbers so far.
    Lost,
}

/// The metrics of this process.
pub struct Metrics {
    outbox: Arc<dyn Outbox>,
    clock: Arc<dyn Clock>,
    retention: Retention,
    backlog: BacklogLimit,
    store: Mutex<Option<MetricsStore>>,
    /// Since when, and what.
    trouble: Mutex<Option<(Timestamp, Trouble)>>,
}

impl Metrics {
    pub fn new(
        outbox: Arc<dyn Outbox>,
        clock: Arc<dyn Clock>,
        retention: Retention,
        backlog: BacklogLimit,
    ) -> Self {
        Self {
            outbox,
            clock,
            retention,
            backlog,
            store: Mutex::new(None),
            trouble: Mutex::new(None),
        }
    }

    pub fn trouble(&self) -> Option<(Timestamp, Trouble)> {
        *self.trouble.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&self, trouble: Option<Trouble>) {
        let mut noted = self.trouble.lock().unwrap_or_else(PoisonError::into_inner);
        if noted.map(|(_, what)| what) != trouble {
            *noted = trouble.map(|what| (self.clock.now(), what));
        }
    }

    /// Lets go of the connection, because its database is not where it was. It is opened again.
    pub fn disconnect(&self) {
        self.set_store(None);
    }

    /// `None` while there is no connection. Then there are no numbers to show, which is not zero.
    pub fn store(&self) -> Option<MetricsStore> {
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store.clone()
    }

    fn set_store(&self, new: Option<MetricsStore>) {
        *self.store.lock().unwrap_or_else(PoisonError::into_inner) = new;
    }

    /// Works until `stop`. `open` connects to the database with the given ID, or to the configured one
    /// when none was ever active; it is called again after every failure. Nothing here can hold up mail.
    pub async fn run<O>(&self, open: O, stop: CancellationToken)
    where
        O: Fn(Option<DatabaseId>) -> BoxFuture<'static, Result<MetricsStore, MigrateError>>
            + Send
            + Sync,
    {
        let work = async { tokio::join!(self.consume(&open), self.keep_limit()) };
        tokio::select! {
            _ = work => {}
            () = stop.cancelled() => {}
        }
    }

    async fn consume<O>(&self, open: &O)
    where
        O: Fn(Option<DatabaseId>) -> BoxFuture<'static, Result<MetricsStore, MigrateError>>,
    {
        // The same problem every five seconds would fill the log.
        let mut told = String::new();
        loop {
            // A move leaves its new database here.
            while let Some(store) = self.store() {
                self.feed(&store).await;
                let mut current = self.store.lock().unwrap_or_else(PoisonError::into_inner);
                if current.as_ref().is_some_and(|c| c.id() == store.id()) {
                    *current = None;
                }
            }
            match timeout(PATIENCE, self.connect(open)).await {
                Ok(Ok(Some(store))) => {
                    self.set_store(Some(store));
                    self.note(None);
                    if !std::mem::take(&mut told).is_empty() {
                        tracing::info!(event = "metrics.available");
                    }
                    continue;
                }
                Ok(Ok(None)) => {
                    self.note(Some(Trouble::Lost));
                    if told != "lost" {
                        "lost".clone_into(&mut told);
                        tracing::error!(event = "metrics.other_database_active");
                    }
                }
                failed => {
                    let (trouble, error) = match failed {
                        Ok(Err(MigrateError::Store(StoreError::Corrupt(GONE)))) => {
                            (Trouble::Lost, GONE.to_owned())
                        }
                        Ok(Err(error)) => (Trouble::Unavailable, error.to_string()),
                        _ => (Trouble::Unavailable, "no answer".to_owned()),
                    };
                    self.note(Some(trouble));
                    if told != error {
                        tracing::warn!(event = "metrics.unavailable", error);
                        told = error;
                    }
                }
            }
            sleep(RETRY).await;
        }
    }

    /// `None` when the configured database is not the active one. Its numbers would be wrong.
    async fn connect<O>(&self, open: &O) -> Result<Option<MetricsStore>, MigrateError>
    where
        O: Fn(Option<DatabaseId>) -> BoxFuture<'static, Result<MetricsStore, MigrateError>>,
    {
        let active = self.outbox.active().await?;
        let store = open(active).await?;
        if active.is_some() {
            return Ok((active == Some(store.id())).then_some(store));
        }
        let first = Activation {
            from: None,
            at_batch: Some(0),
            to: store.id(),
        };
        // Refused if another instance was faster. Then the next call opens what that one chose.
        let is_active = self.outbox.activate(first).await?;
        Ok(is_active.then_some(store))
    }

    /// Returns when the database should be opened again.
    async fn feed(&self, store: &MetricsStore) {
        let (outbox, clock) = (self.outbox.clone(), self.clock.clone());
        let mut consumer = Consumer::new(store.clone(), outbox, clock, Caps::default());
        let mut expired_at: Option<Timestamp> = None;
        loop {
            // A move from here has changed over.
            if self
                .store()
                .is_none_or(|current| current.id() != store.id())
            {
                return;
            }
            let now = self.clock.now();
            if expired_at.is_none_or(|last| now.since(last) >= EXPIRE_EVERY || now < last) {
                match timeout(PATIENCE, store.expire(self.retention, now)).await {
                    Ok(Ok(true)) => expired_at = Some(now),
                    Ok(Ok(false)) => {}
                    Ok(Err(fault)) => return failed(&fault.into()),
                    Err(_) => return no_answer(),
                }
            }
            match timeout(PATIENCE, consumer.step()).await {
                Ok(Ok(Progress::Added(_))) => {}
                Ok(Ok(Progress::Idle | Progress::Busy)) => sleep(POLL).await,
                Ok(Ok(Progress::Superseded)) => return,
                Ok(Err(error)) => return failed(&error),
                Err(_) => return no_answer(),
            }
        }
    }

    async fn keep_limit(&self) {
        loop {
            match self.outbox.trim(self.backlog, self.clock.now()).await {
                Ok(0) => {}
                Ok(events) => tracing::error!(event = "metrics.events_dropped", events),
                Err(error) => tracing::warn!(event = "metrics.trim_failed", %error),
            }
            sleep(TRIM_EVERY).await;
        }
    }

    /// Moves everything to another database and goes on there. If it fails, nothing has changed. The
    /// settings that open `to` must already be stored under its ID.
    pub async fn move_to(&self, to: MetricsStore) -> Result<Moved, MoveError> {
        let from = self.store().ok_or(MoveError::NotActive)?;
        let moved = from.move_to(&to, &*self.outbox, &*self.clock).await?;
        // The consumer notices and goes on with this one.
        self.set_store(Some(to));
        Ok(moved)
    }

    /// Goes on with an empty database after the active one was lost. Its history is given up.
    pub async fn start_over(&self, lost: DatabaseId, new: DatabaseId) -> Result<bool, StoreError> {
        let change = Activation {
            from: Some(lost),
            at_batch: None,
            to: new,
        };
        self.outbox.activate(change).await
    }
}

/// For an opener that finds no database where the active one was.
pub fn lost() -> MigrateError {
    StoreError::Corrupt(GONE).into()
}

fn failed(error: &StoreError) {
    tracing::warn!(event = "metrics.unavailable", %error);
}

fn no_answer() {
    tracing::warn!(event = "metrics.unavailable", error = "no answer");
}
