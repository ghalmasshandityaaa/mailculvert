//! Follows the stored set of inputs: turns SMTP and REST on and off without a restart, and tells the
//! connectors and open dashboards what changed.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    admin::{Changes, Subject},
    ports::{BoxFuture, TestStep},
    sources::{SourceHealth, SourceKinds, SourceState, SourceStore as _, StoredSource},
};
use mailculvert_connectors::Connectors;
use mailculvert_domain::{error::DomainError, id::SourceId, permission::Scope};
use mailculvert_smtp::server::{Server, TlsMode};
use mailculvert_store::Store;
use tokio::{
    net::TcpListener,
    sync::{Mutex, Notify, watch},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    Fatal,
    smtp::{SignIn, Sink},
};

/// How often to look for changes of other instances, and at the health of the sources.
const POLL: Duration = Duration::from_secs(2);
/// Another program may have taken the port while SMTP was off.
const BIND_RETRY: Duration = Duration::from_secs(5);

pub type Smtp = Server<SignIn, Sink>;

/// Opened once, and kept while the gateway moves to another database. Clones share them.
#[derive(Clone, Default)]
pub struct Listeners(Arc<Mutex<HashMap<&'static str, std::net::TcpListener>>>);

impl Listeners {
    pub async fn get(&self, key: &'static str, address: SocketAddr) -> Result<TcpListener, Fatal> {
        let failed = |error| Fatal::caused(format!("{key} cannot be used"), error);
        let mut open = self.0.lock().await;
        if let Some(open) = open.get(key) {
            let again = open.try_clone().and_then(TcpListener::from_std);
            return again.map_err(failed);
        }
        let listener = bind(key, address).await?.into_std().map_err(failed)?;
        let again = listener.try_clone().and_then(TcpListener::from_std);
        open.insert(key, listener);
        again.map_err(failed)
    }

    /// Without this the system would go on accepting connections that nobody serves.
    async fn close(&self, key: &'static str) {
        if self.0.lock().await.remove(key).is_some() {
            tracing::info!(event = "listener.closed", key);
        }
    }
}

async fn bind(key: &'static str, address: SocketAddr) -> Result<TcpListener, Fatal> {
    let bound = async {
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        std::io::Result::Ok((listener, address))
    };
    let (listener, address) = bound
        .await
        .map_err(|error| Fatal::caused(format!("{key} cannot use the address {address}"), error))?;
    tracing::info!(event = "listener.opened", key, %address);
    Ok(listener)
}

/// The two listeners of SMTP, for as long as the set of inputs says so.
pub struct SmtpInput {
    pub server: Arc<Smtp>,
    pub listeners: Listeners,
    pub addresses: [(&'static str, SocketAddr, TlsMode); 2],
}

pub type Open = Vec<(TcpListener, TlsMode)>;

impl SmtpInput {
    pub async fn open(&self) -> Result<Open, Fatal> {
        let mut open = Vec::with_capacity(self.addresses.len());
        for (key, address, mode) in self.addresses {
            open.push((self.listeners.get(key, address).await?, mode));
        }
        Ok(open)
    }

    async fn close(&self) {
        for (key, ..) in self.addresses {
            self.listeners.close(key).await;
        }
    }

    /// `open` are the listeners of a gateway that starts with SMTP on. Switched off, it takes no new
    /// connection, and each session may finish the message that it is receiving. Switched on again, it does
    /// not wait for those.
    pub async fn run(
        self,
        mut open: Option<Open>,
        mut wanted: watch::Receiver<bool>,
        stopping: CancellationToken,
    ) -> Result<(), Fatal> {
        let mut serving = JoinSet::new();
        let mut period: Option<CancellationToken> = None;
        loop {
            let is_wanted = *wanted.borrow_and_update();
            if is_wanted && period.is_none() {
                let listeners = match open.take() {
                    Some(listeners) => Ok(listeners),
                    None => self.open().await,
                };
                match listeners {
                    Ok(listeners) => {
                        let closing = stopping.child_token();
                        for (listener, mode) in listeners {
                            let server = Arc::clone(&self.server);
                            serving.spawn(server.serve(listener, mode, closing.clone()));
                        }
                        period = Some(closing);
                    }
                    Err(error) => {
                        self.close().await;
                        tracing::error!(event = "smtp.not_opened", %error);
                    }
                }
            } else if !is_wanted && let Some(closing) = period.take() {
                closing.cancel();
                self.close().await;
            }
            let is_missing = is_wanted && period.is_none();
            tokio::select! {
                () = stopping.cancelled() => break,
                changed = wanted.changed() => if changed.is_err() { break },
                Some(ended) = serving.join_next() => ended.map_err(|_| panicked())?,
                () = tokio::time::sleep(BIND_RETRY), if is_missing => {}
            }
        }
        // Whoever sends the switches is gone only when the process stops, too.
        stopping.cancelled().await;
        while let Some(ended) = serving.join_next().await {
            ended.map_err(|_| panicked())?;
        }
        Ok(())
    }
}

/// The panic hook logged the place. The message can hold data, so it is left out.
fn panicked() -> Fatal {
    Fatal::new("the SMTP server panicked")
}

/// The connectors, and the switches of the other two inputs.
pub struct Inputs {
    store: Store,
    connectors: Arc<Connectors>,
    changes: Changes,
    smtp: watch::Sender<bool>,
    rest: Arc<AtomicBool>,
    refresh: Notify,
}

impl Inputs {
    /// Reads the set once, so that nothing that is switched off opens at the start.
    pub async fn load(
        store: Store,
        connectors: Arc<Connectors>,
        changes: Changes,
    ) -> Result<Self, Fatal> {
        let set = store.inputs().await;
        let set = set.map_err(|error| Fatal::caused("the inputs cannot be read", error))?;
        Ok(Self {
            store,
            connectors,
            changes,
            smtp: watch::Sender::new(set.smtp),
            rest: Arc::new(AtomicBool::new(set.rest)),
            refresh: Notify::new(),
        })
    }

    pub fn smtp(&self) -> watch::Receiver<bool> {
        self.smtp.subscribe()
    }

    pub fn rest(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.rest)
    }

    pub async fn follow(self: Arc<Self>) -> Result<(), Fatal> {
        let mut version = None;
        let mut states: HashMap<SourceId, (SourceState, Option<String>)> = HashMap::new();
        loop {
            match self.store.inputs().await {
                Ok(set) => {
                    self.rest.store(set.rest, Ordering::Relaxed);
                    self.smtp
                        .send_if_modified(|smtp| std::mem::replace(smtp, set.smtp) != set.smtp);
                    let is_new = version
                        .replace(set.version)
                        .is_some_and(|v| v != set.version);
                    if is_new {
                        tracing::info!(
                            event = "inputs.changed",
                            version = set.version,
                            smtp = set.smtp,
                            rest = set.rest,
                            sources = set.sources.iter().filter(|source| source.enabled).count(),
                        );
                        self.changes.publish(Scope::Instance, Subject::Inputs);
                    }
                    let health = self.connectors.health().into_iter();
                    let now: HashMap<_, _> =
                        health.map(|h| (h.source, (h.state, h.problem))).collect();
                    let mut told = Vec::new();
                    for source in &set.sources {
                        let changed = now.get(&source.id) != states.get(&source.id);
                        if (is_new || changed) && !told.contains(&source.tenant) {
                            let scope = Scope::Environment(source.tenant);
                            self.changes.publish(scope, Subject::Inputs);
                            told.push(source.tenant);
                        }
                    }
                    states = now;
                }
                // Everything stays as it is until the set can be read again.
                Err(error) => tracing::warn!(event = "inputs.not_read", %error),
            }
            tokio::select! {
                () = self.refresh.notified() => {}
                () = tokio::time::sleep(POLL) => {}
            }
        }
    }
}

impl SourceKinds for Inputs {
    fn test(&self, source: StoredSource) -> BoxFuture<'_, Result<Vec<TestStep>, DomainError>> {
        self.connectors.test(source)
    }

    fn health(&self) -> Vec<SourceHealth> {
        self.connectors.health()
    }

    fn refresh(&self) {
        self.connectors.refresh();
        self.refresh.notify_one();
    }
}
