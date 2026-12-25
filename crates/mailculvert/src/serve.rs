//! Starts everything in the order of dependence, keeps watch over it, and stops it in an orderly way.

use std::{
    collections::HashMap, future::Future, net::SocketAddr, num::NonZeroUsize, sync::Arc,
    time::Duration,
};

use mailculvert_app::{
    admin::{Administration, Changes, CredentialAccess, Subject},
    dispatch::{self, Dispatcher},
    ports::{BoxFuture, Clock, Entropy, StoreError},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{AccountId, EventId, InstanceId},
    permission::Scope,
    time::Timestamp,
};
use mailculvert_http::{Services, SmtpEndpoint};
use mailculvert_providers::{
    egress::Egress,
    providers::{AccountSource, ProviderRegistry, SecretUpdate, StoredAccount},
};
use mailculvert_smtp::server::{Server, ServerConfig, TlsMode};
use mailculvert_spool::{FindReferenced, Placement, Spool, SpoolConfig};
use mailculvert_store::{Instance, InstanceError, Store};
use tokio::{
    net::TcpListener,
    signal::unix::{Signal, SignalKind, signal},
    task::{Id, JoinError, JoinSet},
};
use tokio_util::sync::CancellationToken;
use tracing_appender::non_blocking::ErrorCounter;
use zeroize::Zeroizing;

use crate::{
    Fatal,
    config::{Config, Database},
    smtp::{Dispatch, SignIn, Sink},
    storage::Storage,
    system::{SystemClock, SystemEntropy},
    tls::Certificate,
};

const LEASE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_secs(1);
const PASSWORD_HASHES_AT_ONCE: usize = 2;
const HEARTBEAT: Duration = Duration::from_secs(15);
const PURGE_INTERVAL: Duration = Duration::from_secs(600);
const PURGE_BATCH: u32 = 500;
const DROPPED_INTERVAL: Duration = Duration::from_secs(10);

const FEED_INTERVAL: Duration = Duration::from_secs(1);
const FEED_PAGE: u32 = 500;
/// An event gets its time before its transaction commits.
/// shortcut: a commit that takes longer stays unseen until the next event of the message, add a commit
/// sequence to the store when a dashboard must never miss one.
const FEED_OVERLAP: Duration = Duration::from_secs(5);

/// Room for the header fields that the gateway puts in front of a body.
const TRACE_ROOM: u64 = 64 * 1024;

// All below the 45 seconds that compose.yaml waits before it kills the process.
const SESSION_GRACE: Duration = Duration::from_secs(20);
const ATTEMPT_GRACE: Duration = Duration::from_secs(30);
const STOP_DEADLINE: Duration = Duration::from_secs(40);

/// Settings and secrets of the sending accounts, for the transports.
#[derive(Clone)]
struct Accounts(Store);

impl AccountSource for Accounts {
    fn load(
        &self,
        account: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Option<StoredAccount>, StoreError>> {
        Box::pin(async move {
            let Some(found) = self.0.account_connection(account, version).await? else {
                return Ok(None);
            };
            let serde_json::Value::Object(settings) = found.settings else {
                return Err(StoreError::Corrupt("account settings"));
            };
            let connections = usize::try_from(found.max_concurrency).ok();
            let secrets = found.secrets.into_iter();
            Ok(Some(StoredAccount {
                provider: found.provider,
                settings,
                secrets: secrets
                    .map(|(name, secret)| (name, Zeroizing::new(secret.expose().clone())))
                    .collect(),
                max_connections: connections
                    .and_then(NonZeroUsize::new)
                    .ok_or(StoreError::Corrupt("account concurrency"))?,
            }))
        })
    }

    fn save_secret(
        &self,
        update: SecretUpdate,
        value: Zeroizing<String>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let SecretUpdate {
                account,
                version,
                field,
            } = update;
            let value = Secret::new((*value).clone());
            self.0
                .save_account_secret(account, version, field, value)
                .await
        })
    }
}

struct Signals {
    terminate: Signal,
    interrupt: Signal,
}

impl Signals {
    fn new() -> Result<Self, Fatal> {
        let listen =
            |kind| signal(kind).map_err(|error| Fatal::caused("signals cannot be received", error));
        Ok(Self {
            terminate: listen(SignalKind::terminate())?,
            interrupt: listen(SignalKind::interrupt())?,
        })
    }

    async fn next(&mut self) {
        tokio::select! {
            _ = self.terminate.recv() => {}
            _ = self.interrupt.recv() => {}
        }
    }
}

/// Every long-running task by name. One that ends before the shutdown is a fault of the whole process.
#[derive(Default)]
struct Tasks {
    running: JoinSet<Result<(), Fatal>>,
    names: HashMap<Id, &'static str>,
}

impl Tasks {
    fn spawn(
        &mut self,
        name: &'static str,
        task: impl Future<Output = Result<(), Fatal>> + Send + 'static,
    ) {
        let id = self.running.spawn(task).id();
        self.names.insert(id, name);
    }

    /// The next task that ends: its name, and the fault if it was one. `None` when all have ended.
    async fn next(&mut self) -> Option<(&'static str, Result<(), Fatal>)> {
        let ended = self.running.join_next_with_id().await?;
        let id = ended.as_ref().map_or_else(JoinError::id, |(id, _)| *id);
        let name = self.names.remove(&id).unwrap_or("unknown");
        let result = match ended {
            Ok((_, result)) => result,
            // The panic hook logged the place. The message can hold data, so it is left out.
            Err(_) => Err(Fatal::new(format!("the task {name:?} panicked"))),
        };
        Some((name, result))
    }

    async fn first_fault(&mut self) -> Fatal {
        match self.next().await {
            Some((_, Err(fault))) => fault,
            Some((name, Ok(()))) => Fatal::new(format!("the task {name:?} ended by itself")),
            None => Fatal::new("no task is running"),
        }
    }
}

struct Gateway {
    storage: Storage,
    instance: Arc<Instance>,
    dispatcher: Arc<Dispatch>,
    changes: Changes,
    accounts: Accounts,
    egress: Egress,
    certificate: Arc<Certificate>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    /// Readiness turns false and nothing new begins.
    stopping: CancellationToken,
    tasks: Tasks,
}

/// Runs the gateway until a signal or a fault ends it.
pub async fn run(config: &Config, dropped: ErrorCounter) -> Result<(), Fatal> {
    let mut signals = Signals::new()?;
    // Every step can be interrupted: the next start continues where this one stopped.
    let mut gateway = tokio::select! {
        started = Gateway::start(config, dropped) => started?,
        () = signals.next() => return Ok(()),
    };
    let fault = match gateway.listen(config).await {
        Err(fault) => Some(fault),
        Ok(()) => {
            tracing::info!(event = "process.ready", version = env!("CARGO_PKG_VERSION"));
            tokio::select! {
                () = signals.next() => None,
                fault = gateway.tasks.first_fault() => Some(fault),
            }
        }
    };
    if let Some(fault) = &fault {
        tracing::error!(event = "process.fault", error = %fault);
    }
    tracing::info!(event = "process.stopping");
    let stopped = tokio::select! {
        stopped = tokio::time::timeout(STOP_DEADLINE, gateway.stop()) => {
            stopped.unwrap_or_else(|_| Err(Fatal::new("the shutdown took too long")))
        }
        () = signals.next() => Err(Fatal::new("a second signal ended the shutdown early")),
    };
    // What went wrong first explains the rest.
    fault.map_or(stopped, Err)
}

impl Gateway {
    async fn start(config: &Config, dropped: ErrorCounter) -> Result<Self, Fatal> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let entropy: Arc<dyn Entropy> = Arc::new(SystemEntropy);
        let storage = Storage::open(config, &*clock).await?;

        let mut random = [0; 10];
        entropy.fill(&mut random);
        let id = InstanceId::new(clock.now(), random);
        let registered = storage.store.register(id, clock.now()).await;
        let instance = registered.map_err(|error| match error {
            InstanceError::AlreadyRunning => Fatal::new(format!(
                "another instance is using the database in {}; stop it first, or use PostgreSQL or \
                 MySQL to run several",
                config.data_dir.display()
            )),
            error => Fatal::caused("the instance cannot be registered", error),
        })?;

        let http = http_config(config);
        let spool = open_spool(config, &storage, http.max_message_size)?;
        let certificate = Certificate::open(config)?;

        let accounts = Accounts(storage.store.clone());
        let egress = Egress::from_system()
            .map_err(|error| Fatal::caused("the name resolver cannot be set up", error))?;
        let host = config.public_host.clone();
        let dispatcher = Dispatcher::new(
            Arc::new(storage.store.clone()),
            spool,
            ProviderRegistry::new(accounts.clone(), egress.clone(), host, Arc::clone(&clock)),
            Arc::clone(&clock),
            Arc::clone(&entropy),
            dispatch::Config {
                instance: id,
                hostname: config.public_host.clone(),
                lease: LEASE,
                workers: config.workers,
                poll: POLL,
            },
        )
        .map_err(|error| Fatal::caused("the dispatcher cannot start", error))?;

        let mut gateway = Self {
            storage,
            instance: Arc::new(instance),
            dispatcher,
            changes: Changes::default(),
            accounts,
            egress,
            certificate,
            clock,
            entropy,
            stopping: CancellationToken::new(),
            tasks: Tasks::default(),
        };
        gateway.work(dropped);
        Ok(gateway)
    }

    /// Ends with the shutdown at the latest.
    fn until_stopping(
        &mut self,
        name: &'static str,
        task: impl Future<Output = Result<(), Fatal>> + Send + 'static,
    ) {
        let stopping = self.stopping.clone();
        self.tasks.spawn(name, async move {
            let ended = stopping.run_until_cancelled_owned(task).await;
            ended.unwrap_or(Ok(()))
        });
    }

    fn work(&mut self, dropped: ErrorCounter) {
        // Also recovers expired leases and removes orphaned bodies.
        let dispatcher = Arc::clone(&self.dispatcher);
        self.tasks.spawn("dispatcher", async move {
            dispatcher.run().await;
            Ok(())
        });
        let clock = || Arc::clone(&self.clock);
        let beat = heartbeat(Arc::clone(&self.instance), clock());
        let purge = purge(self.storage.store.clone(), clock());
        let feed = feed(self.storage.store.clone(), self.changes.clone(), clock());
        let certificate = Arc::clone(&self.certificate).watch();
        self.until_stopping("heartbeat", beat);
        self.until_stopping("cleanup", purge);
        self.until_stopping("event feed", feed);
        self.until_stopping("certificate", certificate);
        self.until_stopping("log watch", report_dropped(dropped));
    }

    /// Opens every listener before the first one accepts anything.
    async fn listen(&mut self, config: &Config) -> Result<(), Fatal> {
        let http_listener = bind("http_listen", config.http_listen).await?;
        let smtp_listener = bind("smtp_listen", config.smtp_listen).await?;
        let smtps_listener = bind("smtps_listen", config.smtps_listen).await?;

        let http = http_config(config);
        let store = || Arc::new(self.storage.store.clone());
        let credentials = || {
            let keyring = Arc::clone(&self.storage.keyring);
            CredentialAccess::new(store(), keyring, Arc::clone(&self.clock))
        };
        let server = Server::new(
            ServerConfig {
                max_message_size: http.max_message_size,
                max_recipients: http.max_recipients,
                shutdown_grace: SESSION_GRACE,
                ..ServerConfig::new(config.public_host.clone())
            },
            self.certificate.server_config()?,
            SignIn(credentials()),
            Sink {
                dispatcher: Arc::clone(&self.dispatcher),
                changes: self.changes.clone(),
                clock: Arc::clone(&self.clock),
                entropy: Arc::clone(&self.entropy),
                max_size: http.max_message_size,
                max_recipients: http.max_recipients,
                synchronous_timeout: http.synchronous_timeout,
            },
            Arc::clone(&self.clock),
            Arc::clone(&self.entropy),
        );
        let (clock, entropy) = (Arc::clone(&self.clock), Arc::clone(&self.entropy));
        let services = Services {
            identity: self
                .storage
                .identity(PASSWORD_HASHES_AT_ONCE, clock, entropy),
            admin: Administration::new(
                store(),
                Arc::clone(&self.storage.keyring),
                // Only for account tests, so it shares no connections with the dispatcher.
                Arc::new(ProviderRegistry::new(
                    self.accounts.clone(),
                    self.egress.clone(),
                    config.public_host.clone(),
                    Arc::clone(&self.clock),
                )),
                Arc::clone(&self.entropy),
                self.changes.clone(),
            ),
            credentials: credentials(),
            intake: Arc::new(Arc::clone(&self.dispatcher)),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
        };
        let router = mailculvert_http::router(http, services, self.stopping.clone());

        let server = Arc::new(server);
        for (name, listener, mode) in [
            ("smtp", smtp_listener, TlsMode::StartTls),
            ("smtps", smtps_listener, TlsMode::Implicit),
        ] {
            let (server, stopping) = (Arc::clone(&server), self.stopping.clone());
            self.tasks.spawn(name, async move {
                server.serve(listener, mode, stopping).await;
                Ok(())
            });
        }
        let stopping = self.stopping.clone();
        self.tasks.spawn("http", async move {
            mailculvert_http::serve(http_listener, router, stopping, SESSION_GRACE).await;
            Ok(())
        });
        Ok(())
    }

    async fn stop(self) -> Result<(), Fatal> {
        let Self {
            storage,
            instance,
            dispatcher,
            stopping,
            mut tasks,
            ..
        } = self;
        stopping.cancel();
        let all_ended = async {
            let mut result = Ok(());
            while let Some((_, ended)) = tasks.next().await {
                result = result.and(ended);
            }
            result
        };
        let ((), result) = tokio::join!(dispatcher.shutdown(ATTEMPT_GRACE), all_ended);
        // The heartbeat had the only other reference.
        if let Some(instance) = Arc::into_inner(instance)
            && let Err(error) = instance.leave().await
        {
            tracing::warn!(event = "instance.not_removed", %error);
        }
        storage.db.close().await;
        tracing::info!(event = "process.stopped");
        result
    }
}

fn http_config(config: &Config) -> mailculvert_http::Config {
    mailculvert_http::Config {
        smtp_endpoint: SmtpEndpoint {
            host: config.smtp_host().to_owned(),
            starttls_port: config.public_smtp_port,
            tls_port: config.public_smtps_port,
        },
        trusted_proxies: config.trusted_proxies.clone(),
        ..mailculvert_http::Config::new(config.public_host.clone())
    }
}

fn open_spool(config: &Config, storage: &Storage, max_message: u64) -> Result<Spool, Fatal> {
    let store = storage.store.clone();
    let find_referenced: FindReferenced = Box::new(move |ids| {
        let store = store.clone();
        Box::pin(async move { store.referenced_payloads(ids).await })
    });
    let settings = SpoolConfig {
        directory: config.data_dir.join("spool"),
        placement: match config.database {
            Database::Sqlite => Placement::default(),
            // Other instances cannot read this one's files.
            Database::Postgres(_) | Database::MySql(_) => Placement::Database {
                max_bytes: max_message + TRACE_ROOM,
            },
        },
        reserve_bytes: config.disk_reserve_bytes,
    };
    Spool::open(settings, Arc::clone(&storage.keyring), find_referenced).map_err(|error| {
        let advice = "the directory for message bodies cannot be used; if the free space is not known, \
                      set disk_reserve_mb to 0";
        Fatal::caused(advice, error)
    })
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

async fn heartbeat(instance: Arc<Instance>, clock: Arc<dyn Clock>) -> Result<(), Fatal> {
    loop {
        tokio::time::sleep(HEARTBEAT).await;
        match instance.heartbeat(clock.now()).await {
            Ok(()) => {}
            Err(StoreError::Retired) => {
                return Err(Fatal::new(
                    "this database was replaced by another one; start with the new database",
                ));
            }
            Err(error) => tracing::warn!(event = "instance.heartbeat_failed", %error),
        }
    }
}

/// Removes expired idempotency records, sessions and setup codes.
async fn purge(store: Store, clock: Arc<dyn Clock>) -> Result<(), Fatal> {
    loop {
        loop {
            match store.purge_expired(clock.now(), PURGE_BATCH).await {
                Ok(0) => break,
                Ok(count) => tracing::debug!(event = "store.expired_removed", count),
                Err(error) => {
                    tracing::warn!(event = "store.cleanup_failed", %error);
                    break;
                }
            }
        }
        tokio::time::sleep(PURGE_INTERVAL).await;
    }
}

/// Tells open dashboards what changed, also when another instance changed it.
async fn feed(store: Store, changes: Changes, clock: Arc<dyn Clock>) -> Result<(), Fatal> {
    let mut since = clock.now();
    let mut seen: HashMap<EventId, Timestamp> = HashMap::new();
    loop {
        tokio::time::sleep(FEED_INTERVAL).await;
        let overlap = i64::try_from(FEED_OVERLAP.as_micros()).unwrap_or(i64::MAX);
        let next = Timestamp::from_micros(clock.now().as_micros() - overlap);
        match publish_since(&store, &changes, since, &mut seen).await {
            Ok(()) => {
                since = since.max(next);
                seen.retain(|_, at| *at >= since);
            }
            Err(error) => tracing::warn!(event = "feed.failed", %error),
        }
    }
}

async fn publish_since(
    store: &Store,
    changes: &Changes,
    mut since: Timestamp,
    seen: &mut HashMap<EventId, Timestamp>,
) -> Result<(), StoreError> {
    let mut tenants = Vec::new();
    loop {
        let page = store.changes(since, FEED_PAGE).await?;
        for (id, at, tenant, message) in &page {
            if seen.insert(*id, *at).is_none() {
                changes.publish(Scope::Environment(*tenant), Subject::Message(*message));
                if !tenants.contains(tenant) {
                    tenants.push(*tenant);
                }
            }
        }
        match page.last() {
            Some((_, at, ..)) if page.len() >= FEED_PAGE as usize => {
                // More events at one time than a page holds would otherwise be read for ever.
                since = (*at).max(since.plus(Duration::from_micros(1)));
            }
            _ => break,
        }
    }
    for tenant in tenants {
        changes.publish(Scope::Environment(tenant), Subject::Queue);
    }
    Ok(())
}

async fn report_dropped(dropped: ErrorCounter) -> Result<(), Fatal> {
    let mut reported = 0;
    loop {
        tokio::time::sleep(DROPPED_INTERVAL).await;
        let total = dropped.dropped_lines();
        if total > reported {
            tracing::warn!(
                event = "log.events_dropped",
                count = total - reported,
                total
            );
            reported = total;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_in_any_task_is_a_fault_that_names_it() {
        let mut tasks = Tasks::default();
        tasks.spawn("quiet", std::future::pending());
        tasks.spawn("feed", async { panic!("canary-address@example.com") });
        let fault = tasks.first_fault().await.to_string();
        assert_eq!(fault, "the task \"feed\" panicked");
        tasks.spawn("short", async { Ok(()) });
        let fault = tasks.first_fault().await.to_string();
        assert_eq!(fault, "the task \"short\" ended by itself");
    }
}
