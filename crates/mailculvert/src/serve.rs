//! Starts everything in the order of dependence, keeps watch over it, and stops it in an orderly way.

use std::{
    collections::HashMap,
    future::Future,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

use mailculvert_alerts::{Alerts, Outbound};
use mailculvert_app::{
    admin::{Administration, Changes, CredentialAccess, Subject},
    backup::Backups,
    certificate::Certificates,
    configuration::ConfigurationControl,
    dispatch::{self, Dispatcher},
    insight::{self as insight_parts, Insights, watch_chain},
    keys::{KeyStore as _, Keys},
    operate::{Engine, Operations},
    outcomes::Outcomes,
    personal_data::PersonalData,
    ports::{BoxFuture, Clock, Entropy, StoreError},
    settings::{LiveSettings, SettingsControl},
    sources::Sources,
    storage::{Address, StorageControl},
    tenancy::Tenancy,
    usage::UsageReader,
};
use mailculvert_connectors::Connectors;
use mailculvert_crypto::{Keyring, Secret};
use mailculvert_domain::{
    id::{AccountId, EventId, InstanceId},
    permission::Scope,
    settings::Delivery,
    time::Timestamp,
};
use mailculvert_http::{Services, SmtpEndpoint};
use mailculvert_metrics::{BacklogLimit, Meter, Metrics, MetricsAccess, MetricsParts, Retention};
use mailculvert_providers::{
    egress::Egress,
    providers::{AccountSource, ProviderRegistry, SecretUpdate, StoredAccount},
};
use mailculvert_smtp::server::{Server, ServerConfig, TlsMode};
use mailculvert_spool::{FindReferenced, FreeSpace, Placement, Spool, SpoolConfig};
use mailculvert_store::{Instance, Keeper, Mover, MoverConfig, Rotation, Store, sql::Dialect};
use tokio::{
    signal::unix::{Signal, SignalKind, signal},
    sync::Notify,
    task::{Id, JoinError, JoinSet},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    Fatal,
    acme::Acme,
    alerts::{self, AlertMail, Watcher},
    config::Config,
    custody,
    inputs::{Inputs, Listeners, Smtp, SmtpInput},
    insight::{self, MetricsHome, ProcessGauges},
    logging::Logs,
    settings::{self, Followed},
    smtp::{Dispatch, SignIn, Sink},
    storage::Storage,
    system::{SystemClock, SystemEntropy},
    tls::Certificate,
};

const LEASE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_secs(1);
const PASSWORD_HASHES_AT_ONCE: usize = 2;
const HEARTBEAT: Duration = Duration::from_secs(15);
/// An instance that moves the installation and is silent for this long has died.
const MOVE_LEASE: Duration = Duration::from_secs(30);
const MOVE_REFRESH: Duration = Duration::from_secs(60);
/// How long running attempts may keep the pause of a move from going on.
const MOVE_DRAIN: Duration = Duration::from_secs(120);
/// How often the connectors look for changes that another instance made.
const SOURCE_POLL: Duration = Duration::from_secs(5);
const SOURCE_FIRST_RETRY: Duration = Duration::from_secs(1);
const SOURCE_LAST_RETRY: Duration = Duration::from_secs(60);
const PURGE_INTERVAL: Duration = Duration::from_secs(600);
const PURGE_BATCH: u32 = 500;
const DROPPED_INTERVAL: Duration = Duration::from_secs(10);

const FEED_INTERVAL: Duration = Duration::from_secs(1);
const FEED_PAGE: u32 = 500;
/// An event gets its time before its transaction commits.
/// shortcut: a commit that takes longer stays unseen until the next event of the message, add a commit
/// sequence to the store when a dashboard must never miss one.
const FEED_OVERLAP: Duration = Duration::from_secs(5);

// All below the 45 seconds that compose.yaml waits before it kills the process.
const SESSION_GRACE: Duration = Duration::from_secs(20);
const ATTEMPT_GRACE: Duration = Duration::from_secs(30);
const STOP_DEADLINE: Duration = Duration::from_secs(40);

/// Settings and secrets of the sending accounts, for the transports.
#[derive(Clone)]
pub struct Accounts(Store);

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
    settings: Followed,
    instance: Arc<Instance>,
    dispatcher: Arc<Dispatch>,
    changes: Changes,
    accounts: Accounts,
    providers: Arc<ProviderRegistry>,
    metrics: Arc<Metrics>,
    metrics_home: MetricsHome,
    logs: Logs,
    egress: Egress,
    certificate: Arc<Certificate>,
    acme: Option<Acme>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    mover: Mover,
    keeper: Keeper,
    rotation: Rotation,
    connectors: Arc<Connectors>,
    alerts: Arc<Alerts>,
    outcomes: Arc<Outcomes>,
    space: Arc<FreeSpace>,
    /// The installation has moved to another database.
    replaced: CancellationToken,
    /// Readiness turns false and nothing new begins.
    stopping: CancellationToken,
    tasks: Tasks,
}

/// Runs the gateway until a signal or a fault ends it.
pub async fn run(config: &Config, logs: &Logs) -> Result<(), Fatal> {
    let mut signals = Signals::new()?;
    let listeners = Listeners::default();
    let mut replaced = None;
    loop {
        // Every step can be interrupted: the next start continues where this one stopped.
        let gateway = tokio::select! {
            started = start(config, logs, replaced) => started?,
            () = signals.next() => return Ok(()),
        };
        match serve(gateway, config, &listeners, &mut signals).await? {
            Ended::ForGood => return Ok(()),
            // Clients that connect meanwhile wait at the listeners, which stay open.
            Ended::Replaced => replaced = Some(Instant::now()),
        }
    }
}

enum Ended {
    ForGood,
    /// The installation is in another database now.
    Replaced,
}

/// After a move, whatever the old gateway held may take a moment to be free.
async fn start(config: &Config, logs: &Logs, replaced: Option<Instant>) -> Result<Gateway, Fatal> {
    loop {
        match Gateway::start(config, logs.clone()).await {
            Err(error) if replaced.is_some_and(|at| at.elapsed() < STOP_DEADLINE) => {
                tracing::warn!(event = "process.start_repeated", %error);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            started => return started,
        }
    }
}

async fn serve(
    mut gateway: Gateway,
    config: &Config,
    listeners: &Listeners,
    signals: &mut Signals,
) -> Result<Ended, Fatal> {
    let mut ended = Ended::ForGood;
    let fault = match gateway.listen(config, listeners).await {
        Err(fault) => Some(fault),
        Ok(()) => {
            tracing::info!(event = "process.ready", version = env!("CARGO_PKG_VERSION"));
            let replaced = gateway.replaced.clone();
            tokio::select! {
                () = signals.next() => None,
                () = replaced.cancelled() => {
                    ended = Ended::Replaced;
                    None
                }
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
    if let Ended::Replaced = ended {
        if let Err(error) = &stopped {
            tracing::warn!(event = "process.stopped_badly", %error);
        }
        return Ok(ended);
    }
    // What went wrong first explains the rest.
    fault.map_or(stopped, Err)?;
    Ok(ended)
}

impl Gateway {
    async fn start(config: &Config, logs: Logs) -> Result<Self, Fatal> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let entropy: Arc<dyn Entropy> = Arc::new(SystemEntropy);
        let mut storage = Storage::open(config).await?;

        let mut random = [0; 10];
        entropy.fill(&mut random);
        let id = InstanceId::new(clock.now(), random);
        let registered = storage.store.register(id, clock.now()).await;
        let instance = registered
            .map_err(|error| Fatal::caused("the instance cannot be registered", error))?;

        let settings = settings::load(&storage.store, &config.startup, &logs).await?;
        let live = || settings.live.clone();
        let spool = open_spool(config, &storage, live())?;
        let certificate = Certificate::open(config)?;

        let accounts = Accounts(storage.store.clone());
        let egress = Egress::from_system()
            .map_err(|error| Fatal::caused("the name resolver cannot be set up", error))?
            .following(live());
        let acme = match config.authority.clone() {
            Some(authority) => {
                let host = config.smtp_host();
                if !authority.names.iter().any(|name| name.as_str() == host) {
                    tracing::warn!(event = "tls.public_host_not_in_acme_names", host);
                }
                let acme = Acme::new(
                    storage.store.clone(),
                    id,
                    Arc::clone(&certificate),
                    authority,
                    &egress,
                    Arc::clone(&clock),
                    Arc::clone(&entropy),
                )?;
                acme.begin().await;
                Some(acme)
            }
            None => None,
        };
        let host = config.public_host.clone();
        // The only one: two would each renew the access tokens of an account.
        let providers =
            ProviderRegistry::new(accounts.clone(), egress.clone(), host, Arc::clone(&clock));
        let providers = Arc::new(providers);
        let dispatcher = Dispatcher::new(
            Arc::new(storage.store.clone()),
            spool,
            Arc::clone(&providers),
            Arc::clone(&clock),
            Arc::clone(&entropy),
            dispatch::Config {
                instance: id,
                hostname: config.public_host.clone(),
                lease: LEASE,
                settings: live(),
                poll: POLL,
            },
        )
        .map_err(|error| Fatal::caused("the dispatcher cannot start", error))?;

        let here = std::mem::replace(&mut storage.address, Address::Sqlite);
        let store = || storage.store.clone();
        let mover = Mover::new(
            store(),
            id,
            here,
            storage.is_configured,
            custody::connector(config)?,
            custody::body_files(config),
            Arc::clone(&clock),
            MoverConfig {
                poll: POLL,
                lease: MOVE_LEASE,
                refresh: MOVE_REFRESH,
                drain: MOVE_DRAIN,
                settings: live(),
            },
        );
        let place = custody::backup_place(config, live())?;
        let keeper = Keeper::new(store(), id, place, Arc::clone(&clock));
        let rotation = Rotation::new(store(), id, storage.is_configured, Arc::clone(&clock));

        let metrics = Metrics::new(
            Arc::new(store()),
            Arc::clone(&clock),
            Retention::default(),
            BacklogLimit::default(),
        );
        let metrics_home = MetricsHome::new(
            store(),
            &config.data_dir,
            config.metrics_database.clone(),
            custody::connector(config)?,
        );

        let connectors = Connectors::new(
            Arc::new(store()),
            Arc::new(store()),
            Arc::new(Arc::clone(&dispatcher)),
            egress.clone(),
            Arc::clone(&clock),
            Arc::clone(&entropy),
            mailculvert_connectors::Config {
                hostname: config.public_host.clone(),
                settings: live(),
                max_recipients: http_config(config, live()).max_recipients,
                source_directory: Some(config.data_dir.join("sources")),
                poll: SOURCE_POLL,
                first_retry: SOURCE_FIRST_RETRY,
                last_retry: SOURCE_LAST_RETRY,
            },
        );
        let mail = AlertMail {
            dispatcher: Arc::clone(&dispatcher),
            store: store(),
            clock: Arc::clone(&clock),
            entropy: Arc::clone(&entropy),
            settings: live(),
        };
        let host = config.public_host.clone();
        let outbound = Outbound::new(egress.clone(), host, Arc::new(mail))
            .map_err(|error| Fatal::caused("TLS for alert channels cannot be set up", error))?;
        let outcomes = Outcomes::new(
            Arc::new(store()),
            Arc::new(outbound.clone()),
            Arc::clone(&clock),
            Arc::clone(&entropy),
        );
        let alerts = Alerts::new(
            Arc::new(store()),
            outbound,
            Arc::clone(&clock),
            Arc::clone(&entropy),
        );
        let space = FreeSpace::new(&config.data_dir, live())
            .map_err(|error| Fatal::caused("the free space is not known", error))?;

        let mut gateway = Self {
            connectors: Arc::new(connectors),
            alerts: Arc::new(alerts),
            outcomes: Arc::new(outcomes),
            space: Arc::new(space),
            providers,
            metrics: Arc::new(metrics),
            metrics_home,
            logs,
            mover,
            keeper,
            rotation,
            replaced: CancellationToken::new(),
            settings,
            storage,
            instance: Arc::new(instance),
            dispatcher,
            changes: Changes::default(),
            accounts,
            egress,
            certificate,
            acme,
            clock,
            entropy,
            stopping: CancellationToken::new(),
            tasks: Tasks::default(),
        };
        gateway.work();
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

    fn work(&mut self) {
        // Also recovers expired leases and removes orphaned bodies.
        let dispatcher = Arc::clone(&self.dispatcher);
        self.tasks.spawn("dispatcher", async move {
            dispatcher.run().await;
            Ok(())
        });
        let clock = || Arc::clone(&self.clock);
        let beat = heartbeat(
            Arc::clone(&self.instance),
            clock(),
            Arc::clone(&self.storage.keyring),
            self.rotation.clone(),
            self.replaced.clone(),
        );
        let changed = Arc::clone(&self.settings.changed);
        let purge = purge(self.storage.store.clone(), clock(), changed);
        let feed = feed(self.storage.store.clone(), self.changes.clone(), clock());
        self.until_stopping("heartbeat", beat);
        self.until_stopping("cleanup", purge);
        self.until_stopping("event feed", feed);
        if self.acme.is_none() {
            let certificate = Arc::clone(&self.certificate).watch();
            self.until_stopping("certificate", certificate);
        }
        let reader = UsageReader {
            store: Arc::new(self.storage.store.clone()),
            providers: Arc::clone(&self.providers) as _,
            engine: Arc::clone(&self.dispatcher) as _,
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            changes: self.changes.clone(),
        };
        self.until_stopping("provider usage", async move {
            reader.run().await;
            Ok(())
        });
        self.until_stopping("log watch", report_dropped(Arc::clone(&self.logs.dropped)));
        let (mover, replaced) = (self.mover.clone(), self.replaced.clone());
        self.until_stopping("storage moves", async move {
            mover.run().await;
            replaced.cancel();
            std::future::pending().await
        });
        self.work_on_insight();
        self.work_on_alerts();
        let outcomes = Arc::clone(&self.outcomes);
        self.until_stopping("outcomes", async move {
            outcomes.run().await;
            Ok(())
        });
        let keeper = self.keeper.clone();
        self.until_stopping("backups", async move {
            keeper.run().await;
            Ok(())
        });
        let rotation = self.rotation.clone();
        self.until_stopping("key rotation", async move {
            rotation.run().await;
            // Only because the database was replaced, which others notice too.
            std::future::pending().await
        });
    }

    /// Looking, telling and showing are apart, so that a slow channel delays neither of the others.
    fn work_on_alerts(&mut self) {
        let watcher = Watcher {
            store: self.storage.store.clone(),
            instance: self.instance.id(),
            dispatcher: Arc::clone(&self.dispatcher),
            connectors: Arc::clone(&self.connectors),
            keeper: self.keeper.clone(),
            metrics: Arc::clone(&self.metrics),
            space: Arc::clone(&self.space),
            certificate: Arc::clone(&self.certificate),
            clock: Arc::clone(&self.clock),
        };
        let watch = watcher.run(Arc::clone(&self.alerts));
        let deliver = alerts::deliver(Arc::clone(&self.alerts));
        let store = self.storage.store.clone();
        let feed = alerts::feed(store, self.changes.clone(), Arc::clone(&self.clock));
        self.until_stopping("alert rules", watch);
        self.until_stopping("alert notices", deliver);
        self.until_stopping("incident feed", feed);
    }

    /// Nothing of this can hold up mail.
    fn work_on_insight(&mut self) {
        let (metrics, home) = (Arc::clone(&self.metrics), self.metrics_home.clone());
        let stopping = self.stopping.clone();
        self.tasks.spawn("metrics", async move {
            metrics.run(|id| home.open(id), stopping).await;
            if let Some(store) = metrics.store() {
                store.close().await;
            }
            Ok(())
        });
        let watch = self.metrics_home.clone().watch(Arc::clone(&self.metrics));
        self.until_stopping("metrics file", async {
            watch.await;
            Ok(())
        });
        let chain = watch_chain(
            Arc::new(self.storage.store.clone()),
            Arc::clone(&self.clock),
        );
        self.until_stopping("audit chain", async {
            chain.await;
            Ok(())
        });
        let feed = insight::feed_log(Arc::clone(&self.logs.recent), self.changes.clone());
        self.until_stopping("log feed", async {
            feed.await;
            Ok(())
        });
    }

    fn insights(&self) -> Insights {
        let store = || Arc::new(self.storage.store.clone());
        Insights::new(insight_parts::Parts {
            store: store(),
            accounts: store(),
            operations: store(),
            events: store(),
            bodies: Arc::clone(&self.dispatcher) as _,
            diagnosis: Arc::new(insight::Dns(self.egress.clone())),
            logs: Arc::clone(&self.logs.recent),
            entropy: Arc::clone(&self.entropy),
            changes: self.changes.clone(),
        })
    }

    fn metrics_access(&self, config: &Config, smtp: &Arc<Smtp>) -> MetricsAccess {
        let store = || Arc::new(self.storage.store.clone());
        let sessions = Arc::clone(smtp);
        let parts = MetricsParts {
            metrics: Arc::clone(&self.metrics),
            outbox: store(),
            places: store(),
            databases: Arc::new(self.metrics_home.clone()),
            accounts: store(),
            providers: Arc::clone(&self.providers) as _,
            gauges: Arc::new(ProcessGauges {
                db: self.storage.db.clone(),
                store: self.storage.store.clone(),
                dispatcher: Arc::clone(&self.dispatcher),
                smtp_sessions: Box::new(move || sessions.sessions()),
            }),
            zone: insight::utc(),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
        };
        let meter = Meter::new(config.data_dir.clone(), self.clock.now());
        MetricsAccess::new(parts, meter)
    }

    /// Opens every listener before the first one accepts anything. Those of SMTP only while it is an input.
    async fn listen(&mut self, config: &Config, listeners: &Listeners) -> Result<(), Fatal> {
        let inputs = Inputs::load(
            self.storage.store.clone(),
            Arc::clone(&self.connectors),
            self.changes.clone(),
        );
        let inputs = Arc::new(inputs.await?);
        let http_listener = listeners.get("http_listen", config.http_listen).await?;
        let https_listener = match config.https_listen {
            Some(address) => Some(listeners.get("https_listen", address).await?),
            None => None,
        };

        let http = http_config(config, self.settings.live.clone());
        let store = || Arc::new(self.storage.store.clone());
        let credentials = || {
            let keyring = Arc::clone(&self.storage.keyring);
            CredentialAccess::new(store(), keyring, Arc::clone(&self.clock))
        };
        let mut smtp = ServerConfig {
            max_recipients: http.max_recipients,
            shutdown_grace: SESSION_GRACE,
            ..ServerConfig::new(config.public_host.clone())
        };
        settings::configure(&mut smtp, &self.settings.live.get());
        let server = Server::new(
            smtp,
            self.certificate.server_config(&[])?,
            SignIn(credentials()),
            Sink {
                dispatcher: Arc::clone(&self.dispatcher),
                changes: self.changes.clone(),
                clock: Arc::clone(&self.clock),
                entropy: Arc::clone(&self.entropy),
                settings: self.settings.live.clone(),
                max_recipients: http.max_recipients,
                synchronous_timeout: http.synchronous_timeout,
            },
            Arc::clone(&self.clock),
            Arc::clone(&self.entropy),
        );
        let server = Arc::new(server);
        let smtp = SmtpInput {
            server: Arc::clone(&server),
            listeners: listeners.clone(),
            addresses: [
                ("smtp_listen", config.smtp_listen, TlsMode::StartTls),
                ("smtps_listen", config.smtps_listen, TlsMode::Implicit),
            ],
        };
        let wanted = inputs.smtp();
        let open = if *wanted.borrow() {
            Some(smtp.open().await?)
        } else {
            None
        };
        let metrics = self.metrics_access(config, &server);
        let moves = metrics.clone();
        let (clock, entropy) = (Arc::clone(&self.clock), Arc::clone(&self.entropy));
        let identity = self
            .storage
            .identity(config, PASSWORD_HASHES_AT_ONCE, clock, entropy);
        let identity = Arc::new(identity.following(self.settings.live.clone()));
        let services = Services {
            directory: self.storage.directory(
                config,
                Arc::clone(&identity),
                self.egress.clone(),
                self.changes.clone(),
            ),
            identity,
            admin: Administration::new(
                store(),
                Arc::clone(&self.storage.keyring),
                Arc::clone(&self.providers) as _,
                Arc::clone(&self.entropy),
                self.changes.clone(),
            ),
            tenancy: Tenancy::new(
                store(),
                Arc::clone(&self.providers) as _,
                Arc::clone(&self.entropy),
                self.changes.clone(),
            ),
            operations: Operations::new(
                store(),
                Arc::clone(&self.dispatcher) as Arc<dyn Engine>,
                Arc::clone(&self.entropy),
                self.changes.clone(),
            ),
            credentials: credentials(),
            storage: StorageControl::new(Arc::new(self.mover.clone()), Arc::clone(&self.entropy)),
            backups: Backups::new(Arc::new(self.keeper.clone()), Arc::clone(&self.entropy)),
            certificates: Certificates::new(
                store(),
                Arc::clone(&self.certificate) as _,
                Arc::clone(&self.entropy),
                self.acme.is_some(),
            ),
            keys: Keys::new(
                Arc::clone(&self.storage.keyring),
                Arc::new(self.rotation.clone()),
                Arc::clone(&self.entropy),
            ),
            settings: SettingsControl::new(
                store(),
                config.startup.clone(),
                Arc::clone(&self.entropy),
            ),
            configuration: ConfigurationControl::new(
                store(),
                Arc::clone(&self.dispatcher) as Arc<dyn Engine>,
                Arc::clone(&self.entropy),
            ),
            personal_data: PersonalData::new(store(), Arc::clone(&self.entropy)),
            insights: self.insights(),
            metrics,
            receiver: Arc::new(insight::Receiver {
                registry: Arc::clone(&self.providers),
                accounts: self.accounts.clone(),
            }),
            sources: Sources::new(
                store(),
                store(),
                Arc::clone(&inputs) as _,
                Arc::clone(&self.entropy),
            ),
            webhooks: Arc::clone(&self.connectors) as _,
            alerts: Arc::clone(&self.alerts),
            outcomes: Arc::clone(&self.outcomes),
            rest: inputs.rest(),
            intake: Arc::new(Arc::clone(&self.dispatcher)),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
        };
        self.until_stopping("metrics moves", async move {
            moves.run_moves().await;
            Ok(())
        });
        let router = mailculvert_http::router(http.clone(), services, self.stopping.clone());

        let follow = self.settings.clone().follow(
            self.storage.store.clone(),
            config.startup.clone(),
            self.logs.clone(),
            server,
            Arc::clone(&self.dispatcher),
        );
        self.until_stopping("settings", follow);
        self.tasks
            .spawn("smtp", smtp.run(open, wanted, self.stopping.clone()));
        self.until_stopping("inputs", inputs.follow());
        let connectors = Arc::clone(&self.connectors);
        self.until_stopping("sources", async move {
            connectors.run().await;
            // Only because the shutdown has begun.
            std::future::pending().await
        });
        let https = https_listener.map(|listener| {
            let tls = self.certificate.server_config(&[b"h2", b"http/1.1"]);
            tls.map(|tls| ("https", listener, Some(tls)))
        });
        let open = https.transpose()?.into_iter();
        for (name, listener, tls) in open.chain([("http", http_listener, None)]) {
            let (router, http, stopping) = (router.clone(), http.clone(), self.stopping.clone());
            self.tasks.spawn(name, async move {
                mailculvert_http::serve(listener, tls, router, http, stopping, SESSION_GRACE).await;
                Ok(())
            });
        }
        // The authority asks the HTTP listener.
        if let Some(acme) = self.acme.take() {
            self.until_stopping("managed certificate", acme.run());
        }
        Ok(())
    }

    async fn stop(self) -> Result<(), Fatal> {
        let Self {
            storage,
            instance,
            dispatcher,
            connectors,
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
        // What the connectors have taken stays at its source unless it is stored by then.
        let ((), (), result) = tokio::join!(
            connectors.shutdown(SESSION_GRACE),
            dispatcher.shutdown(ATTEMPT_GRACE),
            all_ended
        );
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

fn http_config(config: &Config, settings: LiveSettings) -> mailculvert_http::Config {
    mailculvert_http::Config {
        settings,
        public_url: config.public_url.to_string(),
        smtp_endpoint: SmtpEndpoint {
            host: config.smtp_host().to_owned(),
            starttls_port: config.public_smtp_port,
            tls_port: config.public_smtps_port,
        },
        trusted_proxies: config.trusted_proxies.clone(),
        redirect_to_https: config.https_redirect,
        ..mailculvert_http::Config::new(config.public_host.clone())
    }
}

fn open_spool(config: &Config, storage: &Storage, settings: LiveSettings) -> Result<Spool, Fatal> {
    let store = storage.store.clone();
    let find_referenced: FindReferenced = Box::new(move |ids| {
        let store = store.clone();
        Box::pin(async move { store.referenced_payloads(ids).await })
    });
    // What was once allowed has to stay readable, so the size that counts now is checked at acceptance only.
    let largest = Delivery {
        max_message_bytes: Delivery::LARGEST_MESSAGE,
        ..Delivery::default()
    };
    let config = SpoolConfig {
        directory: config.data_dir.join("spool"),
        placement: match storage.db.dialect() {
            Dialect::Sqlite => Placement::default(),
            // Other instances cannot read this one's files.
            Dialect::Postgres | Dialect::MySql => Placement::Database {
                max_bytes: largest.largest_body(),
            },
        },
        settings,
    };
    Spool::open(config, Arc::clone(&storage.keyring), find_referenced).map_err(|error| {
        let advice = "the directory for message bodies cannot be used; if the free space is not known, \
                      set disk_reserve_mb to 0";
        Fatal::caused(advice, error)
    })
}

async fn heartbeat(
    instance: Arc<Instance>,
    clock: Arc<dyn Clock>,
    keyring: Arc<Keyring>,
    rotation: Rotation,
    replaced: CancellationToken,
) -> Result<(), Fatal> {
    loop {
        tokio::time::sleep(HEARTBEAT).await;
        // A command or another process may have added or activated a key.
        let ring = Arc::clone(&keyring);
        match tokio::task::spawn_blocking(move || ring.refresh()).await {
            Ok(Ok(false)) => {}
            Ok(Ok(true)) => rotation.wrap_again(),
            Ok(Err(error)) => tracing::warn!(event = "keys.not_refreshed", %error),
            Err(error) => tracing::warn!(event = "keys.not_refreshed", %error),
        }
        match instance.heartbeat(clock.now()).await {
            Ok(()) => {}
            Err(StoreError::Retired) => {
                replaced.cancel();
                return std::future::pending().await;
            }
            Err(error) => tracing::warn!(event = "instance.heartbeat_failed", %error),
        }
    }
}

/// Removes expired idempotency records, sessions and setup codes, and bodies that are kept no longer.
async fn purge(store: Store, clock: Arc<dyn Clock>, changed: Arc<Notify>) -> Result<(), Fatal> {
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
        // At once when the settings keep something for a shorter time.
        let _ = tokio::time::timeout(PURGE_INTERVAL, changed.notified()).await;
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

async fn report_dropped(dropped: Arc<dyn Fn() -> u64 + Send + Sync>) -> Result<(), Fatal> {
    let mut reported = 0;
    loop {
        tokio::time::sleep(DROPPED_INTERVAL).await;
        let total = dropped();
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
