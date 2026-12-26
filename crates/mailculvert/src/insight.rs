//! Connects what the program knows about itself to the part that shows it: metrics and their database,
//! provider events, DNS and the log.

use std::{
    collections::HashMap,
    fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use mailculvert_app::{
    admin::{Changes, Subject},
    insight::{
        Diagnosis, DomainCheck, DomainFinding, DomainRecord, EventCall, LogBuffer, ProviderRecords,
    },
    metrics::{DatabaseId, MetricsPlaces as _},
    operate::QueueViews as _,
    ports::{BoxFuture, Clock as _, Entropy as _},
    storage::Address,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    permission::Scope, quota::Provider, state::JobState, submission::DomainName,
};
use mailculvert_http::{EventReceiver, Rejection};
use mailculvert_metrics::{
    Application, Databases, Gauges, Metrics, MetricsStore, MoveTarget, OpenError, Zone, lost,
};
use mailculvert_providers::{
    dns::{self, Check, RecordKind, Status},
    egress::Egress,
    providers::{AccountSource as _, ProviderRegistry, WebhookCall, WebhookRefusal},
};
use mailculvert_store::{Connect, Db, MigrateError, Store};

use crate::{
    serve::Accounts,
    smtp::Dispatch,
    system::{SystemClock, SystemEntropy},
};

const FILE: &str = "metrics.db";
/// The scheme of a file that a move made.
const FILE_SCHEME: &str = "sqlite:";
const LOOK_AT_FILE: Duration = Duration::from_secs(2);
const LOG_FEED: Duration = Duration::from_secs(1);

// The metrics database ----------------------------------------------------------------------------

/// Device and inode.
type FileIdentity = (u64, u64);

fn identity(path: &Path) -> io::Result<FileIdentity> {
    fs::metadata(path).map(|file| (file.dev(), file.ino()))
}

/// Finds and opens metrics databases. Clones share what they know.
#[derive(Clone)]
pub struct MetricsHome {
    store: Store,
    directory: Arc<Path>,
    /// Instead of the file in the data directory.
    configured: Option<Arc<Secret<String>>>,
    connect: Connect,
    /// SQLite goes on writing into a file that was deleted.
    files: Arc<Mutex<HashMap<DatabaseId, (PathBuf, FileIdentity)>>>,
}

impl MetricsHome {
    pub fn new(
        store: Store,
        directory: &Path,
        configured: Option<Arc<Secret<String>>>,
        connect: Connect,
    ) -> Self {
        Self {
            store,
            directory: directory.into(),
            configured,
            connect,
            files: Arc::default(),
        }
    }

    /// For [`Metrics::run`].
    pub fn open(&self, id: Option<DatabaseId>) -> OpenedLater {
        let home = self.clone();
        Box::pin(async move {
            let place = match id {
                None => None,
                Some(id) => home.store.metrics_place(id).await?,
            };
            let address = place.or_else(|| {
                let url = home.configured.as_ref()?;
                Some(Address::Url(Secret::new(url.expose().clone())))
            });
            let Some(address) = address else {
                return home.file(FILE, id.is_none()).await;
            };
            if let Address::Url(url) = &address
                && let Some(name) = url.expose().strip_prefix(FILE_SCHEME)
            {
                return home.file(name, id.is_none()).await;
            }
            home.server(&address).await
        })
    }

    /// Without `may_be_new` a missing file is not made again: an empty one would look like no mail.
    async fn file(&self, name: &str, may_be_new: bool) -> Result<MetricsStore, MigrateError> {
        let path = self.directory.join(name);
        if !may_be_new && identity(&path).is_err() {
            return Err(lost());
        }
        let store = self.set_up(Db::sqlite(&path).await?, &utc()).await?;
        let file = identity(&path).map_err(|_| lost())?;
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        files.insert(store.id(), (path, file));
        Ok(store)
    }

    async fn server(&self, address: &Address) -> Result<MetricsStore, MigrateError> {
        let db = (self.connect)(address).await.map_err(|error| {
            let error = Box::new(io::Error::other(error.to_string()));
            mailculvert_app::ports::StoreError::Unavailable(error)
        })?;
        self.set_up(db, &utc()).await
    }

    async fn set_up(&self, db: Db, zone: &Zone) -> Result<MetricsStore, MigrateError> {
        MetricsStore::open(db, zone, &SystemEntropy, SystemClock.now()).await
    }

    /// Notices that the file in use was deleted or replaced, and lets the consumer open it again, which
    /// tells what is wrong.
    pub async fn watch(self, metrics: Arc<Metrics>) {
        loop {
            tokio::time::sleep(LOOK_AT_FILE).await;
            let Some(store) = metrics.store() else {
                continue;
            };
            let known = {
                let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
                files.get(&store.id()).cloned()
            };
            if let Some((path, file)) = known
                && identity(&path).ok() != Some(file)
            {
                tracing::error!(event = "metrics.database_file_gone");
                metrics.disconnect();
            }
        }
    }
}

type OpenedLater = BoxFuture<'static, Result<MetricsStore, MigrateError>>;

/// Where days begin in a new metrics database. A query can ask for another zone.
pub fn utc() -> Zone {
    Zone::utc()
}

impl Databases for MetricsHome {
    fn prepare<'a>(
        &'a self,
        target: &'a MoveTarget,
        zone: &'a Zone,
    ) -> BoxFuture<'a, Result<(MetricsStore, Address), OpenError>> {
        Box::pin(async move {
            let failed = |error: MigrateError| {
                tracing::warn!(event = "metrics.target_unusable", %error);
                OpenError(match error {
                    MigrateError::ChecksumMismatch { .. } => "This database holds something else.",
                    MigrateError::Store(_) => "The database does not answer.",
                    _ => "The database cannot be set up.",
                })
            };
            match target {
                MoveTarget::File => {
                    let mut random = [0; 5];
                    SystemEntropy.fill(&mut random);
                    let random = random.map(|byte| format!("{byte:02x}")).concat();
                    let name = format!("metrics-{random}.db");
                    let store = self.file(&name, true).await.map_err(failed)?;
                    let address = Address::Url(Secret::new(format!("{FILE_SCHEME}{name}")));
                    Ok((store, address))
                }
                MoveTarget::Address(address) => {
                    let db = (self.connect)(address).await.map_err(|error| {
                        tracing::warn!(event = "metrics.target_unusable", %error);
                        OpenError("The database does not answer, or its address is not allowed.")
                    })?;
                    let store = self.set_up(db, zone).await.map_err(failed)?;
                    let bytes = address.to_bytes();
                    let copy = bytes.and_then(|bytes| Address::from_bytes(bytes.expose()));
                    let copy = copy.map_err(|_| OpenError("The address cannot be stored."))?;
                    Ok((store, copy))
                }
            }
        })
    }
}

// Readings ----------------------------------------------------------------------------------------

type SmtpSessions = Box<dyn Fn() -> usize + Send + Sync>;

pub struct ProcessGauges {
    pub db: Db,
    pub store: Store,
    pub dispatcher: Arc<Dispatch>,
    pub smtp_sessions: SmtpSessions,
}

impl Gauges for ProcessGauges {
    fn read(&self) -> BoxFuture<'_, Application> {
        Box::pin(async {
            let (open, idle) = self.db.connections();
            let (busy, workers) = self.dispatcher.workers();
            let depths = self.store.depths(&[Scope::Instance]).await;
            let waits = |state| state != JobState::Leased;
            let depth = depths.ok().map(|depths| {
                let waiting = depths.iter().filter(|depth| waits(depth.state));
                waiting.map(|depth| depth.jobs).sum()
            });
            Application {
                pool_connections: Some(open.into()),
                pool_connections_idle: Some(idle as u64),
                smtp_sessions: Some((self.smtp_sessions)() as u64),
                workers_busy: Some(busy as u64),
                workers: Some(workers as u64),
                queue_depth: depth,
            }
        })
    }
}

// Provider events ---------------------------------------------------------------------------------

pub struct Receiver {
    pub registry: Arc<ProviderRegistry>,
    pub accounts: Accounts,
}

impl EventReceiver for Receiver {
    fn receive<'a>(
        &'a self,
        call: &'a EventCall,
        headers: &'a axum::http::HeaderMap,
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<mailculvert_app::events::WebhookEvent>, Rejection>> {
        Box::pin(async move {
            let stored = self.accounts.load(call.account, call.version).await;
            let stored = stored.map_err(|_| Rejection::Unavailable)?;
            // The address already proved what a provider without signatures would prove with this.
            let secret = stored.and_then(|stored| {
                let mut secrets = stored.secrets.into_iter();
                secrets.find(|(name, _)| name == "webhook_secret")
            });
            let secret = secret.map(|(_, secret)| secret);
            let call_in = WebhookCall {
                headers,
                body,
                path_secret: secret.as_ref().map(|secret| secret.as_str()),
            };
            let events = self.registry.receive(call.account, call.version, call_in);
            events.await.map_err(|refusal| match refusal {
                WebhookRefusal::Unavailable => Rejection::Unavailable,
                WebhookRefusal::NotConfigured => Rejection::Refused("not_configured"),
                WebhookRefusal::TooLarge => Rejection::Refused("too_large"),
                WebhookRefusal::NotAuthentic => Rejection::Refused("not_authentic"),
                WebhookRefusal::Stale => Rejection::Refused("stale"),
                WebhookRefusal::Malformed => Rejection::Refused("malformed"),
            })
        })
    }
}

// DNS ---------------------------------------------------------------------------------------------

pub struct Dns(pub Egress);

fn kind(kind: RecordKind) -> String {
    match kind {
        RecordKind::Txt => "txt",
        RecordKind::Cname => "cname",
        RecordKind::Mx => "mx",
    }
    .to_owned()
}

impl Diagnosis for Dns {
    fn diagnose<'a>(
        &'a self,
        domain: &'a DomainName,
        selectors: &'a [String],
        providers: &'a [Provider],
    ) -> BoxFuture<'a, DomainCheck> {
        Box::pin(async move {
            let report = dns::diagnose(&self.0, domain, selectors, providers).await;
            let findings = report.findings.into_iter().map(|finding| DomainFinding {
                check: match finding.check {
                    Check::Spf => "spf",
                    Check::Dkim => "dkim",
                    Check::Dmarc => "dmarc",
                    Check::Mx => "mx",
                    Check::ReturnPath => "return_path",
                }
                .to_owned(),
                status: match finding.status {
                    Status::Pass => "pass",
                    Status::Warn => "warn",
                    Status::Fail => "fail",
                    Status::Unknown => "unknown",
                }
                .to_owned(),
                code: finding.code.as_str().to_owned(),
                name: finding.name,
                record: finding.record,
                message: finding.message,
                publish: finding.publish.map(|publish| DomainRecord {
                    name: publish.name,
                    kind: kind(publish.kind),
                    value: Some(publish.value),
                    note: None,
                }),
            });
            let setup = report.setup.into_iter().map(|setup| ProviderRecords {
                provider: setup.provider.to_owned(),
                records: setup
                    .records
                    .iter()
                    .map(|record| DomainRecord {
                        name: match record.name {
                            "" => domain.as_str().to_owned(),
                            name => format!("{name}.{}", domain.as_str()),
                        },
                        kind: kind(record.kind),
                        value: record.value.map(str::to_owned),
                        note: Some(record.note.to_owned()),
                    })
                    .collect(),
                sources: setup.sources.iter().map(|&url| url.to_owned()).collect(),
            });
            DomainCheck {
                findings: findings.collect(),
                setup: setup.collect(),
            }
        })
    }
}

// Log ---------------------------------------------------------------------------------------------

/// Tells open dashboards that there is something new, at most once in a second.
pub async fn feed_log(logs: Arc<LogBuffer>, changes: Changes) {
    let mut told = logs.latest();
    loop {
        tokio::time::sleep(LOG_FEED).await;
        let latest = logs.latest();
        if latest != told {
            told = latest;
            changes.publish(Scope::Instance, Subject::Log);
        }
    }
}
