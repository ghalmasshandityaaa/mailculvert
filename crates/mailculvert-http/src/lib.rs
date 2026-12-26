//! Management API, REST submission, event stream and the embedded dashboard.
//!
//! `docs/api-contract.md` is the contract, and [`openapi`] describes it for programs.

mod access;
mod accounts;
mod alerts;
mod budgets;
mod certificate;
mod credentials;
mod custody;
mod dashboard;
mod edge;
mod entry;
mod events;
mod extract;
mod health;
mod identity_providers;
mod insight;
mod limits;
mod members;
mod messages;
mod metrics;
mod mime;
mod outcomes;
mod own;
mod page;
mod personal_data;
mod places;
mod policies;
mod problem;
mod queue;
mod routes;
mod server;
mod service_accounts;
mod sessions;
mod settings;
mod sources;
mod submission;
mod suppressions;
mod tenancy;
mod views;
mod webhooks;

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{Router, http::HeaderValue};
use bytes::Bytes;
use ipnet::IpNet;
use mailculvert_alerts::Alerts;
use mailculvert_app::{
    admin::{Administration, CredentialAccess},
    backup::Backups,
    certificate::Certificates,
    configuration::ConfigurationControl,
    identity::{Caller, Directory, Identity},
    insight::Insights,
    keys::Keys,
    operate::Operations,
    outcomes::Outcomes,
    personal_data::PersonalData,
    ports::{Clock, Entropy},
    settings::{LiveSettings, SettingsControl},
    sources::{Sources, Webhooks},
    storage::StorageControl,
    tenancy::Tenancy,
};
use mailculvert_domain::{
    id::{AccountId, SourceId},
    permission::{Principal, Scope},
    submission::{DomainName, Environment},
};
use mailculvert_metrics::MetricsAccess;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub use access::Access;
pub use edge::Peer;
pub use routes::{openapi, router, table};
pub use server::serve;
pub use submission::{Incoming, Intake};
pub use views::SmtpEndpoint;
pub use webhooks::{EventReceiver, Rejection};

use places::Places;
use problem::Failure;

#[derive(Clone, Debug)]
pub struct Config {
    /// Named in the `Received` and `Message-ID` headers.
    pub hostname: DomainName,
    /// Where the dashboard is, and so where providers send their events.
    pub public_url: String,
    /// What clients are told to connect to.
    pub smtp_endpoint: SmtpEndpoint,
    /// Proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed.
    pub trusted_proxies: Vec<IpNet>,
    /// Whoever comes without HTTPS is sent to `public_url`.
    pub redirect_to_https: bool,
    /// Followed while it runs: the largest message.
    pub settings: LiveSettings,
    pub max_recipients: u32,
    /// Requests that one API key, user or service account can have at the same time while there is room.
    pub max_requests: usize,
    /// Places beyond that, so that one of them alone never has all.
    pub spare_requests: usize,
    /// Requests that need no proof of who sends them, such as a sign-in.
    pub max_public_requests: usize,
    /// Of these, for each client network.
    pub max_public_requests_per_network: usize,
    /// Calls to signed webhook sources and of providers.
    pub max_calls: usize,
    /// Of these, for each source and each provider account.
    pub max_calls_per_target: usize,
    /// Until it is clear who sends a request. A large body that has to be read for that gets more time as it
    /// arrives.
    pub arrival_timeout: Duration,
    pub max_connections: usize,
    /// For each client network, but not for trusted proxies.
    pub max_connections_per_network: usize,
    /// A connection without a request ends after this time, also when it answers pings.
    pub connection_idle_timeout: Duration,
    pub request_timeout: Duration,
    /// For a whole submission with its body.
    pub submission_timeout: Duration,
    /// Between two pieces of a request body.
    pub body_idle_timeout: Duration,
    /// How long a synchronous submission waits for the provider.
    pub synchronous_timeout: Duration,
    pub max_streams: usize,
    pub max_streams_per_session: usize,
    /// How often an open event stream loads its session and grants again.
    pub stream_recheck: Duration,
}

impl Config {
    pub fn new(hostname: DomainName) -> Self {
        Self {
            smtp_endpoint: SmtpEndpoint {
                host: hostname.as_str().to_owned(),
                starttls_port: 2525,
                tls_port: 4650,
            },
            public_url: "http://localhost:8080".to_owned(),
            hostname,
            trusted_proxies: Vec::new(),
            redirect_to_https: false,
            settings: LiveSettings::default(),
            max_recipients: 1000,
            max_requests: 256,
            spare_requests: 32,
            max_public_requests: 128,
            max_public_requests_per_network: 32,
            max_calls: 128,
            max_calls_per_target: 32,
            arrival_timeout: Duration::from_secs(10),
            max_connections: 1024,
            // More than signed-in people and applications can keep busy at once.
            max_connections_per_network: 640,
            connection_idle_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(30),
            submission_timeout: Duration::from_secs(600),
            body_idle_timeout: Duration::from_secs(30),
            synchronous_timeout: submission::SYNCHRONOUS_TIMEOUT,
            max_streams: 256,
            max_streams_per_session: 8,
            stream_recheck: Duration::from_secs(15),
        }
    }

    fn max_message_size(&self) -> u64 {
        self.settings.get().delivery.max_message_bytes
    }

    /// Whether this is one of the configured proxies.
    fn trusts(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.trusted_proxies.iter().any(|n| n.contains(&address))
    }
}

/// What the HTTP layer calls.
pub struct Services {
    pub identity: Arc<Identity>,
    pub directory: Directory,
    pub admin: Administration,
    pub tenancy: Tenancy,
    pub operations: Operations,
    pub credentials: CredentialAccess,
    pub storage: StorageControl,
    pub backups: Backups,
    pub certificates: Certificates,
    pub keys: Keys,
    pub settings: SettingsControl,
    pub configuration: ConfigurationControl,
    pub personal_data: PersonalData,
    pub insights: Insights,
    pub metrics: MetricsAccess,
    pub receiver: Arc<dyn EventReceiver>,
    pub sources: Sources,
    pub webhooks: Arc<dyn Webhooks>,
    pub alerts: Arc<Alerts>,
    pub outcomes: Arc<Outcomes>,
    /// Whether `/v1/messages` accepts mail now. Everything else goes on without it.
    pub rest: Arc<AtomicBool>,
    pub intake: Arc<dyn Intake>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
}

#[derive(Clone)]
pub(crate) struct App(Arc<Shared>);

/// What a call from outside is for.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Called {
    Source(SourceId),
    Account(AccountId),
}

/// Lookups that run at the same time. The others wait for their turn, which is short: nothing that a client
/// does makes a lookup take longer.
const MAX_CHECKS: usize = 64;

/// JSON submissions of the largest size that one key can have at the same time. All keys together have twice
/// that.
const LARGE_MESSAGES: u64 = 4;

pub(crate) struct Shared {
    config: Config,
    identity: Arc<Identity>,
    directory: Directory,
    admin: Administration,
    tenancy: Tenancy,
    operations: Operations,
    credentials: CredentialAccess,
    storage: StorageControl,
    backups: Backups,
    certificates: Certificates,
    keys: Keys,
    settings: SettingsControl,
    configuration: ConfigurationControl,
    personal_data: PersonalData,
    insights: Insights,
    metrics: MetricsAccess,
    receiver: Arc<dyn EventReceiver>,
    sources: Sources,
    webhooks: Arc<dyn Webhooks>,
    alerts: Arc<Alerts>,
    outcomes: Arc<Outcomes>,
    rest: Arc<AtomicBool>,
    intake: Arc<dyn Intake>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    /// Only for those who have proved who they are.
    verified: Arc<Places<Principal>>,
    /// Lookups of who is calling.
    checks: Semaphore,
    /// By client network.
    strangers: Arc<Places<IpAddr>>,
    /// A signature covers the whole body, so a stranger who knows a source can make the gateway hold one.
    /// Each source has memory for one of the largest size, and all together for two.
    callers: Arc<Places<Called>>,
    streams: events::Streams,
    /// Readiness turns false and event streams end when this is cancelled.
    stopping: CancellationToken,
    content_policy: HeaderValue,
    assets: Option<Router>,
    /// Shared by all responses.
    openapi: Bytes,
}

impl std::ops::Deref for App {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.0
    }
}

impl App {
    fn new(config: Config, services: Services, stopping: CancellationToken) -> Self {
        let strictest = || HeaderValue::from_static("default-src 'none'");
        Self(Arc::new(Shared {
            verified: Arc::new(
                Places::new(
                    config.max_requests + config.spare_requests,
                    config.max_requests,
                )
                .with_memory({
                    let config = config.clone();
                    move || LARGE_MESSAGES * submission::max_json(&config) as u64
                }),
            ),
            checks: Semaphore::new(MAX_CHECKS),
            strangers: Arc::new(Places::new(
                config.max_public_requests,
                config.max_public_requests_per_network,
            )),
            callers: Arc::new(
                Places::new(config.max_calls, config.max_calls_per_target).with_memory({
                    let webhooks = Arc::clone(&services.webhooks);
                    move || webhooks.max_body().max(webhooks::MAX_BODY)
                }),
            ),
            config,
            identity: services.identity,
            directory: services.directory,
            admin: services.admin,
            tenancy: services.tenancy,
            operations: services.operations,
            credentials: services.credentials,
            storage: services.storage,
            backups: services.backups,
            certificates: services.certificates,
            keys: services.keys,
            settings: services.settings,
            configuration: services.configuration,
            personal_data: services.personal_data,
            insights: services.insights,
            metrics: services.metrics,
            receiver: services.receiver,
            sources: services.sources,
            webhooks: services.webhooks,
            alerts: services.alerts,
            outcomes: services.outcomes,
            rest: services.rest,
            intake: services.intake,
            clock: services.clock,
            entropy: services.entropy,
            streams: events::Streams::default(),
            stopping,
            content_policy: dashboard::content_policy().unwrap_or_else(strictest),
            assets: dashboard::assets(),
            openapi: routes::openapi().into(),
        }))
    }

    /// Finds out who is calling, before anything of the body is read.
    async fn check<T>(
        &self,
        check: impl Future<Output = Result<T, Failure>>,
    ) -> Result<T, Failure> {
        let turn = async {
            let _turn = self
                .checks
                .acquire()
                .await
                .map_err(|_| edge::overloaded())?;
            check.await
        };
        let checked = tokio::time::timeout(self.config.arrival_timeout, turn).await;
        checked.unwrap_or_else(|_| Err(edge::overloaded()))
    }

    /// Asked when a submission begins, so that one under way is finished.
    fn takes_submissions(&self) -> Result<(), Failure> {
        if self.rest.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(Failure::input_disabled())
        }
    }

    fn time_zone(&self) -> String {
        self.config
            .settings
            .get()
            .dashboard
            .time_zone
            .as_str()
            .to_owned()
    }

    fn random<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        self.entropy.fill(&mut bytes);
        bytes
    }

    /// The scope that the query of a list names.
    async fn within(
        &self,
        caller: &Caller,
        workspace: Option<&str>,
        project: Option<&str>,
        environment: Option<Environment>,
    ) -> Result<Scope, Failure> {
        let workspace = workspace.map(|id| extract::parse_id("workspace_id", id));
        let project = project.map(|id| extract::parse_id("project_id", id));
        let scope = self
            .admin
            .filter_scope(
                caller,
                workspace.transpose()?,
                project.transpose()?,
                environment,
            )
            .await?;
        Ok(scope)
    }
}
