//! Management API, REST submission, event stream and the embedded dashboard.
//!
//! `docs/api-contract.md` is the contract, and [`openapi`] describes it for programs.

mod access;
mod accounts;
mod credentials;
mod dashboard;
mod edge;
mod events;
mod extract;
mod health;
mod limits;
mod messages;
mod mime;
mod page;
mod policies;
mod problem;
mod queue;
mod routes;
mod server;
mod sessions;
mod submission;
mod suppressions;
mod views;

use std::{sync::Arc, time::Duration};

use axum::{Router, http::HeaderValue};
use ipnet::IpNet;
use mailculvert_app::{
    admin::{Administration, CredentialAccess},
    identity::{Caller, Identity},
    operate::Operations,
    ports::{Clock, Entropy},
};
use mailculvert_domain::{
    permission::Scope,
    submission::{DomainName, Environment},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub use access::Access;
pub use edge::Peer;
pub use routes::{openapi, router, table};
pub use server::serve;
pub use submission::{Incoming, Intake};
pub use views::SmtpEndpoint;

use problem::Failure;

#[derive(Clone, Debug)]
pub struct Config {
    /// Named in the `Received` and `Message-ID` headers.
    pub hostname: DomainName,
    /// What clients are told to connect to.
    pub smtp_endpoint: SmtpEndpoint,
    /// Proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed.
    pub trusted_proxies: Vec<IpNet>,
    /// Whether `/v1` accepts mail.
    pub rest_submission: bool,
    pub max_message_size: u64,
    pub max_recipients: u32,
    /// Requests that are worked on at the same time. More are refused at once.
    pub max_requests: usize,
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
            hostname,
            trusted_proxies: Vec::new(),
            rest_submission: true,
            max_message_size: 32 * 1024 * 1024,
            max_recipients: 1000,
            max_requests: 256,
            request_timeout: Duration::from_secs(30),
            submission_timeout: Duration::from_secs(600),
            body_idle_timeout: Duration::from_secs(30),
            synchronous_timeout: submission::SYNCHRONOUS_TIMEOUT,
            max_streams: 256,
            max_streams_per_session: 8,
            stream_recheck: Duration::from_secs(15),
        }
    }
}

/// What the HTTP layer calls.
pub struct Services {
    pub identity: Identity,
    pub admin: Administration,
    pub operations: Operations,
    pub credentials: CredentialAccess,
    pub intake: Arc<dyn Intake>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
}

#[derive(Clone)]
pub(crate) struct App(Arc<Shared>);

pub(crate) struct Shared {
    config: Config,
    identity: Identity,
    admin: Administration,
    operations: Operations,
    credentials: CredentialAccess,
    intake: Arc<dyn Intake>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    permits: Semaphore,
    streams: events::Streams,
    /// Readiness turns false and event streams end when this is cancelled.
    stopping: CancellationToken,
    content_policy: HeaderValue,
    assets: Option<Router>,
    openapi: String,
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
            permits: Semaphore::new(config.max_requests),
            config,
            identity: services.identity,
            admin: services.admin,
            operations: services.operations,
            credentials: services.credentials,
            intake: services.intake,
            clock: services.clock,
            entropy: services.entropy,
            streams: events::Streams::default(),
            stopping,
            content_policy: dashboard::content_policy().unwrap_or_else(strictest),
            assets: dashboard::assets(),
            openapi: routes::openapi(),
        }))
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
