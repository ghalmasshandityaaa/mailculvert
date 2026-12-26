//! A complete site behind a real socket: the real use cases, the real submit facade, and stores in memory.
#![allow(dead_code, reason = "each test file uses a part of it")]

pub mod inputs;
pub mod insight;
#[path = "../../../mailculvert-app/tests/memory/mod.rs"]
pub mod memory;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    admin::{
        Account, AccountSender, AdminStore as _, Administration, AttemptRecord, Changes,
        Credential, CredentialAccess, CredentialKind, MessageDetail, MessageSummary, NewAccount,
        RecipientDetail, TimelineEvent,
    },
    backup::Backups,
    certificate::{CertificatePlan, CertificateSource, Certificates, Certified, ServedCertificate},
    configuration::ConfigurationControl,
    dispatch::{Config as Dispatching, Dispatcher},
    identity::{Actor, AuditEntry, Directory, Identity},
    insight::LogBuffer,
    keys::Keys,
    operate::{
        BudgetRecord, BudgetStore as _, LimitRecord, LimitStore as _, NewPolicy, NewSuppressions,
        Operations, PolicyStore as _, Reason, SuppressionStore as _,
    },
    outcomes::{Destination, OutcomeStore as _, OutcomeTarget, Outcomes, TargetHealth},
    personal_data::PersonalData,
    ports::{
        AcceptRequest, Accepted, BoxFuture, Clock, CommitPoint, OutboundMessage, SealedPayload,
        SendReport, SubmissionStore, TestStatus, TestStep, Transport, TransportKind,
    },
    runtime::{Manifest, Providers, Trial},
    settings::{SettingsControl, Startup, StartupChange, StartupSetting, StartupSource},
    storage::{Address, StorageControl},
    tenancy::Tenancy,
};
use mailculvert_crypto::{Keyring, NoEncryptedData, Secret, TokenKind};
use mailculvert_domain::{
    error::DomainError,
    id::*,
    outcome::OutcomeEvent,
    permission::{BuiltinRole, Principal, Scope, ScopeColumns},
    quota::{Budget, Limit, LimitOwner, Period, Provider, Purpose, Unit},
    routing::{AccountKind, PolicyDocument},
    rules::Name,
    state::*,
    submission::*,
};
use mailculvert_http::{Config, Intake, Services, router, serve};
use mailculvert_store::{
    BackupPlace, ConnectError, Db, Keeper, Mover, MoverConfig, ReadBody, Rotation, Store, sql::Arg,
};
use mailculvert_testkit::{
    MemoryPayloads, MemoryStore, ScriptedProviders, SeededEntropy, TestClock, fixture,
    oidc::ScriptedIdp,
};
use memory::{MemoryAdmin, PlainPasswords};
use reqwest::{Method, StatusCode, header::HeaderMap};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use url::Url;

pub const PASSWORD: &str = "correct horse battery";
/// Where the dashboard is for passkeys and links.
pub const ORIGIN: &str = "http://localhost:8080";

/// Every connection test passes.
pub struct PassingProviders;

struct PassingTransport;

impl Providers for PassingProviders {
    fn manifest(&self, _: &Provider, _: TransportKind) -> Option<&Manifest> {
        None
    }

    fn connect(
        &self,
        _: AccountId,
        _: i64,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        Box::pin(async { Ok(Arc::new(PassingTransport) as Arc<dyn Transport>) })
    }

    fn trial(
        &self,
        account: AccountId,
        version: i64,
        _: Trial,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        self.connect(account, version)
    }
}

impl Transport for PassingTransport {
    fn send<'a>(
        &'a self,
        _: OutboundMessage<'a>,
        _: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(async { unreachable!("only tests connections") })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async {
            vec![TestStep {
                name: "connect",
                status: TestStatus::Passed,
                detail: "Connected.".to_owned(),
                duration: Duration::from_millis(3),
            }]
        })
    }
}

/// The SQLite file of one site, removed at the end.
pub struct Folder(std::path::PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("site-{}-{next}", std::process::id());
        let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Site {
    /// What operators work on, and who may sign in. A real store, because its rules are in SQL.
    pub store: Store,
    pub db: Db,
    _folder: Folder,
    /// They work in the background of a gateway. A test runs them itself.
    pub jobs: (Mover, Keeper),
    pub address: SocketAddr,
    pub clock: Arc<TestClock>,
    pub keyring: Arc<Keyring>,
    pub admin: MemoryAdmin,
    /// Where submissions go. Separate from `admin`, which holds what the dashboard reads.
    pub mail: MemoryStore,
    pub providers: ScriptedProviders,
    pub identity: Arc<Identity>,
    pub directory: Directory,
    /// The only identity provider that can be reached.
    pub idp: Arc<ScriptedIdp>,
    pub changes: Changes,
    pub logs: Arc<LogBuffer>,
    /// Whether REST is an input.
    pub rest: Arc<AtomicBool>,
    pub told: Arc<inputs::Told>,
    pub outcomes: Arc<Outcomes>,
    pub stopping: CancellationToken,
    pub server: tokio::task::JoinHandle<()>,
}

pub fn site() -> impl Future<Output = Site> {
    site_with(|_| {}, None)
}

pub async fn site_with(change: impl FnOnce(&mut Config), intake: Option<Arc<dyn Intake>>) -> Site {
    let clock = Arc::new(TestClock::new(fixture::START));
    let admin = MemoryAdmin::default();
    let folder = Folder::new();
    let none = NoEncryptedData::attest(0).unwrap();
    let keyring = Arc::new(Keyring::create(&folder.0.join("keys"), none).unwrap());
    let changes = Changes::default();
    let payloads = MemoryPayloads::new(clock.clone());
    let mail = MemoryStore::new(payloads.clone());
    let manifest = ScriptedProviders::manifest();
    let providers = ScriptedProviders::new([(fixture::PROVIDER.parse().unwrap(), manifest)]);
    mail.put_account(fixture::account(1, 100).unwrap());
    let pool = vec![fixture::pool(1, &[1]).unwrap()];
    mail.put_policy(fixture::tenant(1), fixture::policy(1, pool).unwrap());
    let dispatcher = Dispatcher::new(
        Arc::new(mail.clone()),
        payloads,
        providers.clone(),
        clock.clone(),
        Arc::new(SeededEntropy::new(3)),
        Dispatching {
            hostname: "mx.example.com".parse().unwrap(),
            instance: InstanceId::new(fixture::START, [1; 10]),
            lease: Duration::from_secs(60),
            settings: fixture::settings(4),
            poll: Duration::from_secs(1),
        },
    );
    let dispatcher = dispatcher.unwrap();
    let db = Db::sqlite(&folder.0.join("site.db")).await.unwrap();
    db.migrate(fixture::START).await.unwrap();
    let installation = InstallationId::new(fixture::START, [1; 10]);
    db.found(installation).await.unwrap();
    let entropy = Arc::new(SeededEntropy::new(6));
    let store = Store::open(db.clone(), keyring.clone(), entropy);
    let store = store.await.unwrap();
    let origin = Url::parse(ORIGIN).unwrap();
    let identity = Identity::new(
        Arc::new(store.clone()),
        keyring.clone(),
        Arc::new(PlainPasswords::default()),
        clock.clone(),
        Arc::new(SeededEntropy::new(1)),
    );
    let identity = Arc::new(identity.with_passkeys(&origin));
    let idp = ScriptedIdp::new("https://id.example.com", clock.clone());
    let directory = || {
        Directory::new(
            Arc::new(store.clone()),
            identity.clone(),
            idp.clone(),
            changes.clone(),
            origin.clone(),
        )
    };
    let own = directory();
    let instance = InstanceId::new(fixture::START, [1; 10]);
    let target = folder.0.join("target.db");
    let bodies: ReadBody = Arc::new(|_| Box::pin(async { Ok(None) }));
    let mover = Mover::new(
        store.clone(),
        instance,
        Address::Url(Secret::new("postgres://db.example.com/mail".to_owned())),
        true,
        Arc::new(move |_| {
            let target = target.clone();
            Box::pin(async move {
                let opened = Db::sqlite(&target).await;
                opened.map_err(|_| ConnectError::new("not a database"))
            })
        }),
        bodies.clone(),
        clock.clone(),
        MoverConfig {
            poll: Duration::from_millis(10),
            lease: Duration::from_secs(30),
            refresh: Duration::from_secs(300),
            drain: Duration::from_secs(5),
            settings: Default::default(),
        },
    );
    let place = BackupPlace {
        directory: folder.0.clone(),
        bodies,
        has_room: Arc::new(|| true),
    };
    let keeper = Keeper::new(store.clone(), instance, place, clock.clone());
    let rotation = Rotation::new(store.clone(), instance, true, clock.clone());
    let jobs = (mover.clone(), keeper.clone());
    let mut config = Config::new("mx.example.com".parse().unwrap());
    change(&mut config);
    let stopping = CancellationToken::new();
    let logs = Arc::new(LogBuffer::default());
    let directory_of_site = folder.0.clone();
    let metrics = insight::metrics(&store, directory_of_site, clock.clone(), stopping.clone());
    let inputs = inputs::inputs(&store, clock.clone());
    let (told, outcomes) = (inputs.told.clone(), inputs.outcomes.clone());
    let rest = inputs.rest.clone();
    let services = Services {
        sources: inputs.sources,
        webhooks: inputs.webhooks,
        alerts: inputs.alerts,
        outcomes: inputs.outcomes,
        rest: inputs.rest,
        insights: insight::insights(&store, logs.clone(), changes.clone()),
        metrics: metrics.await,
        receiver: Arc::new(insight::Receiver),
        identity: identity.clone(),
        directory: directory(),
        admin: Administration::new(
            Arc::new(admin.clone()),
            keyring.clone(),
            Arc::new(PassingProviders),
            Arc::new(SeededEntropy::new(4)),
            changes.clone(),
        ),
        tenancy: Tenancy::new(
            Arc::new(store.clone()),
            Arc::new(PassingProviders),
            Arc::new(SeededEntropy::new(11)),
            changes.clone(),
        ),
        operations: Operations::new(
            Arc::new(store.clone()),
            dispatcher.clone(),
            Arc::new(SeededEntropy::new(7)),
            changes.clone(),
        ),
        credentials: CredentialAccess::new(Arc::new(admin.clone()), keyring.clone(), clock.clone()),
        storage: StorageControl::new(Arc::new(mover), Arc::new(SeededEntropy::new(8))),
        backups: Backups::new(Arc::new(keeper), Arc::new(SeededEntropy::new(9))),
        certificates: Certificates::new(
            Arc::new(store.clone()),
            Arc::new(Showing),
            Arc::new(SeededEntropy::new(12)),
            true,
        ),
        keys: Keys::new(
            keyring.clone(),
            Arc::new(rotation),
            Arc::new(SeededEntropy::new(10)),
        ),
        settings: SettingsControl::new(
            Arc::new(store.clone()),
            startup(),
            Arc::new(SeededEntropy::new(13)),
        ),
        configuration: ConfigurationControl::new(
            Arc::new(store.clone()),
            dispatcher.clone(),
            Arc::new(SeededEntropy::new(14)),
        ),
        personal_data: PersonalData::new(Arc::new(store.clone()), Arc::new(SeededEntropy::new(15))),
        intake: intake.unwrap_or_else(|| Arc::new(dispatcher)),
        clock: clock.clone(),
        entropy: Arc::new(SeededEntropy::new(5)),
    };
    let plan = CertificatePlan {
        directory: "https://ca.example.com/dir".to_owned(),
        names: vec!["mx.example.com".to_owned()],
    };
    let adopted = store.adopt_certificate_plan(&plan, fixture::START);
    adopted.await.unwrap();
    let router = router(config.clone(), services, stopping.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let grace = Duration::from_secs(2);
    let server = tokio::spawn(serve(
        listener,
        None,
        router,
        config,
        stopping.clone(),
        grace,
    ));
    Site {
        store,
        db,
        _folder: folder,
        jobs,
        directory: own,
        idp,
        address,
        clock: clock.clone(),
        identity,
        keyring: keyring.clone(),
        admin: admin.clone(),
        mail,
        providers,
        changes,
        logs,
        rest,
        told,
        outcomes,
        stopping,
        server,
    }
}

/// What the gateway claims to be started with.
fn startup() -> Startup {
    let setting = |key, value: Option<&str>, source, change| StartupSetting {
        key,
        value: value.map(str::to_owned),
        source,
        change,
    };
    let listen = StartupChange::RestartAndPorts;
    Startup {
        settings: vec![
            setting(
                "http_listen",
                Some("0.0.0.0:8080"),
                StartupSource::Default,
                listen,
            ),
            setting(
                "workers",
                Some("4"),
                StartupSource::Variable,
                StartupChange::Restart,
            ),
            setting(
                "backup_dir",
                None,
                StartupSource::Default,
                StartupChange::Restart,
            ),
        ],
        workers: Some(4),
        disk_reserve_mb: None,
    }
}

/// The certificate that the gateway claims to use.
struct Showing;

impl Certified for Showing {
    fn served(&self) -> ServedCertificate {
        ServedCertificate {
            source: CertificateSource::Generated,
            names: vec!["localhost".to_owned()],
            issued_at: Some(fixture::START),
            expires_at: Some(fixture::START.plus(Duration::from_secs(90 * 86_400))),
        }
    }
}

/// What a browser sends: a cookie, the CSRF token and its origin.
#[derive(Clone)]
pub struct Browser {
    pub http: reqwest::Client,
    pub base: String,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub origin: Option<String>,
    pub bearer: Option<String>,
}

#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
}

impl Reply {
    #[track_caller]
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("no JSON: {self:?}"))
    }

    pub fn header(&self, name: &str) -> &str {
        let value = self.headers.get(name);
        value.map_or("", |value| value.to_str().unwrap())
    }

    #[track_caller]
    pub fn is(self, status: u16) -> Self {
        assert_eq!(self.status.as_u16(), status, "{}", self.text);
        self
    }

    /// An RFC 9457 problem with every member of the contract.
    #[track_caller]
    pub fn problem(self, status: u16, code: &str) -> Self {
        let reply = self.is(status);
        assert_eq!(reply.header("content-type"), "application/problem+json");
        let problem = reply.json();
        assert_eq!(problem["code"], code, "{problem}");
        assert_eq!(problem["status"], status);
        assert_eq!(problem["request_id"], reply.header("x-request-id"));
        assert_eq!(problem["type"], format!("urn:mailculvert:problem:{code}"));
        for text in ["title", "detail"] {
            assert!(!problem[text].as_str().unwrap().is_empty());
        }
        assert!(problem["retryable"].is_boolean() && problem["errors"].is_array());
        reply
    }

    /// The paths of the fields that a problem complains about.
    pub fn paths(&self) -> Vec<String> {
        let problem = self.json();
        let errors = problem["errors"].as_array().unwrap().iter();
        errors
            .map(|error| error["path"].as_str().unwrap().to_owned())
            .collect()
    }

    fn cookie(&self) -> Option<String> {
        let set = self.headers.get("set-cookie")?.to_str().unwrap();
        Some(set.split(';').next().unwrap().to_owned())
    }
}

impl Browser {
    pub fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        for (name, value) in [
            ("cookie", &self.cookie),
            ("x-csrf-token", &self.csrf),
            ("origin", &self.origin),
        ] {
            if let Some(value) = value {
                request = request.header(name, value);
            }
        }
        if let Some(key) = &self.bearer {
            request = request.bearer_auth(key);
        }
        request
    }

    pub async fn send(&self, request: reqwest::RequestBuilder) -> Reply {
        let response = request.send().await.unwrap();
        Reply {
            status: response.status(),
            headers: response.headers().clone(),
            text: response.text().await.unwrap(),
        }
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Reply {
        let request = self.request(method, path);
        let request = match body {
            Some(body) => request.json(body),
            None => request,
        };
        self.send(request).await
    }

    pub async fn get(&self, path: &str) -> Reply {
        self.call(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Reply {
        self.call(Method::POST, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Reply {
        self.call(Method::DELETE, path, None).await
    }

    /// Signs in and remembers cookie and CSRF token, like the dashboard.
    pub async fn sign_in(&mut self, email: &str) {
        let body = json!({ "email": email, "password": PASSWORD });
        let reply = self.post("/api/v1/session", &body).await.is(200);
        self.remember(&reply);
    }

    pub fn remember(&mut self, reply: &Reply) {
        self.cookie = reply.cookie();
        self.csrf = Some(reply.json()["csrf_token"].as_str().unwrap().to_owned());
    }
}

pub fn workspace(n: u8) -> Scope {
    Scope::Workspace {
        workspace: fixture::tenant(n).workspace,
    }
}

pub fn project(n: u8) -> Scope {
    Scope::Project {
        workspace: fixture::tenant(n).workspace,
        project: fixture::tenant(n).project,
    }
}

pub fn message_id(n: u8) -> MessageId {
    MessageId::new(fixture::START, [n; 10])
}

pub fn credential_id(n: u8) -> CredentialId {
    CredentialId::new(fixture::START, [n; 10])
}

pub fn replay_id(n: u8) -> MessageId {
    MessageId::new(fixture::START, [n + 100; 10])
}

pub fn policy_id(n: u8) -> PolicyId {
    PolicyId::new(fixture::START, [n; 10])
}

pub fn limit_id(n: u8) -> LimitId {
    LimitId::new(fixture::START, [n; 10])
}

pub fn budget_id(n: u8) -> LimitId {
    LimitId::new(fixture::START, [100 + n; 10])
}

pub fn target_id(n: u8) -> OutcomeTargetId {
    OutcomeTargetId::new(fixture::START, [n; 10])
}

pub fn suppression_id(n: u8) -> SuppressionId {
    SuppressionId::new(fixture::START, [n; 10])
}

/// Not the user `n` of [`Site::user`].
pub fn member_id(n: u8) -> UserId {
    UserId::new(fixture::START, [n + 200; 10])
}

pub fn grant_id(n: u8) -> GrantId {
    GrantId::new(fixture::START, [n + 200; 10])
}

pub fn role_id(n: u8) -> RoleId {
    RoleId::new(fixture::START, [n; 10])
}

pub fn invitation_id(n: u8) -> InvitationId {
    InvitationId::new(fixture::START, [n; 10])
}

pub fn service_account_id(n: u8) -> ServiceAccountId {
    ServiceAccountId::new(fixture::START, [n; 10])
}

pub fn service_token_id(n: u8) -> ServiceTokenId {
    ServiceTokenId::new(fixture::START, [n; 10])
}

pub fn provider_id(n: u8) -> IdentityProviderId {
    IdentityProviderId::new(fixture::START, [n; 10])
}

/// Sends everything through account `n`.
pub fn policy_document(n: u8) -> PolicyDocument {
    let pool = vec![fixture::pool(n, &[n]).unwrap()];
    fixture::policy(n, pool).unwrap().into()
}

/// Identifiers that no test names.
fn random() -> [u8; 10] {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let mut bytes = [250; 10];
    bytes[..4].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    bytes
}

fn fixture_entry() -> AuditEntry {
    AuditEntry {
        id: AuditId::new(fixture::START, random()),
        at: fixture::START,
        actor: Actor::Console,
        scope: Scope::Instance,
        action: "fixture",
        resource: String::new(),
        before: None,
        after: None,
        source: None,
        request: None,
    }
}

impl Site {
    pub fn browser(&self) -> Browser {
        let base = format!("http://{}", self.address);
        Browser {
            http: reqwest::Client::new(),
            origin: Some(base.clone()),
            base,
            cookie: None,
            csrf: None,
            bearer: None,
        }
    }

    /// A signed-in user with one grant. `expires` is in seconds from the start of the test.
    pub async fn user(
        &self,
        n: u8,
        role: BuiltinRole,
        scope: Scope,
        expires: Option<u64>,
    ) -> Browser {
        let email = format!("user{n}@example.com");
        let end = expires.map(|s| fixture::START.plus(Duration::from_secs(s)));
        let id = UserId::new(fixture::START, [n; 10]);
        // Users without any audit entry would mean that the entries were removed.
        self.store.record(vec![fixture_entry()]).await.unwrap();
        let place = ScopeColumns::from(scope);
        if let Some(workspace) = place.workspace {
            self.found_workspace(workspace).await;
            if let Some(project) = place.project {
                self.found_project(workspace, project).await;
            }
        }
        let new = "INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, 'User', ?, 0)";
        let hash = format!("plain:{PASSWORD}");
        self.sql(
            new,
            &[id.into(), email.as_str().into(), hash.as_str().into()],
        )
        .await;
        let new = "INSERT INTO role_grants (id, principal_kind, principal_id, role, workspace_id, project_id,
                     granted_by, created_at, expires_at) VALUES (?, 'user', ?, ?, ?, ?, 'console', 0, ?)";
        let grant = GrantId::new(fixture::START, [n; 10]);
        self.sql(
            new,
            &[
                grant.into(),
                id.into(),
                role.as_str().into(),
                place.workspace.into(),
                place.project.into(),
                end.into(),
            ],
        )
        .await;
        let mut browser = self.browser();
        browser.sign_in(&email).await;
        browser
    }

    /// Puts one of everything into workspace, project and production environment `n`. Its names
    /// contain `canary-<n>`.
    pub fn furnish(&self, n: u8) {
        let tenant = fixture::tenant(n);
        let canary = format!("canary-{n}");
        self.admin.add_project(tenant, &canary);
        let account = Account {
            id: fixture::account_id(n),
            workspace: Some(tenant.workspace),
            provider: "smtp".parse().unwrap(),
            kind: AccountKind::Live,
            name: canary.clone(),
            state: AccountState::Enabled,
            breaker: BreakerState::Closed,
            settings: json!({ "host": canary }),
            secrets_set: vec!["password".to_owned()],
            senders: vec![(fixture::identity().unwrap(), Some(fixture::START))],
            max_concurrency: 5,
            cost: None,
            version: 1,
            last_event_at: None,
        };
        let recipient = RecipientDetail {
            id: RecipientId::new(fixture::START, [n; 10]),
            address: format!("{canary}@example.net").parse().unwrap(),
            state: RecipientState::ProviderAccepted,
            reason: None,
            smtp_code: Some(250),
            enhanced_code: Some("2.0.0".to_owned()),
            updated_at: fixture::START,
        };
        let message = MessageDetail {
            summary: MessageSummary {
                id: message_id(n),
                submission_id: SubmissionId::new(fixture::START, [n; 10]),
                parent_message_id: None,
                tenant,
                class: MessageClass::Transactional,
                state: MessageState::ProviderAccepted,
                ingress: "smtp".to_owned(),
                sender: EnvelopeSender::Mailbox("app@example.com".parse().unwrap()),
                recipients_preview: vec![recipient.address.clone()],
                recipient_count: 1,
                size_bytes: 1234,
                created_at: fixture::START,
                expires_at: fixture::START.plus(Duration::from_secs(3600)),
                finished_at: Some(fixture::START),
            },
            recipients: vec![recipient],
            request_id: RequestId::new(fixture::START, [n; 10]),
            external_message_id: None,
        };
        let event = TimelineEvent {
            id: EventId::new(fixture::START, [n; 10]),
            at: fixture::START,
            kind: "accepted".to_owned(),
            recipient_id: None,
            attempt_id: None,
            account_name: None,
            detail: json!({ "recipients": 1, "size": 1234 }),
        };
        let attempt = AttemptRecord {
            id: AttemptId::new(fixture::START, [n; 10]),
            ordinal: 1,
            account_id: account.id,
            account_name: canary,
            phase: AttemptPhase::Finished,
            outcome: Some(AttemptOutcome::Accepted),
            upstream_id: Some("upstream".to_owned()),
            smtp_code: Some(250),
            enhanced_code: None,
            error: None,
            started_at: fixture::START,
            finished_at: Some(fixture::START),
            policy_id: PolicyId::new(fixture::START, [n; 10]),
            policy_version: 1,
            decision: json!({ "route": { "kind": "send", "selected": {
                "account": account.id, "pools": [fixture::pool_id(n)], "on": null }, "fallbacks": [] },
                "exclusions": [], "scores": [] }),
        };
        let mut rows = self.admin.rows();
        rows.accounts.insert(account.id, account);
        rows.timeline.insert(message_id(n), vec![event]);
        rows.attempts.insert(message_id(n), vec![attempt]);
        rows.messages.insert(message_id(n), message);
        drop(rows);
        self.api_key(n, n, |_| {});
    }

    /// Where its database file is.
    pub fn directory_path(&self) -> &std::path::Path {
        &self._folder.0
    }

    /// Runs one statement on the store of the operators.
    pub async fn sql(&self, sql: &'static str, arguments: &[Arg<'_>]) {
        let mut tx = self.db.begin().await.unwrap();
        tx.execute(sql, arguments).await.unwrap();
        tx.commit().await.unwrap();
    }

    /// A workspace, if it is new, and its project in the store of the operators.
    pub async fn found(&self, tenant: TenantScope) {
        self.found_workspace(tenant.workspace).await;
        self.found_project(tenant.workspace, tenant.project).await;
    }

    async fn found_workspace(&self, workspace: WorkspaceId) {
        let new = "INSERT INTO workspaces (id, name, created_at) SELECT ?, 'w', 0
                   WHERE NOT EXISTS (SELECT 1 FROM workspaces WHERE id = ?)";
        self.sql(new, &[workspace.into(), workspace.into()]).await;
    }

    async fn found_project(&self, workspace: WorkspaceId, project: ProjectId) {
        let new = "INSERT INTO projects (id, workspace_id, name, created_at) SELECT ?, ?, ?, 0
                   WHERE NOT EXISTS (SELECT 1 FROM projects WHERE id = ?)";
        let project = Arg::from(project);
        self.sql(
            new,
            &[project.clone(), workspace.into(), project.clone(), project],
        )
        .await;
    }

    /// The column `value` of every row that a query finds.
    pub async fn texts(&self, sql: &'static str) -> Vec<String> {
        let mut tx = self.db.read().await.unwrap();
        let rows = tx.rows(sql, &[]).await.unwrap();
        rows.iter()
            .map(|row| row.text("value").unwrap().to_owned())
            .collect()
    }

    /// Puts into workspace `n` who can work there: a member, a custom role, an invitation, a service
    /// account with a grant and a token, and beside them an identity provider. Texts contain `canary-<n>`.
    pub async fn populate(&self, n: u8) {
        // As in `user`.
        self.store.record(vec![fixture_entry()]).await.unwrap();
        let workspace = fixture::tenant(n).workspace;
        self.found_workspace(workspace).await;
        let canary = format!("canary-{n}");
        let (name, workspace) = (|| Arg::from(canary.as_str()), || Arg::from(workspace));
        let email = format!("{canary}@example.com");
        let later = fixture::START.plus(Duration::from_secs(86_400));
        let (member, account) = (member_id(n), service_account_id(n));
        self.sql(
            "INSERT INTO users (id, email, display_name, created_at) VALUES (?, ?, ?, 0)",
            &[member.into(), email.as_str().into(), name()],
        )
        .await;
        self.sql(
            "INSERT INTO service_accounts (id, workspace_id, name, created_at) VALUES (?, ?, ?, 0)",
            &[account.into(), workspace(), name()],
        )
        .await;
        let grants: [(&str, GrantId, Arg<'_>); 2] = [
            (
                "user",
                GrantId::new(fixture::START, random()),
                member.into(),
            ),
            ("service_account", grant_id(n), account.into()),
        ];
        for (kind, grant, principal) in grants {
            self.sql(
                "INSERT INTO role_grants (id, principal_kind, principal_id, role, workspace_id, granted_by, created_at)
                 VALUES (?, ?, ?, 'viewer', ?, 'console', 0)",
                &[grant.into(), kind.into(), principal, workspace()],
            )
            .await;
        }
        self.sql(
            "INSERT INTO custom_roles (id, workspace_id, name, permissions, version)
             VALUES (?, ?, ?, '[\"message.read\"]', 1)",
            &[role_id(n).into(), workspace(), name()],
        )
        .await;
        self.sql(
            "INSERT INTO invitations (id, lookup, verifier, email, role, workspace_id, invited_by, created_at, expires_at)
             VALUES (?, ?, x'00', ?, 'viewer', ?, ?, 0, ?)",
            &[
                invitation_id(n).into(),
                name(),
                email.as_str().into(),
                workspace(),
                member.into(),
                later.into(),
            ],
        )
        .await;
        self.sql(
            "INSERT INTO service_account_tokens (id, service_account_id, name, lookup, verifier, allowed_networks,
               created_at, expires_at) VALUES (?, ?, ?, ?, x'00', '[]', 0, ?)",
            &[
                service_token_id(n).into(),
                account.into(),
                name(),
                name(),
                later.into(),
            ],
        )
        .await;
        self.sql(
            "INSERT INTO identity_providers (id, name, issuer, client_id, groups_claim, domains, rules,
               satisfies_second_factor, allow_internal, enabled, version, created_at)
             VALUES (?, 'Company', 'https://id.example.com', 'mailculvert', 'groups', '[]', '[]', 0, 0, 1, 1, 0)",
            &[provider_id(n).into()],
        )
        .await;
    }

    /// Puts into tenant `n` what operators work on: an account, a bound policy, a waiting message, a
    /// replay, a limit of the project and a suppression. Texts contain `canary-<n>`.
    pub async fn equip(&self, n: u8) {
        let tenant = fixture::tenant(n);
        let canary = format!("canary-{n}");
        self.found(tenant).await;
        let audit = fixture_entry;
        let name = || Name::try_from(canary.clone()).unwrap();
        let account = NewAccount {
            id: fixture::account_id(n),
            workspace: Some(tenant.workspace),
            provider: "smtp".parse().unwrap(),
            kind: AccountKind::Live,
            name: name(),
            settings: json!({}),
            secrets: Vec::new(),
            senders: vec![AccountSender {
                pattern: "@example.com".parse().unwrap(),
                method: "declared",
                verified_at: Some(fixture::START),
            }],
            max_concurrency: 5,
            created_at: fixture::START,
        };
        self.store.create_account(account, audit()).await.unwrap();
        let policy = NewPolicy {
            id: policy_id(n),
            workspace: tenant.workspace,
            name: name(),
            document: policy_document(n),
            created_by: canary.clone(),
            now: fixture::START,
        };
        self.store.create_policy(policy, audit()).await.unwrap();
        self.sql(
            "INSERT INTO policy_bindings (project_id, environment, policy_id) VALUES (?, 'production', ?)",
            &[tenant.project.into(), policy_id(n).into()],
        )
        .await;
        self.sql(
            "INSERT INTO credentials (id, workspace_id, project_id, environment, kind, name, lookup, verifier,
               allowed_senders, allow_null_sender, allowed_classes, allowed_networks, delivery_mode, created_by,
               created_at)
             VALUES (?, ?, ?, ?, 'smtp', ?, ?, X'', '[\"@example.com\"]', 0, '[\"transactional\"]', '[]', 'durable',
               ?, 0)",
            &[
                credential_id(n).into(),
                tenant.workspace.into(),
                tenant.project.into(),
                tenant.environment.as_str().into(),
                canary.as_str().into(),
                canary.as_str().into(),
                canary.as_str().into(),
            ],
        )
        .await;
        for (message, parent) in [(message_id(n), None), (replay_id(n), Some(message_id(n)))] {
            self.waiting(n, message, parent).await;
        }
        let owner = LimitOwner::Project(tenant.project);
        let limit = LimitRecord {
            limit: Limit::new(limit_id(n), owner, Unit::Messages, 10, Period::Hour).unwrap(),
            purpose: Purpose::Cap,
            scope: project(n),
            follows_provider: false,
            version: 1,
        };
        self.store.create_limit(limit, audit()).await.unwrap();
        let month = Period::Month {
            zone: "UTC".parse().unwrap(),
            day: 1.try_into().unwrap(),
            at: "00:00".parse().unwrap(),
        };
        let terms = Budget {
            currency: "USD".parse().unwrap(),
            stops: Vec::new(),
        };
        let owner = LimitOwner::Project(tenant.project);
        let budget = BudgetRecord {
            limit: Limit::budget(budget_id(n), owner, 10, month, terms).unwrap(),
            scope: project(n),
            counted_from: fixture::START,
            version: 1,
        };
        let created = self.store.create_budget(budget, 0, fixture::START, audit());
        created.await.unwrap();
        let suppressions = NewSuppressions {
            workspace: tenant.workspace,
            project: Some(tenant.project),
            addresses: vec![(
                suppression_id(n),
                format!("{canary}@example.net").parse().unwrap(),
            )],
            reason: Reason::parse(&canary).unwrap(),
            expires_at: None,
            now: fixture::START,
        };
        let added = self.store.add_suppressions(suppressions, audit());
        added.await.unwrap();
        let target = OutcomeTarget {
            id: target_id(n),
            tenant,
            destination: Destination::Mail {
                from: "app@example.com".parse().unwrap(),
                to: format!("{canary}@example.com").parse().unwrap(),
            },
            events: [OutcomeEvent::Failed].into(),
            enabled: true,
            shows_addresses: false,
            set_up_by: Principal::User(member_id(n)),
            verified_at: None,
            version: 1,
            health: TargetHealth::default(),
        };
        let created = self.store.create_target(target, fixture::START, audit());
        created.await.unwrap();
    }

    async fn waiting(&self, n: u8, message: MessageId, parent: Option<MessageId>) {
        let now = fixture::START;
        let parts = SubmissionParts {
            version: ContractVersion::V1,
            tenant: fixture::tenant(n),
            origin: Origin::Smtp {
                credential: credential_id(n),
            },
            sender: "app@example.com".to_owned().try_into().unwrap(),
            recipients: vec!["ann@example.net".parse().unwrap()].try_into().unwrap(),
            class: MessageClass::Transactional,
            mode: DeliveryMode::Durable,
            received_at: now,
            send_at: None,
            expires_at: None,
            idempotency_key: None,
            content: Content::RawMime(RawContent {
                body: BodyRef {
                    sha256: [1; 32],
                    size: 9,
                },
                authors: "app@example.com".parse::<EmailAddress>().unwrap().into(),
            }),
        };
        let request = AcceptRequest {
            submission_id: SubmissionId::new(now, random()),
            message_id: message,
            job_id: JobId::new(now, random()),
            recipient_ids: vec![RecipientId::new(now, random())],
            request_id: RequestId::new(now, random()),
            external_request_id: None,
            external_message_id: None,
            smtp_session_id: None,
            client: None,
            parent_message_id: parent,
            submission: parts.try_into().unwrap(),
            payload: SealedPayload {
                id: PayloadId::new(now, random()),
                inline: Some(b"sealed".as_slice().into()),
                wrapped_key: b"key".as_slice().into(),
                key_version: 1,
                ciphertext_sha256: [2; 32],
                plain_size: 9,
            },
            fingerprint: [3; 32],
            idempotency_expires_at: now,
            lease: None,
        };
        let accepted = SubmissionStore::accept(&self.store, request).await;
        assert!(matches!(accepted, Ok(Accepted::Created { .. })));
    }

    /// Credential `n` for tenant `t`; the return value is its secret.
    pub fn api_key(&self, n: u8, t: u8, change: impl FnOnce(&mut Credential)) -> String {
        let issued = self.keyring.issue_token(TokenKind::ApiKey).unwrap();
        let mut credential = Credential {
            id: credential_id(n),
            tenant: fixture::tenant(t),
            kind: CredentialKind::Api,
            name: format!("canary-{n}"),
            lookup: issued.lookup,
            allowed_senders: vec!["@example.com".parse().unwrap()],
            null_sender: false,
            allowed_classes: MessageClass::ALL.to_vec(),
            allowed_networks: Vec::new(),
            delivery_mode: DeliveryMode::Durable,
            created_at: self.clock.now(),
            expires_at: None,
            revoked_at: None,
            previous_expires_at: None,
        };
        change(&mut credential);
        let row = (credential, issued.verifier.to_vec());
        self.admin.rows().credentials.insert(row.0.id, row);
        issued.token.expose().clone()
    }

    pub fn application(&self, key: String) -> Browser {
        Browser {
            origin: None,
            bearer: Some(key),
            ..self.browser()
        }
    }
}

/// A service account with a role on workspace 1, set up by an administrator over the API.
pub async fn service(
    site: &Site,
    owner: &Browser,
    role: BuiltinRole,
    networks: &[&str],
) -> Browser {
    site.found(fixture::tenant(1)).await;
    let place = fixture::tenant(1).workspace;
    let body = json!({ "workspace_id": place, "name": "Robot" });
    let account = owner.post("/api/v1/service-accounts", &body).await;
    let account = account.is(201).json()["id"].clone();
    let body = json!({ "principal_id": account, "role": role.as_str(), "workspace_id": place });
    owner.post("/api/v1/grants", &body).await.is(201);
    let end = site.clock.now().plus(Duration::from_secs(86_400));
    let end = jiff::Timestamp::from_microsecond(end.as_micros()).unwrap();
    let body =
        json!({ "name": "token", "allowed_networks": networks, "expires_at": end.to_string() });
    let path = format!(
        "/api/v1/service-accounts/{}/tokens",
        account.as_str().unwrap()
    );
    let issued = owner.post(&path, &body).await.is(201).json();
    site.application(issued["secret"].as_str().unwrap().to_owned())
}
