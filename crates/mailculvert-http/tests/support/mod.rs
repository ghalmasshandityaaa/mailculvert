//! A complete site behind a real socket: the real use cases, the real submit facade, and stores in memory.
#![allow(dead_code, reason = "each test file uses a part of it")]

#[path = "../../../mailculvert-app/tests/memory/mod.rs"]
pub mod memory;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use mailculvert_app::{
    admin::{
        Account, Administration, AttemptRecord, Changes, Credential, CredentialAccess,
        CredentialKind, MessageDetail, MessageSummary, RecipientDetail, TimelineEvent,
    },
    dispatch::{Config as Dispatching, Dispatcher},
    identity::Identity,
    ports::{
        BoxFuture, Clock, CommitPoint, OutboundMessage, SendReport, TestStatus, TestStep,
        Transport, TransportKind,
    },
    runtime::{Manifest, Providers},
};
use mailculvert_crypto::{Keyring, TokenKind};
use mailculvert_domain::{
    error::DomainError,
    id::*,
    permission::{BuiltinRole, Scope},
    quota::Provider,
    routing::AccountKind,
    state::*,
    submission::*,
};
use mailculvert_http::{Config, Intake, Services, router, serve};
use mailculvert_testkit::{
    MemoryPayloads, MemoryStore, ScriptedProviders, SeededEntropy, TestClock, fixture,
};
use memory::{MemoryAdmin, PlainPasswords, keyring};
use reqwest::{Method, StatusCode, header::HeaderMap};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

pub const PASSWORD: &str = "correct horse battery";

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

pub struct Site {
    pub address: SocketAddr,
    pub clock: Arc<TestClock>,
    pub keyring: Arc<Keyring>,
    pub admin: MemoryAdmin,
    /// Where submissions go. Separate from `admin`, which holds what the dashboard reads.
    pub mail: MemoryStore,
    pub providers: ScriptedProviders,
    pub identity: Arc<Identity>,
    pub changes: Changes,
    pub stopping: CancellationToken,
    pub server: tokio::task::JoinHandle<()>,
}

pub fn site() -> impl Future<Output = Site> {
    site_with(|_| {}, None)
}

pub async fn site_with(change: impl FnOnce(&mut Config), intake: Option<Arc<dyn Intake>>) -> Site {
    let clock = Arc::new(TestClock::new(fixture::START));
    let admin = MemoryAdmin::default();
    let keyring = keyring();
    let changes = Changes::default();
    let identity = |seed| {
        Identity::new(
            Arc::new(admin.clone()),
            keyring.clone(),
            Arc::new(PlainPasswords::default()),
            clock.clone(),
            Arc::new(SeededEntropy::new(seed)),
        )
    };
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
            workers: 4,
            poll: Duration::from_secs(1),
        },
    );
    let mut config = Config::new("mx.example.com".parse().unwrap());
    change(&mut config);
    let services = Services {
        identity: identity(1),
        admin: Administration::new(
            Arc::new(admin.clone()),
            keyring.clone(),
            Arc::new(PassingProviders),
            Arc::new(SeededEntropy::new(4)),
            changes.clone(),
        ),
        credentials: CredentialAccess::new(Arc::new(admin.clone()), keyring.clone(), clock.clone()),
        intake: intake.unwrap_or_else(|| Arc::new(dispatcher.unwrap())),
        clock: clock.clone(),
        entropy: Arc::new(SeededEntropy::new(5)),
    };
    let stopping = CancellationToken::new();
    let router = router(config, services, stopping.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let grace = Duration::from_secs(2);
    let server = tokio::spawn(serve(listener, router, stopping.clone(), grace));
    Site {
        address,
        clock: clock.clone(),
        identity: Arc::new(identity(2)),
        keyring: keyring.clone(),
        admin: admin.clone(),
        mail,
        providers,
        changes,
        stopping,
        server,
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
        self.admin.add_user(id, &email, PASSWORD, role, scope, end);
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
            senders: vec![("@example.com".parse().unwrap(), Some(fixture::START))],
            max_concurrency: 5,
            version: 1,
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
            allowed_classes: MessageClass::ALL.to_vec(),
            allowed_networks: Vec::new(),
            delivery_mode: DeliveryMode::Durable,
            created_at: self.clock.now(),
            expires_at: None,
            revoked_at: None,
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
