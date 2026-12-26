//! One tenant, scripted accounts and as many dispatchers as a test wants.
#![allow(dead_code, reason = "each test file uses a part of it")]

use std::{sync::Arc, time::Duration};

use mailculvert_app::{
    admin::ChangeError,
    dispatch::{Config, Dispatcher},
    identity::{Actor, AuditEntry},
    operate::{
        MessageControl as _, OrderOutcome, ReplayIds, ReplayOrder, Replayed, ResolveUnknown,
    },
    ports::{AccountRecord, Clock},
    runtime::Manifest,
    submit::{Body, Envelope, Structured, SubmitError, Submitted},
};
use mailculvert_domain::{
    id::{AuditId, InstanceId, JobId, MessageId, RecipientId, RequestId, SubmissionId},
    permission::{Resource, Scope},
    replay::ReplayTerms,
    routing::{Feature, Pool},
    state::{DuplicateRiskAcknowledged, JobState, OperatorOrder, UnknownResolution},
    submission::{HeaderMailbox, Headers, MessageClass},
    time::Timestamp,
};
use mailculvert_testkit::{
    JobView, MemoryPayloads, MemoryStore, ScriptedProviders, SeededEntropy, TestClock, fixture,
};

pub type TestDispatcher = Dispatcher<MemoryStore, MemoryPayloads, ScriptedProviders>;

pub const LEASE: Duration = Duration::from_secs(60);
pub const BODY: &[u8] = b"Subject: test\r\n\r\nHello\r\n";

pub struct World {
    pub clock: Arc<TestClock>,
    pub store: MemoryStore,
    pub payloads: MemoryPayloads,
    pub providers: ScriptedProviders,
    /// Takes the submissions, and is not started by itself.
    pub front: Arc<TestDispatcher>,
}

impl World {
    /// Every account allows 100 attempts at a time. They are tried in list order.
    pub fn new(accounts: &[u8]) -> Self {
        Self::with(accounts, |_| {})
    }

    pub fn with(accounts: &[u8], change: impl Fn(&mut Manifest)) -> Self {
        let mut manifest = ScriptedProviders::manifest();
        change(&mut manifest);
        let mut json_manifest = manifest.clone();
        json_manifest.features.remove(&Feature::RawMime);
        let clock = Arc::new(TestClock::new(fixture::START));
        let payloads = MemoryPayloads::new(clock.clone());
        let store = MemoryStore::new(payloads.clone());
        let providers = ScriptedProviders::new([
            (fixture::PROVIDER.parse().unwrap(), manifest),
            (fixture::JSON_PROVIDER.parse().unwrap(), json_manifest),
        ]);
        for account in accounts {
            store.put_account(fixture::account(*account, 100).unwrap());
        }
        let front = dispatcher(&store, &payloads, &providers, &clock, 1, 8);
        let world = Self {
            clock,
            store,
            payloads,
            providers,
            front,
        };
        world.route(vec![fixture::pool(1, accounts).unwrap()]);
        world
    }

    pub fn route(&self, pools: Vec<Pool>) {
        let policy = fixture::policy(1, pools).unwrap();
        self.store.put_policy(fixture::tenant(1), policy);
    }

    /// An account whose provider takes JSON fields and no MIME.
    pub fn json_account(&self, n: u8) {
        let mut account = fixture::account(n, 100).unwrap();
        account.provider = fixture::JSON_PROVIDER.parse().unwrap();
        self.account(account);
    }

    pub fn account(&self, account: AccountRecord) {
        self.store.put_account(account);
    }

    /// Another process on the same store.
    pub fn instance(&self, n: u8, workers: usize) -> Arc<TestDispatcher> {
        dispatcher(
            &self.store,
            &self.payloads,
            &self.providers,
            &self.clock,
            n,
            workers,
        )
    }

    /// Starts the dispatcher that also takes the submissions.
    pub fn start(&self) {
        tokio::spawn(Arc::clone(&self.front).run());
    }

    pub async fn send(&self, class: MessageClass, recipients: &[&str]) -> MessageId {
        let envelope = fixture::envelope(class, recipients).unwrap();
        self.send_as(1, envelope).await
    }

    /// Text and HTML, to recipients that are all named in `To`.
    pub async fn send_structured(&self, recipients: &[&str]) -> MessageId {
        let envelope = fixture::envelope(MessageClass::Transactional, recipients).unwrap();
        let message = structured(recipients);
        match self.submit_structured(envelope, message).await.unwrap() {
            Submitted::Created { message, .. } => message,
            other => panic!("not created: {other:?}"),
        }
    }

    pub async fn submit_structured(
        &self,
        envelope: Envelope,
        message: Structured<'_>,
    ) -> Result<Submitted, SubmitError> {
        let submitter = fixture::submitter(fixture::tenant(1)).unwrap();
        self.front
            .submit_structured(submitter, envelope, message)
            .await
    }

    pub async fn send_as(&self, tenant: u8, envelope: Envelope) -> MessageId {
        match self.submit(tenant, envelope).await {
            Submitted::Created { message, .. } => message,
            other => panic!("not created: {other:?}"),
        }
    }

    pub async fn submit(&self, tenant: u8, envelope: Envelope) -> Submitted {
        let submitter = fixture::submitter(fixture::tenant(tenant)).unwrap();
        let draft = self.front.submit(submitter, envelope, b"").await;
        let mut draft = draft.unwrap_or_else(|error| panic!("refused: {error}"));
        draft.write(BODY).await.unwrap();
        draft
            .finish(fixture::scan("app@example.com").unwrap())
            .await
            .unwrap()
    }

    /// Submits through a process of its own, for a test that has stopped the first one.
    pub async fn send_through_store(&self, class: MessageClass, to: &str) -> MessageId {
        let other = Self {
            clock: self.clock.clone(),
            store: self.store.clone(),
            payloads: self.payloads.clone(),
            providers: self.providers.clone(),
            front: self.instance(9, 2),
        };
        other.send(class, &[to]).await
    }

    pub fn job(&self, message: MessageId) -> JobView {
        self.store.job(message).unwrap()
    }

    /// Lets paused time run until `done`. The bound only ends a test that hangs.
    pub async fn until(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        let start = tokio::time::Instant::now();
        while !done(self) {
            assert!(
                start.elapsed() < Duration::from_secs(7 * 24 * 3600),
                "never happened: {what}; jobs: {:#?}",
                self.store.jobs()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits until the job is no longer queued or leased and returns it.
    pub async fn settled(&self, message: MessageId) -> JobView {
        use JobState::{Leased, Queued, Scheduled};
        self.until("the job leaves the worker", |world| {
            !matches!(world.job(message).state, Leased | Queued | Scheduled)
        })
        .await;
        self.job(message)
    }

    /// Waits until nothing will happen to the job any more by itself.
    pub async fn at_rest(&self, message: MessageId) -> JobView {
        self.until("the job ends or is held", |world| {
            let job = world.job(message);
            job.state.is_terminal() || job.state == JobState::Held
        })
        .await;
        self.job(message)
    }

    pub async fn order(
        &self,
        message: MessageId,
        order: OperatorOrder,
    ) -> Result<OrderOutcome, ChangeError> {
        let (scope, now) = (scope_of(message), self.clock.now());
        self.store.order(scope, message, order, now, audit()).await
    }

    pub async fn resolve(&self, message: MessageId, resend: bool) -> Result<JobState, ChangeError> {
        let request = ResolveUnknown {
            scope: scope_of(message),
            message,
            resolution: if resend {
                UnknownResolution::Resend(DuplicateRiskAcknowledged::confirmed_by_operator())
            } else {
                UnknownResolution::Accepted
            },
            now: self.clock.now(),
        };
        self.store.resolve(request, audit()).await
    }

    /// `n` makes the identifiers of the new message.
    pub async fn replay(
        &self,
        message: MessageId,
        n: u8,
        expires_at: Option<Timestamp>,
    ) -> Result<Replayed, ChangeError> {
        let now = self.clock.now();
        let recipients = self.job(message).recipients.len();
        let id = |i: u8| [n, i, 0, 0, 0, 0, 0, 0, 0, 0];
        let order = ReplayOrder {
            ids: ReplayIds {
                submission: SubmissionId::new(now, id(0)),
                message: MessageId::new(now, id(0)),
                job: JobId::new(now, id(0)),
                recipients: (0..recipients)
                    .map(|i| RecipientId::new(now, id(i as u8)))
                    .collect(),
            },
            request: RequestId::new(now, id(0)),
        };
        let terms = ReplayTerms {
            now,
            send_at: None,
            expires_at,
        };
        let scopes = [scope_of(message)];
        self.store
            .replay(&scopes, message, terms, order, audit())
            .await
    }

    pub fn deliveries(&self, address: &str) -> usize {
        let delivered = self.providers.delivered();
        let to = delivered.iter().flat_map(|d| &d.recipients);
        to.filter(|r| r.as_str() == address).count()
    }

    pub fn elapsed(&self) -> Duration {
        self.clock.now().since(fixture::START)
    }
}

fn scope_of(message: MessageId) -> Scope {
    Scope::Resource {
        tenant: fixture::tenant(1),
        resource: Resource::Message(message),
    }
}

pub fn audit() -> AuditEntry {
    AuditEntry {
        id: AuditId::new(fixture::START, [1; 10]),
        at: fixture::START,
        actor: Actor::Console,
        scope: Scope::Instance,
        action: "test",
        resource: String::new(),
        before: None,
        after: None,
        source: None,
        request: None,
    }
}

pub fn structured(to: &[&str]) -> Structured<'static> {
    let mailbox = |address: &str| HeaderMailbox {
        name: None,
        address: address.parse().unwrap(),
    };
    Structured {
        from: mailbox("app@example.com"),
        reply_to: vec![],
        to: to.iter().map(|to| mailbox(to)).collect(),
        cc: vec![],
        subject: "Größe".parse().unwrap(),
        headers: Headers::default(),
        body: Body::TextAndHtml {
            text: "Hello\n",
            html: "<p>Hello</p>",
        },
        attachments: vec![],
    }
}

fn dispatcher(
    store: &MemoryStore,
    payloads: &MemoryPayloads,
    providers: &ScriptedProviders,
    clock: &Arc<TestClock>,
    n: u8,
    workers: usize,
) -> Arc<TestDispatcher> {
    Dispatcher::new(
        Arc::new(store.clone()),
        payloads.clone(),
        providers.clone(),
        clock.clone(),
        Arc::new(SeededEntropy::new(u64::from(n))),
        Config {
            instance: InstanceId::new(fixture::START, [n; 10]),
            lease: LEASE,
            settings: fixture::settings(u32::try_from(workers).unwrap()),
            poll: Duration::from_secs(1),
            hostname: "mx.example.com".parse().unwrap(),
        },
    )
    .unwrap()
}
