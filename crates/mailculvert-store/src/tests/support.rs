//! Databases, identifiers and requests for the tests.

use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use bytes::Bytes;
use mailculvert_app::{
    admin::{
        AccountSender, AccountStateChange, AdminStore as _, Credential, CredentialKind, NewAccount,
        NewCredential,
    },
    identity::{Actor, AuditEntry, FirstAdministratorRows, LoginEvent, NewSession, NewUser},
    operate::{NewSuppressions, Reason, SuppressionStore as _},
    ports::{
        AcceptRequest, Accepted, ClaimRequest, ClaimedJob, DispatchStore as _, Entropy, Lease,
        LeaseRequest, PrepareAttempt, Prepared, RecipientSettlement, SealedPayload, SettleAttempt,
        SubmissionStore as _,
    },
};
use mailculvert_crypto::{Keyring, NoEncryptedData, Secret};
use mailculvert_domain::{
    id::*,
    permission::{Principal, Scope},
    quota::{Charge, ChargeBasis, ChargingRule, Limit, LimitOwner, Load, Period, Settlement, Unit},
    routing::{
        AccountKind, AttemptLimits, Decision, Member, Policy, PolicyDraft, Pool, Route, Step,
        Strategy, Target,
    },
    rules::{Action, Evaluation, Name},
    state::{AccountState, AttemptOutcome, RecipientOutcome, RecipientState},
    submission::*,
    time::Timestamp,
};

use crate::{
    Db, Store,
    dialect::{Arg, Row, args},
};

pub const NOW: Timestamp = Timestamp::from_micros(1_800_000_000_000_000);
pub const INSTANCE: &[Scope] = &[Scope::Instance];
pub const CHARGING: ChargingRule = ChargingRule {
    basis: ChargeBasis::PerRecipient,
    rejected: Charge::Free,
    failed: Charge::Free,
};

pub const fn at(seconds: i64) -> Timestamp {
    Timestamp::from_micros(NOW.as_micros() + seconds * 1_000_000)
}

pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn fill(&self, bytes: &mut [u8]) {
        aws_lc_rs::rand::fill(bytes).unwrap();
    }
}

fn random() -> [u8; 10] {
    let mut bytes = [0; 10];
    SystemEntropy.fill(&mut bytes);
    bytes
}

macro_rules! new_id {
    ($type:ty) => {
        <$type>::new(
            $crate::tests::support::NOW,
            $crate::tests::support::random_bytes(),
        )
    };
}
pub(crate) use new_id;

pub fn random_bytes() -> [u8; 10] {
    random()
}

/// A keyring of its own. Its directory is not needed again, because the tests do not change the keys.
pub fn keyring() -> Arc<Keyring> {
    let directory = Directory::new();
    Arc::new(
        Keyring::create(
            &directory.path().join("keys"),
            NoEncryptedData::attest(0).unwrap(),
        )
        .unwrap(),
    )
}

/// Any audit entry.
pub fn entry(action: &'static str) -> AuditEntry {
    AuditEntry {
        id: new_id!(AuditId),
        at: NOW,
        actor: Actor::Console,
        scope: Scope::Instance,
        action,
        resource: "resource".to_owned(),
        before: None,
        after: Some(serde_json::json!({ "version": 1 })),
        source: Some([192, 0, 2, 1].into()),
        request: None,
    }
}

// Databases ------------------------------------------------------------------------------

/// Below the build directory, because /tmp may be held in memory. Removed at the end.
pub struct Directory(PathBuf);

impl Directory {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let executable = std::env::current_exe().unwrap();
        let name = format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = executable
            .parent()
            .unwrap()
            .join("store-test-data")
            .join(name);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub enum Backend {
    Sqlite(Directory),
    #[cfg(feature = "containers")]
    Postgres {
        url: String,
        admin: sqlx::PgPool,
        _container: testcontainers::ContainerAsync<testcontainers_modules::postgres::Postgres>,
    },
    #[cfg(feature = "containers")]
    MySql {
        url: String,
        admin: sqlx::MySqlPool,
        _container: testcontainers::ContainerAsync<testcontainers_modules::mysql::Mysql>,
    },
}

/// One empty database that can be opened several times.
pub struct Database<'a> {
    backend: &'a Backend,
    name: String,
}

impl Backend {
    pub fn sqlite() -> Self {
        Self::Sqlite(Directory::new())
    }

    pub const fn is_sqlite(&self) -> bool {
        matches!(self, Self::Sqlite(_))
    }

    #[cfg(feature = "containers")]
    pub async fn postgres() -> Self {
        use testcontainers::{ImageExt as _, runners::AsyncRunner as _};
        let container = testcontainers_modules::postgres::Postgres::default()
            .with_tag("18")
            // Several cases run at a time, each with pools of its own.
            .with_cmd(["-c", "fsync=off", "-c", "max_connections=400"])
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let url = format!("postgres://postgres:postgres@127.0.0.1:{port}");
        let admin = sqlx::PgPool::connect(&format!("{url}/postgres"))
            .await
            .unwrap();
        Self::Postgres {
            url,
            admin,
            _container: container,
        }
    }

    #[cfg(feature = "containers")]
    pub async fn mysql() -> Self {
        use testcontainers::{ImageExt as _, runners::AsyncRunner as _};
        let container = testcontainers_modules::mysql::Mysql::default()
            .with_tag("8.4")
            // Creating the schema syncs hundreds of times. No test here is about a crash of MySQL.
            .with_cmd([
                "--skip-log-bin",
                "--innodb-flush-log-at-trx-commit=0",
                "--innodb-flush-method=nosync",
                "--innodb-doublewrite=OFF",
                "--max-connections=400",
            ])
            .with_startup_timeout(std::time::Duration::from_secs(180))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(3306).await.unwrap();
        let url = format!("mysql://root@127.0.0.1:{port}");
        let admin = sqlx::MySqlPool::connect(&format!("{url}/test"))
            .await
            .unwrap();
        Self::MySql {
            url,
            admin,
            _container: container,
        }
    }

    pub async fn empty(&self) -> Database<'_> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("case_{}", NEXT.fetch_add(1, Ordering::Relaxed));
        #[cfg(feature = "containers")]
        let create = sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"));
        match self {
            Self::Sqlite(_) => {}
            #[cfg(feature = "containers")]
            Self::Postgres { admin, .. } => {
                sqlx::raw_sql(create).execute(admin).await.unwrap();
            }
            #[cfg(feature = "containers")]
            Self::MySql { admin, .. } => {
                sqlx::raw_sql(create).execute(admin).await.unwrap();
            }
        }
        Database {
            backend: self,
            name,
        }
    }
}

impl Database<'_> {
    /// For [`super::custody::connect`].
    pub fn url(&self) -> String {
        let name = &self.name;
        match self.backend {
            Backend::Sqlite(directory) => {
                format!("sqlite://{}", directory.path().join(name).display())
            }
            #[cfg(feature = "containers")]
            Backend::Postgres { url, .. } | Backend::MySql { url, .. } => format!("{url}/{name}"),
        }
    }

    pub async fn connect(&self) -> Db {
        let name = &self.name;
        match self.backend {
            Backend::Sqlite(directory) => Db::sqlite(&directory.path().join(name)).await.unwrap(),
            #[cfg(feature = "containers")]
            Backend::Postgres { url, .. } => {
                Db::postgres(&format!("{url}/{name}"), 12).await.unwrap()
            }
            #[cfg(feature = "containers")]
            Backend::MySql { url, .. } => Db::mysql(&format!("{url}/{name}"), 12).await.unwrap(),
        }
    }
}

pub async fn open(db: Db, keyring: &Arc<Keyring>) -> Store {
    Store::open(db, keyring.clone(), Arc::new(SystemEntropy))
        .await
        .unwrap()
}

/// For rows that no port writes.
pub async fn exec(store: &Store, sql: &'static str, args: &[Arg<'_>]) {
    let mut tx = store.db.begin().await.unwrap();
    tx.execute(sql, args).await.unwrap();
    tx.commit().await.unwrap();
}

// A small installation -------------------------------------------------------------------

/// One workspace with one project, a credential, an enabled account and a bound policy.
#[derive(Clone)]
pub struct Site {
    pub store: Store,
    pub tenant: TenantScope,
    pub credential: CredentialId,
    pub account: AccountId,
    pub policy: PolicyId,
    pub pool: PoolId,
}

pub async fn site(backend: &Backend) -> Site {
    let db = backend.empty().await.connect().await;
    db.migrate(NOW).await.unwrap();
    add_site(&open(db, &keyring()).await).await
}

/// Another workspace in the same database.
pub async fn add_site(store: &Store) -> Site {
    let tenant = TenantScope {
        workspace: new_id!(WorkspaceId),
        project: new_id!(ProjectId),
        environment: Environment::Production,
    };
    add_workspace(store, tenant.workspace).await;
    add_project(store, tenant).await;
    let site = Site {
        store: store.clone(),
        tenant,
        credential: add_credential(store, tenant).await,
        account: add_account(store, Some(tenant.workspace), None).await,
        policy: new_id!(PolicyId),
        pool: new_id!(PoolId),
    };
    site.add_policy().await;
    site
}

pub async fn add_workspace(store: &Store, id: WorkspaceId) {
    let sql = "INSERT INTO workspaces (id, name, created_at) VALUES (?, 'workspace', 0)";
    exec(store, sql, &args![id]).await;
}

pub async fn add_project(store: &Store, tenant: TenantScope) {
    let sql = "INSERT INTO projects (id, workspace_id, name, created_at) VALUES (?, ?, ?, 0)";
    let name = tenant.project.to_string();
    exec(store, sql, &args![tenant.project, tenant.workspace, name]).await;
}

pub fn new_credential(tenant: TenantScope) -> NewCredential {
    let id = new_id!(CredentialId);
    NewCredential {
        record: Credential {
            id,
            tenant,
            kind: CredentialKind::Smtp,
            name: "credential".to_owned(),
            lookup: format!("lookup-{id}"),
            allowed_senders: vec!["@sender.example".parse().unwrap()],
            null_sender: false,
            allowed_classes: MessageClass::ALL.to_vec(),
            allowed_networks: vec!["192.0.2.0/24".parse().unwrap()],
            delivery_mode: DeliveryMode::Durable,
            created_at: NOW,
            expires_at: Some(at(1_000_000)),
            revoked_at: None,
            previous_expires_at: None,
        },
        verifier: [7; 32],
        created_by: Principal::User(new_id!(UserId)),
    }
}

pub async fn add_credential(store: &Store, tenant: TenantScope) -> CredentialId {
    let new = new_credential(tenant);
    let id = new.record.id;
    let created = store.create_credential(new, entry("credential.create"));
    created.await.unwrap();
    id
}

pub fn new_account(workspace: Option<WorkspaceId>) -> NewAccount {
    NewAccount {
        id: new_id!(AccountId),
        workspace,
        provider: "smtp".parse().unwrap(),
        kind: AccountKind::Live,
        name: "account".to_owned().try_into().unwrap(),
        settings: serde_json::json!({ "host": "smtp.example" }),
        secrets: vec![("password", Secret::new("correct horse".to_owned()))],
        senders: vec![AccountSender {
            pattern: "@sender.example".parse().unwrap(),
            method: "declared",
            verified_at: Some(NOW),
        }],
        max_concurrency: 4,
        created_at: NOW,
    }
}

pub fn state_change(id: AccountId, version: i64, state: AccountState) -> AccountStateChange {
    AccountStateChange {
        scope: Scope::Instance,
        id,
        version,
        state,
        acknowledge_last: false,
        policies: Vec::new(),
        now: NOW,
    }
}

/// An enabled account. Its version is 3.
pub async fn add_account(
    store: &Store,
    workspace: Option<WorkspaceId>,
    group: Option<QuotaGroupId>,
) -> AccountId {
    let new = new_account(workspace);
    let id = new.id;
    let created = store.create_account(new, entry("account.create"));
    created.await.unwrap();
    for (version, state) in [(1, AccountState::Tested), (2, AccountState::Enabled)] {
        let change = state_change(id, version, state);
        let changed = store.change_account_state(change, entry("account.state"));
        changed.await.unwrap();
    }
    if let Some(group) = group {
        let sql = "UPDATE accounts SET quota_group_id = ? WHERE id = ?";
        exec(store, sql, &args![group, id]).await;
    }
    id
}
pub const ACCOUNT_VERSION: i64 = 3;

pub async fn add_limit(
    store: &Store,
    owner: LimitOwner,
    unit: Unit,
    cap: u64,
    period: Period,
) -> LimitId {
    let id = new_id!(LimitId);
    let (kind, period) = (owner.kind(), serde_json::to_string(&period).unwrap());
    exec(
        store,
        "INSERT INTO quota_limits (id, owner_kind, owner_id, purpose, unit, cap, period, lock_seq, version)
         VALUES (?, ?, ?, 'cap', ?, ?, ?, 0, 1)",
        &args![id, kind, owner.id(), unit.as_str(), cap as i64, period],
    )
    .await;
    id
}

pub fn lease_until(seconds: i64) -> LeaseRequest {
    LeaseRequest {
        owner: new_id!(InstanceId),
        until: at(seconds),
    }
}

impl Site {
    /// Sends everything through the account of the site.
    async fn add_policy(&self) {
        let policy = Policy::try_from(self.draft()).unwrap();
        let document = serde_json::to_string(&policy).unwrap();
        exec(
            &self.store,
            "INSERT INTO routing_policies (id, workspace_id, name, active_version, edit) VALUES (?, ?, 'policy', 1, 1)",
            &args![self.policy, self.tenant.workspace],
        )
        .await;
        exec(
            &self.store,
            "INSERT INTO routing_policy_versions (policy_id, version, document, created_by, created_at)
             VALUES (?, 1, ?, 'console', 0)",
            &args![self.policy, document],
        )
        .await;
        let environment = self.tenant.environment.as_str();
        exec(
            &self.store,
            "INSERT INTO policy_bindings (project_id, environment, policy_id) VALUES (?, ?, ?)",
            &args![self.tenant.project, environment, self.policy],
        )
        .await;
    }

    pub fn draft(&self) -> PolicyDraft {
        PolicyDraft {
            id: self.policy,
            version: NonZeroU32::MIN,
            rules: Vec::new(),
            default: Action::UsePool(self.pool),
            pools: vec![Pool {
                id: self.pool,
                name: "pool".to_owned().try_into().unwrap(),
                strategy: Strategy::Priority,
                members: vec![Member {
                    target: Target::Account(self.account),
                    weight: 1,
                    priority: 0,
                    cost: None,
                }],
                fallback: Vec::new(),
            }],
            limits: AttemptLimits {
                max_attempts: NonZeroU32::new(5),
                max_elapsed_seconds: NonZeroU32::new(3600),
                cooldown_seconds: 60,
            },
            sampling: Default::default(),
        }
    }

    pub fn parts(&self, recipients: usize) -> SubmissionParts {
        let recipients: Vec<EmailAddress> = (0..recipients)
            .map(|i| format!("person{i}@recipient.example").parse().unwrap())
            .collect();
        SubmissionParts {
            version: ContractVersion::V1,
            tenant: self.tenant,
            origin: Origin::Smtp {
                credential: self.credential,
            },
            sender: "app@sender.example".to_owned().try_into().unwrap(),
            recipients: recipients.try_into().unwrap(),
            class: MessageClass::Transactional,
            mode: DeliveryMode::Durable,
            received_at: NOW,
            send_at: None,
            expires_at: None,
            idempotency_key: None,
            content: Content::RawMime(RawContent {
                body: BodyRef {
                    sha256: [1; 32],
                    size: 900,
                },
                authors: "app@sender.example".parse::<EmailAddress>().unwrap().into(),
            }),
        }
    }

    pub async fn accept(&self, request: AcceptRequest) -> Accepted {
        self.store.accept(request).await.unwrap()
    }

    /// Accepts a message with this many recipients.
    pub async fn submit(&self, recipients: usize) -> MessageId {
        let request = request(self.parts(recipients));
        let id = request.message_id;
        assert!(matches!(
            self.accept(request).await,
            Accepted::Created { job: None }
        ));
        id
    }

    /// Accepts a message whose job is leased from the start.
    pub async fn submit_leased(&self, recipients: usize) -> ClaimedJob {
        let mut request = request(self.parts(recipients));
        request.lease = Some(lease_until(60));
        match self.accept(request).await {
            Accepted::Created { job: Some(job) } => *job,
            other => panic!("not created with a lease: {other:?}"),
        }
    }

    pub async fn claim(&self, now: Timestamp, count: u32) -> Vec<ClaimedJob> {
        let request = ClaimRequest {
            lease: LeaseRequest {
                owner: new_id!(InstanceId),
                until: now.plus(std::time::Duration::from_secs(60)),
            },
            now,
            quota: vec![(MessageClass::Transactional, count)],
        };
        self.store.claim(request).await.unwrap()
    }

    pub fn decision(&self, account: AccountId) -> Decision {
        Decision {
            policy: self.policy,
            policy_version: NonZeroU32::MIN,
            recipients: vec![0],
            rule: Evaluation::default(),
            route: Route::Send {
                selected: Step {
                    account,
                    pools: vec![self.pool],
                    on: None,
                },
                fallbacks: Vec::new(),
            },
            exploration: None,
            exclusions: Vec::new(),
            scores: Vec::new(),
            cursors: Default::default(),
        }
    }

    pub async fn prepare(
        &self,
        lease: Lease,
        account: AccountId,
        recipients: &[RecipientId],
        now: Timestamp,
    ) -> Result<(AttemptId, Prepared), mailculvert_app::ports::LeaseError> {
        let attempt = AttemptId::new(now, random());
        let decision = self.decision(account);
        let prepared = self
            .store
            .prepare_attempt(PrepareAttempt {
                lease,
                attempt,
                account,
                account_version: ACCOUNT_VERSION,
                decision: &decision,
                recipients,
                load: Load {
                    recipients: recipients.len() as u32,
                    bytes: 900,
                    price: None,
                },
                charging: CHARGING,
                reports_delivery: true,
                now,
            })
            .await?;
        Ok((attempt, prepared))
    }

    /// Prepares with the site's account and expects room in every limit.
    pub async fn start(&self, job: &ClaimedJob, now: Timestamp) -> Started {
        let recipients: Vec<RecipientId> = pending(job);
        let (attempt, prepared) = self
            .prepare(job.lease, self.account, &recipients, now)
            .await
            .unwrap();
        let Prepared::Ready { reserved } = prepared else {
            panic!("not ready: {prepared:?}");
        };
        Started {
            lease: job.lease,
            attempt,
            recipients,
            reserved,
        }
    }

    pub async fn rows(
        &self,
        sql: impl Into<std::borrow::Cow<'static, str>>,
        args: &[Arg<'_>],
    ) -> Vec<Row> {
        self.store
            .db
            .read()
            .await
            .unwrap()
            .rows(sql, args)
            .await
            .unwrap()
    }

    pub async fn count(&self, table: &str) -> i64 {
        let sql = format!("SELECT COUNT(*) AS n FROM {table}");
        self.rows(sql, &[]).await[0].int("n").unwrap()
    }

    pub async fn run(&self, sql: &'static str, args: &[Arg<'_>]) {
        exec(&self.store, sql, args).await;
    }

    /// Consumed and reserved units of a limit, over all its buckets.
    pub async fn usage(&self, limit: LimitId) -> (i64, i64) {
        let sql = "SELECT consumed, reserved FROM quota_buckets WHERE limit_id = ?";
        let rows = self.rows(sql, &args![limit]).await;
        let numbers = rows
            .iter()
            .map(|row| (row.int("consumed").unwrap(), row.int("reserved").unwrap()));
        numbers.fold((0, 0), |sum, row| (sum.0 + row.0, sum.1 + row.1))
    }

    /// Everything a worker can change, for proving that nothing did.
    pub async fn dump(&self) -> Vec<String> {
        let tables = [
            (
                "jobs",
                "id state reason lease_owner requested_order",
                "run_at attempt_count fence lease_expires_at first_attempt_at",
            ),
            ("messages", "id state", "finished_at"),
            (
                "recipients",
                "id state reason enhanced_code accepted_attempt_id",
                "smtp_code updated_at",
            ),
            (
                "attempts",
                "id phase outcome upstream_id error",
                "ordinal committing_at finished_at",
            ),
            (
                "attempt_recipients",
                "attempt_id recipient_id outcome",
                "smtp_code",
            ),
            ("quota_buckets", "limit_id", "bucket_at consumed reserved"),
            ("quota_reservations", "id state", "amount consumed"),
            ("message_events", "id kind detail", "at"),
            ("outbox", "id body", "created_at"),
            (
                "recipient_events",
                "id provider_event_id recipient_id kind",
                "waiting_until",
            ),
            ("suppressions", "id project_key reason", "expires_at"),
        ];
        let mut dump = Vec::new();
        for (table, texts, numbers) in tables {
            for row in self.rows(format!("SELECT * FROM {table}"), &[]).await {
                let texts = texts
                    .split(' ')
                    .map(|c| format!("{:?}", row.opt_text(c).unwrap()));
                let numbers = numbers
                    .split(' ')
                    .map(|c| format!("{:?}", row.opt_int(c).unwrap()));
                let line: Vec<String> = texts.chain(numbers).collect();
                dump.push(format!("{table} {}", line.join(" ")));
            }
        }
        dump.sort();
        dump
    }

    /// Buckets must hold exactly what the reservations say.
    pub async fn assert_quota_sums(&self) {
        let buckets = "SELECT limit_id, bucket_at, consumed, reserved FROM quota_buckets
                       WHERE consumed <> 0 OR reserved <> 0 ORDER BY limit_id, bucket_at";
        let reservations = "SELECT * FROM (
                              SELECT limit_id, bucket_at, CAST(SUM(consumed) AS {INT}) AS consumed,
                                CAST(SUM(CASE WHEN state = 'reserved' THEN amount ELSE 0 END) AS {INT}) AS reserved
                              FROM quota_reservations GROUP BY limit_id, bucket_at) q
                            WHERE consumed <> 0 OR reserved <> 0 ORDER BY limit_id, bucket_at";
        let read = async |sql: &'static str| {
            let rows = self.rows(sql, &[]).await;
            let numbers = rows.iter().map(|row| {
                (
                    row.text("limit_id").unwrap().to_owned(),
                    row.int("bucket_at").unwrap(),
                    row.int("consumed").unwrap(),
                    row.int("reserved").unwrap(),
                )
            });
            numbers.collect::<Vec<_>>()
        };
        assert_eq!(read(buckets).await, read(reservations).await);
    }

    pub async fn job(&self, message: MessageId) -> (String, i64, i64) {
        let rows = self
            .rows(
                "SELECT state, run_at, attempt_count FROM jobs WHERE message_id = ?",
                &[message.into()],
            )
            .await;
        let row = &rows[0];
        (
            row.text("state").unwrap().to_owned(),
            row.int("run_at").unwrap(),
            row.int("attempt_count").unwrap(),
        )
    }

    /// The address of a stored recipient.
    pub async fn address(&self, recipient: RecipientId) -> EmailAddress {
        let sql =
            "SELECT m.id AS message_id, m.workspace_id, m.project_id, m.envelope_enc, r.position
                   FROM recipients r JOIN messages m ON m.id = r.message_id WHERE r.id = ?";
        let row = &self.rows(sql, &args![recipient]).await[0];
        let message = row.parse("message_id").unwrap();
        let submission = self.store.open_envelope(row, message).unwrap();
        let position = usize::try_from(row.int("position").unwrap()).unwrap();
        submission.parts().recipients.as_slice()[position].clone()
    }

    /// For the project of the site.
    pub async fn suppress(&self, address: &EmailAddress) {
        let new = NewSuppressions {
            workspace: self.tenant.workspace,
            project: Some(self.tenant.project),
            addresses: vec![(new_id!(SuppressionId), address.clone())],
            reason: Reason::parse("test").unwrap(),
            expires_at: None,
            now: NOW,
        };
        let added = self
            .store
            .add_suppressions(new, entry("suppression.create"));
        assert_eq!(added.await.unwrap().len(), 1);
    }

    pub async fn recipient_states(&self, message: MessageId) -> Vec<RecipientState> {
        let rows = self
            .rows(
                "SELECT state FROM recipients WHERE message_id = ? ORDER BY position",
                &[message.into()],
            )
            .await;
        rows.iter().map(|row| row.parse("state").unwrap()).collect()
    }
}

pub fn pending(job: &ClaimedJob) -> Vec<RecipientId> {
    let pending = job.recipients.iter().filter(|r| r.state.is_pending());
    pending.map(|r| r.id).collect()
}

/// An attempt that has its reservation.
pub struct Started {
    pub lease: Lease,
    pub attempt: AttemptId,
    pub recipients: Vec<RecipientId>,
    pub reserved: Vec<(Limit, u64)>,
}

impl Started {
    /// One outcome per recipient.
    pub fn settlement(&self, outcomes: &[RecipientOutcome], now: Timestamp) -> SettleAttempt {
        assert_eq!(outcomes.len(), self.recipients.len());
        let outcome = AttemptOutcome::summarize(outcomes).unwrap();
        let failed = outcomes.iter().filter(|o| o.is_retryable()).count() as u32;
        let rejected = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    RecipientOutcome::PermanentRejection | RecipientOutcome::PolicyDenied
                )
            })
            .count() as u32;
        let refused = mailculvert_domain::quota::Refused {
            rejected,
            failed,
            of: outcomes.len() as u32,
        };
        let quota: Vec<(LimitId, Settlement)> = self
            .reserved
            .iter()
            .map(|(limit, amount)| {
                (
                    limit.id(),
                    limit.settle(*amount, outcome, refused, CHARGING),
                )
            })
            .collect();
        SettleAttempt {
            lease: self.lease,
            attempt: self.attempt,
            outcome,
            quota,
            recipients: self
                .recipients
                .iter()
                .zip(outcomes)
                .map(|(id, outcome)| RecipientSettlement {
                    id: *id,
                    outcome: *outcome,
                    state: RecipientState::Sending,
                    reply: Some(reply(*outcome)),
                })
                .collect(),
            upstream_id: Some(format!("upstream-{}", self.attempt)),
            reply: Some(reply(outcomes[0])),
            now,
        }
    }
}

fn reply(outcome: RecipientOutcome) -> mailculvert_app::ports::Reply {
    let (code, enhanced) = match outcome {
        RecipientOutcome::Accepted => (250, "2.0.0"),
        RecipientOutcome::PermanentRejection => (550, "5.1.1"),
        _ => (451, "4.3.0"),
    };
    mailculvert_app::ports::Reply {
        code,
        enhanced: Some(enhanced.to_owned()),
        text: "text from the provider".to_owned(),
    }
}

pub fn request(parts: SubmissionParts) -> AcceptRequest {
    let recipients = parts.recipients.as_slice().len();
    AcceptRequest {
        submission_id: new_id!(SubmissionId),
        message_id: new_id!(MessageId),
        job_id: new_id!(JobId),
        recipient_ids: (0..recipients).map(|_| new_id!(RecipientId)).collect(),
        request_id: new_id!(RequestId),
        external_request_id: None,
        external_message_id: Some("<1@client.example>".to_owned()),
        smtp_session_id: Some(new_id!(SmtpSessionId)),
        client: Some([192, 0, 2, 1].into()),
        parent_message_id: None,
        submission: parts.try_into().unwrap(),
        payload: SealedPayload {
            id: new_id!(PayloadId),
            inline: Some(Bytes::from_static(b"sealed body")),
            wrapped_key: Bytes::from_static(b"wrapped key"),
            key_version: 1,
            ciphertext_sha256: [2; 32],
            plain_size: 900,
        },
        fingerprint: [3; 32],
        idempotency_expires_at: at(86_400),
        lease: None,
    }
}

/// Everything the first administrator number `n` needs, for the setup code `lookup`.
pub fn new_first_administrator(n: u8) -> FirstAdministratorRows {
    let user = new_id!(UserId);
    let named = |text: &str| Name::try_from(text.to_owned()).unwrap();
    FirstAdministratorRows {
        code: "lookup".to_owned(),
        user: NewUser {
            id: user,
            email: format!("admin{n}@example.com"),
            display_name: named("Admin"),
            password_hash: Some("hash".to_owned()),
        },
        grant: new_id!(GrantId),
        workspace: (new_id!(WorkspaceId), named("Default")),
        project: (new_id!(ProjectId), named("Default")),
        session: NewSession {
            id: new_id!(SessionId),
            user,
            verifier: [1; 32],
            csrf_verifier: [2; 32],
            created_at: NOW,
            expires_at: at(3600),
            source: [192, 0, 2, 1].into(),
            user_agent: "test".to_owned(),
            second_factor: false,
        },
        login: LoginEvent {
            id: new_id!(EventId),
            user: Some(user),
            at: NOW,
            method: "setup",
            succeeded: true,
            source: [192, 0, 2, 1].into(),
        },
        audit: entry("setup.complete"),
    }
}
