//! Workspaces, projects, shared accounts, quota groups, and changes of accounts.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

use mailculvert_app::{
    admin::{AccountDraft, AdminStore as _, Changes, MessageFilter, NewAccount},
    identity::{Caller, Refusal, Session, Visit, right},
    ports::{
        Accepted, BoxFuture, CommitPoint, DispatchStore as _, JobOrder, OutboundMessage, Prepared,
        SendReport, StoreError, SubmissionStore as _, TestStatus, TestStep, Transport,
        TransportKind,
    },
    runtime::{Manifest, Providers, Trial},
    sources::SourceStore as _,
    tenancy::{
        AccountAccess, GroupDraft, Removal, SenderAccess, Tenancy, TenancyStore as _, WaitingMail,
    },
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::*,
    permission::{BuiltinRole, Scope},
    quota::{LimitOwner, Period, Provider, Unit},
    routing::{ExclusionReason, may_send_as},
    state::{AccountState, RecipientOutcome},
    submission::{EnvelopeSender, Environment, TenantScope},
};
use mailculvert_testkit::fixture;
use serde_json::{Value, json};
use tokio::task::JoinSet;

use super::{
    port::{Base, base},
    quota::race,
    sources,
    support::{
        Backend, INSTANCE, Site, SystemEntropy, add_account, add_limit, add_site, at, entry,
        new_account, pending, request, state_change,
    },
};
use crate::dialect::args;

/// Tests pass while the switch is on. Remembers which secrets were tried.
#[derive(Clone)]
struct Trials {
    pass: Arc<AtomicBool>,
    tried: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Providers for Trials {
    fn manifest(&self, _: &Provider, _: TransportKind) -> Option<&Manifest> {
        None
    }

    fn connect(
        &self,
        _: AccountId,
        _: i64,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        Box::pin(async { Err(ErrorCode::Internal.into()) })
    }

    fn trial(
        &self,
        _: AccountId,
        _: i64,
        trial: Trial,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        let secrets = trial.secrets.iter();
        let secrets = secrets.map(|(name, value)| format!("{name}={}", value.expose()));
        self.tried.lock().unwrap().push(secrets.collect());
        Box::pin(async { Ok(Arc::new(self.clone()) as Arc<dyn Transport>) })
    }
}

impl Transport for Trials {
    fn send<'a>(
        &'a self,
        _: OutboundMessage<'a>,
        _: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(async { unreachable!("only tests connections") })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        let status = if self.pass.load(Ordering::Relaxed) {
            TestStatus::Passed
        } else {
            TestStatus::Failed
        };
        Box::pin(async move {
            vec![TestStep {
                name: "sign_in",
                status,
                detail: "The server said so.".to_owned(),
                duration: std::time::Duration::ZERO,
            }]
        })
    }
}

struct World {
    base: Base,
    tenancy: Tenancy,
    trials: Trials,
    owner: Session,
    /// The only workspace, with one project, an account, a credential and a policy.
    site: Site,
}

async fn world(backend: &Backend) -> World {
    let base = base(backend).await;
    let trials = Trials {
        pass: Arc::new(AtomicBool::new(true)),
        tried: Arc::default(),
    };
    let tenancy = Tenancy::new(
        Arc::new(base.store.clone()),
        Arc::new(trials.clone()),
        Arc::new(SystemEntropy),
        Changes::default(),
    );
    let id = UserId::new(fixture::START, [1; 10]);
    let (role, email) = (BuiltinRole::SuperAdmin, "owner@example.com");
    base.add_user(id, email, "pw", role, Scope::Instance).await;
    let visit = Visit {
        request: RequestId::new(fixture::START, [1; 10]),
        source: [192, 0, 2, 1].into(),
        user_agent: String::new(),
    };
    let password = Secret::new("pw".to_owned());
    let owner = base.identity.sign_in(email, password, None, &visit).await;
    World {
        site: add_site(&base.store).await,
        owner: owner.unwrap().session,
        base,
        tenancy,
        trials,
    }
}

const ALL: &[Environment] = Environment::ALL;

fn project_scope(tenant: TenantScope) -> Scope {
    Scope::Project {
        workspace: tenant.workspace,
        project: tenant.project,
    }
}

impl World {
    fn caller(&self) -> &Caller {
        &self.owner.caller
    }

    /// Another workspace with one project.
    async fn found(&self, name: &str) -> TenantScope {
        let caller = self.caller();
        let proof = caller.authorize(right::SettingsManage, Scope::Instance);
        let workspace = self
            .tenancy
            .create_workspace(proof.unwrap(), name.to_owned());
        let workspace = workspace.await.unwrap().id;
        let proof = caller.authorize(right::ProjectManage, Scope::Workspace { workspace });
        let project = self
            .tenancy
            .create_project(proof.unwrap(), workspace, name.to_owned(), ALL);
        TenantScope {
            workspace,
            project: project.await.unwrap().id,
            environment: Environment::Production,
        }
    }

    async fn archive(&self, waiting: WaitingMail, acknowledge: bool) -> Result<(), Refusal> {
        let tenant = self.site.tenant;
        let proof = self
            .caller()
            .authorize(right::ProjectManage, project_scope(tenant));
        let archived =
            self.tenancy
                .archive_project(proof.unwrap(), tenant.project, waiting, acknowledge);
        archived.await.map(|project| {
            assert!(project.archived_at.is_some());
        })
    }

    async fn unarchive(&self) -> Result<(), Refusal> {
        let tenant = self.site.tenant;
        let proof = self
            .caller()
            .authorize(right::ProjectManage, project_scope(tenant));
        let opened = self
            .tenancy
            .unarchive_project(proof.unwrap(), tenant.project);
        opened.await.map(|project| {
            assert!(project.archived_at.is_none());
        })
    }

    async fn share(
        &self,
        id: AccountId,
        workspaces: &[WorkspaceId],
        acknowledge: bool,
    ) -> Result<AccountAccess, Refusal> {
        self.assign(id, workspaces, &[], acknowledge).await
    }

    async fn assign(
        &self,
        id: AccountId,
        workspaces: &[WorkspaceId],
        senders: &[(&str, WorkspaceId)],
        acknowledge: bool,
    ) -> Result<AccountAccess, Refusal> {
        let senders = senders.iter().map(|(pattern, workspace)| SenderAccess {
            pattern: pattern.parse().unwrap(),
            workspaces: vec![*workspace],
        });
        let version = self.site.store.account_access(id).await.unwrap();
        let access = AccountAccess {
            everybody: false,
            workspaces: workspaces.to_vec(),
            senders: senders.collect(),
            version: version.unwrap().version,
        };
        let proof = self
            .caller()
            .authorize(right::ProviderManage, Scope::Instance);
        self.tenancy
            .change_access(proof.unwrap(), id, access, acknowledge)
            .await
    }

    async fn group(&self, accounts: &[AccountId]) -> Result<QuotaGroupId, Refusal> {
        let proof = self.caller().authorize(right::QuotaManage, Scope::Instance);
        let draft = GroupDraft {
            name: "One organization".to_owned(),
            accounts: accounts.to_vec(),
        };
        let created = self.tenancy.create_group(proof.unwrap(), "smtp", draft);
        created.await.map(|group| group.id)
    }

    async fn edit(
        &self,
        id: AccountId,
        change: impl FnOnce(&mut AccountDraft),
    ) -> Result<mailculvert_app::admin::Account, Refusal> {
        let account = self
            .site
            .store
            .account(INSTANCE, id)
            .await
            .unwrap()
            .unwrap();
        let settings = account.settings.as_object().unwrap().clone();
        let mut draft = AccountDraft {
            provider: String::new(),
            name: account.name.clone(),
            settings,
            secrets: Vec::new(),
            senders: vec!["@sender.example".to_owned()],
            max_concurrency: account.max_concurrency,
            allow_internal_destination: false,
        };
        change(&mut draft);
        let proof = self
            .caller()
            .authorize(right::ProviderManage, account.scope());
        self.tenancy
            .edit_account(proof.unwrap(), id, account.version, draft, Vec::new())
            .await
    }

    async fn remove(&self, id: AccountId) -> Result<Removal, Refusal> {
        let account = self
            .site
            .store
            .account(INSTANCE, id)
            .await
            .unwrap()
            .unwrap();
        let proof = self
            .caller()
            .authorize(right::ProviderManage, account.scope());
        self.tenancy
            .remove_account(proof.unwrap(), id, account.version)
            .await
    }

    async fn state(&self, id: AccountId, version: i64, state: AccountState) {
        let mut change = state_change(id, version, state);
        change.acknowledge_last = true;
        let changed = self
            .site
            .store
            .change_account_state(change, entry("account.state"));
        changed.await.unwrap();
    }
}

/// With settings that an edit accepts.
fn relay() -> NewAccount {
    NewAccount {
        settings: json!({ "host": "smtp.example", "port": 465, "tls": "implicit", "username": "app" }),
        ..new_account(None)
    }
}

fn paths(refusal: Refusal) -> Vec<String> {
    match refusal {
        Refusal::Invalid(errors) => errors.into_iter().map(|e| e.path).collect(),
        other => panic!("{other:?}"),
    }
}

pub async fn an_archived_project_takes_nothing_and_comes_back(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let waiting = site.submit(1).await;
    let refused = world.archive(WaitingMail::Send, false).await.unwrap_err();
    assert_eq!(refused, Refusal::LastProject);
    assert_eq!(site.job(waiting).await.0, "queued", "nothing changed");

    world.archive(WaitingMail::Send, true).await.unwrap();
    let late = request(site.parts(1));
    assert!(matches!(site.accept(late).await, Accepted::Closed));
    let login = format!("lookup-{}", site.credential);
    assert!(site.store.login(&login).await.unwrap().is_none());
    let new = super::support::new_credential(site.tenant);
    let created = site
        .store
        .create_credential(new, entry("credential.create"));
    assert!(created.await.is_err(), "no new way in");
    let everything = MessageFilter::default();
    let scopes = [project_scope(site.tenant)];
    let history = site.store.messages(&scopes, &everything, None, 10).await;
    assert_eq!(history.unwrap().len(), 1);
    // It was to be sent.
    let job = site.claim(at(1), 10).await.remove(0);
    assert_eq!(job.message_id, waiting);
    let look = site.store.recheck(job.lease, at(1)).await.unwrap();
    assert_eq!(look.order, JobOrder::Proceed);

    world.unarchive().await.unwrap();
    assert!(world.unarchive().await.is_err(), "it is not archived");
    assert!(site.store.login(&login).await.unwrap().is_some());
    let queued = site.submit(1).await;
    // Now the other choice. A worker has the first message and hears of it before its attempt.
    world.archive(WaitingMail::Cancel, true).await.unwrap();
    assert_eq!(site.job(queued).await.0, "cancelled");
    let look = site.store.recheck(job.lease, at(2)).await.unwrap();
    assert_eq!(look.order, JobOrder::Cancel);
    world.unarchive().await.unwrap();
}

pub async fn nothing_slips_into_a_project_while_it_is_archived(backend: &Backend) {
    let world = world(backend).await;
    let mut senders = JoinSet::new();
    for _ in 0..60 {
        let site = world.site.clone();
        senders.spawn(async move {
            let accepted = site.accept(request(site.parts(1))).await;
            matches!(accepted, Accepted::Created { .. })
        });
    }
    let archived = world.archive(WaitingMail::Cancel, true);
    let (archived, accepted) = tokio::join!(archived, senders.join_all());
    archived.unwrap();
    let accepted = accepted.into_iter().filter(|accepted| *accepted).count() as i64;
    let site = &world.site;
    assert_eq!(site.count("jobs").await, accepted);
    assert_eq!(site.count("jobs WHERE state = 'cancelled'").await, accepted);
}

pub async fn an_archived_workspace_closes_its_projects(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let workspace = site.tenant.workspace;
    let manage = || {
        let caller = world.caller();
        caller
            .authorize(right::SettingsManage, Scope::Instance)
            .unwrap()
    };
    let archive = |acknowledge| {
        let tenancy = &world.tenancy;
        tenancy.archive_workspace(manage(), workspace, WaitingMail::Cancel, acknowledge)
    };
    assert_eq!(archive(false).await.unwrap_err(), Refusal::LastProject);
    world.found("Other").await;
    let waiting = site.submit(1).await;
    archive(false).await.unwrap();
    assert_eq!(site.job(waiting).await.0, "cancelled");
    let late = request(site.parts(1));
    assert!(matches!(site.accept(late).await, Accepted::Closed));
    let project = site.store.project(INSTANCE, site.tenant.project).await;
    assert!(project.unwrap().unwrap().archived_at.is_some());
    // The project cannot be opened alone, nor get a new neighbor.
    assert!(world.unarchive().await.is_err());
    let proof = world
        .caller()
        .authorize(right::ProjectManage, Scope::Workspace { workspace });
    let name = "New".to_owned();
    let created = world
        .tenancy
        .create_project(proof.unwrap(), workspace, name, ALL);
    assert!(created.await.is_err());
    let opened = world.tenancy.unarchive_workspace(manage(), workspace);
    opened.await.unwrap();
    site.submit(1).await;
}

pub async fn sources_stop_with_their_project(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let set = sources::add(site, sources::source(site)).await;
    assert!(!set.sources[0].paused);
    world.archive(WaitingMail::Send, true).await.unwrap();
    let closed = site.store.inputs().await.unwrap();
    assert!(closed.sources[0].paused);
    assert!(
        closed.version > set.version,
        "whoever has the old one is late"
    );
    // What a source already has stays there for later, because nobody would see a refusal.
    let taken = request(sources::from(site, set.sources[0].id, "1", None));
    let refused = site.store.accept(taken).await;
    assert!(matches!(refused, Err(StoreError::Paused)), "{refused:?}");
    world.unarchive().await.unwrap();
    assert!(!site.store.inputs().await.unwrap().sources[0].paused);
    // Nothing else could take mail then.
    site.run("UPDATE input_set SET smtp = 0, rest = 0", &[])
        .await;
    let refused = world.archive(WaitingMail::Send, true).await.unwrap_err();
    assert!(matches!(refused, Refusal::Blocked(_)));
    site.submit(1).await;
}

pub async fn an_environment_in_use_cannot_be_left_out(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let project = site.tenant.project;
    let change = async |environments: &[Environment]| {
        let found = site.store.project(INSTANCE, project).await.unwrap();
        let version = found.unwrap().version;
        let proof = world
            .caller()
            .authorize(right::ProjectManage, project_scope(site.tenant));
        let name = "Shop".to_owned();
        world
            .tenancy
            .change_project(proof.unwrap(), project, version, name, environments)
            .await
    };
    let rest = [Environment::Staging];
    assert!(matches!(
        change(&rest).await.unwrap_err(),
        Refusal::Blocked(_)
    ));
    assert_eq!(paths(change(&[]).await.unwrap_err()), ["environments"]);
    let revoke = "UPDATE credentials SET revoked_at = 1 WHERE id = ?";
    site.run(revoke, &args![site.credential]).await;
    let changed = change(&rest).await.unwrap();
    assert_eq!(
        (changed.name.as_str(), &changed.environments[..]),
        ("Shop", &rest[..])
    );
    let late = request(site.parts(1));
    assert!(matches!(site.accept(late).await, Accepted::Closed));
    change(ALL).await.unwrap();
    let restore = "UPDATE credentials SET revoked_at = NULL WHERE id = ?";
    site.run(restore, &args![site.credential]).await;
    site.submit(1).await;
}

pub async fn an_account_serves_only_the_workspaces_it_is_shared_with(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let store = &site.store;
    let shared = add_account(store, None, None).await;
    let (second, third) = (world.found("Second").await, world.found("Third").await);
    // It was offered to everybody, so the new projects are routed through it already.
    let inputs = store.routing_inputs(third, at(1)).await.unwrap();
    assert!(inputs.policy.is_some());

    let refused = world.share(shared, &[second.workspace], false).await;
    assert_eq!(refused.unwrap_err(), Refusal::LastAccount, "of the third");
    let access = world.share(shared, &[second.workspace], true).await;
    assert_eq!(access.unwrap().workspaces, [second.workspace]);
    let sees = async |tenant: TenantScope| {
        let scope = [Scope::Workspace {
            workspace: tenant.workspace,
        }];
        let listed = store.available_accounts(&scope, None, 10).await.unwrap();
        let usable = store.usable_account(tenant.workspace, shared).await;
        let routed = store.routing_inputs(tenant, at(1)).await.unwrap().accounts;
        [
            listed.iter().any(|account| account.id == shared),
            usable.unwrap().is_some(),
            routed.iter().any(|account| account.id == shared),
        ]
    };
    assert_eq!(sees(second).await, [true; 3]);
    assert_eq!(sees(third).await, [false; 3]);

    // Taken away between two attempts. The version is new too, so the check is made with the new one.
    world
        .share(shared, &[site.tenant.workspace], true)
        .await
        .unwrap();
    let job = site.submit_leased(1).await;
    let recipients = pending(&job);
    let set = "UPDATE accounts SET version = 3 WHERE id = ?";
    site.run(set, &args![shared]).await;
    let first = site.prepare(job.lease, shared, &recipients, at(1)).await;
    let (attempt, Prepared::Ready { reserved }) = first.unwrap() else {
        panic!("it has access");
    };
    let started = super::support::Started {
        lease: job.lease,
        attempt,
        recipients: recipients.clone(),
        reserved,
    };
    let failed = started.settlement(&[RecipientOutcome::PreSubmissionFailure], at(2));
    store.settle_attempt(failed).await.unwrap();
    world.share(shared, &[], true).await.unwrap();
    site.run(set, &args![shared]).await;
    let next = site.prepare(job.lease, shared, &recipients, at(3)).await;
    assert!(matches!(next.unwrap().1, Prepared::AccountChanged));
    // An empty list means nobody, and not everybody.
    for tenant in [site.tenant, second, third] {
        assert_eq!(sees(tenant).await, [false; 3]);
    }

    let own = world.tenancy.account_access(
        world
            .caller()
            .authorize(
                right::ProviderManage,
                Scope::Workspace {
                    workspace: site.tenant.workspace,
                },
            )
            .unwrap(),
        site.account,
    );
    assert!(matches!(own.await.unwrap_err(), Refusal::Blocked(_)));
}

pub async fn a_shared_sender_is_for_the_workspaces_it_was_given_to(backend: &Backend) {
    const SENDER: &str = "@sender.example";
    let world = world(backend).await;
    let store = &world.site.store;
    let first = world.site.tenant;
    // The only workspace gets the senders of a new account. Among several, nobody does.
    let new = relay();
    let early = new.id;
    let created = store.create_account(new, entry("account.create"));
    created.await.unwrap();
    let second = world.found("Second").await;
    let late = add_account(store, None, None).await;
    let may = async |account: AccountId, tenant: TenantScope| {
        let inputs = store.routing_inputs(tenant, at(1)).await.unwrap();
        let found = inputs.accounts.into_iter().find(|a| a.id == account);
        let sender = EnvelopeSender::Mailbox("app@sender.example".parse().unwrap());
        may_send_as(&found.unwrap().senders, tenant.workspace, &sender, &[])
    };
    assert!(may(early, first).await && !may(early, second).await);
    assert!(!may(late, first).await && !may(late, second).await);
    let account = store.account(INSTANCE, late).await.unwrap().unwrap();
    let reasons = account.blocked_reasons();
    assert_eq!(reasons, [ExclusionReason::SenderNotVerified]);

    let both = [first.workspace, second.workspace];
    let given = world
        .assign(early, &both, &[(SENDER, second.workspace)], false)
        .await;
    assert_eq!(given.unwrap().senders[0].workspaces, [second.workspace]);
    assert!(!may(early, first).await && may(early, second).await);
    for (workspaces, sender) in [
        (&both[..1], (SENDER, second.workspace)),
        (&both, ("@other.example", second.workspace)),
    ] {
        let refused = world.assign(early, workspaces, &[sender], true).await;
        assert!(matches!(refused.unwrap_err(), Refusal::Blocked(_)));
    }
    // An edit keeps that, and a new sender is for nobody yet.
    let add = |draft: &mut AccountDraft| draft.senders.push("@new.example".to_owned());
    world.edit(early, add).await.unwrap();
    let access = store.account_access(early).await.unwrap().unwrap();
    let users: Vec<_> = access.senders.into_iter().map(|s| s.workspaces).collect();
    assert_eq!(users, [vec![], vec![second.workspace]]);
    // Who loses the account loses its senders, also when it gets the account again.
    world.share(early, &both[..1], true).await.unwrap();
    world.share(early, &both, false).await.unwrap();
    assert!(!may(early, second).await);
}

pub async fn three_accounts_of_a_group_share_the_last_unit(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let workspace = Some(site.tenant.workspace);
    let mut accounts = Vec::new();
    for _ in 0..3 {
        let account = add_account(&site.store, workspace, None).await;
        // Its own limit has room, and must count nothing for what the group refuses.
        let own = LimitOwner::Account(account);
        add_limit(&site.store, own, Unit::Recipients, 1000, Period::Hour).await;
        accounts.push(account);
    }
    let group = world.group(&accounts).await.unwrap();
    let refused = world.group(&accounts[..1]).await.unwrap_err();
    assert!(matches!(refused, Refusal::Blocked(_)), "in one group only");
    let owner = LimitOwner::QuotaGroup(group);
    let limit = add_limit(&site.store, owner, Unit::Recipients, 5, Period::Hour).await;
    race(site, &accounts, limit).await;
    let own = "SELECT CAST(SUM(b.reserved) AS {INT}) AS n FROM quota_buckets b JOIN quota_limits l ON l.id = b.limit_id
               WHERE l.owner_kind = 'account'";
    assert_eq!(site.rows(own, &[]).await[0].int("n").unwrap(), 5);

    let proof = world
        .caller()
        .authorize(right::QuotaManage, Scope::Instance);
    let deleted = world.tenancy.delete_group(proof.unwrap(), group, 1);
    deleted.await.unwrap();
    assert_eq!(
        site.count("quota_limits WHERE owner_kind = 'quota_group' AND deleted_at IS NULL")
            .await,
        0
    );
    assert_eq!(
        site.count("accounts WHERE quota_group_id IS NOT NULL")
            .await,
        0
    );
}

pub async fn an_edit_never_takes_a_password_elsewhere(backend: &Backend) {
    let world = world(backend).await;
    let store = &world.site.store;
    let new = relay();
    let id = new.id;
    let created = store.create_account(new, entry("account.create"));
    created.await.unwrap();
    world.state(id, 1, AccountState::Tested).await;

    let host = |draft: &mut AccountDraft| {
        draft.settings["host"] = json!("evil.example");
    };
    let refused = world.edit(id, host).await.unwrap_err();
    assert_eq!(paths(refused), ["secrets.password"]);
    let with_password = |draft: &mut AccountDraft| {
        host(draft);
        let password = Secret::new("canary-new".to_owned());
        draft.secrets.push(("password".to_owned(), password));
    };
    let edited = world.edit(id, with_password).await.unwrap();
    assert_eq!(edited.state, AccountState::Draft, "it needs a new test");
    assert!(world.trials.tried.lock().unwrap().is_empty());

    // One that sends is tested first, and goes on with its old settings when that fails.
    world.state(id, edited.version, AccountState::Tested).await;
    world
        .state(id, edited.version + 1, AccountState::Enabled)
        .await;
    let port = |draft: &mut AccountDraft| {
        draft.settings["username"] = json!("other");
    };
    world.trials.pass.store(false, Ordering::Relaxed);
    let refused = world.edit(id, port).await.unwrap_err();
    assert!(matches!(refused, Refusal::TestFailed(_)));
    let same = store.account(INSTANCE, id).await.unwrap().unwrap();
    assert_eq!(same.version, edited.version + 2);
    assert_eq!(same.settings["username"], "app");
    world.trials.pass.store(true, Ordering::Relaxed);
    let changed = world.edit(id, port).await.unwrap();
    assert_eq!(changed.state, AccountState::Enabled);
    assert_eq!(changed.settings["username"], "other");
    let tried = world.trials.tried.lock().unwrap().clone();
    assert_eq!(tried, vec![vec!["password=canary-new".to_owned()]; 2]);
    let kept = store.account_connection(id, changed.version).await.unwrap();
    let kept = kept.unwrap().secrets;
    assert_eq!(kept[0].1.expose(), "canary-new");
    // The name alone needs no test.
    let named = world.edit(id, |draft| draft.name = "Relay".to_owned());
    assert_eq!(named.await.unwrap().name, "Relay");
    assert_eq!(world.trials.tried.lock().unwrap().len(), 2);

    let sql = "SELECT CONCAT(before_value, after_value) AS value FROM audit_entries WHERE action = 'account.edit'";
    let trail = world.base.texts(sql).await;
    assert_eq!(trail.len(), 3);
    assert!(trail.iter().all(|entry| !entry.contains("canary")));
    let after =
        "SELECT after_value AS value FROM audit_entries WHERE action = 'account.edit' ORDER BY seq";
    let first: Value = serde_json::from_str(&world.base.texts(after).await[0]).unwrap();
    assert_eq!(first["settings"]["host"], "evil.example");
    assert_eq!(first["secrets_replaced"], json!(["password"]));
}

pub async fn only_an_account_that_never_sent_is_deleted(backend: &Backend) {
    let world = world(backend).await;
    let site = &world.site;
    let message = super::admin::delivered(site).await;
    let blocked = async |id| matches!(world.remove(id).await, Err(Refusal::Blocked(_)));
    assert!(blocked(site.account).await, "it is enabled");
    world.state(site.account, 3, AccountState::Disabled).await;
    assert!(blocked(site.account).await, "a policy names it");
    let unbind = [
        "DELETE FROM policy_bindings",
        "DELETE FROM routing_policy_versions",
        "DELETE FROM routing_policies",
    ];
    for sql in unbind {
        site.run(sql, &[]).await;
    }
    assert_eq!(world.remove(site.account).await.unwrap(), Removal::Archived);
    assert!(
        site.store
            .account(INSTANCE, site.account)
            .await
            .unwrap()
            .is_none()
    );
    let attempts = site.store.attempts(INSTANCE, message).await.unwrap();
    assert_eq!(attempts.unwrap()[0].account_name, "account");
    assert_eq!(
        site.count("accounts WHERE secret_enc IS NOT NULL").await,
        0,
        "what signs in is gone"
    );

    let unused = new_account(None);
    let id = unused.id;
    let created = site.store.create_account(unused, entry("account.create"));
    created.await.unwrap();
    assert_eq!(world.remove(id).await.unwrap(), Removal::Deleted);
    assert_eq!(site.count("accounts").await, 1);
}
