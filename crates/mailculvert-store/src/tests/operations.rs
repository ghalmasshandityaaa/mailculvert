//! The use cases of operators, with the real store and a real dispatcher over scripted providers.

pub mod usage;

use std::{collections::BTreeMap, num::NonZeroU32, sync::Arc, time::Duration};

use mailculvert_app::{
    admin::{Administration, Changes},
    dispatch::{Config, Dispatcher},
    identity::{Refusal, Session, Visit, right},
    operate::{
        DeadLetterFilter, Hypothetical, JobFilter, LimitDraft, LimitEdit, LimitUse, MAX_REPLAYS,
        Operations, OperationsStore, OrderOutcome, PolicyRecord, QueuePart, Reason, ReplayOptions,
        ReplayOutcome, RouteChoice, Selection, SimulationMessage, SuppressionDraft,
        SuppressionFilter,
    },
    ports::Clock as _,
    submit::{Envelope, SubmitError, Submitted, Submitter},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::*,
    permission::{BuiltinRole, Resource, Scope},
    quota::{LimitOwner, Period, Purpose, Unit},
    replay::ReplayRefusal,
    routing::{Cost, Member, PolicyDocument, Pool, Strategy, Target},
    rules::{Action, Condition, Name, Rule},
    state::{
        DuplicateRiskAcknowledged, JobState, MessageState, OperatorOrder, RecipientOutcome,
        RecipientState as State, UnknownResolution,
    },
    submission::*,
    time::Timestamp,
};
use mailculvert_testkit::{MemoryPayloads, Point, ScriptedProviders, Trouble, Turn, fixture};
use tokio::task::JoinSet;

use super::{
    port::{Base, base},
    support::{Backend, SystemEntropy, add_account, add_credential, exec, new_id, random_bytes},
};
use crate::{Store, dialect::args};

type Worker = Dispatcher<Store, MemoryPayloads, ScriptedProviders>;

/// Two workspaces with one project each. The first has an account, a policy and a credential.
struct Desk {
    base: Base,
    providers: ScriptedProviders,
    worker: Arc<Worker>,
    operations: Arc<Operations>,
    admin: Administration,
    credential: CredentialId,
    account: AccountId,
    policy: PolicyId,
    pool: PoolId,
    owner: Session,
}

impl std::ops::Deref for Desk {
    type Target = Base;

    fn deref(&self) -> &Base {
        &self.base
    }
}

fn tenant() -> TenantScope {
    fixture::tenant(1)
}

fn workspace(n: u8) -> Scope {
    Scope::Workspace {
        workspace: fixture::tenant(n).workspace,
    }
}

fn edit(cap: u64, period: Period) -> LimitEdit {
    LimitEdit {
        cap,
        period,
        kept_free: None,
        follows_provider: None,
    }
}

fn reason() -> Reason {
    Reason::parse("test").unwrap()
}

fn document(pool: PoolId, accounts: &[AccountId]) -> PolicyDocument {
    let draft = fixture::draft(1, vec![fixture::pool(1, &[1]).unwrap()]);
    let members = accounts.iter().zip(0..).map(|(account, priority)| Member {
        target: Target::Account(*account),
        weight: 1,
        priority,
        cost: None,
    });
    PolicyDocument {
        rules: Vec::new(),
        default: Action::UsePool(pool),
        pools: vec![Pool {
            id: pool,
            name: Name::try_from("pool".to_owned()).unwrap(),
            strategy: Strategy::Priority,
            members: members.collect(),
            fallback: Vec::new(),
        }],
        limits: draft.limits,
        sampling: draft.sampling,
    }
}

pub async fn session(base: &Base, n: u8, role: BuiltinRole, scope: Scope) -> Session {
    let email = format!("user{n}@example.com");
    let id = UserId::new(fixture::START, [n; 10]);
    base.add_user(id, &email, "pw", role, scope).await;
    let visit = Visit {
        request: RequestId::new(fixture::START, [n; 10]),
        source: [192, 0, 2, n].into(),
        user_agent: String::new(),
    };
    let password = Secret::new("pw".to_owned());
    let signed_in = base.identity.sign_in(&email, password, None, &visit).await;
    signed_in.unwrap().session
}

async fn desk(backend: &Backend) -> Desk {
    let base = base(backend).await;
    base.add_project(fixture::tenant(1), "One").await;
    base.add_project(fixture::tenant(2), "Two").await;
    let store = Arc::new(base.store.clone());
    let providers =
        ["smtp", "brevo"].map(|name| (name.parse().unwrap(), ScriptedProviders::manifest()));
    let providers = ScriptedProviders::new(providers);
    let worker = Dispatcher::new(
        store.clone(),
        MemoryPayloads::new(base.clock.clone()),
        providers.clone(),
        base.clock.clone(),
        Arc::new(SystemEntropy),
        Config {
            instance: new_id!(InstanceId),
            lease: Duration::from_secs(60),
            settings: fixture::settings(8),
            poll: Duration::from_millis(20),
            hostname: "mx.example.com".parse().unwrap(),
        },
    )
    .unwrap();
    let operations = Operations::new(
        store.clone() as Arc<dyn OperationsStore>,
        worker.clone(),
        Arc::new(SystemEntropy),
        Changes::default(),
    );
    let admin = Administration::new(
        store,
        base.keyring.clone(),
        Arc::new(providers.clone()),
        Arc::new(SystemEntropy),
        Changes::default(),
    );
    let owner = session(&base, 1, BuiltinRole::SuperAdmin, Scope::Instance).await;
    let account = add_account(&base.store, Some(tenant().workspace), None).await;
    let pool = new_id!(PoolId);
    let mut desk = Desk {
        credential: add_credential(&base.store, tenant()).await,
        base,
        providers,
        worker,
        operations: Arc::new(operations),
        admin,
        account,
        policy: new_id!(PolicyId),
        pool,
        owner,
    };
    let policy = desk
        .create_policy(document(pool, &[account]))
        .await
        .unwrap();
    desk.policy = policy.id;
    desk.bind(policy.id, tenant()).await.unwrap();
    desk
}

impl Desk {
    async fn create_policy(&self, document: PolicyDocument) -> Result<PolicyRecord, Refusal> {
        let caller = &self.owner.caller;
        let proof = caller.authorize(right::RouteManage, workspace(1)).unwrap();
        self.operations
            .create_policy(proof, "Main".to_owned(), document)
            .await
    }

    async fn bind(&self, id: PolicyId, to: TenantScope) -> Result<PolicyRecord, Refusal> {
        let caller = &self.owner.caller;
        let proof = caller.authorize(right::RouteManage, workspace(1)).unwrap();
        self.operations.bind_policy(proof, id, to).await
    }

    async fn save(
        &self,
        id: PolicyId,
        edit: i64,
        document: PolicyDocument,
    ) -> Result<PolicyRecord, Refusal> {
        let caller = &self.owner.caller;
        let proof = caller.authorize(right::RouteManage, workspace(1)).unwrap();
        self.operations
            .save_policy(proof, id, edit, None, document)
            .await
    }

    fn start(&self) {
        tokio::spawn(Arc::clone(&self.worker).run());
    }

    async fn submit(
        &self,
        class: MessageClass,
        to: &[&str],
        expires_at: Option<Timestamp>,
    ) -> Result<MessageId, SubmitError> {
        let submitter = Submitter {
            tenant: tenant(),
            origin: Origin::Smtp {
                credential: self.credential,
            },
            senders: vec!["@sender.example".parse().unwrap()],
            null_sender: false,
            classes: MessageClass::ALL.iter().copied().collect(),
            max_size: 1024,
            max_recipients: 100,
        };
        let envelope = Envelope {
            request_id: new_id!(RequestId),
            sender: EnvelopeSender::Mailbox("app@sender.example".parse().unwrap()),
            expires_at,
            // In a network of the credential.
            client: Some([192, 0, 2, 1].into()),
            ..fixture::envelope(class, to).unwrap()
        };
        let mut draft = self.worker.submit(submitter, envelope, b"").await?;
        draft.write(b"Subject: canary\r\n\r\nHello\r\n").await?;
        match draft
            .finish(fixture::scan("app@sender.example").unwrap())
            .await?
        {
            Submitted::Created { message, .. } => Ok(message),
            other => panic!("not created: {other:?}"),
        }
    }

    async fn send(&self, to: &[&str]) -> MessageId {
        let sent = self.submit(MessageClass::Transactional, to, None).await;
        sent.unwrap()
    }

    /// A message that every recipient was refused for good.
    async fn dead(&self, class: MessageClass, to: &[&str]) -> MessageId {
        let refused = vec![RecipientOutcome::PermanentRejection; to.len()];
        self.providers
            .script(self.account, [Turn::PerRecipient(refused)]);
        let message = self.submit(class, to, None).await.unwrap();
        self.until(message, |job| job.is_terminal()).await;
        message
    }

    async fn job(&self, message: MessageId) -> JobState {
        let mut tx = self.store.db.read().await.unwrap();
        let sql = "SELECT state FROM jobs WHERE message_id = ?";
        let row = tx.row(sql, &args![message]).await.unwrap().unwrap();
        row.parse("state").unwrap()
    }

    async fn until(&self, message: MessageId, done: impl Fn(JobState) -> bool) -> JobState {
        for _ in 0..1500 {
            let state = self.job(message).await;
            if done(state) {
                return state;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the job stays {}", self.job(message).await);
    }

    async fn recipients(&self, message: MessageId) -> Vec<State> {
        let mut tx = self.store.db.read().await.unwrap();
        let sql = "SELECT state FROM recipients WHERE message_id = ? ORDER BY position";
        let rows = tx.rows(sql, &args![message]).await.unwrap();
        rows.iter().map(|row| row.parse("state").unwrap()).collect()
    }

    fn copies(&self) -> BTreeMap<String, usize> {
        let mut copies = BTreeMap::new();
        for delivered in self.providers.delivered() {
            for recipient in delivered.recipients {
                *copies.entry(recipient.as_str().to_owned()).or_default() += 1;
            }
        }
        copies
    }

    async fn order(
        &self,
        message: MessageId,
        order: OperatorOrder,
    ) -> Result<OrderOutcome, Refusal> {
        let scope = message_scope(message);
        let proof = self
            .owner
            .caller
            .authorize(right::QueueControl, scope)
            .unwrap();
        self.operations.order_message(proof, message, order).await
    }

    async fn resolve(&self, message: MessageId, resend: bool) -> Result<JobState, Refusal> {
        let caller = &self.owner.caller;
        let scope = message_scope(message);
        let proof = caller
            .authorize(right::MessageResolveUnknown, scope)
            .unwrap();
        let resolution = if resend {
            UnknownResolution::Resend(DuplicateRiskAcknowledged::confirmed_by_operator())
        } else {
            UnknownResolution::Accepted
        };
        self.operations
            .resolve_unknown(proof, message, resolution, reason())
            .await
    }

    async fn replay_as(
        &self,
        by: &Session,
        message: MessageId,
        options: ReplayOptions,
    ) -> ReplayOutcome {
        let caller = by.caller.at(self.clock.now());
        let reach = caller.reach(right::MessageReplay, Scope::Instance).unwrap();
        let one = || Selection::Messages(vec![message]);
        let preview = self.operations.preview_replay(&reach, one(), options);
        let preview = preview.await.unwrap().0.remove(0);
        let replayed = self.operations.replay(&reach, one(), options, reason());
        let replayed = replayed.await.unwrap().0.remove(0);
        assert_eq!(preview.refusal, replayed.refusal, "the preview was wrong");
        replayed
    }

    async fn replay(&self, message: MessageId) -> ReplayOutcome {
        self.replay_as(&self.owner, message, ReplayOptions::default())
            .await
    }

    /// Of a limit in `scope`.
    async fn create_limit(
        &self,
        owner: LimitOwner,
        purpose: Purpose,
        cap: u64,
        period: Period,
    ) -> LimitId {
        let caller = &self.owner.caller;
        let scope = self.operations.locate_owner(caller, &owner).await.unwrap();
        let proof = caller.authorize(right::QuotaManage, scope).unwrap();
        let draft = LimitDraft {
            purpose,
            unit: Unit::Messages,
            cap,
            period,
            kept_free: 0,
            follows_provider: None,
        };
        let created = self.operations.create_limit(proof, owner, draft).await;
        created.unwrap().record.limit.id()
    }

    async fn limit(&self, by: &Session, id: LimitId) -> Result<(LimitUse, bool), Refusal> {
        let caller = by.caller.at(self.clock.now());
        let reach = caller.reach(right::QuotaRead, Scope::Instance).unwrap();
        let limit = self.operations.limit(&reach, id).await?;
        let shared = limit.is_shared(&reach);
        Ok((limit, shared))
    }

    async fn suppress(
        &self,
        scope: Scope,
        addresses: &[&str],
    ) -> mailculvert_app::operate::Imported {
        let proof = self
            .owner
            .caller
            .authorize(right::QueueControl, scope)
            .unwrap();
        let draft = SuppressionDraft {
            addresses: addresses.iter().map(|a| (*a).to_owned()).collect(),
            reason: reason(),
            expires_at: None,
        };
        self.operations
            .import_suppressions(proof, draft)
            .await
            .unwrap()
    }

    /// Every column of every table, as the migration declares them.
    async fn everything(&self) -> Vec<String> {
        let source = include_str!("../../../../migrations/critical/0001_core.sql");
        let mut tables: Vec<(&str, Vec<(&'static str, char)>)> = Vec::new();
        for line in source.lines() {
            if let Some(name) = line.strip_prefix("CREATE TABLE ") {
                tables.push((name.trim_end_matches(" ("), Vec::new()));
            } else if let Some((name, kind)) = line.trim().split_once(' ')
                && line.starts_with("  ")
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                let kind = match kind.split([' ', ',']).next().unwrap() {
                    "BIGINT" => 'i',
                    "{BLOB}" => 'b',
                    "{KEY}" | "{TEXT}" | "{ADDRESS}" => 't',
                    _ => continue,
                };
                tables.last_mut().unwrap().1.push((name, kind));
            }
        }
        assert!(tables.len() > 30, "{}", tables.len());
        let mut dump = Vec::new();
        let mut tx = self.store.db.read().await.unwrap();
        for (table, columns) in tables {
            for row in tx
                .rows(format!("SELECT * FROM {table}"), &[])
                .await
                .unwrap()
            {
                let mut line = table.to_owned();
                for (column, kind) in &columns {
                    line.push_str(&match kind {
                        'i' => format!(" {column}={:?}", row.opt_int(column).unwrap()),
                        'b' => format!(" {column}={:?}", row.opt_bytes(column).unwrap()),
                        _ => format!(" {column}={:?}", row.opt_text(column).unwrap()),
                    });
                }
                dump.push(line);
            }
        }
        dump.sort();
        dump
    }
}

fn message_scope(message: MessageId) -> Scope {
    Scope::Resource {
        tenant: tenant(),
        resource: Resource::Message(message),
    }
}

fn lost() -> Turn {
    Turn::Fail(Point::Accepted, Trouble::Disconnect)
}

// Queue -----------------------------------------------------------------------------------

/// The default of the settings.
const BODIES_KEPT: Duration = Duration::from_secs(30 * 24 * 3600);

pub async fn an_order_changes_a_waiting_job_and_waits_for_a_busy_one(backend: &Backend) {
    let desk = desk(backend).await;
    let message = desk.send(&["ann@example.net", "bob@example.net"]).await;
    let paused = desk.order(message, OperatorOrder::Pause).await.unwrap();
    assert_eq!((paused.state, paused.in_effect), (JobState::Paused, true));
    desk.start();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(desk.job(message).await, JobState::Paused);
    desk.order(message, OperatorOrder::Resume).await.unwrap();
    assert_eq!(
        desk.until(message, |s| s.is_terminal()).await,
        JobState::Done
    );
    let late = desk
        .order(message, OperatorOrder::Cancel)
        .await
        .unwrap_err();
    assert!(matches!(late, Refusal::NotPossible(_)));

    desk.providers
        .script(desk.account, [Turn::Fail(Point::Body, Trouble::Stall)]);
    let busy = desk.send(&["eve@example.net"]).await;
    desk.until(busy, |state| state == JobState::Leased).await;
    let asked = desk.order(busy, OperatorOrder::Cancel).await.unwrap();
    assert_eq!((asked.state, asked.in_effect), (JobState::Leased, false));
    assert!(
        asked.may_have_been_sent,
        "a cancellation must not claim that nothing was sent"
    );
    assert!(desk.order(busy, OperatorOrder::Resume).await.is_err());

    let waiting = {
        let later = desk.clock.now().plus(Duration::from_secs(3600));
        let message = desk.send(&["dan@example.net"]).await;
        let sql = "UPDATE jobs SET run_at = ?, state = 'scheduled' WHERE message_id = ? AND state = 'queued'";
        exec(&desk.store, sql, &args![later, message]).await;
        message
    };
    if desk.job(waiting).await == JobState::Scheduled {
        let cancelled = desk.order(waiting, OperatorOrder::Cancel).await.unwrap();
        assert_eq!(
            (cancelled.state, cancelled.in_effect),
            (JobState::Cancelled, true)
        );
        assert!(!cancelled.may_have_been_sent);
        assert_eq!(desk.recipients(waiting).await, [State::Cancelled]);
        assert!(!desk.copies().contains_key("dan@example.net"));
    }
    let actions = desk.actions().await;
    for action in ["message.pause", "message.resume", "message.cancel"] {
        assert!(actions.iter().any(|a| a == action), "{action}");
    }
}

pub async fn a_paused_part_of_the_queue_is_passed_over(backend: &Backend) {
    let desk = desk(backend).await;
    let caller = &desk.owner.caller;
    let parts = [
        QueuePart {
            tenant: Some(tenant()),
            class: None,
        },
        QueuePart {
            tenant: None,
            class: Some(MessageClass::Transactional),
        },
        QueuePart {
            tenant: Some(tenant()),
            class: Some(MessageClass::Transactional),
        },
    ];
    desk.start();
    for (i, part) in parts.into_iter().enumerate() {
        let proof = || caller.authorize(right::QueueControl, part.scope()).unwrap();
        desk.operations
            .pause_queue(proof(), part, reason())
            .await
            .unwrap();
        let to = format!("user{i}@example.net");
        let message = desk.send(&[&to]).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(desk.job(message).await, JobState::Queued, "{part:?}");
        let reach = caller.reach(right::MessageRead, Scope::Instance).unwrap();
        let depths = desk.operations.queue_depths(&reach).await.unwrap();
        assert_eq!(
            (depths.len(), depths[0].jobs, depths[0].paused),
            (1, 1, true)
        );
        let jobs = desk
            .operations
            .queue_jobs(&reach, JobFilter::default(), None, 10);
        let jobs = jobs.await.unwrap();
        assert_eq!((jobs[0].message, jobs[0].paused), (message, true));
        assert_eq!(
            desk.operations.queue_pauses(&reach).await.unwrap()[0].part,
            part
        );
        // Somebody in another workspace learns only of a pause that covers them too.
        let foreign = [workspace(2)];
        let seen = mailculvert_app::operate::QueueViews::pauses(&desk.store, &foreign);
        assert_eq!(
            seen.await.unwrap().len(),
            usize::from(part.tenant.is_none())
        );

        // Another class is not concerned, unless the whole environment is paused.
        let other = desk.submit(MessageClass::Notification, &["x@example.net"], None);
        let other = other.await.unwrap();
        if part.class.is_some() {
            desk.until(other, |state| state == JobState::Done).await;
        }
        desk.operations.resume_queue(proof(), part).await.unwrap();
        desk.until(message, |state| state == JobState::Done).await;
        desk.until(other, |state| state == JobState::Done).await;
        let again = desk.operations.resume_queue(proof(), part).await;
        assert_eq!(again.unwrap_err(), ErrorCode::NotFound.into());
    }
}

// Unknown outcomes ------------------------------------------------------------------------

pub async fn an_unknown_outcome_is_marked_or_sent_again(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    for resend in [false, true] {
        desk.providers.script(desk.account, [lost()]);
        let to = format!("resend-{resend}@example.net");
        let message = desk.send(&[&to]).await;
        desk.until(message, |state| state == JobState::Held).await;
        let caller = &desk.owner.caller;
        let reach = caller
            .reach(right::MessageResolveUnknown, Scope::Instance)
            .unwrap();
        let held = desk
            .operations
            .held_messages(&reach, None, 10)
            .await
            .unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!((held[0].message, held[0].unknown_recipients), (message, 1));
        assert_eq!((held[0].account, held[0].repeats_at), (desk.account, None));
        assert_eq!(
            desk.replay(message).await.refusal,
            Some(ReplayRefusal::NotFinished)
        );

        desk.resolve(message, resend).await.unwrap();
        desk.until(message, |state| state == JobState::Done).await;
        assert_eq!(desk.recipients(message).await, [State::ProviderAccepted]);
        assert_eq!(desk.copies()[&to], 1 + usize::from(resend));
        assert!(matches!(
            desk.resolve(message, true).await,
            Err(Refusal::NotPossible(_))
        ));
    }
    let audited = desk
        .texts("SELECT after_value AS value FROM audit_entries WHERE action = 'message.resolve_unknown' ORDER BY seq")
        .await;
    assert_eq!(audited.len(), 2, "refused ones changed nothing");
    assert!(audited[1].contains("\"duplicate_risk_acknowledged\":true"));
    assert!(audited[1].contains("\"reason\":\"test\""));
}

/// Operators act at random on every message while workers send. Nobody accepts a duplicate, so there
/// must be none.
pub async fn racing_operators_never_cause_a_second_copy(backend: &Backend) {
    let desk = Arc::new(desk(backend).await);
    let mut messages = Vec::new();
    for i in 0..30_usize {
        desk.providers.script(
            desk.account,
            [match i % 5 {
                0 => lost(),
                1 => Turn::PerRecipient(vec![
                    RecipientOutcome::Accepted,
                    RecipientOutcome::PermanentRejection,
                ]),
                2 => Turn::Fail(Point::Committed, Trouble::Disconnect),
                3 => Turn::PerRecipient(vec![RecipientOutcome::PermanentRejection; 2]),
                _ => Turn::AcceptAfter(Duration::from_millis(5)),
            }],
        );
        let to = [format!("a{i}@example.net"), format!("b{i}@example.net")];
        messages.push(desk.send(&[&to[0], &to[1]]).await);
    }
    desk.start();
    let mut operators = JoinSet::new();
    for operator in 0..4_usize {
        let (desk, messages) = (desk.clone(), messages.clone());
        operators.spawn(async move {
            for round in 0..60_usize {
                let message = messages[(round * 7 + operator * 11) % messages.len()];
                let caller = &desk.owner.caller;
                match (round + operator) % 5 {
                    0 => drop(desk.order(message, OperatorOrder::Pause).await),
                    1 => drop(desk.order(message, OperatorOrder::Resume).await),
                    2 => drop(desk.order(message, OperatorOrder::Cancel).await),
                    3 => drop(desk.resolve(message, false).await),
                    _ => {
                        let reach = caller.reach(right::MessageReplay, Scope::Instance).unwrap();
                        let one = Selection::Messages(vec![message]);
                        let options = ReplayOptions::default();
                        let replayed = desk.operations.replay(&reach, one, options, reason());
                        replayed.await.unwrap();
                    }
                }
            }
        });
    }
    operators.join_all().await;
    let waiting = "SELECT message_id AS value FROM jobs WHERE state IN ('queued', 'leased', 'deferred', 'scheduled')";
    for _ in 0..1000 {
        for paused in desk
            .texts("SELECT message_id AS value FROM jobs WHERE state = 'paused'")
            .await
        {
            let _ = desk
                .order(paused.parse().unwrap(), OperatorOrder::Resume)
                .await;
        }
        if desk.texts(waiting).await.is_empty() {
            break;
        }
        // The breaker of the account opened, and rests by this clock.
        desk.clock.advance(Duration::from_secs(1));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(desk.texts(waiting).await.is_empty(), "work was left");
    for (address, copies) in desk.copies() {
        assert_eq!(copies, 1, "{address}");
    }
    let replays =
        "SELECT parent_message_id AS value FROM messages WHERE parent_message_id IS NOT NULL";
    assert!(
        !desk.texts(replays).await.is_empty(),
        "no replay took part in the race"
    );
}

// Dead letters ----------------------------------------------------------------------------

pub async fn twenty_requests_at_once_create_one_replay(backend: &Backend) {
    let desk = Arc::new(desk(backend).await);
    desk.start();
    let message = desk
        .dead(MessageClass::Transactional, &["ann@example.net"])
        .await;
    let mut requests = JoinSet::new();
    for _ in 0..20 {
        let desk = desk.clone();
        requests.spawn(async move {
            let reach = desk
                .owner
                .caller
                .reach(right::MessageReplay, Scope::Instance);
            let one = Selection::Messages(vec![message]);
            let options = ReplayOptions::default();
            let reach = reach.unwrap();
            let outcomes = desk.operations.replay(&reach, one, options, reason());
            outcomes.await.unwrap().0.remove(0)
        });
    }
    let outcomes = requests.join_all().await;
    let created: Vec<_> = outcomes.iter().filter(|o| o.refusal.is_none()).collect();
    assert_eq!(created.len(), 1);
    for outcome in &outcomes {
        assert_eq!(
            outcome.replay, created[0].replay,
            "each answer names the one replay"
        );
    }
    let replay = created[0].replay.unwrap();
    desk.until(replay, |state| state == JobState::Done).await;
    assert_eq!(desk.copies()["ann@example.net"], 1);
    assert_eq!(desk.count("messages").await, 2);
    assert_eq!(desk.count("payloads").await, 1, "the body is shared");
}

pub async fn a_replay_holds_only_recipients_that_never_got_it(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let turn = Turn::PerRecipient(vec![
        RecipientOutcome::Accepted,
        RecipientOutcome::PermanentRejection,
        RecipientOutcome::PermanentRejection,
    ]);
    desk.providers.script(desk.account, [turn]);
    let to = ["ann@example.net", "bob@example.net", "cid@example.net"];
    let message = desk.send(&to).await;
    desk.until(message, |state| state.is_terminal()).await;
    desk.suppress(workspace(1), &["CID@example.net"]).await;
    let later = desk.clock.now().plus(Duration::from_secs(600));
    let options = ReplayOptions {
        send_at: Some(later),
        expires_at: None,
    };
    let outcome = desk.replay_as(&desk.owner, message, options).await;
    assert_eq!((outcome.refusal, outcome.recipients), (None, 2));
    let replay = outcome.replay.unwrap();
    assert_eq!(desk.job(replay).await, JobState::Scheduled);
    assert_eq!(
        desk.recipients(replay).await,
        [State::Queued, State::Suppressed]
    );
    desk.clock.advance(Duration::from_secs(601));
    desk.worker.wake();
    desk.until(replay, |state| state == JobState::Done).await;
    assert_eq!(
        desk.recipients(replay).await,
        [State::ProviderAccepted, State::Suppressed]
    );
    let copies = desk.copies();
    assert_eq!(
        (copies["ann@example.net"], copies["bob@example.net"]),
        (1, 1)
    );
    assert!(!copies.contains_key("cid@example.net"));
}

pub async fn a_replay_is_refused_with_its_reason(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let transactional = MessageClass::Transactional;
    let message = desk.dead(transactional, &["ann@example.net"]).await;
    let refusal = async |message| desk.replay(message).await.refusal;

    // Somebody else's message looks like none.
    let stranger = session(&desk, 7, BuiltinRole::Operator, workspace(2)).await;
    let options = ReplayOptions::default();
    let foreign = desk.replay_as(&stranger, message, options).await;
    assert_eq!(foreign.refusal, Some(ReplayRefusal::NotFound));

    desk.suppress(workspace(1), &["ann@example.net"]).await;
    assert_eq!(
        refusal(message).await,
        Some(ReplayRefusal::RecipientSuppressed)
    );
    exec(&desk.store, "DELETE FROM suppressions", &[]).await;

    let revoke = "UPDATE credentials SET revoked_at = ? WHERE id = ?";
    exec(
        &desk.store,
        revoke,
        &args![Some(fixture::START), desk.credential],
    )
    .await;
    assert_eq!(
        refusal(message).await,
        Some(ReplayRefusal::SenderNotAuthorized)
    );
    exec(
        &desk.store,
        revoke,
        &args![None::<Timestamp>, desk.credential],
    )
    .await;
    let senders = "UPDATE credentials SET allowed_senders = ? WHERE id = ?";
    exec(
        &desk.store,
        senders,
        &args![r#"["@other.example"]"#, desk.credential],
    )
    .await;
    assert_eq!(
        refusal(message).await,
        Some(ReplayRefusal::SenderNotAuthorized)
    );
    exec(
        &desk.store,
        senders,
        &args![r#"["@sender.example"]"#, desk.credential],
    )
    .await;

    let mut deny = document(desk.pool, &[desk.account]);
    deny.rules = vec![Rule {
        name: Name::try_from("deny".to_owned()).unwrap(),
        when: Condition::RecipientDomain("example.net".parse().unwrap()),
        action: Action::Deny,
    }];
    let edit = desk.save(desk.policy, 2, deny).await.unwrap().edit;
    assert_eq!(refusal(message).await, Some(ReplayRefusal::PolicyDenied));
    desk.save(desk.policy, edit, document(desk.pool, &[desk.account]))
        .await
        .unwrap();

    let delivered = desk.send(&["bob@example.net"]).await;
    desk.until(delivered, |state| state == JobState::Done).await;
    assert_eq!(
        refusal(delivered).await,
        Some(ReplayRefusal::NothingToReplay)
    );

    let otp = desk.dead(MessageClass::Otp, &["cid@example.net"]).await;
    desk.clock.advance(MessageClass::Otp.default_ttl());
    let revive = ReplayOptions {
        send_at: None,
        expires_at: Some(desk.clock.now().plus(Duration::from_secs(3600))),
    };
    let revived = desk.replay_as(&desk.owner, otp, revive).await;
    assert_eq!(revived.refusal, Some(ReplayRefusal::ExpiredForGood));

    desk.clock.advance(BODIES_KEPT);
    let revive = ReplayOptions {
        send_at: None,
        expires_at: Some(desk.clock.now().plus(Duration::from_secs(3600))),
    };
    assert_eq!(refusal(message).await, Some(ReplayRefusal::Expired));
    while desk
        .store
        .purge_expired(desk.clock.now(), 100)
        .await
        .unwrap()
        > 0
    {}
    let deleted = desk.replay_as(&desk.owner, message, revive).await;
    assert_eq!(deleted.refusal, Some(ReplayRefusal::PayloadDeleted));
    assert_eq!(desk.count("messages").await, 3, "nothing was created");
    assert!(!desk.actions().await.contains(&"message.replay".to_owned()));
}

pub async fn retention_keeps_a_body_that_a_replay_needs(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let message = desk
        .dead(MessageClass::Transactional, &["ann@example.net"])
        .await;
    let reach = desk
        .owner
        .caller
        .reach(right::MessageReplay, Scope::Instance)
        .unwrap();
    let list = async || {
        let filter = DeadLetterFilter::default();
        desk.operations
            .dead_letters(&reach, &filter, None, 10)
            .await
            .unwrap()
    };
    let deadline = desk.clock.now().plus(BODIES_KEPT);
    assert_eq!(list().await[0].payload_kept_until, Some(deadline));
    let purge = async || {
        while desk
            .store
            .purge_expired(desk.clock.now(), 100)
            .await
            .unwrap()
            > 0
        {}
        let kept = desk.texts("SELECT id AS value FROM payloads WHERE body_enc IS NOT NULL");
        kept.await.len()
    };
    desk.clock.advance(BODIES_KEPT - Duration::from_secs(1));
    let end = desk.clock.now().plus(Duration::from_secs(90 * 24 * 3600));
    let options = ReplayOptions {
        send_at: Some(desk.clock.now().plus(Duration::from_secs(40 * 24 * 3600))),
        expires_at: Some(end),
    };
    let replay = desk
        .replay_as(&desk.owner, message, options)
        .await
        .replay
        .unwrap();
    assert_eq!(list().await[0].payload_kept_until, None, "it is in use");
    desk.clock.advance(Duration::from_secs(39 * 24 * 3600));
    assert_eq!(purge().await, 1, "the replay still needs it");
    desk.clock.advance(Duration::from_secs(24 * 3600));
    desk.worker.wake();
    desk.until(replay, |state| state == JobState::Done).await;
    assert_eq!(purge().await, 1);
    desk.clock.advance(BODIES_KEPT);
    assert_eq!(purge().await, 0);
    let keys = desk.store.db.key_usage().await.unwrap();
    assert_eq!(desk.count("payloads").await, 1, "the row stays");
    let ids = desk.texts("SELECT id AS value FROM payloads").await;
    let ids = ids.iter().map(|id| id.parse().unwrap()).collect();
    assert!(
        desk.store
            .referenced_payloads(ids)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!keys.data.is_empty());
}

pub async fn dead_letters_are_filtered_and_paged(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let mut sent = Vec::new();
    for i in 0..3 {
        let class = [MessageClass::Transactional, MessageClass::Notification][i % 2];
        sent.push(desk.dead(class, &[&format!("user{i}@example.net")]).await);
        desk.clock.advance(Duration::from_secs(10));
    }
    desk.send(&["fine@example.net"]).await;
    let caller = &desk.owner.caller;
    let reach = caller.reach(right::MessageReplay, Scope::Instance).unwrap();
    let list = async |filter: DeadLetterFilter, after, limit| {
        let letters = desk.operations.dead_letters(&reach, &filter, after, limit);
        letters.await.unwrap()
    };
    let ids = |letters: &[mailculvert_app::operate::DeadLetter]| {
        letters
            .iter()
            .map(|letter| letter.message)
            .collect::<Vec<_>>()
    };
    let all = list(DeadLetterFilter::default(), None, 10).await;
    assert_eq!(ids(&all), [sent[2], sent[1], sent[0]]);
    assert_eq!(all[0].reason, "permanent_rejection");
    assert_eq!((all[0].failed_recipients, all[0].attempts.len()), (1, 1));
    assert_eq!(all[0].policy, Some((desk.policy, 1)));
    let first = list(DeadLetterFilter::default(), None, 1).await;
    let after = mailculvert_app::operate::DeadLetterCursor {
        ended_at: first[0].ended_at,
        message: first[0].message,
    };
    assert_eq!(
        ids(&list(DeadLetterFilter::default(), Some(after), 10).await),
        sent[..2].iter().rev().copied().collect::<Vec<_>>()
    );
    let filters: [(DeadLetterFilter, usize); 6] = [
        (
            DeadLetterFilter {
                class: Some(MessageClass::Notification),
                ..Default::default()
            },
            1,
        ),
        (
            DeadLetterFilter {
                provider: Some("smtp".parse().unwrap()),
                ..Default::default()
            },
            3,
        ),
        (
            DeadLetterFilter {
                provider: Some("resend".parse().unwrap()),
                ..Default::default()
            },
            0,
        ),
        (
            DeadLetterFilter {
                reason: Some("expired".to_owned()),
                ..Default::default()
            },
            0,
        ),
        (
            DeadLetterFilter {
                from: Some(all[1].ended_at),
                ..Default::default()
            },
            2,
        ),
        (
            DeadLetterFilter {
                to: Some(all[1].ended_at),
                ..Default::default()
            },
            1,
        ),
    ];
    for (filter, count) in filters {
        assert_eq!(
            list(filter.clone(), None, 10).await.len(),
            count,
            "{filter:?}"
        );
    }
    let foreign = [workspace(2)];
    let filter = DeadLetterFilter::default();
    let seen = mailculvert_app::operate::QueueViews::dead_letters(
        &desk.store,
        &foreign,
        &filter,
        None,
        10,
    );
    assert!(seen.await.unwrap().is_empty());

    let filter = Selection::Filter(DeadLetterFilter::default(), None);
    let options = ReplayOptions::default();
    let replayed = desk
        .operations
        .replay(&reach, filter, options, reason())
        .await
        .unwrap();
    assert_eq!((replayed.0.len(), replayed.1), (3, None));
    assert!(replayed.0.iter().all(|outcome| outcome.refusal.is_none()));
    let too_many = Selection::Messages(
        (0..=MAX_REPLAYS)
            .map(|_| MessageId::new(fixture::START, random_bytes()))
            .collect(),
    );
    let refused = desk
        .operations
        .preview_replay(&reach, too_many, options)
        .await;
    assert!(matches!(refused, Err(Refusal::Invalid(_))));
}

// Policies and the simulator --------------------------------------------------------------

pub async fn one_of_two_operators_saves_a_policy(backend: &Backend) {
    let desk = Arc::new(desk(backend).await);
    let mut saves = JoinSet::new();
    for attempts in [2_u32, 3] {
        let desk = desk.clone();
        saves.spawn(async move {
            let mut document = document(desk.pool, &[desk.account]);
            document.limits.max_attempts = NonZeroU32::new(attempts);
            desk.save(desk.policy, 2, document).await
        });
    }
    let results = saves.join_all().await;
    let saved: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(saved.len(), 1);
    assert_eq!(
        (
            saved[0].active_version,
            saved[0].latest_version,
            saved[0].edit
        ),
        (2, 2, 3)
    );
    let refused = results.iter().find_map(|r| r.as_ref().err());
    assert_eq!(refused, Some(&Refusal::Stale));
    let actions = desk.actions().await;
    assert_eq!(actions.iter().filter(|a| *a == "policy.save").count(), 1);
}

pub async fn a_policy_is_checked_for_every_environment_it_serves(backend: &Backend) {
    let desk = desk(backend).await;
    let capture = add_account(&desk.store, Some(tenant().workspace), None).await;
    let sql = "UPDATE accounts SET kind = 'capture_only' WHERE id = ?";
    exec(&desk.store, sql, &args![capture]).await;
    let foreign = add_account(&desk.store, Some(fixture::tenant(2).workspace), None).await;
    let problems = |refusal: Refusal| match refusal {
        Refusal::Invalid(errors) => {
            let errors = errors.into_iter().map(|e| (e.path, e.code));
            errors.collect::<Vec<_>>()
        }
        other => panic!("{other:?}"),
    };
    let mut wrong = document(desk.pool, &[desk.account, foreign]);
    wrong.default = Action::UsePool(new_id!(PoolId));
    let found = problems(desk.create_policy(wrong).await.unwrap_err());
    assert_eq!(
        found,
        [
            ("default".to_owned(), "unknown_pool"),
            ("pools[0]".to_owned(), "unreachable_pool"),
            ("pools[0].members[1].target".to_owned(), "unknown_account"),
        ]
    );

    let staging = TenantScope {
        environment: Environment::Staging,
        ..tenant()
    };
    let policy = desk
        .create_policy(document(desk.pool, &[capture]))
        .await
        .unwrap();
    let bound = desk.bind(policy.id, staging).await.unwrap();
    assert_eq!(bound.bindings, [staging]);
    let not_allowed = [(
        "pools[0].members[0].target".to_owned(),
        "capture_only_in_production",
    )];
    let refused = desk.bind(policy.id, tenant()).await.unwrap_err();
    assert_eq!(problems(refused), not_allowed);
    let other = TenantScope {
        workspace: tenant().workspace,
        ..fixture::tenant(2)
    };
    let refused = desk.bind(policy.id, other).await.unwrap_err();
    assert_eq!(refused, ErrorCode::NotFound.into());

    // The older version was fine for staging, and is not for production.
    let good = document(desk.pool, &[desk.account]);
    let saved = desk.save(policy.id, bound.edit, good).await.unwrap();
    let bound = desk.bind(policy.id, tenant()).await.unwrap();
    assert_eq!(bound.bindings.len(), 2);
    let caller = &desk.owner.caller;
    let activate = async |edit, version| {
        let proof = caller.authorize(right::RouteManage, workspace(1)).unwrap();
        desk.operations
            .activate_policy(proof, policy.id, edit, version)
            .await
    };
    assert_eq!(activate(saved.edit, 1).await.unwrap_err(), Refusal::Stale);
    assert_eq!(
        problems(activate(bound.edit, 1).await.unwrap_err()),
        not_allowed
    );
    assert_eq!(
        activate(bound.edit, 9).await.unwrap_err(),
        ErrorCode::NotFound.into()
    );
    assert_eq!(activate(bound.edit, 2).await.unwrap().active_version, 2);

    let reach = caller.reach(right::RouteRead, Scope::Instance).unwrap();
    let found = desk
        .operations
        .compare_policies(&reach, policy.id, 1, 2)
        .await
        .unwrap();
    assert_eq!(found.len(), 2, "one member went, one came: {found:?}");
    let versions = desk
        .operations
        .policy_versions(&reach, policy.id, None, 10)
        .await
        .unwrap();
    assert_eq!(
        versions.iter().map(|v| v.version).collect::<Vec<_>>(),
        [2, 1]
    );

    // A member of one project sees the policy that routes its mail, and only its own bindings.
    let project = |n| Scope::Project {
        workspace: fixture::tenant(n).workspace,
        project: fixture::tenant(n).project,
    };
    let one = session(&desk, 5, BuiltinRole::Viewer, project(1)).await;
    let two = session(&desk, 6, BuiltinRole::Viewer, project(2)).await;
    let reach = one.caller.reach(right::RouteRead, Scope::Instance).unwrap();
    let seen = desk.operations.policies(&reach, None, 10).await.unwrap();
    assert_eq!(seen.iter().map(|p| p.id).collect::<Vec<_>>(), [policy.id]);
    let reach = two.caller.reach(right::RouteRead, Scope::Instance).unwrap();
    assert!(
        desk.operations
            .policies(&reach, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let hidden = desk
        .operations
        .policy_document(&reach, policy.id, None)
        .await;
    assert_eq!(hidden.unwrap_err(), ErrorCode::NotFound.into());
}

/// Seen by the real dispatcher: what the provider can do and what the account is set up for.
pub async fn only_an_account_with_a_webhook_reports_deliveries(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let mut reported = Vec::new();
    for secrets in [r#"["password"]"#, r#"["password","webhook_secret"]"#] {
        let sql = "UPDATE accounts SET secret_names = ? WHERE id = ?";
        exec(&desk.store, sql, &args![secrets, desk.account]).await;
        let message = desk.send(&["ann@example.net"]).await;
        desk.until(message, |job| job.is_terminal()).await;
        let mut tx = desk.store.db.read().await.unwrap();
        let sql = "SELECT reports_delivery FROM attempts WHERE message_id = ?";
        let row = tx.row(sql, &args![message]).await.unwrap().unwrap();
        reported.push(row.flag("reports_delivery").unwrap());
    }
    assert_eq!(reported, [false, true]);
}

pub async fn a_simulation_changes_no_byte_of_the_database(backend: &Backend) {
    let desk = desk(backend).await;
    let cheap = add_account(&desk.store, Some(tenant().workspace), None).await;
    let owner = LimitOwner::Workspace(tenant().workspace);
    desk.create_limit(owner, Purpose::Cap, 100, Period::Hour)
        .await;
    let price = |micros| Cost {
        micros,
        currency: "USD".parse().unwrap(),
    };
    let caller = &desk.owner.caller;
    for (account, cost) in [(desk.account, 400), (cheap, 100)] {
        let proof = caller
            .authorize(right::ProviderManage, workspace(1))
            .unwrap();
        let priced = desk
            .admin
            .set_account_cost(proof, account, Some(price(cost)), 3)
            .await;
        assert_eq!(priced.unwrap().cost, Some(price(cost)));
    }
    let mut document = document(desk.pool, &[desk.account, cheap]);
    document.pools[0].strategy = Strategy::RoundRobin;
    desk.save(desk.policy, 2, document.clone()).await.unwrap();
    let message = desk.send(&["ann@example.net", "bob@example.org"]).await;

    let before = desk.everything().await;
    let policies = caller.reach(right::RouteRead, Scope::Instance).unwrap();
    let messages = caller.reach(right::MessageRead, Scope::Instance).unwrap();
    let ask = async |route, message| {
        let proof = caller.authorize(right::RouteRead, Scope::Environment(tenant()));
        let result =
            desk.operations
                .simulate(proof.unwrap(), &policies, Some(&messages), route, message);
        result.await
    };
    let hypothetical = || {
        SimulationMessage::New(Hypothetical {
            sender: "app@sender.example".to_owned(),
            from: None,
            recipients: vec!["ann@example.net".to_owned()],
            hidden: vec![],
            attachments: vec![],
            class: MessageClass::Transactional,
            size: 1000,
            credential: None,
            raw_mime: true,
            eight_bit: false,
        })
    };
    document.pools[0].strategy = Strategy::CostBased;
    let draft = || RouteChoice::Draft(Box::new(document.clone()));
    for _ in 0..3 {
        let stored = ask(RouteChoice::Bound, SimulationMessage::Stored(message))
            .await
            .unwrap();
        // Round robin starts with the first account, however often somebody asks.
        assert_eq!(stored.decisions[0].selected(), Some(desk.account));
        assert_eq!(stored.decisions[0].policy_version.get(), 2);
        let old = RouteChoice::Policy(desk.policy, Some(1));
        assert_eq!(
            ask(old, hypothetical()).await.unwrap().decisions[0].selected(),
            Some(desk.account)
        );
        let drafted = ask(draft(), hypothetical()).await.unwrap();
        assert_eq!(
            drafted.decisions[0].selected(),
            Some(cheap),
            "the cheaper one"
        );
        assert_eq!(drafted.decisions[0].scores[0].members[0].value, Some(100));
    }
    let mut wrong = document.clone();
    wrong.pools[0].members.clear();
    let refused = ask(RouteChoice::Draft(Box::new(wrong)), hypothetical()).await;
    assert!(matches!(refused, Err(Refusal::Invalid(_))));
    let after = desk.everything().await;
    assert!(before == after, "the simulator wrote something");
    assert!(desk.providers.started().is_empty());

    desk.start();
    desk.until(message, |state| state == JobState::Done).await;
    assert_eq!(desk.providers.started()[0].0, desk.account);
    assert!(
        before != desk.everything().await,
        "the comparison notices nothing"
    );
}

// Limits ----------------------------------------------------------------------------------

pub async fn a_lower_cap_blocks_and_never_goes_negative(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let owner = LimitOwner::Workspace(tenant().workspace);
    let id = desk
        .create_limit(owner, Purpose::Cap, 10, Period::Hour)
        .await;
    for i in 0..4 {
        let message = desk.send(&[&format!("user{i}@example.net")]).await;
        desk.until(message, |state| state == JobState::Done).await;
    }
    let caller = &desk.owner.caller;
    let change = async |version, cap, period| {
        let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
        desk.operations
            .change_limit(proof, id, version, edit(cap, period))
            .await
    };
    let lowered = change(1, 2, Period::Hour).await.unwrap();
    assert_eq!((lowered.usage.consumed, lowered.usage.reserved), (4, 0));
    assert_eq!(lowered.record.limit.remaining(lowered.usage), 0);
    assert_eq!(
        change(1, 5, Period::Hour).await.unwrap_err(),
        Refusal::Stale
    );
    let blocked = desk.send(&["blocked@example.net"]).await;
    desk.until(blocked, |state| state == JobState::Deferred)
        .await;
    assert_eq!(desk.providers.started().len(), 4);

    let adjust = async |delta: i64| {
        // At another time each, so that the history has an order.
        let later = fixture::START.plus(Duration::from_secs(delta.unsigned_abs()));
        let caller = caller.at(later);
        let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
        desk.operations
            .adjust_limit(proof, id, delta, reason())
            .await
    };
    let refused = adjust(-5).await.unwrap_err();
    assert!(matches!(&refused, Refusal::Invalid(errors) if errors[0].code == "below_zero"));
    assert_eq!(adjust(3).await.unwrap().usage.consumed, 7);
    assert_eq!(adjust(-6).await.unwrap().usage.consumed, 1);
    let reach = caller.reach(right::QuotaRead, Scope::Instance).unwrap();
    let history = desk
        .operations
        .limit_adjustments(&reach, id, None, 10)
        .await
        .unwrap();
    assert_eq!(history.iter().map(|a| a.delta).collect::<Vec<_>>(), [-6, 3]);
    let older = desk
        .operations
        .limit_adjustments(&reach, id, Some(history[0].id.clone()), 10);
    assert_eq!(older.await.unwrap().len(), 1);
    let buckets = desk
        .operations
        .limit_history(&reach, id, None, 10)
        .await
        .unwrap();
    assert_eq!(
        buckets
            .iter()
            .map(|(_, usage)| usage.consumed)
            .collect::<Vec<_>>(),
        [1]
    );

    let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
    desk.operations.delete_limit(proof, id, 2).await.unwrap();
    assert_eq!(
        desk.limit(&desk.owner, id).await.unwrap_err(),
        ErrorCode::NotFound.into()
    );
    desk.clock.advance(Duration::from_secs(3601));
    desk.worker.wake();
    desk.until(blocked, |state| state == JobState::Done).await;
}

pub async fn another_period_keeps_what_was_used(backend: &Backend) {
    let desk = desk(backend).await;
    let owner = LimitOwner::Account(desk.account);
    let id = desk
        .create_limit(owner, Purpose::Cap, 10, Period::Hour)
        .await;
    desk.clock.advance(Duration::from_secs(1800));
    desk.providers.script(
        desk.account,
        [Turn::Accept, Turn::AcceptAfter(Duration::from_millis(700))],
    );
    desk.start();
    let first = desk.send(&["ann@example.net"]).await;
    desk.until(first, |state| state == JobState::Done).await;
    let second = desk.send(&["bob@example.net"]).await;
    for _ in 0..500 {
        if desk.limit(&desk.owner, id).await.unwrap().0.usage.reserved == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let caller = &desk.owner.caller.at(desk.clock.now());
    let periods = [
        Period::Minute,
        Period::Rolling24Hours,
        Period::Second,
        Period::Hour,
    ];
    for (version, period) in (1..).zip(periods) {
        let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
        let changed = desk
            .operations
            .change_limit(proof, id, version, edit(10, period.clone()));
        let usage = changed.await.unwrap().usage;
        assert_eq!((usage.consumed, usage.reserved), (1, 1), "{period:?}");
    }
    // The attempt was reserved in the first period and settles in the last.
    desk.until(second, |state| state == JobState::Done).await;
    let usage = desk.limit(&desk.owner, id).await.unwrap().0.usage;
    assert_eq!((usage.consumed, usage.reserved), (2, 0));
}

pub async fn a_free_allowance_is_counted_and_never_enforced(backend: &Backend) {
    let desk = desk(backend).await;
    let paid = add_account(&desk.store, Some(tenant().workspace), None).await;
    let mut document = document(desk.pool, &[paid, desk.account]);
    document.pools[0].strategy = Strategy::FreeTierFirst;
    desk.save(desk.policy, 2, document).await.unwrap();
    let owner = LimitOwner::Account(desk.account);
    let id = desk
        .create_limit(owner, Purpose::FreeAllowance, 2, Period::Hour)
        .await;
    desk.start();
    for i in 0..4 {
        let message = desk.send(&[&format!("user{i}@example.net")]).await;
        desk.until(message, |state| state == JobState::Done).await;
    }
    let used: Vec<_> = desk
        .providers
        .started()
        .iter()
        .map(|(account, _)| *account)
        .collect();
    assert_eq!(used, [desk.account, desk.account, paid, paid]);
    assert_eq!(
        desk.limit(&desk.owner, id).await.unwrap().0.usage.consumed,
        2
    );
}

pub async fn a_shared_limit_shows_only_to_whom_it_applies(backend: &Backend) {
    let desk = desk(backend).await;
    let shared = add_account(&desk.store, None, None).await;
    let closed = add_account(&desk.store, None, None).await;
    let chosen = "UPDATE accounts SET shared_with_all = 0 WHERE id = ?";
    exec(&desk.store, chosen, &args![closed]).await;
    let access = "INSERT INTO account_access (account_id, workspace_id) VALUES (?, ?)";
    exec(
        &desk.store,
        access,
        &args![closed, fixture::tenant(2).workspace],
    )
    .await;
    let cap = Purpose::Cap;
    let hour = || Period::Hour;
    let on_shared = desk
        .create_limit(LimitOwner::Account(shared), cap, 10, hour())
        .await;
    let on_closed = desk
        .create_limit(LimitOwner::Account(closed), cap, 10, hour())
        .await;
    let on_provider = desk
        .create_limit(
            LimitOwner::Provider("smtp".parse().unwrap()),
            cap,
            10,
            hour(),
        )
        .await;
    let on_credential = desk
        .create_limit(LimitOwner::Credential(desk.credential), cap, 10, hour())
        .await;
    let one = session(&desk, 5, BuiltinRole::Admin, workspace(1)).await;
    let two = session(&desk, 6, BuiltinRole::Admin, workspace(2)).await;
    let seen = async |by: &Session| {
        let reach = by.caller.reach(right::QuotaRead, Scope::Instance).unwrap();
        let limits = desk.operations.limits(&reach, None, 10).await.unwrap();
        let limits = limits
            .iter()
            .map(|l| (l.record.limit.id(), l.is_shared(&reach)));
        limits.collect::<BTreeMap<_, _>>()
    };
    let expected = [
        (on_shared, true),
        (on_provider, true),
        (on_credential, false),
    ];
    assert_eq!(seen(&one).await, expected.into());
    let expected = [(on_shared, true), (on_provider, true), (on_closed, true)];
    assert_eq!(seen(&two).await, expected.into());
    assert!(desk.limit(&two, on_credential).await.is_err());
    // Nobody but the owner learns who changed or used it.
    let reach = one.caller.reach(right::QuotaRead, Scope::Instance).unwrap();
    for id in [on_shared, on_provider] {
        assert!(
            desk.operations
                .limit_history(&reach, id, None, 10)
                .await
                .is_err()
        );
        assert!(
            desk.operations
                .limit_adjustments(&reach, id, None, 10)
                .await
                .is_err()
        );
        let scope = desk.operations.locate_limit(&one.caller, id).await.unwrap();
        let refused = one.caller.authorize(right::QuotaManage, scope).unwrap_err();
        assert_eq!(refused.code(), ErrorCode::PermissionDenied);
    }
    let foreign = LimitOwner::Project(tenant().project);
    let refused = desk.operations.locate_owner(&two.caller, &foreign).await;
    assert_eq!(refused.unwrap_err(), ErrorCode::NotFound.into());
}

// Suppressions ----------------------------------------------------------------------------

pub async fn suppressed_recipients_get_nothing_from_the_start(backend: &Backend) {
    let desk = desk(backend).await;
    desk.start();
    let project = Scope::Project {
        workspace: tenant().workspace,
        project: tenant().project,
    };
    let addresses = [
        "Ann@Example.net",
        "nonsense",
        "ann@example.net",
        "bob@example.net",
    ];
    let imported = desk.suppress(project, &addresses).await;
    assert_eq!((imported.added.len(), imported.already_present), (2, 1));
    assert_eq!(imported.invalid, [1]);
    let again = desk.suppress(project, &["ann@example.net"]).await;
    assert_eq!((again.added.len(), again.already_present), (0, 1));

    let transactional = MessageClass::Transactional;
    let all = desk
        .submit(transactional, &["ann@example.net", "bob@example.net"], None)
        .await;
    assert_eq!(
        all.unwrap_err().error().code(),
        ErrorCode::RecipientSuppressed
    );
    assert_eq!(
        desk.count("messages").await + desk.count("submissions").await,
        0
    );
    assert_eq!(desk.count("payloads").await, 0);
    let some = desk.send(&["ann@example.net", "cid@example.net"]).await;
    desk.until(some, |state| state == JobState::Done).await;
    assert_eq!(
        desk.recipients(some).await,
        [State::Suppressed, State::ProviderAccepted]
    );
    assert_eq!(desk.copies().len(), 1);
    let state = desk.texts("SELECT state AS value FROM messages").await;
    assert_eq!(state, [MessageState::Partial.as_str()]);

    let caller = &desk.owner.caller;
    let reach = caller.reach(right::MessageRead, Scope::Instance).unwrap();
    let list = async |address: Option<&str>| {
        let filter = SuppressionFilter {
            address: address.map(|text| text.parse().unwrap()),
        };
        desk.operations
            .suppressions(&reach, &filter, None, 10)
            .await
            .unwrap()
    };
    assert_eq!(list(None).await.len(), 2);
    let ann = list(Some("ann@example.net")).await.remove(0);
    assert_eq!(
        (ann.reason.as_str(), ann.project),
        ("test", Some(tenant().project))
    );
    let foreign = [workspace(2)];
    let filter = SuppressionFilter::default();
    let now = desk.clock.now();
    let seen = mailculvert_app::operate::SuppressionStore::suppressions(
        &desk.store,
        &foreign,
        &filter,
        None,
        10,
        now,
    );
    assert!(seen.await.unwrap().is_empty());
    let proof = caller.authorize(right::QueueControl, ann.scope()).unwrap();
    desk.operations
        .remove_suppression(proof, ann.id, reason())
        .await
        .unwrap();
    let message = desk.send(&["ann@example.net"]).await;
    desk.until(message, |state| state == JobState::Done).await;
    let audit = desk
        .texts("SELECT after_value AS value FROM audit_entries WHERE after_value IS NOT NULL")
        .await;
    assert!(audit.iter().all(|entry| !entry.contains('@')), "{audit:?}");
}
