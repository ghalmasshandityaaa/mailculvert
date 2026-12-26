use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

use mailculvert_app::ports::{
    AcceptRequest, Accepted, AccountRecord, ClaimRequest, ClaimedJob, DispatchStore, JobOrder,
    JobRecipient, Lease, LeaseError, LeaseRequest, PastAttemptRow, PrepareAttempt, Prepared,
    Recheck, ReleaseJob, RoutingInputs, SealedPayload, SettleAttempt, StoreError, SubmissionStore,
};
use mailculvert_app::{
    admin::{ChangeError, Changing, Reading},
    identity::AuditEntry,
    operate::{
        MessageControl, MessagePlace, NewQueuePause, OrderOutcome, QueuePart, ReplayOrder,
        Replayed, ResolveUnknown, StoredMessage,
    },
};
use mailculvert_domain::{
    id::{
        AccountId, AttemptId, JobId, LimitId, MessageId, PayloadId, PolicyId, ProjectId,
        QuotaGroupId, RecipientId, SubmissionId,
    },
    permission::{Resource, Scope},
    quota::{Figure, Limit, LimitOwner, Refused, Settlement, Usage},
    replay::{self, ReplayRefusal, ReplayTerms},
    routing::{Cursors, Decision, LimitUsage, Policy},
    state::{
        AttemptLifecycle, AttemptOutcome, AttemptPhase, JobLifecycle, JobState, LeaseEnd,
        OperatorOrder, Ordered, RecipientLifecycle, RecipientOutcome, RecipientState,
        recover_expired_lease,
    },
    submission::{EmailAddress, Environment, MessageClass, Origin, Submission, TenantScope},
    time::Timestamp,
};

use tokio::time::Instant;

use crate::{MemoryPayloads, entropy::SplitMix64, lock};

const CALLS_PER_INSTANT: u32 = 100_000;
pub const SLOW: Duration = Duration::from_secs(5);

/// One method of the store ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Operation {
    Accept,
    Claim,
    Renew,
    RoutingInputs,
    SaveCursors,
    Recheck,
    Prepare,
    MarkCommitting,
    Settle,
    Release,
    Recover,
    /// Any change that an operator asks for.
    Operate,
}

/// What goes wrong in one call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreFault {
    /// Fails, and nothing was written.
    Fail,
    /// The write is committed, but the caller sees a failure.
    FailAfterCommit,
    /// Never answers, and nothing was written. With an abort this is a crash before the write.
    Hang,
    /// Never answers after the commit. With an abort this is a crash right after the write.
    HangAfterCommit,
    /// Takes [`SLOW`] before it writes.
    Slow,
    /// Answers only [`SLOW`] after the commit.
    SlowAfterCommit,
}

type IdempotencyScope = (ProjectId, Environment, &'static str, String);

struct Original {
    fingerprint: [u8; 32],
    submission: SubmissionId,
    message: MessageId,
    expires_at: Timestamp,
}

struct Attempt {
    id: AttemptId,
    account: AccountId,
    life: AttemptLifecycle,
    recipients: Vec<RecipientId>,
    reserved: Vec<(Limit, Timestamp, u64)>,
    charging: mailculvert_domain::quota::ChargingRule,
    started_at: Timestamp,
    finished_at: Timestamp,
}

struct Job {
    message: MessageId,
    submission: Submission,
    payload: SealedPayload,
    recipients: Vec<JobRecipient>,
    life: JobLifecycle,
    reason: Option<&'static str>,
    run_at: Timestamp,
    /// Order of acceptance.
    seq: usize,
    parent: Option<MessageId>,
    /// Recipients for which an attempt ever ended as accepted or unknown.
    handed_over: BTreeSet<RecipientId>,
    fence: i64,
    lease_until: Timestamp,
    failed_attempts: u32,
    first_attempt_at: Option<Timestamp>,
    attempts: Vec<Attempt>,
    requested: Option<OperatorOrder>,
    sender_allowed: bool,
}

#[derive(Default)]
struct State {
    accounts: BTreeMap<AccountId, AccountRecord>,
    groups: BTreeMap<AccountId, QuotaGroupId>,
    /// In ID order, which is also the locking order of a real store.
    limits: BTreeMap<LimitId, Limit>,
    buckets: BTreeMap<(LimitId, Timestamp), Usage>,
    policies: BTreeMap<(ProjectId, Environment), Policy>,
    cursors: BTreeMap<PolicyId, Cursors>,
    jobs: BTreeMap<JobId, Job>,
    originals: BTreeMap<IdempotencyScope, Original>,
    suppressed: BTreeSet<String>,
    pauses: Vec<QueuePart>,
    decisions: Vec<(MessageId, Decision)>,
    faults: BTreeMap<Operation, VecDeque<StoreFault>>,
    chaos: Option<(SplitMix64, u64)>,
    log: Vec<(Operation, Option<JobId>)>,
    claims: Vec<(MessageClass, MessageId)>,
    /// Calls since the time last moved.
    calls_now: Option<(Instant, u32)>,
    /// The project whose job was claimed last.
    served: BTreeMap<MessageClass, ProjectId>,
}

/// What a test may look at.
#[derive(Clone, Debug)]
pub struct JobView {
    pub id: JobId,
    pub message: MessageId,
    /// The message that this one replays.
    pub parent: Option<MessageId>,
    pub addresses: Vec<EmailAddress>,
    pub class: MessageClass,
    pub expires_at: Timestamp,
    pub state: JobState,
    pub reason: Option<&'static str>,
    pub run_at: Timestamp,
    pub fence: i64,
    pub failed_attempts: u32,
    pub recipients: Vec<RecipientState>,
    pub attempts: Vec<AttemptView>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptView {
    pub account: AccountId,
    pub phase: AttemptPhase,
    pub outcome: Option<AttemptOutcome>,
}

/// Follows the port contracts through the domain's own state machines, and refuses writes that
/// break them. Each call is atomic.
#[derive(Clone)]
pub struct MemoryStore {
    state: Arc<Mutex<State>>,
    payloads: MemoryPayloads,
}

fn unavailable() -> StoreError {
    StoreError::Unavailable("scripted failure".into())
}

const fn corrupt(reason: &'static str) -> StoreError {
    StoreError::Corrupt(reason)
}

impl MemoryStore {
    pub fn new(payloads: MemoryPayloads) -> Self {
        Self {
            state: Arc::default(),
            payloads,
        }
    }

    // Setup ------------------------------------------------------------------------

    /// Adds or replaces an account. Give a changed account a higher version.
    pub fn put_account(&self, account: AccountRecord) {
        lock(&self.state).accounts.insert(account.id, account);
    }

    pub fn put_in_group(&self, account: AccountId, group: QuotaGroupId) {
        lock(&self.state).groups.insert(account, group);
    }

    pub fn put_limit(&self, limit: Limit) {
        lock(&self.state).limits.insert(limit.id(), limit);
    }

    pub fn put_policy(&self, tenant: TenantScope, policy: Policy) {
        let key = (tenant.project, tenant.environment);
        lock(&self.state).policies.insert(key, policy);
    }

    pub fn suppress(&self, address: &str) {
        lock(&self.state).suppressed.insert(address.to_owned());
    }

    /// What an operator asks for while the job may be leased.
    pub fn ask(&self, message: MessageId, order: OperatorOrder) {
        for job in lock(&self.state).jobs.values_mut() {
            if job.message == message {
                job.requested = Some(order);
            }
        }
    }

    pub fn revoke_sender(&self, message: MessageId) {
        for job in lock(&self.state).jobs.values_mut() {
            if job.message == message {
                job.sender_allowed = false;
            }
        }
    }

    /// The next calls of `operation` go wrong in this order.
    pub fn fail(&self, operation: Operation, faults: impl IntoIterator<Item = StoreFault>) {
        let mut state = lock(&self.state);
        state.faults.entry(operation).or_default().extend(faults);
    }

    /// Every call fails with this probability, before or after its commit.
    pub fn chaos(&self, seed: u64, percent: u64) {
        lock(&self.state).chaos = (percent > 0).then_some((SplitMix64(seed), percent));
    }

    /// Takes the lease away, as recovery and a claim by another worker would.
    pub fn steal(&self, message: MessageId) {
        for job in lock(&self.state).jobs.values_mut() {
            if job.message == message {
                job.fence += 1;
            }
        }
    }

    // Observation -------------------------------------------------------------------

    pub fn jobs(&self) -> Vec<JobView> {
        lock(&self.state)
            .jobs
            .iter()
            .map(|(id, job)| view(*id, job))
            .collect()
    }

    pub fn job(&self, message: MessageId) -> Option<JobView> {
        let state = lock(&self.state);
        let (id, job) = state.jobs.iter().find(|(_, job)| job.message == message)?;
        Some(view(*id, job))
    }

    pub fn payload_ids(&self) -> Vec<PayloadId> {
        let state = lock(&self.state);
        state.jobs.values().map(|job| job.payload.id).collect()
    }

    /// Every call that reached the store, refused ones included, with the job it concerned.
    pub fn log(&self) -> Vec<(Operation, Option<JobId>)> {
        lock(&self.state).log.clone()
    }

    /// Claimed messages in order.
    pub fn claims(&self) -> Vec<(MessageClass, MessageId)> {
        lock(&self.state).claims.clone()
    }

    /// Over all time, whatever the window.
    pub fn usage(&self, limit: LimitId) -> Usage {
        let state = lock(&self.state);
        let buckets = state.buckets.iter().filter(|((id, _), _)| *id == limit);
        buckets.fold(Usage::default(), |sum, (_, usage)| Usage {
            consumed: sum.consumed + usage.consumed,
            reserved: sum.reserved + usage.reserved,
            elsewhere: sum.elsewhere + usage.elsewhere,
        })
    }

    /// Every decision that led to an attempt, in order.
    pub fn decisions(&self) -> Vec<(MessageId, Decision)> {
        lock(&self.state).decisions.clone()
    }

    pub fn cursors(&self, policy: PolicyId) -> Option<Cursors> {
        lock(&self.state).cursors.get(&policy).cloned()
    }

    async fn call<T, E: From<StoreError>>(
        &self,
        operation: Operation,
        job: Option<JobId>,
        apply: impl FnOnce(&mut State) -> Result<T, E> + Send,
    ) -> Result<T, E> {
        // Lets other tasks run between any two calls, as a real database would.
        tokio::task::yield_now().await;
        let fault = {
            let mut state = lock(&self.state);
            state.count_call();
            let scripted = state
                .faults
                .get_mut(&operation)
                .and_then(VecDeque::pop_front);
            scripted.or_else(|| {
                let (random, percent) = state.chaos.as_mut()?;
                (random.next() % 100 < *percent).then(|| {
                    if random.next().is_multiple_of(2) {
                        StoreFault::Fail
                    } else {
                        StoreFault::FailAfterCommit
                    }
                })
            })
        };
        match fault {
            Some(StoreFault::Fail) => return Err(unavailable().into()),
            Some(StoreFault::Hang) => std::future::pending().await,
            Some(StoreFault::Slow) => tokio::time::sleep(SLOW).await,
            _ => {}
        }
        let result = {
            let mut state = lock(&self.state);
            state.log.push((operation, job));
            apply(&mut state)
        };
        match fault {
            Some(StoreFault::FailAfterCommit) => result.and(Err(unavailable().into())),
            Some(StoreFault::HangAfterCommit) => std::future::pending().await,
            Some(StoreFault::SlowAfterCommit) => {
                tokio::time::sleep(SLOW).await;
                result
            }
            _ => result,
        }
    }
}

fn view(id: JobId, job: &Job) -> JobView {
    JobView {
        id,
        message: job.message,
        parent: job.parent,
        addresses: job.recipients.iter().map(|r| r.address.clone()).collect(),
        class: job.submission.parts().class,
        expires_at: job.submission.expires_at(),
        state: job.life.state(),
        reason: job.reason,
        run_at: job.run_at,
        fence: job.fence,
        failed_attempts: job.failed_attempts,
        recipients: job.recipients.iter().map(|r| r.state).collect(),
        attempts: job
            .attempts
            .iter()
            .map(|attempt| AttemptView {
                account: attempt.account,
                phase: attempt.life.phase(),
                outcome: attempt.life.outcome(),
            })
            .collect(),
    }
}

impl Job {
    fn finished_attempts(&self) -> Vec<PastAttemptRow> {
        let finished = self.attempts.iter().filter_map(|attempt| {
            Some(PastAttemptRow {
                account: attempt.account,
                outcome: attempt.life.outcome()?,
                started_at: attempt.started_at,
                finished_at: attempt.finished_at,
            })
        });
        finished.collect()
    }

    fn lease_out(&mut self, id: JobId, lease: LeaseRequest) -> ClaimedJob {
        self.life = JobLifecycle::from_storage(JobState::Leased);
        self.fence += 1;
        self.lease_until = lease.until;
        ClaimedJob {
            lease: Lease {
                job: id,
                fence: self.fence,
            },
            message_id: self.message,
            submission: self.submission.clone(),
            payload: self.payload.clone(),
            recipients: self.recipients.clone(),
            attempts: self.finished_attempts(),
            failed_attempts: self.failed_attempts,
            first_attempt_at: self.first_attempt_at,
        }
    }

    fn recipient(&mut self, id: RecipientId) -> Result<&mut JobRecipient, StoreError> {
        let mut recipients = self.recipients.iter_mut();
        recipients
            .find(|r| r.id == id)
            .ok_or(corrupt("a write names an unknown recipient"))
    }

    fn states(&self) -> impl Iterator<Item = RecipientState> + '_ {
        self.recipients.iter().map(|r| r.state)
    }

    fn tenant(&self) -> TenantScope {
        self.submission.parts().tenant
    }

    fn scope(&self) -> Scope {
        Scope::Resource {
            tenant: self.tenant(),
            resource: Resource::Message(self.message),
        }
    }
}

impl State {
    fn all_suppressed(&self, addresses: &[EmailAddress]) -> bool {
        addresses
            .iter()
            .all(|a| self.suppressed.contains(a.as_str()))
    }

    fn new_recipients(&self, ids: &[RecipientId], to: &[EmailAddress]) -> Vec<JobRecipient> {
        let recipients = ids.iter().zip(to).map(|(id, address)| {
            let suppressed = self.suppressed.contains(address.as_str());
            JobRecipient {
                id: *id,
                address: address.clone(),
                state: if suppressed {
                    RecipientState::Suppressed
                } else {
                    RecipientState::Queued
                },
                suppressed,
            }
        });
        recipients.collect()
    }

    fn message(&mut self, scopes: &[Scope], id: MessageId) -> Result<&mut Job, ChangeError> {
        let mut jobs = self.jobs.values_mut().filter(|job| job.message == id);
        jobs.find(|job| scopes.iter().any(|scope| scope.contains(job.scope())))
            .ok_or(ChangeError::NotFound)
    }

    fn order(
        &mut self,
        scope: Scope,
        id: MessageId,
        order: OperatorOrder,
    ) -> Result<OrderOutcome, ChangeError> {
        let job = self.message(&[scope], id)?;
        let mut in_effect = true;
        match job.life.take_order(job.requested, order)? {
            Ordered::Unchanged => {}
            Ordered::Later(requested) => {
                in_effect = requested.is_none();
                job.requested = requested;
            }
            Ordered::Now(JobState::Cancelled) => {
                for recipient in &mut job.recipients {
                    if recipient.state.is_pending() {
                        let next = RecipientLifecycle::from_storage(recipient.state).cancel()?;
                        recipient.state = next.state();
                    }
                }
                job.life = job.life.cancel(job.states().collect::<Vec<_>>())?;
                job.requested = None;
            }
            Ordered::Now(state) => job.life = JobLifecycle::from_storage(state),
        }
        let state = job.life.state();
        Ok(OrderOutcome {
            state,
            in_effect,
            may_have_been_sent: state == JobState::Leased || !job.handed_over.is_empty(),
        })
    }

    fn resolve(&mut self, request: &ResolveUnknown) -> Result<JobState, ChangeError> {
        let job = self.message(&[request.scope], request.message)?;
        let is_expired = request.now >= job.submission.expires_at();
        let mut recipients: Vec<_> = job.states().map(RecipientLifecycle::from_storage).collect();
        job.life = job.life.resolve_unknown(
            &mut recipients,
            &request.resolution,
            job.requested,
            is_expired,
        )?;
        for (recipient, next) in job.recipients.iter_mut().zip(recipients) {
            recipient.state = next.state();
        }
        job.run_at = request.now;
        Ok(job.life.state())
    }

    fn stored(&mut self, scopes: &[Scope], id: MessageId) -> Result<StoredMessage, ChangeError> {
        let suppressed = self.suppressed.clone();
        let mut children = self.jobs.values().filter(|job| job.parent == Some(id));
        let replayed_by = children.next().map(|job| job.message);
        let job = self.message(scopes, id)?;
        let mut recipients = job.recipients.clone();
        for recipient in &mut recipients {
            recipient.suppressed = suppressed.contains(recipient.address.as_str());
        }
        Ok(StoredMessage {
            id,
            submission: job.submission.clone(),
            payload: job.payload.clone(),
            payload_deleted: false,
            payload_damaged: job.reason == Some("payload_integrity"),
            job: job.life.state(),
            recipients,
            handed_over: job.handed_over.iter().copied().collect(),
            attempts: job.finished_attempts(),
            sender_allowed: job.sender_allowed,
            project_open: true,
            replayed_by,
        })
    }

    fn replay(
        &mut self,
        scopes: &[Scope],
        id: MessageId,
        terms: ReplayTerms,
        order: &ReplayOrder,
    ) -> Result<Replayed, ChangeError> {
        let original = match self.stored(scopes, id) {
            Err(ChangeError::NotFound) => {
                return Ok(Replayed::Refused(ReplayRefusal::NotFound, None));
            }
            original => original?,
        };
        let replay = match replay::check(&original.replay_source(), terms) {
            Ok(replay) => replay,
            Err(refusal) => return Ok(Replayed::Refused(refusal, original.replayed_by)),
        };
        let submission = original.replayed_submission(&replay, terms.now);
        let submission = submission.map_err(|_| corrupt("the replay is not valid"))?;
        let addresses = submission.parts().recipients.as_slice();
        let job = Job {
            message: order.ids.message,
            parent: Some(id),
            handed_over: BTreeSet::new(),
            recipients: self.new_recipients(&order.ids.recipients, addresses),
            life: match replay.send_at {
                Some(_) => JobLifecycle::scheduled(),
                None => JobLifecycle::queued(),
            },
            reason: None,
            run_at: replay.send_at.unwrap_or(terms.now),
            seq: self.jobs.len(),
            fence: 0,
            lease_until: terms.now,
            failed_attempts: 0,
            first_attempt_at: None,
            attempts: Vec::new(),
            requested: None,
            sender_allowed: true,
            payload: original.payload,
            submission,
        };
        self.jobs.insert(order.ids.job, job);
        Ok(Replayed::Created)
    }

    /// With paused time a worker that never sleeps would hang the test without a word.
    fn count_call(&mut self) {
        let now = Instant::now();
        let calls = match self.calls_now {
            Some((at, calls)) if at == now => calls + 1,
            _ => 1,
        };
        self.calls_now = Some((now, calls));
        assert!(
            calls < CALLS_PER_INSTANT,
            "the store is called in a busy loop"
        );
    }

    fn leased(&mut self, lease: Lease) -> Result<&mut Job, LeaseError> {
        self.jobs
            .get_mut(&lease.job)
            .filter(|job| job.fence == lease.fence && job.life.state() == JobState::Leased)
            .ok_or(LeaseError::Lost)
    }

    fn applies(&self, limit: &Limit, account: &AccountRecord, tenant: TenantScope) -> bool {
        match limit.owner() {
            LimitOwner::Account(id) => *id == account.id,
            LimitOwner::Provider(provider) => *provider == account.provider,
            LimitOwner::QuotaGroup(group) => self.groups.get(&account.id) == Some(group),
            LimitOwner::Workspace(id) => *id == tenant.workspace,
            LimitOwner::Project(id) => *id == tenant.project,
            LimitOwner::Credential(_) => false,
        }
    }

    fn usage(&self, limit: &Limit, now: Timestamp) -> Result<(Timestamp, Usage), StoreError> {
        let window = limit.period().window(now);
        let window = window.map_err(|_| corrupt("a limit has no window"))?;
        let mut usage = Usage::default();
        for ((id, bucket), used) in &self.buckets {
            if *id == limit.id() && window.buckets().contains(bucket) {
                usage.consumed += used.consumed;
                usage.reserved += used.reserved;
                usage.elsewhere += used.elsewhere;
            }
        }
        Ok((window.bucket(), usage))
    }

    fn settle_quota(
        &mut self,
        limit: LimitId,
        bucket: Timestamp,
        amount: u64,
        settlement: Settlement,
    ) -> Result<(), StoreError> {
        let (consumed, released) = match settlement {
            Settlement::Commit { consumed, released } => (consumed, released),
            Settlement::Release { released } => (0, released),
            Settlement::Hold { consumed } => (consumed, 0),
        };
        if consumed + released != amount {
            return Err(corrupt("a settlement does not match its reservation"));
        }
        let usage = self.buckets.entry((limit, bucket)).or_default();
        usage.reserved -= amount;
        usage.consumed += consumed;
        Ok(())
    }

    fn is_paused(&self, tenant: TenantScope, class: MessageClass) -> bool {
        self.pauses.iter().any(|part| {
            part.tenant.is_none_or(|own| own == tenant) && part.class.is_none_or(|own| own == class)
        })
    }

    fn accept(&mut self, request: AcceptRequest) -> Accepted {
        let parts = request.submission.parts();
        let kind = match parts.origin {
            Origin::Smtp { .. } => "smtp",
            Origin::Rest { .. } => "rest",
            Origin::Connector { .. } => "connector",
            Origin::Test { .. } => "test",
            Origin::Alert { .. } => "alert",
        };
        let (tenant, now) = (parts.tenant, parts.received_at);
        let addresses = parts.recipients.as_slice();
        if let Some(key) = &parts.idempotency_key {
            let scope = (
                tenant.project,
                tenant.environment,
                kind,
                key.as_str().to_owned(),
            );
            if let Some(original) = self.originals.get(&scope)
                && now < original.expires_at
            {
                return if original.fingerprint == request.fingerprint {
                    Accepted::Existing {
                        submission_id: original.submission,
                        message_id: original.message,
                    }
                } else {
                    Accepted::Conflict
                };
            }
            if self.all_suppressed(addresses) {
                return Accepted::Suppressed;
            }
            self.originals.insert(
                scope,
                Original {
                    fingerprint: request.fingerprint,
                    submission: request.submission_id,
                    message: request.message_id,
                    expires_at: request.idempotency_expires_at,
                },
            );
        } else if self.all_suppressed(addresses) {
            return Accepted::Suppressed;
        }
        let mut job = Job {
            message: request.message_id,
            parent: request.parent_message_id,
            handed_over: BTreeSet::new(),
            recipients: self.new_recipients(&request.recipient_ids, addresses),
            life: if parts.send_at.is_some() {
                JobLifecycle::scheduled()
            } else {
                JobLifecycle::queued()
            },
            reason: None,
            run_at: parts.send_at.unwrap_or(now),
            seq: self.jobs.len(),
            fence: 0,
            lease_until: now,
            failed_attempts: 0,
            first_attempt_at: None,
            attempts: Vec::new(),
            requested: None,
            sender_allowed: true,
            payload: request.payload,
            submission: request.submission,
        };
        let id = request.job_id;
        let claimed = request
            .lease
            .map(|lease| Box::new(job.lease_out(id, lease)));
        self.jobs.insert(id, job);
        Accepted::Created { job: claimed }
    }

    fn claim(&mut self, request: &ClaimRequest) -> Vec<ClaimedJob> {
        let mut claimed = Vec::new();
        for (class, count) in &request.quota {
            let due = self.jobs.iter().filter(|(_, job)| {
                job.submission.parts().class == *class
                    && job.run_at <= request.now
                    && (job.life.claim().is_ok() || job.life.state() == JobState::Held)
                    && !self.is_paused(job.tenant(), *class)
            });
            let mut due: Vec<(Timestamp, usize, ProjectId, JobId)> = due
                .map(|(id, job)| {
                    let project = job.submission.parts().tenant.project;
                    (job.run_at, job.seq, project, *id)
                })
                .collect();
            due.sort_unstable();
            // Round robin by project, going on after the last one served.
            let last = self.served.get(class).copied();
            let mut positions: BTreeMap<ProjectId, usize> = BTreeMap::new();
            let mut ranked: Vec<(usize, bool, ProjectId, JobId)> = Vec::new();
            for (_, _, project, id) in due {
                let position = positions.entry(project).or_default();
                let had_its_turn = last.is_some_and(|last| project <= last);
                ranked.push((*position, had_its_turn, project, id));
                *position += 1;
            }
            ranked.sort_unstable();
            for (_, _, project, id) in ranked.into_iter().take(*count as usize) {
                if let Some(job) = self.jobs.get_mut(&id) {
                    self.served.insert(*class, project);
                    self.claims.push((*class, job.message));
                    claimed.push(job.lease_out(id, request.lease));
                }
            }
        }
        claimed
    }

    fn routing_inputs(
        &self,
        tenant: TenantScope,
        now: Timestamp,
    ) -> Result<RoutingInputs, StoreError> {
        let policy = self.policies.get(&(tenant.project, tenant.environment));
        let mut accounts = Vec::with_capacity(self.accounts.len());
        for account in self.accounts.values() {
            let mut account = account.clone();
            for limit in self.limits.values() {
                if self.applies(limit, &account, tenant) {
                    account.limits.push(LimitUsage {
                        limit: limit.clone(),
                        usage: self.usage(limit, now)?.1,
                    });
                }
            }
            accounts.push(account);
        }
        Ok(RoutingInputs {
            policy: policy.cloned(),
            cursors: policy
                .and_then(|policy| self.cursors.get(&policy.id()))
                .cloned()
                .unwrap_or_default(),
            accounts,
        })
    }

    fn prepare(&mut self, request: &PrepareAttempt<'_>) -> Result<Prepared, LeaseError> {
        let job = self.leased(request.lease)?;
        let tenant = job.submission.parts().tenant;
        let class = job.submission.parts().class;
        let replay = job.states().any(|state| state == RecipientState::Unknown);
        if replay
            && !job.attempts.last().is_some_and(|last| {
                last.account == request.account && last.recipients == request.recipients
            })
        {
            return Err(corrupt("a replay differs from the request it repeats").into());
        }
        let account = self.accounts.get(&request.account);
        let Some(account) =
            account.filter(|a| a.version == request.account_version && a.state.takes_new_mail())
        else {
            return Ok(Prepared::AccountChanged);
        };
        let mut reserved = Vec::new();
        for limit in self.limits.values() {
            if !self.applies(limit, account, tenant) {
                continue;
            }
            let amount = limit.demand(request.load, request.charging);
            let (bucket, usage) = self.usage(limit, request.now)?;
            if amount == 0 {
                continue;
            }
            if limit.stops(class) && !limit.fits(amount, usage) {
                return Ok(Prepared::QuotaExhausted(Box::new(limit.clone())));
            }
            reserved.push((limit.clone(), bucket, amount));
        }
        let job = self.leased(request.lease)?;
        let mut sending = Vec::new();
        for id in request.recipients {
            let life = RecipientLifecycle::from_storage(job.recipient(*id)?.state);
            if life.state() != RecipientState::Unknown {
                let next = life.start_sending();
                next.map_err(|_| corrupt("a recipient is not pending"))?;
                sending.push(*id);
            }
        }
        for id in sending {
            job.recipient(id)?.state = RecipientState::Sending;
        }
        job.first_attempt_at.get_or_insert(request.now);
        let message = job.message;
        job.attempts.push(Attempt {
            id: request.attempt,
            account: request.account,
            life: AttemptLifecycle::prepared(),
            recipients: request.recipients.to_vec(),
            reserved: reserved.clone(),
            charging: request.charging,
            started_at: request.now,
            finished_at: request.now,
        });
        for (limit, bucket, amount) in &reserved {
            let usage = self.buckets.entry((limit.id(), *bucket)).or_default();
            usage.reserved += amount;
        }
        self.decisions.push((message, request.decision.clone()));
        Ok(Prepared::Ready {
            reserved: reserved.into_iter().map(|(l, _, n)| (l, n)).collect(),
        })
    }

    fn mark(&mut self, lease: Lease, attempt: AttemptId) -> Result<(), LeaseError> {
        let job = self.leased(lease)?;
        let attempt = job.attempts.iter_mut().find(|a| a.id == attempt);
        let attempt = attempt.ok_or(corrupt("an unknown attempt commits"))?;
        attempt.life = attempt
            .life
            .commit()
            .map_err(|_| corrupt("the attempt cannot commit"))?;
        Ok(())
    }

    fn settle(&mut self, request: &SettleAttempt) -> Result<(), LeaseError> {
        let job = self.leased(request.lease)?;
        let Some(position) = job.attempts.iter().position(|a| a.id == request.attempt) else {
            return Err(corrupt("an unknown attempt settles").into());
        };
        let attempt = &job.attempts[position];
        if attempt.life.outcome().is_some() {
            return Ok(());
        }
        let life = attempt
            .life
            .finish(request.outcome)
            .map_err(|_| corrupt("the attempt cannot finish this way"))?;
        let settled: Vec<RecipientId> = request.recipients.iter().map(|r| r.id).collect();
        if settled != attempt.recipients || request.quota.len() != attempt.reserved.len() {
            return Err(corrupt("a settlement does not cover its attempt").into());
        }
        let reserved = attempt.reserved.clone();
        for result in &request.recipients {
            let recipient = job.recipient(result.id)?;
            let next = RecipientLifecycle::from_storage(recipient.state).record(result.outcome);
            let next = next.map_err(|_| corrupt("a recipient cannot take this result"))?;
            if next.state() != result.state {
                return Err(corrupt("a recipient state does not follow its result").into());
            }
            recipient.state = result.state;
            if matches!(
                result.outcome,
                RecipientOutcome::Accepted | RecipientOutcome::Unknown
            ) {
                job.handed_over.insert(result.id);
            }
        }
        let attempt = &mut job.attempts[position];
        attempt.life = life;
        attempt.finished_at = request.now;
        for (limit, bucket, amount) in reserved {
            let settlement = request.quota.iter().find(|(id, _)| *id == limit.id());
            let (_, settlement) = settlement.ok_or(corrupt("a reservation is not settled"))?;
            self.settle_quota(limit.id(), bucket, amount, *settlement)?;
        }
        Ok(())
    }

    fn release(&mut self, request: &ReleaseJob) -> Result<(), LeaseError> {
        let job = self.leased(request.lease)?;
        for (id, state, _) in &request.recipients {
            let recipient = job.recipient(*id)?;
            if !recipient.state.is_pending() || state.is_pending() || state.is_accepted() {
                return Err(corrupt("a release changes a recipient it may not").into());
            }
            recipient.state = *state;
        }
        let end = match request.state {
            JobState::Queued => LeaseEnd::Requeue,
            JobState::Deferred => LeaseEnd::Defer,
            JobState::Paused => LeaseEnd::Pause,
            JobState::Held => LeaseEnd::Hold,
            JobState::Done => LeaseEnd::Done,
            JobState::Dead => LeaseEnd::Dead,
            JobState::Expired => LeaseEnd::Expire,
            JobState::Cancelled => LeaseEnd::Cancel,
            JobState::Scheduled | JobState::Leased => {
                return Err(corrupt("a release cannot end in this state").into());
            }
        };
        let next = job.life.settle(end, job.states());
        job.life = next.map_err(|_| corrupt("the job cannot end this way"))?;
        job.reason = request.reason;
        job.run_at = request.run_at;
        job.failed_attempts = request.failed_attempts;
        if job.life.state().is_terminal() || job.life.state() == JobState::Paused {
            job.requested = None;
        }
        Ok(())
    }

    fn recheck(&mut self, lease: Lease) -> Result<Recheck, LeaseError> {
        let suppressed = self.suppressed.clone();
        let job = self.leased(lease)?;
        let part = (job.tenant(), job.submission.parts().class);
        let is_paused = self.is_paused(part.0, part.1);
        let job = self.leased(lease)?;
        let hit = job
            .recipients
            .iter()
            .filter(|r| suppressed.contains(r.address.as_str()));
        Ok(Recheck {
            order: match job.requested {
                Some(OperatorOrder::Cancel) => JobOrder::Cancel,
                Some(OperatorOrder::Pause) => JobOrder::Pause,
                Some(OperatorOrder::Resume) | None if is_paused => JobOrder::Requeue,
                Some(OperatorOrder::Resume) | None => JobOrder::Proceed,
            },
            sender_allowed: job.sender_allowed,
            suppressed: hit.map(|r| r.id).collect(),
        })
    }

    fn recover(&mut self, now: Timestamp, limit: u32) -> Result<u32, StoreError> {
        let expired = |job: &Job| job.life.state() == JobState::Leased && job.lease_until <= now;
        let ids: Vec<JobId> = self
            .jobs
            .iter()
            .filter(|(_, job)| expired(job))
            .map(|(id, _)| *id)
            .take(limit as usize)
            .collect();
        for id in &ids {
            let Some(job) = self.jobs.get_mut(id) else {
                continue;
            };
            let mut recipients: Vec<RecipientLifecycle> =
                job.states().map(RecipientLifecycle::from_storage).collect();
            let latest = job.attempts.last().map(|a| a.life);
            let recovery = recover_expired_lease(job.life, latest, &mut recipients)
                .map_err(|_| corrupt("a lease cannot be recovered"))?;
            for (recipient, next) in job.recipients.iter_mut().zip(recipients) {
                recipient.state = next.state();
            }
            job.life = recovery.job;
            job.fence += 1;
            job.reason = Some("lease_expired");
            job.run_at = if recovery.job.state() == JobState::Held {
                Timestamp::from_micros(i64::MAX)
            } else {
                now
            };
            let Some(closed) = recovery.closed_attempt else {
                continue;
            };
            let (Some(attempt), Some(outcome)) = (job.attempts.last_mut(), closed.outcome()) else {
                continue;
            };
            attempt.life = closed;
            attempt.finished_at = now;
            if outcome == AttemptOutcome::Unknown {
                job.handed_over.extend(&attempt.recipients);
            }
            let charging = attempt.charging;
            for (limit, bucket, amount) in attempt.reserved.clone() {
                let settlement = limit.settle(amount, outcome, Refused::default(), charging);
                self.settle_quota(limit.id(), bucket, amount, settlement)?;
            }
        }
        Ok(u32::try_from(ids.len()).unwrap_or(u32::MAX))
    }
}

impl SubmissionStore for MemoryStore {
    async fn accept(&self, request: AcceptRequest) -> Result<Accepted, StoreError> {
        let job = Some(request.job_id);
        self.call(Operation::Accept, job, |state| {
            let payload = request.payload.id;
            let accepted = state.accept(request);
            if matches!(accepted, Accepted::Created { .. }) {
                self.payloads.refer(payload);
            }
            Ok(accepted)
        })
        .await
    }
}

impl DispatchStore for MemoryStore {
    async fn claim(&self, request: ClaimRequest) -> Result<Vec<ClaimedJob>, StoreError> {
        let apply = |state: &mut State| Ok(state.claim(&request));
        self.call(Operation::Claim, None, apply).await
    }

    async fn renew(&self, lease: Lease, until: Timestamp) -> Result<(), LeaseError> {
        self.call(Operation::Renew, Some(lease.job), |state| {
            state.leased(lease)?.lease_until = until;
            Ok(())
        })
        .await
    }

    async fn routing_inputs(
        &self,
        tenant: TenantScope,
        now: Timestamp,
    ) -> Result<RoutingInputs, StoreError> {
        let apply = |state: &mut State| state.routing_inputs(tenant, now);
        self.call(Operation::RoutingInputs, None, apply).await
    }

    async fn save_cursors(&self, policy: PolicyId, cursors: &Cursors) -> Result<(), StoreError> {
        self.call(Operation::SaveCursors, None, |state| {
            state.cursors.insert(policy, cursors.clone());
            Ok(())
        })
        .await
    }

    async fn prepare_attempt(&self, request: PrepareAttempt<'_>) -> Result<Prepared, LeaseError> {
        let job = Some(request.lease.job);
        let apply = |state: &mut State| state.prepare(&request);
        self.call(Operation::Prepare, job, apply).await
    }

    async fn mark_committing(
        &self,
        lease: Lease,
        attempt: AttemptId,
        _: Timestamp,
    ) -> Result<(), LeaseError> {
        let apply = |state: &mut State| state.mark(lease, attempt);
        self.call(Operation::MarkCommitting, Some(lease.job), apply)
            .await
    }

    async fn recheck(&self, lease: Lease, _: Timestamp) -> Result<Recheck, LeaseError> {
        let apply = |state: &mut State| state.recheck(lease);
        self.call(Operation::Recheck, Some(lease.job), apply).await
    }

    async fn settle_attempt(&self, request: SettleAttempt) -> Result<(), LeaseError> {
        let apply = |state: &mut State| state.settle(&request);
        self.call(Operation::Settle, Some(request.lease.job), apply)
            .await
    }

    async fn release(&self, request: ReleaseJob) -> Result<(), LeaseError> {
        let apply = |state: &mut State| state.release(&request);
        self.call(Operation::Release, Some(request.lease.job), apply)
            .await
    }

    async fn note_usage(
        &self,
        account: AccountId,
        figures: &[Figure],
        read_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let apply = |state: &mut State| {
            let own = |limit: &&Limit| *limit.owner() == LimitOwner::Account(account);
            for limit in state
                .limits
                .values()
                .filter(own)
                .cloned()
                .collect::<Vec<_>>()
            {
                let (bucket, usage) = state.usage(&limit, now)?;
                let reported = figures.iter().filter_map(|figure| {
                    let reported = limit.reported(figure, read_at);
                    reported.ok().flatten()
                });
                let counted = usage.consumed + usage.reserved + usage.elsewhere;
                let missing = reported.max().unwrap_or(0).saturating_sub(counted);
                let place = state.buckets.entry((limit.id(), bucket)).or_default();
                place.elsewhere += missing;
            }
            Ok(())
        };
        self.call(Operation::Operate, None, apply).await
    }

    async fn recover_expired(&self, now: Timestamp, limit: u32) -> Result<u32, StoreError> {
        let apply = |state: &mut State| state.recover(now, limit);
        self.call(Operation::Recover, None, apply).await
    }
}

impl MessageControl for MemoryStore {
    fn place<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<MessagePlace>> {
        Box::pin(async move {
            let mut state = lock(&self.state);
            let job = state.message(scopes, id).ok();
            Ok(job.map(|job| MessagePlace {
                tenant: job.tenant(),
                parent: job.parent,
            }))
        })
    }

    fn order(
        &self,
        scope: Scope,
        id: MessageId,
        order: OperatorOrder,
        _: Timestamp,
        _: AuditEntry,
    ) -> Changing<'_, OrderOutcome> {
        let apply = move |state: &mut State| state.order(scope, id, order);
        Box::pin(self.call(Operation::Operate, None, apply))
    }

    fn resolve(&self, request: ResolveUnknown, _: AuditEntry) -> Changing<'_, JobState> {
        let apply = move |state: &mut State| state.resolve(&request);
        Box::pin(self.call(Operation::Operate, None, apply))
    }

    fn pause_queue(&self, pause: NewQueuePause, _: AuditEntry) -> Changing<'_, u64> {
        let apply = move |state: &mut State| {
            state.pauses.retain(|part| *part != pause.part);
            state.pauses.push(pause.part);
            let leased = state.jobs.values().filter(|job| {
                let class = job.submission.parts().class;
                job.life.state() == JobState::Leased && state.is_paused(job.tenant(), class)
            });
            Ok(leased.count() as u64)
        };
        Box::pin(self.call(Operation::Operate, None, apply))
    }

    fn resume_queue(&self, part: QueuePart, _: AuditEntry) -> Changing<'_, ()> {
        let apply = move |state: &mut State| {
            let before = state.pauses.len();
            state.pauses.retain(|own| *own != part);
            if state.pauses.len() == before {
                return Err(ChangeError::NotFound);
            }
            Ok(())
        };
        Box::pin(self.call(Operation::Operate, None, apply))
    }

    fn stored_message<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        _: Timestamp,
    ) -> Reading<'a, Option<StoredMessage>> {
        Box::pin(async move { Ok(lock(&self.state).stored(scopes, id).ok()) })
    }

    fn replay<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        terms: ReplayTerms,
        order: ReplayOrder,
        _: AuditEntry,
    ) -> Changing<'a, Replayed> {
        let apply = move |state: &mut State| state.replay(scopes, id, terms, &order);
        Box::pin(self.call(Operation::Operate, None, apply))
    }
}
