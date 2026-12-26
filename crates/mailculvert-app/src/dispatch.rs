//! The worker loop (architecture sections 5 and 6): claims jobs fairly, keeps their leases alive,
//! recovers leases of workers that disappeared, and stops without losing anything.

use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};

use mailculvert_domain::{
    error::DomainError,
    id::{AccountId, InstanceId, JobId, RecipientId},
    retry::InvalidBreakerPolicy,
    routing::{Decision, Policy, Request},
    settings::Settings,
    state::{BreakerState, InvalidTransition, RecipientState},
    submission::{DomainName, MessageClass, Recipients},
    time::Timestamp,
};
use tokio::{sync::Notify, time::Instant};
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};

use crate::{
    job::Run,
    operate::{Engine, SimulatedMessage, Simulation, SimulationError},
    ports::{
        BoxFuture, ClaimRequest, ClaimedJob, Clock, DispatchStore, Entropy, Lease, LeaseError,
        LeaseRequest, PayloadStore, Reply, RoutingInputs, StoreError,
    },
    runtime::{LONGEST_QUEUE, Overrides, Providers, Question, Runtime, lock},
    schedule::{Shares, Slot, Slots},
    settings::LiveSettings,
};

/// After this many claims that found jobs, every class is asked again. With an endless backlog of
/// one class, new mail of the others would otherwise not be seen any more.
const FULL_CLAIMS_PER_ROUND: usize = 2;
/// Work that this process knows of announces itself. Polling finds the rest, which is rare: jobs
/// of an earlier process, of another instance that stopped, or due in more than some minutes.
const IDLE_POLL_FACTOR: u32 = 8;
/// Jobs that fall due close together share one claim.
const DUE_STEP: Duration = Duration::from_millis(10);
const RECOVERY_BATCH: u32 = 100;
const ORPHAN_AGE: Duration = Duration::from_secs(3600);
const CURSOR_INTERVAL: Duration = Duration::from_secs(1);
const FIRST_WRITE_RETRY: Duration = Duration::from_millis(100);
const LAST_WRITE_RETRY: Duration = Duration::from_secs(5);
/// Time to record the result once a synchronous deadline has passed.
const RECORDING_TIME: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct Config {
    pub instance: InstanceId,
    pub lease: Duration,
    /// Followed while it runs: jobs decided at the same time, how long an attempt may take, and the limits
    /// of policies that name none. Sending is bounded by each account's own permits.
    pub settings: LiveSettings,
    /// How often to look for due jobs when nothing announces them. While none is found, the pause
    /// doubles up to eight times this value.
    pub poll: Duration,
    /// Named in the `Received` field of messages that the gateway writes itself. Changing it
    /// changes that field in messages that are still to be sent.
    pub hostname: DomainName,
}

pub struct Dispatcher<S, P, A> {
    pub(crate) store: Arc<S>,
    pub(crate) payloads: P,
    pub(crate) runtime: Runtime<A>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    pub(crate) slots: Slots,
    /// Set first: no new claims and no new attempts.
    pub(crate) stopping: CancellationToken,
    /// Set at the shutdown deadline: running attempts are dropped and nothing more is written.
    aborting: CancellationToken,
    config: Config,
    work: Notify,
    /// When jobs that this process put back fall due. Without it a job that waits a few
    /// milliseconds for a permit would be seen at the next poll only, and the permit stay idle.
    due: Mutex<BinaryHeap<Reverse<Timestamp>>>,
    due_sooner: Notify,
    tasks: TaskTracker,
}

/// What a claim round left behind.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Backlog {
    /// No due job was found.
    Empty,
    /// All due jobs were taken.
    Drained,
    /// There may be due jobs, and no worker for them.
    Blocked,
    /// There may be due jobs, and workers for them.
    Ready,
}

/// Why a job was left without a release. Lease recovery takes over.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Stop {
    #[error("the lease was lost")]
    Lost,
    #[error("the shutdown deadline passed")]
    Aborted,
    #[error(transparent)]
    Store(StoreError),
    #[error("a state rule was broken: {0}")]
    Rule(#[from] InvalidTransition),
    #[error("an internal rule was broken: {0}")]
    Bug(&'static str),
}

impl From<LeaseError> for Stop {
    fn from(error: LeaseError) -> Self {
        match error {
            LeaseError::Lost => Self::Lost,
            LeaseError::Store(error) => Self::Store(error),
        }
    }
}

impl From<StoreError> for Stop {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The result of a synchronous submission.
#[derive(Clone, Debug)]
pub struct Delivery {
    pub verdict: Verdict,
    /// In the order of the message's recipients.
    pub recipients: Vec<RecipientResult>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A provider accepted the message for every recipient.
    Sent,
    /// Accepted for some recipients. The others are final and will not be tried again.
    Partial,
    /// Nobody got the message and nothing will send it any more.
    Rejected(DomainError),
    /// The message may have been sent, or may still be. Submitting it again risks a duplicate.
    Uncertain,
}

#[derive(Clone, Debug)]
pub struct RecipientResult {
    pub id: RecipientId,
    pub state: RecipientState,
    pub reply: Option<Reply>,
}

impl<S: DispatchStore, P: PayloadStore, A: Providers> Dispatcher<S, P, A> {
    pub fn new(
        store: Arc<S>,
        payloads: P,
        providers: A,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
        config: Config,
    ) -> Result<Arc<Self>, InvalidBreakerPolicy> {
        Ok(Arc::new(Self {
            store,
            payloads,
            runtime: Runtime::new(providers)?,
            clock,
            entropy,
            slots: Slots::new(config.settings.get().delivery.workers as usize),
            stopping: CancellationToken::new(),
            aborting: CancellationToken::new(),
            config,
            work: Notify::new(),
            due: Mutex::default(),
            due_sooner: Notify::new(),
            tasks: TaskTracker::new(),
        }))
    }

    pub(crate) fn random<const N: usize>(&self) -> [u8; N] {
        let mut bytes = [0; N];
        self.entropy.fill(&mut bytes);
        bytes
    }

    pub(crate) fn settings(&self) -> Arc<Settings> {
        self.config.settings.get()
    }

    pub(crate) const fn hostname(&self) -> &DomainName {
        &self.config.hostname
    }

    pub(crate) fn lease_request(&self, now: Timestamp) -> LeaseRequest {
        LeaseRequest {
            owner: self.config.instance,
            until: now.plus(self.config.lease),
        }
    }

    /// Every group of recipients that share a rule gets one decision. Changes nothing.
    pub(crate) fn decide_all(
        &self,
        policy: &Policy,
        inputs: &RoutingInputs,
        mut request: Request,
        now: Timestamp,
        seed: u64,
    ) -> Vec<Decision> {
        let overrides = Overrides::default();
        let mut decisions: Vec<Decision> = Vec::new();
        loop {
            let decision = self.runtime.preview(&Question {
                policy,
                inputs,
                request: &request,
                overrides: &overrides,
                fallback: false,
                now,
                seed,
            });
            // Refused only for a fallback, which this is not.
            let Ok(decision) = decision else { break };
            let mut left = request.recipients.as_slice().to_vec();
            let mut position = 0;
            left.retain(|_| {
                position += 1;
                !decision.recipients.contains(&(position - 1))
            });
            // A group larger than one attempt goes on with the same rule.
            let rule = |decision: &Decision| decision.rule.matched.as_ref().map(|m| m.index);
            match decisions.iter_mut().find(|d| rule(d) == rule(&decision)) {
                Some(first) => first.recipients.extend(&decision.recipients),
                None => decisions.push(decision),
            }
            let Ok(recipients) = Recipients::try_from(left) else {
                break;
            };
            request.recipients = recipients;
        }
        decisions
    }

    /// Announces a job that is due now, so that it does not wait for the next poll.
    pub fn wake(&self) {
        self.work.notify_one();
    }

    pub(crate) fn expect_due(&self, at: Timestamp) {
        // Whatever is further away is left to the poll.
        if at.since(self.clock.now()) > LONGEST_QUEUE * 2 {
            return;
        }
        let mut due = lock(&self.due);
        let is_first = due.peek().is_none_or(|Reverse(first)| at < *first);
        due.push(Reverse(at));
        if is_first {
            self.due_sooner.notify_one();
        }
    }

    /// Returns when the next expected job falls due.
    async fn next_due(&self) {
        let claimed_at = Instant::now();
        loop {
            let first = lock(&self.due).peek().map(|Reverse(first)| *first);
            let Some(first) = first else {
                self.due_sooner.notified().await;
                continue;
            };
            let due_at = Instant::now() + first.since(self.clock.now());
            tokio::select! {
                () = self.due_sooner.notified() => {}
                () = tokio::time::sleep_until(due_at.max(claimed_at + DUE_STEP)) => return,
            }
        }
    }

    /// Accounts that this process rests after repeated failures, or whose recovery it has not seen yet.
    pub fn troubled_accounts(&self) -> Vec<(AccountId, BreakerState)> {
        self.runtime.troubled()
    }

    /// Accounts whose provider refuses the credentials, as far as this process knows.
    pub fn refused_accounts(&self) -> Vec<AccountId> {
        self.runtime.refused()
    }

    /// Workers that decide about a job now, and all of them.
    pub fn workers(&self) -> (usize, usize) {
        self.slots.usage()
    }

    /// Works until [`Dispatcher::shutdown`]. Call it once.
    pub async fn run(self: Arc<Self>) {
        let loops = async { tokio::join!(self.claim_jobs(), self.recover(), self.save_cursors()) };
        self.tasks.track_future(loops).await;
    }

    /// Stops claiming and starting attempts, and gives running attempts until `grace` is over.
    /// What is left then is recovered from its lease, according to its phase.
    pub async fn shutdown(&self, grace: Duration) {
        self.stopping.cancel();
        self.tasks.close();
        if tokio::time::timeout(grace, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(event = "dispatch.aborted", jobs = self.tasks.len());
            self.aborting.cancel();
            self.tasks.wait().await;
        }
    }

    async fn claim_jobs(self: &Arc<Self>) {
        let mut shares = Shares::default();
        let mut poll = self.config.poll;
        while !self.stopping.is_cancelled() {
            self.slots.resize(self.settings().delivery.workers as usize);
            let now = self.clock.now();
            {
                let mut due = lock(&self.due);
                while due.peek().is_some_and(|Reverse(first)| *first <= now) {
                    due.pop();
                }
            }
            // Never cancelled half way: a claim that commits must reach a worker.
            let mut was_idle = false;
            let more = match self.claim_round(&mut shares).await {
                Ok(Backlog::Ready) => continue,
                Ok(backlog) => {
                    was_idle = backlog == Backlog::Empty;
                    backlog == Backlog::Blocked
                }
                Err(error) => {
                    tracing::error!(event = "dispatch.claim_failed", %error);
                    false
                }
            };
            if !was_idle {
                poll = self.config.poll;
            }
            tokio::select! {
                () = self.stopping.cancelled() => {}
                () = self.work.notified() => poll = self.config.poll,
                () = self.slots.freed(), if more => {}
                () = self.next_due(), if !more => poll = self.config.poll,
                () = tokio::time::sleep(poll) => {
                    if was_idle {
                        poll = (poll * 2).min(self.config.poll * IDLE_POLL_FACTOR);
                    }
                }
            }
        }
    }

    async fn claim_round(self: &Arc<Self>, shares: &mut Shares) -> Result<Backlog, StoreError> {
        let mut open = [true; MessageClass::ALL.len()];
        let mut found = false;
        let mut full_claims = 0;
        // Each pass finds jobs or closes a class, so the loop ends.
        while full_claims < FULL_CLAIMS_PER_ROUND {
            let asked = shares.split(open, &self.slots);
            let quota: Vec<_> = MessageClass::ALL
                .iter()
                .copied()
                .zip(asked)
                .filter(|(_, count)| *count > 0)
                .collect();
            if quota.is_empty() {
                break;
            }
            let now = self.clock.now();
            let jobs = self
                .store
                .claim(ClaimRequest {
                    lease: self.lease_request(now),
                    now,
                    quota,
                })
                .await?;
            full_claims += usize::from(!jobs.is_empty());
            found |= !jobs.is_empty();
            let mut received = [0; MessageClass::ALL.len()];
            for job in jobs {
                let class = job.submission.parts().class;
                received[class as usize] += 1;
                // A running job may have taken the slot meanwhile; the new one then waits for one.
                let slot = self.slots.try_take(class);
                let this = Arc::clone(self);
                self.tasks
                    .spawn(async move { this.work_on(job, slot).await });
            }
            for class in 0..open.len() {
                if received[class] < asked[class] {
                    open[class] = false;
                    shares.drained(class);
                }
            }
        }
        Ok(if !open.contains(&true) {
            if found {
                Backlog::Drained
            } else {
                Backlog::Empty
            }
        } else if self.slots.can_take(open) {
            Backlog::Ready
        } else {
            Backlog::Blocked
        })
    }

    async fn work_on(self: Arc<Self>, job: ClaimedJob, slot: Option<Slot>) {
        let (id, message) = (job.lease.job, job.message_id);
        let mut run = Run::new(&self, job, None);
        if let Err(stop) = self.guard(&mut run, slot).await {
            tracing::warn!(event = "job.left_to_recovery", job = %id, %message, reason = %stop);
        }
    }

    /// Runs a job while its lease lasts. Once the lease is lost the job is dropped where it
    /// stands, so it cannot write anything more.
    async fn guard(
        self: &Arc<Self>,
        run: &mut Run<'_, S, P, A>,
        slot: Option<Slot>,
    ) -> Result<(), Stop> {
        let (lost, _keeper) = self.keep_lease(run.lease());
        tokio::select! {
            biased;
            () = self.aborting.cancelled() => Err(Stop::Aborted),
            () = lost.cancelled() => Err(Stop::Lost),
            result = run.run(slot) => result,
        }
    }

    /// Renews in its own task: an attempt that makes no progress must not lose its lease.
    fn keep_lease(self: &Arc<Self>, lease: Lease) -> (CancellationToken, DropGuard) {
        let lost = CancellationToken::new();
        let released = CancellationToken::new();
        let (this, signal, end) = (Arc::clone(self), lost.clone(), released.clone());
        let renewals = async move {
            let mut pause = this.config.lease / 3;
            loop {
                tokio::time::sleep(pause).await;
                let until = this.clock.now().plus(this.config.lease);
                pause = match this.store.renew(lease, until).await {
                    Ok(()) => this.config.lease / 3,
                    Err(LeaseError::Lost) => return signal.cancel(),
                    // The fence still protects the job. Try again before the lease ends.
                    Err(LeaseError::Store(error)) => {
                        tracing::warn!(event = "lease.renewal_failed", job = %lease.job, %error);
                        this.config.lease / 10
                    }
                };
            }
        };
        tokio::spawn(async move { end.run_until_cancelled(renewals).await });
        (lost, released.drop_guard())
    }

    /// Repeats a write that records what already happened. It ends with the lease at the latest.
    pub(crate) async fn persist<W, F>(&self, mut write: W) -> Result<(), Stop>
    where
        W: FnMut() -> F,
        F: Future<Output = Result<(), LeaseError>>,
    {
        let mut pause = FIRST_WRITE_RETRY;
        loop {
            match write().await {
                Err(LeaseError::Store(error @ (StoreError::Unavailable(_) | StoreError::Full))) => {
                    tracing::warn!(event = "store.write_repeated", %error);
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(LAST_WRITE_RETRY);
                }
                result => return result.map_err(Stop::from),
            }
        }
    }

    /// Delivers a job that was created already leased, and answers by `deadline`. The work itself
    /// runs in its own task, so a caller that goes away does not interrupt an attempt.
    pub(crate) async fn deliver_now(
        self: &Arc<Self>,
        job: ClaimedJob,
        deadline: Instant,
    ) -> Delivery {
        let unknown = |recipient: &crate::ports::JobRecipient| RecipientResult {
            id: recipient.id,
            state: RecipientState::Unknown,
            reply: None,
        };
        let uncertain = Delivery {
            verdict: Verdict::Uncertain,
            recipients: job.recipients.iter().map(unknown).collect(),
        };
        let this = Arc::clone(self);
        let work = self.tasks.spawn(async move {
            let mut run = Run::new(&this, job, Some(deadline));
            let result = this.guard(&mut run, None).await;
            run.delivery(result)
        });
        match tokio::time::timeout_at(deadline + RECORDING_TIME, work).await {
            Ok(Ok(delivery)) => delivery,
            _ => uncertain,
        }
    }

    async fn recover(&self) {
        let mut cleaned_at: Option<Instant> = None;
        while !self.stopping.is_cancelled() {
            let now = self.clock.now();
            match self.store.recover_expired(now, RECOVERY_BATCH).await {
                Ok(0) => {}
                Ok(count) => {
                    tracing::warn!(event = "lease.recovered", count);
                    self.wake();
                    if count >= RECOVERY_BATCH {
                        continue;
                    }
                }
                Err(error) => tracing::error!(event = "lease.recovery_failed", %error),
            }
            if cleaned_at.is_none_or(|at| at.elapsed() >= ORPHAN_AGE) {
                let age = i64::try_from(ORPHAN_AGE.as_micros()).unwrap_or(i64::MAX);
                let older_than = Timestamp::from_micros(now.as_micros().saturating_sub(age));
                match self.payloads.remove_orphans(older_than).await {
                    Ok(count) => tracing::info!(event = "payload.orphans_removed", count),
                    Err(error) => tracing::error!(event = "payload.cleanup_failed", %error),
                }
                cleaned_at = Some(Instant::now());
            }
            self.pause(self.config.lease / 3).await;
        }
    }

    /// Stored rotation state only has to survive a restart, so it is written in the background.
    async fn save_cursors(&self) {
        loop {
            let last = self.stopping.is_cancelled();
            for (policy, cursors) in self.runtime.changed_cursors() {
                if let Err(error) = self.store.save_cursors(policy, &cursors).await {
                    tracing::warn!(event = "routing.cursors_not_saved", %policy, %error);
                }
            }
            if last {
                return;
            }
            self.pause(CURSOR_INTERVAL).await;
        }
    }

    async fn pause(&self, duration: Duration) {
        let stopped = self.stopping.cancelled();
        // Either way the caller looks at `stopping` next.
        let _ = tokio::time::timeout(duration, stopped).await;
    }
}

impl<S: DispatchStore, P: PayloadStore, A: Providers> Engine for Dispatcher<S, P, A> {
    fn announce(&self, due: Option<Timestamp>) {
        match due {
            Some(at) => self.expect_due(at),
            None => self.wake(),
        }
    }

    fn simulate(
        &self,
        simulation: Simulation,
    ) -> BoxFuture<'_, Result<Vec<Decision>, SimulationError>> {
        Box::pin(async move {
            let Simulation {
                policy,
                message,
                seed,
            } = simulation;
            let message = match message {
                SimulatedMessage::Stored(message) => *message,
                SimulatedMessage::New(request) => {
                    let now = self.clock.now();
                    let inputs = self.store.routing_inputs(request.tenant, now).await?;
                    let policy = policy.as_ref().or(inputs.policy.as_ref());
                    let policy = policy.ok_or(SimulationError::NoPolicy)?;
                    return Ok(self.decide_all(policy, &inputs, *request, now, seed));
                }
            };
            // Nobody holds this lease, so the store would refuse any write with it.
            let nobody = Lease {
                job: JobId::new(Timestamp::from_micros(0), [0; 10]),
                fence: -1,
            };
            let job = ClaimedJob {
                lease: nobody,
                message_id: message.id,
                submission: message.submission,
                payload: message.payload,
                recipients: message.recipients,
                attempts: message.attempts,
                failed_attempts: 0,
                first_attempt_at: None,
            };
            Run::new(self, job, None).simulate(policy, seed).await
        })
    }
}
