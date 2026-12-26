//! One leased job, from the checks before an attempt to its next state (architecture section 6).

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::digest;
use bytes::Bytes;
use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, AttemptId, PolicyId, PoolId, RecipientId},
    quota::{Figure, Limit, Load, Refused},
    retry::{
        AttemptReport, BreakerSignal, NextStep, RejectionLevel, RetryPolicy, StopReason, next_step,
    },
    routing::{
        AttachedFile, AttemptLimits, Decision, ExclusionReason, Feature, HiddenRecipients,
        LimitUsage, Member, PastAttempt, Policy, PolicyDraft, Pool, Request, Route, Sampling,
        Strategy, Target,
    },
    rules::{Action, Name},
    state::{
        AttemptOutcome, IdempotencyWindow, InvalidTransition, JobLifecycle, JobState, LeaseEnd,
        RecipientLifecycle, RecipientOutcome, RecipientState,
    },
    submission::{Content, EmailAddress, Origin, Recipients},
    time::Timestamp,
};
use tokio::{sync::watch, time::Instant};

use crate::{
    dispatch::{Delivery, Dispatcher, RecipientResult, Stop, Verdict},
    header,
    operate::SimulationError,
    ports::{
        AccountRecord, BoxFuture, ClaimedJob, Clock, CommitPoint, DispatchStore, JobOrder, Lease,
        LeaseError, OutboundMessage, PastAttemptRow, PayloadReader, PayloadSource, PayloadStore,
        PrepareAttempt, Prepared, Recheck, RecipientSettlement, ReleaseJob, Reply, RoutingInputs,
        SendReport, SettleAttempt, StoreError, Transport,
    },
    render::Rendering,
    runtime::{Manifest, Overrides, Permit, Providers, Question},
    schedule::Slot,
};

const RETRY_BASE: Duration = Duration::from_secs(10);
const RETRY_MAX: Duration = Duration::from_secs(15 * 60);
/// Spread around a known time, such as a quota reset.
const WAIT_KNOWN: Duration = Duration::from_secs(1);
/// Nothing says when a route will exist again, for example after a wrong setting.
const WAIT_BLIND: Duration = Duration::from_secs(60);
/// Edits of an account between decision and reservation. More than this in a row is not an edit.
const MAX_ACCOUNT_CHANGES: u32 = 3;
/// An attempt that a synchronous deadline cuts off after this long counts as a failure of the account.
const SLOW_ATTEMPT: Duration = Duration::from_secs(10);
/// Never due: only an event, a lookup or an operator ends the hold.
const NEVER: Timestamp = Timestamp::from_micros(i64::MAX);

pub(crate) struct Run<'a, S, P, A> {
    dispatcher: &'a Dispatcher<S, P, A>,
    job: ClaimedJob,
    body: WatchedBody,
    past: Vec<PastAttempt>,
    /// Recipients that ended without an attempt. Written with the release.
    closed: Vec<(RecipientId, RecipientState, &'static str)>,
    overrides: Overrides,
    account_changes: u32,
    eight_bit: Option<bool>,
    /// Whom the header of a raw message names, once it was needed.
    named: Option<Vec<EmailAddress>>,
    /// The MIME form of a structured message, once it was needed.
    rendering: Option<Rendering>,
    /// Set in synchronous mode.
    deadline: Option<Instant>,
    replies: Vec<Option<Reply>>,
    cause: Option<ErrorCode>,
}

enum Next {
    Again { fallback: bool },
    Released,
}

/// How far the attempt got, as this worker knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    /// The durable write is running, so the stored phase is not known.
    Marking,
    Committed,
    Refused,
    Lost,
}

struct Selected<'a> {
    account: &'a AccountRecord,
    manifest: &'a Manifest,
    transport: Arc<dyn Transport>,
    permit: Permit,
    decision: &'a Decision,
    /// Positions in the job's recipients.
    batch: Vec<usize>,
}

impl<'a, S: DispatchStore, P: PayloadStore, A: Providers> Run<'a, S, P, A> {
    pub fn new(
        dispatcher: &'a Dispatcher<S, P, A>,
        job: ClaimedJob,
        deadline: Option<Instant>,
    ) -> Self {
        let tenant = job.submission.parts().tenant;
        let source = dispatcher.payloads.source(job.payload.clone(), tenant);
        Self {
            dispatcher,
            body: WatchedBody {
                inner: Box::new(source),
                fault: Arc::default(),
            },
            past: job.attempts.iter().filter_map(past_failure).collect(),
            closed: Vec::new(),
            overrides: Overrides::default(),
            account_changes: 0,
            eight_bit: None,
            named: None,
            rendering: None,
            deadline,
            replies: vec![None; job.recipients.len()],
            cause: None,
            job,
        }
    }

    pub const fn lease(&self) -> Lease {
        self.job.lease
    }

    pub async fn run(&mut self, mut slot: Option<Slot>) -> Result<(), Stop> {
        let mut fallback = false;
        loop {
            match self.turn(&mut slot, fallback).await? {
                Next::Again { fallback: next } => fallback = next,
                Next::Released => return Ok(()),
            }
        }
    }

    /// One pass through steps 2 to 7 of section 6.
    async fn turn(&mut self, slot: &mut Option<Slot>, fallback: bool) -> Result<Next, Stop> {
        let dispatcher = self.dispatcher;
        if slot.is_none() {
            let free = dispatcher.slots.take(self.job.submission.parts().class);
            *slot = match self.deadline {
                Some(at) => tokio::time::timeout_at(at, free).await.unwrap_or(None),
                None => free.await,
            };
        }
        if self.deadline.is_some_and(|at| Instant::now() >= at) {
            return self.refuse(ErrorCode::CapacityExhausted, "deadline").await;
        }

        let now = dispatcher.clock.now();
        let check = dispatcher.store.recheck(self.lease(), now).await?;
        let replay = self.has(RecipientState::Unknown);
        if replay {
            if self.forbids_replay(&check, now) {
                return self.hold(NEVER).await;
            }
            if check.order == JobOrder::Requeue {
                return self.hold(now).await;
            }
        } else if let Some((end, reason)) = self.apply(&check, now)? {
            return self.release(end, now, reason).await;
        }
        if dispatcher.stopping.is_cancelled() && self.deadline.is_none() {
            let end = if replay {
                LeaseEnd::Hold
            } else {
                LeaseEnd::Requeue
            };
            return self.release(end, now, None).await;
        }

        let inputs = self.routing_inputs(now).await?;
        let Some(policy) = &inputs.policy else {
            return self.wait(None, None, None, now).await;
        };
        let mut window = None;
        if replay {
            let last = self.job.attempts.last().map(|attempt| attempt.account);
            window = last.and_then(|account| self.window(&inputs, account));
            if !window.is_some_and(|window| window.is_open(now)) {
                return self.hold(NEVER).await;
            }
            self.overrides.only = last;
        }
        let targets = self.targets(replay);
        let request = match self.request(&inputs, &targets, replay).await {
            Err(StoreError::Corrupt(_)) if !replay => return self.damaged().await,
            // Nothing was tried, and another moment may do.
            Err(_) if self.body.fault() == FAULT_UNAVAILABLE => {
                return self.wait(Some(policy), None, window, now).await;
            }
            request => request?,
        };
        let question = Question {
            policy,
            inputs: &inputs,
            request: &request,
            overrides: &self.overrides,
            fallback,
            now,
            seed: u64::from_ne_bytes(dispatcher.random()),
        };
        let Ok((decision, permit)) = dispatcher.runtime.route(&question) else {
            return self.wait(Some(policy), None, window, now).await;
        };
        let covered: Vec<usize> = decision.recipients.iter().map(|i| targets[*i]).collect();
        let permit = match (&decision.route, permit) {
            (Route::Deny | Route::Capture, _) if replay => return self.hold(NEVER).await,
            (Route::Deny, _) => {
                self.cause.get_or_insert(ErrorCode::PolicyDenied);
                self.close(&covered, RecipientLifecycle::reject, "policy_denied")?;
                return Ok(Next::Again { fallback });
            }
            (Route::Capture, _) => {
                self.cause.get_or_insert(ErrorCode::PolicyDenied);
                self.close(&covered, RecipientLifecycle::cancel, "captured")?;
                return Ok(Next::Again { fallback });
            }
            (Route::Send { .. }, Some(permit)) => permit,
            (Route::Send { .. } | Route::Unavailable { .. }, _) => {
                return self.wait(Some(policy), Some(&decision), window, now).await;
            }
        };
        // A replay must repeat the whole request, or the provider sees a different one.
        if replay && covered.len() != targets.len() {
            return self.hold(NEVER).await;
        }

        let account = inputs.accounts.iter().find(|a| a.id == permit.account());
        let account = account.ok_or(Stop::Bug("the route selected an unknown account"))?;
        let manifest = dispatcher.runtime.manifest(account);
        let manifest = manifest.ok_or(Stop::Bug("the route selected an unknown provider"))?;
        let transport = match dispatcher.runtime.transport(account).await {
            Ok(transport) => transport,
            Err(error) => {
                tracing::error!(event = "account.not_usable", account = %account.id, code = %error.code());
                permit.finish(BreakerSignal::Failure, dispatcher.clock.now());
                self.overrides.broken.insert(account.id);
                return Ok(Next::Again { fallback });
            }
        };
        let selected = Selected {
            account,
            manifest,
            transport,
            permit,
            decision: &decision,
            batch: covered,
        };
        self.attempt(selected, policy, request, slot, fallback)
            .await
    }

    /// Steps 5 to 7: reserve, send, record.
    async fn attempt(
        &mut self,
        selected: Selected<'_>,
        policy: &Policy,
        request: Request,
        slot: &mut Option<Slot>,
        fallback: bool,
    ) -> Result<Next, Stop> {
        let Selected {
            account,
            manifest,
            transport,
            permit,
            decision,
            batch,
        } = selected;
        let dispatcher = self.dispatcher;
        let started_at = dispatcher.clock.now();
        let attempt = AttemptId::new(started_at, dispatcher.random());
        let ids: Vec<RecipientId> = batch.iter().map(|i| self.job.recipients[*i].id).collect();
        let replay = self.has(RecipientState::Unknown);
        let prepared = dispatcher
            .store
            .prepare_attempt(PrepareAttempt {
                lease: self.lease(),
                attempt,
                account: account.id,
                account_version: account.version,
                decision,
                recipients: &ids,
                load: Load {
                    recipients: u32::try_from(ids.len()).unwrap_or(u32::MAX),
                    bytes: request.size,
                    price: account.cost,
                },
                charging: manifest.charging,
                reports_delivery: manifest.reports_delivery && account.takes_events,
                now: started_at,
            })
            .await?;
        let reserved = match prepared {
            Prepared::Ready { reserved } => reserved,
            Prepared::QuotaExhausted(limit) => {
                self.overrides.full.push((account.id, *limit));
                return Ok(Next::Again { fallback });
            }
            Prepared::AccountChanged => {
                self.account_changes += 1;
                if self.account_changes > MAX_ACCOUNT_CHANGES {
                    drop(permit);
                    return self.wait(Some(policy), None, None, started_at).await;
                }
                return Ok(Next::Again { fallback });
            }
        };
        self.account_changes = 0;
        // From here the account's own permit bounds the work.
        *slot = None;

        self.body.fault.store(FAULT_NONE, Ordering::Relaxed);
        let key = manifest
            .idempotency
            .map(|_| idempotency_key(&self.job, &ids));
        let (mut report, mut phase) = self
            .send(&*transport, manifest, attempt, &batch, key.as_deref())
            .await?;
        let cut_short = report.is_none();
        let level = report.as_ref().map_or(RejectionLevel::Account, |r| r.level);
        let retry_after = report.as_ref().and_then(|r| r.retry_after);
        let figures = report.as_mut().map(|r| std::mem::take(&mut r.figures));
        let (upstream_id, reply, results) = match report {
            Some(report) => (report.upstream_id, report.reply, report.recipients),
            None => (None, None, Vec::new()),
        };
        if phase != Phase::Committed && results.iter().any(|(o, _)| claims_submission(*o)) {
            // The transport broke its contract. Record that the message may be out before anything else.
            tracing::error!(event = "transport.sent_without_commit", account = %account.id);
            let now = dispatcher.clock.now();
            let mark = || {
                dispatcher
                    .store
                    .mark_committing(self.job.lease, attempt, now)
            };
            dispatcher.persist(mark).await?;
            phase = Phase::Committed;
        }
        let results = complete(results, batch.len(), phase);
        let outcomes: Vec<RecipientOutcome> = results.iter().map(|(outcome, _)| *outcome).collect();
        let outcome = AttemptOutcome::summarize(&outcomes)
            .ok_or(Stop::Bug("an attempt without recipients"))?;

        let now = dispatcher.clock.now();
        // A caller with little patience says nothing about the account, which others use too.
        let impatient = cut_short && now.since(started_at) < SLOW_ATTEMPT;
        let ours = impatient || phase == Phase::Refused || self.body.fault() != FAULT_NONE;
        let signal = if ours {
            BreakerSignal::Neutral
        } else {
            BreakerSignal::of(outcome, level)
        };
        let mut permit = permit;
        if !ours {
            permit.note_credentials(outcome);
        }
        permit.finish(signal, now);

        // Settle first and change the local state after it, so that the local state is never
        // ahead of the store.
        let mut states = Vec::with_capacity(batch.len());
        for (i, outcome) in batch.iter().zip(&outcomes) {
            let state = RecipientLifecycle::from_storage(self.job.recipients[*i].state);
            let sending = if state.state() == RecipientState::Unknown {
                state
            } else {
                state.start_sending()?
            };
            states.push(sending.record(*outcome)?.state());
        }
        let count = |wanted: fn(RecipientOutcome) -> bool| {
            u32::try_from(outcomes.iter().filter(|o| wanted(**o)).count()).unwrap_or(u32::MAX)
        };
        let refused = Refused {
            rejected: count(is_final_refusal),
            failed: count(RecipientOutcome::is_retryable),
            of: u32::try_from(outcomes.len()).unwrap_or(u32::MAX),
        };
        let quota = reserved.iter().map(|(limit, amount)| {
            let settlement = limit.settle(*amount, outcome, refused, manifest.charging);
            (limit.id(), settlement)
        });
        let settlement = SettleAttempt {
            lease: self.lease(),
            attempt,
            outcome,
            quota: quota.collect(),
            recipients: ids
                .iter()
                .zip(&results)
                .zip(&states)
                .map(|((id, (outcome, reply)), state)| RecipientSettlement {
                    id: *id,
                    outcome: *outcome,
                    state: *state,
                    reply: reply.clone(),
                })
                .collect(),
            upstream_id,
            reply,
            now,
        };
        dispatcher
            .persist(|| dispatcher.store.settle_attempt(settlement.clone()))
            .await?;
        tracing::info!(
            event = "attempt.settled",
            job = %self.job.lease.job,
            %attempt,
            account = %account.id,
            %outcome,
            recipients = batch.len(),
        );
        self.note(account, &figures.unwrap_or_default(), &reserved, started_at)
            .await;
        for ((i, state), (outcome, reply)) in batch.iter().zip(states).zip(results) {
            self.job.recipients[*i].state = state;
            self.replies[*i] = reply;
            if let Some(code) = error_code(outcome) {
                self.cause = Some(code);
            }
        }
        let first_attempt_at = *self.job.first_attempt_at.get_or_insert(started_at);
        self.job.attempts.push(PastAttemptRow {
            account: account.id,
            outcome,
            started_at,
            finished_at: now,
        });
        if outcomes
            .iter()
            .any(|o| o.is_retryable() || *o == RecipientOutcome::Unknown)
        {
            self.job.failed_attempts += 1;
        }
        if self.body.fault() == FAULT_DAMAGED && !self.has(RecipientState::Unknown) {
            return self.damaged().await;
        }

        let failures: BTreeSet<AttemptOutcome> = outcomes
            .iter()
            .filter(|outcome| outcome.is_retryable())
            .map(|outcome| (*outcome).into())
            .collect();
        let mut open = BTreeSet::new();
        if !replay && let Some(first) = failures.first() {
            let mut failure = PastAttempt {
                account: account.id,
                outcome: *first,
                started_at,
                finished_at: now,
            };
            open = self.open_fallbacks(request, failure, &failures, now).await;
            if let Some(closed) = failures.difference(&open).next() {
                failure.outcome = *closed;
            }
            self.past.push(failure);
        }
        // Only a request that is unknown as a whole can be repeated unchanged.
        let is_unknown = |i: &usize| self.job.recipients[*i].state == RecipientState::Unknown;
        let repeatable = batch.iter().all(is_unknown);
        let idempotency = repeatable
            .then(|| self.window_of(account.id, manifest))
            .flatten();
        let states = self.states();
        let step = next_step(
            &retry_policy(Some(policy), RETRY_BASE, RETRY_MAX)?,
            &AttemptReport {
                outcomes: &outcomes,
                recipients: &states,
                failed_attempts: self.job.failed_attempts,
                first_attempt_at,
                expires_at: self.job.submission.expires_at(),
                retry_after,
                idempotency,
                now,
                random: u64::from_ne_bytes(dispatcher.random()),
            },
            |outcome| open.contains(&outcome),
        );
        self.follow(step, now, outcome.as_str()).await
    }

    /// Runs the transport, and stops waiting for it at the synchronous deadline or the limit.
    async fn send(
        &self,
        transport: &dyn Transport,
        manifest: &Manifest,
        attempt: AttemptId,
        batch: &[usize],
        idempotency_key: Option<&str>,
    ) -> Result<(Option<SendReport>, Phase), Stop> {
        let recipients: Vec<EmailAddress> = batch
            .iter()
            .map(|i| self.job.recipients[*i].address.clone())
            .collect();
        let parts = self.job.submission.parts();
        let (phase, seen) = watch::channel(Phase::Idle);
        let mut commit = Commit {
            store: &*self.dispatcher.store,
            clock: &*self.dispatcher.clock,
            lease: self.lease(),
            attempt,
            expires_at: self.job.submission.expires_at(),
            phase,
        };
        let takes_mime = manifest.features.contains(&Feature::RawMime);
        let source;
        let (content, body): (_, &dyn PayloadSource) = match &self.rendering {
            Some(rendering) if takes_mime => {
                source = rendering.source(&self.body);
                (rendering.content(), &source)
            }
            _ => (&parts.content, &self.body),
        };
        let message = OutboundMessage {
            message: self.job.message_id,
            attempt,
            sender: &parts.sender,
            recipients: &recipients,
            content,
            body,
            idempotency_key,
        };
        let mut late = seen.clone();
        let out_of_time = async {
            // A transport has its own timeouts, of which the longest is 10 minutes for one reply. This bounds
            // their sum, because the lease of an attempt that never ends would be renewed for ever.
            let most = self.dispatcher.settings().delivery.attempt_timeout_seconds;
            let limit = Instant::now() + Duration::from_secs(most.into());
            tokio::time::sleep_until(self.deadline.unwrap_or(limit)).await;
            // While the phase is being written nobody can say what is stored. Wait for it.
            let _ = late.wait_for(|phase| *phase != Phase::Marking).await;
        };
        let mut sending = transport.send(message, &mut commit);
        let report = tokio::select! {
            biased;
            report = &mut sending => Some(report),
            () = out_of_time => None,
        };
        drop(sending);
        let phase = *seen.borrow();
        if phase == Phase::Lost {
            return Err(Stop::Lost);
        }
        Ok((report, phase))
    }

    /// For which of `failures` another account can take over right now. A store that does not
    /// answer means none: the job then waits like after any failure.
    async fn open_fallbacks(
        &self,
        mut request: Request,
        mut failure: PastAttempt,
        failures: &BTreeSet<AttemptOutcome>,
        now: Timestamp,
    ) -> BTreeSet<AttemptOutcome> {
        let Ok(inputs) = self.routing_inputs(now).await else {
            return BTreeSet::new();
        };
        let pending = self.addresses(&self.targets(false));
        let (Some(policy), Ok(pending)) = (&inputs.policy, Recipients::try_from(pending)) else {
            return BTreeSet::new();
        };
        request.recipients = pending;
        let mut opens = |outcome: &AttemptOutcome| {
            failure.outcome = *outcome;
            request.attempts.push(failure);
            let open = self.dispatcher.runtime.can_route(&Question {
                policy,
                inputs: &inputs,
                request: &request,
                overrides: &self.overrides,
                fallback: true,
                now,
                seed: 0,
            });
            request.attempts.pop();
            open
        };
        failures.iter().copied().filter(|o| opens(o)).collect()
    }

    /// A test message gets a policy of its own, with the chosen account as the only target.
    async fn routing_inputs(&self, now: Timestamp) -> Result<RoutingInputs, Stop> {
        let parts = self.job.submission.parts();
        let mut inputs = self
            .dispatcher
            .store
            .routing_inputs(parts.tenant, now)
            .await?;
        if let Origin::Test { account, .. } = parts.origin {
            inputs.policy = Some(test_policy(account)?);
            inputs.cursors.clear();
        }
        if let Some(policy) = &mut inputs.policy {
            let defaults = self.dispatcher.settings().delivery;
            policy.fill_limits(
                defaults.default_max_attempts,
                defaults.default_max_elapsed_seconds,
            );
        }
        Ok(inputs)
    }

    /// Step 2 of section 6. Returns how the job ends if no recipient is left to send to.
    fn apply(
        &mut self,
        check: &Recheck,
        now: Timestamp,
    ) -> Result<Option<(LeaseEnd, Option<&'static str>)>, InvalidTransition> {
        let suppressed: Vec<usize> = self
            .targets(false)
            .into_iter()
            .filter(|i| check.suppressed.contains(&self.job.recipients[*i].id))
            .collect();
        if !suppressed.is_empty() {
            self.cause.get_or_insert(ErrorCode::RecipientSuppressed);
            self.close(&suppressed, RecipientLifecycle::suppress, "suppressed")?;
        }
        let pending = self.targets(false);
        if pending.is_empty() {
            return Ok(Some((LeaseEnd::Done, None)));
        }
        let (end, code, change, reason): (_, _, Change, _) = if check.order == JobOrder::Cancel {
            let code = ErrorCode::Conflict;
            (
                LeaseEnd::Cancel,
                code,
                RecipientLifecycle::cancel,
                "cancelled",
            )
        } else if now >= self.job.submission.expires_at() {
            let code = ErrorCode::NoEligibleRoute;
            (
                LeaseEnd::Expire,
                code,
                RecipientLifecycle::expire,
                "expired",
            )
        } else if !check.sender_allowed {
            let code = ErrorCode::SenderNotAuthorized;
            (LeaseEnd::Done, code, RecipientLifecycle::reject, "sender")
        } else if let Some(end) = match check.order {
            JobOrder::Pause => Some(LeaseEnd::Pause),
            JobOrder::Requeue => Some(LeaseEnd::Requeue),
            JobOrder::Proceed | JobOrder::Cancel => None,
        } {
            if self.deadline.is_none() {
                return Ok(Some((end, None)));
            }
            // The caller is told that nothing was sent, so nothing may wait either.
            let code = ErrorCode::NoEligibleRoute;
            (LeaseEnd::Dead, code, RecipientLifecycle::give_up, "paused")
        } else {
            return Ok(None);
        };
        self.cause.get_or_insert(code);
        self.close(&pending, change, reason)?;
        Ok(Some((end, Some(reason))))
    }

    fn forbids_replay(&self, check: &Recheck, now: Timestamp) -> bool {
        matches!(check.order, JobOrder::Pause | JobOrder::Cancel)
            || !check.sender_allowed
            || now >= self.job.submission.expires_at()
            || self
                .targets(true)
                .iter()
                .any(|i| check.suppressed.contains(&self.job.recipients[*i].id))
    }

    /// The provider said how much it counts. That matters only when it is more than we know of, because others
    /// send through the same account.
    async fn note(
        &self,
        account: &AccountRecord,
        figures: &[Figure],
        reserved: &[(Limit, u64)],
        read_at: Timestamp,
    ) {
        let is_news = |known: &LimitUsage| {
            let own = reserved.iter().find(|(l, _)| l.id() == known.limit.id());
            let usage = known.usage;
            let counted = usage.consumed + usage.reserved + usage.elsewhere;
            let counted = counted.saturating_add(own.map_or(0, |(_, amount)| *amount));
            let reported = figures.iter().filter_map(|figure| {
                let reported = known.limit.reported(figure, read_at);
                reported.ok().flatten()
            });
            reported.max().is_some_and(|reported| reported > counted)
        };
        let dispatcher = self.dispatcher;
        if figures.is_empty()
            || !account.limits.iter().any(is_news)
            || !dispatcher.runtime.may_note(account.id, read_at)
        {
            return;
        }
        let now = dispatcher.clock.now();
        let noted = dispatcher
            .store
            .note_usage(account.id, figures, read_at, now);
        if let Err(error) = noted.await {
            // The next answer says it again.
            tracing::info!(event = "usage.not_noted", account = %account.id, %error);
        }
    }

    /// Nothing is eligible. Waiting does not count as an attempt.
    async fn wait(
        &mut self,
        policy: Option<&Policy>,
        decision: Option<&Decision>,
        idempotency: Option<IdempotencyWindow>,
        now: Timestamp,
    ) -> Result<Next, Stop> {
        let exclusions = decision.map_or(&[][..], |decision| &decision.exclusions);
        let has = |reason| exclusions.iter().any(|e| e.reasons.contains(&reason));
        if self.deadline.is_some() {
            let code = if has(ExclusionReason::NoWorkerPermit) {
                ErrorCode::CapacityExhausted
            } else if has(ExclusionReason::QuotaExhausted) || has(ExclusionReason::BudgetReached) {
                ErrorCode::QuotaExhausted
            } else {
                ErrorCode::NoEligibleRoute
            };
            return self.refuse(code, "no_eligible_route").await;
        }
        let class = self.job.submission.parts().class;
        let opening = self.dispatcher.runtime.next_opening(exclusions, class, now);
        let recovery = decision.and_then(|decision| match decision.route {
            Route::Unavailable { retry_at } => retry_at,
            _ => None,
        });
        let known = opening.into_iter().chain(recovery).min();
        let spread = if known.is_some() {
            WAIT_KNOWN
        } else {
            WAIT_BLIND
        };
        let states = self.states();
        let retry = retry_policy(policy, spread, spread)?;
        let first_attempt_at = self.job.first_attempt_at.unwrap_or(now);
        let expires_at = self.job.submission.expires_at();
        let mut retry_after = known.map(|at| at.since(now));
        if has(ExclusionReason::BudgetReached) {
            // Somebody may allow more money before the month ends, so the mail lives as long as it can.
            let left = retry.end(first_attempt_at, expires_at).since(now);
            let left = left.saturating_sub(2 * WAIT_KNOWN);
            retry_after =
                retry_after.map(|wait| if left.is_zero() { wait } else { wait.min(left) });
        }
        let step = next_step(
            &retry,
            &AttemptReport {
                outcomes: &[],
                recipients: &states,
                failed_attempts: self.job.failed_attempts,
                first_attempt_at,
                expires_at,
                retry_after,
                idempotency,
                now,
                random: u64::from_ne_bytes(self.dispatcher.random()),
            },
            |_| false,
        );
        self.follow(step, now, "no_eligible_route").await
    }

    async fn follow(
        &mut self,
        step: NextStep,
        now: Timestamp,
        reason: &'static str,
    ) -> Result<Next, Stop> {
        let end = step.lease_end();
        match step {
            NextStep::Finish => self.release(end, now, None).await,
            NextStep::Continue => Ok(Next::Again { fallback: false }),
            NextStep::Fallback => Ok(Next::Again { fallback: true }),
            NextStep::RetrySameAccount { .. } if self.deadline.is_some() => {
                self.refuse(ErrorCode::NoEligibleRoute, reason).await
            }
            NextStep::RetrySameAccount { at } => self.release(end, at, Some(reason)).await,
            // The caller of a synchronous job is told that it is held, so it stays held.
            NextStep::Hold { replay_at } => {
                let replay_at = replay_at.filter(|_| self.deadline.is_none());
                self.hold(replay_at.unwrap_or(NEVER)).await
            }
            NextStep::Stop(stop) => {
                let change = match stop {
                    StopReason::Expired => RecipientLifecycle::expire,
                    StopReason::MaxAttempts | StopReason::MaxElapsed => RecipientLifecycle::give_up,
                };
                self.cause.get_or_insert(ErrorCode::NoEligibleRoute);
                self.close(&self.targets(false), change, stop.as_str())?;
                self.release(end, now, Some(stop.as_str())).await
            }
        }
    }

    async fn hold(&mut self, run_at: Timestamp) -> Result<Next, Stop> {
        self.release(LeaseEnd::Hold, run_at, Some("unknown_outcome"))
            .await
    }

    /// Ends a job that must not be tried again.
    async fn refuse(&mut self, code: ErrorCode, reason: &'static str) -> Result<Next, Stop> {
        self.cause.get_or_insert(code);
        self.close(&self.targets(false), RecipientLifecycle::give_up, reason)?;
        let now = self.dispatcher.clock.now();
        self.release(LeaseEnd::Dead, now, Some(reason)).await
    }

    async fn damaged(&mut self) -> Result<Next, Stop> {
        tracing::error!(event = "payload.damaged", message = %self.job.message_id);
        self.cause = Some(ErrorCode::Internal);
        self.refuse(ErrorCode::Internal, "payload_integrity").await
    }

    async fn release(
        &mut self,
        end: LeaseEnd,
        run_at: Timestamp,
        reason: Option<&'static str>,
    ) -> Result<Next, Stop> {
        let leased = JobLifecycle::from_storage(JobState::Leased);
        let state = leased.settle(end, self.states())?.state();
        let request = ReleaseJob {
            lease: self.lease(),
            state,
            reason,
            run_at,
            failed_attempts: self.job.failed_attempts,
            recipients: std::mem::take(&mut self.closed),
            now: self.dispatcher.clock.now(),
        };
        let store = &self.dispatcher.store;
        self.dispatcher
            .persist(|| store.release(request.clone()))
            .await?;
        if matches!(state, JobState::Deferred | JobState::Held) {
            self.dispatcher.expect_due(run_at);
        }
        tracing::info!(event = "job.released", job = %self.job.lease.job, %state, reason);
        Ok(Next::Released)
    }

    fn close(
        &mut self,
        positions: &[usize],
        change: Change,
        reason: &'static str,
    ) -> Result<(), InvalidTransition> {
        for i in positions {
            let recipient = &mut self.job.recipients[*i];
            let next = change(RecipientLifecycle::from_storage(recipient.state))?;
            recipient.state = next.state();
            self.closed.push((recipient.id, recipient.state, reason));
        }
        Ok(())
    }

    fn states(&self) -> Vec<RecipientState> {
        self.job.recipients.iter().map(|r| r.state).collect()
    }

    fn has(&self, state: RecipientState) -> bool {
        self.job.recipients.iter().any(|r| r.state == state)
    }

    /// Positions of the recipients the next attempt may include.
    fn targets(&self, replay: bool) -> Vec<usize> {
        let wanted = |state: RecipientState| {
            if replay {
                state == RecipientState::Unknown
            } else {
                state.is_pending()
            }
        };
        let recipients = self.job.recipients.iter().enumerate();
        recipients
            .filter(|(_, r)| wanted(r.state))
            .map(|(i, _)| i)
            .collect()
    }

    fn addresses(&self, positions: &[usize]) -> Vec<EmailAddress> {
        let recipients = &self.job.recipients;
        positions
            .iter()
            .map(|i| recipients[*i].address.clone())
            .collect()
    }

    async fn request(
        &mut self,
        inputs: &RoutingInputs,
        targets: &[usize],
        replay: bool,
    ) -> Result<Request, StoreError> {
        self.body.fault.store(FAULT_NONE, Ordering::Relaxed);
        let mut needs = BTreeSet::new();
        let some_account = |is_so: fn(&Manifest) -> bool| {
            let runtime = &self.dispatcher.runtime;
            let mut manifests = inputs.accounts.iter().filter_map(|a| runtime.manifest(a));
            manifests.any(is_so)
        };
        // Reading the body costs time, so only ask when the answer can change the route.
        let asks_eight_bit = some_account(|m| !m.features.contains(&Feature::EightBitMime));
        let asks_named = some_account(|m| m.hidden != HiddenRecipients::Taken);
        let size = if let Some(size) = self.rendered_size().await? {
            // Every account can take it, and its MIME form has only 7-bit lines. The size is exact
            // for MIME, and more than the same text needs as JSON fields. It does not depend on
            // the accounts, so rules see the same size at every attempt.
            size
        } else {
            needs.insert(Feature::RawMime);
            if asks_eight_bit && self.has_eight_bit().await? {
                needs.insert(Feature::EightBitMime);
            }
            if asks_named && self.named.is_none() {
                self.named = Some(header::named(&self.body).await?);
            }
            self.job.payload.plain_size
        };
        let parts = self.job.submission.parts();
        let recipients = Recipients::try_from(self.addresses(targets))
            .map_err(|_| StoreError::Corrupt("a job without recipients"))?;
        Ok(Request {
            tenant: parts.tenant,
            credential: match parts.origin {
                Origin::Smtp { credential } | Origin::Rest { credential } => Some(credential),
                Origin::Connector { .. } | Origin::Test { .. } | Origin::Alert { .. } => None,
            },
            class: parts.class,
            sender: parts.sender.clone(),
            authors: parts.authors().to_vec(),
            recipients,
            message_recipients: u32::try_from(self.job.recipients.len()).unwrap_or(u32::MAX),
            size,
            needs,
            named: match &parts.content {
                Content::RawMime(_) => self.named.clone().unwrap_or_default(),
                Content::Structured(content) => {
                    let named = content.to.iter().chain(&content.cc);
                    named.map(|mailbox| mailbox.address.clone()).collect()
                }
            },
            files: match &parts.content {
                Content::RawMime(_) => Vec::new(),
                Content::Structured(content) => content
                    .attachments
                    .as_slice()
                    .iter()
                    .map(|file| AttachedFile {
                        name: file.name.clone(),
                        is_shown: file.content_id.is_some(),
                        is_empty: file.body.size == 0,
                    })
                    .collect(),
            },
            attempts: if replay {
                Vec::new()
            } else {
                self.past.clone()
            },
        })
    }

    /// `None` for a message that was submitted as MIME.
    async fn rendered_size(&mut self) -> Result<Option<u64>, StoreError> {
        let parts = self.job.submission.parts();
        let Content::Structured(content) = &parts.content else {
            return Ok(None);
        };
        if self.rendering.is_none() {
            let (message, host) = (self.job.message_id, self.dispatcher.hostname());
            let plan = Rendering::plan(message, parts, content, host, &self.body);
            self.rendering = Some(plan.await?);
        }
        Ok(self.rendering.as_ref().map(Rendering::size))
    }

    async fn has_eight_bit(&mut self) -> Result<bool, StoreError> {
        if let Some(known) = self.eight_bit {
            return Ok(known);
        }
        let mut reader = self.body.open().await?;
        let mut found = false;
        while let Some(chunk) = reader.next_chunk().await? {
            if !chunk.is_ascii() {
                found = true;
                break;
            }
        }
        self.eight_bit = Some(found);
        Ok(found)
    }

    fn window(&self, inputs: &RoutingInputs, account: AccountId) -> Option<IdempotencyWindow> {
        let record = inputs.accounts.iter().find(|a| a.id == account)?;
        self.window_of(account, self.dispatcher.runtime.manifest(record)?)
    }

    /// Counted from the first attempt on the account, which is never later than the first use of
    /// the key.
    fn window_of(&self, account: AccountId, manifest: &Manifest) -> Option<IdempotencyWindow> {
        let first = self.job.attempts.iter().find(|a| a.account == account)?;
        Some(IdempotencyWindow::new(
            first.started_at,
            manifest.idempotency?,
        ))
    }

    /// Decides as [`Self::turn`] would, once for every group of recipients that share a rule. Takes no
    /// permit and writes nothing.
    pub async fn simulate(
        mut self,
        policy: Option<Policy>,
        seed: u64,
    ) -> Result<Vec<Decision>, SimulationError> {
        let now = self.dispatcher.clock.now();
        let inputs = self.routing_inputs(now).await.map_err(|stop| match stop {
            Stop::Store(error) => SimulationError::Store(error),
            _ => SimulationError::NoPolicy,
        })?;
        let mut targets = self.targets(false);
        if targets.is_empty() {
            targets = (0..self.job.recipients.len()).collect();
            self.past.clear();
        }
        let request = self.request(&inputs, &targets, false).await;
        let request = request.map_err(|error| match error {
            StoreError::Corrupt(_) => SimulationError::PayloadUnreadable,
            error => SimulationError::Store(error),
        })?;
        let policy = policy.as_ref().or(inputs.policy.as_ref());
        let policy = policy.ok_or(SimulationError::NoPolicy)?;
        Ok(self
            .dispatcher
            .decide_all(policy, &inputs, request, now, seed))
    }

    /// What a synchronous caller may be told. Only recorded facts count: without a completed
    /// release, recovery could still send to every recipient that is not accepted.
    pub fn delivery(self, result: Result<(), Stop>) -> Delivery {
        let accepted = self.job.recipients.iter().filter(|r| r.state.is_accepted());
        let accepted = accepted.count();
        let verdict = if accepted == self.job.recipients.len() {
            Verdict::Sent
        } else if result.is_err() || self.has(RecipientState::Unknown) {
            Verdict::Uncertain
        } else if accepted > 0 {
            Verdict::Partial
        } else {
            Verdict::Rejected(self.cause.unwrap_or(ErrorCode::Internal).into())
        };
        let recipients = self.job.recipients.into_iter().zip(self.replies);
        Delivery {
            verdict,
            recipients: recipients
                .map(|(recipient, reply)| RecipientResult {
                    id: recipient.id,
                    state: if verdict == Verdict::Uncertain && !recipient.state.is_accepted() {
                        RecipientState::Unknown
                    } else {
                        recipient.state
                    },
                    reply,
                })
                .collect(),
        }
    }
}

type Change = fn(RecipientLifecycle) -> Result<RecipientLifecycle, InvalidTransition>;

fn test_policy(account: AccountId) -> Result<Policy, Stop> {
    const START: Timestamp = Timestamp::from_micros(0);
    const DAY_SECONDS: NonZeroU32 = NonZeroU32::MIN.saturating_add(24 * 3600 - 1);
    let bug = "the policy of a test message is not valid";
    let pool = PoolId::new(START, [0; 10]);
    let draft = PolicyDraft {
        id: PolicyId::new(START, [0; 10]),
        version: NonZeroU32::MIN,
        rules: Vec::new(),
        default: Action::UsePool(pool),
        pools: vec![Pool {
            id: pool,
            name: Name::try_from("test message".to_owned()).map_err(|_| Stop::Bug(bug))?,
            strategy: Strategy::Priority,
            members: vec![Member {
                target: Target::Account(account),
                weight: 1,
                priority: 0,
                cost: None,
            }],
            fallback: Vec::new(),
        }],
        limits: AttemptLimits {
            max_attempts: Some(NonZeroU32::MIN.saturating_add(4)),
            max_elapsed_seconds: Some(DAY_SECONDS),
            // There is no other account to prefer meanwhile; the retry delay is enough.
            cooldown_seconds: 0,
        },
        sampling: Sampling::default(),
    };
    Policy::try_from(draft).map_err(|_| Stop::Bug(bug))
}

/// An attempt that left recipients to try again, as the route evaluation wants it.
fn past_failure(row: &PastAttemptRow) -> Option<PastAttempt> {
    let outcome = match row.outcome {
        // The row does not say what happened to the rest. Leaving the account out for the
        // cooldown is the safe reading.
        AttemptOutcome::Partial => AttemptOutcome::TransientRejection,
        outcome if outcome.allows_fallback() => outcome,
        _ => return None,
    };
    Some(PastAttempt {
        account: row.account,
        outcome,
        started_at: row.started_at,
        finished_at: row.finished_at,
    })
}

const fn claims_submission(outcome: RecipientOutcome) -> bool {
    matches!(
        outcome,
        RecipientOutcome::Accepted | RecipientOutcome::Unknown
    )
}

const fn is_final_refusal(outcome: RecipientOutcome) -> bool {
    matches!(
        outcome,
        RecipientOutcome::PermanentRejection | RecipientOutcome::PolicyDenied
    )
}

/// One result per recipient. What the transport did not report, or could not know, becomes the
/// most careful outcome the phase allows.
fn complete(
    mut results: Vec<(RecipientOutcome, Option<Reply>)>,
    count: usize,
    phase: Phase,
) -> Vec<(RecipientOutcome, Option<Reply>)> {
    let committed = phase == Phase::Committed;
    let missing = if committed {
        RecipientOutcome::Unknown
    } else {
        RecipientOutcome::PreSubmissionFailure
    };
    results.resize(count, (missing, None));
    for (outcome, _) in &mut results {
        if committed && *outcome == RecipientOutcome::PreSubmissionFailure {
            *outcome = RecipientOutcome::Unknown;
        }
    }
    results
}

/// The reason given to a synchronous caller whose message was not sent.
const fn error_code(outcome: RecipientOutcome) -> Option<ErrorCode> {
    Some(match outcome {
        RecipientOutcome::Accepted | RecipientOutcome::Unknown => return None,
        RecipientOutcome::PermanentRejection | RecipientOutcome::PolicyDenied => {
            ErrorCode::PolicyDenied
        }
        RecipientOutcome::QuotaExhausted => ErrorCode::QuotaExhausted,
        RecipientOutcome::Throttled => ErrorCode::RateLimited,
        RecipientOutcome::PreSubmissionFailure
        | RecipientOutcome::TransientRejection
        | RecipientOutcome::AuthFailure => ErrorCode::NoEligibleRoute,
    })
}

/// The same for every request with the same message and recipients, and different otherwise.
fn idempotency_key(job: &ClaimedJob, recipients: &[RecipientId]) -> String {
    let mut hash = digest::Context::new(&digest::SHA256);
    for id in recipients {
        hash.update(id.to_string().as_bytes());
    }
    let mut key = job.message_id.to_string();
    key.push('-');
    for byte in &hash.finish().as_ref()[..16] {
        // Writing to a String cannot fail.
        let _ = write!(key, "{byte:02x}");
    }
    key
}

fn retry_policy(
    policy: Option<&Policy>,
    base: Duration,
    max: Duration,
) -> Result<RetryPolicy, Stop> {
    // Without a policy only the expiry of the message ends the wait.
    let (attempts, elapsed) = policy.map_or((NonZeroU32::MAX, Duration::MAX), |policy| {
        let limits = policy.limits();
        let elapsed = limits.max_elapsed_seconds.map_or(Duration::MAX, |most| {
            Duration::from_secs(u64::from(most.get()))
        });
        (limits.max_attempts.unwrap_or(NonZeroU32::MAX), elapsed)
    });
    RetryPolicy::new(attempts, elapsed, base, max)
        .map_err(|_| Stop::Bug("the retry delays are not valid"))
}

struct Commit<'a, S> {
    store: &'a S,
    clock: &'a dyn Clock,
    lease: Lease,
    attempt: AttemptId,
    expires_at: Timestamp,
    phase: watch::Sender<Phase>,
}

impl<S: DispatchStore> CommitPoint for Commit<'_, S> {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        Box::pin(async move {
            let now = self.clock.now();
            if now >= self.expires_at {
                self.phase.send_replace(Phase::Refused);
                let reason = "the message expired while its body was sent";
                return Err(StoreError::Unavailable(reason.into()).into());
            }
            self.phase.send_replace(Phase::Marking);
            let marked = self
                .store
                .mark_committing(self.lease, self.attempt, now)
                .await;
            self.phase.send_replace(match &marked {
                Ok(()) => Phase::Committed,
                Err(LeaseError::Lost) => Phase::Lost,
                Err(LeaseError::Store(_)) => Phase::Refused,
            });
            marked
        })
    }
}

const FAULT_NONE: u8 = 0;
const FAULT_UNAVAILABLE: u8 = 1;
const FAULT_DAMAGED: u8 = 2;

/// Remembers why the body could not be read. A transport can only report a failed attempt, but a
/// damaged body must end the job and must not count against the account.
struct WatchedBody {
    inner: Box<dyn PayloadSource>,
    fault: Arc<AtomicU8>,
}

struct WatchedReader {
    inner: Box<dyn PayloadReader>,
    fault: Arc<AtomicU8>,
}

fn note(fault: &AtomicU8, error: &StoreError) {
    let kind = if matches!(error, StoreError::Corrupt(_)) {
        FAULT_DAMAGED
    } else {
        FAULT_UNAVAILABLE
    };
    fault.store(kind, Ordering::Relaxed);
}

impl WatchedBody {
    fn fault(&self) -> u8 {
        self.fault.load(Ordering::Relaxed)
    }
}

impl PayloadSource for WatchedBody {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async {
            let opened = self.inner.open().await;
            let inner = opened.inspect_err(|error| note(&self.fault, error))?;
            let fault = Arc::clone(&self.fault);
            Ok(Box::new(WatchedReader { inner, fault }) as Box<dyn PayloadReader>)
        })
    }

    fn plain_size(&self) -> u64 {
        self.inner.plain_size()
    }
}

impl PayloadReader for WatchedReader {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async {
            let chunk = self.inner.next_chunk().await;
            chunk.inspect_err(|error| note(&self.fault, error))
        })
    }
}
