//! What happens after an attempt: the next step of the job, and the account's circuit breaker.

use std::{num::NonZeroU32, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{
    error::codes,
    state::{
        AttemptOutcome, BreakerState, IdempotencyWindow, LeaseEnd, RecipientOutcome,
        RecipientState, Remaining,
    },
    time::Timestamp,
};

codes! {
    /// Why a job stops with recipients left to deliver.
    StopReason {
        MaxAttempts = "max_attempts",
        MaxElapsed = "max_elapsed",
        Expired = "expired",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    max_attempts: NonZeroU32,
    max_elapsed: Duration,
    base_delay: Duration,
    max_delay: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the base delay must be above zero and not above the maximum delay")]
pub struct InvalidRetryPolicy;

impl RetryPolicy {
    pub fn new(
        max_attempts: NonZeroU32,
        max_elapsed: Duration,
        base_delay: Duration,
        max_delay: Duration,
    ) -> Result<Self, InvalidRetryPolicy> {
        if base_delay.is_zero() || base_delay > max_delay {
            return Err(InvalidRetryPolicy);
        }
        Ok(Self {
            max_attempts,
            max_elapsed,
            base_delay,
            max_delay,
        })
    }

    /// Full jitter: uniform between zero and the capped exponential ceiling, for a uniform
    /// `random`. `retry_after` is a lower bound and may exceed the cap.
    pub fn backoff(
        &self,
        failed_attempts: u32,
        retry_after: Option<Duration>,
        random: u64,
    ) -> Duration {
        let factor = 1_u32
            .checked_shl(failed_attempts.saturating_sub(1))
            .unwrap_or(u32::MAX);
        let ceiling = self.base_delay.saturating_mul(factor).min(self.max_delay);
        let ceiling = u64::try_from(ceiling.as_micros()).unwrap_or(u64::MAX);
        // The high half of the product maps `random` onto 0..=ceiling without a division.
        let jitter = ((u128::from(ceiling) + 1) * u128::from(random)) >> 64;
        let jitter = Duration::from_micros(u64::try_from(jitter).unwrap_or(ceiling));
        jitter.max(retry_after.unwrap_or(Duration::ZERO))
    }

    /// Nothing is tried at this moment or later.
    pub fn end(&self, first_attempt_at: Timestamp, expires_at: Timestamp) -> Timestamp {
        expires_at.min(first_attempt_at.plus(self.max_elapsed))
    }

    fn stop(&self, attempt: &AttemptReport<'_>, run_at: Timestamp) -> Option<StopReason> {
        if run_at >= attempt.expires_at {
            Some(StopReason::Expired)
        } else if attempt.failed_attempts >= self.max_attempts.get() {
            Some(StopReason::MaxAttempts)
        } else if run_at.since(attempt.first_attempt_at) > self.max_elapsed {
            Some(StopReason::MaxElapsed)
        } else {
            None
        }
    }
}

/// A recorded attempt and the job it belongs to.
#[derive(Clone, Copy, Debug)]
pub struct AttemptReport<'a> {
    /// The results of this attempt, one per recipient it covered. Empty when no account could be
    /// tried at all; the job then waits like after a failure.
    pub outcomes: &'a [RecipientOutcome],
    /// Every recipient of the job, after the results were recorded.
    pub recipients: &'a [RecipientState],
    /// Attempts of this job that left work to retry, including this one. Batches that were
    /// accepted do not count, or a long recipient list would use up its retries without a failure.
    pub failed_attempts: u32,
    pub first_attempt_at: Timestamp,
    pub expires_at: Timestamp,
    /// What the upstream asked for, or the time until its quota resets.
    pub retry_after: Option<Duration>,
    /// Set when the provider documents idempotency keys and this attempt carried one.
    pub idempotency: Option<IdempotencyWindow>,
    pub now: Timestamp,
    /// Uniformly random.
    pub random: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NextStep {
    /// Every recipient has a final result.
    Finish,
    /// Send the recipients this attempt did not cover, now.
    Continue,
    /// Wait until `at`; other accounts may not be used for these failures.
    RetrySameAccount { at: Timestamp },
    /// Evaluate the route again now, without this account.
    Fallback,
    /// At least one recipient is unknown. With `replay_at`, the job may be claimed again then
    /// through [`crate::state::JobLifecycle::claim_replay`]; otherwise it waits for an event, a
    /// lookup or an operator.
    Hold { replay_at: Option<Timestamp> },
    /// Applies to every pending recipient: `expire` them for `Expired`, else `give_up`.
    Stop(StopReason),
}

impl NextStep {
    pub const fn lease_end(self) -> LeaseEnd {
        match self {
            Self::Finish => LeaseEnd::Done,
            Self::Continue | Self::Fallback => LeaseEnd::Requeue,
            Self::RetrySameAccount { .. } => LeaseEnd::Defer,
            Self::Hold { .. } => LeaseEnd::Hold,
            Self::Stop(StopReason::Expired) => LeaseEnd::Expire,
            Self::Stop(StopReason::MaxAttempts | StopReason::MaxElapsed) => LeaseEnd::Dead,
        }
    }
}

/// Classifies an attempt (sections 5 and 7). `can_fall_back` tells whether the route has another
/// account for this outcome; it is asked only for outcomes that allow a fallback at all.
pub fn next_step(
    policy: &RetryPolicy,
    attempt: &AttemptReport<'_>,
    can_fall_back: impl Fn(AttemptOutcome) -> bool,
) -> NextStep {
    let delay = policy.backoff(attempt.failed_attempts, attempt.retry_after, attempt.random);
    let retry_at = attempt.now.plus(delay);
    match Remaining::of(attempt.recipients.iter().copied()) {
        Some(Remaining::Nothing) => return NextStep::Finish,
        Some(Remaining::Pending) => {}
        Some(Remaining::Unknown) | None => {
            let replay_at = attempt
                .idempotency
                .filter(|window| window.is_open(retry_at))
                .filter(|_| policy.stop(attempt, retry_at).is_none())
                .map(|_| retry_at);
            return NextStep::Hold { replay_at };
        }
    }
    let mut failures = attempt
        .outcomes
        .iter()
        .filter(|outcome| outcome.is_retryable())
        .map(|outcome| AttemptOutcome::from(*outcome))
        .peekable();
    if failures.peek().is_none() && !attempt.outcomes.is_empty() {
        // Nothing failed, so only expiry can stop the recipients that were not tried yet.
        return if attempt.now >= attempt.expires_at {
            NextStep::Stop(StopReason::Expired)
        } else {
            NextStep::Continue
        };
    }
    let (step, run_at) = if failures.peek().is_some() && failures.all(can_fall_back) {
        (NextStep::Fallback, attempt.now)
    } else {
        (NextStep::RetrySameAccount { at: retry_at }, retry_at)
    };
    policy.stop(attempt, run_at).map_or(step, NextStep::Stop)
}

/// Whether a refusal concerned the account or message as a whole, or single recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionLevel {
    Account,
    Recipient,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerSignal {
    Success,
    Failure,
    /// Says nothing about the health of the account.
    Neutral,
}

impl BreakerSignal {
    pub const fn of(outcome: AttemptOutcome, level: RejectionLevel) -> Self {
        match (outcome, level) {
            (AttemptOutcome::Accepted | AttemptOutcome::Partial, _) => Self::Success,
            (
                AttemptOutcome::PreSubmissionFailure
                | AttemptOutcome::AuthFailure
                | AttemptOutcome::Unknown,
                _,
            )
            | (
                AttemptOutcome::TransientRejection | AttemptOutcome::Throttled,
                RejectionLevel::Account,
            ) => Self::Failure,
            // Quota has its own accounting; a permanent rejection concerns the message.
            _ => Self::Neutral,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerPolicy {
    failures: NonZeroU32,
    window: Duration,
    cooldown: Duration,
    probes: NonZeroU32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the breaker window and cooldown must be above zero")]
pub struct InvalidBreakerPolicy;

impl BreakerPolicy {
    /// Opens after `failures` within `window`; after `cooldown`, allows `probes` at a time.
    pub fn new(
        failures: NonZeroU32,
        window: Duration,
        cooldown: Duration,
        probes: NonZeroU32,
    ) -> Result<Self, InvalidBreakerPolicy> {
        if window.is_zero() || cooldown.is_zero() {
            return Err(InvalidBreakerPolicy);
        }
        Ok(Self {
            failures,
            window,
            cooldown,
            probes,
        })
    }
}

/// Permission for one attempt. Its result counts only while the breaker is still in the phase
/// that issued it, so a slow attempt from before an outage cannot close or reopen the breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerPermit {
    generation: u64,
    issued_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Phase {
    Closed { failed_at: Vec<Timestamp> },
    Open { until: Timestamp },
    HalfOpen { probes: Vec<Timestamp> },
}

/// Serialized form is for the store; deserializing is how a stored breaker is loaded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breaker {
    generation: u64,
    phase: Phase,
}

impl Breaker {
    pub const fn closed() -> Self {
        Self {
            generation: 0,
            phase: Phase::Closed {
                failed_at: Vec::new(),
            },
        }
    }

    pub const fn state(&self) -> BreakerState {
        match self.phase {
            Phase::Closed { .. } => BreakerState::Closed,
            Phase::Open { .. } => BreakerState::Open,
            Phase::HalfOpen { .. } => BreakerState::HalfOpen,
        }
    }

    /// Whether [`Breaker::acquire`] would succeed. For route evaluation, which takes no permit.
    pub fn allows(&self, policy: &BreakerPolicy, now: Timestamp) -> bool {
        match &self.phase {
            Phase::Closed { .. } => true,
            Phase::Open { until } => now >= *until,
            Phase::HalfOpen { probes } => {
                // A worker that crashed never reports its probe, so its slot frees after a cooldown.
                let running = probes
                    .iter()
                    .filter(|at| is_recent(**at, policy.cooldown, now));
                running.count() < policy.probes.get() as usize
            }
        }
    }

    /// Takes a permit for one attempt; `None` while the breaker blocks the account.
    pub fn acquire(&mut self, policy: &BreakerPolicy, now: Timestamp) -> Option<BreakerPermit> {
        if !self.allows(policy, now) {
            return None;
        }
        if matches!(self.phase, Phase::Open { .. }) {
            self.enter(Phase::HalfOpen { probes: Vec::new() });
        }
        if let Phase::HalfOpen { probes } = &mut self.phase {
            // Lost probes no longer count; dropping them keeps the stored list short.
            probes.retain(|at| is_recent(*at, policy.cooldown, now));
            probes.push(now);
        }
        Some(BreakerPermit {
            generation: self.generation,
            issued_at: now,
        })
    }

    pub fn record(
        &mut self,
        policy: &BreakerPolicy,
        permit: BreakerPermit,
        signal: BreakerSignal,
        now: Timestamp,
    ) {
        if permit.generation != self.generation {
            return;
        }
        let open = Phase::Open {
            until: now.plus(policy.cooldown),
        };
        match (&mut self.phase, signal) {
            (Phase::Closed { failed_at }, BreakerSignal::Failure) => {
                failed_at.retain(|at| is_recent(*at, policy.window, now));
                failed_at.push(now);
                if failed_at.len() >= policy.failures.get() as usize {
                    self.enter(open);
                }
            }
            (Phase::HalfOpen { .. }, BreakerSignal::Failure) => self.enter(open),
            (Phase::HalfOpen { .. }, BreakerSignal::Success) => self.enter(Phase::Closed {
                failed_at: Vec::new(),
            }),
            (Phase::HalfOpen { probes }, BreakerSignal::Neutral) => {
                if let Some(slot) = probes.iter().position(|at| *at == permit.issued_at) {
                    probes.swap_remove(slot);
                }
            }
            (Phase::Closed { .. }, _) | (Phase::Open { .. }, _) => {}
        }
    }

    fn enter(&mut self, phase: Phase) {
        self.generation = self.generation.wrapping_add(1);
        self.phase = phase;
    }
}

fn is_recent(at: Timestamp, period: Duration, now: Timestamp) -> bool {
    now.since(at) < period
}

#[cfg(test)]
mod tests {
    use proptest::{prelude::*, sample::select};

    use super::*;
    use crate::state::{JobLifecycle, JobState, RecipientLifecycle};
    use RecipientOutcome as O;

    const SECOND: Duration = Duration::from_secs(1);

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_micros(seconds * 1_000_000)
    }

    fn count(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    fn policy() -> RetryPolicy {
        RetryPolicy::new(count(5), 3600 * SECOND, 10 * SECOND, 300 * SECOND).unwrap()
    }

    /// One recipient, after its first failure, at second 0 with an hour to live.
    fn report<'a>(outcomes: &'a [O], recipients: &'a [RecipientState]) -> AttemptReport<'a> {
        AttemptReport {
            outcomes,
            recipients,
            failed_attempts: 1,
            first_attempt_at: at(0),
            expires_at: at(3600),
            retry_after: None,
            idempotency: None,
            now: at(0),
            random: u64::MAX,
        }
    }

    fn after(outcome: O) -> RecipientState {
        let sending = RecipientLifecycle::queued().start_sending().unwrap();
        sending.record(outcome).unwrap().state()
    }

    #[test]
    fn classifies_every_outcome() {
        for outcome in O::ALL {
            let recipients = [after(*outcome)];
            let outcomes = [*outcome];
            let attempt = report(&outcomes, &recipients);
            let with_fallback = next_step(&policy(), &attempt, |_| true);
            let without = next_step(&policy(), &attempt, |_| false);
            let (expected, expected_without) = match outcome {
                O::Accepted | O::PermanentRejection | O::PolicyDenied => {
                    (NextStep::Finish, NextStep::Finish)
                }
                O::Unknown => {
                    let hold = NextStep::Hold { replay_at: None };
                    (hold, hold)
                }
                _ => (
                    NextStep::Fallback,
                    NextStep::RetrySameAccount { at: at(10) },
                ),
            };
            assert_eq!(with_fallback, expected, "{outcome}");
            assert_eq!(without, expected_without, "{outcome}");
        }
    }

    #[test]
    fn mixed_results_follow_the_recipients_that_are_left() {
        let outcomes = [O::Accepted, O::Throttled, O::TransientRejection];
        let recipients = outcomes.map(after);
        let attempt = report(&outcomes, &recipients);
        assert_eq!(next_step(&policy(), &attempt, |_| true), NextStep::Fallback);
        let only_throttled = |outcome| outcome == AttemptOutcome::Throttled;
        assert_eq!(
            next_step(&policy(), &attempt, only_throttled),
            NextStep::RetrySameAccount { at: at(10) }
        );
        let outcomes = [O::Unknown, O::Throttled];
        let recipients = outcomes.map(after);
        assert_eq!(
            next_step(&policy(), &report(&outcomes, &recipients), |_| true),
            NextStep::Hold { replay_at: None }
        );
    }

    #[test]
    fn accepted_batches_do_not_use_up_retries() {
        let recipients = [RecipientState::ProviderAccepted, RecipientState::Queued];
        let mut attempt = report(&[O::Accepted], &recipients);
        attempt.failed_attempts = 5;
        assert_eq!(next_step(&policy(), &attempt, |_| true), NextStep::Continue);
        attempt.now = attempt.expires_at;
        assert_eq!(
            next_step(&policy(), &attempt, |_| true),
            NextStep::Stop(StopReason::Expired)
        );
    }

    #[test]
    fn a_job_without_a_usable_account_waits_instead_of_spinning() {
        let recipients = [RecipientState::Queued];
        let attempt = report(&[], &recipients);
        assert_eq!(
            next_step(&policy(), &attempt, |_| true),
            NextStep::RetrySameAccount { at: at(10) }
        );
    }

    #[test]
    fn a_failed_replay_stays_held_even_when_fallback_is_possible() {
        let mut attempt = report(&[O::PreSubmissionFailure], &[RecipientState::Unknown]);
        assert_eq!(
            next_step(&policy(), &attempt, |_| true),
            NextStep::Hold { replay_at: None }
        );
        attempt.idempotency = Some(IdempotencyWindow::new(at(0), 11 * SECOND));
        assert_eq!(
            next_step(&policy(), &attempt, |_| true),
            NextStep::Hold {
                replay_at: Some(at(10))
            }
        );
        attempt.idempotency = Some(IdempotencyWindow::new(at(0), 10 * SECOND));
        assert_eq!(
            next_step(&policy(), &attempt, |_| true),
            NextStep::Hold { replay_at: None }
        );
    }

    #[test]
    fn stops_at_each_limit() {
        let recipients = [RecipientState::Deferred];
        let outcomes = [O::Throttled];
        let stop = |change: fn(&mut AttemptReport<'_>)| {
            let mut attempt = report(&outcomes, &recipients);
            change(&mut attempt);
            next_step(&policy(), &attempt, |_| false)
        };
        assert_eq!(
            stop(|a| a.failed_attempts = 5),
            NextStep::Stop(StopReason::MaxAttempts)
        );
        assert_eq!(
            stop(|a| {
                a.now = at(3595);
                a.expires_at = at(9999);
            }),
            NextStep::Stop(StopReason::MaxElapsed)
        );
        // Still valid now, but the retry at second 10 would run at the expiry.
        assert_eq!(
            stop(|a| a.expires_at = at(10)),
            NextStep::Stop(StopReason::Expired)
        );
        assert_eq!(
            stop(|a| a.retry_after = Some(Duration::MAX)),
            NextStep::Stop(StopReason::Expired)
        );
    }

    proptest! {
        #[test]
        fn backoff_stays_within_bounds(
            failed in any::<u32>(),
            base in 1_u64..10_000_000,
            extra in 0_u64..1_000_000_000,
            retry_after in prop::option::of(0_u64..10_000_000_000),
            random in any::<u64>(),
        ) {
            let base = Duration::from_micros(base);
            let max = base + Duration::from_micros(extra);
            let policy = RetryPolicy::new(count(1), SECOND, base, max).unwrap();
            let retry_after = retry_after.map(Duration::from_micros);
            let floor = retry_after.unwrap_or_default();
            let delay = policy.backoff(failed, retry_after, random);
            prop_assert!(delay >= floor);
            prop_assert!(delay <= max.max(floor));
            if failed <= 1 {
                prop_assert!(delay <= base.max(floor));
            }
            let longest = policy.backoff(failed, None, u64::MAX);
            prop_assert!(longest >= base && longest <= max);
            prop_assert!(longest <= policy.backoff(failed.saturating_add(1), None, u64::MAX));
        }

        #[test]
        fn nothing_is_scheduled_after_expiry(
            outcome in select(O::ALL),
            failed in 1_u32..8,
            now in 0_i64..5000,
            expires in 0_i64..5000,
            retry_after in prop::option::of(0_u64..5000),
            window in prop::option::of(0_u64..5000),
            random in any::<u64>(),
            fallback in any::<bool>(),
        ) {
            let outcomes = [outcome];
            let recipients = [after(outcome)];
            let attempt = AttemptReport {
                failed_attempts: failed,
                expires_at: at(expires),
                retry_after: retry_after.map(Duration::from_secs),
                idempotency: window.map(|w| IdempotencyWindow::new(at(0), Duration::from_secs(w))),
                now: at(now),
                random,
                ..report(&outcomes, &recipients)
            };
            match next_step(&policy(), &attempt, |_| fallback) {
                NextStep::RetrySameAccount { at: run_at } | NextStep::Hold { replay_at: Some(run_at) } => {
                    prop_assert!(run_at < attempt.expires_at);
                    prop_assert!(run_at >= attempt.now.plus(attempt.retry_after.unwrap_or_default()));
                }
                NextStep::Continue | NextStep::Fallback => prop_assert!(now < expires),
                NextStep::Finish | NextStep::Hold { replay_at: None } | NextStep::Stop(_) => {}
            }
        }

        /// Runs whole jobs: whatever the upstream answers, the job ends or is held, it never
        /// offers an accepted recipient to another attempt, and no recipient is left pending.
        #[test]
        fn every_job_ends_without_a_lost_or_repeated_recipient(
            size in 1_usize..6,
            batch in 1_usize..4,
            answers in prop::collection::vec(select(O::ALL), 200),
            fallback in any::<bool>(),
            random in any::<u64>(),
        ) {
            let mut answers = answers.into_iter();
            let mut recipients = vec![RecipientLifecycle::queued(); size];
            let mut accepted = vec![false; size];
            let mut job = JobLifecycle::queued();
            let mut now = at(0);
            let mut failed_attempts = 0;
            while !job.state().is_terminal() && job.state() != JobState::Held {
                job = job.claim().unwrap();
                let mut outcomes = Vec::new();
                for (recipient, accepted) in recipients.iter_mut().zip(&mut accepted) {
                    if outcomes.len() == batch || !recipient.state().is_pending() {
                        continue;
                    }
                    prop_assert!(!*accepted);
                    let outcome = answers.next().unwrap();
                    *recipient = recipient.start_sending().unwrap().record(outcome).unwrap();
                    *accepted = outcome == O::Accepted;
                    outcomes.push(outcome);
                }
                failed_attempts += u32::from(outcomes.iter().any(|o| o.is_retryable()));
                let states: Vec<_> = recipients.iter().map(|r| r.state()).collect();
                let attempt = AttemptReport {
                    failed_attempts, now, random, ..report(&outcomes, &states)
                };
                let step = next_step(&policy(), &attempt, |_| fallback);
                match step {
                    NextStep::RetrySameAccount { at } => now = at,
                    NextStep::Stop(reason) => {
                        for recipient in recipients.iter_mut().filter(|r| r.state().is_pending()) {
                            *recipient = if reason == StopReason::Expired {
                                recipient.expire().unwrap()
                            } else {
                                recipient.give_up().unwrap()
                            };
                        }
                    }
                    _ => {}
                }
                job = job.settle(step.lease_end(), recipients.iter().map(|r| r.state())).unwrap();
            }
            let pending = recipients.iter().any(|r| r.state().is_pending());
            prop_assert!(job.state() == JobState::Held || !pending);
        }
    }

    fn breaker_policy() -> BreakerPolicy {
        BreakerPolicy::new(count(3), 60 * SECOND, 30 * SECOND, count(2)).unwrap()
    }

    fn attempt(breaker: &mut Breaker, signal: BreakerSignal, now: Timestamp) {
        let permit = breaker.acquire(&breaker_policy(), now).unwrap();
        breaker.record(&breaker_policy(), permit, signal, now);
    }

    fn opened_at_zero() -> Breaker {
        let mut breaker = Breaker::closed();
        for _ in 0..3 {
            attempt(&mut breaker, BreakerSignal::Failure, at(0));
        }
        assert_eq!(breaker.state(), BreakerState::Open);
        breaker
    }

    #[test]
    fn opens_only_on_failures_inside_the_window() {
        let mut breaker = Breaker::closed();
        for second in [0, 30, 60, 90] {
            attempt(&mut breaker, BreakerSignal::Failure, at(second));
            assert_eq!(breaker.state(), BreakerState::Closed);
        }
        attempt(&mut breaker, BreakerSignal::Failure, at(91));
        assert_eq!(breaker.state(), BreakerState::Open);
    }

    #[test]
    fn half_open_admits_a_bounded_number_of_probes() {
        let policy = breaker_policy();
        let mut breaker = opened_at_zero();
        assert_eq!(breaker.acquire(&policy, at(29)), None);
        let probe = breaker.acquire(&policy, at(30)).unwrap();
        assert!(breaker.acquire(&policy, at(30)).is_some());
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        assert_eq!(breaker.acquire(&policy, at(31)), None);

        breaker.record(&policy, probe, BreakerSignal::Neutral, at(31));
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        assert!(breaker.acquire(&policy, at(31)).is_some());
        assert_eq!(breaker.acquire(&policy, at(31)), None);
        // Probes lost in a crash must not block the account forever.
        assert!(breaker.acquire(&policy, at(61)).is_some());
    }

    #[test]
    fn a_probe_decides_and_older_results_are_ignored() {
        let policy = breaker_policy();
        let mut before_outage = Breaker::closed();
        let slow = before_outage.acquire(&policy, at(0)).unwrap();
        let mut breaker = opened_at_zero();
        let first = breaker.acquire(&policy, at(30)).unwrap();
        let second = breaker.acquire(&policy, at(30)).unwrap();
        breaker.record(&policy, slow, BreakerSignal::Success, at(30));
        assert_eq!(breaker.state(), BreakerState::HalfOpen);

        breaker.record(&policy, first, BreakerSignal::Failure, at(31));
        assert_eq!(breaker.state(), BreakerState::Open);
        breaker.record(&policy, second, BreakerSignal::Success, at(32));
        assert!(!breaker.allows(&policy, at(60)));
        let last = breaker.acquire(&policy, at(61)).unwrap();
        breaker.record(&policy, last, BreakerSignal::Success, at(62));
        assert_eq!(breaker.state(), BreakerState::Closed);
    }

    #[test]
    fn a_stored_breaker_keeps_its_state_code() {
        let mut half_open = opened_at_zero();
        half_open.acquire(&breaker_policy(), at(30)).unwrap();
        for breaker in [Breaker::closed(), opened_at_zero(), half_open] {
            let json = serde_json::to_value(&breaker).unwrap();
            assert_eq!(json["phase"]["state"], breaker.state().as_str());
            assert_eq!(serde_json::from_value::<Breaker>(json).unwrap(), breaker);
        }
    }

    proptest! {
        #[test]
        fn recipient_rejections_never_open_the_breaker(
            outcomes in prop::collection::vec(select(vec![
                AttemptOutcome::TransientRejection,
                AttemptOutcome::Throttled,
                AttemptOutcome::PermanentRejection,
                AttemptOutcome::PolicyDenied,
                AttemptOutcome::Partial,
            ]), 0..50),
        ) {
            let mut breaker = Breaker::closed();
            for outcome in outcomes {
                attempt(&mut breaker, BreakerSignal::of(outcome, RejectionLevel::Recipient), at(0));
            }
            prop_assert_eq!(breaker, Breaker::closed());
        }
    }
}
