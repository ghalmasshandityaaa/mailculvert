//! Live state of the provider accounts in this process: permits, breaker, measurements and open
//! transports. Nothing here is shared between accounts, so a slow one can only slow itself down.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    num::NonZeroU32,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::DomainError,
    id::{AccountId, PolicyId},
    quota::{ChargingRule, Limit, Provider, Usage},
    retry::{Breaker, BreakerPermit, BreakerPolicy, BreakerSignal},
    routing::{
        AccountKind, AccountSnapshot, Cursors, Decision, Exclusion, ExclusionReason,
        FallbackRefusal, Feature, FileRules, HiddenRecipients, LimitUsage, Metrics, Policy,
        Request, Snapshot, evaluate, evaluate_fallback,
    },
    state::{AccountHealth, AttemptOutcome, BreakerState},
    submission::MessageClass,
    time::Timestamp,
};
use tokio::sync::OnceCell;

use crate::ports::{AccountRecord, BoxFuture, RoutingInputs, Transport, TransportKind};

const BREAKER_FAILURES: NonZeroU32 = NonZeroU32::MIN.saturating_add(4);
const BREAKER_WINDOW: Duration = Duration::from_secs(60);
const BREAKER_COOLDOWN: Duration = Duration::from_secs(30);

/// The newest results kept per account; more would not change a median noticeably.
/// Between two corrections of what counts as used by an account.
const NOTE_PAUSE: Duration = Duration::from_secs(1);
const SAMPLES: usize = 256;
const HOUR_MICROS: i64 = 3_600_000_000;
const HOURS_PER_DAY: i64 = 24;

/// How long a refused urgent message keeps other classes off the account.
const URGENT_CLAIM: Duration = Duration::from_secs(3);
/// After this long without a permit, one message of the other classes gets the same privilege.
const BULK_PATIENCE: Duration = Duration::from_secs(10);
const BULK_CLAIM: Duration = Duration::from_secs(3);
/// Only so many waiting messages may come back early for that permit.
const BULK_RECHECK: Duration = Duration::from_millis(500);
/// The longest step between two messages in the queue of a busy account. The estimate behind the
/// step can be wrong, and a free permit must be noticed soon, however slow the account was.
const LONGEST_STEP: Duration = Duration::from_millis(500);
/// The queue in front of a busy account never schedules further ahead than this.
pub(crate) const LONGEST_QUEUE: Duration = Duration::from_secs(300);
/// Until the first result.
const ASSUMED_LATENCY: Duration = Duration::from_millis(100);

/// What a provider can do and how it charges. One per provider kind and transport.
#[derive(Clone, Debug)]
pub struct Manifest {
    pub features: BTreeSet<Feature>,
    pub max_size: Option<u64>,
    /// Per attempt.
    pub max_recipients: Option<NonZeroU32>,
    pub hidden: HiddenRecipients,
    /// For messages in parts, whose files are known.
    pub files: FileRules,
    pub charging: ChargingRule,
    /// How long the provider documents that it recognizes a repeated idempotency key.
    pub idempotency: Option<Duration>,
    /// Whether the provider can report that it delivered a message.
    pub reports_delivery: bool,
    pub capture_only: bool,
}

pub trait Providers: Send + Sync + 'static {
    /// `None` for a provider or transport this build does not support; its accounts are never used.
    fn manifest(&self, provider: &Provider, transport: TransportKind) -> Option<&Manifest>;
    /// Loads the settings and secrets of the account. Called once per account version.
    fn connect(
        &self,
        account: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>>;
    /// A transport with settings that are not stored, for testing them. It shares nothing with the one that
    /// sends for the account.
    fn trial(
        &self,
        account: AccountId,
        version: i64,
        trial: Trial,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>>;
}

/// The settings that an account would get. Deliberately without `Debug`.
pub struct Trial {
    pub provider: Provider,
    pub settings: serde_json::Map<String, serde_json::Value>,
    /// All of them, by field name.
    pub secrets: BTreeMap<String, Secret<String>>,
    /// The names of those that are not stored yet.
    pub fresh: BTreeSet<String>,
    pub max_concurrency: u32,
    /// Fresh secrets that the provider replaced during the test. These have to be stored instead.
    pub replaced: Arc<Mutex<BTreeMap<String, Secret<String>>>>,
}

impl<P: Providers + ?Sized> Providers for Arc<P> {
    fn manifest(&self, provider: &Provider, transport: TransportKind) -> Option<&Manifest> {
        (**self).manifest(provider, transport)
    }

    fn connect(
        &self,
        account: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        (**self).connect(account, version)
    }

    fn trial(
        &self,
        account: AccountId,
        version: i64,
        trial: Trial,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        (**self).trial(account, version, trial)
    }
}

/// What one job has learned about accounts that the stored facts do not show yet.
#[derive(Default)]
pub(crate) struct Overrides {
    /// Limits that refused a reservation.
    pub full: Vec<(AccountId, Limit)>,
    /// Accounts whose transport could not be built.
    pub broken: BTreeSet<AccountId>,
    /// Restricts the route to one account, for an idempotent replay.
    pub only: Option<AccountId>,
}

#[derive(Clone, Copy)]
struct Sample {
    at: Timestamp,
    accepted: bool,
    latency_millis: u32,
}

struct Account {
    active: u32,
    max_active: u32,
    /// The provider refused the credentials, and has not taken them since.
    is_refused: bool,
    breaker: Breaker,
    breaker_until: Timestamp,
    samples: VecDeque<Sample>,
    /// The latest attempt.
    started_at: Timestamp,
    /// Attempts started, by hour.
    uses: VecDeque<(i64, u64)>,
    /// Until then a refused urgent message has the next free permit.
    urgent_until: Timestamp,
    /// Until then the other classes have the next free permit, even before urgent ones.
    bulk_until: Timestamp,
    /// The first refusal since a message of the other classes last got a permit.
    bulk_refused_at: Option<Timestamp>,
    /// When the next refused message should come back, and the next refused urgent one.
    next_opening: Timestamp,
    next_urgent: Timestamp,
    /// When an answer of the provider last corrected what counts as used.
    noted_at: Timestamp,
}

impl Account {
    const fn new() -> Self {
        const START: Timestamp = Timestamp::from_micros(0);
        Self {
            active: 0,
            max_active: 0,
            is_refused: false,
            breaker: Breaker::closed(),
            breaker_until: START,
            samples: VecDeque::new(),
            started_at: START,
            uses: VecDeque::new(),
            urgent_until: START,
            bulk_until: START,
            bulk_refused_at: None,
            next_opening: START,
            next_urgent: START,
            noted_at: START,
        }
    }

    /// A quarter of the permits, if there is more than one, is kept for urgent classes.
    fn free_permits(
        &self,
        policy: &BreakerPolicy,
        max_active: u32,
        class: MessageClass,
        now: Timestamp,
    ) -> u32 {
        if !self.breaker.allows(policy, now) {
            return 0;
        }
        let usable = match (class.is_urgent(), now < self.bulk_until) {
            (true, false) | (false, true) => max_active,
            (true, true) => max_active.saturating_sub(1),
            (false, false) if now < self.urgent_until => 0,
            (false, false) if max_active > 1 => max_active - (max_active / 4).max(1),
            (false, false) => max_active,
        };
        usable.saturating_sub(self.active)
    }

    fn breaker_state(&self, policy: &BreakerPolicy, now: Timestamp) -> BreakerState {
        match self.breaker.state() {
            // The cooldown is over: the next attempt is a probe.
            BreakerState::Open if self.breaker.allows(policy, now) => BreakerState::HalfOpen,
            state => state,
        }
    }

    fn metrics(&self, window: Duration, now: Timestamp) -> Option<Metrics> {
        let measured_at = self.samples.back()?.at;
        let mut latencies = [0; SAMPLES];
        let (mut attempts, mut accepted) = (0_u32, 0_usize);
        for sample in self.samples.iter().filter(|s| now.since(s.at) < window) {
            attempts += 1;
            if sample.accepted {
                latencies[accepted] = sample.latency_millis;
                accepted += 1;
            }
        }
        // A refused connection is quick, so failures must not make an account look fast.
        let latency = median(&mut latencies[..accepted]).unwrap_or(u32::MAX);
        Metrics::new(
            attempts,
            u32::try_from(accepted).unwrap_or(u32::MAX),
            latency,
            measured_at,
        )
        .ok()
    }

    fn recent_uses(&self, now: Timestamp) -> u64 {
        let oldest = now.as_micros() / HOUR_MICROS - HOURS_PER_DAY;
        self.uses
            .iter()
            .filter(|(hour, _)| *hour > oldest)
            .map(|(_, count)| count)
            .sum()
    }

    fn count_use(&mut self, now: Timestamp) {
        let hour = now.as_micros() / HOUR_MICROS;
        match self.uses.back_mut() {
            Some((last, count)) if *last == hour => *count += 1,
            _ => self.uses.push_back((hour, 1)),
        }
        while self
            .uses
            .front()
            .is_some_and(|(first, _)| *first <= hour - HOURS_PER_DAY)
        {
            self.uses.pop_front();
        }
    }

    /// Without this, a lasting flood of urgent mail would lock the other classes out for ever.
    fn bulk_turn(&mut self, now: Timestamp) -> Option<Timestamp> {
        let refused_at = *self.bulk_refused_at.get_or_insert(now);
        let is_taken = now.plus(BULK_CLAIM - BULK_RECHECK) < self.bulk_until;
        if now.since(refused_at) < BULK_PATIENCE || is_taken {
            return None;
        }
        let opening = self.breaker_until.max(now);
        self.bulk_until = opening.plus(BULK_CLAIM);
        Some(opening)
    }

    /// How far apart refused messages come back: at twice the rate the account can serve, so that
    /// permits do not stay idle between arrivals. While nothing can start, ever further apart.
    fn pace(&self, now: Timestamp) -> Duration {
        let mut latencies = [0; SAMPLES];
        for (slot, sample) in latencies.iter_mut().zip(&self.samples) {
            *slot = sample.latency_millis;
        }
        let latency = median(&mut latencies[..self.samples.len()])
            .map_or(ASSUMED_LATENCY, |ms| Duration::from_millis(u64::from(ms)));
        let pace = latency / self.max_active.saturating_mul(2).max(1);
        pace.max(now.since(self.started_at) / 8)
            .clamp(Duration::from_millis(1), LONGEST_STEP)
    }

    /// Urgent messages have a queue of their own, and the next free permit while one waits.
    fn queue_urgent(&mut self, now: Timestamp) -> Timestamp {
        let pace = self.pace(now);
        let opening = take_turn(
            &mut self.next_urgent,
            self.breaker_until.max(now),
            now,
            pace,
        );
        self.urgent_until = self.urgent_until.max(opening.plus(URGENT_CLAIM));
        opening
    }

    fn queue_bulk(&mut self, now: Timestamp) -> Timestamp {
        if let Some(opening) = self.bulk_turn(now) {
            return opening;
        }
        let pace = self.pace(now);
        take_turn(
            &mut self.next_opening,
            self.breaker_until.max(now),
            now,
            pace,
        )
    }
}

/// Spreads refused messages over the time the account needs to serve them. Without this a large
/// backlog behind one busy account would be claimed and put back without pause.
fn take_turn(
    next: &mut Timestamp,
    earliest: Timestamp,
    now: Timestamp,
    pace: Duration,
) -> Timestamp {
    let turn = (*next).max(earliest);
    if turn.since(now) < LONGEST_QUEUE {
        *next = turn.plus(pace);
    }
    turn
}

fn median(values: &mut [u32]) -> Option<u32> {
    let middle = values.len() / 2;
    (!values.is_empty()).then(|| *values.select_nth_unstable(middle).1)
}

struct LiveCursors {
    cursors: Cursors,
    dirty: bool,
}

struct Live {
    breaker: BreakerPolicy,
    accounts: HashMap<AccountId, Account>,
    /// Newer than the stored ones: decisions made at the same time must not share a turn.
    cursors: HashMap<PolicyId, LiveCursors>,
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type SharedTransport = Arc<OnceCell<Arc<dyn Transport>>>;

pub(crate) struct Runtime<A> {
    providers: A,
    live: Arc<Mutex<Live>>,
    transports: Mutex<HashMap<AccountId, (i64, SharedTransport)>>,
}

/// The right to run one attempt on an account. Dropping it gives everything back.
pub(crate) struct Permit {
    live: Arc<Mutex<Live>>,
    account: AccountId,
    breaker: BreakerPermit,
    started_at: Timestamp,
    result: (BreakerSignal, Timestamp),
    is_refused: Option<bool>,
}

impl Permit {
    pub const fn account(&self) -> AccountId {
        self.account
    }

    pub fn finish(mut self, signal: BreakerSignal, now: Timestamp) {
        self.result = (signal, now);
    }

    /// Whether the provider took the credentials, if this result tells it.
    pub fn note_credentials(&mut self, outcome: AttemptOutcome) {
        self.is_refused = match outcome {
            AttemptOutcome::AuthFailure => Some(true),
            AttemptOutcome::Accepted
            | AttemptOutcome::Partial
            | AttemptOutcome::PermanentRejection => Some(false),
            _ => None,
        };
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut live = lock(&self.live);
        let policy = live.breaker;
        let Some(account) = live.accounts.get_mut(&self.account) else {
            return;
        };
        account.active = account.active.saturating_sub(1);
        account.is_refused = self.is_refused.unwrap_or(account.is_refused);
        let (signal, now) = self.result;
        let was_open = account.breaker.state() == BreakerState::Open;
        account.breaker.record(&policy, self.breaker, signal, now);
        if !was_open && account.breaker.state() == BreakerState::Open {
            account.breaker_until = now.plus(BREAKER_COOLDOWN);
            tracing::warn!(event = "account.breaker_opened", account = %self.account);
        }
        if signal != BreakerSignal::Neutral {
            if account.samples.len() == SAMPLES {
                account.samples.pop_front();
            }
            let latency = now.since(self.started_at).as_millis();
            account.samples.push_back(Sample {
                at: now,
                accepted: signal == BreakerSignal::Success,
                latency_millis: u32::try_from(latency).unwrap_or(u32::MAX),
            });
        }
    }
}

/// The facts of one evaluation.
pub(crate) struct Question<'a> {
    pub policy: &'a Policy,
    pub inputs: &'a RoutingInputs,
    pub request: &'a Request,
    pub overrides: &'a Overrides,
    pub fallback: bool,
    pub now: Timestamp,
    pub seed: u64,
}

impl<A: Providers> Runtime<A> {
    pub fn new(providers: A) -> Result<Self, mailculvert_domain::retry::InvalidBreakerPolicy> {
        let breaker = BreakerPolicy::new(
            BREAKER_FAILURES,
            BREAKER_WINDOW,
            BREAKER_COOLDOWN,
            NonZeroU32::MIN,
        )?;
        Ok(Self {
            providers,
            live: Arc::new(Mutex::new(Live {
                breaker,
                accounts: HashMap::new(),
                cursors: HashMap::new(),
            })),
            transports: Mutex::new(HashMap::new()),
        })
    }

    pub fn manifest(&self, account: &AccountRecord) -> Option<&Manifest> {
        self.providers
            .manifest(&account.provider, account.transport)
    }

    /// Decides and takes the permit in one step, so that parallel jobs cannot pick the same last
    /// permit or the same turn of a rotation.
    pub fn route(
        &self,
        question: &Question<'_>,
    ) -> Result<(Decision, Option<Permit>), FallbackRefusal> {
        let mut live = lock(&self.live);
        for record in &question.inputs.accounts {
            let account = live.accounts.entry(record.id).or_insert_with(Account::new);
            account.max_active = record.max_concurrency;
        }
        let decision = self.decide(&live, question)?;
        let Some(id) = decision.selected() else {
            return Ok((decision, None));
        };
        let now = question.now;
        let policy = live.breaker;
        let permit = live.accounts.get_mut(&id).and_then(|account| {
            let breaker = account.breaker.acquire(&policy, now)?;
            account.active += 1;
            account.started_at = now;
            account.count_use(now);
            if question.request.class.is_urgent() {
                account.urgent_until = now;
            } else {
                account.bulk_until = now;
                account.bulk_refused_at = None;
            }
            Some(Permit {
                live: Arc::clone(&self.live),
                account: id,
                breaker,
                started_at: now,
                result: (BreakerSignal::Neutral, now),
                is_refused: None,
            })
        });
        if !decision.cursors.is_empty() {
            let live = live
                .cursors
                .entry(question.policy.id())
                .or_insert_with(|| LiveCursors {
                    cursors: question.inputs.cursors.clone(),
                    dirty: false,
                });
            let turns = decision.cursors.iter();
            live.cursors.extend(turns.map(|(k, v)| (*k, v.clone())));
            live.dirty = true;
        }
        Ok((decision, permit))
    }

    /// Whether another account could take over now. Changes nothing.
    pub fn can_route(&self, question: &Question<'_>) -> bool {
        self.preview(question)
            .is_ok_and(|decision| decision.selected().is_some())
    }

    /// What [`Self::route`] would decide now, without taking anything.
    pub fn preview(&self, question: &Question<'_>) -> Result<Decision, FallbackRefusal> {
        self.decide(&lock(&self.live), question)
    }

    fn decide(&self, live: &Live, question: &Question<'_>) -> Result<Decision, FallbackRefusal> {
        let snapshot = self.snapshot(live, question);
        let stored = &question.inputs.cursors;
        let cursors = live.cursors.get(&question.policy.id());
        let cursors = cursors.map_or(stored, |live| &live.cursors);
        let evaluation = (question.policy, question.request, &snapshot, cursors);
        let (policy, request, snapshot, cursors) = evaluation;
        if question.fallback {
            evaluate_fallback(policy, request, snapshot, cursors, question.seed)
        } else {
            Ok(evaluate(policy, request, snapshot, cursors, question.seed))
        }
    }

    fn snapshot(&self, live: &Live, question: &Question<'_>) -> Snapshot {
        let Question {
            policy,
            inputs,
            request,
            overrides,
            now,
            ..
        } = *question;
        let window = Duration::from_secs(u64::from(policy.sampling().window_seconds));
        let breaker = live.breaker;
        let unused = Account::new();
        let usable = |record: &&AccountRecord| {
            !overrides.broken.contains(&record.id)
                && overrides.only.is_none_or(|only| only == record.id)
        };
        let accounts = inputs.accounts.iter().filter(usable).filter_map(|record| {
            let manifest = self
                .providers
                .manifest(&record.provider, record.transport)?;
            let account = live.accounts.get(&record.id).unwrap_or(&unused);
            let state = account.breaker_state(&breaker, now);
            let snapshot = AccountSnapshot {
                kind: if manifest.capture_only {
                    AccountKind::CaptureOnly
                } else {
                    record.kind
                },
                state: record.state,
                health: if state == BreakerState::Open {
                    AccountHealth::Unhealthy
                } else {
                    AccountHealth::Healthy
                },
                breaker: state,
                workspaces: match &record.workspaces {
                    Some(workspaces) => workspaces.iter().copied().collect(),
                    None => BTreeSet::from([request.tenant.workspace]),
                },
                senders: record.senders.clone(),
                classes: MessageClass::ALL.iter().copied().collect(),
                features: manifest.features.clone(),
                max_size: manifest.max_size,
                max_recipients: manifest.max_recipients,
                hidden: manifest.hidden,
                files: manifest.files,
                charging: manifest.charging,
                limits: limits(record, overrides),
                free_permits: account.free_permits(
                    &breaker,
                    record.max_concurrency,
                    request.class,
                    now,
                ),
                active: account.active,
                recent_uses: account.recent_uses(now),
                metrics: account.metrics(window, now),
                cost: record.cost,
                free_allowance: record.free_allowance,
            };
            Some((record.id, snapshot))
        });
        Snapshot {
            now,
            accounts: accounts.collect(),
        }
    }

    /// When an account that is only busy or resting may take this message. An urgent message
    /// comes back soon and has the next free permit.
    pub fn next_opening(
        &self,
        exclusions: &[Exclusion],
        class: MessageClass,
        now: Timestamp,
    ) -> Option<Timestamp> {
        let waits_only = |exclusion: &&Exclusion| {
            exclusion.reasons.iter().all(|reason| {
                matches!(
                    reason,
                    ExclusionReason::NoWorkerPermit | ExclusionReason::BreakerOpen
                )
            })
        };
        let mut live = lock(&self.live);
        let first = exclusions
            .iter()
            .filter(waits_only)
            .filter_map(|exclusion| {
                let account = live.accounts.get(&exclusion.account)?;
                let queue = if class.is_urgent() {
                    account.next_urgent
                } else {
                    account.next_opening
                };
                let opening = queue.max(account.breaker_until);
                Some((opening, exclusion.account))
            })
            .min()?;
        let account = live.accounts.get_mut(&first.1)?;
        Some(if class.is_urgent() {
            account.queue_urgent(now)
        } else {
            account.queue_bulk(now)
        })
    }

    /// The open transport of this account version. A changed account gets a new one; attempts
    /// still running keep the old one until they end.
    pub async fn transport(
        &self,
        record: &AccountRecord,
    ) -> Result<Arc<dyn Transport>, DomainError> {
        let cell = {
            let mut transports = lock(&self.transports);
            let (version, cell) = transports
                .entry(record.id)
                .or_insert_with(|| (record.version, SharedTransport::default()));
            if *version < record.version {
                (*version, *cell) = (record.version, SharedTransport::default());
            }
            Arc::clone(cell)
        };
        cell.get_or_try_init(|| self.providers.connect(record.id, record.version))
            .await
            .cloned()
    }

    /// Whether the store may be bothered now with what an answer says about usage. Attempts that run at the
    /// same time all hear nearly the same.
    pub fn may_note(&self, account: AccountId, now: Timestamp) -> bool {
        let mut live = lock(&self.live);
        let account = live.accounts.entry(account).or_insert_with(Account::new);
        let may = now.since(account.noted_at) >= NOTE_PAUSE;
        if may {
            account.noted_at = now;
        }
        may
    }

    /// Accounts whose breaker is not closed. One that waits for its probe is still among them: only an
    /// attempt that succeeds ends the trouble.
    pub fn troubled(&self) -> Vec<(AccountId, BreakerState)> {
        let live = lock(&self.live);
        let states = live.accounts.iter().map(|(id, a)| (*id, a.breaker.state()));
        states
            .filter(|(_, state)| *state != BreakerState::Closed)
            .collect()
    }

    /// Accounts whose credentials the provider refused at the last attempt that tells.
    pub fn refused(&self) -> Vec<AccountId> {
        let live = lock(&self.live);
        let refused = live.accounts.iter().filter(|(_, a)| a.is_refused);
        refused.map(|(id, _)| *id).collect()
    }

    /// Rotation state that changed since the last call.
    pub fn changed_cursors(&self) -> Vec<(PolicyId, Cursors)> {
        lock(&self.live)
            .cursors
            .iter_mut()
            .filter_map(|(policy, live)| {
                std::mem::take(&mut live.dirty).then(|| (*policy, live.cursors.clone()))
            })
            .collect()
    }
}

/// A limit that just refused counts as used up on every account that shares it. The evaluation
/// then knows both the reason and the time of the next reset.
fn limits(record: &AccountRecord, overrides: &Overrides) -> Vec<LimitUsage> {
    let mut limits = record.limits.clone();
    for (account, full) in &overrides.full {
        let usage = Usage {
            consumed: full.cap(),
            ..Usage::default()
        };
        if let Some(known) = limits.iter_mut().find(|l| l.limit.id() == full.id()) {
            known.usage = usage;
        } else if *account == record.id {
            limits.push(LimitUsage {
                limit: full.clone(),
                usage,
            });
        }
    }
    limits
}
