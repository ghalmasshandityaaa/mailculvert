//! What operators see of queue, policies, limits and suppressions.

use mailculvert_app::operate;
use mailculvert_domain::{
    quota::{Forecast, LimitOwner, Period, Purpose, ReadingState, Unit},
    replay::ReplayRefusal,
    routing::{Decision, Policy, PolicyDocument, Route, Step},
    state::{JobState, OperatorOrder},
    submission::{Environment, MessageClass},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::{Addresses, Attempt, Money, code, texts, time};

// Queue -----------------------------------------------------------------------------------

/// Jobs of one project environment, class and state.
#[derive(Debug, Serialize, ToSchema)]
pub struct QueueDepth {
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    #[schema(value_type = code::JobState)]
    pub state: JobState,
    /// This part of the queue is paused, whatever the state of its jobs.
    pub paused: bool,
    pub jobs: u64,
    pub oldest_at: String,
    pub oldest_age_seconds: u64,
}

impl QueueDepth {
    pub fn new(depth: operate::QueueDepth, now: Timestamp) -> Self {
        Self {
            project_id: depth.tenant.project.to_string(),
            environment: depth.tenant.environment,
            class: depth.class,
            state: depth.state,
            paused: depth.paused,
            jobs: depth.jobs,
            oldest_at: time(depth.oldest_at),
            oldest_age_seconds: now.since(depth.oldest_at).as_secs(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct QueuedJob {
    pub id: String,
    pub message_id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    #[schema(value_type = code::JobState)]
    pub state: JobState,
    #[schema(required)]
    pub reason: Option<String>,
    /// Null while nothing is planned.
    #[schema(required)]
    pub next_attempt_at: Option<String>,
    pub expires_at: String,
    #[schema(required)]
    pub first_attempt_at: Option<String>,
    /// Attempts that left something to retry.
    pub attempt_count: u32,
    /// An order that counts before the next attempt.
    #[schema(value_type = Option<code::OperatorOrder>, required)]
    pub requested_order: Option<OperatorOrder>,
    pub paused: bool,
    pub created_at: String,
}

impl From<operate::QueuedJob> for QueuedJob {
    fn from(job: operate::QueuedJob) -> Self {
        Self {
            id: job.id.to_string(),
            message_id: job.message.to_string(),
            project_id: job.tenant.project.to_string(),
            environment: job.tenant.environment,
            class: job.class,
            state: job.state,
            reason: job.reason,
            next_attempt_at: job.run_at.map(time),
            expires_at: time(job.expires_at),
            first_attempt_at: job.first_attempt_at.map(time),
            attempt_count: job.attempt_count,
            requested_order: job.requested,
            paused: job.paused,
            created_at: time(job.created_at),
        }
    }
}

/// Null means every project, or every class.
#[derive(Debug, Serialize, ToSchema)]
pub struct QueuePause {
    #[schema(required)]
    pub project_id: Option<String>,
    #[schema(value_type = Option<code::Environment>, required)]
    pub environment: Option<Environment>,
    #[schema(value_type = Option<code::MessageClass>, required)]
    pub class: Option<MessageClass>,
    pub reason: String,
    pub paused_at: String,
}

impl From<operate::QueuePause> for QueuePause {
    fn from(pause: operate::QueuePause) -> Self {
        let tenant = pause.part.tenant;
        Self {
            project_id: tenant.map(|tenant| tenant.project.to_string()),
            environment: tenant.map(|tenant| tenant.environment),
            class: pause.part.class,
            reason: pause.reason,
            paused_at: time(pause.paused_at),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PausedQueue {
    /// Jobs that a worker has at this moment. Their current attempts go on.
    pub in_progress: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OrderResult {
    #[schema(value_type = code::JobState)]
    pub state: JobState,
    /// False when the order counts only before the next attempt.
    pub in_effect: bool,
    /// Some recipient may have the message, whatever was ordered.
    pub may_have_been_sent: bool,
}

impl From<operate::OrderOutcome> for OrderResult {
    fn from(outcome: operate::OrderOutcome) -> Self {
        Self {
            state: outcome.state,
            in_effect: outcome.in_effect,
            may_have_been_sent: outcome.may_have_been_sent,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UnknownOutcome {
    pub message_id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    pub held_since: String,
    pub expires_at: String,
    /// When the gateway repeats the request by itself, which the provider recognizes.
    #[schema(required)]
    pub repeats_at: Option<String>,
    pub attempt_id: String,
    pub account_id: String,
    pub account_name: String,
    #[schema(required)]
    pub upstream_id: Option<String>,
    pub unknown_recipients: u32,
    /// Not sent yet, and waiting for the resolution.
    pub waiting_recipients: u32,
}

impl From<operate::HeldMessage> for UnknownOutcome {
    fn from(held: operate::HeldMessage) -> Self {
        Self {
            message_id: held.message.to_string(),
            project_id: held.tenant.project.to_string(),
            environment: held.tenant.environment,
            class: held.class,
            held_since: time(held.held_since),
            expires_at: time(held.expires_at),
            repeats_at: held.repeats_at.map(time),
            attempt_id: held.attempt.to_string(),
            account_id: held.account.to_string(),
            account_name: held.account_name,
            upstream_id: held.upstream_id,
            unknown_recipients: held.unknown_recipients,
            waiting_recipients: held.waiting_recipients,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Resolved {
    #[schema(value_type = code::JobState)]
    pub state: JobState,
}

// Dead letters ----------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct DeadLetter {
    pub message_id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    pub reason: String,
    pub created_at: String,
    pub ended_at: String,
    pub expires_at: String,
    pub failed_recipients: u32,
    pub recipient_count: u32,
    /// Of the last attempt.
    #[schema(required)]
    pub policy_id: Option<String>,
    #[schema(required)]
    pub policy_version: Option<u32>,
    /// When the body is deleted. Null when it is gone already, or a message on its way needs it.
    #[schema(required)]
    pub payload_kept_until: Option<String>,
    pub payload_deleted: bool,
    #[schema(required)]
    pub replayed_by: Option<String>,
    pub attempts: Vec<Attempt>,
}

impl From<operate::DeadLetter> for DeadLetter {
    fn from(letter: operate::DeadLetter) -> Self {
        Self {
            message_id: letter.message.to_string(),
            project_id: letter.tenant.project.to_string(),
            environment: letter.tenant.environment,
            class: letter.class,
            reason: letter.reason,
            created_at: time(letter.created_at),
            ended_at: time(letter.ended_at),
            expires_at: time(letter.expires_at),
            failed_recipients: letter.failed_recipients,
            recipient_count: letter.recipient_count,
            policy_id: letter.policy.map(|(id, _)| id.to_string()),
            policy_version: letter.policy.map(|(_, version)| version),
            payload_kept_until: letter.payload_kept_until.map(time),
            payload_deleted: letter.payload_deleted,
            replayed_by: letter.replayed_by.map(|id| id.to_string()),
            attempts: letter.attempts.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReplayResult {
    pub message_id: String,
    pub can_replay: bool,
    /// Why not.
    #[schema(value_type = Option<code::ReplayRefusal>, required)]
    pub refusal: Option<ReplayRefusal>,
    /// Of the new message, with those that are suppressed and get nothing.
    pub recipients: u32,
    /// The new message, or the one that replaces this one already.
    #[schema(required)]
    pub replay_id: Option<String>,
}

impl From<operate::ReplayOutcome> for ReplayResult {
    fn from(outcome: operate::ReplayOutcome) -> Self {
        Self {
            message_id: outcome.message.to_string(),
            can_replay: outcome.refusal.is_none(),
            refusal: outcome.refusal,
            recipients: outcome.recipients,
            replay_id: outcome.replay.map(|id| id.to_string()),
        }
    }
}

// Policies --------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyBinding {
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RoutingPolicy {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    /// For `If-Match`. Raised by every change, also when an older version becomes active.
    pub version: i64,
    pub active_version: u32,
    pub latest_version: u32,
    /// Those that the caller may see.
    pub bindings: Vec<PolicyBinding>,
}

impl From<operate::PolicyRecord> for RoutingPolicy {
    fn from(policy: operate::PolicyRecord) -> Self {
        let bindings = policy.bindings.iter().map(|tenant| PolicyBinding {
            project_id: tenant.project.to_string(),
            environment: tenant.environment,
        });
        Self {
            id: policy.id.to_string(),
            workspace_id: policy.workspace.to_string(),
            name: policy.name,
            version: policy.edit,
            active_version: policy.active_version,
            latest_version: policy.latest_version,
            bindings: bindings.collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyVersion {
    pub version: u32,
    pub created_by: String,
    pub created_at: String,
}

impl From<operate::PolicyVersion> for PolicyVersion {
    fn from(version: operate::PolicyVersion) -> Self {
        Self {
            version: version.version,
            created_by: version.created_by,
            created_at: time(version.created_at),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StoredPolicy {
    pub policy_id: String,
    pub version: u32,
    #[schema(value_type = super::document::PolicyDocument)]
    pub document: PolicyDocument,
}

impl From<Policy> for StoredPolicy {
    fn from(policy: Policy) -> Self {
        Self {
            policy_id: policy.id().to_string(),
            version: policy.version().get(),
            document: policy.into(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyDifference {
    /// Such as `pools[pol_1].members[acc_2].weight`.
    pub path: String,
    /// Null when the older version has nothing there.
    pub before: Value,
    pub after: Value,
}

impl From<operate::Difference> for PolicyDifference {
    fn from(difference: operate::Difference) -> Self {
        Self {
            path: difference.path,
            before: difference.before.unwrap_or_default(),
            after: difference.after.unwrap_or_default(),
        }
    }
}

// Simulator -------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct RouteStep {
    pub account_id: String,
    /// From the pool the rule chose to the pool that holds the account.
    pub pools: Vec<String>,
    /// Outcomes that open this step, when it lies behind a fallback.
    #[schema(required)]
    pub on: Option<Vec<String>>,
}

impl From<Step> for RouteStep {
    fn from(step: Step) -> Self {
        Self {
            account_id: step.account.to_string(),
            pools: texts(step.pools),
            on: step.on.map(texts),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UnmetCondition {
    /// Such as `when.all[1]`.
    pub path: String,
    pub condition: String,
    /// `not_met` or `no_data`.
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SkippedRule {
    pub index: usize,
    pub name: String,
    pub because: Vec<UnmetCondition>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MatchedRule {
    pub index: usize,
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountExclusion {
    pub account_id: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScoredMember {
    /// An account or a pool.
    pub target: String,
    #[schema(required)]
    pub value: Option<i64>,
    /// Where the value comes from.
    pub basis: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScoredPool {
    pub pool_id: String,
    pub strategy: String,
    /// Best first.
    pub members: Vec<ScoredMember>,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    Send,
    Deny,
    Capture,
    /// No account can take it now.
    Unavailable,
}

/// The route of the recipients that share a rule.
#[derive(Debug, Serialize, ToSchema)]
pub struct SimulatedRoute {
    /// Positions among the recipients that are asked about.
    pub recipients: Vec<usize>,
    /// Null for a policy that is not saved.
    #[schema(required)]
    pub policy_id: Option<String>,
    #[schema(required)]
    pub policy_version: Option<u32>,
    /// Null when no rule matched and the default of the policy applies.
    #[schema(required)]
    pub rule: Option<MatchedRule>,
    pub skipped_rules: Vec<SkippedRule>,
    pub route: RouteKind,
    #[schema(required)]
    pub selected: Option<RouteStep>,
    /// What would be tried next, in order.
    pub fallbacks: Vec<RouteStep>,
    /// When an account becomes available again, if that is known.
    #[schema(required)]
    pub retry_at: Option<String>,
    pub exclusions: Vec<AccountExclusion>,
    pub scores: Vec<ScoredPool>,
    /// An account without measurements was put first, to measure it.
    pub is_exploration: bool,
}

impl SimulatedRoute {
    fn new(decision: Decision, is_draft: bool) -> Self {
        let (route, selected, fallbacks, retry_at) = match decision.route {
            Route::Send {
                selected,
                fallbacks,
            } => (RouteKind::Send, Some(selected), fallbacks, None),
            Route::Deny => (RouteKind::Deny, None, Vec::new(), None),
            Route::Capture => (RouteKind::Capture, None, Vec::new(), None),
            Route::Unavailable { retry_at } => (RouteKind::Unavailable, None, Vec::new(), retry_at),
        };
        let skipped = decision.rule.skipped.into_iter().map(|rule| SkippedRule {
            index: rule.index,
            name: rule.name.as_str().to_owned(),
            because: rule
                .because
                .into_iter()
                .map(|unmet| UnmetCondition {
                    path: unmet.at,
                    condition: unmet.condition.to_owned(),
                    reason: unmet.reason.to_string(),
                })
                .collect(),
        });
        let exclusions = decision.exclusions.into_iter();
        let scores = decision.scores.into_iter().map(|pool| ScoredPool {
            pool_id: pool.pool.to_string(),
            strategy: pool.strategy.to_string(),
            members: pool
                .members
                .into_iter()
                .map(|member| ScoredMember {
                    target: member.target.to_string(),
                    value: member.value,
                    basis: member.basis.to_string(),
                })
                .collect(),
        });
        Self {
            recipients: decision.recipients,
            policy_id: (!is_draft).then(|| decision.policy.to_string()),
            policy_version: (!is_draft).then(|| decision.policy_version.get()),
            rule: decision.rule.matched.map(|rule| MatchedRule {
                index: rule.index,
                name: rule.name.as_str().to_owned(),
            }),
            skipped_rules: skipped.collect(),
            route,
            selected: selected.map(Into::into),
            fallbacks: fallbacks.into_iter().map(Into::into).collect(),
            retry_at: retry_at.map(time),
            exclusions: exclusions
                .map(|exclusion| AccountExclusion {
                    account_id: exclusion.account.to_string(),
                    reasons: texts(exclusion.reasons),
                })
                .collect(),
            scores: scores.collect(),
            is_exploration: decision.exploration.is_some(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Simulation {
    pub routes: Vec<SimulatedRoute>,
}

impl From<operate::SimulationResult> for Simulation {
    fn from(result: operate::SimulationResult) -> Self {
        let decisions = result.decisions.into_iter();
        Self {
            routes: decisions
                .map(|decision| SimulatedRoute::new(decision, result.is_draft))
                .collect(),
        }
    }
}

// Limits ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LimitOwnerKind {
    Account,
    Provider,
    QuotaGroup,
    Workspace,
    Project,
    Credential,
}

/// `id` is the code of a provider, and an identifier for everything else.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LimitOwnerRef {
    #[schema(inline)]
    pub kind: LimitOwnerKind,
    pub id: String,
}

impl LimitOwnerRef {
    pub fn parse(&self) -> Option<LimitOwner> {
        let kind = match self.kind {
            LimitOwnerKind::Account => "account",
            LimitOwnerKind::Provider => "provider",
            LimitOwnerKind::QuotaGroup => "quota_group",
            LimitOwnerKind::Workspace => "workspace",
            LimitOwnerKind::Project => "project",
            LimitOwnerKind::Credential => "credential",
        };
        LimitOwner::from_parts(kind, &self.id).ok()
    }
}

impl From<&LimitOwner> for LimitOwnerRef {
    fn from(owner: &LimitOwner) -> Self {
        Self {
            kind: match owner {
                LimitOwner::Account(_) => LimitOwnerKind::Account,
                LimitOwner::Provider(_) => LimitOwnerKind::Provider,
                LimitOwner::QuotaGroup(_) => LimitOwnerKind::QuotaGroup,
                LimitOwner::Workspace(_) => LimitOwnerKind::Workspace,
                LimitOwner::Project(_) => LimitOwnerKind::Project,
                LimitOwner::Credential(_) => LimitOwnerKind::Credential,
            },
            id: owner.id(),
        }
    }
}

/// The unit of a limit. A budget counts money.
#[derive(ToSchema)]
#[schema(rename_all = "snake_case")]
#[expect(dead_code, reason = "only describes `quota::Unit`")]
pub enum LimitUnit {
    Messages,
    Recipients,
    Bytes,
}

#[derive(ToSchema)]
#[schema(rename_all = "snake_case")]
#[expect(dead_code, reason = "only describes `quota::Purpose`")]
pub enum LimitPurpose {
    Cap,
    FreeAllowance,
}

/// How asking the provider for its own count goes.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderReading {
    #[schema(value_type = code::ReadingState)]
    pub state: ReadingState,
    /// What the provider said, if it refused.
    #[schema(required)]
    pub detail: Option<String>,
    /// The last answer that could be read.
    #[schema(required)]
    pub read_at: Option<String>,
    #[schema(required)]
    pub next_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct QuotaLimit {
    pub id: String,
    pub owner: LimitOwnerRef,
    #[schema(value_type = LimitPurpose)]
    pub purpose: Purpose,
    #[schema(value_type = LimitUnit)]
    pub unit: Unit,
    pub cap: u64,
    #[schema(value_type = super::document::Period)]
    pub period: Period,
    pub version: i64,
    /// Others use it too. Then only what is left is shown, and the next fields are null.
    pub is_shared: bool,
    #[schema(required)]
    pub consumed: Option<u64>,
    #[schema(required)]
    pub reserved: Option<u64>,
    /// What the provider counted beyond `consumed`, because others send through the same account.
    #[schema(required)]
    pub elsewhere: Option<u64>,
    /// Left to those others. What they used comes out of it first.
    #[schema(required)]
    pub kept_free: Option<u64>,
    /// Null when the gateway does not ask the provider.
    #[schema(required)]
    pub provider_reading: Option<ProviderReading>,
    pub remaining: u64,
    pub next_reset_at: String,
    /// When it runs out if use goes on like in the last hour. Null when it does not, or when there is
    /// too little to go by.
    #[schema(required)]
    pub exhausted_at: Option<String>,
}

impl QuotaLimit {
    pub fn new(limit: operate::LimitUse, is_shared: bool) -> Self {
        let own = |amount| (!is_shared).then_some(amount);
        let (record, usage) = (&limit.record, limit.usage);
        Self {
            id: record.limit.id().to_string(),
            owner: record.limit.owner().into(),
            purpose: record.purpose,
            unit: record.limit.unit(),
            cap: record.limit.cap(),
            period: record.limit.period().clone(),
            version: record.version,
            is_shared,
            consumed: own(usage.consumed),
            reserved: own(usage.reserved),
            elsewhere: own(usage.elsewhere),
            kept_free: own(record.limit.kept_free()),
            provider_reading: limit
                .reading
                .filter(|_| !is_shared)
                .map(|reading| ProviderReading {
                    state: reading.state,
                    detail: reading.detail,
                    read_at: reading.read_at.map(time),
                    next_at: reading.next_at.map(time),
                }),
            remaining: record.limit.remaining(usage),
            next_reset_at: time(limit.next_reset_at),
            exhausted_at: match limit.forecast {
                Some(Forecast::ExhaustedAt(at)) if !is_shared => Some(time(at)),
                _ => None,
            },
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LimitAdjustment {
    pub id: String,
    pub at: String,
    pub delta: i64,
    pub source: String,
    pub reason: String,
    pub actor: String,
}

impl From<operate::Adjustment> for LimitAdjustment {
    fn from(adjustment: operate::Adjustment) -> Self {
        Self {
            id: adjustment.id,
            at: time(adjustment.at),
            delta: adjustment.delta,
            source: adjustment.source,
            reason: adjustment.reason,
            actor: adjustment.actor,
        }
    }
}

/// Use from `at` until the next period starts. Sliding windows consist of 60 of these.
#[derive(Debug, Serialize, ToSchema)]
pub struct LimitPeriod {
    pub at: String,
    pub consumed: u64,
    pub reserved: u64,
    pub elsewhere: u64,
}

// Budgets ---------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BudgetOwnerKind {
    Account,
    Workspace,
    Project,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BudgetOwnerRef {
    #[schema(inline)]
    pub kind: BudgetOwnerKind,
    pub id: String,
}

impl BudgetOwnerRef {
    pub fn parse(&self) -> Option<LimitOwner> {
        let kind = match self.kind {
            BudgetOwnerKind::Account => "account",
            BudgetOwnerKind::Workspace => "workspace",
            BudgetOwnerKind::Project => "project",
        };
        LimitOwner::from_parts(kind, &self.id).ok()
    }
}

/// How the month ends if money is spent like so far.
#[derive(Debug, Serialize, ToSchema)]
pub struct BudgetForecast {
    #[schema(required)]
    pub spent: Option<Money>,
    pub spent_percent: u64,
    /// Null when the budget lasts.
    #[schema(required)]
    pub reached_at: Option<String>,
}

/// Money for a calendar month, by the prices of the accounts at the time of sending. An estimate, never an invoice.
#[derive(Debug, Serialize, ToSchema)]
pub struct Budget {
    pub id: String,
    pub owner: BudgetOwnerRef,
    /// Amounts are null when mail may go through an account that the instance shares and whose price the caller
    /// may not see.
    #[schema(required)]
    pub amount: Option<Money>,
    #[schema(required)]
    pub spent: Option<Money>,
    /// For attempts that run now.
    #[schema(required)]
    pub reserved: Option<Money>,
    pub spent_percent: u64,
    pub currency: String,
    /// Of the calendar whose months count.
    pub zone: String,
    /// Mail of these classes waits when nothing is left. All other mail goes on.
    #[schema(value_type = Vec<code::MessageClass>)]
    pub stops: Vec<MessageClass>,
    /// What was sent before does not count.
    pub counted_from: String,
    pub resets_at: String,
    /// Null in the first day.
    #[schema(required)]
    pub forecast: Option<BudgetForecast>,
    /// Enabled accounts whose mail does not count, because they have no price or one in another currency. Empty
    /// when the amounts are left out.
    pub uncounted_account_ids: Vec<String>,
    pub version: i64,
}

impl Budget {
    pub fn new(budget: operate::BudgetUse, hides_amounts: bool) -> Self {
        let limit = &budget.record.limit;
        let terms = limit.terms();
        let currency = terms.map_or_else(String::new, |terms| terms.currency.to_string());
        let money = |micros| {
            (!hides_amounts).then(|| Money {
                micros,
                currency: currency.clone(),
            })
        };
        let percent = |micros: u64| {
            let percent = u128::from(micros) * 100 / u128::from(limit.cap());
            u64::try_from(percent).unwrap_or(u64::MAX)
        };
        let kind = match limit.owner() {
            LimitOwner::Project(_) => BudgetOwnerKind::Project,
            LimitOwner::Workspace(_) => BudgetOwnerKind::Workspace,
            _ => BudgetOwnerKind::Account,
        };
        let uncounted = if hides_amounts {
            Vec::new()
        } else {
            budget.uncounted
        };
        Self {
            id: limit.id().to_string(),
            owner: BudgetOwnerRef {
                kind,
                id: limit.owner().id(),
            },
            amount: money(limit.cap()),
            spent: money(budget.usage.consumed),
            reserved: money(budget.usage.reserved),
            spent_percent: percent(budget.usage.consumed),
            zone: match limit.period() {
                Period::Month { zone, .. } => zone.as_str().to_owned(),
                _ => String::new(),
            },
            stops: terms.map(|terms| terms.stops.clone()).unwrap_or_default(),
            counted_from: time(budget.record.counted_from),
            resets_at: time(budget.resets_at),
            forecast: budget.projection.map(|forecast| BudgetForecast {
                spent: money(forecast.spent),
                spent_percent: percent(forecast.spent),
                reached_at: forecast.reached_at.map(time),
            }),
            uncounted_account_ids: uncounted.iter().map(ToString::to_string).collect(),
            version: budget.record.version,
            currency,
        }
    }
}

// Suppressions ----------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct Suppression {
    pub id: String,
    pub workspace_id: String,
    /// Null for the whole workspace.
    #[schema(required)]
    pub project_id: Option<String>,
    pub address: String,
    pub reason: String,
    pub created_at: String,
    #[schema(required)]
    pub expires_at: Option<String>,
    /// Whether the address is complete.
    pub sensitive: bool,
}

impl Suppression {
    pub fn new(suppression: operate::Suppression, addresses: Addresses) -> Self {
        Self {
            id: suppression.id.to_string(),
            workspace_id: suppression.workspace.to_string(),
            project_id: suppression.project.map(|id| id.to_string()),
            address: addresses.show(&suppression.address),
            reason: suppression.reason,
            created_at: time(suppression.created_at),
            expires_at: suppression.expires_at.map(time),
            sensitive: addresses == Addresses::Full,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SuppressionImport {
    pub added: usize,
    /// On the list already, or twice in the request.
    pub already_present: u32,
    /// Positions of the texts that are no address.
    pub invalid: Vec<u32>,
}

impl From<operate::Imported> for SuppressionImport {
    fn from(imported: operate::Imported) -> Self {
        Self {
            added: imported.added.len(),
            already_present: imported.already_present,
            invalid: imported.invalid,
        }
    }
}
