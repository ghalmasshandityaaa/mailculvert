//! Routing policies and their evaluation (architecture section 7).
//!
//! Evaluation filters accounts, ranks what is left with each pool's own strategy, and returns the
//! whole reasoning. Members of a pool are alternatives: they are tried before the pool's fallbacks,
//! and a fallback opens only when no member is usable and at least one of them is out for an
//! outcome the fallback lists.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    num::NonZeroU32,
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    error::codes,
    id::{AccountId, CredentialId, InvalidId, PolicyId, PoolId, WorkspaceId},
    quota::{ChargeBasis, ChargingRule, Limit, Load, Usage},
    rules::{
        self, Action, Evaluation, Facts, Issue, Name, Problem, Problems, Rule, RuleSet,
        SenderPattern, TargetFacts,
    },
    state::{AccountHealth, AccountState, AttemptOutcome, BreakerState},
    submission::{
        EmailAddress, EnvelopeSender, Environment, FileName, MessageClass, Recipients, TenantScope,
    },
    time::Timestamp,
};

const MAX_POOLS: usize = 100;
const MAX_MEMBERS: usize = 200;
const MAX_NESTING: usize = 8;
const EXPLORATION_PERCENT: u64 = 5;
/// Shares and scores are integers in parts per million, so every host ranks alike.
const PPM: i64 = 1_000_000;

// Policy -----------------------------------------------------------------------

/// An account or a pool, written as its ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Target {
    Account(AccountId),
    Pool(PoolId),
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Account(id) => id.fmt(f),
            Self::Pool(id) => id.fmt(f),
        }
    }
}

impl FromStr for Target {
    type Err = InvalidId;

    fn from_str(text: &str) -> Result<Self, InvalidId> {
        text.parse()
            .map(Self::Account)
            .or_else(|_| text.parse().map(Self::Pool))
    }
}

impl TryFrom<String> for Target {
    type Error = InvalidId;

    fn try_from(text: String) -> Result<Self, InvalidId> {
        text.parse()
    }
}

impl From<Target> for String {
    fn from(target: Target) -> Self {
        target.to_string()
    }
}

/// ISO 4217 code, such as `USD`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Currency([u8; 3]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a currency is three capital letters")]
pub struct InvalidCurrency;

impl FromStr for Currency {
    type Err = InvalidCurrency;

    fn from_str(text: &str) -> Result<Self, InvalidCurrency> {
        <[u8; 3]>::try_from(text.as_bytes())
            .ok()
            .filter(|code| code.iter().all(u8::is_ascii_uppercase))
            .map(Self)
            .ok_or(InvalidCurrency)
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(std::str::from_utf8(&self.0).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl TryFrom<String> for Currency {
    type Error = InvalidCurrency;

    fn try_from(text: String) -> Result<Self, InvalidCurrency> {
        text.parse()
    }
}

impl From<Currency> for String {
    fn from(currency: Currency) -> Self {
        currency.to_string()
    }
}

/// Price in millionths of the currency unit. As a price list entry it is per unit the vendor
/// charges, a message or a recipient; in facts and scores it is for the whole message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cost {
    pub micros: u64,
    pub currency: Currency,
}

codes! {
    /// How a pool orders its usable members. Ties break by member priority (lower first), then
    /// fewest recent uses, then ID.
    ///
    /// `lowest_latency`, `highest_success_rate` and `adaptive` read measurements. A member whose
    /// measurements are missing, too few or stale takes the median of the members that have them.
    /// So that it can earn measurements, 5 percent of decisions are explorations: these pools then
    /// put a random unmeasured member first, unless it is unhealthy. `otp`, `authentication` and
    /// `reset` never explore, and there every measured member ranks before every unmeasured one.
    Strategy {
        /// Lowest priority number first.
        Priority = "priority",
        /// Turns in list order; an unusable member loses its turn.
        RoundRobin = "round_robin",
        /// Smooth: exact proportions over a full cycle, heavy members spread out. A member with
        /// weight 0 is used only when no weighted member is usable.
        WeightedRoundRobin = "weighted_round_robin",
        /// Uniform; ignores weights.
        Random = "random",
        /// As `random`, with chances proportional to weight. Weight 0 is a last resort.
        WeightedRandom = "weighted_random",
        LeastUsed = "least_used",
        LeastActive = "least_active",
        /// Largest free share of the tightest vendor-side limit.
        MostRemainingQuota = "most_remaining_quota",
        LowestLatency = "lowest_latency",
        HighestSuccessRate = "highest_success_rate",
        /// Cheapest for this message. Unpriced members come last. There are no exchange rates: if
        /// usable members are priced in more than one currency, price is ignored and ties decide.
        CostBased = "cost_based",
        /// Members whose free allowance covers the next batch, then as `cost_based`.
        FreeTierFirst = "free_tier_first",
        /// `health * (0.40 success + 0.20 speed + 0.20 quota + 0.20 headroom)`, highest first:
        /// success is accepted / attempts; speed is the lowest latency among the members / own
        /// latency; quota is the free share as in `most_remaining_quota`; headroom is free permits
        /// / all permits; health is 1 when healthy, 0.5 when degraded or half open, 0 when
        /// unhealthy.
        Adaptive = "adaptive",
    }

    /// Why an account was not considered.
    #[derive(PartialOrd, Ord)]
    ExclusionReason {
        /// Also covers an account that no longer exists.
        AccountNotEnabled = "account_not_enabled",
        TenantNotAllowed = "tenant_not_allowed",
        SenderNotVerified = "sender_not_verified",
        NeedsRawMime = "needs_raw_mime",
        NeedsEightBitMime = "needs_eight_bit_mime",
        /// The account sends only to those whom the header names.
        NeedsHiddenRecipients = "needs_hidden_recipients",
        /// The account does not take every attached file, or cannot show one in the HTML.
        NeedsAttachments = "needs_attachments",
        MessageTooLarge = "message_too_large",
        ClassNotAllowed = "class_not_allowed",
        BreakerOpen = "breaker_open",
        NoWorkerPermit = "no_worker_permit",
        QuotaExhausted = "quota_exhausted",
        /// A budget is spent that stops mail of this class.
        BudgetReached = "budget_reached",
        AlreadyTried = "already_tried",
        CaptureOnly = "capture_only",
        /// The account is usable, but only through a fallback whose conditions are not met.
        FallbackNotOpen = "fallback_not_open",
    }

    /// Where a score comes from. `no_data`, `small_sample` and `stale` mean the pool median
    /// stands in for the member's own measurements.
    ScoreBasis {
        Exact = "exact",
        Measured = "measured",
        NoData = "no_data",
        SmallSample = "small_sample",
        Stale = "stale",
        UnknownCost = "unknown_cost",
        MixedCurrencies = "mixed_currencies",
    }

    #[derive(PartialOrd, Ord)]
    Feature {
        RawMime = "raw_mime",
        EightBitMime = "eight_bit_mime",
        /// Can send with the null reverse-path, which has no identity to verify.
        NullSender = "null_sender",
    }

    AccountKind {
        Live = "live",
        /// Stores mail instead of sending it, like Mailpit.
        CaptureOnly = "capture_only",
    }
}

impl Strategy {
    const fn reads_measurements(self) -> bool {
        matches!(
            self,
            Self::LowestLatency | Self::HighestSuccessRate | Self::Adaptive
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub target: Target,
    #[serde(default = "one")]
    pub weight: u16,
    /// Lower comes first.
    #[serde(default)]
    pub priority: u16,
    /// Replaces the price of the account, or of everything in the pool.
    #[serde(default)]
    pub cost: Option<Cost>,
}

const fn one() -> u16 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fallback {
    pub pool: PoolId,
    pub on: BTreeSet<AttemptOutcome>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    pub id: PoolId,
    pub name: Name,
    pub strategy: Strategy,
    pub members: Vec<Member>,
    #[serde(default)]
    pub fallback: Vec<Fallback>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptLimits {
    /// Empty for the default of the installation, like the next one.
    #[serde(default)]
    pub max_attempts: Option<NonZeroU32>,
    /// Counted from the start of the first attempt.
    #[serde(default)]
    pub max_elapsed_seconds: Option<NonZeroU32>,
    /// How long an account that failed in a job is left out of that job.
    pub cooldown_seconds: u32,
}

/// Which measurements count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sampling {
    pub min_attempts: u32,
    /// The period the caller aggregates [`Metrics`] over.
    pub window_seconds: u32,
    pub max_age_seconds: u32,
}

impl Default for Sampling {
    fn default() -> Self {
        Self {
            min_attempts: 20,
            window_seconds: 900,
            max_age_seconds: 120,
        }
    }
}

/// A policy as edited and stored. [`Policy`] is the checked form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDraft {
    pub id: PolicyId,
    pub version: NonZeroU32,
    pub rules: Vec<Rule>,
    /// Applies when no rule matches.
    pub default: Action,
    pub pools: Vec<Pool>,
    pub limits: AttemptLimits,
    #[serde(default)]
    pub sampling: Sampling,
}

/// What an operator edits. Identity and version come from the gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub rules: Vec<Rule>,
    pub default: Action,
    pub pools: Vec<Pool>,
    pub limits: AttemptLimits,
    #[serde(default)]
    pub sampling: Sampling,
}

impl PolicyDocument {
    pub fn into_draft(self, id: PolicyId, version: NonZeroU32) -> PolicyDraft {
        PolicyDraft {
            id,
            version,
            rules: self.rules,
            default: self.default,
            pools: self.pools,
            limits: self.limits,
            sampling: self.sampling,
        }
    }
}

impl From<Policy> for PolicyDocument {
    fn from(policy: Policy) -> Self {
        Self {
            rules: policy.rules.rules().to_vec(),
            default: policy.default,
            pools: policy.pools,
            limits: policy.limits,
            sampling: policy.sampling,
        }
    }
}

/// What a policy may refer to, for the check when it is saved.
#[derive(Clone, Copy, Debug)]
pub struct Catalog<'a> {
    /// The accounts this workspace may use; any other account is unknown.
    pub accounts: &'a BTreeMap<AccountId, AccountKind>,
    /// Where the policy is, or is about to be, in use. Check again before adding one.
    pub environments: &'a [Environment],
}

/// A policy without cycles, dangling pool references or unreachable pools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PolicyDraft")]
pub struct Policy {
    id: PolicyId,
    version: NonZeroU32,
    rules: RuleSet,
    default: Action,
    pools: Vec<Pool>,
    limits: AttemptLimits,
    sampling: Sampling,
    #[serde(skip)]
    graph: Graph,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Graph {
    index: BTreeMap<PoolId, usize>,
    /// Every pool after the pools it refers to.
    order: Vec<usize>,
}

impl TryFrom<PolicyDraft> for Policy {
    type Error = Problems;

    /// Checks the document alone. Use [`Policy::validate`] when saving.
    fn try_from(draft: PolicyDraft) -> Result<Self, Problems> {
        let (graph, problems) = check_structure(&draft);
        Self::build(draft, graph, problems)
    }
}

impl Policy {
    pub fn validate(draft: PolicyDraft, catalog: Catalog<'_>) -> Result<Self, Problems> {
        let (graph, mut problems) = check_structure(&draft);
        check_accounts(&draft, &graph, catalog, &mut problems);
        Self::build(draft, graph, problems)
    }

    fn build(draft: PolicyDraft, graph: Graph, problems: Vec<Problem>) -> Result<Self, Problems> {
        if !problems.is_empty() {
            return Err(Problems(problems));
        }
        Ok(Self {
            id: draft.id,
            version: draft.version,
            rules: draft.rules.try_into()?,
            default: draft.default,
            pools: draft.pools,
            limits: draft.limits,
            sampling: draft.sampling,
            graph,
        })
    }

    pub const fn id(&self) -> PolicyId {
        self.id
    }

    pub const fn version(&self) -> NonZeroU32 {
        self.version
    }

    pub const fn rules(&self) -> &RuleSet {
        &self.rules
    }

    pub const fn default_action(&self) -> Action {
        self.default
    }

    pub fn pools(&self) -> &[Pool] {
        &self.pools
    }

    pub const fn limits(&self) -> AttemptLimits {
        self.limits
    }

    /// Puts the defaults of the installation where the policy names no limit.
    pub fn fill_limits(&mut self, max_attempts: NonZeroU32, max_elapsed_seconds: NonZeroU32) {
        let limits = &mut self.limits;
        limits.max_attempts.get_or_insert(max_attempts);
        limits
            .max_elapsed_seconds
            .get_or_insert(max_elapsed_seconds);
    }

    pub const fn sampling(&self) -> Sampling {
        self.sampling
    }
}

fn check_structure(draft: &PolicyDraft) -> (Graph, Vec<Problem>) {
    let mut problems = rules::check(&draft.rules);
    let mut graph = Graph::default();
    if draft.pools.len() > MAX_POOLS {
        problems.push(Problem::new("pools", Issue::TooManyPools));
        return (graph, problems);
    }
    for (i, pool) in draft.pools.iter().enumerate() {
        if *graph.index.entry(pool.id).or_insert(i) != i {
            problems.push(Problem::new(format!("pools[{i}].id"), Issue::DuplicatePool));
        }
        check_pool(i, pool, &mut problems);
    }
    let unknown = |id: &PoolId| !graph.index.contains_key(id);
    for (i, rule) in draft.rules.iter().enumerate() {
        let at = format!("rules[{i}]");
        if matches!(&rule.action, Action::UsePool(id) if unknown(id)) {
            problems.push(Problem::new(format!("{at}.action"), Issue::UnknownPool));
        }
        rule.when.targets(&format!("{at}.when"), &mut |at, target| {
            if matches!(&target, Target::Pool(id) if unknown(id)) {
                problems.push(Problem::new(at, Issue::UnknownPool));
            }
        });
    }
    if matches!(&draft.default, Action::UsePool(id) if unknown(id)) {
        problems.push(Problem::new("default", Issue::UnknownPool));
    }
    for (i, pool) in draft.pools.iter().enumerate() {
        for (at, id) in pool_edges(i, pool) {
            if unknown(&id) {
                problems.push(Problem::new(at, Issue::UnknownPool));
            }
        }
    }

    let mut visits = Visits {
        draft,
        index: &graph.index,
        depth: vec![Depth::New; draft.pools.len()],
        order: Vec::new(),
        problems: Vec::new(),
    };
    for i in 0..draft.pools.len() {
        visits.visit(i);
    }
    graph.order = visits.order;
    problems.append(&mut visits.problems);

    let roots = draft.rules.iter().map(|rule| rule.action);
    let reachable = reachable(
        &draft.pools,
        &graph.index,
        roots.chain([draft.default]).filter_map(pool_of),
        true,
    );
    for i in 0..draft.pools.len() {
        if !reachable.contains(&i) {
            problems.push(Problem::new(format!("pools[{i}]"), Issue::UnreachablePool));
        }
    }
    (graph, problems)
}

fn check_pool(i: usize, pool: &Pool, problems: &mut Vec<Problem>) {
    let at = format!("pools[{i}]");
    if pool.members.is_empty() {
        problems.push(Problem::new(format!("{at}.members"), Issue::EmptyPool));
    } else if pool.members.iter().all(|m| m.weight == 0) {
        problems.push(Problem::new(
            format!("{at}.members"),
            Issue::ZeroTotalWeight,
        ));
    }
    if pool.members.len() > MAX_MEMBERS {
        problems.push(Problem::new(format!("{at}.members"), Issue::TooManyMembers));
    }
    let mut seen = BTreeSet::new();
    for (j, member) in pool.members.iter().enumerate() {
        if !seen.insert(member.target) {
            let at = format!("{at}.members[{j}].target");
            problems.push(Problem::new(at, Issue::DuplicateMember));
        }
    }
    let currencies: BTreeSet<_> = pool
        .members
        .iter()
        .filter_map(|m| m.cost)
        .map(|c| c.currency)
        .collect();
    if matches!(pool.strategy, Strategy::CostBased | Strategy::FreeTierFirst)
        && currencies.len() > 1
    {
        problems.push(Problem::new(
            format!("{at}.members"),
            Issue::MixedCurrencies,
        ));
    }
    let mut seen = BTreeSet::new();
    for (j, fallback) in pool.fallback.iter().enumerate() {
        let at = format!("{at}.fallback[{j}]");
        if !seen.insert(fallback.pool) {
            problems.push(Problem::new(format!("{at}.pool"), Issue::DuplicateFallback));
        }
        if fallback.on.is_empty() {
            problems.push(Problem::new(
                format!("{at}.on"),
                Issue::FallbackWithoutOutcome,
            ));
        }
        if fallback.on.iter().any(|outcome| !outcome.allows_fallback()) {
            problems.push(Problem::new(
                format!("{at}.on"),
                Issue::OutcomeForbidsFallback,
            ));
        }
    }
}

fn pool_edges(i: usize, pool: &Pool) -> impl Iterator<Item = (String, PoolId)> + '_ {
    let members = pool
        .members
        .iter()
        .enumerate()
        .filter_map(move |(j, m)| match m.target {
            Target::Pool(id) => Some((format!("pools[{i}].members[{j}].target"), id)),
            Target::Account(_) => None,
        });
    let fallbacks = pool.fallback.iter().enumerate();
    members.chain(fallbacks.map(move |(j, f)| (format!("pools[{i}].fallback[{j}].pool"), f.pool)))
}

const fn pool_of(action: Action) -> Option<PoolId> {
    match action {
        Action::UsePool(id) => Some(id),
        Action::Deny | Action::Capture => None,
    }
}

#[derive(Clone, Copy)]
enum Depth {
    New,
    Open,
    Done(usize),
}

/// Depth-first walk that finds cycles, nesting depth and an order with referenced pools first.
struct Visits<'a> {
    draft: &'a PolicyDraft,
    index: &'a BTreeMap<PoolId, usize>,
    depth: Vec<Depth>,
    order: Vec<usize>,
    problems: Vec<Problem>,
}

impl Visits<'_> {
    fn visit(&mut self, i: usize) -> usize {
        match self.depth[i] {
            Depth::Done(depth) => return depth,
            Depth::Open => return 0,
            Depth::New => self.depth[i] = Depth::Open,
        }
        let mut below = 0;
        for (at, id) in pool_edges(i, &self.draft.pools[i]) {
            let Some(&child) = self.index.get(&id) else {
                continue;
            };
            if matches!(self.depth[child], Depth::Open) {
                let related = format!("pools[{child}]");
                self.problems
                    .push(Problem::new(at, Issue::Cycle).related_to(related));
            }
            below = below.max(self.visit(child));
        }
        let depth = below + 1;
        if depth == MAX_NESTING + 1 {
            self.problems
                .push(Problem::new(format!("pools[{i}]"), Issue::NestedTooDeep));
        }
        self.depth[i] = Depth::Done(depth);
        self.order.push(i);
        depth
    }
}

/// Pools that can be entered from `roots`, through members and, if asked, through fallbacks.
fn reachable(
    pools: &[Pool],
    index: &BTreeMap<PoolId, usize>,
    roots: impl IntoIterator<Item = PoolId>,
    through_fallbacks: bool,
) -> BTreeSet<usize> {
    let mut found = BTreeSet::new();
    let mut open: Vec<PoolId> = roots.into_iter().collect();
    while let Some(id) = open.pop() {
        let Some(&i) = index.get(&id) else { continue };
        if found.insert(i) {
            let members = pools[i].members.iter().filter_map(|m| match m.target {
                Target::Pool(id) => Some(id),
                Target::Account(_) => None,
            });
            open.extend(members);
            if through_fallbacks {
                open.extend(pools[i].fallback.iter().map(|f| f.pool));
            }
        }
    }
    found
}

fn check_accounts(
    draft: &PolicyDraft,
    graph: &Graph,
    catalog: Catalog<'_>,
    problems: &mut Vec<Problem>,
) {
    let production = if catalog.environments.contains(&Environment::Production) {
        let (rules, default) = rules::reachable_actions(&draft.rules, Environment::Production);
        let actions = rules.into_iter().map(|i| draft.rules[i].action);
        let actions = actions.chain(default.then_some(draft.default));
        reachable(
            &draft.pools,
            &graph.index,
            actions.filter_map(pool_of),
            true,
        )
    } else {
        BTreeSet::new()
    };
    for (i, pool) in draft.pools.iter().enumerate() {
        for (j, member) in pool.members.iter().enumerate() {
            let Target::Account(id) = &member.target else {
                continue;
            };
            let issue = match catalog.accounts.get(id) {
                None => Issue::UnknownAccount,
                Some(AccountKind::CaptureOnly) if production.contains(&i) => {
                    Issue::CaptureOnlyInProduction
                }
                Some(_) => continue,
            };
            problems.push(Problem::new(
                format!("pools[{i}].members[{j}].target"),
                issue,
            ));
        }
    }
    for (i, rule) in draft.rules.iter().enumerate() {
        rule.when
            .targets(&format!("rules[{i}].when"), &mut |at, target| {
                if matches!(&target, Target::Account(id) if !catalog.accounts.contains_key(id)) {
                    problems.push(Problem::new(at, Issue::UnknownAccount));
                }
            });
    }
}

// Evaluation input ---------------------------------------------------------------

/// An attempt of this job in which recipients failed and stayed pending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PastAttempt {
    pub account: AccountId,
    /// After a partly accepted attempt, the outcome of the recipients still pending.
    pub outcome: AttemptOutcome,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
}

/// A file of the message, as far as it decides who can send it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachedFile {
    pub name: FileName,
    /// The HTML shows it by its content ID.
    pub is_shown: bool,
    pub is_empty: bool,
}

/// Extensions are in lower case, without the dot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Extensions {
    Any,
    Only(&'static [&'static str]),
    Except(&'static [&'static str]),
}

/// Which files a provider takes, beside its limit on the whole message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileRules {
    pub extensions: Extensions,
    /// Characters that no name may have.
    pub not_in_names: &'static str,
    /// Whether the HTML can show a file by its content ID.
    pub shown: bool,
    pub empty: bool,
}

impl FileRules {
    pub const ANY: Self = Self {
        extensions: Extensions::Any,
        not_in_names: "",
        shown: true,
        empty: true,
    };

    fn take(&self, file: &AttachedFile) -> bool {
        let name = file.name.as_str();
        let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
        let is_listed = |list: &[&str]| list.iter().any(|e| e.eq_ignore_ascii_case(extension));
        let is_known = match self.extensions {
            Extensions::Any => true,
            Extensions::Only(list) => is_listed(list),
            Extensions::Except(list) => !is_listed(list),
        };
        is_known
            && !name.contains(|c| self.not_in_names.contains(c))
            && (self.shown || !file.is_shown)
            && (self.empty || !file.is_empty)
    }
}

/// What an account does with recipients whom neither `To` nor `Cc` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiddenRecipients {
    /// Each gets the message, and nobody learns of them.
    Taken,
    /// Only next to somebody who is named. Without anybody, each gets a message of their own.
    NotAlone,
    /// The header alone says who gets the message.
    Refused,
}

/// The message to route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub tenant: TenantScope,
    /// `None` for mail from a connector.
    pub credential: Option<CredentialId>,
    pub class: MessageClass,
    pub sender: EnvelopeSender,
    /// Whom readers see as the author, see [`SubmissionParts::authors`].
    ///
    /// [`SubmissionParts::authors`]: crate::submission::SubmissionParts::authors
    pub authors: Vec<EmailAddress>,
    /// Only recipients that are still pending.
    pub recipients: Recipients,
    /// Recipients of the whole message, so that rules answer the same on every attempt.
    pub message_recipients: u32,
    pub size: u64,
    /// What the content needs from the transport.
    pub needs: BTreeSet<Feature>,
    /// Whom `To` and `Cc` name. Not known, and empty, only when no account asks.
    pub named: Vec<EmailAddress>,
    pub files: Vec<AttachedFile>,
    /// Oldest first.
    pub attempts: Vec<PastAttempt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("more accepted attempts than attempts")]
pub struct InvalidMetrics;

/// Results of one account over [`Sampling::window_seconds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metrics {
    attempts: u32,
    accepted: u32,
    latency_millis: u32,
    measured_at: Timestamp,
}

impl Metrics {
    pub const fn new(
        attempts: u32,
        accepted: u32,
        latency_millis: u32,
        measured_at: Timestamp,
    ) -> Result<Self, InvalidMetrics> {
        if accepted > attempts {
            return Err(InvalidMetrics);
        }
        Ok(Self {
            attempts,
            accepted,
            latency_millis,
            measured_at,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitUsage {
    pub limit: Limit,
    pub usage: Usage,
}

/// A sender that an account is approved for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountIdentity {
    pub pattern: SenderPattern,
    /// Of an account that several workspaces share, only these may use it. `None` for an account of one
    /// workspace.
    pub workspaces: Option<BTreeSet<WorkspaceId>>,
}

impl AccountIdentity {
    pub fn serves(&self, workspace: WorkspaceId) -> bool {
        let users = self.workspaces.as_ref();
        users.is_none_or(|users| users.contains(&workspace))
    }
}

/// Whether mail of the workspace may name these senders through an account with these identities. The only
/// place that decides it. `visible` are the addresses in `From` and `Sender`. An identity of another workspace
/// counts as one that does not exist, so no answer tells that it does. The null sender names nobody, and needs
/// [`Feature::NullSender`] instead.
pub fn may_send_as(
    identities: &[AccountIdentity],
    workspace: WorkspaceId,
    envelope: &EnvelopeSender,
    visible: &[EmailAddress],
) -> bool {
    let allowed = |address: &EmailAddress| {
        let mut own = identities.iter().filter(|own| own.serves(workspace));
        own.any(|own| own.pattern.matches_address(address))
    };
    let envelope = match envelope {
        EnvelopeSender::Null => None,
        EnvelopeSender::Mailbox(address) => Some(address),
    };
    envelope.into_iter().chain(visible).all(allowed)
}

/// One account at the moment of the snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSnapshot {
    pub kind: AccountKind,
    pub state: AccountState,
    pub health: AccountHealth,
    pub breaker: BreakerState,
    /// Workspaces that may use the account, including its owner.
    pub workspaces: BTreeSet<WorkspaceId>,
    /// Verified identities only.
    pub senders: Vec<AccountIdentity>,
    pub classes: BTreeSet<MessageClass>,
    pub features: BTreeSet<Feature>,
    pub max_size: Option<u64>,
    /// Per attempt. A larger group is sent in batches.
    pub max_recipients: Option<NonZeroU32>,
    pub hidden: HiddenRecipients,
    pub files: FileRules,
    pub charging: ChargingRule,
    /// Every limit a reservation on this account would touch, the tenant's own included.
    pub limits: Vec<LimitUsage>,
    /// Attempts that may start now; for a half-open breaker, the probes left.
    pub free_permits: u32,
    /// Attempts in flight.
    pub active: u32,
    /// Attempts started in the last 24 hours.
    pub recent_uses: u64,
    pub metrics: Option<Metrics>,
    pub cost: Option<Cost>,
    /// What is left of the vendor's free allowance, in units the vendor charges.
    pub free_allowance: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub now: Timestamp,
    pub accounts: BTreeMap<AccountId, AccountSnapshot>,
}

/// The rotation state of one pool. State that no longer fits the pool starts over.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Cursor {
    RoundRobin { last: Target },
    Weighted { shares: BTreeMap<Target, Share> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    weight: u16,
    current: i64,
}

pub type Cursors = BTreeMap<PoolId, Cursor>;

// Decision -----------------------------------------------------------------------

/// One account on the route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Step {
    pub account: AccountId,
    /// From the pool the rule chose down to the pool that holds the account.
    pub pools: Vec<PoolId>,
    /// Set when the step lies behind a fallback: the outcomes that open it.
    pub on: Option<BTreeSet<AttemptOutcome>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Route {
    Send {
        selected: Step,
        /// What this evaluation would try next, in order. A real fallback evaluates again.
        fallbacks: Vec<Step>,
    },
    Deny,
    Capture,
    /// Nothing is eligible; the exclusions say why for each account.
    Unavailable {
        /// When the first account that is only out of quota or cooling down returns.
        retry_at: Option<Timestamp>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Exclusion {
    pub account: AccountId,
    pub reasons: Vec<ExclusionReason>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MemberScore {
    pub target: Target,
    /// The figure the strategy compared, in its own unit; `None` when it has none.
    pub value: Option<i64>,
    pub basis: ScoreBasis,
}

/// The ranking of one pool, best first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PoolScores {
    pub pool: PoolId,
    pub strategy: Strategy,
    pub members: Vec<MemberScore>,
}

/// The route for one group of recipients, with everything that led to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decision {
    pub policy: PolicyId,
    pub policy_version: NonZeroU32,
    /// Positions in [`Request::recipients`] this decision covers. Evaluate the others separately:
    /// rules may send them another way, or the selected account takes no more in one attempt.
    pub recipients: Vec<usize>,
    pub rule: Evaluation,
    pub route: Route,
    /// The outermost pool that put an unmeasured member before its best-ranked one.
    pub exploration: Option<PoolId>,
    pub exclusions: Vec<Exclusion>,
    pub scores: Vec<PoolScores>,
    /// New values for the pools on the selected path only. Dispatch stores them, the simulator
    /// drops them.
    pub cursors: Cursors,
}

impl Decision {
    pub const fn selected(&self) -> Option<AccountId> {
        match &self.route {
            Route::Send { selected, .. } => Some(selected.account),
            Route::Deny | Route::Capture | Route::Unavailable { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FallbackRefusal {
    #[error("there is no previous attempt")]
    NoPreviousAttempt,
    /// Another account could duplicate the message or get around a refusal.
    #[error("no fallback after {0}")]
    Outcome(AttemptOutcome),
    #[error("the maximum number of attempts is reached")]
    MaxAttempts,
    #[error("the total time for attempts is over")]
    MaxElapsed,
}

// Evaluation ---------------------------------------------------------------------

/// Chooses a route. Equal inputs give equal decisions.
///
/// The decision covers the first group of recipients that share a rule. If a quota reservation
/// then fails, evaluate again with fresh usage in the snapshot.
pub fn evaluate(
    policy: &Policy,
    request: &Request,
    snapshot: &Snapshot,
    cursors: &Cursors,
    seed: u64,
) -> Decision {
    decide(policy, request, snapshot, cursors, seed, None)
}

/// Chooses another account right after the last of [`Request::attempts`] failed. That account is
/// left out even when its cooldown is over.
pub fn evaluate_fallback(
    policy: &Policy,
    request: &Request,
    snapshot: &Snapshot,
    cursors: &Cursors,
    seed: u64,
) -> Result<Decision, FallbackRefusal> {
    let (Some(first), Some(previous)) = (request.attempts.first(), request.attempts.last()) else {
        return Err(FallbackRefusal::NoPreviousAttempt);
    };
    if !previous.outcome.allows_fallback() {
        return Err(FallbackRefusal::Outcome(previous.outcome));
    }
    let limits = policy.limits;
    // An accepted batch is progress, not a failure.
    let failures = request
        .attempts
        .iter()
        .filter(|a| a.outcome != AttemptOutcome::Accepted);
    let most = limits.max_attempts.map_or(u32::MAX, NonZeroU32::get);
    if failures.count() >= most as usize {
        return Err(FallbackRefusal::MaxAttempts);
    }
    let elapsed = snapshot.now.since(first.started_at);
    if limits
        .max_elapsed_seconds
        .is_some_and(|most| elapsed >= seconds(most.get()))
    {
        return Err(FallbackRefusal::MaxElapsed);
    }
    let previous = Some(previous.account);
    Ok(decide(policy, request, snapshot, cursors, seed, previous))
}

fn seconds(count: u32) -> Duration {
    Duration::from_secs(u64::from(count))
}

fn decide(
    policy: &Policy,
    request: &Request,
    snapshot: &Snapshot,
    cursors: &Cursors,
    seed: u64,
    previous: Option<AccountId>,
) -> Decision {
    let recipients = request.recipients.as_slice();
    let mut evaluator = Evaluator {
        policy,
        request,
        snapshot,
        cursors,
        previous,
        group: Vec::new(),
        excluded: BTreeMap::new(),
        summaries: vec![Summary::default(); policy.pools.len()],
    };
    let targets = evaluator.target_facts();
    let facts = Facts {
        now: snapshot.now,
        tenant: request.tenant,
        sender: &request.sender,
        credential: request.credential,
        class: request.class,
        size: request.size,
        recipients: request.message_recipients,
        targets: &targets,
    };
    // `Recipients` is never empty, so there is always a first group.
    let group = policy
        .rules
        .split(&facts, recipients)
        .into_iter()
        .next()
        .unwrap_or_default();
    let action = group
        .evaluation
        .matched
        .as_ref()
        .map_or(policy.default, |rule| rule.action);
    let mut decision = Decision {
        policy: policy.id,
        policy_version: policy.version,
        recipients: group.recipients,
        rule: group.evaluation,
        route: Route::Deny,
        exploration: None,
        exclusions: Vec::new(),
        scores: Vec::new(),
        cursors: Cursors::new(),
    };
    match action {
        Action::Deny => {}
        Action::Capture => decision.route = Route::Capture,
        Action::UsePool(pool) => {
            evaluator.group.clone_from(&decision.recipients);
            evaluator.route(pool, seed, &mut decision);
        }
    }
    decision
}

/// What a pool offers, computed after the pools it refers to.
#[derive(Clone, Debug, Default)]
struct Summary {
    /// Usable accounts: those below its members, or else below the first open fallback.
    accounts: BTreeSet<AccountId>,
    cost: Price,
    members_usable: bool,
    /// What an attempt on each unusable account below its members would have ended in.
    outages: BTreeSet<AttemptOutcome>,
    /// Entering the pool during an exploration is certain to end at an unmeasured account that is
    /// not unhealthy.
    explorable: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Price {
    Known(Cost),
    #[default]
    Unknown,
    Mixed,
}

impl Price {
    /// The dearer of two, because any account behind a pool may end up being used.
    fn or_dearer(self, other: Self) -> Self {
        match (self, other) {
            (Self::Known(a), Self::Known(b)) if a.currency != b.currency => Self::Mixed,
            (Self::Known(a), Self::Known(b)) => {
                Self::Known(if a.micros >= b.micros { a } else { b })
            }
            (Self::Mixed, _) | (_, Self::Mixed) => Self::Mixed,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy)]
struct Measured {
    success_ppm: i64,
    latency_millis: i64,
}

/// The figures of one member; a pool counts as the sum or average of its usable accounts.
struct Stats {
    uses: i64,
    active: i64,
    quota_ppm: i64,
    headroom_ppm: i64,
    health_ppm: i64,
    health: Option<AccountHealth>,
    free: bool,
    measured: Result<Measured, ScoreBasis>,
}

struct Ranked<'a> {
    member: &'a Member,
    uses: i64,
    /// Lowest first.
    key: i64,
    value: Option<i64>,
    basis: ScoreBasis,
}

#[derive(Default)]
struct Walk {
    steps: Vec<Step>,
    accounts: BTreeSet<AccountId>,
    pools: BTreeSet<usize>,
    path: Vec<PoolId>,
    scores: Vec<PoolScores>,
    cursors: Cursors,
    random: SplitMix64,
    explore: bool,
    exploration: Option<PoolId>,
}

/// Steele, Lea and Flood, "Fast splittable pseudorandom number generators", 2014.
#[derive(Default)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(bound)) >> 64) as u64
    }
}

struct Evaluator<'a> {
    policy: &'a Policy,
    request: &'a Request,
    snapshot: &'a Snapshot,
    cursors: &'a Cursors,
    previous: Option<AccountId>,
    /// Positions of the recipients to deliver to, over as many batches as an account needs.
    group: Vec<usize>,
    excluded: BTreeMap<AccountId, Vec<ExclusionReason>>,
    summaries: Vec<Summary>,
}

impl<'a> Evaluator<'a> {
    fn pool_index(&self, id: PoolId) -> usize {
        // Validation leaves no unknown pool, so the fallback value is never used.
        self.policy
            .graph
            .index
            .get(&id)
            .copied()
            .unwrap_or_default()
    }

    fn route(&mut self, root: PoolId, seed: u64, decision: &mut Decision) {
        let pools = &self.policy.pools;
        let reachable = reachable(pools, &self.policy.graph.index, [root], true);
        for i in &reachable {
            for member in &pools[*i].members {
                if let Target::Account(id) = member.target {
                    let reasons = self.reasons(id);
                    self.excluded.insert(id, reasons);
                }
            }
        }
        for i in &self.policy.graph.order {
            if reachable.contains(i) {
                self.summaries[*i] = self.summarize(&pools[*i]);
            }
        }
        let mut random = SplitMix64(seed);
        let mut walk = Walk {
            explore: !self.is_urgent() && random.below(100) < EXPLORATION_PERCENT,
            random,
            ..Walk::default()
        };
        self.expand(self.pool_index(root), None, &mut walk);

        for (account, reasons) in &mut self.excluded {
            if reasons.is_empty() && !walk.accounts.contains(account) {
                reasons.push(ExclusionReason::FallbackNotOpen);
            }
        }
        let ready = self
            .excluded
            .iter()
            .filter_map(|(id, reasons)| self.ready_at(*id, reasons));
        let retry_at = ready.min();
        decision.exclusions = std::mem::take(&mut self.excluded)
            .into_iter()
            .filter(|(_, reasons)| !reasons.is_empty())
            .map(|(account, reasons)| Exclusion { account, reasons })
            .collect();
        decision.scores = walk.scores;
        decision.exploration = walk.exploration;
        let mut steps = walk.steps.into_iter();
        decision.route = match steps.next() {
            Some(selected) => {
                walk.cursors.retain(|pool, _| selected.pools.contains(pool));
                decision.cursors = walk.cursors;
                if let Some(account) = self.snapshot.accounts.get(&selected.account) {
                    let batch = self.batch(account).recipients as usize;
                    decision.recipients.truncate(batch);
                }
                Route::Send {
                    selected,
                    fallbacks: steps.collect(),
                }
            }
            None => Route::Unavailable { retry_at },
        };
    }

    fn reasons(&self, id: AccountId) -> Vec<ExclusionReason> {
        use ExclusionReason as Reason;
        let Some(account) = self.snapshot.accounts.get(&id) else {
            return vec![Reason::AccountNotEnabled];
        };
        let request = self.request;
        let live = account.kind == AccountKind::Live;
        let workspace = request.tenant.workspace;
        let sender_ok = may_send_as(
            &account.senders,
            workspace,
            &request.sender,
            &request.authors,
        ) && (request.sender != EnvelopeSender::Null
            || account.features.contains(&Feature::NullSender));
        let lacks =
            |feature| request.needs.contains(&feature) && !account.features.contains(&feature);
        let checks = [
            (!account.state.takes_new_mail(), Reason::AccountNotEnabled),
            (
                !account.workspaces.contains(&request.tenant.workspace),
                Reason::TenantNotAllowed,
            ),
            // A capture target does not send as anybody.
            (live && !sender_ok, Reason::SenderNotVerified),
            (lacks(Feature::RawMime), Reason::NeedsRawMime),
            (lacks(Feature::EightBitMime), Reason::NeedsEightBitMime),
            (
                account.hidden == HiddenRecipients::Refused && !self.header_names_batch(account),
                Reason::NeedsHiddenRecipients,
            ),
            (
                !request.files.iter().all(|file| account.files.take(file)),
                Reason::NeedsAttachments,
            ),
            (
                account.max_size.is_some_and(|max| request.size > max),
                Reason::MessageTooLarge,
            ),
            (
                !account.classes.contains(&request.class),
                Reason::ClassNotAllowed,
            ),
            (account.breaker == BreakerState::Open, Reason::BreakerOpen),
            (account.free_permits == 0, Reason::NoWorkerPermit),
            (
                self.full_limits(account).any(|l| l.terms().is_none()),
                Reason::QuotaExhausted,
            ),
            (
                self.full_limits(account).any(|l| l.terms().is_some()),
                Reason::BudgetReached,
            ),
            (self.failure(id).is_some(), Reason::AlreadyTried),
            (
                !live && request.tenant.environment == Environment::Production,
                Reason::CaptureOnly,
            ),
        ];
        checks
            .into_iter()
            .filter(|(applies, _)| *applies)
            .map(|(_, reason)| reason)
            .collect()
    }

    /// What the account would carry in the next attempt.
    fn batch(&self, account: &AccountSnapshot) -> Load {
        let count = self.first_batch(account).len();
        Load {
            recipients: u32::try_from(count).unwrap_or(u32::MAX),
            bytes: self.request.size,
            price: account.cost,
        }
    }

    fn first_batch(&self, account: &AccountSnapshot) -> &[usize] {
        let max = account.max_recipients.map_or(u32::MAX, NonZeroU32::get);
        let batch = &self.group[..self.group.len().min(max as usize)];
        let is_named = |position: &usize| self.request.named.contains(self.recipient(*position));
        // Together, each of them would learn of the others.
        let is_alone = account.hidden == HiddenRecipients::NotAlone && !batch.iter().any(is_named);
        &batch[..batch.len().min(if is_alone { 1 } else { usize::MAX })]
    }

    fn recipient(&self, position: usize) -> &EmailAddress {
        &self.request.recipients.as_slice()[position]
    }

    /// Whether the header names exactly those to whom the account would send now.
    fn header_names_batch(&self, account: &AccountSnapshot) -> bool {
        let batch = self.first_batch(account).iter();
        let batch: BTreeSet<_> = batch.map(|position| self.recipient(*position)).collect();
        batch == self.request.named.iter().collect()
    }

    fn full_limits(&self, account: &'a AccountSnapshot) -> impl Iterator<Item = &'a Limit> {
        let load = self.batch(account);
        account
            .limits
            .iter()
            .filter(move |l| {
                let amount = l.limit.demand(load, account.charging);
                l.limit.stops(self.request.class) && !l.limit.fits(amount, l.usage)
            })
            .map(|l| &l.limit)
    }

    /// The latest failure of this account in this job, while it still counts.
    fn failure(&self, id: AccountId) -> Option<&'a PastAttempt> {
        self.request
            .attempts
            .iter()
            .rev()
            .find(|a| a.account == id && a.outcome != AttemptOutcome::Accepted)
            .filter(|a| self.previous == Some(id) || self.snapshot.now < self.cooled_at(a))
    }

    fn cooled_at(&self, attempt: &PastAttempt) -> Timestamp {
        attempt
            .finished_at
            .plus(seconds(self.policy.limits.cooldown_seconds))
    }

    fn ready_at(&self, id: AccountId, reasons: &[ExclusionReason]) -> Option<Timestamp> {
        let account = self.snapshot.accounts.get(&id)?;
        let now = self.snapshot.now;
        let mut ready = None;
        for reason in reasons {
            let at = match reason {
                ExclusionReason::AlreadyTried => self.cooled_at(self.failure(id)?).max(now),
                ExclusionReason::QuotaExhausted | ExclusionReason::BudgetReached => {
                    let mut latest = now;
                    for limit in self.full_limits(account) {
                        if limit.demand(self.batch(account), account.charging) > limit.cap() {
                            return None;
                        }
                        latest = latest.max(limit.period().window(now).ok()?.next_reset());
                    }
                    latest
                }
                _ => return None,
            };
            ready = ready.max(Some(at));
        }
        ready
    }

    /// What an attempt on an excluded account would have ended in. Empty when the account is
    /// refused for who sends or what is sent, because no fallback may get around that.
    fn outages(&self, id: AccountId) -> BTreeSet<AttemptOutcome> {
        use ExclusionReason as Reason;
        let mut outages = BTreeSet::new();
        for reason in self.excluded.get(&id).into_iter().flatten() {
            outages.insert(match reason {
                Reason::TenantNotAllowed
                | Reason::SenderNotVerified
                | Reason::ClassNotAllowed
                | Reason::CaptureOnly => return BTreeSet::new(),
                Reason::QuotaExhausted | Reason::BudgetReached => AttemptOutcome::QuotaExhausted,
                Reason::AlreadyTried => self
                    .failure(id)
                    .map_or(AttemptOutcome::PreSubmissionFailure, |attempt| {
                        attempt.outcome
                    }),
                Reason::AccountNotEnabled
                | Reason::NeedsRawMime
                | Reason::NeedsEightBitMime
                | Reason::NeedsHiddenRecipients
                | Reason::NeedsAttachments
                | Reason::MessageTooLarge
                | Reason::BreakerOpen
                | Reason::NoWorkerPermit
                | Reason::FallbackNotOpen => AttemptOutcome::PreSubmissionFailure,
            });
        }
        outages
    }

    fn summarize(&self, pool: &Pool) -> Summary {
        let mut summary = Summary::default();
        for member in &pool.members {
            match member.target {
                Target::Account(id) => {
                    summary.outages.append(&mut self.outages(id));
                    if self.usable(member) {
                        summary.accounts.insert(id);
                    }
                }
                Target::Pool(id) => {
                    let child = &self.summaries[self.pool_index(id)];
                    summary.outages.extend(&child.outages);
                    summary.accounts.extend(&child.accounts);
                }
            }
        }
        summary.members_usable = !summary.accounts.is_empty();
        if summary.members_usable {
            let prices = pool
                .members
                .iter()
                .filter(|m| self.usable(m))
                .map(|m| self.price(m));
            summary.cost = prices.reduce(Price::or_dearer).unwrap_or_default();
            summary.explorable = summary.accounts.iter().all(|id| self.may_explore(*id))
                || pool.strategy.reads_measurements()
                    && pool
                        .members
                        .iter()
                        .any(|m| self.usable(m) && self.explorable(m));
        } else if let Some(open) = pool.fallback.iter().find(|f| self.opens(f, &summary)) {
            let target = &self.summaries[self.pool_index(open.pool)];
            summary.accounts.clone_from(&target.accounts);
            summary.cost = target.cost;
            summary.explorable = target.explorable;
        }
        summary
    }

    fn is_urgent(&self) -> bool {
        self.request.class.is_urgent()
    }

    fn is_measured(&self, id: AccountId) -> bool {
        let account = self.snapshot.accounts.get(&id);
        self.measure(account.and_then(|a| a.metrics).into_iter())
            .is_ok()
    }

    fn may_explore(&self, id: AccountId) -> bool {
        let account = self.snapshot.accounts.get(&id);
        account.is_some_and(|a| a.health != AccountHealth::Unhealthy) && !self.is_measured(id)
    }

    fn explorable(&self, member: &Member) -> bool {
        match member.target {
            Target::Account(id) => self.may_explore(id),
            Target::Pool(id) => self.summaries[self.pool_index(id)].explorable,
        }
    }

    /// True for a pool with at least one usable measured account.
    fn has_measured(&self, member: &Member) -> bool {
        match member.target {
            Target::Account(id) => self.is_measured(id),
            Target::Pool(id) => {
                let accounts = &self.summaries[self.pool_index(id)].accounts;
                accounts.iter().any(|id| self.is_measured(*id))
            }
        }
    }

    fn usable(&self, member: &Member) -> bool {
        match member.target {
            Target::Account(id) => self.excluded.get(&id).is_some_and(Vec::is_empty),
            Target::Pool(id) => !self.summaries[self.pool_index(id)].accounts.is_empty(),
        }
    }

    /// While members are usable a fallback is only listed as a later step.
    fn opens(&self, fallback: &Fallback, from: &Summary) -> bool {
        !self.summaries[self.pool_index(fallback.pool)]
            .accounts
            .is_empty()
            && (from.members_usable || !fallback.on.is_disjoint(&from.outages))
    }

    /// Lists accounts in the order they would be tried. A pool met again adds nothing new.
    fn expand(&self, i: usize, on: Option<&BTreeSet<AttemptOutcome>>, walk: &mut Walk) {
        if !walk.pools.insert(i) {
            return;
        }
        let pool = &self.policy.pools[i];
        let summary = &self.summaries[i];
        walk.path.push(pool.id);
        if summary.members_usable {
            for ranked in self.rank(pool, walk) {
                match ranked.member.target {
                    Target::Account(account) => {
                        if walk.accounts.insert(account) {
                            walk.steps.push(Step {
                                account,
                                pools: walk.path.clone(),
                                on: on.cloned(),
                            });
                        }
                    }
                    Target::Pool(id) => self.expand(self.pool_index(id), on, walk),
                }
            }
        }
        for fallback in pool.fallback.iter().filter(|f| self.opens(f, summary)) {
            self.expand(self.pool_index(fallback.pool), Some(&fallback.on), walk);
        }
        walk.path.pop();
    }

    fn rank(&self, pool: &'a Pool, walk: &mut Walk) -> Vec<Ranked<'a>> {
        let members: Vec<&Member> = pool.members.iter().filter(|m| self.usable(m)).collect();
        let stats: Vec<Stats> = members
            .iter()
            .map(|member| match member.target {
                Target::Account(id) => self.stats(&BTreeSet::from([id])),
                Target::Pool(id) => self.stats(&self.summaries[self.pool_index(id)].accounts),
            })
            .collect();
        let exact = |key: i64, value: i64| (key, Some(value), ScoreBasis::Exact);
        let keys: Vec<(i64, Option<i64>, ScoreBasis)> = match pool.strategy {
            Strategy::Priority => members
                .iter()
                .map(|m| exact(i64::from(m.priority), i64::from(m.priority)))
                .collect(),
            Strategy::RoundRobin => {
                let position = |target| pool.members.iter().position(|m| m.target == target);
                let next = match self.cursors.get(&pool.id) {
                    Some(Cursor::RoundRobin { last }) => position(*last).map_or(0, |i| i + 1),
                    _ => 0,
                };
                let count = pool.members.len();
                let turn = |m: &&Member| {
                    let turns = (position(m.target).unwrap_or(0) + count - next) % count;
                    (turns as i64, None, ScoreBasis::Exact)
                };
                members.iter().map(turn).collect()
            }
            Strategy::WeightedRoundRobin => {
                let shares = self.shares(pool);
                let key = |m: &&Member| match (m.weight, shares.get(&m.target)) {
                    (1.., Some(share)) => {
                        let current = share.current + i64::from(m.weight);
                        exact(-current, current)
                    }
                    _ => exact(i64::MAX, 0),
                };
                members.iter().map(key).collect()
            }
            Strategy::Random => draw(&vec![1; members.len()], &mut walk.random),
            Strategy::WeightedRandom => {
                let weights: Vec<u16> = members.iter().map(|m| m.weight).collect();
                draw(&weights, &mut walk.random)
            }
            Strategy::LeastUsed => stats.iter().map(|s| exact(s.uses, s.uses)).collect(),
            Strategy::LeastActive => stats.iter().map(|s| exact(s.active, s.active)).collect(),
            Strategy::MostRemainingQuota => stats
                .iter()
                .map(|s| exact(-s.quota_ppm, s.quota_ppm))
                .collect(),
            Strategy::LowestLatency => estimate(&stats, |m| m.latency_millis)
                .into_iter()
                .map(|(value, basis)| (value.unwrap_or(0), value, basis))
                .collect(),
            Strategy::HighestSuccessRate => estimate(&stats, |m| m.success_ppm)
                .into_iter()
                .map(|(value, basis)| (-value.unwrap_or(0), value, basis))
                .collect(),
            Strategy::CostBased => by_cost(
                &members
                    .iter()
                    .map(|m| Some(self.price(m)))
                    .collect::<Vec<_>>(),
            ),
            Strategy::FreeTierFirst => {
                let price = |(m, s): (&&Member, &Stats)| (!s.free).then(|| self.price(m));
                by_cost(&members.iter().zip(&stats).map(price).collect::<Vec<_>>())
            }
            Strategy::Adaptive => adaptive(&stats),
        };
        let mut ranked: Vec<Ranked<'a>> = members
            .into_iter()
            .zip(&stats)
            .zip(keys)
            .map(|((member, stats), (key, value, basis))| Ranked {
                member,
                uses: stats.uses,
                key,
                value,
                basis,
            })
            .collect();
        let measured_first = self.is_urgent() && pool.strategy.reads_measurements();
        ranked.sort_by_cached_key(|r| {
            let last = measured_first && !self.has_measured(r.member);
            (last, r.key, r.member.priority, r.uses, r.member.target)
        });

        walk.scores.push(PoolScores {
            pool: pool.id,
            strategy: pool.strategy,
            members: ranked
                .iter()
                .map(|r| MemberScore {
                    target: r.member.target,
                    value: r.value,
                    basis: r.basis,
                })
                .collect(),
        });
        if let Some(cursor) = self.advance(pool, &ranked) {
            walk.cursors.insert(pool.id, cursor);
        }
        // Only the selection explores; the steps after it stay in order of merit.
        if walk.explore && walk.steps.is_empty() && pool.strategy.reads_measurements() {
            let unmeasured: Vec<usize> = (0..ranked.len())
                .filter(|i| self.explorable(ranked[*i].member))
                .collect();
            let draw = walk.random.below(unmeasured.len() as u64) as usize;
            if let Some(&picked) = unmeasured.get(draw).filter(|i| **i > 0) {
                ranked[..=picked].rotate_right(1);
                walk.exploration.get_or_insert(pool.id);
            }
        }
        ranked
    }

    /// The stored shares, or zeros when members or weights changed or the state is implausible.
    fn shares(&self, pool: &Pool) -> BTreeMap<Target, Share> {
        let fresh: BTreeMap<_, _> = pool
            .members
            .iter()
            .map(|m| {
                (
                    m.target,
                    Share {
                        weight: m.weight,
                        current: 0,
                    },
                )
            })
            .collect();
        let bound = (MAX_MEMBERS * MAX_MEMBERS) as i64 * i64::from(u16::MAX);
        match self.cursors.get(&pool.id) {
            Some(Cursor::Weighted { shares })
                if shares.len() == fresh.len()
                    && shares.iter().all(|(target, share)| {
                        fresh.get(target).is_some_and(|f| f.weight == share.weight)
                            && (-bound..=bound).contains(&share.current)
                    }) =>
            {
                shares.clone()
            }
            _ => fresh,
        }
    }

    /// The pool's cursor once the best-ranked member has been used.
    fn advance(&self, pool: &Pool, ranked: &[Ranked<'_>]) -> Option<Cursor> {
        let winner = ranked.first()?.member;
        match pool.strategy {
            Strategy::RoundRobin => Some(Cursor::RoundRobin {
                last: winner.target,
            }),
            Strategy::WeightedRoundRobin if winner.weight > 0 => {
                let mut shares = self.shares(pool);
                let mut total = 0;
                for r in ranked {
                    let weight = i64::from(r.member.weight);
                    total += weight;
                    if let Some(share) = shares.get_mut(&r.member.target) {
                        share.current += weight;
                    }
                }
                shares.get_mut(&winner.target)?.current -= total;
                Some(Cursor::Weighted { shares })
            }
            _ => None,
        }
    }

    /// Units the vendor charges for all recipients, one message per batch.
    fn charged_units(&self, account: &AccountSnapshot) -> u64 {
        let recipients = u32::try_from(self.group.len()).unwrap_or(u32::MAX).max(1);
        u64::from(match account.charging.basis {
            ChargeBasis::PerMessage => recipients.div_ceil(self.batch(account).recipients.max(1)),
            ChargeBasis::PerRecipient => recipients,
        })
    }

    /// The free allowance covers the next batch.
    fn is_free(&self, account: &AccountSnapshot) -> bool {
        let units = match account.charging.basis {
            ChargeBasis::PerMessage => 1,
            ChargeBasis::PerRecipient => self.batch(account).recipients.max(1),
        };
        account.free_allowance >= u64::from(units)
    }

    fn account_price(&self, id: AccountId, listed: Option<Cost>) -> Price {
        let Some(account) = self.snapshot.accounts.get(&id) else {
            return Price::Unknown;
        };
        listed.or(account.cost).map_or(Price::Unknown, |cost| {
            let units = self.charged_units(account);
            Price::Known(Cost {
                micros: cost.micros.saturating_mul(units),
                ..cost
            })
        })
    }

    fn price(&self, member: &Member) -> Price {
        match (member.target, member.cost) {
            (Target::Account(id), listed) => self.account_price(id, listed),
            (Target::Pool(id), None) => self.summaries[self.pool_index(id)].cost,
            (Target::Pool(id), listed) => {
                let accounts = &self.summaries[self.pool_index(id)].accounts;
                let prices = accounts
                    .iter()
                    .map(|account| self.account_price(*account, listed));
                prices.reduce(Price::or_dearer).unwrap_or_default()
            }
        }
    }

    fn stats(&self, ids: &BTreeSet<AccountId>) -> Stats {
        let accounts = || ids.iter().filter_map(|id| self.snapshot.accounts.get(id));
        let sum = |figure: fn(&AccountSnapshot) -> u64| {
            let total = accounts().map(figure).fold(0, u64::saturating_add);
            i64::try_from(total).unwrap_or(i64::MAX)
        };
        let active = sum(|a| u64::from(a.active));
        let permits = active + sum(|a| u64::from(a.free_permits));
        let quota: i64 = accounts().map(free_quota_ppm).sum();
        let health = accounts()
            .map(|a| match (a.health, a.breaker) {
                (AccountHealth::Healthy, BreakerState::HalfOpen) => AccountHealth::Degraded,
                (health, _) => health,
            })
            .min();
        Stats {
            uses: sum(|a| a.recent_uses),
            active,
            quota_ppm: quota / (accounts().count().max(1) as i64),
            headroom_ppm: if permits == 0 {
                0
            } else {
                (permits - active) * PPM / permits
            },
            health_ppm: match health {
                Some(AccountHealth::Healthy) => PPM,
                Some(AccountHealth::Degraded) => PPM / 2,
                Some(AccountHealth::Unhealthy) | None => 0,
            },
            health,
            free: accounts().any(|a| self.is_free(a)),
            measured: self.measure(accounts().filter_map(|a| a.metrics)),
        }
    }

    /// Adds up fresh measurements; latency is averaged by attempts.
    fn measure(&self, metrics: impl Iterator<Item = Metrics>) -> Result<Measured, ScoreBasis> {
        let sampling = self.policy.sampling;
        let mut missing = ScoreBasis::NoData;
        let (mut attempts, mut accepted, mut latency) = (0_u64, 0_u64, 0_u128);
        for m in metrics {
            if self.snapshot.now.since(m.measured_at) > seconds(sampling.max_age_seconds) {
                missing = ScoreBasis::Stale;
                continue;
            }
            attempts += u64::from(m.attempts);
            accepted += u64::from(m.accepted);
            latency += u128::from(m.latency_millis) * u128::from(m.attempts);
        }
        if attempts == 0 {
            return Err(missing);
        }
        if attempts < u64::from(sampling.min_attempts) {
            return Err(ScoreBasis::SmallSample);
        }
        Ok(Measured {
            success_ppm: (u128::from(accepted) * PPM as u128 / u128::from(attempts)) as i64,
            latency_millis: (latency / u128::from(attempts)) as i64,
        })
    }

    /// Facts for the accounts and pools that rules ask about. A pool stands for all accounts below
    /// its members, whether usable or not.
    fn target_facts(&self) -> BTreeMap<Target, TargetFacts> {
        let mut facts = BTreeMap::new();
        for rule in self.policy.rules.rules() {
            rule.when.targets("", &mut |_, target| {
                facts
                    .entry(target)
                    .or_insert_with(|| self.facts_about(target));
            });
        }
        facts
    }

    fn facts_about(&self, target: Target) -> TargetFacts {
        let mut accounts: BTreeSet<AccountId> = match target {
            Target::Account(id) => BTreeSet::from([id]),
            Target::Pool(id) => {
                let pools = &self.policy.pools;
                reachable(pools, &self.policy.graph.index, [id], false)
                    .into_iter()
                    .flat_map(|i| &pools[i].members)
                    .filter_map(|m| match m.target {
                        Target::Account(id) => Some(id),
                        Target::Pool(_) => None,
                    })
                    .collect()
            }
        };
        accounts.retain(|id| self.snapshot.accounts.contains_key(id));
        if accounts.is_empty() {
            return TargetFacts::default();
        }
        let stats = self.stats(&accounts);
        let prices = accounts.iter().map(|id| self.account_price(*id, None));
        TargetFacts {
            remaining_quota_ppm: u32::try_from(stats.quota_ppm).ok(),
            health: stats.health,
            latency_millis: stats
                .measured
                .ok()
                .and_then(|m| u32::try_from(m.latency_millis).ok()),
            cost: match prices.reduce(Price::or_dearer) {
                Some(Price::Known(cost)) => Some(cost),
                _ => None,
            },
        }
    }
}

/// Free share of the tightest vendor-side limit. The tenant's own limits are the same on every
/// account, so they would only hide the difference.
fn free_quota_ppm(account: &AccountSnapshot) -> i64 {
    account
        .limits
        .iter()
        .filter(|l| l.limit.follows_vendor())
        .map(|l| {
            let left = u128::from(l.limit.remaining(l.usage));
            (left * PPM as u128 / u128::from(l.limit.cap())) as i64
        })
        .min()
        .unwrap_or(PPM)
}

/// Draws members one by one without putting them back. Weight 0 goes last.
fn draw(weights: &[u16], random: &mut SplitMix64) -> Vec<(i64, Option<i64>, ScoreBasis)> {
    let mut keys = vec![(i64::MAX, None, ScoreBasis::Exact); weights.len()];
    let mut left: Vec<usize> = (0..weights.len()).filter(|i| weights[*i] > 0).collect();
    let mut turn = 0;
    while !left.is_empty() {
        let total = left.iter().map(|i| u64::from(weights[*i])).sum();
        let mut ticket = random.below(total);
        let picked = left.iter().position(|i| {
            let weight = u64::from(weights[*i]);
            let hit = ticket < weight;
            ticket = ticket.saturating_sub(weight);
            hit
        });
        keys[left.remove(picked.unwrap_or(0))].0 = turn;
        turn += 1;
    }
    keys
}

/// Each member's figure, with the median standing in where there is none.
fn estimate(stats: &[Stats], figure: fn(Measured) -> i64) -> Vec<(Option<i64>, ScoreBasis)> {
    let mut known: Vec<i64> = stats
        .iter()
        .filter_map(|s| s.measured.ok())
        .map(figure)
        .collect();
    known.sort_unstable();
    let middle = known.len() / 2;
    let median = known.get(middle).map(|high| {
        if known.len() % 2 == 1 {
            *high
        } else {
            i64::midpoint(known[middle - 1], *high)
        }
    });
    stats
        .iter()
        .map(|s| match s.measured {
            Ok(measured) => (Some(figure(measured)), ScoreBasis::Measured),
            Err(reason) => (median, reason),
        })
        .collect()
}

/// `None` is free of charge and comes first.
fn by_cost(prices: &[Option<Price>]) -> Vec<(i64, Option<i64>, ScoreBasis)> {
    let mut currencies = prices.iter().flatten().filter_map(|price| match price {
        Price::Known(cost) => Some(cost.currency),
        Price::Unknown | Price::Mixed => None,
    });
    let first = currencies.next();
    let mixed =
        currencies.any(|currency| Some(currency) != first) || prices.contains(&Some(Price::Mixed));
    prices
        .iter()
        .map(|price| match price {
            None => (-1, Some(0), ScoreBasis::Exact),
            Some(_) if mixed => (0, None, ScoreBasis::MixedCurrencies),
            Some(Price::Known(cost)) => {
                let micros = i64::try_from(cost.micros).unwrap_or(i64::MAX - 1);
                (micros, Some(micros), ScoreBasis::Exact)
            }
            Some(_) => (i64::MAX, None, ScoreBasis::UnknownCost),
        })
        .collect()
}

/// See [`Strategy::Adaptive`]. When no member has measurements, success and speed count in full
/// for all of them.
fn adaptive(stats: &[Stats]) -> Vec<(i64, Option<i64>, ScoreBasis)> {
    let success = estimate(stats, |m| m.success_ppm);
    let latency = estimate(stats, |m| m.latency_millis.max(1));
    let fastest = latency.iter().filter_map(|(value, _)| *value).min();
    stats
        .iter()
        .zip(success)
        .zip(latency)
        .map(|((s, (success, basis)), (latency, _))| {
            let speed = match (fastest, latency) {
                (Some(fastest), Some(own)) => fastest * PPM / own,
                _ => PPM,
            };
            let parts =
                40 * success.unwrap_or(PPM) + 20 * speed + 20 * s.quota_ppm + 20 * s.headroom_ppm;
            let score = parts / 100 * s.health_ppm / PPM;
            (-score, Some(score), basis)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::{prelude::*, strategy::Strategy as Generator};
    use serde_json::json;

    use super::{Strategy, *};
    use crate::{
        id::{LimitId, ProjectId},
        quota::{Charge, LimitOwner, Period, Unit},
    };

    const EPOCH: Timestamp = Timestamp::from_micros(0);
    const NOW: Timestamp = Timestamp::from_micros(1_780_000_000_000_000);

    use AttemptOutcome as Outcome;
    use ExclusionReason as Reason;

    fn acc(n: u8) -> AccountId {
        AccountId::new(EPOCH, [n; 10])
    }

    fn pol(n: u8) -> PoolId {
        PoolId::new(EPOCH, [n; 10])
    }

    fn workspace(n: u8) -> WorkspaceId {
        WorkspaceId::new(EPOCH, [n; 10])
    }

    fn a(n: u8) -> Member {
        Member {
            target: Target::Account(acc(n)),
            weight: 1,
            priority: 0,
            cost: None,
        }
    }

    fn p(n: u8) -> Member {
        Member {
            target: Target::Pool(pol(n)),
            ..a(0)
        }
    }

    fn weighted(weight: u16, member: Member) -> Member {
        Member { weight, ..member }
    }

    fn ranked(priority: u16, member: Member) -> Member {
        Member { priority, ..member }
    }

    fn pool(n: u8, strategy: Strategy, members: Vec<Member>) -> Pool {
        Pool {
            id: pol(n),
            name: format!("pool {n}").try_into().unwrap(),
            strategy,
            members,
            fallback: Vec::new(),
        }
    }

    fn falling_back(pool: Pool, to: u8, on: &[Outcome]) -> Pool {
        let mut pool = pool;
        pool.fallback.push(Fallback {
            pool: pol(to),
            on: on.iter().copied().collect(),
        });
        pool
    }

    /// The first pool is the default target.
    fn draft(pools: Vec<Pool>) -> PolicyDraft {
        PolicyDraft {
            id: PolicyId::new(EPOCH, [1; 10]),
            version: NonZeroU32::new(7).unwrap(),
            rules: Vec::new(),
            default: Action::UsePool(pools[0].id),
            pools,
            limits: AttemptLimits {
                max_attempts: NonZeroU32::new(5),
                max_elapsed_seconds: NonZeroU32::new(3600),
                cooldown_seconds: 60,
            },
            sampling: Sampling::default(),
        }
    }

    fn policy(pools: Vec<Pool>) -> Policy {
        draft(pools).try_into().unwrap()
    }

    fn rule(when: serde_json::Value, action: Action) -> Rule {
        serde_json::from_value(json!({"name": "rule", "when": when, "action": action})).unwrap()
    }

    fn request() -> Request {
        Request {
            tenant: TenantScope {
                workspace: workspace(1),
                project: ProjectId::new(EPOCH, [1; 10]),
                environment: Environment::Production,
            },
            credential: None,
            class: MessageClass::Transactional,
            sender: "billing@shop.example".to_owned().try_into().unwrap(),
            authors: vec!["billing@shop.example".parse().unwrap()],
            recipients: to(&["one@mail.example"]),
            message_recipients: 1,
            size: 1000,
            needs: BTreeSet::new(),
            named: vec!["one@mail.example".parse().unwrap()],
            files: Vec::new(),
            attempts: Vec::new(),
        }
    }

    fn to(addresses: &[&str]) -> Recipients {
        let addresses: Vec<_> = addresses.iter().map(|a| a.parse().unwrap()).collect();
        addresses.try_into().unwrap()
    }

    fn identity(pattern: &str, owner: Option<u8>) -> AccountIdentity {
        AccountIdentity {
            pattern: pattern.parse().unwrap(),
            workspaces: owner.map(|n| BTreeSet::from([workspace(n)])),
        }
    }

    #[test]
    fn a_workspace_sends_only_as_its_own_senders() {
        let own = [
            identity("@a.example", Some(1)),
            identity("@b.example", Some(2)),
        ];
        let mail = |text: &str| text.parse::<EmailAddress>().unwrap();
        let may = |n, envelope: &str, visible: &[&str]| {
            let envelope = EnvelopeSender::Mailbox(mail(envelope));
            let visible: Vec<_> = visible.iter().map(|text| mail(text)).collect();
            may_send_as(&own, workspace(n), &envelope, &visible)
        };
        assert!(may(1, "x@a.example", &["y@a.example"]));
        assert!(!may(2, "x@a.example", &[]));
        assert!(!may(2, "x@b.example", &["y@b.example", "x@a.example"]));
        let null = |visible: &str| {
            may_send_as(&own, workspace(1), &EnvelopeSender::Null, &[mail(visible)])
        };
        assert!(null("x@a.example") && !null("x@b.example"));
    }

    fn account() -> AccountSnapshot {
        AccountSnapshot {
            kind: AccountKind::Live,
            state: AccountState::Enabled,
            health: AccountHealth::Healthy,
            breaker: BreakerState::Closed,
            workspaces: BTreeSet::from([workspace(1)]),
            senders: vec![identity("@shop.example", None)],
            classes: MessageClass::ALL.iter().copied().collect(),
            features: BTreeSet::new(),
            max_size: None,
            max_recipients: None,
            hidden: HiddenRecipients::Taken,
            files: FileRules::ANY,
            charging: ChargingRule {
                basis: ChargeBasis::PerRecipient,
                rejected: Charge::Free,
                failed: Charge::Free,
            },
            limits: Vec::new(),
            free_permits: 10,
            active: 0,
            recent_uses: 0,
            metrics: None,
            cost: None,
            free_allowance: 0,
        }
    }

    fn snapshot(accounts: impl IntoIterator<Item = u8>) -> Snapshot {
        Snapshot {
            now: NOW,
            accounts: accounts.into_iter().map(|n| (acc(n), account())).collect(),
        }
    }

    impl Snapshot {
        fn with(mut self, n: u8, change: impl FnOnce(&mut AccountSnapshot)) -> Self {
            change(self.accounts.get_mut(&acc(n)).unwrap());
            self
        }
    }

    fn limited(cap: u64, consumed: u64) -> LimitUsage {
        let id = LimitId::new(EPOCH, [1; 10]);
        let owner = LimitOwner::Account(acc(1));
        LimitUsage {
            limit: Limit::new(id, owner, Unit::Messages, cap, Period::Hour).unwrap(),
            usage: Usage {
                consumed,
                ..Usage::default()
            },
        }
    }

    fn metrics(attempts: u32, accepted: u32, latency: u32, age_seconds: i64) -> Option<Metrics> {
        let measured_at = Timestamp::from_micros(NOW.as_micros() - age_seconds * 1_000_000);
        Some(Metrics::new(attempts, accepted, latency, measured_at).unwrap())
    }

    fn cost(micros: u64, currency: &str) -> Option<Cost> {
        Some(Cost {
            micros,
            currency: currency.parse().unwrap(),
        })
    }

    fn failed(n: u8, outcome: Outcome, seconds_ago: i64) -> PastAttempt {
        let at = Timestamp::from_micros(NOW.as_micros() - seconds_ago * 1_000_000);
        PastAttempt {
            account: acc(n),
            outcome,
            started_at: at,
            finished_at: at,
        }
    }

    fn pick(policy: &Policy, snapshot: &Snapshot) -> Option<AccountId> {
        evaluate(policy, &request(), snapshot, &Cursors::new(), 1).selected()
    }

    /// Sends `count` messages, storing cursors and uses as dispatch does.
    fn dispatch(policy: &Policy, snapshot: &mut Snapshot, count: usize) -> Vec<AccountId> {
        let mut cursors = Cursors::new();
        (0..count)
            .map(|seed| {
                let decision = evaluate(policy, &request(), snapshot, &cursors, seed as u64);
                cursors.extend(decision.cursors.clone());
                let selected = decision.selected().unwrap();
                snapshot.accounts.get_mut(&selected).unwrap().recent_uses += 1;
                selected
            })
            .collect()
    }

    fn tally(selected: &[AccountId]) -> BTreeMap<AccountId, usize> {
        let mut counts = BTreeMap::new();
        for id in selected {
            *counts.entry(*id).or_default() += 1;
        }
        counts
    }

    fn exclusions(decision: &Decision) -> Vec<(AccountId, Vec<Reason>)> {
        decision
            .exclusions
            .iter()
            .map(|e| (e.account, e.reasons.clone()))
            .collect()
    }

    fn accounts(steps: &[Step]) -> Vec<AccountId> {
        steps.iter().map(|s| s.account).collect()
    }

    /// Priority over Google (round robin), Brevo (weighted) and Resend (least used).
    fn provider_policy() -> Policy {
        let google = (11..=15).map(a).collect();
        let brevo = vec![weighted(3, a(21)), weighted(1, a(22))];
        policy(vec![
            pool(
                1,
                Strategy::Priority,
                vec![ranked(1, p(2)), ranked(2, p(3)), ranked(3, p(4))],
            ),
            pool(2, Strategy::RoundRobin, google),
            pool(3, Strategy::WeightedRoundRobin, brevo),
            pool(4, Strategy::LeastUsed, vec![a(31), a(32)]),
        ])
    }

    #[test]
    fn providers_by_priority_with_a_strategy_of_their_own() {
        let policy = provider_policy();
        let mut all = snapshot([11, 12, 13, 14, 15, 21, 22, 31, 32]);
        all.accounts.get_mut(&acc(31)).unwrap().recent_uses = 5;

        let google = dispatch(&policy, &mut all, 10);
        let turn: Vec<_> = (11..=15).map(acc).collect();
        assert_eq!(google, [turn.clone(), turn].concat());

        let decision = evaluate(&policy, &request(), &all, &Cursors::new(), 0);
        let Route::Send {
            selected,
            fallbacks,
        } = &decision.route
        else {
            panic!()
        };
        assert_eq!(selected.pools, [pol(1), pol(2)]);
        // The weighted pool was ranked for the fallbacks but not used, so its rotation stays.
        assert_eq!(decision.scores.len(), 4);
        assert!(decision.cursors.keys().eq(&[pol(2)]));
        assert_eq!(
            accounts(fallbacks),
            [12, 13, 14, 15, 21, 22, 32, 31].map(acc)
        );

        for n in 11..=15 {
            all.accounts.get_mut(&acc(n)).unwrap().breaker = BreakerState::Open;
        }
        let brevo = dispatch(&policy, &mut all, 8);
        assert_eq!(tally(&brevo), BTreeMap::from([(acc(21), 6), (acc(22), 2)]));

        for n in 21..=22 {
            all.accounts.get_mut(&acc(n)).unwrap().state = AccountState::Draining;
        }
        // 32 catches up with the five earlier uses of 31, then they alternate.
        let resend = dispatch(&policy, &mut all, 9);
        assert_eq!(tally(&resend), BTreeMap::from([(acc(31), 2), (acc(32), 7)]));
    }

    #[test]
    fn weighted_round_robin_is_smooth() {
        let policy = policy(vec![pool(
            1,
            Strategy::WeightedRoundRobin,
            vec![weighted(5, a(1)), weighted(1, a(2)), weighted(1, a(3))],
        )]);
        let order = dispatch(&policy, &mut snapshot([1, 2, 3]), 7);
        assert_eq!(order, [1, 1, 2, 1, 3, 1, 1].map(acc));
    }

    #[test]
    fn a_changed_weight_or_damaged_state_restarts_the_rotation() {
        let members = |weight| vec![weighted(weight, a(1)), weighted(1, a(2))];
        let old = json!({"kind": "weighted", "shares": {
            acc(1).to_string(): {"weight": 9, "current": -9}, acc(2).to_string(): {"weight": 1, "current": 9}
        }});
        let run = |weight, stored: &serde_json::Value| {
            let policy = policy(vec![pool(1, Strategy::WeightedRoundRobin, members(weight))]);
            let cursors =
                Cursors::from([(pol(1), serde_json::from_value(stored.clone()).unwrap())]);
            evaluate(&policy, &request(), &snapshot([1, 2]), &cursors, 0).selected()
        };
        assert_eq!(run(9, &old), Some(acc(2)));
        assert_eq!(run(2, &old), Some(acc(1)));
        let mut damaged = old;
        damaged["shares"][acc(2).to_string()]["current"] = i64::MAX.into();
        assert_eq!(run(9, &damaged), Some(acc(1)));
    }

    #[test]
    fn a_zero_weight_member_is_the_last_resort() {
        for strategy in [Strategy::WeightedRoundRobin, Strategy::WeightedRandom] {
            let policy = policy(vec![pool(1, strategy, vec![weighted(0, a(1)), a(2)])]);
            let mut both = snapshot([1, 2]);
            assert_eq!(tally(&dispatch(&policy, &mut both, 50)).len(), 1);
            let only_zero = both.with(2, |a| a.free_permits = 0);
            assert_eq!(pick(&policy, &only_zero), Some(acc(1)));
        }
    }

    #[test]
    fn random_strategies_stay_near_their_shares() {
        // 20 000 draws: the standard deviation is below 71, so 300 is more than four of them.
        const DRAWS: usize = 20_000;
        const TOLERANCE: usize = 300;
        let weights = [1_u16, 2, 5];
        let members = || (1..).zip(weights).map(|(n, w)| weighted(w, a(n))).collect();
        for (strategy, shares) in [
            (Strategy::Random, [DRAWS / 3; 3]),
            (
                Strategy::WeightedRandom,
                [DRAWS / 8, DRAWS / 4, DRAWS * 5 / 8],
            ),
        ] {
            let policy = policy(vec![pool(1, strategy, members())]);
            let counts = tally(&dispatch(&policy, &mut snapshot([1, 2, 3]), DRAWS));
            for (n, share) in (1..).zip(shares) {
                assert!(
                    counts[&acc(n)].abs_diff(share) < TOLERANCE,
                    "{strategy}: {counts:?}"
                );
            }
        }
    }

    #[test]
    fn simple_figures_decide_and_ties_break_by_priority_then_use_then_id() {
        let choose = |strategy, snapshot: &Snapshot| {
            pick(
                &policy(vec![pool(1, strategy, vec![a(3), a(2), a(1)])]),
                snapshot,
            )
        };
        let base = || snapshot([1, 2, 3]);
        assert_eq!(choose(Strategy::LeastActive, &base()), Some(acc(1)));
        let used = base().with(1, |a| a.recent_uses = 1);
        assert_eq!(choose(Strategy::LeastActive, &used), Some(acc(2)));
        let busy = used.with(2, |a| a.active = 1);
        assert_eq!(choose(Strategy::LeastActive, &busy), Some(acc(3)));
        assert_eq!(choose(Strategy::LeastUsed, &busy), Some(acc(2)));

        let quota = base()
            .with(1, |a| a.limits = vec![limited(100, 10), limited(10, 5)])
            .with(2, |a| a.limits = vec![limited(1000, 600)])
            .with(3, |a| a.limits = vec![limited(10, 4)]);
        assert_eq!(choose(Strategy::MostRemainingQuota, &quota), Some(acc(3)));

        let members = vec![ranked(2, a(1)), ranked(1, a(2)), ranked(1, a(3))];
        let policy = policy(vec![pool(1, Strategy::LeastActive, members)]);
        assert_eq!(
            pick(&policy, &base().with(2, |a| a.recent_uses = 9)),
            Some(acc(3))
        );
    }

    #[test]
    fn members_without_trustworthy_metrics_take_the_median() {
        let policy = policy(vec![pool(
            1,
            Strategy::LowestLatency,
            (1..=6).map(a).collect(),
        )]);
        let measured = snapshot(1..=6)
            .with(1, |a| a.metrics = metrics(20, 20, 300, 120))
            .with(2, |a| a.metrics = metrics(500, 400, 100, 0))
            .with(3, |a| a.metrics = metrics(20, 20, 200, 0))
            .with(4, |a| a.metrics = metrics(19, 19, 1, 0))
            .with(5, |a| a.metrics = metrics(500, 500, 1, 121));
        let decision = evaluate(&policy, &request(), &measured, &Cursors::new(), 0);
        let scores: Vec<_> = decision.scores[0]
            .members
            .iter()
            .map(|m| (m.target, m.value, m.basis))
            .collect();
        let row = |n, value, basis| (Target::Account(acc(n)), Some(value), basis);
        assert_eq!(
            scores,
            [
                row(2, 100, ScoreBasis::Measured),
                row(3, 200, ScoreBasis::Measured),
                row(4, 200, ScoreBasis::SmallSample),
                row(5, 200, ScoreBasis::Stale),
                row(6, 200, ScoreBasis::NoData),
                row(1, 300, ScoreBasis::Measured),
            ]
        );
        let cold = evaluate(&policy, &request(), &snapshot(1..=6), &Cursors::new(), 0);
        assert_eq!(cold.selected(), Some(acc(1)));
        assert!(cold.scores[0].members.iter().all(|m| m.value.is_none()));
    }

    #[test]
    fn success_rate_and_adaptive_scores() {
        let choose = |strategy, snapshot: &Snapshot| {
            pick(&policy(vec![pool(1, strategy, vec![a(1), a(2)])]), snapshot)
        };
        let measured = snapshot([1, 2])
            .with(1, |a| a.metrics = metrics(100, 90, 100, 0))
            .with(2, |a| a.metrics = metrics(100, 95, 400, 0));
        assert_eq!(
            choose(Strategy::HighestSuccessRate, &measured),
            Some(acc(2))
        );
        // 0.40*0.90 + 0.20*1 + 0.20 + 0.20 = 0.96 against 0.40*0.95 + 0.20*0.25 + 0.40 = 0.83.
        let adaptive = policy(vec![pool(1, Strategy::Adaptive, vec![a(1), a(2)])]);
        let decision = evaluate(&adaptive, &request(), &measured, &Cursors::new(), 0);
        let values: Vec<_> = decision.scores[0]
            .members
            .iter()
            .map(|m| m.value.unwrap())
            .collect();
        assert_eq!(values, [960_000, 830_000]);
        let degraded = measured.with(1, |a| a.health = AccountHealth::Degraded);
        assert_eq!(choose(Strategy::Adaptive, &degraded), Some(acc(2)));
        let probing = degraded.with(1, |a| {
            a.health = AccountHealth::Healthy;
            a.breaker = BreakerState::HalfOpen;
        });
        assert_eq!(choose(Strategy::Adaptive, &probing), Some(acc(2)));
    }

    #[test]
    fn cost_is_for_the_whole_message_and_within_one_currency() {
        let choose = |strategy, snapshot: &Snapshot| {
            let policy = policy(vec![pool(1, strategy, vec![a(1), a(2), a(3)])]);
            let many = Request {
                recipients: to(&["a@x.example", "b@x.example"]),
                ..request()
            };
            evaluate(&policy, &many, snapshot, &Cursors::new(), 0)
        };
        // Two recipients: 1 costs 2 x 60, 2 costs 100 per message, 3 has no price.
        let priced = snapshot([1, 2, 3])
            .with(1, |a| a.cost = cost(60, "USD"))
            .with(2, |a| {
                a.cost = cost(100, "USD");
                a.charging.basis = ChargeBasis::PerMessage;
            });
        let decision = choose(Strategy::CostBased, &priced);
        let order: Vec<_> = decision.scores[0]
            .members
            .iter()
            .map(|m| (m.value, m.basis))
            .collect();
        assert_eq!(decision.selected(), Some(acc(2)));
        assert_eq!(
            order,
            [
                (Some(100), ScoreBasis::Exact),
                (Some(120), ScoreBasis::Exact),
                (None, ScoreBasis::UnknownCost)
            ]
        );

        let mixed = priced.clone().with(3, |a| a.cost = cost(1, "IDR"));
        let decision = choose(Strategy::CostBased, &mixed);
        assert_eq!(decision.selected(), Some(acc(1)));
        assert!(
            decision.scores[0]
                .members
                .iter()
                .all(|m| m.basis == ScoreBasis::MixedCurrencies)
        );

        let too_little = priced.with(3, |a| a.free_allowance = 1);
        assert_eq!(
            choose(Strategy::FreeTierFirst, &too_little).selected(),
            Some(acc(2))
        );
        let enough = too_little.with(3, |a| a.free_allowance = 2);
        assert_eq!(
            choose(Strategy::FreeTierFirst, &enough).selected(),
            Some(acc(3))
        );
    }

    #[test]
    fn a_pool_is_ranked_by_what_is_usable_below_it() {
        let policy = policy(vec![
            pool(1, Strategy::LeastUsed, vec![p(2), a(3)]),
            pool(2, Strategy::Priority, vec![a(1), a(2)]),
        ]);
        let uses = snapshot([1, 2, 3])
            .with(1, |a| a.recent_uses = 10)
            .with(2, |a| a.recent_uses = 2)
            .with(3, |a| a.recent_uses = 5);
        assert_eq!(pick(&policy, &uses), Some(acc(3)));
        let without_first = uses.with(1, |a| a.state = AccountState::Disabled);
        assert_eq!(pick(&policy, &without_first), Some(acc(2)));
    }

    /// Nobody may learn of a hidden recipient from another one.
    #[test]
    fn hidden_recipients_without_a_named_one_go_out_one_by_one() {
        let policy = policy(vec![pool(1, Strategy::Priority, vec![a(1)])]);
        let batch = |hidden, named: &str, recipients: &[&str]| {
            let request = Request {
                recipients: to(recipients),
                named: vec![named.parse().unwrap()],
                ..request()
            };
            let snapshot = snapshot([1]).with(1, |a| {
                a.hidden = hidden;
                a.max_recipients = NonZeroU32::new(2);
            });
            evaluate(&policy, &request, &snapshot, &Cursors::new(), 0).recipients
        };
        use HiddenRecipients::{NotAlone, Refused, Taken};
        let hidden = ["b@x.example", "c@x.example", "d@x.example"];
        assert_eq!(batch(NotAlone, "a@x.example", &hidden), [0]);
        assert_eq!(batch(Taken, "a@x.example", &hidden), [0, 1]);
        assert_eq!(batch(NotAlone, "b@x.example", &hidden), [0, 1]);
        // The named one is in a later batch, so it does not help the first.
        assert_eq!(batch(NotAlone, "d@x.example", &hidden), [0]);
        assert_eq!(batch(Refused, "a@x.example", &["a@x.example"]), [0]);
    }

    #[test]
    fn every_filter_has_its_own_reason() {
        let policy = policy(vec![pool(1, Strategy::Priority, vec![a(1)])]);
        let check = |request: Request, change: fn(&mut AccountSnapshot), reason: Reason| {
            let decision = evaluate(
                &policy,
                &request,
                &snapshot([1]).with(1, change),
                &Cursors::new(),
                0,
            );
            assert!(
                matches!(decision.route, Route::Unavailable { .. }),
                "{reason}"
            );
            assert_eq!(exclusions(&decision), [(acc(1), vec![reason])]);
        };
        let needing = |feature| Request {
            needs: BTreeSet::from([feature]),
            ..request()
        };
        for state in [
            AccountState::Draft,
            AccountState::Tested,
            AccountState::Draining,
            AccountState::Disabled,
        ] {
            assert!(!state.takes_new_mail());
        }
        check(
            request(),
            |a| a.state = AccountState::Draining,
            Reason::AccountNotEnabled,
        );
        check(
            request(),
            |a| a.workspaces = BTreeSet::from([workspace(2)]),
            Reason::TenantNotAllowed,
        );
        check(
            request(),
            |a| a.senders = vec![identity("@other.example", None)],
            Reason::SenderNotVerified,
        );
        // To one workspace, the sender of another is one that does not exist.
        check(
            request(),
            |a| a.senders = vec![identity("@shop.example", Some(2))],
            Reason::SenderNotVerified,
        );
        check(
            Request {
                sender: EnvelopeSender::Null,
                ..request()
            },
            |_| {},
            Reason::SenderNotVerified,
        );
        // The bounce address is the own one, but readers would see somebody else.
        for sender in [request().sender, EnvelopeSender::Null] {
            check(
                Request {
                    sender,
                    authors: ["billing@shop.example", "ceo@other.example"]
                        .map(|a| a.parse().unwrap())
                        .to_vec(),
                    ..request()
                },
                |a| {
                    a.features.insert(Feature::NullSender);
                },
                Reason::SenderNotVerified,
            );
        }
        check(needing(Feature::RawMime), |_| {}, Reason::NeedsRawMime);
        for hidden in [
            &["one@mail.example", "two@mail.example"][..],
            &["two@mail.example"],
        ] {
            check(
                Request {
                    recipients: to(hidden),
                    ..request()
                },
                |a| a.hidden = HiddenRecipients::Refused,
                Reason::NeedsHiddenRecipients,
            );
        }
        // Split over two attempts, the header would name somebody who is not in the first.
        check(
            Request {
                recipients: to(&["one@mail.example", "two@mail.example"]),
                named: to(&["one@mail.example", "two@mail.example"])
                    .as_slice()
                    .to_vec(),
                ..request()
            },
            |a| {
                a.hidden = HiddenRecipients::Refused;
                a.max_recipients = NonZeroU32::new(1);
            },
            Reason::NeedsHiddenRecipients,
        );
        let with = |name: &str, is_shown, is_empty| Request {
            files: vec![
                AttachedFile {
                    name: "fine.pdf".parse().unwrap(),
                    is_shown: false,
                    is_empty: false,
                },
                AttachedFile {
                    name: name.parse().unwrap(),
                    is_shown,
                    is_empty,
                },
            ],
            ..request()
        };
        type Change = fn(&mut AccountSnapshot);
        let cases: [(Request, Change); 6] = [
            (with("run.pdf.EXE", false, false), |a| {
                a.files.extensions = Extensions::Except(&["exe"]);
            }),
            (with("no-extension", false, false), |a| {
                a.files.extensions = Extensions::Only(&["pdf"]);
            }),
            (with("a.exe", false, false), |a| {
                a.files.extensions = Extensions::Only(&["pdf"])
            }),
            (with("a,b.pdf", false, false), |a| {
                a.files.not_in_names = ";,"
            }),
            (with("a.pdf", true, false), |a| a.files.shown = false),
            (with("a.pdf", false, true), |a| a.files.empty = false),
        ];
        for (request, change) in cases {
            check(request, change, Reason::NeedsAttachments);
        }
        check(
            needing(Feature::EightBitMime),
            |_| {},
            Reason::NeedsEightBitMime,
        );
        check(
            request(),
            |a| a.max_size = Some(999),
            Reason::MessageTooLarge,
        );
        let two = Request {
            recipients: to(&["a@x.example", "b@x.example"]),
            ..request()
        };
        check(
            request(),
            |a| a.classes = BTreeSet::from([MessageClass::Otp]),
            Reason::ClassNotAllowed,
        );
        check(
            request(),
            |a| a.breaker = BreakerState::Open,
            Reason::BreakerOpen,
        );
        check(request(), |a| a.free_permits = 0, Reason::NoWorkerPermit);
        // The vendor counts recipients, so one message left is not enough for two.
        check(
            two,
            |a| a.limits = vec![limited(10, 9)],
            Reason::QuotaExhausted,
        );
        let tried = Request {
            attempts: vec![failed(1, Outcome::Throttled, 59)],
            ..request()
        };
        check(tried, |_| {}, Reason::AlreadyTried);
        check(
            request(),
            |a| a.kind = AccountKind::CaptureOnly,
            Reason::CaptureOnly,
        );

        let gone = evaluate(&policy, &request(), &snapshot([]), &Cursors::new(), 0);
        assert_eq!(
            exclusions(&gone),
            [(acc(1), vec![Reason::AccountNotEnabled])]
        );
        let mut staging = request();
        staging.tenant.environment = Environment::Staging;
        let mailpit = snapshot([1]).with(1, |a| {
            a.kind = AccountKind::CaptureOnly;
            a.senders.clear();
        });
        assert_eq!(
            evaluate(&policy, &staging, &mailpit, &Cursors::new(), 0).selected(),
            Some(acc(1))
        );
    }

    fn many(count: usize) -> Vec<String> {
        (0..count).map(|n| format!("r{n}@mail.example")).collect()
    }

    fn sending_to(addresses: &[String]) -> Request {
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        Request {
            recipients: to(&addresses),
            message_recipients: 2500,
            ..request()
        }
    }

    #[test]
    fn a_large_message_goes_out_in_batches_without_loss_or_repeats() {
        let policy = policy(vec![pool(1, Strategy::Priority, vec![a(1)])]);
        // The quota has room for one batch, not for the whole message.
        let accounts = snapshot([1]).with(1, |a| {
            a.max_recipients = NonZeroU32::new(1000);
            a.limits = vec![limited(1000, 0)];
        });
        let all = many(2500);
        let mut pending = all.clone();
        let mut batches = Vec::new();
        while !pending.is_empty() {
            let request = sending_to(&pending);
            let decision = evaluate(&policy, &request, &accounts, &Cursors::new(), 0);
            assert_eq!(decision.selected(), Some(acc(1)));
            assert!(!decision.recipients.is_empty());
            let sent: Vec<_> = decision
                .recipients
                .iter()
                .map(|i| pending[*i].clone())
                .collect();
            pending.retain(|address| !sent.contains(address));
            batches.push(sent);
        }
        assert_eq!(
            batches.iter().map(Vec::len).collect::<Vec<_>>(),
            [1000, 1000, 500]
        );
        assert_eq!(batches.concat(), all);

        let too_full = accounts.with(1, |a| a.limits = vec![limited(1000, 1)]);
        let request = sending_to(&all);
        let decision = evaluate(&policy, &request, &too_full, &Cursors::new(), 0);
        assert_eq!(
            exclusions(&decision),
            [(acc(1), vec![Reason::QuotaExhausted])]
        );
        assert_eq!(decision.recipients.len(), 2500);
    }

    #[test]
    fn each_account_applies_its_own_recipient_limit_when_selected() {
        let mut draft = draft(vec![pool(
            1,
            Strategy::Priority,
            vec![ranked(1, a(1)), ranked(2, a(2))],
        )]);
        draft.rules = vec![rule(
            json!({"recipient_domain": "blocked.example"}),
            Action::Deny,
        )];
        let policy = Policy::try_from(draft).unwrap();
        let accounts = snapshot([1, 2])
            .with(1, |a| a.max_recipients = NonZeroU32::new(3))
            .with(2, |a| a.max_recipients = NonZeroU32::new(2));
        let mut addresses = many(5);
        addresses.insert(1, "x@blocked.example".to_owned());
        let mut request = sending_to(&addresses);
        let first = evaluate(&policy, &request, &accounts, &Cursors::new(), 0);
        assert_eq!(
            (first.selected(), first.recipients),
            (Some(acc(1)), vec![0, 2, 3])
        );
        request.attempts = vec![failed(1, Outcome::Throttled, 1)];
        let next = evaluate_fallback(&policy, &request, &accounts, &Cursors::new(), 0).unwrap();
        assert_eq!(
            (next.selected(), next.recipients),
            (Some(acc(2)), vec![0, 2])
        );
    }

    #[test]
    fn accepted_batches_do_not_use_up_the_fallback_attempts() {
        let mut attempts = vec![failed(1, Outcome::Accepted, 1); 20];
        attempts.push(failed(1, Outcome::Throttled, 1));
        assert_eq!(
            fall_back(&two_stage(), attempts).unwrap().selected(),
            Some(acc(2))
        );
    }

    #[test]
    fn a_flat_price_per_message_is_paid_for_every_batch() {
        let policy = policy(vec![pool(1, Strategy::CostBased, vec![a(1), a(2)])]);
        let accounts = snapshot([1, 2])
            .with(1, |a| {
                a.cost = cost(100, "USD");
                a.charging.basis = ChargeBasis::PerMessage;
                a.max_recipients = NonZeroU32::new(1000);
            })
            .with(2, |a| a.cost = cost(1, "USD"));
        let request = sending_to(&many(2500));
        let decision = evaluate(&policy, &request, &accounts, &Cursors::new(), 0);
        let values: Vec<_> = decision.scores[0].members.iter().map(|m| m.value).collect();
        assert_eq!(values, [Some(300), Some(2500)]);
    }

    /// Two measured accounts and account 3 without data, which the median ranks between them.
    fn partly_measured() -> Snapshot {
        snapshot([1, 2, 3])
            .with(1, |a| a.metrics = metrics(100, 100, 100, 0))
            .with(2, |a| a.metrics = metrics(100, 80, 300, 0))
    }

    #[test]
    fn unmeasured_accounts_get_a_bounded_share_of_ordinary_mail() {
        // The standard deviation of the share is 0.35 points, so the bounds are over five away.
        const SEEDS: u64 = 4000;
        let share = |policy: &Policy, class| {
            let request = Request { class, ..request() };
            (0..SEEDS)
                .filter(|seed| {
                    let decide =
                        || evaluate(policy, &request, &partly_measured(), &Cursors::new(), *seed);
                    let decision = decide();
                    assert_eq!(decision, decide());
                    let explored = decision.selected() == Some(acc(3));
                    assert_eq!(decision.exploration.is_some(), explored);
                    if let (true, Route::Send { fallbacks, .. }) = (explored, &decision.route) {
                        assert_eq!(accounts(fallbacks), [acc(1), acc(2)]);
                    }
                    explored
                })
                .count() as u64
        };
        for strategy in [
            Strategy::LowestLatency,
            Strategy::HighestSuccessRate,
            Strategy::Adaptive,
        ] {
            let policy = policy(vec![pool(1, strategy, vec![a(1), a(2), a(3)])]);
            for class in MessageClass::ALL {
                let explored = share(&policy, *class);
                match class {
                    MessageClass::Otp | MessageClass::Authentication | MessageClass::Reset => {
                        assert_eq!(explored, 0, "{strategy} {class}");
                    }
                    _ => assert!(
                        (SEEDS * 3 / 100..=SEEDS * 7 / 100).contains(&explored),
                        "{strategy} {class}: {explored}"
                    ),
                }
            }
        }
    }

    const MEASURED_STRATEGIES: [Strategy; 3] = [
        Strategy::LowestLatency,
        Strategy::HighestSuccessRate,
        Strategy::Adaptive,
    ];

    #[test]
    fn urgent_mail_uses_an_unmeasured_account_only_without_a_measured_one() {
        // Account 1 is the only measured one, and worse in everything else.
        let accounts = snapshot([1, 2]).with(1, |a| {
            a.metrics = metrics(100, 50, 900, 0);
            a.recent_uses = 100;
            a.active = 10;
        });
        let down = accounts.clone().with(1, |a| a.breaker = BreakerState::Open);
        for strategy in MEASURED_STRATEGIES {
            let flat = policy(vec![pool(1, strategy, vec![ranked(1, a(1)), a(2)])]);
            let nested = policy(vec![
                pool(1, strategy, vec![ranked(1, p(2)), a(2)]),
                pool(2, strategy, vec![a(1)]),
            ]);
            for policy in [flat, nested] {
                let select = |class, snapshot: &Snapshot| {
                    let request = Request { class, ..request() };
                    evaluate(&policy, &request, snapshot, &Cursors::new(), 1).selected()
                };
                for class in [
                    MessageClass::Otp,
                    MessageClass::Authentication,
                    MessageClass::Reset,
                ] {
                    assert_eq!(select(class, &accounts), Some(acc(1)), "{strategy} {class}");
                    assert_eq!(select(class, &down), Some(acc(2)), "{strategy} {class}");
                }
                assert_eq!(select(MessageClass::Transactional, &accounts), Some(acc(2)));
            }
        }
    }

    #[test]
    fn exploration_never_picks_an_unhealthy_account() {
        // Account 1 is the only measured one and wins every tie.
        let accounts = snapshot([1, 2]).with(1, |a| a.metrics = metrics(100, 100, 100, 0));
        let sick = accounts
            .clone()
            .with(2, |a| a.health = AccountHealth::Unhealthy);
        for strategy in MEASURED_STRATEGIES {
            let flat = policy(vec![pool(1, strategy, vec![a(1), ranked(1, a(2))])]);
            let nested = policy(vec![
                pool(1, strategy, vec![a(1), ranked(1, p(2))]),
                pool(2, Strategy::Priority, vec![a(2)]),
            ]);
            for policy in [flat, nested] {
                let explored = |snapshot: &Snapshot| {
                    (0..1000)
                        .map(|seed| evaluate(&policy, &request(), snapshot, &Cursors::new(), seed))
                        .filter(|d| d.exploration.is_some() || d.selected() != Some(acc(1)))
                        .count()
                };
                assert!(explored(&accounts) > 0, "{strategy}");
                assert_eq!(explored(&sick), 0, "{strategy}");
            }
        }
    }

    #[test]
    fn exploration_reaches_into_nested_pools_within_the_same_bound() {
        // Account 2 is slow, so without exploration nothing would enter its pool.
        let policy = policy(vec![
            pool(1, Strategy::LowestLatency, vec![a(1), p(2)]),
            pool(2, Strategy::Adaptive, vec![a(2), a(3)]),
        ]);
        let explored = (0..4000)
            .map(|seed| {
                evaluate(
                    &policy,
                    &request(),
                    &partly_measured(),
                    &Cursors::new(),
                    seed,
                )
            })
            .filter(|decision| decision.selected() != Some(acc(1)))
            .inspect(|decision| {
                assert_eq!(decision.selected(), Some(acc(3)));
                assert_eq!(decision.exploration, Some(pol(1)));
            })
            .count();
        assert!((120..=280).contains(&explored), "{explored}");
    }

    #[test]
    fn unavailable_says_when_to_come_back() {
        let policy = policy(vec![pool(1, Strategy::Priority, vec![a(1), a(2)])]);
        let retry_at = |snapshot: &Snapshot| {
            let tried = Request {
                attempts: vec![failed(1, Outcome::Throttled, 20)],
                ..request()
            };
            match evaluate(&policy, &tried, snapshot, &Cursors::new(), 0).route {
                Route::Unavailable { retry_at } => retry_at,
                route => panic!("{route:?}"),
            }
        };
        let cooled = NOW.plus(Duration::from_secs(40));
        let hour = Period::Hour.window(NOW).unwrap().next_reset();
        assert!(cooled < hour);
        let full = snapshot([1, 2]).with(2, |a| a.limits = vec![limited(1, 1)]);
        assert_eq!(retry_at(&full), Some(cooled));
        let both_full = full.with(1, |a| a.limits = vec![limited(1, 1)]);
        assert_eq!(retry_at(&both_full), Some(hour));
        let broken = both_full
            .with(1, |a| a.breaker = BreakerState::Open)
            .with(2, |a| a.state = AccountState::Disabled);
        assert_eq!(retry_at(&broken), None);
    }

    fn two_stage() -> Policy {
        policy(vec![
            falling_back(
                pool(
                    1,
                    Strategy::Priority,
                    vec![ranked(1, a(1)), ranked(2, a(2))],
                ),
                2,
                &[Outcome::Throttled],
            ),
            pool(2, Strategy::Priority, vec![a(3)]),
        ])
    }

    fn fall_back(policy: &Policy, attempts: Vec<PastAttempt>) -> Result<Decision, FallbackRefusal> {
        let request = Request {
            attempts,
            ..request()
        };
        evaluate_fallback(policy, &request, &snapshot([1, 2, 3]), &Cursors::new(), 0)
    }

    #[test]
    fn members_come_before_fallback_pools_and_conditions_hold() {
        let policy = two_stage();
        let first = fall_back(&policy, vec![failed(1, Outcome::Throttled, 1)]).unwrap();
        let Route::Send {
            selected,
            fallbacks,
        } = &first.route
        else {
            panic!()
        };
        assert_eq!((selected.account, selected.on.clone()), (acc(2), None));
        assert_eq!(fallbacks[0].account, acc(3));
        assert_eq!(fallbacks[0].on, Some(BTreeSet::from([Outcome::Throttled])));

        let transient = |n| failed(n, Outcome::TransientRejection, 1);
        let opened = fall_back(
            &policy,
            vec![transient(1), failed(2, Outcome::Throttled, 1)],
        )
        .unwrap();
        assert_eq!(opened.selected(), Some(acc(3)));
        let closed = fall_back(&policy, vec![transient(1), transient(2)]).unwrap();
        assert_eq!(closed.selected(), None);
        assert_eq!(
            exclusions(&closed),
            [
                (acc(1), vec![Reason::AlreadyTried]),
                (acc(2), vec![Reason::AlreadyTried]),
                (acc(3), vec![Reason::FallbackNotOpen]),
            ]
        );
    }

    #[test]
    fn fallback_is_refused_where_it_could_duplicate_or_bypass() {
        let policy = two_stage();
        for outcome in Outcome::ALL {
            let result = fall_back(&policy, vec![failed(1, *outcome, 1)]);
            let allowed = [
                Outcome::PreSubmissionFailure,
                Outcome::TransientRejection,
                Outcome::Throttled,
                Outcome::QuotaExhausted,
                Outcome::AuthFailure,
            ];
            if allowed.contains(outcome) {
                assert_eq!(result.unwrap().selected(), Some(acc(2)));
            } else {
                assert_eq!(result.unwrap_err(), FallbackRefusal::Outcome(*outcome));
            }
        }
        assert_eq!(
            fall_back(&policy, vec![]),
            Err(FallbackRefusal::NoPreviousAttempt)
        );
    }

    #[test]
    fn fallback_stops_at_the_limits_and_recovers_after_the_cooldown() {
        let policy = two_stage();
        let throttled = |n, ago| failed(n, Outcome::Throttled, ago);
        let five = vec![throttled(1, 1); 5];
        assert_eq!(fall_back(&policy, five), Err(FallbackRefusal::MaxAttempts));
        let late = vec![throttled(1, 3600)];
        assert_eq!(fall_back(&policy, late), Err(FallbackRefusal::MaxElapsed));
        // Account 1 has cooled down; account 2 failed last and stays out whatever its age.
        let recovered = fall_back(&policy, vec![throttled(1, 60), throttled(2, 60)]).unwrap();
        assert_eq!(recovered.selected(), Some(acc(1)));
        let retry = Request {
            attempts: vec![throttled(1, 60)],
            ..request()
        };
        let decision = evaluate(&policy, &retry, &snapshot([1, 2, 3]), &Cursors::new(), 0);
        assert_eq!(decision.selected(), Some(acc(1)));
    }

    #[test]
    fn no_fallback_gets_around_a_sender_restriction() {
        let policy = policy(vec![
            falling_back(
                pool(1, Strategy::Priority, vec![a(1)]),
                2,
                &[Outcome::PreSubmissionFailure],
            ),
            pool(2, Strategy::Priority, vec![a(2)]),
        ]);
        let down = snapshot([1, 2]).with(1, |a| a.breaker = BreakerState::Open);
        assert_eq!(pick(&policy, &down), Some(acc(2)));
        let restricted = down.with(1, |a| a.senders.clear());
        assert_eq!(pick(&policy, &restricted), None);
    }

    #[test]
    fn rules_choose_the_pool_and_split_the_recipients() {
        let mut draft = draft(vec![
            pool(1, Strategy::Priority, vec![a(1)]),
            pool(2, Strategy::Priority, vec![a(2)]),
        ]);
        draft.rules = vec![
            rule(json!({"recipient_domain": "blocked.example"}), Action::Deny),
            rule(
                json!({"health": {"target": pol(1), "is": "unhealthy"}}),
                Action::UsePool(pol(2)),
            ),
            rule(json!({"recipient_domain": "test.example"}), Action::Capture),
        ];
        let policy = Policy::try_from(draft).unwrap();
        let sick = snapshot([1, 2]).with(1, |a| a.health = AccountHealth::Unhealthy);
        assert_eq!(pick(&policy, &snapshot([1, 2])), Some(acc(1)));
        assert_eq!(pick(&policy, &sick), Some(acc(2)));

        let addresses = [
            "a@mail.example",
            "b@blocked.example",
            "c@test.example",
            "d@mail.example",
        ];
        let mixed = Request {
            recipients: to(&addresses),
            ..request()
        };
        let decide =
            |request: &Request| evaluate(&policy, request, &snapshot([1, 2]), &Cursors::new(), 0);
        let first = decide(&mixed);
        assert_eq!(
            (first.recipients.clone(), first.selected()),
            (vec![0, 3], Some(acc(1)))
        );
        assert_eq!(first.rule.skipped.len(), 3);
        let denied = decide(&Request {
            recipients: to(&addresses[1..3]),
            ..mixed.clone()
        });
        assert_eq!((denied.recipients, denied.route), (vec![0], Route::Deny));
        let captured = decide(&Request {
            recipients: to(&addresses[2..3]),
            ..mixed
        });
        assert_eq!(captured.route, Route::Capture);
    }

    fn problems(draft: PolicyDraft) -> Vec<(String, Issue)> {
        let kinds = BTreeMap::from([
            (acc(1), AccountKind::Live),
            (acc(9), AccountKind::CaptureOnly),
        ]);
        let catalog = Catalog {
            accounts: &kinds,
            environments: Environment::ALL,
        };
        match Policy::validate(draft, catalog) {
            Ok(_) => Vec::new(),
            Err(problems) => problems.0.into_iter().map(|p| (p.at, p.issue)).collect(),
        }
    }

    #[track_caller]
    fn assert_problems(draft: PolicyDraft, expected: &[(&str, Issue)]) {
        let expected: Vec<_> = expected
            .iter()
            .map(|(at, issue)| ((*at).to_owned(), *issue))
            .collect();
        assert_eq!(problems(draft), expected);
    }

    #[test]
    fn validation_finds_every_structural_problem() {
        use Strategy::Priority;
        let ok = || pool(1, Priority, vec![a(1)]);
        assert_problems(draft(vec![ok()]), &[]);
        assert_problems(
            draft(vec![
                pool(1, Priority, vec![a(1), a(1), a(2), p(8)]),
                pool(2, Priority, vec![]),
                pool(1, Priority, vec![weighted(0, a(1))]),
            ]),
            &[
                ("pools[0].members[1].target", Issue::DuplicateMember),
                ("pools[1].members", Issue::EmptyPool),
                ("pools[2].id", Issue::DuplicatePool),
                ("pools[2].members", Issue::ZeroTotalWeight),
                ("pools[0].members[3].target", Issue::UnknownPool),
                ("pools[1]", Issue::UnreachablePool),
                ("pools[2]", Issue::UnreachablePool),
                ("pools[0].members[2].target", Issue::UnknownAccount),
            ],
        );
        let bad_fallback = falling_back(ok(), 2, &[]);
        let bad_fallback = falling_back(bad_fallback, 2, &[Outcome::Throttled, Outcome::Unknown]);
        assert_problems(
            draft(vec![bad_fallback, pool(2, Priority, vec![a(1)])]),
            &[
                ("pools[0].fallback[0].on", Issue::FallbackWithoutOutcome),
                ("pools[0].fallback[1].pool", Issue::DuplicateFallback),
                ("pools[0].fallback[1].on", Issue::OutcomeForbidsFallback),
            ],
        );
        let priced = |n: u8, currency| Member {
            cost: cost(1, currency),
            ..a(n)
        };
        let mixed = pool(
            1,
            Strategy::CostBased,
            vec![priced(1, "USD"), priced(9, "IDR")],
        );
        let mut staging_only = draft(vec![mixed]);
        staging_only.rules = vec![
            rule(json!({"environment": "production"}), Action::Deny),
            rule(
                json!({"cost_above": {"target": acc(5), "cost": cost(1, "USD")}}),
                Action::UsePool(pol(6)),
            ),
        ];
        assert_problems(
            staging_only,
            &[
                ("pools[0].members", Issue::MixedCurrencies),
                ("rules[1].action", Issue::UnknownPool),
                ("rules[1].when", Issue::UnknownAccount),
            ],
        );
    }

    #[test]
    fn cycles_and_deep_nesting_are_rejected() {
        use Strategy::Priority;
        assert_problems(
            draft(vec![pool(1, Priority, vec![a(1), p(1)])]),
            &[("pools[0].members[1].target", Issue::Cycle)],
        );
        // A member edge closed by a fallback edge.
        let back = falling_back(pool(2, Priority, vec![a(1)]), 1, &[Outcome::Throttled]);
        assert_problems(
            draft(vec![pool(1, Priority, vec![p(2)]), back]),
            &[("pools[1].fallback[0].pool", Issue::Cycle)],
        );
        let chain = |length: u8| {
            let mut pools: Vec<_> = (1..length)
                .map(|n| pool(n, Priority, vec![p(n + 1)]))
                .collect();
            pools.push(pool(length, Priority, vec![a(1)]));
            draft(pools)
        };
        assert_problems(chain(8), &[]);
        assert_problems(chain(10), &[("pools[1]", Issue::NestedTooDeep)]);
    }

    #[test]
    fn capture_only_accounts_stay_out_of_production_routes() {
        let live_and_capture = || {
            let live = falling_back(
                pool(1, Strategy::Priority, vec![a(1)]),
                2,
                &[Outcome::Throttled],
            );
            vec![live, pool(2, Strategy::Priority, vec![a(9)])]
        };
        let found = ("pools[1].members[0].target", Issue::CaptureOnlyInProduction);
        assert_problems(draft(live_and_capture()), &[found]);

        let mut by_rule = draft(vec![
            pool(1, Strategy::Priority, vec![a(1)]),
            pool(2, Strategy::Priority, vec![a(9)]),
        ]);
        by_rule.rules = vec![rule(json!({"class": "otp"}), Action::UsePool(pol(2)))];
        assert_problems(by_rule.clone(), &[found]);
        by_rule.rules = vec![rule(
            json!({"all": [{"class": "otp"}, {"environment": "staging"}]}),
            Action::UsePool(pol(2)),
        )];
        assert_problems(by_rule, &[]);

        let kinds = BTreeMap::from([
            (acc(1), AccountKind::Live),
            (acc(9), AccountKind::CaptureOnly),
        ]);
        let staging = Catalog {
            accounts: &kinds,
            environments: &[Environment::Staging],
        };
        assert!(Policy::validate(draft(live_and_capture()), staging).is_ok());
    }

    #[test]
    fn stored_policies_are_validated_on_load() {
        let policy = provider_policy();
        let stored = serde_json::to_value(&policy).unwrap();
        assert_eq!(
            serde_json::from_value::<Policy>(stored.clone()).unwrap(),
            policy
        );
        let mut cyclic = stored;
        cyclic["pools"][1]["members"][0]["target"] = pol(1).to_string().into();
        assert!(serde_json::from_value::<Policy>(cyclic).is_err());
    }

    // Properties -----------------------------------------------------------------

    fn metrics_floor() -> Timestamp {
        Timestamp::from_micros(NOW.as_micros() - 120_000_000)
    }

    /// Pools refer only to pools after them, so most drafts are valid.
    fn any_policy() -> impl Generator<Value = Policy> {
        let member = (0_u8..12, 0_u16..5, 0_u16..3);
        let fallback = (1_u8..6, prop::sample::subsequence(Outcome::ALL, 1..=10));
        let any_pool = (
            prop::sample::select(Strategy::ALL),
            prop::collection::vec(member, 1..5),
            prop::collection::vec(fallback, 0..2),
        );
        prop::collection::vec(any_pool, 1..7)
            .prop_map(|pools| {
                let count = pools.len() as u8;
                let mut drafts = Vec::new();
                for (n, (strategy, members, fallbacks)) in (1..).zip(pools) {
                    let mut built = pool(n, strategy, Vec::new());
                    for (pick, weight, priority) in members {
                        let below = n + 1 + pick % 3;
                        let target = if pick < 6 && below <= count {
                            p(below)
                        } else {
                            a(pick)
                        };
                        let member = weighted(weight, ranked(priority, target));
                        if built.members.iter().all(|m| m.target != member.target) {
                            built.members.push(member);
                        }
                    }
                    built.members[0].weight = 1;
                    if n < count {
                        built.members.retain(|m| m.target != p(n + 1).target);
                        built.members.push(p(n + 1));
                    }
                    for (skip, on) in fallbacks {
                        let on: Vec<_> = on.into_iter().filter(|o| o.allows_fallback()).collect();
                        if n + skip <= count && !on.is_empty() && built.fallback.is_empty() {
                            built = falling_back(built, n + skip, &on);
                        }
                    }
                    drafts.push(built);
                }
                Policy::try_from(draft(drafts))
            })
            .prop_filter_map("invalid policy", Result::ok)
    }

    fn any_account() -> impl Generator<Value = AccountSnapshot> {
        let rarely = || prop::bool::weighted(0.1);
        (
            (rarely(), rarely(), rarely(), rarely(), rarely(), rarely()),
            (rarely(), rarely(), rarely(), rarely()),
            (0_u32..4, 0_u64..20, 0_u64..12),
            prop::option::of((0_u32..60, 0_u32..900, 0_i64..200)),
            prop::option::of((0_u64..5, prop::sample::select(vec!["USD", "IDR"]))),
            (
                prop::sample::select(BreakerState::ALL),
                prop::sample::select(AccountHealth::ALL),
            ),
        )
            .prop_map(
                |(a, b, (active, uses, consumed), measured, price, (breaker, health))| {
                    let mut account = account();
                    if a.0 {
                        account.state = AccountState::Disabled;
                    }
                    if a.1 {
                        account.workspaces = BTreeSet::from([workspace(2)]);
                    }
                    if a.2 {
                        account.senders.clear();
                    }
                    if a.3 {
                        account.classes.clear();
                    }
                    if a.4 {
                        account.kind = AccountKind::CaptureOnly;
                    }
                    if a.5 {
                        account.free_permits = 0;
                    }
                    if !b.0 {
                        account.features.insert(Feature::RawMime);
                    }
                    if b.1 {
                        account.max_size = Some(10);
                    }
                    if b.2 {
                        account.max_recipients = NonZeroU32::new(1);
                    }
                    if b.3 {
                        account.breaker = breaker;
                    }
                    account.health = health;
                    account.active = active;
                    account.recent_uses = uses;
                    account.limits = vec![limited(10, consumed)];
                    account.metrics =
                        measured.and_then(|(n, latency, age)| metrics(n, n / 2, latency, age));
                    account.cost = price.and_then(|(micros, currency)| cost(micros, currency));
                    account
                },
            )
    }

    fn any_snapshot() -> impl Generator<Value = Snapshot> {
        prop::collection::btree_map(0_u8..12, any_account(), 0..12).prop_map(|accounts| Snapshot {
            now: NOW,
            accounts: accounts
                .into_iter()
                .map(|(n, account)| (acc(n), account))
                .collect(),
        })
    }

    proptest! {
        #[test]
        fn weighted_round_robin_is_exact_over_a_cycle(weights in prop::collection::vec(1_u16..20, 1..6), cycles in 1_usize..3) {
            let members: Vec<_> = (1..).zip(&weights).map(|(n, w)| weighted(*w, a(n))).collect();
            let policy = policy(vec![pool(1, Strategy::WeightedRoundRobin, members)]);
            let total: usize = weights.iter().map(|w| usize::from(*w)).sum();
            let mut all = snapshot(1..=weights.len() as u8);
            let counts = tally(&dispatch(&policy, &mut all, total * cycles));
            for (n, weight) in (1..).zip(&weights) {
                prop_assert_eq!(counts[&acc(n)], usize::from(*weight) * cycles);
            }
        }

        #[test]
        fn decisions_are_repeatable_and_leave_cursors_alone(policy in any_policy(), snapshot in any_snapshot(), seed in any::<u64>()) {
            let request = request();
            let mut cursors = Cursors::new();
            for step in 0..5 {
                let decision = evaluate(&policy, &request, &snapshot, &cursors, seed ^ step);
                // A simulation in between, whose cursors are dropped, changes nothing.
                evaluate(&policy, &request, &snapshot, &cursors, seed);
                prop_assert_eq!(&decision, &evaluate(&policy, &request, &snapshot, &cursors, seed ^ step));
                cursors.extend(decision.cursors);
            }
        }

        #[test]
        fn exploration_always_selects_an_unmeasured_account_that_is_not_unhealthy(policy in any_policy(), snapshot in any_snapshot(), seed in any::<u64>()) {
            for step in 0..40 {
                let decision = evaluate(&policy, &request(), &snapshot, &Cursors::new(), seed.wrapping_add(step));
                if decision.exploration.is_some() {
                    let account = &snapshot.accounts[&decision.selected().unwrap()];
                    prop_assert!(account.health != AccountHealth::Unhealthy);
                    let measured = account.metrics.is_some_and(|m| m.attempts >= 20 && m.measured_at >= metrics_floor());
                    prop_assert!(!measured);
                }
            }
        }

        #[test]
        fn an_unsuitable_account_is_never_on_the_route(
            policy in any_policy(), snapshot in any_snapshot(), seed in any::<u64>(), tried in prop::option::of(0_u8..12),
        ) {
            let request = Request {
                needs: BTreeSet::from([Feature::RawMime]),
                attempts: tried.map(|n| failed(n, Outcome::Throttled, 5)).into_iter().collect(),
                ..request()
            };
            let decision = evaluate(&policy, &request, &snapshot, &Cursors::new(), seed);
            let mut steps = Vec::new();
            if let Route::Send { selected, fallbacks } = &decision.route {
                steps.push(selected.clone());
                steps.extend(fallbacks.iter().cloned());
            }
            for step in &steps {
                let account = &snapshot.accounts[&step.account];
                prop_assert_eq!(account.state, AccountState::Enabled);
                prop_assert_eq!(account.kind, AccountKind::Live);
                prop_assert!(account.breaker != BreakerState::Open && account.free_permits > 0);
                prop_assert!(account.workspaces.contains(&workspace(1)) && !account.senders.is_empty());
                prop_assert!(!account.classes.is_empty() && account.features.contains(&Feature::RawMime));
                prop_assert!(account.max_size.is_none());
                prop_assert!(account.limits[0].usage.consumed < 10);
                prop_assert_ne!(Some(step.account), tried.map(acc));
            }
            // Every reachable account is either on the route once or excluded with a reason.
            let mut seen: Vec<_> = accounts(&steps);
            seen.extend(decision.exclusions.iter().map(|e| e.account));
            seen.sort_unstable();
            let known: BTreeSet<_> = policy.pools().iter().flat_map(|p| &p.members).filter_map(|m| match m.target {
                Target::Account(id) => Some(id),
                Target::Pool(_) => None,
            }).collect();
            prop_assert_eq!(seen, known.into_iter().collect::<Vec<_>>());
            prop_assert!(decision.exclusions.iter().all(|e| !e.reasons.is_empty()));
        }

        #[test]
        fn falling_back_always_ends(policy in any_policy(), snapshot in any_snapshot(), seed in any::<u64>(), outcomes in prop::collection::vec(prop::sample::select(Outcome::ALL), 10)) {
            let mut request = request();
            let mut cursors = Cursors::new();
            let mut decision = Ok(evaluate(&policy, &request, &snapshot, &cursors, seed));
            let mut outcomes = outcomes.into_iter();
            while let Some(selected) = decision.as_ref().ok().and_then(Decision::selected) {
                let n = request.attempts.len();
                prop_assert!(n < policy.limits().max_attempts.unwrap().get() as usize);
                prop_assert!(request.attempts.iter().all(|a| a.account != selected));
                cursors.extend(decision.unwrap().cursors);
                let attempt = PastAttempt { account: selected, ..failed(0, outcomes.next().unwrap(), 0) };
                request.attempts.push(attempt);
                decision = evaluate_fallback(&policy, &request, &snapshot, &cursors, seed);
                if !attempt.outcome.allows_fallback() {
                    prop_assert_eq!(decision.clone().unwrap_err(), FallbackRefusal::Outcome(attempt.outcome));
                }
            }
        }
    }

    #[test]
    fn a_policy_full_of_shared_pools_is_evaluated_once_per_pool() {
        // Every level refers to all pools of the next: 12^7 paths, 85 pools.
        let id = |level: u8, n: u8| level * 12 + n + 1;
        let mut pools = vec![pool(
            200,
            Strategy::Priority,
            (0..12).map(|n| p(id(0, n))).collect(),
        )];
        for level in 0..7 {
            for n in 0..12 {
                let members = if level == 6 {
                    vec![a(n)]
                } else {
                    (0..12).map(|m| p(id(level + 1, m))).collect()
                };
                pools.push(pool(id(level, n), Strategy::Random, members));
            }
        }
        let decision = evaluate(
            &policy(pools),
            &request(),
            &snapshot(0..12),
            &Cursors::new(),
            3,
        );
        let Route::Send { fallbacks, .. } = decision.route else {
            panic!()
        };
        assert_eq!(fallbacks.len(), 11);
    }

    #[test]
    fn a_target_is_its_id() {
        for target in [Target::Account(acc(1)), Target::Pool(pol(1))] {
            assert_eq!(target.to_string().parse(), Ok(target));
        }
        assert!("wsp_00000000000000000000000000".parse::<Target>().is_err());
        assert!("usd".parse::<Currency>().is_err());
        assert!("USDT".parse::<Currency>().is_err());
    }
}
