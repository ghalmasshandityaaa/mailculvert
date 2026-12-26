//! Ordered routing rules. The first rule whose condition holds decides; dispatch and the simulator
//! both call [`RuleSet::split`].
//!
//! Conditions use three values. A condition with no data, such as the latency of an unused account,
//! is neither met nor unmet: a rule matches only when it is certain, so `not` over missing data
//! does not match either.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

use jiff::civil::Time;
use serde::{Deserialize, Serialize};

use crate::{
    error::codes,
    id::{CredentialId, PoolId, ProjectId},
    quota::{Weekday, Zone},
    routing::{Cost, Target},
    state::AccountHealth,
    submission::{
        DomainName, EmailAddress, EnvelopeSender, Environment, MessageClass, TenantScope,
    },
    time::Timestamp,
};

const MAX_RULES: usize = 200;
const MAX_CONDITION_DEPTH: usize = 8;
const MAX_CONDITIONS_PER_RULE: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidRuleValue {
    #[error("a name is 1 to 100 characters without control characters")]
    Name,
    #[error("a sender pattern is an address or a domain written as @example.com")]
    SenderPattern,
}

/// Operator-chosen label of a rule or pool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Name(String);

impl Name {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Name {
    type Error = InvalidRuleValue;

    fn try_from(text: String) -> Result<Self, InvalidRuleValue> {
        let valid = (1..=100).contains(&text.chars().count())
            && !text.trim().is_empty()
            && !text.chars().any(char::is_control);
        valid.then_some(Self(text)).ok_or(InvalidRuleValue::Name)
    }
}

/// A full address, or every address of exactly one domain (`@example.com`, subdomains excluded).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SenderPattern {
    Address(EmailAddress),
    Domain(DomainName),
}

impl SenderPattern {
    /// Never matches the null sender. Ignores ASCII case in the local part, so a rule cannot be dodged by changing it.
    pub fn matches(&self, sender: &EnvelopeSender) -> bool {
        let EnvelopeSender::Mailbox(sender) = sender else {
            return false;
        };
        self.matches_address(sender)
    }

    /// Ignores ASCII case like [`SenderPattern::matches`].
    pub fn matches_address(&self, address: &EmailAddress) -> bool {
        match self {
            Self::Address(own) => own.as_str().eq_ignore_ascii_case(address.as_str()),
            Self::Domain(domain) => domain.as_str() == address.domain(),
        }
    }
}

impl FromStr for SenderPattern {
    type Err = InvalidRuleValue;

    fn from_str(text: &str) -> Result<Self, InvalidRuleValue> {
        match text.strip_prefix('@') {
            Some(domain) => domain.parse().ok().map(Self::Domain),
            None => text.parse().ok().map(Self::Address),
        }
        .ok_or(InvalidRuleValue::SenderPattern)
    }
}

impl TryFrom<String> for SenderPattern {
    type Error = InvalidRuleValue;

    fn try_from(text: String) -> Result<Self, InvalidRuleValue> {
        text.parse()
    }
}

impl From<SenderPattern> for String {
    fn from(pattern: SenderPattern) -> Self {
        match pattern {
            SenderPattern::Address(address) => address.as_str().to_owned(),
            SenderPattern::Domain(domain) => format!("@{}", domain.as_str()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    Always,
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Sender(SenderPattern),
    RecipientDomain(DomainName),
    Project(ProjectId),
    Environment(Environment),
    Credential(CredentialId),
    Class(MessageClass),
    SizeAbove(u64),
    /// Counts every recipient of the message, not only those still pending.
    RecipientsAbove(u32),
    /// Local time from `from` up to but not including `until`; past midnight when `until` is
    /// earlier.
    TimeOfDay {
        zone: Zone,
        from: Time,
        until: Time,
    },
    Weekday {
        zone: Zone,
        days: BTreeSet<Weekday>,
    },
    RemainingQuotaBelow {
        target: Target,
        percent: u8,
    },
    Health {
        target: Target,
        is: AccountHealth,
    },
    LatencyAbove {
        target: Target,
        millis: u32,
    },
    /// No data when the target is priced in another currency.
    CostAbove {
        target: Target,
        cost: Cost,
    },
}

codes! {
    /// Why a condition did not hold.
    Mismatch {
        NotMet = "not_met",
        NoData = "no_data",
    }

    Issue {
        TooManyRules = "too_many_rules",
        TooDeep = "too_deep",
        TooManyConditions = "too_many_conditions",
        EmptyGroup = "empty_group",
        PercentOutOfRange = "percent_out_of_range",
        EmptyTimeRange = "empty_time_range",
        NoWeekdays = "no_weekdays",
        NeverMatches = "never_matches",
        /// `related` is the unconditional rule that always wins first.
        ShadowedRule = "shadowed_rule",
        UnknownPool = "unknown_pool",
        UnknownAccount = "unknown_account",
        TooManyPools = "too_many_pools",
        TooManyMembers = "too_many_members",
        DuplicatePool = "duplicate_pool",
        EmptyPool = "empty_pool",
        DuplicateMember = "duplicate_member",
        ZeroTotalWeight = "zero_total_weight",
        MixedCurrencies = "mixed_currencies",
        DuplicateFallback = "duplicate_fallback",
        FallbackWithoutOutcome = "fallback_without_outcome",
        /// Falling back after this outcome could duplicate mail or bypass a refusal.
        OutcomeForbidsFallback = "outcome_forbids_fallback",
        /// `related` is the pool the chain returns to.
        Cycle = "cycle",
        NestedTooDeep = "nested_too_deep",
        UnreachablePool = "unreachable_pool",
        CaptureOnlyInProduction = "capture_only_in_production",
    }
}

/// One finding, with a path into the submitted document such as `rules[2].when.all[0]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub at: String,
    pub issue: Issue,
    pub related: Option<String>,
}

impl Problem {
    pub(crate) fn new(at: impl Into<String>, issue: Issue) -> Self {
        Self {
            at: at.into(),
            issue,
            related: None,
        }
    }

    pub(crate) fn related_to(self, location: String) -> Self {
        Self {
            related: Some(location),
            ..self
        }
    }
}

/// Everything wrong with a document, not only the first finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, thiserror::Error)]
pub struct Problems(pub Vec<Problem>);

impl fmt::Display for Problems {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, problem) in self.0.iter().enumerate() {
            let separator = if i == 0 { "" } else { "; " };
            write!(f, "{separator}{}: {}", problem.at, problem.issue)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    UsePool(PoolId),
    Deny,
    /// Keep the message for inspection and send nothing.
    Capture,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: Name,
    pub when: Condition,
    pub action: Action,
}

/// What is known about an account or pool; `None` is missing data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TargetFacts {
    pub remaining_quota_ppm: Option<u32>,
    pub health: Option<AccountHealth>,
    pub latency_millis: Option<u32>,
    pub cost: Option<Cost>,
}

#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub now: Timestamp,
    pub tenant: TenantScope,
    pub sender: &'a EnvelopeSender,
    pub credential: Option<CredentialId>,
    pub class: MessageClass,
    pub size: u64,
    /// Recipients of the whole message.
    pub recipients: u32,
    pub targets: &'a BTreeMap<Target, TargetFacts>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Matched {
    pub index: usize,
    pub name: Name,
    pub action: Action,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub index: usize,
    pub name: Name,
    pub because: Vec<Unmet>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Unmet {
    /// Path inside the rule, such as `when.all[1]`.
    pub at: String,
    pub condition: &'static str,
    pub reason: Mismatch,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Evaluation {
    /// `None` when no rule matched and the policy default applies.
    pub matched: Option<Matched>,
    /// Every rule before the matching one, in order.
    pub skipped: Vec<Skipped>,
}

/// Recipients that share a matching rule and therefore an action.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Group {
    /// Positions in the list given to [`RuleSet::split`].
    pub recipients: Vec<usize>,
    pub evaluation: Evaluation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    Met,
    NotMet,
    NoData,
}

impl From<bool> for Truth {
    fn from(met: bool) -> Self {
        if met { Self::Met } else { Self::NotMet }
    }
}

impl Condition {
    const fn code(&self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::All(_) => "all",
            Self::Any(_) => "any",
            Self::Not(_) => "not",
            Self::Sender(_) => "sender",
            Self::RecipientDomain(_) => "recipient_domain",
            Self::Project(_) => "project",
            Self::Environment(_) => "environment",
            Self::Credential(_) => "credential",
            Self::Class(_) => "class",
            Self::SizeAbove(_) => "size_above",
            Self::RecipientsAbove(_) => "recipients_above",
            Self::TimeOfDay { .. } => "time_of_day",
            Self::Weekday { .. } => "weekday",
            Self::RemainingQuotaBelow { .. } => "remaining_quota_below",
            Self::Health { .. } => "health",
            Self::LatencyAbove { .. } => "latency_above",
            Self::CostAbove { .. } => "cost_above",
        }
    }

    /// Kleene logic over the groups; `leaf` answers for everything else.
    fn truth(&self, leaf: &impl Fn(&Self) -> Truth) -> Truth {
        let combine = |items: &[Self], decisive: Truth, otherwise: Truth| {
            let mut result = otherwise;
            for item in items {
                match item.truth(leaf) {
                    truth if truth == decisive => return decisive,
                    Truth::NoData => result = Truth::NoData,
                    _ => {}
                }
            }
            result
        };
        match self {
            Self::Always => Truth::Met,
            Self::All(items) => combine(items, Truth::NotMet, Truth::Met),
            Self::Any(items) => combine(items, Truth::Met, Truth::NotMet),
            Self::Not(inner) => match inner.truth(leaf) {
                Truth::Met => Truth::NotMet,
                Truth::NotMet => Truth::Met,
                Truth::NoData => Truth::NoData,
            },
            _ => leaf(self),
        }
    }

    /// The answer that holds for every message, or for every message of `environment`.
    fn fixed_truth(&self, environment: Option<Environment>) -> Truth {
        self.truth(&|leaf| match (leaf, environment) {
            (Self::Environment(wanted), Some(actual)) => (*wanted == actual).into(),
            _ => Truth::NoData,
        })
    }

    fn holds(&self, facts: &Facts<'_>, recipient: &str) -> Truth {
        let about = |target: &Target| facts.targets.get(target).copied().unwrap_or_default();
        let known = |met: Option<bool>| met.map_or(Truth::NoData, Truth::from);
        match self {
            Self::Always | Self::All(_) | Self::Any(_) | Self::Not(_) => {
                self.truth(&|leaf| leaf.holds(facts, recipient))
            }
            Self::Sender(pattern) => pattern.matches(facts.sender).into(),
            Self::RecipientDomain(domain) => (domain.as_str() == recipient).into(),
            Self::Project(id) => (*id == facts.tenant.project).into(),
            Self::Environment(environment) => (*environment == facts.tenant.environment).into(),
            Self::Credential(id) => (Some(*id) == facts.credential).into(),
            Self::Class(class) => (*class == facts.class).into(),
            Self::SizeAbove(size) => (facts.size > *size).into(),
            Self::RecipientsAbove(count) => (facts.recipients > *count).into(),
            Self::TimeOfDay { zone, from, until } => known(zone.local(facts.now).ok().map(|now| {
                let now = now.time();
                if from < until {
                    *from <= now && now < *until
                } else {
                    *from <= now || now < *until
                }
            })),
            Self::Weekday { zone, days } => known(
                zone.local(facts.now)
                    .ok()
                    .map(|now| days.contains(&now.weekday().into())),
            ),
            Self::RemainingQuotaBelow { target, percent } => known(
                about(target)
                    .remaining_quota_ppm
                    .map(|left| left < u32::from(*percent) * 10_000),
            ),
            Self::Health { target, is } => known(about(target).health.map(|health| health == *is)),
            Self::LatencyAbove { target, millis } => known(
                about(target)
                    .latency_millis
                    .map(|latency| latency > *millis),
            ),
            Self::CostAbove { target, cost } => known(
                about(target)
                    .cost
                    .filter(|actual| actual.currency == cost.currency)
                    .map(|actual| actual.micros > cost.micros),
            ),
        }
    }

    /// Collects the conditions that kept this one from holding.
    fn explain(&self, at: &str, facts: &Facts<'_>, recipient: &str, unmet: &mut Vec<Unmet>) {
        let reason = match self.holds(facts, recipient) {
            Truth::Met => return,
            Truth::NotMet => Mismatch::NotMet,
            Truth::NoData => Mismatch::NoData,
        };
        match self {
            Self::All(items) | Self::Any(items) => {
                for (i, item) in items.iter().enumerate() {
                    item.explain(
                        &format!("{at}.{}[{i}]", self.code()),
                        facts,
                        recipient,
                        unmet,
                    );
                }
            }
            _ => unmet.push(Unmet {
                at: at.to_owned(),
                condition: self.code(),
                reason,
            }),
        }
    }

    fn check(&self, at: &str, depth: usize, count: &mut usize, problems: &mut Vec<Problem>) {
        *count += 1;
        if depth > MAX_CONDITION_DEPTH {
            problems.push(Problem::new(at, Issue::TooDeep));
            return;
        }
        match self {
            Self::All(items) | Self::Any(items) => {
                if items.is_empty() {
                    problems.push(Problem::new(at, Issue::EmptyGroup));
                }
                for (i, item) in items.iter().enumerate() {
                    item.check(
                        &format!("{at}.{}[{i}]", self.code()),
                        depth + 1,
                        count,
                        problems,
                    );
                }
            }
            Self::Not(inner) => inner.check(&format!("{at}.not"), depth + 1, count, problems),
            Self::RemainingQuotaBelow { percent, .. } if !(1..=100).contains(percent) => {
                problems.push(Problem::new(at, Issue::PercentOutOfRange));
            }
            Self::TimeOfDay { from, until, .. } if from == until => {
                problems.push(Problem::new(at, Issue::EmptyTimeRange));
            }
            Self::Weekday { days, .. } if days.is_empty() => {
                problems.push(Problem::new(at, Issue::NoWeekdays));
            }
            _ => {}
        }
    }

    /// Visits every account or pool a condition asks about, with its location.
    pub(crate) fn targets(&self, at: &str, visit: &mut impl FnMut(&str, Target)) {
        match self {
            Self::All(items) | Self::Any(items) => {
                for (i, item) in items.iter().enumerate() {
                    item.targets(&format!("{at}.{}[{i}]", self.code()), visit);
                }
            }
            Self::Not(inner) => inner.targets(&format!("{at}.not"), visit),
            Self::RemainingQuotaBelow { target, .. }
            | Self::Health { target, .. }
            | Self::LatencyAbove { target, .. }
            | Self::CostAbove { target, .. } => visit(at, *target),
            _ => {}
        }
    }
}

/// Rules in order of precedence, checked for internal mistakes.
///
/// References to pools and accounts are checked by [`crate::routing::Policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Rule>")]
pub struct RuleSet(Vec<Rule>);

impl TryFrom<Vec<Rule>> for RuleSet {
    type Error = Problems;

    fn try_from(rules: Vec<Rule>) -> Result<Self, Problems> {
        let problems = check(&rules);
        if problems.is_empty() {
            Ok(Self(rules))
        } else {
            Err(Problems(problems))
        }
    }
}

pub(crate) fn check(rules: &[Rule]) -> Vec<Problem> {
    let mut problems = Vec::new();
    if rules.len() > MAX_RULES {
        problems.push(Problem::new("rules", Issue::TooManyRules));
        return problems;
    }
    let mut unconditional = None;
    for (i, rule) in rules.iter().enumerate() {
        let at = format!("rules[{i}]");
        let when = format!("{at}.when");
        let before = problems.len();
        let mut count = 0;
        rule.when.check(&when, 1, &mut count, &mut problems);
        if count > MAX_CONDITIONS_PER_RULE {
            problems.push(Problem::new(&when, Issue::TooManyConditions));
        }
        if let Some(winner) = unconditional {
            let winner = format!("rules[{winner}]");
            problems.push(Problem::new(at, Issue::ShadowedRule).related_to(winner));
        } else if problems.len() == before {
            match rule.when.fixed_truth(None) {
                Truth::Met => unconditional = Some(i),
                Truth::NotMet => problems.push(Problem::new(when, Issue::NeverMatches)),
                Truth::NoData => {}
            }
        }
    }
    problems
}

/// The actions that mail of `environment` can reach, by rule index, and whether the default is
/// among them. Errs toward "can reach".
pub(crate) fn reachable_actions(rules: &[Rule], environment: Environment) -> (Vec<usize>, bool) {
    let mut reachable = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        match rule.when.fixed_truth(Some(environment)) {
            Truth::NotMet => {}
            Truth::NoData => reachable.push(i),
            Truth::Met => {
                reachable.push(i);
                return (reachable, false);
            }
        }
    }
    (reachable, true)
}

impl RuleSet {
    pub fn rules(&self) -> &[Rule] {
        &self.0
    }

    /// Finds the first rule that holds for one recipient.
    pub fn evaluate(&self, facts: &Facts<'_>, recipient: &EmailAddress) -> Evaluation {
        let recipient = recipient.domain();
        let mut skipped = Vec::new();
        for (index, rule) in self.0.iter().enumerate() {
            if rule.when.holds(facts, recipient) == Truth::Met {
                let matched = Some(Matched {
                    index,
                    name: rule.name.clone(),
                    action: rule.action,
                });
                return Evaluation { matched, skipped };
            }
            let mut because = Vec::new();
            rule.when.explain("when", facts, recipient, &mut because);
            skipped.push(Skipped {
                index,
                name: rule.name.clone(),
                because,
            });
        }
        Evaluation {
            matched: None,
            skipped,
        }
    }

    /// Splits recipients into groups by the rule that matched, in order of first appearance.
    ///
    /// Each group is routed on its own, so a deny for one domain does not stop the others. The
    /// explanation of earlier rules is that of the group's first recipient.
    pub fn split(&self, facts: &Facts<'_>, recipients: &[EmailAddress]) -> Vec<Group> {
        let mut groups: Vec<Group> = Vec::new();
        let mut group_of_rule = BTreeMap::new();
        let mut group_of_domain = BTreeMap::new();
        for (i, recipient) in recipients.iter().enumerate() {
            let group = *group_of_domain
                .entry(recipient.domain())
                .or_insert_with(|| {
                    let evaluation = self.evaluate(facts, recipient);
                    let rule = evaluation.matched.as_ref().map(|m| m.index);
                    *group_of_rule.entry(rule).or_insert_with(|| {
                        groups.push(Group {
                            recipients: Vec::new(),
                            evaluation,
                        });
                        groups.len() - 1
                    })
                });
            groups[group].recipients.push(i);
        }
        groups
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;
    use crate::id::{AccountId, WorkspaceId};

    const EPOCH: Timestamp = Timestamp::from_micros(0);

    fn account(n: u8) -> Target {
        Target::Account(AccountId::new(EPOCH, [n; 10]))
    }

    fn rule(when: serde_json::Value, action: Action) -> Rule {
        Rule {
            name: Name("rule".to_owned()),
            when: serde_json::from_value(when).unwrap(),
            action,
        }
    }

    fn rules(conditions: &[serde_json::Value]) -> RuleSet {
        let rules: Vec<_> = conditions
            .iter()
            .map(|when| rule(when.clone(), Action::Deny))
            .collect();
        rules.try_into().unwrap()
    }

    fn issues(conditions: &[serde_json::Value]) -> Vec<(String, Issue)> {
        let rules: Vec<_> = conditions
            .iter()
            .map(|when| rule(when.clone(), Action::Deny))
            .collect();
        check(&rules).into_iter().map(|p| (p.at, p.issue)).collect()
    }

    fn at(text: &str) -> Timestamp {
        Timestamp::from_micros(text.parse::<jiff::Timestamp>().unwrap().as_microsecond())
    }

    struct Fixture {
        sender: EnvelopeSender,
        targets: BTreeMap<Target, TargetFacts>,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                sender: EnvelopeSender::Mailbox("Billing@shop.example".parse().unwrap()),
                targets: BTreeMap::new(),
            }
        }

        fn facts(&self) -> Facts<'_> {
            Facts {
                now: at("2026-06-01T12:00:00Z"),
                tenant: TenantScope {
                    workspace: WorkspaceId::new(EPOCH, [1; 10]),
                    project: ProjectId::new(EPOCH, [1; 10]),
                    environment: Environment::Production,
                },
                sender: &self.sender,
                credential: None,
                class: MessageClass::Transactional,
                size: 1000,
                recipients: 3,
                targets: &self.targets,
            }
        }
    }

    fn matches(when: serde_json::Value, facts: &Facts<'_>) -> bool {
        rules(&[when])
            .evaluate(facts, &"to@mail.example".parse().unwrap())
            .matched
            .is_some()
    }

    #[test]
    fn senders_match_by_exact_domain_and_without_local_part_case() {
        let fixture = Fixture::new();
        let facts = fixture.facts();
        assert!(matches(json!({"sender": "billing@shop.example"}), &facts));
        assert!(matches(json!({"sender": "@shop.example"}), &facts));
        assert!(!matches(json!({"sender": "@hop.example"}), &facts));
        assert!(!matches(json!({"sender": "@other.example"}), &facts));
        let bounce = Facts {
            sender: &EnvelopeSender::Null,
            ..facts
        };
        assert!(!matches(json!({"sender": "@shop.example"}), &bounce));
    }

    #[test]
    fn limits_are_exclusive() {
        let fixture = Fixture::new();
        let facts = fixture.facts();
        assert!(!matches(json!({"size_above": 1000}), &facts));
        assert!(matches(json!({"size_above": 999}), &facts));
        assert!(!matches(json!({"recipients_above": 3}), &facts));
        assert!(matches(json!({"recipients_above": 2}), &facts));
    }

    #[test]
    fn time_ranges_use_local_time_and_may_cross_midnight() {
        let fixture = Fixture::new();
        let night = json!({"time_of_day": {"zone": "Asia/Jakarta", "from": "22:00:00", "until": "06:00:00"}});
        let is_night = |now| {
            matches(
                night.clone(),
                &Facts {
                    now: at(now),
                    ..fixture.facts()
                },
            )
        };
        assert!(!is_night("2026-06-01T14:59:59Z"));
        assert!(is_night("2026-06-01T15:00:00Z"));
        assert!(is_night("2026-06-01T22:59:59Z"));
        assert!(!is_night("2026-06-01T23:00:00Z"));
        // Monday 20:00 UTC is already Tuesday in Jakarta.
        let tuesday = json!({"weekday": {"zone": "Asia/Jakarta", "days": ["tuesday"]}});
        let facts = Facts {
            now: at("2026-06-01T20:00:00Z"),
            ..fixture.facts()
        };
        assert!(matches(tuesday, &facts));
    }

    #[test]
    fn missing_data_neither_matches_nor_can_be_negated() {
        let slow = json!({"latency_above": {"target": account(1), "millis": 500}});
        let mut fixture = Fixture::new();
        assert!(!matches(slow.clone(), &fixture.facts()));
        assert!(!matches(json!({"not": slow}), &fixture.facts()));
        assert!(matches(json!({"any": [slow, "always"]}), &fixture.facts()));
        let facts = TargetFacts {
            latency_millis: Some(500),
            ..TargetFacts::default()
        };
        fixture.targets.insert(account(1), facts);
        assert!(matches(json!({"not": slow}), &fixture.facts()));
    }

    #[test]
    fn target_conditions_read_the_named_target() {
        let mut fixture = Fixture::new();
        let cost = |micros, currency: &str| Cost {
            micros,
            currency: currency.parse().unwrap(),
        };
        fixture.targets.insert(
            account(1),
            TargetFacts {
                remaining_quota_ppm: Some(99_999),
                health: Some(AccountHealth::Degraded),
                latency_millis: None,
                cost: Some(cost(500, "USD")),
            },
        );
        let facts = fixture.facts();
        let quota = |n, percent| json!({"remaining_quota_below": {"target": account(n), "percent": percent}});
        assert!(matches(quota(1, 10), &facts));
        assert!(!matches(quota(1, 9), &facts));
        assert!(!matches(quota(2, 10), &facts));
        assert!(matches(
            json!({"health": {"target": account(1), "is": "degraded"}}),
            &facts
        ));
        let dearer = |cost: Cost| json!({"cost_above": {"target": account(1), "cost": cost}});
        assert!(matches(dearer(cost(499, "USD")), &facts));
        assert!(!matches(dearer(cost(499, "IDR")), &facts));
    }

    #[test]
    fn the_first_match_wins_and_earlier_rules_are_explained() {
        let fixture = Fixture::new();
        let set = rules(&[
            json!({"all": [{"environment": "production"}, {"class": "otp"}, {"size_above": 5000}]}),
            json!({"not": {"environment": "production"}}),
            json!({"health": {"target": account(1), "is": "healthy"}}),
            json!({"environment": "production"}),
            json!("always"),
        ]);
        let evaluation = set.evaluate(&fixture.facts(), &"to@mail.example".parse().unwrap());
        assert_eq!(evaluation.matched.unwrap().index, 3);
        let because: Vec<Vec<_>> = evaluation
            .skipped
            .iter()
            .map(|s| {
                s.because
                    .iter()
                    .map(|u| (u.at.as_str(), u.condition, u.reason))
                    .collect()
            })
            .collect();
        assert_eq!(
            because,
            [
                vec![
                    ("when.all[1]", "class", Mismatch::NotMet),
                    ("when.all[2]", "size_above", Mismatch::NotMet),
                ],
                vec![("when", "not", Mismatch::NotMet)],
                vec![("when", "health", Mismatch::NoData)],
            ]
        );
    }

    #[test]
    fn recipients_split_by_matching_rule() {
        let fixture = Fixture::new();
        let set = rules(&[
            json!({"recipient_domain": "blocked.example"}),
            json!({"any": [{"recipient_domain": "a.example"}, {"recipient_domain": "b.example"}]}),
        ]);
        let recipients: Vec<EmailAddress> = [
            "to@a.example",
            "to@x.example",
            "to@blocked.example",
            "to@b.example",
            "to@a.example",
        ]
        .iter()
        .map(|d| d.parse().unwrap())
        .collect();
        let groups: Vec<_> = set
            .split(&fixture.facts(), &recipients)
            .into_iter()
            .map(|g| (g.evaluation.matched.map(|m| m.index), g.recipients))
            .collect();
        assert_eq!(
            groups,
            [
                (Some(1), vec![0, 3, 4]),
                (None, vec![1]),
                (Some(0), vec![2])
            ]
        );
    }

    #[test]
    fn validation_reports_every_problem_with_its_location() {
        let found = issues(&[
            json!({"all": [{"any": []}, {"not": {"remaining_quota_below": {"target": account(1), "percent": 101}}}]}),
            json!({"time_of_day": {"zone": "UTC", "from": "08:00:00", "until": "08:00:00"}}),
            json!({"weekday": {"zone": "UTC", "days": []}}),
            json!({"not": "always"}),
        ]);
        let expected = [
            ("rules[0].when.all[0]", Issue::EmptyGroup),
            ("rules[0].when.all[1].not", Issue::PercentOutOfRange),
            ("rules[1].when", Issue::EmptyTimeRange),
            ("rules[2].when", Issue::NoWeekdays),
            ("rules[3].when", Issue::NeverMatches),
        ];
        assert_eq!(found, expected.map(|(at, issue)| (at.to_owned(), issue)));
    }

    #[test]
    fn rules_after_an_unconditional_one_are_shadowed() {
        let otp = json!({"class": "otp"});
        assert_eq!(issues(&[otp.clone(), json!("always")]), []);
        let hidden_always = json!({"any": [otp, {"all": ["always", "always"]}]});
        let set = [hidden_always, otp.clone(), json!("always")];
        let set: Vec<_> = set
            .into_iter()
            .map(|when| rule(when, Action::Deny))
            .collect();
        let found: Vec<_> = check(&set)
            .into_iter()
            .map(|p| (p.at, p.issue, p.related))
            .collect();
        let shadowed = |at: &str| {
            (
                at.to_owned(),
                Issue::ShadowedRule,
                Some("rules[0]".to_owned()),
            )
        };
        assert_eq!(found, [shadowed("rules[1]"), shadowed("rules[2]")]);
    }

    #[test]
    fn nesting_and_size_are_bounded() {
        let nested = |depth: usize| {
            (1..depth).fold(json!({"class": "otp"}), |inner, _| json!({"not": inner}))
        };
        assert_eq!(issues(&[nested(8)]), []);
        let too_deep = format!("rules[0].when{}", ".not".repeat(8));
        assert_eq!(issues(&[nested(12)]), [(too_deep, Issue::TooDeep)]);
        let wide = |n: usize| json!({"any": vec![json!({"class": "otp"}); n]});
        assert_eq!(issues(&[wide(99)]), []);
        assert_eq!(
            issues(&[wide(100)]),
            [("rules[0].when".to_owned(), Issue::TooManyConditions)]
        );
        assert_eq!(
            issues(&vec![nested(1); 201]),
            [("rules".to_owned(), Issue::TooManyRules)]
        );
        let stored = json!([{"name": "x", "when": {"all": []}, "action": "deny"}]);
        assert!(serde_json::from_value::<RuleSet>(stored).is_err());
    }

    #[test]
    fn reachable_actions_follow_the_environment() {
        let set = |conditions: &[serde_json::Value]| rules(conditions).0;
        let staging = json!({"environment": "staging"});
        let production = json!({"environment": "production"});
        let reach = |rules: &[Rule]| reachable_actions(rules, Environment::Production);
        assert_eq!(
            reach(&set(&[staging.clone(), json!({"class": "otp"})])),
            (vec![1], true)
        );
        assert_eq!(
            reach(&set(&[production, staging.clone()])),
            (vec![0], false)
        );
        assert_eq!(reach(&set(&[json!({"not": staging})])), (vec![0], false));
        let staging_otp = json!({"all": [{"class": "otp"}, {"environment": "staging"}]});
        assert_eq!(reach(&set(&[staging_otp])), (vec![], true));
    }

    fn any_condition() -> impl Strategy<Value = Condition> {
        let zone = || Zone::from_str("Asia/Jakarta").unwrap();
        let leaf = prop_oneof![
            Just(Condition::Always),
            prop::sample::select(Environment::ALL).prop_map(Condition::Environment),
            prop::sample::select(MessageClass::ALL).prop_map(Condition::Class),
            (0_u64..2000).prop_map(Condition::SizeAbove),
            (0_u32..6).prop_map(Condition::RecipientsAbove),
            (0_u8..3, any::<u32>()).prop_map(|(n, millis)| Condition::LatencyAbove {
                target: account(n),
                millis
            }),
            prop::sample::subsequence(Weekday::ALL, 1..=7).prop_map(move |days| {
                Condition::Weekday {
                    zone: zone(),
                    days: days.into_iter().collect(),
                }
            }),
        ];
        leaf.prop_recursive(4, 24, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 1..4).prop_map(Condition::All),
                prop::collection::vec(inner.clone(), 1..4).prop_map(Condition::Any),
                inner.prop_map(|c| Condition::Not(Box::new(c))),
            ]
        })
    }

    proptest! {
        #[test]
        fn json_round_trips_and_uses_the_reported_codes(condition in any_condition()) {
            let value = serde_json::to_value(&condition).unwrap();
            let tag = value.as_str().or_else(|| value.as_object()?.keys().next().map(String::as_str));
            prop_assert_eq!(tag, Some(condition.code()));
            prop_assert_eq!(serde_json::from_value::<Condition>(value).unwrap(), condition);
        }

        #[test]
        fn every_skipped_rule_is_explained_and_static_answers_hold(condition in any_condition(), latency in any::<Option<u32>>()) {
            let mut fixture = Fixture::new();
            fixture.targets.insert(account(1), TargetFacts { latency_millis: latency, ..TargetFacts::default() });
            let facts = fixture.facts();
            let recipient = "mail.example";
            let truth = condition.holds(&facts, recipient);
            let mut unmet = Vec::new();
            condition.explain("when", &facts, recipient, &mut unmet);
            prop_assert_eq!(unmet.is_empty(), truth == Truth::Met);
            for environment in [None, Some(facts.tenant.environment)] {
                let fixed = condition.fixed_truth(environment);
                prop_assert!(fixed == Truth::NoData || fixed == truth);
            }
        }
    }
}
