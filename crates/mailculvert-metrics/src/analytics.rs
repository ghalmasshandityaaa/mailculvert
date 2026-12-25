//! What the numbers mean: unusual hours, cost, and how long a quota lasts.

use std::{collections::BTreeMap, ops::Range};

use mailculvert_app::operate::LimitUse;
use mailculvert_domain::{
    id::{AccountId, LimitId},
    permission::Scope,
    quota::{Charge, ChargeBasis, ChargingRule, Forecast, Unit as QuotaUnit, Zone},
    routing::{Cost, Currency},
    time::Timestamp,
};
use serde::Serialize;

use crate::{
    calendar::{Calendar, Step},
    catalogue::{Count, Counter, Dimension, Measure, Selector, codes},
    database::MetricsStore,
    query::{Note, Plan, Query, QueryError, Reader, is_whole, sums},
};

// Unusual hours ---------------------------------------------------------------------

/// Earlier weeks that are looked at, and how many of them must have complete data.
const WEEKS: i64 = 8;
const MIN_WEEKS: usize = 4;
/// So many times the usual spread away from the usual value is unusual.
const UNUSUAL: f64 = 4.0;
/// Makes the median deviation comparable to a standard deviation.
const MAD_SCALE: f64 = 1.4826;

codes! {
    Verdict {
        Usual = "usual",
        High = "high",
        Low = "low",
        /// Fewer than four earlier weeks have complete data for this hour.
        NotEnoughHistory = "not_enough_history",
        /// The hour itself is not over, not counted yet, or has a gap.
        Incomplete = "incomplete",
    }
}

/// One hour against the same local hour of the same weekday in the eight weeks before.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Anomaly {
    pub start: Timestamp,
    pub end: Timestamp,
    pub verdict: Verdict,
    pub value: Option<f64>,
    /// The median of the earlier weeks.
    pub usual: Option<f64>,
    /// How far from it, in units of the usual spread. Negative below.
    pub score: Option<f64>,
    pub weeks: usize,
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len() % 2 == 1 {
        values[middle]
    } else {
        f64::midpoint(values[middle - 1], values[middle])
    }
}

/// The usual value and the distance from it. The spread is the median absolute deviation, but at least
/// what chance alone does to a count (its square root), and at least 1.
fn distance(value: f64, history: &mut [f64]) -> (f64, f64) {
    let usual = median(history);
    history.iter_mut().for_each(|v| *v = (*v - usual).abs());
    let spread = (MAD_SCALE * median(history)).max(usual.sqrt()).max(1.0);
    (usual, (value - usual) / spread)
}

impl MetricsStore {
    /// Compares the hour that contains `moment`.
    pub async fn anomaly(
        &self,
        scopes: &[Scope],
        count: Count,
        filter: &[(Dimension, Vec<String>)],
        zone: &Zone,
        moment: Timestamp,
    ) -> Result<Anomaly, QueryError> {
        const HOURLY: Step = Step::Hours(std::num::NonZeroU16::MIN);
        let mut calendar = Calendar::new(zone.clone());
        let hour = calendar.point(HOURLY, moment)?;
        let hour = hour.ok_or(QueryError::EmptyRange)?;
        let mut hours = vec![hour.clone()];
        for week in 1..=WEEKS {
            let start = calendar.days_before(hour.start, 7 * week)?;
            hours.extend(calendar.point(HOURLY, start)?);
        }
        let mut values = Vec::with_capacity(hours.len());
        for hour in hours {
            let mut query = Query::new(Measure::Count(count), hour, HOURLY, zone.clone());
            query.filter = filter.to_vec();
            let total = self.query(scopes, &query).await?.total;
            values.push(total.value.filter(|_| is_whole(&total)));
        }
        let value = values.remove(0);
        let mut history: Vec<f64> = values.into_iter().flatten().collect();
        let weeks = history.len();
        let compared = value
            .filter(|_| weeks >= MIN_WEEKS)
            .map(|value| distance(value, &mut history));
        let verdict = match (value, compared) {
            (None, _) => Verdict::Incomplete,
            (_, None) => Verdict::NotEnoughHistory,
            (_, Some((_, score))) if score >= UNUSUAL => Verdict::High,
            (_, Some((_, score))) if score <= -UNUSUAL => Verdict::Low,
            _ => Verdict::Usual,
        };
        Ok(Anomaly {
            start: hour.start,
            end: hour.end,
            verdict,
            value,
            usual: compared.map(|(usual, _)| usual),
            score: compared.map(|(_, score)| score),
            weeks,
        })
    }
}

// Cost ------------------------------------------------------------------------------

codes! {
    PriceSource {
        /// Typed in by an operator.
        Operator = "operator",
        /// From a price list that came with the program.
        PriceList = "price_list",
    }

    Confidence {
        High = "high",
        Medium = "medium",
        Low = "low",
    }

    /// Why an estimate is not better than it is.
    Doubt {
        /// Some mail went through accounts without a price. It is not in the sum.
        Unpriced = "unpriced",
        /// The time is not over, not counted yet, or has a gap.
        IncompleteData = "incomplete_data",
        /// The price is newer than the start of the range, or its age is not known.
        PriceChanged = "price_changed",
        PriceList = "price_list",
        /// Nobody knows whether the provider took these. They are counted as charged.
        UnknownOutcomes = "unknown_outcomes",
    }
}

impl Doubt {
    const fn leaves(self) -> Confidence {
        match self {
            Self::Unpriced | Self::IncompleteData => Confidence::Low,
            Self::PriceChanged | Self::PriceList | Self::UnknownOutcomes => Confidence::Medium,
        }
    }
}

/// What an account costs for each message or recipient, whichever its provider charges for.
#[derive(Clone, Copy, Debug)]
pub struct AccountPrice {
    pub account: AccountId,
    pub cost: Cost,
    pub charging: ChargingRule,
    pub source: PriceSource,
    /// `None` when not known.
    pub since: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Money {
    pub micros: u64,
    pub currency: Currency,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccountCost {
    pub account: String,
    pub attempts: u64,
    /// Messages or recipients that the provider charges for. Absent without a price.
    pub charged_units: Option<u64>,
    pub cost: Option<Money>,
    pub source: Option<PriceSource>,
}

/// What the same mail would have cost through the reference account, less what it did cost.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Saving {
    pub reference: AccountId,
    /// Negative when the reference would have been cheaper.
    pub micros: i64,
    pub currency: Currency,
    /// Accounts with mail that have no price, or one in another currency.
    pub left_out: Vec<String>,
}

/// List prices times what was sent, without free allowances and volume discounts. Never an invoice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CostReport {
    pub range: Range<Timestamp>,
    pub accounts: Vec<AccountCost>,
    /// One sum for each currency. They are never added up.
    pub totals: Vec<Money>,
    /// `None` without a reference, or when it has no price.
    pub saving: Option<Saving>,
    pub confidence: Confidence,
    pub doubts: Vec<Doubt>,
}

/// Attempts of one account that ended the same way.
#[derive(Clone, Copy, Debug, Default)]
struct Volume {
    attempts: u64,
    tried: u64,
    handed_over: u64,
}

/// The units a provider charges, by the rules that also settle its quota.
fn charged(outcomes: &BTreeMap<String, Volume>, charging: ChargingRule) -> u64 {
    let per_message = charging.basis == ChargeBasis::PerMessage;
    let units = |(outcome, volume): (&String, &Volume)| {
        let all = if per_message {
            volume.attempts
        } else {
            volume.tried
        };
        let when = |charge| if charge == Charge::Charged { all } else { 0 };
        match outcome.as_str() {
            "accepted" | "unknown" => all,
            // Why the others were refused is not known here; for good is the usual case.
            "partial" if !per_message && charging.rejected == Charge::Free => volume.handed_over,
            "partial" => all,
            "permanent_rejection" | "policy_denied" => when(charging.rejected),
            "pre_submission_failure" => 0,
            _ => when(charging.failed),
        }
    };
    outcomes.iter().map(units).sum()
}

fn price(units: u64, cost: Cost) -> Money {
    Money {
        micros: units.saturating_mul(cost.micros),
        currency: cost.currency,
    }
}

impl MetricsStore {
    /// Estimates the cost of the mail inside of `scopes`. `prices` holds the accounts whose price the
    /// caller may see.
    pub async fn cost(
        &self,
        scopes: &[Scope],
        filter: &[(Dimension, Vec<String>)],
        (range, zone): (Range<Timestamp>, &Zone),
        prices: &[AccountPrice],
        reference: Option<AccountId>,
    ) -> Result<CostReport, QueryError> {
        let measure = Measure::Count(Count::Attempts);
        let mut query = Query::new(measure, range, Step::Whole, zone.clone());
        query.filter = filter.to_vec();
        query.check()?;
        let plan = Plan::new(self, (query.step, zone), &query.range, 1)?;
        let reader = Reader::new(scopes, &query, plan);
        let place = (reader.plan.level, &reader.plan.range);
        let group = [Dimension::Account, Dimension::Outcome];
        let mut tx = self.db.read().await?;
        let mut accounts = BTreeMap::<String, BTreeMap<String, Volume>>::new();
        for counter in [Counter::Attempts, Counter::Tried, Counter::HandedOver] {
            let selector = Selector {
                counter,
                outcomes: &[],
                reporting: false,
            };
            let found = sums(&mut tx, &reader.rows, selector, place, &group, None, false).await?;
            for (key, _, amount) in found {
                let Ok([account, outcome]) = <[String; 2]>::try_from(key) else {
                    continue;
                };
                let volume = accounts.entry(account).or_default();
                let volume = volume.entry(outcome).or_default();
                match counter {
                    Counter::Attempts => volume.attempts += amount,
                    Counter::Tried => volume.tried += amount,
                    _ => volume.handed_over += amount,
                }
            }
        }
        let mut doubts = Vec::new();
        if matches!(
            reader.note(&mut tx).await?,
            Some(Note::Partial | Note::Gap | Note::Missing)
        ) {
            doubts.push(Doubt::IncompleteData);
        }
        drop(tx);

        let price_of = |account: &str| prices.iter().find(|p| p.account.to_string() == account);
        let reference = reference.and_then(|id| prices.iter().find(|price| price.account == id));
        let mut saving = reference.map(|price| Saving {
            reference: price.account,
            micros: 0,
            currency: price.cost.currency,
            left_out: Vec::new(),
        });
        let mut totals = BTreeMap::<Currency, u64>::new();
        let mut costs = Vec::with_capacity(accounts.len());
        for (account, outcomes) in accounts {
            let known = price_of(&account);
            let cost = known.map(|known| {
                let units = charged(&outcomes, known.charging);
                (units, price(units, known.cost))
            });
            match (known, &cost) {
                (Some(known), Some((_, cost))) => {
                    let total = totals.entry(cost.currency).or_default();
                    *total = total.saturating_add(cost.micros);
                    if known
                        .since
                        .is_none_or(|since| since > reader.plan.range.start)
                    {
                        doubts.push(Doubt::PriceChanged);
                    }
                    if known.source == PriceSource::PriceList {
                        doubts.push(Doubt::PriceList);
                    }
                }
                _ => doubts.push(Doubt::Unpriced),
            }
            if outcomes.contains_key("unknown") {
                doubts.push(Doubt::UnknownOutcomes);
            }
            if let (Some(saving), Some(reference)) = (&mut saving, reference) {
                match cost {
                    Some((_, cost)) if cost.currency == saving.currency => {
                        let units = charged(&outcomes, reference.charging);
                        let other = price(units, reference.cost).micros;
                        let less = i128::from(other) - i128::from(cost.micros);
                        let less = i64::try_from(less).unwrap_or(i64::MAX);
                        saving.micros = saving.micros.saturating_add(less);
                    }
                    _ => saving.left_out.push(account.clone()),
                }
            }
            costs.push(AccountCost {
                account,
                attempts: outcomes.values().map(|volume| volume.attempts).sum(),
                charged_units: cost.map(|(units, _)| units),
                cost: cost.map(|(_, cost)| cost),
                source: known.map(|known| known.source),
            });
        }
        doubts.sort_unstable();
        doubts.dedup();
        let worst = doubts.iter().map(|doubt| doubt.leaves()).max();
        Ok(CostReport {
            range: reader.plan.range.clone(),
            accounts: costs,
            totals: totals
                .into_iter()
                .map(|(currency, micros)| Money { micros, currency })
                .collect(),
            saving,
            confidence: worst.unwrap_or(Confidence::High),
            doubts,
        })
    }
}

// Quota -----------------------------------------------------------------------------

/// What is left of a limit. The critical store counts it, because it authorizes every send by it; the
/// forecast is that of the domain (`Limit::forecast`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct QuotaStatus {
    pub limit: LimitId,
    pub unit: QuotaUnit,
    pub cap: u64,
    pub remaining: u64,
    /// Consumed and reserved. Absent for a limit that others use too: it would show their traffic.
    pub consumed: Option<u64>,
    pub reserved: Option<u64>,
    pub next_reset_at: Timestamp,
    /// Absent with fewer than 20 attempts or less than 5 minutes to go by, and for a limit that others
    /// use too.
    pub forecast: Option<Forecast>,
}

impl QuotaStatus {
    /// `usage` comes from `LimitStore::limits` for the same scopes.
    pub fn new(usage: &LimitUse, scopes: &[Scope]) -> Self {
        let limit = &usage.record.limit;
        let is_own = scopes
            .iter()
            .any(|scope| scope.contains(usage.record.scope));
        Self {
            limit: limit.id(),
            unit: limit.unit(),
            cap: limit.cap(),
            remaining: limit.remaining(usage.usage),
            consumed: is_own.then_some(usage.usage.consumed),
            reserved: is_own.then_some(usage.usage.reserved),
            next_reset_at: usage.next_reset_at,
            forecast: usage.forecast.filter(|_| is_own),
        }
    }
}
