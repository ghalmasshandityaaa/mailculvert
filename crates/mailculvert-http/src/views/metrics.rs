//! Numbers, with what is missing in them. `docs/metrics.md` defines them.

use std::ops::Range;

use mailculvert_domain::time::Timestamp;
use mailculvert_metrics as metrics;
use serde::Serialize;
use utoipa::ToSchema;

use super::{insight::KnownProblem, time};

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricPoint {
    pub from: String,
    pub to: String,
    /// Null when it is not known, which is not zero.
    #[schema(required)]
    pub value: Option<f64>,
    /// The count itself, the denominator of a rate, or the number of durations.
    pub sample: u64,
    /// Why a value is null or not whole: `partial`, `gap`, `missing` or `too_few`.
    #[schema(required, value_type = Option<String>)]
    pub note: Option<metrics::Note>,
}

impl From<metrics::Point> for MetricPoint {
    fn from(point: metrics::Point) -> Self {
        Self {
            from: time(point.start),
            to: time(point.end),
            value: point.value,
            sample: point.sample,
            note: point.note,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricSeries {
    /// One value for each entry of `group_by`. `other` holds what had too many distinct values.
    pub key: Vec<String>,
    /// Over the whole range.
    pub total: MetricPoint,
    /// Against the range compared with: 0.1 is ten percent more.
    #[schema(required)]
    pub change: Option<f64>,
    pub points: Vec<MetricPoint>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricGap {
    pub from: String,
    pub to: String,
    /// `dropped` or `unusable`.
    pub reason: String,
    /// At most so many were lost, of all tenants. Null without a view of the whole instance.
    #[schema(required)]
    pub events: Option<u64>,
}

/// Mail through accounts that never report delivery is not in the rates.
#[derive(Debug, Serialize, ToSchema)]
pub struct MetricReporting {
    pub accounts: u64,
    pub silent_accounts: u64,
    pub recipients: u64,
    pub silent_recipients: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricAnswer {
    pub measure: String,
    pub unit: &'static str,
    /// The range that was read: whole steps.
    pub from: String,
    pub to: String,
    pub time_zone: String,
    /// Everything before this is counted.
    #[schema(required)]
    pub complete_to: Option<String>,
    #[schema(required)]
    pub complete_from: Option<String>,
    pub gaps: Vec<MetricGap>,
    pub group_by: Vec<&'static str>,
    /// Over all series, also those left out.
    pub total: MetricPoint,
    pub series: Vec<MetricSeries>,
    pub omitted_series: usize,
    /// Some mail of this range is counted under `other`, because there were too many distinct values.
    pub folded: bool,
    #[schema(required)]
    pub reporting: Option<MetricReporting>,
    /// The same question about the earlier range.
    #[schema(required, no_recursion)]
    pub comparison: Option<Box<MetricAnswer>>,
}

impl From<metrics::Answer> for MetricAnswer {
    fn from(answer: metrics::Answer) -> Self {
        let gaps = answer.gaps.into_iter().map(|gap| MetricGap {
            from: time(gap.from),
            to: time(gap.to),
            reason: gap.reason,
            events: gap.events,
        });
        let series = answer.series.into_iter().map(|line| MetricSeries {
            key: line.key,
            total: line.total.into(),
            change: line.change,
            points: line.points.into_iter().map(Into::into).collect(),
        });
        Self {
            measure: answer.measure.code(),
            unit: answer.unit.as_str(),
            from: time(answer.range.start),
            to: time(answer.range.end),
            time_zone: answer.zone.as_str().to_owned(),
            complete_to: answer.complete_to.map(time),
            complete_from: answer.complete_from.map(time),
            gaps: gaps.collect(),
            group_by: answer.group_by.iter().map(|d| d.as_str()).collect(),
            total: answer.total.into(),
            series: series.collect(),
            omitted_series: answer.omitted_series,
            folded: answer.folded,
            reporting: answer.reporting.map(|reporting| MetricReporting {
                accounts: reporting.accounts,
                silent_accounts: reporting.silent_accounts,
                recipients: reporting.recipients,
                silent_recipients: reporting.silent_recipients,
            }),
            comparison: answer.comparison.map(|earlier| Box::new((*earlier).into())),
        }
    }
}

/// One hour against the same hour of the weeks before.
#[derive(Debug, Serialize, ToSchema)]
pub struct MetricAnomaly {
    pub from: String,
    pub to: String,
    /// `usual`, `high`, `low`, `not_enough_history` or `incomplete`.
    pub verdict: &'static str,
    #[schema(required)]
    pub value: Option<f64>,
    /// The median of the earlier weeks.
    #[schema(required)]
    pub usual: Option<f64>,
    /// The distance from it in units of the usual spread. Negative below.
    #[schema(required)]
    pub score: Option<f64>,
    pub weeks: usize,
}

impl From<metrics::Anomaly> for MetricAnomaly {
    fn from(anomaly: metrics::Anomaly) -> Self {
        Self {
            from: time(anomaly.start),
            to: time(anomaly.end),
            verdict: anomaly.verdict.as_str(),
            value: anomaly.value,
            usual: anomaly.usual,
            score: anomaly.score,
            weeks: anomaly.weeks,
        }
    }
}

/// In millionths of the currency.
#[derive(Debug, Serialize, ToSchema)]
pub struct MetricMoney {
    pub micros: u64,
    pub currency: String,
}

impl From<metrics::Money> for MetricMoney {
    fn from(money: metrics::Money) -> Self {
        Self {
            micros: money.micros,
            currency: money.currency.to_string(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountCosts {
    pub account_id: String,
    pub attempts: u64,
    /// Messages or recipients that the provider charges for. Null without a price.
    #[schema(required)]
    pub charged_units: Option<u64>,
    #[schema(required)]
    pub cost: Option<MetricMoney>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CostSaving {
    pub reference_account_id: String,
    /// Negative when the reference would have been cheaper.
    pub micros: i64,
    pub currency: String,
    /// Accounts with mail but without a price that can be compared.
    pub left_out: Vec<String>,
}

/// An estimate from the prices that were entered for the accounts. Never an invoice.
#[derive(Debug, Serialize, ToSchema)]
pub struct CostEstimate {
    pub from: String,
    pub to: String,
    pub accounts: Vec<AccountCosts>,
    /// One for each currency.
    pub totals: Vec<MetricMoney>,
    #[schema(required)]
    pub saving: Option<CostSaving>,
    pub confidence: &'static str,
    /// Why it can be wrong.
    pub doubts: Vec<&'static str>,
}

impl From<metrics::CostReport> for CostEstimate {
    fn from(report: metrics::CostReport) -> Self {
        let Range { start, end } = report.range;
        let accounts = report.accounts.into_iter().map(|account| AccountCosts {
            account_id: account.account,
            attempts: account.attempts,
            charged_units: account.charged_units,
            cost: account.cost.map(Into::into),
        });
        Self {
            from: time(start),
            to: time(end),
            accounts: accounts.collect(),
            totals: report.totals.into_iter().map(Into::into).collect(),
            saving: report.saving.map(|saving| CostSaving {
                reference_account_id: saving.reference.to_string(),
                micros: saving.micros,
                currency: saving.currency.to_string(),
                left_out: saving.left_out,
            }),
            confidence: report.confidence.as_str(),
            doubts: report.doubts.iter().map(|doubt| doubt.as_str()).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RuntimeReading {
    pub gauge: &'static str,
    /// `process`, `container` or `host`.
    pub origin: &'static str,
    #[schema(required)]
    pub value: Option<f64>,
    /// Why there is no value.
    #[schema(required)]
    pub reason: Option<&'static str>,
}

impl From<metrics::Reading> for RuntimeReading {
    fn from(reading: metrics::Reading) -> Self {
        Self {
            gauge: reading.gauge.as_str(),
            origin: reading.origin.as_str(),
            value: reading.value,
            reason: reading.reason,
        }
    }
}

/// A move of the metrics. It ends with the process; the old database stays in use until it is done.
#[derive(Debug, Serialize, ToSchema)]
pub struct MetricsMove {
    /// `running`, `done` or `failed`.
    pub state: &'static str,
    pub target: String,
    pub started_at: String,
    #[schema(required)]
    pub finished_at: Option<String>,
    pub rows_total: u64,
    pub rows_done: u64,
    #[schema(required)]
    pub problem: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricsDatabase {
    /// Null until the first one was opened.
    #[schema(required)]
    pub database_id: Option<String>,
    #[schema(required)]
    pub problem: Option<KnownProblem>,
    /// Metric events that are not counted yet.
    pub waiting_events: u64,
    #[schema(required)]
    pub oldest_waiting_at: Option<String>,
    #[schema(required)]
    pub latest_move: Option<MetricsMove>,
}

impl From<metrics::MetricsStatus> for MetricsDatabase {
    fn from(status: metrics::MetricsStatus) -> Self {
        let show = |at: Option<Timestamp>| at.map(time);
        Self {
            database_id: status.database.map(|id| id.to_string()),
            problem: status.trouble.map(KnownProblem::metrics),
            waiting_events: status.waiting_events,
            oldest_waiting_at: show(status.oldest_waiting_at),
            latest_move: status.latest_move.map(|progress| MetricsMove {
                state: match progress.step {
                    metrics::MoveStep::Running => "running",
                    metrics::MoveStep::Done => "done",
                    metrics::MoveStep::Failed => "failed",
                },
                target: progress.target,
                started_at: time(progress.started_at),
                finished_at: show(progress.finished_at),
                rows_total: progress.rows_total,
                rows_done: progress.rows_done,
                problem: progress.problem,
            }),
        }
    }
}
