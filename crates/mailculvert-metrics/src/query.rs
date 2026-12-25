//! Questions to the metrics store.
//!
//! The caller's scopes are part of every statement that reads numbers, so an account shared by several
//! tenants shows each of them only its own traffic. A value that is not known is absent and says why; it
//! is never zero.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashMap},
    ops::Range,
};

use mailculvert_app::ports::StoreError;
use mailculvert_domain::{
    permission::Scope,
    quota::{QuotaError, Zone},
    time::Timestamp,
};
use mailculvert_store::sql::{Arg, Fault, Row, Tx, marks};
use serde::Serialize;

use crate::{
    calendar::{Bucket, Calendar, DAY, Level, MINUTE, Step, at},
    catalogue::{Counter, Dimension, Measure, Selector, Unit},
    database::{MetricsStore, State, args},
    series::OTHER,
    sketch::Sketch,
};

pub const MAX_RANGE_DAYS: i64 = 1100;
/// In one series.
pub const MAX_POINTS: usize = 1500;
/// In one answer.
pub const MAX_SERIES: usize = 50;
pub const MAX_GROUPING: usize = 3;
/// Distributions read for one answer.
const MAX_SKETCHES: u64 = 300_000;
/// Below this a rate says more about chance than about mail.
pub const DEFAULT_MIN_SAMPLE: u64 = 20;

/// Values of the grouping dimensions, in their order.
pub(crate) type Key = Vec<String>;

#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    #[error("the range is empty")]
    EmptyRange,
    #[error("the range is longer than {MAX_RANGE_DAYS} days")]
    RangeTooLong,
    #[error("there would be more than {MAX_POINTS} points: use a wider step")]
    TooManyPoints,
    #[error("there are too many distributions in this range: use a wider step or a filter")]
    TooMuchData,
    #[error("group by at most {MAX_GROUPING} dimensions, each once")]
    Grouping,
    #[error("this measure cannot be told apart by {}", .0.as_str())]
    NotApplicable(Dimension),
    /// The stored hours and days follow the zone of the database, and the minutes are gone.
    #[error("the days of this time zone do not fit the stored ones")]
    ZoneMisaligned,
    #[error("the time is outside the range calendars support")]
    TimeOutOfRange,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<Fault> for QueryError {
    fn from(fault: Fault) -> Self {
        Self::Store(fault.into())
    }
}

impl From<QuotaError> for QueryError {
    fn from(_: QuotaError) -> Self {
        Self::TimeOutOfRange
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    /// The range of the same length right before.
    Previous,
    /// The same local times so many days earlier.
    DaysBefore(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Highest,
    Lowest,
}

#[derive(Clone, Debug)]
pub struct Query {
    pub measure: Measure,
    /// Widened to whole steps. The answer says to what.
    pub range: Range<Timestamp>,
    pub step: Step,
    /// Where days begin.
    pub zone: Zone,
    /// Every dimension must have one of its values.
    pub filter: Vec<(Dimension, Vec<String>)>,
    pub group_by: Vec<Dimension>,
    pub compare: Option<Compare>,
    /// How many series, at most [`MAX_SERIES`], by their value over the whole range.
    pub top: usize,
    pub order: Order,
    /// A rate or quantile of fewer samples is absent.
    pub min_sample: u64,
}

impl Query {
    pub const fn new(measure: Measure, range: Range<Timestamp>, step: Step, zone: Zone) -> Self {
        Self {
            measure,
            range,
            step,
            zone,
            filter: Vec::new(),
            group_by: Vec::new(),
            compare: None,
            top: MAX_SERIES,
            order: Order::Highest,
            min_sample: DEFAULT_MIN_SAMPLE,
        }
    }

    pub(crate) fn check(&self) -> Result<(), QueryError> {
        if self.range.is_empty() {
            return Err(QueryError::EmptyRange);
        }
        let length = self.range.end.since(self.range.start).as_micros();
        if length > (MAX_RANGE_DAYS * DAY).unsigned_abs().into() {
            return Err(QueryError::RangeTooLong);
        }
        let mut seen = Vec::new();
        for dimension in &self.group_by {
            if seen.contains(dimension) || seen.len() == MAX_GROUPING {
                return Err(QueryError::Grouping);
            }
            seen.push(*dimension);
        }
        let used = self
            .group_by
            .iter()
            .chain(self.filter.iter().map(|(d, _)| d));
        for dimension in used {
            if !self.measure.has(*dimension) {
                return Err(QueryError::NotApplicable(*dimension));
            }
        }
        Ok(())
    }
}

/// Why a value is absent or cannot be taken at face value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Note {
    /// Data exists for a part of the time only. The current hour is the usual case.
    Partial,
    /// Events of this time were lost.
    Gap,
    /// No data: before the first event, already deleted, or not collected yet.
    Missing,
    /// Fewer samples than asked for.
    TooFew,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Point {
    pub start: Timestamp,
    pub end: Timestamp,
    pub value: Option<f64>,
    /// What the value is made of: the count itself, the denominator of a rate, or the number of durations.
    pub sample: u64,
    pub note: Option<Note>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Line {
    /// One value for each grouping dimension.
    pub key: Vec<String>,
    /// Over the whole range. Calculated from the events, never from the points.
    pub total: Point,
    /// Relative to the earlier range: 0.1 is ten percent more. Absent when either side is incomplete.
    pub change: Option<f64>,
    pub points: Vec<Point>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LostEvents {
    pub from: Timestamp,
    pub to: Timestamp,
    /// `dropped` by the outbox, or `unusable`.
    pub reason: String,
    /// At most so many, of all tenants. Only for a caller who may see the whole instance.
    pub events: Option<u64>,
}

/// How much of the accepted mail went through accounts that never say whether it was delivered. Rates of
/// delivery, bounces and complaints leave that mail out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Reporting {
    pub accounts: u64,
    pub silent_accounts: u64,
    pub recipients: u64,
    pub silent_recipients: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Answer {
    pub measure: Measure,
    pub unit: Unit,
    /// The range that was in fact read.
    pub range: Range<Timestamp>,
    pub step: Step,
    pub level: Level,
    /// Where days begin.
    pub zone: Zone,
    pub complete_from: Option<Timestamp>,
    /// The freshness: everything before this is counted.
    pub complete_to: Option<Timestamp>,
    pub gaps: Vec<LostEvents>,
    pub group_by: Vec<Dimension>,
    /// Over all series, also those left out.
    pub total: Point,
    pub series: Vec<Line>,
    pub omitted_series: usize,
    /// Some mail in this range is counted under `other`, because there were too many distinct values.
    pub folded: bool,
    /// Only for rates of delivery, bounces and complaints.
    pub reporting: Option<Reporting>,
    pub comparison: Option<Box<Answer>>,
}

// Which rows ------------------------------------------------------------------------

/// The rows of `series s` that a caller may see and asked for.
pub(crate) struct Rows<'a> {
    pub scopes: &'a [Scope],
    pub filter: &'a [(Dimension, Vec<String>)],
}

impl Rows<'_> {
    /// A grant on a single message or credential covers no numbers.
    fn condition<'b>(&'b self, arguments: &mut Vec<Arg<'b>>) -> String {
        let mut condition = if self.scopes.contains(&Scope::Instance) {
            "1 = 1".to_owned()
        } else {
            let mut any = Vec::with_capacity(self.scopes.len());
            for scope in self.scopes {
                match *scope {
                    Scope::Instance | Scope::Resource { .. } => {}
                    Scope::Workspace { workspace } => {
                        arguments.push(workspace.into());
                        any.push("s.workspace = ?");
                    }
                    Scope::Project { workspace, project } => {
                        arguments.extend([workspace.into(), project.into()]);
                        any.push("(s.workspace = ? AND s.project = ?)");
                    }
                    Scope::Environment(tenant) => {
                        arguments.extend([
                            tenant.workspace.into(),
                            tenant.project.into(),
                            tenant.environment.as_str().into(),
                        ]);
                        any.push("(s.workspace = ? AND s.project = ? AND s.environment = ?)");
                    }
                }
            }
            if any.is_empty() {
                "1 = 0".to_owned()
            } else {
                format!("({})", any.join(" OR "))
            }
        };
        for (dimension, values) in self.filter {
            if values.is_empty() {
                condition.push_str(" AND 1 = 0");
                continue;
            }
            let column = dimension.as_str();
            condition.push_str(&format!(" AND s.{column} IN ({})", marks(values.len())));
            arguments.extend(values.iter().map(Arg::from));
        }
        condition
    }
}

/// Which buckets to read.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub level: Level,
    pub range: Bucket,
    pub points: Vec<Bucket>,
}

impl Plan {
    /// `points` limits their number.
    pub fn new(
        store: &MetricsStore,
        (step, zone): (Step, &Zone),
        range: &Bucket,
        points: usize,
    ) -> Result<Self, QueryError> {
        let mut stored = Calendar::new(store.zone().clone());
        let mut asked = Calendar::new(zone.clone());
        let last = at(range.end.as_micros() - 1);
        let Some(first) = asked.point(step, range.start)? else {
            let level = whole(&mut stored, range)?;
            let start = stored.bucket(level, range.start)?.start;
            let range = start..stored.bucket(level, last)?.end;
            return Ok(Self {
                level,
                points: vec![range.clone()],
                range,
            });
        };
        let mut buckets = vec![first];
        while let Some(end) = buckets.last().map(|bucket| bucket.end)
            && end < range.end
        {
            if buckets.len() == points {
                return Err(QueryError::TooManyPoints);
            }
            buckets.extend(asked.point(step, end)?);
        }
        let start = buckets.first().map_or(range.start, |first| first.start);
        let end = buckets.last().map_or(range.end, |last| last.end);
        // The coarsest level that fits is the quickest, and it is also kept longest.
        for level in [Level::Day, Level::Hour, Level::Minute] {
            let mut fits = stored.is_edge(level, end)?;
            for bucket in &buckets {
                fits = fits && stored.is_edge(level, bucket.start)?;
            }
            if fits {
                return Ok(Self {
                    level,
                    range: start..end,
                    points: buckets,
                });
            }
        }
        Err(QueryError::ZoneMisaligned)
    }

    fn position(&self, bucket: Timestamp) -> Option<usize> {
        let after = self.points.partition_point(|point| point.start <= bucket);
        after.checked_sub(1)
    }
}

/// The level for one number over the whole range: whole days if it consists of them, otherwise precise to
/// the minute for a short range and to the hour for a long one.
fn whole(stored: &mut Calendar, range: &Bucket) -> Result<Level, QueryError> {
    if stored.is_edge(Level::Day, range.start)? && stored.is_edge(Level::Day, range.end)? {
        return Ok(Level::Day);
    }
    let is_short = range.end.as_micros() - range.start.as_micros() <= 2 * DAY;
    Ok(if is_short { Level::Minute } else { Level::Hour })
}

// Reading ---------------------------------------------------------------------------

fn grouping(group: &[Dimension]) -> String {
    group
        .iter()
        .map(|d| format!(", s.{}", d.as_str()))
        .collect()
}

fn key(row: &Row, group: &[Dimension]) -> Result<Key, Fault> {
    let values = group.iter().map(|d| row.text(d.as_str()));
    values.map(|value| value.map(str::to_owned)).collect()
}

/// Adds " AND (one of these groups)".
fn restrict<'b>(
    condition: &mut String,
    arguments: &mut Vec<Arg<'b>>,
    group: &[Dimension],
    only: Option<&'b [Key]>,
) {
    let Some(only) = only.filter(|_| !group.is_empty()) else {
        return;
    };
    let one = group.iter().map(|d| format!("s.{} = ?", d.as_str()));
    let one = format!("({})", one.collect::<Vec<_>>().join(" AND "));
    let any = vec![one.as_str(); only.len()].join(" OR ");
    condition.push_str(&format!(" AND ({any})"));
    arguments.extend(only.iter().flatten().map(Arg::from));
}

/// Sums of a counter by group, and by stored bucket if `by_bucket`.
pub(crate) async fn sums(
    tx: &mut Tx,
    rows: &Rows<'_>,
    selector: Selector,
    (level, range): (Level, &Bucket),
    group: &[Dimension],
    only: Option<&[Key]>,
    by_bucket: bool,
) -> Result<Vec<(Key, Timestamp, u64)>, Fault> {
    if only.is_some_and(<[Key]>::is_empty) {
        return Ok(Vec::new());
    }
    let mut arguments = vec![
        Arg::from(level as i64),
        Arg::from(selector.counter as i64),
        range.start.into(),
        range.end.into(),
    ];
    let mut condition = rows.condition(&mut arguments);
    if !selector.outcomes.is_empty() {
        condition.push_str(&format!(
            " AND s.outcome IN ({})",
            marks(selector.outcomes.len())
        ));
        arguments.extend(selector.outcomes.iter().map(|outcome| Arg::from(*outcome)));
    }
    if selector.reporting {
        condition.push_str(" AND s.reports = 1");
    }
    restrict(&mut condition, &mut arguments, group, only);
    let columns = grouping(group);
    let bucket = if by_bucket {
        "c.bucket_at"
    } else {
        "s.reports"
    };
    // Grouping by something keeps the statement valid without groups; the caller adds up what is equal.
    let sql = format!(
        "SELECT {bucket} AS bucket, CAST(SUM(c.value) AS {{INT}}) AS amount{columns}
         FROM counters c JOIN series s ON s.id = c.series_id
         WHERE c.level = ? AND c.metric = ? AND c.bucket_at >= ? AND c.bucket_at < ? AND {condition}
         GROUP BY {bucket}{columns}"
    );
    let found = tx.rows(sql, &arguments).await?;
    let read = |row: &Row| Ok((key(row, group)?, row.time("bucket")?, row.number("amount")?));
    found.iter().map(read).collect()
}

/// What a value is made of.
#[derive(Clone, Copy, Debug, Default)]
struct Amount {
    /// The numerator of a rate, a count, or a quantile.
    value: u64,
    /// The denominator, the count again, or the number of durations.
    sample: u64,
}

struct Group {
    key: Key,
    total: Amount,
    points: Vec<Amount>,
}

/// Coverage of the numbers of one level.
struct Coverage {
    from: Option<Timestamp>,
    to: Option<Timestamp>,
    gaps: Vec<LostEvents>,
}

impl Coverage {
    /// The part of the bucket for which there is data.
    fn part(&self, bucket: &Bucket) -> Bucket {
        let (Some(from), Some(to)) = (self.from, self.to) else {
            return bucket.start..bucket.start;
        };
        let start = bucket.start.max(from);
        start..bucket.end.min(to).max(start)
    }

    fn point(&self, bucket: &Bucket, amount: Amount, query: &Query) -> Point {
        let part = self.part(bucket);
        let has_gap = |gap: &LostEvents| gap.from < bucket.end && gap.to >= bucket.start;
        let note = if self.gaps.iter().any(has_gap) {
            Some(Note::Gap)
        } else if part.is_empty() && amount.sample == 0 {
            Some(Note::Missing)
        } else {
            (part != *bucket).then_some(Note::Partial)
        };
        let least = query.measure.min_sample();
        let (value, note) = match query.measure {
            _ if amount.sample == 0 && matches!(note, Some(Note::Missing | Note::Gap)) => {
                (None, note)
            }
            Measure::Count(_) => (Some(amount.value as f64), note),
            Measure::PerMinute(_) => {
                let minutes = part.end.since(part.start).as_secs_f64() / 60.0;
                let known = minutes > 0.0;
                (known.then(|| amount.value as f64 / minutes), note)
            }
            _ if amount.sample < query.min_sample.max(least) => (None, Some(Note::TooFew)),
            Measure::Ratio(_) => (Some(amount.value as f64 / amount.sample as f64), note),
            Measure::Quantile(..) => (Some(amount.value as f64), note),
        };
        Point {
            start: bucket.start,
            end: bucket.end,
            value,
            sample: amount.sample,
            note,
        }
    }
}

async fn gaps(tx: &mut Tx, scopes: &[Scope], range: &Bucket) -> Result<Vec<LostEvents>, Fault> {
    let rows = tx
        .rows(
            "SELECT reason, from_at, to_at, events FROM gaps WHERE from_at < ? AND to_at >= ?
             ORDER BY from_at, id",
            &args([range.end.into(), range.start.into()]),
        )
        .await?;
    let sees_all = scopes.contains(&Scope::Instance);
    let read = |row: &Row| {
        Ok(LostEvents {
            from: row.time("from_at")?,
            to: row.time("to_at")?,
            reason: row.text("reason")?.to_owned(),
            events: sees_all.then(|| row.number("events")).transpose()?,
        })
    };
    rows.iter().map(read).collect()
}

/// Whether mail that the caller may see could be hidden under `other`. Says no more than that, because the
/// folded rows can belong to somebody else.
async fn is_folded(
    tx: &mut Tx,
    scopes: &[Scope],
    (level, range): (Level, &Bucket),
) -> Result<bool, Fault> {
    let mut arguments = vec![
        Arg::from(level as i64),
        Arg::from(Counter::Folded as i64),
        range.start.into(),
        range.end.into(),
    ];
    let mut condition = "1 = 1".to_owned();
    if !scopes.contains(&Scope::Instance) {
        let own = scopes.iter().filter_map(|scope| match *scope {
            Scope::Workspace { workspace } | Scope::Project { workspace, .. } => Some(workspace),
            Scope::Environment(tenant) => Some(tenant.workspace),
            Scope::Instance | Scope::Resource { .. } => None,
        });
        arguments.push(OTHER.into());
        arguments.extend(own.map(Arg::from));
        condition = format!("s.workspace IN ({})", marks(arguments.len() - 4));
    }
    let sql = format!(
        "SELECT c.series_id FROM counters c JOIN series s ON s.id = c.series_id
         WHERE c.level = ? AND c.metric = ? AND c.bucket_at >= ? AND c.bucket_at < ? AND {condition}
         LIMIT 1"
    );
    Ok(tx.row(sql, &arguments).await?.is_some())
}

async fn reporting(
    tx: &mut Tx,
    rows: &Rows<'_>,
    (level, range): (Level, &Bucket),
) -> Result<Reporting, Fault> {
    let selector = crate::catalogue::Count::ProviderAccepted.selector();
    let group = [Dimension::Account];
    let all = sums(tx, rows, selector, (level, range), &group, None, false).await?;
    let selector = Selector {
        reporting: true,
        ..selector
    };
    let loud = sums(tx, rows, selector, (level, range), &group, None, false).await?;
    let mut accounts = BTreeMap::<Key, bool>::new();
    let mut report = Reporting::default();
    for (key, _, recipients) in all {
        accounts.entry(key).or_insert(true);
        report.recipients += recipients;
    }
    report.silent_recipients = report.recipients;
    for (key, _, recipients) in loud {
        accounts.insert(key, false);
        report.silent_recipients -= recipients.min(report.silent_recipients);
    }
    report.accounts = accounts.len() as u64;
    report.silent_accounts = accounts.values().filter(|silent| **silent).count() as u64;
    Ok(report)
}

/// All groups with their totals, without order.
pub(crate) type Totals = HashMap<Key, (u64, u64)>;

/// One read of the store for one query and range.
pub(crate) struct Reader<'a> {
    pub query: &'a Query,
    pub rows: Rows<'a>,
    pub plan: Plan,
}

impl<'a> Reader<'a> {
    pub fn new(scopes: &'a [Scope], query: &'a Query, plan: Plan) -> Self {
        let filter = &query.filter;
        Self {
            query,
            rows: Rows { scopes, filter },
            plan,
        }
    }

    /// Numerator and denominator; a plain count is both.
    fn selectors(&self) -> Option<(Selector, Option<Selector>)> {
        match self.query.measure {
            Measure::Count(count) | Measure::PerMinute(count) => Some((count.selector(), None)),
            Measure::Ratio(ratio) => {
                let (numerator, denominator) = ratio.selectors();
                Some((numerator, Some(denominator)))
            }
            Measure::Quantile(..) => None,
        }
    }

    /// By group: value and sample over the whole range. Of a quantile only the sample is known yet.
    pub async fn totals(&self, tx: &mut Tx) -> Result<Totals, QueryError> {
        let place = (self.plan.level, &self.plan.range);
        let group = &self.query.group_by;
        let mut totals = Totals::new();
        let Some((value, sample)) = self.selectors() else {
            for (key, samples) in self.sample_sizes(tx).await? {
                totals.entry(key).or_default().1 += samples;
            }
            return Ok(totals);
        };
        for (key, _, amount) in sums(tx, &self.rows, value, place, group, None, false).await? {
            totals.entry(key).or_default().0 += amount;
        }
        match sample {
            None => totals.values_mut().for_each(|total| total.1 = total.0),
            Some(sample) => {
                let found = sums(tx, &self.rows, sample, place, group, None, false).await?;
                for (key, _, amount) in found {
                    totals.entry(key).or_default().1 += amount;
                }
            }
        }
        Ok(totals)
    }

    fn timing(&self) -> i64 {
        match self.query.measure {
            Measure::Quantile(timing, _) => timing.number(),
            _ => 0,
        }
    }

    fn sketch_arguments(&self) -> Vec<Arg<'_>> {
        vec![
            Arg::from(self.plan.level as i64),
            self.timing().into(),
            self.plan.range.start.into(),
            self.plan.range.end.into(),
        ]
    }

    async fn sample_sizes(&self, tx: &mut Tx) -> Result<Vec<(Key, u64)>, QueryError> {
        let mut arguments = self.sketch_arguments();
        let condition = self.rows.condition(&mut arguments);
        let group = &self.query.group_by;
        let columns = grouping(group);
        let sql = format!(
            "SELECT s.reports, COUNT(*) AS sketches, CAST(SUM(c.samples) AS {{INT}}) AS samples{columns}
             FROM sketches c JOIN series s ON s.id = c.series_id
             WHERE c.level = ? AND c.metric = ? AND c.bucket_at >= ? AND c.bucket_at < ? AND {condition}
             GROUP BY s.reports{columns}"
        );
        let rows = tx.rows(sql, &arguments).await?;
        let mut sketches = 0_u64;
        let mut sizes = Vec::with_capacity(rows.len());
        for row in &rows {
            sketches += row.number::<u64>("sketches")?;
            sizes.push((key(row, group)?, row.number("samples")?));
        }
        if sketches > MAX_SKETCHES {
            return Err(QueryError::TooMuchData);
        }
        Ok(sizes)
    }

    /// The points of these groups, in the same order.
    async fn groups(
        &self,
        tx: &mut Tx,
        keys: &[Key],
        totals: &Totals,
    ) -> Result<Vec<Group>, QueryError> {
        let empty = vec![Amount::default(); self.plan.points.len()];
        let mut groups: Vec<_> = keys
            .iter()
            .map(|key| {
                let (value, sample) = totals.get(key).copied().unwrap_or_default();
                Group {
                    key: key.clone(),
                    total: Amount { value, sample },
                    points: empty.clone(),
                }
            })
            .collect();
        let places = keys.iter().enumerate();
        let places: HashMap<&Key, usize> = places.map(|(i, key)| (key, i)).collect();
        let group = &self.query.group_by;
        // A long list of groups costs more to compare than to read past.
        let only = (keys.len() <= MAX_SERIES).then_some(keys);
        let Some((value, sample)) = self.selectors() else {
            self.merge(tx, &places, only, &mut groups).await?;
            return Ok(groups);
        };
        let place = (self.plan.level, &self.plan.range);
        for (selector, is_sample) in [(Some(value), false), (sample, true)] {
            let Some(selector) = selector else { continue };
            let found = sums(tx, &self.rows, selector, place, group, only, true).await?;
            for (key, bucket, amount) in found {
                let (Some(line), Some(point)) = (places.get(&key), self.plan.position(bucket))
                else {
                    continue;
                };
                let point = &mut groups[*line].points[point];
                if is_sample {
                    point.sample += amount;
                } else {
                    point.value += amount;
                }
            }
        }
        if sample.is_none() {
            let points = groups.iter_mut().flat_map(|group| &mut group.points);
            points.for_each(|point| point.sample = point.value);
        }
        Ok(groups)
    }

    /// Quantiles come from merged distributions. The rows arrive by group and time, so two of them are
    /// in memory at any moment, not one for every point.
    async fn merge(
        &self,
        tx: &mut Tx,
        places: &HashMap<&Key, usize>,
        only: Option<&[Key]>,
        groups: &mut [Group],
    ) -> Result<(), QueryError> {
        let Measure::Quantile(_, quantile) = self.query.measure else {
            return Ok(());
        };
        if places.is_empty() {
            return Ok(());
        }
        let group = &self.query.group_by;
        let mut arguments = self.sketch_arguments();
        let mut condition = self.rows.condition(&mut arguments);
        restrict(&mut condition, &mut arguments, group, only);
        let columns = grouping(group);
        let sql = format!(
            "SELECT c.bucket_at, c.sketch{columns} FROM sketches c JOIN series s ON s.id = c.series_id
             WHERE c.level = ? AND c.metric = ? AND c.bucket_at >= ? AND c.bucket_at < ? AND {condition}"
        );
        let rows = tx.rows(sql, &arguments).await?;
        let mut cells = Vec::with_capacity(rows.len());
        for row in &rows {
            let line = places.get(&key(row, group)?);
            let point = self.plan.position(row.time("bucket_at")?);
            if let (Some(line), Some(point)) = (line, point) {
                cells.push((*line, point, row.bytes("sketch")?));
            }
        }
        cells.sort_unstable_by_key(|(line, point, _)| (*line, *point));
        let amount = |sketch: &Sketch| Amount {
            value: sketch.quantile(quantile.fraction()),
            sample: sketch.samples(),
        };
        let (mut total, mut part) = (Sketch::new()?, Sketch::new()?);
        for of_line in cells.chunk_by(|a, b| a.0 == b.0) {
            total.clear();
            for of_point in of_line.chunk_by(|a, b| a.1 == b.1) {
                part.clear();
                for (_, _, bytes) in of_point {
                    part.add(&Sketch::decode(bytes)?)?;
                }
                total.add(&part)?;
                groups[of_line[0].0].points[of_point[0].1] = amount(&part);
            }
            groups[of_line[0].0].total = amount(&total);
        }
        Ok(())
    }

    /// The number that groups are ordered by; `None` goes last.
    fn rank(&self, total: Amount) -> Option<f64> {
        let least = self.query.min_sample.max(self.query.measure.min_sample());
        match self.query.measure {
            Measure::Count(_) | Measure::PerMinute(_) => Some(total.value as f64),
            _ if total.sample < least => None,
            Measure::Ratio(_) => Some(total.value as f64 / total.sample as f64),
            Measure::Quantile(..) => Some(total.value as f64),
        }
    }

    fn order(&self, a: (&Key, Amount), b: (&Key, Amount)) -> Ordering {
        let (left, right) = (self.rank(a.1), self.rank(b.1));
        let by_value = match (left, right, self.query.order) {
            (Some(left), Some(right), Order::Highest) => right.total_cmp(&left),
            (Some(left), Some(right), Order::Lowest) => left.total_cmp(&right),
            _ => right.is_some().cmp(&left.is_some()),
        };
        by_value
            .then(b.1.sample.cmp(&a.1.sample))
            .then_with(|| a.0.cmp(b.0))
    }

    async fn coverage(&self, tx: &mut Tx, state: &State) -> Result<Coverage, Fault> {
        let kept_from = state.kept_from[self.plan.level as usize];
        Ok(Coverage {
            from: state.complete_from.map(|from| from.max(kept_from)),
            to: state.complete_to,
            gaps: gaps(tx, self.rows.scopes, &self.plan.range).await?,
        })
    }

    /// What keeps the whole range from being complete.
    pub async fn note(&self, tx: &mut Tx) -> Result<Option<Note>, Fault> {
        let state = State::load(tx).await?;
        let coverage = self.coverage(tx, &state).await?;
        let point = coverage.point(&self.plan.range, Amount::default(), self.query);
        Ok(point.note)
    }

    /// `only` asks for exactly these groups.
    async fn answer(&self, tx: &mut Tx, only: Option<&[Key]>) -> Result<Answer, QueryError> {
        let query = self.query;
        let mut state = State::load(tx).await?;
        let totals = self.totals(tx).await?;
        let known = totals.len();
        let is_quantile = matches!(query.measure, Measure::Quantile(..));
        let total_of = |key: &Key| {
            let (value, sample) = totals.get(key).copied().unwrap_or_default();
            Amount { value, sample }
        };
        let limit = query.top.clamp(1, MAX_SERIES);
        let mut keys: Vec<Key> = match only {
            Some(only) => only.to_vec(),
            None if query.group_by.is_empty() => vec![Key::new()],
            None => totals.keys().cloned().collect(),
        };
        if only.is_none() {
            if is_quantile {
                // Which value a group has shows only after merging. Candidates are those with most samples.
                keys.sort_by(|a, b| {
                    let (a_total, b_total) = (total_of(a), total_of(b));
                    b_total.sample.cmp(&a_total.sample).then(a.cmp(b))
                });
                keys.truncate(MAX_SERIES);
            } else {
                keys.sort_by(|a, b| self.order((a, total_of(a)), (b, total_of(b))));
                keys.truncate(limit);
            }
        }
        let mut groups = self.groups(tx, &keys, &totals).await?;
        if only.is_none() {
            groups.sort_by(|a, b| self.order((&a.key, a.total), (&b.key, b.total)));
            groups.truncate(limit);
        }
        let overall = if !is_quantile {
            let add = |sum: Amount, (value, sample): &(u64, u64)| Amount {
                value: sum.value + value,
                sample: sum.sample + sample,
            };
            totals.values().fold(Amount::default(), add)
        } else if query.group_by.is_empty() {
            groups.first().map(|group| group.total).unwrap_or_default()
        } else {
            let whole = Query {
                group_by: Vec::new(),
                ..query.clone()
            };
            let plan = Plan {
                points: vec![self.plan.range.clone()],
                ..self.plan.clone()
            };
            let reader = Reader::new(self.rows.scopes, &whole, plan);
            let merged = reader.groups(tx, &[Key::new()], &Totals::new()).await?;
            merged.first().map(|group| group.total).unwrap_or_default()
        };
        // Rows may have expired since the first look.
        state.kept_from = State::load(tx).await?.kept_from;
        let coverage = self.coverage(tx, &state).await?;
        let point = |bucket: &Bucket, amount| coverage.point(bucket, amount, query);
        let is_reported = self
            .selectors()
            .is_some_and(|(selector, _)| selector.reporting);
        let place = (self.plan.level, &self.plan.range);
        Ok(Answer {
            measure: query.measure,
            unit: query.measure.unit(),
            range: self.plan.range.clone(),
            step: query.step,
            level: self.plan.level,
            zone: query.zone.clone(),
            complete_from: coverage.from,
            complete_to: coverage.to,
            group_by: query.group_by.clone(),
            total: point(&self.plan.range, overall),
            omitted_series: if only.is_some() || query.group_by.is_empty() {
                0
            } else {
                known.saturating_sub(groups.len())
            },
            series: groups
                .into_iter()
                .map(|group| Line {
                    total: point(&self.plan.range, group.total),
                    change: None,
                    points: (self.plan.points.iter().zip(group.points))
                        .map(|(bucket, amount)| point(bucket, amount))
                        .collect(),
                    key: group.key,
                })
                .collect(),
            folded: is_folded(tx, self.rows.scopes, place).await?,
            reporting: if is_reported {
                Some(reporting(tx, &self.rows, place).await?)
            } else {
                None
            },
            gaps: coverage.gaps,
            comparison: None,
        })
    }

    /// Points for an export: these groups, without ranking.
    pub async fn export(&self, tx: &mut Tx, keys: &[Key]) -> Result<Vec<Line>, QueryError> {
        let groups = self.groups(tx, keys, &Totals::new()).await?;
        let state = State::load(tx).await?;
        let coverage = self.coverage(tx, &state).await?;
        let lines = groups.into_iter().map(|group| Line {
            total: coverage.point(&self.plan.range, group.total, self.query),
            change: None,
            points: (self.plan.points.iter().zip(group.points))
                .map(|(bucket, amount)| coverage.point(bucket, amount, self.query))
                .collect(),
            key: group.key,
        });
        Ok(lines.collect())
    }
}

/// The range to compare with. Whole local days stay whole, also when the clocks changed in between.
fn earlier(range: &Bucket, compare: Compare, zone: &Zone) -> Result<Bucket, QueryError> {
    let mut calendar = Calendar::new(zone.clone());
    let days = match compare {
        Compare::DaysBefore(days) => Some(i64::from(days)),
        Compare::Previous => calendar.days_between(range)?,
    };
    Ok(match days {
        Some(days) => {
            calendar.days_before(range.start, days)?..calendar.days_before(range.end, days)?
        }
        None => {
            let length = range.end.as_micros() - range.start.as_micros();
            at(range.start.as_micros() - length)..range.start
        }
    })
}

/// What changed between two totals, if both are whole.
fn change(now: &Point, before: &Point) -> Option<f64> {
    let whole = |point: &Point| point.value.filter(|_| point.note.is_none());
    let (now, before) = (whole(now)?, whole(before)?);
    (before != 0.0).then(|| (now - before) / before)
}

impl MetricsStore {
    /// Answers a question about the mail inside of `scopes`, and says nothing about any other mail.
    pub async fn query(&self, scopes: &[Scope], query: &Query) -> Result<Answer, QueryError> {
        query.check()?;
        let when = (query.step, &query.zone);
        let plan = Plan::new(self, when, &query.range, MAX_POINTS)?;
        let read = plan.range.clone();
        let mut tx = self.db.read().await?;
        let reader = Reader::new(scopes, query, plan);
        let mut answer = reader.answer(&mut tx, None).await?;
        if let Some(compare) = query.compare {
            let range = earlier(&read, compare, &query.zone)?;
            let plan = Plan::new(self, when, &range, MAX_POINTS)?;
            let keys: Vec<_> = answer.series.iter().map(|line| line.key.clone()).collect();
            let reader = Reader::new(scopes, query, plan);
            let before = reader.answer(&mut tx, Some(&keys)).await?;
            for (line, before) in answer.series.iter_mut().zip(&before.series) {
                line.change = change(&line.total, &before.total);
            }
            answer.comparison = Some(Box::new(before));
        }
        Ok(answer)
    }
}

/// Whether nothing is missing in a part of the time: all of it is counted and no event was lost.
pub(crate) fn is_whole(point: &Point) -> bool {
    point.note.is_none() && point.end.as_micros() - point.start.as_micros() >= MINUTE
}
