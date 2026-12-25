//! Time buckets. Days, and the hours counted from their start, follow a time zone, so a day has 23 or 25
//! hours when the clocks change.

use std::{num::NonZeroU16, ops::Range};

use jiff::{
    Span,
    civil::Time,
    tz::{TimeZone, TimeZoneDatabase},
};
use mailculvert_domain::{
    quota::{Period, QuotaError, Weekday, Zone},
    time::Timestamp,
};
use serde::Serialize;

pub(crate) const MINUTE: i64 = 60_000_000;
pub(crate) const HOUR: i64 = 60 * MINUTE;
pub(crate) const DAY: i64 = 24 * HOUR;

/// How coarse the stored buckets are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Minute = 0,
    Hour = 1,
    Day = 2,
}

impl Level {
    pub const ALL: [Self; 3] = [Self::Minute, Self::Hour, Self::Day];
}

/// The width of a point. Minutes and hours count from the start of the local day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// One point for everything.
    Whole,
    Minutes(NonZeroU16),
    Hours(NonZeroU16),
    Day,
    /// From Monday.
    Week,
    Month,
}

pub(crate) type Bucket = Range<Timestamp>;

pub(crate) const fn at(micros: i64) -> Timestamp {
    Timestamp::from_micros(micros)
}

pub(crate) struct Calendar {
    zone: Zone,
    day: Period,
    /// The day of the last question. The next one is usually about the same.
    today: Bucket,
}

impl Calendar {
    pub fn new(zone: Zone) -> Self {
        let day = Period::Day {
            zone: zone.clone(),
            at: Time::midnight(),
        };
        Self {
            zone,
            day,
            today: at(0)..at(0),
        }
    }

    fn day(&mut self, moment: Timestamp) -> Result<Bucket, QuotaError> {
        if !self.today.contains(&moment) {
            self.today = window(&self.day, moment)?;
        }
        Ok(self.today.clone())
    }

    /// A part of the local day.
    fn part(&mut self, moment: Timestamp, width: i64) -> Result<Bucket, QuotaError> {
        let day = self.day(moment)?;
        let start = day.start.as_micros();
        let start = start + (moment.as_micros() - start) / width * width;
        Ok(at(start)..at(start + width).min(day.end))
    }

    pub fn bucket(&mut self, level: Level, moment: Timestamp) -> Result<Bucket, QuotaError> {
        match level {
            Level::Minute => {
                self.day(moment)?;
                let start = moment.as_micros().div_euclid(MINUTE) * MINUTE;
                Ok(at(start)..at(start + MINUTE))
            }
            Level::Hour => self.part(moment, HOUR),
            Level::Day => self.day(moment),
        }
    }

    /// The point that `moment` belongs to; `None` for [`Step::Whole`].
    pub fn point(&mut self, step: Step, moment: Timestamp) -> Result<Option<Bucket>, QuotaError> {
        let zone = self.zone.clone();
        let midnight = Time::midnight();
        Ok(Some(match step {
            Step::Whole => return Ok(None),
            Step::Minutes(count) => self.part(moment, i64::from(count.get()) * MINUTE)?,
            Step::Hours(count) => self.part(moment, i64::from(count.get()) * HOUR)?,
            Step::Day => self.day(moment)?,
            Step::Week => {
                let week = Period::Week {
                    zone,
                    starts_on: Weekday::Monday,
                    at: midnight,
                };
                window(&week, moment)?
            }
            Step::Month => {
                let month = Period::Month {
                    zone,
                    day: 1.try_into()?,
                    at: midnight,
                };
                window(&month, moment)?
            }
        }))
    }

    pub fn is_edge(&mut self, level: Level, moment: Timestamp) -> Result<bool, QuotaError> {
        Ok(self.bucket(level, moment)?.start == moment)
    }

    /// The same local time some days earlier.
    pub fn days_before(&self, moment: Timestamp, days: i64) -> Result<Timestamp, QuotaError> {
        let zoned = instant(moment)?.to_zoned_datetime(self.time_zone()?);
        let span = Span::new()
            .try_days(days)
            .map_err(|_| QuotaError::TimeOutOfRange)?;
        let earlier = zoned.checked_sub(span);
        let earlier = earlier.map_err(|_| QuotaError::TimeOutOfRange)?;
        Ok(at(earlier.timestamp().as_microsecond()))
    }

    /// How many local days lie between two starts of a day; `None` if one of them is not.
    pub fn days_between(&mut self, range: &Bucket) -> Result<Option<i64>, QuotaError> {
        if !self.is_edge(Level::Day, range.start)? || !self.is_edge(Level::Day, range.end)? {
            return Ok(None);
        }
        let zone = self.time_zone()?;
        let date = |moment| Ok::<_, QuotaError>(zone.to_datetime(instant(moment)?).date());
        let days = date(range.start)?.duration_until(date(range.end)?);
        Ok(Some(days.as_secs() / 86_400))
    }

    fn time_zone(&self) -> Result<TimeZone, QuotaError> {
        TimeZoneDatabase::bundled()
            .get(self.zone.as_str())
            .map_err(|_| QuotaError::UnknownTimeZone)
    }
}

fn window(period: &Period, moment: Timestamp) -> Result<Bucket, QuotaError> {
    Ok(period.window(moment)?.buckets())
}

fn instant(moment: Timestamp) -> Result<jiff::Timestamp, QuotaError> {
    jiff::Timestamp::from_microsecond(moment.as_micros()).map_err(|_| QuotaError::TimeOutOfRange)
}

/// RFC 3339 in UTC with microseconds, as everywhere in the API.
pub(crate) fn rfc3339(moment: Timestamp) -> String {
    instant(moment).map_or_else(|_| String::new(), |instant| format!("{instant:.6}"))
}
