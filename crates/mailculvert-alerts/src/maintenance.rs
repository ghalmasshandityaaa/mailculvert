//! Times in which incidents are recorded but nobody is told.

use jiff::{
    ToSpan,
    civil::{DateTime, Time},
    tz::{AmbiguousOffset, TimeZone, TimeZoneDatabase},
};
use mailculvert_domain::{
    id::MaintenanceId,
    permission::Scope,
    quota::{Weekday, Zone},
    rules::Name,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

/// Local times, as on a clock on the wall. The end does not belong to the window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "repeats", rename_all = "snake_case", deny_unknown_fields)]
pub enum Schedule {
    Once {
        from: DateTime,
        to: DateTime,
    },
    /// Starts on each of these days. With `to` not after `from` it ends on the next day.
    Weekly {
        days: Vec<Weekday>,
        from: Time,
        to: Time,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Maintenance {
    pub id: MaintenanceId,
    /// It covers what lies in this scope.
    pub scope: Scope,
    pub name: Name,
    pub zone: Zone,
    pub schedule: Schedule,
}

impl Maintenance {
    pub(crate) fn is_valid(&self) -> bool {
        match &self.schedule {
            Schedule::Once { from, to } => from < to,
            Schedule::Weekly { days, .. } => !days.is_empty(),
        }
    }

    pub fn is_active(&self, now: Timestamp) -> bool {
        self.contains(now).unwrap_or(false)
    }

    /// `None` at the end of the calendar.
    fn contains(&self, now: Timestamp) -> Option<bool> {
        let zone = TimeZoneDatabase::bundled().get(self.zone.as_str()).ok()?;
        let now = jiff::Timestamp::from_microsecond(now.as_micros()).ok()?;
        let within = |from, to| Some(first(&zone, from)? <= now && now < last(&zone, to)?);
        match &self.schedule {
            Schedule::Once { from, to } => within(*from, *to),
            Schedule::Weekly { days, from, to } => {
                let today = zone.to_datetime(now).date();
                for start in [today.yesterday().ok()?, today] {
                    if !days.contains(&start.weekday().into()) {
                        continue;
                    }
                    let end = if to > from {
                        start
                    } else {
                        start.checked_add(1.day()).ok()?
                    };
                    if within(start.to_datetime(*from), end.to_datetime(*to))? {
                        return Some(true);
                    }
                }
                Some(false)
            }
        }
    }
}

/// The first moment at which the clock shows `local`, or has passed it because it was put forward.
fn first(zone: &TimeZone, local: DateTime) -> Option<jiff::Timestamp> {
    let found = zone.to_ambiguous_timestamp(local);
    match found.offset() {
        AmbiguousOffset::Gap { .. } => {
            // This moment is not before the change, and there is no other change in between.
            let after = found.compatible().ok()?.checked_add(1.nanosecond()).ok()?;
            Some(zone.preceding(after).next()?.timestamp())
        }
        _ => found.earlier().ok(),
    }
}

/// The last moment at which the clock shows `local`: when it is put back, the second one.
fn last(zone: &TimeZone, local: DateTime) -> Option<jiff::Timestamp> {
    match zone.to_ambiguous_timestamp(local) {
        found if matches!(found.offset(), AmbiguousOffset::Gap { .. }) => first(zone, local),
        found => found.later().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        Timestamp::from_micros(text.parse::<jiff::Timestamp>().unwrap().as_microsecond())
    }

    fn sundays(from: &str, to: &str) -> Maintenance {
        Maintenance {
            id: MaintenanceId::new(Timestamp::from_micros(0), [1; 10]),
            scope: Scope::Instance,
            name: "Weekly".to_owned().try_into().unwrap(),
            zone: "Europe/Berlin".parse().unwrap(),
            schedule: Schedule::Weekly {
                days: vec![Weekday::Sunday],
                from: from.parse().unwrap(),
                to: to.parse().unwrap(),
            },
        }
    }

    /// The window is exactly from `start` to `end`.
    fn assert_window(window: &Maintenance, start: &str, end: &str) {
        let (start, end) = (at(start), at(end));
        let before = |t: Timestamp| Timestamp::from_micros(t.as_micros() - 1);
        assert!(!window.is_active(before(start)));
        assert!(window.is_active(start));
        assert!(window.is_active(before(end)));
        assert!(!window.is_active(end));
        let minutes = (end.as_micros() - start.as_micros()) / 60_000_000;
        for minute in 0..minutes {
            let t = Timestamp::from_micros(start.as_micros() + minute * 60_000_000);
            assert!(window.is_active(t), "minute {minute}");
        }
    }

    #[test]
    fn follows_the_wall_clock_across_daylight_saving() {
        let window = sundays("01:00", "04:00");
        // 22 March 2026 is winter time, one week later the clock goes from 02:00 to 03:00.
        assert_window(&window, "2026-03-22T00:00:00Z", "2026-03-22T03:00:00Z");
        assert_window(&window, "2026-03-29T00:00:00Z", "2026-03-29T02:00:00Z");
        assert_window(&window, "2026-04-04T23:00:00Z", "2026-04-05T02:00:00Z");
        // 25 October 2026: from 03:00 back to 02:00.
        assert_window(&window, "2026-10-24T23:00:00Z", "2026-10-25T03:00:00Z");
    }

    #[test]
    fn a_limit_inside_the_change_leaves_no_hole() {
        // 02:30 does not exist on 29 March, and exists twice on 25 October.
        assert_window(
            &sundays("02:30", "05:00"),
            "2026-03-29T01:00:00Z",
            "2026-03-29T03:00:00Z",
        );
        assert_window(
            &sundays("01:00", "02:30"),
            "2026-03-29T00:00:00Z",
            "2026-03-29T01:00:00Z",
        );
        assert_window(
            &sundays("02:30", "05:00"),
            "2026-10-25T00:30:00Z",
            "2026-10-25T04:00:00Z",
        );
        assert_window(
            &sundays("01:00", "02:30"),
            "2026-10-24T23:00:00Z",
            "2026-10-25T01:30:00Z",
        );
        let gap = sundays("02:00", "03:00");
        assert!(!gap.is_active(at("2026-03-29T01:00:00Z")));
        assert!(!gap.is_active(at("2026-03-29T00:59:59Z")));
    }

    #[test]
    fn may_pass_midnight_or_happen_once() {
        let night = sundays("23:00", "02:00");
        assert_window(&night, "2026-06-07T21:00:00Z", "2026-06-08T00:00:00Z");
        let once = Maintenance {
            schedule: Schedule::Once {
                from: "2026-06-10T10:00".parse().unwrap(),
                to: "2026-06-11T09:00".parse().unwrap(),
            },
            ..night
        };
        assert_window(&once, "2026-06-10T08:00:00Z", "2026-06-11T07:00:00Z");
    }
}
