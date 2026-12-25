//! Adds up the events of one batch in memory, for every level at once.

use std::{collections::HashMap, time::Duration};

use mailculvert_domain::{
    quota::Zone,
    state::{AttemptOutcome, RecipientState},
    time::Timestamp,
};
use mailculvert_store::sql::Arg;

use crate::{
    calendar::{Calendar, Level},
    catalogue::{Counter, Timing},
    event::{MetricEvent, Place, Through, Trigger},
    series::{Book, NONE, Series},
    sketch::millis,
};

/// The key of a row in `counters` or `sketches`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Cell {
    pub level: Level,
    pub metric: i64,
    pub bucket: Timestamp,
    pub series: i64,
}

impl Cell {
    pub fn key<'a>(&self) -> [Arg<'a>; 4] {
        let level = self.level as i64;
        [
            level.into(),
            self.metric.into(),
            self.bucket.into(),
            self.series.into(),
        ]
    }
}

#[derive(Default)]
pub(crate) struct Tally {
    pub counters: HashMap<Cell, u64>,
    /// Milliseconds and how often.
    pub timings: HashMap<Cell, Vec<(u64, u64)>>,
}

/// The event says something impossible, or belongs to a time that is no longer kept.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unusable;

struct Entry<'a> {
    place: &'a Place,
    through: Option<&'a Through>,
    outcome: &'static str,
    at: Timestamp,
    counts: &'a [(Counter, u32)],
    timings: &'a [(Timing, Duration, u32)],
}

impl Tally {
    fn enter(
        &mut self,
        book: &mut Book,
        calendar: &mut Calendar,
        kept_from: [Timestamp; 3],
        entry: &Entry<'_>,
    ) -> Result<(), Unusable> {
        let mut buckets = [entry.at; 3];
        for level in Level::ALL {
            let bucket = calendar.bucket(level, entry.at).map_err(|_| Unusable)?;
            buckets[level as usize] = bucket.start;
        }
        if buckets[Level::Day as usize] < kept_from[Level::Day as usize] {
            return Err(Unusable);
        }
        let place = entry.place;
        let through = entry.through;
        let (series, folded) = book.id(Series {
            values: [
                place.workspace.to_string().into(),
                place.project.to_string().into(),
                place.environment.as_str().into(),
                place.class.as_str().into(),
                place.ingress.as_str().into(),
                through.map_or(NONE.into(), |t| t.provider.as_str().into()),
                through.map_or(NONE.into(), |t| t.account.to_string().into()),
                entry.outcome.into(),
            ],
            reports: through.is_some_and(|through| through.reports_delivery),
        });
        for level in Level::ALL {
            let bucket = buckets[level as usize];
            // The minutes of a late event may be gone while its hour is still kept.
            if bucket < kept_from[level as usize] {
                continue;
            }
            let cell = |metric| Cell {
                level,
                metric,
                bucket,
                series,
            };
            let folded = (Counter::Folded, u32::from(folded));
            for (counter, value) in entry.counts.iter().chain([&folded]) {
                if *value > 0 {
                    let sum = self.counters.entry(cell(*counter as i64)).or_default();
                    *sum += u64::from(*value);
                }
            }
            for (timing, duration, times) in entry.timings {
                if *times > 0 {
                    let samples = self.timings.entry(cell(timing.number())).or_default();
                    samples.push((millis(*duration), u64::from(*times)));
                }
            }
        }
        Ok(())
    }
}

/// Where the events of one batch go.
pub(crate) struct Counting<'a> {
    pub tally: Tally,
    pub book: &'a mut Book,
    pub calendar: Calendar,
    pub kept_from: [Timestamp; 3],
}

impl<'a> Counting<'a> {
    pub fn new(book: &'a mut Book, zone: Zone, kept_from: [Timestamp; 3]) -> Self {
        Self {
            tally: Tally::default(),
            book,
            calendar: Calendar::new(zone),
            kept_from,
        }
    }

    /// Adds nothing if it fails. A gap is not for here.
    pub fn count(&mut self, event: &MetricEvent) -> Result<(), Unusable> {
        let mut enter = |entry: &Entry<'_>| {
            let kept_from = self.kept_from;
            self.tally
                .enter(self.book, &mut self.calendar, kept_from, entry)
        };
        match event {
            MetricEvent::MessageAccepted {
                place,
                recipients,
                replay,
                at,
            } => enter(&Entry {
                place,
                through: None,
                outcome: NONE,
                at: *at,
                counts: &[
                    (Counter::Messages, 1),
                    (Counter::ReplayedMessages, u32::from(*replay)),
                    (Counter::Submitted, *recipients),
                ],
                timings: &[],
            }),
            MetricEvent::AttemptFinished {
                place,
                through,
                outcome,
                trigger,
                recipients,
                accepted,
                due_at,
                ready_at,
                started_at,
                finished_at,
            } => {
                let says_accepted =
                    matches!(outcome, AttemptOutcome::Accepted | AttemptOutcome::Partial);
                if accepted > recipients || (*accepted == 0 && says_accepted) {
                    return Err(Unusable);
                }
                let again = matches!(trigger, Trigger::Retry | Trigger::Fallback);
                let waited = due_at.map_or(Duration::ZERO, |due| started_at.since(due));
                enter(&Entry {
                    place,
                    through: Some(through),
                    outcome: outcome.as_str(),
                    at: *finished_at,
                    counts: &[
                        (Counter::Attempts, 1),
                        (Counter::Tried, *recipients),
                        (Counter::HandedOver, *accepted),
                        (Counter::Retries, u32::from(again)),
                        (Counter::Fallbacks, u32::from(*trigger == Trigger::Fallback)),
                    ],
                    timings: &[
                        (Timing::QueueWait, waited, u32::from(due_at.is_some())),
                        (Timing::AttemptLatency, finished_at.since(*started_at), 1),
                        (
                            Timing::HandoverTime,
                            finished_at.since(*ready_at),
                            *accepted,
                        ),
                    ],
                })
            }
            MetricEvent::RecipientsChanged {
                place,
                through,
                state,
                recipients,
                at,
                ready_at,
                occurred_at,
            } => {
                if state.is_accepted() && through.is_none() {
                    return Err(Unusable);
                }
                let delivered = occurred_at.filter(|_| *state == RecipientState::Delivered);
                let took = delivered.map_or(Duration::ZERO, |then| then.since(*ready_at));
                let times = delivered.map_or(0, |_| *recipients);
                enter(&Entry {
                    place,
                    through: through.as_ref(),
                    outcome: state.as_str(),
                    at: *at,
                    counts: &[(Counter::Reached, *recipients)],
                    timings: &[(Timing::DeliveryTime, took, times)],
                })
            }
            MetricEvent::Gap { .. } => Err(Unusable),
        }
    }
}
