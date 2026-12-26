//! The latest events of the application log, in memory. The files and the standard output have the rest.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use mailculvert_domain::time::Timestamp;
use serde_json::{Map, Value};

use super::Insights;
use crate::identity::{Proof, Refusal, right};

/// With events of some hundred bytes, about 2 MB.
const KEPT: usize = 5_000;
/// The longest event that is kept, as text. Ours are far below.
const MAX_FIELDS: usize = 4_096;

#[derive(Clone, Debug, PartialEq)]
pub struct LogEvent {
    /// Counts from the start of the process.
    pub seq: u64,
    pub at: Timestamp,
    /// From 1, `error`, to 5, `trace`.
    pub level: u8,
    pub target: String,
    /// The stable name, such as `account.created`. Empty for an event of a library.
    pub event: String,
    pub fields: Map<String, Value>,
}

#[derive(Clone, Debug, Default)]
pub struct LogFilter {
    /// This level and those that are worse.
    pub level: Option<u8>,
    /// A complete name, or its beginning up to a dot.
    pub event: Option<String>,
}

impl LogFilter {
    fn takes(&self, event: &LogEvent) -> bool {
        let is_named = |wanted: &String| {
            let rest = event.event.strip_prefix(wanted.as_str());
            rest.is_some_and(|rest| {
                rest.is_empty() || rest.starts_with('.') || wanted.ends_with('.')
            })
        };
        self.level.is_none_or(|level| event.level <= level)
            && self.event.as_ref().is_none_or(is_named)
    }
}

#[derive(Clone, Debug)]
pub struct LogPage {
    /// Newest first.
    pub events: Vec<Arc<LogEvent>>,
    /// Events that never reached a reader or a file, because writing was too slow.
    pub dropped: u64,
    /// The oldest event that is still kept.
    pub kept_from: Option<Timestamp>,
}

#[derive(Default)]
struct Ring {
    events: VecDeque<Arc<LogEvent>>,
    next: u64,
}

/// Bounded, and never waits for a reader longer than a copy of some pointers takes.
pub struct LogBuffer {
    ring: Mutex<Ring>,
    dropped: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for LogBuffer {
    fn default() -> Self {
        Self::new(|| 0)
    }
}

impl LogBuffer {
    /// `dropped` counts what the writers lost.
    pub fn new(dropped: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            ring: Mutex::default(),
            dropped: Box::new(dropped),
        }
    }

    fn ring(&self) -> MutexGuard<'_, Ring> {
        self.ring.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(
        &self,
        at: Timestamp,
        level: u8,
        target: &str,
        event: String,
        mut fields: Map<String, Value>,
    ) {
        let size: usize = fields
            .values()
            .map(|v| v.as_str().map_or(8, str::len))
            .sum();
        if size > MAX_FIELDS {
            fields.clear();
        }
        let mut ring = self.ring();
        ring.next += 1;
        let event = LogEvent {
            seq: ring.next,
            at,
            level,
            target: target.to_owned(),
            event,
            fields,
        };
        if ring.events.len() == KEPT {
            ring.events.pop_front();
        }
        ring.events.push_back(Arc::new(event));
    }

    /// The number of the latest event. It says whether there is anything new.
    pub fn latest(&self) -> u64 {
        self.ring().next
    }

    fn read(&self, filter: &LogFilter, before: Option<u64>, limit: usize) -> LogPage {
        let ring = self.ring();
        let kept: Vec<_> = ring.events.iter().rev().map(Arc::clone).collect();
        drop(ring);
        let kept_from = kept.last().map(|oldest| oldest.at);
        let events = kept.into_iter();
        let events =
            events.filter(|e| before.is_none_or(|before| e.seq < before) && filter.takes(e));
        LogPage {
            events: events.take(limit).collect(),
            dropped: (self.dropped)(),
            kept_from,
        }
    }
}

impl Insights {
    /// Behind the event with the number `before`.
    pub fn recent_logs(
        &self,
        _: Proof<'_, right::SettingsManage>,
        filter: &LogFilter,
        before: Option<u64>,
        limit: usize,
    ) -> Result<LogPage, Refusal> {
        Ok(self.parts.logs.read(filter, before, limit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_buffer_keeps_the_latest_and_filters_by_level_and_name() {
        let logs = LogBuffer::new(|| 7);
        for n in 0..KEPT as u64 + 10 {
            let (level, name) = if n % 2 == 0 { (2, "a.b") } else { (3, "a.bc") };
            let at = Timestamp::from_micros(n as i64);
            logs.push(at, level, "t", name.to_owned(), Map::new());
        }
        let all = logs.read(&LogFilter::default(), None, usize::MAX);
        assert_eq!((all.events.len(), all.dropped), (KEPT, 7));
        assert_eq!(all.events[0].seq, KEPT as u64 + 10);
        assert_eq!(all.kept_from, Some(Timestamp::from_micros(10)));
        let named = |level, name: &str| LogFilter {
            level,
            event: Some(name.to_owned()),
        };
        for (filter, count) in [
            (named(None, "a"), KEPT),
            (named(None, "a.b"), KEPT / 2),
            (named(Some(2), "a.bc"), 0),
            (named(Some(3), "a.bc"), KEPT / 2),
            (named(None, "b"), 0),
        ] {
            let found = logs.read(&filter, None, usize::MAX);
            assert_eq!(found.events.len(), count, "{filter:?}");
        }
        let page = logs.read(&LogFilter::default(), Some(all.events[1].seq), 2);
        assert_eq!(page.events[..], all.events[2..4]);
    }
}
