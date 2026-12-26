//! How far one partition is finished.
//!
//! Committing an offset settles every message before it, so the offset to commit is that of the first message
//! that is not finished. How often a message has failed stands in the metadata of the commit, because Kafka
//! does not count deliveries and a message that breaks the gateway must not come back for ever.

use std::collections::{BTreeMap, VecDeque};

/// Kafka stores up to 4096 bytes with an offset. Each entry takes at most 32.
const MAX_FAILURES: usize = 100;

struct Slot {
    offset: i64,
    epoch: Option<i32>,
    is_done: bool,
}

/// What to commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Due {
    pub offset: i64,
    /// Leader epoch of the message before `offset`. With it the next reader notices that a new leader has lost
    /// messages.
    pub epoch: Option<i32>,
    pub metadata: String,
}

#[derive(Default)]
pub struct Progress {
    /// From the first message that is not finished, in the order of the offsets.
    slots: VecDeque<Slot>,
    /// The first offset that is not finished, and the leader epoch of the message before it.
    next: Option<(i64, Option<i32>)>,
    failures: BTreeMap<i64, u32>,
    committed: Option<Due>,
}

impl Progress {
    /// `metadata` is that of the last commit, by whoever had the partition.
    pub fn resume(metadata: Option<&str>) -> Self {
        let failures = metadata.and_then(|text| serde_json::from_str::<Vec<(i64, u32)>>(text).ok());
        Self {
            failures: failures.unwrap_or_default().into_iter().collect(),
            ..Self::default()
        }
    }

    /// Takes a message into account, and returns how often it has failed. `None` when it is not behind the
    /// last one: the reader was sent back, and nothing that is known here is valid any more.
    pub fn start(&mut self, offset: i64, epoch: Option<i32>) -> Option<u32> {
        let last = self.slots.back().map(|slot| slot.offset);
        let last = last.or(self.next.map(|(next, _)| next - 1));
        if last.is_some_and(|last| offset <= last) {
            return None;
        }
        if self.next.is_none() {
            self.next = Some((offset, None));
            self.committed = self.state();
        }
        self.slots.push_back(Slot {
            offset,
            epoch,
            is_done: false,
        });
        Some(self.failures.get(&offset).copied().unwrap_or(0))
    }

    pub fn finish(&mut self, offset: i64) {
        self.failures.remove(&offset);
        if let Ok(at) = self.slots.binary_search_by_key(&offset, |slot| slot.offset) {
            self.slots[at].is_done = true;
        }
        while let Some(slot) = self.slots.pop_front_if(|slot| slot.is_done) {
            self.next = Some((slot.offset + 1, slot.epoch));
        }
    }

    pub fn fail(&mut self, offset: i64, failures: u32) {
        self.failures.insert(offset, failures);
    }

    /// Messages that a restart would deliver again.
    pub fn ahead(&self) -> usize {
        self.slots.len()
    }

    /// `None` when the last commit says all of it.
    pub fn due(&self) -> Option<Due> {
        self.state()
            .filter(|state| self.committed.as_ref() != Some(state))
    }

    pub fn committed(&mut self, due: Due) {
        self.committed = Some(due);
    }

    fn state(&self) -> Option<Due> {
        let (offset, epoch) = self.next?;
        let failures: Vec<_> = self.failures.range(offset..).take(MAX_FAILURES).collect();
        let metadata = match failures.as_slice() {
            [] => String::new(),
            failures => serde_json::to_string(failures).unwrap_or_default(),
        };
        Some(Due {
            offset,
            epoch,
            metadata,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offset(progress: &Progress) -> Option<i64> {
        progress.due().map(|due| due.offset)
    }

    #[test]
    fn commits_only_up_to_the_first_unfinished_message() {
        let mut progress = Progress::default();
        // 13 is missing, as after a compaction or a transaction.
        for n in [10, 11, 12, 14, 15] {
            assert_eq!(progress.start(n, Some(3)), Some(0));
        }
        assert_eq!(offset(&progress), None);
        progress.finish(11);
        progress.finish(14);
        assert_eq!(offset(&progress), None);
        progress.finish(10);
        assert_eq!(offset(&progress), Some(12));
        assert_eq!(progress.due().unwrap().epoch, Some(3));
        progress.committed(progress.due().unwrap());
        assert_eq!(progress.due(), None);
        progress.finish(12);
        assert_eq!(offset(&progress), Some(15));
        progress.finish(15);
        assert_eq!((offset(&progress), progress.ahead()), (Some(16), 0));
        // Sent back.
        assert_eq!(progress.start(15, Some(3)), None);
        assert_eq!(progress.start(16, Some(3)), Some(0));
    }

    #[test]
    fn failures_survive_in_the_metadata() {
        let mut progress = Progress::default();
        for n in 0..300 {
            progress.start(n, None);
        }
        progress.fail(0, 4);
        progress.fail(1, 2);
        let due = progress.due().unwrap();
        assert_eq!((due.offset, due.metadata.as_str()), (0, "[[0,4],[1,2]]"));
        let mut next = Progress::resume(Some(&due.metadata));
        assert_eq!(next.start(0, None), Some(4));
        assert_eq!(next.start(1, None), Some(2));
        // Nothing has changed, so there is nothing to commit.
        assert_eq!(next.due(), None);
        next.finish(0);
        assert_eq!(next.due().unwrap().metadata, "[[1,2]]");
        for n in 0..300 {
            progress.fail(i64::MAX - n, u32::MAX);
        }
        assert!(progress.due().unwrap().metadata.len() <= 4096);
        assert_eq!(Progress::resume(Some("not ours")).start(0, None), Some(0));
    }
}
