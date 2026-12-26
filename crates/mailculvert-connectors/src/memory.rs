//! How much of what sources hand over the gateway holds at once.
//!
//! Most clients give a message out only when all of it is in memory, so its size is known too late to refuse
//! it. What can be limited is how many messages are asked for, and that nothing more is asked for while many
//! bytes are held. Without this, a few large messages could end the process, and as nobody acknowledged them,
//! they would do so again after every restart.

use std::sync::Arc;

use tokio::sync::watch;

use crate::message::max_source_size;

/// For the messages of all sources together.
const BUDGET: u64 = 256 * 1024 * 1024;
/// A server may hand over more than a source accepts. This is the most that RabbitMQ 4 takes by default.
const USUAL_MAX: u64 = 16 * 1024 * 1024;

pub(crate) struct Memory {
    total: u64,
    held: watch::Sender<u64>,
    /// How many sources are enabled.
    sources: watch::Sender<usize>,
}

impl Memory {
    /// `max_size` is the largest message that the gateway accepts from anybody.
    pub fn new(max_size: u64) -> Self {
        Self {
            total: BUDGET.max(max_source_size(max_size).saturating_mul(2)),
            held: watch::Sender::new(0),
            sources: watch::Sender::new(0),
        }
    }

    pub fn set_sources(&self, count: usize) {
        self.sources
            .send_if_modified(|known| std::mem::replace(known, count) != count);
    }

    /// Changes with the shares.
    pub fn sources(&self) -> watch::Receiver<usize> {
        self.sources.subscribe()
    }

    /// Bytes that one source may ask for in one go, or leave waiting in the gateway.
    pub fn share(&self) -> u64 {
        self.total / ((*self.sources.borrow()).max(1) as u64)
    }

    /// How many messages of up to `limit` bytes that is. Never 0, or the source would stand still.
    pub fn at_once(&self, limit: u64) -> usize {
        let count = self.share() / limit.max(USUAL_MAX);
        usize::try_from(count).unwrap_or(usize::MAX).max(1)
    }

    pub fn has_room(&self, held: u64, size: u64) -> bool {
        held.saturating_add(size) <= self.total
    }

    /// The bytes that are held.
    pub fn watch(&self) -> watch::Receiver<u64> {
        self.held.subscribe()
    }

    pub fn hold(self: &Arc<Self>, size: u64) -> Held {
        self.held.send_modify(|held| *held += size);
        Held {
            memory: Arc::clone(self),
            size,
        }
    }
}

/// A message that the gateway works on.
pub(crate) struct Held {
    memory: Arc<Memory>,
    size: u64,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.memory.held.send_modify(|held| *held -= self.size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn what_all_sources_ask_for_together_fits() {
        for max_size in [1, 25 * MIB, 100 * MIB] {
            let memory = Memory::new(max_size);
            let limit = max_source_size(max_size);
            for sources in 1..4 {
                memory.set_sources(sources);
                let count = memory.at_once(limit) as u64;
                assert!(count == 1 || count * limit * sources as u64 <= memory.total);
            }
            memory.set_sources(1);
            assert!(memory.at_once(limit) >= 2);
            memory.set_sources(1000);
            assert_eq!(memory.at_once(limit), 1);
        }
    }

    #[test]
    fn a_message_counts_until_it_is_dropped() {
        let memory = Arc::new(Memory::new(1));
        let held = memory.hold(memory.total);
        assert!(!memory.has_room(*memory.watch().borrow(), 1));
        drop(held);
        assert!(memory.has_room(*memory.watch().borrow(), memory.total));
    }
}
