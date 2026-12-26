//! Who gets the next free worker.
//!
//! A slot is held only while a job is being decided, never while it sends: sending is bounded by
//! the permits of its account. So a stalled account cannot use up the workers of the others.

use std::sync::Arc;

use mailculvert_domain::submission::MessageClass;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

const CLASSES: usize = MessageClass::ALL.len();

const fn weight(class: MessageClass) -> i64 {
    match class {
        MessageClass::Otp | MessageClass::Authentication | MessageClass::Reset => 8,
        MessageClass::Transactional => 4,
        MessageClass::Notification => 2,
        MessageClass::Marketing => 1,
    }
}

pub(crate) struct Slots {
    workers: usize,
    all: Arc<Semaphore>,
    /// Smaller than `all`: the difference is reserved for urgent classes.
    bulk: Arc<Semaphore>,
    freed: Arc<Notify>,
}

/// Fields drop in this order, so the notification comes after both permits are back.
pub(crate) struct Slot {
    _all: OwnedSemaphorePermit,
    _bulk: Option<OwnedSemaphorePermit>,
    _freed: NotifyOnDrop,
}

struct NotifyOnDrop(Arc<Notify>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl Slots {
    /// A quarter of the workers, and at least one, is reserved. Two is the smallest useful number.
    pub fn new(workers: usize) -> Self {
        let workers = workers.clamp(2, Semaphore::MAX_PERMITS);
        Self {
            workers,
            all: Arc::new(Semaphore::new(workers)),
            bulk: Arc::new(Semaphore::new(workers - (workers / 4).max(1))),
            freed: Arc::new(Notify::new()),
        }
    }

    /// How many are taken, and how many there are.
    pub fn usage(&self) -> (usize, usize) {
        let free = self.all.available_permits();
        (self.workers.saturating_sub(free), self.workers)
    }

    fn free(&self) -> (usize, usize) {
        (self.all.available_permits(), self.bulk.available_permits())
    }

    /// Whether there is a slot now for at least one of these classes.
    pub fn can_take(&self, classes: [bool; CLASSES]) -> bool {
        let (free, bulk) = self.free();
        let mut wanted = MessageClass::ALL.iter().zip(classes).filter(|(_, w)| *w);
        free > 0 && wanted.any(|(class, _)| bulk > 0 || class.is_urgent())
    }

    pub async fn freed(&self) {
        self.freed.notified().await;
    }

    fn slot(&self, all: OwnedSemaphorePermit, bulk: Option<OwnedSemaphorePermit>) -> Slot {
        Slot {
            _all: all,
            _bulk: bulk,
            _freed: NotifyOnDrop(Arc::clone(&self.freed)),
        }
    }

    pub fn try_take(&self, class: MessageClass) -> Option<Slot> {
        let bulk = if class.is_urgent() {
            None
        } else {
            Some(Arc::clone(&self.bulk).try_acquire_owned().ok()?)
        };
        let all = Arc::clone(&self.all).try_acquire_owned().ok()?;
        Some(self.slot(all, bulk))
    }

    /// `None` only if the semaphore was closed, which never happens.
    pub async fn take(&self, class: MessageClass) -> Option<Slot> {
        let bulk = if class.is_urgent() {
            None
        } else {
            Some(Arc::clone(&self.bulk).acquire_owned().await.ok()?)
        };
        let all = Arc::clone(&self.all).acquire_owned().await.ok()?;
        Some(self.slot(all, bulk))
    }
}

/// Smooth weighted round robin over the classes that may still have due jobs. Credit carries over
/// between rounds, so even one free slot per round reaches every class in turn.
#[derive(Default)]
pub(crate) struct Shares {
    credit: [i64; CLASSES],
}

impl Shares {
    /// How many jobs of each class to ask for, in the order of `MessageClass::ALL`.
    pub fn split(&mut self, open: [bool; CLASSES], slots: &Slots) -> [u32; CLASSES] {
        let (free, mut bulk) = slots.free();
        let mut quota = [0; CLASSES];
        for _ in 0..free {
            let mut total = 0;
            let mut best: Option<usize> = None;
            for (i, class) in MessageClass::ALL.iter().enumerate() {
                if !open[i] || (bulk == 0 && !class.is_urgent()) {
                    continue;
                }
                total += weight(*class);
                self.credit[i] += weight(*class);
                if best.is_none_or(|b| self.credit[i] > self.credit[b]) {
                    best = Some(i);
                }
            }
            let Some(best) = best else { break };
            self.credit[best] -= total;
            quota[best] += 1;
            if !MessageClass::ALL[best].is_urgent() {
                bulk -= 1;
            }
        }
        quota
    }

    /// An empty class must not save up credit for later.
    pub fn drained(&mut self, class: usize) {
        self.credit[class] = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_marketing_burst_cannot_take_the_last_worker() {
        for workers in [1, 2, 8] {
            let slots = Slots::new(workers);
            let burst: Vec<Slot> =
                std::iter::from_fn(|| slots.try_take(MessageClass::Marketing)).collect();
            assert!(!burst.is_empty());
            let quota = Shares::default().split([true; CLASSES], &slots);
            assert!(quota[MessageClass::Otp as usize] > 0, "{workers}");
            assert_eq!(quota[MessageClass::Transactional as usize], 0);
            assert!(slots.try_take(MessageClass::Otp).is_some(), "{workers}");
        }
    }
}
