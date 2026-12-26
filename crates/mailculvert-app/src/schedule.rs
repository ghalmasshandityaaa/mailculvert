//! Who gets the next free worker.
//!
//! A slot is held only while a job is being decided, never while it sends: sending is bounded by
//! the permits of its account. So a stalled account cannot use up the workers of the others.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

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
    workers: AtomicUsize,
    all: Permits,
    /// Fewer than `all`: the difference is reserved for urgent classes.
    bulk: Permits,
    freed: Arc<Notify>,
}

/// Permits whose number can change while they are taken.
struct Permits {
    free: Arc<Semaphore>,
    /// Taken ones that go when they come back, because there should be fewer.
    surplus: Arc<AtomicUsize>,
}

struct Permit {
    taken: Option<OwnedSemaphorePermit>,
    surplus: Arc<AtomicUsize>,
}

fn give_up(surplus: &AtomicUsize) -> bool {
    let less = |count: usize| count.checked_sub(1);
    let order = Ordering::Relaxed;
    surplus.try_update(order, order, less).is_ok()
}

impl Drop for Permit {
    fn drop(&mut self) {
        if give_up(&self.surplus)
            && let Some(taken) = self.taken.take()
        {
            taken.forget();
        }
    }
}

impl Permits {
    fn new(count: usize) -> Self {
        Self {
            free: Arc::new(Semaphore::new(count)),
            surplus: Arc::default(),
        }
    }

    fn change(&self, from: usize, to: usize) {
        for _ in from..to {
            if !give_up(&self.surplus) {
                self.free.add_permits(1);
            }
        }
        if to < from {
            let gone = self.free.forget_permits(from - to);
            self.surplus.fetch_add(from - to - gone, Ordering::Relaxed);
        }
    }

    fn permit(&self, taken: OwnedSemaphorePermit) -> Permit {
        Permit {
            taken: Some(taken),
            surplus: Arc::clone(&self.surplus),
        }
    }

    fn try_take(&self) -> Option<Permit> {
        let taken = Arc::clone(&self.free).try_acquire_owned().ok()?;
        Some(self.permit(taken))
    }

    async fn take(&self) -> Option<Permit> {
        let taken = Arc::clone(&self.free).acquire_owned().await.ok()?;
        Some(self.permit(taken))
    }
}

/// How many the classes that are not urgent may have. A quarter, and at least one, is reserved.
fn for_bulk(workers: usize) -> usize {
    workers - (workers / 4).max(1)
}

/// Fields drop in this order, so the notification comes after both permits are back.
pub(crate) struct Slot {
    _all: Permit,
    _bulk: Option<Permit>,
    _freed: NotifyOnDrop,
}

struct NotifyOnDrop(Arc<Notify>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl Slots {
    /// Two is the smallest useful number.
    pub fn new(workers: usize) -> Self {
        let workers = workers.clamp(2, Semaphore::MAX_PERMITS);
        Self {
            workers: AtomicUsize::new(workers),
            all: Permits::new(workers),
            bulk: Permits::new(for_bulk(workers)),
            freed: Arc::new(Notify::new()),
        }
    }

    /// Whoever has a slot keeps it. Only the claim loop calls this.
    pub fn resize(&self, workers: usize) {
        let workers = workers.clamp(2, Semaphore::MAX_PERMITS);
        let before = self.workers.swap(workers, Ordering::Relaxed);
        if before != workers {
            self.all.change(before, workers);
            self.bulk.change(for_bulk(before), for_bulk(workers));
        }
    }

    /// How many are taken, and how many there are.
    pub fn usage(&self) -> (usize, usize) {
        let free = self.all.free.available_permits();
        let workers = self.workers.load(Ordering::Relaxed);
        (workers.saturating_sub(free), workers)
    }

    fn free(&self) -> (usize, usize) {
        (
            self.all.free.available_permits(),
            self.bulk.free.available_permits(),
        )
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

    fn slot(&self, all: Permit, bulk: Option<Permit>) -> Slot {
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
            Some(self.bulk.try_take()?)
        };
        let all = self.all.try_take()?;
        Some(self.slot(all, bulk))
    }

    /// `None` only if the semaphore was closed, which never happens.
    pub async fn take(&self, class: MessageClass) -> Option<Slot> {
        let bulk = if class.is_urgent() {
            None
        } else {
            Some(self.bulk.take().await?)
        };
        let all = self.all.take().await?;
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

    #[test]
    fn the_number_of_workers_changes_while_some_are_busy() {
        let slots = Slots::new(8);
        let mut busy: Vec<Slot> =
            std::iter::from_fn(|| slots.try_take(MessageClass::Otp)).collect();
        assert_eq!(busy.len(), 8);
        slots.resize(4);
        for left in [5, 4] {
            busy.truncate(left);
            assert!(slots.try_take(MessageClass::Otp).is_none(), "{left}");
        }
        busy.truncate(3);
        busy.extend(slots.try_take(MessageClass::Otp));
        assert_eq!((busy.len(), slots.usage()), (4, (4, 4)));
        // Back up before the last surplus is gone.
        slots.resize(2);
        slots.resize(6);
        busy.extend(std::iter::from_fn(|| slots.try_take(MessageClass::Otp)));
        assert_eq!(busy.len(), 6);
        drop(busy);
        assert_eq!(slots.usage(), (0, 6));
        let bulk = std::iter::from_fn(|| slots.try_take(MessageClass::Marketing));
        assert_eq!(bulk.collect::<Vec<_>>().len(), 5);
    }
}
