use std::{
    sync::atomic::{AtomicI64, Ordering},
    time::Duration,
};

use mailculvert_app::ports::Clock;
use mailculvert_domain::time::Timestamp;
use tokio::time::Instant;

/// Follows tokio's clock, so in a test with paused time it moves only when the test moves it.
pub struct TestClock {
    start: Instant,
    started_at: Timestamp,
    skew_micros: AtomicI64,
}

impl TestClock {
    pub fn new(started_at: Timestamp) -> Self {
        Self {
            start: Instant::now(),
            started_at,
            skew_micros: AtomicI64::new(0),
        }
    }

    /// Moves the wall clock alone, as after a suspended machine: no timer fires.
    pub fn jump(&self, by: Duration) {
        let by = i64::try_from(by.as_micros()).unwrap_or(i64::MAX);
        self.skew_micros.fetch_add(by, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        let now = self.started_at.plus(self.start.elapsed()).as_micros();
        Timestamp::from_micros(now + self.skew_micros.load(Ordering::Relaxed))
    }
}
