//! The clock and the random source of the operating system.

use std::time::SystemTime;

use mailculvert_app::ports::{Clock, Entropy};
use mailculvert_domain::time::Timestamp;

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let since_epoch = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        Timestamp::from_micros(0).plus(since_epoch.unwrap_or_default())
    }
}

pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn fill(&self, bytes: &mut [u8]) {
        if aws_lc_rs::rand::fill(bytes).is_err() {
            // Identifiers and tokens would be predictable. Stored mail survives an abort.
            tracing::error!(event = "process.no_entropy");
            std::process::abort();
        }
    }
}
