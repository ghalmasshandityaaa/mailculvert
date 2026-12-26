//! Deterministic stand-ins for everything the application reaches through a port.

mod entropy;
pub mod factor;
pub mod fixture;
pub mod oidc;
mod payloads;
mod store;
mod time;
mod transport;

pub use entropy::SeededEntropy;
pub use payloads::{INLINE_LIMIT, MemoryPayloads};
pub use store::{AttemptView, JobView, MemoryStore, Operation, SLOW, StoreFault};
pub use time::TestClock;
pub use transport::{Delivered, Point, ScriptedProviders, Trouble, Turn};

use std::sync::{Mutex, MutexGuard, PoisonError};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
