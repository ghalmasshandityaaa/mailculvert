//! Pure domain rules. No clock, randomness or I/O: callers pass both in.

pub mod error;
pub mod id;
pub mod permission;
pub mod quota;
pub mod replay;
pub mod retry;
pub mod routing;
pub mod rules;
pub mod state;
pub mod submission;
pub mod time;
