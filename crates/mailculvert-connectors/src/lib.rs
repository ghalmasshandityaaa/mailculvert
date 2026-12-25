//! Messages that arrive from brokers and databases. Each is stored durably exactly once before its source
//! is told that it was received.
//!
//! [`Connectors`] runs one task per source. A source kind implements [`source::Client`],
//! [`source::Session`] and [`source::Receipt`]; everything else is shared. docs/connector-guide.md says how
//! to add one.
#![cfg_attr(
    not(any(feature = "outbox", feature = "rabbitmq")),
    allow(dead_code, unused_variables, reason = "nothing uses the shared parts")
)]

mod connectors;
mod intake;
pub mod message;
#[cfg(feature = "outbox")]
mod outbox;
#[cfg(feature = "rabbitmq")]
mod rabbitmq;
mod runner;
mod settings;
pub mod source;

pub use connectors::{Config, Connectors};
pub use intake::{Content, Intake};
