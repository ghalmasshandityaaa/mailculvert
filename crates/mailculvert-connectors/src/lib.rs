//! Messages that arrive from brokers and databases. Each is stored durably exactly once before its source
//! is told that it was received.
//!
//! [`Connectors`] runs one task per source. A source kind implements [`source::Client`],
//! [`source::Session`] and [`source::Receipt`]; everything else is shared. docs/connector-guide.md says how
//! to add one.
#![cfg_attr(
    not(any(
        feature = "jetstream",
        feature = "mqtt",
        feature = "nats",
        feature = "kafka",
        feature = "outbox",
        feature = "rabbitmq",
        feature = "redis",
        feature = "sqs"
    )),
    allow(
        dead_code,
        unused_imports,
        unused_variables,
        reason = "nothing uses the shared parts without a source that connects"
    )
)]

mod connectors;
#[cfg(any(feature = "nats", feature = "mqtt", feature = "webhook"))]
mod inbox;
mod intake;
#[cfg(feature = "jetstream")]
mod jetstream;
#[cfg(feature = "kafka")]
mod kafka;
mod memory;
pub mod message;
#[cfg(feature = "mqtt")]
mod mqtt;
#[cfg(feature = "nats")]
mod nats;
#[cfg(feature = "outbox")]
mod outbox;
#[cfg(feature = "rabbitmq")]
mod rabbitmq;
#[cfg(feature = "redis")]
mod redis;
mod runner;
mod settings;
pub mod source;
#[cfg(feature = "sqs")]
mod sqs;
#[cfg(feature = "webhook")]
mod webhook;

pub use connectors::{Config, Connectors};
pub use intake::{Content, Intake};
