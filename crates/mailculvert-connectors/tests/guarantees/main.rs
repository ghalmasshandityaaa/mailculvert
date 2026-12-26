//! The guarantees of docs/connector-guide.md, checked against every kind of source.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod egress;
#[cfg(feature = "containers")]
mod jetstream;
#[cfg(feature = "containers")]
mod kafka;
mod kit;
#[cfg(feature = "containers")]
mod mqtt;
#[cfg(feature = "containers")]
mod nats;
mod outbox;
mod rabbitmq;
#[cfg(feature = "containers")]
mod redis;
#[cfg(feature = "containers")]
mod relay;
mod scenarios;
#[cfg(feature = "containers")]
mod sqs;
mod webhook;
mod world;
