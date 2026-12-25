//! The guarantees of docs/connector-guide.md, checked against every kind of source.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod egress;
mod kit;
mod outbox;
mod rabbitmq;
mod scenarios;
mod world;
