//! SMTP: the submission server and the client that delivers to an upstream server.
//!
//! The rules are in `docs/architecture.md` section 12 and `docs/research/protocols.md`.

pub mod base64;
pub mod client;
mod data;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod reply;
pub mod server;
mod wire;

pub use reply::Secrets;
pub use wire::{BoxStream, Stream};
