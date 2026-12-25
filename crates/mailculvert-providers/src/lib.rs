//! Everything that leaves the gateway: the egress policy, the HTTP client and the provider kinds.
//!
//! The rules are in `docs/architecture.md` sections 5 and 12.

pub mod dns;
pub mod egress;
pub mod http;
pub mod providers;
#[cfg(test)]
mod testing;
