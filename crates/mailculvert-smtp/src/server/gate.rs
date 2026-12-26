//! Limits that span sessions: how many there are, and failed sign-ins per address.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

use super::ServerConfig;

/// Addresses whose failures are remembered. An attacker with more can only make it forget others.
const MAX_REMEMBERED: usize = 10_000;

struct Failures {
    count: u32,
    since: Instant,
}

#[derive(Default)]
struct State {
    max_sessions: usize,
    max_per_address: usize,
    sessions: usize,
    per_address: HashMap<IpAddr, usize>,
    failures: HashMap<IpAddr, Failures>,
}

pub(crate) struct Gate {
    max_failures: u32,
    window: Duration,
    state: Mutex<State>,
}

/// One session's place. Dropping it frees the place.
pub(crate) struct Slot {
    gate: Arc<Gate>,
    key: IpAddr,
}

/// One IPv6 customer usually has a whole /64.
fn key(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
    }
}

impl Gate {
    pub fn new(config: &ServerConfig) -> Self {
        Self {
            max_failures: config.max_auth_failures_per_address,
            window: config.auth_failure_window,
            state: Mutex::new(State {
                max_sessions: config.max_sessions,
                max_per_address: config.max_sessions_per_address,
                ..State::default()
            }),
        }
    }

    /// For new sessions.
    pub fn configure(&self, config: &ServerConfig) {
        let mut state = self.state();
        state.max_sessions = config.max_sessions;
        state.max_per_address = config.max_sessions_per_address;
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn sessions(&self) -> usize {
        self.state().sessions
    }

    pub fn enter(self: &Arc<Self>, address: IpAddr) -> Option<Slot> {
        let key = key(address);
        let mut state = self.state();
        let here = state.per_address.get(&key).copied().unwrap_or(0);
        if state.sessions >= state.max_sessions || here >= state.max_per_address {
            return None;
        }
        state.sessions += 1;
        state.per_address.insert(key, here + 1);
        drop(state);
        Some(Slot {
            gate: Arc::clone(self),
            key,
        })
    }

    pub fn may_sign_in(&self, address: IpAddr) -> bool {
        self.state()
            .failures
            .get(&key(address))
            .is_none_or(|f| f.count < self.max_failures || f.since.elapsed() >= self.window)
    }

    pub fn record_failure(&self, address: IpAddr) {
        let key = key(address);
        let mut state = self.state();
        let failures = &mut state.failures;
        if failures.len() >= MAX_REMEMBERED && !failures.contains_key(&key) {
            failures.retain(|_, f| f.since.elapsed() < self.window);
            if failures.len() >= MAX_REMEMBERED
                && let Some(oldest) = failures
                    .iter()
                    .min_by_key(|(_, f)| f.since)
                    .map(|(k, _)| *k)
            {
                failures.remove(&oldest);
            }
        }
        let entry = failures.entry(key).or_insert(Failures {
            count: 0,
            since: Instant::now(),
        });
        if entry.since.elapsed() >= self.window {
            *entry = Failures {
                count: 0,
                since: Instant::now(),
            };
        }
        entry.count += 1;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.gate.state();
        state.sessions -= 1;
        if let Some(here) = state.per_address.get_mut(&self.key) {
            *here -= 1;
            if *here == 0 {
                state.per_address.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gate(edit: impl FnOnce(&mut ServerConfig)) -> Arc<Gate> {
        let mut config = ServerConfig::new("mx.example.com".parse().unwrap());
        edit(&mut config);
        Arc::new(Gate::new(&config))
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn limits_sessions_in_total_and_per_address() {
        let gate = gate(|config| {
            config.max_sessions = 3;
            config.max_sessions_per_address = 2;
        });
        let first = gate.enter(ip("2001:db8::1")).unwrap();
        let _second = gate.enter(ip("2001:db8::ffff:2")).unwrap();
        assert!(gate.enter(ip("2001:db8::3")).is_none(), "same /64");
        let _other = gate.enter(ip("2001:db8:0:1::1")).unwrap();
        assert!(gate.enter(ip("192.0.2.1")).is_none(), "total");
        let mut config = ServerConfig::new("mx.example.com".parse().unwrap());
        gate.configure(&config);
        drop(gate.enter(ip("192.0.2.1")).unwrap());
        config.max_sessions = 3;
        config.max_sessions_per_address = 2;
        gate.configure(&config);
        assert!(gate.enter(ip("192.0.2.1")).is_none(), "as before");
        drop(first);
        assert!(gate.enter(ip("2001:db8::3")).is_some());
        assert_eq!(gate.state().per_address.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_block_an_address_until_the_window_ends() {
        let gate = gate(|config| config.max_auth_failures_per_address = 2);
        gate.record_failure(ip("192.0.2.1"));
        assert!(gate.may_sign_in(ip("192.0.2.1")));
        gate.record_failure(ip("192.0.2.1"));
        assert!(!gate.may_sign_in(ip("192.0.2.1")));
        assert!(gate.may_sign_in(ip("192.0.2.2")));
        tokio::time::advance(gate.window).await;
        assert!(gate.may_sign_in(ip("192.0.2.1")));
        gate.record_failure(ip("192.0.2.1"));
        assert!(
            gate.may_sign_in(ip("192.0.2.1")),
            "a new window starts at one"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn remembers_a_bounded_number_of_addresses() {
        let gate = gate(|config| config.max_auth_failures_per_address = 1);
        gate.record_failure(ip("192.0.2.1"));
        tokio::time::advance(Duration::from_secs(1)).await;
        for i in 0..MAX_REMEMBERED {
            gate.record_failure(Ipv6Addr::from_bits((i as u128) << 64).into());
        }
        assert_eq!(gate.state().failures.len(), MAX_REMEMBERED);
        assert!(gate.may_sign_in(ip("192.0.2.1")), "the oldest is forgotten");
        assert!(!gate.may_sign_in(ip("::")));
    }
}
