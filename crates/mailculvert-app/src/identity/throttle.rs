//! Slows down password guessing without giving an attacker a way to lock the owner out.
//!
//! An attempt from an unknown browser counts against its source address and against the account. An
//! attempt from a browser that has signed in to the account before counts only against that browser,
//! so failures of others never stop it. That is the device cookie idea of the OWASP page "Slow Down
//! Online Guessing Attacks with Device Cookies"; the cookie here is the browser's last session.
//!
//! Whoever controls an account at an identity provider can get any number of sessions for its member. So
//! a limit for each session is never the only one: what can be guessed also counts for the person.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use mailculvert_domain::{
    id::{SessionId, UserId},
    time::Timestamp,
};

const WINDOW: Duration = Duration::from_secs(15 * 60);
const PER_BROWSER: u32 = 10;
const PER_SOURCE: u32 = 10;
const PER_ACCOUNT: u32 = 50;
const PER_PERSON: u32 = 50;
/// Three of a million codes are right at a time.
const PER_FACTOR: u32 = 10;
/// Many people can share one address, and none of this can be guessed.
const PER_EXCHANGE: u32 = 30;
/// An attacker with more keys can only make it forget others.
const MAX_REMEMBERED: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Browser(SessionId),
    Source(IpAddr),
    Account(String),
    /// Guesses at the password of somebody, from browsers that are signed in as them.
    Person(UserId),
    /// Guesses at the second factor of somebody, by whoever passed the first one.
    Factor(UserId),
    /// Codes of an identity provider that were not good for anything.
    Exchange(IpAddr),
}

impl Key {
    const fn limit(&self) -> u32 {
        match self {
            Self::Browser(_) => PER_BROWSER,
            Self::Source(_) => PER_SOURCE,
            Self::Account(_) => PER_ACCOUNT,
            Self::Person(_) => PER_PERSON,
            Self::Factor(_) => PER_FACTOR,
            Self::Exchange(_) => PER_EXCHANGE,
        }
    }
}

struct Failures {
    count: u32,
    since: Timestamp,
}

// shortcut: one process counts for itself, move to the store when several instances serve sign-ins.
#[derive(Default)]
pub(super) struct Throttle(Mutex<HashMap<Key, Failures>>);

/// An attempt that counts as failed until [`Attempt::succeeded`].
pub(super) struct Attempt<'a> {
    throttle: &'a Throttle,
    keys: Vec<Key>,
}

/// One IPv6 customer usually has a whole /64.
pub fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

impl Throttle {
    fn failures(&self) -> MutexGuard<'_, HashMap<Key, Failures>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn unknown_browser(
        &self,
        account: &str,
        source: IpAddr,
        now: Timestamp,
    ) -> Result<Attempt<'_>, Duration> {
        let account = Key::Account(account.to_owned());
        self.begin(vec![Key::Source(network(source)), account], now)
    }

    /// For a code that somebody types. A passkey cannot be guessed, so it stays a way in for the owner
    /// while others guess. With a password, the error must look like a wrong code, or it would tell that
    /// the password was right.
    pub fn factor(&self, user: UserId, now: Timestamp) -> Result<Attempt<'_>, Duration> {
        self.begin(vec![Key::Factor(user)], now)
    }

    /// For a way in that names no account, and whose answer cannot be guessed. Only bounds the work.
    pub fn source(&self, source: IpAddr, now: Timestamp) -> Result<Attempt<'_>, Duration> {
        self.begin(vec![Key::Source(network(source))], now)
    }

    /// For a password. The session is one of the user, and showed all that they have to show.
    pub fn known_browser(
        &self,
        session: SessionId,
        user: UserId,
        now: Timestamp,
    ) -> Result<Attempt<'_>, Duration> {
        self.begin(vec![Key::Browser(session), Key::Person(user)], now)
    }

    /// For what is limited for the person elsewhere, or cannot be guessed.
    pub fn session(&self, session: SessionId, now: Timestamp) -> Result<Attempt<'_>, Duration> {
        self.begin(vec![Key::Browser(session)], now)
    }

    /// For a call to an identity provider. Counts apart from passwords, so a provider that is down does
    /// not stop those.
    pub fn exchange(&self, source: IpAddr, now: Timestamp) -> Result<Attempt<'_>, Duration> {
        self.begin(vec![Key::Exchange(network(source))], now)
    }

    /// Counts before the password is checked, so attempts made at the same time cannot get past the
    /// limit. The error says how long to wait.
    fn begin(&self, keys: Vec<Key>, now: Timestamp) -> Result<Attempt<'_>, Duration> {
        let mut failures = self.failures();
        let wait = keys.iter().filter_map(|key| {
            let known = failures.get(key)?;
            let left = WINDOW.checked_sub(now.since(known.since))?;
            (known.count >= key.limit() && !left.is_zero()).then_some(left)
        });
        if let Some(wait) = wait.max() {
            return Err(wait);
        }
        if failures.len() + keys.len() > MAX_REMEMBERED {
            failures.retain(|_, f| now.since(f.since) < WINDOW);
        }
        for key in &keys {
            if failures.len() >= MAX_REMEMBERED && !failures.contains_key(key) {
                let oldest = failures.iter().min_by_key(|(_, f)| f.since);
                if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                    failures.remove(&oldest);
                }
            }
            let entry = failures.entry(key.clone()).or_insert(Failures {
                count: 0,
                since: now,
            });
            if now.since(entry.since) >= WINDOW {
                *entry = Failures {
                    count: 0,
                    since: now,
                };
            }
            entry.count += 1;
        }
        drop(failures);
        Ok(Attempt {
            throttle: self,
            keys,
        })
    }
}

impl Attempt<'_> {
    /// Takes back only this attempt: somebody who can sign in to one account must not be able to
    /// clear the count for guesses at another.
    pub fn succeeded(self) {
        let mut failures = self.throttle.failures();
        for key in &self.keys {
            if let Some(entry) = failures.get_mut(key) {
                entry.count = entry.count.saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Timestamp = Timestamp::from_micros(0);

    fn ip(n: u16) -> IpAddr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, n, 0, 0, 0, 1).into()
    }

    #[test]
    fn one_source_is_stopped_for_every_account_until_the_window_ends() {
        let throttle = Throttle::default();
        for n in 0..PER_SOURCE {
            let account = format!("user{n}@example.com");
            assert!(throttle.unknown_browser(&account, ip(1), NOW).is_ok());
        }
        assert!(throttle.unknown_browser("new", ip(1), NOW).is_err());
        assert!(throttle.unknown_browser("new", ip(2), NOW).is_ok());
        assert!(
            throttle
                .unknown_browser("new", ip(1), NOW.plus(WINDOW))
                .is_ok()
        );
    }

    #[test]
    fn many_sources_are_stopped_at_one_account_but_its_known_browser_is_not() {
        let throttle = Throttle::default();
        for n in 0..PER_ACCOUNT {
            let source = ip(u16::try_from(n).unwrap());
            assert!(throttle.unknown_browser("ann", source, NOW).is_ok());
        }
        assert!(throttle.unknown_browser("ann", ip(999), NOW).is_err());
        let browser = SessionId::new(NOW, [1; 10]);
        let ann = UserId::new(NOW, [1; 10]);
        assert!(throttle.known_browser(browser, ann, NOW).is_ok());
    }

    #[test]
    fn new_sessions_give_no_new_guesses_at_a_password() {
        let throttle = Throttle::default();
        let user = UserId::new(NOW, [1; 10]);
        let session = |n: u32| SessionId::new(NOW.plus(Duration::from_millis(n.into())), [1; 10]);
        for n in 0..PER_PERSON {
            assert!(throttle.known_browser(session(n), user, NOW).is_ok());
        }
        assert!(throttle.known_browser(session(99), user, NOW).is_err());
        let other = UserId::new(NOW, [2; 10]);
        assert!(throttle.known_browser(session(99), other, NOW).is_ok());
    }

    #[test]
    fn a_success_takes_back_only_itself() {
        let throttle = Throttle::default();
        for _ in 1..PER_SOURCE {
            throttle.unknown_browser("ann", ip(1), NOW).unwrap();
        }
        for _ in 0..3 {
            let own = throttle.unknown_browser("mallory", ip(1), NOW).unwrap();
            own.succeeded();
        }
        throttle.unknown_browser("ann", ip(1), NOW).unwrap();
        assert!(throttle.unknown_browser("ann", ip(1), NOW).is_err());
    }

    #[test]
    fn remembers_a_bounded_number_of_keys() {
        let throttle = Throttle::default();
        for n in 0..MAX_REMEMBERED {
            let source = Ipv6Addr::from_bits((n as u128) << 64).into();
            let _ = throttle.unknown_browser(&n.to_string(), source, NOW);
        }
        assert_eq!(throttle.failures().len(), MAX_REMEMBERED);
    }
}
