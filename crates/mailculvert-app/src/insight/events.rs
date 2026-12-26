//! Calls from providers. Whoever calls has to know the secret in the path before anything is read, and is
//! told nothing: every refusal looks the same.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, id::AccountId, permission::Scope, time::Timestamp};
use serde_json::{Value, json};

use super::Insights;
use crate::{
    admin::{Account, ProviderManifest, Subject},
    events::WebhookEvent,
    identity::{AuditEntry, FieldError, Proof, Refusal, random, right},
    ports::{StoreError, takes_events},
};

/// The two fields that a provider can have for its events.
const SECRET: &str = "webhook_secret";
const TOPICS: &str = "sns_topics";
const MAX_SECRET: usize = 4096;
const MAX_TOPICS: usize = 1000;

const WINDOW: Duration = Duration::from_secs(60);
/// One source and account in one window. Amazon SNS makes one call for each event.
const MAX_CALLS: u32 = 6_000;
/// A genuine provider is refused only while the account is set up.
const MAX_REFUSED: u32 = 30;
/// An attacker with more addresses can only make it forget others.
const MAX_REMEMBERED: usize = 10_000;

/// The secret half of an address, and the version of the account whose settings check the call.
#[derive(Debug)]
pub struct EventPath {
    pub version: i64,
    pub secret: Secret<String>,
}

/// `None` leaves a field as it is, and an empty text removes it.
#[derive(Debug, Default)]
pub struct EventSettings {
    pub secret: Option<Secret<String>>,
    pub topics: Option<String>,
}

/// For whoever connects the provider.
#[derive(Debug)]
pub struct EventSetup {
    pub account: Account,
    pub path: Secret<String>,
    /// Calls that this process refused since it started.
    pub refused_calls: u64,
}

/// Why a call was not taken. The caller of the gateway learns only whether to come back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallRefusal {
    /// Wrong account, path, signature or body. The answer says `not_found` for each.
    Refused,
    TooMany(Duration),
    /// The provider should call again.
    Unavailable,
}

impl From<StoreError> for CallRefusal {
    fn from(error: StoreError) -> Self {
        tracing::error!(event = "webhook.not_stored", %error);
        Self::Unavailable
    }
}

/// A call whose path was right. Its body is not checked yet.
#[derive(Debug)]
pub struct EventCall {
    pub account: AccountId,
    pub version: i64,
    source: IpAddr,
}

impl fmt::Display for EventCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.account.fmt(f)
    }
}

struct Window {
    since: Timestamp,
    calls: u32,
    refused: u32,
}

#[derive(Default)]
struct Seen {
    windows: HashMap<(AccountId, IpAddr), Window>,
    /// Only accounts that exist.
    refused: HashMap<AccountId, u64>,
}

// shortcut: one process counts for itself, move to the store when several instances take calls.
#[derive(Default)]
pub(super) struct CallLimits(Mutex<Seen>);

/// One IPv6 customer usually has a whole /64.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

impl CallLimits {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enter(&self, account: AccountId, source: IpAddr, now: Timestamp) -> Result<(), Duration> {
        let mut seen = self.seen();
        let windows = &mut seen.windows;
        let key = (account, network(source));
        if windows.len() >= MAX_REMEMBERED && !windows.contains_key(&key) {
            windows.retain(|_, window| now.since(window.since) < WINDOW);
            if windows.len() >= MAX_REMEMBERED
                && let Some(oldest) = windows.iter().min_by_key(|(_, w)| w.since)
            {
                let oldest = *oldest.0;
                windows.remove(&oldest);
            }
        }
        let fresh = || Window {
            since: now,
            calls: 0,
            refused: 0,
        };
        let window = windows.entry(key).or_insert_with(fresh);
        let age = now.since(window.since);
        if age >= WINDOW {
            *window = fresh();
        } else if window.calls >= MAX_CALLS || window.refused >= MAX_REFUSED {
            return Err(WINDOW - age);
        }
        window.calls += 1;
        Ok(())
    }

    fn refuse(&self, account: AccountId, source: IpAddr, exists: bool) {
        let mut seen = self.seen();
        if let Some(window) = seen.windows.get_mut(&(account, network(source))) {
            window.refused += 1;
        }
        if exists {
            *seen.refused.entry(account).or_default() += 1;
        }
    }

    fn refused(&self, account: AccountId) -> u64 {
        self.seen().refused.get(&account).copied().unwrap_or(0)
    }
}

/// Takes as long for a wrong text as for the right one of the same length.
fn is_same(given: &str, secret: &str) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(given.as_bytes(), secret.as_bytes()).is_ok()
}

impl Account {
    /// Whether its provider can report events at all.
    pub fn supports_events(&self) -> bool {
        let manifest = ProviderManifest::find(self.provider.as_str());
        manifest.is_some_and(|m| m.fields.iter().any(|f| matches!(f.name, SECRET | TOPICS)))
    }

    /// Whether calls of its provider can be checked, so that they are taken.
    pub fn takes_events(&self) -> bool {
        let settings = self.settings.as_object();
        settings.is_some_and(|settings| takes_events(settings, &self.secrets_set))
    }
}

impl Insights {
    /// The first check of a call, before its body is read.
    pub async fn admit_call(
        &self,
        account: &str,
        path: &str,
        source: IpAddr,
        now: Timestamp,
    ) -> Result<EventCall, CallRefusal> {
        // It names no account, so there is nothing to protect and nothing to count for.
        let account: AccountId = account.parse().map_err(|_| CallRefusal::Refused)?;
        if let Err(wait) = self.calls.enter(account, source, now) {
            return Err(CallRefusal::TooMany(wait));
        }
        let known = self.parts.store.event_path(account).await?;
        // The same work for an account that does not exist.
        let (version, secret) = known.as_ref().map_or((0, ""), |known| {
            (known.version, known.secret.expose().as_str())
        });
        let is_right = is_same(path, secret) && !secret.is_empty();
        if !is_right {
            self.calls.refuse(account, source, known.is_some());
            if known.is_some() {
                tracing::warn!(event = "webhook.refused", %account, reason = "path");
            }
            return Err(CallRefusal::Refused);
        }
        Ok(EventCall {
            account,
            version,
            source,
        })
    }

    /// The call was not what it has to be. `reason` is for the log of the operator.
    pub fn refuse_call(&self, call: &EventCall, reason: &str) -> CallRefusal {
        self.calls.refuse(call.account, call.source, true);
        tracing::warn!(event = "webhook.refused", account = %call.account, reason);
        CallRefusal::Refused
    }

    /// Stores and applies what a checked call reports. Only after this may the provider hear that its call
    /// succeeded.
    pub async fn record_call(
        &self,
        call: &EventCall,
        events: &[WebhookEvent],
        now: Timestamp,
    ) -> Result<(), CallRefusal> {
        if events.is_empty() {
            return Ok(());
        }
        let recorded = self.parts.events.record_events(call.account, events, now);
        recorded.await?;
        if let Err(error) = self.parts.store.note_event(call.account, now).await {
            // The events are safe, and the provider must not send them again for this.
            tracing::warn!(event = "webhook.time_not_noted", %error);
        }
        tracing::info!(event = "webhook.received", account = %call.account, events = events.len());
        Ok(())
    }

    async fn account_in(&self, scope: Scope, id: AccountId) -> Result<Account, Refusal> {
        let account = self.parts.accounts.account(&[scope], id).await?;
        account.ok_or(ErrorCode::NotFound.into())
    }

    /// The proof must be for the scope of the account.
    pub async fn event_setup(
        &self,
        proof: &Proof<'_, right::ProviderManage>,
        id: AccountId,
    ) -> Result<EventSetup, Refusal> {
        let account = self.account_in(proof.scope(), id).await?;
        let path = self.parts.store.event_path(id).await?;
        Ok(EventSetup {
            account,
            path: path.ok_or(ErrorCode::NotFound)?.secret,
            refused_calls: self.calls.refused(id),
        })
    }

    fn event_audit(
        &self,
        proof: &Proof<'_, right::ProviderManage>,
        action: &'static str,
        id: AccountId,
        after: Option<Value>,
    ) -> AuditEntry {
        let entropy = &*self.parts.entropy;
        let resource = id.to_string();
        AuditEntry::by(
            proof.caller(),
            entropy,
            proof.scope(),
            action,
            resource,
            (None, after),
        )
    }

    /// The address so far stops working at once.
    pub async fn renew_event_path(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
    ) -> Result<EventSetup, Refusal> {
        let bytes: [u8; 20] = random(&*self.parts.entropy);
        let path = Secret::new(bytes.iter().map(|byte| format!("{byte:02x}")).collect());
        let audit = self.event_audit(&proof, "account.renew_event_address", id, None);
        let renewed = self
            .parts
            .store
            .renew_event_path(proof.scope(), id, path, audit);
        renewed.await?;
        tracing::info!(event = "account.event_address_renewed", account = %id);
        self.event_setup(&proof, id).await
    }

    /// What the provider shows only after it knows the address: its signing secret, or the topics.
    pub async fn change_event_settings(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
        version: i64,
        settings: EventSettings,
    ) -> Result<EventSetup, Refusal> {
        let account = self.account_in(proof.scope(), id).await?;
        if account.version != version {
            return Err(Refusal::Stale);
        }
        let manifest = ProviderManifest::find(account.provider.as_str());
        let has = |name| manifest.is_some_and(|m| m.fields.iter().any(|field| field.name == name));
        let mut errors = Vec::new();
        for (name, text, most) in [
            (
                SECRET,
                settings.secret.as_ref().map(Secret::expose),
                MAX_SECRET,
            ),
            (TOPICS, settings.topics.as_ref(), MAX_TOPICS),
        ] {
            let Some(text) = text else { continue };
            if !has(name) {
                let message = "This provider does not have it.";
                errors.push(FieldError::new(name, "unknown_field", message));
            } else if text.len() > most || text.contains(char::is_control) {
                errors.push(FieldError::new(name, "invalid", "This is not valid."));
            }
        }
        if !errors.is_empty() {
            return Err(Refusal::Invalid(errors));
        }
        let after = json!({
            "webhook_secret_changed": settings.secret.is_some(), "sns_topics": settings.topics,
        });
        let audit = self.event_audit(&proof, "account.event_settings", id, Some(after));
        let scope = proof.scope();
        let changed = self
            .parts
            .store
            .change_event_settings(scope, id, version, settings, audit);
        changed.await?;
        tracing::info!(event = "account.event_settings_changed", account = %id);
        self.parts.changes.publish(scope, Subject::Account(id));
        self.event_setup(&proof, id).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Timestamp = Timestamp::from_micros(1_000_000_000);

    #[test]
    fn refusals_of_one_source_stop_only_that_source_and_account() {
        let limits = CallLimits::default();
        let (one, other) = (AccountId::new(NOW, [1; 10]), AccountId::new(NOW, [2; 10]));
        let bad: IpAddr = "2001:db8::1".parse().unwrap();
        let neighbor: IpAddr = "2001:db8::2".parse().unwrap();
        let good: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_REFUSED {
            limits.enter(one, bad, NOW).unwrap();
            limits.refuse(one, bad, true);
        }
        assert_eq!(limits.enter(one, neighbor, NOW), Err(WINDOW));
        assert_eq!(limits.enter(one, good, NOW), Ok(()));
        assert_eq!(limits.enter(other, bad, NOW), Ok(()));
        assert_eq!(limits.refused(one), u64::from(MAX_REFUSED));
        assert_eq!(limits.enter(one, bad, NOW.plus(WINDOW)), Ok(()));
    }

    #[test]
    fn many_sources_do_not_use_up_the_memory() {
        let limits = CallLimits::default();
        let account = AccountId::new(NOW, [1; 10]);
        for n in 0..=MAX_REMEMBERED as u32 {
            let source = IpAddr::from(n.to_be_bytes());
            limits.enter(account, source, NOW).unwrap();
        }
        assert_eq!(limits.seen().windows.len(), MAX_REMEMBERED);
    }
}
