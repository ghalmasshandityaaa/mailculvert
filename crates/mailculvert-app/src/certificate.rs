//! The certificate of the TLS listeners: where it is from, how long it lasts, and how its renewal goes.
//! Ordering it from an authority is the work of the program, not of a use case.

use std::sync::Arc;

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    permission::Scope,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, Proof, Refusal, right},
    ports::Entropy,
};

/// What the configuration asks an authority for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePlan {
    /// Address of the directory of the authority.
    pub directory: String,
    pub names: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedState {
    /// There is no certificate yet, and nothing went wrong.
    Waiting,
    Ordering,
    Active,
    /// The last attempt failed. A certificate from before is still in use.
    Failing,
}

/// What all gateways know about the certificate that they share.
#[derive(Clone, Debug)]
pub struct ManagedCertificate {
    pub plan: CertificatePlan,
    /// Counts the certificates. Zero before the first.
    pub version: i64,
    pub issued_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub is_ordering: bool,
    /// Since the last success.
    pub failures: u32,
    /// Why the last attempt failed, in words.
    pub problem: Option<String>,
    pub failed_at: Option<Timestamp>,
    pub attempt_at: Timestamp,
    /// When to ask the authority again when it wants the renewal.
    pub info_at: Timestamp,
    /// The authority wants no order before.
    pub blocked_until: Timestamp,
}

impl ManagedCertificate {
    pub fn state(&self) -> ManagedState {
        if self.is_ordering {
            ManagedState::Ordering
        } else if self.failures > 0 {
            ManagedState::Failing
        } else if self.version == 0 {
            ManagedState::Waiting
        } else {
            ManagedState::Active
        }
    }

    pub fn next_attempt_at(&self) -> Timestamp {
        self.attempt_at.max(self.blocked_until)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateSource {
    /// Signed by itself.
    Generated,
    /// Files of the operator.
    Files,
    /// From an authority.
    Managed,
}

/// What this gateway shows to clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedCertificate {
    pub source: CertificateSource,
    pub names: Vec<String>,
    pub issued_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct CertificateOverview {
    pub served: ServedCertificate,
    /// `None` when the configuration asks for none.
    pub managed: Option<ManagedCertificate>,
}

pub trait Certified: Send + Sync + 'static {
    fn served(&self) -> ServedCertificate;
}

pub trait CertificateStore: Send + Sync + 'static {
    /// `None` when no gateway ever asked for one.
    fn managed(&self) -> Reading<'_, Option<ManagedCertificate>>;
    /// Makes the next attempt due.
    fn renew_now(&self, now: Timestamp, audit: AuditEntry) -> Changing<'_, ()>;
    /// What the authority expects at the address of this challenge.
    fn challenge_answer<'a>(
        &'a self,
        token: &'a str,
        now: Timestamp,
    ) -> Reading<'a, Option<Secret<String>>>;
}

pub struct Certificates {
    store: Arc<dyn CertificateStore>,
    certified: Arc<dyn Certified>,
    entropy: Arc<dyn Entropy>,
    is_managed: bool,
}

type Allowed<'a> = Proof<'a, right::SettingsManage>;

/// Longer than any authority makes them.
const MAX_TOKEN: usize = 128;

impl Certificates {
    pub fn new(
        store: Arc<dyn CertificateStore>,
        certified: Arc<dyn Certified>,
        entropy: Arc<dyn Entropy>,
        is_managed: bool,
    ) -> Self {
        Self {
            store,
            certified,
            entropy,
            is_managed,
        }
    }

    pub async fn overview(&self, _: Allowed<'_>) -> Result<CertificateOverview, Refusal> {
        Ok(CertificateOverview {
            served: self.certified.served(),
            managed: match self.is_managed {
                true => self.store.managed().await?,
                false => None,
            },
        })
    }

    /// Orders a new certificate as soon as a gateway looks, which takes seconds. Not before the time that the
    /// authority has asked for.
    pub async fn renew_now(&self, proof: Allowed<'_>) -> Result<(), Refusal> {
        let managed = match self.is_managed {
            true => self.store.managed().await?,
            false => None,
        };
        let managed = managed.ok_or(Refusal::Blocked(
            "The certificate is not managed. Name acme_names in the configuration to have it renewed.",
        ))?;
        let caller = proof.caller();
        let now = caller.now();
        if managed.blocked_until > now {
            let wait = managed.blocked_until.since(now);
            return Err(DomainError::with_retry_after(ErrorCode::RateLimited, wait).into());
        }
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            Scope::Instance,
            "certificate.renew",
            "certificate".to_owned(),
            (None, None),
        );
        Ok(self.store.renew_now(now, audit).await?)
    }

    /// Public: whoever knows the token may read the answer, which is no secret.
    pub async fn challenge_answer(
        &self,
        token: &str,
        now: Timestamp,
    ) -> Result<Option<Secret<String>>, Refusal> {
        let is_token = (1..=MAX_TOKEN).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !self.is_managed || !is_token {
            return Ok(None);
        }
        Ok(self.store.challenge_answer(token, now).await?)
    }
}
