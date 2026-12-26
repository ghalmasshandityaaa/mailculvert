//! The DNS records of sending domains. Looking them up changes nothing, but it makes the gateway ask
//! servers of others, so it is limited.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Mutex, PoisonError},
    time::Duration,
};

use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::WorkspaceId,
    permission::{Principal, Scope},
    quota::Provider,
    submission::DomainName,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::{Insights, is_domain};
use crate::{
    identity::{FieldError, Proof, Reach, Refusal, right},
    ports::BoxFuture,
};

/// One diagnosis asks up to 100 questions.
const AT_ONCE: usize = 2;
const PER_PERSON: usize = 10;
const WINDOW: Duration = Duration::from_secs(600);
const MAX_SELECTORS: usize = 10;

/// A record to publish, or one that a provider asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRecord {
    pub name: String,
    /// `txt`, `cname` or `mx`.
    pub kind: String,
    pub value: Option<String>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainFinding {
    /// `spf`, `dkim`, `dmarc`, `mx` or `return_path`.
    pub check: String,
    /// `pass`, `warn`, `fail` or `unknown`.
    pub status: String,
    pub code: String,
    pub name: String,
    /// As found in DNS, so whoever shows it escapes it.
    pub record: Option<String>,
    pub message: String,
    pub publish: Option<DomainRecord>,
}

/// What the documentation of a provider asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRecords {
    pub provider: String,
    pub records: Vec<DomainRecord>,
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCheck {
    pub findings: Vec<DomainFinding>,
    pub setup: Vec<ProviderRecords>,
}

/// Asks DNS. It never fails: what cannot be asked is a finding with the status `unknown`.
pub trait Diagnosis: Send + Sync + 'static {
    fn diagnose<'a>(
        &'a self,
        domain: &'a DomainName,
        selectors: &'a [String],
        providers: &'a [Provider],
    ) -> BoxFuture<'a, DomainCheck>;
}

#[derive(Clone, Debug)]
pub struct StoredReport {
    /// Whose accounts were looked at. `None` for those that the instance shares.
    pub workspace: Option<WorkspaceId>,
    pub domain: DomainName,
    pub selectors: Vec<String>,
    pub check: DomainCheck,
    pub checked_at: Timestamp,
}

/// A domain that accounts of one owner send for.
#[derive(Clone, Debug)]
pub struct SendingDomain {
    pub workspace: Option<WorkspaceId>,
    pub domain: DomainName,
    pub providers: Vec<Provider>,
    /// The last one.
    pub report: Option<StoredReport>,
}

pub(super) struct DiagnosisLimits {
    running: Semaphore,
    recent: Mutex<HashMap<Principal, Vec<Timestamp>>>,
}

impl Default for DiagnosisLimits {
    fn default() -> Self {
        Self {
            running: Semaphore::new(AT_ONCE),
            recent: Mutex::default(),
        }
    }
}

impl DiagnosisLimits {
    fn enter(&self, who: Principal, now: Timestamp) -> Result<(), DomainError> {
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        recent.retain(|_, times| {
            times.retain(|at| now.since(*at) < WINDOW);
            !times.is_empty()
        });
        let times = recent.entry(who).or_default();
        if times.len() >= PER_PERSON {
            let left = WINDOW.saturating_sub(now.since(times[0]));
            return Err(DomainError::with_retry_after(ErrorCode::RateLimited, left));
        }
        times.push(now);
        Ok(())
    }
}

type Owned = BTreeMap<(Option<WorkspaceId>, String), (DomainName, Vec<Provider>)>;

fn is_selector(text: &str) -> bool {
    let is_label = |label: &str| {
        let mut bytes = label.bytes();
        (1..=63).contains(&label.len())
            && bytes.all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    };
    text.len() <= 190 && text.split('.').all(is_label)
}

impl Insights {
    async fn owned_domains(&self, scopes: &[Scope]) -> Result<Owned, Refusal> {
        let mut domains = Owned::new();
        for account in self.all_accounts(scopes).await? {
            for (own, _) in account.senders {
                let Some(domain) = is_domain(&String::from(own.pattern)) else {
                    continue;
                };
                let key = (account.workspace, domain.as_str().to_owned());
                let (_, providers) = domains.entry(key).or_insert((domain, Vec::new()));
                if !providers.contains(&account.provider) {
                    providers.push(account.provider.clone());
                }
            }
        }
        Ok(domains)
    }

    /// The domains that the accounts inside of the scopes send for, with their last reports.
    pub async fn sending_domains(
        &self,
        reach: &Reach<'_, right::ProviderRead>,
    ) -> Result<Vec<SendingDomain>, Refusal> {
        let domains = self.owned_domains(reach.scopes()).await?;
        let mut owners: Vec<_> = domains.keys().map(|(workspace, _)| *workspace).collect();
        owners.dedup();
        let mut reports = self.parts.store.domain_reports(&owners).await?;
        let domains = domains.into_iter();
        let domains = domains.map(|((workspace, _), (domain, providers))| {
            let mut kept = reports.iter();
            let at = kept.position(|r| r.workspace == workspace && r.domain == domain);
            SendingDomain {
                report: at.map(|at| reports.swap_remove(at)),
                workspace,
                domain,
                providers,
            }
        });
        Ok(domains.collect())
    }

    /// The proof is for the owner of the accounts. Without `selectors` those of the last time count.
    pub async fn diagnose_domain(
        &self,
        proof: Proof<'_, right::ProviderRead>,
        domain: DomainName,
        selectors: Option<Vec<String>>,
    ) -> Result<SendingDomain, Refusal> {
        let workspace = match proof.scope() {
            Scope::Instance => None,
            Scope::Workspace { workspace } => Some(workspace),
            _ => return Err(ErrorCode::ValidationFailed.into()),
        };
        let selectors_given = selectors.as_deref().unwrap_or_default();
        if selectors_given.len() > MAX_SELECTORS || !selectors_given.iter().all(|s| is_selector(s))
        {
            let message = "Give at most 10 selectors, such as resend or s1.";
            let error = FieldError::new("selectors", "invalid", message);
            return Err(Refusal::Invalid(vec![error]));
        }
        let mut domains = self.owned_domains(&[proof.scope()]).await?;
        let owned = domains.remove(&(workspace, domain.as_str().to_owned()));
        // Anybody's domain would make the gateway a tool to look around with.
        let (domain, providers) = owned.ok_or(ErrorCode::NotFound)?;
        let caller = proof.caller();
        self.diagnoses.enter(caller.principal(), caller.now())?;
        let _place = self
            .diagnoses
            .running
            .try_acquire()
            .map_err(|_| DomainError::with_retry_after(ErrorCode::RateLimited, WINDOW / 60))?;
        let selectors = match selectors {
            Some(selectors) => selectors,
            None => {
                let reports = self.parts.store.domain_reports(&[workspace]).await?;
                let last = reports.into_iter().find(|report| report.domain == domain);
                last.map(|last| last.selectors).unwrap_or_default()
            }
        };
        let check = self
            .parts
            .diagnosis
            .diagnose(&domain, &selectors, &providers);
        let report = StoredReport {
            workspace,
            domain: domain.clone(),
            check: check.await,
            selectors,
            checked_at: caller.now(),
        };
        self.parts.store.keep_domain_report(report.clone()).await?;
        Ok(SendingDomain {
            workspace,
            domain,
            providers,
            report: Some(report),
        })
    }
}
