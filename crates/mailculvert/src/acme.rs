//! Orders the certificate from an authority over ACME (RFC 8555), and renews it (RFC 9773).
//!
//! The authority proves that a name leads here by asking for `/.well-known/acme-challenge/` on port 80
//! (HTTP-01). Everything that an attempt needs is in the database before the authority is told about it, so
//! any gateway can answer, and an attempt that was interrupted goes on with the same order.

use std::{
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, to_bytes},
    http,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse,
    CertificateIdentifier, ChallengeStatus, ChallengeType, Error, Identifier, NewAccount, NewOrder,
    Order, OrderStatus, Problem, RetryPolicy,
};
use mailculvert_app::{
    certificate::{CertificatePlan, ManagedCertificate},
    ports::{Clock, Entropy, LeaseError, StoreError},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{id::InstanceId, time::Timestamp};
use mailculvert_providers::{
    egress::Egress,
    http::{HttpClient, HttpLimits, HttpRequest},
};
use mailculvert_store::{CertificateAttempt, CertificateOrder, Store};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    Fatal,
    config::Authority,
    tls::{self, Certificate},
};

/// How often to look for a certificate of another gateway, and for work.
const LOOK: Duration = Duration::from_secs(5);
const LIMITS: HttpLimits = HttpLimits {
    time: Duration::from_secs(20),
    body: 1024 * 1024,
};
/// For everything. An authority needs seconds.
const ATTEMPT: Duration = Duration::from_secs(300);
const POLLING: RetryPolicy = RetryPolicy::new()
    .initial_delay(Duration::from_millis(500))
    .backoff(1.5)
    .timeout(Duration::from_secs(90));

const FIRST_RETRY: Duration = Duration::from_secs(300);
const LAST_RETRY: Duration = Duration::from_secs(6 * 3600);
/// When an authority limits the rate and does not say for how long.
const USUAL_WAIT: Duration = Duration::from_secs(3600);
const LONGEST_WAIT: Duration = Duration::from_secs(7 * 86_400);
/// Between two questions about the renewal, whatever the authority says (RFC 9773 section 4.3).
const INFO_EVERY: std::ops::RangeInclusive<Duration> =
    Duration::from_secs(60)..=Duration::from_secs(86_400);
const MAX_WORDS: usize = 500;

pub struct Acme {
    store: Store,
    instance: InstanceId,
    certificate: Arc<Certificate>,
    authority: Authority,
    client: HttpClient,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
}

/// Belongs to the directory that it was made at.
#[derive(Serialize, Deserialize)]
struct SavedAccount {
    directory: String,
    contact: String,
    credentials: AccountCredentials,
}

#[derive(Serialize, Deserialize)]
struct SavedOrder {
    url: String,
    /// PEM. The certificate request is made with it, possibly after a restart.
    key: String,
}

/// Why an attempt failed.
#[derive(Debug)]
struct Trouble {
    /// For people, and only for them: it can hold what the authority wrote.
    words: String,
    /// For the log.
    kind: String,
    /// Only the way to the authority failed.
    keeps_order: bool,
    forgets_account: bool,
}

impl Trouble {
    fn new(kind: &str, words: &str) -> Self {
        Self {
            words: words
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_WORDS)
                .collect(),
            kind: kind.to_owned(),
            keeps_order: false,
            forgets_account: false,
        }
    }
}

impl From<Problem> for Trouble {
    fn from(problem: Problem) -> Self {
        let kind = problem.r#type.as_deref().unwrap_or("unknown");
        let kind = kind.rsplit(':').next().unwrap_or(kind);
        // It becomes part of a log line.
        let kind: String = kind
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(40)
            .collect();
        let first = problem
            .subproblems
            .iter()
            .find_map(|sub| sub.detail.clone());
        let words = first.or(problem.detail);
        let words = words.unwrap_or_else(|| format!("The authority refused: {kind}."));
        Self {
            forgets_account: kind == "accountDoesNotExist",
            ..Self::new(&kind, &words)
        }
    }
}

impl From<Error> for Trouble {
    fn from(error: Error) -> Self {
        match error {
            Error::Api(problem) => problem.into(),
            Error::Timeout(_) => Self {
                keeps_order: true,
                ..Self::new("timeout", "The authority has not decided in time.")
            },
            Error::Other(error) => Self {
                keeps_order: true,
                ..Self::new(
                    "unreachable",
                    &format!("The authority cannot be used: {error}."),
                )
            },
            error => Self {
                keeps_order: true,
                ..Self::new(
                    "protocol",
                    &format!("The authority gave no valid answer: {error}."),
                )
            },
        }
    }
}

impl From<StoreError> for Trouble {
    fn from(_: StoreError) -> Self {
        Self {
            keeps_order: true,
            ..Self::new("storage", "The database was not available.")
        }
    }
}

impl From<LeaseError> for Trouble {
    fn from(error: LeaseError) -> Self {
        match error {
            LeaseError::Store(error) => error.into(),
            // Nobody reads it: the result of the other gateway counts.
            LeaseError::Lost => Self::new("lost", "Another gateway orders."),
        }
    }
}

/// The way to the authority, through the egress policy.
struct Web {
    client: HttpClient,
    /// How long the authority wants to be left alone.
    wait: Arc<Mutex<Option<Duration>>>,
}

type Answered = Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>>;

impl instant_acme::HttpClient for Web {
    fn request(&self, request: http::Request<BodyWrapper<Bytes>>) -> Answered {
        let (client, wait) = (self.client.clone(), Arc::clone(&self.wait));
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(Body::new(body), usize::MAX).await;
            let url = Url::parse(&parts.uri.to_string());
            let request = HttpRequest {
                method: parts.method,
                url: url.map_err(|error| Error::Other(Box::new(error)))?,
                headers: parts.headers,
                body: body.map_err(|error| Error::Other(Box::new(error)))?,
            };
            let response = client.fetch(request).await;
            let response = response.map_err(|error| Error::Other(Box::new(error)))?;
            let mut answer = http::Response::new(());
            *answer.status_mut() = response.status;
            *answer.headers_mut() = response.headers.clone();
            if matches!(response.status.as_u16(), 429 | 503) {
                let header = response.headers.get(http::header::RETRY_AFTER);
                let seconds = header.and_then(|value| value.to_str().ok()?.trim().parse().ok());
                let time = seconds.map_or(USUAL_WAIT, Duration::from_secs);
                *wait.lock().unwrap_or_else(PoisonError::into_inner) = Some(time.min(LONGEST_WAIT));
            }
            let body = response.body().await;
            Ok(BytesResponse {
                parts: answer.into_parts().0,
                body: Box::new(body.map_err(|error| Error::Other(Box::new(error)))?),
            })
        })
    }
}

/// A number from 0 to 1.
fn chance(entropy: &dyn Entropy) -> f64 {
    let mut bytes = [0; 4];
    entropy.fill(&mut bytes);
    f64::from(u32::from_be_bytes(bytes)) / f64::from(u32::MAX)
}

/// At two thirds of the lifetime, or up to a thirtieth earlier, so that not everybody comes at the same time.
fn renewal(issued: Timestamp, expires: Timestamp, chance: f64) -> Timestamp {
    let lifetime = expires.since(issued);
    issued.plus(lifetime.mul_f64(2.0 / 3.0 - chance / 30.0))
}

/// Five minutes after the first failure, then twice as long each time, and up to a quarter more.
fn retry(failures: u32, chance: f64) -> Duration {
    let wait = FIRST_RETRY.saturating_mul(1 << failures.min(10));
    wait.min(LAST_RETRY).mul_f64(1.0 + chance / 4.0)
}

/// A moment within what the authority suggests. A plan that already lies in there stays.
fn within(window: (Timestamp, Timestamp), planned: Timestamp, chance: f64) -> Timestamp {
    let (start, end) = window;
    if (start..=end).contains(&planned) {
        return planned;
    }
    start.plus(end.since(start).mul_f64(chance))
}

impl Acme {
    /// Reads the certificates of the system from disk; call it at the start.
    pub fn new(
        store: Store,
        instance: InstanceId,
        certificate: Arc<Certificate>,
        authority: Authority,
        egress: &Egress,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Result<Self, Fatal> {
        let unusable = |error| {
            Fatal::caused(
                "the way to the certificate authority cannot be set up",
                error,
            )
        };
        let directory = &authority.directory;
        let mut egress = egress.clone();
        if authority.allow_internal {
            let host = directory.host_str().unwrap_or_default();
            let port = directory.port_or_known_default().unwrap_or(443);
            egress = egress.allowing(host, port).map_err(|error| {
                Fatal::caused("the certificate authority cannot be allowed", error)
            })?;
        }
        let client = HttpClient::new(egress, authority.roots.clone(), LIMITS).map_err(unusable)?;
        Ok(Self {
            store,
            instance,
            certificate,
            authority,
            client,
            clock,
            entropy,
        })
    }

    fn names(&self) -> Vec<String> {
        let names = self.authority.names.iter();
        names.map(|name| name.as_str().to_owned()).collect()
    }

    fn plan(&self) -> CertificatePlan {
        CertificatePlan {
            directory: self.authority.directory.to_string(),
            names: self.names(),
        }
    }

    /// Uses the certificate from before, if there is one. Call it before the listeners open. It only reads,
    /// because the database can be frozen by a move that goes on after the start.
    pub async fn begin(&self) {
        if let Err(error) = self.install(0).await {
            tracing::error!(event = "tls.certificate_not_read", %error);
        }
    }

    /// Installs the stored certificate if it is newer than this version.
    async fn install(&self, than: i64) -> Result<i64, StoreError> {
        let Some((version, stored)) = self.store.issued_certificate().await? else {
            return Ok(than);
        };
        if version > than {
            match self.certificate.install(stored.expose()) {
                Ok(()) => tracing::info!(event = "tls.certificate_installed", version),
                Err(error) => tracing::error!(event = "tls.certificate_not_installed", %error),
            }
        }
        Ok(version.max(than))
    }

    pub async fn run(self) -> Result<(), Fatal> {
        // The one from `begin` once more.
        let mut version = 0;
        let mut is_adopted = false;
        loop {
            let looked = async {
                if !is_adopted {
                    let (plan, now) = (self.plan(), self.clock.now());
                    self.store.adopt_certificate_plan(&plan, now).await?;
                }
                self.look(version).await
            };
            match looked.await {
                Ok(installed) => (version, is_adopted) = (installed, true),
                Err(StoreError::Paused | StoreError::Retired) => {}
                Err(error) => tracing::warn!(event = "acme.not_looked", %error),
            }
            tokio::time::sleep(LOOK).await;
        }
    }

    async fn look(&self, mut version: i64) -> Result<i64, StoreError> {
        let Some(managed) = self.store.managed_certificate().await? else {
            return Ok(version);
        };
        if managed.version > version {
            version = self.install(version).await?;
        }
        let plan = self.plan();
        // Another gateway started later with another configuration. It orders, and this one follows.
        if managed.plan != plan {
            return Ok(version);
        }
        let now = self.clock.now();
        if managed.next_attempt_at() > now {
            // Then the certificate and the account are of the authority in the plan.
            if managed.version > 0 && managed.failures == 0 && managed.info_at <= now {
                self.ask_when(&managed, now).await?;
            }
            return Ok(version);
        }
        let taken = self.store.take_certificate_order(self.instance, &plan, now);
        let Some(order) = taken.await? else {
            return Ok(version);
        };
        tracing::info!(
            event = "acme.ordering",
            names = plan.names.len(),
            failures = managed.failures
        );
        let wait = Arc::default();
        let attempt = tokio::time::timeout(ATTEMPT, self.attempt(order, Arc::clone(&wait)));
        let result = attempt.await.unwrap_or_else(|_| {
            Err(Trouble {
                keeps_order: true,
                ..Trouble::new("timeout", "The authority took too long.")
            })
        });
        let wait = *wait.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let ended = match result {
            Ok(issued) => issued,
            Err(trouble) => {
                if trouble.forgets_account {
                    let forgotten = self.store.keep_acme_account(self.instance, None);
                    if let Err(LeaseError::Store(error)) = forgotten.await {
                        return Err(error);
                    }
                }
                let later = now.plus(retry(managed.failures, chance(&*self.entropy)));
                tracing::warn!(event = "acme.failed", reason = trouble.kind);
                CertificateAttempt::Failed {
                    problem: trouble.words,
                    attempt_at: later,
                    blocked_until: wait.map_or(now, |wait| now.plus(wait)),
                    keeps_order: trouble.keeps_order,
                }
            }
        };
        let is_issued = matches!(ended, CertificateAttempt::Issued { .. });
        // Unless this is stored, the order is still there, and the next look goes on with it.
        let finished = self
            .store
            .finish_certificate_order(self.instance, ended, now);
        match finished.await {
            Ok(()) => {}
            Err(LeaseError::Store(error)) => return Err(error),
            Err(LeaseError::Lost) => {
                tracing::info!(event = "acme.replaced_by_another_gateway");
                return Ok(version);
            }
        }
        if is_issued {
            tracing::info!(event = "acme.issued");
            version = self.install(version).await?;
        }
        Ok(version)
    }

    async fn attempt(
        &self,
        begun: CertificateOrder,
        wait: Arc<Mutex<Option<Duration>>>,
    ) -> Result<CertificateAttempt, Trouble> {
        let web = Web {
            client: self.client.clone(),
            wait,
        };
        let account = self.account(begun.account, web).await?;
        let found = match begun.order {
            Some(saved) => resume(&account, &saved).await?,
            None => None,
        };
        let (mut order, key) = match found {
            Some(found) => found,
            None => self.order(&account, begun.certificate.as_ref()).await?,
        };
        if order.state().status == OrderStatus::Pending {
            self.answer_challenges(&mut order).await?;
            let decided = order.poll_ready(&POLLING).await;
            if !matches!(decided, Ok(OrderStatus::Ready)) {
                // The order says that it failed, and the challenge says why.
                if let Some(problem) = refused(&mut order).await {
                    return Err(problem.into());
                }
                decided?;
                return Err(Trouble::new("invalid", "The authority refused the order."));
            }
        }
        if order.state().status == OrderStatus::Ready {
            order.finalize_csr(&self.request(&key)?).await?;
        }
        let chain = order.poll_certificate(&POLLING).await?;
        let issued = tls::describe(chain.as_bytes());
        let (Some(issued_at), Some(expires_at)) = (issued.issued_at, issued.expires_at) else {
            return Err(Trouble::new(
                "unreadable",
                "The certificate cannot be read.",
            ));
        };
        let certificate = Secret::new(format!("{}\n{}", chain.trim_end(), key.expose()));
        if tls::read_pem(certificate.expose().as_bytes()).is_err() {
            return Err(Trouble::new(
                "unusable",
                "The certificate does not fit its key.",
            ));
        }
        Ok(CertificateAttempt::Issued {
            certificate,
            issued_at,
            expires_at,
            attempt_at: renewal(issued_at, expires_at, chance(&*self.entropy)),
        })
    }

    async fn account(&self, saved: Option<Secret<String>>, web: Web) -> Result<Account, Trouble> {
        let directory = self.authority.directory.to_string();
        let contact = format!("mailto:{}", self.authority.contact.as_str());
        let builder = Account::builder_with_http(Box::new(web));
        let saved = saved.and_then(|s| serde_json::from_str::<SavedAccount>(s.expose()).ok());
        if let Some(saved) = saved.filter(|saved| saved.directory == directory) {
            return if saved.contact == contact {
                Ok(builder.from_credentials(saved.credentials).await?)
            } else {
                let text = |saved: &SavedAccount| serde_json::to_string(saved).map(Secret::new);
                let changed = SavedAccount { contact, ..saved };
                let changed_text = text(&changed).map_err(Error::Json)?;
                let account = builder.from_credentials(changed.credentials).await?;
                account.update_contacts(&[&changed.contact]).await?;
                let kept = self
                    .store
                    .keep_acme_account(self.instance, Some(&changed_text));
                kept.await?;
                Ok(account)
            };
        }
        let new = NewAccount {
            contact: &[&contact],
            // Without this the configuration is refused.
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (account, credentials) = builder.create(&new, directory.clone(), None).await?;
        let saved = SavedAccount {
            directory,
            contact,
            credentials,
        };
        let saved = Secret::new(serde_json::to_string(&saved).map_err(Error::Json)?);
        self.store
            .keep_acme_account(self.instance, Some(&saved))
            .await?;
        tracing::info!(event = "acme.account_created");
        Ok(account)
    }

    /// Stores the order with its key before anything depends on it.
    async fn order(
        &self,
        account: &Account,
        replaced: Option<&Secret<String>>,
    ) -> Result<(Order, Secret<String>), Trouble> {
        let names = self.authority.names.iter();
        let names: Vec<_> = names
            .map(|name| Identifier::Dns(name.as_str().to_owned()))
            .collect();
        let leaf = replaced.and_then(|pem| tls::leaf(pem.expose().as_bytes()));
        let replaced = leaf.as_ref().and_then(|leaf| identifier(leaf));
        let order = match replaced {
            // It can lift a rate limit. An authority that does not know the old certificate, or has replaced it
            // already, refuses such an order and takes a plain one.
            Some(old) => match account
                .new_order(&NewOrder::new(&names).replaces(old))
                .await
            {
                Ok(order) => order,
                Err(_) => account.new_order(&NewOrder::new(&names)).await?,
            },
            None => account.new_order(&NewOrder::new(&names)).await?,
        };
        let key = KeyPair::generate();
        let key = key.map_err(|_| Trouble::new("key", "No private key could be made."))?;
        let saved = SavedOrder {
            url: order.url().to_owned(),
            key: key.serialize_pem(),
        };
        let text = Secret::new(serde_json::to_string(&saved).map_err(Error::Json)?);
        self.store.keep_acme_order(self.instance, &text).await?;
        Ok((order, Secret::new(saved.key)))
    }

    async fn answer_challenges(&self, order: &mut Order) -> Result<(), Trouble> {
        let mut all = order.authorizations();
        while let Some(next) = all.next().await {
            let mut authorization = next?;
            if authorization.status != AuthorizationStatus::Pending {
                continue;
            }
            let challenge = authorization.challenge(ChallengeType::Http01);
            let mut challenge = challenge.ok_or_else(|| {
                let words = "The authority offers no check over HTTP for one of the names.";
                Trouble::new("noHttpChallenge", words)
            })?;
            let answer = Secret::new(challenge.key_authorization().as_str().to_owned());
            let kept =
                self.store
                    .keep_challenge_answer(&challenge.token, &answer, self.clock.now());
            kept.await?;
            // One that was interrupted has told the authority already.
            if challenge.status == ChallengeStatus::Pending {
                challenge.set_ready().await?;
            }
        }
        Ok(())
    }

    fn request(&self, key: &Secret<String>) -> Result<Vec<u8>, Trouble> {
        let made = || {
            let mut params = CertificateParams::new(self.names())?;
            params.distinguished_name = DistinguishedName::new();
            let request = params.serialize_request(&KeyPair::from_pem(key.expose())?)?;
            Ok::<_, rcgen::Error>(request.der().to_vec())
        };
        made().map_err(|_| Trouble::new("request", "The certificate request cannot be made."))
    }

    /// Lets the authority choose the time of the renewal. One that cannot say leaves the plan as it is.
    async fn ask_when(
        &self,
        managed: &ManagedCertificate,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let next = now.plus(*INFO_EVERY.end());
        if !self.store.claim_renewal_info(now, next).await? {
            return Ok(());
        }
        let (Some((version, stored)), Some(account)) = (
            self.store.issued_certificate().await?,
            self.store.acme_account().await?,
        ) else {
            return Ok(());
        };
        let asked = async {
            let leaf = tls::leaf(stored.expose().as_bytes())?;
            let web = Web {
                client: self.client.clone(),
                wait: Arc::default(),
            };
            let account = self.account(Some(account), web).await.ok()?;
            account.renewal_info(&identifier(&leaf)?).await.ok()
        };
        let Ok(Some((info, after))) = tokio::time::timeout(ATTEMPT, asked).await else {
            tracing::debug!(event = "acme.no_renewal_info");
            return Ok(());
        };
        let window = info.suggested_window;
        let at = |time: i64| Timestamp::from_micros(time.saturating_mul(1_000_000));
        let window = (
            at(window.start.unix_timestamp()),
            at(window.end.unix_timestamp()),
        );
        let planned = within(window, managed.attempt_at, chance(&*self.entropy));
        let after = after.clamp(*INFO_EVERY.start(), *INFO_EVERY.end());
        tracing::debug!(
            event = "acme.renewal_planned",
            moved = planned != managed.attempt_at
        );
        self.store
            .plan_renewal(version, planned, now.plus(after))
            .await
    }
}

/// `None` when the authority has given up the order.
async fn resume(
    account: &Account,
    saved: &Secret<String>,
) -> Result<Option<(Order, Secret<String>)>, Trouble> {
    let Ok(saved) = serde_json::from_str::<SavedOrder>(saved.expose()) else {
        return Ok(None);
    };
    let key = Secret::new(saved.key);
    let mut order = match account.order(saved.url).await {
        Ok(order) => order,
        Err(Error::Api(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if order.state().status == OrderStatus::Invalid {
        return Ok(None);
    }
    tracing::info!(event = "acme.order_resumed");
    Ok(Some((order, key)))
}

/// What the authority says about a challenge that it did not accept.
async fn refused(order: &mut Order) -> Option<Problem> {
    let mut all = order.authorizations();
    while let Some(next) = all.next().await {
        let mut authorization = next.ok()?;
        let state = authorization.refresh().await.ok()?;
        let problem = state.challenges.iter().find_map(|c| c.error.clone());
        if problem.is_some() {
            return problem;
        }
    }
    None
}

fn identifier(leaf: &CertificateDer<'_>) -> Option<CertificateIdentifier<'static>> {
    let identifier = CertificateIdentifier::try_from(leaf).ok()?;
    Some(identifier.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400_000_000;

    fn day(n: i64) -> Timestamp {
        Timestamp::from_micros(n * DAY)
    }

    #[test]
    fn a_certificate_is_renewed_at_two_thirds_or_a_little_earlier() {
        assert_eq!(renewal(day(0), day(90), 0.0), day(60));
        let earliest = renewal(day(0), day(90), 1.0);
        assert!((day(57)..day(58)).contains(&earliest), "{earliest:?}");
    }

    #[test]
    fn failures_wait_longer_each_time_up_to_a_limit() {
        let minutes = |failures| retry(failures, 0.0).as_secs() / 60;
        assert_eq!([0, 1, 2, 3].map(minutes), [5, 10, 20, 40]);
        assert_eq!([7, 40, u32::MAX].map(minutes), [360; 3]);
        assert_eq!(retry(0, 1.0), Duration::from_secs(375));
        // Let's Encrypt allows five failures for a name in an hour.
        let first_hour: u64 = [0, 1, 2, 3].map(minutes).iter().sum();
        assert!(first_hour > 60);
    }

    #[test]
    fn the_authority_chooses_the_time_and_a_plan_in_its_window_stays() {
        let window = (day(10), day(12));
        assert_eq!(within(window, day(11), 0.0), day(11));
        assert_eq!(within(window, day(60), 0.0), day(10));
        assert_eq!(within(window, day(60), 0.5), day(11));
        assert_eq!(within(window, day(1), 1.0), day(12));
    }

    #[test]
    fn a_refusal_is_told_in_the_words_of_the_authority() {
        let problem = |text: &str| Trouble::from(serde_json::from_str::<Problem>(text).unwrap());
        let trouble = problem(
            r#"{ "type": "urn:ietf:params:acme:error:connection", "detail": "Connection\nrefused" }"#,
        );
        assert_eq!(trouble.kind, "connection");
        assert_eq!(trouble.words, "Connectionrefused", "it cannot forge a line");
        assert!(!trouble.keeps_order && !trouble.forgets_account);
        let trouble = problem(r#"{ "type": "urn:ietf:params:acme:error:accountDoesNotExist" }"#);
        assert!(trouble.forgets_account);
        let away = Trouble::from(Error::Other("no route".into()));
        assert!(away.keeps_order && away.words.contains("no route"));
        let long = Trouble::new("x", &"y".repeat(5000));
        assert_eq!(long.words.len(), MAX_WORDS);
    }
}
