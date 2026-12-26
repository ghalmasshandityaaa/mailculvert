//! The provider kinds of this build and the transports of their accounts. The form fields of each
//! kind are in `mailculvert_app::admin::PROVIDERS`; docs/provider-guide.md says how to add one.

mod api;
pub mod aws;
mod brevo;
#[cfg(test)]
mod conformance;
mod content;
mod gmail;
mod mailersend;
mod mailgun;
mod mailjet;
mod microsoft365;
mod oauth;
mod postmark;
mod resend;
mod sendgrid;
mod ses;
mod smtp;
mod smtp2go;
mod sns;
#[cfg(test)]
mod tests;
mod vendor;
mod webhook;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    num::{NonZeroU32, NonZeroUsize},
    sync::{Arc, Mutex, PoisonError, Weak},
};

use mailculvert_app::{
    ports::{BoxFuture, Clock, StoreError, Transport, TransportKind},
    runtime::{Manifest, Providers, Trial},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::AccountId,
    quota::{Charge, ChargeBasis, ChargingRule, Provider},
    routing::{Feature, FileRules, HiddenRecipients},
    submission::DomainName,
};
use rustls::pki_types::CertificateDer;
use serde_json::{Map, Value};
use tokio::sync::OnceCell;
use zeroize::Zeroizing;

pub use mailculvert_app::events::{BounceClass, EventKind, WebhookEvent};
pub use webhook::{Events, MAX_WEBHOOK_BODY, WebhookCall, WebhookRefusal};

use crate::{egress::Egress, http::HttpClient};
use sns::Sns;
use webhook::Webhook;

/// One line per provider.
const KINDS: &[Kind] = &[
    smtp::KIND,
    smtp::MAILPIT,
    ses::KIND,
    resend::KIND,
    gmail::KIND,
    microsoft365::KIND,
    mailgun::KIND,
    sendgrid::KIND,
    brevo::KIND,
    postmark::KIND,
    mailjet::KIND,
    smtp2go::KIND,
    mailersend::KIND,
];

/// What the store holds for one account. Deliberately without `Debug`.
#[derive(Clone)]
pub struct StoredAccount {
    pub provider: Provider,
    pub settings: Map<String, Value>,
    pub secrets: Vec<(String, Zeroizing<String>)>,
    pub max_connections: NonZeroUsize,
}

/// Which secret field of which account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretUpdate {
    pub account: AccountId,
    /// The change does not count as a new version, or it would replace the running transport.
    pub version: i64,
    pub field: &'static str,
}

pub trait AccountSource: Send + Sync + 'static {
    /// `None` when the account has another version by now.
    fn load(
        &self,
        account: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Option<StoredAccount>, StoreError>>;

    /// Replaces a secret that the provider has rotated, such as an OAuth refresh token. Encrypted
    /// and durable before it returns: the provider may accept the old one no longer. Succeeds
    /// without a change when the account has another version by now.
    fn save_secret(
        &self,
        update: SecretUpdate,
        value: Zeroizing<String>,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
}

/// Names a field and never its value. Unknown names are not repeated either, because a secret may
/// have been put there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{field}: {problem}")]
struct InvalidSettings {
    field: &'static str,
    problem: &'static str,
}

const fn invalid(field: &'static str, problem: &'static str) -> InvalidSettings {
    InvalidSettings { field, problem }
}

/// The token caches in use, by account and version. Two caches of one account would each replace its
/// refresh token, and leave the other one with a token that the provider no longer takes.
type Tokens = Arc<Mutex<HashMap<(AccountId, i64), Weak<oauth::TokenCache>>>>;

/// What a transport needs besides its own settings.
struct Context {
    account: (AccountId, i64),
    accounts: Arc<dyn AccountSource>,
    max_connections: NonZeroUsize,
    egress: Egress,
    hello: DomainName,
    clock: Arc<dyn Clock>,
    tokens: Tokens,
    /// Trusted besides the system's. Empty but in tests.
    authorities: Vec<CertificateDer<'static>>,
}

impl Context {
    /// The access tokens of this account. A rotated refresh token goes into the secret
    /// `refresh_token`.
    fn token_cache(
        &self,
        endpoint: &str,
        grant: oauth::Grant,
    ) -> Result<Arc<oauth::TokenCache>, InvalidSettings> {
        let endpoint = endpoint.parse();
        let endpoint = endpoint.map_err(|_| invalid("settings", "the token URL is not valid"))?;
        let origin = oauth::Origin {
            accounts: Arc::clone(&self.accounts),
            update: SecretUpdate {
                account: self.account.0,
                version: self.account.1,
                field: "refresh_token",
            },
        };
        let clock = Arc::clone(&self.clock);
        let client = self.http_client()?;
        let mut tokens = self.tokens.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(shared) = tokens.get(&self.account).and_then(Weak::upgrade) {
            return Ok(shared);
        }
        tokens.retain(|_, cache| cache.strong_count() > 0);
        let cache = oauth::TokenCache::new(client, clock, endpoint, grant, origin);
        tokens.insert(self.account, Arc::downgrade(&cache));
        Ok(cache)
    }

    /// Reads the certificate authorities from disk.
    fn http_client(&self) -> Result<HttpClient, InvalidSettings> {
        HttpClient::new(self.egress.clone(), self.authorities.clone(), api::LIMITS)
            .map_err(|_| invalid("settings", "TLS cannot be set up"))
    }
}

type Connected = Result<Arc<dyn Transport>, InvalidSettings>;

/// Everything that is particular to a provider.
#[derive(Clone, Copy)]
struct Kind {
    code: &'static str,
    /// `None` for a transport that the provider does not have.
    manifest: fn(TransportKind) -> Option<Manifest>,
    /// Checks the settings and builds the transport. May block.
    connect: fn(TransportKind, Fields, &Context) -> Connected,
    webhook: Webhook,
}

/// Raw MIME with every feature, 100 recipients (RFC 5321 section 4.5.3.1.8), and charges that
/// count too much rather than too little.
fn cautious() -> Manifest {
    Manifest {
        features: Feature::ALL.iter().copied().collect(),
        hidden: HiddenRecipients::Taken,
        files: FileRules::ANY,
        max_size: None,
        max_recipients: NonZeroU32::new(100),
        charging: ChargingRule {
            basis: ChargeBasis::PerRecipient,
            rejected: Charge::Charged,
            failed: Charge::Free,
        },
        idempotency: None,
        reports_delivery: false,
        capture_only: false,
    }
}

/// Builds the transport of an account from its stored settings, and checks its webhooks.
pub struct ProviderRegistry {
    accounts: Arc<dyn AccountSource>,
    egress: Egress,
    hello: DomainName,
    clock: Arc<dyn Clock>,
    manifests: BTreeMap<(&'static str, TransportKind), Manifest>,
    sns: OnceCell<Sns>,
    tokens: Tokens,
    authorities: Vec<CertificateDer<'static>>,
}

fn find(provider: &Provider) -> Option<&'static Kind> {
    KINDS.iter().find(|kind| kind.code == provider.as_str())
}

impl ProviderRegistry {
    /// `hello` is the name this gateway gives to other mail servers.
    pub fn new(
        accounts: impl AccountSource,
        egress: Egress,
        hello: DomainName,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let both = [TransportKind::Http, TransportKind::Smtp];
        let manifests = KINDS.iter().flat_map(|kind| {
            both.into_iter().filter_map(|transport| {
                let mut manifest = (kind.manifest)(transport)?;
                // Every provider that calls a webhook reports deliveries there.
                manifest.reports_delivery = !matches!(kind.webhook, Webhook::None);
                Some(((kind.code, transport), manifest))
            })
        });
        Self {
            accounts: Arc::new(accounts),
            egress,
            hello,
            clock,
            manifests: manifests.collect(),
            sns: OnceCell::new(),
            tokens: Tokens::default(),
            authorities: Vec::new(),
        }
    }

    fn context(&self, account: (AccountId, i64), max_connections: NonZeroUsize) -> Context {
        Context {
            account,
            accounts: Arc::clone(&self.accounts),
            max_connections,
            egress: self.egress.clone(),
            hello: self.hello.clone(),
            clock: Arc::clone(&self.clock),
            tokens: Arc::clone(&self.tokens),
            authorities: self.authorities.clone(),
        }
    }

    /// Checks a call from a provider and returns what it reports. An empty list is a success: the
    /// provider only wants to hear that the call arrived.
    ///
    /// The caller limits the body to [`MAX_WEBHOOK_BODY`] while it reads it, applies the events,
    /// and answers with an error status when that failed, so that the provider calls again.
    pub async fn receive(&self, account: AccountId, version: i64, call: WebhookCall<'_>) -> Events {
        if call.body.len() > MAX_WEBHOOK_BODY {
            return Err(WebhookRefusal::TooLarge);
        }
        let stored = self.accounts.load(account, version).await;
        let stored = stored.map_err(|_| WebhookRefusal::Unavailable)?;
        let stored = stored.ok_or(WebhookRefusal::NotConfigured)?;
        let kind = find(&stored.provider).ok_or(WebhookRefusal::NotConfigured)?;
        let secret = stored
            .secrets
            .iter()
            .find(|(name, _)| name == "webhook_secret");
        let secret = secret
            .map(|(_, secret)| secret.as_str())
            .filter(|s| !s.is_empty());
        let secret = secret.ok_or(WebhookRefusal::NotConfigured);
        let now = self.clock.now();
        match kind.webhook {
            Webhook::None => Err(WebhookRefusal::NotConfigured),
            Webhook::Signed(verify) => verify(&call, secret?, now),
            Webhook::Unsigned(read) => {
                if !webhook::knows_secret(&call, secret?) {
                    return Err(WebhookRefusal::NotAuthentic);
                }
                read(&call)
            }
            Webhook::Sns(read) => {
                let topics = stored.settings.get("sns_topics").and_then(Value::as_str);
                let topics = topics
                    .and_then(sns::topics)
                    .filter(|topics| !topics.is_empty());
                let topics = topics.ok_or(WebhookRefusal::NotConfigured)?;
                let context = self.context((account, version), stored.max_connections);
                let sns = self.sns.get_or_try_init(async || {
                    let client = tokio::task::spawn_blocking(move || context.http_client()).await;
                    let client = client.ok().and_then(Result::ok);
                    client.map(Sns::new).ok_or(WebhookRefusal::Unavailable)
                });
                sns.await?.receive(call.body, &topics, now, read).await
            }
        }
    }
}

/// Settings that are not stored yet, for the time of their test.
struct TrialAccount {
    account: StoredAccount,
    fresh: BTreeSet<String>,
    replaced: Arc<Mutex<BTreeMap<String, Secret<String>>>>,
    stored: Arc<dyn AccountSource>,
}

impl AccountSource for TrialAccount {
    fn load(
        &self,
        _: AccountId,
        _: i64,
    ) -> BoxFuture<'_, Result<Option<StoredAccount>, StoreError>> {
        Box::pin(async { Ok(Some(self.account.clone())) })
    }

    /// A token that is in use already is replaced where it is stored: the provider takes the old one no
    /// longer, whatever becomes of the new settings.
    // shortcut: the transport in use keeps the old token in memory until it is built again. No provider so far
    // replaces refresh tokens; share the token cache when one does.
    fn save_secret(
        &self,
        update: SecretUpdate,
        value: Zeroizing<String>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        if !self.fresh.contains(update.field) {
            return self.stored.save_secret(update, value);
        }
        let mut replaced = self.replaced.lock().unwrap_or_else(PoisonError::into_inner);
        replaced.insert(update.field.to_owned(), Secret::new((*value).clone()));
        Box::pin(async { Ok(()) })
    }
}

async fn build(
    account: AccountId,
    stored: StoredAccount,
    context: Context,
) -> Result<Arc<dyn Transport>, DomainError> {
    let kind = find(&stored.provider).ok_or(ErrorCode::ValidationFailed)?;
    // Reads the certificate authorities from disk.
    let build = tokio::task::spawn_blocking(move || connect(kind, stored, &context));
    let built = build.await.map_err(|_| ErrorCode::Internal)?;
    built.map_err(|problem| {
        tracing::warn!(event = "account.settings_invalid", %account, %problem);
        ErrorCode::ValidationFailed.into()
    })
}

impl Providers for ProviderRegistry {
    fn manifest(&self, provider: &Provider, transport: TransportKind) -> Option<&Manifest> {
        let kind = find(provider)?;
        self.manifests.get(&(kind.code, transport))
    }

    fn connect(
        &self,
        account: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        Box::pin(async move {
            let stored = self.accounts.load(account, version).await?;
            let stored = stored.ok_or(ErrorCode::Conflict)?;
            let context = self.context((account, version), stored.max_connections);
            build(account, stored, context).await
        })
    }

    fn trial(
        &self,
        account: AccountId,
        version: i64,
        trial: Trial,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        Box::pin(async move {
            let connections = usize::try_from(trial.max_concurrency).ok();
            let connections = connections.and_then(NonZeroUsize::new);
            let secrets = trial.secrets.iter();
            let candidate = StoredAccount {
                provider: trial.provider,
                settings: trial.settings,
                secrets: secrets
                    .map(|(name, secret)| (name.clone(), Zeroizing::new(secret.expose().clone())))
                    .collect(),
                max_connections: connections.ok_or(ErrorCode::ValidationFailed)?,
            };
            let source = TrialAccount {
                account: candidate.clone(),
                fresh: trial.fresh,
                replaced: trial.replaced,
                stored: Arc::clone(&self.accounts),
            };
            let context = Context {
                accounts: Arc::new(source),
                // Not those of the account in use, which has another sign-in.
                tokens: Tokens::default(),
                ..self.context((account, version), candidate.max_connections)
            };
            build(account, candidate, context).await
        })
    }
}

fn connect(kind: &Kind, stored: StoredAccount, context: &Context) -> Connected {
    let transport = TransportKind::from_settings(&stored.settings);
    let transport = transport.filter(|transport| (kind.manifest)(*transport).is_some());
    let transport = transport.ok_or(invalid(
        "settings.transport",
        "this provider does not have this transport",
    ))?;
    let mut fields = Fields {
        settings: stored.settings,
        secrets: stored.secrets,
    };
    fields.settings.remove("transport");
    (kind.connect)(transport, fields, context)
}

const REQUIRED: &str = "this is required";

/// Takes known fields out one by one, so that whatever is left is unknown.
struct Fields {
    settings: Map<String, Value>,
    secrets: Vec<(String, Zeroizing<String>)>,
}

impl Fields {
    fn text(&mut self, name: &str, field: &'static str) -> Result<Option<String>, InvalidSettings> {
        match self.settings.remove(name) {
            None => Ok(None),
            Some(Value::String(text)) if !text.is_empty() => Ok(Some(text)),
            Some(_) => Err(invalid(field, "this must be a text that is not empty")),
        }
    }

    fn port(&mut self) -> Result<Option<u16>, InvalidSettings> {
        let Some(value) = self.settings.remove("port") else {
            return Ok(None);
        };
        let port = value.as_u64().and_then(|n| u16::try_from(n).ok());
        match port {
            None | Some(0) => Err(invalid(
                "settings.port",
                "a port is a number from 1 to 65535",
            )),
            port => Ok(port),
        }
    }

    fn flag(&mut self, name: &str, field: &'static str) -> Result<bool, InvalidSettings> {
        match self.settings.remove(name) {
            None => Ok(false),
            Some(Value::Bool(flag)) => Ok(flag),
            Some(_) => Err(invalid(field, "this must be true or false")),
        }
    }

    fn required_text(
        &mut self,
        name: &str,
        field: &'static str,
    ) -> Result<String, InvalidSettings> {
        self.text(name, field)?.ok_or(invalid(field, REQUIRED))
    }

    fn secret(&mut self, name: &str) -> Option<Zeroizing<String>> {
        let at = self.secrets.iter().position(|(n, _)| n == name)?;
        Some(self.secrets.swap_remove(at).1)
    }

    fn required_secret(
        &mut self,
        name: &str,
        field: &'static str,
    ) -> Result<Zeroizing<String>, InvalidSettings> {
        let secret = self.secret(name).filter(|secret| !secret.is_empty());
        secret.ok_or(invalid(field, REQUIRED))
    }

    fn finish(self) -> Result<(), InvalidSettings> {
        if !self.settings.is_empty() {
            return Err(invalid(
                "settings",
                "this provider does not have one of them",
            ));
        }
        if !self.secrets.is_empty() {
            return Err(invalid(
                "secrets",
                "this provider does not have one of them",
            ));
        }
        Ok(())
    }
}
