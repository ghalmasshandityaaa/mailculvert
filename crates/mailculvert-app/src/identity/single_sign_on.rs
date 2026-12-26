//! Single sign-on with OpenID Connect: the authorization code flow with PKCE, state and nonce.
//!
//! The browser carries the state of a sign-in in a sealed cookie, so an answer counts only in the browser
//! that asked. Accounts are linked by issuer and subject. An address never opens an account that exists:
//! it only decides whether somebody new may come in.

mod token;

use std::{
    net::IpAddr,
    sync::{Arc, PoisonError},
};

use aws_lc_rs::digest;
use jsonwebtoken::jwk::JwkSet;
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{GrantId, IdentityLinkId, IdentityProviderId, SessionId, UserId},
    permission::{Principal, Scope},
    rules::Name,
    submission::DomainName,
    time::Timestamp,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;
use url::Url;

use super::{
    Directory, FieldError, NewUser, Proof, RECENT, Refusal, Session, SignedIn, UsedChallenge,
    Visit,
    challenge::hex,
    directory::{
        Admission, Admitted, IdentityLink, IdentityProvider, Invitation, NewGrant, NewLink,
        ProviderRule,
    },
    random, right,
    sessions::limited,
    throttle::Attempt,
};
use crate::ports::BoxFuture;

use token::Person;

const PURPOSE: &str = "single_sign_on";
/// Pages of the dashboard, one below it for each provider. They send the answer on, so that it comes from
/// this site.
const RETURN_PATH: &str = "/sign-in/oidc";
/// How long the published endpoints and keys are used. An unknown key is looked up at once.
const METADATA_LIFETIME: std::time::Duration = std::time::Duration::from_secs(3600);
/// How long a provider that did not answer is left alone.
const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_RULES: usize = 200;
/// Of the columns that hold them.
const MAX_ISSUER: usize = 191;
const MAX_SUBJECT: usize = 255;

/// A request to a provider.
pub struct WebRequest {
    pub url: Url,
    /// A POST with this form, or a GET.
    pub form: Option<Secret<String>>,
    pub authorization: Option<Secret<String>>,
    /// An administrator of the instance lets this host and port be a private address.
    pub allow_internal: bool,
}

pub struct WebResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Safe to log: names neither the address nor anything that was sent.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct WebError(pub String);

/// The way to the providers. Follows the egress policy, and no redirect.
pub trait Web: Send + Sync + 'static {
    fn fetch(&self, request: WebRequest) -> BoxFuture<'_, Result<WebResponse, WebError>>;
}

#[derive(Deserialize)]
struct Endpoints {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    /// RFC 9207: the provider names itself in every answer.
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

pub struct Metadata {
    /// Of the provider here. A change makes this one useless.
    version: i64,
    fetched_at: Timestamp,
    endpoints: Endpoints,
    keys: JwkSet,
}

/// What is known about one provider.
#[derive(Default)]
pub struct Published {
    metadata: Option<Arc<Metadata>>,
    /// The version of the provider here that did not work, and when.
    failed: Option<(i64, Timestamp)>,
}

#[derive(Serialize, Deserialize)]
enum Purpose {
    SignIn { invitation: Option<String> },
    Link { user: UserId, session: SessionId },
}

#[derive(Serialize, Deserialize)]
struct Flow {
    provider: IdentityProviderId,
    nonce: String,
    pkce_verifier: String,
    purpose: Purpose,
}

/// The way to the provider, and what the browser keeps until it is back.
#[derive(Debug)]
pub struct Departure {
    pub url: Url,
    pub cookie: Secret<String>,
}

/// What the provider sent back through the browser.
#[derive(Debug)]
pub struct Return {
    /// From the address that the browser came back to: each provider has its own.
    pub provider: IdentityProviderId,
    pub cookie: Secret<String>,
    /// `iss` of RFC 9207, from providers that send it.
    pub issuer: Option<String>,
    pub state: String,
    pub code: Secret<String>,
}

/// Whom a failed answer counts for.
enum Origin {
    Stranger(IpAddr),
    Browser(SessionId),
}

/// Somebody whom a provider vouches for.
struct Arrived<'a> {
    attempt: Attempt<'a>,
    challenge: UsedChallenge,
    purpose: Purpose,
    provider: IdentityProvider,
    person: Person,
}

/// As the client sent it, not checked yet.
#[derive(Debug)]
pub struct ProviderDraft {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<Secret<String>>,
    pub groups_claim: String,
    pub domains: Vec<String>,
    pub rules: Vec<ProviderRule>,
    pub satisfies_second_factor: bool,
    pub allow_internal: bool,
    pub enabled: bool,
}

/// One answer for everything that can be wrong, so that nobody learns who has an account.
fn refused() -> DomainError {
    ErrorCode::AuthenticationFailed.into()
}

fn unavailable() -> Refusal {
    Refusal::Blocked(
        "The provider does not answer as it should. Try again, or sign in another way.",
    )
}

/// RFC 4648. `url_safe` is without padding.
fn base64(bytes: &[u8], url_safe: bool) -> String {
    const COMMON: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let last = if url_safe { b"-_" } else { b"+/" };
    let digit = |value: u32| {
        let value = value as usize & 63;
        char::from(
            COMMON
                .get(value)
                .copied()
                .unwrap_or_else(|| last[value - 62]),
        )
    };
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| u32::from(chunk.get(index).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for index in 0..4 {
            if index <= chunk.len() {
                text.push(digit(bits >> (18 - 6 * index)));
            } else if !url_safe {
                text.push('=');
            }
        }
    }
    text
}

fn encoded(pairs: &[(&str, &str)]) -> String {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(pairs).finish()
}

/// `https`, or plain HTTP for a host that may be internal, which the egress policy then insists on.
fn is_usable(url: &Url, allow_internal: bool) -> bool {
    let scheme = url.scheme() == "https" || (allow_internal && url.scheme() == "http");
    scheme && url.has_host() && url.username().is_empty() && url.password().is_none()
}

impl ProviderDraft {
    fn check(
        self,
        id: IdentityProviderId,
        version: i64,
    ) -> Result<(IdentityProvider, Option<Secret<String>>), Refusal> {
        let mut errors = Vec::new();
        let mut invalid = |path: &str, message| {
            errors.push(FieldError::new(path, "invalid", message));
        };
        let name = Name::try_from(self.name).ok();
        if name.is_none() {
            invalid(
                "name",
                "A name has 1 to 100 characters, without control characters.",
            );
        }
        let issuer = Url::parse(&self.issuer).ok();
        let is_issuer = issuer.is_some_and(|url| {
            is_usable(&url, self.allow_internal)
                && url.query().is_none()
                && url.fragment().is_none()
        });
        if !is_issuer || self.issuer.len() > MAX_ISSUER {
            invalid(
                "issuer",
                "This is not the address of a provider, such as https://id.example.com.",
            );
        }
        let is_text =
            |text: &str| (1..=MAX_ISSUER).contains(&text.len()) && !text.contains(char::is_control);
        if !is_text(&self.client_id) {
            invalid(
                "client_id",
                "This is the identifier that the provider gave you.",
            );
        }
        if !is_text(&self.groups_claim) {
            invalid(
                "groups_claim",
                "This is the name of a claim, such as groups.",
            );
        }
        if self.rules.len() > MAX_RULES {
            invalid("rules", "Give at most 200 rules.");
        }
        let mut domains = Vec::with_capacity(self.domains.len());
        for (index, domain) in self.domains.iter().enumerate() {
            match domain.parse::<DomainName>() {
                Ok(domain) => domains.push(domain),
                Err(_) => invalid(&format!("domains[{index}]"), "This is not a domain."),
            }
        }
        let (Some(name), true) = (name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let secret = self
            .client_secret
            .filter(|secret| !secret.expose().is_empty());
        let provider = IdentityProvider {
            id,
            name,
            issuer: self.issuer,
            client_id: self.client_id,
            has_secret: secret.is_some(),
            groups_claim: self.groups_claim,
            domains,
            rules: self.rules,
            satisfies_second_factor: self.satisfies_second_factor,
            allow_internal: self.allow_internal,
            enabled: self.enabled,
            version,
        };
        Ok((provider, secret))
    }
}

async fn ask<T: DeserializeOwned>(
    web: &dyn Web,
    provider: &IdentityProvider,
    request: WebRequest,
) -> Result<T, Refusal> {
    let id = provider.id;
    // What the provider publishes must not lead to other hosts of the internal network.
    let is_own = Url::parse(&provider.issuer).is_ok_and(|own| own.origin() == request.url.origin());
    let request = WebRequest {
        allow_internal: request.allow_internal && is_own,
        ..request
    };
    let response = web.fetch(request).await.map_err(|error| {
        tracing::warn!(event = "identity_provider.unreachable", provider = %id, %error);
        unavailable()
    })?;
    let answer = (response.status == 200).then(|| serde_json::from_slice(&response.body).ok());
    answer.flatten().ok_or_else(|| {
        let status = response.status;
        tracing::warn!(event = "identity_provider.unusable_answer", provider = %id, status);
        unavailable()
    })
}

async fn load_metadata(
    web: &dyn Web,
    provider: &IdentityProvider,
    now: Timestamp,
) -> Result<Metadata, Refusal> {
    let get = |url| WebRequest {
        url,
        form: None,
        authorization: None,
        allow_internal: provider.allow_internal,
    };
    let base = provider.issuer.trim_end_matches('/');
    let url = Url::parse(&format!("{base}/.well-known/openid-configuration"));
    let url = url.map_err(|_| unavailable())?;
    let endpoints: Endpoints = ask(web, provider, get(url)).await?;
    let all = [
        &endpoints.authorization_endpoint,
        &endpoints.token_endpoint,
        &endpoints.jwks_uri,
    ];
    let usable = all
        .iter()
        .all(|url| is_usable(url, provider.allow_internal));
    if endpoints.issuer != provider.issuer || !usable {
        tracing::warn!(event = "identity_provider.wrong_metadata", provider = %provider.id);
        return Err(unavailable());
    }
    let keys = ask(web, provider, get(endpoints.jwks_uri.clone())).await?;
    Ok(Metadata {
        version: provider.version,
        fetched_at: now,
        endpoints,
        keys,
    })
}

impl Directory {
    // Configuration -----------------------------------------------------------------

    pub async fn identity_providers(
        &self,
        _: Proof<'_, right::SettingsManage>,
    ) -> Result<Vec<IdentityProvider>, Refusal> {
        Ok(self.store.identity_providers().await?)
    }

    pub async fn identity_provider(
        &self,
        _: Proof<'_, right::SettingsManage>,
        id: IdentityProviderId,
    ) -> Result<IdentityProvider, Refusal> {
        let provider = self.store.identity_provider(id).await?;
        provider.ok_or(ErrorCode::NotFound.into())
    }

    /// Creates a provider, or changes the version given. Without a client secret the stored one stays.
    pub async fn save_identity_provider(
        &self,
        proof: Proof<'_, right::SettingsManage>,
        existing: Option<(IdentityProviderId, i64)>,
        draft: ProviderDraft,
    ) -> Result<IdentityProvider, Refusal> {
        let caller = proof.caller();
        if proof.scope() != Scope::Instance {
            return Err(ErrorCode::PermissionDenied.into());
        }
        caller.verified_within(RECENT)?;
        let (id, version) = existing.unwrap_or_else(|| {
            let random = random(&*self.identity.entropy);
            (IdentityProviderId::new(caller.now(), random), 0)
        });
        let (provider, secret) = draft.check(id, version)?;
        let action = match existing {
            None => "identity_provider.create",
            Some(_) => "identity_provider.change",
        };
        let after = json!({
            "name": provider.name,
            "issuer": provider.issuer,
            "client_id": provider.client_id,
            "secret_changed": secret.is_some(),
            "domains": provider.domains.iter().map(DomainName::as_str).collect::<Vec<_>>(),
            "rules": provider.rules,
            "satisfies_second_factor": provider.satisfies_second_factor,
            "allow_internal": provider.allow_internal,
            "enabled": provider.enabled,
        });
        let change = (None, Some(after));
        let audit = self.audit(caller, Scope::Instance, action, id.to_string(), change);
        let saved = self
            .store
            .save_identity_provider(provider, secret, audit)
            .await?;
        self.changes.access_changed();
        Ok(saved)
    }

    pub async fn remove_identity_provider(
        &self,
        proof: Proof<'_, right::SettingsManage>,
        id: IdentityProviderId,
    ) -> Result<(), Refusal> {
        let caller = proof.caller();
        if proof.scope() != Scope::Instance {
            return Err(ErrorCode::PermissionDenied.into());
        }
        caller.verified_within(RECENT)?;
        let action = "identity_provider.remove";
        let audit = self.audit(
            caller,
            Scope::Instance,
            action,
            id.to_string(),
            (None, None),
        );
        self.store.remove_identity_provider(id, audit).await?;
        self.changes.access_changed();
        Ok(())
    }

    // What the provider publishes ---------------------------------------------------

    /// Asks the provider only when nothing usable is known, however many people wait for it. `outdated` is
    /// what turned out to be too old.
    async fn metadata(
        &self,
        provider: &IdentityProvider,
        outdated: Option<&Arc<Metadata>>,
    ) -> Result<Arc<Metadata>, Refusal> {
        let slot = {
            let mut slots = self
                .published
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Arc::clone(slots.entry(provider.id).or_default())
        };
        let mut slot = slot.lock_owned().await;
        let now = self.identity.clock.now();
        if let Some(known) = &slot.metadata {
            let is_usable = known.version == provider.version
                && now.since(known.fetched_at) < METADATA_LIFETIME
                && !outdated.is_some_and(|outdated| Arc::ptr_eq(outdated, known));
            if is_usable {
                return Ok(Arc::clone(known));
            }
        }
        let rests = slot.failed.is_some_and(|(version, at)| {
            version == provider.version && now.since(at) < RETRY_INTERVAL
        });
        if rests {
            return Err(unavailable());
        }
        let (web, provider) = (Arc::clone(&self.web), provider.clone());
        // On its own, so that somebody who hangs up cannot make every request start over.
        let load = tokio::spawn(async move {
            match load_metadata(&*web, &provider, now).await {
                Ok(metadata) => {
                    let metadata = Arc::new(metadata);
                    slot.metadata = Some(Arc::clone(&metadata));
                    slot.failed = None;
                    Ok(metadata)
                }
                Err(refusal) => {
                    slot.failed = Some((provider.version, now));
                    Err(refusal)
                }
            }
        });
        load.await.map_err(|_| ErrorCode::Internal)?
    }

    // The way there and back --------------------------------------------------------

    /// What the sign-in page offers.
    pub async fn sign_in_options(&self) -> Result<SignInOptions, Refusal> {
        let providers = self.store.identity_providers().await?.into_iter();
        let enabled = providers.filter(|provider| provider.enabled);
        Ok(SignInOptions {
            password: self.store.security().await?.password_sign_in,
            passkeys: self.identity.webauthn.is_some(),
            providers: enabled
                .map(|provider| (provider.id, provider.name))
                .collect(),
        })
    }

    fn return_url(&self, provider: IdentityProviderId) -> Url {
        let mut url = self.origin.clone();
        url.set_path(&format!("{RETURN_PATH}/{provider}"));
        url
    }

    async fn enabled(&self, id: IdentityProviderId) -> Result<IdentityProvider, Refusal> {
        let provider = self.store.identity_provider(id).await?;
        let provider = provider.filter(|provider| provider.enabled);
        provider.ok_or(ErrorCode::NotFound.into())
    }

    async fn depart(&self, id: IdentityProviderId, purpose: Purpose) -> Result<Departure, Refusal> {
        let provider = self.enabled(id).await?;
        let metadata = self.metadata(&provider, None).await?;
        let identity = &self.identity;
        let secret = || hex(&random::<32>(&*identity.entropy));
        let flow = Flow {
            provider: id,
            nonce: secret(),
            pkce_verifier: secret(),
            purpose,
        };
        let digest = digest::digest(&digest::SHA256, flow.pkce_verifier.as_bytes());
        let nonce = flow.nonce.clone();
        let (state, cookie) = identity.seal_challenge(PURPOSE, flow, identity.clock.now())?;
        let mut url = metadata.endpoints.authorization_endpoint.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", &provider.client_id),
            ("redirect_uri", self.return_url(id).as_str()),
            ("scope", "openid email profile"),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &base64(digest.as_ref(), true)),
            ("code_challenge_method", "S256"),
        ]);
        Ok(Departure {
            url,
            cookie: Secret::new(cookie),
        })
    }

    /// `invitation` is the token of one, for somebody who has no account here.
    pub async fn begin_provider_sign_in(
        &self,
        id: IdentityProviderId,
        invitation: Option<String>,
    ) -> Result<Departure, Refusal> {
        self.depart(id, Purpose::SignIn { invitation }).await
    }

    pub async fn begin_link(
        &self,
        session: &Session,
        id: IdentityProviderId,
    ) -> Result<Departure, Refusal> {
        session.caller.verified_within(RECENT)?;
        let purpose = Purpose::Link {
            user: session.user.id,
            session: session.id,
        };
        self.depart(id, purpose).await
    }

    /// Checks state, code and ID token, and says who came back.
    ///
    /// The attempt is over when the person has come in: a provider is not asked about any number of codes
    /// that somebody makes up.
    async fn arrive(
        &self,
        back: Return,
        from: Origin,
        now: Timestamp,
    ) -> Result<Arrived<'_>, Refusal> {
        let opened = self
            .identity
            .open_challenge::<Flow>(PURPOSE, back.cookie.expose(), now)
            // An answer of one provider must not go to another, which would learn the code.
            .filter(|(challenge, flow)| {
                challenge.id == back.state && flow.provider == back.provider
            });
        let (challenge, flow) = opened.ok_or_else(refused)?;
        let provider = self.enabled(flow.provider).await.map_err(|_| refused())?;
        let mut metadata = self.metadata(&provider, None).await?;
        let endpoints = &metadata.endpoints;
        let is_from_provider = match &back.issuer {
            Some(issuer) => *issuer == provider.issuer,
            None => !endpoints.authorization_response_iss_parameter_supported,
        };
        if !is_from_provider {
            tracing::warn!(event = "identity_provider.wrong_issuer", provider = %provider.id);
            return Err(refused().into());
        }
        let throttle = &self.identity.throttle;
        let attempt = match from {
            Origin::Browser(session) => throttle.session(session, now),
            Origin::Stranger(source) => throttle.exchange(source, now),
        };
        let attempt = attempt.map_err(limited)?;

        let secret = self.store.client_secret(provider.id).await?;
        let return_url = self.return_url(provider.id);
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", back.code.expose().as_str()),
            ("redirect_uri", return_url.as_str()),
            ("client_id", provider.client_id.as_str()),
            ("code_verifier", flow.pkce_verifier.as_str()),
        ];
        // RFC 6749 section 2.3.1: the header is the default, and its parts are form-encoded first.
        let methods = endpoints.token_endpoint_auth_methods_supported.as_ref();
        let in_header = methods.is_none_or(|all| all.iter().any(|m| m == "client_secret_basic"));
        let mut authorization = None;
        if let Some(secret) = &secret {
            if in_header {
                let encode = |text: &str| {
                    url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>()
                };
                let pair = Secret::new(format!(
                    "{}:{}",
                    encode(&provider.client_id),
                    encode(secret.expose())
                ));
                let pair = Secret::new(base64(pair.expose().as_bytes(), false));
                authorization = Some(Secret::new(format!("Basic {}", pair.expose())));
            } else {
                form.push(("client_secret", secret.expose()));
            }
        }
        #[derive(Deserialize)]
        struct Issued {
            id_token: String,
        }
        let request = WebRequest {
            url: endpoints.token_endpoint.clone(),
            form: Some(Secret::new(encoded(&form))),
            authorization,
            allow_internal: provider.allow_internal,
        };
        let issued: Issued = ask(&*self.web, &provider, request).await?;
        let issued = Secret::new(issued.id_token);

        if token::key(issued.expose(), &metadata.keys).is_none() {
            // The provider may have changed its keys.
            metadata = self.metadata(&provider, Some(&metadata)).await?;
        }
        let person = token::verify(issued.expose(), &metadata.keys, &provider, &flow.nonce, now);
        let person = person.map_err(|reason| {
            tracing::warn!(event = "identity_provider.token_refused", provider = %provider.id, reason);
            refused()
        })?;
        if person.subject.len() > MAX_SUBJECT {
            return Err(refused().into());
        }
        Ok(Arrived {
            attempt,
            challenge,
            purpose: flow.purpose,
            provider,
            person,
        })
    }

    /// Finishes a sign-in. `cookie` is the session that the browser had before.
    pub async fn complete_provider_sign_in(
        &self,
        back: Return,
        cookie: Option<&str>,
        visit: &Visit,
    ) -> Result<SignedIn, Refusal> {
        let identity = &self.identity;
        let now = identity.clock.now();
        let replaces = identity.live_session(cookie).await?;
        let from = replaces.map_or(Origin::Stranger(visit.source), Origin::Browser);
        let Arrived {
            attempt,
            challenge,
            purpose,
            provider,
            person,
        } = self.arrive(back, from, now).await?;
        let Purpose::SignIn { invitation } = purpose else {
            return Err(refused().into());
        };
        let linked = self
            .store
            .linked_user(&provider.issuer, &person.subject)
            .await?;
        let (user, invitation) = match linked {
            Some(user) if user.disabled => {
                let login = identity.login(visit, Some(user.id), "oidc", false, now);
                identity.store.record_login(login).await?;
                return Err(refused().into());
            }
            Some(user) => (Admitted::Known(user.id), None),
            None => {
                let newcomer = self.newcomer(&provider, &person, invitation, now).await?;
                let Some((user, invitation)) = newcomer else {
                    let login = identity.login(visit, None, "oidc", false, now);
                    identity.store.record_login(login).await?;
                    tracing::warn!(event = "session.refused", request = %visit.request);
                    return Err(refused().into());
                };
                (Admitted::New(user), invitation)
            }
        };
        let id = user.id();
        let is_strong = provider.satisfies_second_factor;
        let (session, session_cookie) = identity.new_session(id, visit, now, is_strong)?;
        let mut audit = vec![identity.session_audit("session.create", session.id, id, visit, now)];
        if let Admitted::New(_) = user {
            let mut joined = identity.session_audit("member.join", session.id, id, visit, now);
            joined.resource = id.to_string();
            let invitation = invitation.as_ref().map(|invitation| invitation.id);
            joined.after = Some(json!({ "provider": provider.id, "invitation": invitation }));
            audit.push(joined);
        }
        let random = |_| GrantId::new(now, random(&*identity.entropy));
        let derived = provider.rules.iter().filter(|rule| {
            let group = rule.group.as_ref();
            group.is_none_or(|group| person.groups.contains(group))
        });
        let derived = derived.map(|rule| NewGrant {
            id: random(()),
            principal: Principal::User(id),
            role: rule.role,
            scope: rule.scope,
            // The provider is asked again after that, and may have changed its mind.
            expires_at: Some(session.expires_at),
        });
        let session_id = session.id;
        let admission = Admission {
            user,
            invitation: invitation.map(|invitation| (invitation.id, random(()))),
            link: Some(self.link(&provider, &person, now)),
            derived: Some((provider.id, derived.collect())),
            challenge: Some(challenge),
            session: Some((session, identity.login(visit, Some(id), "oidc", true, now))),
            replaces,
            audit,
        };
        if !self.store.admit(admission).await? {
            return Err(refused().into());
        }
        attempt.succeeded();
        tracing::info!(event = "session.created", session = %session_id, request = %visit.request);
        let session = identity
            .authenticate(session_cookie.expose(), visit)
            .await?;
        Ok(SignedIn {
            cookie: session_cookie,
            session,
        })
    }

    fn link(&self, provider: &IdentityProvider, person: &Person, now: Timestamp) -> NewLink {
        NewLink {
            id: IdentityLinkId::new(now, random(&*self.identity.entropy)),
            provider: provider.id,
            issuer: provider.issuer.clone(),
            subject: person.subject.clone(),
        }
    }

    /// Somebody whose account at the provider is linked to nobody. Comes in only with an address that the
    /// provider has verified, that nobody has here, and that an invitation or a domain names.
    async fn newcomer(
        &self,
        provider: &IdentityProvider,
        person: &Person,
        invitation: Option<String>,
        now: Timestamp,
    ) -> Result<Option<(NewUser, Option<Invitation>)>, Refusal> {
        let Some(email) = &person.verified_email else {
            return Ok(None);
        };
        let address = super::directory::lowercase(email);
        let invitation = match invitation {
            Some(token) => self.open_invitation(&token, now).await?,
            None => None,
        };
        let invitation = invitation.filter(|invitation| invitation.email == address);
        let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
        let has_domain = provider
            .domains
            .iter()
            .any(|own| own.as_str().eq_ignore_ascii_case(domain));
        if (invitation.is_none() && !has_domain) || self.store.is_known(&address).await? {
            return Ok(None);
        }
        let name = person
            .name
            .clone()
            .and_then(|name| Name::try_from(name).ok());
        let local = || {
            let local = address.split('@').next().unwrap_or_default();
            Name::try_from(local.to_owned()).map_err(|_| ErrorCode::Internal)
        };
        let user = NewUser {
            id: UserId::new(now, random(&*self.identity.entropy)),
            display_name: name.map_or_else(local, Ok)?,
            email: address.clone(),
            password_hash: None,
        };
        Ok(Some((user, invitation)))
    }

    /// Links the account at the provider to the user who is signed in, and who asked for it in this
    /// session.
    pub async fn complete_link(&self, session: &Session, back: Return) -> Result<(), Refusal> {
        session.is_complete()?;
        let now = session.caller.now();
        let Arrived {
            attempt,
            challenge,
            purpose,
            provider,
            person,
        } = self.arrive(back, Origin::Browser(session.id), now).await?;
        let own = matches!(purpose, Purpose::Link { user, session: id }
            if user == session.user.id && id == session.id);
        if !own {
            return Err(refused().into());
        }
        if let Some(user) = self
            .store
            .linked_user(&provider.issuer, &person.subject)
            .await?
        {
            return Err(Refusal::Blocked(if user.id == session.user.id {
                "This account at the provider is linked to you already."
            } else {
                "This account at the provider is linked to another member."
            }));
        }
        let link = self.link(&provider, &person, now);
        let mut audit = self.own_audit(session, "identity.link", link.id.to_string());
        audit.after = Some(json!({ "provider": provider.id }));
        let admission = Admission {
            user: Admitted::Known(session.user.id),
            invitation: None,
            link: Some(link),
            derived: None,
            challenge: Some(challenge),
            session: None,
            replaces: None,
            audit: vec![audit],
        };
        if self.store.admit(admission).await? {
            attempt.succeeded();
            Ok(())
        } else {
            Err(refused().into())
        }
    }

    pub async fn links(&self, session: &Session) -> Result<Vec<IdentityLink>, Refusal> {
        session.is_complete()?;
        Ok(self.store.links(session.user.id).await?)
    }

    /// Also ends the rights that came through the link.
    pub async fn unlink(&self, session: &Session, id: IdentityLinkId) -> Result<(), Refusal> {
        session.caller.verified_within(RECENT)?;
        let audit = self.own_audit(session, "identity.unlink", id.to_string());
        self.store.remove_link(session.user.id, id, audit).await?;
        self.changes.access_changed();
        Ok(())
    }
}

#[derive(Debug)]
pub struct SignInOptions {
    pub password: bool,
    pub passkeys: bool,
    pub providers: Vec<(IdentityProviderId, Name)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10, and the example of RFC 7636 appendix B.
    #[test]
    fn base64_matches_the_published_vectors() {
        for (plain, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes(), false), text);
            assert_eq!(base64(plain.as_bytes(), true), text.trim_end_matches('='));
        }
        let verifier = b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let digest = digest::digest(&digest::SHA256, verifier);
        assert_eq!(
            base64(digest.as_ref(), true),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(base64(&[0xFB, 0xFF], false), "+/8=");
    }
}
