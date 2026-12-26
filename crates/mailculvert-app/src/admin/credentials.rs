//! API keys and SMTP credentials, and the check that every submission starts with.

use std::{net::IpAddr, sync::Arc, time::Duration};

use ipnet::IpNet;
use mailculvert_crypto::{Keyring, ParsedToken, Secret, TokenKind};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{CredentialId, RequestId},
    permission::{CustomRole, Grant, Permission, PermissionSet, Principal, Role, Scope},
    submission::{DeliveryMode, MessageClass, Origin},
    time::Timestamp,
};
use serde_json::json;

use super::{
    AdminStore, Administration, Credential, CredentialKind, NewCredential, NewSecret,
    accounts::{parse_name, parse_senders},
    allows_source,
};
use crate::{
    identity::{
        AuditEntry, Caller, FieldError, Proof, RECENT, Reach, Refusal, crypto, random, right,
        storage,
    },
    ports::Clock,
    submit::Submitter,
};

const MAX_NETWORKS: usize = 100;
const MAX_OVERLAP: Duration = Duration::from_secs(30 * 86_400);

/// As the client sent it, not checked yet.
#[derive(Clone, Debug)]
pub struct CredentialDraft {
    pub kind: CredentialKind,
    pub name: String,
    pub allowed_senders: Vec<String>,
    pub null_sender: bool,
    pub allowed_classes: Vec<MessageClass>,
    pub allowed_networks: Vec<String>,
    pub delivery_mode: DeliveryMode,
    pub expires_at: Option<Timestamp>,
}

/// The only place where the secret of a credential ever appears.
#[derive(Debug)]
pub struct Issued {
    pub credential: Credential,
    pub secret: Secret<String>,
}

impl CredentialKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Api => "api",
        }
    }

    const fn token(self) -> TokenKind {
        match self {
            Self::Smtp => TokenKind::SmtpPassword,
            Self::Api => TokenKind::ApiKey,
        }
    }
}

impl Credential {
    /// What the submit facade enforces for this credential.
    pub fn submitter(&self, max_size: u64, max_recipients: u32) -> Submitter {
        Submitter {
            tenant: self.tenant,
            origin: match self.kind {
                CredentialKind::Smtp => Origin::Smtp {
                    credential: self.id,
                },
                CredentialKind::Api => Origin::Rest {
                    credential: self.id,
                },
            },
            senders: self.allowed_senders.clone(),
            null_sender: self.null_sender,
            classes: self.allowed_classes.iter().copied().collect(),
            max_size,
            max_recipients,
        }
    }

    /// The credential as a caller: it may submit to its own environment and read the status there.
    pub fn caller(
        &self,
        request: RequestId,
        source: IpAddr,
        now: Timestamp,
    ) -> Result<Caller, DomainError> {
        let permissions = PermissionSet::of(&[Permission::MessageSubmit, Permission::MessageRead]);
        let role = CustomRole::new(
            Some(self.tenant.workspace),
            "credential".to_owned(),
            permissions,
        );
        let principal = Principal::Credential(self.id);
        let grant = Grant::new(
            principal,
            Role::Custom(role.map_err(|_| ErrorCode::Internal)?),
            Scope::Environment(self.tenant),
            self.expires_at,
        );
        let grants = [grant.map_err(|_| ErrorCode::Internal)?].into();
        Ok(Caller::new(principal, grants, request, source, now))
    }
}

/// Checks the secrets of credentials, for SMTP and REST alike.
pub struct CredentialAccess {
    store: Arc<dyn AdminStore>,
    keyring: Arc<Keyring>,
    clock: Arc<dyn Clock>,
}

impl CredentialAccess {
    pub fn new(store: Arc<dyn AdminStore>, keyring: Arc<Keyring>, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            keyring,
            clock,
        }
    }

    /// SMTP gives the public half as the username; an API key carries it. Wrong, expired, revoked and
    /// used from another network all look the same.
    pub async fn check(
        &self,
        kind: CredentialKind,
        username: Option<&str>,
        secret: &str,
        source: IpAddr,
    ) -> Result<Credential, DomainError> {
        let refused = || DomainError::from(ErrorCode::AuthenticationFailed);
        let token = ParsedToken::parse(secret).ok_or_else(refused)?;
        if token.kind() != kind.token() || username.is_some_and(|name| name != token.lookup()) {
            return Err(refused());
        }
        let found = self.store.login(token.lookup()).await.map_err(storage)?;
        let (credential, verifier) = found.ok_or_else(refused)?;
        let now = self.clock.now();
        let usable = self.keyring.verify_token(&token, &verifier)
            && credential.kind == kind
            && credential.revoked_at.is_none()
            && credential.expires_at.is_none_or(|end| now < end)
            && allows_source(&credential.allowed_networks, source);
        if usable {
            Ok(credential)
        } else {
            tracing::warn!(event = "credential.refused", credential = %credential.id);
            Err(refused())
        }
    }
}

fn parse_network(text: &str) -> Option<IpNet> {
    let network = text.parse::<IpNet>().ok();
    network.or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from))
}

pub(crate) fn parse_networks(texts: &[String], errors: &mut Vec<FieldError>) -> Vec<IpNet> {
    if texts.len() > MAX_NETWORKS {
        errors.push(FieldError::new(
            "allowed_networks",
            "too_many",
            "Give at most 100 networks.",
        ));
        return Vec::new();
    }
    let mut networks = Vec::with_capacity(texts.len());
    for (index, text) in texts.iter().enumerate() {
        match parse_network(text) {
            Some(network) => networks.push(network),
            None => errors.push(FieldError::new(
                format!("allowed_networks[{index}]"),
                "invalid",
                "A network is an address, or a range such as 192.0.2.0/24.",
            )),
        }
    }
    networks
}

impl Administration {
    /// The scope of the proof must be a project environment. Urgent classes also need
    /// `class.high_priority` there, so that nobody hands out what they do not hold.
    pub async fn issue_credential(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        draft: CredentialDraft,
    ) -> Result<Issued, Refusal> {
        let caller = proof.caller();
        let Scope::Environment(tenant) = proof.scope() else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        if draft.allowed_classes.iter().any(|class| class.is_urgent()) {
            caller.authorize(right::ClassHighPriority, proof.scope())?;
        }
        caller.verified_within(RECENT)?;

        let mut errors = Vec::new();
        let name = parse_name(draft.name, &mut errors);
        let senders = parse_senders("allowed_senders", &draft.allowed_senders, &mut errors);
        let mut classes = draft.allowed_classes;
        classes.sort_unstable();
        classes.dedup();
        if classes.is_empty() {
            errors.push(FieldError::new(
                "allowed_classes",
                "required",
                "Allow at least one class.",
            ));
        }
        let networks = parse_networks(&draft.allowed_networks, &mut errors);
        let now = caller.now();
        if draft.expires_at.is_some_and(|end| end <= now) {
            errors.push(FieldError::new(
                "expires_at",
                "in_the_past",
                "This must be in the future.",
            ));
        }
        let (Some(name), true) = (name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };

        let token = self
            .keyring
            .issue_token(draft.kind.token())
            .map_err(crypto)?;
        let credential = Credential {
            id: CredentialId::new(now, random(&*self.entropy)),
            tenant,
            kind: draft.kind,
            name: name.as_str().to_owned(),
            lookup: token.lookup,
            allowed_senders: senders,
            null_sender: draft.null_sender,
            allowed_classes: classes,
            allowed_networks: networks,
            delivery_mode: draft.delivery_mode,
            created_at: now,
            expires_at: draft.expires_at,
            revoked_at: None,
            previous_expires_at: None,
        };
        let created = json!({
            "kind": credential.kind.as_str(),
            "name": credential.name,
            "environment": tenant.environment,
            "null_sender": credential.null_sender,
            "allowed_classes": credential.allowed_classes,
            "expires_at": credential.expires_at,
        });
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            proof.scope(),
            "credential.create",
            credential.id.to_string(),
            (None, Some(created)),
        );
        let new = NewCredential {
            record: credential.clone(),
            verifier: token.verifier,
            created_by: caller.principal(),
        };
        self.store.create_credential(new, audit).await?;
        tracing::info!(event = "credential.created", credential = %credential.id);
        Ok(Issued {
            credential,
            secret: token.token,
        })
    }

    pub async fn credentials(
        &self,
        reach: &Reach<'_, right::CredentialManage>,
        after: Option<CredentialId>,
        limit: u32,
    ) -> Result<Vec<Credential>, Refusal> {
        Ok(self.store.credentials(reach.scopes(), after, limit).await?)
    }

    /// Where the credential lies, for the check that comes next.
    pub async fn locate_credential(
        &self,
        caller: &Caller,
        id: CredentialId,
    ) -> Result<Scope, Refusal> {
        let credential = self.store.credential(&caller.visible(), id).await?;
        Ok(credential.ok_or(ErrorCode::NotFound)?.scope())
    }

    /// Issues another secret for the same credential. The one so far works for `overlap` more, so that an
    /// application can change over without a gap.
    pub async fn rotate_credential(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: CredentialId,
        overlap: Duration,
    ) -> Result<Issued, Refusal> {
        let (caller, now) = (proof.caller(), proof.caller().now());
        let credential = self.store.credential(&[proof.scope()], id).await?;
        let credential = credential.ok_or(ErrorCode::NotFound)?;
        if credential
            .allowed_classes
            .iter()
            .any(|class| class.is_urgent())
        {
            caller.authorize(right::ClassHighPriority, proof.scope())?;
        }
        caller.verified_within(RECENT)?;
        if overlap > MAX_OVERLAP {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "overlap_seconds",
                "too_long",
                "The old secret can work for at most 30 days more.",
            )]));
        }
        let token = self.keyring.issue_token(credential.kind.token());
        let token = token.map_err(crypto)?;
        let previous_expires_at = now.plus(overlap);
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            proof.scope(),
            "credential.rotate",
            id.to_string(),
            (
                None,
                Some(json!({ "previous_expires_at": previous_expires_at })),
            ),
        );
        let secret = NewSecret {
            lookup: token.lookup,
            verifier: token.verifier,
            previous_expires_at,
        };
        let credential = self
            .store
            .rotate_credential(proof.scope(), id, secret, audit)
            .await?;
        tracing::info!(event = "credential.rotated", credential = %id);
        Ok(Issued {
            credential,
            secret: token.token,
        })
    }

    /// Takes effect with the next sign-in or request that uses the credential.
    pub async fn revoke_credential(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: CredentialId,
    ) -> Result<(), Refusal> {
        let caller = proof.caller();
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            proof.scope(),
            "credential.revoke",
            id.to_string(),
            (None, None),
        );
        self.store
            .revoke_credential(proof.scope(), id, caller.now(), audit)
            .await?;
        tracing::info!(event = "credential.revoked", credential = %id);
        Ok(())
    }
}
