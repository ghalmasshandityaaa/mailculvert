//! Accounts for programs that use the management API, and what ends by itself.

use std::{net::IpAddr, time::Duration};

use mailculvert_crypto::{ParsedToken, Secret, TokenKind};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{RequestId, ServiceAccountId, ServiceTokenId},
    permission::{Principal, Scope},
    time::Timestamp,
};
use serde_json::json;

use super::{
    Caller, Directory, FieldError, Proof, RECENT, Reach, Refusal, crypto,
    directory::{Expiring, NewServiceToken, ServiceAccount, ServiceToken},
    members::check_end,
    random, right,
    sessions::TOUCH_INTERVAL,
    storage,
};
use crate::admin::{allows_source, parse_name, parse_networks};

/// Whoever wants a token for longer has to come back for a new one.
const MAX_LIFETIME: Duration = Duration::from_secs(366 * 86_400);

#[derive(Clone, Debug)]
pub struct ServiceTokenDraft {
    pub name: String,
    pub allowed_networks: Vec<String>,
    pub expires_at: Timestamp,
}

/// The only place where the token ever appears.
#[derive(Debug)]
pub struct IssuedServiceToken {
    pub token: ServiceToken,
    pub secret: Secret<String>,
}

impl Directory {
    pub async fn service_accounts(
        &self,
        reach: &Reach<'_, right::MemberManage>,
        after: Option<ServiceAccountId>,
        limit: u32,
    ) -> Result<Vec<ServiceAccount>, Refusal> {
        Ok(self
            .store
            .service_accounts(reach.scopes(), after, limit)
            .await?)
    }

    /// Where the account lies, for the check that comes next.
    pub async fn locate_service_account(
        &self,
        caller: &Caller,
        id: ServiceAccountId,
    ) -> Result<ServiceAccount, Refusal> {
        let account = self.store.service_account(&caller.visible(), id).await?;
        account.ok_or(ErrorCode::NotFound.into())
    }

    /// It can do nothing until it gets a grant.
    pub async fn create_service_account(
        &self,
        proof: Proof<'_, right::MemberManage>,
        name: String,
    ) -> Result<ServiceAccount, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let workspace = match scope {
            Scope::Instance => None,
            Scope::Workspace { workspace } => Some(workspace),
            _ => return Err(ErrorCode::ValidationFailed.into()),
        };
        let mut errors = Vec::new();
        let Some(name) = parse_name(name, &mut errors) else {
            return Err(Refusal::Invalid(errors));
        };
        let account = ServiceAccount {
            id: ServiceAccountId::new(caller.now(), random(&*self.identity.entropy)),
            workspace,
            name: name.as_str().to_owned(),
            disabled: false,
            created_at: caller.now(),
            grants: Vec::new(),
            tokens: Vec::new(),
        };
        let change = (None, Some(json!({ "name": name })));
        let id = account.id.to_string();
        let audit = self.audit(caller, scope, "service_account.create", id, change);
        self.store
            .create_service_account(account.clone(), audit)
            .await?;
        Ok(account)
    }

    pub async fn set_service_account_disabled(
        &self,
        proof: Proof<'_, right::MemberManage>,
        id: ServiceAccountId,
        disabled: bool,
    ) -> Result<(), Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let action = if disabled {
            "service_account.disable"
        } else {
            "service_account.enable"
        };
        let audit = self.audit(caller, scope, action, id.to_string(), (None, None));
        let changed = self.store.set_service_account_disabled(id, disabled, audit);
        Ok(changed.await?)
    }

    pub async fn remove_service_account(
        &self,
        proof: Proof<'_, right::MemberManage>,
        id: ServiceAccountId,
    ) -> Result<(), Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let action = "service_account.remove";
        let audit = self.audit(caller, scope, action, id.to_string(), (None, None));
        Ok(self.store.remove_service_account(id, audit).await?)
    }

    /// Older tokens go on working, so that a program can change over without a gap.
    pub async fn issue_service_token(
        &self,
        proof: Proof<'_, right::MemberManage>,
        account: ServiceAccountId,
        draft: ServiceTokenDraft,
    ) -> Result<IssuedServiceToken, Refusal> {
        let (caller, now) = (proof.caller(), proof.caller().now());
        caller.verified_within(RECENT)?;
        check_end("expires_at", Some(draft.expires_at), now)?;
        let mut errors = Vec::new();
        let name = parse_name(draft.name, &mut errors);
        let networks = parse_networks(&draft.allowed_networks, &mut errors);
        if draft.expires_at > now.plus(MAX_LIFETIME) {
            errors.push(FieldError::new(
                "expires_at",
                "too_late",
                "A token works for at most 366 days.",
            ));
        }
        let (Some(name), true) = (name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let issued = self
            .identity
            .keyring
            .issue_token(TokenKind::ServiceAccount)
            .map_err(crypto)?;
        let token = ServiceToken {
            id: ServiceTokenId::new(now, random(&*self.identity.entropy)),
            name: name.as_str().to_owned(),
            allowed_networks: networks,
            created_at: now,
            expires_at: draft.expires_at,
            revoked_at: None,
            last_used_at: None,
        };
        let after = json!({ "account": account, "name": name, "expires_at": token.expires_at });
        let (id, change) = (token.id.to_string(), (None, Some(after)));
        let action = "service_account.token_create";
        let audit = self.audit(caller, proof.scope(), action, id, change);
        let new = NewServiceToken {
            account,
            token: token.clone(),
            lookup: issued.lookup,
            verifier: issued.verifier,
        };
        self.store.issue_service_token(new, audit).await?;
        tracing::info!(event = "service_token.created", token = %token.id);
        Ok(IssuedServiceToken {
            token,
            secret: issued.token,
        })
    }

    pub async fn revoke_service_token(
        &self,
        proof: Proof<'_, right::MemberManage>,
        account: ServiceAccountId,
        id: ServiceTokenId,
    ) -> Result<(), Refusal> {
        let action = "service_account.token_revoke";
        let (caller, scope) = (proof.caller(), proof.scope());
        let audit = self.audit(caller, scope, action, id.to_string(), (None, None));
        self.store.revoke_service_token(account, id, audit).await?;
        tracing::info!(event = "service_token.revoked", token = %id);
        Ok(())
    }

    /// Wrong, expired, revoked and used from another network all look the same.
    pub async fn authenticate_service(
        &self,
        token: &str,
        request: RequestId,
        source: IpAddr,
    ) -> Result<Caller, DomainError> {
        let refused = || DomainError::from(ErrorCode::AuthenticationFailed);
        let token = ParsedToken::parse(token).ok_or_else(refused)?;
        if token.kind() != TokenKind::ServiceAccount {
            return Err(refused());
        }
        let login = self.store.service_login(token.lookup()).await;
        let login = login.map_err(storage)?.ok_or_else(refused)?;
        let now = self.identity.clock.now();
        let is_usable = self.identity.keyring.verify_token(&token, &login.verifier)
            && !login.disabled
            && login.token.revoked_at.is_none()
            && now < login.token.expires_at
            && allows_source(&login.token.allowed_networks, source);
        if !is_usable {
            tracing::warn!(event = "service_token.refused", token = %login.token.id);
            return Err(refused());
        }
        let used = login.token.last_used_at;
        if used.is_none_or(|used| now.since(used) >= TOUCH_INTERVAL) {
            // Reading must go on while nothing can be written.
            if let Err(error) = self.store.touch_service_token(login.token.id, now).await {
                tracing::warn!(event = "service_token.not_touched", %error);
            }
        }
        let principal = Principal::ServiceAccount(login.account);
        let mut caller = Caller::new(principal, login.grants.into(), request, source, now);
        // A program has nobody who could confirm anything. Its token is short-lived and bound to
        // networks instead, and it decides about people only where a custom role says so.
        caller.verified_at = Some(now);
        Ok(caller)
    }

    /// Credentials and tokens of the caller's scopes that end within the period, the next one first.
    pub async fn expiring(
        &self,
        caller: &Caller,
        within: Duration,
        limit: u32,
    ) -> Result<Vec<Expiring>, Refusal> {
        let credentials = caller.reach(right::CredentialManage, Scope::Instance);
        let tokens = caller.reach(right::MemberManage, Scope::Instance);
        let credentials = credentials.map(|reach| reach.scopes().to_vec());
        let tokens = tokens.map(|reach| reach.scopes().to_vec());
        let (credentials, tokens) = match (credentials, tokens) {
            (Err(refused), Err(_)) => return Err(refused.into()),
            (credentials, tokens) => (credentials.unwrap_or_default(), tokens.unwrap_or_default()),
        };
        let now = caller.now();
        let found = self
            .store
            .expiring(&credentials, &tokens, now, now.plus(within), limit);
        Ok(found.await?)
    }
}
