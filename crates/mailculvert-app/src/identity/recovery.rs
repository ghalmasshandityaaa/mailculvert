//! The way back in for an administrator who has lost the password or the second factor. It starts with a
//! shell on the server; nothing on the network can ask for it.

use std::time::Duration;

use mailculvert_crypto::{ParsedToken, Secret, TokenKind};
use mailculvert_domain::{
    id::{AuditId, GrantId, UserId},
    permission::Scope,
    submission::EmailAddress,
};
use serde_json::json;

use super::{
    Actor, AuditEntry, Directory, FieldError, NewUser, Refusal, SignedIn, Visit, crypto,
    directory::{NewRecovery, Recoverable, RecoveryRows, lowercase},
    random,
    sessions::hashing,
    setup::{check_name, check_password},
};

const LIFETIME: Duration = Duration::from_secs(15 * 60);

#[derive(Debug)]
pub struct RecoveryCode {
    pub code: Secret<String>,
    /// No super administrator is left, so the code makes one.
    pub creates: bool,
}

impl Directory {
    /// For the console only: whoever holds the code becomes this super administrator. Replaces any
    /// earlier code for the address, and ends the sessions of its user.
    pub async fn issue_admin_recovery(&self, email: &str) -> Result<RecoveryCode, Refusal> {
        let email = email.trim().parse::<EmailAddress>().map_err(|_| {
            let message = "This is not a valid email address.";
            Refusal::Invalid(vec![FieldError::new("email", "invalid", message)])
        })?;
        let email = lowercase(&email);
        let (user, creates) = match self.store.recoverable(&email).await? {
            Recoverable::SuperAdministrator(user) => (Some(user), false),
            Recoverable::NoneLeft => (None, true),
            Recoverable::No => {
                return Err(Refusal::Blocked(
                    "This is not a super administrator. Name one of those that this installation has.",
                ));
            }
        };
        let identity = &self.identity;
        let now = identity.clock.now();
        let issued = identity
            .keyring
            .issue_token(TokenKind::AdminRecovery)
            .map_err(crypto)?;
        let audit = AuditEntry {
            id: AuditId::new(now, random(&*identity.entropy)),
            at: now,
            actor: Actor::Console,
            scope: Scope::Instance,
            action: "admin_recovery.create",
            resource: user.map_or_else(|| "none left".to_owned(), |user| user.to_string()),
            before: None,
            after: None,
            source: None,
            request: None,
        };
        let new = NewRecovery {
            lookup: issued.lookup,
            verifier: issued.verifier,
            email,
            created_at: now,
            expires_at: now.plus(LIFETIME),
        };
        self.store.create_recovery(new, audit).await?;
        Ok(RecoveryCode {
            code: issued.token,
            creates,
        })
    }

    /// Uses up the code. Everything that opened the account before is gone, so the new second factor is
    /// set up in the session that this returns.
    pub async fn recover_administrator(
        &self,
        code: &Secret<String>,
        display_name: Option<String>,
        password: Secret<String>,
        visit: &Visit,
    ) -> Result<SignedIn, Refusal> {
        let mut errors = Vec::new();
        let display_name = display_name.unwrap_or_else(|| "Administrator".to_owned());
        let display_name = check_name(display_name, &mut errors);
        check_password("password", &password, &mut errors);
        let (Some(display_name), true) = (display_name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let refused = || {
            tracing::warn!(event = "admin_recovery.refused", request = %visit.request);
            Refusal::Invalid(vec![FieldError::new(
                "code",
                "invalid",
                "The code is wrong, used or expired. Create a new one on the server.",
            )])
        };
        let identity = &self.identity;
        let now = identity.clock.now();
        let parsed = ParsedToken::parse(code.expose().trim());
        let parsed = parsed.filter(|parsed| parsed.kind() == TokenKind::AdminRecovery);
        let parsed = parsed.ok_or_else(refused)?;
        let stored = self.store.recovery(parsed.lookup()).await?;
        let stored = stored.filter(|stored| {
            identity.keyring.verify_token(&parsed, &stored.verifier) && now < stored.expires_at
        });
        let stored = stored.ok_or_else(refused)?;

        let hash = identity.passwords.hash(password).await.map_err(hashing)?;
        let user = stored
            .user
            .unwrap_or_else(|| UserId::new(now, random(&*identity.entropy)));
        let (session, cookie) = identity.new_session(user, visit, now, false)?;
        let mut audit =
            identity.session_audit("admin_recovery.complete", session.id, user, visit, now);
        audit.resource = user.to_string();
        audit.after = Some(json!({ "password_sign_in": true, "second_factor": false }));
        let rows = RecoveryRows {
            lookup: parsed.lookup().to_owned(),
            user: NewUser {
                id: user,
                email: stored.email,
                display_name,
                password_hash: Some(hash),
            },
            grant: GrantId::new(now, random(&*identity.entropy)),
            session,
            login: identity.login(visit, Some(user), "recovery", true, now),
            audit,
        };
        if !self.store.recover_administrator(rows).await? {
            return Err(refused());
        }
        self.changes.access_changed();
        tracing::info!(event = "admin_recovery.completed", user = %user, request = %visit.request);
        let session = identity.authenticate(cookie.expose(), visit).await?;
        Ok(SignedIn { cookie, session })
    }
}
