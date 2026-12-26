//! First run: a single-use code from the server's console makes the first administrator.

use std::time::Duration;

use mailculvert_crypto::{ParsedToken, Secret, TokenKind};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{AuditId, GrantId, ProjectId, UserId, WorkspaceId},
    permission::Scope,
    rules::Name,
    submission::EmailAddress,
};
use serde_json::json;

use super::{
    Actor, AuditEntry, FieldError, FirstAdministratorRows, Identity, NewSetupCode, NewUser,
    Refusal, SignedIn, Visit, crypto, random, sessions::hashing, storage,
};

const CODE_LIFETIME: Duration = Duration::from_secs(15 * 60);
const CODE_ATTEMPTS: u32 = 5;
const MIN_PASSWORD: usize = 12;
/// Hashing work grows with the length.
const MAX_PASSWORD: usize = 1024;

/// Deliberately without `Debug`.
pub struct FirstAdministrator {
    pub code: Secret<String>,
    pub email: String,
    pub display_name: String,
    pub password: Secret<String>,
}

pub(super) fn check_name(text: String, errors: &mut Vec<FieldError>) -> Option<Name> {
    let name = Name::try_from(text).ok();
    if name.is_none() {
        errors.push(FieldError::new(
            "display_name",
            "invalid",
            "A name has 1 to 100 characters.",
        ));
    }
    name
}

pub(super) fn check_password(
    path: &'static str,
    password: &Secret<String>,
    errors: &mut Vec<FieldError>,
) {
    if password.expose().chars().count() < MIN_PASSWORD {
        errors.push(FieldError::new(
            path,
            "too_short",
            "Use at least 12 characters.",
        ));
    } else if password.expose().len() > MAX_PASSWORD {
        errors.push(FieldError::new(
            path,
            "too_long",
            "The password is too long.",
        ));
    }
}

impl Identity {
    pub async fn has_administrator(&self) -> Result<bool, DomainError> {
        self.store.has_administrator().await.map_err(storage)
    }

    /// For the console only: whoever holds the code becomes the administrator. Replaces any earlier
    /// code. Fails with `conflict` once an administrator exists.
    pub async fn issue_setup_code(&self) -> Result<Secret<String>, DomainError> {
        if self.has_administrator().await? {
            return Err(ErrorCode::Conflict.into());
        }
        let now = self.clock.now();
        let issued = self
            .keyring
            .issue_token(TokenKind::SetupCode)
            .map_err(crypto)?;
        let audit = AuditEntry {
            id: AuditId::new(now, random(&*self.entropy)),
            at: now,
            actor: Actor::Console,
            scope: Scope::Instance,
            action: "setup_code.create",
            resource: issued.lookup.clone(),
            before: None,
            after: None,
            source: None,
            request: None,
        };
        let code = NewSetupCode {
            id: issued.lookup,
            verifier: issued.verifier,
            created_at: now,
            expires_at: now.plus(CODE_LIFETIME),
        };
        let replaced = self.store.replace_setup_code(code, audit).await;
        replaced.map_err(storage)?;
        Ok(issued.token)
    }

    /// Uses up the code. The new administrator is signed in at once.
    pub async fn create_first_administrator(
        &self,
        request: FirstAdministrator,
        visit: &Visit,
    ) -> Result<SignedIn, Refusal> {
        if self.has_administrator().await? {
            return Err(ErrorCode::Conflict.into());
        }
        // Checked first, so that a typing mistake does not use up an attempt.
        let mut errors = Vec::new();
        let email = request.email.trim().parse::<EmailAddress>();
        if email.is_err() {
            errors.push(FieldError::new(
                "email",
                "invalid",
                "This is not a valid email address.",
            ));
        }
        let display_name = check_name(request.display_name, &mut errors);
        check_password("password", &request.password, &mut errors);
        let (Ok(email), Some(display_name), true) = (email, display_name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };

        let now = self.clock.now();
        let parsed = ParsedToken::parse(request.code.expose().trim());
        let mut code = None;
        if let Some(parsed) = parsed.filter(|parsed| parsed.kind() == TokenKind::SetupCode) {
            let store = &self.store;
            let attempt = store.attempt_setup_code(parsed.lookup(), now, CODE_ATTEMPTS);
            code = attempt
                .await?
                .filter(|stored| self.keyring.verify_token(&parsed, &stored.verifier));
        }
        let Some(code) = code else {
            tracing::warn!(event = "setup.refused", request = %visit.request);
            return Err(Refusal::Invalid(vec![FieldError::new(
                "code",
                "invalid",
                "The setup code is wrong, used or expired. Create a new one on the server.",
            )]));
        };

        let hash = self.passwords.hash(request.password).await;
        let user = UserId::new(now, random(&*self.entropy));
        let workspace = WorkspaceId::new(now, random(&*self.entropy));
        let project = ProjectId::new(now, random(&*self.entropy));
        let (session, cookie) = self.new_session(user, visit, now, false)?;
        let name = |text: &str| Name::try_from(text.to_owned()).map_err(|_| ErrorCode::Internal);
        let mut audit = self.session_audit("setup.complete", session.id, user, visit, now);
        audit.resource = user.to_string();
        audit.after = Some(json!({ "workspace": workspace, "project": project }));
        let created = self
            .store
            .create_first_administrator(FirstAdministratorRows {
                code: code.id,
                user: NewUser {
                    id: user,
                    email: email.as_str().to_ascii_lowercase(),
                    display_name,
                    password_hash: Some(hash.map_err(hashing)?),
                },
                grant: GrantId::new(now, random(&*self.entropy)),
                workspace: (workspace, name("Default")?),
                project: (project, name("Default")?),
                session,
                login: self.login(visit, Some(user), "setup", true, now),
                audit,
            })
            .await?;
        if !created {
            return Err(ErrorCode::Conflict.into());
        }
        tracing::info!(event = "setup.completed", user = %user, request = %visit.request);
        let session = self.authenticate(cookie.expose(), visit).await?;
        Ok(SignedIn { cookie, session })
    }
}
