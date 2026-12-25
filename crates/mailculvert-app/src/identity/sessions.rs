//! Password sign-in and sessions.
//!
//! The cookie holds `<session id>.<token>`. The store has only a verifier of the token. The CSRF token
//! is derived from the session token, so it can be shown again without being stored.

use std::{sync::Arc, time::Duration};

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest};
use mailculvert_crypto::{ParsedToken, PasswordError, Secret, TokenKind, Verdict};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{SessionId, UserId},
    permission::{Principal, Scope},
    submission::EmailAddress,
    time::Timestamp,
};

use super::{
    Actor, AuditEntry, Caller, Identity, NewSession, SessionRecord, Visit, crypto, random, storage,
};

const IDLE: Duration = Duration::from_secs(3600);
const ABSOLUTE: Duration = Duration::from_secs(12 * 3600);
/// `last_seen_at` is written at most this often.
const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// How old the last password check may be for a sensitive action.
pub const RECENT: Duration = Duration::from_secs(600);
const MAX_USER_AGENT: usize = 256;

#[derive(Clone, Debug)]
pub struct User {
    pub id: UserId,
    pub email: String,
    pub display_name: String,
}

/// A valid session at the time of one request.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: SessionId,
    pub user: User,
    pub caller: Caller,
    pub verified_at: Timestamp,
    csrf_token: Arc<Secret<String>>,
    csrf_verifier: Vec<u8>,
}

impl Session {
    /// For the client that already holds the session cookie.
    pub fn csrf_token(&self) -> &str {
        self.csrf_token.expose()
    }

    pub fn accepts_csrf_token(&self, token: &str) -> bool {
        verify_slices_are_equal(&sha256(&[token]), &self.csrf_verifier).is_ok()
    }
}

#[derive(Debug)]
pub struct SignedIn {
    /// The value for the cookie. Not stored anywhere.
    pub cookie: Secret<String>,
    pub session: Session,
}

fn sha256(parts: &[&str]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part.as_bytes());
    }
    let mut bytes = [0; 32];
    bytes.copy_from_slice(context.finish().as_ref());
    bytes
}

/// The token has 160 random bits, so its hash cannot be guessed either.
fn csrf_token(token: &str) -> Secret<String> {
    let hash = sha256(&["mailculvert csrf token\0", token]);
    Secret::new(hash.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn refused() -> DomainError {
    ErrorCode::AuthenticationFailed.into()
}

pub(super) fn hashing(error: PasswordError) -> DomainError {
    tracing::error!(event = "password.failed", %error);
    ErrorCode::Internal.into()
}

impl Identity {
    /// Every refusal but the throttle looks the same and takes the same work. `cookie` is what the
    /// browser had before, valid or not: it proves an earlier sign-in from there.
    pub async fn sign_in(
        &self,
        email: &str,
        password: Secret<String>,
        cookie: Option<&str>,
        visit: &Visit,
    ) -> Result<SignedIn, DomainError> {
        let now = self.clock.now();
        // Something that is not an address has no user, but goes the same way.
        let email = email.trim().parse().map_or_else(
            |_| String::new(),
            |address: EmailAddress| address.as_str().to_ascii_lowercase(),
        );
        let user = self.store.user_by_email(&email).await.map_err(storage)?;
        let previous = match cookie {
            Some(cookie) => self.stored(cookie).await?.map(|(record, _)| record),
            None => None,
        };
        let known = previous
            .as_ref()
            .filter(|record| user.as_ref().is_some_and(|user| user.id == record.user.id));
        let attempt = match known {
            Some(record) => self.throttle.known_browser(record.id, now),
            None => self.throttle.unknown_browser(&email, visit.source, now),
        };
        let attempt =
            attempt.map_err(|wait| DomainError::with_retry_after(ErrorCode::RateLimited, wait))?;

        let stored = user.as_ref().and_then(|user| user.password_hash.clone());
        let again = Secret::new(password.expose().clone());
        let verdict = self.passwords.verify(password, stored).await;
        let verdict = verdict.map_err(hashing)?;
        let (user, rehash_due) = match (user, verdict) {
            (Some(user), Verdict::Accepted { rehash_due }) if !user.disabled => (user, rehash_due),
            (user, _) => {
                let login = self.login(visit, user.map(|u| u.id), "password", false, now);
                self.store.record_login(login).await.map_err(storage)?;
                tracing::warn!(event = "session.refused", request = %visit.request);
                return Err(refused());
            }
        };
        attempt.succeeded();
        let rehashed = if rehash_due {
            Some(self.passwords.hash(again).await.map_err(hashing)?)
        } else {
            None
        };

        let (session, cookie) = self.new_session(user.id, visit, now)?;
        let id = session.id;
        let audit = self.session_audit("session.create", id, user.id, visit, now);
        let login = self.login(visit, Some(user.id), "password", true, now);
        let replaces = previous.filter(|p| p.revoked_at.is_none()).map(|p| p.id);
        self.store
            .create_session(session, replaces, rehashed, login, audit)
            .await
            .map_err(storage)?;
        tracing::info!(event = "session.created", session = %id, request = %visit.request);
        let session = self.authenticate(cookie.expose(), visit).await?;
        Ok(SignedIn { cookie, session })
    }

    pub(super) fn new_session(
        &self,
        user: UserId,
        visit: &Visit,
        now: Timestamp,
    ) -> Result<(NewSession, Secret<String>), DomainError> {
        let issued = self
            .keyring
            .issue_token(TokenKind::Session)
            .map_err(crypto)?;
        let id = SessionId::new(now, random(&*self.entropy));
        let token = issued.token.expose();
        let user_agent = visit.user_agent.chars().filter(|c| !c.is_control());
        let session = NewSession {
            id,
            user,
            verifier: issued.verifier,
            csrf_verifier: sha256(&[csrf_token(token).expose()]),
            created_at: now,
            expires_at: now.plus(ABSOLUTE),
            source: visit.source,
            user_agent: user_agent.take(MAX_USER_AGENT).collect(),
        };
        Ok((session, Secret::new(format!("{id}.{token}"))))
    }

    /// The row for a cookie whose token is genuine, whatever state the session is in.
    async fn stored(
        &self,
        cookie: &str,
    ) -> Result<Option<(SessionRecord, Secret<String>)>, DomainError> {
        let Some((id, token)) = cookie.split_once('.') else {
            return Ok(None);
        };
        let (Ok(id), Some(parsed)) = (id.parse(), ParsedToken::parse(token)) else {
            return Ok(None);
        };
        let record = self.store.session(id).await.map_err(storage)?;
        let genuine = record.filter(|record| {
            parsed.kind() == TokenKind::Session
                && self.keyring.verify_token(&parsed, &record.verifier)
        });
        Ok(genuine.map(|record| (record, csrf_token(token))))
    }

    /// Checks a session cookie and loads the grants as they are now.
    pub async fn authenticate(&self, cookie: &str, visit: &Visit) -> Result<Session, DomainError> {
        let session = self.current(cookie, visit).await?;
        let (session, last_seen_at) = session;
        let now = session.caller.now;
        if now.since(last_seen_at) >= TOUCH_INTERVAL {
            let touched = self.store.touch_session(session.id, now).await;
            touched.map_err(storage)?;
        }
        Ok(session)
    }

    /// Like [`Identity::authenticate`], but does not count as activity: an open event stream must
    /// not keep an abandoned session alive.
    pub async fn recheck(&self, cookie: &str, visit: &Visit) -> Result<Session, DomainError> {
        Ok(self.current(cookie, visit).await?.0)
    }

    async fn current(
        &self,
        cookie: &str,
        visit: &Visit,
    ) -> Result<(Session, Timestamp), DomainError> {
        let now = self.clock.now();
        let stored = self.stored(cookie).await?;
        let (record, csrf_token) = stored
            .filter(|(record, _)| {
                record.revoked_at.is_none()
                    && now < record.expires_at
                    && now.since(record.last_seen_at) < IDLE
                    && !record.user.disabled
            })
            .ok_or(ErrorCode::AuthenticationRequired)?;
        let mut caller = Caller::new(
            Principal::User(record.user.id),
            record.grants.into(),
            visit.request,
            visit.source,
            now,
        );
        caller.verified_at = Some(record.verified_at);
        let session = Session {
            id: record.id,
            user: User {
                id: record.user.id,
                email: record.user.email,
                display_name: record.user.display_name,
            },
            caller,
            verified_at: record.verified_at,
            csrf_token: Arc::new(csrf_token),
            csrf_verifier: record.csrf_verifier,
        };
        Ok((session, record.last_seen_at))
    }

    /// Confirms the password again, for sensitive actions.
    pub async fn verify(
        &self,
        session: &Session,
        password: Secret<String>,
        visit: &Visit,
    ) -> Result<(), DomainError> {
        let now = self.clock.now();
        let user = session.user.id;
        let attempt = self
            .throttle
            .known_browser(session.id, now)
            .map_err(|wait| DomainError::with_retry_after(ErrorCode::RateLimited, wait))?;
        let record = self.store.user_by_email(&session.user.email).await;
        let stored = record.map_err(storage)?.and_then(|r| r.password_hash);
        let verdict = self.passwords.verify(password, stored).await;
        if verdict.map_err(hashing)? == Verdict::Rejected {
            let login = self.login(visit, Some(user), "verify", false, now);
            self.store.record_login(login).await.map_err(storage)?;
            return Err(refused());
        }
        attempt.succeeded();
        let login = self.login(visit, Some(user), "verify", true, now);
        let audit = self.session_audit("session.verify", session.id, user, visit, now);
        self.store
            .mark_verified(session.id, login, audit)
            .await
            .map_err(storage)
    }

    pub async fn sign_out(&self, session: &Session, visit: &Visit) -> Result<(), DomainError> {
        let now = self.clock.now();
        let audit = self.session_audit("session.revoke", session.id, session.user.id, visit, now);
        self.store
            .revoke_session(session.id, audit)
            .await
            .map_err(storage)?;
        tracing::info!(event = "session.revoked", session = %session.id, request = %visit.request);
        Ok(())
    }

    pub(super) fn session_audit(
        &self,
        action: &'static str,
        session: SessionId,
        user: UserId,
        visit: &Visit,
        at: Timestamp,
    ) -> AuditEntry {
        AuditEntry {
            id: mailculvert_domain::id::AuditId::new(at, random(&*self.entropy)),
            at,
            actor: Actor::Principal(Principal::User(user)),
            scope: Scope::Instance,
            action,
            resource: session.to_string(),
            before: None,
            after: None,
            source: Some(visit.source),
            request: Some(visit.request),
        }
    }
}
