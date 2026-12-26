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
    Actor, AuditEntry, Caller, Factor, Identity, NewSession, PasskeyAnswer, Refusal, SessionRecord,
    Visit, crypto, members::without_second_factor, random, storage,
};

pub(super) const IDLE: Duration = Duration::from_secs(3600);
const ABSOLUTE: Duration = Duration::from_secs(12 * 3600);
/// `last_seen_at` is written at most this often.
pub(super) const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// How old the last check of password or second factor may be for a sensitive action.
pub const RECENT: Duration = Duration::from_secs(600);
const MAX_USER_AGENT: usize = 256;

#[derive(Clone, Debug)]
pub struct User {
    pub id: UserId,
    pub email: String,
    pub display_name: String,
}

/// Why a session does not have all the rights of its user yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondFactorNeed {
    /// The user has none, and some of the rights need one.
    Enroll,
    /// The user has one, and did not show it in this session. Nothing is allowed until then.
    Verify,
}

/// A valid session at the time of one request.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: SessionId,
    pub user: User,
    pub caller: Caller,
    pub verified_at: Timestamp,
    pub second_factor: Option<SecondFactorNeed>,
    csrf_token: Arc<Secret<String>>,
    csrf_verifier: Vec<u8>,
}

impl Session {
    /// For the client that already holds the session cookie.
    pub fn csrf_token(&self) -> &str {
        self.csrf_token.expose()
    }

    /// Refuses a session whose user has not shown the second factor yet.
    pub(crate) fn is_complete(&self) -> Result<(), Refusal> {
        match self.second_factor {
            Some(SecondFactorNeed::Verify) => Err(Refusal::VerificationRequired),
            _ => Ok(()),
        }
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

pub(super) fn sha256<T: AsRef<[u8]>>(parts: &[T]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part.as_ref());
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

pub(super) fn limited(wait: Duration) -> DomainError {
    DomainError::with_retry_after(ErrorCode::RateLimited, wait)
}

/// Whether the browser of this session is the user's own, as far as sign-in can tell. A session that
/// still waits for the second factor proves only the first one.
const fn is_proven(record: &SessionRecord) -> bool {
    record.second_factor || !record.user.second_factor
}

pub(super) fn hashing(error: PasswordError) -> DomainError {
    tracing::error!(event = "password.failed", %error);
    ErrorCode::Internal.into()
}

impl Identity {
    /// Signs in somebody who has no second factor.
    pub async fn sign_in(
        &self,
        email: &str,
        password: Secret<String>,
        cookie: Option<&str>,
        visit: &Visit,
    ) -> Result<SignedIn, DomainError> {
        self.sign_in_with_factor(email, password, None, cookie, visit)
            .await
    }

    /// Every refusal but the throttle looks the same and takes the same work, so nobody learns that a
    /// password was right and only the second factor is missing. `cookie` is what the browser had before,
    /// valid or not: it proves an earlier sign-in from there.
    pub async fn sign_in_with_factor(
        &self,
        email: &str,
        password: Secret<String>,
        factor: Option<Factor>,
        cookie: Option<&str>,
        visit: &Visit,
    ) -> Result<SignedIn, DomainError> {
        let now = self.clock.now();
        // Something that is not an address has no user, but goes the same way.
        let email = email.trim().parse().map_or_else(
            |_| String::new(),
            |address: EmailAddress| address.as_str().to_ascii_lowercase(),
        );
        let login = self.store.user_by_email(&email).await.map_err(storage)?;
        let known_user = login.as_ref().map(|login| login.user.id);
        let previous = match cookie {
            Some(cookie) => self.stored(cookie).await?.map(|(record, _)| record),
            None => None,
        };
        let known = previous
            .as_ref()
            .filter(|record| known_user == Some(record.user.id) && is_proven(record));
        let is_known = known.is_some();
        let attempt = match known {
            Some(record) => self.throttle.known_browser(record.id, record.user.id, now),
            None => self.throttle.unknown_browser(&email, visit.source, now),
        };
        let attempt = attempt.map_err(limited)?;

        let stored = login.as_ref().and_then(|l| l.user.password_hash.clone());
        let again = Secret::new(password.expose().clone());
        let verdict = self.passwords.verify(password, stored).await;
        let verdict = verdict.map_err(hashing)?;
        let accepted = match (login, verdict) {
            (Some(login), Verdict::Accepted { rehash_due })
                if !login.user.disabled && login.password_sign_in =>
            {
                Some((login, rehash_due))
            }
            _ => None,
        };
        let Some((login, rehash_due)) = accepted else {
            return Err(self.refuse(visit, known_user, "password", now).await?);
        };
        let user = login.user.id;
        let has_factor = login.user.second_factor;
        let mut guess = None;
        let mut factor_used = None;
        if has_factor {
            // A browser that signed in before has its own limit, so guesses of others never stop it.
            let mut may_guess = true;
            if !is_known && matches!(factor, Some(Factor::Code(_))) {
                // Too many guesses get the same answer as a wrong one.
                guess = self.throttle.factor(user, now).ok();
                may_guess = guess.is_some();
            }
            if let Some(factor) = factor.filter(|_| may_guess) {
                factor_used = self.check_factor(&login, factor, now).await?;
            }
            if factor_used.is_none() {
                return Err(self.refuse(visit, known_user, "password", now).await?);
            }
        }
        let rehashed = if rehash_due {
            Some(self.passwords.hash(again).await.map_err(hashing)?)
        } else {
            None
        };

        let (session, cookie) = self.new_session(user, visit, now, has_factor)?;
        let id = session.id;
        let audit = self.session_audit("session.create", id, user, visit, now);
        let login = self.login(visit, Some(user), "password", true, now);
        let replaces = previous.filter(|p| p.revoked_at.is_none()).map(|p| p.id);
        let created =
            self.store
                .create_session(session, replaces, rehashed, factor_used, login, audit);
        if !created.await.map_err(storage)? {
            return Err(self.refuse(visit, known_user, "password", now).await?);
        }
        attempt.succeeded();
        if let Some(guess) = guess {
            guess.succeeded();
        }
        tracing::info!(event = "session.created", session = %id, request = %visit.request);
        let session = self.authenticate(cookie.expose(), visit).await?;
        Ok(SignedIn { cookie, session })
    }

    /// Records a failed sign-in. Returns the one answer that all of them get.
    async fn refuse(
        &self,
        visit: &Visit,
        user: Option<UserId>,
        method: &'static str,
        now: Timestamp,
    ) -> Result<DomainError, DomainError> {
        let login = self.login(visit, user, method, false, now);
        self.store.record_login(login).await.map_err(storage)?;
        tracing::warn!(event = "session.refused", request = %visit.request);
        Ok(refused())
    }

    /// Signs in with a passkey alone. It counts as two factors: the device, and the finger or PIN that
    /// unlocks it.
    pub async fn sign_in_with_passkey(
        &self,
        answer: PasskeyAnswer,
        cookie: Option<&str>,
        visit: &Visit,
    ) -> Result<SignedIn, DomainError> {
        let now = self.clock.now();
        let replaces = self.live_session(cookie).await?;
        let attempt = match replaces {
            Some(session) => self.throttle.session(session, now),
            None => self.throttle.source(visit.source, now),
        };
        let attempt = attempt.map_err(limited)?;
        let checked = self.check_passkey(answer, now).await?;
        let (user, used) = match checked {
            Some((login, used)) if !login.user.disabled => (login.user.id, used),
            other => {
                let user = other.map(|(login, _)| login.user.id);
                return Err(self.refuse(visit, user, "passkey", now).await?);
            }
        };
        let (session, session_cookie) = self.new_session(user, visit, now, true)?;
        let id = session.id;
        let audit = self.session_audit("session.create", id, user, visit, now);
        let login = self.login(visit, Some(user), "passkey", true, now);
        let created = self
            .store
            .create_session(session, replaces, None, Some(used), login, audit);
        if !created.await.map_err(storage)? {
            return Err(self.refuse(visit, Some(user), "passkey", now).await?);
        }
        attempt.succeeded();
        tracing::info!(event = "session.created", session = %id, request = %visit.request);
        let session = self.authenticate(session_cookie.expose(), visit).await?;
        Ok(SignedIn {
            cookie: session_cookie,
            session,
        })
    }

    /// The session of a cookie, if it is genuine and was not revoked.
    pub(super) async fn live_session(
        &self,
        cookie: Option<&str>,
    ) -> Result<Option<SessionId>, DomainError> {
        let Some(cookie) = cookie else {
            return Ok(None);
        };
        let stored = self.stored(cookie).await?;
        let live = stored.filter(|(record, _)| record.revoked_at.is_none());
        Ok(live.map(|(record, _)| record.id))
    }

    pub(super) fn new_session(
        &self,
        user: UserId,
        visit: &Visit,
        now: Timestamp,
        second_factor: bool,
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
            second_factor,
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
            // Nothing can be written while the data moves, and the dashboard has to show that.
            if let Err(error) = touched {
                tracing::warn!(event = "session.not_touched", %error);
            }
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
        let (grants, second_factor) = if record.user.second_factor {
            match record.second_factor {
                true => (record.grants, None),
                false => (Vec::new(), Some(SecondFactorNeed::Verify)),
            }
        } else {
            let all = record.grants.len();
            let grants = without_second_factor(record.grants, &record.required);
            let is_missing = record.required.instance || grants.len() < all;
            (grants, is_missing.then_some(SecondFactorNeed::Enroll))
        };
        let mut caller = Caller::new(
            Principal::User(record.user.id),
            grants.into(),
            visit.request,
            visit.source,
            now,
        );
        // The password alone is no verification for somebody with a second factor.
        let is_verified = second_factor != Some(SecondFactorNeed::Verify);
        caller.verified_at = is_verified.then_some(record.verified_at);
        let session = Session {
            id: record.id,
            user: User {
                id: record.user.id,
                email: record.user.email,
                display_name: record.user.display_name,
            },
            caller,
            verified_at: record.verified_at,
            second_factor,
            csrf_token: Arc::new(csrf_token),
            csrf_verifier: record.csrf_verifier,
        };
        Ok((session, record.last_seen_at))
    }

    /// Confirms who is there, for sensitive actions. Somebody with a second factor must show it; the
    /// password is then optional. Whatever is given must be right.
    pub async fn verify(
        &self,
        session: &Session,
        password: Option<Secret<String>>,
        factor: Option<Factor>,
        visit: &Visit,
    ) -> Result<(), DomainError> {
        let now = self.clock.now();
        let user = session.user.id;
        let mut attempts = Vec::with_capacity(2);
        if session.is_complete().is_ok() {
            attempts.push(self.throttle.known_browser(session.id, user, now));
        } else {
            // Whoever is here passed only the first factor, and can come back in as many sessions as they
            // like.
            attempts.push(self.throttle.session(session.id, now));
            if matches!(factor, Some(Factor::Code(_))) {
                attempts.push(self.throttle.factor(user, now));
            }
        }
        let attempts: Result<Vec<_>, _> = attempts.into_iter().collect();
        let attempts = attempts.map_err(limited)?;
        let login = self.store.user_by_email(&session.user.email).await;
        let login = login.map_err(storage)?.ok_or_else(refused)?;
        let mut is_right = password.is_some() || login.user.second_factor;
        if let Some(password) = password {
            let stored = login.user.password_hash.clone();
            let verdict = self.passwords.verify(password, stored).await;
            is_right &= verdict.map_err(hashing)? != Verdict::Rejected;
        }
        let mut used = None;
        if login.user.second_factor {
            if let Some(factor) = factor {
                used = self.check_factor(&login, factor, now).await?;
            }
            is_right &= used.is_some();
        }
        if is_right {
            let login = self.login(visit, Some(user), "verify", true, now);
            let audit = self.session_audit("session.verify", session.id, user, visit, now);
            let marked = self.store.mark_verified(session.id, used, login, audit);
            is_right = marked.await.map_err(storage)?;
        }
        if !is_right {
            return Err(self.refuse(visit, Some(user), "verify", now).await?);
        }
        for attempt in attempts {
            attempt.succeeded();
        }
        Ok(())
    }

    /// The current password, when somebody sets a new one.
    pub(super) async fn confirm_password(
        &self,
        session: &Session,
        password: Secret<String>,
        stored: Option<String>,
    ) -> Result<(), DomainError> {
        let attempt = self
            .throttle
            .known_browser(session.id, session.user.id, self.clock.now())
            .map_err(limited)?;
        let verdict = self.passwords.verify(password, stored).await;
        if verdict.map_err(hashing)? == Verdict::Rejected {
            return Err(refused());
        }
        attempt.succeeded();
        Ok(())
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
