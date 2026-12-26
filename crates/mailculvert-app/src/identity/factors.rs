//! Second factors: codes from an authenticator app (RFC 6238), passkeys, and recovery codes.

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{EventId, PasskeyId, SessionId, UserId},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use totp_rs::{Algorithm, Builder, Totp};
use webauthn_rs::prelude::{
    CreationChallengeResponse, DiscoverableAuthentication, DiscoverableKey, Passkey,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, Webauthn,
    WebauthnBuilder,
};

use super::{
    Directory, FieldError, Identity, LoginRecord, RECENT, Refusal, Session, UsedChallenge, crypto,
    directory::{Factors, NewPasskey, OpenSession, PastLogin},
    random,
    sessions::sha256,
    storage,
};
use crate::admin::parse_name;

const RECOVERY_CODES: usize = 10;
const ENROLL_TOTP: &str = "totp_enrollment";
const ENROLL_PASSKEY: &str = "passkey_enrollment";
const USE_PASSKEY: &str = "passkey_use";

/// What somebody offers besides a password.
#[derive(Debug)]
pub enum Factor {
    /// From the authenticator app, or a recovery code.
    Code(Secret<String>),
    Passkey(PasskeyAnswer),
}

/// What the browser returns for a challenge.
#[derive(Clone, Debug)]
pub struct PasskeyAnswer {
    pub challenge: String,
    /// `PublicKeyCredential` of WebAuthn, as JSON.
    pub credential: Value,
}

/// A factor that was right. The transaction that relies on it uses it up, and fails if somebody else did
/// so before.
#[derive(Clone, Debug)]
pub enum FactorUse {
    Totp {
        step: i64,
    },
    RecoveryCode {
        verifier: [u8; 32],
    },
    Passkey {
        challenge: UsedChallenge,
        id: PasskeyId,
        /// The public key with its new counter.
        document: String,
    },
}

/// A stored passkey. `document` is the public key and its counter, as webauthn-rs writes them.
#[derive(Clone, Debug)]
pub struct StoredPasskey {
    pub id: PasskeyId,
    pub document: String,
}

/// For `navigator.credentials`.
#[derive(Debug)]
pub struct PasskeyChallenge {
    pub challenge: String,
    pub options: Value,
}

/// Shown once, while the authenticator app is set up.
#[derive(Debug)]
pub struct TotpEnrollment {
    pub challenge: String,
    /// In base32.
    pub secret: Secret<String>,
    /// `otpauth://`, for a QR code.
    pub url: Secret<String>,
}

/// The state of an enrollment names its user, so nobody can finish it for somebody else.
#[derive(Serialize, Deserialize)]
struct ForUser<T> {
    user: UserId,
    state: T,
}

pub(super) fn webauthn(origin: &Url) -> Option<Webauthn> {
    let domain = origin.domain()?.to_owned();
    let builder = WebauthnBuilder::new(&domain, origin).ok()?;
    builder.rp_name("Mailculvert").build().ok()
}

/// The hash by which a passkey is found: its own identifier can be longer than an index allows.
fn credential_hash(id: &[u8]) -> String {
    super::challenge::hex(&sha256(&[id]))
}

fn authenticator(secret: &[u8], email: &str) -> Result<Totp, DomainError> {
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(totp_rs::Secret::new(secret.into()))
        // A colon separates the parts of the label.
        .with_account_name(email.replace(':', "_"))
        .with_issuer(Some("Mailculvert"))
        .build();
    totp.map_err(|_| internal("totp.invalid"))
}

fn internal(event: &'static str) -> DomainError {
    tracing::error!(event);
    ErrorCode::Internal.into()
}

/// The step that the code belongs to. The code before and after the current one also count.
fn totp_step(
    secret: &[u8],
    email: &str,
    code: &str,
    now: Timestamp,
) -> Result<Option<i64>, DomainError> {
    let seconds = u64::try_from(now.as_micros() / 1_000_000).unwrap_or(0);
    let step = authenticator(secret, email)?.check(code, seconds);
    Ok(step.and_then(|step| i64::try_from(step).ok()))
}

fn wrong_code() -> Refusal {
    Refusal::Invalid(vec![FieldError::new(
        "code",
        "invalid",
        "The code is wrong or was used. Try the next one.",
    )])
}

fn wrong_passkey() -> Refusal {
    Refusal::Invalid(vec![FieldError::new(
        "credential",
        "invalid",
        "The passkey was not accepted. Start again.",
    )])
}

const NO_PASSKEYS: Refusal = Refusal::Blocked(
    "Passkeys need a public address with a name. Set public_url on the server first.",
);

impl Identity {
    /// What a passkey signs. It names nobody, so it says nothing about who exists.
    pub fn passkey_challenge(&self) -> Result<PasskeyChallenge, Refusal> {
        let webauthn = self.webauthn.as_ref().ok_or(NO_PASSKEYS)?;
        let started = webauthn.start_discoverable_authentication();
        let (mut options, state) = started.map_err(|_| internal("passkey.no_challenge"))?;
        // That would make the browser wait for its autofill. The dashboard decides about it.
        options.mediation = None;
        let (_, challenge) = self.seal_challenge(USE_PASSKEY, state, self.clock.now())?;
        let options = serde_json::to_value(options);
        Ok(PasskeyChallenge {
            challenge,
            options: options.map_err(|_| internal("passkey.no_challenge"))?,
        })
    }

    /// `None` for whatever is wrong with it: origin, signature, challenge, counter, user.
    pub(super) async fn check_passkey(
        &self,
        answer: PasskeyAnswer,
        now: Timestamp,
    ) -> Result<Option<(LoginRecord, FactorUse)>, DomainError> {
        let Some(webauthn) = &self.webauthn else {
            return Ok(None);
        };
        let opened = self.open_challenge(USE_PASSKEY, &answer.challenge, now);
        let response = serde_json::from_value::<PublicKeyCredential>(answer.credential);
        let (Some((challenge, state)), Ok(response)) = (opened, response) else {
            return Ok(None);
        };
        let state: DiscoverableAuthentication = state;
        let hash = credential_hash(response.get_credential_id());
        let Some((login, stored)) = self.store.passkey(&hash).await.map_err(storage)? else {
            return Ok(None);
        };
        let mut passkey: Passkey = serde_json::from_str(&stored.document)
            .map_err(|_| internal("passkey.document_damaged"))?;
        let named = webauthn.identify_discoverable_authentication(&response);
        let is_owner = named.is_ok_and(|(user, _)| user == handle(login.user.id));
        let key = DiscoverableKey::from(&passkey);
        let result = webauthn.finish_discoverable_authentication_v2(&response, state, &key);
        let result = match result {
            Ok(result) if is_owner && result.user_verified() => result,
            _ => return Ok(None),
        };
        passkey.update_credential(&result);
        let document = serde_json::to_string(&passkey);
        let used = FactorUse::Passkey {
            challenge,
            id: stored.id,
            document: document.map_err(|_| internal("passkey.document_damaged"))?,
        };
        Ok(Some((login, used)))
    }

    /// `None` when the factor is wrong or somebody else's. A recovery code is compared only when it is
    /// used up.
    pub(super) async fn check_factor(
        &self,
        login: &LoginRecord,
        factor: Factor,
        now: Timestamp,
    ) -> Result<Option<FactorUse>, DomainError> {
        let user = &login.user;
        let code = match factor {
            Factor::Passkey(answer) => {
                let checked = self.check_passkey(answer, now).await?;
                let own = checked.filter(|(owner, _)| owner.user.id == user.id);
                return Ok(own.map(|(_, used)| used));
            }
            Factor::Code(code) => code,
        };
        if let Some(verifier) = self.keyring.recovery_code_verifier(user.id, code.expose()) {
            return Ok(Some(FactorUse::RecoveryCode { verifier }));
        }
        let Some(secret) = &login.totp else {
            return Ok(None);
        };
        let step = totp_step(secret.expose(), &user.email, code.expose(), now)?;
        Ok(step.map(|step| FactorUse::Totp { step }))
    }
}

/// The user as WebAuthn knows them.
const fn handle(user: UserId) -> Uuid {
    Uuid::from_u128(user.bits())
}

/// Recovery codes in clear text, for the one answer that shows them, and what is stored.
type NewCodes = (Vec<Secret<String>>, Vec<[u8; 32]>);

impl Directory {
    pub async fn factors(&self, session: &Session) -> Result<Factors, Refusal> {
        session.is_complete()?;
        Ok(self.store.factors(session.user.id).await?)
    }

    fn new_codes(&self, user: UserId) -> Result<NewCodes, DomainError> {
        let codes = (0..RECOVERY_CODES).map(|_| self.identity.keyring.issue_recovery_code(user));
        let codes: Result<Vec<_>, _> = codes.collect();
        Ok(codes.map_err(crypto)?.into_iter().unzip())
    }

    /// The first second factor brings recovery codes with it.
    async fn first_codes(&self, user: UserId) -> Result<Option<NewCodes>, Refusal> {
        let factors = self.store.factors(user).await?;
        let has_one = factors.totp || !factors.passkeys.is_empty();
        Ok((!has_one).then(|| self.new_codes(user)).transpose()?)
    }

    /// Nothing is stored until [`Directory::confirm_totp`].
    pub fn enroll_totp(&self, session: &Session) -> Result<TotpEnrollment, Refusal> {
        session.caller.verified_within(RECENT)?;
        let identity = &self.identity;
        let secret = Secret::new(random::<20>(&*identity.entropy).to_vec());
        let totp = authenticator(secret.expose(), &session.user.email)?;
        let state = ForUser {
            user: session.user.id,
            state: secret.expose().clone(),
        };
        let (_, challenge) = identity.seal_challenge(ENROLL_TOTP, state, session.caller.now())?;
        Ok(TotpEnrollment {
            challenge,
            secret: Secret::new(totp.secret().to_base32()),
            url: Secret::new(totp.to_url().map_err(|_| internal("totp.invalid"))?),
        })
    }

    /// Replaces an earlier authenticator app. Returns recovery codes for the first second factor.
    pub async fn confirm_totp(
        &self,
        session: &Session,
        challenge: &str,
        code: Secret<String>,
    ) -> Result<Option<Vec<Secret<String>>>, Refusal> {
        session.caller.verified_within(RECENT)?;
        let (user, now) = (&session.user, session.caller.now());
        let opened = self
            .identity
            .open_challenge::<ForUser<Vec<u8>>>(ENROLL_TOTP, challenge, now)
            .filter(|(_, enrollment)| enrollment.user == user.id);
        let (used, enrollment) = opened.ok_or_else(wrong_code)?;
        let secret = Secret::new(enrollment.state);
        let step = totp_step(secret.expose(), &user.email, code.expose(), now)?;
        let step = step.ok_or_else(wrong_code)?;
        let codes = self.first_codes(user.id).await?;
        let (codes, verifiers) = codes.map_or((None, None), |(c, v)| (Some(c), Some(v)));
        let audit = self.own_audit(session, "totp.enroll", user.id.to_string());
        let stored = self
            .store
            .set_totp(user.id, session.id, (secret, step), used, verifiers, audit)
            .await?;
        if !stored {
            return Err(wrong_code());
        }
        self.changes.access_changed();
        Ok(codes)
    }

    pub async fn remove_totp(&self, session: &Session) -> Result<(), Refusal> {
        session.caller.verified_within(RECENT)?;
        let audit = self.own_audit(session, "totp.remove", session.user.id.to_string());
        self.store.remove_totp(session.user.id, audit).await?;
        self.changes.access_changed();
        Ok(())
    }

    /// A new set. The codes of the old one stop working.
    pub async fn renew_recovery_codes(
        &self,
        session: &Session,
    ) -> Result<Vec<Secret<String>>, Refusal> {
        session.caller.verified_within(RECENT)?;
        let user = session.user.id;
        let factors = self.store.factors(user).await?;
        if !factors.totp && factors.passkeys.is_empty() {
            return Err(Refusal::Blocked("Set up a second factor first."));
        }
        let (codes, verifiers) = self.new_codes(user)?;
        let audit = self.own_audit(session, "recovery_codes.renew", user.to_string());
        self.store
            .replace_recovery_codes(user, verifiers, audit)
            .await?;
        Ok(codes)
    }

    pub async fn enroll_passkey(&self, session: &Session) -> Result<PasskeyChallenge, Refusal> {
        session.caller.verified_within(RECENT)?;
        let webauthn = self.identity.webauthn.as_ref().ok_or(NO_PASSKEYS)?;
        let user = &session.user;
        let known = self.store.passkeys(user.id).await?;
        let known = known.iter().filter_map(|stored| {
            let passkey = serde_json::from_str::<Passkey>(&stored.document).ok()?;
            Some(passkey.cred_id().clone())
        });
        let started = webauthn.start_passkey_registration(
            handle(user.id),
            &user.email,
            &user.display_name,
            Some(known.collect()),
        );
        let (mut options, state) = started.map_err(|_| internal("passkey.no_challenge"))?;
        require_discoverable(&mut options)?;
        let state = ForUser {
            user: user.id,
            state,
        };
        let now = session.caller.now();
        let (_, challenge) = self.identity.seal_challenge(ENROLL_PASSKEY, state, now)?;
        let options = serde_json::to_value(options);
        Ok(PasskeyChallenge {
            challenge,
            options: options.map_err(|_| internal("passkey.no_challenge"))?,
        })
    }

    /// Returns recovery codes for the first second factor.
    pub async fn confirm_passkey(
        &self,
        session: &Session,
        name: String,
        answer: PasskeyAnswer,
    ) -> Result<(PasskeyId, Option<Vec<Secret<String>>>), Refusal> {
        session.caller.verified_within(RECENT)?;
        let webauthn = self.identity.webauthn.as_ref().ok_or(NO_PASSKEYS)?;
        let mut errors = Vec::new();
        let Some(name) = parse_name(name, &mut errors) else {
            return Err(Refusal::Invalid(errors));
        };
        let (user, now) = (session.user.id, session.caller.now());
        let opened = self
            .identity
            .open_challenge::<ForUser<PasskeyRegistration>>(ENROLL_PASSKEY, &answer.challenge, now)
            .filter(|(_, enrollment)| enrollment.user == user);
        let response = serde_json::from_value::<RegisterPublicKeyCredential>(answer.credential);
        let (Some((challenge, enrollment)), Ok(response)) = (opened, response) else {
            return Err(wrong_passkey());
        };
        let passkey = webauthn
            .finish_passkey_registration(&response, &enrollment.state)
            .map_err(|_| wrong_passkey())?;
        let codes = self.first_codes(user).await?;
        let (codes, verifiers) = codes.map_or((None, None), |(c, v)| (Some(c), Some(v)));
        let id = PasskeyId::new(now, random(&*self.identity.entropy));
        let mut audit = self.own_audit(session, "passkey.enroll", id.to_string());
        audit.after = Some(json!({ "name": name }));
        let document = serde_json::to_string(&passkey);
        let new = NewPasskey {
            id,
            user,
            name,
            credential_hash: credential_hash(passkey.cred_id()),
            document: document.map_err(|_| internal("passkey.document_damaged"))?,
            created_at: now,
        };
        let stored = self
            .store
            .add_passkey(new, session.id, challenge, verifiers, audit)
            .await?;
        if !stored {
            return Err(wrong_passkey());
        }
        self.changes.access_changed();
        Ok((id, codes))
    }

    pub async fn remove_passkey(&self, session: &Session, id: PasskeyId) -> Result<(), Refusal> {
        session.caller.verified_within(RECENT)?;
        let audit = self.own_audit(session, "passkey.remove", id.to_string());
        self.store
            .remove_passkey(session.user.id, id, audit)
            .await?;
        self.changes.access_changed();
        Ok(())
    }

    /// Ends every other session. `current` is needed unless the user never had a password.
    pub async fn change_password(
        &self,
        session: &Session,
        current: Option<Secret<String>>,
        new: Secret<String>,
    ) -> Result<(), Refusal> {
        session.caller.verified_within(RECENT)?;
        let mut errors = Vec::new();
        super::setup::check_password("new_password", &new, &mut errors);
        if !errors.is_empty() {
            return Err(Refusal::Invalid(errors));
        }
        let identity = &self.identity;
        let login = identity.store.user_by_email(&session.user.email).await?;
        let stored = login.and_then(|login| login.user.password_hash);
        if stored.is_some() {
            let given = current.unwrap_or_else(|| Secret::new(String::new()));
            identity.confirm_password(session, given, stored).await?;
        }
        let hash = identity.passwords.hash(new).await;
        let hash = hash.map_err(super::sessions::hashing)?;
        let audit = self.own_audit(session, "password.change", session.user.id.to_string());
        self.store
            .change_password(session.user.id, hash, session.id, audit)
            .await?;
        self.changes.access_changed();
        Ok(())
    }

    /// Those that have not ended, newest first.
    pub async fn sessions(&self, session: &Session) -> Result<Vec<OpenSession>, Refusal> {
        session.is_complete()?;
        let now = session.caller.now();
        let idle = self.identity.settings.get().dashboard.idle();
        let seen_after =
            Timestamp::from_micros(now.as_micros() - i64::try_from(idle.as_micros()).unwrap_or(0));
        Ok(self
            .store
            .sessions(session.user.id, now, seen_after)
            .await?)
    }

    /// Sign-ins of the caller, also failed ones, newest first.
    pub async fn history(
        &self,
        session: &Session,
        before: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Result<Vec<PastLogin>, Refusal> {
        session.is_complete()?;
        Ok(self.store.logins(session.user.id, before, limit).await?)
    }

    /// Ends one session of the caller, or all but the current one.
    pub async fn revoke_sessions(
        &self,
        session: &Session,
        which: Option<SessionId>,
    ) -> Result<(), Refusal> {
        session.is_complete()?;
        let (action, resource) = match which {
            Some(id) => ("session.revoke", id.to_string()),
            None => ("session.revoke_others", session.user.id.to_string()),
        };
        let audit = self.own_audit(session, action, resource);
        let ended = self
            .store
            .revoke_sessions(session.user.id, which, session.id, audit);
        for id in ended.await? {
            self.changes.session_ended(id);
        }
        Ok(())
    }
}

/// Without this an authenticator may keep nothing by which it could sign in without a user name.
fn require_discoverable(options: &mut CreationChallengeResponse) -> Result<(), DomainError> {
    let selection = options.public_key.authenticator_selection.as_mut();
    let selection = selection.ok_or_else(|| internal("passkey.no_challenge"))?;
    selection.require_resident_key = true;
    // The type of the other field is not exported by webauthn-rs.
    selection.resident_key = serde_json::from_value(json!("required")).ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B, for SHA-1. The last six of the eight digits.
    #[test]
    fn codes_match_the_published_vectors() {
        let secret = b"12345678901234567890";
        for (seconds, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (20_000_000_000, "353130"),
        ] {
            let now = Timestamp::from_micros(seconds * 1_000_000);
            let step = totp_step(secret, "a@example.com", code, now).unwrap();
            assert_eq!(step, Some(seconds / 30));
            let later = now.plus(std::time::Duration::from_secs(90));
            let step = totp_step(secret, "a@example.com", code, later).unwrap();
            assert_eq!(step, None, "three steps late");
        }
    }
}
