//! Who is asking, and what they may do (architecture section 9): the first administrator, sign-in,
//! sessions, and the one check that every administrative use case requires as an argument.

mod access;
mod audit;
mod sessions;
mod setup;
mod throttle;

use std::{net::IpAddr, sync::Arc};

use mailculvert_crypto::{CryptoError, Keyring, PasswordError, PasswordHasher, Secret, Verdict};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{EventId, ProjectId, RequestId, SessionId, UserId, WorkspaceId},
    permission::Grant,
    rules::Name,
    state::InvalidTransition,
    time::Timestamp,
};

use crate::ports::{BoxFuture, Clock, Entropy, StoreError};

pub use access::{Caller, Proof, Reach, Right, right};
pub use audit::{Actor, AuditEntry};
pub use sessions::{RECENT, Session, SignedIn, User};
pub use setup::FirstAdministrator;

use throttle::Throttle;

/// Why a use case did not do what was asked. Its text is safe to show and never repeats input.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error(transparent)]
    Error(#[from] DomainError),
    #[error("the request is not valid")]
    Invalid(Vec<FieldError>),
    /// The resource has a newer version than the caller saw.
    #[error("the resource has a newer version")]
    Stale,
    /// The caller must confirm the password again.
    #[error("a recent verification is required")]
    VerificationRequired,
    /// Nothing could send mail any more. The caller may acknowledge that and repeat the request.
    #[error("this is the last enabled account")]
    LastAccount,
    /// The state of the resource does not allow it. The text names states only.
    #[error(transparent)]
    NotPossible(#[from] InvalidTransition),
}

impl From<ErrorCode> for Refusal {
    fn from(code: ErrorCode) -> Self {
        Self::Error(code.into())
    }
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        Self::Error(storage(error))
    }
}

/// The caller learns only that storage failed; the reason is for the operator.
pub(crate) fn storage(error: StoreError) -> DomainError {
    tracing::error!(event = "store.failed", %error);
    error.into()
}

pub(crate) fn crypto(error: CryptoError) -> DomainError {
    tracing::error!(event = "crypto.failed", %error);
    ErrorCode::Internal.into()
}

/// One field that is not valid. `path` names it as in the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldError {
    pub path: String,
    pub code: &'static str,
    pub message: &'static str,
}

impl FieldError {
    pub fn new(path: impl Into<String>, code: &'static str, message: &'static str) -> Self {
        Self {
            path: path.into(),
            code,
            message,
        }
    }
}

/// Where a request comes from.
#[derive(Clone, Debug)]
pub struct Visit {
    pub request: RequestId,
    pub source: IpAddr,
    pub user_agent: String,
}

/// Password hashing. [`PasswordHasher`] is the real one.
pub trait Passwords: Send + Sync + 'static {
    fn hash(&self, password: Secret<String>) -> BoxFuture<'_, Result<String, PasswordError>>;
    /// Takes as long without a stored hash as with one.
    fn verify(
        &self,
        password: Secret<String>,
        stored: Option<String>,
    ) -> BoxFuture<'_, Result<Verdict, PasswordError>>;
}

impl Passwords for PasswordHasher {
    fn hash(&self, password: Secret<String>) -> BoxFuture<'_, Result<String, PasswordError>> {
        Box::pin(self.hash(password))
    }

    fn verify(
        &self,
        password: Secret<String>,
        stored: Option<String>,
    ) -> BoxFuture<'_, Result<Verdict, PasswordError>> {
        Box::pin(self.verify(password, stored))
    }
}

// Port ------------------------------------------------------------------------------

/// Row `setup_codes`. `id` is the public half of the code.
#[derive(Clone, Debug)]
pub struct NewSetupCode {
    pub id: String,
    pub verifier: [u8; 32],
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct SetupCode {
    pub id: String,
    pub verifier: Vec<u8>,
}

/// Everything that creating the first administrator writes.
#[derive(Clone, Debug)]
pub struct FirstAdministratorRows {
    pub code: String,
    pub user: NewUser,
    pub grant: mailculvert_domain::id::GrantId,
    pub workspace: (WorkspaceId, Name),
    pub project: (ProjectId, Name),
    pub session: NewSession,
    pub login: LoginEvent,
    pub audit: AuditEntry,
}

#[derive(Clone, Debug)]
pub struct NewUser {
    pub id: UserId,
    /// In lowercase.
    pub email: String,
    pub display_name: Name,
    pub password_hash: String,
}

#[derive(Clone, Debug)]
pub struct UserRecord {
    pub id: UserId,
    pub email: String,
    pub display_name: String,
    pub password_hash: Option<String>,
    pub disabled: bool,
}

/// `created_at`, `last_seen_at` and `verified_at` all start as `created_at`.
#[derive(Clone, Debug)]
pub struct NewSession {
    pub id: SessionId,
    pub user: UserId,
    pub verifier: [u8; 32],
    pub csrf_verifier: [u8; 32],
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub source: IpAddr,
    pub user_agent: String,
}

#[derive(Clone, Debug)]
pub struct SessionRecord {
    pub id: SessionId,
    pub user: UserRecord,
    pub verifier: Vec<u8>,
    pub csrf_verifier: Vec<u8>,
    pub last_seen_at: Timestamp,
    pub verified_at: Timestamp,
    pub expires_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    /// All grants of the user, also expired ones.
    pub grants: Vec<Grant>,
}

/// Row `login_events`.
#[derive(Clone, Debug)]
pub struct LoginEvent {
    pub id: EventId,
    /// `None` when no such user exists.
    pub user: Option<UserId>,
    pub at: Timestamp,
    /// `password` for a sign-in, `verify` for a repeated check, `setup` for the first administrator.
    pub method: &'static str,
    pub succeeded: bool,
    pub source: IpAddr,
}

/// Each method is one transaction. A method that takes an [`AuditEntry`] writes it in that transaction.
pub trait IdentityStore: Send + Sync + 'static {
    /// Whether any user exists.
    fn has_administrator(&self) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// Stores the code and deletes every other one.
    fn replace_setup_code(
        &self,
        code: NewSetupCode,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Counts one attempt against the stored code (`failed_attempts`) and returns it, unless it is
    /// used, expired, or had `max_attempts` attempts before. Counting first bounds guesses made at
    /// the same time.
    fn attempt_setup_code(
        &self,
        now: Timestamp,
        max_attempts: u32,
    ) -> BoxFuture<'_, Result<Option<SetupCode>, StoreError>>;

    /// Consumes the code and writes the user, an instance-wide `super_admin` grant, workspace,
    /// project, session, login event and audit entry. Returns false and changes nothing when a user
    /// exists or the code is used or gone.
    fn create_first_administrator(
        &self,
        rows: FirstAdministratorRows,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;

    /// `email` is in lowercase.
    fn user_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<UserRecord>, StoreError>>;

    /// Writes session and login event, and replaces the password hash if one is given.
    /// `replaces` is the session this browser had before; it is revoked.
    fn create_session(
        &self,
        session: NewSession,
        replaces: Option<SessionId>,
        rehashed: Option<String>,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    fn record_login(&self, login: LoginEvent) -> BoxFuture<'_, Result<(), StoreError>>;

    /// Also returns a session that is expired or revoked.
    fn session(&self, id: SessionId) -> BoxFuture<'_, Result<Option<SessionRecord>, StoreError>>;

    fn touch_session(&self, id: SessionId, now: Timestamp)
    -> BoxFuture<'_, Result<(), StoreError>>;

    /// Sets `verified_at` and writes the login event.
    fn mark_verified(
        &self,
        id: SessionId,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<(), StoreError>>;

    fn revoke_session(
        &self,
        id: SessionId,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
}

// Use cases -------------------------------------------------------------------------

/// Setup, sign-in and sessions.
pub struct Identity {
    store: Arc<dyn IdentityStore>,
    keyring: Arc<Keyring>,
    passwords: Arc<dyn Passwords>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    throttle: Throttle,
}

impl Identity {
    pub fn new(
        store: Arc<dyn IdentityStore>,
        keyring: Arc<Keyring>,
        passwords: Arc<dyn Passwords>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            store,
            keyring,
            passwords,
            clock,
            entropy,
            throttle: Throttle::default(),
        }
    }

    fn login(
        &self,
        visit: &Visit,
        user: Option<UserId>,
        method: &'static str,
        succeeded: bool,
        at: Timestamp,
    ) -> LoginEvent {
        LoginEvent {
            id: EventId::new(at, random(&*self.entropy)),
            user,
            at,
            method,
            succeeded,
            source: visit.source,
        }
    }
}

pub(crate) fn random<const N: usize>(entropy: &dyn Entropy) -> [u8; N] {
    let mut bytes = [0; N];
    entropy.fill(&mut bytes);
    bytes
}
