//! What the management API does: projects, sending accounts, credentials, and reading messages.
//!
//! A use case takes a [`Proof`](crate::identity::Proof) or [`Reach`](crate::identity::Reach) and gives
//! its scope to the store, so a proof for one place never opens another.

mod accounts;
mod changes;
mod credentials;
mod messages;
mod projects;
mod providers;
mod timeline;

use std::{net::IpAddr, sync::Arc};

use ipnet::IpNet;
use mailculvert_crypto::{Keyring, Secret};
use mailculvert_domain::{
    error::ErrorCode,
    id::{
        AccountId, AttemptId, CredentialId, EventId, MessageId, PolicyId, ProjectId, RecipientId,
        RequestId, SubmissionId, WorkspaceId,
    },
    permission::{Principal, Resource, Scope},
    quota::Provider,
    routing::{AccountKind, Cost, Policy},
    rules::{Name, Problems, SenderPattern},
    state::{
        AccountState, AttemptOutcome, AttemptPhase, BreakerState, InvalidTransition, MessageState,
        RecipientState,
    },
    submission::{DeliveryMode, EmailAddress, EnvelopeSender, MessageClass, TenantScope},
    time::Timestamp,
};

use crate::{
    identity::{AuditEntry, FieldError, Refusal},
    ports::{BoxFuture, Entropy, StoreError},
    runtime::Providers,
};

pub(crate) use accounts::parse_name;
pub use accounts::{ALLOW_INTERNAL, AccountDraft, TestReport};
pub use changes::{Change, Changes, Signal, Subject, Subscription};
pub use credentials::{CredentialAccess, CredentialDraft, Issued};
pub use messages::{TestDraft, may_reveal};
pub use projects::SetupState;
pub use providers::{Field, FieldKind, PROVIDERS, ProviderManifest};
pub use timeline::TimelineEntry;

// Port ------------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    /// Also covers a resource outside the given scope.
    #[error("the resource does not exist")]
    NotFound,
    #[error("the resource has a newer version")]
    Stale,
    #[error("the name is already in use")]
    Duplicate,
    #[error(transparent)]
    Refused(#[from] InvalidTransition),
    #[error("no other account is enabled")]
    LastAccount,
    #[error("the policy is not valid: {0}")]
    Policy(Problems),
    #[error("more would be given back than was used")]
    BelowZero,
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<ChangeError> for Refusal {
    fn from(error: ChangeError) -> Self {
        match error {
            ChangeError::NotFound => ErrorCode::NotFound.into(),
            ChangeError::Stale => Self::Stale,
            ChangeError::Duplicate => ErrorCode::Conflict.into(),
            ChangeError::Refused(error) => error.into(),
            ChangeError::Policy(problems) => crate::operate::invalid_policy(problems),
            ChangeError::BelowZero => Self::Invalid(vec![FieldError::new(
                "delta",
                "below_zero",
                "This gives back more than was used.",
            )]),
            ChangeError::LastAccount => Self::LastAccount,
            ChangeError::Store(error) => error.into(),
        }
    }
}

/// How far the installation is. Holds nothing that belongs to a tenant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SetupProgress {
    pub has_enabled_account: bool,
    /// Enabled, and not capture-only.
    pub has_live_account: bool,
    /// Neither revoked nor expired.
    pub has_credential: bool,
    pub has_message: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    pub id: ProjectId,
    pub workspace: WorkspaceId,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSender {
    pub pattern: SenderPattern,
    /// How the identity was verified.
    pub method: &'static str,
    pub verified_at: Option<Timestamp>,
}

/// Secret settings by field name. The store encrypts them; nothing reads them back but a transport.
pub type SecretSettings = Vec<(&'static str, Secret<String>)>;

#[derive(Debug)]
pub struct NewAccount {
    pub id: AccountId,
    /// `None` for an account shared by the instance.
    pub workspace: Option<WorkspaceId>,
    pub provider: Provider,
    pub kind: AccountKind,
    pub name: Name,
    /// Never secret.
    pub settings: serde_json::Value,
    pub secrets: SecretSettings,
    pub senders: Vec<AccountSender>,
    pub max_concurrency: u32,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub id: AccountId,
    pub workspace: Option<WorkspaceId>,
    pub provider: Provider,
    pub kind: AccountKind,
    pub name: String,
    pub state: AccountState,
    /// From `account_health`; closed without a row.
    pub breaker: BreakerState,
    pub settings: serde_json::Value,
    /// Names only.
    pub secrets_set: Vec<String>,
    pub senders: Vec<(SenderPattern, Option<Timestamp>)>,
    pub max_concurrency: u32,
    /// Per message or recipient, whichever the provider charges for.
    pub cost: Option<Cost>,
    pub version: i64,
}

impl Account {
    pub fn scope(&self) -> Scope {
        self.workspace
            .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace })
    }
}

/// A checked policy for one project environment.
#[derive(Clone, Debug)]
pub struct DefaultPolicy {
    pub tenant: TenantScope,
    pub name: Name,
    pub policy: Policy,
}

#[derive(Clone, Debug)]
pub struct AccountStateChange {
    /// The account must lie in it.
    pub scope: Scope,
    pub id: AccountId,
    pub version: i64,
    pub state: AccountState,
    /// Without it, a change that leaves no enabled account for a workspace that could use this one
    /// fails with [`ChangeError::LastAccount`].
    pub acknowledge_last: bool,
    /// Stored and bound with version 1, except where the environment has a policy by now.
    pub policies: Vec<DefaultPolicy>,
    pub now: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialKind {
    Smtp,
    Api,
}

#[derive(Clone, Debug)]
pub struct NewCredential {
    pub record: Credential,
    pub verifier: [u8; 32],
    pub created_by: Principal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub id: CredentialId,
    pub tenant: TenantScope,
    pub kind: CredentialKind,
    pub name: String,
    /// The public half: the SMTP username.
    pub lookup: String,
    pub allowed_senders: Vec<SenderPattern>,
    pub allowed_classes: Vec<MessageClass>,
    /// Everywhere when empty.
    pub allowed_networks: Vec<IpNet>,
    pub delivery_mode: DeliveryMode,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

impl Credential {
    pub const fn scope(&self) -> Scope {
        Scope::Resource {
            tenant: self.tenant,
            resource: Resource::Credential(self.id),
        }
    }
}

/// Every condition that is set must hold.
#[derive(Clone, Debug, Default)]
pub struct MessageFilter {
    pub state: Option<MessageState>,
    pub class: Option<MessageClass>,
    /// Messages with an attempt through this account.
    pub account: Option<AccountId>,
    /// Accepted at or after.
    pub from: Option<Timestamp>,
    /// Accepted before.
    pub to: Option<Timestamp>,
    /// A complete message, submission, request or upstream identifier.
    pub query: Option<String>,
    pub recipient: Option<EmailAddress>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageCursor {
    pub created_at: Timestamp,
    pub id: MessageId,
}

/// Addresses are complete here. Whoever shows one decides with [`may_reveal`].
#[derive(Clone, Debug)]
pub struct MessageSummary {
    pub id: MessageId,
    pub submission_id: SubmissionId,
    pub parent_message_id: Option<MessageId>,
    pub tenant: TenantScope,
    pub class: MessageClass,
    pub state: MessageState,
    pub ingress: String,
    pub sender: EnvelopeSender,
    pub recipients_preview: Vec<EmailAddress>,
    pub recipient_count: u32,
    pub size_bytes: u64,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub finished_at: Option<Timestamp>,
}

impl MessageSummary {
    pub const fn scope(&self) -> Scope {
        Scope::Resource {
            tenant: self.tenant,
            resource: Resource::Message(self.id),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecipientDetail {
    pub id: RecipientId,
    pub address: EmailAddress,
    pub state: RecipientState,
    pub reason: Option<String>,
    pub smtp_code: Option<u16>,
    pub enhanced_code: Option<String>,
    pub updated_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct MessageDetail {
    pub summary: MessageSummary,
    pub recipients: Vec<RecipientDetail>,
    pub request_id: RequestId,
    pub external_message_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TimelineEvent {
    pub id: EventId,
    pub at: Timestamp,
    pub kind: String,
    pub recipient_id: Option<RecipientId>,
    pub attempt_id: Option<AttemptId>,
    /// Of the attempt.
    pub account_name: Option<String>,
    pub detail: serde_json::Value,
}

#[derive(Clone, Debug)]
pub struct AttemptRecord {
    pub id: AttemptId,
    pub ordinal: u32,
    pub account_id: AccountId,
    pub account_name: String,
    pub phase: AttemptPhase,
    pub outcome: Option<AttemptOutcome>,
    pub upstream_id: Option<String>,
    pub smtp_code: Option<u16>,
    pub enhanced_code: Option<String>,
    pub error: Option<String>,
    pub started_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub policy_id: PolicyId,
    pub policy_version: u32,
    /// The serialized `Decision` of the domain.
    pub decision: serde_json::Value,
}

pub type Reading<'a, T> = BoxFuture<'a, Result<T, StoreError>>;
pub type Changing<'a, T> = BoxFuture<'a, Result<T, ChangeError>>;

/// Lists come in ascending ID order, at most `limit` rows after the ID given. A row outside all of
/// `scopes` looks like one that does not exist. Each change is one transaction together with its
/// [`AuditEntry`].
pub trait AdminStore: Send + Sync + 'static {
    fn setup_progress(&self, now: Timestamp) -> Reading<'_, SetupProgress>;

    fn projects<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<ProjectId>,
        limit: u32,
    ) -> Reading<'a, Vec<Project>>;
    fn project<'a>(&'a self, scopes: &'a [Scope], id: ProjectId) -> Reading<'a, Option<Project>>;

    fn accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<AccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<Account>>;
    fn account<'a>(&'a self, scopes: &'a [Scope], id: AccountId) -> Reading<'a, Option<Account>>;
    /// The account, if mail of this workspace may go through it: its own, or shared with it.
    fn usable_account(&self, workspace: WorkspaceId, id: AccountId)
    -> Reading<'_, Option<Account>>;
    fn create_account(&self, new: NewAccount, audit: AuditEntry) -> Changing<'_, ()>;
    /// Every project environment that this account may serve and that has no policy.
    fn unrouted_environments(&self, account: AccountId) -> Reading<'_, Vec<TenantScope>>;
    /// Applies the transition of `AccountLifecycle`; `tested` also sets `tested_at`.
    fn change_account_state(
        &self,
        change: AccountStateChange,
        audit: AuditEntry,
    ) -> Changing<'_, Account>;
    /// `Stale` when the account has another version by now.
    fn set_account_cost(
        &self,
        scope: Scope,
        id: AccountId,
        version: i64,
        cost: Option<Cost>,
        audit: AuditEntry,
    ) -> Changing<'_, Account>;

    fn credentials<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<CredentialId>,
        limit: u32,
    ) -> Reading<'a, Vec<Credential>>;
    fn credential<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: CredentialId,
    ) -> Reading<'a, Option<Credential>>;
    fn create_credential(&self, new: NewCredential, audit: AuditEntry) -> Changing<'_, ()>;
    /// Revoking again keeps the first time.
    fn revoke_credential(
        &self,
        scope: Scope,
        id: CredentialId,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// By the public half, with the verifier, whatever state the credential is in. `None` when its
    /// project or workspace is archived. This is what establishes a tenant, so it takes no scope.
    fn login<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<(Credential, Vec<u8>)>>;

    /// Newest first.
    fn messages<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a MessageFilter,
        after: Option<MessageCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<MessageSummary>>;
    fn message<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<MessageDetail>>;
    /// Oldest first. `None` when the message is not visible.
    fn timeline<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<TimelineEvent>>>;
    /// Oldest first. `None` when the message is not visible.
    fn attempts<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<Vec<AttemptRecord>>>;

    /// For something that is audited although it changes nothing.
    fn record(&self, entries: Vec<AuditEntry>) -> Reading<'_, ()>;
}

// Use cases -------------------------------------------------------------------------

pub struct Administration {
    store: Arc<dyn AdminStore>,
    keyring: Arc<Keyring>,
    providers: Arc<dyn Providers>,
    entropy: Arc<dyn Entropy>,
    changes: Changes,
}

impl Administration {
    pub fn new(
        store: Arc<dyn AdminStore>,
        keyring: Arc<Keyring>,
        providers: Arc<dyn Providers>,
        entropy: Arc<dyn Entropy>,
        changes: Changes,
    ) -> Self {
        Self {
            store,
            keyring,
            providers,
            entropy,
            changes,
        }
    }

    pub const fn changes(&self) -> &Changes {
        &self.changes
    }
}

/// Whether a credential may be used from `source`.
fn allows_source(networks: &[IpNet], source: IpAddr) -> bool {
    let source = source.to_canonical();
    networks.is_empty() || networks.iter().any(|network| network.contains(&source))
}
