//! Workspaces and projects, and what lies across them: the accounts that the instance shares, and the groups
//! of accounts that have one limit at their provider.
//!
//! As in [`crate::admin`], a use case takes a [`Proof`](crate::identity::Proof), and the store gets its scope.

mod accounts;
mod groups;
mod workspaces;

use std::sync::Arc;

use mailculvert_domain::{
    id::{AccountId, ProjectId, QuotaGroupId, WorkspaceId},
    permission::Scope,
    quota::Provider,
    routing::AccountKind,
    rules::{Name, SenderPattern},
    submission::{Environment, TenantScope},
    time::Timestamp,
};
use serde_json::Value;

use crate::{
    admin::{
        Account, AccountSender, AdminStore, Changes, Changing, DefaultPolicy, Reading,
        SecretSettings,
    },
    identity::{AuditEntry, Proof},
    ports::Entropy,
    runtime::Providers,
    sources::StoredSecrets,
};

pub use groups::GroupDraft;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workspace {
    pub id: WorkspaceId,
    pub name: String,
    pub archived_at: Option<Timestamp>,
    pub version: i64,
}

#[derive(Clone, Debug)]
pub struct NewProject {
    pub id: ProjectId,
    pub workspace: WorkspaceId,
    pub name: Name,
    pub environments: Vec<Environment>,
    /// So that mail does not wait for a route while the workspace has an account that could send it.
    pub policies: Vec<DefaultPolicy>,
    pub now: Timestamp,
}

/// What becomes of mail that was accepted before its project was archived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitingMail {
    Send,
    Cancel,
}

#[derive(Clone, Copy, Debug)]
pub struct Archival {
    /// A project or a workspace.
    pub scope: Scope,
    pub waiting: WaitingMail,
    /// Without it, archiving the last project in use fails with `ChangeError::LastProject`: the last one of
    /// its workspace, or for a workspace the last one of the instance.
    pub acknowledge_last: bool,
    pub now: Timestamp,
}

/// Which workspaces may use a sender of an account that the instance shares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderAccess {
    pub pattern: SenderPattern,
    pub workspaces: Vec<WorkspaceId>,
}

/// Who may send through an account of the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountAccess {
    /// Also workspaces that do not exist yet. Then `workspaces` is empty.
    pub everybody: bool,
    pub workspaces: Vec<WorkspaceId>,
    /// All of them when it is read. A change names only those that get other workspaces.
    pub senders: Vec<SenderAccess>,
    /// Of the account.
    pub version: i64,
}

#[derive(Clone, Debug)]
pub struct AccessChange {
    pub id: AccountId,
    /// With the version that the caller saw.
    pub access: AccountAccess,
    /// Without it, a change that leaves a workspace without any enabled account fails with
    /// `ChangeError::LastAccount`.
    pub acknowledge_last: bool,
    /// Stored where an environment still has no policy.
    pub policies: Vec<DefaultPolicy>,
    pub now: Timestamp,
}

/// Checked, and tested where that is needed.
#[derive(Debug)]
pub struct AccountEdit {
    pub scope: Scope,
    pub id: AccountId,
    pub version: i64,
    pub name: Name,
    pub settings: Value,
    /// Replace the stored ones of the same name.
    pub secrets: SecretSettings,
    /// Names of stored secrets that stay. All others go.
    pub keep: Vec<String>,
    pub senders: Vec<AccountSender>,
    /// The others keep their workspaces. A new one belongs to the only workspace that may use the account, and
    /// to nobody when there are several.
    pub sender_access: Vec<SenderAccess>,
    pub max_concurrency: u32,
    /// What the last test said does not hold for the new settings.
    pub connection_changed: bool,
    /// They passed the test now.
    pub tested_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// It never sent, so nothing refers to it.
    Deleted,
    /// It stays in the history, and sends nothing any more.
    Archived,
}

/// Accounts of one organization at a provider. A limit of the group counts the mail of all of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaGroup {
    pub id: QuotaGroupId,
    pub provider: Provider,
    pub name: String,
    pub accounts: Vec<AccountId>,
    pub version: i64,
}

/// Like [`AdminStore`]: a row outside of the scopes looks like one that does not exist, and each change is one
/// transaction with its [`AuditEntry`]. `Stale` when a row has another version by now.
pub trait TenancyStore: AdminStore {
    fn workspaces<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<WorkspaceId>,
        limit: u32,
    ) -> Reading<'a, Vec<Workspace>>;
    fn workspace(&self, id: WorkspaceId) -> Reading<'_, Option<Workspace>>;
    fn create_workspace(
        &self,
        id: WorkspaceId,
        name: Name,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    fn rename_workspace(
        &self,
        id: WorkspaceId,
        version: i64,
        name: Name,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;

    /// `Conflict` in an archived workspace.
    fn create_project(&self, new: NewProject, audit: AuditEntry) -> Changing<'_, ()>;
    /// `Conflict` when an environment is left out in which something can still send.
    fn change_project(
        &self,
        id: ProjectId,
        version: i64,
        name: Name,
        environments: Vec<Environment>,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// From the commit on, nothing is accepted. Archiving again replaces the choice about waiting mail.
    fn archive(&self, archival: Archival, audit: AuditEntry) -> Changing<'_, ()>;
    /// `Conflict` while waiting mail is still being cancelled.
    fn unarchive(&self, scope: Scope, audit: AuditEntry) -> Changing<'_, ()>;
    /// Cancels up to `limit` waiting messages of archived projects that asked for it. Returns how many; call
    /// it again while that is more than zero. A worker cancels those it already has.
    fn cancel_archived(&self, now: Timestamp, limit: u32) -> Reading<'_, u64>;

    /// Enabled accounts that mail of the workspace may go through: its own first, and those that deliver
    /// before those that only capture.
    fn sending_accounts(
        &self,
        workspace: WorkspaceId,
    ) -> Reading<'_, Vec<(AccountId, AccountKind)>>;
    /// Environments without a policy in these workspaces, or in all of them.
    fn unrouted<'a>(
        &'a self,
        workspaces: Option<&'a [WorkspaceId]>,
    ) -> Reading<'a, Vec<TenantScope>>;

    /// `None` for an account that belongs to a workspace.
    fn account_access(&self, id: AccountId) -> Reading<'_, Option<AccountAccess>>;
    /// From the commit on, no attempt of a workspace without access begins, and senders lose the workspaces that
    /// lost the account. `Conflict` for a sender that the account does not have, or that would go to a workspace
    /// without access.
    fn change_access(&self, change: AccessChange, audit: AuditEntry) -> Changing<'_, ()>;
    /// `None` when the account has another version by now.
    fn account_secrets(&self, id: AccountId, version: i64) -> Reading<'_, Option<StoredSecrets>>;
    fn edit_account(&self, edit: AccountEdit, audit: AuditEntry) -> Changing<'_, Account>;
    /// `Conflict` while it can send, or while a routing policy names it.
    fn remove_account(
        &self,
        scope: Scope,
        id: AccountId,
        version: i64,
        audit: AuditEntry,
    ) -> Changing<'_, Removal>;

    fn groups(&self, after: Option<QuotaGroupId>, limit: u32) -> Reading<'_, Vec<QuotaGroup>>;
    fn group(&self, id: QuotaGroupId) -> Reading<'_, Option<QuotaGroup>>;
    /// `Conflict` for an account of another provider or in another group.
    fn create_group(&self, new: QuotaGroup, audit: AuditEntry) -> Changing<'_, ()>;
    /// `new` has the version that the caller saw. Its provider is that of the stored group.
    fn change_group(&self, new: QuotaGroup, audit: AuditEntry) -> Changing<'_, ()>;
    /// Its limits count nothing from then on, and its accounts have only their own.
    fn delete_group(
        &self,
        id: QuotaGroupId,
        version: i64,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
}

pub struct Tenancy {
    store: Arc<dyn TenancyStore>,
    providers: Arc<dyn Providers>,
    entropy: Arc<dyn Entropy>,
    changes: Changes,
}

impl Tenancy {
    pub fn new(
        store: Arc<dyn TenancyStore>,
        providers: Arc<dyn Providers>,
        entropy: Arc<dyn Entropy>,
        changes: Changes,
    ) -> Self {
        Self {
            store,
            providers,
            entropy,
            changes,
        }
    }

    fn audit<R>(
        &self,
        proof: &Proof<'_, R>,
        action: &'static str,
        resource: &dyn ToString,
        change: (Option<Value>, Option<Value>),
    ) -> AuditEntry {
        let resource = resource.to_string();
        let (caller, scope) = (proof.caller(), proof.scope());
        AuditEntry::by(caller, &*self.entropy, scope, action, resource, change)
    }
}
