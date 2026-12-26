//! Who exists and how they get in: members, roles, invitations, second factors, single sign-on, service
//! accounts, and the way back in for administrators.
//!
//! A change of rights is decided twice. The use case takes a [`Proof`](super::Proof), like every other.
//! The store then loads the grants of whoever acts again, inside the transaction, and applies the rules
//! of the domain to them. All these transactions run one after the other, so a right that is taken away
//! cannot be used once more at the same moment, and two administrators cannot remove each other.

use std::{
    collections::HashMap,
    fmt,
    str::FromStr,
    sync::{Arc, Mutex},
};

use ipnet::IpNet;
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{
        EventId, GrantId, IdentityLinkId, IdentityProviderId, InvalidId, InvitationId, PasskeyId,
        RoleId, ServiceAccountId, ServiceTokenId, SessionId, UserId, WorkspaceId,
    },
    permission::{BuiltinRole, CustomRole, Grant, Principal, Scope, ScopeColumns},
    rules::Name,
    submission::{DomainName, EmailAddress},
    time::Timestamp,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use super::{
    AuditEntry, Identity, LoginEvent, NewSession, NewUser, Session, StoredPasskey, UsedChallenge,
    single_sign_on::{Published, Web},
};
use crate::admin::{Changes, Changing, Reading};

/// A role as somebody names it: the code of a builtin one, or the identifier of a custom one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleRef {
    Builtin(BuiltinRole),
    Custom(RoleId),
}

impl fmt::Display for RoleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Builtin(role) => role.fmt(f),
            Self::Custom(id) => id.fmt(f),
        }
    }
}

impl FromStr for RoleRef {
    type Err = InvalidId;

    fn from_str(text: &str) -> Result<Self, InvalidId> {
        match text.parse() {
            Ok(role) => Ok(Self::Builtin(role)),
            Err(_) => text.parse().map(Self::Custom),
        }
    }
}

impl Serialize for RoleRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RoleRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug)]
pub struct GrantRecord {
    pub id: GrantId,
    pub role: RoleRef,
    pub grant: Grant,
    /// The provider whose groups gave it. It ends with the session and comes back with the next one.
    pub provider: Option<IdentityProviderId>,
    pub granted_by: String,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct NewGrant {
    pub id: GrantId,
    pub principal: Principal,
    pub role: RoleRef,
    pub scope: Scope,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct Member {
    pub id: UserId,
    pub email: String,
    pub display_name: String,
    pub disabled: bool,
    pub second_factor: bool,
    pub created_at: Timestamp,
    pub last_sign_in_at: Option<Timestamp>,
    /// Only those inside the scopes that were asked for, also expired ones.
    pub grants: Vec<GrantRecord>,
}

#[derive(Clone, Debug)]
pub struct RoleRecord {
    pub id: RoleId,
    pub role: CustomRole,
    pub version: i64,
}

#[derive(Clone, Debug)]
pub struct Invitation {
    pub id: InvitationId,
    /// In lowercase.
    pub email: String,
    pub role: RoleRef,
    pub scope: Scope,
    pub grant_expires_at: Option<Timestamp>,
    pub invited_by: Principal,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct NewInvitation {
    pub invitation: Invitation,
    pub lookup: String,
    pub verifier: [u8; 32],
}

/// How the current user can sign in.
#[derive(Clone, Debug)]
pub struct Factors {
    pub password: bool,
    pub totp: bool,
    pub passkeys: Vec<PasskeyRecord>,
    pub recovery_codes_left: u32,
}

#[derive(Clone, Debug)]
pub struct PasskeyRecord {
    pub id: PasskeyId,
    pub name: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct NewPasskey {
    pub id: PasskeyId,
    pub user: UserId,
    pub name: Name,
    /// SHA-256 of the credential ID, in hexadecimal digits.
    pub credential_hash: String,
    pub document: String,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct OpenSession {
    pub id: SessionId,
    pub created_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub expires_at: Timestamp,
    pub source: String,
    pub user_agent: String,
}

#[derive(Clone, Debug)]
pub struct PastLogin {
    pub id: EventId,
    pub at: Timestamp,
    pub method: String,
    pub succeeded: bool,
    pub source: String,
}

/// Rules for everybody of the instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SecuritySettings {
    pub require_second_factor: bool,
    pub password_sign_in: bool,
    pub version: i64,
}

/// What a group of the provider may do here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRule {
    /// `None` for everybody who signs in through the provider.
    pub group: Option<String>,
    pub role: RoleRef,
    pub scope: Scope,
}

#[derive(Clone, Debug)]
pub struct IdentityProvider {
    pub id: IdentityProviderId,
    pub name: Name,
    /// Exactly as the provider writes it.
    pub issuer: String,
    pub client_id: String,
    pub has_secret: bool,
    /// The claim of the ID token that lists the groups.
    pub groups_claim: String,
    /// Whoever has a verified address in one of these becomes a member with the first sign-in.
    pub domains: Vec<DomainName>,
    pub rules: Vec<ProviderRule>,
    /// The provider checks a second factor itself, so ours is not asked for.
    pub satisfies_second_factor: bool,
    /// Its host may be a private address.
    pub allow_internal: bool,
    pub enabled: bool,
    pub version: i64,
}

/// An account at a provider that opens an account here.
#[derive(Clone, Debug)]
pub struct IdentityLink {
    pub id: IdentityLinkId,
    pub provider: IdentityProviderId,
    pub provider_name: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct NewLink {
    pub id: IdentityLinkId,
    pub provider: IdentityProviderId,
    pub issuer: String,
    pub subject: String,
}

#[derive(Clone, Debug)]
pub struct LinkedUser {
    pub id: UserId,
    pub disabled: bool,
}

#[derive(Clone, Debug)]
pub enum Admitted {
    Known(UserId),
    New(NewUser),
}

impl Admitted {
    pub const fn id(&self) -> UserId {
        match self {
            Self::Known(id) => *id,
            Self::New(user) => user.id,
        }
    }
}

/// Lets somebody in who has no password or passkey to show: an invitation, or an account at a provider.
#[derive(Clone, Debug)]
pub struct Admission {
    pub user: Admitted,
    /// It is used up, and its grant is given if whoever invited may still give it.
    pub invitation: Option<(InvitationId, GrantId)>,
    /// Must not be linked to anybody. With a known user and a link that is theirs, only its use is noted.
    pub link: Option<NewLink>,
    /// Replaces everything that this provider gave before.
    pub derived: Option<(IdentityProviderId, Vec<NewGrant>)>,
    pub challenge: Option<UsedChallenge>,
    pub session: Option<(NewSession, LoginEvent)>,
    /// The session that this browser had before.
    pub replaces: Option<SessionId>,
    pub audit: Vec<AuditEntry>,
}

#[derive(Clone, Debug)]
pub struct ServiceAccount {
    pub id: ServiceAccountId,
    /// `None` for one that belongs to the instance.
    pub workspace: Option<WorkspaceId>,
    pub name: String,
    pub disabled: bool,
    pub created_at: Timestamp,
    pub grants: Vec<GrantRecord>,
    pub tokens: Vec<ServiceToken>,
}

impl ServiceAccount {
    pub fn scope(&self) -> Scope {
        self.workspace
            .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace })
    }
}

#[derive(Clone, Debug)]
pub struct ServiceToken {
    pub id: ServiceTokenId,
    pub name: String,
    /// Everywhere when empty.
    pub allowed_networks: Vec<IpNet>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct NewServiceToken {
    pub account: ServiceAccountId,
    pub token: ServiceToken,
    pub lookup: String,
    pub verifier: [u8; 32],
}

/// What a request with a token of a service account rests on.
#[derive(Clone, Debug)]
pub struct ServiceLogin {
    pub account: ServiceAccountId,
    pub disabled: bool,
    pub token: ServiceToken,
    pub verifier: Vec<u8>,
    /// Without what a builtin role gives to people only, see [`for_service_account`].
    pub grants: Vec<Grant>,
}

/// Whom the console may let back in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recoverable {
    SuperAdministrator(UserId),
    /// No super administrator is left, so anybody may become one.
    NoneLeft,
    No,
}

#[derive(Clone, Debug)]
pub struct NewRecovery {
    pub lookup: String,
    pub verifier: [u8; 32],
    /// In lowercase.
    pub email: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct Recovery {
    pub verifier: Vec<u8>,
    pub email: String,
    pub expires_at: Timestamp,
    /// `None` when no user has the address yet.
    pub user: Option<UserId>,
}

/// Everything that a used recovery code writes.
#[derive(Clone, Debug)]
pub struct RecoveryRows {
    pub lookup: String,
    /// Its identifier and name count only when nobody has the address yet.
    pub user: NewUser,
    pub grant: GrantId,
    pub session: NewSession,
    pub login: LoginEvent,
    pub audit: AuditEntry,
}

/// Something with a secret that ends by itself.
#[derive(Clone, Debug)]
pub struct Expiring {
    /// `api`, `smtp`, `service_account_token`, or `previous_secret` of a rotated credential.
    pub kind: String,
    /// Of the credential, or of the token.
    pub id: String,
    pub name: String,
    pub scope: Scope,
    pub expires_at: Timestamp,
}

/// The permissions that a service account has only through a custom role that names them. So the role of
/// an administrator alone does not let a program decide who else gets in.
pub const FOR_PEOPLE: mailculvert_domain::permission::PermissionSet = {
    use mailculvert_domain::permission::{Permission as P, PermissionSet};
    // Nothing can ask a program for the verification that an erasure needs.
    PermissionSet::of(&[
        P::MemberManage,
        P::RoleManage,
        P::SettingsManage,
        P::PersonalDataManage,
    ])
};

/// The builtin role as a service account holds it.
pub fn for_service_account(role: BuiltinRole) -> CustomRole {
    let permissions = role.permissions().without(FOR_PEOPLE);
    // Every builtin role can read messages, so the set is never empty.
    CustomRole::new(None, role.to_string(), permissions).unwrap_or_else(|_| unreachable!())
}

/// Where the caller's rights over somebody else are decided: whoever acts must hold at least what the
/// other one holds, for at least as long.
///
/// Every method that takes an [`AuditEntry`] is one transaction together with it, loads the grants of its
/// actor again, and fails with `Denied` if they do not cover the change. A change after which no super
/// administrator could sign in fails with `LastAdministrator`. Only a permanent grant on the instance
/// counts there, given by a person.
///
/// Rows outside `scopes` or `scope` look like rows that do not exist.
pub trait DirectoryStore: Send + Sync + 'static {
    /// Users with a grant inside the scopes. The instance also shows those without any.
    fn members<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<UserId>,
        limit: u32,
    ) -> Reading<'a, Vec<Member>>;
    fn member<'a>(&'a self, scopes: &'a [Scope], id: UserId) -> Reading<'a, Option<Member>>;
    /// Disabling ends the sessions.
    fn set_member_disabled(
        &self,
        id: UserId,
        disabled: bool,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// Takes away every grant inside the scope. For the instance, the user is deleted too.
    fn remove_member(&self, scope: Scope, id: UserId, audit: AuditEntry) -> Changing<'_, ()>;

    fn grant<'a>(&'a self, scopes: &'a [Scope], id: GrantId) -> Reading<'a, Option<GrantRecord>>;
    fn add_grant(&self, new: NewGrant, audit: AuditEntry) -> Changing<'_, GrantRecord>;
    /// Fails with `Conflict` for a grant that a provider gave.
    fn set_grant_expiry(
        &self,
        id: GrantId,
        expires_at: Option<Timestamp>,
        audit: AuditEntry,
    ) -> Changing<'_, GrantRecord>;
    fn remove_grant(&self, id: GrantId, audit: AuditEntry) -> Changing<'_, ()>;

    /// Those of the instance, and of every workspace that one of the scopes lies in or covers.
    fn roles<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<RoleId>,
        limit: u32,
    ) -> Reading<'a, Vec<RoleRecord>>;
    fn role<'a>(&'a self, scopes: &'a [Scope], id: RoleId) -> Reading<'a, Option<RoleRecord>>;
    fn create_role(&self, new: RoleRecord, audit: AuditEntry) -> Changing<'_, ()>;
    /// `version` of the role is the one that the change is based on.
    fn change_role(&self, role: RoleRecord, audit: AuditEntry) -> Changing<'_, RoleRecord>;
    /// Fails with `Conflict` while a grant, an open invitation or a provider uses the role.
    fn remove_role(&self, id: RoleId, audit: AuditEntry) -> Changing<'_, ()>;

    /// Those that can still be accepted.
    fn invitations<'a>(
        &'a self,
        scopes: &'a [Scope],
        now: Timestamp,
        after: Option<InvitationId>,
        limit: u32,
    ) -> Reading<'a, Vec<Invitation>>;
    fn create_invitation(&self, new: NewInvitation, audit: AuditEntry) -> Changing<'_, ()>;
    fn revoke_invitation(
        &self,
        scope: Scope,
        id: InvitationId,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// By the public half, with the verifier. Only one that is neither used nor revoked.
    fn invitation_by_lookup<'a>(
        &'a self,
        lookup: &'a str,
    ) -> Reading<'a, Option<(Invitation, Vec<u8>)>>;
    /// False, and nothing changed, when the invitation, the challenge, the address or the link is
    /// taken by now, the user is disabled, or whoever invited may not give the grant any more.
    fn admit(&self, admission: Admission) -> Changing<'_, bool>;

    fn factors(&self, user: UserId) -> Reading<'_, Factors>;
    fn passkeys(&self, user: UserId) -> Reading<'_, Vec<StoredPasskey>>;
    /// `secret` comes with the step of the code that proved it. New recovery codes replace the old ones.
    /// The session counts as signed in with a second factor. False when the challenge was used before.
    fn set_totp(
        &self,
        user: UserId,
        session: SessionId,
        secret: (Secret<Vec<u8>>, i64),
        challenge: UsedChallenge,
        recovery_codes: Option<Vec<[u8; 32]>>,
        audit: AuditEntry,
    ) -> Changing<'_, bool>;
    /// The recovery codes go with the last second factor.
    fn remove_totp(&self, user: UserId, audit: AuditEntry) -> Changing<'_, ()>;
    /// Like [`DirectoryStore::set_totp`]. A passkey that is known already is `Duplicate`.
    fn add_passkey(
        &self,
        new: NewPasskey,
        session: SessionId,
        challenge: UsedChallenge,
        recovery_codes: Option<Vec<[u8; 32]>>,
        audit: AuditEntry,
    ) -> Changing<'_, bool>;
    fn remove_passkey(&self, user: UserId, id: PasskeyId, audit: AuditEntry) -> Changing<'_, ()>;
    fn replace_recovery_codes(
        &self,
        user: UserId,
        verifiers: Vec<[u8; 32]>,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// Ends every session of the user but `keep`.
    fn change_password(
        &self,
        user: UserId,
        hash: String,
        keep: SessionId,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// Newest first, those used after `seen_after` that have not ended.
    fn sessions(
        &self,
        user: UserId,
        now: Timestamp,
        seen_after: Timestamp,
    ) -> Reading<'_, Vec<OpenSession>>;
    /// Ends `which`, or all but `current`, and returns those that it ended.
    fn revoke_sessions(
        &self,
        user: UserId,
        which: Option<SessionId>,
        current: SessionId,
        audit: AuditEntry,
    ) -> Changing<'_, Vec<SessionId>>;
    /// Newest first.
    fn logins(
        &self,
        user: UserId,
        before: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'_, Vec<PastLogin>>;

    fn security(&self) -> Reading<'_, SecuritySettings>;
    /// `version` of the settings is the one that the change is based on.
    fn change_security(
        &self,
        settings: SecuritySettings,
        audit: AuditEntry,
    ) -> Changing<'_, SecuritySettings>;
    fn workspace_requires_second_factor(&self, id: WorkspaceId) -> Reading<'_, Option<bool>>;
    fn set_workspace_second_factor(
        &self,
        id: WorkspaceId,
        required: bool,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;

    fn identity_providers(&self) -> Reading<'_, Vec<IdentityProvider>>;
    fn identity_provider(&self, id: IdentityProviderId) -> Reading<'_, Option<IdentityProvider>>;
    fn client_secret(&self, id: IdentityProviderId) -> Reading<'_, Option<Secret<String>>>;
    /// Creates it with version 0, otherwise changes the version given. Without a secret the stored one
    /// stays. The actor must be able to give every role of the rules. Rights that the provider gave
    /// before end.
    fn save_identity_provider(
        &self,
        provider: IdentityProvider,
        secret: Option<Secret<String>>,
        audit: AuditEntry,
    ) -> Changing<'_, IdentityProvider>;
    /// With its links and the rights it gave.
    fn remove_identity_provider(
        &self,
        id: IdentityProviderId,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    fn linked_user<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
    ) -> Reading<'a, Option<LinkedUser>>;
    fn links(&self, user: UserId) -> Reading<'_, Vec<IdentityLink>>;
    fn remove_link(&self, user: UserId, id: IdentityLinkId, audit: AuditEntry) -> Changing<'_, ()>;
    /// Whether a user has the address, which is in lowercase.
    fn is_known<'a>(&'a self, email: &'a str) -> Reading<'a, bool>;

    fn service_accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<ServiceAccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<ServiceAccount>>;
    fn service_account<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: ServiceAccountId,
    ) -> Reading<'a, Option<ServiceAccount>>;
    fn create_service_account(&self, new: ServiceAccount, audit: AuditEntry) -> Changing<'_, ()>;
    fn set_service_account_disabled(
        &self,
        id: ServiceAccountId,
        disabled: bool,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// With its grants and tokens.
    fn remove_service_account(&self, id: ServiceAccountId, audit: AuditEntry) -> Changing<'_, ()>;
    /// Whoever has the token acts as the account, so the actor must hold all that the account holds.
    fn issue_service_token(&self, new: NewServiceToken, audit: AuditEntry) -> Changing<'_, ()>;
    /// Revoking again keeps the first time.
    fn revoke_service_token(
        &self,
        account: ServiceAccountId,
        id: ServiceTokenId,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// By the public half, whatever state account and token are in.
    fn service_login<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<ServiceLogin>>;
    fn touch_service_token(&self, id: ServiceTokenId, now: Timestamp) -> Reading<'_, ()>;

    /// Credentials inside the first scopes and tokens inside the second ones that work now and end
    /// before `until`, the next one first.
    fn expiring<'a>(
        &'a self,
        credentials: &'a [Scope],
        tokens: &'a [Scope],
        now: Timestamp,
        until: Timestamp,
        limit: u32,
    ) -> Reading<'a, Vec<Expiring>>;

    /// `email` is in lowercase.
    fn recoverable<'a>(&'a self, email: &'a str) -> Reading<'a, Recoverable>;
    /// Deletes earlier codes for the address and ends the sessions of its user.
    fn create_recovery(&self, new: NewRecovery, audit: AuditEntry) -> Changing<'_, ()>;
    /// Only one that was not used.
    fn recovery<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<Recovery>>;
    /// Uses up the code. The user keeps nothing of the old ways in but gets the new password; sign-in
    /// with a password works again for the instance. False, and nothing changed, when the code is used
    /// or the user may not be let in any more.
    fn recover_administrator(&self, rows: RecoveryRows) -> Changing<'_, bool>;
}

/// The use cases for [`DirectoryStore`]. Signing in with a password and checking a session are in
/// [`Identity`].
pub struct Directory {
    pub(super) store: Arc<dyn DirectoryStore>,
    pub(super) identity: Arc<Identity>,
    pub(super) web: Arc<dyn Web>,
    pub(super) changes: Changes,
    /// Where people open the dashboard. Links lead there.
    pub(super) origin: Url,
    /// What the providers publish about themselves. One request at a time asks each of them.
    pub(super) published: Mutex<HashMap<IdentityProviderId, Arc<tokio::sync::Mutex<Published>>>>,
}

impl Directory {
    pub fn new(
        store: Arc<dyn DirectoryStore>,
        identity: Arc<Identity>,
        web: Arc<dyn Web>,
        changes: Changes,
        origin: Url,
    ) -> Self {
        Self {
            store,
            identity,
            web,
            changes,
            origin,
            published: Mutex::default(),
        }
    }

    /// For what somebody does to their own account.
    pub(super) fn own_audit(
        &self,
        session: &Session,
        action: &'static str,
        resource: String,
    ) -> AuditEntry {
        AuditEntry::by(
            &session.caller,
            &*self.identity.entropy,
            Scope::Instance,
            action,
            resource,
            (None, None),
        )
    }
}

/// For audit entries.
pub(super) fn describe(role: RoleRef, scope: Scope, end: Option<Timestamp>) -> serde_json::Value {
    serde_json::json!({ "role": role, "scope": ScopeColumns::from(scope), "expires_at": end })
}

/// Addresses are compared without case. Mail servers may tell `Ann@` from `ann@`, but hardly any does, and
/// two members with such addresses would be a trap.
pub(super) fn lowercase(address: &EmailAddress) -> String {
    address.as_str().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::permission::Permission;

    use super::*;

    #[test]
    fn no_builtin_role_lets_a_program_decide_who_gets_in() {
        for role in BuiltinRole::ALL {
            let held = for_service_account(*role).permissions();
            for permission in Permission::ALL {
                let expected = role.permissions().contains(*permission)
                    && !matches!(
                        permission,
                        Permission::MemberManage
                            | Permission::RoleManage
                            | Permission::SettingsManage
                            | Permission::PersonalDataManage
                    );
                assert_eq!(held.contains(*permission), expected, "{role} {permission}");
            }
        }
    }
}
