//! Members, roles, invitations, ways to sign in, identity providers and service accounts.

use std::collections::BTreeMap;

use mailculvert_app::identity::{self, RoleRef};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    permission::{Permission, Role, Scope, ScopeColumns},
    submission::Environment,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::{code, time};

/// `workspace_id`, `project_id`, `environment` and `resource_id`, as far as they narrow the scope.
pub fn place(scope: Scope) -> BTreeMap<&'static str, String> {
    let columns = ScopeColumns::from(scope);
    let parts = [
        ("workspace_id", columns.workspace.map(|id| id.to_string())),
        ("project_id", columns.project.map(|id| id.to_string())),
        ("environment", columns.environment.map(|e| e.to_string())),
        ("resource_id", columns.resource.map(|id| id.to_string())),
    ];
    let parts = parts.into_iter().filter_map(|(k, v)| Some((k, v?)));
    parts.collect()
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Grant {
    pub id: String,
    /// A user or a service account.
    pub principal_id: String,
    /// The code of a builtin role, or the identifier of a custom one.
    pub role: String,
    pub role_name: String,
    #[schema(value_type = Vec<code::Permission>)]
    pub permissions: Vec<Permission>,
    /// Empty for the whole instance.
    pub scope: BTreeMap<&'static str, String>,
    #[schema(required)]
    pub expires_at: Option<String>,
    /// The identity provider whose groups gave it. It comes back with the next sign-in.
    #[schema(required)]
    pub identity_provider_id: Option<String>,
    pub granted_by: String,
    pub created_at: String,
}

impl From<identity::GrantRecord> for Grant {
    fn from(record: identity::GrantRecord) -> Self {
        let grant = &record.grant;
        Self {
            id: record.id.to_string(),
            principal_id: grant.principal().to_string(),
            role: record.role.to_string(),
            role_name: match (record.role, grant.role()) {
                (RoleRef::Builtin(role), _) => role.to_string(),
                (_, Role::Custom(role)) => role.name().to_owned(),
                (role, Role::Builtin(_)) => role.to_string(),
            },
            permissions: grant.role().permissions().iter().collect(),
            scope: place(grant.scope()),
            expires_at: grant.expires_at().map(time),
            identity_provider_id: record.provider.map(|id| id.to_string()),
            granted_by: record.granted_by,
            created_at: time(record.created_at),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Member {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub disabled: bool,
    pub second_factor: bool,
    pub created_at: String,
    #[schema(required)]
    pub last_sign_in_at: Option<String>,
    /// Only those that the caller manages.
    pub grants: Vec<Grant>,
}

impl From<identity::Member> for Member {
    fn from(member: identity::Member) -> Self {
        Self {
            id: member.id.to_string(),
            email: member.email,
            display_name: member.display_name,
            disabled: member.disabled,
            second_factor: member.second_factor,
            created_at: time(member.created_at),
            last_sign_in_at: member.last_sign_in_at.map(time),
            grants: member.grants.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EffectivePermission {
    #[schema(value_type = code::Permission)]
    pub permission: Permission,
    /// Where it comes from.
    pub grant_id: String,
}

impl From<identity::Held> for EffectivePermission {
    fn from(held: identity::Held) -> Self {
        Self {
            permission: held.permission,
            grant_id: held.grant.to_string(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CustomRole {
    pub id: String,
    /// Null for a role that every workspace can use.
    #[schema(required)]
    pub workspace_id: Option<String>,
    pub name: String,
    #[schema(value_type = Vec<code::Permission>)]
    pub permissions: Vec<Permission>,
    pub version: i64,
}

impl From<identity::RoleRecord> for CustomRole {
    fn from(record: identity::RoleRecord) -> Self {
        let workspace = ScopeColumns::from(record.role.scope()).workspace;
        Self {
            id: record.id.to_string(),
            workspace_id: workspace.map(|id| id.to_string()),
            name: record.role.name().to_owned(),
            permissions: record.role.permissions().iter().collect(),
            version: record.version,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Invitation {
    pub id: String,
    pub email: String,
    pub role: String,
    pub scope: BTreeMap<&'static str, String>,
    /// Of the grant that the invitation gives.
    #[schema(required)]
    pub grant_expires_at: Option<String>,
    pub invited_by: String,
    pub created_at: String,
    pub expires_at: String,
}

impl From<identity::Invitation> for Invitation {
    fn from(invitation: identity::Invitation) -> Self {
        Self {
            id: invitation.id.to_string(),
            email: invitation.email,
            role: invitation.role.to_string(),
            scope: place(invitation.scope),
            grant_expires_at: invitation.grant_expires_at.map(time),
            invited_by: invitation.invited_by.to_string(),
            created_at: time(invitation.created_at),
            expires_at: time(invitation.expires_at),
        }
    }
}

// Does not derive `Debug`, because of the link. The same holds for everything below that shows a secret.
#[derive(Serialize, ToSchema)]
pub struct IssuedInvitation {
    pub invitation: Invitation,
    /// Shown here once and never again. Give it to the invited person.
    pub link: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Security {
    pub require_second_factor: bool,
    pub password_sign_in: bool,
    pub version: i64,
}

impl From<identity::SecuritySettings> for Security {
    fn from(settings: identity::SecuritySettings) -> Self {
        Self {
            require_second_factor: settings.require_second_factor,
            password_sign_in: settings.password_sign_in,
            version: settings.version,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSecurity {
    pub require_second_factor: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OfferedProvider {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignInOptions {
    pub password: bool,
    pub passkeys: bool,
    pub identity_providers: Vec<OfferedProvider>,
}

impl From<identity::SignInOptions> for SignInOptions {
    fn from(options: identity::SignInOptions) -> Self {
        let providers = options.providers.into_iter();
        let providers = providers.map(|(id, name)| OfferedProvider {
            id: id.to_string(),
            name: name.as_str().to_owned(),
        });
        Self {
            password: options.password,
            passkeys: options.passkeys,
            identity_providers: providers.collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Departure {
    /// Open it in this browser. The provider sends the browser back to `/sign-in/oidc`.
    pub authorization_url: String,
}

#[derive(Serialize, ToSchema)]
pub struct PasskeyChallenge {
    /// Send it back with the answer.
    pub challenge: String,
    /// For `navigator.credentials`, with binary values in base64url.
    #[schema(value_type = BTreeMap<String, Value>)]
    pub options: Value,
}

impl From<identity::PasskeyChallenge> for PasskeyChallenge {
    fn from(challenge: identity::PasskeyChallenge) -> Self {
        Self {
            challenge: challenge.challenge,
            options: challenge.options,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Passkey {
    pub id: String,
    pub name: String,
    pub created_at: String,
    #[schema(required)]
    pub last_used_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Factors {
    pub password: bool,
    pub totp: bool,
    pub passkeys: Vec<Passkey>,
    pub recovery_codes_left: u32,
}

impl From<identity::Factors> for Factors {
    fn from(factors: identity::Factors) -> Self {
        let passkeys = factors.passkeys.into_iter().map(|passkey| Passkey {
            id: passkey.id.to_string(),
            name: passkey.name,
            created_at: time(passkey.created_at),
            last_used_at: passkey.last_used_at.map(time),
        });
        Self {
            password: factors.password,
            totp: factors.totp,
            passkeys: passkeys.collect(),
            recovery_codes_left: factors.recovery_codes_left,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct TotpEnrollment {
    /// Send it back with the first code.
    pub challenge: String,
    /// In base32, to type it in.
    pub secret: String,
    /// `otpauth://`, for a QR code.
    pub url: String,
}

/// Recovery codes, shown here once and never again. Null when the user has some already.
#[derive(Serialize, ToSchema)]
pub struct Enrolled {
    #[schema(required)]
    pub recovery_codes: Option<Vec<String>>,
}

impl From<Option<Vec<Secret<String>>>> for Enrolled {
    fn from(codes: Option<Vec<Secret<String>>>) -> Self {
        Self {
            recovery_codes: codes.map(shown),
        }
    }
}

pub fn shown(codes: Vec<Secret<String>>) -> Vec<String> {
    codes.iter().map(|code| code.expose().clone()).collect()
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OpenSession {
    pub id: String,
    /// The one that asks.
    pub current: bool,
    pub created_at: String,
    pub last_seen_at: String,
    pub expires_at: String,
    pub source: String,
    pub user_agent: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SignInEvent {
    pub id: String,
    pub at: String,
    /// `password`, `passkey`, `oidc`, `invitation`, `recovery`, `setup`, or `verify` for a repeated check.
    pub method: String,
    pub succeeded: bool,
    pub source: String,
}

impl From<identity::PastLogin> for SignInEvent {
    fn from(login: identity::PastLogin) -> Self {
        Self {
            id: login.id.to_string(),
            at: time(login.at),
            method: login.method,
            succeeded: login.succeeded,
            source: login.source,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityLink {
    pub id: String,
    pub identity_provider_id: String,
    pub name: String,
    pub created_at: String,
    #[schema(required)]
    pub last_used_at: Option<String>,
}

impl From<identity::IdentityLink> for IdentityLink {
    fn from(link: identity::IdentityLink) -> Self {
        Self {
            id: link.id.to_string(),
            identity_provider_id: link.provider.to_string(),
            name: link.provider_name,
            created_at: time(link.created_at),
            last_used_at: link.last_used_at.map(time),
        }
    }
}

/// What members of a group may do.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderRule {
    /// Null for everybody who signs in through the provider.
    #[schema(required)]
    pub group: Option<String>,
    pub role: String,
    #[schema(required)]
    pub workspace_id: Option<String>,
    #[schema(required)]
    pub project_id: Option<String>,
    #[schema(required, value_type = Option<code::Environment>)]
    pub environment: Option<Environment>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityProvider {
    pub id: String,
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret_set: bool,
    pub groups_claim: String,
    pub domains: Vec<String>,
    pub rules: Vec<ProviderRule>,
    pub satisfies_second_factor: bool,
    pub allow_internal_destination: bool,
    pub enabled: bool,
    pub version: i64,
}

impl From<identity::IdentityProvider> for IdentityProvider {
    fn from(provider: identity::IdentityProvider) -> Self {
        let rules = provider.rules.into_iter().map(|rule| {
            let place = ScopeColumns::from(rule.scope);
            ProviderRule {
                group: rule.group,
                role: rule.role.to_string(),
                workspace_id: place.workspace.map(|id| id.to_string()),
                project_id: place.project.map(|id| id.to_string()),
                environment: place.environment,
            }
        });
        let domains = provider.domains.iter();
        Self {
            id: provider.id.to_string(),
            name: provider.name.as_str().to_owned(),
            issuer: provider.issuer,
            client_id: provider.client_id,
            client_secret_set: provider.has_secret,
            groups_claim: provider.groups_claim,
            domains: domains.map(|domain| domain.as_str().to_owned()).collect(),
            rules: rules.collect(),
            satisfies_second_factor: provider.satisfies_second_factor,
            allow_internal_destination: provider.allow_internal,
            enabled: provider.enabled,
            version: provider.version,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceToken {
    pub id: String,
    pub name: String,
    pub allowed_networks: Vec<String>,
    pub created_at: String,
    pub expires_at: String,
    #[schema(required)]
    pub revoked_at: Option<String>,
    /// Up to a minute old.
    #[schema(required)]
    pub last_used_at: Option<String>,
}

impl From<identity::ServiceToken> for ServiceToken {
    fn from(token: identity::ServiceToken) -> Self {
        Self {
            id: token.id.to_string(),
            name: token.name,
            allowed_networks: super::texts(token.allowed_networks),
            created_at: time(token.created_at),
            expires_at: time(token.expires_at),
            revoked_at: token.revoked_at.map(time),
            last_used_at: token.last_used_at.map(time),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccount {
    pub id: String,
    #[schema(required)]
    pub workspace_id: Option<String>,
    pub name: String,
    pub disabled: bool,
    pub created_at: String,
    pub grants: Vec<Grant>,
    pub tokens: Vec<ServiceToken>,
}

impl From<identity::ServiceAccount> for ServiceAccount {
    fn from(account: identity::ServiceAccount) -> Self {
        Self {
            id: account.id.to_string(),
            workspace_id: account.workspace.map(|id| id.to_string()),
            name: account.name,
            disabled: account.disabled,
            created_at: time(account.created_at),
            grants: account.grants.into_iter().map(Into::into).collect(),
            tokens: account.tokens.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct IssuedServiceToken {
    pub token: ServiceToken,
    /// Shown here once and never again. Send it as `Authorization: Bearer`.
    pub secret: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExpiringCredential {
    /// `api`, `smtp`, `service_account_token`, or `previous_secret` of a rotated credential.
    pub kind: String,
    pub id: String,
    pub name: String,
    pub scope: BTreeMap<&'static str, String>,
    pub expires_at: String,
}

impl From<identity::Expiring> for ExpiringCredential {
    fn from(expiring: identity::Expiring) -> Self {
        Self {
            kind: expiring.kind,
            id: expiring.id,
            name: expiring.name,
            scope: place(expiring.scope),
            expires_at: time(expiring.expires_at),
        }
    }
}
