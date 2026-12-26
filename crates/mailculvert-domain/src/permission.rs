//! Who may do what, and where (architecture section 9). Everything is denied unless a grant allows it.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    error::{ErrorCode, codes},
    id::{
        CredentialId, InvalidId, MessageId, ProjectId, ServiceAccountId, SourceId, SubmissionId,
        UserId, WorkspaceId,
    },
    submission::{Environment, TenantScope},
    time::Timestamp,
};

codes! {
    Permission {
        MessageRead = "message.read",
        MessageReadSensitive = "message.read_sensitive",
        MessageSubmit = "message.submit",
        MessageTest = "message.test",
        MessageReplay = "message.replay",
        MessageResolveUnknown = "message.resolve_unknown",
        QueueControl = "queue.control",
        ClassHighPriority = "class.high_priority",
        ProviderRead = "provider.read",
        QuotaRead = "quota.read",
        RouteRead = "route.read",
        MetricsRead = "metrics.read",
        ProviderManage = "provider.manage",
        RouteManage = "route.manage",
        QuotaManage = "quota.manage",
        SourceManage = "source.manage",
        CredentialManage = "credential.manage",
        ProjectManage = "project.manage",
        MemberManage = "member.manage",
        RoleManage = "role.manage",
        AlertManage = "alert.manage",
        IncidentAcknowledge = "incident.acknowledge",
        AuditRead = "audit.read",
        ExportCreate = "export.create",
        PersonalDataManage = "personal_data.manage",
        SettingsManage = "settings.manage",
        StorageManage = "storage.manage",
        BackupManage = "backup.manage",
        KeyManage = "key.manage",
    }

    BuiltinRole {
        SuperAdmin = "super_admin",
        Admin = "admin",
        Operator = "operator",
        Developer = "developer",
        Viewer = "viewer",
    }
}

const _: () = assert!(Permission::ALL.len() <= u32::BITS as usize);

/// Serialized as the list of permission codes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PermissionSet(u32);

impl PermissionSet {
    pub const fn of(permissions: &[Permission]) -> Self {
        let mut bits = 0;
        let mut i = 0;
        while i < permissions.len() {
            bits |= 1 << permissions[i] as u32;
            i += 1;
        }
        Self(bits)
    }

    pub const fn contains(self, permission: Permission) -> bool {
        self.0 & (1 << permission as u32) != 0
    }

    pub const fn is_subset(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub fn iter(self) -> impl Iterator<Item = Permission> {
        Permission::ALL
            .iter()
            .copied()
            .filter(move |permission| self.contains(*permission))
    }
}

impl fmt::Debug for PermissionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl Serialize for PermissionSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for PermissionSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<Permission>::deserialize(deserializer).map(|list| Self::of(&list))
    }
}

impl BuiltinRole {
    pub const fn permissions(self) -> PermissionSet {
        use Permission as P;

        const EVERYTHING: PermissionSet = PermissionSet::of(Permission::ALL);
        const VIEWER: PermissionSet = PermissionSet::of(&[
            P::MessageRead,
            P::ProviderRead,
            P::QuotaRead,
            P::RouteRead,
            P::MetricsRead,
        ]);
        match self {
            Self::SuperAdmin => EVERYTHING,
            Self::Admin => EVERYTHING.without(PermissionSet::of(&[
                P::MessageReadSensitive,
                P::SettingsManage,
                P::StorageManage,
                P::BackupManage,
                P::KeyManage,
            ])),
            Self::Operator => VIEWER.union(PermissionSet::of(&[
                P::MessageReplay,
                P::MessageResolveUnknown,
                P::QueueControl,
                P::IncidentAcknowledge,
            ])),
            Self::Developer => VIEWER.union(PermissionSet::of(&[
                P::MessageSubmit,
                P::MessageTest,
                P::CredentialManage,
            ])),
            Self::Viewer => VIEWER,
        }
    }
}

const MAX_ROLE_NAME: usize = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidRole {
    #[error("the role name is empty, too long or contains a control character")]
    Name,
    #[error("the role has no permissions")]
    NoPermissions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomRole {
    workspace: Option<WorkspaceId>,
    name: String,
    permissions: PermissionSet,
}

impl CustomRole {
    /// Without a workspace the role belongs to the instance and every workspace can use it.
    pub fn new(
        workspace: Option<WorkspaceId>,
        name: String,
        permissions: PermissionSet,
    ) -> Result<Self, InvalidRole> {
        if name.trim().is_empty() || name.len() > MAX_ROLE_NAME || name.contains(char::is_control) {
            return Err(InvalidRole::Name);
        }
        if permissions.is_empty() {
            return Err(InvalidRole::NoPermissions);
        }
        Ok(Self {
            workspace,
            name,
            permissions,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn permissions(&self) -> PermissionSet {
        self.permissions
    }

    /// Where the role belongs, and so where `role.manage` is needed to change it.
    pub fn scope(&self) -> Scope {
        self.workspace
            .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    Builtin(BuiltinRole),
    Custom(CustomRole),
}

impl Role {
    pub const fn permissions(&self) -> PermissionSet {
        match self {
            Self::Builtin(role) => role.permissions(),
            Self::Custom(role) => role.permissions(),
        }
    }
}

/// Enums over identifiers of different kinds. The text form is the identifier itself, whose
/// prefix names the kind.
macro_rules! id_kinds {
    ($($(#[$doc:meta])* $name:ident { $($variant:ident($id:ident)),+ $(,)? })+) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($variant($id)),+ }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self { $(Self::$variant(id) => id.fmt(f)),+ }
            }
        }

        impl FromStr for $name {
            type Err = InvalidId;

            fn from_str(text: &str) -> Result<Self, InvalidId> {
                $(if let Ok(id) = text.parse() {
                    return Ok(Self::$variant(id));
                })+
                Err(InvalidId)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
            }
        }
    )+};
}

id_kinds! {
    Principal {
        User(UserId),
        ServiceAccount(ServiceAccountId),
        Credential(CredentialId),
    }

    /// A single thing inside an environment.
    Resource {
        Submission(SubmissionId),
        Message(MessageId),
        Credential(CredentialId),
        Source(SourceId),
    }
}

/// A place in the tree instance > workspace > project > environment > resource. Every scope names
/// all its parents. Take them from the stored row, never from the request alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "ScopeColumns", into = "ScopeColumns")]
pub enum Scope {
    Instance,
    Workspace {
        workspace: WorkspaceId,
    },
    Project {
        workspace: WorkspaceId,
        project: ProjectId,
    },
    Environment(TenantScope),
    Resource {
        tenant: TenantScope,
        resource: Resource,
    },
}

/// The flat form of a [`Scope`], as stored. Empty from some level on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeColumns {
    pub workspace: Option<WorkspaceId>,
    pub project: Option<ProjectId>,
    pub environment: Option<Environment>,
    pub resource: Option<Resource>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the scope leaves out one of its parents")]
pub struct IncompleteScope;

impl TryFrom<ScopeColumns> for Scope {
    type Error = IncompleteScope;

    fn try_from(columns: ScopeColumns) -> Result<Self, IncompleteScope> {
        let ScopeColumns {
            workspace,
            project,
            environment,
            resource,
        } = columns;
        match (workspace, project, environment, resource) {
            (None, None, None, None) => Ok(Self::Instance),
            (Some(workspace), None, None, None) => Ok(Self::Workspace { workspace }),
            (Some(workspace), Some(project), None, None) => {
                Ok(Self::Project { workspace, project })
            }
            (Some(workspace), Some(project), Some(environment), resource) => {
                let tenant = TenantScope {
                    workspace,
                    project,
                    environment,
                };
                Ok(
                    resource.map_or(Self::Environment(tenant), |resource| Self::Resource {
                        tenant,
                        resource,
                    }),
                )
            }
            _ => Err(IncompleteScope),
        }
    }
}

impl From<Scope> for ScopeColumns {
    fn from(scope: Scope) -> Self {
        let tenant_columns = |tenant: TenantScope, resource| Self {
            workspace: Some(tenant.workspace),
            project: Some(tenant.project),
            environment: Some(tenant.environment),
            resource,
        };
        match scope {
            Scope::Instance => Self::default(),
            Scope::Workspace { workspace } => Self {
                workspace: Some(workspace),
                ..Self::default()
            },
            Scope::Project { workspace, project } => Self {
                workspace: Some(workspace),
                project: Some(project),
                ..Self::default()
            },
            Scope::Environment(tenant) => tenant_columns(tenant, None),
            Scope::Resource { tenant, resource } => tenant_columns(tenant, Some(resource)),
        }
    }
}

impl Scope {
    /// Whether `inner` is this scope or lies below it.
    pub fn contains(self, inner: Self) -> bool {
        fn covers<T: PartialEq>(outer: Option<T>, inner: Option<T>) -> bool {
            outer.is_none() || outer == inner
        }
        let (outer, inner) = (ScopeColumns::from(self), ScopeColumns::from(inner));
        covers(outer.workspace, inner.workspace)
            && covers(outer.project, inner.project)
            && covers(outer.environment, inner.environment)
            && covers(outer.resource, inner.resource)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    principal: Principal,
    role: Role,
    scope: Scope,
    expires_at: Option<Timestamp>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the role belongs to another workspace")]
pub struct ForeignRole;

impl Grant {
    pub fn new(
        principal: Principal,
        role: Role,
        scope: Scope,
        expires_at: Option<Timestamp>,
    ) -> Result<Self, ForeignRole> {
        match &role {
            Role::Custom(custom) if !custom.scope().contains(scope) => Err(ForeignRole),
            _ => Ok(Self {
                principal,
                role,
                scope,
                expires_at,
            }),
        }
    }

    pub const fn principal(&self) -> Principal {
        self.principal
    }

    pub const fn role(&self) -> &Role {
        &self.role
    }

    pub const fn scope(&self) -> Scope {
        self.scope
    }

    pub const fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }

    fn covers(&self, principal: Principal, scope: Scope, now: Timestamp) -> bool {
        self.principal == principal
            && self.expires_at.is_none_or(|end| now < end)
            && self.scope.contains(scope)
    }

    fn lasts_as_long_as(&self, other: &Self) -> bool {
        match (self.expires_at, other.expires_at) {
            (None, _) => true,
            (Some(own), Some(other)) => own >= other,
            (Some(_), None) => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Denied {
    /// No grant covers the scope, so the caller must not learn whether it exists.
    #[error("no grant covers the scope")]
    OutsideScope,
    #[error("the caller lacks the permission")]
    MissingPermission,
}

impl From<Denied> for ErrorCode {
    fn from(denied: Denied) -> Self {
        match denied {
            Denied::OutsideScope => Self::NotFound,
            Denied::MissingPermission => Self::PermissionDenied,
        }
    }
}

/// The only access check. Returns the grant that allows the request.
pub fn authorize(
    principal: Principal,
    grants: &[Grant],
    permission: Permission,
    scope: Scope,
    now: Timestamp,
) -> Result<&Grant, Denied> {
    let mut denied = Denied::OutsideScope;
    for grant in grants.iter().filter(|g| g.covers(principal, scope, now)) {
        if grant.role.permissions().contains(permission) {
            return Ok(grant);
        }
        denied = Denied::MissingPermission;
    }
    Err(denied)
}

/// Every permission the principal has at `scope`, once for each grant it comes from.
pub fn effective_permissions(
    principal: Principal,
    grants: &[Grant],
    scope: Scope,
    now: Timestamp,
) -> impl Iterator<Item = (Permission, &Grant)> {
    Permission::ALL.iter().flat_map(move |permission| {
        grants
            .iter()
            .filter(move |g| g.covers(principal, scope, now))
            .filter(move |g| g.role.permissions().contains(*permission))
            .map(move |grant| (*permission, grant))
    })
}

/// Whether `assigner` may create `new`: `member.manage` at its scope, and every permission in its
/// role held there for at least as long. Otherwise a temporary administrator could make itself
/// permanent.
pub fn may_assign(
    assigner: Principal,
    grants: &[Grant],
    new: &Grant,
    now: Timestamp,
) -> Result<(), Denied> {
    authorize(assigner, grants, Permission::MemberManage, new.scope, now)?;
    let held = grants
        .iter()
        .filter(|g| g.covers(assigner, new.scope, now) && g.lasts_as_long_as(new));
    within(new.role.permissions(), held)
}

/// Whether `editor` may create `role` or change an existing role into it. Without this check an
/// administrator could add permissions to a role that they already hold. A role has no end, so what
/// the editor holds for a time does not count.
pub fn may_define_role(
    editor: Principal,
    grants: &[Grant],
    role: &CustomRole,
    now: Timestamp,
) -> Result<(), Denied> {
    authorize(editor, grants, Permission::RoleManage, role.scope(), now)?;
    let held = grants
        .iter()
        .filter(|g| g.expires_at.is_none() && g.covers(editor, role.scope(), now));
    within(role.permissions, held)
}

fn within<'a>(wanted: PermissionSet, held: impl Iterator<Item = &'a Grant>) -> Result<(), Denied> {
    let held = held.fold(PermissionSet::default(), |all, grant| {
        all.union(grant.role.permissions())
    });
    if wanted.is_subset(held) {
        Ok(())
    } else {
        Err(Denied::MissingPermission)
    }
}

#[cfg(test)]
mod tests {
    use proptest::{prelude::*, sample::select};

    use super::*;

    const NOW: Timestamp = Timestamp::from_micros(1_000);

    fn workspace(n: u8) -> WorkspaceId {
        WorkspaceId::new(NOW, [n; 10])
    }

    fn project(n: u8) -> ProjectId {
        ProjectId::new(NOW, [n; 10])
    }

    fn user(n: u8) -> Principal {
        Principal::User(UserId::new(NOW, [n; 10]))
    }

    fn in_workspace(n: u8) -> Scope {
        Scope::Workspace {
            workspace: workspace(n),
        }
    }

    fn grant(role: BuiltinRole, scope: Scope) -> Grant {
        Grant::new(user(1), Role::Builtin(role), scope, None).unwrap()
    }

    fn custom(owner: Option<WorkspaceId>, permissions: &[Permission]) -> CustomRole {
        CustomRole::new(owner, "Custom".into(), PermissionSet::of(permissions)).unwrap()
    }

    #[test]
    fn builtin_roles_match_the_contract_table() {
        // Columns: super admin, admin, operator, developer, viewer.
        let table = [
            ("message.read", "yyyyy"),
            ("message.read_sensitive", "y----"),
            ("message.submit", "yy-y-"),
            ("message.test", "yy-y-"),
            ("message.replay", "yyy--"),
            ("message.resolve_unknown", "yyy--"),
            ("queue.control", "yyy--"),
            ("class.high_priority", "yy---"),
            ("provider.read", "yyyyy"),
            ("quota.read", "yyyyy"),
            ("route.read", "yyyyy"),
            ("metrics.read", "yyyyy"),
            ("provider.manage", "yy---"),
            ("route.manage", "yy---"),
            ("quota.manage", "yy---"),
            ("source.manage", "yy---"),
            ("credential.manage", "yy-y-"),
            ("project.manage", "yy---"),
            ("member.manage", "yy---"),
            ("role.manage", "yy---"),
            ("alert.manage", "yy---"),
            ("incident.acknowledge", "yyy--"),
            ("audit.read", "yy---"),
            ("export.create", "yy---"),
            ("personal_data.manage", "yy---"),
            ("settings.manage", "y----"),
            ("storage.manage", "y----"),
            ("backup.manage", "y----"),
            ("key.manage", "y----"),
        ];
        assert_eq!(table.len(), Permission::ALL.len());
        for (code, columns) in table {
            let permission: Permission = code.parse().unwrap();
            for (role, cell) in BuiltinRole::ALL.iter().zip(columns.chars()) {
                let held = role.permissions().contains(permission);
                assert_eq!(held, cell == 'y', "{role} {code}");
            }
        }
    }

    #[test]
    fn a_project_is_never_matched_in_another_workspace() {
        let own = Scope::Project {
            workspace: workspace(1),
            project: project(7),
        };
        let forged = Scope::Project {
            workspace: workspace(2),
            project: project(7),
        };
        let grants = [grant(BuiltinRole::Admin, own)];
        let check = |scope| authorize(user(1), &grants, Permission::MessageRead, scope, NOW);
        assert!(check(own).is_ok());
        assert_eq!(check(forged), Err(Denied::OutsideScope));
        assert_eq!(check(in_workspace(1)), Err(Denied::OutsideScope));
    }

    #[test]
    fn a_scope_without_its_parents_cannot_be_loaded() {
        let columns = ScopeColumns {
            project: Some(project(1)),
            ..ScopeColumns::default()
        };
        assert_eq!(Scope::try_from(columns), Err(IncompleteScope));
        let json = serde_json::to_string(&columns).unwrap();
        assert!(serde_json::from_str::<Scope>(&json).is_err());
    }

    #[test]
    fn denial_hides_what_is_outside_the_scope() {
        let grants = [grant(BuiltinRole::Viewer, in_workspace(1))];
        let check = |principal, scope| {
            authorize(principal, &grants, Permission::RouteManage, scope, NOW)
                .map_err(ErrorCode::from)
        };
        assert_eq!(
            check(user(1), in_workspace(1)),
            Err(ErrorCode::PermissionDenied)
        );
        assert_eq!(check(user(1), in_workspace(2)), Err(ErrorCode::NotFound));
        assert_eq!(check(user(2), in_workspace(1)), Err(ErrorCode::NotFound));
    }

    #[test]
    fn a_grant_ends_at_its_expiry() {
        let role = Role::Builtin(BuiltinRole::Viewer);
        let until = |end| [Grant::new(user(1), role.clone(), Scope::Instance, Some(end)).unwrap()];
        let read = |grants: &[Grant]| {
            authorize(
                user(1),
                grants,
                Permission::MessageRead,
                Scope::Instance,
                NOW,
            )
            .is_ok()
        };
        assert!(read(&until(Timestamp::from_micros(1_001))));
        assert!(!read(&until(NOW)));
    }

    #[test]
    fn nobody_assigns_above_or_outside_their_own_role() {
        let grants = [grant(BuiltinRole::Admin, in_workspace(1))];
        let assign = |role, scope, end| {
            let new = Grant::new(user(2), role, scope, end).unwrap();
            may_assign(user(1), &grants, &new, NOW)
        };
        let builtin = Role::Builtin;
        assert_eq!(
            assign(builtin(BuiltinRole::Admin), in_workspace(1), None),
            Ok(())
        );
        assert_eq!(
            assign(builtin(BuiltinRole::SuperAdmin), in_workspace(1), None),
            Err(Denied::MissingPermission)
        );
        for scope in [Scope::Instance, in_workspace(2)] {
            assert_eq!(
                assign(builtin(BuiltinRole::Viewer), scope, None),
                Err(Denied::OutsideScope)
            );
        }
        let sensitive = custom(None, &[Permission::MessageReadSensitive]);
        assert_eq!(
            assign(Role::Custom(sensitive), in_workspace(1), None),
            Err(Denied::MissingPermission)
        );

        let developer = [grant(BuiltinRole::Developer, in_workspace(1))];
        let viewer = grant(BuiltinRole::Viewer, in_workspace(1));
        assert_eq!(
            may_assign(user(1), &developer, &viewer, NOW),
            Err(Denied::MissingPermission)
        );
    }

    #[test]
    fn a_temporary_administrator_cannot_become_permanent() {
        let end = Timestamp::from_micros(5_000);
        let admin = |expires_at| {
            Grant::new(
                user(1),
                Role::Builtin(BuiltinRole::Admin),
                in_workspace(1),
                expires_at,
            )
            .unwrap()
        };
        let own = [admin(Some(end))];
        let assign = |expires_at| may_assign(user(1), &own, &admin(expires_at), NOW);
        assert_eq!(assign(Some(end)), Ok(()));
        assert_eq!(assign(None), Err(Denied::MissingPermission));
        assert_eq!(
            assign(Some(end.plus(std::time::Duration::from_secs(1)))),
            Err(Denied::MissingPermission)
        );
    }

    #[test]
    fn a_custom_role_stays_in_its_workspace_and_below_its_editor() {
        let role = custom(Some(workspace(1)), &[Permission::MessageRead]);
        let assign = |scope| Grant::new(user(2), Role::Custom(role.clone()), scope, None);
        assert!(assign(in_workspace(1)).is_ok());
        assert_eq!(assign(in_workspace(2)), Err(ForeignRole));
        assert_eq!(assign(Scope::Instance), Err(ForeignRole));

        let grants = [grant(BuiltinRole::Admin, in_workspace(1))];
        let define = |role: &CustomRole| may_define_role(user(1), &grants, role, NOW);
        assert_eq!(define(&role), Ok(()));
        let above = custom(Some(workspace(1)), &[Permission::MessageReadSensitive]);
        assert_eq!(define(&above), Err(Denied::MissingPermission));
        let shared = custom(None, &[Permission::MessageRead]);
        assert_eq!(define(&shared), Err(Denied::OutsideScope));

        // Whoever also holds the role for good would keep what they add to it.
        let temporary = Grant::new(
            user(1),
            Role::Builtin(BuiltinRole::Admin),
            in_workspace(1),
            Some(Timestamp::from_micros(5_000)),
        );
        let temporary = [temporary.unwrap()];
        assert_eq!(
            may_define_role(user(1), &temporary, &role, NOW),
            Err(Denied::MissingPermission)
        );
    }

    #[test]
    fn permission_sets_are_stored_as_codes() {
        let set = PermissionSet::of(&[Permission::KeyManage, Permission::MessageRead]);
        let json = serde_json::to_string(&set).unwrap();
        assert_eq!(json, r#"["message.read","key.manage"]"#);
        assert_eq!(serde_json::from_str::<PermissionSet>(&json).unwrap(), set);
        assert!(serde_json::from_str::<PermissionSet>(r#"["everything"]"#).is_err());
    }

    /// Few distinct IDs, so that scopes often share some of their parents.
    fn scopes() -> impl Strategy<Value = Scope> {
        (0..5, 1..3_u8, 1..3_u8, select(Environment::ALL), 1..3_u8).prop_map(
            |(depth, w, p, environment, r)| {
                let columns = ScopeColumns {
                    workspace: (depth > 0).then(|| workspace(w)),
                    project: (depth > 1).then(|| project(p)),
                    environment: (depth > 2).then_some(environment),
                    resource: (depth > 3).then(|| Resource::Message(MessageId::new(NOW, [r; 10]))),
                };
                columns.try_into().unwrap()
            },
        )
    }

    fn grants() -> impl Strategy<Value = Vec<Grant>> {
        let one = (
            1..3_u8,
            select(BuiltinRole::ALL),
            scopes(),
            prop::option::of(0..2_000_i64),
        )
            .prop_map(|(who, role, scope, end)| {
                let end = end.map(Timestamp::from_micros);
                Grant::new(user(who), Role::Builtin(role), scope, end).unwrap()
            });
        prop::collection::vec(one, 0..6)
    }

    /// Independent of `Scope::contains`: walks up from the inner scope one level at a time.
    fn ancestors(scope: Scope) -> Vec<Scope> {
        let mut columns = ScopeColumns::from(scope);
        let mut all = vec![scope];
        while columns != ScopeColumns::default() {
            if columns.resource.take().is_none()
                && columns.environment.take().is_none()
                && columns.project.take().is_none()
            {
                columns.workspace = None;
            }
            all.push(columns.try_into().unwrap());
        }
        all
    }

    proptest! {
        #[test]
        fn access_needs_a_live_own_grant_on_an_ancestor(
            grants in grants(),
            permission in select(Permission::ALL),
            scope in scopes(),
        ) {
            let ancestors = ancestors(scope);
            let expected = grants.iter().any(|g| {
                g.principal() == user(1)
                    && ancestors.contains(&g.scope())
                    && g.expires_at().is_none_or(|end| end > NOW)
                    && g.role().permissions().contains(permission)
            });
            let allowed = authorize(user(1), &grants, permission, scope, NOW);
            prop_assert_eq!(allowed.is_ok(), expected);
        }

        #[test]
        fn removing_a_grant_never_adds_a_permission(
            grants in grants(),
            removed in any::<prop::sample::Index>(),
            scope in scopes(),
        ) {
            prop_assume!(!grants.is_empty());
            let mut fewer = grants.clone();
            fewer.remove(removed.index(grants.len()));
            for permission in Permission::ALL {
                let check = |grants: &[Grant]| {
                    authorize(user(1), grants, *permission, scope, NOW).is_ok()
                };
                prop_assert!(check(&grants) || !check(&fewer));
            }
        }

        #[test]
        fn the_preview_agrees_with_authorize(grants in grants(), scope in scopes()) {
            let preview: Vec<_> = effective_permissions(user(1), &grants, scope, NOW).collect();
            for permission in Permission::ALL {
                let listed = preview.iter().any(|(p, _)| p == permission);
                let allowed = authorize(user(1), &grants, *permission, scope, NOW).is_ok();
                prop_assert_eq!(listed, allowed);
            }
            for (permission, grant) in preview {
                let alone = std::slice::from_ref(grant);
                prop_assert!(authorize(user(1), alone, permission, scope, NOW).is_ok());
            }
        }

        #[test]
        fn assigning_never_gives_the_target_more_than_the_assigner_has(
            grants in grants(),
            role in select(BuiltinRole::ALL),
            scope in scopes(),
            below in scopes(),
        ) {
            let new = Grant::new(user(3), Role::Builtin(role), scope, None).unwrap();
            if may_assign(user(1), &grants, &new, NOW).is_ok() {
                let given = [new];
                for (permission, _) in effective_permissions(user(3), &given, below, NOW) {
                    prop_assert!(authorize(user(1), &grants, permission, below, NOW).is_ok());
                }
            }
        }

        #[test]
        fn scopes_survive_storage(scope in scopes()) {
            let json = serde_json::to_string(&scope).unwrap();
            prop_assert_eq!(serde_json::from_str::<Scope>(&json).unwrap(), scope);
        }
    }
}
