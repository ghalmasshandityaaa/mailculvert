//! Members, their grants, custom roles, and the rules for signing in.

use mailculvert_domain::{
    error::ErrorCode,
    id::{GrantId, RoleId, UserId, WorkspaceId},
    permission::{
        CustomRole, Grant, InvalidRole, Permission, PermissionSet, Principal, Scope,
        effective_permissions,
    },
    time::Timestamp,
};
use serde_json::json;

use super::{
    AuditEntry, Caller, Directory, FieldError, Proof, RECENT, Reach, Refusal,
    directory::{GrantRecord, Member, NewGrant, RoleRecord, RoleRef, SecuritySettings, describe},
    random, right,
};

/// One permission that somebody has, and where it comes from.
#[derive(Debug)]
pub struct Held {
    pub permission: Permission,
    pub grant: GrantId,
}

/// As the client sent it, not checked yet.
#[derive(Clone, Debug)]
pub struct RoleDraft {
    pub name: String,
    pub permissions: Vec<Permission>,
}

pub(super) fn check_end(
    path: &'static str,
    end: Option<Timestamp>,
    now: Timestamp,
) -> Result<(), Refusal> {
    match end {
        Some(end) if end <= now => Err(Refusal::Invalid(vec![FieldError::new(
            path,
            "in_the_past",
            "This must be in the future.",
        )])),
        _ => Ok(()),
    }
}

impl RoleDraft {
    fn check(self, workspace: Option<WorkspaceId>) -> Result<CustomRole, Refusal> {
        let invalid =
            |path, code, message| Refusal::Invalid(vec![FieldError::new(path, code, message)]);
        // It would look like the real one.
        if self.name.trim().parse::<RoleRef>().is_ok() {
            return Err(invalid(
                "name",
                "reserved",
                "This name belongs to a builtin role.",
            ));
        }
        let permissions = PermissionSet::of(&self.permissions);
        let role = CustomRole::new(workspace, self.name, permissions);
        role.map_err(|error| match error {
            InvalidRole::Name => invalid(
                "name",
                "invalid",
                "A name has 1 to 100 characters, without control characters.",
            ),
            InvalidRole::NoPermissions => {
                invalid("permissions", "required", "Choose at least one permission.")
            }
        })
    }
}

impl Directory {
    pub(super) fn audit(
        &self,
        caller: &Caller,
        scope: Scope,
        action: &'static str,
        resource: String,
        change: (Option<serde_json::Value>, Option<serde_json::Value>),
    ) -> AuditEntry {
        AuditEntry::by(
            caller,
            &*self.identity.entropy,
            scope,
            action,
            resource,
            change,
        )
    }

    pub async fn members(
        &self,
        reach: &Reach<'_, right::MemberManage>,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<Member>, Refusal> {
        Ok(self.store.members(reach.scopes(), after, limit).await?)
    }

    pub async fn member(
        &self,
        reach: &Reach<'_, right::MemberManage>,
        id: UserId,
    ) -> Result<Member, Refusal> {
        let member = self.store.member(reach.scopes(), id).await?;
        member.ok_or(ErrorCode::NotFound.into())
    }

    /// For the whole instance: a user is the same in every workspace. Disabling ends the sessions at once.
    pub async fn set_member_disabled(
        &self,
        proof: Proof<'_, right::MemberManage>,
        id: UserId,
        disabled: bool,
    ) -> Result<(), Refusal> {
        let caller = proof.caller();
        if proof.scope() != Scope::Instance {
            return Err(ErrorCode::PermissionDenied.into());
        }
        caller.verified_within(RECENT)?;
        let action = if disabled {
            "member.disable"
        } else {
            "member.enable"
        };
        let audit = self.audit(
            caller,
            Scope::Instance,
            action,
            id.to_string(),
            (None, None),
        );
        self.store.set_member_disabled(id, disabled, audit).await?;
        self.changes.access_changed();
        tracing::info!(event = "member.state_changed", user = %id, disabled);
        Ok(())
    }

    /// Takes away everything the member has inside the scope of the proof. On the instance the user is
    /// deleted, with passkeys, links and sessions.
    pub async fn remove_member(
        &self,
        proof: Proof<'_, right::MemberManage>,
        id: UserId,
    ) -> Result<(), Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let audit = self.audit(caller, scope, "member.remove", id.to_string(), (None, None));
        self.store.remove_member(scope, id, audit).await?;
        self.changes.access_changed();
        tracing::info!(event = "member.removed", user = %id);
        Ok(())
    }

    /// What a member or service account may do at a place, and through which grant. Shows only grants
    /// that the caller may see.
    pub fn preview(
        &self,
        principal: Principal,
        grants: &[GrantRecord],
        scope: Scope,
        now: Timestamp,
    ) -> Vec<Held> {
        let held = grants.iter().flat_map(|record| {
            let alone = std::slice::from_ref(&record.grant);
            effective_permissions(principal, alone, scope, now).map(|(permission, _)| Held {
                permission,
                grant: record.id,
            })
        });
        let mut held: Vec<_> = held.collect();
        held.sort_by_key(|held| (held.permission as u32, held.grant));
        held
    }

    /// Where the grant lies, for the check that comes next.
    pub async fn locate_grant(&self, caller: &Caller, id: GrantId) -> Result<Scope, Refusal> {
        let grant = self.store.grant(&caller.visible(), id).await?;
        Ok(grant.ok_or(ErrorCode::NotFound)?.grant.scope())
    }

    /// The principal must be visible to the caller. Somebody from elsewhere gets an invitation.
    pub async fn add_grant(
        &self,
        proof: Proof<'_, right::MemberManage>,
        principal: Principal,
        role: RoleRef,
        expires_at: Option<Timestamp>,
    ) -> Result<GrantRecord, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        check_end("expires_at", expires_at, caller.now())?;
        let reach = caller.reach(right::MemberManage, Scope::Instance)?;
        let is_known = match principal {
            Principal::User(id) => self.store.member(reach.scopes(), id).await?.is_some(),
            Principal::ServiceAccount(id) => {
                let account = self.store.service_account(reach.scopes(), id).await?;
                account.is_some_and(|account| account.scope().contains(scope))
            }
            Principal::Credential(_) => false,
        };
        if !is_known {
            return Err(ErrorCode::NotFound.into());
        }
        let new = NewGrant {
            id: GrantId::new(caller.now(), random(&*self.identity.entropy)),
            principal,
            role,
            scope,
            expires_at,
        };
        let mut after = describe(role, scope, expires_at);
        after["principal"] = json!(principal);
        let (id, change) = (new.id.to_string(), (None, Some(after)));
        let audit = self.audit(caller, scope, "grant.create", id, change);
        let grant = self.store.add_grant(new, audit).await?;
        self.changes.access_changed();
        tracing::info!(event = "grant.created", grant = %grant.id);
        Ok(grant)
    }

    pub async fn set_grant_expiry(
        &self,
        proof: Proof<'_, right::MemberManage>,
        id: GrantId,
        expires_at: Option<Timestamp>,
    ) -> Result<GrantRecord, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        check_end("expires_at", expires_at, caller.now())?;
        let change = (None, Some(json!({ "expires_at": expires_at })));
        let audit = self.audit(caller, scope, "grant.change", id.to_string(), change);
        let grant = self.store.set_grant_expiry(id, expires_at, audit).await?;
        self.changes.access_changed();
        Ok(grant)
    }

    pub async fn remove_grant(
        &self,
        proof: Proof<'_, right::MemberManage>,
        id: GrantId,
    ) -> Result<(), Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let audit = self.audit(caller, scope, "grant.remove", id.to_string(), (None, None));
        self.store.remove_grant(id, audit).await?;
        self.changes.access_changed();
        tracing::info!(event = "grant.removed", grant = %id);
        Ok(())
    }

    /// Roles that somebody inside the scopes can be given.
    pub async fn roles(
        &self,
        reach: &Reach<'_, right::MemberManage>,
        after: Option<RoleId>,
        limit: u32,
    ) -> Result<Vec<RoleRecord>, Refusal> {
        Ok(self.store.roles(reach.scopes(), after, limit).await?)
    }

    pub async fn locate_role(&self, caller: &Caller, id: RoleId) -> Result<Scope, Refusal> {
        let role = self.store.role(&caller.visible(), id).await?;
        Ok(role.ok_or(ErrorCode::NotFound)?.role.scope())
    }

    fn role_place(scope: Scope) -> Result<Option<WorkspaceId>, Refusal> {
        match scope {
            Scope::Instance => Ok(None),
            Scope::Workspace { workspace } => Ok(Some(workspace)),
            _ => Err(ErrorCode::ValidationFailed.into()),
        }
    }

    pub async fn create_role(
        &self,
        proof: Proof<'_, right::RoleManage>,
        draft: RoleDraft,
    ) -> Result<RoleRecord, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let new = RoleRecord {
            id: RoleId::new(caller.now(), random(&*self.identity.entropy)),
            role: draft.check(Self::role_place(scope)?)?,
            version: 1,
        };
        let after = json!({ "name": new.role.name(), "permissions": new.role.permissions() });
        let change = (None, Some(after));
        let audit = self.audit(caller, scope, "role.create", new.id.to_string(), change);
        self.store.create_role(new.clone(), audit).await?;
        Ok(new)
    }

    /// Counts at once for everybody who has the role.
    pub async fn change_role(
        &self,
        proof: Proof<'_, right::RoleManage>,
        id: RoleId,
        version: i64,
        draft: RoleDraft,
    ) -> Result<RoleRecord, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let role = draft.check(Self::role_place(scope)?)?;
        let after = json!({ "name": role.name(), "permissions": role.permissions() });
        let change = (None, Some(after));
        let audit = self.audit(caller, scope, "role.change", id.to_string(), change);
        let role = RoleRecord { id, role, version };
        let changed = self.store.change_role(role, audit).await?;
        self.changes.access_changed();
        Ok(changed)
    }

    pub async fn remove_role(
        &self,
        proof: Proof<'_, right::RoleManage>,
        id: RoleId,
    ) -> Result<(), Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        caller.verified_within(RECENT)?;
        let audit = self.audit(caller, scope, "role.remove", id.to_string(), (None, None));
        Ok(self.store.remove_role(id, audit).await?)
    }

    pub async fn security(
        &self,
        _: Proof<'_, right::SettingsManage>,
    ) -> Result<SecuritySettings, Refusal> {
        Ok(self.store.security().await?)
    }

    /// Turning password sign-in off needs a super administrator with a passkey or a linked provider.
    pub async fn change_security(
        &self,
        proof: Proof<'_, right::SettingsManage>,
        settings: SecuritySettings,
    ) -> Result<SecuritySettings, Refusal> {
        let caller = proof.caller();
        if proof.scope() != Scope::Instance {
            return Err(ErrorCode::PermissionDenied.into());
        }
        caller.verified_within(RECENT)?;
        let change = (None, Some(json!(settings)));
        let action = "security.change";
        let audit = self.audit(
            caller,
            Scope::Instance,
            action,
            "instance".to_owned(),
            change,
        );
        let changed = self.store.change_security(settings, audit).await?;
        self.changes.access_changed();
        Ok(changed)
    }

    pub async fn workspace_requires_second_factor(
        &self,
        proof: Proof<'_, right::MemberManage>,
    ) -> Result<bool, Refusal> {
        let Scope::Workspace { workspace } = proof.scope() else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        let required = self.store.workspace_requires_second_factor(workspace);
        required.await?.ok_or(ErrorCode::NotFound.into())
    }

    /// Everybody with rights that reach into the workspace then needs one, instance administrators too.
    pub async fn set_workspace_second_factor(
        &self,
        proof: Proof<'_, right::MemberManage>,
        required: bool,
    ) -> Result<(), Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        let Scope::Workspace { workspace } = scope else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        caller.verified_within(RECENT)?;
        let change = (None, Some(json!({ "require_second_factor": required })));
        let action = "workspace.security_change";
        let audit = self.audit(caller, scope, action, workspace.to_string(), change);
        self.store
            .set_workspace_second_factor(workspace, required, audit)
            .await?;
        self.changes.access_changed();
        Ok(())
    }
}

/// The part of `grants` that needs no second factor. An instance-wide grant reaches into every workspace,
/// so it needs one as soon as any workspace does.
pub(super) fn without_second_factor(
    grants: Vec<Grant>,
    required: &super::SecondFactorRule,
) -> Vec<Grant> {
    if required.instance {
        return Vec::new();
    }
    let reaches = |scope: Scope, workspace: WorkspaceId| {
        let place = Scope::Workspace { workspace };
        scope.contains(place) || place.contains(scope)
    };
    let mut kept = grants;
    kept.retain(|grant| {
        let mut strict = required.workspaces.iter();
        !strict.any(|workspace| reaches(grant.scope(), *workspace))
    });
    kept
}
