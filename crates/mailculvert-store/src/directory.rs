//! Members, roles, invitations, second factors, identity providers and service accounts.
//!
//! Every change runs under the lock of the audit chain, one after the other. So what is read here inside a
//! change still holds when it commits.

mod entry;
mod programs;

use std::collections::HashMap;

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::{
        Actor, Admission, AuditEntry, DirectoryStore, Expiring, Factors, GrantRecord, IdentityLink,
        IdentityProvider, Invitation, LinkedUser, Member, NewGrant, NewInvitation, NewPasskey,
        NewRecovery, NewServiceToken, OpenSession, PastLogin, Recoverable, Recovery, RecoveryRows,
        RoleRecord, RoleRef, SecuritySettings, ServiceAccount, ServiceLogin, StoredPasskey,
        UsedChallenge, for_service_account,
    },
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{
        EventId, GrantId, IdentityLinkId, IdentityProviderId, InvitationId, PasskeyId, RoleId,
        ServiceAccountId, ServiceTokenId, SessionId, UserId, WorkspaceId,
    },
    permission::{
        CustomRole, Denied, Grant, Permission, Principal, Role, Scope, ScopeColumns, authorize,
        may_assign, may_define_role,
    },
    time::Timestamp,
};

use crate::{
    Store,
    admin::json,
    audit::{actor_parts, audited},
    db::End,
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    identity::USER,
    scope::Place,
};

const GRANT: Place = Place {
    workspace: "g.workspace_id",
    project: "g.project_id",
    environment: "g.environment",
    resource: |_| Some("g.resource_id = ?"),
};
const INVITATION: Place = Place {
    workspace: "i.workspace_id",
    project: "i.project_id",
    environment: "i.environment",
    resource: |_| Some("i.resource_id = ?"),
};

const GRANTS: &str =
    "SELECT g.id, g.principal_id, g.role, g.workspace_id, g.project_id, g.environment, g.resource_id,
       g.expires_at, g.provider_id, g.granted_by, g.created_at, c.workspace_id AS role_workspace_id,
       c.name AS role_name, c.permissions
     FROM role_grants g LEFT JOIN custom_roles c ON c.id = g.role";
const INVITATIONS: &str =
    "SELECT i.id, i.email, i.role, i.workspace_id, i.project_id, i.environment, i.resource_id,
       i.grant_expires_at, i.invited_by, i.created_at, i.expires_at, i.verifier
     FROM invitations i WHERE i.accepted_at IS NULL AND i.revoked_at IS NULL";

/// Users with a permanent grant on the whole instance that a person gave.
const SUPER_ADMINISTRATORS: &str =
    "SELECT u.id, u.email FROM users u JOIN role_grants g ON g.principal_id = u.id
     WHERE g.principal_kind = 'user' AND g.role = 'super_admin' AND g.workspace_id IS NULL
       AND g.expires_at IS NULL AND g.provider_id IS NULL AND u.disabled_at IS NULL";
/// Whether `u` can sign in, as the instance is set up now.
const WAY_IN: &str = "((u.password_hash IS NOT NULL
         AND EXISTS (SELECT 1 FROM identity_settings s WHERE s.password_sign_in = 1))
       OR EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = u.id)
       OR EXISTS (SELECT 1 FROM identity_links l JOIN identity_providers p ON p.id = l.provider_id
                  WHERE l.user_id = u.id AND p.enabled = 1 AND p.issuer = l.issuer))";

/// Reads the columns that narrow a scope.
fn scope(row: &Row) -> Result<Scope, Fault> {
    let columns = ScopeColumns {
        workspace: row.opt_parse("workspace_id")?,
        project: row.opt_parse("project_id")?,
        environment: row.opt_parse("environment")?,
        resource: row.opt_parse("resource_id")?,
    };
    columns.try_into().map_err(|_| Fault::corrupt("scope"))
}

/// A builtin role gives a program less than a person.
fn builtin(role: mailculvert_domain::permission::BuiltinRole, principal: Principal) -> Role {
    match principal {
        Principal::ServiceAccount(_) => Role::Custom(for_service_account(role)),
        _ => Role::Builtin(role),
    }
}

fn custom_role(
    row: &Row,
    workspace: &'static str,
    name: &'static str,
) -> Result<CustomRole, Fault> {
    let role = CustomRole::new(
        row.opt_parse(workspace)?,
        row.text(name)?.to_owned(),
        row.json("permissions")?,
    );
    role.map_err(|_| Fault::corrupt("custom_roles"))
}

fn grant_record(row: &Row) -> Result<GrantRecord, Fault> {
    let principal = row.parse("principal_id")?;
    let role: RoleRef = row.parse("role")?;
    let resolved = match role {
        RoleRef::Builtin(role) => builtin(role, principal),
        RoleRef::Custom(_) => Role::Custom(custom_role(row, "role_workspace_id", "role_name")?),
    };
    let grant = Grant::new(
        principal,
        resolved,
        scope(row)?,
        row.opt_time("expires_at")?,
    );
    Ok(GrantRecord {
        id: row.parse("id")?,
        role,
        grant: grant.map_err(|_| Fault::corrupt("role_grants"))?,
        provider: row.opt_parse("provider_id")?,
        granted_by: row.text("granted_by")?.to_owned(),
        created_at: row.time("created_at")?,
    })
}

/// All grants of one principal, also expired ones.
pub(crate) async fn grants_of(
    tx: &mut Tx,
    principal: Principal,
) -> Result<Vec<GrantRecord>, Fault> {
    let sql = format!("{GRANTS} WHERE g.principal_kind = ? AND g.principal_id = ? ORDER BY g.id");
    let (kind, id) = actor_parts(Actor::Principal(principal));
    let rows = tx.rows(sql, &args![kind, id]).await?;
    rows.iter().map(grant_record).collect()
}

/// Whether an active principal holds the permission there now.
pub(crate) async fn holds(
    tx: &mut Tx,
    principal: Principal,
    permission: Permission,
    scope: Scope,
    now: Timestamp,
) -> Result<bool, Fault> {
    let held = async {
        Authority::load(tx, principal, now)
            .await?
            .holds(permission, scope)
    };
    match held.await {
        Ok(()) => Ok(true),
        Err(Fault::Denied(_)) => Ok(false),
        Err(fault) => Err(fault),
    }
}

/// Grants of several principals of one kind inside the scopes.
pub(crate) async fn grants_within(
    tx: &mut Tx,
    kind: &'static str,
    principals: Vec<String>,
    scopes: &[Scope],
) -> Result<HashMap<String, Vec<GrantRecord>>, Fault> {
    let mut found: HashMap<String, Vec<GrantRecord>> = HashMap::new();
    for chunk in principals.chunks(500) {
        let mut arguments = args![kind].to_vec();
        arguments.extend(chunk.iter().map(Arg::from));
        let within = GRANT.within(scopes, &mut arguments);
        let sql = format!(
            "{GRANTS} WHERE g.principal_kind = ? AND g.principal_id IN ({}) AND {within} ORDER BY g.id",
            marks(chunk.len())
        );
        for row in tx.rows(sql, &arguments).await? {
            let principal = row.text("principal_id")?.to_owned();
            found
                .entry(principal)
                .or_default()
                .push(grant_record(&row)?);
        }
    }
    Ok(found)
}

/// Whoever makes a change, with the grants as they are inside the transaction.
struct Authority {
    principal: Principal,
    grants: Vec<Grant>,
    now: Timestamp,
}

impl Authority {
    async fn load(tx: &mut Tx, principal: Principal, now: Timestamp) -> Result<Self, Fault> {
        let active = match principal {
            Principal::User(_) => "SELECT id FROM users WHERE id = ? AND disabled_at IS NULL",
            Principal::ServiceAccount(_) => {
                "SELECT id FROM service_accounts WHERE id = ? AND disabled_at IS NULL"
            }
            Principal::Credential(_) => return Err(Denied::MissingPermission.into()),
        };
        let found = tx.row(active, &args![principal.to_string()]).await?;
        found.ok_or(Denied::MissingPermission)?;
        let grants = grants_of(tx, principal).await?.into_iter();
        Ok(Self {
            principal,
            grants: grants.map(|record| record.grant).collect(),
            now,
        })
    }

    async fn of(tx: &mut Tx, audit: &AuditEntry) -> Result<Self, Fault> {
        match audit.actor {
            Actor::Principal(principal) => Self::load(tx, principal, audit.at).await,
            Actor::Console => Err(Denied::MissingPermission.into()),
        }
    }

    fn holds(&self, permission: Permission, scope: Scope) -> Result<(), Fault> {
        authorize(self.principal, &self.grants, permission, scope, self.now)?;
        Ok(())
    }

    fn may_assign(&self, grant: &Grant) -> Result<(), Fault> {
        Ok(may_assign(self.principal, &self.grants, grant, self.now)?)
    }

    /// For taking something away from somebody, or acting for them.
    fn is_above<'a>(&self, theirs: impl IntoIterator<Item = &'a GrantRecord>) -> Result<(), Fault> {
        let ended =
            |record: &GrantRecord| record.grant.expires_at().is_some_and(|end| end <= self.now);
        for record in theirs {
            if !ended(record) {
                self.may_assign(&record.grant)?;
            }
        }
        Ok(())
    }

    fn may_define(&self, role: &CustomRole) -> Result<(), Fault> {
        Ok(may_define_role(
            self.principal,
            &self.grants,
            role,
            self.now,
        )?)
    }
}

/// Call it after every change that takes away a right or a way to sign in.
async fn keep_a_super_administrator(tx: &mut Tx) -> Result<(), Fault> {
    let sql = format!("{SUPER_ADMINISTRATORS} AND {WAY_IN} LIMIT 1");
    match tx.row(sql, &[]).await? {
        Some(_) => Ok(()),
        None => Err(Fault::LastAdministrator),
    }
}

/// Nobody locks themselves out by accident.
async fn keep_a_way_in(tx: &mut Tx, user: UserId) -> Result<(), Fault> {
    let sql = format!("SELECT u.id FROM users u WHERE u.id = ? AND {WAY_IN}");
    match tx.row(sql, &args![user]).await? {
        Some(_) => Ok(()),
        None => Err(Fault::Conflict(
            "You could not sign in any more. Set up another way first.",
        )),
    }
}

/// The identifiers of a scope come from a request, so they are looked up together.
async fn check_place(tx: &mut Tx, scope: Scope) -> Result<(), Fault> {
    let columns = ScopeColumns::from(scope);
    let found = match (columns.workspace, columns.project) {
        (None, _) => return Ok(()),
        (Some(workspace), None) => {
            let sql = "SELECT id FROM workspaces WHERE id = ? AND archived_at IS NULL";
            tx.row(sql, &args![workspace]).await?
        }
        (Some(workspace), Some(project)) => {
            let sql =
                "SELECT id FROM projects WHERE id = ? AND workspace_id = ? AND archived_at IS NULL";
            tx.row(sql, &args![project, workspace]).await?
        }
    };
    found.map(|_| ()).ok_or(Fault::NotFound)
}

async fn load_role(tx: &mut Tx, id: RoleId) -> Result<RoleRecord, Fault> {
    let sql = "SELECT workspace_id, name, permissions, version FROM custom_roles WHERE id = ?";
    let row = tx.row(sql, &args![id]).await?.ok_or(Fault::NotFound)?;
    Ok(RoleRecord {
        id,
        role: custom_role(&row, "workspace_id", "name")?,
        version: row.int("version")?,
    })
}

/// Checks that place and role exist and fit together.
async fn resolve(tx: &mut Tx, new: &NewGrant) -> Result<Grant, Fault> {
    check_place(tx, new.scope).await?;
    let role = match new.role {
        RoleRef::Builtin(role) => builtin(role, new.principal),
        RoleRef::Custom(id) => Role::Custom(load_role(tx, id).await?.role),
    };
    // A role of another workspace does not exist here.
    Grant::new(new.principal, role, new.scope, new.expires_at).map_err(|_| Fault::NotFound)
}

async fn insert_grant(
    tx: &mut Tx,
    new: &NewGrant,
    provider: Option<IdentityProviderId>,
    granted_by: String,
    now: Timestamp,
) -> Result<(), Fault> {
    let (kind, principal) = actor_parts(Actor::Principal(new.principal));
    let place = ScopeColumns::from(new.scope);
    tx.execute(
        "INSERT INTO role_grants (id, principal_kind, principal_id, role, workspace_id, project_id, environment,
           resource_id, provider_id, granted_by, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &args![
            new.id,
            kind,
            principal,
            new.role.to_string(),
            place.workspace,
            place.project,
            place.environment.map(|environment| environment.as_str()),
            place.resource.map(|resource| resource.to_string()),
            provider,
            granted_by,
            now,
            new.expires_at
        ],
    )
    .await?;
    Ok(())
}

async fn load_grant(tx: &mut Tx, id: GrantId) -> Result<GrantRecord, Fault> {
    let row = tx
        .row(format!("{GRANTS} WHERE g.id = ?"), &args![id])
        .await?;
    grant_record(&row.ok_or(Fault::NotFound)?)
}

fn role_scopes<'a>(scopes: &[Scope], arguments: &mut Vec<Arg<'a>>) -> String {
    if scopes.contains(&Scope::Instance) {
        return "1 = 1".to_owned();
    }
    let workspaces = scopes
        .iter()
        .filter_map(|scope| ScopeColumns::from(*scope).workspace);
    let before = arguments.len();
    arguments.extend(workspaces.map(Arg::from));
    match arguments.len() - before {
        0 => "1 = 0".to_owned(),
        count => format!(
            "(c.workspace_id IS NULL OR c.workspace_id IN ({}))",
            marks(count)
        ),
    }
}

fn role_record(row: &Row) -> Result<RoleRecord, Fault> {
    Ok(RoleRecord {
        id: row.parse("id")?,
        role: custom_role(row, "workspace_id", "name")?,
        version: row.int("version")?,
    })
}

const ROLES: &str =
    "SELECT c.id, c.workspace_id, c.name, c.permissions, c.version FROM custom_roles c";

fn invitation(row: &Row) -> Result<Invitation, Fault> {
    Ok(Invitation {
        id: row.parse("id")?,
        email: row.text("email")?.to_owned(),
        role: row.parse("role")?,
        scope: scope(row)?,
        grant_expires_at: row.opt_time("grant_expires_at")?,
        invited_by: row.parse("invited_by")?,
        created_at: row.time("created_at")?,
        expires_at: row.time("expires_at")?,
    })
}

/// The grant that an invitation stands for. The rules do not look at who gets it.
fn promised(invitation: &Invitation, id: GrantId, to: Principal) -> NewGrant {
    NewGrant {
        id,
        principal: to,
        role: invitation.role,
        scope: invitation.scope,
        expires_at: invitation.grant_expires_at,
    }
}

async fn delete_user(tx: &mut Tx, id: UserId) -> Result<(), Fault> {
    for sql in [
        "DELETE FROM sessions WHERE user_id = ?",
        "DELETE FROM passkeys WHERE user_id = ?",
        "DELETE FROM recovery_codes WHERE user_id = ?",
        "DELETE FROM identity_links WHERE user_id = ?",
        "DELETE FROM saved_filters WHERE user_id = ?",
        "DELETE FROM users WHERE id = ?",
    ] {
        tx.execute(sql, &args![id]).await?;
    }
    Ok(())
}

impl Store {
    async fn load_members(
        &self,
        scopes: &[Scope],
        (condition, position): (&'static str, String),
        limit: u32,
    ) -> Result<Vec<Member>, Fault> {
        let mut tx = self.db.read().await?;
        let mut arguments = args![position].to_vec();
        let within = GRANT.within(scopes, &mut arguments);
        let visible = if scopes.contains(&Scope::Instance) {
            "1 = 1".to_owned()
        } else {
            format!(
                "EXISTS (SELECT 1 FROM role_grants g
                   WHERE g.principal_kind = 'user' AND g.principal_id = u.id AND {within})"
            )
        };
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT {USER}, u.created_at, (SELECT MAX(e.at) FROM login_events e
               WHERE e.user_id = u.id AND e.succeeded = 1 AND e.method <> 'verify') AS last_sign_in_at
             FROM users u WHERE u.id {condition} ? AND {visible} ORDER BY u.id LIMIT ?"
        );
        let rows = tx.rows(sql, &arguments).await?;
        let ids = rows.iter().map(|row| Ok(row.text("user_id")?.to_owned()));
        let ids = ids.collect::<Result<Vec<_>, Fault>>()?;
        let mut grants = grants_within(&mut tx, "user", ids, scopes).await?;
        let members = rows.iter().map(|row| {
            Ok(Member {
                id: row.parse("user_id")?,
                email: row.text("email")?.to_owned(),
                display_name: row.text("display_name")?.to_owned(),
                disabled: row.opt_int("disabled_at")?.is_some(),
                second_factor: row.flag("second_factor")?,
                created_at: row.time("created_at")?,
                last_sign_in_at: row.opt_time("last_sign_in_at")?,
                grants: grants.remove(row.text("user_id")?).unwrap_or_default(),
            })
        });
        members.collect()
    }

    async fn disable_member(
        &self,
        id: UserId,
        disabled: bool,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::MemberManage, Scope::Instance)?;
            actor.is_above(&grants_of(tx, Principal::User(id)).await?)?;
            let end = disabled.then_some(audit.at);
            let set = "UPDATE users SET disabled_at = ? WHERE id = ?";
            if tx.execute(set, &args![end, id]).await? == 0 {
                return Err(Fault::NotFound);
            }
            if disabled {
                let sql =
                    "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL";
                tx.execute(sql, &args![audit.at, id]).await?;
                keep_a_super_administrator(tx).await?;
            }
            End::Commit(())
        })
    }

    async fn take_member_out(
        &self,
        scope: Scope,
        id: UserId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::MemberManage, scope)?;
            let mut grants = grants_of(tx, Principal::User(id)).await?;
            grants.retain(|record| scope.contains(record.grant.scope()));
            actor.is_above(&grants)?;
            let is_whole = scope == Scope::Instance;
            let known = "SELECT id FROM users WHERE id = ?";
            if (grants.is_empty() && !is_whole) || tx.row(known, &args![id]).await?.is_none() {
                return Err(Fault::NotFound);
            }
            for record in &grants {
                let sql = "DELETE FROM role_grants WHERE id = ?";
                tx.execute(sql, &args![record.id]).await?;
            }
            if is_whole {
                delete_user(tx, id).await?;
            }
            keep_a_super_administrator(tx).await?;
            End::Commit(())
        })
    }

    async fn give(&self, new: &NewGrant, audit: &AuditEntry) -> Result<GrantRecord, Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            let grant = resolve(tx, new).await?;
            actor.may_assign(&grant)?;
            let by = actor.principal.to_string();
            insert_grant(tx, new, None, by, audit.at).await?;
            End::Commit(load_grant(tx, new.id).await?)
        })
    }

    async fn change_expiry(
        &self,
        id: GrantId,
        expires_at: Option<Timestamp>,
        audit: &AuditEntry,
    ) -> Result<GrantRecord, Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            let old = load_grant(tx, id).await?;
            actor.is_above([&old])?;
            if old.provider.is_some() {
                return Err(Fault::Conflict(
                    "An identity provider gave this. Change its rules, or give a grant of your own.",
                ));
            }
            let grant = &old.grant;
            let new = Grant::new(
                grant.principal(),
                grant.role().clone(),
                grant.scope(),
                expires_at,
            );
            actor.may_assign(&new.map_err(|_| Fault::NotFound)?)?;
            let sql = "UPDATE role_grants SET expires_at = ? WHERE id = ?";
            tx.execute(sql, &args![expires_at, id]).await?;
            keep_a_super_administrator(tx).await?;
            End::Commit(load_grant(tx, id).await?)
        })
    }

    async fn take(&self, id: GrantId, audit: &AuditEntry) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            let old = load_grant(tx, id).await?;
            actor.holds(Permission::MemberManage, old.grant.scope())?;
            actor.is_above([&old])?;
            tx.execute("DELETE FROM role_grants WHERE id = ?", &args![id])
                .await?;
            keep_a_super_administrator(tx).await?;
            End::Commit(())
        })
    }

    async fn define_role(&self, new: &RoleRecord, audit: &AuditEntry) -> Result<(), Fault> {
        let permissions = json(&new.role.permissions())?;
        audited!(self, std::slice::from_ref(audit), |tx| {
            check_place(tx, new.role.scope()).await?;
            Authority::of(tx, audit).await?.may_define(&new.role)?;
            let workspace = ScopeColumns::from(new.role.scope()).workspace;
            tx.execute(
                "INSERT INTO custom_roles (id, workspace_id, name, permissions, version) VALUES (?, ?, ?, ?, 1)",
                &args![new.id, workspace, new.role.name(), &permissions],
            )
            .await?;
            End::Commit(())
        })
    }

    async fn redefine_role(
        &self,
        new: &RoleRecord,
        audit: &AuditEntry,
    ) -> Result<RoleRecord, Fault> {
        let permissions = json(&new.role.permissions())?;
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            let old = load_role(tx, new.id).await?;
            if old.role.scope() != new.role.scope() {
                return Err(Fault::NotFound);
            }
            // Nobody takes away what they do not hold either.
            actor.may_define(&old.role)?;
            actor.may_define(&new.role)?;
            let changed = tx
                .execute(
                    "UPDATE custom_roles SET name = ?, permissions = ?, version = version + 1
                     WHERE id = ? AND version = ?",
                    &args![new.role.name(), &permissions, new.id, new.version],
                )
                .await?;
            if changed == 0 {
                return Err(Fault::Stale);
            }
            End::Commit(load_role(tx, new.id).await?)
        })
    }

    async fn delete_role(&self, id: RoleId, audit: &AuditEntry) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let old = load_role(tx, id).await?;
            Authority::of(tx, audit).await?.may_define(&old.role)?;
            let mention = format!("%\"{id}\"%");
            let used = tx
                .row(
                    "SELECT id FROM role_grants WHERE role = ?
                     UNION ALL SELECT id FROM invitations WHERE role = ? AND accepted_at IS NULL
                       AND revoked_at IS NULL AND expires_at > ?
                     UNION ALL SELECT id FROM identity_providers WHERE rules LIKE ? LIMIT 1",
                    &args![id, id, audit.at, mention],
                )
                .await?;
            if used.is_some() {
                return Err(Fault::Conflict(
                    "A grant, an invitation or an identity provider still uses this role.",
                ));
            }
            tx.execute("DELETE FROM custom_roles WHERE id = ?", &args![id])
                .await?;
            End::Commit(())
        })
    }

    async fn insert_invitation(
        &self,
        new: &NewInvitation,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        let invitation = &new.invitation;
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            // The identifier of the grant is made when it is accepted.
            let id = GrantId::new(audit.at, [0; 10]);
            let to = Principal::User(UserId::new(audit.at, [0; 10]));
            let grant = resolve(tx, &promised(invitation, id, to)).await?;
            actor.may_assign(&grant)?;
            let place = ScopeColumns::from(invitation.scope);
            tx.execute(
                "INSERT INTO invitations (id, lookup, verifier, email, role, workspace_id, project_id, environment,
                   resource_id, grant_expires_at, invited_by, created_at, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &args![
                    invitation.id,
                    &new.lookup,
                    &new.verifier[..],
                    &invitation.email,
                    invitation.role.to_string(),
                    place.workspace,
                    place.project,
                    place.environment.map(|environment| environment.as_str()),
                    place.resource.map(|resource| resource.to_string()),
                    invitation.grant_expires_at,
                    invitation.invited_by.to_string(),
                    invitation.created_at,
                    invitation.expires_at
                ],
            )
            .await?;
            End::Commit(())
        })
    }

    async fn withdraw_invitation(
        &self,
        scope: Scope,
        id: InvitationId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::MemberManage, scope)?;
            let mut arguments = args![id].to_vec();
            let within = INVITATION.within(&[scope], &mut arguments);
            let sql = format!("{INVITATIONS} AND i.id = ? AND {within}");
            tx.row(sql, &arguments).await?.ok_or(Fault::NotFound)?;
            let sql = "UPDATE invitations SET revoked_at = ? WHERE id = ?";
            tx.execute(sql, &args![audit.at, id]).await?;
            End::Commit(())
        })
    }

    async fn update_security(
        &self,
        new: SecuritySettings,
        audit: &AuditEntry,
    ) -> Result<SecuritySettings, Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::SettingsManage, Scope::Instance)?;
            let changed = tx
                .execute(
                    "UPDATE identity_settings SET require_second_factor = ?, password_sign_in = ?,
                       version = version + 1 WHERE version = ?",
                    &args![new.require_second_factor, new.password_sign_in, new.version],
                )
                .await?;
            if changed == 0 {
                return Err(Fault::Stale);
            }
            keep_a_super_administrator(tx).await?;
            End::Commit(SecuritySettings {
                version: new.version + 1,
                ..new
            })
        })
    }

    async fn require_in_workspace(
        &self,
        id: WorkspaceId,
        required: bool,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::MemberManage, Scope::Workspace { workspace: id })?;
            let sql = "UPDATE workspaces SET require_second_factor = ? WHERE id = ?";
            match tx.execute(sql, &args![required, id]).await? {
                0 => return Err(Fault::NotFound),
                _ => End::Commit(()),
            }
        })
    }

    async fn load_invitation(&self, lookup: &str) -> Result<Option<(Invitation, Vec<u8>)>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = format!("{INVITATIONS} AND i.lookup = ?");
        let Some(row) = tx.row(sql, &args![lookup]).await? else {
            return Ok(None);
        };
        Ok(Some((invitation(&row)?, row.bytes("verifier")?.to_vec())))
    }
}

/// Boxes the call of a method that returns `Fault`.
macro_rules! boxed {
    ($call:expr) => {
        Box::pin(async move { Ok($call.await?) })
    };
}

impl DirectoryStore for Store {
    fn members<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<UserId>,
        limit: u32,
    ) -> Reading<'a, Vec<Member>> {
        let after = after.map(|id| id.to_string()).unwrap_or_default();
        boxed!(self.load_members(scopes, (">", after), limit))
    }

    fn member<'a>(&'a self, scopes: &'a [Scope], id: UserId) -> Reading<'a, Option<Member>> {
        Box::pin(async move {
            let found = self.load_members(scopes, ("=", id.to_string()), 1).await?;
            Ok(found.into_iter().next())
        })
    }

    fn set_member_disabled(
        &self,
        id: UserId,
        disabled: bool,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.disable_member(id, disabled, &audit))
    }

    fn remove_member(&self, scope: Scope, id: UserId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.take_member_out(scope, id, &audit))
    }

    fn grant<'a>(&'a self, scopes: &'a [Scope], id: GrantId) -> Reading<'a, Option<GrantRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut arguments = args![id].to_vec();
            let within = GRANT.within(scopes, &mut arguments);
            let sql = format!("{GRANTS} WHERE g.id = ? AND {within}");
            let row = tx.row(sql, &arguments).await?;
            Ok(row.as_ref().map(grant_record).transpose()?)
        })
    }

    fn add_grant(&self, new: NewGrant, audit: AuditEntry) -> Changing<'_, GrantRecord> {
        boxed!(self.give(&new, &audit))
    }

    fn set_grant_expiry(
        &self,
        id: GrantId,
        expires_at: Option<Timestamp>,
        audit: AuditEntry,
    ) -> Changing<'_, GrantRecord> {
        boxed!(self.change_expiry(id, expires_at, &audit))
    }

    fn remove_grant(&self, id: GrantId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.take(id, &audit))
    }

    fn roles<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<RoleId>,
        limit: u32,
    ) -> Reading<'a, Vec<RoleRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let after = after.map(|id| id.to_string()).unwrap_or_default();
            let mut arguments = args![after].to_vec();
            let visible = role_scopes(scopes, &mut arguments);
            arguments.push(i64::from(limit).into());
            let sql = format!("{ROLES} WHERE c.id > ? AND {visible} ORDER BY c.id LIMIT ?");
            let rows = tx.rows(sql, &arguments).await?;
            Ok(rows.iter().map(role_record).collect::<Result<_, _>>()?)
        })
    }

    fn role<'a>(&'a self, scopes: &'a [Scope], id: RoleId) -> Reading<'a, Option<RoleRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut arguments = args![id].to_vec();
            let visible = role_scopes(scopes, &mut arguments);
            let sql = format!("{ROLES} WHERE c.id = ? AND {visible}");
            let row = tx.row(sql, &arguments).await?;
            Ok(row.as_ref().map(role_record).transpose()?)
        })
    }

    fn create_role(&self, new: RoleRecord, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.define_role(&new, &audit))
    }

    fn change_role(&self, role: RoleRecord, audit: AuditEntry) -> Changing<'_, RoleRecord> {
        boxed!(self.redefine_role(&role, &audit))
    }

    fn remove_role(&self, id: RoleId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.delete_role(id, &audit))
    }

    fn invitations<'a>(
        &'a self,
        scopes: &'a [Scope],
        now: Timestamp,
        after: Option<InvitationId>,
        limit: u32,
    ) -> Reading<'a, Vec<Invitation>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let after = after.map(|id| id.to_string()).unwrap_or_default();
            let mut arguments = args![now, after].to_vec();
            let within = INVITATION.within(scopes, &mut arguments);
            arguments.push(i64::from(limit).into());
            let sql = format!(
                "{INVITATIONS} AND i.expires_at > ? AND i.id > ? AND {within} ORDER BY i.id LIMIT ?"
            );
            let rows = tx.rows(sql, &arguments).await?;
            Ok(rows.iter().map(invitation).collect::<Result<_, _>>()?)
        })
    }

    fn create_invitation(&self, new: NewInvitation, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.insert_invitation(&new, &audit))
    }

    fn revoke_invitation(
        &self,
        scope: Scope,
        id: InvitationId,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.withdraw_invitation(scope, id, &audit))
    }

    fn invitation_by_lookup<'a>(
        &'a self,
        lookup: &'a str,
    ) -> Reading<'a, Option<(Invitation, Vec<u8>)>> {
        boxed!(self.load_invitation(lookup))
    }

    fn admit(&self, admission: Admission) -> Changing<'_, bool> {
        boxed!(self.let_in(&admission))
    }

    fn factors(&self, user: UserId) -> Reading<'_, Factors> {
        boxed!(self.load_factors(user))
    }

    fn passkeys(&self, user: UserId) -> Reading<'_, Vec<StoredPasskey>> {
        boxed!(self.load_passkeys(user))
    }

    fn set_totp(
        &self,
        user: UserId,
        session: SessionId,
        secret: (Secret<Vec<u8>>, i64),
        challenge: UsedChallenge,
        recovery_codes: Option<Vec<[u8; 32]>>,
        audit: AuditEntry,
    ) -> Changing<'_, bool> {
        Box::pin(async move {
            let codes = recovery_codes.as_deref();
            let stored = self.store_totp((user, session), &secret, &challenge, codes, &audit);
            Ok(stored.await?)
        })
    }

    fn remove_totp(&self, user: UserId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.drop_totp(user, &audit))
    }

    fn add_passkey(
        &self,
        new: NewPasskey,
        session: SessionId,
        challenge: UsedChallenge,
        recovery_codes: Option<Vec<[u8; 32]>>,
        audit: AuditEntry,
    ) -> Changing<'_, bool> {
        Box::pin(async move {
            let codes = recovery_codes.as_deref();
            let stored = self.store_passkey(&new, session, &challenge, codes, &audit);
            Ok(stored.await?)
        })
    }

    fn remove_passkey(&self, user: UserId, id: PasskeyId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.drop_passkey(user, id, &audit))
    }

    fn replace_recovery_codes(
        &self,
        user: UserId,
        verifiers: Vec<[u8; 32]>,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.renew_codes(user, &verifiers, &audit))
    }

    fn change_password(
        &self,
        user: UserId,
        hash: String,
        keep: SessionId,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.store_password(user, &hash, keep, &audit))
    }

    fn sessions(
        &self,
        user: UserId,
        now: Timestamp,
        seen_after: Timestamp,
    ) -> Reading<'_, Vec<OpenSession>> {
        boxed!(self.open_sessions(user, now, seen_after))
    }

    fn revoke_sessions(
        &self,
        user: UserId,
        which: Option<SessionId>,
        current: SessionId,
        audit: AuditEntry,
    ) -> Changing<'_, Vec<SessionId>> {
        boxed!(self.end_sessions(user, which, current, &audit))
    }

    fn logins(
        &self,
        user: UserId,
        before: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'_, Vec<PastLogin>> {
        boxed!(self.past_logins(user, before, limit))
    }

    fn security(&self) -> Reading<'_, SecuritySettings> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql =
                "SELECT require_second_factor, password_sign_in, version FROM identity_settings";
            let row = tx.row(sql, &[]).await?;
            let row = row.ok_or(Fault::corrupt("identity_settings"))?;
            Ok(SecuritySettings {
                require_second_factor: row.flag("require_second_factor")?,
                password_sign_in: row.flag("password_sign_in")?,
                version: row.int("version")?,
            })
        })
    }

    fn change_security(
        &self,
        settings: SecuritySettings,
        audit: AuditEntry,
    ) -> Changing<'_, SecuritySettings> {
        boxed!(self.update_security(settings, &audit))
    }

    fn workspace_requires_second_factor(&self, id: WorkspaceId) -> Reading<'_, Option<bool>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql = "SELECT require_second_factor FROM workspaces WHERE id = ?";
            let row = tx.row(sql, &args![id]).await?;
            Ok(row
                .map(|row| row.flag("require_second_factor"))
                .transpose()?)
        })
    }

    fn set_workspace_second_factor(
        &self,
        id: WorkspaceId,
        required: bool,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.require_in_workspace(id, required, &audit))
    }

    fn identity_providers(&self) -> Reading<'_, Vec<IdentityProvider>> {
        boxed!(self.load_providers(None))
    }

    fn identity_provider(&self, id: IdentityProviderId) -> Reading<'_, Option<IdentityProvider>> {
        Box::pin(async move { Ok(self.load_providers(Some(id)).await?.pop()) })
    }

    fn client_secret(&self, id: IdentityProviderId) -> Reading<'_, Option<Secret<String>>> {
        boxed!(self.load_client_secret(id))
    }

    fn save_identity_provider(
        &self,
        provider: IdentityProvider,
        secret: Option<Secret<String>>,
        audit: AuditEntry,
    ) -> Changing<'_, IdentityProvider> {
        boxed!(self.store_provider(&provider, secret.as_ref(), &audit))
    }

    fn remove_identity_provider(
        &self,
        id: IdentityProviderId,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.drop_provider(id, &audit))
    }

    fn linked_user<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
    ) -> Reading<'a, Option<LinkedUser>> {
        boxed!(self.find_linked_user(issuer, subject))
    }

    fn links(&self, user: UserId) -> Reading<'_, Vec<IdentityLink>> {
        boxed!(self.load_links(user))
    }

    fn remove_link(&self, user: UserId, id: IdentityLinkId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.drop_link(user, id, &audit))
    }

    fn is_known<'a>(&'a self, email: &'a str) -> Reading<'a, bool> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql = "SELECT id FROM users WHERE email = ?";
            Ok(tx.row(sql, &args![email]).await?.is_some())
        })
    }

    fn service_accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<ServiceAccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<ServiceAccount>> {
        let after = after.map(|id| id.to_string()).unwrap_or_default();
        boxed!(self.load_programs(scopes, (">", after), limit))
    }

    fn service_account<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: ServiceAccountId,
    ) -> Reading<'a, Option<ServiceAccount>> {
        Box::pin(async move {
            let found = self.load_programs(scopes, ("=", id.to_string()), 1).await?;
            Ok(found.into_iter().next())
        })
    }

    fn create_service_account(&self, new: ServiceAccount, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.insert_program(&new, &audit))
    }

    fn set_service_account_disabled(
        &self,
        id: ServiceAccountId,
        disabled: bool,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.disable_program(id, disabled, &audit))
    }

    fn remove_service_account(&self, id: ServiceAccountId, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.delete_program(id, &audit))
    }

    fn issue_service_token(&self, new: NewServiceToken, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.insert_token(&new, &audit))
    }

    fn revoke_service_token(
        &self,
        account: ServiceAccountId,
        id: ServiceTokenId,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        boxed!(self.revoke_token(account, id, &audit))
    }

    fn service_login<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<ServiceLogin>> {
        boxed!(self.load_service_login(lookup))
    }

    fn touch_service_token(&self, id: ServiceTokenId, now: Timestamp) -> Reading<'_, ()> {
        boxed!(self.touch_token(id, now))
    }

    fn expiring<'a>(
        &'a self,
        credentials: &'a [Scope],
        tokens: &'a [Scope],
        now: Timestamp,
        until: Timestamp,
        limit: u32,
    ) -> Reading<'a, Vec<Expiring>> {
        boxed!(self.load_expiring((credentials, tokens), (now, until), limit))
    }

    fn recoverable<'a>(&'a self, email: &'a str) -> Reading<'a, Recoverable> {
        Box::pin(async move { Ok(recoverable(&mut self.db.read().await?, email).await?) })
    }

    fn create_recovery(&self, new: NewRecovery, audit: AuditEntry) -> Changing<'_, ()> {
        boxed!(self.insert_recovery(&new, &audit))
    }

    fn recovery<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<Recovery>> {
        boxed!(self.load_recovery(lookup))
    }

    fn recover_administrator(&self, rows: RecoveryRows) -> Changing<'_, bool> {
        boxed!(self.let_back_in(&rows))
    }
}

/// Any super administrator who is not disabled counts, however they would sign in: the console is for
/// the case that they cannot.
async fn recoverable(tx: &mut Tx, email: &str) -> Result<Recoverable, Fault> {
    let rows = tx.rows(SUPER_ADMINISTRATORS, &[]).await?;
    for row in &rows {
        if row.text("email")? == email {
            return Ok(Recoverable::SuperAdministrator(row.parse("id")?));
        }
    }
    Ok(match rows.is_empty() {
        true => Recoverable::NoneLeft,
        false => Recoverable::No,
    })
}
