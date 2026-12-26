//! Routing policies and their versions.

use std::{collections::BTreeMap, num::NonZeroU32};

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    operate::{
        Activation, Binding, NewPolicy, NewVersion, PolicyRecord, PolicyStore, PolicyVersion,
    },
};
use mailculvert_domain::{
    id::{AccountId, PolicyId, WorkspaceId},
    permission::Scope,
    routing::{AccountKind, Catalog, Policy, PolicyDocument, PolicyDraft},
    rules::Problems,
    submission::Environment,
    time::Timestamp,
};

use crate::{
    Store,
    admin::json,
    audit::audited,
    db::End,
    dialect::{Arg, Row, Tx, args, marks},
    dispatch::tenant,
    error::Fault,
    routing::serves,
    scope::Place,
};

const POLICY: Place = Place {
    workspace: "p.workspace_id",
    project: "NULL",
    environment: "NULL",
    resource: |_| None,
};
const BINDING: Place = Place {
    workspace: "x.workspace_id",
    project: "b.project_id",
    environment: "b.environment",
    resource: |_| None,
};

pub(crate) const POLICIES: &str = "SELECT p.id, p.workspace_id, p.name, p.edit, p.active_version,
   (SELECT MAX(v.version) FROM routing_policy_versions v WHERE v.policy_id = p.id) AS latest_version
 FROM routing_policies p";

/// Of the workspace, or bound to an environment that somebody may see.
fn visible(scopes: &[Scope], arguments: &mut Vec<Arg<'_>>) -> String {
    let own = POLICY.within(scopes, arguments);
    let bound = BINDING.within(scopes, arguments);
    format!(
        "({own} OR EXISTS (SELECT 1 FROM policy_bindings b JOIN projects x ON x.id = b.project_id
                           WHERE b.policy_id = p.id AND {bound}))"
    )
}

pub(crate) fn record(row: &Row) -> Result<PolicyRecord, Fault> {
    Ok(PolicyRecord {
        id: row.parse("id")?,
        workspace: row.parse("workspace_id")?,
        name: row.text("name")?.to_owned(),
        edit: row.int("edit")?,
        active_version: row.number("active_version")?,
        latest_version: row.number("latest_version")?,
        bindings: Vec::new(),
    })
}

/// Adds the bindings inside of the scopes.
async fn with_bindings(
    tx: &mut Tx,
    scopes: &[Scope],
    rows: &[Row],
) -> Result<Vec<PolicyRecord>, Fault> {
    let mut policies = rows.iter().map(record).collect::<Result<Vec<_>, _>>()?;
    if policies.is_empty() {
        return Ok(policies);
    }
    let mut arguments: Vec<Arg<'_>> = policies.iter().map(|policy| policy.id.into()).collect();
    let ids = marks(arguments.len());
    let within = BINDING.within(scopes, &mut arguments);
    let sql = format!(
        "SELECT b.policy_id, b.project_id, b.environment, x.workspace_id
         FROM policy_bindings b JOIN projects x ON x.id = b.project_id
         WHERE b.policy_id IN ({ids}) AND {within} ORDER BY b.project_id, b.environment"
    );
    for row in &tx.rows(sql, &arguments).await? {
        let id: PolicyId = row.parse("policy_id")?;
        if let Some(policy) = policies.iter_mut().find(|policy| policy.id == id) {
            policy.bindings.push(tenant(row)?);
        }
    }
    Ok(policies)
}

async fn find(tx: &mut Tx, scopes: &[Scope], id: PolicyId) -> Result<Option<PolicyRecord>, Fault> {
    let mut arguments = args![id].to_vec();
    let visible = visible(scopes, &mut arguments);
    let sql = format!("{POLICIES} WHERE p.id = ? AND {visible}");
    let rows = tx.rows(sql, &arguments).await?;
    Ok(with_bindings(tx, scopes, &rows).await?.pop())
}

/// Locks a policy of this scope, with every binding.
async fn lock(tx: &mut Tx, scope: Scope, id: PolicyId) -> Result<PolicyRecord, Fault> {
    let lock = "UPDATE routing_policies SET edit = edit WHERE id = ?";
    tx.execute(lock, &args![id]).await?;
    let policy = find(tx, &[scope], id).await?.ok_or(Fault::NotFound)?;
    let own = Scope::Workspace {
        workspace: policy.workspace,
    };
    if scope.contains(own) {
        Ok(policy)
    } else {
        Err(Fault::NotFound)
    }
}

fn environments(policy: &PolicyRecord) -> Vec<Environment> {
    policy
        .bindings
        .iter()
        .map(|tenant| tenant.environment)
        .collect()
}

/// `Policy::validate` against the accounts that the workspace may use now.
async fn validate(
    tx: &mut Tx,
    workspace: WorkspaceId,
    draft: PolicyDraft,
    environments: &[Environment],
) -> Result<Result<Policy, Problems>, Fault> {
    let sql = format!(
        "SELECT a.id, a.kind FROM accounts a WHERE {}",
        serves("a", "?")
    );
    let rows = tx.rows(sql, &args![workspace, workspace]).await?;
    let accounts = rows
        .iter()
        .map(|row| Ok((row.parse("id")?, row.parse("kind")?)))
        .collect::<Result<BTreeMap<AccountId, AccountKind>, Fault>>()?;
    let catalog = Catalog {
        accounts: &accounts,
        environments,
    };
    Ok(Policy::validate(draft, catalog))
}

pub(crate) async fn document(
    tx: &mut Tx,
    id: PolicyId,
    version: u32,
) -> Result<Option<Policy>, Fault> {
    let sql = "SELECT document FROM routing_policy_versions WHERE policy_id = ? AND version = ?";
    let row = tx.row(sql, &args![id, i64::from(version)]).await?;
    row.map(|row| row.json("document")).transpose()
}

/// Checks a stored version again, for the environments it is about to serve.
async fn revalidate(
    tx: &mut Tx,
    policy: &PolicyRecord,
    version: u32,
    environments: &[Environment],
) -> Result<(), Fault> {
    let stored = document(tx, policy.id, version)
        .await?
        .ok_or(Fault::NotFound)?;
    let number = stored.version();
    let draft = PolicyDocument::from(stored).into_draft(policy.id, number);
    let checked = validate(tx, policy.workspace, draft, environments).await?;
    checked.map(|_| ()).map_err(Fault::Policy)
}

async fn add_version(
    tx: &mut Tx,
    policy: &Policy,
    created_by: &str,
    now: Timestamp,
) -> Result<(), Fault> {
    tx.execute(
        "INSERT INTO routing_policy_versions (policy_id, version, document, created_by, created_at)
         VALUES (?, ?, ?, ?, ?)",
        &args![
            policy.id(),
            i64::from(policy.version().get()),
            json(policy)?,
            created_by,
            now
        ],
    )
    .await?;
    Ok(())
}

impl Store {
    pub(crate) async fn insert_policy(
        &self,
        tx: &mut Tx,
        new: &NewPolicy,
    ) -> Result<PolicyRecord, Fault> {
        let known = "SELECT id FROM workspaces WHERE id = ?";
        let known = tx.row(known, &args![new.workspace]).await?;
        known.ok_or(Fault::NotFound)?;
        let draft = new.document.clone().into_draft(new.id, NonZeroU32::MIN);
        let policy = validate(tx, new.workspace, draft, &[]).await?;
        let policy = policy.map_err(Fault::Policy)?;
        tx.execute(
            "INSERT INTO routing_policies (id, workspace_id, name, active_version, edit) VALUES (?, ?, ?, 1, 1)",
            &args![new.id, new.workspace, new.name.as_str()],
        )
        .await?;
        add_version(tx, &policy, &new.created_by, new.now).await?;
        find(tx, &[Scope::Instance], new.id)
            .await?
            .ok_or(Fault::NotFound)
    }

    pub(crate) async fn insert_version(
        &self,
        tx: &mut Tx,
        new: &NewVersion,
    ) -> Result<PolicyRecord, Fault> {
        let policy = lock(tx, new.scope, new.id).await?;
        if policy.edit != new.edit {
            return Err(Fault::Stale);
        }
        let version = policy.latest_version.checked_add(1);
        let version = version.and_then(NonZeroU32::new);
        let version = version.ok_or(Fault::corrupt("policy version"))?;
        let draft = new.document.clone().into_draft(new.id, version);
        let checked = validate(tx, policy.workspace, draft, &environments(&policy)).await?;
        let checked = checked.map_err(Fault::Policy)?;
        add_version(tx, &checked, &new.created_by, new.now).await?;
        tx.execute(
            "UPDATE routing_policies SET active_version = ?, name = COALESCE(?, name), edit = edit + 1 WHERE id = ?",
            &args![
                i64::from(version.get()),
                new.name.as_ref().map(|name| name.as_str()),
                new.id
            ],
        )
        .await?;
        find(tx, &[new.scope], new.id).await?.ok_or(Fault::NotFound)
    }

    async fn switch_version(&self, tx: &mut Tx, to: Activation) -> Result<PolicyRecord, Fault> {
        let policy = lock(tx, to.scope, to.id).await?;
        if policy.edit != to.edit {
            return Err(Fault::Stale);
        }
        revalidate(tx, &policy, to.version, &environments(&policy)).await?;
        tx.execute(
            "UPDATE routing_policies SET active_version = ?, edit = edit + 1 WHERE id = ?",
            &args![i64::from(to.version), to.id],
        )
        .await?;
        find(tx, &[to.scope], to.id).await?.ok_or(Fault::NotFound)
    }

    async fn bind(&self, tx: &mut Tx, binding: Binding) -> Result<PolicyRecord, Fault> {
        let policy = lock(tx, binding.scope, binding.id).await?;
        let place = binding.tenant;
        let known = "SELECT id FROM projects WHERE id = ? AND workspace_id = ?";
        let known = tx
            .row(known, &args![place.project, policy.workspace])
            .await?;
        if known.is_none() || place.workspace != policy.workspace {
            return Err(Fault::NotFound);
        }
        let mut environments = environments(&policy);
        environments.push(place.environment);
        revalidate(tx, &policy, policy.active_version, &environments).await?;
        let environment = place.environment.as_str();
        // Nobody comes in between: every change of a binding holds the lock on the audit chain.
        tx.execute(
            "DELETE FROM policy_bindings WHERE project_id = ? AND environment = ?",
            &args![place.project, environment],
        )
        .await?;
        tx.execute(
            "INSERT INTO policy_bindings (project_id, environment, policy_id) VALUES (?, ?, ?)",
            &args![place.project, environment, binding.id],
        )
        .await?;
        tx.execute(
            "UPDATE routing_policies SET edit = edit + 1 WHERE id = ?",
            &args![binding.id],
        )
        .await?;
        let found = find(tx, &[binding.scope], binding.id).await?;
        found.ok_or(Fault::NotFound)
    }
}

impl PolicyStore for Store {
    fn policies<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<PolicyId>,
        limit: u32,
    ) -> Reading<'a, Vec<PolicyRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut arguments = args![after.map(|id| id.to_string()).unwrap_or_default()].to_vec();
            let visible = visible(scopes, &mut arguments);
            arguments.push(i64::from(limit).into());
            let sql = format!("{POLICIES} WHERE p.id > ? AND {visible} ORDER BY p.id LIMIT ?");
            let rows = tx.rows(sql, &arguments).await?;
            Ok(with_bindings(&mut tx, scopes, &rows).await?)
        })
    }

    fn policy<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: PolicyId,
    ) -> Reading<'a, Option<PolicyRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            Ok(find(&mut tx, scopes, id).await?)
        })
    }

    fn policy_versions<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: PolicyId,
        before: Option<u32>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<PolicyVersion>>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            if find(&mut tx, scopes, id).await?.is_none() {
                return Ok(None);
            }
            let rows = tx
                .rows(
                    "SELECT version, created_by, created_at FROM routing_policy_versions
                     WHERE policy_id = ? AND version < ? ORDER BY version DESC LIMIT ?",
                    &args![id, before.map_or(i64::MAX, i64::from), i64::from(limit)],
                )
                .await?;
            let versions = rows.iter().map(|row| {
                Ok(PolicyVersion {
                    version: row.number("version")?,
                    created_by: row.text("created_by")?.to_owned(),
                    created_at: row.time("created_at")?,
                })
            });
            Ok(Some(versions.collect::<Result<_, Fault>>()?))
        })
    }

    fn policy_version<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: PolicyId,
        version: Option<u32>,
    ) -> Reading<'a, Option<Policy>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let Some(policy) = find(&mut tx, scopes, id).await? else {
                return Ok(None);
            };
            let version = version.unwrap_or(policy.active_version);
            Ok(document(&mut tx, id, version).await?)
        })
    }

    fn check_policy(
        &self,
        workspace: WorkspaceId,
        draft: PolicyDraft,
        environments: Vec<Environment>,
    ) -> Reading<'_, Result<Policy, Problems>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            Ok(validate(&mut tx, workspace, draft, &environments).await?)
        })
    }

    fn create_policy(&self, new: NewPolicy, audit: AuditEntry) -> Changing<'_, PolicyRecord> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.insert_policy(tx, &new).await?)
            });
            Ok(created?)
        })
    }

    fn save_policy(&self, new: NewVersion, audit: AuditEntry) -> Changing<'_, PolicyRecord> {
        Box::pin(async move {
            let saved = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.insert_version(tx, &new).await?)
            });
            Ok(saved?)
        })
    }

    fn activate_policy(
        &self,
        activation: Activation,
        audit: AuditEntry,
    ) -> Changing<'_, PolicyRecord> {
        Box::pin(async move {
            let activated = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.switch_version(tx, activation).await?)
            });
            Ok(activated?)
        })
    }

    fn bind_policy(&self, binding: Binding, audit: AuditEntry) -> Changing<'_, PolicyRecord> {
        Box::pin(async move {
            let bound = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.bind(tx, binding).await?)
            });
            Ok(bound?)
        })
    }
}
