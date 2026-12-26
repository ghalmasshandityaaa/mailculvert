//! Workspaces, projects, shared accounts and quota groups.
//!
//! Whether a project takes mail is decided in one place, [`takes_mail`]. It keeps the row of the project locked
//! until the transaction ends, so archiving waits for everything that was let in, and then finds it.

use std::collections::{BTreeMap, BTreeSet};

use mailculvert_app::{
    admin::{Account, AccountSender, Changing, Reading},
    identity::AuditEntry,
    ports::StoreError,
    sources::StoredSecrets,
    tenancy::{
        AccessChange, AccountAccess, AccountEdit, Archival, NewProject, QuotaGroup, Removal,
        SenderAccess, TenancyStore, WaitingMail, Workspace,
    },
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{AccountId, MessageId, ProjectId, QuotaGroupId, WorkspaceId},
    permission::{Scope, ScopeColumns},
    quota::LimitOwner,
    routing::{AccountIdentity, AccountKind},
    rules::Name,
    state::{AccountLifecycle, AccountState, OperatorOrder},
    submission::{Environment, TenantScope},
    time::Timestamp,
};

use crate::{
    Store,
    admin::{
        ACCOUNT, ACCOUNTS, account, add_default_policy, find, json, list, unrouted, with_senders,
    },
    audit::audited,
    db::{End, transact},
    dialect::{Arg, Dialect, Row, Tx, args, marks},
    error::Fault,
    routing::{SENDERS, identity, serves},
    scope::Place,
    usage::ask_soon,
};

const WORKSPACE: Place = Place {
    workspace: "w.id",
    project: "NULL",
    environment: "NULL",
    resource: |_| None,
};
const WORKSPACES: &str = "SELECT w.id, w.name, w.archived_at, w.version FROM workspaces w";
const GROUPS: &str = "SELECT g.id, g.provider, g.name, g.version FROM quota_groups g";
/// What a credential or source gets to hear that cannot be added any more.
pub(crate) const CLOSED: &str = "The project is archived, or does not use this environment.";
const WAITING: &str = "('scheduled', 'queued', 'deferred', 'paused')";
const BUSY: &str = "('leased', 'held')";
const WEBHOOK_SECRET: &str = "webhook_secret";

/// Whether the project is there, neither it nor its workspace is archived, and it uses the environment.
/// `None` when there is no such project in this workspace.
pub(crate) async fn takes_mail(tx: &mut Tx, tenant: TenantScope) -> Result<Option<bool>, Fault> {
    let gate = tx.dialect().project_gate();
    is_open(tx, tenant, gate).await
}

/// The same without the lock, for a transaction that only reads.
pub(crate) async fn took_mail(tx: &mut Tx, tenant: TenantScope) -> Result<Option<bool>, Fault> {
    is_open(tx, tenant, Dialect::Sqlite.project_gate()).await
}

async fn close_gate(tx: &mut Tx) -> Result<(), Fault> {
    if let Some(queue) = tx.dialect().close_project_gate() {
        tx.rows(queue, &[]).await?;
    }
    Ok(())
}

async fn is_open(
    tx: &mut Tx,
    tenant: TenantScope,
    sql: &'static str,
) -> Result<Option<bool>, Fault> {
    let row = tx
        .row(sql, &args![tenant.project, tenant.workspace])
        .await?;
    row.map(|row| {
        let used: Vec<Environment> = row.json("environments")?;
        let is_archived =
            row.opt_int("archived_at")?.is_some() || row.opt_int("closed_at")?.is_some();
        Ok(!is_archived && used.contains(&tenant.environment))
    })
    .transpose()
}

fn workspace(row: &Row) -> Result<Workspace, Fault> {
    Ok(Workspace {
        id: row.parse("id")?,
        name: row.text("name")?.to_owned(),
        archived_at: row.opt_time("archived_at")?,
        version: row.int("version")?,
    })
}

/// Tells a row that is gone from one that somebody else has changed.
async fn changed(tx: &mut Tx, rows: u64, find: &'static str, id: Arg<'_>) -> Result<(), Fault> {
    if rows > 0 {
        return Ok(());
    }
    let row = tx.row(find, &[id]).await?;
    Err(row.map_or(Fault::NotFound, |_| Fault::Stale))
}

async fn exists(tx: &mut Tx, sql: String, arguments: &[Arg<'_>]) -> Result<bool, Fault> {
    Ok(tx.row(sql, arguments).await?.is_some())
}

/// Through which mail can come in now, a paused source included.
async fn has_input(tx: &mut Tx) -> Result<bool, Fault> {
    let sql = "SELECT id FROM input_set WHERE smtp = 1 OR rest = 1
               UNION ALL SELECT 1 AS id FROM sources s JOIN projects p ON p.id = s.project_id
                 JOIN workspaces w ON w.id = p.workspace_id
               WHERE s.enabled = 1 AND s.removed_at IS NULL AND p.archived_at IS NULL AND w.archived_at IS NULL";
    exists(tx, sql.to_owned(), &[]).await
}

/// The sources of a project stop and start with it, and whoever changes the inputs has to look at them again.
async fn touch_inputs(tx: &mut Tx) -> Result<(), Fault> {
    let sql = "UPDATE input_set SET version = version + 1 WHERE id = 1";
    tx.execute(sql, &[]).await?;
    Ok(())
}

/// Workspaces with a project that can use the account.
async fn users_of(tx: &mut Tx, id: AccountId) -> Result<Vec<WorkspaceId>, Fault> {
    let sql = format!(
        "SELECT DISTINCT p.workspace_id FROM projects p JOIN accounts a ON {} WHERE a.id = ?",
        serves("a", "p.workspace_id")
    );
    let rows = tx.rows(sql, &args![id]).await?;
    rows.iter().map(|row| row.parse("workspace_id")).collect()
}

/// All workspaces that may use the account, also those without a project.
async fn served_workspaces(tx: &mut Tx, id: AccountId) -> Result<Vec<WorkspaceId>, Fault> {
    let sql = format!(
        "SELECT w.id FROM workspaces w JOIN accounts a ON {} WHERE a.id = ?",
        serves("a", "w.id")
    );
    let rows = tx.rows(sql, &args![id]).await?;
    rows.iter().map(|row| row.parse("id")).collect()
}

async fn has_sender(tx: &mut Tx, workspace: WorkspaceId) -> Result<bool, Fault> {
    let sql = format!(
        "SELECT a.id FROM accounts a WHERE a.state = 'enabled' AND {} LIMIT 1",
        serves("a", "?")
    );
    exists(tx, sql, &args![workspace, workspace]).await
}

/// Stores the senders of an account that has none in the table. Those that were there before keep their
/// workspaces. A new one belongs to the workspace that alone may use the account. When there are several,
/// an administrator has to choose, or one could send as the domain of another.
pub(crate) async fn add_senders(
    tx: &mut Tx,
    id: AccountId,
    senders: &[AccountSender],
    before: &[(AccountIdentity, Option<Timestamp>)],
) -> Result<(), Fault> {
    let users = served_workspaces(tx, id).await?;
    let only = if users.len() == 1 { users } else { Vec::new() };
    let mut rows = Vec::with_capacity(senders.len());
    for sender in senders {
        let old = before.iter().find(|(own, _)| own.pattern == sender.pattern);
        let workspaces = match old {
            Some((own, _)) => json(&own.workspaces.clone().unwrap_or_default())?,
            None => json(&only)?,
        };
        let pattern = String::from(sender.pattern.clone());
        rows.push(args![
            id,
            pattern,
            workspaces,
            sender.method,
            sender.verified_at
        ]);
    }
    let columns = "account_senders (account_id, pattern, workspaces, method, verified_at)";
    tx.insert(columns, &rows).await?;
    Ok(())
}

/// Gives the named senders to other workspaces, and takes all from those that may not use the account.
async fn assign_senders(tx: &mut Tx, id: AccountId, named: &[SenderAccess]) -> Result<(), Fault> {
    let users = served_workspaces(tx, id).await?;
    let sql = format!("{SENDERS} WHERE s.account_id = ?");
    let mut left = named.len();
    for row in tx.rows(sql, &args![id]).await? {
        let Some(old) = identity(&row)?.workspaces else {
            break;
        };
        let pattern = row.parse("pattern")?;
        let new: BTreeSet<WorkspaceId> = match named.iter().find(|named| named.pattern == pattern) {
            Some(named) => {
                left -= 1;
                named.workspaces.iter().copied().collect()
            }
            None => old
                .iter()
                .filter(|id| users.contains(id))
                .copied()
                .collect(),
        };
        if !new.iter().all(|id| users.contains(id)) {
            return Err(Fault::Conflict(
                "Share the account with a workspace before you give it a sender.",
            ));
        }
        if new != old {
            let sql =
                "UPDATE account_senders SET workspaces = ? WHERE account_id = ? AND pattern = ?";
            let values = args![json(&new)?, id, row.text("pattern")?];
            tx.execute(sql, &values).await?;
        }
    }
    if left > 0 {
        return Err(Fault::Conflict(
            "Name each sender of the account at most once, and only for an account that is shared.",
        ));
    }
    Ok(())
}

/// Puts exactly these accounts into the group.
async fn fill_group(tx: &mut Tx, group: &QuotaGroup) -> Result<(), Fault> {
    let sql = "UPDATE accounts SET quota_group_id = NULL WHERE quota_group_id = ?";
    tx.execute(sql, &args![group.id]).await?;
    for id in &group.accounts {
        let sql =
            "SELECT provider, quota_group_id FROM accounts WHERE id = ? AND archived_at IS NULL";
        let row = tx.row(sql, &args![*id]).await?.ok_or(Fault::NotFound)?;
        if row.text("provider")? != group.provider.as_str() {
            return Err(Fault::Conflict(
                "Every account of a group must be at the provider of the group.",
            ));
        }
        if row.opt_text("quota_group_id")?.is_some() {
            return Err(Fault::Conflict(
                "One of the accounts is in another group. Take it out there first.",
            ));
        }
        let sql = "UPDATE accounts SET quota_group_id = ? WHERE id = ?";
        tx.execute(sql, &args![group.id, *id]).await?;
    }
    Ok(())
}

async fn delete_limits(
    tx: &mut Tx,
    owner_kind: &'static str,
    owner: String,
    now: Timestamp,
) -> Result<(), Fault> {
    let sql = "UPDATE quota_limits SET deleted_at = ? WHERE owner_kind = ? AND owner_id = ? AND deleted_at IS NULL";
    tx.execute(sql, &args![now, owner_kind, owner]).await?;
    Ok(())
}

impl Store {
    async fn insert_project(
        &self,
        tx: &mut Tx,
        new: &NewProject,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        let sql = "SELECT archived_at FROM workspaces WHERE id = ? {SHARE}";
        let row = tx.row(sql, &args![new.workspace]).await?;
        if row
            .ok_or(Fault::NotFound)?
            .opt_int("archived_at")?
            .is_some()
        {
            return Err(Fault::Conflict("The workspace is archived."));
        }
        tx.execute(
            "INSERT INTO projects (id, workspace_id, name, environments, created_at) VALUES (?, ?, ?, ?, ?)",
            &args![
                new.id,
                new.workspace,
                new.name.as_str(),
                json(&new.environments)?,
                new.now
            ],
        )
        .await?;
        for policy in &new.policies {
            add_default_policy(tx, policy, audit.actor, new.now).await?;
        }
        Ok(())
    }

    async fn update_project(
        &self,
        tx: &mut Tx,
        (id, version): (ProjectId, i64),
        name: &Name,
        environments: &[Environment],
        now: Timestamp,
    ) -> Result<(), Fault> {
        close_gate(tx).await?;
        // Whatever was accepted before is found below, and nothing comes after it.
        let rows = tx
            .execute(
                "UPDATE projects SET name = ?, environments = ?, version = version + 1 WHERE id = ? AND version = ?",
                &args![name.as_str(), json(environments)?, id, version],
            )
            .await?;
        changed(tx, rows, "SELECT id FROM projects WHERE id = ?", id.into()).await?;
        for unused in Environment::ALL
            .iter()
            .filter(|e| !environments.contains(e))
        {
            let place = args![id, unused.as_str()];
            let in_use = format!(
                "SELECT j.id FROM jobs j WHERE j.project_id = ? AND j.environment = ?
                   AND (j.state IN {WAITING} OR j.state IN {BUSY})
                 UNION ALL SELECT s.id FROM sources s WHERE s.project_id = ? AND s.environment = ?
                   AND s.enabled = 1 AND s.removed_at IS NULL
                 UNION ALL SELECT c.id FROM credentials c WHERE c.project_id = ? AND c.environment = ?
                   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > ?) LIMIT 1"
            );
            let mut arguments = [&place[..], &place[..], &place[..]].concat();
            arguments.push(now.into());
            if exists(tx, in_use, &arguments).await? {
                return Err(Fault::Conflict(
                    "An environment can be left out only when it has no working credential, no enabled source \
                     and no waiting mail.",
                ));
            }
        }
        Ok(())
    }

    async fn close(&self, tx: &mut Tx, archival: &Archival) -> Result<(), Fault> {
        let place = ScopeColumns::from(archival.scope);
        let workspace = place.workspace.ok_or(Fault::NotFound)?;
        let cancels = archival.waiting == WaitingMail::Cancel;
        close_gate(tx).await?;
        let had_input = has_input(tx).await?;
        let open = "SELECT p.id FROM projects p JOIN workspaces w ON w.id = p.workspace_id
                    WHERE p.archived_at IS NULL AND w.archived_at IS NULL";
        let was_open;
        let rest;
        if let Some(project) = place.project {
            let own = format!("{open} AND p.id = ?");
            was_open = exists(tx, own, &args![project]).await?;
            let others = format!("{open} AND p.workspace_id = ? AND p.id <> ? LIMIT 1");
            rest = exists(tx, others, &args![workspace, project]).await?;
            let sql =
                "UPDATE projects SET archived_at = COALESCE(archived_at, ?), cancels_waiting = ?,
                         version = version + 1 WHERE id = ? AND workspace_id = ?";
            let values = args![archival.now, cancels, project, workspace];
            if tx.execute(sql, &values).await? == 0 {
                return Err(Fault::NotFound);
            }
        } else {
            let own = format!("{open} AND w.id = ? LIMIT 1");
            was_open = exists(tx, own, &args![workspace]).await?;
            let others = format!("{open} AND w.id <> ? LIMIT 1");
            rest = exists(tx, others, &args![workspace]).await?;
            let sql = "UPDATE workspaces SET archived_at = COALESCE(archived_at, ?), version = version + 1
                       WHERE id = ?";
            if tx.execute(sql, &args![archival.now, workspace]).await? == 0 {
                return Err(Fault::NotFound);
            }
            // Those that were archived before keep their own choice.
            let sql = "UPDATE projects SET cancels_waiting = ? WHERE workspace_id = ? AND archived_at IS NULL";
            tx.execute(sql, &args![cancels, workspace]).await?;
        }
        if was_open && !rest && !archival.acknowledge_last {
            return Err(Fault::LastProject);
        }
        if had_input && !has_input(tx).await? {
            return Err(Fault::Conflict(
                "Its source is the last enabled input. Enable another input first.",
            ));
        }
        touch_inputs(tx).await
    }

    async fn open_again(&self, tx: &mut Tx, scope: Scope) -> Result<(), Fault> {
        let place = ScopeColumns::from(scope);
        let workspace = place.workspace.ok_or(Fault::NotFound)?;
        let (pending, reopen, id) = match place.project {
            Some(project) => {
                let sql = "SELECT archived_at FROM workspaces WHERE id = ? {SHARE}";
                let row = tx.row(sql, &args![workspace]).await?;
                if row
                    .ok_or(Fault::NotFound)?
                    .opt_int("archived_at")?
                    .is_some()
                {
                    return Err(Fault::Conflict(
                        "The workspace is archived. Bring that back first.",
                    ));
                }
                (
                    "SELECT id FROM projects WHERE id = ? AND cancels_waiting = 1",
                    "UPDATE projects SET archived_at = NULL, version = version + 1
                     WHERE id = ? AND archived_at IS NOT NULL",
                    Arg::from(project),
                )
            }
            None => (
                "SELECT id FROM projects WHERE workspace_id = ? AND cancels_waiting = 1 LIMIT 1",
                "UPDATE workspaces SET archived_at = NULL, version = version + 1
                 WHERE id = ? AND archived_at IS NOT NULL",
                Arg::from(workspace),
            ),
        };
        let id = [id];
        if exists(tx, pending.to_owned(), &id).await? {
            return Err(Fault::Conflict(
                "Waiting mail is still being cancelled. Try again in a moment.",
            ));
        }
        if tx.execute(reopen, &id).await? == 0 {
            return Err(Fault::Conflict("It is not archived."));
        }
        touch_inputs(tx).await
    }

    pub(crate) async fn cancel_waiting(&self, now: Timestamp, limit: i64) -> Result<u64, Fault> {
        let mut finished = 0;
        let sql = "SELECT id FROM projects WHERE cancels_waiting = 1 ORDER BY id";
        let projects = self.db.read().await?.rows(sql, &[]).await?;
        for project in projects {
            let project: ProjectId = project.parse("id")?;
            let sql = format!(
                "SELECT j.message_id FROM jobs j WHERE j.project_id = ? AND (j.state IN {WAITING}
                   OR (j.state IN {BUSY} AND (j.requested_order IS NULL OR j.requested_order <> 'cancel')))
                 ORDER BY j.id LIMIT ?"
            );
            let mut tx = self.db.read().await?;
            let jobs = tx.rows(sql, &args![project, limit]).await?;
            drop(tx);
            let before = finished;
            // One transaction each, so that senders do not have to wait for all of them.
            for job in &jobs {
                let message: MessageId = job.parse("message_id")?;
                let place = (Scope::Instance, message);
                let result = transact!(self.db, |tx| {
                    self.take_order(tx, place, OperatorOrder::Cancel, now)
                        .await
                        .map(End::Commit)
                });
                match result {
                    Ok(_) => finished += 1,
                    // It ended in the meantime.
                    Err(Fault::Refused(_)) => finished += 1,
                    Err(Fault::Store(StoreError::Corrupt(what))) => {
                        tracing::error!(event = "store.cancellation_failed", %message, what);
                    }
                    Err(fault) => return Err(fault),
                }
            }
            if finished == before {
                // Nothing was accepted since, so this is all. Damaged jobs are left to their worker, which
                // ends them without sending.
                transact!(self.db, |tx| {
                    let done = "UPDATE projects SET cancels_waiting = 0 WHERE id = ?";
                    tx.execute(done, &args![project]).await?;
                    Ok::<_, Fault>(End::Commit(()))
                })?;
            }
        }
        Ok(finished)
    }

    async fn write_access(
        &self,
        tx: &mut Tx,
        change: &AccessChange,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        let (id, access) = (change.id, &change.access);
        let place = (&ACCOUNT, &[Scope::Instance][..]);
        let row = find(tx, ACCOUNTS, ("a.id", id), place).await?;
        let old = account(&row.ok_or(Fault::NotFound)?)?;
        if old.workspace.is_some() {
            return Err(Fault::NotFound);
        }
        let before = users_of(tx, id).await?;
        let sql = "UPDATE accounts SET shared_with_all = ?, version = version + 1 WHERE id = ? AND version = ?";
        let values = args![access.everybody, id, access.version];
        if tx.execute(sql, &values).await? == 0 {
            return Err(Fault::Stale);
        }
        let sql = "DELETE FROM account_access WHERE account_id = ?";
        tx.execute(sql, &args![id]).await?;
        for workspace in &access.workspaces {
            let known = "SELECT id FROM workspaces WHERE id = ?";
            let known = tx.row(known, &args![*workspace]).await?;
            known.ok_or(Fault::NotFound)?;
            let sql = "INSERT INTO account_access (account_id, workspace_id) VALUES (?, ?)";
            tx.execute(sql, &args![id, *workspace]).await?;
        }
        assign_senders(tx, id, &access.senders).await?;
        if old.state == AccountState::Enabled && !change.acknowledge_last {
            for workspace in before {
                if !has_sender(tx, workspace).await? {
                    return Err(Fault::LastAccount);
                }
            }
        }
        for policy in &change.policies {
            add_default_policy(tx, policy, audit.actor, change.now).await?;
        }
        Ok(())
    }

    async fn write_edit(&self, tx: &mut Tx, edit: &AccountEdit) -> Result<Account, Fault> {
        let place = (&ACCOUNT, &[edit.scope][..]);
        // A token that the provider replaces is stored without a new version, so the row is locked before
        // the secrets are read.
        let lock = "UPDATE accounts SET version = version WHERE id = ?";
        tx.execute(lock, &args![edit.id]).await?;
        let row = find(tx, ACCOUNTS, ("a.id", edit.id), place).await?;
        let old = with_senders(tx, &[row.ok_or(Fault::NotFound)?])
            .await?
            .pop();
        let old = old.ok_or(Fault::NotFound)?;
        if old.version != edit.version {
            return Err(Fault::Stale);
        }
        let read = "SELECT workspace_id, secret_enc FROM accounts WHERE id = ?";
        let row = tx.row(read, &args![edit.id]).await?;
        let stored = self.open_secrets(&edit.id, &row.ok_or(Fault::NotFound)?)?;
        let kept = stored.iter().filter(|(name, _)| edit.keep.contains(name));
        let mut secrets: BTreeMap<&str, &str> = kept
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let fresh = edit.secrets.iter();
        secrets.extend(fresh.map(|(name, value)| (*name, value.expose().as_str())));
        let names = json(&secrets.keys().collect::<Vec<_>>())?;
        let sealed = self.seal_secrets(&edit.id, old.workspace, &secrets)?;
        let mut lifecycle = AccountLifecycle::from_storage(old.state);
        if edit.connection_changed {
            lifecycle = lifecycle.change_connection();
        }
        tx.execute(
            "UPDATE accounts SET name = ?, settings = ?, secret_enc = ?, secret_names = ?, max_concurrency = ?,
               state = ?, tested_at = COALESCE(?, tested_at), version = version + 1 WHERE id = ?",
            &args![
                edit.name.as_str(),
                json(&edit.settings)?,
                sealed.as_ref(),
                names,
                i64::from(edit.max_concurrency),
                lifecycle.state().as_str(),
                edit.tested_at,
                edit.id
            ],
        )
        .await?;
        // Other credentials may be allowed to ask.
        ask_soon(tx, &LimitOwner::Account(edit.id)).await?;
        let sql = "DELETE FROM account_senders WHERE account_id = ?";
        tx.execute(sql, &args![edit.id]).await?;
        add_senders(tx, edit.id, &edit.senders, &old.senders).await?;
        assign_senders(tx, edit.id, &edit.sender_access).await?;
        let row = find(tx, ACCOUNTS, ("a.id", edit.id), place).await?;
        let account = with_senders(tx, &[row.ok_or(Fault::NotFound)?])
            .await?
            .pop();
        account.ok_or(Fault::NotFound)
    }

    async fn drop_account(
        &self,
        tx: &mut Tx,
        (scope, id, version): (Scope, AccountId, i64),
        now: Timestamp,
    ) -> Result<Removal, Fault> {
        let row = find(tx, ACCOUNTS, ("a.id", id), (&ACCOUNT, &[scope])).await?;
        let old = account(&row.ok_or(Fault::NotFound)?)?;
        if old.version != version {
            return Err(Fault::Stale);
        }
        if matches!(old.state, AccountState::Enabled | AccountState::Draining) {
            return Err(Fault::Conflict("Disable the account first."));
        }
        let named = "SELECT p.id FROM routing_policies p
                     JOIN routing_policy_versions v ON v.policy_id = p.id AND v.version = p.active_version
                     WHERE v.document LIKE ? LIMIT 1";
        if exists(tx, named.to_owned(), &args![format!("%{id}%")]).await? {
            return Err(Fault::Conflict(
                "A routing policy names this account. Take it out there first.",
            ));
        }
        delete_limits(tx, "account", id.to_string(), now).await?;
        for sql in [
            "DELETE FROM account_access WHERE account_id = ?",
            "DELETE FROM usage_readings WHERE account_id = ?",
        ] {
            tx.execute(sql, &args![id]).await?;
        }
        let sent = "SELECT account_id FROM attempts WHERE account_id = ?
                    UNION ALL SELECT account_id FROM recipient_events WHERE account_id = ? LIMIT 1";
        if !exists(tx, sent.to_owned(), &args![id, id]).await? {
            for sql in [
                "DELETE FROM account_senders WHERE account_id = ?",
                "DELETE FROM account_health WHERE account_id = ?",
                "DELETE FROM accounts WHERE id = ?",
            ] {
                tx.execute(sql, &args![id]).await?;
            }
            return Ok(Removal::Deleted);
        }
        // The provider may still report on what was sent, and signs that with this secret.
        let read = "SELECT workspace_id, secret_enc FROM accounts WHERE id = ?";
        let row = tx.row(read, &args![id]).await?.ok_or(Fault::NotFound)?;
        let stored = self.open_secrets(&id, &row)?;
        let kept = stored.iter().filter(|(name, _)| *name == WEBHOOK_SECRET);
        let kept: BTreeMap<&str, &str> = kept.map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let names = json(&kept.keys().collect::<Vec<_>>())?;
        let sealed = self.seal_secrets(&id, old.workspace, &kept)?;
        tx.execute(
            "UPDATE accounts SET archived_at = ?, state = 'disabled', secret_enc = ?, secret_names = ?,
               quota_group_id = NULL, version = version + 1 WHERE id = ?",
            &args![now, sealed.as_ref(), names, id],
        )
        .await?;
        Ok(Removal::Archived)
    }

    async fn load_groups(
        &self,
        condition: &str,
        arguments: &[Arg<'_>],
    ) -> Result<Vec<QuotaGroup>, Fault> {
        let mut tx = self.db.read().await?;
        let rows = tx
            .rows(format!("{GROUPS} WHERE {condition}"), arguments)
            .await?;
        let mut groups = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: QuotaGroupId = row.parse("id")?;
            let sql = "SELECT id FROM accounts WHERE quota_group_id = ? ORDER BY id";
            let accounts = tx.rows(sql, &args![id]).await?;
            let accounts = accounts.iter().map(|row| row.parse("id"));
            groups.push(QuotaGroup {
                id,
                provider: row.parse("provider")?,
                name: row.text("name")?.to_owned(),
                accounts: accounts.collect::<Result<_, _>>()?,
                version: row.int("version")?,
            });
        }
        Ok(groups)
    }
}

impl TenancyStore for Store {
    fn workspaces<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<WorkspaceId>,
        limit: u32,
    ) -> Reading<'a, Vec<Workspace>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let place = (&WORKSPACE, scopes);
            let rows = list(&mut tx, WORKSPACES, ("w.id", after), place, limit).await?;
            Ok(rows.iter().map(workspace).collect::<Result<_, _>>()?)
        })
    }

    fn workspace(&self, id: WorkspaceId) -> Reading<'_, Option<Workspace>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let place = (&WORKSPACE, &[Scope::Instance][..]);
            let row = find(&mut tx, WORKSPACES, ("w.id", id), place).await?;
            Ok(row.as_ref().map(workspace).transpose()?)
        })
    }

    fn create_workspace(
        &self,
        id: WorkspaceId,
        name: Name,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let created: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "INSERT INTO workspaces (id, name, created_at) VALUES (?, ?, ?)";
                tx.execute(sql, &args![id, name.as_str(), now]).await?;
                End::Commit(())
            });
            Ok(created?)
        })
    }

    fn rename_workspace(
        &self,
        id: WorkspaceId,
        version: i64,
        name: Name,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let renamed: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "UPDATE workspaces SET name = ?, version = version + 1 WHERE id = ? AND version = ?";
                let rows = tx.execute(sql, &args![name.as_str(), id, version]).await?;
                let find = "SELECT id FROM workspaces WHERE id = ?";
                End::Commit(changed(tx, rows, find, id.into()).await?)
            });
            Ok(renamed?)
        })
    }

    fn create_project(&self, new: NewProject, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.insert_project(tx, &new, &audit).await?)
            });
            Ok(created?)
        })
    }

    fn change_project(
        &self,
        id: ProjectId,
        version: i64,
        name: Name,
        environments: Vec<Environment>,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let changed = audited!(self, std::slice::from_ref(&audit), |tx| {
                let project = (id, version);
                End::Commit(
                    self.update_project(tx, project, &name, &environments, audit.at)
                        .await?,
                )
            });
            Ok(changed?)
        })
    }

    fn archive(&self, archival: Archival, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let archived = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.close(tx, &archival).await?)
            });
            Ok(archived?)
        })
    }

    fn unarchive(&self, scope: Scope, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let opened = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.open_again(tx, scope).await?)
            });
            Ok(opened?)
        })
    }

    fn cancel_archived(&self, now: Timestamp, limit: u32) -> Reading<'_, u64> {
        Box::pin(async move { Ok(self.cancel_waiting(now, i64::from(limit)).await?) })
    }

    fn sending_accounts(
        &self,
        workspace: WorkspaceId,
    ) -> Reading<'_, Vec<(AccountId, AccountKind)>> {
        Box::pin(async move {
            let load = async {
                let sql = format!(
                    "SELECT a.id, a.kind FROM accounts a WHERE a.state = 'enabled' AND {}
                     ORDER BY CASE WHEN a.workspace_id IS NULL THEN 1 ELSE 0 END,
                       CASE WHEN a.kind = 'live' THEN 0 ELSE 1 END, a.id",
                    serves("a", "?")
                );
                let mut tx = self.db.read().await?;
                let rows = tx.rows(sql, &args![workspace, workspace]).await?;
                let accounts = rows.iter().map(|r| Ok((r.parse("id")?, r.parse("kind")?)));
                accounts.collect::<Result<_, Fault>>()
            };
            Ok(load.await?)
        })
    }

    fn unrouted<'a>(
        &'a self,
        workspaces: Option<&'a [WorkspaceId]>,
    ) -> Reading<'a, Vec<TenantScope>> {
        Box::pin(async move {
            let load = async {
                let (condition, arguments) = match workspaces {
                    None => ("1 = 1".to_owned(), Vec::new()),
                    Some([]) => return Ok(Vec::new()),
                    Some(some) => (
                        format!("p.workspace_id IN ({})", marks(some.len())),
                        some.iter().map(|id| Arg::from(*id)).collect(),
                    ),
                };
                unrouted(&mut self.db.read().await?, &condition, &arguments).await
            };
            Ok(load.await?)
        })
    }

    fn account_access(&self, id: AccountId) -> Reading<'_, Option<AccountAccess>> {
        Box::pin(async move {
            let load = async {
                let mut tx = self.db.read().await?;
                let sql = "SELECT shared_with_all, version FROM accounts
                           WHERE id = ? AND workspace_id IS NULL AND archived_at IS NULL";
                let Some(row) = tx.row(sql, &args![id]).await? else {
                    return Ok(None);
                };
                let sql = "SELECT workspace_id FROM account_access WHERE account_id = ? ORDER BY workspace_id";
                let workspaces = tx.rows(sql, &args![id]).await?;
                let workspaces = workspaces.iter().map(|row| row.parse("workspace_id"));
                let sql = format!("{SENDERS} WHERE s.account_id = ? ORDER BY s.pattern");
                let senders = tx.rows(sql, &args![id]).await?;
                let senders = senders.iter().map(|row| {
                    let own = identity(row)?;
                    Ok::<_, Fault>(SenderAccess {
                        pattern: own.pattern,
                        workspaces: own.workspaces.into_iter().flatten().collect(),
                    })
                });
                Ok::<_, Fault>(Some(AccountAccess {
                    everybody: row.flag("shared_with_all")?,
                    workspaces: workspaces.collect::<Result<_, _>>()?,
                    senders: senders.collect::<Result<_, _>>()?,
                    version: row.int("version")?,
                }))
            };
            Ok(load.await?)
        })
    }

    fn change_access(&self, change: AccessChange, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let changed = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.write_access(tx, &change, &audit).await?)
            });
            Ok(changed?)
        })
    }

    fn account_secrets(&self, id: AccountId, version: i64) -> Reading<'_, Option<StoredSecrets>> {
        Box::pin(async move {
            let load = async {
                let sql =
                    "SELECT workspace_id, secret_enc FROM accounts WHERE id = ? AND version = ?";
                let row = self.db.read().await?.row(sql, &args![id, version]).await?;
                let Some(row) = row else { return Ok(None) };
                let secrets = self.open_secrets(&id, &row)?.into_iter();
                let secrets = secrets.map(|(name, value)| (name, Secret::new(value)));
                Ok::<_, Fault>(Some(secrets.collect()))
            };
            Ok(load.await?)
        })
    }

    fn edit_account(&self, edit: AccountEdit, audit: AuditEntry) -> Changing<'_, Account> {
        Box::pin(async move {
            let edited = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.write_edit(tx, &edit).await?)
            });
            Ok(edited?)
        })
    }

    fn remove_account(
        &self,
        scope: Scope,
        id: AccountId,
        version: i64,
        audit: AuditEntry,
    ) -> Changing<'_, Removal> {
        Box::pin(async move {
            let removed = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(
                    self.drop_account(tx, (scope, id, version), audit.at)
                        .await?,
                )
            });
            Ok(removed?)
        })
    }

    fn groups(&self, after: Option<QuotaGroupId>, limit: u32) -> Reading<'_, Vec<QuotaGroup>> {
        Box::pin(async move {
            let after = after.map(|id| id.to_string()).unwrap_or_default();
            let arguments = args![after, i64::from(limit)];
            let condition = "g.id > ? ORDER BY g.id LIMIT ?";
            Ok(self.load_groups(condition, &arguments).await?)
        })
    }

    fn group(&self, id: QuotaGroupId) -> Reading<'_, Option<QuotaGroup>> {
        Box::pin(async move { Ok(self.load_groups("g.id = ?", &args![id]).await?.pop()) })
    }

    fn create_group(&self, new: QuotaGroup, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let created: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "INSERT INTO quota_groups (id, provider, name) VALUES (?, ?, ?)";
                let values = args![new.id, new.provider.as_str(), new.name.as_str()];
                tx.execute(sql, &values).await?;
                End::Commit(fill_group(tx, &new).await?)
            });
            Ok(created?)
        })
    }

    fn change_group(&self, new: QuotaGroup, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let changed: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "UPDATE quota_groups SET name = ?, version = version + 1 WHERE id = ? AND version = ?";
                let values = args![new.name.as_str(), new.id, new.version];
                let rows = tx.execute(sql, &values).await?;
                let find = "SELECT id FROM quota_groups WHERE id = ?";
                changed(tx, rows, find, new.id.into()).await?;
                End::Commit(fill_group(tx, &new).await?)
            });
            Ok(changed?)
        })
    }

    fn delete_group(
        &self,
        id: QuotaGroupId,
        version: i64,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let deleted: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "UPDATE accounts SET quota_group_id = NULL WHERE quota_group_id = ?";
                tx.execute(sql, &args![id]).await?;
                delete_limits(tx, "quota_group", id.to_string(), now).await?;
                let sql = "DELETE FROM quota_groups WHERE id = ? AND version = ?";
                let rows = tx.execute(sql, &args![id, version]).await?;
                let find = "SELECT id FROM quota_groups WHERE id = ?";
                End::Commit(changed(tx, rows, find, id.into()).await?)
            });
            Ok(deleted?)
        })
    }
}
