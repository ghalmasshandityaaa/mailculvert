//! Projects, accounts and credentials for the management API. Messages are in [`crate::read`].

use std::{collections::BTreeMap, fmt};

use mailculvert_app::{
    admin::{
        Account, AccountStateChange, AdminStore, AttemptRecord, Changing, Credential,
        CredentialKind, DefaultPolicy, MessageCursor, MessageDetail, MessageFilter, MessageSummary,
        NewAccount, NewCredential, NewSecret, Project, Reading, SetupProgress, TimelineEvent,
    },
    identity::{Actor, AuditEntry},
    ports::StoreError,
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::{AccountId, CredentialId, EventId, MessageId, ProjectId, WorkspaceId},
    permission::{Resource, Scope, ScopeColumns},
    quota::Provider,
    routing::Cost,
    state::{AccountLifecycle, AccountState, BreakerState},
    submission::{Environment, TenantScope},
    time::Timestamp,
};
use serde::Serialize;

use crate::{
    Store,
    audit::{actor_parts, audited},
    cipher::DAMAGED,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    dispatch::tenant,
    error::Fault,
    routing::{SENDERS, cost, identity, serves},
    scope::Place,
    signed,
    tenancy::{CLOSED, add_senders, takes_mail},
};

const PROJECT: Place = Place {
    workspace: "p.workspace_id",
    project: "p.id",
    environment: "NULL",
    resource: |_| None,
};
pub(crate) const ACCOUNT: Place = Place {
    workspace: "a.workspace_id",
    project: "NULL",
    environment: "NULL",
    resource: |_| None,
};
pub(crate) const CREDENTIAL: Place = Place {
    workspace: "c.workspace_id",
    project: "c.project_id",
    environment: "c.environment",
    resource: |resource| matches!(resource, Resource::Credential(_)).then_some("c.id = ?"),
};

const PROJECTS: &str = "SELECT p.id, p.workspace_id, p.name, p.environments, p.version,
       COALESCE(p.archived_at, w.archived_at) AS archived_at
     FROM projects p JOIN workspaces w ON w.id = p.workspace_id";
/// Without the archived ones, which only the history still names.
pub(crate) const ACCOUNTS: &str =
    "SELECT a.id, a.workspace_id, a.provider, a.kind, a.name, a.state, a.settings, a.secret_names,
       a.max_concurrency, a.cost_micros, a.cost_currency, a.version, a.last_event_at, h.breaker
     FROM (SELECT * FROM accounts WHERE archived_at IS NULL) a LEFT JOIN account_health h ON h.account_id = a.id";
const CREDENTIALS: &str =
    "SELECT c.id, c.workspace_id, c.project_id, c.environment, c.kind, c.name, c.lookup, c.verifier,
       c.allowed_senders, c.allow_null_sender, c.allowed_classes, c.allowed_networks, c.delivery_mode, c.created_at,
       c.expires_at, c.revoked_at, c.previous_lookup, c.previous_verifier, c.previous_expires_at
     FROM credentials c";

/// What a transport needs to sign in.
#[derive(Debug)]
pub struct AccountConnection {
    pub provider: Provider,
    pub settings: serde_json::Value,
    pub secrets: Vec<(String, Secret<String>)>,
    pub max_concurrency: u32,
}

pub(crate) fn json<T: Serialize + ?Sized>(value: &T) -> Result<String, Fault> {
    serde_json::to_string(value).map_err(|_| Fault::corrupt("document"))
}

fn project(row: &Row) -> Result<Project, Fault> {
    Ok(Project {
        id: row.parse("id")?,
        workspace: row.parse("workspace_id")?,
        name: row.text("name")?.to_owned(),
        environments: row.json("environments")?,
        archived_at: row.opt_time("archived_at")?,
        version: row.int("version")?,
    })
}

/// Without its senders.
pub(crate) fn account(row: &Row) -> Result<Account, Fault> {
    Ok(Account {
        id: row.parse("id")?,
        workspace: row.opt_parse("workspace_id")?,
        provider: row.parse("provider")?,
        kind: row.parse("kind")?,
        name: row.text("name")?.to_owned(),
        state: row.parse("state")?,
        breaker: row.opt_parse("breaker")?.unwrap_or(BreakerState::Closed),
        settings: row.json("settings")?,
        secrets_set: row.json("secret_names")?,
        senders: Vec::new(),
        max_concurrency: row.number("max_concurrency")?,
        cost: cost(row)?,
        version: row.int("version")?,
        last_event_at: row.opt_time("last_event_at")?,
    })
}

fn credential(row: &Row) -> Result<Credential, Fault> {
    let networks: Vec<String> = row.json("allowed_networks")?;
    Ok(Credential {
        id: row.parse("id")?,
        tenant: tenant(row)?,
        kind: match row.text("kind")? {
            "smtp" => CredentialKind::Smtp,
            "api" => CredentialKind::Api,
            _ => return Err(Fault::corrupt("credential kind")),
        },
        name: row.text("name")?.to_owned(),
        lookup: row.text("lookup")?.to_owned(),
        allowed_senders: row.json("allowed_senders")?,
        null_sender: row.flag("allow_null_sender")?,
        allowed_classes: row.json("allowed_classes")?,
        allowed_networks: networks
            .iter()
            .map(|network| network.parse())
            .collect::<Result<_, _>>()
            .map_err(|_| Fault::corrupt("allowed_networks"))?,
        delivery_mode: row.parse("delivery_mode")?,
        created_at: row.time("created_at")?,
        expires_at: row.opt_time("expires_at")?,
        revoked_at: row.opt_time("revoked_at")?,
        previous_expires_at: row.opt_time("previous_expires_at")?,
    })
}

/// Rows in ascending ID order behind `after`. `id` is the column of the ID.
pub(crate) async fn list<T: fmt::Display>(
    tx: &mut Tx,
    select: &'static str,
    (id, after): (&'static str, Option<T>),
    (place, scopes): (&Place, &[Scope]),
    limit: u32,
) -> Result<Vec<Row>, Fault> {
    let after = after.map(|id| id.to_string()).unwrap_or_default();
    let mut arguments = args![after].to_vec();
    let within = place.within(scopes, &mut arguments);
    arguments.push(i64::from(limit).into());
    let sql = format!("{select} WHERE {id} > ? AND {within} ORDER BY {id} LIMIT ?");
    tx.rows(sql, &arguments).await
}

pub(crate) async fn find<T: fmt::Display>(
    tx: &mut Tx,
    select: &'static str,
    (id, wanted): (&'static str, T),
    (place, scopes): (&Place, &[Scope]),
) -> Result<Option<Row>, Fault> {
    let mut arguments = args![wanted.to_string()].to_vec();
    let within = place.within(scopes, &mut arguments);
    tx.row(format!("{select} WHERE {id} = ? AND {within}"), &arguments)
        .await
}

/// Every environment without a policy, in the projects `p` for which the condition holds. Also those that are
/// not in use, so that a project can start to use one later.
pub(crate) async fn unrouted(
    tx: &mut Tx,
    condition: &str,
    arguments: &[Arg<'_>],
) -> Result<Vec<TenantScope>, Fault> {
    let sql = format!(
        "SELECT p.id, p.workspace_id, b.environment FROM projects p
         LEFT JOIN policy_bindings b ON b.project_id = p.id WHERE {condition} ORDER BY p.id"
    );
    let mut routed = BTreeMap::<(ProjectId, WorkspaceId), Vec<Environment>>::new();
    for row in tx.rows(sql, arguments).await? {
        let project = (row.parse("id")?, row.parse("workspace_id")?);
        let environments = routed.entry(project).or_default();
        environments.extend(row.opt_parse::<Environment>("environment")?);
    }
    let projects = routed.iter();
    Ok(projects
        .flat_map(|((project, workspace), routed)| {
            let all = Environment::ALL.iter();
            let missing = all.filter(|environment| !routed.contains(environment));
            missing.map(|environment| TenantScope {
                workspace: *workspace,
                project: *project,
                environment: *environment,
            })
        })
        .collect())
}

/// `rows` have passed the scope filter.
pub(crate) async fn with_senders(tx: &mut Tx, rows: &[Row]) -> Result<Vec<Account>, Fault> {
    let mut accounts = rows.iter().map(account).collect::<Result<Vec<_>, _>>()?;
    for chunk in accounts.chunks_mut(500) {
        let ids: Vec<Arg<'_>> = chunk.iter().map(|account| account.id.into()).collect();
        let sql = format!(
            "{SENDERS} WHERE s.account_id IN ({}) ORDER BY s.account_id, s.pattern",
            marks(ids.len())
        );
        for row in tx.rows(sql, &ids).await? {
            let id: AccountId = row.parse("account_id")?;
            if let Some(account) = chunk.iter_mut().find(|account| account.id == id) {
                let sender = (identity(&row)?, row.opt_time("verified_at")?);
                account.senders.push(sender);
            }
        }
    }
    Ok(accounts)
}

/// Whether some workspace would have no enabled account left without this one.
async fn is_last(tx: &mut Tx, id: AccountId) -> Result<bool, Fault> {
    let sql = format!(
        "SELECT p.id FROM projects p JOIN accounts a ON {}
         WHERE a.id = ? AND NOT EXISTS (
           SELECT 1 FROM accounts o WHERE o.id <> a.id AND o.state = ? AND {})
         LIMIT 1",
        serves("a", "p.workspace_id"),
        serves("o", "p.workspace_id"),
    );
    let enabled = AccountState::Enabled.as_str();
    Ok(tx.row(sql, &args![id, enabled]).await?.is_some())
}

/// Unless the environment has a policy by now.
pub(crate) async fn add_default_policy(
    tx: &mut Tx,
    new: &DefaultPolicy,
    created_by: Actor,
    now: Timestamp,
) -> Result<(), Fault> {
    let place = args![new.tenant.project, new.tenant.environment.as_str()];
    let bound = "SELECT policy_id FROM policy_bindings WHERE project_id = ? AND environment = ?";
    if tx.row(bound, &place).await?.is_some() {
        return Ok(());
    }
    let id = new.policy.id();
    let version = i64::from(new.policy.version().get());
    tx.execute(
        "INSERT INTO routing_policies (id, workspace_id, name, active_version, edit) VALUES (?, ?, ?, ?, 1)",
        &args![id, new.tenant.workspace, new.name.as_str(), version],
    )
    .await?;
    tx.execute(
        "INSERT INTO routing_policy_versions (policy_id, version, document, created_by, created_at)
         VALUES (?, ?, ?, ?, ?)",
        &args![
            id,
            version,
            json(&new.policy)?,
            actor_parts(created_by).1,
            now
        ],
    )
    .await?;
    let [project, environment] = place;
    tx.execute(
        "INSERT INTO policy_bindings (project_id, environment, policy_id) VALUES (?, ?, ?)",
        &[project, environment, id.into()],
    )
    .await?;
    Ok(())
}

const fn secret_context(id: &AccountId, workspace: Option<WorkspaceId>) -> FieldContext<'_> {
    FieldContext {
        table: "accounts",
        column: "secret_enc",
        row: id,
        tenant: match workspace {
            Some(workspace) => Tenant::Workspace(workspace),
            None => Tenant::Instance,
        },
    }
}

impl Store {
    /// For building a transport, never for display. `None` when the account has another version by now.
    pub async fn account_connection(
        &self,
        id: AccountId,
        version: i64,
    ) -> Result<Option<AccountConnection>, StoreError> {
        Ok(self.load_connection(id, version).await?)
    }

    async fn load_connection(
        &self,
        id: AccountId,
        version: i64,
    ) -> Result<Option<AccountConnection>, Fault> {
        let mut tx = self.db.read().await?;
        let row = tx
            .row(
                "SELECT workspace_id, provider, settings, secret_enc, max_concurrency FROM accounts
                 WHERE id = ? AND version = ?",
                &args![id, version],
            )
            .await?;
        let Some(row) = row else { return Ok(None) };
        let secrets = self.open_secrets(&id, &row)?.into_iter();
        let secrets = secrets.map(|(name, value)| (name, Secret::new(value)));
        Ok(Some(AccountConnection {
            provider: row.parse("provider")?,
            settings: row.json("settings")?,
            secrets: secrets.collect(),
            max_concurrency: row.number("max_concurrency")?,
        }))
    }

    /// `row` has the columns `workspace_id` and `secret_enc`.
    pub(crate) fn open_secrets(
        &self,
        id: &AccountId,
        row: &Row,
    ) -> Result<BTreeMap<String, String>, Fault> {
        let Some(sealed) = row.opt_bytes("secret_enc")? else {
            return Ok(BTreeMap::new());
        };
        let context = secret_context(id, row.opt_parse("workspace_id")?);
        let plain = self.keyring.open_field(&context, sealed)?;
        serde_json::from_slice(plain.expose()).map_err(|_| DAMAGED)
    }

    pub(crate) fn seal_secrets(
        &self,
        id: &AccountId,
        workspace: Option<WorkspaceId>,
        fields: &BTreeMap<&str, &str>,
    ) -> Result<Option<Vec<u8>>, Fault> {
        if fields.is_empty() {
            return Ok(None);
        }
        let plain = serde_json::to_vec(fields).map_err(|_| Fault::corrupt("document"))?;
        let plain = Secret::new(plain);
        let context = secret_context(id, workspace);
        Ok(Some(self.keyring.seal_field(&context, plain.expose())?))
    }

    /// Stores a secret that the provider replaced, such as a rotated token. The account keeps its version,
    /// because nobody edited it. Does nothing when it has another version by now: then it was edited, and
    /// the new value belongs to settings that are gone.
    pub async fn save_account_secret(
        &self,
        id: AccountId,
        version: i64,
        field: &str,
        value: Secret<String>,
    ) -> Result<(), StoreError> {
        let saved = transact!(self.db, |tx| {
            // Locks the row, so that a second rotation reads what the first one wrote.
            let current = tx
                .execute(
                    "UPDATE accounts SET version = version WHERE id = ? AND version = ?",
                    &args![id, version],
                )
                .await?;
            if current == 0 {
                return Ok(End::Rollback(()));
            }
            let read = "SELECT workspace_id, secret_enc FROM accounts WHERE id = ?";
            let row = tx.row(read, &args![id]).await?.ok_or(Fault::NotFound)?;
            let old = self.open_secrets(&id, &row)?;
            let mut fields: BTreeMap<&str, &str> =
                old.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            fields.insert(field, value.expose());
            let names = json(&fields.keys().collect::<Vec<_>>())?;
            let sealed = self.seal_secrets(&id, row.opt_parse("workspace_id")?, &fields)?;
            tx.execute(
                "UPDATE accounts SET secret_enc = ?, secret_names = ? WHERE id = ?",
                &args![sealed.as_ref(), names, id],
            )
            .await?;
            Ok(End::Commit(()))
        });
        Ok(saved?)
    }

    async fn insert_account(&self, new: &NewAccount, audit: &AuditEntry) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            End::Commit(self.add_account(tx, new).await?)
        })
    }

    /// Also for an import, which does more in the same transaction.
    pub(crate) async fn add_account(&self, tx: &mut Tx, new: &NewAccount) -> Result<(), Fault> {
        let secrets = new.secrets.iter();
        let secrets: BTreeMap<&str, &str> = secrets
            .map(|(name, value)| (*name, value.expose().as_str()))
            .collect();
        let sealed = self.seal_secrets(&new.id, new.workspace, &secrets)?;
        let events_path = self.new_event_path(&new.id, new.workspace)?;
        let names: Vec<&str> = secrets.into_keys().collect();
        let (names, settings) = (json(&names)?, json(&new.settings)?);
        if let Some(workspace) = new.workspace {
            let known = "SELECT id FROM workspaces WHERE id = ?";
            let known = tx.row(known, &args![workspace]).await?;
            known.ok_or(Fault::NotFound)?;
        }
        tx.execute(
                "INSERT INTO accounts (id, workspace_id, provider, kind, name, state, settings, secret_enc,
                   secret_names, max_concurrency, version, created_at, events_path_enc)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                &args![
                    new.id,
                    new.workspace,
                    new.provider.as_str(),
                    new.kind.as_str(),
                    new.name.as_str(),
                    AccountLifecycle::draft().state().as_str(),
                    &settings,
                    sealed.as_ref(),
                    &names,
                    i64::from(new.max_concurrency),
                    new.created_at,
                    &events_path,
                ],
            )
            .await?;
        add_senders(tx, new.id, &new.senders, &[]).await?;
        Ok(())
    }

    async fn apply_state(
        &self,
        change: &AccountStateChange,
        audit: &AuditEntry,
    ) -> Result<Account, Fault> {
        // The lock on the audit chain also keeps two accounts from being stopped at the same time, each
        // because the other one is still enabled.
        audited!(self, std::slice::from_ref(audit), |tx| {
            let place = (&ACCOUNT, &[change.scope][..]);
            let row = find(tx, ACCOUNTS, ("a.id", change.id), place).await?;
            let old = account(&row.ok_or(Fault::NotFound)?)?;
            if old.version != change.version {
                return Err(Fault::Stale);
            }
            let lifecycle = AccountLifecycle::from_storage(old.state);
            let next = match change.state {
                AccountState::Tested => lifecycle.pass_test()?,
                AccountState::Enabled => lifecycle.enable()?,
                AccountState::Draining => lifecycle.drain()?,
                AccountState::Disabled => lifecycle.disable()?,
                AccountState::Draft => return Err(Fault::NotFound),
            }
            .state();
            let stops = old.state == AccountState::Enabled;
            if stops && !change.acknowledge_last && is_last(tx, old.id).await? {
                return Err(Fault::LastAccount);
            }
            let tested_at = (next == AccountState::Tested).then_some(change.now);
            let changed = tx
                .execute(
                    "UPDATE accounts SET state = ?, tested_at = COALESCE(?, tested_at), version = version + 1
                     WHERE id = ? AND version = ?",
                    &args![next.as_str(), tested_at, old.id, old.version],
                )
                .await?;
            if changed == 0 {
                return Err(Fault::Stale);
            }
            for policy in &change.policies {
                add_default_policy(tx, policy, audit.actor, change.now).await?;
            }
            let row = find(tx, ACCOUNTS, ("a.id", change.id), place).await?;
            let row = [row.ok_or(Fault::NotFound)?];
            let account = with_senders(tx, &row).await?.pop();
            End::Commit(account.ok_or(Fault::NotFound)?)
        })
    }

    async fn price(
        &self,
        (scope, id, version): (Scope, AccountId, i64),
        cost: Option<Cost>,
        audit: &AuditEntry,
    ) -> Result<Account, Fault> {
        let micros = cost.map(|cost| signed(cost.micros)).transpose()?;
        let currency = cost.map(|cost| cost.currency.to_string());
        audited!(self, std::slice::from_ref(audit), |tx| {
            let place = (&ACCOUNT, &[scope][..]);
            let row = find(tx, ACCOUNTS, ("a.id", id), place).await?;
            row.ok_or(Fault::NotFound)?;
            let changed = tx
                .execute(
                    "UPDATE accounts SET cost_micros = ?, cost_currency = ?, version = version + 1
                     WHERE id = ? AND version = ?",
                    &args![micros, currency.as_deref(), id, version],
                )
                .await?;
            if changed == 0 {
                return Err(Fault::Stale);
            }
            let row = find(tx, ACCOUNTS, ("a.id", id), place).await?;
            let account = with_senders(tx, &[row.ok_or(Fault::NotFound)?])
                .await?
                .pop();
            End::Commit(account.ok_or(Fault::NotFound)?)
        })
    }

    async fn insert_credential(
        &self,
        new: &NewCredential,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        let record = &new.record;
        let networks = record.allowed_networks.iter().map(ToString::to_string);
        let networks = json(&networks.collect::<Vec<_>>())?;
        let senders = json(&record.allowed_senders)?;
        let classes = json(&record.allowed_classes)?;
        audited!(self, std::slice::from_ref(audit), |tx| {
            if !takes_mail(tx, record.tenant)
                .await?
                .ok_or(Fault::NotFound)?
            {
                return Err(Fault::Conflict(CLOSED));
            }
            tx.execute(
                "INSERT INTO credentials (id, workspace_id, project_id, environment, kind, name, lookup, verifier,
                   allowed_senders, allow_null_sender, allowed_classes, allowed_networks, delivery_mode, created_by,
                   created_at, expires_at, revoked_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &args![
                    record.id,
                    record.tenant.workspace,
                    record.tenant.project,
                    record.tenant.environment.as_str(),
                    record.kind.as_str(),
                    &record.name,
                    &record.lookup,
                    &new.verifier[..],
                    &senders,
                    record.null_sender,
                    &classes,
                    &networks,
                    record.delivery_mode.as_str(),
                    new.created_by.to_string(),
                    record.created_at,
                    record.expires_at,
                    record.revoked_at,
                ],
            )
            .await?;
            End::Commit(())
        })
    }

    async fn load_available(
        &self,
        scopes: &[Scope],
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<Account>, Fault> {
        let mut arguments = args![after.map(|id| id.to_string()).unwrap_or_default()].to_vec();
        let mut any = vec![ACCOUNT.within(scopes, &mut arguments)];
        for workspace in scopes
            .iter()
            .filter_map(|s| ScopeColumns::from(*s).workspace)
        {
            any.push(format!("(a.workspace_id IS NULL AND {})", serves("a", "?")));
            arguments.extend(args![workspace, workspace]);
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "{ACCOUNTS} WHERE a.id > ? AND ({}) ORDER BY a.id LIMIT ?",
            any.join(" OR ")
        );
        let mut tx = self.db.read().await?;
        let rows = tx.rows(sql, &arguments).await?;
        with_senders(&mut tx, &rows).await
    }

    async fn progress(&self, now: Timestamp) -> Result<SetupProgress, Fault> {
        let mut tx = self.db.read().await?;
        let mut exists = async |sql: &'static str, arguments: &[Arg<'_>]| {
            Ok::<_, Fault>(tx.row(sql, arguments).await?.is_some())
        };
        Ok(SetupProgress {
            has_enabled_account: exists(
                "SELECT id FROM accounts WHERE state = 'enabled' LIMIT 1",
                &[],
            )
            .await?,
            has_live_account: exists(
                "SELECT id FROM accounts WHERE state = 'enabled' AND kind = 'live' LIMIT 1",
                &[],
            )
            .await?,
            has_credential: exists(
                "SELECT id FROM credentials
                 WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) LIMIT 1",
                &args![now],
            )
            .await?,
            has_message: exists("SELECT id FROM messages LIMIT 1", &[]).await?,
        })
    }

    async fn one_account(&self, row: Option<Row>, mut tx: Tx) -> Result<Option<Account>, Fault> {
        let Some(row) = row else { return Ok(None) };
        Ok(with_senders(&mut tx, &[row]).await?.pop())
    }
}

impl AdminStore for Store {
    fn setup_progress(&self, now: Timestamp) -> Reading<'_, SetupProgress> {
        Box::pin(async move { Ok(self.progress(now).await?) })
    }

    fn projects<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<ProjectId>,
        limit: u32,
    ) -> Reading<'a, Vec<Project>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let place = (&PROJECT, scopes);
            let rows = list(&mut tx, PROJECTS, ("p.id", after), place, limit).await?;
            Ok(rows.iter().map(project).collect::<Result<_, _>>()?)
        })
    }

    fn project<'a>(&'a self, scopes: &'a [Scope], id: ProjectId) -> Reading<'a, Option<Project>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let row = find(&mut tx, PROJECTS, ("p.id", id), (&PROJECT, scopes)).await?;
            Ok(row.as_ref().map(project).transpose()?)
        })
    }

    fn accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<AccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<Account>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let place = (&ACCOUNT, scopes);
            let rows = list(&mut tx, ACCOUNTS, ("a.id", after), place, limit).await?;
            Ok(with_senders(&mut tx, &rows).await?)
        })
    }

    fn available_accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<AccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<Account>> {
        Box::pin(async move { Ok(self.load_available(scopes, after, limit).await?) })
    }

    fn account<'a>(&'a self, scopes: &'a [Scope], id: AccountId) -> Reading<'a, Option<Account>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let row = find(&mut tx, ACCOUNTS, ("a.id", id), (&ACCOUNT, scopes)).await?;
            Ok(self.one_account(row, tx).await?)
        })
    }

    fn usable_account(
        &self,
        workspace: WorkspaceId,
        id: AccountId,
    ) -> Reading<'_, Option<Account>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql = format!("{ACCOUNTS} WHERE a.id = ? AND {}", serves("a", "?"));
            let row = tx.row(sql, &args![id, workspace, workspace]).await?;
            Ok(self.one_account(row, tx).await?)
        })
    }

    fn create_account(&self, new: NewAccount, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move { Ok(self.insert_account(&new, &audit).await?) })
    }

    fn unrouted_environments(&self, account: AccountId) -> Reading<'_, Vec<TenantScope>> {
        Box::pin(async move {
            let served = format!(
                "EXISTS (SELECT 1 FROM accounts a WHERE a.id = ? AND {})",
                serves("a", "p.workspace_id")
            );
            let mut tx = self.db.read().await?;
            Ok(unrouted(&mut tx, &served, &args![account]).await?)
        })
    }

    fn change_account_state(
        &self,
        change: AccountStateChange,
        audit: AuditEntry,
    ) -> Changing<'_, Account> {
        Box::pin(async move { Ok(self.apply_state(&change, &audit).await?) })
    }

    fn set_account_cost(
        &self,
        scope: Scope,
        id: AccountId,
        version: i64,
        cost: Option<Cost>,
        audit: AuditEntry,
    ) -> Changing<'_, Account> {
        Box::pin(async move { Ok(self.price((scope, id, version), cost, &audit).await?) })
    }

    fn credentials<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<CredentialId>,
        limit: u32,
    ) -> Reading<'a, Vec<Credential>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let place = (&CREDENTIAL, scopes);
            let rows = list(&mut tx, CREDENTIALS, ("c.id", after), place, limit).await?;
            Ok(rows.iter().map(credential).collect::<Result<_, _>>()?)
        })
    }

    fn credential<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: CredentialId,
    ) -> Reading<'a, Option<Credential>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let place = (&CREDENTIAL, scopes);
            let row = find(&mut tx, CREDENTIALS, ("c.id", id), place).await?;
            Ok(row.as_ref().map(credential).transpose()?)
        })
    }

    fn create_credential(&self, new: NewCredential, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move { Ok(self.insert_credential(&new, &audit).await?) })
    }

    fn revoke_credential(
        &self,
        scope: Scope,
        id: CredentialId,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let revoked = audited!(self, std::slice::from_ref(&audit), |tx| {
                let place = (&CREDENTIAL, &[scope][..]);
                let row = find(tx, CREDENTIALS, ("c.id", id), place).await?;
                row.ok_or(Fault::NotFound)?;
                tx.execute(
                    "UPDATE credentials SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?",
                    &args![now, id],
                )
                .await?;
                End::Commit(())
            });
            Ok(revoked?)
        })
    }

    fn rotate_credential(
        &self,
        scope: Scope,
        id: CredentialId,
        secret: NewSecret,
        audit: AuditEntry,
    ) -> Changing<'_, Credential> {
        Box::pin(async move {
            let rotated = audited!(self, std::slice::from_ref(&audit), |tx| {
                let place = (&CREDENTIAL, &[scope][..]);
                let row = find(tx, CREDENTIALS, ("c.id", id), place).await?;
                row.ok_or(Fault::NotFound)?;
                // MySQL assigns from left to right, so the old secret is copied before the new one is set.
                let changed = tx
                    .execute(
                        "UPDATE credentials SET previous_lookup = lookup, previous_verifier = verifier,
                           previous_expires_at = ?, lookup = ?, verifier = ?
                         WHERE id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
                        &args![
                            secret.previous_expires_at,
                            &secret.lookup,
                            &secret.verifier[..],
                            id,
                            audit.at
                        ],
                    )
                    .await?;
                if changed == 0 {
                    return Err(Fault::Conflict(
                        "The credential has expired or is revoked. Create a new one.",
                    ));
                }
                let row = find(tx, CREDENTIALS, ("c.id", id), place).await?;
                End::Commit(credential(&row.ok_or(Fault::NotFound)?)?)
            });
            Ok(rotated?)
        })
    }

    fn login<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<(Credential, Vec<u8>)>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql = format!(
                "{CREDENTIALS} JOIN projects p ON p.id = c.project_id JOIN workspaces w ON w.id = c.workspace_id
                 WHERE (c.lookup = ? OR c.previous_lookup = ?) AND p.archived_at IS NULL
                   AND w.archived_at IS NULL"
            );
            let Some(row) = tx.row(sql, &args![lookup, lookup]).await? else {
                return Ok(None);
            };
            let mut found = credential(&row)?;
            if found.lookup == lookup {
                return Ok(Some((found, row.bytes("verifier")?.to_vec())));
            }
            // The secret before the last rotation ends on its own, or with the credential.
            let end = row.time("previous_expires_at")?;
            found.expires_at = Some(found.expires_at.map_or(end, |own| own.min(end)));
            found.lookup = lookup.to_owned();
            Ok(Some((found, row.bytes("previous_verifier")?.to_vec())))
        })
    }

    fn messages<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a MessageFilter,
        after: Option<MessageCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<MessageSummary>> {
        Box::pin(async move { Ok(self.list_messages(scopes, filter, after, limit).await?) })
    }

    fn message<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<MessageDetail>> {
        Box::pin(async move { Ok(self.load_message(scopes, id).await?) })
    }

    fn timeline<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<TimelineEvent>>> {
        Box::pin(async move { Ok(self.load_timeline(scopes, id, after, limit).await?) })
    }

    fn attempts<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<Vec<AttemptRecord>>> {
        Box::pin(async move { Ok(self.load_attempts(scopes, id).await?) })
    }

    fn record(&self, entries: Vec<AuditEntry>) -> Reading<'_, ()> {
        Box::pin(async move {
            let recorded = audited!(self, &entries, |_tx| End::Commit(()));
            Ok(recorded?)
        })
    }
}
