//! Stored facts for route evaluation (architecture section 7).

use std::collections::{BTreeMap, BTreeSet};

use mailculvert_app::ports::{AccountRecord, RoutingInputs, TransportKind, takes_events};
use mailculvert_domain::{
    id::{AccountId, PolicyId, QuotaGroupId, WorkspaceId},
    quota::{LimitOwner, Purpose},
    routing::{AccountIdentity, Cost, Cursors, LimitUsage, Policy},
    submission::TenantScope,
    time::Timestamp,
};

use crate::{
    Store,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    quota,
};

/// Whether mail of a workspace may go through an account. `account` is the alias of the account's row;
/// `workspace` is a column or a placeholder, and occurs twice.
pub(crate) fn serves(account: &str, workspace: &str) -> String {
    format!(
        "({account}.archived_at IS NULL AND ({account}.workspace_id = {workspace}
           OR ({account}.workspace_id IS NULL AND ({account}.shared_with_all = 1
             OR EXISTS (SELECT 1 FROM account_access x
                        WHERE x.account_id = {account}.id AND x.workspace_id = {workspace})))))"
    )
}

/// `SENDERS` follows with a condition.
pub(crate) const SENDERS: &str =
    "SELECT s.account_id, s.pattern, s.verified_at, s.workspaces, a.workspace_id
     FROM account_senders s JOIN accounts a ON a.id = s.account_id";

/// A row of [`SENDERS`].
pub(crate) fn identity(row: &Row) -> Result<AccountIdentity, Fault> {
    let is_shared = row.opt_text("workspace_id")?.is_none();
    Ok(AccountIdentity {
        pattern: row.parse("pattern")?,
        workspaces: is_shared.then(|| row.json("workspaces")).transpose()?,
    })
}

/// `row` has the columns `cost_micros` and `cost_currency`.
pub(crate) fn cost(row: &Row) -> Result<Option<Cost>, Fault> {
    let Some(currency) = row.opt_parse("cost_currency")? else {
        return Ok(None);
    };
    Ok(Some(Cost {
        micros: row.number("cost_micros")?,
        currency,
    }))
}

impl Store {
    pub(crate) async fn load_routing(
        &self,
        tenant: TenantScope,
        now: Timestamp,
    ) -> Result<RoutingInputs, Fault> {
        let mut tx = self.db.read().await?;
        let policy = tx
            .row(
                "SELECT v.document FROM policy_bindings b
                 JOIN routing_policies p ON p.id = b.policy_id AND p.workspace_id = ?
                 JOIN routing_policy_versions v ON v.policy_id = p.id AND v.version = p.active_version
                 WHERE b.project_id = ? AND b.environment = ?",
                &args![
                    tenant.workspace,
                    tenant.project,
                    tenant.environment.as_str()
                ],
            )
            .await?
            .map(|row| row.json::<Policy>("document"))
            .transpose()?;
        let mut cursors = Cursors::new();
        if let Some(policy) = &policy {
            let rows = tx
                .rows(
                    "SELECT pool_id, cursor_state FROM selection_cursors WHERE policy_id = ?",
                    &args![policy.id()],
                )
                .await?;
            for row in rows {
                cursors.insert(row.parse("pool_id")?, row.json("cursor_state")?);
            }
        }
        let accounts = usable_accounts(&mut tx, tenant, now).await?;
        Ok(RoutingInputs {
            policy,
            cursors,
            accounts,
        })
    }

    pub(crate) async fn store_cursors(
        &self,
        policy: PolicyId,
        cursors: &Cursors,
    ) -> Result<(), Fault> {
        let mut states = Vec::with_capacity(cursors.len());
        for (pool, cursor) in cursors {
            let state = serde_json::to_string(cursor).map_err(|_| Fault::corrupt("cursor"))?;
            states.push((*pool, state));
        }
        if states.is_empty() {
            return Ok(());
        }
        transact!(self.db, |tx| {
            for (pool, state) in &states {
                let updated = tx
                    .execute(
                        "UPDATE selection_cursors SET cursor_state = ? WHERE policy_id = ? AND pool_id = ?",
                        &args![state, policy, *pool],
                    )
                    .await?;
                if updated == 0 {
                    let inserted = tx
                        .execute(
                            "INSERT INTO selection_cursors (policy_id, pool_id, cursor_state) VALUES (?, ?, ?)",
                            &args![policy, *pool, state],
                        )
                        .await;
                    inserted.map_err(|fault| match fault {
                        // Another worker added it first; the next run updates it.
                        Fault::Duplicate(source) => Fault::Contention(source),
                        other => other,
                    })?;
                }
            }
            Ok(End::Commit(()))
        })
    }
}

async fn usable_accounts(
    tx: &mut Tx,
    tenant: TenantScope,
    now: Timestamp,
) -> Result<Vec<AccountRecord>, Fault> {
    let rows = tx
        .rows(
            format!(
                "SELECT a.id, a.workspace_id, a.quota_group_id, a.provider, a.kind, a.state, a.version, a.max_concurrency,
                   a.settings, a.secret_names, a.cost_micros, a.cost_currency, a.shared_with_all
                 FROM accounts a WHERE {} ORDER BY a.id",
                serves("a", "?")
            ),
            &args![tenant.workspace, tenant.workspace],
        )
        .await?;
    let mut accounts = Vec::with_capacity(rows.len());
    let mut owners = BTreeSet::from([
        LimitOwner::Workspace(tenant.workspace),
        LimitOwner::Project(tenant.project),
    ]);
    let mut groups = Vec::with_capacity(rows.len());
    for row in &rows {
        let settings = row.json("settings")?;
        let transport = TransportKind::from_settings(&settings);
        let secrets: Vec<String> = row.json("secret_names")?;
        let account = AccountRecord {
            id: row.parse("id")?,
            kind: row.parse("kind")?,
            provider: row.parse("provider")?,
            transport: transport.ok_or(Fault::corrupt("account transport"))?,
            state: row.parse("state")?,
            version: row.int("version")?,
            workspaces: match row.opt_parse::<WorkspaceId>("workspace_id")? {
                Some(owner) => Some(vec![owner]),
                None if row.flag("shared_with_all")? => None,
                None => Some(Vec::new()),
            },
            senders: Vec::new(),
            max_concurrency: row.number("max_concurrency")?,
            takes_events: takes_events(&settings, &secrets),
            limits: Vec::new(),
            cost: cost(row)?,
            free_allowance: 0,
        };
        let group: Option<QuotaGroupId> = row.opt_parse("quota_group_id")?;
        owners.insert(LimitOwner::Account(account.id));
        owners.insert(LimitOwner::Provider(account.provider.clone()));
        owners.extend(group.map(LimitOwner::QuotaGroup));
        groups.push(group);
        accounts.push(account);
    }

    let positions: BTreeMap<AccountId, usize> = accounts
        .iter()
        .enumerate()
        .map(|(i, account)| (account.id, i))
        .collect();
    let account_ids: Vec<Arg<'_>> = positions.keys().map(|id| Arg::from(*id)).collect();
    for chunk in account_ids.chunks(500) {
        let marks = marks(chunk.len());
        let access = format!(
            "SELECT account_id, workspace_id FROM account_access WHERE account_id IN ({marks}) ORDER BY workspace_id"
        );
        for row in tx.rows(access, chunk).await? {
            let account = &mut accounts[positions[&row.parse::<AccountId>("account_id")?]];
            let allowed = account.workspaces.get_or_insert_default();
            allowed.push(row.parse("workspace_id")?);
        }
        let senders = format!(
            "{SENDERS} WHERE s.account_id IN ({marks}) AND s.verified_at IS NOT NULL ORDER BY s.pattern"
        );
        for row in tx.rows(senders, chunk).await? {
            let account = &mut accounts[positions[&row.parse::<AccountId>("account_id")?]];
            account.senders.push(identity(&row)?);
        }
    }

    let mut allowances = BTreeMap::<AccountId, u64>::new();
    let owners: Vec<LimitOwner> = owners.into_iter().collect();
    let limits = quota::limits_of(tx, &owners).await?;
    let all: Vec<_> = limits.iter().map(|(limit, _)| limit).collect();
    let usage = quota::usage(tx, &all, now).await?;
    for ((limit, purpose), usage) in limits.into_iter().zip(usage) {
        for (account, group) in accounts.iter_mut().zip(&groups) {
            let applies = match limit.owner() {
                LimitOwner::Account(id) => *id == account.id,
                LimitOwner::Provider(provider) => *provider == account.provider,
                LimitOwner::QuotaGroup(id) => Some(*id) == *group,
                LimitOwner::Workspace(_) | LimitOwner::Project(_) => true,
                LimitOwner::Credential(_) => false,
            };
            if applies && purpose == Purpose::FreeAllowance {
                // Several allowances apply together, so the smallest one decides.
                let left = limit.remaining(usage);
                let known = allowances.entry(account.id).or_insert(left);
                *known = left.min(*known);
                account.free_allowance = *known;
            } else if applies && limit.terms().is_none_or(|budget| !budget.stops.is_empty()) {
                account.limits.push(LimitUsage {
                    limit: limit.clone(),
                    usage,
                });
            }
        }
    }
    Ok(accounts)
}
