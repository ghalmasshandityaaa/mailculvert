//! Budgets: limits that count money. Reserving against them is in [`crate::quota`].

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    operate::{BudgetChange, BudgetRecord, BudgetStore, BudgetUse},
};
use mailculvert_domain::{
    id::{AccountId, LimitId},
    permission::{Scope, ScopeColumns},
    quota::{Limit, LimitOwner},
    time::Timestamp,
};

use crate::{
    Store,
    admin::json,
    audit::audited,
    db::End,
    dialect::{Arg, Tx, args},
    error::Fault,
    limits::{self, LIMIT},
    quota::{self, LIMIT_COLUMNS},
    routing::serves,
    signed,
};

/// Accounts that mail counted by a limit of this owner may go through.
fn sending(owner: &LimitOwner) -> (String, Vec<Arg<'static>>) {
    match owner {
        LimitOwner::Project(id) => {
            let own = "(SELECT p.workspace_id FROM projects p WHERE p.id = ?)";
            (serves("a", own), vec![(*id).into(), (*id).into()])
        }
        LimitOwner::Workspace(id) => (serves("a", "?"), vec![(*id).into(), (*id).into()]),
        owner => ("a.id = ?".to_owned(), vec![owner.id().into()]),
    }
}

/// Accounts without a price that counts.
async fn uncounted(tx: &mut Tx, limit: &Limit) -> Result<Vec<AccountId>, Fault> {
    let currency = limit.terms().ok_or(Fault::corrupt("budget"))?.currency;
    let (sending, mut values) = sending(limit.owner());
    values.push(currency.to_string().into());
    let sql = format!(
        "SELECT a.id FROM accounts a WHERE a.state = 'enabled' AND a.kind = 'live' AND {sending}
           AND (a.cost_currency IS NULL OR a.cost_currency <> ?) ORDER BY a.id"
    );
    let rows = tx.rows(sql, &values).await?;
    rows.iter().map(|row| row.parse("id")).collect()
}

/// shortcut: an account that the workspace lost this month does not count, so its price can be worked out until
/// the month ends. Remember it with the budget if that matters.
async fn has_shared_price(tx: &mut Tx, owner: &LimitOwner) -> Result<bool, Fault> {
    // Only the instance sees the budget of an account that it shares.
    if matches!(owner, LimitOwner::Account(_)) {
        return Ok(false);
    }
    let (sending, values) = sending(owner);
    let sql = format!(
        "SELECT a.id FROM accounts a WHERE a.workspace_id IS NULL AND a.cost_currency IS NOT NULL
           AND (a.archived_at IS NOT NULL OR {sending}) LIMIT 1"
    );
    Ok(tx.row(sql, &values).await?.is_some())
}

async fn select(
    tx: &mut Tx,
    condition: String,
    arguments: &[Arg<'_>],
    now: Timestamp,
) -> Result<Vec<BudgetUse>, Fault> {
    let sql = format!(
        "SELECT {LIMIT_COLUMNS}, l.workspace_id, l.project_id, l.environment, l.version, l.counted_from
         FROM quota_limits l WHERE l.deleted_at IS NULL AND l.purpose = 'budget' AND {condition}"
    );
    let rows = tx.rows(sql, arguments).await?;
    let mut found = Vec::with_capacity(rows.len());
    for row in &rows {
        let record = limits::record(row)?;
        let limit = record.limit;
        let usage = quota::usage(tx, &[&limit], now).await?;
        let usage = usage.first().copied().unwrap_or_default();
        let counted_from = row.time("counted_from")?;
        found.push(BudgetUse {
            usage,
            resets_at: limit.period().window(now)?.next_reset(),
            projection: limit.project(usage.consumed, counted_from, now)?,
            uncounted: uncounted(tx, &limit).await?,
            shares_prices: has_shared_price(tx, limit.owner()).await?,
            record: BudgetRecord {
                limit,
                scope: record.scope,
                counted_from,
                version: record.version,
            },
        });
    }
    Ok(found)
}

impl Store {
    async fn insert_budget(
        &self,
        tx: &mut Tx,
        new: &BudgetRecord,
        spent_before: u64,
        now: Timestamp,
    ) -> Result<(), Fault> {
        let (place, limit) = (ScopeColumns::from(new.scope), &new.limit);
        let budget = limit.terms().ok_or(Fault::corrupt("budget"))?;
        tx.execute(
            "INSERT INTO quota_limits (id, owner_kind, owner_id, workspace_id, project_id, environment, purpose, unit,
               cap, period, currency, stops, counted_from, lock_seq, version)
             VALUES (?, ?, ?, ?, ?, ?, 'budget', 'cost', ?, ?, ?, ?, ?, 0, ?)",
            &args![
                limit.id(),
                limit.owner().kind(),
                limit.owner().id(),
                place.workspace,
                place.project,
                place.environment.map(|environment| environment.as_str()),
                signed(limit.cap())?,
                json(limit.period())?,
                budget.currency.to_string(),
                json(&budget.stops)?,
                new.counted_from,
                new.version
            ],
        )
        .await?;
        if spent_before > 0 {
            let bucket = limit.period().window(now)?.bucket();
            limits::add_use(tx, limit.id(), bucket, (signed(spent_before)?, 0, 0)).await?;
        }
        Ok(())
    }
}

impl BudgetStore for Store {
    fn budgets<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<LimitId>,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, Vec<BudgetUse>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut values = args![after.map(|id| id.to_string()).unwrap_or_default()].to_vec();
            let within = LIMIT.within(scopes, &mut values);
            values.push(i64::from(limit).into());
            let condition = format!("l.id > ? AND {within} ORDER BY l.id LIMIT ?");
            Ok(select(&mut tx, condition, &values, now).await?)
        })
    }

    fn budget<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        now: Timestamp,
    ) -> Reading<'a, Option<BudgetUse>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut values = args![id].to_vec();
            let within = LIMIT.within(scopes, &mut values);
            let condition = format!("l.id = ? AND {within}");
            Ok(select(&mut tx, condition, &values, now).await?.pop())
        })
    }

    fn shares_prices<'a>(&'a self, owner: &'a LimitOwner) -> Reading<'a, bool> {
        Box::pin(async move { Ok(has_shared_price(&mut self.db.read().await?, owner).await?) })
    }

    fn create_budget(
        &self,
        new: BudgetRecord,
        spent_before: u64,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.insert_budget(tx, &new, spent_before, now).await?)
            });
            Ok(created?)
        })
    }

    fn change_budget(&self, change: BudgetChange, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let changed = audited!(self, std::slice::from_ref(&audit), |tx| {
                let old = limits::lock(tx, change.scope, change.id).await?;
                if old.version != change.version {
                    return Err(Fault::Stale);
                }
                let sql = "UPDATE quota_limits SET cap = ?, stops = ?, version = version + 1 WHERE id = ?";
                let values = args![signed(change.cap)?, json(&change.budget.stops)?, change.id];
                tx.execute(sql, &values).await?;
                End::Commit(())
            });
            Ok(changed?)
        })
    }
}
