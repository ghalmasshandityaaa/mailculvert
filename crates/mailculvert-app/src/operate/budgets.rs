//! Money for a month: of a workspace, a project or an account, by the prices of the accounts.
//!
//! A budget is a limit that counts money, so every attempt reserves its price in the transaction that records it.
//! The count is exact, needs no metrics database, and costs at the time of sending are what counts.

use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, LimitId},
    permission::{Permission, Scope},
    quota::{Budget, Limit, LimitOwner, Period, Projection, Usage, Zone},
    routing::Cost,
    submission::MessageClass,
    time::Timestamp,
};
use serde_json::{Value, json};

use super::Operations;
use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, Caller, FieldError, Proof, Reach, Refusal, random, right},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetRecord {
    /// Its cap is the amount, in millionths of the currency.
    pub limit: Limit,
    pub scope: Scope,
    /// What was sent before does not count, unless somebody said how much it was.
    pub counted_from: Timestamp,
    pub version: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetUse {
    pub record: BudgetRecord,
    pub usage: Usage,
    pub resets_at: Timestamp,
    /// `None` in the first day.
    pub projection: Option<Projection>,
    /// Accounts that mail may go through and that count nothing, because they have no price or one in another
    /// currency.
    pub uncounted: Vec<AccountId>,
    /// Mail in it may go through a priced account that the instance shares. Such a price is not shown to those
    /// who only use the account, and with amount and use they could work it out.
    pub shares_prices: bool,
}

/// As the client sent it.
#[derive(Clone, Debug)]
pub struct BudgetDraft {
    pub amount: Cost,
    pub zone: Zone,
    pub stops: Vec<MessageClass>,
    /// Of this month. With it, the budget counts from the begin of the month.
    pub spent_before: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct BudgetChange {
    pub scope: Scope,
    pub id: LimitId,
    pub version: i64,
    pub cap: u64,
    pub budget: Budget,
}

/// See [`super::LimitStore`]. [`super::LimitStore::delete_limit`] deletes budgets too, and all other methods there
/// pass over them.
pub trait BudgetStore: Send + Sync + 'static {
    /// Only those inside the scopes. A wider one shows what others spend.
    fn budgets<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<LimitId>,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, Vec<BudgetUse>>;
    fn budget<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        now: Timestamp,
    ) -> Reading<'a, Option<BudgetUse>>;
    /// See [`BudgetUse::shares_prices`].
    fn shares_prices<'a>(&'a self, owner: &'a LimitOwner) -> Reading<'a, bool>;
    fn create_budget(
        &self,
        new: BudgetRecord,
        spent_before: u64,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    fn change_budget(&self, change: BudgetChange, audit: AuditEntry) -> Changing<'_, ()>;
}

impl BudgetUse {
    /// Whether amounts have to be left out for the caller.
    pub fn hides_amounts(&self, caller: &Caller) -> bool {
        self.shares_prices && !sees_prices(caller)
    }
}

fn sees_prices(caller: &Caller) -> bool {
    caller.may(Permission::ProviderRead, Scope::Instance)
}

fn described(limit: &Limit) -> Value {
    json!({ "owner": limit.owner(), "micros": limit.cap(), "budget": limit.terms(), "period": limit.period() })
}

fn invalid(path: &str, message: &'static str) -> Refusal {
    Refusal::Invalid(vec![FieldError::new(path, "invalid", message)])
}

impl Operations {
    pub async fn budgets(
        &self,
        reach: &Reach<'_, right::QuotaRead>,
        after: Option<LimitId>,
        limit: u32,
    ) -> Result<Vec<BudgetUse>, Refusal> {
        let now = reach.caller().now();
        Ok(self
            .store
            .budgets(reach.scopes(), after, limit, now)
            .await?)
    }

    pub async fn budget(
        &self,
        reach: &Reach<'_, right::QuotaRead>,
        id: LimitId,
    ) -> Result<BudgetUse, Refusal> {
        let now = reach.caller().now();
        let budget = self.store.budget(reach.scopes(), id, now).await?;
        budget.ok_or(ErrorCode::NotFound.into())
    }

    /// Where the budget lies, for the check that comes next.
    pub async fn locate_budget(&self, caller: &Caller, id: LimitId) -> Result<Scope, Refusal> {
        let budget = self
            .store
            .budget(&caller.visible(), id, caller.now())
            .await?;
        Ok(budget.ok_or(ErrorCode::NotFound)?.record.scope)
    }

    /// The proof must be for the scope that [`Operations::locate_owner`] returned.
    pub async fn create_budget(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        owner: LimitOwner,
        draft: BudgetDraft,
    ) -> Result<BudgetUse, Refusal> {
        let caller = proof.caller();
        let now = caller.now();
        let shares_prices = self.may_price(caller, &owner).await?;
        let period = month(draft.zone)?;
        let window = period.window(now).map_err(|_| ErrorCode::Internal)?;
        let id = LimitId::new(now, random(&*self.entropy));
        let budget = Budget {
            currency: draft.amount.currency,
            stops: each_once(draft.stops),
        };
        let amount = ("amount.micros", draft.amount.micros);
        let limit = checked(id, owner, amount, period, budget)?;
        let spent = draft.spent_before.unwrap_or(0);
        if spent > limit.cap() {
            let message = "This is more than the budget.";
            return Err(invalid("spent_before_micros", message));
        }
        let mut after = described(&limit);
        after["spent_before"] = json!(draft.spent_before);
        let audit = self.budget_audit(
            &proof,
            "budget.create",
            id,
            shares_prices,
            (None, Some(after)),
        );
        let record = BudgetRecord {
            limit,
            scope: proof.scope(),
            counted_from: draft.spent_before.map_or(now, |_| window.start()),
            version: 1,
        };
        self.store.create_budget(record, spent, now, audit).await?;
        tracing::info!(event = "budget.created", budget = %id);
        self.budget_in(proof.scope(), id, now).await
    }

    /// Currency, time zone and owner stay. What was spent stays too.
    pub async fn change_budget(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: LimitId,
        version: i64,
        micros: u64,
        stops: Vec<MessageClass>,
    ) -> Result<BudgetUse, Refusal> {
        let now = proof.caller().now();
        let old = self.budget_in(proof.scope(), id, now).await?.record;
        if old.version != version {
            return Err(Refusal::Stale);
        }
        let owner = old.limit.owner().clone();
        let shares_prices = self.may_price(proof.caller(), &owner).await?;
        let budget = Budget {
            currency: old.limit.terms().ok_or(ErrorCode::Internal)?.currency,
            stops: each_once(stops),
        };
        let new = checked(
            id,
            owner,
            ("amount_micros", micros),
            old.limit.period().clone(),
            budget.clone(),
        )?;
        let change = (Some(described(&old.limit)), Some(described(&new)));
        let audit = self.budget_audit(&proof, "budget.change", id, shares_prices, change);
        let change = BudgetChange {
            scope: proof.scope(),
            id,
            version,
            cap: micros,
            budget,
        };
        self.store.change_budget(change, audit).await?;
        tracing::info!(event = "budget.changed", budget = %id);
        self.look_for_room(proof.scope(), now).await;
        self.budget_in(proof.scope(), id, now).await
    }

    pub async fn delete_budget(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: LimitId,
        version: i64,
    ) -> Result<(), Refusal> {
        let now = proof.caller().now();
        let old = self.budget_in(proof.scope(), id, now).await?.record;
        let shares_prices = self.may_price(proof.caller(), old.limit.owner()).await?;
        let change = (Some(described(&old.limit)), None);
        let audit = self.budget_audit(&proof, "budget.delete", id, shares_prices, change);
        let deleted = self
            .store
            .delete_limit(proof.scope(), id, version, now, audit);
        deleted.await?;
        tracing::info!(event = "budget.deleted", budget = %id);
        self.look_for_room(proof.scope(), now).await;
        Ok(())
    }

    /// With a budget of their own making, those who do not see the price of a shared account could find it out.
    async fn may_price(&self, caller: &Caller, owner: &LimitOwner) -> Result<bool, Refusal> {
        let shares_prices = self.store.shares_prices(owner).await?;
        if shares_prices && !sees_prices(caller) {
            return Err(ErrorCode::PermissionDenied.into());
        }
        Ok(shares_prices)
    }

    /// The amount is as confidential in the trail as in the budget.
    fn budget_audit(
        &self,
        proof: &Proof<'_, right::QuotaManage>,
        action: &'static str,
        id: LimitId,
        shares_prices: bool,
        change: (Option<Value>, Option<Value>),
    ) -> AuditEntry {
        let scope = if shares_prices {
            Scope::Instance
        } else {
            proof.scope()
        };
        let (caller, resource) = (proof.caller(), id.to_string());
        AuditEntry::by(caller, &*self.entropy, scope, action, resource, change)
    }

    async fn budget_in(
        &self,
        scope: Scope,
        id: LimitId,
        now: Timestamp,
    ) -> Result<BudgetUse, Refusal> {
        let budget = self.store.budget(&[scope], id, now).await?;
        budget.ok_or(ErrorCode::NotFound.into())
    }
}

fn each_once(mut stops: Vec<MessageClass>) -> Vec<MessageClass> {
    stops.sort_unstable();
    stops.dedup();
    stops
}

fn month(zone: Zone) -> Result<Period, Refusal> {
    Ok(Period::Month {
        zone,
        day: 1.try_into().map_err(|_| ErrorCode::Internal)?,
        at: "00:00".parse().map_err(|_| ErrorCode::Internal)?,
    })
}

/// The amount comes with its path in the request.
fn checked(
    id: LimitId,
    owner: LimitOwner,
    (path, micros): (&str, u64),
    period: Period,
    budget: Budget,
) -> Result<Limit, Refusal> {
    let invalid_owner = !matches!(
        owner,
        LimitOwner::Account(_) | LimitOwner::Project(_) | LimitOwner::Workspace(_)
    );
    if invalid_owner {
        let message = "A budget belongs to an account, a project or a workspace.";
        return Err(invalid("owner.kind", message));
    }
    Limit::budget(id, owner, micros, period, budget)
        .map_err(|_| invalid(path, "This is a number from 1 to 9223372036854775807."))
}
