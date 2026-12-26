//! Limits, what is used of them, and corrections.

use std::time::Duration;

use mailculvert_domain::{
    error::ErrorCode,
    id::LimitId,
    permission::Scope,
    quota::{Forecast, Limit, LimitOwner, Period, Provider, Purpose, ReadingState, Unit, Usage},
    time::Timestamp,
};
use serde_json::{Value, json};

use super::{Operations, Reason};
use crate::{
    admin::{Changing, ProviderManifest, Reading},
    identity::{AuditEntry, Caller, FieldError, Proof, Reach, Refusal, random, right},
};

const MAX_READING_AGE: Duration = Duration::from_secs(86_400);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitRecord {
    pub limit: Limit,
    pub purpose: Purpose,
    /// Of its owner. The instance for a shared account, a provider and a quota group.
    pub scope: Scope,
    /// The gateway asks the provider regularly how much it counts.
    pub follows_provider: bool,
    pub version: i64,
}

/// How asking the provider goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderReading {
    pub state: ReadingState,
    /// The provider's explanation, without secrets.
    pub detail: Option<String>,
    /// The last answer that was understood.
    pub read_at: Option<Timestamp>,
    pub next_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitUse {
    pub record: LimitRecord,
    pub usage: Usage,
    pub next_reset_at: Timestamp,
    pub forecast: Option<Forecast>,
    /// Of a limit that follows its provider.
    pub reading: Option<ProviderReading>,
}

/// As the client sent it.
#[derive(Clone, Debug)]
pub struct LimitDraft {
    pub purpose: Purpose,
    pub unit: Unit,
    pub cap: u64,
    pub period: Period,
    pub kept_free: u64,
    /// `None` to follow the provider when that needs no more than the credentials that send.
    pub follows_provider: Option<bool>,
}

/// As the client sent it. What is left out stays.
#[derive(Clone, Debug)]
pub struct LimitEdit {
    pub cap: u64,
    pub period: Period,
    pub kept_free: Option<u64>,
    pub follows_provider: Option<bool>,
}

/// What current use becomes when the period changes: `Window::moves`.
#[derive(Clone, Debug)]
pub struct LimitChange {
    pub scope: Scope,
    pub id: LimitId,
    pub version: i64,
    pub cap: u64,
    pub period: Period,
    pub kept_free: u64,
    pub follows_provider: bool,
    pub now: Timestamp,
}

/// What somebody read at the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Statement {
    Used(u64),
    Left(u64),
}

/// It decides what counts as used elsewhere from now on, up to the next one.
#[derive(Clone, Debug)]
pub struct NewStatement {
    pub scope: Scope,
    pub id: LimitId,
    pub statement: Statement,
    /// What the gateway counted after it is not in the statement.
    pub read_at: Timestamp,
    pub reason: Reason,
    pub actor: String,
    pub now: Timestamp,
}

#[derive(Clone, Debug)]
pub struct NewAdjustment {
    pub scope: Scope,
    pub id: LimitId,
    /// Added to what is consumed. Below zero it gives capacity back, at most what is consumed.
    pub delta: i64,
    pub reason: Reason,
    pub actor: String,
    pub now: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adjustment {
    pub id: String,
    pub at: Timestamp,
    pub delta: i64,
    pub source: String,
    pub reason: String,
    pub actor: String,
}

pub trait LimitStore: Send + Sync + 'static {
    /// Where an owner lies. `None` when there is no such owner. Takes no scope: it is what establishes
    /// one, and the caller is told only whether the check against it passed.
    fn owner_scope<'a>(&'a self, owner: &'a LimitOwner) -> Reading<'a, Option<Scope>>;
    /// Limits inside the scopes, and wider ones that mail from inside of them counts against.
    fn limits<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<LimitId>,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, Vec<LimitUse>>;
    fn limit<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        now: Timestamp,
    ) -> Reading<'a, Option<LimitUse>>;
    fn create_limit(&self, new: LimitRecord, audit: AuditEntry) -> Changing<'_, ()>;
    fn change_limit(&self, change: LimitChange, audit: AuditEntry) -> Changing<'_, ()>;
    /// It counts nothing from then on. Its history stays.
    fn delete_limit(
        &self,
        scope: Scope,
        id: LimitId,
        version: i64,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// `Duplicate` never happens; `ChangeError::BelowZero` when more is given back than was consumed.
    fn adjust_limit(&self, new: NewAdjustment, audit: AuditEntry) -> Changing<'_, ()>;
    /// Corrects what others used, up or down, and never what the gateway itself counted or reserved.
    fn state_usage(&self, new: NewStatement, audit: AuditEntry) -> Changing<'_, ()>;
    /// The provider of an account that is asked over HTTP, or of a group with such an account.
    fn asked_provider<'a>(&'a self, owner: &'a LimitOwner) -> Reading<'a, Option<Provider>>;
    /// Jobs that wait for a route look for one now, because there may be room again. Returns how many.
    fn hasten(&self, scope: Scope, now: Timestamp) -> Reading<'_, u64>;
    /// Newest first, and only for a limit inside the scopes: a wider one belongs to others too.
    fn adjustments<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        before: Option<String>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<Adjustment>>>;
    /// Use by bucket, newest first. Visible like the adjustments.
    fn limit_history<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        before: Option<Timestamp>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<(Timestamp, Usage)>>>;
}

impl LimitUse {
    /// Whether the limit belongs to more than the caller's own scopes. Of such a one only what is left
    /// may be shown.
    pub fn is_shared(&self, reach: &Reach<'_, right::QuotaRead>) -> bool {
        let own = |scope: &Scope| scope.contains(self.record.scope);
        !reach.scopes().iter().any(own)
    }
}

fn described(limit: &Limit, purpose: Purpose, follows_provider: bool) -> Value {
    json!({
        "owner": limit.owner(), "purpose": purpose, "unit": limit.unit(), "cap": limit.cap(),
        "period": limit.period(), "kept_free": limit.kept_free(), "follows_provider": follows_provider,
    })
}

fn invalid(path: &str, message: &'static str) -> Refusal {
    Refusal::Invalid(vec![FieldError::new(path, "invalid", message)])
}

impl Operations {
    pub async fn limits(
        &self,
        reach: &Reach<'_, right::QuotaRead>,
        after: Option<LimitId>,
        limit: u32,
    ) -> Result<Vec<LimitUse>, Refusal> {
        let now = reach.caller().now();
        Ok(self.store.limits(reach.scopes(), after, limit, now).await?)
    }

    pub async fn limit(
        &self,
        reach: &Reach<'_, right::QuotaRead>,
        id: LimitId,
    ) -> Result<LimitUse, Refusal> {
        let now = reach.caller().now();
        let limit = self.store.limit(reach.scopes(), id, now).await?;
        limit.ok_or(ErrorCode::NotFound.into())
    }

    pub async fn limit_adjustments(
        &self,
        reach: &Reach<'_, right::QuotaRead>,
        id: LimitId,
        before: Option<String>,
        limit: u32,
    ) -> Result<Vec<Adjustment>, Refusal> {
        let found = self.store.adjustments(reach.scopes(), id, before, limit);
        found.await?.ok_or(ErrorCode::NotFound.into())
    }

    pub async fn limit_history(
        &self,
        reach: &Reach<'_, right::QuotaRead>,
        id: LimitId,
        before: Option<Timestamp>,
        limit: u32,
    ) -> Result<Vec<(Timestamp, Usage)>, Refusal> {
        let found = self.store.limit_history(reach.scopes(), id, before, limit);
        found.await?.ok_or(ErrorCode::NotFound.into())
    }

    /// Where a new limit of this owner would lie. An owner outside the caller's scopes does not exist.
    pub async fn locate_owner(
        &self,
        caller: &Caller,
        owner: &LimitOwner,
    ) -> Result<Scope, Refusal> {
        if let LimitOwner::Provider(provider) = owner {
            let known = ProviderManifest::find(provider.as_str());
            return Ok(known.map(|_| Scope::Instance).ok_or(ErrorCode::NotFound)?);
        }
        let scope = self.store.owner_scope(owner).await?;
        let scope = scope.ok_or(ErrorCode::NotFound)?;
        let visible = caller.visible().into_iter().any(|own| own.contains(scope));
        // What the instance shares is no secret, but only the instance may limit it.
        if visible || scope == Scope::Instance {
            Ok(scope)
        } else {
            Err(ErrorCode::NotFound.into())
        }
    }

    /// Where the limit lies, for the check that comes next.
    pub async fn locate_limit(&self, caller: &Caller, id: LimitId) -> Result<Scope, Refusal> {
        let limit = self
            .store
            .limit(&caller.visible(), id, caller.now())
            .await?;
        Ok(limit.ok_or(ErrorCode::NotFound)?.record.scope)
    }

    /// The proof must be for the scope that [`Operations::locate_owner`] returned.
    pub async fn create_limit(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        owner: LimitOwner,
        draft: LimitDraft,
    ) -> Result<LimitUse, Refusal> {
        if draft.purpose == Purpose::Budget || draft.unit == Unit::Cost {
            return Err(invalid("purpose", "Money is limited by a budget."));
        }
        let is_allowance = draft.purpose == Purpose::FreeAllowance;
        if is_allowance && (!owner.is_vendor_side() || draft.unit != Unit::Messages) {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "purpose",
                "invalid",
                "A free allowance belongs to an account, provider or quota group and counts messages.",
            )]));
        }
        let now = proof.caller().now();
        let id = LimitId::new(now, random(&*self.entropy));
        let limit = checked(id, owner, draft.unit, draft.cap, draft.period, now)?;
        let limit = keeping(limit, draft.kept_free)?;
        let follows_provider = self.follows(&limit, draft.follows_provider).await?;
        let change = (
            None,
            Some(described(&limit, draft.purpose, follows_provider)),
        );
        let audit = self.audit(&proof, "limit.create", id.to_string(), change);
        let record = LimitRecord {
            limit,
            purpose: draft.purpose,
            scope: proof.scope(),
            follows_provider,
            version: 1,
        };
        self.store.create_limit(record, audit).await?;
        tracing::info!(event = "limit.created", limit = %id);
        self.limit_in(proof.scope(), id, now).await
    }

    /// Nothing that was used is forgotten: see [`LimitChange`]. A cap below the current use stops
    /// further sending until enough of the use has left the window.
    pub async fn change_limit(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: LimitId,
        version: i64,
        edit: LimitEdit,
    ) -> Result<LimitUse, Refusal> {
        let now = proof.caller().now();
        let old = self.limit_in(proof.scope(), id, now).await?.record;
        if old.version != version {
            return Err(Refusal::Stale);
        }
        let (owner, unit) = (old.limit.owner().clone(), old.limit.unit());
        let new = checked(id, owner, unit, edit.cap, edit.period.clone(), now)?;
        let kept_free = edit.kept_free.unwrap_or(old.limit.kept_free());
        let new = keeping(new, kept_free)?;
        let wanted = edit.follows_provider.unwrap_or(old.follows_provider);
        let follows_provider = self.follows(&new, Some(wanted)).await?;
        let change = (
            Some(described(&old.limit, old.purpose, old.follows_provider)),
            Some(described(&new, old.purpose, follows_provider)),
        );
        let audit = self.audit(&proof, "limit.change", id.to_string(), change);
        let change = LimitChange {
            scope: proof.scope(),
            id,
            version,
            cap: edit.cap,
            period: edit.period,
            kept_free,
            follows_provider,
            now,
        };
        self.store.change_limit(change, audit).await?;
        tracing::info!(event = "limit.changed", limit = %id);
        self.look_for_room(proof.scope(), now).await;
        self.limit_in(proof.scope(), id, now).await
    }

    pub async fn delete_limit(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: LimitId,
        version: i64,
    ) -> Result<(), Refusal> {
        let now = proof.caller().now();
        let old = self.limit_in(proof.scope(), id, now).await?.record;
        let change = (
            Some(described(&old.limit, old.purpose, old.follows_provider)),
            None,
        );
        let audit = self.audit(&proof, "limit.delete", id.to_string(), change);
        let deleted = self
            .store
            .delete_limit(proof.scope(), id, version, now, audit);
        deleted.await?;
        tracing::info!(event = "limit.deleted", limit = %id);
        self.look_for_room(proof.scope(), now).await;
        Ok(())
    }

    pub async fn adjust_limit(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: LimitId,
        delta: i64,
        reason: Reason,
    ) -> Result<LimitUse, Refusal> {
        if delta == 0 || delta == i64::MIN {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "delta",
                "invalid",
                "Give the number to add to what is used, or a negative one to give back.",
            )]));
        }
        let caller = proof.caller();
        let change = (None, Some(json!({ "delta": delta, "reason": reason })));
        let audit = self.audit(&proof, "limit.adjust", id.to_string(), change);
        let new = NewAdjustment {
            scope: proof.scope(),
            id,
            delta,
            reason,
            actor: caller.principal().to_string(),
            now: caller.now(),
        };
        self.store.adjust_limit(new, audit).await?;
        tracing::info!(event = "limit.adjusted", limit = %id, delta);
        self.look_for_room(proof.scope(), caller.now()).await;
        self.limit_in(proof.scope(), id, caller.now()).await
    }

    /// Somebody read at the provider how much of the current window is used, because others send through the
    /// same account. Then no more is free than either side says: a figure below our own count changes nothing
    /// but what an earlier figure had added.
    pub async fn state_usage(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: LimitId,
        statement: Statement,
        read_at: Option<Timestamp>,
        reason: Reason,
    ) -> Result<LimitUse, Refusal> {
        let (caller, now) = (proof.caller(), proof.caller().now());
        let limit = self.limit_in(proof.scope(), id, now).await?.record.limit;
        if !limit.follows_vendor() {
            return Err(invalid(
                "id",
                "Nobody else can use this limit: it does not belong to a provider account.",
            ));
        }
        let read_at = read_at.unwrap_or(now);
        let window = |at| limit.period().window(at).map_err(|_| ErrorCode::Internal);
        let current = window(now)?;
        // Of a sliding window nothing older is kept apart.
        let is_current = window(read_at).is_ok_and(|window| window.next_reset() > current.start());
        if read_at > now || now.since(read_at) > MAX_READING_AGE || !is_current {
            return Err(invalid(
                "read_at",
                "This is in the future, more than a day ago, or from before the limit last started over.",
            ));
        }
        let mut stated = match statement {
            Statement::Used(used) => json!({ "used": used }),
            Statement::Left(left) => json!({ "left": left }),
        };
        stated["read_at"] = json!(read_at);
        stated["reason"] = json!(reason);
        let change = (None, Some(stated));
        let audit = self.audit(&proof, "limit.reading", id.to_string(), change);
        let new = NewStatement {
            scope: proof.scope(),
            id,
            statement,
            read_at,
            reason,
            actor: caller.principal().to_string(),
            now,
        };
        self.store.state_usage(new, audit).await?;
        tracing::info!(event = "limit.usage_stated", limit = %id);
        self.look_for_room(proof.scope(), now).await;
        self.limit_in(proof.scope(), id, now).await
    }

    /// Whether the provider is asked regularly. `None` decides by whether that needs more than sending does.
    async fn follows(&self, limit: &Limit, wanted: Option<bool>) -> Result<bool, Refusal> {
        if wanted == Some(false) || (wanted.is_none() && !limit.follows_vendor()) {
            return Ok(false);
        }
        let provider = self.store.asked_provider(limit.owner()).await?;
        let provider = provider.and_then(|provider| ProviderManifest::find(provider.as_str()));
        let usage = provider.and_then(|manifest| manifest.usage);
        match (wanted, usage) {
            (_, Some(usage)) if limit.follows_vendor() => {
                Ok(wanted.unwrap_or(usage.permission.is_none()))
            }
            (None, _) => Ok(false),
            _ => Err(invalid(
                "follows_provider",
                "The provider of this account offers no way to ask, or not over this connection.",
            )),
        }
    }

    /// The change is made. Without this, what waits would only wait longer than it has to.
    pub(super) async fn look_for_room(&self, scope: Scope, now: Timestamp) {
        if let Err(error) = self.store.hasten(scope, now).await {
            tracing::warn!(event = "queue.not_hastened", %error);
        }
        self.engine.announce(None);
    }

    async fn limit_in(
        &self,
        scope: Scope,
        id: LimitId,
        now: Timestamp,
    ) -> Result<LimitUse, Refusal> {
        let limit = self.store.limit(&[scope], id, now).await?;
        limit
            .filter(|limit| scope.contains(limit.record.scope))
            .ok_or(ErrorCode::NotFound.into())
    }
}

fn keeping(limit: Limit, kept_free: u64) -> Result<Limit, Refusal> {
    let kept = limit.keeping(kept_free);
    kept.map_err(|_| {
        invalid(
            "kept_free",
            "This is less than the cap, and only for a limit of an account, a provider or a quota group.",
        )
    })
}

fn checked(
    id: LimitId,
    owner: LimitOwner,
    unit: Unit,
    cap: u64,
    period: Period,
    now: Timestamp,
) -> Result<Limit, Refusal> {
    period
        .window(now)
        .map_err(|_| invalid("period", "This period has no window at this time."))?;
    Limit::new(id, owner, unit, cap, period)
        .map_err(|_| invalid("cap", "This is a number from 1 to 9223372036854775807."))
}
