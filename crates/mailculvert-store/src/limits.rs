//! Limits for operators. Reserving against them is in [`crate::quota`].

use std::time::Duration;

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    operate::{
        Adjustment, LimitChange, LimitRecord, LimitStore, LimitUse, NewAdjustment, NewStatement,
    },
};
use mailculvert_domain::{
    id::{LimitId, ReservationId, WorkspaceId},
    permission::{Scope, ScopeColumns},
    quota::{Limit, LimitOwner, Provider, RecentUse, Usage},
    time::Timestamp,
};

use crate::{
    Store,
    admin::json,
    audit::audited,
    db::End,
    dialect::{Arg, Row, Tx, args},
    dispatch::tenant,
    error::Fault,
    quota::{self, LIMIT_COLUMNS},
    routing::serves,
    scope::Place,
    signed,
    usage::{ask_soon, reading},
};

pub(crate) const LIMIT: Place = Place {
    workspace: "l.workspace_id",
    project: "l.project_id",
    environment: "l.environment",
    resource: |_| None,
};
const HOUR: Duration = Duration::from_secs(3600);

/// Limits that mail from inside the scopes counts against, wherever they lie.
fn applying(scopes: &[Scope], arguments: &mut Vec<Arg<'_>>) -> String {
    let mut any = vec![LIMIT.within(scopes, arguments)];
    for scope in scopes {
        let place = ScopeColumns::from(*scope);
        let Some(workspace) = place.workspace else {
            continue;
        };
        any.push(format!(
            "(l.owner_kind = 'workspace' AND l.owner_id = ?) OR EXISTS (
               SELECT 1 FROM accounts a WHERE {} AND (
                 (l.owner_kind = 'account' AND l.owner_id = a.id)
                 OR (l.owner_kind = 'provider' AND l.owner_id = a.provider)
                 OR (l.owner_kind = 'quota_group' AND l.owner_id = a.quota_group_id)))",
            serves("a", "?")
        ));
        arguments.extend(args![workspace, workspace, workspace]);
        if let Some(project) = place.project {
            any.push("(l.owner_kind = 'project' AND l.owner_id = ?)".to_owned());
            arguments.extend(args![project]);
        }
    }
    format!("({})", any.join(" OR "))
}

pub(crate) fn record(row: &Row) -> Result<LimitRecord, Fault> {
    let place = ScopeColumns {
        workspace: row.opt_parse("workspace_id")?,
        project: row.opt_parse("project_id")?,
        environment: row.opt_parse("environment")?,
        resource: None,
    };
    let (limit, purpose) = quota::limit(row)?;
    Ok(LimitRecord {
        limit,
        purpose,
        follows_provider: row.flag("follows_provider")?,
        scope: place
            .try_into()
            .map_err(|_| Fault::corrupt("limit scope"))?,
        version: row.int("version")?,
    })
}

/// Attempts of the last hour, for the forecast. Reservations sort by time.
async fn recent_use(tx: &mut Tx, limit: LimitId, now: Timestamp) -> Result<RecentUse, Fault> {
    let hour = i64::try_from(HOUR.as_micros()).unwrap_or(i64::MAX);
    let since = Timestamp::from_micros(now.as_micros().saturating_sub(hour));
    let row = tx
        .row(
            "SELECT COUNT(*) AS attempts, CAST(COALESCE(SUM(consumed), 0) AS {INT}) AS amount
             FROM quota_reservations WHERE limit_id = ? AND id >= ? AND state = 'settled'",
            &args![limit, ReservationId::new(since, [0; 10])],
        )
        .await?
        .ok_or(Fault::corrupt("quota_reservations"))?;
    Ok(RecentUse {
        since,
        amount: row.number("amount")?,
        attempts: row.number("attempts")?,
    })
}

async fn select(
    tx: &mut Tx,
    condition: String,
    arguments: &[Arg<'_>],
    now: Timestamp,
) -> Result<Vec<LimitUse>, Fault> {
    let sql = format!(
        "SELECT {LIMIT_COLUMNS}, l.workspace_id, l.project_id, l.environment, l.version FROM quota_limits l
         WHERE l.deleted_at IS NULL AND {condition}"
    );
    let rows = tx.rows(sql, arguments).await?;
    let records = rows.iter().map(record).collect::<Result<Vec<_>, _>>()?;
    let limits: Vec<&Limit> = records.iter().map(|record| &record.limit).collect();
    let usage = quota::usage(tx, &limits, now).await?;
    let mut found = Vec::with_capacity(records.len());
    for (record, usage) in records.into_iter().zip(usage) {
        let recent = recent_use(tx, record.limit.id(), now).await?;
        found.push(LimitUse {
            next_reset_at: record.limit.period().window(now)?.next_reset(),
            forecast: record.limit.forecast(now, usage, recent)?,
            reading: match record.follows_provider {
                true => Some(reading(tx, record.limit.owner()).await?),
                false => None,
            },
            record,
            usage,
        });
    }
    Ok(found)
}

/// Also for an import, which does more in the same transaction.
pub(crate) async fn insert(tx: &mut Tx, new: &LimitRecord) -> Result<(), Fault> {
    let place = ScopeColumns::from(new.scope);
    let (limit, period) = (&new.limit, json(new.limit.period())?);
    let cap = signed(limit.cap())?;
    tx.execute(
        "INSERT INTO quota_limits (id, owner_kind, owner_id, workspace_id, project_id, environment,
                       purpose, unit, cap, period, kept_free, follows_provider, lock_seq, version)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
        &args![
            limit.id(),
            limit.owner().kind(),
            limit.owner().id(),
            place.workspace,
            place.project,
            place.environment.map(|environment| environment.as_str()),
            new.purpose.as_str(),
            limit.unit().as_str(),
            cap,
            &period,
            signed(limit.kept_free())?,
            new.follows_provider,
            new.version
        ],
    )
    .await?;
    if new.follows_provider {
        ask_soon(tx, limit.owner()).await?;
    }
    Ok(())
}

/// Locks a limit of this scope like a reservation does.
pub(crate) async fn lock(tx: &mut Tx, scope: Scope, id: LimitId) -> Result<LimitRecord, Fault> {
    let lock =
        "UPDATE quota_limits SET lock_seq = lock_seq + 1 WHERE id = ? AND deleted_at IS NULL";
    tx.execute(lock, &args![id]).await?;
    let mut arguments = args![id].to_vec();
    let within = LIMIT.within(&[scope], &mut arguments);
    let sql = format!(
        "SELECT {LIMIT_COLUMNS}, l.workspace_id, l.project_id, l.environment, l.version FROM quota_limits l
         WHERE l.deleted_at IS NULL AND l.id = ? AND {within}"
    );
    let row = tx.row(sql, &arguments).await?;
    record(&row.ok_or(Fault::NotFound)?)
}

/// Whether the limit lies inside the scopes.
async fn is_own(tx: &mut Tx, scopes: &[Scope], id: LimitId) -> Result<bool, Fault> {
    let mut arguments = args![id].to_vec();
    let within = LIMIT.within(scopes, &mut arguments);
    let sql = format!(
        "SELECT l.id FROM quota_limits l WHERE l.purpose <> 'budget' AND l.id = ? AND {within}"
    );
    Ok(tx.row(sql, &arguments).await?.is_some())
}

impl Store {
    pub(crate) async fn change(&self, tx: &mut Tx, change: &LimitChange) -> Result<(), Fault> {
        let old = lock(tx, change.scope, change.id).await?;
        if old.version != change.version {
            return Err(Fault::Stale);
        }
        let from = old.limit.period().window(change.now)?;
        let to = change.period.window(change.now)?;
        let buckets = from.buckets();
        let rows = tx
            .rows(
                "SELECT bucket_at FROM quota_buckets WHERE limit_id = ? AND bucket_at >= ? AND bucket_at < ?
                 ORDER BY bucket_at",
                &args![change.id, buckets.start, buckets.end],
            )
            .await?;
        for row in rows {
            let bucket = row.time("bucket_at")?;
            if from.moves(bucket, to) {
                move_bucket(tx, change.id, bucket, to.bucket()).await?;
            }
        }
        tx.execute(
            "UPDATE quota_limits SET cap = ?, period = ?, kept_free = ?, follows_provider = ?, version = version + 1
             WHERE id = ?",
            &args![
                signed(change.cap)?,
                json(&change.period)?,
                signed(change.kept_free)?,
                change.follows_provider,
                change.id
            ],
        )
        .await?;
        if change.follows_provider {
            ask_soon(tx, old.limit.owner()).await?;
        }
        Ok(())
    }

    async fn adjust(&self, tx: &mut Tx, new: &NewAdjustment) -> Result<(), Fault> {
        let limit = lock(tx, new.scope, new.id).await?.limit;
        let window = limit.period().window(new.now)?;
        let buckets = window.buckets();
        if new.delta > 0 {
            add_use(tx, new.id, window.bucket(), (new.delta, 0, 0)).await?;
        } else {
            // A settlement does not lock the limit, so the buckets are locked before they are read.
            let range = args![new.id, buckets.start, buckets.end];
            tx.execute(
                "UPDATE quota_buckets SET consumed = consumed
                 WHERE limit_id = ? AND bucket_at >= ? AND bucket_at < ?",
                &range,
            )
            .await?;
            let rows = tx
                .rows(
                    "SELECT bucket_at, consumed FROM quota_buckets
                     WHERE limit_id = ? AND bucket_at >= ? AND bucket_at < ? ORDER BY bucket_at DESC",
                    &range,
                )
                .await?;
            let mut left = -new.delta;
            for row in rows {
                let part = row.int("consumed")?.min(left);
                left -= part;
                tx.execute(
                    "UPDATE quota_buckets SET consumed = consumed - ? WHERE limit_id = ? AND bucket_at = ?",
                    &args![part, new.id, row.time("bucket_at")?],
                )
                .await?;
            }
            if left > 0 {
                return Err(Fault::BelowZero);
            }
        }
        let why = ("operator", new.reason.as_str(), new.actor.as_str());
        self.note_adjustment(tx, new.id, (window.bucket(), new.delta), why, new.now)
            .await
    }

    async fn scope_of(&self, owner: &LimitOwner) -> Result<Option<Scope>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = match owner {
            LimitOwner::Provider(_) => return Ok(Some(Scope::Instance)),
            LimitOwner::QuotaGroup(_) => "SELECT id FROM quota_groups WHERE id = ?",
            LimitOwner::Account(_) => {
                "SELECT id, workspace_id FROM accounts WHERE id = ? AND archived_at IS NULL"
            }
            LimitOwner::Workspace(_) => {
                "SELECT id, id AS workspace_id FROM workspaces WHERE id = ?"
            }
            LimitOwner::Project(_) => "SELECT id, workspace_id FROM projects WHERE id = ?",
            LimitOwner::Credential(_) => {
                "SELECT id, workspace_id, project_id, environment FROM credentials WHERE id = ?"
            }
        };
        let Some(row) = tx.row(sql, &args![owner.id()]).await? else {
            return Ok(None);
        };
        let workspace = |id: Option<WorkspaceId>| {
            id.map_or(Scope::Instance, |workspace| Scope::Workspace { workspace })
        };
        Ok(Some(match owner {
            LimitOwner::Provider(_) | LimitOwner::QuotaGroup(_) => Scope::Instance,
            LimitOwner::Account(_) | LimitOwner::Workspace(_) => {
                workspace(row.opt_parse("workspace_id")?)
            }
            LimitOwner::Project(project) => Scope::Project {
                workspace: row.parse("workspace_id")?,
                project: *project,
            },
            LimitOwner::Credential(_) => Scope::Environment(tenant(&row)?),
        }))
    }
}

/// Adds to what is consumed, reserved and used elsewhere. The caller has locked the limit.
pub(crate) async fn add_use(
    tx: &mut Tx,
    limit: LimitId,
    bucket: Timestamp,
    (consumed, reserved, elsewhere): (i64, i64, i64),
) -> Result<(), Fault> {
    let updated = tx
        .execute(
            "UPDATE quota_buckets SET consumed = consumed + ?, reserved = reserved + ?, elsewhere = elsewhere + ?
             WHERE limit_id = ? AND bucket_at = ?",
            &args![consumed, reserved, elsewhere, limit, bucket],
        )
        .await?;
    if updated == 0 {
        tx.execute(
            "INSERT INTO quota_buckets (limit_id, bucket_at, consumed, reserved, elsewhere) VALUES (?, ?, ?, ?, ?)",
            &args![limit, bucket, consumed, reserved, elsewhere],
        )
        .await?;
    }
    Ok(())
}

/// Moves use with its reservations, which are settled later in their new place.
async fn move_bucket(
    tx: &mut Tx,
    limit: LimitId,
    from: Timestamp,
    to: Timestamp,
) -> Result<(), Fault> {
    // First, because a settlement locks its reservation before the bucket.
    for table in ["quota_reservations", "quota_adjustments"] {
        let sql = format!("UPDATE {table} SET bucket_at = ? WHERE limit_id = ? AND bucket_at = ?");
        tx.execute(sql, &args![to, limit, from]).await?;
    }
    let place = args![limit, from];
    let lock = "UPDATE quota_buckets SET consumed = consumed WHERE limit_id = ? AND bucket_at = ?";
    tx.execute(lock, &place).await?;
    let read = "SELECT consumed, reserved, elsewhere FROM quota_buckets WHERE limit_id = ? AND bucket_at = ?";
    let row = tx.row(read, &place).await?;
    let row = row.ok_or(Fault::corrupt("quota bucket"))?;
    let amounts = (
        row.int("consumed")?,
        row.int("reserved")?,
        row.int("elsewhere")?,
    );
    let delete = "DELETE FROM quota_buckets WHERE limit_id = ? AND bucket_at = ?";
    tx.execute(delete, &place).await?;
    add_use(tx, limit, to, amounts).await
}

impl LimitStore for Store {
    fn owner_scope<'a>(&'a self, owner: &'a LimitOwner) -> Reading<'a, Option<Scope>> {
        Box::pin(async move { Ok(self.scope_of(owner).await?) })
    }

    fn limits<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<LimitId>,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, Vec<LimitUse>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut arguments = args![after.map(|id| id.to_string()).unwrap_or_default()].to_vec();
            let applying = applying(scopes, &mut arguments);
            arguments.push(i64::from(limit).into());
            let condition =
                format!("l.purpose <> 'budget' AND l.id > ? AND {applying} ORDER BY l.id LIMIT ?");
            Ok(select(&mut tx, condition, &arguments, now).await?)
        })
    }

    fn limit<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        now: Timestamp,
    ) -> Reading<'a, Option<LimitUse>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let mut arguments = args![id].to_vec();
            let applying = applying(scopes, &mut arguments);
            let condition = format!("l.purpose <> 'budget' AND l.id = ? AND {applying}");
            Ok(select(&mut tx, condition, &arguments, now).await?.pop())
        })
    }

    fn create_limit(&self, new: LimitRecord, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(insert(tx, &new).await?)
            });
            Ok(created?)
        })
    }

    fn change_limit(&self, change: LimitChange, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let changed = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.change(tx, &change).await?)
            });
            Ok(changed?)
        })
    }

    fn delete_limit(
        &self,
        scope: Scope,
        id: LimitId,
        version: i64,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let deleted = audited!(self, std::slice::from_ref(&audit), |tx| {
                if lock(tx, scope, id).await?.version != version {
                    return Err(Fault::Stale);
                }
                let delete = "UPDATE quota_limits SET deleted_at = ? WHERE id = ?";
                tx.execute(delete, &args![now, id]).await?;
                End::Commit(())
            });
            Ok(deleted?)
        })
    }

    fn adjust_limit(&self, new: NewAdjustment, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let adjusted = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.adjust(tx, &new).await?)
            });
            Ok(adjusted?)
        })
    }

    fn state_usage(&self, new: NewStatement, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let stated = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.state(tx, &new).await?)
            });
            Ok(stated?)
        })
    }

    fn asked_provider<'a>(&'a self, owner: &'a LimitOwner) -> Reading<'a, Option<Provider>> {
        Box::pin(async move { Ok(self.load_asked(owner).await?) })
    }

    fn hasten(&self, scope: Scope, now: Timestamp) -> Reading<'_, u64> {
        Box::pin(async move { Ok(self.hasten_jobs(scope, now).await?) })
    }

    fn adjustments<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        before: Option<String>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<Adjustment>>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            if !is_own(&mut tx, scopes, id).await? {
                return Ok(None);
            }
            // Above every identifier.
            let before = before.unwrap_or_else(|| "~".to_owned());
            let rows = tx
                .rows(
                    "SELECT id, at, delta, source, reason, actor FROM quota_adjustments
                     WHERE limit_id = ? AND (? = '~' OR id < ?) ORDER BY id DESC LIMIT ?",
                    &args![id, &before, &before, i64::from(limit)],
                )
                .await?;
            let found = rows.iter().map(|row| {
                Ok(Adjustment {
                    id: row.text("id")?.to_owned(),
                    at: row.time("at")?,
                    delta: row.int("delta")?,
                    source: row.text("source")?.to_owned(),
                    reason: row.text("reason")?.to_owned(),
                    actor: row.text("actor")?.to_owned(),
                })
            });
            Ok(Some(found.collect::<Result<_, Fault>>()?))
        })
    }

    fn limit_history<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: LimitId,
        before: Option<Timestamp>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<(Timestamp, Usage)>>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            if !is_own(&mut tx, scopes, id).await? {
                return Ok(None);
            }
            let before = before.map_or(i64::MAX, Timestamp::as_micros);
            let rows = tx
                .rows(
                    "SELECT bucket_at, consumed, reserved, elsewhere FROM quota_buckets
                     WHERE limit_id = ? AND bucket_at < ? ORDER BY bucket_at DESC LIMIT ?",
                    &args![id, before, i64::from(limit)],
                )
                .await?;
            let found = rows.iter().map(|row| {
                let usage = Usage {
                    consumed: row.number("consumed")?,
                    reserved: row.number("reserved")?,
                    elsewhere: row.number("elsewhere")?,
                };
                Ok((row.time("bucket_at")?, usage))
            });
            Ok(Some(found.collect::<Result<_, Fault>>()?))
        })
    }
}
