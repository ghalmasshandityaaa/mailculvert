//! What providers count as used, beyond what the gateway sent.
//!
//! `elsewhere` of the buckets holds it, apart from the gateway's own count, so a correction never touches that or a
//! reservation. The latest statement or answer to a question decides, up or down. What comes with the answer to a
//! message can only add, because such answers overtake each other.

use std::time::Duration;

use mailculvert_app::{
    admin::Reading,
    operate::{NewStatement, ProviderReading, Statement},
    ports::TransportKind,
    usage::{DueReading, FinishedReading, UsageStore},
};
use mailculvert_domain::{
    id::{AccountId, JobId, LimitId, QuotaGroupId, ReservationId},
    permission::{Scope, ScopeColumns},
    quota::{Figure, Limit, LimitOwner, Provider, Purpose, ReadingState},
    time::Timestamp,
};

use crate::{
    Store,
    db::{End, transact},
    dialect::{Arg, Tx, args, marks},
    error::Fault,
    limits::{add_use, lock},
    quota, signed,
};

/// Longer than an attempt takes from its reservation to its result.
const LONGEST_ATTEMPT: Duration = Duration::from_secs(3600);
const HASTENED: i64 = 1000;
/// Takes the present moment. While one account of a group answers, the others need not ask for the group.
const FOLLOWED: &str = "EXISTS (SELECT 1 FROM quota_limits l
    WHERE l.follows_provider = 1 AND l.deleted_at IS NULL
      AND ((l.owner_kind = 'account' AND l.owner_id = a.id)
        OR (l.owner_kind = 'quota_group' AND l.owner_id = a.quota_group_id
          AND NOT EXISTS (SELECT 1 FROM usage_readings o JOIN accounts b ON b.id = o.account_id
            WHERE b.quota_group_id = a.quota_group_id AND b.id <> a.id AND o.next_at > ?
              AND o.state IN ('waiting', 'read')))))";

/// The accounts of an account or a group.
fn members(owner: &LimitOwner) -> (&'static str, String) {
    let condition = match owner {
        LimitOwner::QuotaGroup(_) => "a.quota_group_id = ?",
        _ => "a.id = ?",
    };
    (condition, owner.id())
}

/// Makes the next question due.
pub(crate) async fn ask_soon(tx: &mut Tx, owner: &LimitOwner) -> Result<(), Fault> {
    let (condition, id) = members(owner);
    let sql = format!(
        "UPDATE usage_readings SET next_at = 0 WHERE account_id IN (SELECT a.id FROM accounts a WHERE {condition})"
    );
    tx.execute(sql, &args![id]).await?;
    Ok(())
}

/// How it goes for the account that answered last.
pub(crate) async fn reading(tx: &mut Tx, owner: &LimitOwner) -> Result<ProviderReading, Fault> {
    let (condition, id) = members(owner);
    let sql = format!(
        "SELECT r.state, r.detail, r.read_at, r.next_at FROM usage_readings r JOIN accounts a ON a.id = r.account_id
         WHERE {condition} ORDER BY COALESCE(r.read_at, 0) DESC, r.account_id LIMIT 1"
    );
    let row = tx.row(sql, &args![id]).await?;
    let Some(row) = row else {
        return Ok(ProviderReading {
            state: ReadingState::Waiting,
            detail: None,
            read_at: None,
            next_at: None,
        });
    };
    Ok(ProviderReading {
        state: row.parse("state")?,
        detail: row.opt_text("detail")?.map(str::to_owned),
        read_at: row.opt_time("read_at")?,
        next_at: Some(row.time("next_at")?),
    })
}

/// What the gateway counted in the window after `since`, which a figure from then does not contain.
async fn counted_after(
    tx: &mut Tx,
    limit: &Limit,
    since: Timestamp,
    now: Timestamp,
) -> Result<u64, Fault> {
    let longest = i64::try_from(LONGEST_ATTEMPT.as_micros()).unwrap_or(i64::MAX);
    let first = Timestamp::from_micros(since.as_micros().saturating_sub(longest).max(0));
    let buckets = limit.period().window(now)?.buckets();
    let sql = "SELECT CAST(COALESCE(SUM(r.consumed), 0) AS {INT}) AS n
               FROM quota_reservations r JOIN attempts t ON t.id = r.attempt_id
               WHERE r.limit_id = ? AND r.id >= ? AND r.state = 'settled' AND t.finished_at >= ?
                 AND r.bucket_at >= ? AND r.bucket_at < ?";
    let first = ReservationId::new(first, [0; 10]);
    let values = args![limit.id(), first, since, buckets.start, buckets.end];
    let row = tx.row(sql, &values).await?;
    row.ok_or(Fault::corrupt("quota_reservations"))?.number("n")
}

/// Lets `elsewhere` be what is missing from our own count at `read_at` to `reported`. Returns the change. The
/// caller has locked the limit.
async fn correct(
    tx: &mut Tx,
    limit: &Limit,
    reported: u64,
    read_at: Timestamp,
    now: Timestamp,
) -> Result<i64, Fault> {
    // In this order: an attempt that ends in between makes our count too low, and never too high.
    let usage = quota::usage(tx, &[limit], now).await?;
    let usage = usage.first().copied().unwrap_or_default();
    let after = counted_after(tx, limit, read_at, now).await?;
    let elsewhere = reported.saturating_sub(usage.consumed.saturating_sub(after));
    if elsewhere == usage.elsewhere {
        return Ok(0);
    }
    let window = limit.period().window(now)?;
    let buckets = window.buckets();
    let clear = "UPDATE quota_buckets SET elsewhere = 0
                 WHERE limit_id = ? AND bucket_at >= ? AND bucket_at < ? AND elsewhere > 0";
    tx.execute(clear, &args![limit.id(), buckets.start, buckets.end])
        .await?;
    if elsewhere > 0 {
        let amounts = (0, 0, signed(elsewhere)?);
        add_use(tx, limit.id(), window.bucket(), amounts).await?;
    }
    Ok(signed(elsewhere)? - signed(usage.elsewhere)?)
}

/// Limits of the account and its group, in the order in which reservations lock them.
async fn limits_of(tx: &mut Tx, account: AccountId) -> Result<Vec<(Limit, Purpose)>, Fault> {
    let sql = "SELECT quota_group_id FROM accounts WHERE id = ?";
    let row = tx.row(sql, &args![account]).await?.ok_or(Fault::NotFound)?;
    let group: Option<QuotaGroupId> = row.opt_parse("quota_group_id")?;
    let group = group.map(LimitOwner::QuotaGroup);
    let owners: Vec<_> = [LimitOwner::Account(account)]
        .into_iter()
        .chain(group)
        .collect();
    quota::limits_of(tx, &owners).await
}

/// The most that a figure says is used in the window at `now`. `None` when none is about that window.
fn most(limit: &Limit, figures: &[Figure], now: Timestamp) -> Result<Option<u64>, Fault> {
    let mut most = None;
    for figure in figures {
        most = most.max(limit.reported(figure, now)?);
    }
    Ok(most)
}

impl Store {
    pub(crate) async fn note_adjustment(
        &self,
        tx: &mut Tx,
        limit: LimitId,
        (bucket, delta): (Timestamp, i64),
        (source, reason, actor): (&str, &str, &str),
        now: Timestamp,
    ) -> Result<(), Fault> {
        let sql = "INSERT INTO quota_adjustments (id, limit_id, bucket_at, delta, source, reason, actor, at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
        let id = self.ids(now).event();
        let values = args![id, limit, bucket, delta, source, reason, actor, now];
        tx.execute(sql, &values).await?;
        Ok(())
    }

    pub(crate) async fn state(&self, tx: &mut Tx, new: &NewStatement) -> Result<(), Fault> {
        let limit = lock(tx, new.scope, new.id).await?.limit;
        let reported = match new.statement {
            Statement::Used(used) => used.min(limit.cap().max(1 << 53)),
            Statement::Left(left) => limit.cap().saturating_sub(left),
        };
        let delta = correct(tx, &limit, reported, new.read_at, new.now).await?;
        let bucket = limit.period().window(new.now)?.bucket();
        let why = ("reading", new.reason.as_str(), new.actor.as_str());
        self.note_adjustment(tx, new.id, (bucket, delta), why, new.now)
            .await
    }

    pub(crate) async fn load_asked(&self, owner: &LimitOwner) -> Result<Option<Provider>, Fault> {
        if !matches!(owner, LimitOwner::Account(_) | LimitOwner::QuotaGroup(_)) {
            return Ok(None);
        }
        let (condition, id) = members(owner);
        let sql = format!(
            "SELECT a.provider, a.settings FROM accounts a WHERE a.archived_at IS NULL AND {condition}"
        );
        for row in self.db.read().await?.rows(sql, &args![id]).await? {
            if TransportKind::from_settings(&row.json("settings")?) == Some(TransportKind::Http) {
                return Ok(Some(row.parse("provider")?));
            }
        }
        Ok(None)
    }

    pub(crate) async fn hasten_jobs(&self, scope: Scope, now: Timestamp) -> Result<u64, Fault> {
        let place = ScopeColumns::from(scope);
        let mut condition = String::new();
        let mut within: Vec<Arg<'_>> = Vec::new();
        if let Some(workspace) = place.workspace {
            condition.push_str(" AND workspace_id = ?");
            within.push(workspace.into());
        }
        if let Some(project) = place.project {
            condition.push_str(" AND project_id = ?");
            within.push(project.into());
        }
        let mut done = 0;
        loop {
            let sql = format!(
                "SELECT id FROM jobs WHERE state = 'deferred' AND reason = 'no_eligible_route' AND run_at > ?{condition}
                 ORDER BY id LIMIT ?"
            );
            let mut values = args![now].to_vec();
            values.extend(within.iter().cloned());
            values.push(HASTENED.into());
            let rows = self.db.read().await?.rows(sql, &values).await?;
            let ids = rows.iter().map(|row| row.parse("id"));
            let ids = ids.collect::<Result<Vec<JobId>, Fault>>()?;
            if ids.is_empty() {
                return Ok(done);
            }
            let moved: Result<u64, Fault> = transact!(self.db, |tx| {
                let sql = format!(
                    "UPDATE jobs SET run_at = ? WHERE state = 'deferred' AND reason = 'no_eligible_route' AND run_at > ?
                     AND id IN ({})",
                    marks(ids.len())
                );
                let mut values = args![now, now].to_vec();
                values.extend(ids.iter().map(|id| Arg::from(*id)));
                Ok(End::Commit(tx.execute(sql, &values).await?))
            });
            done += moved?;
        }
    }

    /// See [`mailculvert_app::ports::DispatchStore::note_usage`].
    pub(crate) async fn note(
        &self,
        account: AccountId,
        figures: &[Figure],
        read_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), Fault> {
        transact!(self.db, |tx| {
            for (limit, _) in limits_of(tx, account).await? {
                let window = limit.period().window(now)?;
                // The attempt began in a window that is over.
                let is_current = window.buckets().contains(&read_at) || limit.period().is_sliding();
                let Some(reported) = most(&limit, figures, read_at)?.filter(|_| is_current) else {
                    continue;
                };
                let limit = lock(tx, Scope::Instance, limit.id()).await?.limit;
                let usage = quota::usage(tx, &[&limit], now).await?;
                let usage = usage.first().copied().unwrap_or_default();
                // The answer counts its own message. Those that are still on their way may be in it too.
                let missing = reported
                    .saturating_sub(usage.consumed.saturating_add(usage.reserved))
                    .saturating_sub(usage.elsewhere);
                if missing > 0 {
                    let amounts = (0, 0, signed(missing)?);
                    add_use(tx, limit.id(), window.bucket(), amounts).await?;
                }
            }
            Ok::<_, Fault>(End::Commit(()))
        })
    }

    async fn claim_due(
        &self,
        now: Timestamp,
        lease: Timestamp,
    ) -> Result<Option<DueReading>, Fault> {
        let sql = format!(
            "SELECT a.id, a.version, a.settings, r.next_at, r.failures
             FROM accounts a LEFT JOIN usage_readings r ON r.account_id = a.id
             WHERE a.archived_at IS NULL AND a.state IN ('enabled', 'draining') AND {FOLLOWED}
               AND (r.next_at IS NULL OR r.next_at <= ?)
             ORDER BY COALESCE(r.next_at, 0), a.id"
        );
        let rows = self.db.read().await?.rows(sql, &args![now, now]).await?;
        for row in rows {
            if TransportKind::from_settings(&row.json("settings")?) != Some(TransportKind::Http) {
                continue;
            }
            let account: AccountId = row.parse("id")?;
            let due = DueReading {
                account,
                version: row.int("version")?,
                failures: match row.opt_int("failures")? {
                    Some(failures) => u32::try_from(failures).unwrap_or(u32::MAX),
                    None => 0,
                },
                lease,
            };
            let claimed: Result<bool, Fault> = transact!(self.db, |tx| {
                let taken = match row.opt_time("next_at")? {
                    Some(known) => {
                        let sql = "UPDATE usage_readings SET next_at = ? WHERE account_id = ? AND next_at = ?";
                        tx.execute(sql, &args![lease, account, known]).await? == 1
                    }
                    None => {
                        let sql =
                            "INSERT INTO usage_readings (account_id, state, next_at, failures)
                                   VALUES (?, 'waiting', ?, 0)";
                        match tx.execute(sql, &args![account, lease]).await {
                            Ok(_) => true,
                            Err(Fault::Duplicate(_)) => return Ok(End::Rollback(false)),
                            Err(fault) => return Err(fault),
                        }
                    }
                };
                Ok(End::Commit(taken))
            });
            if claimed? {
                return Ok(Some(due));
            }
        }
        Ok(None)
    }

    async fn finish_due(
        &self,
        tx: &mut Tx,
        done: &FinishedReading,
    ) -> Result<Option<Scope>, Fault> {
        let account = done.due.account;
        let (mut state, mut more_room) = (done.state, None);
        if state == ReadingState::Read {
            state = ReadingState::NoMatch;
            for (limit, _) in limits_of(tx, account).await? {
                let record = lock(tx, Scope::Instance, limit.id()).await?;
                if !record.follows_provider {
                    continue;
                }
                let limit = record.limit;
                let Some(reported) = most(&limit, &done.figures, done.read_at)? else {
                    continue;
                };
                state = ReadingState::Read;
                let window = limit.period().window(done.now)?;
                if !window.buckets().contains(&done.read_at) && !limit.period().is_sliding() {
                    continue;
                }
                let delta = correct(tx, &limit, reported, done.read_at, done.now).await?;
                if delta != 0 {
                    let why = ("provider", "the provider's own count", "gateway");
                    let change = (window.bucket(), delta);
                    self.note_adjustment(tx, limit.id(), change, why, done.now)
                        .await?;
                }
                if delta < 0 {
                    more_room = Some(more_room.map_or(record.scope, |_| Scope::Instance));
                }
            }
        }
        let is_understood = matches!(state, ReadingState::Read | ReadingState::NoMatch);
        let failures = match state {
            ReadingState::Unreachable | ReadingState::Unreadable => {
                i64::from(done.due.failures).saturating_add(1)
            }
            _ => 0,
        };
        let detail = done.detail.as_deref();
        let sql = "UPDATE usage_readings SET state = ?, detail = ?, read_at = COALESCE(?, read_at), next_at = ?,
                     failures = ? WHERE account_id = ? AND next_at = ?";
        let read_at = is_understood.then_some(done.read_at);
        let detail = detail.filter(|_| state != ReadingState::Read);
        let lease = done.due.lease;
        let values = args![
            state.as_str(),
            detail,
            read_at,
            done.next_at,
            failures,
            account,
            lease
        ];
        if tx.execute(sql, &values).await? == 0 {
            // Somebody edited the account or the limit, and it is asked again.
            return Err(Fault::Stale);
        }
        Ok(more_room)
    }
}

impl UsageStore for Store {
    fn claim_reading(&self, now: Timestamp, lease: Timestamp) -> Reading<'_, Option<DueReading>> {
        Box::pin(async move { Ok(self.claim_due(now, lease).await?) })
    }

    fn finish_reading(&self, finished: FinishedReading) -> Reading<'_, Option<Scope>> {
        Box::pin(async move {
            let done = transact!(self.db, |tx| {
                self.finish_due(tx, &finished).await.map(End::Commit)
            });
            match done {
                Ok(scope) => Ok(scope),
                Err(Fault::Stale | Fault::NotFound) => Ok(None),
                Err(fault) => Err(fault.into()),
            }
        })
    }
}
