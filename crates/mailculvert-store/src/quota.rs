//! Quota reservations (architecture section 8).

use mailculvert_domain::{
    id::{AttemptId, LimitId},
    quota::{Budget, ChargingRule, Limit, LimitOwner, Load, Purpose, Settlement, Usage},
    submission::MessageClass,
    time::Timestamp,
};

use crate::{
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    journal::Ids,
    signed,
};

pub(crate) const LIMIT_COLUMNS: &str =
    "l.id, l.owner_kind, l.owner_id, l.purpose, l.unit, l.cap, l.period, l.kept_free, l.follows_provider,
     l.currency, l.stops";

pub(crate) fn limit(row: &Row) -> Result<(Limit, Purpose), Fault> {
    let owner = LimitOwner::from_parts(row.text("owner_kind")?, row.text("owner_id")?)?;
    let (id, cap, period) = (row.parse("id")?, row.number("cap")?, row.json("period")?);
    let purpose = row.parse("purpose")?;
    let limit = if purpose == Purpose::Budget {
        let budget = Budget {
            currency: row.parse("currency")?,
            stops: row.json("stops")?,
        };
        Limit::budget(id, owner, cap, period, budget)?
    } else {
        let limit = Limit::new(id, owner, row.parse("unit")?, cap, period)?;
        limit.keeping(row.number("kept_free")?)?
    };
    Ok((limit, purpose))
}

/// Every limit of these owners, in ascending ID order.
pub(crate) async fn limits_of(
    tx: &mut Tx,
    owners: &[LimitOwner],
) -> Result<Vec<(Limit, Purpose)>, Fault> {
    let mut limits = Vec::new();
    for chunk in owners.chunks(100) {
        let any = vec!["(l.owner_kind = ? AND l.owner_id = ?)"; chunk.len()].join(" OR ");
        let args: Vec<Arg<'_>> = chunk
            .iter()
            .flat_map(|owner| args![owner.kind(), owner.id()])
            .collect();
        let sql = format!(
            "SELECT {LIMIT_COLUMNS} FROM quota_limits l WHERE l.deleted_at IS NULL AND ({any})"
        );
        for row in tx.rows(sql, &args).await? {
            limits.push(limit(&row)?);
        }
    }
    limits.sort_unstable_by_key(|(limit, _)| limit.id());
    Ok(limits)
}

/// What is used of each limit in its current window, in the order of `limits`.
pub(crate) async fn usage(
    tx: &mut Tx,
    limits: &[&Limit],
    now: Timestamp,
) -> Result<Vec<Usage>, Fault> {
    let mut usage = vec![Usage::default(); limits.len()];
    for (chunk, usage) in limits.chunks(100).zip(usage.chunks_mut(100)) {
        let mut args = Vec::with_capacity(chunk.len() * 3);
        for limit in chunk {
            let buckets = limit.period().window(now)?.buckets();
            args.extend(args![limit.id(), buckets.start, buckets.end]);
        }
        let any =
            vec!["(limit_id = ? AND bucket_at >= ? AND bucket_at < ?)"; chunk.len()].join(" OR ");
        let sql = format!(
            "SELECT limit_id, CAST(SUM(consumed) AS {{INT}}) AS consumed, CAST(SUM(reserved) AS {{INT}}) AS reserved,
               CAST(SUM(elsewhere) AS {{INT}}) AS elsewhere
             FROM quota_buckets WHERE {any} GROUP BY limit_id"
        );
        for row in tx.rows(sql, &args).await? {
            let id: LimitId = row.parse("limit_id")?;
            let used = Usage {
                consumed: row.number("consumed")?,
                reserved: row.number("reserved")?,
                elsewhere: row.number("elsewhere")?,
            };
            for (slot, _) in usage.iter_mut().zip(chunk).filter(|(_, l)| l.id() == id) {
                *slot = used;
            }
        }
    }
    Ok(usage)
}

/// Reserves what the attempt needs from every limit of `owners`. Returns the first limit without room;
/// the caller then rolls the transaction back.
pub(crate) async fn reserve(
    tx: &mut Tx,
    ids: &mut Ids<'_>,
    attempt: AttemptId,
    owners: &[LimitOwner],
    (load, charging, class): (Load, ChargingRule, MessageClass),
    now: Timestamp,
) -> Result<Result<Vec<(Limit, u64)>, Limit>, Fault> {
    let known = limits_of(tx, owners).await?;
    if known.is_empty() {
        return Ok(Ok(Vec::new()));
    }
    // One order for everybody, so that two attempts that share limits cannot deadlock.
    for (limit, _) in &known {
        tx.execute(
            "UPDATE quota_limits SET lock_seq = lock_seq + 1 WHERE id = ?",
            &args![limit.id()],
        )
        .await?;
    }
    // Read again under the lock: a cap may have changed since.
    let sql = format!(
        "SELECT {LIMIT_COLUMNS} FROM quota_limits l WHERE l.id IN ({}) AND l.deleted_at IS NULL ORDER BY l.id",
        marks(known.len())
    );
    let locked_ids: Vec<Arg<'_>> = known.iter().map(|(limit, _)| limit.id().into()).collect();
    let rows = tx.rows(sql, &locked_ids).await?;
    let limits = rows.iter().map(limit).collect::<Result<Vec<_>, _>>()?;

    let usage = usage(tx, &limits.iter().map(|(l, _)| l).collect::<Vec<_>>(), now).await?;
    let mut reserved = Vec::with_capacity(limits.len());
    for ((limit, purpose), usage) in limits.into_iter().zip(usage) {
        let amount = limit.demand(load, charging);
        // An account without a price.
        if amount == 0 {
            continue;
        }
        let is_enforced = purpose != Purpose::FreeAllowance && limit.stops(class);
        if is_enforced && !limit.fits(amount, usage) {
            return Ok(Err(limit));
        }
        reserved.push((limit, amount));
    }
    for (limit, amount) in &reserved {
        let bucket = limit.period().window(now)?.bucket();
        let amount = signed(*amount)?;
        let updated = tx
            .execute(
                "UPDATE quota_buckets SET reserved = reserved + ? WHERE limit_id = ? AND bucket_at = ?",
                &args![amount, limit.id(), bucket],
            )
            .await?;
        // The lock on the limit keeps anybody else from adding the bucket in between.
        if updated == 0 {
            tx.execute(
                "INSERT INTO quota_buckets (limit_id, bucket_at, consumed, reserved) VALUES (?, ?, 0, ?)",
                &args![limit.id(), bucket, amount],
            )
            .await?;
        }
        tx.execute(
            "INSERT INTO quota_reservations (id, attempt_id, limit_id, bucket_at, amount, consumed, state)
             VALUES (?, ?, ?, ?, ?, 0, 'reserved')",
            &args![ids.reservation(), attempt, limit.id(), bucket, amount],
        )
        .await?;
    }
    Ok(Ok(reserved))
}

/// Ends every reservation of an attempt. `decide` gets the limit and the reserved amount.
///
/// The limits themselves are not locked: settling never raises consumed plus reserved, so a reservation
/// that runs at the same time can only see too little room, not too much. A change of the period moves
/// buckets, and locks their reservations first, as this does.
pub(crate) async fn settle(
    tx: &mut Tx,
    attempt: AttemptId,
    decide: impl Fn(LimitId, u64) -> Option<Settlement>,
) -> Result<(), Fault> {
    tx.execute(
        "UPDATE quota_reservations SET state = state WHERE attempt_id = ? AND state = 'reserved'",
        &args![attempt],
    )
    .await?;
    let rows = tx
        .rows(
            "SELECT id, limit_id, bucket_at, amount FROM quota_reservations
             WHERE attempt_id = ? AND state = 'reserved' ORDER BY limit_id",
            &args![attempt],
        )
        .await?;
    for row in rows {
        let limit: LimitId = row.parse("limit_id")?;
        let amount: u64 = row.number("amount")?;
        let (consumed, released) = match decide(limit, amount) {
            Some(Settlement::Commit { consumed, released }) => (consumed, released),
            Some(Settlement::Release { released }) => (0, released),
            Some(Settlement::Hold { consumed }) => (consumed, 0),
            None => (0, 0),
        };
        if consumed.checked_add(released) != Some(amount) {
            return Err(Fault::corrupt("quota settlement"));
        }
        let consumed = signed(consumed)?;
        let updated = tx
            .execute(
                "UPDATE quota_buckets SET reserved = reserved - ?, consumed = consumed + ?
                 WHERE limit_id = ? AND bucket_at = ?",
                &args![signed(amount)?, consumed, limit, row.int("bucket_at")?],
            )
            .await?;
        if updated != 1 {
            return Err(Fault::corrupt("quota bucket"));
        }
        tx.execute(
            "UPDATE quota_reservations SET state = 'settled', consumed = ? WHERE id = ?",
            &args![consumed, row.text("id")?],
        )
        .await?;
    }
    Ok(())
}
