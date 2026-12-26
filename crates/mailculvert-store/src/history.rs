//! Removal of what is over, by the retention in the settings.
//!
//! Old messages go in small transactions: SQLite has one writer, and mail must not wait for it. What a
//! transaction may take is bounded by messages and by recipients, because one message can have a thousand.

use mailculvert_domain::{id::EventId, settings::cutoff, time::Timestamp};

use crate::{
    Store,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
};

/// Bodies `p` that no message needs any more. Arguments: the same time twice.
pub(crate) const BODIES: &str = "p.deleted_at IS NULL AND p.created_at <= ? AND NOT EXISTS (
       SELECT 1 FROM messages m WHERE m.payload_id = p.id AND (m.finished_at IS NULL OR m.finished_at > ?))";
/// Messages `m` that ended long enough ago. One that waits, is held or is paused has not ended. As long as an
/// idempotency key names a message, a repeated request gets its answer from it.
pub(crate) const HISTORY: &str = "m.finished_at <= ? AND NOT EXISTS (
       SELECT 1 FROM idempotency_records i WHERE i.submission_id = m.submission_id)";
/// The argument is [`before`].
pub(crate) const SIGN_INS: &str = "id < ?";

const MESSAGES: i64 = 50;
const RECIPIENTS: u64 = 500;
/// Entries of the audit trail in one transaction.
pub(crate) const ENTRIES: i64 = 500;

/// Identifiers of events begin with their time, so this finds all that are older.
pub(crate) fn before(time: Timestamp) -> EventId {
    EventId::new(time, [0; 10])
}

/// How many entries of the audit trail retention would remove. They go in their order, up to the first one that
/// is newer, and the last one always stays.
pub(crate) async fn removable_entries(tx: &mut Tx, until: Timestamp) -> Result<u64, Fault> {
    let start = tx
        .row("SELECT seq FROM audit_start WHERE id = 1", &[])
        .await?;
    let start = start.map_or(Ok(0), |row| row.int("seq"))?;
    Ok((last_removable(tx, until).await? - start)
        .max(0)
        .unsigned_abs())
}

pub(crate) async fn last_removable(tx: &mut Tx, until: Timestamp) -> Result<i64, Fault> {
    let newer = "SELECT seq FROM audit_entries WHERE at > ? ORDER BY seq LIMIT 1";
    let first = match tx.row(newer, &args![until]).await? {
        Some(row) => Some(row),
        None => {
            tx.row("SELECT seq FROM audit_head WHERE id = 1", &[])
                .await?
        }
    };
    Ok(first.map_or(Ok(0), |row| row.int("seq"))? - 1)
}

/// Deletes the rows of `table` whose `column` is one of `keys`.
async fn delete(
    tx: &mut Tx,
    table: &'static str,
    column: &'static str,
    keys: &[String],
) -> Result<u64, Fault> {
    let mut deleted = 0;
    for chunk in keys.chunks(500) {
        let sql = format!(
            "DELETE FROM {table} WHERE {column} IN ({})",
            marks(chunk.len())
        );
        let keys: Vec<_> = chunk.iter().map(Arg::from).collect();
        deleted += tx.execute(sql, &keys).await?;
    }
    Ok(deleted)
}

fn texts(rows: &[Row], column: &'static str) -> Result<Vec<String>, Fault> {
    let texts = rows.iter().map(|row| Ok(row.text(column)?.to_owned()));
    let mut texts = texts.collect::<Result<Vec<_>, Fault>>()?;
    // Every transaction in the same order, so that two gateways cannot block each other.
    texts.sort_unstable();
    texts.dedup();
    Ok(texts)
}

impl Store {
    /// Deletes up to `limit` messages with everything that belongs to them, and as many of each other kind.
    pub(crate) async fn purge_history(&self, now: Timestamp, limit: i64) -> Result<u64, Fault> {
        let mut tx = self.db.read().await?;
        let kept = crate::settings::current(&mut tx).await?.settings.retention;
        drop(tx);
        let ended = cutoff(now, kept.history_days);
        let mut purged = 0;
        while purged < limit.unsigned_abs() {
            match self.purge_messages(ended).await? {
                0 => break,
                deleted => purged += deleted,
            }
        }
        purged += transact!(self.db, |tx| {
            let mut purged = 0;
            let events = "SELECT id FROM recipient_events WHERE id < ? AND recipient_id IS NULL
                          AND waiting_until IS NULL ORDER BY id LIMIT ?";
            let sign_ins = "SELECT id FROM login_events WHERE id < ? ORDER BY id LIMIT ?";
            let notices = "SELECT id FROM alert_deliveries WHERE created_at <= ?
                           AND state <> 'pending' ORDER BY created_at LIMIT ?";
            for (table, sql, until) in [
                ("recipient_events", events, Arg::from(before(ended))),
                (
                    "login_events",
                    sign_ins,
                    before(cutoff(now, kept.sign_in_days)).into(),
                ),
                ("alert_deliveries", notices, ended.into()),
            ] {
                let old = tx.rows(sql, &[until, limit.into()]).await?;
                purged += delete(tx, table, "id", &texts(&old, "id")?).await?;
            }
            Ok(End::Commit(purged))
        })?;
        if let Some(days) = kept.audit_days {
            purged += self.trim_audit(cutoff(now, days)).await?;
        }
        Ok(purged)
    }

    /// One transaction. Returns how many messages are gone.
    async fn purge_messages(&self, ended: Timestamp) -> Result<u64, Fault> {
        let sql = format!(
            "SELECT m.id, m.submission_id, m.payload_id, m.recipient_count FROM messages m WHERE {HISTORY}
             ORDER BY m.finished_at, m.id LIMIT ?"
        );
        let mut tx = self.db.read().await?;
        let mut old = tx.rows(sql, &args![ended, MESSAGES]).await?;
        drop(tx);
        let mut recipients = 0;
        let mut fitting = 0;
        for row in &old {
            recipients += row.number::<u64>("recipient_count")?;
            if fitting > 0 && recipients > RECIPIENTS {
                break;
            }
            fitting += 1;
        }
        old.truncate(fitting);
        if old.is_empty() {
            return Ok(0);
        }
        let messages = texts(&old, "id")?;
        let submissions = texts(&old, "submission_id")?;
        let payloads = texts(&old, "payload_id")?;
        transact!(self.db, |tx| {
            // A replay locks the body too. Whoever comes second sees what the first one did: either the new
            // message needs the body, or there is nothing left to replay.
            let list = |keys: &[String]| marks(keys.len());
            let of = |keys: &'_ [String]| keys.iter().cloned().map(Arg::from).collect::<Vec<_>>();
            let lock = format!(
                "UPDATE payloads SET created_at = created_at WHERE id IN ({})",
                list(&payloads)
            );
            tx.execute(lock, &of(&payloads)).await?;
            let own = |table: &str| {
                format!(
                    "SELECT id FROM {table} WHERE message_id IN ({})",
                    list(&messages)
                )
            };
            let attempts = tx.rows(own("attempts"), &of(&messages)).await?;
            let attempts = texts(&attempts, "id")?;
            let recipients = tx.rows(own("recipients"), &of(&messages)).await?;
            let recipients = texts(&recipients, "id")?;
            for (table, column, keys) in [
                ("attempt_recipients", "attempt_id", &attempts),
                ("quota_reservations", "attempt_id", &attempts),
                ("message_events", "message_id", &messages),
                ("recipient_events", "recipient_id", &recipients),
                ("message_authors", "message_id", &messages),
                ("attempts", "id", &attempts),
                ("recipients", "id", &recipients),
                ("jobs", "message_id", &messages),
            ] {
                delete(tx, table, column, keys).await?;
            }
            let gone = delete(tx, "messages", "id", &messages).await?;
            // A replay shares the body with its original.
            for (table, column, keys) in [
                ("submissions", "submission_id", &submissions),
                ("payloads", "payload_id", &payloads),
            ] {
                let sql = format!(
                    "DELETE FROM {table} WHERE id IN ({}) AND NOT EXISTS (
                       SELECT 1 FROM messages m WHERE m.{column} = {table}.id)",
                    list(keys)
                );
                tx.execute(sql, &of(keys)).await?;
            }
            Ok(End::Commit(gone))
        })
    }
}
