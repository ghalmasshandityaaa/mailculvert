//! Removal of rows whose time is over.

use mailculvert_app::{operate::PAYLOAD_RETENTION, ports::StoreError};
use mailculvert_domain::time::Timestamp;

use crate::{
    Store,
    db::{End, transact},
    dialect::{Arg, args, marks},
    error::Fault,
};

impl Store {
    /// Deletes up to `limit` idempotency records, sessions, codes, invitations and used challenges
    /// each that have expired, and as many bodies whose retention is over. Provider events that wait for an attempt lose the address after
    /// a day. Goes on with the cancellation of mail in archived projects that was interrupted. Returns how
    /// many; call it again while that is more than zero.
    pub async fn purge_expired(&self, now: Timestamp, limit: u32) -> Result<u64, StoreError> {
        let limit = i64::from(limit);
        let purged: Result<u64, Fault> = transact!(self.db, |tx| {
            let mut purged = 0;
            // MySQL has no LIMIT for a DELETE that the others know too, so the keys are read first.
            let keys = tx
                .rows(
                    "SELECT project_id, environment, credential_kind, key_sha256 FROM idempotency_records
                     WHERE expires_at <= ? ORDER BY expires_at LIMIT ?",
                    &args![now, limit],
                )
                .await?;
            for key in &keys {
                purged += tx
                    .execute(
                        "DELETE FROM idempotency_records
                         WHERE project_id = ? AND environment = ? AND credential_kind = ? AND key_sha256 = ?
                           AND expires_at <= ?",
                        &args![
                            key.text("project_id")?,
                            key.text("environment")?,
                            key.text("credential_kind")?,
                            key.text("key_sha256")?,
                            now,
                        ],
                    )
                    .await?;
            }
            for table in [
                "sessions",
                "setup_codes",
                "used_challenges",
                "invitations",
                "admin_recoveries",
            ] {
                let sql = format!(
                    "SELECT id FROM {table} WHERE expires_at <= ? ORDER BY expires_at LIMIT ?"
                );
                let rows = tx.rows(sql, &args![now, limit]).await?;
                for chunk in rows.chunks(500) {
                    let ids = chunk.iter().map(|row| Ok(Arg::from(row.text("id")?)));
                    let ids = ids.collect::<Result<Vec<_>, Fault>>()?;
                    let sql = format!("DELETE FROM {table} WHERE id IN ({})", marks(ids.len()));
                    purged += tx.execute(sql, &ids).await?;
                }
            }
            let waiting = "SELECT id FROM recipient_events WHERE waiting_until <= ? ORDER BY waiting_until LIMIT ?";
            for row in tx.rows(waiting, &args![now, limit]).await? {
                let over = "UPDATE recipient_events SET address_enc = NULL, waiting_until = NULL
                            WHERE id = ? AND waiting_until IS NOT NULL";
                purged += tx.execute(over, &args![row.text("id")?]).await?;
            }
            Ok(End::Commit(purged))
        });
        Ok(purged?
            + self.purge_payloads(now, limit).await?
            + self.purge_sources(now, limit).await?
            + self.cancel_waiting(now, limit).await?)
    }

    /// Removes bodies [`PAYLOAD_RETENTION`] after the last message that uses them has ended, with their
    /// keys. A spooled file goes later, with the orphans. The row stays, for the messages that name it.
    async fn purge_payloads(&self, now: Timestamp, limit: i64) -> Result<u64, Fault> {
        let retention = i64::try_from(PAYLOAD_RETENTION.as_micros()).unwrap_or(i64::MAX);
        let ended = Timestamp::from_micros(now.as_micros().saturating_sub(retention));
        let in_use = "EXISTS (SELECT 1 FROM messages m WHERE m.payload_id = p.id
                        AND (m.finished_at IS NULL OR m.finished_at > ?))";
        let sql = format!(
            "SELECT p.id FROM payloads p WHERE p.deleted_at IS NULL AND p.created_at <= ? AND NOT {in_use}
             ORDER BY p.created_at LIMIT ?"
        );
        let mut tx = self.db.read().await?;
        let rows = tx.rows(sql, &args![ended, ended, limit]).await?;
        drop(tx);
        let mut purged = 0;
        for row in &rows {
            let id = row.text("id")?;
            // A replay locks the row too. Whoever comes second sees what the first one did.
            purged += transact!(self.db, |tx| {
                let lock = "UPDATE payloads SET created_at = created_at WHERE id = ? AND deleted_at IS NULL";
                if tx.execute(lock, &args![id]).await? == 0 {
                    return Ok(End::Rollback(0));
                }
                let used = format!("SELECT p.id FROM payloads p WHERE p.id = ? AND {in_use}");
                if tx.row(used, &args![id, ended]).await?.is_some() {
                    return Ok(End::Rollback(0));
                }
                tx.execute(
                    "UPDATE payloads SET deleted_at = ?, body_enc = NULL, data_key_enc = ? WHERE id = ?",
                    &args![now, &[][..], id],
                )
                .await?;
                Ok(End::Commit(1))
            })?;
        }
        Ok(purged)
    }
}
