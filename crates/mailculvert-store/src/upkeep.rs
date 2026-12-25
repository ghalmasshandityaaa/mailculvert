//! Removal of rows whose time is over.

use mailculvert_app::ports::StoreError;
use mailculvert_domain::time::Timestamp;

use crate::{
    Store,
    db::{End, transact},
    dialect::{Arg, args, marks},
    error::Fault,
};

impl Store {
    /// Deletes up to `limit` idempotency records, sessions and setup codes each that have expired, and
    /// returns how many. Call it again while that is more than zero.
    pub async fn purge_expired(&self, now: Timestamp, limit: u32) -> Result<u64, StoreError> {
        let limit = i64::from(limit);
        let purged = transact!(self.db, |tx| {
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
            for table in ["sessions", "setup_codes"] {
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
            Ok(End::Commit(purged))
        });
        Ok(purged?)
    }
}
