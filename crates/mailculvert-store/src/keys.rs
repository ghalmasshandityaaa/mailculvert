//! What the keyring and the spool have to know about the database before they create or delete anything.

use std::collections::{BTreeSet, HashSet};

use mailculvert_app::ports::StoreError;
use mailculvert_domain::id::PayloadId;

use crate::{
    Store,
    db::Db,
    dialect::{Arg, marks},
    error::Fault,
};

/// Every encrypted column but those of `payloads`, whose key version has a column of its own.
pub(crate) const SEALED: [(&str, &str); 5] = [
    ("users", "totp_secret_enc"),
    ("accounts", "secret_enc"),
    ("messages", "envelope_enc"),
    ("recipients", "address_enc"),
    ("suppressions", "address_enc"),
];
/// Tables whose rows depend on a key through a verifier or a MAC alone.
const VERIFIERS: [&str; 4] = ["setup_codes", "sessions", "credentials", "audit_entries"];

/// Which master keys the database depends on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyUsage {
    /// Versions of bodies and encrypted columns, ascending.
    pub data: Vec<u32>,
    /// Versions of audit entries, ascending.
    pub audit: Vec<u32>,
    /// Rows that need any key: encrypted values, keyed hashes and verifiers. Zero in a new database.
    pub rows: u64,
}

impl Db {
    /// For opening or creating the keyring. The database must be migrated.
    pub async fn key_usage(&self) -> Result<KeyUsage, StoreError> {
        Ok(self.load_key_usage().await?)
    }

    /// Encrypted values of one key version, for `KeyUnused::attest`. Audit entries do not count.
    pub async fn key_references(&self, version: u32) -> Result<u64, StoreError> {
        Ok(self.count_references(version).await?)
    }

    // shortcut: reads every encrypted value, a few seconds per million messages; give the tables an indexed
    // key_version column when starting takes too long.
    async fn load_key_usage(&self) -> Result<KeyUsage, Fault> {
        let mut tx = self.read().await?;
        let mut usage = KeyUsage::default();
        let mut data = BTreeSet::new();
        for row in tx
            .rows(
                "SELECT DISTINCT key_version FROM payloads WHERE deleted_at IS NULL",
                &[],
            )
            .await?
        {
            data.insert(row.number("key_version")?);
        }
        for (table, column) in SEALED {
            // Bytes 2 to 5 of a sealed value.
            let sql = format!(
                "SELECT DISTINCT SUBSTR({column}, 2, 4) AS version FROM {table} WHERE {column} IS NOT NULL"
            );
            for row in tx.rows(sql, &[]).await? {
                let version = row.bytes("version")?;
                let version = version.try_into().map_err(|_| Fault::corrupt(column))?;
                data.insert(u32::from_be_bytes(version));
            }
        }
        usage.data = data.into_iter().collect();
        let audit = "SELECT key_version FROM audit_entries UNION
                     SELECT key_version FROM audit_head WHERE key_version IS NOT NULL";
        for row in tx.rows(audit, &[]).await? {
            usage.audit.push(row.number("key_version")?);
        }
        usage.audit.sort_unstable();
        let sealed = SEALED.map(|(table, column)| format!("{table} WHERE {column} IS NOT NULL"));
        let others = VERIFIERS
            .iter()
            .chain(&["payloads WHERE deleted_at IS NULL"]);
        for source in sealed
            .into_iter()
            .chain(others.map(|table| (*table).to_owned()))
        {
            let sql = format!("SELECT COUNT(*) AS n FROM {source}");
            for row in tx.rows(sql, &[]).await? {
                usage.rows += row.number::<u64>("n")?;
            }
        }
        Ok(usage)
    }

    async fn count_references(&self, version: u32) -> Result<u64, Fault> {
        let mut tx = self.read().await?;
        let mut count = 0;
        let bytes = version.to_be_bytes();
        let sealed = SEALED.map(|(table, column)| {
            let sql = format!("SELECT COUNT(*) AS n FROM {table} WHERE SUBSTR({column}, 2, 4) = ?");
            (sql, Arg::from(&bytes[..]))
        });
        let payloads =
            "SELECT COUNT(*) AS n FROM payloads WHERE key_version = ? AND deleted_at IS NULL"
                .to_owned();
        let payloads = (payloads, Arg::from(i64::from(version)));
        for (sql, argument) in sealed.into_iter().chain([payloads]) {
            for row in tx.rows(sql, &[argument]).await? {
                count += row.number::<u64>("n")?;
            }
        }
        Ok(count)
    }
}

impl Store {
    /// Those of the given IDs whose body is still needed.
    pub async fn referenced_payloads(
        &self,
        ids: Vec<PayloadId>,
    ) -> Result<HashSet<PayloadId>, StoreError> {
        let load = async {
            let mut tx = self.db.read().await?;
            let mut found = HashSet::with_capacity(ids.len());
            for chunk in ids.chunks(500) {
                let sql = format!(
                    "SELECT id FROM payloads WHERE id IN ({}) AND deleted_at IS NULL",
                    marks(chunk.len())
                );
                let chunk: Vec<Arg<'_>> = chunk.iter().map(|id| Arg::from(*id)).collect();
                for row in tx.rows(sql, &chunk).await? {
                    found.insert(row.parse("id")?);
                }
            }
            Ok::<_, Fault>(found)
        };
        Ok(load.await?)
    }
}
