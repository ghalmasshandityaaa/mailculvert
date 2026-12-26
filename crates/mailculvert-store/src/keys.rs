//! What the keyring and the spool have to know about the database before they create or delete anything.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use mailculvert_app::ports::StoreError;
use mailculvert_domain::id::PayloadId;

use crate::{
    Store,
    catalog::Catalog,
    db::Db,
    dialect::{Arg, marks},
    error::Fault,
};

/// Whose value it is, which is part of what the value is sealed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Owner {
    Instance,
    /// Empty for a row that belongs to the instance.
    Workspace,
    Project,
    /// The project of the message in `message_id`.
    Message,
}

/// Every encrypted column but those of `payloads`, whose key version has a column of its own. The row is
/// named by `id`.
pub(crate) const SEALED: [(&str, &str, Owner); 24] = [
    ("storage_role", "peer_enc", Owner::Instance),
    ("storage_moves", "source_enc", Owner::Instance),
    ("storage_moves", "target_enc", Owner::Instance),
    ("users", "totp_secret_enc", Owner::Instance),
    ("identity_providers", "client_secret_enc", Owner::Instance),
    ("accounts", "secret_enc", Owner::Workspace),
    ("accounts", "events_path_enc", Owner::Workspace),
    ("saved_filters", "filter_enc", Owner::Instance),
    ("metrics_databases", "address_enc", Owner::Instance),
    ("messages", "envelope_enc", Owner::Project),
    ("recipients", "address_enc", Owner::Message),
    ("recipient_events", "address_enc", Owner::Instance),
    ("suppressions", "address_enc", Owner::Workspace),
    ("sources", "secret_enc", Owner::Project),
    ("outcome_targets", "destination_enc", Owner::Project),
    ("outcome_targets", "code_enc", Owner::Project),
    ("alert_settings", "document_enc", Owner::Instance),
    ("alert_channel_secrets", "secret_enc", Owner::Instance),
    ("alert_deliveries", "address_enc", Owner::Instance),
    ("alert_hours", "address_enc", Owner::Instance),
    ("managed_certificate", "account_enc", Owner::Instance),
    ("managed_certificate", "order_enc", Owner::Instance),
    ("managed_certificate", "certificate_enc", Owner::Instance),
    ("acme_challenges", "answer_enc", Owner::Instance),
];
/// Tables whose rows depend on a key through a verifier or a MAC alone.
const VERIFIERS: [&str; 8] = [
    "setup_codes",
    "sessions",
    "credentials",
    "audit_entries",
    "recovery_codes",
    "invitations",
    "service_account_tokens",
    "admin_recoveries",
];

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
        Ok(self.load_key_usage(None).await?)
    }

    /// Encrypted values of one key version, for `KeyUnused::attest`. Audit entries do not count.
    pub async fn key_references(&self, version: u32) -> Result<u64, StoreError> {
        Ok(self.count_references(version).await?)
    }

    // shortcut: reads every encrypted value, a few seconds per million messages; give the tables an indexed
    // key_version column when starting takes too long.
    pub(crate) async fn load_key_usage(
        &self,
        catalog: Option<&Catalog>,
    ) -> Result<KeyUsage, Fault> {
        // An older schema lacks some of them.
        let exists = |table: &str, column: Option<&str>| {
            let mut tables = catalog.into_iter().flat_map(|catalog| &catalog.tables);
            let found = tables.find(|found| found.name == table);
            let has = |name| found.is_some_and(|t| t.columns.iter().any(|c| c.name == name));
            catalog.is_none() || column.map_or(found.is_some(), has)
        };
        let sealed = SEALED.into_iter();
        let sealed = sealed.filter(|(table, column, _)| exists(table, Some(column)));
        let sealed: Vec<_> = sealed.collect();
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
        for (table, column, _) in &sealed {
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
                     SELECT key_version FROM audit_head WHERE key_version IS NOT NULL UNION
                     SELECT key_version FROM audit_start WHERE key_version IS NOT NULL";
        for row in tx.rows(audit, &[]).await? {
            usage.audit.push(row.number("key_version")?);
        }
        usage.audit.sort_unstable();
        let sealed = sealed
            .iter()
            .map(|(table, column, _)| format!("{table} WHERE {column} IS NOT NULL"));
        let others = VERIFIERS
            .iter()
            .filter(|table| exists(table, None))
            .chain(&["payloads WHERE deleted_at IS NULL"]);
        for source in sealed.chain(others.map(|table| (*table).to_owned())) {
            let sql = format!("SELECT COUNT(*) AS n FROM {source}");
            for row in tx.rows(sql, &[]).await? {
                usage.rows += row.number::<u64>("n")?;
            }
        }
        Ok(usage)
    }

    /// Encrypted values by key version.
    pub(crate) async fn values_by_key(&self) -> Result<BTreeMap<u32, u64>, Fault> {
        let mut tx = self.read().await?;
        let mut found = BTreeMap::new();
        for (table, column, _) in SEALED {
            let sql = format!(
                "SELECT version, COUNT(*) AS n FROM (SELECT SUBSTR({column}, 2, 4) AS version FROM {table}
                 WHERE {column} IS NOT NULL) q GROUP BY version"
            );
            for row in tx.rows(sql, &[]).await? {
                let version = row.bytes("version")?.try_into();
                let version = version.map_err(|_| Fault::corrupt(column))?;
                *found.entry(u32::from_be_bytes(version)).or_default() += row.number::<u64>("n")?;
            }
        }
        let sql = "SELECT key_version, COUNT(*) AS n FROM payloads WHERE deleted_at IS NULL GROUP BY key_version";
        for row in tx.rows(sql, &[]).await? {
            *found.entry(row.number("key_version")?).or_default() += row.number::<u64>("n")?;
        }
        Ok(found)
    }

    async fn count_references(&self, version: u32) -> Result<u64, Fault> {
        let mut tx = self.read().await?;
        let mut count = 0;
        let bytes = version.to_be_bytes();
        let sealed = SEALED.map(|(table, column, _)| {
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
                // After a move the bodies are in the database. Their files still belong to the old one, which
                // is kept until somebody deletes it.
                let sql = format!(
                    "SELECT id FROM payloads WHERE id IN ({}) AND deleted_at IS NULL
                       AND (location = 'spool' OR EXISTS (SELECT 1 FROM storage_moves
                         WHERE state = 'done' AND source_deleted_at IS NULL))",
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
