//! The set of inputs, and what connectors record besides the messages themselves. The receipt of a message is
//! written with it, in [`crate::accept`].

use std::{collections::BTreeMap, num::NonZeroU32, time::Duration};

use mailculvert_app::{
    admin::{Changing, Reading, SecretSettings},
    identity::AuditEntry,
    sources::{
        InputSet, InputSetChange, QuarantineStore, Quarantined, QuarantinedMessage, SourceJournal,
        SourceRecord, SourceStore, StoredSecrets,
    },
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::{EventId, SourceId},
    permission::Scope,
    rules::Name,
    settings::cutoff,
    submission::{SourcePosition, TenantScope},
    time::Timestamp,
};

use crate::{
    Store,
    accept::contended,
    admin::json,
    audit::audited,
    cipher::DAMAGED,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    dispatch::tenant,
    error::Fault,
    hex,
    scope::Place,
    settings, sha256, signed,
    tenancy::{CLOSED, takes_mail},
};

/// Another instance may work with the old set for some seconds, or longer while it cannot reach the
/// database. Without the database it accepts nothing either.
const REMOVED_FOR: Duration = Duration::from_secs(24 * 3600);
const QUARANTINE: Place = Place {
    workspace: "q.workspace_id",
    project: "q.project_id",
    environment: "q.environment",
    resource: |_| Some("q.source_id = ?"),
};

fn before(now: Timestamp, period: Duration) -> Timestamp {
    let period = i64::try_from(period.as_micros()).unwrap_or(i64::MAX);
    Timestamp::from_micros(now.as_micros().saturating_sub(period))
}

fn record(row: &Row) -> Result<SourceRecord, Fault> {
    let rate = row.opt_int("rate_per_second")?;
    let rate = rate.map(|rate| u32::try_from(rate).ok().and_then(NonZeroU32::new));
    Ok(SourceRecord {
        id: row.parse("id")?,
        tenant: tenant(row)?,
        kind: row.text("kind")?.to_owned(),
        name: Name::try_from(row.text("name")?.to_owned())
            .map_err(|_| Fault::corrupt("source name"))?,
        settings: row.json("settings")?,
        secrets_set: row.json("secret_names")?,
        senders: row.json("senders")?,
        null_sender: row.flag("null_sender")?,
        classes: row.json("classes")?,
        max_size: row.number("max_size")?,
        max_recipients: row.number("max_recipients")?,
        concurrency: row.number("concurrency")?,
        prefetch: row.number("prefetch")?,
        rate_per_second: match rate {
            Some(None) => return Err(Fault::corrupt("rate_per_second")),
            Some(rate) => rate,
            None => None,
        },
        enabled: row.flag("enabled")?,
        paused: row.flag("paused")? || row.flag("archived")?,
        version: row.int("version")?,
    })
}

/// A source of an archived project is shown as paused. Whoever archives or restores one raises the version of
/// the set, so that this never gets stored: [`Store::replace_inputs`] writes none in an archived project.
async fn load(tx: &mut Tx) -> Result<InputSet, Fault> {
    let sql = "SELECT version, smtp, rest FROM input_set WHERE id = 1";
    let set = tx.row(sql, &[]).await?.ok_or(Fault::corrupt("input_set"))?;
    let sources =
        "SELECT s.*, CAST(CASE WHEN p.archived_at IS NULL AND w.archived_at IS NULL THEN 0 ELSE 1 END AS {INT})
                     AS archived
                   FROM sources s JOIN projects p ON p.id = s.project_id JOIN workspaces w ON w.id = p.workspace_id
                   WHERE s.removed_at IS NULL ORDER BY s.id";
    let sources = tx.rows(sources, &[]).await?;
    Ok(InputSet {
        version: set.int("version")?,
        smtp: set.flag("smtp")?,
        rest: set.flag("rest")?,
        sources: sources.iter().map(record).collect::<Result<_, _>>()?,
    })
}

const fn secret_context(id: &SourceId, tenant: TenantScope) -> FieldContext<'_> {
    FieldContext {
        table: "sources",
        column: "secret_enc",
        row: id,
        tenant: Tenant::Project(tenant.workspace, tenant.project),
    }
}

async fn write(tx: &mut Tx, source: &SourceRecord) -> Result<(), Fault> {
    let (settings, names) = (json(&source.settings)?, json(&source.secrets_set)?);
    let (senders, classes) = (json(&source.senders)?, json(&source.classes)?);
    let values = args![
        source.name.as_str(),
        &settings,
        &names,
        &senders,
        source.null_sender,
        &classes,
        signed(source.max_size)?,
        i64::from(source.max_recipients),
        i64::from(source.concurrency),
        i64::from(source.prefetch),
        source.rate_per_second.map(|rate| i64::from(rate.get())),
        source.enabled,
        source.paused,
        source.version,
        source.id,
    ];
    let update =
        "UPDATE sources SET name = ?, settings = ?, secret_names = ?, senders = ?, null_sender = ?,
                    classes = ?, max_size = ?, max_recipients = ?, concurrency = ?, prefetch = ?,
                    rate_per_second = ?, enabled = ?, paused = ?, version = ? WHERE id = ?";
    if tx.execute(update, &values).await? > 0 {
        return Ok(());
    }
    let mut values = values.to_vec();
    values.extend(args![
        source.tenant.workspace,
        source.tenant.project,
        source.tenant.environment.as_str(),
        source.kind.as_str(),
    ]);
    let insert = format!(
        "INSERT INTO sources (name, settings, secret_names, senders, null_sender, classes, max_size,
           max_recipients, concurrency, prefetch, rate_per_second, enabled, paused, version, id, workspace_id,
           project_id, environment, kind) VALUES ({})",
        marks(values.len())
    );
    tx.execute(insert, &values).await?;
    Ok(())
}

impl Store {
    fn seal_source(
        &self,
        source: &SourceRecord,
        secrets: &SecretSettings,
    ) -> Result<Option<Vec<u8>>, Fault> {
        if secrets.is_empty() {
            return Ok(None);
        }
        let fields: BTreeMap<&str, &str> = secrets
            .iter()
            .map(|(name, secret)| (*name, secret.expose().as_str()))
            .collect();
        let plain = Secret::new(serde_json::to_vec(&fields).map_err(|_| DAMAGED)?);
        let context = secret_context(&source.id, source.tenant);
        Ok(Some(self.keyring.seal_field(&context, plain.expose())?))
    }

    async fn replace_inputs(
        &self,
        change: &InputSetChange,
        audit: &[AuditEntry],
    ) -> Result<(), Fault> {
        let set = &change.set;
        let mut secrets = Vec::with_capacity(change.secrets.len());
        for (id, new) in &change.secrets {
            // Of a source that the same change removed again nothing is kept.
            if let Some(source) = set.source(*id) {
                secrets.push((*id, self.seal_source(source, new)?));
            }
        }
        audited!(self, audit, |tx| {
            let next =
                "UPDATE input_set SET version = ?, smtp = ?, rest = ? WHERE id = 1 AND version = ?";
            let values = args![set.version, set.smtp, set.rest, change.replaces];
            if tx.execute(next, &values).await? == 0 {
                return Err(Fault::Stale);
            }
            let old = load(tx).await?;
            for source in &old.sources {
                if set.source(source.id).is_none() {
                    // Whoever removes one is in the audit trail, with the time.
                    let now = audit.first().map(|entry| entry.at);
                    let now = now.ok_or(Fault::corrupt("audit entry"))?;
                    let remove = "UPDATE sources SET removed_at = ?, enabled = 0, settings = '{}', secret_enc = NULL,
                                    secret_names = '[]' WHERE id = ?";
                    tx.execute(remove, &args![now, source.id]).await?;
                }
            }
            for source in &set.sources {
                if old.source(source.id) != Some(source) {
                    if takes_mail(tx, source.tenant).await? != Some(true) {
                        return Err(Fault::Conflict(CLOSED));
                    }
                    write(tx, source).await?;
                }
            }
            for (id, sealed) in &secrets {
                let keep = "UPDATE sources SET secret_enc = ? WHERE id = ?";
                tx.execute(keep, &args![sealed.as_ref(), *id]).await?;
            }
            End::Commit(())
        })
    }

    async fn load_source_secrets(
        &self,
        id: SourceId,
        version: i64,
    ) -> Result<Option<StoredSecrets>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = "SELECT workspace_id, project_id, environment, secret_enc FROM sources
                   WHERE id = ? AND version = ? AND removed_at IS NULL";
        let Some(row) = tx.row(sql, &args![id, version]).await? else {
            return Ok(None);
        };
        let Some(sealed) = row.opt_bytes("secret_enc")? else {
            return Ok(Some(Vec::new()));
        };
        let context = secret_context(&id, tenant(&row)?);
        let plain = self.keyring.open_field(&context, sealed)?;
        let fields: BTreeMap<String, String> =
            serde_json::from_slice(plain.expose()).map_err(|_| DAMAGED)?;
        let fields = fields.into_iter();
        Ok(Some(
            fields
                .map(|(name, text)| (name, Secret::new(text)))
                .collect(),
        ))
    }

    async fn add_to_quarantine(&self, message: &Quarantined) -> Result<(), Fault> {
        let position = message.position.as_ref();
        let position = position.map(|position| hex(&sha256(position.as_str().as_bytes())));
        let place = message.tenant;
        transact!(self.db, |tx| {
            if let Some(position) = &position {
                let known =
                    "SELECT id FROM source_quarantine WHERE source_id = ? AND position_sha256 = ?";
                if tx
                    .row(known, &args![message.source, position])
                    .await?
                    .is_some()
                {
                    return Ok(End::Rollback(()));
                }
            }
            contended(
                tx.execute(
                    "INSERT INTO source_quarantine (id, source_id, workspace_id, project_id, environment,
                       position_sha256, code, reason, size_bytes, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    &args![
                        self.ids(message.at).event(),
                        message.source,
                        place.workspace,
                        place.project,
                        place.environment.as_str(),
                        position.as_deref(),
                        message.code.as_str(),
                        message.reason,
                        signed(message.size)?,
                        message.at,
                    ],
                )
                .await,
            )?;
            Ok(End::Commit(()))
        })
    }

    async fn load_quarantine(
        &self,
        scopes: &[Scope],
        source: Option<SourceId>,
        after: Option<EventId>,
        limit: u32,
    ) -> Result<Vec<QuarantinedMessage>, Fault> {
        let mut arguments = Vec::new();
        let mut condition = QUARANTINE.within(scopes, &mut arguments);
        if let Some(source) = source {
            condition += " AND q.source_id = ?";
            arguments.extend(args![source]);
        }
        if let Some(after) = after {
            condition += " AND q.id < ?";
            arguments.extend(args![after]);
        }
        arguments.push(i64::from(limit).into());
        // The identifiers sort by time.
        let sql = format!(
            "SELECT q.id, q.source_id, s.name, q.workspace_id, q.project_id, q.environment, q.code, q.reason,
               q.size_bytes, q.at FROM source_quarantine q JOIN sources s ON s.id = q.source_id
             WHERE {condition} ORDER BY q.id DESC LIMIT ?"
        );
        let rows = self.db.read().await?.rows(sql, &arguments).await?;
        rows.iter()
            .map(|row| {
                Ok(QuarantinedMessage {
                    id: row.parse("id")?,
                    source: row.parse("source_id")?,
                    source_name: row.text("name")?.to_owned(),
                    tenant: tenant(row)?,
                    code: row.parse("code")?,
                    reason: row.text("reason")?.to_owned(),
                    size: row.number("size_bytes")?,
                    at: row.time("at")?,
                })
            })
            .collect()
    }

    /// Old quarantine entries, and receipts of removed sources. The receipts of a source that exists all stay:
    /// it may have been paused for a year with a message that was accepted but not acknowledged.
    pub(crate) async fn purge_sources(&self, now: Timestamp, limit: i64) -> Result<u64, Fault> {
        let mut tx = self.db.read().await?;
        let kept = settings::current(&mut tx).await?.settings.retention;
        drop(tx);
        transact!(self.db, |tx| {
            let old = "SELECT id FROM source_quarantine WHERE at <= ? ORDER BY at LIMIT ?";
            let old = tx
                .rows(old, &args![cutoff(now, kept.quarantine_days), limit])
                .await?;
            let mut purged = 0;
            for chunk in old.chunks(500) {
                let ids = chunk.iter().map(|row| Ok(Arg::from(row.text("id")?)));
                let ids = ids.collect::<Result<Vec<_>, Fault>>()?;
                let sql = format!(
                    "DELETE FROM source_quarantine WHERE id IN ({})",
                    marks(ids.len())
                );
                purged += tx.execute(sql, &ids).await?;
            }
            let removed = "SELECT id FROM sources WHERE removed_at <= ?";
            for source in tx.rows(removed, &args![before(now, REMOVED_FOR)]).await? {
                let source = source.text("id")?;
                let old = "SELECT position_sha256 FROM source_receipts WHERE source_id = ? LIMIT ?";
                for chunk in tx.rows(old, &args![source, limit]).await?.chunks(500) {
                    let mut arguments = args![source].to_vec();
                    for row in chunk {
                        arguments.push(row.text("position_sha256")?.into());
                    }
                    let sql = format!(
                        "DELETE FROM source_receipts WHERE source_id = ? AND position_sha256 IN ({})",
                        marks(chunk.len())
                    );
                    purged += tx.execute(sql, &arguments).await?;
                }
            }
            Ok(End::Commit(purged))
        })
    }
}

impl SourceStore for Store {
    fn inputs(&self) -> Reading<'_, InputSet> {
        Box::pin(async {
            let load = async { load(&mut self.db.read().await?).await };
            Ok(load.await?)
        })
    }

    fn save_inputs(&self, change: InputSetChange, audit: Vec<AuditEntry>) -> Changing<'_, ()> {
        Box::pin(async move { Ok(self.replace_inputs(&change, &audit).await?) })
    }

    fn source_secrets(&self, id: SourceId, version: i64) -> Reading<'_, Option<StoredSecrets>> {
        Box::pin(async move { Ok(self.load_source_secrets(id, version).await?) })
    }
}

impl SourceJournal for Store {
    fn is_accepted<'a>(
        &'a self,
        source: SourceId,
        position: &'a SourcePosition,
    ) -> Reading<'a, bool> {
        Box::pin(async move {
            let load = async {
                let sql = "SELECT submission_id FROM source_receipts
                           WHERE source_id = ? AND position_sha256 = ? AND submission_id IS NOT NULL";
                let position = hex(&sha256(position.as_str().as_bytes()));
                let mut tx = self.db.read().await?;
                Ok::<_, Fault>(tx.row(sql, &args![source, position]).await?.is_some())
            };
            Ok(load.await?)
        })
    }

    fn quarantine(&self, message: Quarantined) -> Reading<'_, ()> {
        Box::pin(async move { Ok(self.add_to_quarantine(&message).await?) })
    }
}

impl QuarantineStore for Store {
    fn quarantined<'a>(
        &'a self,
        scopes: &'a [Scope],
        source: Option<SourceId>,
        after: Option<EventId>,
        limit: u32,
    ) -> Reading<'a, Vec<QuarantinedMessage>> {
        Box::pin(async move { Ok(self.load_quarantine(scopes, source, after, limit).await?) })
    }
}
