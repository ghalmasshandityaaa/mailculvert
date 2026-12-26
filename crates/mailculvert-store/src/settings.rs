//! Settings and their versions. Whoever deletes something by its age reads the retention here, in the database,
//! and not what its own process knows: another gateway may have changed it a moment ago.

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    ports::StoreError,
    settings::{Effect, EffectKind, NewSettings, SettingsStore, StoredSettings},
};
use mailculvert_domain::{
    settings::{Settings, cutoff},
    time::Timestamp,
};

use crate::{
    Store,
    admin::json,
    audit::audited,
    db::End,
    dialect::{Arg, Dialect, Row, Tx, args},
    error::Fault,
    history::{BODIES, HISTORY, SIGN_INS, before, removable_entries},
    probe::largest_value,
};

const VERSIONS: &str =
    "SELECT version, document, reason, created_by, created_at FROM setting_versions";

fn stored(row: &Row) -> Result<StoredSettings, Fault> {
    Ok(StoredSettings {
        version: row.int("version")?,
        settings: row.json("document")?,
        changed_by: Some(row.text("created_by")?.to_owned()),
        changed_at: Some(row.time("created_at")?),
        reason: Some(row.text("reason")?.to_owned()),
    })
}

pub(crate) async fn current(tx: &mut Tx) -> Result<StoredSettings, Fault> {
    let sql = format!("{VERSIONS} ORDER BY version DESC LIMIT 1");
    let row = tx.row(sql, &[]).await?;
    row.as_ref()
        .map_or_else(|| Ok(StoredSettings::default()), stored)
}

/// Also for an import, which does more in the same transaction.
pub(crate) async fn save(tx: &mut Tx, new: &NewSettings) -> Result<StoredSettings, Fault> {
    // Nobody comes in between: every change of settings holds the lock on the audit chain.
    if current(tx).await?.version != new.based_on {
        return Err(Fault::Stale);
    }
    let version = new.based_on + 1;
    tx.execute(
        "INSERT INTO setting_versions (version, document, reason, created_by, created_at)
         VALUES (?, ?, ?, ?, ?)",
        &args![
            version,
            json(&new.settings)?,
            new.reason.as_str(),
            &new.changed_by,
            new.now
        ],
    )
    .await?;
    Ok(StoredSettings {
        version,
        settings: new.settings.clone(),
        changed_by: Some(new.changed_by.clone()),
        changed_at: Some(new.now),
        reason: Some(new.reason.as_str().to_owned()),
    })
}

async fn count(tx: &mut Tx, from: String, arguments: &[Arg<'_>]) -> Result<u64, Fault> {
    let row = tx.row(format!("SELECT COUNT(*) AS n FROM {from}"), arguments);
    row.await?.ok_or(Fault::corrupt("count"))?.number("n")
}

impl Store {
    async fn count_effects(&self, new: &Settings, now: Timestamp) -> Result<Vec<Effect>, Fault> {
        let mut tx = self.db.read().await?;
        let tx = &mut tx;
        let kept = &new.retention;
        let (bodies, history) = (cutoff(now, kept.body_days), cutoff(now, kept.history_days));
        let quarantine = args![cutoff(now, kept.quarantine_days)];
        let sign_ins = args![before(cutoff(now, kept.sign_in_days))];
        let entries = match kept.audit_days {
            Some(days) => removable_entries(tx, cutoff(now, days)).await?,
            None => 0,
        };
        let micros =
            |time: std::time::Duration| i64::try_from(time.as_micros()).unwrap_or(i64::MAX);
        let seen_after = |settings: &Settings| {
            now.as_micros()
                .saturating_sub(micros(settings.dashboard.idle()))
        };
        let idle = args![
            now,
            seen_after(&current(tx).await?.settings),
            seen_after(new)
        ];
        let sessions = "sessions WHERE revoked_at IS NULL AND expires_at > ? AND last_seen_at > ?
                        AND last_seen_at <= ?";
        let effects = [
            (
                EffectKind::BodiesDeleted,
                count(
                    tx,
                    format!("payloads p WHERE {BODIES}"),
                    &args![bodies, bodies],
                )
                .await?,
            ),
            (
                EffectKind::MessagesDeleted,
                count(tx, format!("messages m WHERE {HISTORY}"), &args![history]).await?,
            ),
            (
                EffectKind::QuarantineDeleted,
                count(
                    tx,
                    "source_quarantine WHERE at <= ?".to_owned(),
                    &quarantine,
                )
                .await?,
            ),
            (
                EffectKind::SignInsDeleted,
                count(tx, format!("login_events WHERE {SIGN_INS}"), &sign_ins).await?,
            ),
            (EffectKind::AuditEntriesDeleted, entries),
            (
                EffectKind::SessionsEnded,
                count(tx, sessions.to_owned(), &idle).await?,
            ),
        ];
        let effects = effects.into_iter().filter(|(_, count)| *count > 0);
        Ok(effects
            .map(|(kind, count)| Effect { kind, count })
            .collect())
    }
}

impl SettingsStore for Store {
    fn settings(&self) -> Reading<'_, StoredSettings> {
        Box::pin(async {
            let load = async { current(&mut self.db.read().await?).await };
            Ok(load.await?)
        })
    }

    fn settings_version(&self, version: i64) -> Reading<'_, Option<StoredSettings>> {
        Box::pin(async move {
            if version == 0 {
                return Ok(Some(StoredSettings::default()));
            }
            let load = async {
                let sql = format!("{VERSIONS} WHERE version = ?");
                let row = self.db.read().await?.row(sql, &args![version]).await?;
                row.as_ref().map(stored).transpose()
            };
            Ok(load.await?)
        })
    }

    fn settings_versions(
        &self,
        before: Option<i64>,
        limit: u32,
    ) -> Reading<'_, Vec<StoredSettings>> {
        Box::pin(async move {
            let load = async {
                let sql = format!("{VERSIONS} WHERE version < ? ORDER BY version DESC LIMIT ?");
                let arguments = args![before.unwrap_or(i64::MAX), i64::from(limit)];
                let rows = self.db.read().await?.rows(sql, &arguments).await?;
                rows.iter().map(stored).collect::<Result<_, Fault>>()
            };
            Ok(load.await?)
        })
    }

    fn save_settings(&self, new: NewSettings, audit: AuditEntry) -> Changing<'_, StoredSettings> {
        Box::pin(async move {
            let saved = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(save(tx, &new).await?)
            });
            Ok(saved?)
        })
    }

    fn effects<'a>(&'a self, settings: &'a Settings, now: Timestamp) -> Reading<'a, Vec<Effect>> {
        Box::pin(async move { Ok(self.count_effects(settings, now).await?) })
    }

    fn takes_body_of(&self, bytes: u64) -> Reading<'_, bool> {
        Box::pin(async move {
            if self.db.dialect() != Dialect::MySql {
                return Ok(true);
            }
            let mut tx = self.db.read().await.map_err(StoreError::from)?;
            // As the check of a storage move: the body travels with a few other values.
            Ok(largest_value(&mut tx, bytes + 128 * 1024).await.is_ok())
        })
    }
}
