//! What the overview, the audit trail and the setup for provider events need.

use std::time::Duration;

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    insight::{
        AccountTrouble, ChainCheck, EventPath, EventSettings, InsightStore, OverviewPeriod,
        SavedFilter, StoredReport, TrailEntry, TrailFilter,
    },
    ports::StoreError,
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::{AccountId, AttemptId, SavedFilterId, UserId, WorkspaceId},
    permission::Scope,
    state::MessageState,
    time::Timestamp,
};
use serde_json::Value;

use crate::{
    AuditCheck, Store,
    admin::{ACCOUNT, json},
    audit::audited,
    cipher::DAMAGED,
    db::{End, transact},
    dialect::{Arg, Row, args, marks},
    error::Fault,
    hex,
    read::MESSAGE,
    scope::Place,
    signed,
};

const TRAIL: Place = Place {
    workspace: "e.workspace_id",
    project: "e.project_id",
    environment: "NULL",
    resource: |_| None,
};
const MAX_FILTERS: u64 = 50;
/// The time of the last event is not worth a write for each of them.
const NOTE_EVERY: Duration = Duration::from_secs(10);

const fn path_context(id: &AccountId, workspace: Option<WorkspaceId>) -> FieldContext<'_> {
    FieldContext {
        table: "accounts",
        column: "events_path_enc",
        row: id,
        tenant: match workspace {
            Some(workspace) => Tenant::Workspace(workspace),
            None => Tenant::Instance,
        },
    }
}

pub(crate) const fn filter_context(id: &SavedFilterId) -> FieldContext<'_> {
    FieldContext {
        table: "saved_filters",
        column: "filter_enc",
        row: id,
        tenant: Tenant::Instance,
    }
}

fn text(plain: &Secret<Vec<u8>>) -> Result<Secret<String>, Fault> {
    let text = std::str::from_utf8(plain.expose()).map_err(|_| DAMAGED)?;
    Ok(Secret::new(text.to_owned()))
}

fn entry(row: &Row) -> Result<TrailEntry, Fault> {
    let owned = |column| row.opt_text(column).map(|text| text.map(str::to_owned));
    // One that was forged may hold anything, and must still be shown.
    let value = |column| {
        let text = row.opt_text(column)?;
        Ok::<_, Fault>(text.map(|text| {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
        }))
    };
    Ok(TrailEntry {
        seq: row.int("seq")?,
        id: row.text("id")?.to_owned(),
        at: row.time("at")?,
        actor_kind: row.text("actor_kind")?.to_owned(),
        actor_id: row.text("actor_id")?.to_owned(),
        workspace_id: owned("workspace_id")?,
        project_id: owned("project_id")?,
        action: row.text("action")?.to_owned(),
        resource: row.text("resource")?.to_owned(),
        before: value("before_value")?,
        after: value("after_value")?,
        source: owned("source_ip")?,
        request_id: owned("request_id")?,
    })
}

fn owner_key(workspace: Option<WorkspaceId>) -> String {
    workspace.map(|id| id.to_string()).unwrap_or_default()
}

impl Store {
    pub(crate) fn new_event_path(
        &self,
        id: &AccountId,
        workspace: Option<WorkspaceId>,
    ) -> Result<Vec<u8>, Fault> {
        let mut bytes = [0; 20];
        self.entropy.fill(&mut bytes);
        self.seal_path(id, workspace, &Secret::new(hex(&bytes)))
    }

    fn seal_path(
        &self,
        id: &AccountId,
        workspace: Option<WorkspaceId>,
        path: &Secret<String>,
    ) -> Result<Vec<u8>, Fault> {
        let context = path_context(id, workspace);
        Ok(self
            .keyring
            .seal_field(&context, path.expose().as_bytes())?)
    }

    async fn load_event_path(&self, id: AccountId) -> Result<Option<EventPath>, Fault> {
        let sql = "SELECT workspace_id, version, events_path_enc FROM accounts WHERE id = ?";
        let row = self.db.read().await?.row(sql, &args![id]).await?;
        let Some(row) = row else { return Ok(None) };
        let Some(sealed) = row.opt_bytes("events_path_enc")? else {
            return Ok(None);
        };
        let context = path_context(&id, row.opt_parse("workspace_id")?);
        Ok(Some(EventPath {
            version: row.int("version")?,
            secret: text(&self.keyring.open_field(&context, sealed)?)?,
        }))
    }

    async fn change_events(
        &self,
        (scope, id, version): (Scope, AccountId, i64),
        change: &EventSettings,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let lock = "UPDATE accounts SET version = version WHERE id = ?";
            tx.execute(lock, &args![id]).await?;
            let mut arguments = args![id].to_vec();
            let within = ACCOUNT.within(&[scope], &mut arguments);
            let sql = format!(
                "SELECT a.workspace_id, a.version, a.settings, a.secret_enc FROM accounts a
                 WHERE a.id = ? AND {within}"
            );
            let row = tx.row(sql, &arguments).await?.ok_or(Fault::NotFound)?;
            if row.int("version")? != version {
                return Err(Fault::Stale);
            }
            let mut settings: serde_json::Map<String, Value> = row.json("settings")?;
            match change.topics.as_deref().map(str::trim) {
                None => {}
                Some("") => drop(settings.remove("sns_topics")),
                Some(topics) => drop(settings.insert("sns_topics".to_owned(), topics.into())),
            }
            let old = self.open_secrets(&id, &row)?;
            let mut secrets: std::collections::BTreeMap<&str, &str> =
                old.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            match change.secret.as_ref().map(|secret| secret.expose().trim()) {
                None => {}
                Some("") => drop(secrets.remove("webhook_secret")),
                Some(secret) => drop(secrets.insert("webhook_secret", secret)),
            }
            let names = json(&secrets.keys().collect::<Vec<_>>())?;
            let sealed = self.seal_secrets(&id, row.opt_parse("workspace_id")?, &secrets)?;
            tx.execute(
                "UPDATE accounts SET settings = ?, secret_enc = ?, secret_names = ?, version = version + 1
                 WHERE id = ?",
                &args![json(&settings)?, sealed.as_ref(), names, id],
            )
            .await?;
            End::Commit(())
        })
    }

    async fn load_troubles(
        &self,
        scopes: &[Scope],
        period: OverviewPeriod,
        limit: u32,
    ) -> Result<Vec<AccountTrouble>, Fault> {
        // An identifier begins with its time, so it stands for the start of the attempt.
        let bound = |at| AttemptId::new(at, [0; 10]);
        let mut arguments = args![bound(period.from), bound(period.to)].to_vec();
        let within = MESSAGE.within(scopes, &mut arguments);
        arguments.push(i64::from(limit).into());
        // Goes through the index by account and outcome, and never reads the accepted ones. SQLite keeps the
        // order of a CROSS JOIN. By itself it would begin with every message of a project.
        let sql = format!(
            "SELECT a.account_id, c.name, a.outcome, COUNT(*) AS attempts,
               COUNT(DISTINCT a.message_id) AS affected, MAX(a.started_at) AS last_at
             FROM accounts c CROSS JOIN attempts a CROSS JOIN messages m
             WHERE a.account_id = c.id AND m.id = a.message_id AND a.outcome IN ('partial', 'pre_submission_failure', 'transient_rejection', 'throttled',
               'quota_exhausted', 'auth_failure', 'permanent_rejection', 'policy_denied', 'unknown')
               AND a.id >= ? AND a.id < ? AND {within}
             GROUP BY a.account_id, c.name, a.outcome ORDER BY affected DESC, a.account_id, a.outcome LIMIT ?"
        );
        let rows = self.db.read().await?.rows(sql, &arguments).await?;
        let troubles = rows.iter().map(|row| {
            Ok(AccountTrouble {
                account: row.parse("account_id")?,
                account_name: row.text("name")?.to_owned(),
                outcome: row.parse("outcome")?,
                attempts: row.number("attempts")?,
                messages: row.number("affected")?,
                last_at: row.time("last_at")?,
            })
        });
        troubles.collect()
    }

    async fn load_trail(
        &self,
        scopes: &[Scope],
        filter: &TrailFilter,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<TrailEntry>, Fault> {
        let mut arguments = Vec::new();
        let mut conditions = vec![TRAIL.within(scopes, &mut arguments)];
        let mut require = |condition: &str, values: &[Arg<'static>]| {
            conditions.push(condition.to_owned());
            arguments.extend_from_slice(values);
        };
        if let Some(from) = filter.from {
            require("e.at >= ?", &args![from]);
        }
        if let Some(to) = filter.to {
            require("e.at < ?", &args![to]);
        }
        if let Some(actor) = &filter.actor {
            require("e.actor_id = ?", &args![actor.clone()]);
        }
        if let Some(action) = &filter.action {
            let group = format!("{action}.%");
            require(
                "(e.action = ? OR e.action LIKE ?)",
                &args![action.clone(), group],
            );
        }
        if let Some(resource) = &filter.resource {
            require("e.resource = ?", &args![resource.clone()]);
        }
        if let Some(before) = before {
            require("e.seq < ?", &args![before]);
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT e.* FROM audit_entries e WHERE {} ORDER BY e.seq DESC LIMIT ?",
            conditions.join(" AND ")
        );
        let rows = self.db.read().await?.rows(sql, &arguments).await?;
        rows.iter().map(entry).collect()
    }

    async fn load_check(&self) -> Result<Option<ChainCheck>, Fault> {
        let sql = "SELECT c.*, s.removed_until FROM audit_checks c JOIN audit_start s ON s.id = 1 WHERE c.id = 1";
        let row = self.db.read().await?.row(sql, &[]).await?;
        row.map(|row| {
            Ok(ChainCheck {
                checked_at: row.time("checked_at")?,
                duration: Duration::from_micros(row.number("duration_micros")?),
                result: match row.opt_int("broken_seq")? {
                    Some(seq) => Err(seq),
                    None => Ok(row.number("entries")?),
                },
                removed_until: row.opt_time("removed_until")?,
            })
        })
        .transpose()
    }

    async fn walk_and_keep(&self, now: Timestamp) -> Result<ChainCheck, Fault> {
        let started = std::time::Instant::now();
        let result = match self.walk_audit().await? {
            AuditCheck::Intact { entries } => Ok(entries),
            AuditCheck::Broken { seq } => Err(seq),
        };
        let duration = started.elapsed();
        let micros = signed(u64::try_from(duration.as_micros()).unwrap_or(u64::MAX))?;
        let entries = result.ok().map(signed).transpose()?;
        let start = "SELECT removed_until FROM audit_start WHERE id = 1";
        let start = self.db.read().await?.row(start, &[]).await?;
        let start = start.ok_or(Fault::corrupt("audit_start"))?;
        let kept: Result<(), Fault> = transact!(self.db, |tx| {
            tx.execute("DELETE FROM audit_checks", &[]).await?;
            tx.execute(
                "INSERT INTO audit_checks (id, checked_at, duration_micros, entries, broken_seq)
                 VALUES (1, ?, ?, ?, ?)",
                &args![now, micros, entries, result.err()],
            )
            .await?;
            Ok(End::Commit(()))
        });
        match kept {
            // Another instance wrote its result at the same moment.
            Ok(()) | Err(Fault::Duplicate(_)) => {}
            Err(fault) => return Err(fault),
        }
        Ok(ChainCheck {
            checked_at: now,
            duration: Duration::from_micros(micros.unsigned_abs()),
            result,
            removed_until: start.opt_time("removed_until")?,
        })
    }

    async fn load_reports(
        &self,
        owners: &[Option<WorkspaceId>],
    ) -> Result<Vec<StoredReport>, Fault> {
        let mut found = Vec::new();
        let mut tx = self.db.read().await?;
        for owners in owners.chunks(500) {
            let sql = format!(
                "SELECT * FROM domain_reports WHERE workspace_key IN ({})",
                marks(owners.len())
            );
            let keys: Vec<Arg<'_>> = owners.iter().map(|id| owner_key(*id).into()).collect();
            for row in tx.rows(sql, &keys).await? {
                found.push(StoredReport {
                    workspace: match row.text("workspace_key")? {
                        "" => None,
                        _ => Some(row.parse("workspace_key")?),
                    },
                    domain: row.parse("domain")?,
                    selectors: row.json("selectors")?,
                    check: row.json("report")?,
                    checked_at: row.time("checked_at")?,
                });
            }
        }
        Ok(found)
    }

    async fn load_filters(&self, user: UserId) -> Result<Vec<SavedFilter>, Fault> {
        let sql = "SELECT id, name, filter_enc, created_at FROM saved_filters WHERE user_id = ? ORDER BY name";
        let rows = self.db.read().await?.rows(sql, &args![user]).await?;
        let filters = rows.iter().map(|row| {
            let id = row.parse("id")?;
            let plain = self
                .keyring
                .open_field(&filter_context(&id), row.bytes("filter_enc")?)?;
            Ok(SavedFilter {
                id,
                name: row.text("name")?.to_owned(),
                filter: text(&plain)?,
                created_at: row.time("created_at")?,
            })
        });
        filters.collect()
    }
}

impl InsightStore for Store {
    fn event_path(&self, account: AccountId) -> Reading<'_, Option<EventPath>> {
        Box::pin(async move { Ok(self.load_event_path(account).await?) })
    }

    fn renew_event_path(
        &self,
        scope: Scope,
        id: AccountId,
        path: Secret<String>,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let renewed: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let mut arguments = args![id].to_vec();
                let within = ACCOUNT.within(&[scope], &mut arguments);
                let sql =
                    format!("SELECT a.workspace_id FROM accounts a WHERE a.id = ? AND {within}");
                let row = tx.row(sql, &arguments).await?.ok_or(Fault::NotFound)?;
                let sealed = self.seal_path(&id, row.opt_parse("workspace_id")?, &path)?;
                let sql = "UPDATE accounts SET events_path_enc = ? WHERE id = ?";
                tx.execute(sql, &args![&sealed, id]).await?;
                End::Commit(())
            });
            Ok(renewed?)
        })
    }

    fn change_event_settings(
        &self,
        scope: Scope,
        account: AccountId,
        version: i64,
        settings: EventSettings,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let place = (scope, account, version);
            Ok(self.change_events(place, &settings, &audit).await?)
        })
    }

    fn note_event(&self, account: AccountId, now: Timestamp) -> Reading<'_, ()> {
        Box::pin(async move {
            let every = i64::try_from(NOTE_EVERY.as_micros()).unwrap_or(i64::MAX);
            let old = Timestamp::from_micros(now.as_micros() - every);
            let noted: Result<(), Fault> = transact!(self.db, |tx| {
                let sql = "UPDATE accounts SET last_event_at = ?
                           WHERE id = ? AND (last_event_at IS NULL OR last_event_at < ?)";
                tx.execute(sql, &args![now, account, old]).await?;
                Ok(End::Commit(()))
            });
            Ok(noted?)
        })
    }

    fn count_messages<'a>(
        &'a self,
        scopes: &'a [Scope],
        period: OverviewPeriod,
    ) -> Reading<'a, Vec<(MessageState, u64)>> {
        Box::pin(async move {
            let mut arguments: Vec<Arg<'_>> = MessageState::ALL
                .iter()
                .map(|s| s.as_str().into())
                .collect();
            arguments.extend(args![period.from, period.to]);
            let within = MESSAGE.within(scopes, &mut arguments);
            // Naming the states lets every database answer from the index alone.
            let sql = format!(
                "SELECT m.state, COUNT(*) AS n FROM messages m
                 WHERE m.state IN ({}) AND m.created_at >= ? AND m.created_at < ? AND {within} GROUP BY m.state",
                marks(MessageState::ALL.len())
            );
            let rows = self.db.read().await?.rows(sql, &arguments).await?;
            let counts = rows
                .iter()
                .map(|row| Ok((row.parse("state")?, row.number("n")?)));
            Ok(counts.collect::<Result<_, Fault>>()?)
        })
    }

    fn account_troubles<'a>(
        &'a self,
        scopes: &'a [Scope],
        period: OverviewPeriod,
        limit: u32,
    ) -> Reading<'a, Vec<AccountTrouble>> {
        Box::pin(async move { Ok(self.load_troubles(scopes, period, limit).await?) })
    }

    fn trail<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a TrailFilter,
        before: Option<i64>,
        limit: u32,
    ) -> Reading<'a, Vec<TrailEntry>> {
        Box::pin(async move { Ok(self.load_trail(scopes, filter, before, limit).await?) })
    }

    fn chain_check(&self) -> Reading<'_, Option<ChainCheck>> {
        Box::pin(async move { Ok(self.load_check().await?) })
    }

    fn check_chain(&self, now: Timestamp) -> Reading<'_, ChainCheck> {
        Box::pin(async move { Ok(self.walk_and_keep(now).await?) })
    }

    fn domain_reports<'a>(
        &'a self,
        workspaces: &'a [Option<WorkspaceId>],
    ) -> Reading<'a, Vec<StoredReport>> {
        Box::pin(async move { Ok(self.load_reports(workspaces).await?) })
    }

    fn keep_domain_report(&self, report: StoredReport) -> Reading<'_, ()> {
        Box::pin(async move {
            let key = owner_key(report.workspace);
            let kept: Result<(), Fault> = transact!(self.db, |tx| {
                let old = "DELETE FROM domain_reports WHERE workspace_key = ? AND domain = ?";
                let domain = report.domain.as_str();
                tx.execute(old, &args![&key, domain]).await?;
                tx.execute(
                    "INSERT INTO domain_reports (workspace_key, domain, selectors, report, checked_at)
                     VALUES (?, ?, ?, ?, ?)",
                    &args![
                        &key,
                        domain,
                        json(&report.selectors)?,
                        json(&report.check)?,
                        report.checked_at
                    ],
                )
                .await?;
                Ok(End::Commit(()))
            });
            match kept {
                // Somebody asked for the same at the same time.
                Err(Fault::Duplicate(_)) => Ok(()),
                other => Ok(other.map_err(StoreError::from)?),
            }
        })
    }

    fn saved_filters(&self, user: UserId) -> Reading<'_, Vec<SavedFilter>> {
        Box::pin(async move { Ok(self.load_filters(user).await?) })
    }

    fn save_filter(&self, user: UserId, new: SavedFilter, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let plain = new.filter.expose().as_bytes();
            let sealed = self.keyring.seal_field(&filter_context(&new.id), plain);
            let sealed = sealed.map_err(Fault::from)?;
            let saved: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let count = "SELECT COUNT(*) AS n FROM saved_filters WHERE user_id = ?";
                let count = tx.row(count, &args![user]).await?;
                let count = count.ok_or(Fault::corrupt("saved_filters"))?;
                if count.number::<u64>("n")? >= MAX_FILTERS {
                    return Err(Fault::Conflict("There are 50 filters. Delete one first."));
                }
                tx.execute(
                    "INSERT INTO saved_filters (id, user_id, name, filter_enc, created_at) VALUES (?, ?, ?, ?, ?)",
                    &args![new.id, user, new.name.as_str(), &sealed, new.created_at],
                )
                .await?;
                End::Commit(())
            });
            Ok(saved?)
        })
    }

    fn delete_filter(
        &self,
        user: UserId,
        id: SavedFilterId,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let deleted: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "DELETE FROM saved_filters WHERE id = ? AND user_id = ?";
                if tx.execute(sql, &args![id, user]).await? == 0 {
                    return Err(Fault::NotFound);
                }
                End::Commit(())
            });
            Ok(deleted?)
        })
    }
}
