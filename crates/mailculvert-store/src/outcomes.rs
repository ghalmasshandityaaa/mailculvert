//! Where applications hear what became of their mail, and what waits for them in the outbox.
//!
//! [`crate::journal`] writes an event in the transaction that changes the recipient, one row for each target. It
//! holds identifiers and codes. The address is read when the event is sent, so an erasure reaches it too.

use std::{
    collections::{BTreeSet, HashMap},
    time::Duration,
};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use mailculvert_app::{
    admin::{Changing, Reading},
    identity::{Actor, AuditEntry},
    outcomes::{
        CODE_PAUSE, CODE_TRIES, Claimed, Destination, KEPT, MAIL_WAITS, Outcome, OutcomeStore,
        OutcomeTarget, Settled, TargetHealth,
    },
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::{MessageId, OutboxId, OutcomeTargetId, RecipientId},
    outcome::OutcomeEvent,
    permission::{Permission, Principal, Scope},
    state::RecipientState,
    submission::{EmailAddress, MessageClass, TenantScope},
    time::Timestamp,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    KEY_CHARS, Store,
    admin::json,
    audit::{actor_parts, audited},
    cipher::DAMAGED,
    clip,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    directory::holds,
    dispatch::tenant,
    error::Fault,
    journal::{ReplyCodes, Subject},
    outbox::delete,
    recipients::Change,
    scope::Place,
    signed,
    tenancy::{CLOSED, takes_mail},
};

const TARGET: Place = Place {
    workspace: "t.workspace_id",
    project: "t.project_id",
    environment: "t.environment",
    resource: |_| None,
};
const TARGETS: &str = "SELECT t.*, (SELECT COUNT(*) FROM outbox o WHERE o.topic = t.id) AS waiting
     FROM outcome_targets t";
/// Mail goes only to an address that somebody has confirmed.
const LISTENS: &str = "t.enabled = 1 AND (t.kind = 'webhook' OR t.verified_at IS NOT NULL)";

const fn context<'a>(
    id: &'a OutcomeTargetId,
    column: &'static str,
    tenant: TenantScope,
) -> FieldContext<'a> {
    FieldContext {
        table: "outcome_targets",
        column,
        row: id,
        tenant: Tenant::Project(tenant.workspace, tenant.project),
    }
}

/// The first ID of an event at this time or later.
fn first_at(at: Timestamp) -> OutboxId {
    OutboxId::new(at, [0; 10])
}

fn before(now: Timestamp, period: Duration) -> Timestamp {
    let period = i64::try_from(period.as_micros()).unwrap_or(i64::MAX);
    Timestamp::from_micros(now.as_micros().saturating_sub(period).max(0))
}

fn principal(row: &Row) -> Result<Principal, Fault> {
    let kind = row.text("set_up_by_kind")?;
    let damaged = Fault::corrupt("set_up_by_id");
    match kind {
        "user" => Ok(Principal::User(row.parse("set_up_by_id")?)),
        "service_account" => Ok(Principal::ServiceAccount(row.parse("set_up_by_id")?)),
        _ => Err(damaged),
    }
}

// What the journal writes ------------------------------------------------------------------

#[derive(Deserialize)]
struct Body {
    event: OutcomeEvent,
    state: RecipientState,
    reason: Option<String>,
    at: Timestamp,
    message: MessageId,
    recipient: RecipientId,
    class: MessageClass,
    smtp_code: Option<i64>,
    enhanced_code: Option<String>,
}

pub(crate) fn body(
    subject: &Subject,
    recipient: RecipientId,
    change: &Change<'_>,
    codes: &ReplyCodes,
    at: Timestamp,
) -> Value {
    json!({
        "event": OutcomeEvent::of(change.to), "state": change.to, "reason": change.reason, "at": at,
        "message": subject.message, "recipient": recipient, "class": subject.class,
        "smtp_code": codes.smtp, "enhanced_code": codes.enhanced,
    })
}

/// Who wants to hear of this environment, and what.
pub(crate) async fn listeners(
    tx: &mut Tx,
    tenant: TenantScope,
) -> Result<Vec<(OutcomeTargetId, BTreeSet<OutcomeEvent>)>, Fault> {
    let sql = format!(
        "SELECT t.id, t.events FROM outcome_targets t WHERE t.project_id = ? AND t.environment = ? AND {LISTENS}"
    );
    let place = args![tenant.project, tenant.environment.as_str()];
    let rows = tx.rows(sql, &place).await?;
    rows.iter()
        .map(|row| Ok((row.parse("id")?, row.json("events")?)))
        .collect()
}

// Targets --------------------------------------------------------------------------------

impl Store {
    fn target_of(&self, row: &Row) -> Result<OutcomeTarget, Fault> {
        let (id, tenant) = (row.parse("id")?, tenant(row)?);
        Ok(OutcomeTarget {
            id,
            tenant,
            destination: self.destination_of(row, &id, tenant)?,
            events: row.json("events")?,
            enabled: row.flag("enabled")?,
            shows_addresses: row.flag("shows_addresses")?,
            set_up_by: principal(row)?,
            verified_at: row.opt_time("verified_at")?,
            version: row.int("version")?,
            health: TargetHealth {
                waiting: row.number("waiting")?,
                failures: row.number("failures")?,
                problem: row.opt_text("problem")?.map(str::to_owned),
                last_sent_at: row.opt_time("last_sent_at")?,
                lost: row.number("lost")?,
            },
        })
    }

    fn destination_of(
        &self,
        row: &Row,
        id: &OutcomeTargetId,
        tenant: TenantScope,
    ) -> Result<Destination, Fault> {
        let context = context(id, "destination_enc", tenant);
        let plain = self
            .keyring
            .open_field(&context, row.bytes("destination_enc")?)?;
        serde_json::from_slice(plain.expose()).map_err(|_| DAMAGED)
    }

    fn seal_destination(&self, target: &OutcomeTarget) -> Result<Vec<u8>, Fault> {
        let context = context(&target.id, "destination_enc", target.tenant);
        let plain = Secret::new(json(&target.destination)?);
        Ok(self
            .keyring
            .seal_field(&context, plain.expose().as_bytes())?)
    }

    async fn list_targets(
        &self,
        scopes: &[Scope],
        (id, after): (Option<OutcomeTargetId>, Option<OutcomeTargetId>),
        limit: u32,
    ) -> Result<Vec<OutcomeTarget>, Fault> {
        let after = after.map(|id| id.to_string()).unwrap_or_default();
        let mut arguments = args![after].to_vec();
        let mut one = "";
        if let Some(id) = id {
            one = "AND t.id = ? ";
            arguments.push(id.into());
        }
        let within = TARGET.within(scopes, &mut arguments);
        arguments.push(i64::from(limit).into());
        let sql = format!("{TARGETS} WHERE t.id > ? {one}AND {within} ORDER BY t.id LIMIT ?");
        let rows = self.db.read().await?.rows(sql, &arguments).await?;
        rows.iter().map(|row| self.target_of(row)).collect()
    }

    async fn check_code(
        &self,
        id: OutcomeTargetId,
        code: &str,
        now: Timestamp,
        audit: &AuditEntry,
    ) -> Result<bool, Fault> {
        // Counted before it is compared, so guesses at the same time do not get around the limit.
        let known: Option<Vec<u8>> = transact!(self.db, |tx| {
            let count = "UPDATE outcome_targets SET code_tries = code_tries + 1
                         WHERE id = ? AND code_enc IS NOT NULL AND code_expires_at > ? AND code_tries < ?";
            let tries = i64::from(CODE_TRIES);
            if tx.execute(count, &args![id, now, tries]).await? == 0 {
                return Ok(End::Rollback(None));
            }
            let sql = "SELECT code_enc FROM outcome_targets WHERE id = ?";
            let row = tx.row(sql, &args![id]).await?.ok_or(Fault::NotFound)?;
            Ok(End::Commit(Some(row.bytes("code_enc")?.to_vec())))
        })?;
        let Some(sealed) = known else {
            return Ok(false);
        };
        let Scope::Environment(tenant) = audit.scope else {
            return Err(Fault::NotFound);
        };
        let plain = self
            .keyring
            .open_field(&context(&id, "code_enc", tenant), &sealed)?;
        if verify_slices_are_equal(plain.expose(), code.as_bytes()).is_err() {
            return Ok(false);
        }
        audited!(self, std::slice::from_ref(audit), |tx| {
            // The address may have changed since, and then the code is another one or gone.
            let confirm =
                "UPDATE outcome_targets SET verified_at = ?, code_enc = NULL, version = version + 1
                           WHERE id = ? AND code_enc = ?";
            match tx.execute(confirm, &args![now, id, &sealed]).await? {
                0 => End::Rollback(false),
                _ => End::Commit(true),
            }
        })
    }

    // Delivery ---------------------------------------------------------------------------

    async fn claim(
        &self,
        now: Timestamp,
        until: Timestamp,
        limit: usize,
    ) -> Result<Vec<Claimed>, Fault> {
        let due = format!(
            "SELECT t.id FROM outcome_targets t WHERE {LISTENS} AND t.next_at <= ? AND t.leased_until <= ?
               AND EXISTS (SELECT 1 FROM outbox o WHERE o.topic = t.id AND (t.kind = 'webhook' OR o.id < ?))
             ORDER BY t.next_at, t.id LIMIT ?"
        );
        let ripe = first_at(before(now, MAIL_WAITS));
        let limit = signed(limit as u64)?;
        // Mostly there is nothing, and then nobody has to wait for a writer.
        let mut tx = self.db.read().await?;
        let due = tx.rows(due, &args![now, now, ripe, limit]).await?;
        drop(tx);
        let mut claimed = Vec::with_capacity(due.len());
        for row in &due {
            let id: OutcomeTargetId = row.parse("id")?;
            let taken: Option<Claimed> = transact!(self.db, |tx| {
                let take = "UPDATE outcome_targets SET leased_until = ?
                            WHERE id = ? AND enabled = 1 AND leased_until <= ? AND next_at <= ?";
                if tx.execute(take, &args![until, id, now, now]).await? == 0 {
                    return Ok(End::Rollback(None));
                }
                let sql = "SELECT t.*, p.name AS project FROM outcome_targets t
                           JOIN projects p ON p.id = t.project_id WHERE t.id = ?";
                let row = tx.row(sql, &args![id]).await?.ok_or(Fault::NotFound)?;
                let tenant = tenant(&row)?;
                let shows_addresses = row.flag("shows_addresses")?
                    && holds(
                        tx,
                        principal(&row)?,
                        Permission::MessageReadSensitive,
                        Scope::Environment(tenant),
                        now,
                    )
                    .await?;
                Ok(End::Commit(Some(Claimed {
                    id,
                    lease: until,
                    tenant,
                    project: row.text("project")?.to_owned(),
                    destination: self.destination_of(&row, &id, tenant)?,
                    shows_addresses,
                    failures: row.number("failures")?,
                })))
            })?;
            claimed.extend(taken);
        }
        Ok(claimed)
    }

    async fn load_outcomes(&self, id: OutcomeTargetId, limit: u32) -> Result<Vec<Outcome>, Fault> {
        struct Known {
            address: EmailAddress,
            external_id: Option<String>,
            replay_of: Option<MessageId>,
        }
        let mut tx = self.db.read().await?;
        let sql = "SELECT id, body FROM outbox WHERE topic = ? ORDER BY id LIMIT ?";
        let rows = tx.rows(sql, &args![id, i64::from(limit)]).await?;
        let mut told: Vec<(OutboxId, Body)> = Vec::with_capacity(rows.len());
        for row in &rows {
            told.push((row.parse("id")?, row.json("body")?));
        }
        let recipients: BTreeSet<RecipientId> = told.iter().map(|(_, b)| b.recipient).collect();
        let recipients: Vec<Arg<'_>> = recipients.into_iter().map(Arg::from).collect();
        let mut known: HashMap<RecipientId, Known> = HashMap::with_capacity(recipients.len());
        for chunk in recipients.chunks(500) {
            let sql = format!(
                "SELECT r.id, r.address_enc, m.workspace_id, m.project_id, m.environment, m.external_message_id,
                   m.parent_message_id
                 FROM recipients r JOIN messages m ON m.id = r.message_id WHERE r.id IN ({})",
                marks(chunk.len())
            );
            for row in tx.rows(sql, chunk).await? {
                let found = Known {
                    address: self.address(&row, tenant(&row)?)?,
                    external_id: row.opt_text("external_message_id")?.map(str::to_owned),
                    replay_of: row.opt_parse("parent_message_id")?,
                };
                known.insert(row.parse("id")?, found);
            }
        }
        let told = told.into_iter().map(|(id, body)| {
            let known = known.get(&body.recipient);
            Outcome {
                id,
                event: body.event,
                state: body.state,
                reason: body.reason,
                at: body.at,
                message: body.message,
                replay_of: known.and_then(|known| known.replay_of),
                external_id: known.and_then(|known| known.external_id.clone()),
                class: body.class,
                recipient: body.recipient,
                address: known.map(|known| known.address.clone()),
                smtp_code: body.smtp_code,
                enhanced_code: body.enhanced_code,
            }
        });
        Ok(told.collect())
    }

    async fn settle_outcomes(&self, settled: &Settled<'_>) -> Result<bool, Fault> {
        let &Settled { id, now, .. } = settled;
        let until = settled.until.unwrap_or(Timestamp::from_micros(0));
        transact!(self.db, |tx| {
            let is_ours = match settled.problem {
                None => {
                    let sql =
                        "UPDATE outcome_targets SET failures = 0, problem = NULL, last_sent_at = ?,
                                 next_at = ?, leased_until = ? WHERE id = ? AND leased_until = ?";
                    let values = args![now, settled.next, until, id, settled.lease];
                    tx.execute(sql, &values).await?
                }
                Some(problem) => {
                    let sql = "UPDATE outcome_targets SET failures = failures + 1, problem = ?, next_at = ?,
                                 leased_until = ? WHERE id = ? AND leased_until = ?";
                    let problem = clip(problem, KEY_CHARS);
                    let values = args![&problem, settled.next, until, id, settled.lease];
                    tx.execute(sql, &values).await?
                }
            };
            if is_ours == 0 {
                return Ok(End::Rollback(false));
            }
            delete(tx, settled.delivered.iter().copied()).await?;
            if settled.problem.is_some() {
                let old = first_at(before(now, KEPT));
                let drop = "DELETE FROM outbox WHERE topic = ? AND id < ?";
                let lost = tx.execute(drop, &args![id, old]).await?;
                if lost > 0 {
                    let count = "UPDATE outcome_targets SET lost = lost + ? WHERE id = ?";
                    tx.execute(count, &args![signed(lost)?, id]).await?;
                }
            }
            Ok(End::Commit(true))
        })
    }

    /// Of targets that went away while a message changed, and of those that no gateway serves any more.
    pub(crate) async fn purge_outcomes(&self, now: Timestamp, limit: i64) -> Result<u64, Fault> {
        // Longer than the retries, which count what they drop.
        let old = first_at(before(now, KEPT * 2));
        transact!(self.db, |tx| {
            // The underscore is part of the ID, and a backtick is the next character.
            let sql =
                "SELECT id FROM outbox WHERE topic > 'otg_' AND topic < 'otg`' AND id < ? LIMIT ?";
            let rows = tx.rows(sql, &args![old, limit]).await?;
            let ids: Vec<OutboxId> = rows
                .iter()
                .map(|row| row.parse("id"))
                .collect::<Result<_, _>>()?;
            if ids.is_empty() {
                return Ok(End::Rollback(0));
            }
            delete(tx, ids.iter().copied()).await?;
            Ok(End::Commit(ids.len() as u64))
        })
    }
}

async fn forget(tx: &mut Tx, id: OutcomeTargetId) -> Result<(), Fault> {
    let sql = "DELETE FROM outbox WHERE topic = ?";
    tx.execute(sql, &args![id]).await?;
    Ok(())
}

impl OutcomeStore for Store {
    fn targets<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<OutcomeTargetId>,
        limit: u32,
    ) -> Reading<'a, Vec<OutcomeTarget>> {
        Box::pin(async move { Ok(self.list_targets(scopes, (None, after), limit).await?) })
    }

    fn target<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: OutcomeTargetId,
    ) -> Reading<'a, Option<OutcomeTarget>> {
        Box::pin(async move { Ok(self.list_targets(scopes, (Some(id), None), 1).await?.pop()) })
    }

    fn create_target(
        &self,
        new: OutcomeTarget,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let sealed = self.seal_destination(&new)?;
            let events = json(&new.events)?;
            let (kind, by) = actor_parts(Actor::Principal(new.set_up_by));
            let created: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                match takes_mail(tx, new.tenant).await? {
                    None => return Err(Fault::NotFound),
                    Some(false) => return Err(Fault::Conflict(CLOSED)),
                    Some(true) => {}
                }
                let row = args![
                    new.id,
                    new.tenant.workspace,
                    new.tenant.project,
                    new.tenant.environment.as_str(),
                    new.destination.kind(),
                    &sealed,
                    &events,
                    new.enabled,
                    new.shows_addresses,
                    kind,
                    &by,
                    1_i64,
                    now,
                ];
                let columns = "outcome_targets (id, workspace_id, project_id, environment, kind, destination_enc,
                                 events, enabled, shows_addresses, set_up_by_kind, set_up_by_id, version, created_at)";
                tx.insert(columns, &[row]).await?;
                End::Commit(())
            });
            Ok(created?)
        })
    }

    fn change_target(&self, new: OutcomeTarget, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let sealed = self.seal_destination(&new)?;
            let events = json(&new.events)?;
            let (kind, by) = actor_parts(Actor::Principal(new.set_up_by));
            let changed: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                // A call that is under way loses its lease, and what it sent is sent to the new place too.
                let sql = "UPDATE outcome_targets SET destination_enc = ?, events = ?, enabled = ?,
                             shows_addresses = ?, set_up_by_kind = ?, set_up_by_id = ?, verified_at = ?,
                             code_enc = NULL, next_at = 0, leased_until = 0, failures = 0, problem = NULL,
                             version = version + 1 WHERE id = ? AND version = ?";
                let values = args![
                    &sealed,
                    &events,
                    new.enabled,
                    new.shows_addresses,
                    kind,
                    &by,
                    new.verified_at,
                    new.id,
                    new.version,
                ];
                if tx.execute(sql, &values).await? == 0 {
                    return Err(Fault::Stale);
                }
                if !new.enabled || (kind_needs_code(&new) && new.verified_at.is_none()) {
                    forget(tx, new.id).await?;
                }
                End::Commit(())
            });
            Ok(changed?)
        })
    }

    fn remove_target(
        &self,
        scope: Scope,
        id: OutcomeTargetId,
        version: i64,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let removed: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let mut arguments = args![id].to_vec();
                let within = TARGET.within(&[scope], &mut arguments);
                let sql = format!("SELECT t.id FROM outcome_targets t WHERE t.id = ? AND {within}");
                tx.row(sql, &arguments).await?.ok_or(Fault::NotFound)?;
                let sql = "DELETE FROM outcome_targets WHERE id = ? AND version = ?";
                if tx.execute(sql, &args![id, version]).await? == 0 {
                    return Err(Fault::Stale);
                }
                forget(tx, id).await?;
                End::Commit(())
            });
            Ok(removed?)
        })
    }

    fn keep_code<'a>(
        &'a self,
        id: OutcomeTargetId,
        code: &'a str,
        now: Timestamp,
        expires_at: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, ()> {
        Box::pin(async move {
            let Scope::Environment(tenant) = audit.scope else {
                return Err(Fault::NotFound.into());
            };
            let sealed = self
                .keyring
                .seal_field(&context(&id, "code_enc", tenant), code.as_bytes());
            let sealed = sealed.map_err(Fault::from)?;
            let kept: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "UPDATE outcome_targets SET code_enc = ?, code_sent_at = ?, code_expires_at = ?,
                             code_tries = 0 WHERE id = ? AND (code_sent_at IS NULL OR code_sent_at <= ?)";
                let values = args![&sealed, now, expires_at, id, before(now, CODE_PAUSE)];
                if tx.execute(sql, &values).await? == 0 {
                    return Err(Fault::Conflict(
                        "A code was sent less than a minute ago. Wait before you ask for another one.",
                    ));
                }
                End::Commit(())
            });
            Ok(kept?)
        })
    }

    fn confirm_address<'a>(
        &'a self,
        id: OutcomeTargetId,
        code: &'a str,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, bool> {
        Box::pin(async move { Ok(self.check_code(id, code, now, &audit).await?) })
    }

    fn record_test(&self, audit: AuditEntry) -> Reading<'_, ()> {
        Box::pin(async move {
            let kept: Result<(), Fault> =
                audited!(self, std::slice::from_ref(&audit), |_tx| End::Commit(()));
            Ok(kept?)
        })
    }

    fn claim_targets(
        &self,
        now: Timestamp,
        until: Timestamp,
        limit: usize,
    ) -> Reading<'_, Vec<Claimed>> {
        Box::pin(async move { Ok(self.claim(now, until, limit).await?) })
    }

    fn outcomes(&self, id: OutcomeTargetId, limit: u32) -> Reading<'_, Vec<Outcome>> {
        Box::pin(async move { Ok(self.load_outcomes(id, limit).await?) })
    }

    fn settle_target<'a>(&'a self, settled: Settled<'a>) -> Reading<'a, bool> {
        Box::pin(async move { Ok(self.settle_outcomes(&settled).await?) })
    }
}

const fn kind_needs_code(target: &OutcomeTarget) -> bool {
    matches!(target.destination, Destination::Mail { .. })
}
