//! The queue, orders of operators, unknown outcomes, dead letters and replays.
//!
//! An order locks the job row like a worker does. While a worker holds the lease only `requested_order`
//! changes, and the worker reads it before its next attempt.

use std::collections::{BTreeMap, BTreeSet};

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    operate::{
        DeadLetter, DeadLetterCursor, DeadLetterFilter, HeldMessage, JobFilter, MessageControl,
        MessagePlace, NewQueuePause, OrderOutcome, QueueDepth, QueuePart, QueuePause, QueueViews,
        QueuedJob, ReplayOrder, Replayed, ResolveUnknown, StoredMessage,
    },
    ports::{AcceptRequest, JobRecipient, PastAttemptRow},
};
use mailculvert_domain::{
    id::{JobId, MessageId, ProjectId, RecipientId, WorkspaceId},
    permission::{Resource, Scope},
    replay::{self, ReplayRefusal, ReplayTerms},
    state::{
        JobLifecycle, JobState, OperatorOrder, Ordered, RecipientLifecycle, UnknownResolution,
    },
    submission::{Environment, MessageClass, TenantScope},
    time::Timestamp,
};
use serde_json::json;

use crate::{
    Store,
    accept::{insert_submission, lane, origin_columns, suppressed_now},
    audit::audited,
    db::End,
    dialect::{Arg, Row, Tx, args},
    dispatch::{
        Ending, Job, NEVER, end_lease, recipient_states, sealed_payload, sender_allowed,
        suppressed_recipients, tenant,
    },
    error::Fault,
    journal::Journal,
    read::{MESSAGE, attempts_of},
    recipients::{self, Acceptance, Change},
    scope::Place,
    settings,
    tenancy::took_mail,
};

const JOB: Place = Place {
    workspace: "j.workspace_id",
    project: "j.project_id",
    environment: "j.environment",
    resource: |resource| matches!(resource, Resource::Message(_)).then_some("j.message_id = ?"),
};
const OPEN: &str = "j.state IN ('scheduled', 'queued', 'leased', 'deferred', 'held', 'paused')";

type Pauses = Vec<(String, String, String, Timestamp)>;

async fn load_pauses(tx: &mut Tx) -> Result<Pauses, Fault> {
    let rows = tx.rows(
        "SELECT lane, class, reason, paused_at FROM queue_pauses ORDER BY paused_at, lane, class",
        &[],
    );
    let rows = rows.await?;
    let pauses = rows.iter().map(|row| {
        let text = |column| Ok::<_, Fault>(row.text(column)?.to_owned());
        Ok((
            text("lane")?,
            text("class")?,
            text("reason")?,
            row.time("paused_at")?,
        ))
    });
    pauses.collect()
}

fn is_paused(pauses: &Pauses, tenant: TenantScope, class: MessageClass) -> bool {
    let lane = lane(tenant);
    pauses.iter().any(|(own, own_class, ..)| {
        (own.is_empty() || *own == lane) && (own_class.is_empty() || own_class == class.as_str())
    })
}

fn part_columns(part: QueuePart) -> (String, &'static str) {
    let class = part.class.map_or("", MessageClass::as_str);
    (part.tenant.map(lane).unwrap_or_default(), class)
}

/// Locks the job of a message in one of these scopes.
async fn lock_job(tx: &mut Tx, scope: Scope, message: MessageId) -> Result<Job, Fault> {
    let mut arguments = args![message].to_vec();
    let within = JOB.within(&[scope], &mut arguments);
    let sql = format!("SELECT j.id FROM jobs j WHERE j.message_id = ? AND {within}");
    let row = tx.row(sql, &arguments).await?.ok_or(Fault::NotFound)?;
    let id: JobId = row.parse("id")?;
    let lock = "UPDATE jobs SET updated_at = updated_at WHERE id = ?";
    tx.execute(lock, &args![id]).await?;
    Job::load(tx, id).await
}

/// Recipients that a provider took, or may have taken, in any attempt.
async fn handed_over(tx: &mut Tx, message: MessageId) -> Result<Vec<RecipientId>, Fault> {
    let sql = "SELECT DISTINCT x.recipient_id FROM attempts a JOIN attempt_recipients x ON x.attempt_id = a.id
               WHERE a.message_id = ? AND (x.outcome IN ('accepted', 'unknown') OR a.phase = 'committing')";
    let rows = tx.rows(sql, &args![message]).await?;
    rows.iter().map(|row| row.parse("recipient_id")).collect()
}

impl Store {
    pub(crate) async fn take_order(
        &self,
        tx: &mut Tx,
        (scope, id): (Scope, MessageId),
        order: OperatorOrder,
        now: Timestamp,
    ) -> Result<OrderOutcome, Fault> {
        let job = lock_job(tx, scope, id).await?;
        let mut journal = Journal::new(id);
        let lifecycle = JobLifecycle::from_storage(job.state);
        let mut outcome = OrderOutcome {
            state: job.state,
            in_effect: true,
            may_have_been_sent: job.state == JobState::Leased
                || !handed_over(tx, id).await?.is_empty(),
        };
        match lifecycle.take_order(job.requested, order)? {
            Ordered::Unchanged => return Ok(outcome),
            Ordered::Later(requested) => {
                tx.execute(
                    "UPDATE jobs SET requested_order = ?, updated_at = ? WHERE id = ?",
                    &args![requested.map(OperatorOrder::as_str), now, job.id],
                )
                .await?;
                journal.operator("order_requested", json!({ "order": order }));
                outcome.in_effect = requested.is_none();
            }
            Ordered::Now(state) => {
                if state == JobState::Cancelled {
                    let mut left = recipients::load(tx, id).await?;
                    left.retain(|(_, state)| state.is_pending());
                    if let Some((_, state)) = left.first() {
                        let change = Change::new(
                            &left,
                            RecipientLifecycle::from_storage(*state).cancel()?.state(),
                            Some("cancelled"),
                        );
                        recipients::change(tx, &mut journal, &job.subject, change, now).await?;
                    }
                    lifecycle.cancel(recipient_states(tx, id).await?)?;
                }
                let ending = Ending {
                    state,
                    reason: (state == JobState::Cancelled).then_some("cancelled"),
                    run_at: job.run_at,
                    attempt_count: job.attempt_count,
                };
                end_lease(tx, &mut journal, &job, ending, now).await?;
                outcome.state = state;
            }
        }
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(outcome)
    }

    async fn resolve_held(&self, tx: &mut Tx, request: &ResolveUnknown) -> Result<JobState, Fault> {
        let (id, now) = (request.message, request.now);
        let job = lock_job(tx, request.scope, id).await?;
        let before = recipients::load(tx, id).await?;
        let states = before.iter().map(|(_, state)| *state);
        let mut after: Vec<_> = states.map(RecipientLifecycle::from_storage).collect();
        let next = JobLifecycle::from_storage(job.state).resolve_unknown(
            &mut after,
            &request.resolution,
            job.requested,
            now >= job.expires_at,
        )?;
        let (resolution, reason) = match request.resolution {
            UnknownResolution::Accepted => ("accepted", "marked_accepted"),
            UnknownResolution::Resend(_) => ("resend", "resend_requested"),
        };
        let mut journal = Journal::new(id);
        journal.operator("unknown_resolved", json!({ "resolution": resolution }));
        let assumed = Acceptance::assumed(tx, id).await?;
        for (left, to) in before.iter().zip(after) {
            if left.1 == to.state() {
                continue;
            }
            let accepted = assumed.get(&left.0).filter(|_| to.state().is_accepted());
            let change = Change {
                attempt: accepted.map(|accepted| accepted.attempt),
                accepted,
                ..Change::new(std::slice::from_ref(left), to.state(), Some(reason))
            };
            recipients::change(tx, &mut journal, &job.subject, change, now).await?;
        }
        let ending = Ending {
            state: next.state(),
            reason: None,
            run_at: now,
            attempt_count: job.attempt_count,
        };
        end_lease(tx, &mut journal, &job, ending, now).await?;
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(next.state())
    }

    async fn load_stored(
        &self,
        tx: &mut Tx,
        scopes: &[Scope],
        id: MessageId,
        now: Timestamp,
    ) -> Result<Option<StoredMessage>, Fault> {
        let mut arguments = args![id].to_vec();
        let within = MESSAGE.within(scopes, &mut arguments);
        let sql = format!(
            "SELECT m.id, m.workspace_id, m.project_id, m.environment, m.envelope_enc, j.state, j.reason,
               p.id AS payload_id, p.body_enc, p.data_key_enc, p.key_version, p.ciphertext_sha256, p.plain_size,
               p.deleted_at, r.id AS replayed_by
             FROM messages m JOIN jobs j ON j.message_id = m.id JOIN payloads p ON p.id = m.payload_id
             LEFT JOIN messages r ON r.parent_message_id = m.id
             WHERE m.id = ? AND {within}"
        );
        let Some(row) = tx.row(sql, &arguments).await? else {
            return Ok(None);
        };
        let submission = self.open_envelope(&row, id)?;
        let suppressed: BTreeSet<_> = suppressed_recipients(tx, &[id], now)
            .await?
            .into_iter()
            .collect();
        let states = recipients::load(tx, id).await?;
        let addresses = submission.parts().recipients.as_slice();
        if states.len() != addresses.len() {
            return Err(Fault::corrupt("recipients"));
        }
        let recipients = states.into_iter().zip(addresses);
        let recipients = recipients.map(|((id, state), address)| JobRecipient {
            id,
            address: address.clone(),
            state,
            suppressed: suppressed.contains(&id),
        });
        let attempts = "SELECT account_id, outcome, started_at, finished_at FROM attempts
                        WHERE message_id = ? AND phase = 'finished' ORDER BY ordinal";
        let attempts = tx.rows(attempts, &args![id]).await?;
        let attempts = attempts.iter().map(|row| {
            Ok(PastAttemptRow {
                account: row.parse("account_id")?,
                outcome: row.parse("outcome")?,
                started_at: row.time("started_at")?,
                finished_at: row.time("finished_at")?,
            })
        });
        Ok(Some(StoredMessage {
            id,
            payload: sealed_payload(&row)?,
            payload_deleted: row.opt_int("deleted_at")?.is_some(),
            payload_damaged: row
                .opt_text("reason")?
                .is_some_and(|reason| reason.ends_with("_integrity")),
            job: row.parse("state")?,
            recipients: recipients.collect(),
            handed_over: handed_over(tx, id).await?,
            attempts: attempts.collect::<Result<_, Fault>>()?,
            sender_allowed: sender_allowed(tx, &submission, now).await?,
            project_open: took_mail(tx, submission.parts().tenant).await? == Some(true),
            replayed_by: row.opt_parse("replayed_by")?,
            submission,
        }))
    }

    async fn create_replay(
        &self,
        tx: &mut Tx,
        (scopes, id): (&[Scope], MessageId),
        terms: ReplayTerms,
        order: &ReplayOrder,
    ) -> Result<End<Replayed>, Fault> {
        let refuse = |refusal, existing| Ok(End::Rollback(Replayed::Refused(refusal, existing)));
        // Retention locks the row too, and then sees that the new message needs the body.
        tx.execute(
            "UPDATE payloads SET created_at = created_at WHERE id = (SELECT payload_id FROM messages WHERE id = ?)",
            &args![id],
        )
        .await?;
        let Some(original) = self.load_stored(tx, scopes, id, terms.now).await? else {
            return refuse(ReplayRefusal::NotFound, None);
        };
        let replay = match replay::check(&original.replay_source(), terms) {
            Ok(replay) => replay,
            Err(refusal) => return refuse(refusal, original.replayed_by),
        };
        let submission = original.replayed_submission(&replay, terms.now);
        let submission = submission.map_err(|_| Fault::corrupt("submission"))?;
        let recipients = order.ids.recipients.iter().copied();
        let request = AcceptRequest {
            submission_id: order.ids.submission,
            message_id: order.ids.message,
            job_id: order.ids.job,
            recipient_ids: recipients.take(replay.recipients.len()).collect(),
            request_id: order.request,
            external_request_id: None,
            external_message_id: None,
            smtp_session_id: None,
            client: None,
            parent_message_id: Some(id),
            submission,
            payload: original.payload,
            fingerprint: [0; 32],
            idempotency_expires_at: terms.now,
            lease: None,
        };
        let sealed = self.seal(&request)?;
        let suppressed = suppressed_now(tx, &request, &sealed, terms.now).await?;
        let origin = origin_columns(&request.submission.parts().origin);
        insert_submission(tx, &request, &origin).await?;
        self.insert_message(tx, &request, &sealed, &suppressed)
            .await?;
        let mut journal = Journal::new(id);
        journal.operator("replayed", json!({ "replay": order.ids.message }));
        journal.write(tx, &mut self.ids(terms.now)).await?;
        Ok(End::Commit(Replayed::Created))
    }

    async fn load_depths(&self, scopes: &[Scope]) -> Result<Vec<QueueDepth>, Fault> {
        let mut tx = self.db.read().await?;
        let pauses = load_pauses(&mut tx).await?;
        let mut arguments = Vec::new();
        let within = JOB.within(scopes, &mut arguments);
        let sql = format!(
            "SELECT j.workspace_id, j.project_id, j.environment, j.class, j.state, COUNT(*) AS jobs,
               MIN(j.created_at) AS oldest_at
             FROM jobs j WHERE {OPEN} AND {within}
             GROUP BY j.workspace_id, j.project_id, j.environment, j.class, j.state
             ORDER BY j.project_id, j.environment, j.class, j.state"
        );
        let rows = tx.rows(sql, &arguments).await?;
        rows.iter()
            .map(|row| {
                let (tenant, class) = (tenant(row)?, row.parse("class")?);
                Ok(QueueDepth {
                    tenant,
                    class,
                    state: row.parse("state")?,
                    paused: is_paused(&pauses, tenant, class),
                    jobs: row.number("jobs")?,
                    oldest_at: row.time("oldest_at")?,
                })
            })
            .collect()
    }

    async fn load_jobs(
        &self,
        scopes: &[Scope],
        filter: JobFilter,
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Vec<QueuedJob>, Fault> {
        let mut tx = self.db.read().await?;
        let pauses = load_pauses(&mut tx).await?;
        let mut arguments = args![after.map(|id| id.to_string()).unwrap_or_default()].to_vec();
        let mut conditions = vec![JOB.within(scopes, &mut arguments)];
        match filter.state {
            Some(state) => {
                conditions.push("j.state = ?".to_owned());
                arguments.push(state.as_str().into());
            }
            None => conditions.push(OPEN.to_owned()),
        }
        if let Some(class) = filter.class {
            conditions.push("j.class = ?".to_owned());
            arguments.push(class.as_str().into());
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT j.id, j.message_id, j.workspace_id, j.project_id, j.environment, j.class, j.state, j.reason,
               j.run_at, j.expires_at, j.first_attempt_at, j.attempt_count, j.requested_order, j.created_at
             FROM jobs j WHERE j.id > ? AND {} ORDER BY j.id LIMIT ?",
            conditions.join(" AND ")
        );
        let rows = tx.rows(sql, &arguments).await?;
        rows.iter()
            .map(|row| {
                let (tenant, class) = (tenant(row)?, row.parse("class")?);
                let state: JobState = row.parse("state")?;
                Ok(QueuedJob {
                    id: row.parse("id")?,
                    message: row.parse("message_id")?,
                    tenant,
                    class,
                    state,
                    reason: row.opt_text("reason")?.map(str::to_owned),
                    run_at: planned(row)?.filter(|_| !state.is_terminal()),
                    expires_at: row.time("expires_at")?,
                    first_attempt_at: row.opt_time("first_attempt_at")?,
                    attempt_count: row.number("attempt_count")?,
                    requested: row.opt_parse("requested_order")?,
                    paused: is_paused(&pauses, tenant, class),
                    created_at: row.time("created_at")?,
                })
            })
            .collect()
    }

    async fn visible_pauses(&self, scopes: &[Scope]) -> Result<Vec<QueuePause>, Fault> {
        let mut tx = self.db.read().await?;
        let mut found = Vec::new();
        for (lane, class, reason, paused_at) in load_pauses(&mut tx).await? {
            let tenant = match lane.split_once('/') {
                None => None,
                Some((project, environment)) => {
                    let damaged = || Fault::corrupt("lane");
                    let project: ProjectId = project.parse().map_err(|_| damaged())?;
                    let environment: Environment = environment.parse().map_err(|_| damaged())?;
                    let sql = "SELECT workspace_id FROM projects WHERE id = ?";
                    let row = tx.row(sql, &args![project]).await?.ok_or_else(damaged)?;
                    Some(TenantScope {
                        workspace: row.parse::<WorkspaceId>("workspace_id")?,
                        project,
                        environment,
                    })
                }
            };
            let class = (!class.is_empty()).then(|| class.parse()).transpose();
            let class = class.map_err(|_| Fault::corrupt("class"))?;
            let part = QueuePart { tenant, class };
            let own = part.scope();
            if scopes.iter().any(|s| s.contains(own) || own.contains(*s)) {
                found.push(QueuePause {
                    part,
                    reason,
                    paused_at,
                });
            }
        }
        Ok(found)
    }

    async fn load_held(
        &self,
        scopes: &[Scope],
        after: Option<JobId>,
        limit: u32,
    ) -> Result<Vec<HeldMessage>, Fault> {
        let mut arguments = args![after.map(|id| id.to_string()).unwrap_or_default()].to_vec();
        let within = JOB.within(scopes, &mut arguments);
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT j.id, j.message_id, j.workspace_id, j.project_id, j.environment, j.class, j.updated_at,
               j.expires_at, j.run_at, a.id AS attempt_id, a.account_id, c.name AS account_name, a.upstream_id,
               (SELECT COUNT(*) FROM recipients r WHERE r.message_id = j.message_id AND r.state = 'unknown')
                 AS unknown_recipients,
               (SELECT COUNT(*) FROM recipients r WHERE r.message_id = j.message_id
                  AND r.state IN ('queued', 'deferred')) AS waiting_recipients
             FROM jobs j JOIN attempts a ON a.job_id = j.id JOIN accounts c ON c.id = a.account_id
             WHERE j.state = 'held' AND j.id > ? AND {within}
               AND a.ordinal = (SELECT MAX(o.ordinal) FROM attempts o WHERE o.job_id = j.id)
             ORDER BY j.id LIMIT ?"
        );
        let rows = self.db.read().await?.rows(sql, &arguments).await?;
        rows.iter()
            .map(|row| {
                Ok(HeldMessage {
                    job: row.parse("id")?,
                    message: row.parse("message_id")?,
                    tenant: tenant(row)?,
                    class: row.parse("class")?,
                    held_since: row.time("updated_at")?,
                    expires_at: row.time("expires_at")?,
                    repeats_at: planned(row)?,
                    attempt: row.parse("attempt_id")?,
                    account: row.parse("account_id")?,
                    account_name: row.text("account_name")?.to_owned(),
                    upstream_id: row.opt_text("upstream_id")?.map(str::to_owned),
                    unknown_recipients: row.number("unknown_recipients")?,
                    waiting_recipients: row.number("waiting_recipients")?,
                })
            })
            .collect()
    }

    async fn load_dead_letters(
        &self,
        scopes: &[Scope],
        filter: &DeadLetterFilter,
        after: Option<DeadLetterCursor>,
        limit: u32,
    ) -> Result<Vec<DeadLetter>, Fault> {
        let mut arguments = Vec::new();
        let mut conditions = vec![MESSAGE.within(scopes, &mut arguments)];
        let mut require = |condition: &str, values: &[Arg<'static>]| {
            conditions.push(condition.to_owned());
            arguments.extend_from_slice(values);
        };
        if let Some(reason) = &filter.reason {
            require("m.dead_reason = ?", &args![reason.clone()]);
        }
        if let Some(provider) = &filter.provider {
            require(
                "EXISTS (SELECT 1 FROM attempts a JOIN accounts c ON c.id = a.account_id
                         WHERE a.message_id = m.id AND c.provider = ?)",
                &args![provider.as_str().to_owned()],
            );
        }
        if let Some(class) = filter.class {
            require("m.class = ?", &args![class.as_str()]);
        }
        if let Some(from) = filter.from {
            require("m.dead_at >= ?", &args![from]);
        }
        if let Some(to) = filter.to {
            require("m.dead_at < ?", &args![to]);
        }
        if let Some(after) = after {
            require(
                "(m.dead_at < ? OR (m.dead_at = ? AND m.id < ?))",
                &args![after.ended_at, after.ended_at, after.message],
            );
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT m.id, m.workspace_id, m.project_id, m.environment, m.class, m.dead_at, m.dead_reason,
               m.created_at, m.expires_at, m.recipient_count, p.deleted_at, r.id AS replayed_by,
               (SELECT COUNT(*) FROM recipients x WHERE x.message_id = m.id
                  AND x.state IN ('rejected', 'expired', 'dead')) AS failed_recipients,
               (SELECT COUNT(*) FROM messages u WHERE u.payload_id = m.payload_id AND u.finished_at IS NULL) AS users,
               (SELECT MAX(u.finished_at) FROM messages u WHERE u.payload_id = m.payload_id) AS last_use
             FROM messages m JOIN payloads p ON p.id = m.payload_id
             LEFT JOIN messages r ON r.parent_message_id = m.id
             WHERE m.dead_at IS NOT NULL AND {} ORDER BY m.dead_at DESC, m.id DESC LIMIT ?",
            conditions.join(" AND ")
        );
        let mut tx = self.db.read().await?;
        let kept = settings::current(&mut tx).await?.settings.retention;
        let rows = tx.rows(sql, &arguments).await?;
        let ids = rows.iter().map(|row| row.parse("id"));
        let ids: Vec<MessageId> = ids.collect::<Result<_, _>>()?;
        let mut attempts: BTreeMap<_, _> = attempts_of(&mut tx, &ids).await?;
        rows.iter()
            .zip(ids)
            .map(|(row, id)| {
                let attempts = attempts.remove(&id).unwrap_or_default();
                let payload_deleted = row.opt_int("deleted_at")?.is_some();
                let is_kept = row.int("users")? == 0 && !payload_deleted;
                let last_use = row.opt_time("last_use")?.filter(|_| is_kept);
                Ok(DeadLetter {
                    message: id,
                    tenant: tenant(row)?,
                    class: row.parse("class")?,
                    reason: row.text("dead_reason")?.to_owned(),
                    created_at: row.time("created_at")?,
                    ended_at: row.time("dead_at")?,
                    expires_at: row.time("expires_at")?,
                    failed_recipients: row.number("failed_recipients")?,
                    recipient_count: row.number("recipient_count")?,
                    policy: attempts.last().map(|a| (a.policy_id, a.policy_version)),
                    payload_kept_until: last_use.map(|at| at.plus(kept.bodies())),
                    payload_deleted,
                    replayed_by: row.opt_parse("replayed_by")?,
                    attempts,
                })
            })
            .collect()
    }
}

/// When the job is due, unless it waits for somebody.
fn planned(row: &Row) -> Result<Option<Timestamp>, Fault> {
    Ok(Some(row.time("run_at")?).filter(|at| *at != NEVER))
}

impl MessageControl for Store {
    fn place<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<MessagePlace>> {
        Box::pin(async move {
            let mut arguments = args![id].to_vec();
            let within = MESSAGE.within(scopes, &mut arguments);
            let sql = format!(
                "SELECT m.workspace_id, m.project_id, m.environment, m.parent_message_id FROM messages m
                 WHERE m.id = ? AND {within}"
            );
            let row = self.db.read().await?.row(sql, &arguments).await?;
            let place = row.map(|row| {
                Ok::<_, Fault>(MessagePlace {
                    tenant: tenant(&row)?,
                    parent: row.opt_parse("parent_message_id")?,
                })
            });
            Ok(place.transpose()?)
        })
    }

    fn order(
        &self,
        scope: Scope,
        id: MessageId,
        order: OperatorOrder,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, OrderOutcome> {
        Box::pin(async move {
            let taken = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.take_order(tx, (scope, id), order, now).await?)
            });
            Ok(taken?)
        })
    }

    fn resolve(&self, request: ResolveUnknown, audit: AuditEntry) -> Changing<'_, JobState> {
        Box::pin(async move {
            let resolved = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.resolve_held(tx, &request).await?)
            });
            Ok(resolved?)
        })
    }

    fn pause_queue(&self, pause: NewQueuePause, audit: AuditEntry) -> Changing<'_, u64> {
        Box::pin(async move {
            let (lane, class) = part_columns(pause.part);
            let paused = audited!(self, std::slice::from_ref(&audit), |tx| {
                let old = "DELETE FROM queue_pauses WHERE lane = ? AND class = ?";
                tx.execute(old, &args![&lane, class]).await?;
                tx.execute(
                    "INSERT INTO queue_pauses (lane, class, reason, paused_at) VALUES (?, ?, ?, ?)",
                    &args![&lane, class, pause.reason.as_str(), pause.now],
                )
                .await?;
                let row = tx
                    .row(
                        "SELECT COUNT(*) AS n FROM jobs WHERE state = 'leased' AND ? IN ('', lane)
                         AND ? IN ('', class)",
                        &args![&lane, class],
                    )
                    .await?;
                End::Commit(row.ok_or(Fault::corrupt("jobs"))?.number("n")?)
            });
            Ok(paused?)
        })
    }

    fn resume_queue(&self, part: QueuePart, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let (lane, class) = part_columns(part);
            let resumed = audited!(self, std::slice::from_ref(&audit), |tx| {
                let old = "DELETE FROM queue_pauses WHERE lane = ? AND class = ?";
                if tx.execute(old, &args![&lane, class]).await? == 0 {
                    return Err(Fault::NotFound);
                }
                End::Commit(())
            });
            Ok(resumed?)
        })
    }

    fn stored_message<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        now: Timestamp,
    ) -> Reading<'a, Option<StoredMessage>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            Ok(self.load_stored(&mut tx, scopes, id, now).await?)
        })
    }

    fn replay<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        terms: ReplayTerms,
        order: ReplayOrder,
        audit: AuditEntry,
    ) -> Changing<'a, Replayed> {
        Box::pin(async move {
            let replayed = audited!(self, std::slice::from_ref(&audit), |tx| {
                self.create_replay(tx, (scopes, id), terms, &order).await?
            });
            Ok(replayed?)
        })
    }
}

impl QueueViews for Store {
    fn depths<'a>(&'a self, scopes: &'a [Scope]) -> Reading<'a, Vec<QueueDepth>> {
        Box::pin(async move { Ok(self.load_depths(scopes).await?) })
    }

    fn jobs<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: JobFilter,
        after: Option<JobId>,
        limit: u32,
    ) -> Reading<'a, Vec<QueuedJob>> {
        Box::pin(async move { Ok(self.load_jobs(scopes, filter, after, limit).await?) })
    }

    fn pauses<'a>(&'a self, scopes: &'a [Scope]) -> Reading<'a, Vec<QueuePause>> {
        Box::pin(async move { Ok(self.visible_pauses(scopes).await?) })
    }

    fn held<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<JobId>,
        limit: u32,
    ) -> Reading<'a, Vec<HeldMessage>> {
        Box::pin(async move { Ok(self.load_held(scopes, after, limit).await?) })
    }

    fn dead_letters<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a DeadLetterFilter,
        after: Option<DeadLetterCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<DeadLetter>> {
        Box::pin(async move { Ok(self.load_dead_letters(scopes, filter, after, limit).await?) })
    }
}
