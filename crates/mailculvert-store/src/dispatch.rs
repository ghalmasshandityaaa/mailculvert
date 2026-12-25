//! Leased dispatch (architecture sections 5, 6 and 8).
//!
//! Every write first locks the job row through its fence. A worker whose lease ended changes no row there
//! and gets `Lost` before it can touch anything else.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{MutexGuard, PoisonError},
};

use mailculvert_app::ports::{
    ClaimRequest, ClaimedJob, DispatchStore, JobOrder, JobRecipient, Lease, LeaseError,
    PastAttemptRow, PrepareAttempt, Prepared, Recheck, RecipientSettlement, ReleaseJob, Reply,
    RoutingInputs, SealedPayload, SettleAttempt, StoreError,
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{
        AccountId, AttemptId, CredentialId, JobId, MessageId, PolicyId, ProjectId, RecipientId,
        WorkspaceId,
    },
    quota::LimitOwner,
    routing::Cursors,
    rules::SenderPattern,
    state::{
        AccountState, AttemptLifecycle, AttemptOutcome, AttemptPhase, JobLifecycle, JobState,
        LeaseEnd, MessageState, OperatorOrder, RecipientLifecycle, RecipientOutcome,
        RecipientState,
    },
    submission::{EnvelopeSender, Environment, MessageClass, Origin, Submission, TenantScope},
    time::Timestamp,
};
use serde_json::json;

use crate::{
    KEY_CHARS, Store,
    cipher::DAMAGED,
    clip,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    journal::{Journal, ReplyCodes},
    quota,
    recover::LEASE_EXPIRED,
    routing::serves,
    signed,
};

const ERROR_CHARS: usize = 1000;
/// `run_at` of a job that waits for an event or an operator.
pub(crate) const NEVER: Timestamp = Timestamp::from_micros(i64::MAX);

/// A job row that this transaction has locked.
pub(crate) struct Job {
    pub id: JobId,
    pub message: MessageId,
    pub tenant: TenantScope,
    pub credential: Option<CredentialId>,
    pub class: MessageClass,
    pub state: JobState,
    pub fence: i64,
    pub attempt_count: i64,
    pub run_at: Timestamp,
    pub expires_at: Timestamp,
    pub requested: Option<OperatorOrder>,
    size: i64,
}

impl Job {
    pub async fn load(tx: &mut Tx, id: JobId) -> Result<Self, Fault> {
        let row = tx
            .row(
                "SELECT j.message_id, j.class, j.state, j.fence, j.attempt_count, j.run_at, j.expires_at,
                   j.requested_order,
                   m.workspace_id, m.project_id, m.environment, m.size_bytes, s.credential_id
                 FROM jobs j JOIN messages m ON m.id = j.message_id JOIN submissions s ON s.id = m.submission_id
                 WHERE j.id = ?",
                &args![id],
            )
            .await?
            .ok_or(Fault::corrupt("job"))?;
        Ok(Self {
            id,
            message: row.parse("message_id")?,
            tenant: tenant(&row)?,
            credential: row.opt_parse("credential_id")?,
            class: row.parse("class")?,
            state: row.parse("state")?,
            fence: row.int("fence")?,
            attempt_count: row.int("attempt_count")?,
            run_at: row.time("run_at")?,
            expires_at: row.time("expires_at")?,
            requested: row.opt_parse("requested_order")?,
            size: row.int("size_bytes")?,
        })
    }

    async fn lock(tx: &mut Tx, lease: Lease, now: Timestamp) -> Result<Self, Fault> {
        let owned = tx
            .execute(
                "UPDATE jobs SET updated_at = ? WHERE id = ? AND fence = ? AND state = 'leased'",
                &args![now, lease.job, lease.fence],
            )
            .await?;
        if owned == 0 {
            return Err(Fault::Lost);
        }
        Self::load(tx, lease.job).await
    }
}

pub(crate) fn tenant(row: &Row) -> Result<TenantScope, Fault> {
    Ok(TenantScope {
        workspace: row.parse::<WorkspaceId>("workspace_id")?,
        project: row.parse::<ProjectId>("project_id")?,
        environment: row.parse::<Environment>("environment")?,
    })
}

pub(crate) struct Attempt {
    pub id: AttemptId,
    pub lifecycle: AttemptLifecycle,
    account: AccountId,
    ordinal: i64,
    fence: i64,
    started_at: Timestamp,
}

impl Attempt {
    pub async fn latest(tx: &mut Tx, job: JobId) -> Result<Option<Self>, Fault> {
        let row = tx
            .row(
                "SELECT id, account_id, ordinal, fence, phase, outcome, started_at FROM attempts
                 WHERE job_id = ? ORDER BY ordinal DESC LIMIT 1",
                &args![job],
            )
            .await?;
        let Some(row) = row else { return Ok(None) };
        let phase: AttemptPhase = row.parse("phase")?;
        Ok(Some(Self {
            id: row.parse("id")?,
            lifecycle: AttemptLifecycle::from_storage(phase, row.opt_parse("outcome")?)
                .map_err(|_| Fault::corrupt("attempt phase"))?,
            account: row.parse("account_id")?,
            ordinal: row.int("ordinal")?,
            fence: row.int("fence")?,
            started_at: row.time("started_at")?,
        }))
    }

    /// The attempt this lease is working on. A job has one open attempt at a time, the latest.
    async fn owned(tx: &mut Tx, lease: Lease, id: AttemptId) -> Result<Self, Fault> {
        Self::latest(tx, lease.job)
            .await?
            .filter(|attempt| attempt.id == id && attempt.fence == lease.fence)
            .ok_or(Fault::Lost)
    }

    pub async fn recipients(
        &self,
        tx: &mut Tx,
    ) -> Result<Vec<(RecipientId, RecipientState)>, Fault> {
        let rows = tx
            .rows(
                "SELECT r.id, r.state FROM attempt_recipients a JOIN recipients r ON r.id = a.recipient_id
                 WHERE a.attempt_id = ?",
                &args![self.id],
            )
            .await?;
        rows.iter()
            .map(|row| Ok((row.parse("id")?, row.parse("state")?)))
            .collect()
    }
}

/// What an attempt achieved for one recipient.
pub(crate) struct Achieved {
    pub recipient: RecipientId,
    pub from: RecipientState,
    pub to: RecipientState,
    pub outcome: RecipientOutcome,
    pub codes: ReplyCodes,
}

fn codes(reply: Option<&Reply>) -> ReplyCodes {
    reply.map_or_else(ReplyCodes::default, |reply| ReplyCodes {
        smtp: Some(i64::from(reply.code)),
        enhanced: reply.enhanced.as_deref().map(|code| clip(code, KEY_CHARS)),
    })
}

/// Records the end of an attempt: `closed` for the attempt, `achieved` for every recipient it covered.
/// The quota is settled by the caller, the job keeps its state.
pub(crate) async fn close_attempt(
    tx: &mut Tx,
    journal: &mut Journal,
    (job, attempt): (&Job, &Attempt),
    closed: AttemptLifecycle,
    achieved: &[Achieved],
    (upstream_id, reply): (Option<&str>, Option<&Reply>),
    now: Timestamp,
) -> Result<(), Fault> {
    let outcome = closed.outcome().ok_or(Fault::corrupt("attempt outcome"))?;
    let reply_codes = codes(reply);
    let accepted = achieved.iter();
    let accepted = accepted.filter(|one| one.outcome == RecipientOutcome::Accepted);
    let accepted = accepted.count();
    tx.execute(
        "UPDATE attempts SET phase = ?, outcome = ?, upstream_id = ?, smtp_code = ?, enhanced_code = ?, error = ?,
           finished_at = ? WHERE id = ?",
        &args![
            closed.phase().as_str(),
            outcome.as_str(),
            upstream_id.map(|id| clip(id, KEY_CHARS)),
            reply_codes.smtp,
            reply_codes.enhanced.as_deref(),
            reply
                .filter(|_| outcome != AttemptOutcome::Accepted)
                .map(|reply| clip(&reply.text, ERROR_CHARS)),
            now,
            attempt.id,
        ],
    )
    .await?;
    journal.attempt(
        attempt.id,
        "attempt_finished",
        json!({
            "outcome": outcome,
            "recipients": achieved.len(),
            "accepted": accepted,
            "smtp_code": reply_codes.smtp,
            "enhanced_code": reply_codes.enhanced,
        }),
    );

    // Most attempts end the same way for every recipient, so equal results share their statements.
    let mut groups: Vec<(&Achieved, Vec<Arg<'_>>)> = Vec::new();
    for one in achieved {
        let same = |other: &Achieved| {
            (other.outcome, other.to, &other.codes) == (one.outcome, one.to, &one.codes)
        };
        match groups.iter_mut().find(|(first, _)| same(first)) {
            Some((_, ids)) => ids.push(one.recipient.into()),
            None => groups.push((one, vec![one.recipient.into()])),
        }
        if one.from != one.to {
            journal.recipient(
                one.recipient,
                Some(attempt.id),
                (one.from, one.to),
                Some(one.outcome.as_str()),
                &one.codes,
            );
        }
    }
    for (first, ids) in groups {
        let accepted = first.outcome == RecipientOutcome::Accepted;
        for ids in ids.chunks(500) {
            let marks = marks(ids.len());
            let mut args = args![
                first.outcome.as_str(),
                first.codes.smtp,
                first.codes.enhanced.as_deref(),
                attempt.id
            ]
            .to_vec();
            args.extend_from_slice(ids);
            tx.execute(
                format!(
                    "UPDATE attempt_recipients SET outcome = ?, smtp_code = ?, enhanced_code = ?
                     WHERE attempt_id = ? AND recipient_id IN ({marks})"
                ),
                &args,
            )
            .await?;
            let mut args = args![
                first.to.as_str(),
                (!accepted).then_some(first.outcome.as_str()),
                first.codes.smtp,
                first.codes.enhanced.as_deref(),
                accepted.then_some(attempt.id),
                now,
            ]
            .to_vec();
            args.extend_from_slice(ids);
            tx.execute(
                format!(
                    "UPDATE recipients SET state = ?, reason = ?, smtp_code = ?, enhanced_code = ?,
                       accepted_attempt_id = COALESCE(accepted_attempt_id, ?), updated_at = ?
                     WHERE id IN ({marks})"
                ),
                &args,
            )
            .await?;
        }
    }

    // `release` sets the count the worker kept. This one stands in when the worker dies before that.
    if achieved.iter().any(|one| one.outcome.is_retryable()) {
        tx.execute(
            "UPDATE jobs SET attempt_count = attempt_count + 1 WHERE id = ?",
            &args![job.id],
        )
        .await?;
    }
    journal.metric(json!({
        "kind": "attempt_finished",
        "attempt": attempt.id,
        "message": job.message,
        "account": attempt.account,
        "workspace": job.tenant.workspace,
        "project": job.tenant.project,
        "environment": job.tenant.environment,
        "class": job.class,
        "ordinal": attempt.ordinal,
        "outcome": outcome,
        "recipients": achieved.len(),
        "accepted": accepted,
        "bytes": job.size,
        "started_at": attempt.started_at,
        "finished_at": now,
    }));
    Ok(())
}

/// The distinct states of a message's recipients, which is all that the derived states depend on.
pub(crate) async fn recipient_states(
    tx: &mut Tx,
    message: MessageId,
) -> Result<Vec<RecipientState>, Fault> {
    let rows = tx
        .rows(
            "SELECT DISTINCT state FROM recipients WHERE message_id = ?",
            &args![message],
        )
        .await?;
    rows.iter().map(|row| row.parse("state")).collect()
}

async fn derive_message(tx: &mut Tx, message: MessageId) -> Result<Vec<RecipientState>, Fault> {
    let states = recipient_states(tx, message).await?;
    let state =
        MessageState::derive(states.iter().copied()).ok_or(Fault::corrupt("message state"))?;
    tx.execute(
        "UPDATE messages SET state = ? WHERE id = ?",
        &args![state.as_str(), message],
    )
    .await?;
    Ok(states)
}

pub(crate) struct Ending<'a> {
    pub state: JobState,
    pub reason: Option<&'a str>,
    pub run_at: Timestamp,
    pub attempt_count: i64,
}

/// Gives up the lease and derives the message state from its recipients.
pub(crate) async fn end_lease(
    tx: &mut Tx,
    journal: &mut Journal,
    job: &Job,
    ending: Ending<'_>,
    now: Timestamp,
) -> Result<(), Fault> {
    let state = ending.state;
    // An order that arrived after the worker's last look stays, and the next worker finds it.
    let order_met = state.is_terminal() || state == JobState::Paused;
    tx.execute(
        "UPDATE jobs SET state = ?, reason = ?, run_at = ?, attempt_count = ?, lease_owner = NULL,
           lease_expires_at = NULL, requested_order = CASE WHEN ? = 1 THEN NULL ELSE requested_order END,
           updated_at = ? WHERE id = ?",
        &args![
            state.as_str(),
            ending.reason,
            ending.run_at,
            ending.attempt_count,
            order_met,
            now,
            job.id
        ],
    )
    .await?;
    let states = derive_message(tx, job.message).await?;
    if state.is_terminal() {
        let is_failed = |state: &RecipientState| {
            matches!(
                state,
                RecipientState::Rejected | RecipientState::Expired | RecipientState::Dead
            )
        };
        let mut dead = None;
        if states.iter().any(is_failed) {
            let first = "SELECT reason FROM recipients WHERE message_id = ? AND reason IS NOT NULL
                         AND state IN ('rejected', 'expired', 'dead') ORDER BY position LIMIT 1";
            let first = tx.row(first, &args![job.message]).await?;
            let first = first.as_ref().map(|row| row.text("reason")).transpose()?;
            let reason = ending.reason.or(first).unwrap_or(state.as_str());
            dead = Some((now, reason.to_owned()));
        }
        tx.execute(
            "UPDATE messages SET finished_at = ?, dead_at = ?, dead_reason = ? WHERE id = ?",
            &args![
                now,
                dead.as_ref().map(|(at, _)| *at),
                dead.as_ref().map(|(_, reason)| reason.as_str()),
                job.message
            ],
        )
        .await?;
    }
    journal.job(job.state, state, ending.reason, job.fence);
    Ok(())
}

const fn lease_end(state: JobState) -> Option<LeaseEnd> {
    Some(match state {
        JobState::Queued => LeaseEnd::Requeue,
        JobState::Deferred => LeaseEnd::Defer,
        JobState::Paused => LeaseEnd::Pause,
        JobState::Held => LeaseEnd::Hold,
        JobState::Done => LeaseEnd::Done,
        JobState::Dead => LeaseEnd::Dead,
        JobState::Expired => LeaseEnd::Expire,
        JobState::Cancelled => LeaseEnd::Cancel,
        JobState::Scheduled | JobState::Leased => return None,
    })
}

/// Recipients of these messages that may not get mail now.
pub(crate) async fn suppressed_recipients(
    tx: &mut Tx,
    messages: &[MessageId],
    now: Timestamp,
) -> Result<Vec<RecipientId>, Fault> {
    let sql = format!(
        "SELECT DISTINCT r.id FROM recipients r
         JOIN messages m ON m.id = r.message_id
         JOIN suppressions s ON s.address_mac = r.address_mac AND s.workspace_id = m.workspace_id
         WHERE (s.project_key = '' OR s.project_key = m.project_id) AND (s.expires_at IS NULL OR s.expires_at > ?)
           AND r.message_id IN ({})",
        marks(messages.len())
    );
    let mut args = vec![Arg::from(now)];
    args.extend(messages.iter().map(|id| Arg::from(*id)));
    let rows = tx.rows(sql, &args).await?;
    rows.iter().map(|row| row.parse("id")).collect()
}

/// What takes turns: the jobs of one project environment.
#[derive(Clone)]
struct Candidate {
    id: JobId,
    lane: String,
}

/// The next `limit` due jobs of a class: the first of every lane, then the second of every lane, and so
/// on. Each round goes through the lanes in ID order, starting behind `last`. Takes no lock,
/// because PostgreSQL allows none on a ranking.
async fn candidates(
    tx: &mut Tx,
    class: MessageClass,
    now: Timestamp,
    last: Option<&str>,
    limit: usize,
) -> Result<Vec<Candidate>, Fault> {
    let (sql, class_arguments) = tx.dialect().due_lanes();
    let mut arguments = vec![Arg::from(class.as_str()); class_arguments];
    let behind = last.unwrap_or_default();
    arguments.extend(args![now, class.as_str(), behind, signed(limit as u64)?]);
    let lanes = tx.rows(sql, &arguments).await?;

    // With one job from every other lane, no lane can contribute more than this.
    let depth = signed((limit - lanes.len().min(limit) + 1) as u64)?;
    let mut ranked = Vec::new();
    // SQLite allows 500 terms in a compound SELECT.
    for lanes in lanes.chunks(200) {
        let mut sql = String::new();
        let mut arguments = Vec::with_capacity(lanes.len() * 4);
        for (i, lane) in lanes.iter().enumerate() {
            let union = if i == 0 { "" } else { " UNION ALL " };
            sql.push_str(union);
            sql.push_str("SELECT id, lane, due_at FROM (SELECT id, lane, due_at FROM jobs {FORCE jobs_due}
                          WHERE class = ? AND due_lane = ? AND due_at <= ? ORDER BY due_at, id LIMIT ?) q");
            sql.push_str(&i.to_string());
            arguments.extend(args![class.as_str(), lane.text("lane")?, now, depth]);
        }
        let mut due = Vec::new();
        for row in tx.rows(sql, &arguments).await? {
            due.push((
                row.text("lane")?.to_owned(),
                row.int("due_at")?,
                row.parse::<JobId>("id")?,
            ));
        }
        due.sort_unstable();
        let mut turn = 0_usize;
        let mut before = String::new();
        for (lane, _, id) in due {
            turn = if before == lane { turn + 1 } else { 0 };
            before.clone_from(&lane);
            ranked.push((turn, Candidate { id, lane }));
        }
    }
    let wrapped = |lane: &str| last.is_some_and(|last| lane <= last);
    ranked.sort_unstable_by(|(turn, job), (other_turn, other)| {
        let key = (turn, wrapped(&job.lane), &job.lane);
        key.cmp(&(other_turn, wrapped(&other.lane), &other.lane))
    });
    ranked.truncate(limit);
    Ok(ranked.into_iter().map(|(_, job)| job).collect())
}

/// Locks up to `count` due jobs, in order of preference. Jobs that another worker is taking right now
/// are passed over, and the search goes on behind them.
async fn lock_due(
    tx: &mut Tx,
    class: MessageClass,
    now: Timestamp,
    last: Option<&str>,
    count: usize,
) -> Result<Vec<(Candidate, JobState)>, Fault> {
    let mut locked = Vec::with_capacity(count);
    let mut tried = BTreeSet::new();
    while locked.len() < count {
        let wanted = count - locked.len();
        let mut fresh = candidates(tx, class, now, last, wanted + tried.len()).await?;
        fresh.retain(|job| !tried.contains(&job.id));
        fresh.truncate(wanted);
        if fresh.is_empty() {
            break;
        }
        tried.extend(fresh.iter().map(|job| job.id));
        let sql = format!(
            "SELECT id, state FROM jobs {{FORCE PRIMARY}} WHERE id IN ({}) AND due_at <= ? {{SKIP_LOCKED}}",
            marks(fresh.len())
        );
        let mut arguments: Vec<Arg<'_>> = fresh.iter().map(|job| job.id.into()).collect();
        arguments.push(now.into());
        let mut states = BTreeMap::new();
        for row in tx.rows(sql, &arguments).await? {
            states.insert(row.parse::<JobId>("id")?, row.parse::<JobState>("state")?);
        }
        let mine = fresh.iter();
        locked.extend(mine.filter_map(|job| Some((job.clone(), *states.get(&job.id)?))));
    }
    Ok(locked)
}

/// Claimed jobs, and the lane served last in each class.
type Claim = (Vec<ClaimedJob>, Vec<(MessageClass, String)>);

impl Store {
    pub(crate) async fn claim_jobs(
        &self,
        tx: &mut Tx,
        request: &ClaimRequest,
    ) -> Result<End<Claim>, Fault> {
        self.check_epoch(tx).await?;
        let now = request.now;
        let mut jobs = Vec::new();
        let mut served = Vec::new();
        for (class, count) in &request.quota {
            let last = self.last_served().get(class).cloned();
            let locked = lock_due(tx, *class, now, last.as_deref(), *count as usize).await?;
            served.extend(locked.last().map(|(job, _)| (*class, job.lane.clone())));
            jobs.extend(locked.into_iter().map(|(job, state)| (job.id, state)));
        }
        if jobs.is_empty() {
            return Ok(End::Rollback((Vec::new(), served)));
        }
        for (_, state) in &jobs {
            // A due held job is an idempotent replay. Only the worker knows the provider's window, so it
            // applies `JobLifecycle::claim_replay` before it sends.
            if *state != JobState::Held {
                JobLifecycle::from_storage(*state).claim()?;
            }
        }
        for chunk in jobs.chunks(500) {
            let mut arguments = args![request.lease.owner, request.lease.until, now].to_vec();
            arguments.extend(chunk.iter().map(|(id, _)| Arg::from(*id)));
            tx.execute(
                format!(
                    "UPDATE jobs SET state = 'leased', fence = fence + 1, lease_owner = ?, lease_expires_at = ?,
                       updated_at = ? WHERE id IN ({})",
                    marks(chunk.len())
                ),
                &arguments,
            )
            .await?;
        }
        let claimed = self.load_claimed(tx, &jobs, now).await?;
        Ok(End::Commit((claimed, served)))
    }

    fn last_served(&self) -> MutexGuard<'_, HashMap<MessageClass, String>> {
        self.last_served
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn load_claimed(
        &self,
        tx: &mut Tx,
        claimed: &[(JobId, JobState)],
        now: Timestamp,
    ) -> Result<Vec<ClaimedJob>, Fault> {
        let mut found = BTreeMap::new();
        for chunk in claimed.chunks(500) {
            let marks = marks(chunk.len());
            let job_ids: Vec<Arg<'_>> = chunk.iter().map(|(id, _)| Arg::from(*id)).collect();
            let jobs = tx
                .rows(
                    format!(
                        "SELECT j.id, j.fence, j.attempt_count, j.first_attempt_at, m.id AS message_id, m.workspace_id,
                           m.project_id, m.environment, m.envelope_enc, p.id AS payload_id, p.body_enc, p.data_key_enc,
                           p.key_version, p.ciphertext_sha256, p.plain_size
                         FROM jobs j JOIN messages m ON m.id = j.message_id JOIN payloads p ON p.id = m.payload_id
                         WHERE j.id IN ({marks})"
                    ),
                    &job_ids,
                )
                .await?;
            let mut attempts = BTreeMap::<JobId, Vec<PastAttemptRow>>::new();
            let rows = tx
                .rows(
                    // An attempt that our own crash ended before anything was sent says nothing about the
                    // account, so it must not put the account into its cooldown.
                    format!(
                        "SELECT job_id, account_id, outcome, started_at, finished_at FROM attempts
                         WHERE job_id IN ({marks}) AND phase = 'finished'
                           AND (error IS NULL OR error <> '{LEASE_EXPIRED}' OR smtp_code IS NOT NULL
                             OR outcome <> 'pre_submission_failure')
                         ORDER BY ordinal"
                    ),
                    &job_ids,
                )
                .await?;
            for row in &rows {
                attempts
                    .entry(row.parse("job_id")?)
                    .or_default()
                    .push(PastAttemptRow {
                        account: row.parse("account_id")?,
                        outcome: row.parse("outcome")?,
                        started_at: row.time("started_at")?,
                        finished_at: row.time("finished_at")?,
                    });
            }
            let messages = jobs
                .iter()
                .map(|row| row.parse("message_id"))
                .collect::<Result<Vec<MessageId>, _>>()?;
            let suppressed: BTreeSet<RecipientId> = suppressed_recipients(tx, &messages, now)
                .await?
                .into_iter()
                .collect();
            let message_ids: Vec<Arg<'_>> = messages.iter().map(|id| Arg::from(*id)).collect();
            let rows = tx
                .rows(
                    format!(
                        "SELECT id, message_id, state FROM recipients WHERE message_id IN ({marks})
                         ORDER BY message_id, position"
                    ),
                    &message_ids,
                )
                .await?;
            let mut recipients = BTreeMap::<MessageId, Vec<(RecipientId, RecipientState)>>::new();
            for row in &rows {
                recipients
                    .entry(row.parse("message_id")?)
                    .or_default()
                    .push((row.parse("id")?, row.parse("state")?));
            }

            for (row, message) in jobs.iter().zip(messages) {
                let id: JobId = row.parse("id")?;
                let recipients = recipients.remove(&message).unwrap_or_default();
                let submission = match self.open_envelope(row, message) {
                    Ok(submission)
                        if submission.parts().recipients.as_slice().len() == recipients.len() =>
                    {
                        submission
                    }
                    Err(Fault::Store(StoreError::Unavailable(source))) => {
                        return Err(StoreError::Unavailable(source).into());
                    }
                    // One damaged row must not keep every other job from being sent.
                    _ => {
                        tracing::error!(event = "store.envelope_damaged", job = %id);
                        self.bury(tx, id, "envelope_integrity", now).await?;
                        continue;
                    }
                };
                let addresses = submission.parts().recipients.as_slice().iter();
                let recipients = recipients
                    .into_iter()
                    .zip(addresses)
                    .map(|((id, state), address)| JobRecipient {
                        id,
                        address: address.clone(),
                        state,
                        suppressed: suppressed.contains(&id),
                    })
                    .collect();
                let job = ClaimedJob {
                    lease: Lease {
                        job: id,
                        fence: row.int("fence")?,
                    },
                    message_id: message,
                    payload: sealed_payload(row)?,
                    recipients,
                    submission,
                    attempts: attempts.remove(&id).unwrap_or_default(),
                    failed_attempts: row.number("attempt_count")?,
                    first_attempt_at: row.opt_time("first_attempt_at")?,
                };
                found.insert(id, job);
            }
        }
        let mut result: Vec<ClaimedJob> = Vec::with_capacity(found.len());
        let mut journal: Option<Journal> = None;
        for (id, state) in claimed {
            if let Some(job) = found.remove(id) {
                let journal = journal.get_or_insert_with(|| Journal::new(job.message_id));
                journal.turn_to(job.message_id);
                journal.job(*state, JobState::Leased, None, job.lease.fence);
                result.push(job);
            }
        }
        if let Some(journal) = journal {
            journal.write(tx, &mut self.ids(now)).await?;
        }
        Ok(result)
    }

    pub(crate) fn open_envelope(&self, row: &Row, message: MessageId) -> Result<Submission, Fault> {
        let context = FieldContext {
            table: "messages",
            column: "envelope_enc",
            row: &message,
            tenant: Tenant::Project(row.parse("workspace_id")?, row.parse("project_id")?),
        };
        let plain = self
            .keyring
            .open_field(&context, row.bytes("envelope_enc")?)?;
        serde_json::from_slice(plain.expose()).map_err(|_| DAMAGED)
    }

    /// Ends a leased job whose content cannot be read any more.
    async fn bury(
        &self,
        tx: &mut Tx,
        id: JobId,
        reason: &'static str,
        now: Timestamp,
    ) -> Result<(), Fault> {
        let job = Job::load(tx, id).await?;
        let mut journal = Journal::new(job.message);
        let rows = tx
            .rows(
                "SELECT id, state FROM recipients WHERE message_id = ?",
                &args![job.message],
            )
            .await?;
        for row in &rows {
            let state: RecipientState = row.parse("state")?;
            if state.is_pending() {
                let dead = RecipientLifecycle::from_storage(state).give_up()?.state();
                change_recipient(
                    tx,
                    &mut journal,
                    row.parse("id")?,
                    (state, dead),
                    reason,
                    now,
                )
                .await?;
            }
        }
        let states = recipient_states(tx, job.message).await?;
        let end = if states.contains(&RecipientState::Unknown) {
            LeaseEnd::Hold
        } else {
            LeaseEnd::Dead
        };
        let ending = Ending {
            state: JobLifecycle::from_storage(job.state)
                .settle(end, states)?
                .state(),
            reason: Some(reason),
            run_at: NEVER,
            attempt_count: job.attempt_count,
        };
        end_lease(tx, &mut journal, &job, ending, now).await?;
        journal.write(tx, &mut self.ids(now)).await
    }

    async fn prepare(
        &self,
        tx: &mut Tx,
        request: &PrepareAttempt<'_>,
        decision: &str,
    ) -> Result<End<Prepared>, Fault> {
        let now = request.now;
        let job = Job::lock(tx, request.lease, now).await?;
        self.check_epoch(tx).await?;

        // The access rule is part of the query, so an account of another tenant looks like a missing one.
        let account = tx
            .row(
                format!(
                    "SELECT a.version, a.state, a.provider, a.quota_group_id FROM accounts a
                     WHERE a.id = ? AND {}",
                    serves("a", "?")
                ),
                &args![request.account, job.tenant.workspace, job.tenant.workspace],
            )
            .await?;
        let Some(account) = account else {
            return Ok(End::Rollback(Prepared::AccountChanged));
        };
        let state: AccountState = account.parse("state")?;
        if account.int("version")? != request.account_version || !state.takes_new_mail() {
            return Ok(End::Rollback(Prepared::AccountChanged));
        }

        let latest = Attempt::latest(tx, job.id).await?;
        if latest
            .as_ref()
            .is_some_and(|attempt| attempt.lifecycle.phase() != AttemptPhase::Finished)
        {
            return Err(Fault::corrupt("open attempt"));
        }
        let sending = start_sending(tx, &job, request, latest.as_ref(), now).await?;

        let ordinal = latest.map_or(1, |attempt| attempt.ordinal + 1);
        tx.execute(
            "INSERT INTO attempts (id, job_id, message_id, ordinal, account_id, fence, policy_id, policy_version,
               decision, phase, started_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &args![
                request.attempt,
                job.id,
                job.message,
                ordinal,
                request.account,
                job.fence,
                request.decision.policy,
                i64::from(request.decision.policy_version.get()),
                decision,
                AttemptLifecycle::prepared().phase().as_str(),
                now,
            ],
        )
        .await?;
        let rows: Vec<_> = request
            .recipients
            .iter()
            .map(|id| args![request.attempt, *id])
            .collect();
        tx.insert("attempt_recipients (attempt_id, recipient_id)", &rows)
            .await?;

        let mut owners = vec![
            LimitOwner::Account(request.account),
            LimitOwner::Provider(account.parse("provider")?),
            LimitOwner::Workspace(job.tenant.workspace),
            LimitOwner::Project(job.tenant.project),
        ];
        owners.extend(
            account
                .opt_parse("quota_group_id")?
                .map(LimitOwner::QuotaGroup),
        );
        owners.extend(job.credential.map(LimitOwner::Credential));
        let mut ids = self.ids(now);
        let need = (request.load, request.charging);
        let reserved =
            match quota::reserve(tx, &mut ids, request.attempt, &owners, need, now).await? {
                Ok(reserved) => reserved,
                Err(limit) => {
                    return Ok(End::Rollback(Prepared::QuotaExhausted(Box::new(limit))));
                }
            };

        tx.execute(
            "UPDATE jobs SET first_attempt_at = COALESCE(first_attempt_at, ?) WHERE id = ?",
            &args![now, job.id],
        )
        .await?;
        if sending {
            derive_message(tx, job.message).await?;
        }
        let mut journal = Journal::new(job.message);
        journal.attempt(
            request.attempt,
            "attempt_prepared",
            json!({
                "account": request.account,
                "ordinal": ordinal,
                "recipients": request.recipients.len(),
            }),
        );
        journal.write(tx, &mut ids).await?;
        Ok(End::Commit(Prepared::Ready { reserved }))
    }

    async fn commit_point(
        &self,
        tx: &mut Tx,
        lease: Lease,
        attempt: AttemptId,
        now: Timestamp,
    ) -> Result<End<()>, Fault> {
        let job = Job::lock(tx, lease, now).await?;
        self.check_epoch(tx).await?;
        let attempt = Attempt::owned(tx, lease, attempt).await?;
        let phase = attempt.lifecycle.commit()?.phase();
        tx.execute(
            "UPDATE attempts SET phase = ?, committing_at = ? WHERE id = ?",
            &args![phase.as_str(), now, attempt.id],
        )
        .await?;
        let mut journal = Journal::new(job.message);
        journal.attempt(attempt.id, "attempt_committing", json!({}));
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(End::Commit(()))
    }

    async fn settle(&self, tx: &mut Tx, request: &SettleAttempt) -> Result<End<()>, Fault> {
        let now = request.now;
        let job = Job::lock(tx, request.lease, now).await?;
        let attempt = Attempt::owned(tx, request.lease, request.attempt).await?;
        if attempt.lifecycle.phase() == AttemptPhase::Finished {
            // The worker did not see the reply to its first call.
            return Ok(End::Rollback(()));
        }
        let closed = attempt.lifecycle.finish(request.outcome)?;

        let mut results: BTreeMap<RecipientId, &RecipientSettlement> = request
            .recipients
            .iter()
            .map(|result| (result.id, result))
            .collect();
        let mut achieved = Vec::with_capacity(results.len());
        for (recipient, from) in attempt.recipients(tx).await? {
            let result = results
                .remove(&recipient)
                .ok_or(Fault::corrupt("missing recipient result"))?;
            // Starts from the stored state, not the worker's: a provider event may have come first.
            let to = RecipientLifecycle::from_storage(from).record(result.outcome)?;
            achieved.push(Achieved {
                recipient,
                from,
                to: to.state(),
                outcome: result.outcome,
                codes: codes(result.reply.as_ref()),
            });
        }
        if !results.is_empty() {
            return Err(Fault::corrupt("result for a recipient of another attempt"));
        }

        let mut journal = Journal::new(job.message);
        close_attempt(
            tx,
            &mut journal,
            (&job, &attempt),
            closed,
            &achieved,
            (request.upstream_id.as_deref(), request.reply.as_ref()),
            now,
        )
        .await?;
        derive_message(tx, job.message).await?;
        quota::settle(tx, attempt.id, |limit, _| {
            let settlement = request.quota.iter().find(|(id, _)| *id == limit);
            settlement.map(|(_, settlement)| *settlement)
        })
        .await?;
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(End::Commit(()))
    }

    async fn release_job(&self, tx: &mut Tx, request: &ReleaseJob) -> Result<End<()>, Fault> {
        let now = request.now;
        let job = Job::lock(tx, request.lease, now).await?;
        let mut journal = Journal::new(job.message);
        for (recipient, wanted, reason) in &request.recipients {
            let row = tx
                .row(
                    "SELECT state FROM recipients WHERE id = ? AND message_id = ?",
                    &args![*recipient, job.message],
                )
                .await?
                .ok_or(Fault::corrupt("recipient of another message"))?;
            let from: RecipientState = row.parse("state")?;
            if from.is_accepted() {
                // A provider event proved the delivery since the worker looked.
                continue;
            }
            let to = drop_recipient(from, *wanted)?;
            change_recipient(tx, &mut journal, *recipient, (from, to), reason, now).await?;
        }
        let end = lease_end(request.state).ok_or(Fault::corrupt("job state after a lease"))?;
        let states = recipient_states(tx, job.message).await?;
        let ending = Ending {
            state: JobLifecycle::from_storage(job.state)
                .settle(end, states)?
                .state(),
            reason: request.reason,
            run_at: request.run_at,
            attempt_count: i64::from(request.failed_attempts),
        };
        end_lease(tx, &mut journal, &job, ending, now).await?;
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(End::Commit(()))
    }

    async fn look_again(&self, lease: Lease, now: Timestamp) -> Result<Recheck, Fault> {
        let mut tx = self.db.read().await?;
        let row = tx
            .row(
                "SELECT j.requested_order, j.lane, j.class, j.message_id, m.id, m.workspace_id, m.project_id,
                   m.environment, m.envelope_enc
                 FROM jobs j JOIN messages m ON m.id = j.message_id
                 WHERE j.id = ? AND j.fence = ? AND j.state = 'leased'",
                &args![lease.job, lease.fence],
            )
            .await?
            .ok_or(Fault::Lost)?;
        let paused = "SELECT 1 AS paused FROM queue_pauses WHERE lane IN ('', ?) AND class IN ('', ?) LIMIT 1";
        let part = args![row.text("lane")?, row.text("class")?];
        let order = match row.opt_parse("requested_order")? {
            Some(OperatorOrder::Pause) => JobOrder::Pause,
            Some(OperatorOrder::Cancel) => JobOrder::Cancel,
            Some(OperatorOrder::Resume) => return Err(Fault::corrupt("requested_order")),
            None if tx.row(paused, &part).await?.is_some() => JobOrder::Requeue,
            None => JobOrder::Proceed,
        };
        let message = row.parse("message_id")?;
        let submission = self.open_envelope(&row, message)?;
        Ok(Recheck {
            order,
            sender_allowed: sender_allowed(&mut tx, &submission, now).await?,
            suppressed: suppressed_recipients(&mut tx, &[message], now).await?,
        })
    }
}

/// Marks the recipients of a new attempt. Returns false for a replay, which leaves them `unknown`.
async fn start_sending(
    tx: &mut Tx,
    job: &Job,
    request: &PrepareAttempt<'_>,
    latest: Option<&Attempt>,
    now: Timestamp,
) -> Result<bool, Fault> {
    let wanted: BTreeSet<RecipientId> = request.recipients.iter().copied().collect();
    let mut states = Vec::with_capacity(wanted.len());
    for chunk in request.recipients.chunks(500) {
        let mut arguments = args![job.message].to_vec();
        arguments.extend(chunk.iter().map(|id| Arg::from(*id)));
        let sql = format!(
            "SELECT state FROM recipients WHERE message_id = ? AND id IN ({})",
            marks(chunk.len())
        );
        for row in tx.rows(sql, &arguments).await? {
            states.push(row.parse::<RecipientState>("state")?);
        }
    }
    if states.is_empty() || states.len() != request.recipients.len() || wanted.len() != states.len()
    {
        return Err(Fault::corrupt("recipients of the attempt"));
    }
    if states.iter().all(|state| *state == RecipientState::Unknown) {
        // Only an exact repetition is covered by the provider's idempotency key.
        let latest = latest.ok_or(Fault::corrupt("replay without an attempt"))?;
        let before = latest.recipients(tx).await?;
        let before: BTreeSet<RecipientId> = before.into_iter().map(|(id, _)| id).collect();
        if latest.account != request.account || before != wanted {
            return Err(Fault::corrupt("replay of another request"));
        }
        return Ok(false);
    }
    for state in &states {
        // The worker saw an older state; a provider event has moved the recipient on. Its view of the job
        // is outdated, and the lease recovery starts over from the stored one.
        if state.is_accepted() {
            return Err(Fault::Lost);
        }
        RecipientLifecycle::from_storage(*state).start_sending()?;
    }
    for chunk in request.recipients.chunks(500) {
        let mut arguments = args![RecipientState::Sending.as_str(), now].to_vec();
        arguments.extend(chunk.iter().map(|id| Arg::from(*id)));
        let sql = format!(
            "UPDATE recipients SET state = ?, updated_at = ? WHERE id IN ({})",
            marks(chunk.len())
        );
        tx.execute(sql, &arguments).await?;
    }
    Ok(true)
}

fn drop_recipient(from: RecipientState, wanted: RecipientState) -> Result<RecipientState, Fault> {
    let recipient = RecipientLifecycle::from_storage(from);
    let dropped = match wanted {
        RecipientState::Suppressed => recipient.suppress()?,
        RecipientState::Rejected => recipient.reject()?,
        RecipientState::Expired => recipient.expire()?,
        RecipientState::Cancelled => recipient.cancel()?,
        RecipientState::Dead => recipient.give_up()?,
        _ => return Err(Fault::corrupt("recipient state without an attempt")),
    };
    Ok(dropped.state())
}

pub(crate) async fn change_recipient(
    tx: &mut Tx,
    journal: &mut Journal,
    recipient: RecipientId,
    (from, to): (RecipientState, RecipientState),
    reason: &str,
    now: Timestamp,
) -> Result<(), Fault> {
    tx.execute(
        "UPDATE recipients SET state = ?, reason = ?, updated_at = ? WHERE id = ?",
        &args![to.as_str(), reason, now, recipient],
    )
    .await?;
    journal.recipient(
        recipient,
        None,
        (from, to),
        Some(reason),
        &ReplyCodes::default(),
    );
    Ok(())
}

pub(crate) async fn sender_allowed(
    tx: &mut Tx,
    submission: &Submission,
    now: Timestamp,
) -> Result<bool, Fault> {
    let parts = submission.parts();
    let credential = match &parts.origin {
        Origin::Smtp { credential } | Origin::Rest { credential } => *credential,
        // shortcut: refused, because no table holds connectors yet; look the source up once one does.
        Origin::Connector { .. } => return Ok(false),
        // The route already requires that the chosen account has verified the sender.
        Origin::Test { user, .. } => {
            let active = "SELECT id FROM users WHERE id = ? AND disabled_at IS NULL";
            return Ok(tx.row(active, &args![*user]).await?.is_some());
        }
    };
    let row = tx
        .row(
            "SELECT allowed_senders, allow_null_sender FROM credentials
             WHERE id = ? AND project_id = ? AND environment = ? AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?)",
            &args![
                credential,
                parts.tenant.project,
                parts.tenant.environment.as_str(),
                now
            ],
        )
        .await?;
    let Some(row) = row else { return Ok(false) };
    if parts.sender == EnvelopeSender::Null {
        return row.flag("allow_null_sender");
    }
    let patterns: Vec<SenderPattern> = row.json("allowed_senders")?;
    Ok(patterns
        .iter()
        .any(|pattern| pattern.matches(&parts.sender)))
}

pub(crate) fn sealed_payload(row: &Row) -> Result<SealedPayload, Fault> {
    Ok(SealedPayload {
        id: row.parse("payload_id")?,
        inline: row
            .opt_bytes("body_enc")?
            .map(bytes::Bytes::copy_from_slice),
        wrapped_key: bytes::Bytes::copy_from_slice(row.bytes("data_key_enc")?),
        key_version: row.number("key_version")?,
        ciphertext_sha256: row
            .bytes("ciphertext_sha256")?
            .try_into()
            .map_err(|_| Fault::corrupt("ciphertext_sha256"))?,
        plain_size: row.number("plain_size")?,
    })
}

impl DispatchStore for Store {
    async fn claim(&self, request: ClaimRequest) -> Result<Vec<ClaimedJob>, StoreError> {
        let claimed = transact!(self.db, |tx| self.claim_jobs(tx, &request).await);
        let (jobs, served) = claimed?;
        self.last_served().extend(served);
        Ok(jobs)
    }

    async fn renew(&self, lease: Lease, until: Timestamp) -> Result<(), LeaseError> {
        let renewed = transact!(self.db, |tx| {
            let renewed = tx
                .execute(
                    "UPDATE jobs SET lease_expires_at = ? WHERE id = ? AND fence = ? AND state = 'leased'",
                    &args![until, lease.job, lease.fence],
                )
                .await?;
            if renewed == 0 {
                return Err(Fault::Lost);
            }
            Ok(End::Commit(()))
        });
        Ok(renewed?)
    }

    async fn recheck(&self, lease: Lease, now: Timestamp) -> Result<Recheck, LeaseError> {
        Ok(self.look_again(lease, now).await?)
    }

    async fn routing_inputs(
        &self,
        tenant: TenantScope,
        now: Timestamp,
    ) -> Result<RoutingInputs, StoreError> {
        Ok(self.load_routing(tenant, now).await?)
    }

    async fn save_cursors(&self, policy: PolicyId, cursors: &Cursors) -> Result<(), StoreError> {
        Ok(self.store_cursors(policy, cursors).await?)
    }

    async fn prepare_attempt(&self, request: PrepareAttempt<'_>) -> Result<Prepared, LeaseError> {
        let decision = serde_json::to_string(request.decision)
            .map_err(|_| StoreError::Corrupt("routing decision"))?;
        let prepared = transact!(self.db, |tx| self.prepare(tx, &request, &decision).await);
        Ok(prepared?)
    }

    async fn mark_committing(
        &self,
        lease: Lease,
        attempt: AttemptId,
        now: Timestamp,
    ) -> Result<(), LeaseError> {
        let marked = transact!(self.db, |tx| self
            .commit_point(tx, lease, attempt, now)
            .await);
        Ok(marked?)
    }

    async fn settle_attempt(&self, request: SettleAttempt) -> Result<(), LeaseError> {
        let settled = transact!(self.db, |tx| self.settle(tx, &request).await);
        Ok(settled?)
    }

    async fn release(&self, request: ReleaseJob) -> Result<(), LeaseError> {
        let released = transact!(self.db, |tx| self.release_job(tx, &request).await);
        Ok(released?)
    }

    async fn recover_expired(&self, now: Timestamp, limit: u32) -> Result<u32, StoreError> {
        Ok(self.recover(now, limit).await?)
    }
}
