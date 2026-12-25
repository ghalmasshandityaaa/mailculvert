//! Recovery of jobs whose worker disappeared (architecture section 5).

use mailculvert_domain::{
    id::{JobId, RecipientId},
    quota::Settlement,
    state::{
        AttemptOutcome, JobLifecycle, JobState, RecipientLifecycle, RecipientOutcome,
        RecipientState, recover_expired_lease,
    },
    time::Timestamp,
};

use crate::{
    Store,
    db::{End, transact},
    dialect::{Tx, args},
    dispatch::{Achieved, Attempt, Ending, Job, NEVER, close_attempt, end_lease},
    error::Fault,
    journal::{Journal, ReplyCodes},
    quota,
};

/// The reason of a job, and the `error` of an attempt, whose worker disappeared. No provider can cause the
/// latter: its answers come with an SMTP code.
pub(crate) const LEASE_EXPIRED: &str = "lease_expired";

impl Store {
    pub(crate) async fn recover(&self, now: Timestamp, limit: u32) -> Result<u32, Fault> {
        let mut tx = self.db.read().await?;
        let rows = tx
            .rows(
                "SELECT id FROM jobs WHERE state = 'leased' AND lease_expires_at <= ?
                 ORDER BY lease_expires_at LIMIT ?",
                &args![now, i64::from(limit)],
            )
            .await?;
        drop(tx);
        let mut recovered = 0;
        for row in &rows {
            let id: JobId = row.parse("id")?;
            // One transaction each, so that a damaged job does not keep the others waiting.
            let result = transact!(self.db, |tx| self.recover_job(tx, id, now).await);
            match result {
                Ok(done) => recovered += u32::from(done),
                Err(Fault::Store(mailculvert_app::ports::StoreError::Corrupt(what))) => {
                    tracing::error!(event = "store.recovery_failed", job = %id, what);
                }
                Err(Fault::Refused(error)) => {
                    tracing::error!(event = "store.recovery_failed", job = %id, what = %error);
                }
                Err(fault) => return Err(fault),
            }
        }
        Ok(recovered)
    }

    async fn recover_job(
        &self,
        tx: &mut Tx,
        id: JobId,
        now: Timestamp,
    ) -> Result<End<bool>, Fault> {
        // Another instance may be recovering it, or its worker may just have renewed the lease.
        let locked = tx
            .row(
                "SELECT id FROM jobs WHERE id = ? AND state = 'leased' AND lease_expires_at <= ? {SKIP_LOCKED}",
                &args![id, now],
            )
            .await?;
        if locked.is_none() {
            return Ok(End::Rollback(false));
        }
        let job = Job::load(tx, id).await?;
        let attempt = Attempt::latest(tx, id).await?;
        let rows = tx
            .rows(
                "SELECT id, state FROM recipients WHERE message_id = ? ORDER BY position",
                &args![job.message],
            )
            .await?;
        let before = rows
            .iter()
            .map(|row| Ok((row.parse("id")?, row.parse("state")?)))
            .collect::<Result<Vec<(RecipientId, RecipientState)>, Fault>>()?;
        let mut recipients: Vec<RecipientLifecycle> = before
            .iter()
            .map(|(_, state)| RecipientLifecycle::from_storage(*state))
            .collect();
        let recovery = recover_expired_lease(
            JobLifecycle::from_storage(job.state),
            attempt.as_ref().map(|attempt| attempt.lifecycle),
            &mut recipients,
        )?;

        let mut journal = Journal::new(job.message);
        let mut attempt_count = job.attempt_count;
        if let Some((attempt, closed)) = attempt.as_ref().zip(recovery.closed_attempt) {
            let unknown = closed.outcome() == Some(AttemptOutcome::Unknown);
            let outcome = if unknown {
                RecipientOutcome::Unknown
            } else {
                RecipientOutcome::PreSubmissionFailure
            };
            let covered = attempt.recipients(tx).await?;
            let achieved: Vec<Achieved> = before
                .iter()
                .zip(&recipients)
                .filter(|((id, _), _)| covered.iter().any(|(other, _)| other == id))
                .map(|((id, from), to)| Achieved {
                    recipient: *id,
                    from: *from,
                    to: to.state(),
                    outcome,
                    codes: ReplyCodes::default(),
                })
                .collect();
            let nothing = (None, None);
            close_attempt(
                tx,
                &mut journal,
                (&job, attempt),
                closed,
                &achieved,
                nothing,
                now,
            )
            .await?;
            tx.execute(
                "UPDATE attempts SET error = ? WHERE id = ?",
                &args![LEASE_EXPIRED, attempt.id],
            )
            .await?;
            quota::settle(tx, attempt.id, |_, amount| {
                Some(if unknown {
                    Settlement::Hold { consumed: amount }
                } else {
                    Settlement::Release { released: amount }
                })
            })
            .await?;
            attempt_count += i64::from(outcome.is_retryable());
        }
        let state = recovery.job.state();
        let ending = Ending {
            state,
            reason: Some(LEASE_EXPIRED),
            run_at: if state == JobState::Held {
                NEVER
            } else {
                job.run_at
            },
            attempt_count,
        };
        end_lease(tx, &mut journal, &job, ending, now).await?;
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(End::Commit(true))
    }
}
