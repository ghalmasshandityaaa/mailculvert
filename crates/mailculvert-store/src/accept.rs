//! Acceptance: everything one submission needs becomes durable in one transaction (architecture
//! section 4).

use std::fmt::Display;

use mailculvert_app::ports::{
    AcceptRequest, Accepted, ClaimedJob, JobRecipient, Lease, StoreError, SubmissionStore,
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{AccountId, CredentialId, MessageId, RecipientId, SourceId, SubmissionId, UserId},
    state::{JobLifecycle, MessageState, RecipientLifecycle},
    submission::{EnvelopeSender, Origin},
    time::Timestamp,
};

use crate::{
    Store,
    cipher::address_mac,
    db::{End, transact},
    dialect::{Tx, args},
    dispatch::suppressed_recipients,
    error::Fault,
    hex,
    journal::Journal,
    sha256, signed,
};

/// Computed before the transaction, which on SQLite blocks every other writer.
pub(crate) struct Sealed {
    envelope: Vec<u8>,
    /// Encrypted address and address hash of each recipient.
    addresses: Vec<(Vec<u8>, String)>,
}

pub(crate) enum Outcome {
    Created { suppressed: Vec<RecipientId> },
    Existing(SubmissionId, MessageId),
    Conflict,
}

/// The parts of [`Origin`] that have their own columns.
#[derive(Default)]
struct OriginColumns {
    ingress: &'static str,
    credential: Option<CredentialId>,
    source: Option<SourceId>,
    user: Option<UserId>,
    account: Option<AccountId>,
}

fn origin_columns(origin: &Origin) -> OriginColumns {
    match origin {
        Origin::Smtp { credential } => OriginColumns {
            ingress: "smtp",
            credential: Some(*credential),
            ..OriginColumns::default()
        },
        Origin::Rest { credential } => OriginColumns {
            ingress: "rest",
            credential: Some(*credential),
            ..OriginColumns::default()
        },
        Origin::Connector { source, .. } => OriginColumns {
            ingress: "connector",
            source: Some(*source),
            ..OriginColumns::default()
        },
        Origin::Test { user, account } => OriginColumns {
            ingress: "test",
            user: Some(*user),
            account: Some(*account),
            ..OriginColumns::default()
        },
    }
}

impl SubmissionStore for Store {
    async fn accept(&self, request: AcceptRequest) -> Result<Accepted, StoreError> {
        let sealed = self.seal(&request)?;
        let outcome = transact!(self.db, |tx| self.insert(tx, &request, &sealed).await)?;
        Ok(match outcome {
            Outcome::Existing(submission_id, message_id) => Accepted::Existing {
                submission_id,
                message_id,
            },
            Outcome::Conflict => Accepted::Conflict,
            Outcome::Created { suppressed } => {
                let leased = request.lease.is_some();
                Accepted::Created {
                    job: leased.then(|| Box::new(leased_job(request, &suppressed))),
                }
            }
        })
    }
}

/// What `claim` would have returned for this job.
fn leased_job(request: AcceptRequest, suppressed: &[RecipientId]) -> ClaimedJob {
    let addresses = request.submission.parts().recipients.as_slice();
    let recipients = request.recipient_ids.iter().zip(addresses);
    let recipients = recipients
        .map(|(id, address)| JobRecipient {
            id: *id,
            address: address.clone(),
            state: RecipientLifecycle::queued().state(),
            suppressed: suppressed.contains(id),
        })
        .collect();
    ClaimedJob {
        lease: Lease {
            job: request.job_id,
            fence: 1,
        },
        message_id: request.message_id,
        recipients,
        submission: request.submission,
        payload: request.payload,
        attempts: Vec::new(),
        failed_attempts: 0,
        first_attempt_at: None,
    }
}

impl Store {
    pub(crate) fn seal(&self, request: &AcceptRequest) -> Result<Sealed, StoreError> {
        let parts = request.submission.parts();
        let addresses = parts.recipients.as_slice();
        if addresses.len() != request.recipient_ids.len() {
            return Err(StoreError::Corrupt("recipient identifiers"));
        }
        let workspace = parts.tenant.workspace;
        let encrypt = |table, column, row: &dyn Display, plain: &[u8]| {
            let context = FieldContext {
                table,
                column,
                row,
                tenant: Tenant::Project(workspace, parts.tenant.project),
            };
            self.keyring
                .seal_field(&context, plain)
                .map_err(Fault::from)
        };
        let envelope = serde_json::to_vec(&request.submission)
            .map_err(|_| StoreError::Corrupt("submission"))?;
        let message = &request.message_id;
        Ok(Sealed {
            envelope: encrypt("messages", "envelope_enc", message, &envelope)?,
            addresses: request
                .recipient_ids
                .iter()
                .zip(addresses)
                .map(|(id, address)| {
                    let plain = address.as_str().as_bytes();
                    let sealed = encrypt("recipients", "address_enc", id, plain)?;
                    Ok((sealed, address_mac(&self.keyring, workspace, address)))
                })
                .collect::<Result<_, Fault>>()?,
        })
    }

    pub(crate) async fn insert(
        &self,
        tx: &mut Tx,
        request: &AcceptRequest,
        sealed: &Sealed,
    ) -> Result<End<Outcome>, Fault> {
        let parts = request.submission.parts();
        let tenant = parts.tenant;
        let now = parts.received_at;
        let origin = origin_columns(&parts.origin);
        self.check_epoch(tx).await?;

        let key = parts.idempotency_key.as_ref();
        let key = key.map(|key| hex(&sha256(key.as_str().as_bytes())));
        if let Some(key) = &key
            && let Some(outcome) = earlier_submission(tx, request, origin.ingress, key).await?
        {
            return Ok(End::Rollback(outcome));
        }
        let position = match &parts.origin {
            Origin::Connector { source, position } => {
                Some((*source, hex(&sha256(position.as_str().as_bytes()))))
            }
            _ => None,
        };
        if let Some((source, position)) = &position
            && let Some(outcome) = earlier_receipt(tx, *source, position).await?
        {
            return Ok(End::Rollback(outcome));
        }

        tx.execute(
            "INSERT INTO submissions (id, workspace_id, project_id, environment, ingress, credential_id, source_id,
               user_id, account_id, request_id, external_request_id, smtp_session_id, received_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &args![
                request.submission_id,
                tenant.workspace,
                tenant.project,
                tenant.environment.as_str(),
                origin.ingress,
                origin.credential,
                origin.source,
                origin.user,
                origin.account,
                request.request_id,
                request.external_request_id.as_deref(),
                request.smtp_session_id,
                now,
            ],
        )
        .await?;
        // Next to the submission, so that a concurrent request with the same key waits here before it
        // writes the rest.
        if let Some(key) = &key {
            contended(
                tx.execute(
                    "INSERT INTO idempotency_records
                       (project_id, environment, credential_kind, key_sha256, fingerprint, submission_id, expires_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?)",
                    &args![
                        tenant.project,
                        tenant.environment.as_str(),
                        origin.ingress,
                        key,
                        &request.fingerprint[..],
                        request.submission_id,
                        request.idempotency_expires_at,
                    ],
                )
                .await,
            )?;
        }
        if let Some((source, position)) = &position {
            contended(
                tx.execute(
                    "INSERT INTO source_receipts (source_id, position_sha256, submission_id, outcome, received_at)
                     VALUES (?, ?, ?, 'accepted', ?)",
                    &args![*source, position, request.submission_id, now],
                )
                .await,
            )?;
        }

        let payload = &request.payload;
        let location = if payload.inline.is_some() {
            "inline"
        } else {
            "spool"
        };
        tx.execute(
            "INSERT INTO payloads (id, workspace_id, project_id, location, body_enc, data_key_enc, key_version,
               ciphertext_sha256, plain_size, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &args![
                payload.id,
                tenant.workspace,
                tenant.project,
                location,
                payload.inline.as_deref(),
                &payload.wrapped_key[..],
                i64::from(payload.key_version),
                &payload.ciphertext_sha256[..],
                signed(payload.plain_size)?,
                now,
            ],
        )
        .await?;
        self.insert_message(tx, request, sealed).await?;
        self.insert_job(tx, request).await?;

        let mut journal = Journal::new(request.message_id);
        journal.accepted(request.recipient_ids.len(), payload.plain_size);
        journal.write(tx, &mut self.ids(now)).await?;

        let suppressed = if request.lease.is_some() {
            suppressed_recipients(tx, &[request.message_id], now).await?
        } else {
            Vec::new()
        };
        Ok(End::Commit(Outcome::Created { suppressed }))
    }

    async fn insert_message(
        &self,
        tx: &mut Tx,
        request: &AcceptRequest,
        sealed: &Sealed,
    ) -> Result<(), Fault> {
        let parts = request.submission.parts();
        let now = parts.received_at;
        let queued = RecipientLifecycle::queued().state();
        let state = MessageState::derive([queued]).ok_or(Fault::corrupt("recipients"))?;
        let sender_domain = match &parts.sender {
            EnvelopeSender::Null => "",
            EnvelopeSender::Mailbox(address) => address.domain(),
        };
        tx.execute(
            "INSERT INTO messages (id, submission_id, parent_message_id, workspace_id, project_id, environment,
               payload_id, class, delivery_mode, envelope_enc, sender_domain, external_message_id, size_bytes,
               recipient_count, state, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &args![
                request.message_id,
                request.submission_id,
                request.parent_message_id,
                parts.tenant.workspace,
                parts.tenant.project,
                parts.tenant.environment.as_str(),
                request.payload.id,
                parts.class.as_str(),
                parts.mode.as_str(),
                &sealed.envelope,
                sender_domain,
                request.external_message_id.as_deref(),
                signed(request.payload.plain_size)?,
                signed(request.recipient_ids.len() as u64)?,
                state.as_str(),
                now,
                request.submission.expires_at(),
            ],
        )
        .await?;
        let addresses = parts.recipients.as_slice().iter().zip(&sealed.addresses);
        let rows: Vec<_> = request
            .recipient_ids
            .iter()
            .zip(addresses)
            .zip(0_i64..)
            .map(|((id, (address, (sealed, hash))), position)| {
                args![
                    *id,
                    request.message_id,
                    position,
                    sealed,
                    hash,
                    address.domain(),
                    queued.as_str(),
                    now
                ]
            })
            .collect();
        tx.insert(
            "recipients (id, message_id, position, address_enc, address_mac, domain, state, updated_at)",
            &rows,
        )
        .await
    }

    async fn insert_job(&self, tx: &mut Tx, request: &AcceptRequest) -> Result<(), Fault> {
        let parts = request.submission.parts();
        let now = parts.received_at;
        let run_at = parts.send_at.map_or(now, |at| at.max(now));
        let mut job = if run_at > now {
            JobLifecycle::scheduled()
        } else {
            JobLifecycle::queued()
        };
        if request.lease.is_some() {
            job = job.claim()?;
        }
        tx.execute(
            "INSERT INTO jobs (id, message_id, workspace_id, project_id, class, state, run_at, expires_at,
               attempt_count, fence, lease_owner, lease_expires_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
            &args![
                request.job_id,
                request.message_id,
                parts.tenant.workspace,
                parts.tenant.project,
                parts.class.as_str(),
                job.state().as_str(),
                run_at,
                request.submission.expires_at(),
                i64::from(request.lease.is_some()),
                request.lease.map(|lease| lease.owner),
                request.lease.map(|lease| lease.until),
                now,
                now,
            ],
        )
        .await?;
        Ok(())
    }
}

/// A concurrent request inserted the same key first. The next run finds and compares it.
fn contended(result: Result<u64, Fault>) -> Result<u64, Fault> {
    result.map_err(|fault| match fault {
        Fault::Duplicate(source) => Fault::Contention(source),
        other => other,
    })
}

/// Decides what an idempotency key means for this request. `None` when the key is free.
async fn earlier_submission(
    tx: &mut Tx,
    request: &AcceptRequest,
    credential_kind: &'static str,
    key: &str,
) -> Result<Option<Outcome>, Fault> {
    let parts = request.submission.parts();
    let now: Timestamp = parts.received_at;
    let record = args![
        parts.tenant.project,
        parts.tenant.environment.as_str(),
        credential_kind,
        key,
        now
    ];
    tx.execute(
        "DELETE FROM idempotency_records
         WHERE project_id = ? AND environment = ? AND credential_kind = ? AND key_sha256 = ? AND expires_at <= ?",
        &record,
    )
    .await?;
    let row = tx
        .row(
            "SELECT i.fingerprint, i.submission_id, m.id AS message_id
             FROM idempotency_records i JOIN messages m ON m.submission_id = i.submission_id
             WHERE i.project_id = ? AND i.environment = ? AND i.credential_kind = ? AND i.key_sha256 = ?",
            &record[..4],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    Ok(Some(
        if row.bytes("fingerprint")? == request.fingerprint.as_slice() {
            Outcome::Existing(row.parse("submission_id")?, row.parse("message_id")?)
        } else {
            Outcome::Conflict
        },
    ))
}

/// A source delivers the same position again after a crash or a lost acknowledgement.
async fn earlier_receipt(
    tx: &mut Tx,
    source: SourceId,
    position: &str,
) -> Result<Option<Outcome>, Fault> {
    let row = tx
        .row(
            "SELECT m.submission_id, m.id AS message_id
             FROM source_receipts r LEFT JOIN messages m ON m.submission_id = r.submission_id
             WHERE r.source_id = ? AND r.position_sha256 = ?",
            &args![source, position],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    let earlier = row
        .opt_parse("submission_id")?
        .zip(row.opt_parse("message_id")?);
    // Without a submission the position was refused before, and stays refused.
    Ok(Some(
        earlier.map_or(Outcome::Conflict, |(submission, message)| {
            Outcome::Existing(submission, message)
        }),
    ))
}
