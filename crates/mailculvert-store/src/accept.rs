//! Acceptance: everything one submission needs becomes durable in one transaction (architecture
//! section 4).

use std::{collections::BTreeSet, fmt::Display};

use mailculvert_app::{
    admin::allows_source,
    ports::{
        AcceptRequest, Accepted, ClaimedJob, JobRecipient, Lease, StoreError, SubmissionStore,
    },
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{AccountId, CredentialId, MessageId, RecipientId, SourceId, SubmissionId, UserId},
    state::{JobLifecycle, MessageState, RecipientLifecycle, RecipientState},
    submission::{EnvelopeSender, MessageClass, Origin, TenantScope},
    time::Timestamp,
};

use crate::{
    Store,
    cipher::address_mac,
    db::{End, transact},
    dialect::{Arg, Tx, args, marks},
    dispatch::sender_allowed,
    error::Fault,
    hex,
    journal::{ALERT, Journal, Subject},
    recipients::{self, Change},
    role, sha256, signed,
    tenancy::takes_mail,
};

/// Computed before the transaction, which on SQLite blocks every other writer.
pub(crate) struct Sealed {
    envelope: Vec<u8>,
    /// Encrypted address and address hash of each recipient.
    addresses: Vec<(Vec<u8>, String)>,
    /// Address hashes of the envelope sender and of the authors, each once.
    authors: BTreeSet<String>,
}

pub(crate) enum Outcome {
    Created {
        suppressed: Vec<RecipientId>,
    },
    Existing(SubmissionId, MessageId),
    Conflict,
    /// Nobody is left to send it to.
    Suppressed,
    Closed,
    NotAllowed,
}

/// The parts of [`Origin`] that have their own columns.
#[derive(Default)]
pub(crate) struct OriginColumns {
    ingress: &'static str,
    credential: Option<CredentialId>,
    source: Option<SourceId>,
    user: Option<UserId>,
    account: Option<AccountId>,
}

pub(crate) fn origin_columns(origin: &Origin) -> OriginColumns {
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
        Origin::Alert { .. } => OriginColumns {
            ingress: ALERT,
            ..OriginColumns::default()
        },
    }
}

/// The job runs through this lane, and pauses name it.
pub(crate) fn lane(tenant: TenantScope) -> String {
    format!("{}/{}", tenant.project, tenant.environment)
}

fn first_state(suppressed: bool) -> RecipientState {
    if suppressed {
        RecipientState::Suppressed
    } else {
        RecipientLifecycle::queued().state()
    }
}

/// Recipients of the request that may not get mail now.
pub(crate) async fn suppressed_now(
    tx: &mut Tx,
    request: &AcceptRequest,
    sealed: &Sealed,
    now: Timestamp,
) -> Result<Vec<RecipientId>, Fault> {
    let tenant = request.submission.parts().tenant;
    let mut found = Vec::new();
    let all: Vec<_> = request
        .recipient_ids
        .iter()
        .zip(&sealed.addresses)
        .collect();
    for chunk in all.chunks(500) {
        let sql = format!(
            "SELECT address_mac FROM suppressions
             WHERE workspace_id = ? AND project_key IN ('', ?) AND (expires_at IS NULL OR expires_at > ?)
               AND address_mac IN ({})",
            marks(chunk.len())
        );
        let mut arguments = args![tenant.workspace, tenant.project, now].to_vec();
        arguments.extend(chunk.iter().map(|(_, (_, mac))| Arg::from(mac)));
        for row in tx.rows(sql, &arguments).await? {
            let mac = row.text("address_mac")?;
            let same = chunk.iter().filter(|(_, (_, own))| own == mac);
            found.extend(same.map(|(id, _)| **id));
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

pub(crate) async fn insert_submission(
    tx: &mut Tx,
    request: &AcceptRequest,
    origin: &OriginColumns,
) -> Result<(), Fault> {
    let parts = request.submission.parts();
    let (tenant, now) = (parts.tenant, parts.received_at);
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
    Ok(())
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
            Outcome::Suppressed => Accepted::Suppressed,
            Outcome::Closed => Accepted::Closed,
            Outcome::NotAllowed => Accepted::NotAllowed,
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
            state: first_state(suppressed.contains(id)),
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
        let sender = match &parts.sender {
            EnvelopeSender::Null => None,
            EnvelopeSender::Mailbox(address) => Some(address),
        };
        let authors = parts.authors().iter().chain(sender);
        Ok(Sealed {
            authors: authors
                .map(|address| address_mac(&self.keyring, workspace, address))
                .collect(),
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
        role::takes_mail(tx).await?;

        let position = match &parts.origin {
            Origin::Connector { source, position } => {
                Some((*source, hex(&sha256(position.as_str().as_bytes()))))
            }
            _ => None,
        };
        // Before the key: a redelivery stays what it was, also when the key means something else by now.
        if let Some((source, position)) = &position
            && let Some(outcome) = earlier_receipt(tx, *source, position).await?
        {
            return Ok(End::Rollback(outcome));
        }
        let key = parts.idempotency_key.as_ref();
        let key = key.map(|key| hex(&sha256(key.as_str().as_bytes())));
        if let Some(key) = &key
            && let Some(outcome) = earlier_submission(tx, request, origin.ingress, key).await?
        {
            // The key is forgotten after a day, and the source may deliver this position again after that.
            if let (Outcome::Existing(submission, message), Some((source, position))) =
                (&outcome, &position)
            {
                add_receipt(tx, *source, position, (*submission, *message), now).await?;
                return Ok(End::Commit(outcome));
            }
            return Ok(End::Rollback(outcome));
        }
        // Whoever signed in before the project was archived may still be connected.
        if takes_mail(tx, tenant).await? != Some(true) {
            return match &parts.origin {
                // The connector stops in a moment. A refusal would make it throw the message away.
                Origin::Connector { .. } => Err(StoreError::Paused.into()),
                _ => Ok(End::Rollback(Outcome::Closed)),
            };
        }
        // Neither does a session end when its credential is revoked.
        if !credential_allows(tx, request).await? {
            return Ok(End::Rollback(Outcome::NotAllowed));
        }
        let suppressed = suppressed_now(tx, request, sealed, now).await?;
        if suppressed.len() == request.recipient_ids.len() {
            return Ok(End::Rollback(Outcome::Suppressed));
        }

        insert_submission(tx, request, &origin).await?;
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
            let made = (request.submission_id, request.message_id);
            add_receipt(tx, *source, position, made, now).await?;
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
        self.insert_message(tx, request, sealed, &suppressed)
            .await?;
        Ok(End::Commit(Outcome::Created { suppressed }))
    }

    /// Message, recipients, job and the first events. Submission and payload exist already.
    pub(crate) async fn insert_message(
        &self,
        tx: &mut Tx,
        request: &AcceptRequest,
        sealed: &Sealed,
        suppressed: &[RecipientId],
    ) -> Result<(), Fault> {
        let parts = request.submission.parts();
        let now = parts.received_at;
        let subject = Subject {
            message: request.message_id,
            tenant: parts.tenant,
            class: parts.class,
            ingress: origin_columns(&parts.origin).ingress.into(),
            ready_at: parts.send_at.map_or(now, |at| at.max(now)),
        };
        self.insert_recipients(tx, request, sealed, suppressed)
            .await?;
        self.insert_job(tx, request, subject.ready_at).await?;
        let source = match &parts.origin {
            Origin::Connector { source, .. } => {
                let sql = "SELECT name FROM sources WHERE id = ?";
                let row = tx.row(sql, &args![*source]).await?;
                let name = row.as_ref().map(|row| row.text("name")).transpose()?;
                Some((*source, name.map(str::to_owned)))
            }
            _ => None,
        };
        let mut journal = Journal::new(request.message_id);
        journal.accepted(
            &subject,
            source,
            request.recipient_ids.len(),
            request.payload.plain_size,
            request.parent_message_id,
            now,
        );
        if !suppressed.is_empty() {
            let left: Vec<_> = suppressed
                .iter()
                .map(|id| (*id, first_state(false)))
                .collect();
            let change = Change::new(&left, first_state(true), Some("suppressed"));
            recipients::change(tx, &mut journal, &subject, change, now).await?;
        }
        journal.write(tx, &mut self.ids(now)).await
    }

    async fn insert_recipients(
        &self,
        tx: &mut Tx,
        request: &AcceptRequest,
        sealed: &Sealed,
        suppressed: &[RecipientId],
    ) -> Result<(), Fault> {
        let parts = request.submission.parts();
        let now = parts.received_at;
        let ids = request.recipient_ids.iter();
        let states = ids.map(|id| first_state(suppressed.contains(id)));
        let state = MessageState::derive(states);
        let state = state.ok_or(Fault::corrupt("recipients"))?;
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
        let authors = sealed.authors.iter();
        let authors: Vec<_> = authors.map(|mac| args![request.message_id, mac]).collect();
        tx.insert("message_authors (message_id, address_mac)", &authors)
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
                    first_state(false).as_str(),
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

    async fn insert_job(
        &self,
        tx: &mut Tx,
        request: &AcceptRequest,
        ready_at: Timestamp,
    ) -> Result<(), Fault> {
        let parts = request.submission.parts();
        let now = parts.received_at;
        let mut job = if ready_at > now {
            JobLifecycle::scheduled()
        } else {
            JobLifecycle::queued()
        };
        if request.lease.is_some() {
            job = job.claim()?;
        }
        tx.execute(
            "INSERT INTO jobs (id, message_id, workspace_id, project_id, environment, lane, class, state, ready_at,
               run_at, expires_at, attempt_count, fence, lease_owner, lease_expires_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
            &args![
                request.job_id,
                request.message_id,
                parts.tenant.workspace,
                parts.tenant.project,
                parts.tenant.environment.as_str(),
                lane(parts.tenant),
                parts.class.as_str(),
                job.state().as_str(),
                ready_at,
                ready_at,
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

/// Whether a credential still allows what it allowed when it was checked. For SMTP that can be hours ago.
async fn credential_allows(tx: &mut Tx, request: &AcceptRequest) -> Result<bool, Fault> {
    let parts = request.submission.parts();
    let (Origin::Smtp { credential } | Origin::Rest { credential }) = &parts.origin else {
        return Ok(true);
    };
    if !sender_allowed(tx, &request.submission, parts.received_at).await? {
        return Ok(false);
    }
    let sql = "SELECT allowed_classes, allowed_networks FROM credentials WHERE id = ?";
    let row = tx.row(sql, &args![*credential]).await?;
    let row = row.ok_or(Fault::NotFound)?;
    let classes: Vec<MessageClass> = row.json("allowed_classes")?;
    let networks: Vec<_> = row.json("allowed_networks")?;
    let is_near = match request.client {
        Some(client) => allows_source(&networks, client),
        None => networks.is_empty(),
    };
    Ok(is_near && classes.contains(&parts.class))
}

async fn add_receipt(
    tx: &mut Tx,
    source: SourceId,
    position: &str,
    (submission, message): (SubmissionId, MessageId),
    now: Timestamp,
) -> Result<(), Fault> {
    let sql = "INSERT INTO source_receipts
                 (source_id, position_sha256, submission_id, message_id, outcome, received_at)
               VALUES (?, ?, ?, ?, 'accepted', ?)";
    contended(
        tx.execute(sql, &args![source, position, submission, message, now])
            .await,
    )?;
    Ok(())
}

/// A concurrent request inserted the same key first. The next run finds and compares it.
pub(crate) fn contended<T>(result: Result<T, Fault>) -> Result<T, Fault> {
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
            "SELECT submission_id, message_id FROM source_receipts
             WHERE source_id = ? AND position_sha256 = ?",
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
