//! What is stored about one address in one workspace, and its erasure.
//!
//! An erased address is replaced by a placeholder that no mail can reach, encrypted like any other. So whoever
//! reads the history needs to know nothing about erasures, and counts stay what they were.

use std::fmt::Display;

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    personal_data::{
        Elsewhere, Findings, Found, FoundKind, OlderCopies, PersonalDataStore, PersonalMessage,
        PersonalReceipt, PersonalSuppression, WaitingMail,
    },
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{MessageId, RecipientId, UserId, WorkspaceId},
    permission::{Resource, Scope},
    submission::{
        Authors, BodyRef, Content, EmailAddress, EnvelopeSender, Origin, RawContent, Recipients,
        Submission, SubmissionParts,
    },
    time::Timestamp,
};
use serde_json::{Value, json};

use crate::{
    Store,
    admin::json as document,
    audit::audited,
    cipher::address_mac,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    dispatch::tenant,
    error::Fault,
    insight::filter_context,
    journal::Journal,
    suppressions,
};

/// The messages of a person, by the hash of the address. Arguments: that hash twice.
const OWN: &str = "(SELECT r.message_id AS id FROM recipients r WHERE r.address_mac = ?
       UNION SELECT a.message_id AS id FROM message_authors a WHERE a.address_mac = ?) o
     JOIN messages m ON m.id = o.id";
/// `m` has ended, and so has everything that needs its body.
const ENDED: &str = "NOT EXISTS (SELECT 1 FROM messages u WHERE u.payload_id = m.payload_id AND u.finished_at IS NULL)";

/// RFC 2606 keeps this name for addresses that do not exist.
const NOWHERE: &str = "erased.invalid";

/// Different for each recipient, because no message has the same one twice.
fn placeholder(position: Option<usize>) -> Result<EmailAddress, Fault> {
    let text = match position {
        Some(position) => format!("erased-{position}@{NOWHERE}"),
        None => format!("erased@{NOWHERE}"),
    };
    text.parse().map_err(|_| Fault::corrupt("placeholder"))
}

/// As the hash compares them.
fn is_same(one: &EmailAddress, other: &EmailAddress) -> bool {
    one.as_str().eq_ignore_ascii_case(other.as_str())
}

fn found(kind: FoundKind, row: Option<Row>) -> Result<Found, Fault> {
    let row = row.ok_or(Fault::corrupt("count"))?;
    Ok(Found {
        kind,
        count: row.number("n")?,
        first_at: row.opt_time("first_at")?,
        last_at: row.opt_time("last_at")?,
    })
}

/// The envelope without the person and without content. What it says about time, class and way in stays.
fn without(submission: &Submission, person: &EmailAddress) -> Result<Submission, Fault> {
    let parts = submission.parts().clone();
    let damaged = || Fault::corrupt("submission");
    let nobody = placeholder(None)?;
    let of = |address: &EmailAddress| {
        if is_same(address, person) {
            nobody.clone()
        } else {
            address.clone()
        }
    };
    let recipients = parts.recipients.as_slice().iter().enumerate();
    let recipients = recipients.map(|(position, address)| {
        if is_same(address, person) {
            placeholder(Some(position))
        } else {
            Ok(address.clone())
        }
    });
    let recipients = recipients.collect::<Result<Vec<_>, _>>()?;
    let authors: Vec<_> = parts.authors().iter().map(of).collect();
    let size = match &parts.content {
        Content::RawMime(raw) => raw.body.size,
        Content::Structured(_) => 0,
    };
    // Subject, names and header fields are content too, so a structured message loses its fields. A hash of the
    // body would still prove what was in it.
    let content = Content::RawMime(RawContent {
        body: BodyRef {
            sha256: [0; 32],
            size,
        },
        authors: Authors::try_from(authors).map_err(|_| damaged())?,
    });
    let sender = match &parts.sender {
        EnvelopeSender::Null => EnvelopeSender::Null,
        EnvelopeSender::Mailbox(address) => EnvelopeSender::Mailbox(of(address)),
    };
    let origin = match parts.origin {
        // The key of a broker message can be an address.
        Origin::Connector { source, .. } => Origin::Connector {
            source,
            position: "erased".parse().map_err(|_| damaged())?,
        },
        other => other,
    };
    let parts = SubmissionParts {
        origin,
        sender,
        recipients: Recipients::try_from(recipients).map_err(|_| damaged())?,
        content,
        idempotency_key: None,
        ..parts
    };
    parts.try_into().map_err(|_| damaged())
}

fn names(value: &Value, person: &EmailAddress) -> bool {
    match value {
        Value::String(text) => text.trim().eq_ignore_ascii_case(person.as_str()),
        Value::Array(values) => values.iter().any(|value| names(value, person)),
        Value::Object(fields) => fields.values().any(|value| names(value, person)),
        _ => false,
    }
}

impl Store {
    /// Searches that name the person, of everybody who may see the workspace. One for another workspace is not
    /// among them.
    async fn searches_for(
        &self,
        tx: &mut Tx,
        workspace: WorkspaceId,
        person: &EmailAddress,
    ) -> Result<Vec<(String, Timestamp)>, Fault> {
        let users = "SELECT DISTINCT principal_id FROM role_grants
                     WHERE principal_kind = 'user' AND (workspace_id IS NULL OR workspace_id = ?)";
        let users = tx.rows(users, &args![workspace]).await?;
        let mut searches = Vec::new();
        for user in &users {
            let user: UserId = user.parse("principal_id")?;
            let sql = "SELECT id, filter_enc, created_at FROM saved_filters WHERE user_id = ?";
            for row in tx.rows(sql, &args![user]).await? {
                let id = row.parse("id")?;
                let plain = self
                    .keyring
                    .open_field(&filter_context(&id), row.bytes("filter_enc")?)?;
                let filter: Value = serde_json::from_slice(plain.expose())
                    .map_err(|_| Fault::corrupt("saved filter"))?;
                let place = filter["workspace_id"].as_str();
                let is_here = place.is_none_or(|place| place == workspace.to_string());
                if is_here && names(&filter, person) {
                    searches.push((id.to_string(), row.time("created_at")?));
                }
            }
        }
        Ok(searches)
    }

    async fn find(
        &self,
        workspace: WorkspaceId,
        person: &EmailAddress,
        now: Timestamp,
    ) -> Result<Findings, Fault> {
        let mac = address_mac(&self.keyring, workspace, person);
        let mut tx = self.db.read().await?;
        let tx = &mut tx;
        let own = args![&mac, &mac, workspace];
        let span = "COUNT(*) AS n, MIN(m.created_at) AS first_at, MAX(m.created_at) AS last_at";
        let one = |table: &str| {
            format!(
                "SELECT {span} FROM {table} x JOIN messages m ON m.id = x.message_id
                 WHERE x.address_mac = ? AND m.workspace_id = ?"
            )
        };
        let mut all = vec![
            found(
                FoundKind::MessagesReceived,
                tx.row(one("recipients"), &own[1..]).await?,
            )?,
            found(
                FoundKind::MessagesSent,
                tx.row(one("message_authors"), &own[1..]).await?,
            )?,
        ];
        let contents = format!(
            "SELECT COUNT(DISTINCT p.id) AS n, MIN(p.created_at) AS first_at, MAX(p.created_at) AS last_at
             FROM {OWN} JOIN payloads p ON p.id = m.payload_id
             WHERE m.workspace_id = ? AND p.deleted_at IS NULL"
        );
        all.push(found(
            FoundKind::MessageContents,
            tx.row(contents, &own).await?,
        )?);
        let events = "SELECT COUNT(*) AS n, MIN(e.occurred_at) AS first_at, MAX(e.occurred_at) AS last_at
                      FROM recipient_events e JOIN recipients r ON r.id = e.recipient_id
                      JOIN messages m ON m.id = r.message_id WHERE r.address_mac = ? AND m.workspace_id = ?";
        all.push(found(
            FoundKind::ProviderEvents,
            tx.row(events, &own[1..]).await?,
        )?);
        let suppressed =
            "SELECT COUNT(*) AS n, MIN(created_at) AS first_at, MAX(created_at) AS last_at
                          FROM suppressions WHERE address_mac = ? AND workspace_id = ?";
        all.push(found(
            FoundKind::Suppressions,
            tx.row(suppressed, &own[1..]).await?,
        )?);
        let searches = self.searches_for(tx, workspace, person).await?;
        all.push(Found {
            kind: FoundKind::SavedSearches,
            count: searches.len() as u64,
            first_at: searches.iter().map(|(_, at)| *at).min(),
            last_at: searches.iter().map(|(_, at)| *at).max(),
        });
        all.retain(|found| found.count > 0);
        let waiting = format!(
            "SELECT COUNT(*) AS n, CAST(COALESCE(SUM(CASE WHEN recipient_count > 1 THEN 1 ELSE 0 END), 0) AS {{INT}})
               AS others FROM (SELECT DISTINCT u.id, u.recipient_count FROM {OWN}
               JOIN messages u ON u.payload_id = m.payload_id
               WHERE m.workspace_id = ? AND u.finished_at IS NULL) w"
        );
        let waiting = tx.row(waiting, &own).await?;
        let waiting = waiting.ok_or(Fault::corrupt("count"))?;
        Ok(Findings {
            found: all,
            waiting: WaitingMail {
                messages: waiting.number("n")?,
                with_others: waiting.number("others")?,
            },
            elsewhere: elsewhere(tx, workspace, person).await?,
            copies: copies(tx, now).await?,
        })
    }

    async fn load_personal(
        &self,
        workspace: WorkspaceId,
        person: &EmailAddress,
        after: Option<MessageId>,
        limit: u32,
    ) -> Result<Vec<PersonalMessage>, Fault> {
        let mac = address_mac(&self.keyring, workspace, person);
        let after = after.map(|id| id.to_string()).unwrap_or_default();
        let mut tx = self.db.read().await?;
        let sql = format!(
            "SELECT m.*, p.deleted_at,
               (SELECT COUNT(*) FROM message_authors x WHERE x.message_id = m.id AND x.address_mac = ?) AS wrote
             FROM {OWN} JOIN payloads p ON p.id = m.payload_id
             WHERE m.workspace_id = ? AND m.id > ? ORDER BY m.id LIMIT ?"
        );
        let arguments = args![&mac, &mac, &mac, workspace, after, i64::from(limit)];
        let rows = tx.rows(sql, &arguments).await?;
        let mut messages = Vec::with_capacity(rows.len());
        for row in &rows {
            let (id, tenant) = (row.parse::<MessageId>("id")?, tenant(row)?);
            let receipt =
                "SELECT id, state, reason, smtp_code, enhanced_code, updated_at FROM recipients
                           WHERE message_id = ? AND address_mac = ? ORDER BY position LIMIT 1";
            let received = match tx.row(receipt, &args![id, &mac]).await? {
                None => None,
                Some(receipt) => {
                    let recipient: RecipientId = receipt.parse("id")?;
                    let events =
                        "SELECT kind, occurred_at FROM recipient_events WHERE recipient_id = ?
                                  ORDER BY occurred_at, id";
                    let events = tx.rows(events, &args![recipient]).await?;
                    let events = events.iter().map(|event| {
                        Ok((event.time("occurred_at")?, event.text("kind")?.to_owned()))
                    });
                    let code = receipt.opt_int("smtp_code")?.map(u16::try_from).transpose();
                    Some(PersonalReceipt {
                        state: receipt.parse("state")?,
                        reason: receipt.opt_text("reason")?.map(str::to_owned),
                        smtp_code: code.map_err(|_| Fault::corrupt("smtp_code"))?,
                        enhanced_code: receipt.opt_text("enhanced_code")?.map(str::to_owned),
                        updated_at: receipt.time("updated_at")?,
                        events: events.collect::<Result<_, Fault>>()?,
                    })
                }
            };
            messages.push(PersonalMessage {
                id,
                project: tenant.project,
                environment: tenant.environment,
                class: row.parse("class")?,
                state: row.parse("state")?,
                created_at: row.time("created_at")?,
                finished_at: row.opt_time("finished_at")?,
                size: row.number("size_bytes")?,
                is_author: row.int("wrote")? > 0,
                received,
                sender_domain: row.text("sender_domain")?.to_owned(),
                content_stored: row.opt_int("deleted_at")?.is_none(),
            });
        }
        Ok(messages)
    }

    async fn erase_message(
        &self,
        tx: &mut Tx,
        id: MessageId,
        (mac, person): (&str, &EmailAddress),
        now: Timestamp,
    ) -> Result<bool, Fault> {
        // A replay locks the body too, and then finds that it is gone.
        let lock = "UPDATE payloads SET created_at = created_at
                    WHERE id = (SELECT payload_id FROM messages WHERE id = ?)";
        tx.execute(lock, &args![id]).await?;
        let sql = format!(
            "SELECT m.id, m.workspace_id, m.project_id, m.submission_id, m.payload_id, m.envelope_enc
             FROM messages m WHERE m.id = ? AND {ENDED}"
        );
        // Retention may have been faster, or somebody replays it.
        let Some(row) = tx.row(sql, &args![id]).await? else {
            return Ok(false);
        };
        let project = Tenant::Project(row.parse("workspace_id")?, row.parse("project_id")?);
        let seal = |table, column, row: &(dyn Display + Sync), plain: &str| {
            let context = FieldContext {
                table,
                column,
                row,
                tenant: project,
            };
            self.keyring.seal_field(&context, plain.as_bytes())
        };
        let submission = without(&self.open_envelope(&row, id)?, person)?;
        let envelope = seal("messages", "envelope_enc", &id, &document(&submission)?)?;
        let sender = match &submission.parts().sender {
            EnvelopeSender::Null => "",
            EnvelopeSender::Mailbox(address) => address.domain(),
        };
        // The identifiers of the client can be made from an address, and so can the text of a provider.
        tx.execute(
            "UPDATE messages SET envelope_enc = ?, sender_domain = ?, external_message_id = NULL WHERE id = ?",
            &args![&envelope, sender, id],
        )
        .await?;
        tx.execute(
            "UPDATE submissions SET external_request_id = NULL WHERE id = ?",
            &args![row.text("submission_id")?],
        )
        .await?;
        let text = "UPDATE attempts SET error = NULL WHERE message_id = ? AND error IS NOT NULL";
        tx.execute(text, &args![id]).await?;
        let own = "SELECT id, position FROM recipients WHERE message_id = ? AND address_mac = ?";
        for recipient in tx.rows(own, &args![id, mac]).await? {
            let recipient_id: RecipientId = recipient.parse("id")?;
            let nobody = placeholder(Some(recipient.number("position")?))?;
            let sealed = seal("recipients", "address_enc", &recipient_id, nobody.as_str())?;
            tx.execute(
                "UPDATE recipients SET address_enc = ?, address_mac = '', domain = ? WHERE id = ?",
                &args![&sealed, NOWHERE, recipient_id],
            )
            .await?;
        }
        let sql = "DELETE FROM message_authors WHERE message_id = ? AND address_mac = ?";
        tx.execute(sql, &args![id, mac]).await?;
        tx.execute(
            "UPDATE payloads SET deleted_at = ?, body_enc = NULL, data_key_enc = ?
             WHERE id = ? AND deleted_at IS NULL",
            &args![now, &[][..], row.text("payload_id")?],
        )
        .await?;
        let mut journal = Journal::new(id);
        journal.operator("personal_data_erased", json!({}));
        journal.write(tx, &mut self.ids(now)).await?;
        Ok(true)
    }

    async fn erase_some(
        &self,
        workspace: WorkspaceId,
        person: &EmailAddress,
        limit: u32,
        now: Timestamp,
    ) -> Result<u64, Fault> {
        let mac = address_mac(&self.keyring, workspace, person);
        let sql = format!(
            "SELECT m.id FROM {OWN} WHERE m.workspace_id = ? AND {ENDED} ORDER BY m.id LIMIT ?"
        );
        let mut tx = self.db.read().await?;
        let arguments = args![&mac, &mac, workspace, i64::from(limit)];
        let rows = tx.rows(sql, &arguments).await?;
        drop(tx);
        let ids = rows.iter().map(|row| row.parse("id"));
        let ids: Vec<MessageId> = ids.collect::<Result<_, _>>()?;
        if ids.is_empty() {
            return Ok(0);
        }
        transact!(self.db, |tx| {
            let mut erased = 0;
            for id in &ids {
                let done = self.erase_message(tx, *id, (&mac, person), now).await?;
                erased += u64::from(done);
            }
            Ok(End::Commit(erased))
        })
    }

    async fn erase_suppressions(
        &self,
        tx: &mut Tx,
        workspace: WorkspaceId,
        mac: &str,
        do_not_mail: bool,
        now: Timestamp,
    ) -> Result<u64, Fault> {
        let own = args![workspace, mac];
        if !do_not_mail {
            let sql = "DELETE FROM suppressions WHERE workspace_id = ? AND address_mac = ?";
            return tx.execute(sql, &own).await;
        }
        let nobody = placeholder(None)?;
        let seal = |id: &_| {
            let context = suppressions::context(id, workspace);
            self.keyring
                .seal_field(&context, nobody.as_str().as_bytes())
        };
        let sql =
            "SELECT id, project_key FROM suppressions WHERE workspace_id = ? AND address_mac = ?";
        let entries = tx.rows(sql, &own).await?;
        let mut covers_all = false;
        for entry in &entries {
            covers_all |= entry.text("project_key")?.is_empty();
            let id = entry.parse("id")?;
            let sql = "UPDATE suppressions SET address_enc = ?, expires_at = NULL WHERE id = ?";
            tx.execute(sql, &args![&seal(&id)?, id]).await?;
        }
        if !covers_all {
            let id = self.ids(now).suppression();
            let sealed = seal(&id)?;
            tx.execute(
                "INSERT INTO suppressions (id, workspace_id, project_key, address_mac, address_enc, reason, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                &args![id, workspace, "", mac, &sealed, "personal_data_erased", now],
            )
            .await?;
        }
        Ok(entries.len() as u64)
    }
}

/// Where the configuration names exactly this address.
async fn elsewhere(
    tx: &mut Tx,
    workspace: WorkspaceId,
    person: &EmailAddress,
) -> Result<Vec<Elsewhere>, Fault> {
    let mut places = Vec::new();
    let lower = person.as_str().to_ascii_lowercase();
    let member = "SELECT u.id FROM users u JOIN role_grants g ON g.principal_id = u.id
                  WHERE u.email = ? AND (g.workspace_id IS NULL OR g.workspace_id = ?) LIMIT 1";
    if tx.row(member, &args![&lower, workspace]).await?.is_some() {
        places.push(Elsewhere::Member);
    }
    // Lists of patterns as JSON, in which an address needs no escape unless it is quoted.
    let list = document(person.as_str())?.to_ascii_lowercase();
    let mut is_sender = false;
    for (sql, value) in [
        (
            "SELECT LOWER(s.pattern) AS senders FROM account_senders s JOIN accounts a ON a.id = s.account_id
             WHERE a.workspace_id = ? OR a.workspace_id IS NULL",
            &lower,
        ),
        (
            "SELECT LOWER(allowed_senders) AS senders FROM credentials WHERE workspace_id = ?",
            &list,
        ),
        (
            "SELECT LOWER(senders) AS senders FROM sources WHERE workspace_id = ?",
            &list,
        ),
    ] {
        for row in tx.rows(sql, &args![workspace]).await? {
            let senders = row.text("senders")?;
            is_sender |= senders == value || (value == &list && senders.contains(value.as_str()));
        }
    }
    if is_sender {
        places.push(Elsewhere::Sender);
    }
    Ok(places)
}

async fn copies(tx: &mut Tx, now: Timestamp) -> Result<OlderCopies, Fault> {
    let files = "SELECT cause, started_at FROM backups WHERE state = 'done' AND file IS NOT NULL";
    let files = tx.rows(files, &[]).await?;
    let settings = "SELECT every_hours, keep FROM backup_settings WHERE id = 1";
    let settings = tx.row(settings, &[]).await?;
    let settings = settings.ok_or(Fault::corrupt("backup_settings"))?;
    let hours = settings.opt_int("every_hours")?;
    // Those of the command stay until somebody deletes them.
    let mut by_hand = false;
    for file in &files {
        by_hand |= file.text("cause")? == "command";
    }
    let keep = settings.int("keep")?;
    let until = hours
        .filter(|_| !files.is_empty() && !by_hand)
        .map(|hours| {
            let kept = hours.saturating_mul(keep).saturating_mul(3_600_000_000);
            Timestamp::from_micros(now.as_micros().saturating_add(kept))
        });
    let previous =
        "SELECT id FROM storage_moves WHERE state = 'done' AND source_deleted_at IS NULL LIMIT 1";
    Ok(OlderCopies {
        backups: files.len() as u64,
        backups_until: until,
        previous_database: tx.row(previous, &[]).await?.is_some(),
    })
}

impl PersonalDataStore for Store {
    fn find_person<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        now: Timestamp,
    ) -> Reading<'a, Findings> {
        Box::pin(async move { Ok(self.find(workspace, address, now).await?) })
    }

    fn personal_messages<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        after: Option<MessageId>,
        limit: u32,
    ) -> Reading<'a, Vec<PersonalMessage>> {
        Box::pin(async move { Ok(self.load_personal(workspace, address, after, limit).await?) })
    }

    fn personal_suppressions<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
    ) -> Reading<'a, Vec<PersonalSuppression>> {
        Box::pin(async move {
            let load = async {
                let mac = address_mac(&self.keyring, workspace, address);
                let sql = "SELECT project_key, reason, created_at, expires_at FROM suppressions
                           WHERE workspace_id = ? AND address_mac = ? ORDER BY id";
                let mut tx = self.db.read().await?;
                let rows = tx.rows(sql, &args![workspace, mac]).await?;
                let entries = rows.iter().map(|row| {
                    let project = match row.text("project_key")? {
                        "" => None,
                        _ => Some(row.parse("project_key")?),
                    };
                    Ok(PersonalSuppression {
                        project,
                        reason: row.text("reason")?.to_owned(),
                        created_at: row.time("created_at")?,
                        expires_at: row.opt_time("expires_at")?,
                    })
                });
                entries.collect::<Result<Vec<_>, Fault>>()
            };
            Ok(load.await?)
        })
    }

    fn waiting_for<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        after: Option<MessageId>,
        limit: u32,
    ) -> Reading<'a, Vec<(MessageId, Scope)>> {
        Box::pin(async move {
            let load = async {
                let mac = address_mac(&self.keyring, workspace, address);
                let after = after.map(|id| id.to_string()).unwrap_or_default();
                let sql = format!(
                    "SELECT DISTINCT u.id, u.workspace_id, u.project_id, u.environment FROM {OWN}
                     JOIN messages u ON u.payload_id = m.payload_id
                     WHERE m.workspace_id = ? AND u.finished_at IS NULL AND u.id > ? ORDER BY u.id LIMIT ?"
                );
                let arguments = args![&mac, &mac, workspace, after, i64::from(limit)];
                let rows = self.db.read().await?.rows(sql, &arguments).await?;
                let waiting = rows.iter().map(|row| {
                    let id = row.parse("id")?;
                    let resource = Resource::Message(id);
                    let tenant = tenant(row)?;
                    Ok((id, Scope::Resource { tenant, resource }))
                });
                waiting.collect::<Result<Vec<_>, Fault>>()
            };
            Ok(load.await?)
        })
    }

    fn erase_records<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        do_not_mail: bool,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, (u64, u64)> {
        Box::pin(async move {
            let mac = address_mac(&self.keyring, workspace, address);
            let erased = audited!(self, std::slice::from_ref(&audit), |tx| {
                let suppressions = self.erase_suppressions(tx, workspace, &mac, do_not_mail, now);
                let suppressions = suppressions.await?;
                let searches = self.searches_for(tx, workspace, address).await?;
                for chunk in searches.chunks(500) {
                    let sql = format!(
                        "DELETE FROM saved_filters WHERE id IN ({})",
                        marks(chunk.len())
                    );
                    let ids: Vec<Arg<'_>> = chunk.iter().map(|(id, _)| Arg::from(id)).collect();
                    tx.execute(sql, &ids).await?;
                }
                End::Commit((suppressions, searches.len() as u64))
            });
            Ok(erased?)
        })
    }

    fn erase_messages<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, u64> {
        Box::pin(async move { Ok(self.erase_some(workspace, address, limit, now).await?) })
    }

    fn forget_deleted(&self) -> Reading<'_, ()> {
        Box::pin(async { Ok(self.db.empty_log().await?) })
    }

    fn note(&self, audit: AuditEntry) -> Reading<'_, ()> {
        Box::pin(async move {
            let noted: Result<(), Fault> =
                audited!(self, std::slice::from_ref(&audit), |_tx| End::Commit(()));
            Ok(noted?)
        })
    }
}
