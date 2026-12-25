//! Reads of messages. Each takes the caller's scopes, and none but [`Store::changes`] finds a row outside
//! of them.

use std::collections::{BTreeMap, BTreeSet};

use mailculvert_app::{
    admin::{
        AttemptRecord, MessageCursor, MessageDetail, MessageFilter, MessageSummary,
        RecipientDetail, TimelineEvent,
    },
    ports::StoreError,
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{EventId, MessageId, WorkspaceId},
    permission::{Resource, Scope, ScopeColumns},
    submission::{EmailAddress, EnvelopeSender, TenantScope},
    time::Timestamp,
};
use serde::Deserialize;

use crate::{
    Store,
    cipher::{DAMAGED, address_mac},
    dialect::{Arg, Row, Tx, args, marks},
    dispatch::tenant,
    error::Fault,
    scope::Place,
};

const PREVIEW_RECIPIENTS: i64 = 3;

pub(crate) const MESSAGE: Place = Place {
    workspace: "m.workspace_id",
    project: "m.project_id",
    environment: "m.environment",
    resource: |resource| {
        Some(match resource {
            Resource::Message(_) => "m.id = ?",
            Resource::Submission(_) => "m.submission_id = ?",
            Resource::Credential(_) => {
                "m.submission_id IN (SELECT id FROM submissions WHERE credential_id = ?)"
            }
            Resource::Source(_) => {
                "m.submission_id IN (SELECT id FROM submissions WHERE source_id = ?)"
            }
        })
    },
};

const SUMMARY: &str = "SELECT m.id, m.submission_id, m.parent_message_id, m.workspace_id, m.project_id, m.environment,
       m.class, m.state, m.envelope_enc, m.recipient_count, m.size_bytes, m.created_at, m.expires_at, m.finished_at,
       m.external_message_id, s.ingress, s.request_id
     FROM messages m JOIN submissions s ON s.id = m.submission_id";

impl Store {
    /// Timeline events of all tenants from `since` on, in the order of time and ID. Whoever passes them on
    /// has to check the tenant first. An event can appear a little later than its time says, so read a
    /// short period again and drop what is known.
    pub async fn changes(
        &self,
        since: Timestamp,
        limit: u32,
    ) -> Result<Vec<(EventId, Timestamp, TenantScope, MessageId)>, StoreError> {
        let load = async {
            let mut tx = self.db.read().await?;
            let rows = tx
                .rows(
                    "SELECT e.id, e.at, e.message_id, m.workspace_id, m.project_id, m.environment
                     FROM message_events e JOIN messages m ON m.id = e.message_id
                     WHERE e.at >= ? ORDER BY e.at, e.id LIMIT ?",
                    &args![since, i64::from(limit)],
                )
                .await?;
            let events = rows.iter().map(|row| {
                let message = row.parse("message_id")?;
                Ok((row.parse("id")?, row.time("at")?, tenant(row)?, message))
            });
            events.collect::<Result<_, Fault>>()
        };
        Ok(load.await?)
    }

    pub(crate) async fn list_messages(
        &self,
        scopes: &[Scope],
        filter: &MessageFilter,
        after: Option<MessageCursor>,
        limit: u32,
    ) -> Result<Vec<MessageSummary>, Fault> {
        let mut tx = self.db.read().await?;
        let macs = match &filter.recipient {
            Some(recipient) => self.recipient_macs(&mut tx, scopes, recipient).await?,
            None => Vec::new(),
        };
        let mut arguments = Vec::new();
        let mut conditions = vec![MESSAGE.within(scopes, &mut arguments)];
        let mut require = |condition: &str, values: &[Arg<'static>]| {
            conditions.push(condition.to_owned());
            arguments.extend_from_slice(values);
        };
        if let Some(state) = filter.state {
            require("m.state = ?", &args![state.as_str()]);
        }
        if let Some(class) = filter.class {
            require("m.class = ?", &args![class.as_str()]);
        }
        if let Some(from) = filter.from {
            require("m.created_at >= ?", &args![from]);
        }
        if let Some(to) = filter.to {
            require("m.created_at < ?", &args![to]);
        }
        if let Some(account) = filter.account {
            require(
                "EXISTS (SELECT 1 FROM attempts a WHERE a.message_id = m.id AND a.account_id = ?)",
                &args![account],
            );
        }
        if filter.recipient.is_some() {
            let macs: Vec<Arg<'static>> = macs.into_iter().map(Arg::from).collect();
            let recipient = if macs.is_empty() {
                "1 = 0".to_owned()
            } else {
                format!(
                    "m.id IN (SELECT message_id FROM recipients WHERE address_mac IN ({}))",
                    marks(macs.len())
                )
            };
            require(&recipient, &macs);
        }
        if let Some(query) = &filter.query {
            require(
                "(m.id = ? OR m.submission_id = ? OR m.submission_id IN (SELECT id FROM submissions WHERE request_id = ?)
                  OR m.id IN (SELECT message_id FROM attempts WHERE upstream_id = ?))",
                &std::array::from_fn::<_, 4, _>(|_| Arg::from(query.clone())),
            );
        }
        if let Some(after) = after {
            require(
                "(m.created_at < ? OR (m.created_at = ? AND m.id < ?))",
                &args![after.created_at, after.created_at, after.id],
            );
        }
        arguments.push(Arg::from(i64::from(limit)));
        let sql = format!(
            "{SUMMARY} WHERE {} ORDER BY m.created_at DESC, m.id DESC LIMIT ?",
            conditions.join(" AND ")
        );
        let rows = tx.rows(sql, &arguments).await?;
        let mut messages = rows
            .iter()
            .map(|row| self.summary(row))
            .collect::<Result<Vec<_>, _>>()?;
        self.add_previews(&mut tx, &mut messages).await?;
        Ok(messages)
    }

    /// The address looks different in every workspace.
    pub(crate) async fn recipient_macs(
        &self,
        tx: &mut Tx,
        scopes: &[Scope],
        recipient: &EmailAddress,
    ) -> Result<Vec<String>, Fault> {
        let mut workspaces = BTreeSet::<WorkspaceId>::new();
        for scope in scopes {
            workspaces.extend(ScopeColumns::from(*scope).workspace);
        }
        if scopes.contains(&Scope::Instance) {
            // shortcut: one argument per workspace, and SQLite takes 32,766; search in parts beyond that.
            for row in tx.rows("SELECT id FROM workspaces", &[]).await? {
                workspaces.insert(row.parse("id")?);
            }
        }
        let macs = workspaces.into_iter();
        Ok(macs
            .map(|workspace| address_mac(&self.keyring, workspace, recipient))
            .collect())
    }

    /// `messages` have passed the scope filter.
    async fn add_previews(
        &self,
        tx: &mut Tx,
        messages: &mut [MessageSummary],
    ) -> Result<(), Fault> {
        for chunk in messages.chunks_mut(500) {
            let sql = format!(
                "SELECT id, message_id, address_enc FROM recipients WHERE position < ? AND message_id IN ({})
                 ORDER BY message_id, position",
                marks(chunk.len())
            );
            let mut arguments = args![PREVIEW_RECIPIENTS].to_vec();
            arguments.extend(chunk.iter().map(|message| Arg::from(message.id)));
            let rows = tx.rows(sql, &arguments).await?;
            let mut owners = BTreeMap::new();
            for row in &rows {
                let list: &mut Vec<_> = owners.entry(row.text("message_id")?).or_default();
                list.push(row);
            }
            for message in chunk {
                let id = message.id.to_string();
                for row in owners.remove(id.as_str()).unwrap_or_default() {
                    message
                        .recipients_preview
                        .push(self.address(row, message.tenant)?);
                }
            }
        }
        Ok(())
    }

    fn summary(&self, row: &Row) -> Result<MessageSummary, Fault> {
        #[derive(Deserialize)]
        struct Envelope {
            sender: EnvelopeSender,
        }
        let tenant = tenant(row)?;
        let context = FieldContext {
            table: "messages",
            column: "envelope_enc",
            row: &row.text("id")?,
            tenant: Tenant::Project(tenant.workspace, tenant.project),
        };
        let envelope = self
            .keyring
            .open_field(&context, row.bytes("envelope_enc")?)?;
        let envelope: Envelope = serde_json::from_slice(envelope.expose()).map_err(|_| DAMAGED)?;
        Ok(MessageSummary {
            id: row.parse("id")?,
            submission_id: row.parse("submission_id")?,
            parent_message_id: row.opt_parse("parent_message_id")?,
            tenant,
            class: row.parse("class")?,
            state: row.parse("state")?,
            ingress: row.text("ingress")?.to_owned(),
            sender: envelope.sender,
            recipients_preview: Vec::new(),
            recipient_count: row.number("recipient_count")?,
            size_bytes: row.number("size_bytes")?,
            created_at: row.time("created_at")?,
            expires_at: row.time("expires_at")?,
            finished_at: row.opt_time("finished_at")?,
        })
    }

    pub(crate) fn address(&self, row: &Row, tenant: TenantScope) -> Result<EmailAddress, Fault> {
        let context = FieldContext {
            table: "recipients",
            column: "address_enc",
            row: &row.text("id")?,
            tenant: Tenant::Project(tenant.workspace, tenant.project),
        };
        let plain = self
            .keyring
            .open_field(&context, row.bytes("address_enc")?)?;
        let text = std::str::from_utf8(plain.expose()).map_err(|_| DAMAGED)?;
        text.parse().map_err(|_| DAMAGED)
    }

    pub(crate) async fn load_message(
        &self,
        scopes: &[Scope],
        id: MessageId,
    ) -> Result<Option<MessageDetail>, Fault> {
        let mut tx = self.db.read().await?;
        let mut arguments = args![id].to_vec();
        let within = MESSAGE.within(scopes, &mut arguments);
        let sql = format!("{SUMMARY} WHERE m.id = ? AND {within}");
        let Some(row) = tx.row(sql, &arguments).await? else {
            return Ok(None);
        };
        let mut summary = self.summary(&row)?;
        let sql = format!(
            "SELECT r.id, r.address_enc, r.state, r.reason, r.smtp_code, r.enhanced_code, r.updated_at
             FROM recipients r JOIN messages m ON m.id = r.message_id
             WHERE m.id = ? AND {within} ORDER BY r.position"
        );
        let recipients = tx.rows(sql, &arguments).await?;
        let recipients = recipients
            .iter()
            .map(|row| {
                Ok(RecipientDetail {
                    id: row.parse("id")?,
                    address: self.address(row, summary.tenant)?,
                    state: row.parse("state")?,
                    reason: row.opt_text("reason")?.map(str::to_owned),
                    smtp_code: smtp_code(row)?,
                    enhanced_code: row.opt_text("enhanced_code")?.map(str::to_owned),
                    updated_at: row.time("updated_at")?,
                })
            })
            .collect::<Result<Vec<_>, Fault>>()?;
        let preview = recipients.iter().take(PREVIEW_RECIPIENTS as usize);
        summary.recipients_preview = preview.map(|r| r.address.clone()).collect();
        Ok(Some(MessageDetail {
            summary,
            recipients,
            request_id: row.parse("request_id")?,
            external_message_id: row.opt_text("external_message_id")?.map(str::to_owned),
        }))
    }

    pub(crate) async fn load_timeline(
        &self,
        scopes: &[Scope],
        id: MessageId,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Result<Option<Vec<TimelineEvent>>, Fault> {
        let mut tx = self.db.read().await?;
        if !visible(&mut tx, scopes, id).await? {
            return Ok(None);
        }
        let mut arguments = args![id].to_vec();
        let within = MESSAGE.within(scopes, &mut arguments);
        let (at, event) = after.map_or((i64::MIN, String::new()), |(at, id)| {
            (at.as_micros(), id.to_string())
        });
        arguments.extend(args![at, at, event, i64::from(limit)]);
        let sql = format!(
            "SELECT e.id, e.at, e.kind, e.recipient_id, e.attempt_id, e.detail, c.name AS account_name
             FROM message_events e JOIN messages m ON m.id = e.message_id
             LEFT JOIN attempts a ON a.id = e.attempt_id LEFT JOIN accounts c ON c.id = a.account_id
             WHERE e.message_id = ? AND {within} AND (e.at > ? OR (e.at = ? AND e.id > ?))
             ORDER BY e.at, e.id LIMIT ?"
        );
        let rows = tx.rows(sql, &arguments).await?;
        rows.iter()
            .map(|row| {
                Ok(TimelineEvent {
                    id: row.parse("id")?,
                    at: row.time("at")?,
                    kind: row.text("kind")?.to_owned(),
                    recipient_id: row.opt_parse("recipient_id")?,
                    attempt_id: row.opt_parse("attempt_id")?,
                    account_name: row.opt_text("account_name")?.map(str::to_owned),
                    detail: row.json("detail")?,
                })
            })
            .collect::<Result<Vec<_>, Fault>>()
            .map(Some)
    }

    pub(crate) async fn load_attempts(
        &self,
        scopes: &[Scope],
        id: MessageId,
    ) -> Result<Option<Vec<AttemptRecord>>, Fault> {
        let mut tx = self.db.read().await?;
        if !visible(&mut tx, scopes, id).await? {
            return Ok(None);
        }
        Ok(Some(
            attempts_of(&mut tx, &[id])
                .await?
                .remove(&id)
                .unwrap_or_default(),
        ))
    }
}

/// Oldest first. The caller has checked that the messages are visible.
pub(crate) async fn attempts_of(
    tx: &mut Tx,
    messages: &[MessageId],
) -> Result<BTreeMap<MessageId, Vec<AttemptRecord>>, Fault> {
    let mut found = BTreeMap::<_, Vec<_>>::new();
    for chunk in messages.chunks(500) {
        let sql = format!(
            "SELECT a.id, a.message_id, a.ordinal, a.account_id, c.name AS account_name, a.phase, a.outcome,
               a.upstream_id, a.smtp_code, a.enhanced_code, a.error, a.started_at, a.finished_at, a.policy_id,
               a.policy_version, a.decision
             FROM attempts a JOIN accounts c ON c.id = a.account_id
             WHERE a.message_id IN ({}) ORDER BY a.message_id, a.ordinal",
            marks(chunk.len())
        );
        let ids: Vec<Arg<'_>> = chunk.iter().map(|id| Arg::from(*id)).collect();
        for row in &tx.rows(sql, &ids).await? {
            let attempt = AttemptRecord {
                id: row.parse("id")?,
                ordinal: row.number("ordinal")?,
                account_id: row.parse("account_id")?,
                account_name: row.text("account_name")?.to_owned(),
                phase: row.parse("phase")?,
                outcome: row.opt_parse("outcome")?,
                upstream_id: row.opt_text("upstream_id")?.map(str::to_owned),
                smtp_code: smtp_code(row)?,
                enhanced_code: row.opt_text("enhanced_code")?.map(str::to_owned),
                error: row.opt_text("error")?.map(str::to_owned),
                started_at: row.time("started_at")?,
                finished_at: row.opt_time("finished_at")?,
                policy_id: row.parse("policy_id")?,
                policy_version: row.number("policy_version")?,
                decision: row.json("decision")?,
            };
            found
                .entry(row.parse("message_id")?)
                .or_default()
                .push(attempt);
        }
    }
    Ok(found)
}

fn smtp_code(row: &Row) -> Result<Option<u16>, Fault> {
    let code = row.opt_int("smtp_code")?.map(u16::try_from).transpose();
    code.map_err(|_| Fault::corrupt("smtp_code"))
}

async fn visible(tx: &mut Tx, scopes: &[Scope], id: MessageId) -> Result<bool, Fault> {
    let mut arguments = args![id].to_vec();
    let within = MESSAGE.within(scopes, &mut arguments);
    let sql = format!("SELECT m.id FROM messages m WHERE m.id = ? AND {within}");
    Ok(tx.row(sql, &arguments).await?.is_some())
}
