//! Provider events (architecture section 3). They change recipients that an attempt handed over, and nothing else.

use std::collections::{BTreeMap, BTreeSet, HashSet, btree_map::Entry};

use mailculvert_app::{
    events::{EventKind, ProviderEventStore, WebhookEvent},
    ports::{BoxFuture, StoreError},
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{AccountId, AttemptId, EventId, JobId, MessageId, RecipientId, WorkspaceId},
    state::{JobLifecycle, JobState, RecipientLifecycle, RecipientState},
    submission::EmailAddress,
    time::Timestamp,
};

use crate::{
    KEY_CHARS, Store,
    accept::contended,
    cipher::{DAMAGED, address_mac},
    clip,
    db::{End, transact},
    dialect::{Arg, Tx, args, marks},
    dispatch::{Attempt, Ending, Job, derive_message, end_lease, is_failed, recipient_states},
    error::Fault,
    hex,
    journal::{Journal, Subject},
    recipients::{self, Acceptance, Change},
    sha256,
};

/// Events in one transaction.
const CHUNK: usize = 100;
/// An event may come so long before the result of its attempt. Longer than any attempt takes.
const WAIT: std::time::Duration = std::time::Duration::from_secs(86_400);

/// An attempt that the provider knows under the ID of an event.
struct Sent {
    attempt: AttemptId,
    message: MessageId,
    workspace: WorkspaceId,
    upstream: String,
}

/// An event about a recipient of an attempt.
struct Hit {
    recipient: RecipientId,
    attempt: AttemptId,
    address: EmailAddress,
    kind: EventKind,
    at: Timestamp,
}

const fn context(id: &EventId) -> FieldContext<'_> {
    FieldContext {
        table: "recipient_events",
        column: "address_enc",
        row: id,
        // Until the message is known, nobody can say whose address it is.
        tenant: Tenant::Instance,
    }
}

/// The provider's ID, in a form that fits the column.
fn key(event: &WebhookEvent) -> String {
    let id = &event.id;
    if id.len() <= KEY_CHARS && !id.chars().any(char::is_control) {
        id.clone()
    } else {
        hex(&sha256(id.as_bytes()))
    }
}

fn upstream(event: &WebhookEvent) -> Option<String> {
    event.upstream_id.as_deref().map(|id| clip(id, KEY_CHARS))
}

/// Attempts of the account that the events name, the oldest first.
async fn find_sent(
    tx: &mut Tx,
    account: AccountId,
    events: &[&WebhookEvent],
) -> Result<Vec<Sent>, Fault> {
    let named: BTreeSet<String> = events.iter().filter_map(|event| upstream(event)).collect();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT a.id, a.message_id, a.upstream_id, m.workspace_id FROM attempts a
         JOIN messages m ON m.id = a.message_id
         WHERE a.account_id = ? AND a.upstream_id IN ({}) ORDER BY a.ordinal",
        marks(named.len())
    );
    let mut arguments = args![account].to_vec();
    arguments.extend(named.iter().map(Arg::from));
    let rows = tx.rows(sql, &arguments).await?;
    rows.iter()
        .map(|row| {
            Ok(Sent {
                attempt: row.parse("id")?,
                message: row.parse("message_id")?,
                workspace: row.parse("workspace_id")?,
                upstream: row.text("upstream_id")?.to_owned(),
            })
        })
        .collect()
}

fn attempts_of<'a>(sent: &'a [Sent], event: &WebhookEvent) -> impl Iterator<Item = &'a Sent> {
    let upstream = upstream(event);
    sent.iter()
        .filter(move |sent| upstream.as_ref() == Some(&sent.upstream))
}

/// The recipients of these attempts, by attempt and address hash.
async fn find_recipients(
    tx: &mut Tx,
    attempts: impl Iterator<Item = AttemptId>,
    macs: impl Iterator<Item = &String>,
) -> Result<BTreeMap<(AttemptId, String), RecipientId>, Fault> {
    let mut arguments: Vec<Arg<'_>> = attempts.map(Arg::from).collect();
    let attempts = arguments.len();
    arguments.extend(macs.map(Arg::from));
    let macs = arguments.len() - attempts;
    if attempts == 0 || macs == 0 {
        return Ok(BTreeMap::new());
    }
    let sql = format!(
        "SELECT x.attempt_id, r.id, r.address_mac FROM attempt_recipients x
         JOIN recipients r ON r.id = x.recipient_id
         WHERE x.attempt_id IN ({}) AND r.address_mac IN ({})",
        marks(attempts),
        marks(macs)
    );
    let rows = tx.rows(sql, &arguments).await?;
    rows.iter()
        .map(|row| {
            let key = (
                row.parse("attempt_id")?,
                row.text("address_mac")?.to_owned(),
            );
            Ok((key, row.parse("id")?))
        })
        .collect()
}

/// Leaves out what is stored already or occurs twice.
async fn only_new<'a>(
    tx: &mut Tx,
    account: AccountId,
    events: impl Iterator<Item = &'a WebhookEvent>,
) -> Result<Vec<(String, &'a WebhookEvent)>, Fault> {
    let mut events: Vec<_> = events.map(|event| (key(event), event)).collect();
    if events.is_empty() {
        return Ok(events);
    }
    let sql = format!(
        "SELECT provider_event_id FROM recipient_events WHERE account_id = ? AND provider_event_id IN ({})",
        marks(events.len())
    );
    let mut arguments = args![account].to_vec();
    arguments.extend(events.iter().map(|(key, _)| Arg::from(key)));
    let mut known = HashSet::new();
    for row in tx.rows(sql, &arguments).await? {
        known.insert(row.text("provider_event_id")?.to_owned());
    }
    events.retain(|(key, _)| known.insert(key.clone()));
    Ok(events)
}

impl Store {
    async fn store_events(
        &self,
        account: AccountId,
        events: &[WebhookEvent],
        now: Timestamp,
    ) -> Result<(), Fault> {
        let mut events: Vec<&WebhookEvent> = events.iter().collect();
        events.sort_by_key(|event| event.at);
        for chunk in events.chunks(CHUNK) {
            let mut left = chunk.to_vec();
            while !left.is_empty() {
                left = transact!(self.db, |tx| self.apply(tx, account, &left, now).await)?;
                if !left.is_empty() {
                    left = transact!(self.db, |tx| self.keep(tx, account, &left, now).await)?;
                }
            }
        }
        Ok(())
    }

    /// Stores and applies the events whose attempt is known, or that name none. Returns the others.
    async fn apply<'a>(
        &self,
        tx: &mut Tx,
        account: AccountId,
        events: &[&'a WebhookEvent],
        now: Timestamp,
    ) -> Result<End<Vec<&'a WebhookEvent>>, Fault> {
        let sent = find_sent(tx, account, events).await?;
        let is_early = |event: &&WebhookEvent| {
            event.upstream_id.is_some() && attempts_of(&sent, event).next().is_none()
        };
        let (early, events): (Vec<_>, Vec<_>) = events.iter().copied().partition(is_early);

        // Every job in the same order, so that two calls cannot block each other. The same call made twice
        // at once waits here, and then finds its events.
        let mut jobs = BTreeMap::new();
        for message in sent
            .iter()
            .map(|sent| sent.message)
            .collect::<BTreeSet<_>>()
        {
            let lock = "UPDATE jobs SET updated_at = updated_at WHERE message_id = ?";
            tx.execute(lock, &args![message]).await?;
            let sql = "SELECT id FROM jobs WHERE message_id = ?";
            let row = tx.row(sql, &args![message]).await?;
            let id: JobId = row.ok_or(Fault::corrupt("job"))?.parse("id")?;
            jobs.insert(message, Job::load(tx, id).await?);
        }
        let events = only_new(tx, account, events.into_iter()).await?;
        if events.is_empty() {
            return Ok(End::Rollback(early));
        }

        // A shared account serves several workspaces, and each has its own hash of an address.
        let mut macs = BTreeMap::new();
        for (_, event) in &events {
            for sent in attempts_of(&sent, event) {
                if let Some(address) = &event.recipient {
                    macs.entry((sent.workspace, address.as_str()))
                        .or_insert_with(|| address_mac(&self.keyring, sent.workspace, address));
                }
            }
        }
        let attempts = sent.iter().map(|sent| sent.attempt);
        let found = find_recipients(tx, attempts, macs.values()).await?;
        let mut ids = self.ids(now);
        let mut hits = BTreeMap::<MessageId, Vec<Hit>>::new();
        let mut rows = Vec::with_capacity(events.len());
        for (key, event) in &events {
            let hit = event.recipient.as_ref().and_then(|address| {
                attempts_of(&sent, event).find_map(|sent| {
                    let mac = macs.get(&(sent.workspace, address.as_str()))?;
                    let recipient = *found.get(&(sent.attempt, mac.clone()))?;
                    let hit = Hit {
                        recipient,
                        attempt: sent.attempt,
                        address: address.clone(),
                        kind: event.kind,
                        at: event.at,
                    };
                    Some((sent.message, hit))
                })
            });
            rows.push(args![
                ids.event(),
                account,
                key,
                hit.as_ref().map(|(_, hit)| hit.recipient),
                upstream(event),
                event.kind.as_str(),
                event.at,
                now
            ]);
            if let Some((message, hit)) = hit {
                hits.entry(message).or_default().push(hit);
            }
        }
        contended(
            tx.insert(
                "recipient_events (id, account_id, provider_event_id, recipient_id, upstream_id, kind,
                   occurred_at, received_at)",
                &rows,
            )
            .await,
        )?;
        for (message, hits) in &hits {
            let job = jobs.get(message).ok_or(Fault::corrupt("job"))?;
            let mut journal = Journal::new(*message);
            if self
                .take_effect(tx, &mut journal, &job.subject, hits, now)
                .await?
            {
                conclude(tx, &mut journal, job, now).await?;
            }
            journal.write(tx, &mut ids).await?;
        }
        Ok(End::Commit(early))
    }

    /// Stores events that no attempt is known for, so that its result finds them. Returns those whose
    /// attempt was settled in the meantime.
    pub(crate) async fn keep<'a>(
        &self,
        tx: &mut Tx,
        account: AccountId,
        events: &[&'a WebhookEvent],
        now: Timestamp,
    ) -> Result<End<Vec<&'a WebhookEvent>>, Fault> {
        // A result holds this row too, in `apply_waiting`. Whoever comes second sees what the first one did,
        // so an event and its result cannot miss each other.
        let lock = "UPDATE accounts SET version = version WHERE id = ?";
        if tx.execute(lock, &args![account]).await? == 0 {
            return Err(Fault::corrupt("account"));
        }
        let sent = find_sent(tx, account, events).await?;
        let is_settled = |event: &&WebhookEvent| attempts_of(&sent, event).next().is_some();
        let (settled, events): (Vec<_>, Vec<_>) = events.iter().copied().partition(is_settled);
        let events = only_new(tx, account, events.into_iter()).await?;
        let mut ids = self.ids(now);
        let mut rows = Vec::with_capacity(events.len());
        for (key, event) in &events {
            let id = ids.event();
            let address = event.recipient.as_ref().map(|address| {
                let plain = address.as_str().as_bytes();
                self.keyring.seal_field(&context(&id), plain)
            });
            rows.push((id, key, event, address.transpose()?));
        }
        let rows: Vec<_> = rows
            .iter()
            .map(|(id, key, event, address)| {
                args![
                    *id,
                    account,
                    *key,
                    upstream(event),
                    address.as_deref(),
                    event.kind.as_str(),
                    event.at,
                    now,
                    address.is_some().then(|| now.plus(WAIT))
                ]
            })
            .collect();
        contended(
            tx.insert(
                "recipient_events (id, account_id, provider_event_id, upstream_id, address_enc, kind,
                   occurred_at, received_at, waiting_until)",
                &rows,
            )
            .await,
        )?;
        Ok(End::Commit(settled))
    }

    /// Applies the events that came before the result of their attempt. The attempt has its upstream ID and its
    /// end by now, and the caller derives the state of the message.
    pub(crate) async fn apply_waiting(
        &self,
        tx: &mut Tx,
        journal: &mut Journal,
        (subject, attempt): (&Subject, &Attempt),
        upstream: &str,
        now: Timestamp,
    ) -> Result<(), Fault> {
        let account = attempt.through.account;
        let lock = "SELECT id FROM accounts WHERE id = ? {SHARE}";
        tx.row(lock, &args![account]).await?;
        let rows = tx
            .rows(
                "SELECT id, address_enc, kind, occurred_at FROM recipient_events
                 WHERE account_id = ? AND upstream_id = ? AND waiting_until IS NOT NULL ORDER BY occurred_at, id",
                &args![account, clip(upstream, KEY_CHARS)],
            )
            .await?;
        let mut waiting = Vec::with_capacity(rows.len());
        for row in &rows {
            let id: EventId = row.parse("id")?;
            let address = self
                .keyring
                .open_field(&context(&id), row.bytes("address_enc")?);
            let address = address.map_err(Fault::from).and_then(|plain| {
                let text = std::str::from_utf8(plain.expose()).map_err(|_| DAMAGED)?;
                text.parse::<EmailAddress>().map_err(|_| DAMAGED)
            });
            let address = match address {
                Ok(address) => address,
                // The result of the attempt matters more than this event.
                Err(Fault::Store(StoreError::Corrupt(_))) => {
                    tracing::error!(event = "store.provider_event_damaged", id = %id);
                    continue;
                }
                Err(fault) => return Err(fault),
            };
            let mac = address_mac(&self.keyring, subject.tenant.workspace, &address);
            waiting.push((
                id,
                mac,
                address,
                row.parse("kind")?,
                row.time("occurred_at")?,
            ));
        }
        let macs = waiting.iter().map(|(_, mac, ..)| mac);
        let found = find_recipients(tx, std::iter::once(attempt.id), macs).await?;
        let mut hits = Vec::with_capacity(waiting.len());
        for (id, mac, address, kind, at) in waiting {
            let recipient = found.get(&(attempt.id, mac)).copied();
            tx.execute(
                "UPDATE recipient_events SET recipient_id = ?, address_enc = NULL, waiting_until = NULL
                 WHERE id = ?",
                &args![recipient, id],
            )
            .await?;
            hits.extend(recipient.map(|recipient| Hit {
                recipient,
                attempt: attempt.id,
                address,
                kind,
                at,
            }));
        }
        self.take_effect(tx, journal, subject, &hits, now).await?;
        Ok(())
    }

    /// Applies events to recipients of one message, in this order. Returns whether a state changed.
    async fn take_effect(
        &self,
        tx: &mut Tx,
        journal: &mut Journal,
        subject: &Subject,
        hits: &[Hit],
        now: Timestamp,
    ) -> Result<bool, Fault> {
        if hits.is_empty() {
            return Ok(false);
        }
        let mut states: BTreeMap<RecipientId, (RecipientState, Option<AttemptId>)> =
            BTreeMap::new();
        let wanted: BTreeSet<RecipientId> = hits.iter().map(|hit| hit.recipient).collect();
        let wanted: Vec<Arg<'_>> = wanted.into_iter().map(Arg::from).collect();
        for chunk in wanted.chunks(500) {
            let sql = format!(
                "SELECT id, state, accepted_attempt_id FROM recipients WHERE id IN ({})",
                marks(chunk.len())
            );
            for row in tx.rows(sql, chunk).await? {
                let state = (row.parse("state")?, row.opt_parse("accepted_attempt_id")?);
                states.insert(row.parse("id")?, state);
            }
        }
        let mut acceptances = BTreeMap::new();
        let mut ids = self.ids(now);
        let mut changed = false;
        for hit in hits {
            let state = states.get_mut(&hit.recipient);
            let (from, accepted) = state.ok_or(Fault::corrupt("recipient of an event"))?;
            let to = hit.kind.effect().map_or(*from, |effect| {
                RecipientLifecycle::from_storage(*from)
                    .observe(effect)
                    .state()
            });
            if to != *from {
                let attempt = *accepted.get_or_insert(hit.attempt);
                let acceptance = match acceptances.entry(attempt) {
                    Entry::Occupied(known) => known.into_mut(),
                    Entry::Vacant(free) => free.insert(Acceptance::load(tx, attempt).await?),
                };
                let left = [(hit.recipient, *from)];
                let failed = matches!(to, RecipientState::Bounced | RecipientState::Complained);
                let change = Change {
                    attempt: Some(attempt),
                    accepted: Some(acceptance),
                    occurred_at: Some(hit.at),
                    ..Change::new(&left, to, failed.then_some(hit.kind.as_str()))
                };
                recipients::change(tx, journal, subject, change, now).await?;
                *from = to;
                changed = true;
            }
            if hit.kind.suppresses() {
                let entry = (ids.suppression(), &hit.address);
                let reason = hit.kind.as_str();
                self.suppress(tx, subject.tenant, entry, reason, now)
                    .await?;
            }
        }
        Ok(changed)
    }
}

/// What the new states of the recipients mean for the message and its job.
async fn conclude(
    tx: &mut Tx,
    journal: &mut Journal,
    job: &Job,
    now: Timestamp,
) -> Result<(), Fault> {
    let message = job.subject.message;
    if job.state == JobState::Held {
        let states = recipient_states(tx, message).await?;
        let next = JobLifecycle::from_storage(job.state).resolve_hold(states)?;
        if next.state() != JobState::Held {
            let ending = Ending {
                state: next.state(),
                reason: None,
                run_at: now,
                attempt_count: job.attempt_count,
            };
            return end_lease(tx, journal, job, ending, now).await;
        }
    }
    let states = derive_message(tx, message).await?;
    if job.state.is_terminal() && !states.iter().any(is_failed) {
        // It arrived after all, so it is no dead letter.
        let alive = "UPDATE messages SET dead_at = NULL, dead_reason = NULL WHERE id = ?";
        tx.execute(alive, &args![message]).await?;
    }
    Ok(())
}

impl ProviderEventStore for Store {
    fn record_events<'a>(
        &'a self,
        account: AccountId,
        events: &'a [WebhookEvent],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move { Ok(self.store_events(account, events, now).await?) })
    }
}
