//! Inbound sources: brokers and databases that messages come from. Here are the form of each kind, the
//! checks of a configuration, the rule for the set of inputs, and what the connectors need from storage.
//!
//! What a source may do comes only from its [`SourceRecord`]. Nothing in a message can widen it.

mod form;
mod jetstream;
mod kafka;
mod mqtt;
mod nats;
mod outbox;
mod rabbitmq;
mod redis;
mod sqs;
#[cfg(test)]
mod tests;
mod webhook;

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{EventId, SourceId},
    permission::{Permission, Resource, Scope},
    rules::{Name, SenderPattern},
    submission::{MessageClass, Origin, SourcePosition, TenantScope},
    time::Timestamp,
};
use serde_json::{Map, Value, json};

use crate::{
    admin::{
        ALLOW_INTERNAL, Changing, Reading, SecretChanges, SecretSettings, TestReport, sort_secrets,
    },
    identity::{AuditEntry, Caller, FieldError, RECENT, Reach, Refusal, Right, random, right},
    ports::{BoxFuture, Entropy, TestStatus, TestStep},
    submit::Submitter,
};

pub use form::{SOURCES, SourceField, SourceFieldKind, SourceForm, is_column_name, is_table_name};
pub use webhook::{AdmittedWebhook, WebhookAnswer, WebhookRequest, Webhooks};

const MAX_SENDERS: usize = 100;
const MAX_SIZE: u64 = 100 * 1024 * 1024;
const MAX_RECIPIENTS: u32 = 1000;
const MAX_CONCURRENCY: u32 = 100;
const MAX_PREFETCH: u32 = 1000;
/// In a workspace. Each may have a large message in memory, whatever its broker sends.
const MAX_SOURCES: usize = 50;
const MAX_RATE: u32 = 10_000;
const TEST_TIMEOUT: Duration = Duration::from_secs(25);
/// How long the description of a refused message is kept, as long as the body of a message that ended.
pub const QUARANTINE_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

/// `source.manage` as a type.
#[derive(Clone, Copy, Debug)]
pub struct SourceManage;

impl Right for SourceManage {
    const PERMISSION: Permission = Permission::SourceManage;
}

// The set of inputs -----------------------------------------------------------------------

/// One configured source. Holds no secret.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceRecord {
    pub id: SourceId,
    /// Every message of the source goes here.
    pub tenant: TenantScope,
    /// A kind of [`SOURCES`].
    pub kind: String,
    pub name: Name,
    pub settings: Map<String, Value>,
    /// Names only.
    pub secrets_set: Vec<String>,
    pub senders: Vec<SenderPattern>,
    pub null_sender: bool,
    pub classes: BTreeSet<MessageClass>,
    /// Bytes of the message as the source gives it, after base64.
    pub max_size: u64,
    pub max_recipients: u32,
    /// Messages worked on at the same time.
    pub concurrency: u32,
    /// Messages taken from the source before they are acknowledged.
    pub prefetch: u32,
    pub rate_per_second: Option<NonZeroU32>,
    pub enabled: bool,
    /// For maintenance. A paused source still counts as an enabled input.
    pub paused: bool,
    /// Rises when the configuration changes, but not for `enabled` and `paused`.
    pub version: i64,
}

impl SourceRecord {
    pub const fn scope(&self) -> Scope {
        Scope::Resource {
            tenant: self.tenant,
            resource: Resource::Source(self.id),
        }
    }

    /// What the submit facade enforces for a message at this position.
    pub fn submitter(&self, position: SourcePosition) -> Submitter {
        Submitter {
            tenant: self.tenant,
            origin: Origin::Connector {
                source: self.id,
                position,
            },
            senders: self.senders.clone(),
            null_sender: self.null_sender,
            classes: self.classes.clone(),
            max_size: self.max_size,
            max_recipients: self.max_recipients,
        }
    }

    fn audited(&self) -> Value {
        json!({
            "kind": self.kind,
            "name": self.name,
            "enabled": self.enabled,
            "paused": self.paused,
            "version": self.version,
            "secrets_set": self.secrets_set,
            ALLOW_INTERNAL: self.settings.contains_key(ALLOW_INTERNAL),
        })
    }
}

/// Everything through which mail can come in, for the whole instance.
#[derive(Clone, Debug, PartialEq)]
pub struct InputSet {
    /// Rises with every change.
    pub version: i64,
    pub smtp: bool,
    pub rest: bool,
    pub sources: Vec<SourceRecord>,
}

/// One part of a change to the set.
#[derive(Clone, Debug)]
pub enum SetOrder {
    Smtp(bool),
    Rest(bool),
    /// Adds the source, or replaces the one with the same ID.
    Put(Box<SourceRecord>),
    Enable(SourceId, bool),
    Pause(SourceId, bool),
    Remove(SourceId),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetRefusal {
    #[error("at least one input must stay enabled")]
    NoInputLeft,
    #[error("the source does not exist")]
    UnknownSource(SourceId),
    /// Its messages, and the record of what was received, belong to the old one.
    #[error("a source cannot move to another project or environment")]
    OtherTenant(SourceId),
    /// Each source has its own record of what it received, so a message that one of them took and the
    /// other gets after a crash would be accepted twice. Names all sources that share a place.
    #[error("another source reads from the same place")]
    SamePlace(Vec<SourceId>),
    /// Names the new sources of the workspace.
    #[error("the workspace has too many sources")]
    TooMany(Vec<SourceId>),
}

impl InputSet {
    pub fn source(&self, id: SourceId) -> Option<&SourceRecord> {
        self.sources.iter().find(|source| source.id == id)
    }

    /// Whether mail can come in at all. A paused source counts as enabled.
    pub fn has_enabled(&self) -> bool {
        self.smtp || self.rest || self.sources.iter().any(|source| source.enabled)
    }

    /// The set after all orders, or none of them. Only the result counts, so one change can replace the
    /// last input by another.
    pub fn apply(&self, orders: Vec<SetOrder>) -> Result<Self, SetRefusal> {
        let mut next = self.clone();
        for order in orders {
            match order {
                SetOrder::Smtp(enabled) => next.smtp = enabled,
                SetOrder::Rest(enabled) => next.rest = enabled,
                SetOrder::Put(source) => match next.find(source.id) {
                    Ok(found) if found.tenant != source.tenant => {
                        return Err(SetRefusal::OtherTenant(source.id));
                    }
                    Ok(found) => {
                        let version = found.version + 1;
                        *found = SourceRecord { version, ..*source };
                    }
                    Err(_) => next.sources.push(*source),
                },
                SetOrder::Enable(id, enabled) => next.find(id)?.enabled = enabled,
                SetOrder::Pause(id, paused) => next.find(id)?.paused = paused,
                SetOrder::Remove(id) => {
                    next.find(id)?;
                    next.sources.retain(|source| source.id != id);
                }
            }
        }
        if !next.has_enabled() {
            return Err(SetRefusal::NoInputLeft);
        }
        let is_new = |source: &&SourceRecord| self.source(source.id).is_none();
        for added in next.sources.iter().filter(is_new) {
            let workspace = added.tenant.workspace;
            let ours = next.sources.iter();
            let ours = ours.filter(|source| source.tenant.workspace == workspace);
            if ours.clone().count() > MAX_SOURCES {
                let new = ours.filter(is_new).map(|source| source.id).collect();
                return Err(SetRefusal::TooMany(new));
            }
        }
        let mut places: BTreeMap<_, Vec<SourceId>> = BTreeMap::new();
        for source in &next.sources {
            let place = SourceForm::find(&source.kind).map(|form| form.place(&source.settings));
            // A kind without a place cannot collide: nothing is read from anywhere.
            if let Some(place) = place.filter(|place| !place.is_empty()) {
                // Within one workspace only: a refusal would tell it what another one reads.
                places
                    .entry((source.tenant.workspace, &source.kind, place))
                    .or_default()
                    .push(source.id);
            }
        }
        let shared = places.into_values().filter(|sources| sources.len() > 1);
        let shared: Vec<SourceId> = shared.flatten().collect();
        if !shared.is_empty() {
            return Err(SetRefusal::SamePlace(shared));
        }
        next.version += 1;
        Ok(next)
    }

    fn find(&mut self, id: SourceId) -> Result<&mut SourceRecord, SetRefusal> {
        let mut sources = self.sources.iter_mut();
        sources
            .find(|source| source.id == id)
            .ok_or(SetRefusal::UnknownSource(id))
    }
}

// Ports -----------------------------------------------------------------------------------

/// Secret settings of a source by field name.
pub type StoredSecrets = Vec<(String, Secret<String>)>;

/// Where the set of inputs is kept.
pub trait SourceStore: Send + Sync + 'static {
    /// A new installation has SMTP and REST enabled and no source.
    fn inputs(&self) -> Reading<'_, InputSet>;

    /// Replaces the whole set in one transaction, with all audit entries. `ChangeError::Stale` when the
    /// stored version is not `change.replaces`; that check is what keeps two changes from disabling the
    /// last two inputs at once.
    fn save_inputs(&self, change: InputSetChange, audit: Vec<AuditEntry>) -> Changing<'_, ()>;

    /// `None` when the source has another version by now.
    fn source_secrets(&self, id: SourceId, version: i64) -> Reading<'_, Option<StoredSecrets>>;
}

#[derive(Debug)]
pub struct InputSetChange {
    pub replaces: i64,
    pub set: InputSet,
    /// Encrypted like the secrets of an account. A source that is not named keeps the ones it has; those of
    /// a source that is no longer in the set are deleted.
    pub secrets: Vec<(SourceId, SecretSettings)>,
}

/// What a connector records besides the messages themselves.
pub trait SourceJournal: Send + Sync + 'static {
    /// Whether a message with this position was accepted, from the row that accepting it wrote. Asked
    /// before a message is refused: one that was accepted before a crash may have expired since.
    fn is_accepted<'a>(
        &'a self,
        source: SourceId,
        position: &'a SourcePosition,
    ) -> Reading<'a, bool>;

    /// Durable before it returns, because the message is deleted at the source next. The same source and
    /// position again changes nothing. The position can hold a name that the sender chose, so it is stored
    /// only as a hash, like that of an accepted message.
    fn quarantine(&self, message: Quarantined) -> Reading<'_, ()>;
}

/// A refused message of a source without a dead-letter destination. Holds nothing of its content.
#[derive(Clone, Debug)]
pub struct Quarantined {
    pub source: SourceId,
    pub tenant: TenantScope,
    /// `None` when the message had nothing to tell it apart by.
    pub position: Option<SourcePosition>,
    pub code: ErrorCode,
    /// Fixed text, never a part of the message.
    pub reason: &'static str,
    pub size: u64,
    pub at: Timestamp,
}

/// A refused message as people see it.
#[derive(Clone, Debug)]
pub struct QuarantinedMessage {
    pub id: EventId,
    pub source: SourceId,
    /// Also when the source was removed since.
    pub source_name: String,
    pub tenant: TenantScope,
    pub code: ErrorCode,
    pub reason: String,
    pub size: u64,
    pub at: Timestamp,
}

pub trait QuarantineStore: Send + Sync + 'static {
    /// Newest first, behind `after`.
    fn quarantined<'a>(
        &'a self,
        scopes: &'a [Scope],
        source: Option<SourceId>,
        after: Option<EventId>,
        limit: u32,
    ) -> Reading<'a, Vec<QuarantinedMessage>>;
}

/// A source with everything that its connector needs. Deliberately without `Debug`.
pub struct StoredSource {
    pub record: SourceRecord,
    pub secrets: StoredSecrets,
}

/// The connectors of this build.
pub trait SourceKinds: Send + Sync + 'static {
    /// Checks destination, encryption, sign-in and what the source reads from. Takes no message.
    fn test(&self, source: StoredSource) -> BoxFuture<'_, Result<Vec<TestStep>, DomainError>>;

    /// Every enabled source, as this process sees it.
    fn health(&self) -> Vec<SourceHealth>;

    /// The stored set has changed. Returns at once.
    fn refresh(&self);
}

// Health ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceState {
    Connecting,
    Running,
    Paused,
    /// The gateway cannot store messages now, so they stay at the source.
    Waiting,
    /// The source cannot be used now. The connector keeps trying.
    Failing,
    Stopped,
}

/// One source as the dashboard shows it. Counters start with the process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceHealth {
    pub source: SourceId,
    pub version: i64,
    pub state: SourceState,
    pub since: Timestamp,
    /// Why the source is `Failing`. Safe to show.
    pub problem: Option<String>,
    /// The server refused the credentials at the last try to connect.
    pub credentials_refused: bool,
    /// Messages waiting at the source, where it can tell.
    pub lag: Option<u64>,
    pub in_flight: u32,
    pub accepted: u64,
    /// Received before, and acknowledged without a second message.
    pub duplicates: u64,
    pub refused: u64,
    /// Given back to be tried again later.
    pub retried: u64,
    pub last_accepted_at: Option<Timestamp>,
    /// `None` for a source that keeps every message until it is acknowledged.
    pub loss: Option<SourceLoss>,
}

/// A source that can lose messages says so here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceLoss {
    /// When messages are lost. Safe to show.
    pub warning: &'static str,
    /// Messages that the connector knows it lost. Others can be lost without anybody knowing.
    pub counted: u64,
}

// Use cases -------------------------------------------------------------------------------

/// As the client sent it, not checked yet. Deliberately without `Debug`.
pub struct SourceDraft {
    pub kind: String,
    pub name: String,
    pub settings: Map<String, Value>,
    pub secrets: SecretChanges,
    pub senders: Vec<String>,
    pub null_sender: bool,
    pub classes: BTreeSet<MessageClass>,
    pub max_size: u64,
    pub max_recipients: u32,
    pub concurrency: u32,
    pub prefetch: u32,
    pub rate_per_second: Option<u32>,
    pub allow_internal_destination: bool,
}

pub enum InputChange {
    Smtp(bool),
    Rest(bool),
    Create {
        id: SourceId,
        tenant: TenantScope,
        enabled: bool,
        draft: SourceDraft,
    },
    /// A stored secret that is not named stays while the settings do.
    Edit {
        id: SourceId,
        draft: SourceDraft,
    },
    Enable(SourceId, bool),
    Pause(SourceId, bool),
    Remove(SourceId),
}

pub struct Sources {
    store: Arc<dyn SourceStore>,
    quarantine: Arc<dyn QuarantineStore>,
    kinds: Arc<dyn SourceKinds>,
    entropy: Arc<dyn Entropy>,
}

impl Sources {
    pub fn new(
        store: Arc<dyn SourceStore>,
        quarantine: Arc<dyn QuarantineStore>,
        kinds: Arc<dyn SourceKinds>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            store,
            quarantine,
            kinds,
            entropy,
        }
    }

    pub fn new_id(&self, caller: &Caller) -> SourceId {
        SourceId::new(caller.now(), random(&*self.entropy))
    }

    /// The inputs, with the sources that the caller may see.
    pub async fn inputs(&self, caller: &Caller) -> Result<InputSet, Refusal> {
        caller.reach(right::ProviderRead, Scope::Instance)?;
        Ok(visible(self.store.inputs().await?, caller))
    }

    /// How a source does. `None` for one that is disabled, or that this process has not started yet.
    /// `sources` come from [`Sources::inputs`] or [`Sources::change`], which left out those of others.
    pub fn health(&self, sources: &[SourceRecord]) -> Vec<Option<SourceHealth>> {
        let health = self.kinds.health();
        let of = |source: &SourceRecord| {
            let found = health.iter().find(|health| health.source == source.id);
            found.filter(|_| source.enabled).cloned()
        };
        sources.iter().map(of).collect()
    }

    /// Refused messages that no source keeps, newest first.
    pub async fn quarantined(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        source: Option<SourceId>,
        after: Option<EventId>,
        limit: u32,
    ) -> Result<Vec<QuarantinedMessage>, Refusal> {
        let found = self
            .quarantine
            .quarantined(reach.scopes(), source, after, limit);
        Ok(found.await?)
    }

    /// Makes all changes or none, and names every field that is wrong. `version` is that of the set on which
    /// the caller decided.
    pub async fn change(
        &self,
        caller: &Caller,
        version: i64,
        changes: Vec<InputChange>,
    ) -> Result<InputSet, Refusal> {
        let set = self.store.inputs().await?;
        if set.version != version {
            return Err(Refusal::Stale);
        }
        let mut secrets = Vec::new();
        let mut touched = Vec::with_capacity(changes.len());
        let mut orders = Vec::with_capacity(changes.len());
        let mut errors = Vec::new();
        for (index, change) in changes.into_iter().enumerate() {
            let manage = |id| {
                let source = set.source(id).ok_or(ErrorCode::NotFound)?;
                caller.authorize(SourceManage, source.scope())?;
                Ok::<_, DomainError>(source)
            };
            let (action, id, order) = match change {
                InputChange::Smtp(on) | InputChange::Rest(on) => {
                    caller.authorize(right::SettingsManage, Scope::Instance)?;
                    match change {
                        InputChange::Smtp(_) => ("input.smtp", None, SetOrder::Smtp(on)),
                        _ => ("input.rest", None, SetOrder::Rest(on)),
                    }
                }
                InputChange::Create {
                    id,
                    tenant,
                    enabled,
                    draft,
                } => {
                    caller.authorize(SourceManage, Scope::Environment(tenant))?;
                    if set.source(id).is_some() {
                        return Err(ErrorCode::Conflict.into());
                    }
                    let result = draft.check(id, tenant, caller, None);
                    let Some((mut record, new)) = checked(&mut errors, index, result)? else {
                        continue;
                    };
                    record.enabled = enabled;
                    secrets.push((id, new.unwrap_or_default()));
                    ("source.create", Some(id), SetOrder::Put(Box::new(record)))
                }
                InputChange::Edit { id, draft } => {
                    let old = manage(id)?;
                    let result = draft.check(id, old.tenant, caller, Some(old));
                    let Some((record, new)) = checked(&mut errors, index, result)? else {
                        continue;
                    };
                    if let Some(mut new) = new {
                        // They are stored together, so those that stay are written again.
                        let form = SourceForm::find(&record.kind).ok_or(ErrorCode::Internal)?;
                        let stored = self.store.source_secrets(id, old.version).await?;
                        for (name, secret) in stored.ok_or(Refusal::Stale)? {
                            let is_kept = record.secrets_set.contains(&name)
                                && !new.iter().any(|(given, _)| *given == name);
                            if let Some(name) = form.secret_name(&name).filter(|_| is_kept) {
                                new.push((name, secret));
                            }
                        }
                        secrets.push((id, new));
                    }
                    ("source.edit", Some(id), SetOrder::Put(Box::new(record)))
                }
                InputChange::Enable(id, on) => {
                    manage(id)?;
                    let action = if on {
                        "source.enable"
                    } else {
                        "source.disable"
                    };
                    (action, Some(id), SetOrder::Enable(id, on))
                }
                InputChange::Pause(id, on) => {
                    manage(id)?;
                    let action = if on { "source.pause" } else { "source.resume" };
                    (action, Some(id), SetOrder::Pause(id, on))
                }
                InputChange::Remove(id) => {
                    manage(id)?;
                    ("source.remove", Some(id), SetOrder::Remove(id))
                }
            };
            touched.push((action, id));
            orders.push(order);
        }
        if !errors.is_empty() {
            return Err(Refusal::Invalid(errors));
        }
        let next = set.apply(orders).map_err(|refusal| match refusal {
            SetRefusal::NoInputLeft => Refusal::LastInput,
            SetRefusal::UnknownSource(_) => ErrorCode::NotFound.into(),
            SetRefusal::OtherTenant(_) => ErrorCode::ValidationFailed.into(),
            SetRefusal::SamePlace(sources) => wrong_puts(
                &touched,
                &sources,
                ".settings",
                "same_place",
                "Another source already reads from this queue or table. Two of them could accept one message \
                 twice.",
            ),
            SetRefusal::TooMany(sources) => wrong_puts(
                &touched,
                &sources,
                "",
                "too_many_sources",
                "A workspace can have 50 sources. Remove one first.",
            ),
        })?;
        let audit = touched.into_iter().map(|(action, id)| {
            let state = |set: &InputSet| match id {
                Some(id) => set.source(id).map(SourceRecord::audited),
                None => Some(json!({ "smtp": set.smtp, "rest": set.rest })),
            };
            let source = id.and_then(|id| next.source(id).or(set.source(id)));
            let scope = source.map_or(Scope::Instance, SourceRecord::scope);
            let resource = id.map_or("inputs".to_owned(), |id| id.to_string());
            let change = (state(&set), state(&next));
            AuditEntry::by(caller, &*self.entropy, scope, action, resource, change)
        });
        let audit = audit.collect();
        let change = InputSetChange {
            replaces: version,
            set: next.clone(),
            secrets,
        };
        self.store.save_inputs(change, audit).await?;
        self.kinds.refresh();
        tracing::info!(event = "inputs.changed", version = next.version);
        Ok(visible(next, caller))
    }

    /// Checks a stored source without taking a message from it.
    pub async fn test(&self, caller: &Caller, id: SourceId) -> Result<TestReport, Refusal> {
        let set = self.store.inputs().await?;
        let record = set.source(id).ok_or(ErrorCode::NotFound)?.clone();
        caller.authorize(SourceManage, record.scope())?;
        let secrets = self.store.source_secrets(id, record.version).await?;
        let secrets = secrets.ok_or(Refusal::Stale)?;
        let started = tokio::time::Instant::now();
        let run = self.kinds.test(StoredSource { record, secrets });
        let failed = |detail: String| {
            vec![TestStep {
                name: "connection",
                status: TestStatus::Failed,
                detail,
                duration: started.elapsed(),
            }]
        };
        let steps = match tokio::time::timeout(TEST_TIMEOUT, run).await {
            Ok(Ok(steps)) => steps,
            Ok(Err(error)) => failed(error.to_string()),
            Err(_) => failed("The source did not answer in time.".to_owned()),
        };
        let ok = !steps.is_empty() && steps.iter().all(|step| step.status != TestStatus::Failed);
        Ok(TestReport { ok, steps })
    }
}

/// Hides the sources of others.
fn visible(mut set: InputSet, caller: &Caller) -> InputSet {
    set.sources.retain(|source| {
        caller
            .authorize(right::ProviderRead, source.scope())
            .is_ok()
            || caller.authorize(SourceManage, source.scope()).is_ok()
    });
    set
}

/// Names those of the changes that added or edited one of these sources.
fn wrong_puts(
    touched: &[(&str, Option<SourceId>)],
    sources: &[SourceId],
    field: &str,
    code: &'static str,
    message: &'static str,
) -> Refusal {
    let is_put = |action| matches!(action, "source.create" | "source.edit");
    let wrong = touched
        .iter()
        .enumerate()
        .filter(|(_, (action, id))| is_put(*action) && id.is_some_and(|id| sources.contains(&id)));
    let wrong = wrong.map(|(index, _)| {
        FieldError::new(format!("changes[{index}].source{field}"), code, message)
    });
    Refusal::Invalid(wrong.collect())
}

/// Collects wrong fields, so that one answer names those of all changes, with the position in the request in
/// front of each path. Any other refusal ends the request.
fn checked<T>(
    all: &mut Vec<FieldError>,
    index: usize,
    result: Result<T, Refusal>,
) -> Result<Option<T>, Refusal> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Refusal::Invalid(errors)) => {
            all.extend(errors.into_iter().map(|error| FieldError {
                path: format!("changes[{index}].source.{}", error.path),
                ..error
            }));
            Ok(None)
        }
        Err(other) => Err(other),
    }
}

impl SourceDraft {
    /// The checked record and its new secrets, or `None` when all stay as they are. `old` is the source that it
    /// replaces.
    fn check(
        self,
        id: SourceId,
        tenant: TenantScope,
        caller: &Caller,
        old: Option<&SourceRecord>,
    ) -> Result<(SourceRecord, Option<SecretSettings>), Refusal> {
        let scope = Scope::Environment(tenant);
        if self.classes.iter().any(|class| class.is_urgent()) {
            caller.authorize(right::ClassHighPriority, scope)?;
        }
        if self.allow_internal_destination {
            caller.authorize(right::SettingsManage, Scope::Instance)?;
            caller.verified_within(RECENT)?;
        }
        let mut errors = Vec::new();
        let mut invalid = |path: &str, message| {
            errors.push(FieldError::new(path, "invalid", message));
        };
        let Some(form) = SourceForm::find(&self.kind) else {
            invalid("kind", "This kind of source is not supported.");
            return Err(Refusal::Invalid(errors));
        };
        if old.is_some_and(|old| old.kind != self.kind) {
            invalid(
                "kind",
                "The kind of a source cannot change. Create another one.",
            );
        }
        let name = Name::try_from(self.name).ok();
        if name.is_none() {
            invalid(
                "name",
                "A name has 1 to 100 characters, without control characters.",
            );
        }
        if self.classes.is_empty() {
            invalid("classes", "Allow at least one class.");
        }
        if self.senders.is_empty() || self.senders.len() > MAX_SENDERS {
            invalid("senders", "Give 1 to 100 senders.");
        }
        let mut senders = Vec::with_capacity(self.senders.len().min(MAX_SENDERS));
        for (index, text) in self.senders.iter().take(MAX_SENDERS).enumerate() {
            match text.parse::<SenderPattern>() {
                Ok(pattern) => senders.push(pattern),
                Err(_) => invalid(
                    &format!("senders[{index}]"),
                    "A sender is an address, or a domain written as @example.com.",
                ),
            }
        }
        if !(1..=MAX_SIZE).contains(&self.max_size) {
            invalid("max_size", "This is a number of bytes up to 104857600.");
        }
        if !(1..=MAX_RECIPIENTS).contains(&self.max_recipients) {
            invalid("max_recipients", "This is a number from 1 to 1000.");
        }
        if !(1..=MAX_CONCURRENCY).contains(&self.concurrency) {
            invalid("concurrency", "This is a number from 1 to 100.");
        }
        if !(1..=MAX_PREFETCH).contains(&self.prefetch) || self.prefetch < self.concurrency {
            invalid(
                "prefetch",
                "This is a number up to 1000 and not below the concurrency.",
            );
        }
        if self
            .rate_per_second
            .is_some_and(|rate| !(1..=MAX_RATE).contains(&rate))
        {
            invalid(
                "rate_per_second",
                "This is a number from 1 to 10000, or absent.",
            );
        }
        let mut settings = form.check(&self.settings, &mut errors);
        let needs_approval = form.reads_local_file
            || settings.get("tls") == Some(&json!("none"))
            || settings.get("credentials") == Some(&json!("role"));
        if needs_approval && !self.allow_internal_destination {
            errors.push(FieldError::new(
                ALLOW_INTERNAL,
                "required",
                "A source without encryption, on the gateway's own disk or with the role of its container \
                 needs the approval of an instance administrator, and only an address in your own network \
                 can be used without encryption.",
            ));
        }
        if self.allow_internal_destination {
            settings.insert(ALLOW_INTERNAL.to_owned(), Value::Bool(true));
        }
        let is_same = old.is_some_and(|old| old.settings == settings);
        let stored = old.map_or(&[][..], |old| &old.secrets_set);
        let touches_secrets = !self.secrets.is_empty();
        let is_known = |name: &str| form.secret_name(name).is_some();
        let sorted = sort_secrets(self.secrets, stored, is_same, is_known);
        errors.extend(sorted.errors);
        let secrets = form.check_secrets(sorted.new, &mut errors);
        let mut secrets_set = sorted.kept;
        secrets_set.extend(secrets.iter().map(|(name, _)| (*name).to_owned()));
        form.require_secrets(&secrets_set, &mut errors);
        let (Some(name), true) = (name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let record = SourceRecord {
            id,
            tenant,
            kind: self.kind,
            name,
            settings,
            secrets_set,
            senders,
            null_sender: self.null_sender,
            classes: self.classes,
            max_size: self.max_size,
            max_recipients: self.max_recipients,
            concurrency: self.concurrency,
            prefetch: self.prefetch,
            rate_per_second: self.rate_per_second.and_then(NonZeroU32::new),
            enabled: old.is_some_and(|old| old.enabled),
            paused: old.is_some_and(|old| old.paused),
            version: 1,
        };
        let changes_secrets = touches_secrets || !is_same;
        Ok((record, changes_secrets.then_some(secrets)))
    }
}
