//! Inbound sources: brokers and databases that messages come from. Here are the form of each kind, the
//! checks of a configuration, the rule for the set of inputs, and what the connectors need from storage.
//!
//! What a source may do comes only from its [`SourceRecord`]. Nothing in a message can widen it.

mod form;
mod outbox;
mod rabbitmq;
#[cfg(test)]
mod tests;

use std::{collections::BTreeSet, num::NonZeroU32, sync::Arc, time::Duration};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::SourceId,
    permission::{Permission, Resource, Scope},
    rules::{Name, SenderPattern},
    submission::{MessageClass, Origin, SourcePosition, TenantScope},
    time::Timestamp,
};
use serde_json::{Map, Value, json};

use crate::{
    admin::{ALLOW_INTERNAL, Changing, Reading, SecretSettings, TestReport},
    identity::{AuditEntry, Caller, FieldError, RECENT, Refusal, Right, random, right},
    ports::{BoxFuture, Entropy, TestStatus, TestStep},
    submit::Submitter,
};

pub use form::{SOURCES, SourceField, SourceFieldKind, SourceForm, is_column_name, is_table_name};

const MAX_SENDERS: usize = 100;
const MAX_SIZE: u64 = 100 * 1024 * 1024;
const MAX_RECIPIENTS: u32 = 1000;
const MAX_CONCURRENCY: u32 = 100;
const MAX_PREFETCH: u32 = 1000;
const MAX_RATE: u32 = 10_000;
const TEST_TIMEOUT: Duration = Duration::from_secs(25);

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SetRefusal {
    #[error("at least one input must stay enabled")]
    NoInputLeft,
    #[error("the source does not exist")]
    UnknownSource(SourceId),
    /// Its messages, and the record of what was received, belong to the old one.
    #[error("a source cannot move to another project or environment")]
    OtherTenant(SourceId),
    /// Each source has its own record of what it received, so a message that one of them took and the
    /// other gets after a crash would be accepted twice.
    #[error("another source reads from the same place")]
    SamePlace(SourceId),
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
        let mut places = BTreeSet::new();
        let taken = next.sources.iter().find(|source| {
            let place = SourceForm::find(&source.kind).map(|form| form.place(&source.settings));
            place.is_some_and(|place| !places.insert((&source.kind, place)))
        });
        if let Some(source) = taken {
            return Err(SetRefusal::SamePlace(source.id));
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

/// A source with everything that its connector needs. Deliberately without `Debug`.
pub struct StoredSource {
    pub record: SourceRecord,
    pub secrets: StoredSecrets,
}

/// The connectors of this build.
pub trait SourceKinds: Send + Sync + 'static {
    /// Checks destination, encryption, sign-in and what the source reads from. Takes no message.
    fn test(&self, source: StoredSource) -> BoxFuture<'_, Result<Vec<TestStep>, DomainError>>;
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
}

// Use cases -------------------------------------------------------------------------------

/// As the client sent it, not checked yet. Deliberately without `Debug`.
pub struct SourceDraft {
    pub kind: String,
    pub name: String,
    pub settings: Map<String, Value>,
    pub secrets: Vec<(String, Secret<String>)>,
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
    /// The new source is disabled until it is enabled, which may happen in the same change.
    Create {
        id: SourceId,
        tenant: TenantScope,
        draft: SourceDraft,
    },
    /// Secrets may be left out while the settings stay as they are.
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
    kinds: Arc<dyn SourceKinds>,
    entropy: Arc<dyn Entropy>,
}

impl Sources {
    pub fn new(
        store: Arc<dyn SourceStore>,
        kinds: Arc<dyn SourceKinds>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            store,
            kinds,
            entropy,
        }
    }

    pub fn new_id(&self, caller: &Caller) -> SourceId {
        SourceId::new(caller.now(), random(&*self.entropy))
    }

    /// The inputs, with the sources that the caller may manage.
    pub async fn inputs(&self, caller: &Caller) -> Result<InputSet, Refusal> {
        caller.reach(SourceManage, Scope::Instance)?;
        Ok(visible(self.store.inputs().await?, caller))
    }

    /// Makes all changes or none. `version` is that of the set on which the caller decided.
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
        // Their authorization was checked when they were created.
        let mut created = Vec::new();
        let mut touched = Vec::with_capacity(changes.len());
        let mut orders = Vec::with_capacity(changes.len());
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
                InputChange::Create { id, tenant, draft } => {
                    caller.authorize(SourceManage, Scope::Environment(tenant))?;
                    if set.source(id).is_some() {
                        return Err(ErrorCode::Conflict.into());
                    }
                    let (record, new) = checked(index, draft.check(id, tenant, caller, None))?;
                    secrets.push((id, new));
                    created.push(id);
                    ("source.create", Some(id), SetOrder::Put(Box::new(record)))
                }
                InputChange::Edit { id, draft } => {
                    let old = manage(id)?;
                    let result = draft.check(id, old.tenant, caller, Some(old));
                    let (record, new) = checked(index, result)?;
                    if !new.is_empty() {
                        secrets.push((id, new));
                    }
                    ("source.edit", Some(id), SetOrder::Put(Box::new(record)))
                }
                InputChange::Enable(id, on) => {
                    if !created.contains(&id) {
                        manage(id)?;
                    }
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
        let next = set.apply(orders).map_err(|refusal| {
            let field = |code, message| {
                Refusal::Invalid(vec![FieldError::new("changes", code, message)])
            };
            match refusal {
                SetRefusal::NoInputLeft => field(
                    "last_input",
                    "Without SMTP, REST and every source no mail could come in. Keep one enabled; to stop a \
                     source for a while, pause it.",
                ),
                SetRefusal::UnknownSource(_) => ErrorCode::NotFound.into(),
                SetRefusal::OtherTenant(_) => ErrorCode::ValidationFailed.into(),
                SetRefusal::SamePlace(_) => field(
                    "same_place",
                    "Another source already reads from this queue or table. Two of them could accept one \
                     message twice.",
                ),
            }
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
    set.sources
        .retain(|source| caller.authorize(SourceManage, source.scope()).is_ok());
    set
}

/// Puts the position in the request in front of each path.
fn checked<T>(index: usize, result: Result<T, Refusal>) -> Result<T, Refusal> {
    result.map_err(|refusal| match refusal {
        Refusal::Invalid(errors) => {
            let errors = errors.into_iter().map(|error| FieldError {
                path: format!("changes[{index}].{}", error.path),
                ..error
            });
            Refusal::Invalid(errors.collect())
        }
        other => other,
    })
}

impl SourceDraft {
    /// The checked record and its new secrets. `old` is the source that it replaces.
    fn check(
        self,
        id: SourceId,
        tenant: TenantScope,
        caller: &Caller,
        old: Option<&SourceRecord>,
    ) -> Result<(SourceRecord, SecretSettings), Refusal> {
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
        let (mut settings, secrets) = form.check(&self.settings, self.secrets, &mut errors);
        let needs_approval = form.reads_local_file || settings.get("tls") == Some(&json!("none"));
        if needs_approval && !self.allow_internal_destination {
            errors.push(FieldError::new(
                ALLOW_INTERNAL,
                "required",
                "A source without encryption or on the gateway's own disk needs the approval of an instance \
                 administrator, and only an address in your own network can be used without encryption.",
            ));
        }
        if self.allow_internal_destination {
            settings.insert(ALLOW_INTERNAL.to_owned(), Value::Bool(true));
        }
        let given: Vec<String> = secrets.iter().map(|(name, _)| (*name).to_owned()).collect();
        // A stored password must not follow the source to another server, where whoever moved it could
        // read it.
        let keeps_secrets = given.is_empty() && old.is_some_and(|old| old.settings == settings);
        if !keeps_secrets {
            form.require_secrets(&given, &mut errors);
        }
        let (Some(name), true) = (name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let record = SourceRecord {
            id,
            tenant,
            kind: self.kind,
            name,
            settings,
            secrets_set: match old {
                Some(old) if keeps_secrets => old.secrets_set.clone(),
                _ => given,
            },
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
        Ok((record, secrets))
    }
}
