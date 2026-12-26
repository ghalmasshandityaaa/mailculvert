//! What people look at to know how the gateway does, and what providers report back to it: provider
//! events, the overview, the audit trail, sending domains, kept searches, the log, and the content of a
//! message.
//!
//! As in [`crate::admin`], a use case takes a [`Proof`](crate::identity::Proof) or a
//! [`Reach`](crate::identity::Reach), and the store gets its scopes.

mod content;
mod domains;
mod events;
mod filters;
mod html;
mod logs;
mod overview;
mod trail;

use std::{sync::Arc, time::Duration};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{AccountId, SavedFilterId, UserId, WorkspaceId},
    permission::Scope,
    state::MessageState,
    submission::DomainName,
    time::Timestamp,
};
use tokio::sync::Semaphore;

use crate::{
    admin::{AdminStore, Changes, Changing, Reading},
    events::ProviderEventStore,
    identity::AuditEntry,
    operate::OperationsStore,
    ports::Entropy,
};

pub use content::{Attachment, MessageBodies, MessageContent, Source};
pub use domains::{
    Diagnosis, DomainCheck, DomainFinding, DomainRecord, ProviderRecords, SendingDomain,
    StoredReport,
};
pub use events::{CallRefusal, EventCall, EventPath, EventSettings, EventSetup};
pub use filters::SavedFilter;
pub use logs::{LogBuffer, LogEvent, LogFilter, LogPage};
pub use overview::{
    AccountTrouble, BlockedAccount, MessageCounts, Overview, OverviewPeriod, WaitingClass,
};
pub use trail::{ChainCheck, TrailEntry, TrailExport, TrailFilter, watch_chain};

/// Events of a provider change nothing here; [`ProviderEventStore`] takes them.
pub trait InsightStore: Send + Sync + 'static {
    /// What the address of the account must end in. Takes no scope: a call from outside establishes one
    /// with it.
    fn event_path(&self, account: AccountId) -> Reading<'_, Option<EventPath>>;
    fn renew_event_path(
        &self,
        scope: Scope,
        account: AccountId,
        path: Secret<String>,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// Changes nothing but the settings for events. The account gets its next version.
    fn change_event_settings(
        &self,
        scope: Scope,
        account: AccountId,
        version: i64,
        settings: EventSettings,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    fn note_event(&self, account: AccountId, now: Timestamp) -> Reading<'_, ()>;

    /// Messages that were accepted in the period, by the state they are in now.
    fn count_messages<'a>(
        &'a self,
        scopes: &'a [Scope],
        period: OverviewPeriod,
    ) -> Reading<'a, Vec<(MessageState, u64)>>;
    /// Attempts that began in the period and that the provider did not simply accept, the most messages
    /// first.
    fn account_troubles<'a>(
        &'a self,
        scopes: &'a [Scope],
        period: OverviewPeriod,
        limit: u32,
    ) -> Reading<'a, Vec<AccountTrouble>>;

    /// Newest first, behind the entry with the number `before`.
    fn trail<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a TrailFilter,
        before: Option<i64>,
        limit: u32,
    ) -> Reading<'a, Vec<TrailEntry>>;
    fn chain_check(&self) -> Reading<'_, Option<ChainCheck>>;
    /// Walks the whole chain, and keeps the result.
    fn check_chain(&self, now: Timestamp) -> Reading<'_, ChainCheck>;

    fn domain_reports<'a>(
        &'a self,
        workspaces: &'a [Option<WorkspaceId>],
    ) -> Reading<'a, Vec<StoredReport>>;
    fn keep_domain_report(&self, report: StoredReport) -> Reading<'_, ()>;

    fn saved_filters(&self, user: UserId) -> Reading<'_, Vec<SavedFilter>>;
    /// `Duplicate` when the user has one with this name, and `Conflict` when there are too many.
    fn save_filter(&self, user: UserId, new: SavedFilter, audit: AuditEntry) -> Changing<'_, ()>;
    fn delete_filter(&self, user: UserId, id: SavedFilterId, audit: AuditEntry)
    -> Changing<'_, ()>;
}

/// Contents that are prepared at the same time. Each can take some times the size of a message.
const CONTENTS: usize = 2;

/// What [`Insights`] is made of.
pub struct Parts {
    pub store: Arc<dyn InsightStore>,
    pub accounts: Arc<dyn AdminStore>,
    pub operations: Arc<dyn OperationsStore>,
    pub events: Arc<dyn ProviderEventStore>,
    pub bodies: Arc<dyn MessageBodies>,
    pub diagnosis: Arc<dyn Diagnosis>,
    pub logs: Arc<LogBuffer>,
    pub entropy: Arc<dyn Entropy>,
    pub changes: Changes,
}

pub struct Insights {
    parts: Parts,
    calls: events::CallLimits,
    diagnoses: domains::DiagnosisLimits,
    contents: Arc<Semaphore>,
}

impl Insights {
    pub fn new(parts: Parts) -> Self {
        Self {
            parts,
            calls: events::CallLimits::default(),
            diagnoses: domains::DiagnosisLimits::default(),
            contents: Arc::new(Semaphore::new(CONTENTS)),
        }
    }
}

/// The time so long before.
fn before(now: Timestamp, by: Duration) -> Timestamp {
    let by = i64::try_from(by.as_micros()).unwrap_or(i64::MAX);
    Timestamp::from_micros(now.as_micros().saturating_sub(by))
}

/// Whether this name may be asked about: it is one that DNS can hold.
fn is_domain(pattern: &str) -> Option<DomainName> {
    pattern.rsplit('@').next()?.parse().ok()
}
