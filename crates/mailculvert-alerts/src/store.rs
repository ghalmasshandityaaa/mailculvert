//! What alerting needs from storage. [`crate::MemoryAlertStore`] is the reference for tests.

use mailculvert_app::{
    admin::{Changing, Reading, SecretSettings},
    identity::AuditEntry,
    sources::StoredSecrets,
};
use mailculvert_domain::{
    id::{AlertChannelId, AlertRuleId, EventId, IncidentId, NoticeId, UserId},
    permission::{Permission, Scope},
    submission::EmailAddress,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::{
    config::{Configuration, Member, SendingServer},
    facts::Viewer,
    incident::{EventKind, Incident, IncidentEvent, IncidentState},
    notice::Notice,
    rule::Severity,
};

/// Names one state of all active incidents and deliveries.
pub type Revision = EventId;

/// One place that gets notices.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Destination {
    pub channel: AlertChannelId,
    /// For email. Encrypted at rest, like every recipient address.
    pub address: Option<EmailAddress>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Pending,
    Sent,
    /// Given up.
    Failed,
    /// Never tried, because of the hourly limit. The summary counts it.
    Withheld,
}

/// A member who gets a notice for what a role allows. Checked again before every attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reader {
    pub user: UserId,
    /// Where the named subjects lie, and what it takes to see them.
    pub needs: Vec<(Scope, Permission)>,
}

/// One notice on its way to one destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// Also the ID of the notice.
    pub id: NoticeId,
    /// The events it tells about; `None` for a summary.
    pub group: Option<EventId>,
    /// Of the rule. Its operators may see what became of the notice.
    pub scope: Scope,
    pub to: Destination,
    pub reader: Option<Reader>,
    pub notice: Notice,
    pub state: DeliveryState,
    pub created_at: Timestamp,
    pub attempts: u32,
    pub next_at: Timestamp,
    /// Until then somebody is sending it.
    pub claimed_until: Option<Timestamp>,
    /// Why the last attempt failed. Holds no secret and no address.
    pub trouble: Option<String>,
}

/// What one destination got in the hour that began with its first notice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hour {
    pub to: Destination,
    pub started_at: Timestamp,
    /// Zero ends the hour: the row is deleted.
    pub sent: u32,
    pub withheld: u64,
}

/// Everything that is not over.
#[derive(Clone, Debug, Default)]
pub struct ActiveState {
    /// `None` before the first change.
    pub revision: Option<Revision>,
    /// Not resolved.
    pub incidents: Vec<Incident>,
    /// Pending, oldest first.
    pub deliveries: Vec<Delivery>,
    pub hours: Vec<Hour>,
}

/// Rows to insert, or to replace by their key.
#[derive(Clone, Debug)]
pub struct Change {
    pub replaces: Option<Revision>,
    pub becomes: Revision,
    pub incidents: Vec<Incident>,
    pub events: Vec<IncidentEvent>,
    pub deliveries: Vec<Delivery>,
    pub hours: Vec<Hour>,
}

#[derive(Debug)]
pub struct ConfigurationChange {
    /// The version that `configuration` was made from. `configuration.version` is the next one.
    pub replaces: i64,
    pub configuration: Configuration,
    /// Encrypted like the secrets of an account. A channel that is not named keeps the ones it has; those of
    /// a channel that is no longer there are deleted.
    pub secrets: Vec<(AlertChannelId, SecretSettings)>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct IncidentFilter {
    /// Without it, incidents in every state.
    pub state: Option<IncidentState>,
    /// Without it, those of every severity.
    pub severity: Option<Severity>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncidentCursor {
    pub opened_at: Timestamp,
    pub id: IncidentId,
}

/// Events that belong to one notice in the dashboard.
#[derive(Clone, Debug)]
pub struct InAppNotice {
    pub group: EventId,
    pub at: Timestamp,
    pub kind: EventKind,
    pub rule: AlertRuleId,
    /// Visible to the viewer.
    pub count: u64,
    /// One of them.
    pub example: Incident,
}

/// "Visible" always means that [`Viewer::view`] is not `None`. The engine takes no scope, because it works
/// for the whole installation.
pub trait AlertStore: Send + Sync + 'static {
    /// [`Configuration::default`] in a new installation.
    fn configuration(&self) -> Reading<'_, Configuration>;

    /// The secrets of all channels. `None` when the configuration has another version by now.
    fn channel_secrets(
        &self,
        version: i64,
    ) -> Reading<'_, Option<Vec<(AlertChannelId, StoredSecrets)>>>;

    /// Replaces the whole configuration in one transaction, with all audit entries. `ChangeError::Stale`
    /// when the stored version is not `change.replaces`.
    fn save_configuration(
        &self,
        change: ConfigurationChange,
        audit: Vec<AuditEntry>,
    ) -> Changing<'_, ()>;

    /// Every user who is not disabled and has a grant.
    fn members(&self) -> Reading<'_, Vec<Member>>;

    /// The SMTP server of every sending account, whatever its state.
    fn sending_servers(&self) -> Reading<'_, Vec<SendingServer>>;

    /// `None` when `known` is still the revision.
    fn active(&self, known: Option<Revision>) -> Reading<'_, Option<ActiveState>>;

    /// Writes everything and sets the revision to `becomes`, in one transaction, with the audit entry of a
    /// manual step. `ChangeError::Stale` when the revision is not `replaces`: this one check keeps two
    /// instances, or an instance and an operator, from acting on the same state. When the revision already
    /// is `becomes`, it succeeds and changes nothing, so the caller can repeat it after a lost reply.
    fn save(&self, change: Change, audit: Option<AuditEntry>) -> Changing<'_, ()>;

    /// Visible incidents, newest first by `opened_at` and ID.
    fn incidents<'a>(
        &'a self,
        viewer: &'a Viewer,
        filter: IncidentFilter,
        after: Option<IncidentCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<Incident>>;

    /// `None` when it is not visible.
    fn incident<'a>(&'a self, viewer: &'a Viewer, id: IncidentId) -> Reading<'a, Option<Incident>>;

    /// Oldest first. The caller has checked that the incident is visible.
    fn history(&self, id: IncidentId) -> Reading<'_, Vec<IncidentEvent>>;

    /// Deliveries of these groups that belong to a rule in `scopes`, oldest first.
    fn deliveries<'a>(
        &'a self,
        scopes: &'a [Scope],
        groups: &'a [EventId],
    ) -> Reading<'a, Vec<Delivery>>;

    /// Events with `in_app` of visible incidents, one entry per group, newest first by time and group.
    fn in_app<'a>(
        &'a self,
        viewer: &'a Viewer,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'a, Vec<InAppNotice>>;

    /// For a test notice, which is audited although it changes nothing.
    fn record(&self, audit: AuditEntry) -> Reading<'_, ()>;
}
