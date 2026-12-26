//! Alerting: rules look at a [`Snapshot`], open incidents, and tell people through channels that work
//! when the gateway's own mail does not. `docs/alerts.md` is the guide for operators and receivers.

mod admin;
mod alerts;
mod channel;
mod config;
mod facts;
mod incident;
mod maintenance;
mod memory;
mod notice;
mod rule;
mod state;
mod store;
#[cfg(test)]
mod tests;

pub use admin::{
    AlertChange, AlertManage, ChannelDraft, InAppView, IncidentAcknowledge, IncidentDetail,
    IncidentView, Overview,
};
pub use alerts::Alerts;
pub use channel::{
    CHANNELS, ChannelForm, ChannelKind, GatewayMail, GatewayMessage, Outbound, Trouble, TroubleKind,
};
pub use config::{Channel, Concern, Configuration, Member, RoleChoice, SendingServer, Target};
pub use facts::{
    About, AccountFact, BackupFact, BudgetFact, ConnectorFact, CredentialFact, DeadLetterFact,
    DiskFact, FailureFact, QueueFact, QuotaFact, RouteFact, Snapshot, Subject, UnknownFact, View,
    Viewer,
};
pub use incident::{EventKind, Incident, IncidentEvent, IncidentState};
pub use maintenance::{Maintenance, Schedule};
pub use memory::MemoryAlertStore;
pub use notice::{Line, Notice, NoticeKind};
pub use rule::{Condition, ConditionKind, FailureKind, Rule, Severity, default_rules};
pub use store::{
    ActiveState, AlertStore, Change, ConfigurationChange, Delivery, DeliveryState, Destination,
    Hour, InAppNotice, IncidentCursor, IncidentFilter, Reader, Revision,
};
