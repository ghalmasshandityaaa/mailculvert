//! What the rules look at. Whoever builds a [`Snapshot`] fills in what it could read and leaves the
//! rest `None`: a rule about something unknown neither opens nor resolves anything.

use mailculvert_domain::{
    id::{AccountId, CredentialId, LimitId, ServiceTokenId, SourceId, WorkspaceId},
    permission::{Grant, Permission, PermissionSet, Scope},
    state::{AccountHealth, BreakerState},
    submission::{MessageClass, TenantScope},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};

/// What an incident is about. With its rule, this is what makes two incidents the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Subject {
    Limit(LimitId),
    Queue {
        tenant: TenantScope,
        class: MessageClass,
    },
    Account(AccountId),
    Environment(TenantScope),
    Source(SourceId),
    Credential(CredentialId),
    ServiceToken(ServiceTokenId),
    Budget(LimitId),
    Disk,
    Storage,
    AuditChain,
    Metrics,
    Backup,
    /// Of the TLS listeners.
    Certificate,
}

impl Subject {
    /// Needed in the scope of the subject to hear of it.
    pub const fn permission(&self) -> Permission {
        match self {
            Self::Limit(_) | Self::Budget(_) => Permission::QuotaRead,
            Self::Queue { .. } => Permission::MessageRead,
            Self::Account(_) => Permission::ProviderRead,
            Self::Environment(_) => Permission::RouteRead,
            Self::Source(_)
            | Self::Credential(_)
            | Self::ServiceToken(_)
            | Self::Disk
            | Self::Storage
            | Self::AuditChain
            | Self::Metrics
            | Self::Backup
            | Self::Certificate => Permission::MetricsRead,
        }
    }
}

/// What a fact is about, where that lies, and who else depends on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub subject: Subject,
    /// Of its owner. The instance for a shared account.
    pub scope: Scope,
    /// Workspaces outside of `scope` that use it. They hear of trouble with it, but not its name.
    pub shared_with: Vec<WorkspaceId>,
    /// As an operator named it. Never an address, a subject line or other content of a message.
    pub name: String,
}

/// How much of an incident somebody may see.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum View {
    /// That something shared is in trouble, without its name, identifier and numbers.
    Unnamed,
    Named,
}

impl About {
    pub fn view_from(&self, scope: Scope) -> Option<View> {
        if scope.contains(self.scope) {
            return Some(View::Named);
        }
        let uses = |id: &WorkspaceId| Scope::Workspace { workspace: *id }.contains(scope);
        self.shared_with.iter().any(uses).then_some(View::Unnamed)
    }
}

/// Where somebody holds which permissions.
#[derive(Clone, Debug)]
pub struct Viewer(pub Vec<(Scope, PermissionSet)>);

impl Viewer {
    /// The grants must be in force.
    pub fn of<'a>(grants: impl Iterator<Item = &'a Grant>) -> Self {
        Self(
            grants
                .map(|g| (g.scope(), g.role().permissions()))
                .collect(),
        )
    }

    pub fn view(&self, about: &About) -> Option<View> {
        let needed = about.subject.permission();
        let holding = self.0.iter().filter(|(_, held)| held.contains(needed));
        holding
            .filter_map(|(scope, _)| about.view_from(*scope))
            .max()
    }
}

#[derive(Clone, Debug)]
pub struct QuotaFact {
    pub about: About,
    pub remaining: u64,
    pub cap: u64,
    /// At the current pace, before the next reset.
    pub runs_out_at: Option<Timestamp>,
}

/// Mail of one class of one environment that could go out now. Leave out what is planned for later.
#[derive(Clone, Debug)]
pub struct QueueFact {
    pub about: About,
    pub class: MessageClass,
    pub messages: u64,
    /// Since when the oldest one is due.
    pub oldest_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct AccountFact {
    pub about: About,
    pub health: AccountHealth,
    pub breaker: BreakerState,
}

/// An environment that sends mail.
#[derive(Clone, Debug)]
pub struct RouteFact {
    pub about: About,
    pub eligible_accounts: u32,
}

/// Results within the window that the metrics use, for an environment or an account.
#[derive(Clone, Debug)]
pub struct FailureFact {
    pub about: About,
    pub sent: u64,
    pub bounced: u64,
    pub complained: u64,
}

#[derive(Clone, Debug)]
pub struct UnknownFact {
    pub about: About,
    pub waiting: u64,
}

#[derive(Clone, Debug)]
pub struct DeadLetterFact {
    pub about: About,
    pub added_in_last_hour: u64,
}

#[derive(Clone, Debug)]
pub struct ConnectorFact {
    pub about: About,
    /// Neither running nor paused by an operator.
    pub is_down: bool,
    pub lag: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct DiskFact {
    pub free_bytes: u64,
    /// Below this the gateway accepts no more mail.
    pub reserve_bytes: u64,
}

/// A credential of a client or the certificate of the gateway, which end by themselves, or an account or a source
/// whose credentials are refused.
#[derive(Clone, Debug)]
pub struct CredentialFact {
    pub about: About,
    pub expires_at: Option<Timestamp>,
    pub refused: bool,
}

/// Both amounts in the same currency and unit.
#[derive(Clone, Debug)]
pub struct BudgetFact {
    pub about: About,
    pub spent: u64,
    pub budget: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct BackupFact {
    /// The latest attempt failed.
    pub failed: bool,
    /// There is a schedule, and the last good backup is older than it allows.
    pub overdue: bool,
}

/// A subject that is missing from a list that is there counts as healthy.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// `false` when the critical store does not answer. Then most of the rest is `None`.
    pub storage_available: bool,
    pub quotas: Option<Vec<QuotaFact>>,
    pub queues: Option<Vec<QueueFact>>,
    pub accounts: Option<Vec<AccountFact>>,
    pub routes: Option<Vec<RouteFact>>,
    pub failures: Option<Vec<FailureFact>>,
    pub unknown_outcomes: Option<Vec<UnknownFact>>,
    pub dead_letters: Option<Vec<DeadLetterFact>>,
    pub connectors: Option<Vec<ConnectorFact>>,
    pub disk: Option<DiskFact>,
    pub credentials: Option<Vec<CredentialFact>>,
    pub audit_chain_intact: Option<bool>,
    /// The end of the newest complete interval in the metrics store.
    pub metrics_until: Option<Timestamp>,
    pub budgets: Option<Vec<BudgetFact>>,
    pub backup: Option<BackupFact>,
}
