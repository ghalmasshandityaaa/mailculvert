//! What operators do with mail that is on its way or failed, and with what decides its way: queue,
//! unknown outcomes, dead letters, routing policies, limits and suppressions.
//!
//! As in [`crate::admin`], a use case takes a [`Proof`](crate::identity::Proof) or a
//! [`Reach`](crate::identity::Reach), and the store gets its scopes. No order can send a message twice:
//! the rules are in the domain, and the stores apply them in the transaction that changes the rows.

mod budgets;
mod dead_letters;
mod limits;
mod policies;
mod queue;
mod simulate;
mod suppressions;

pub(crate) use policies::invalid_policy;

use std::sync::Arc;

use mailculvert_domain::{
    error::ErrorCode, id::MessageId, permission::Resource, permission::Scope,
};
use serde::{Serialize, Serializer};

use crate::{
    admin::{Changes, Subject},
    identity::{Caller, FieldError, Refusal},
    ports::Entropy,
};

pub use budgets::{BudgetChange, BudgetDraft, BudgetRecord, BudgetStore, BudgetUse};
pub use dead_letters::{
    DeadLetter, DeadLetterCursor, DeadLetterFilter, MAX_REPLAYS, ReplayIds, ReplayOptions,
    ReplayOrder, ReplayOutcome, Replayed, Selection, StoredMessage,
};
pub use limits::{
    Adjustment, LimitChange, LimitDraft, LimitEdit, LimitRecord, LimitStore, LimitUse,
    NewAdjustment, NewStatement, ProviderReading, Statement,
};
pub use policies::{
    Activation, Binding, Difference, NewPolicy, NewVersion, PolicyRecord, PolicyStore,
    PolicyVersion, difference,
};
pub use queue::{
    HeldMessage, JobFilter, MessageControl, MessagePlace, NewQueuePause, OrderOutcome, QueueDepth,
    QueuePart, QueuePause, QueueViews, QueuedJob, ResolveUnknown,
};
pub use simulate::{
    Engine, Hypothetical, RouteChoice, SimulatedMessage, Simulation, SimulationError,
    SimulationMessage, SimulationResult,
};
pub use suppressions::{
    Imported, MAX_IMPORT, NewSuppressions, Suppression, SuppressionDraft, SuppressionFilter,
    SuppressionStore,
};

/// Everything the use cases need from storage.
pub trait OperationsStore:
    MessageControl + QueueViews + PolicyStore + LimitStore + BudgetStore + SuppressionStore
{
}

impl<S> OperationsStore for S where
    S: MessageControl + QueueViews + PolicyStore + LimitStore + BudgetStore + SuppressionStore
{
}

pub struct Operations {
    store: Arc<dyn OperationsStore>,
    engine: Arc<dyn Engine>,
    entropy: Arc<dyn Entropy>,
    changes: Changes,
}

impl Operations {
    /// `engine` is the dispatcher of this process.
    pub fn new(
        store: Arc<dyn OperationsStore>,
        engine: Arc<dyn Engine>,
        entropy: Arc<dyn Entropy>,
        changes: Changes,
    ) -> Self {
        Self {
            store,
            engine,
            entropy,
            changes,
        }
    }

    /// Where the message lies, for the check that comes next. `not_found` outside the caller's scopes.
    pub async fn locate_message(&self, caller: &Caller, id: MessageId) -> Result<Scope, Refusal> {
        let place = self.store.place(&caller.visible(), id).await?;
        Ok(message_scope(&place.ok_or(ErrorCode::NotFound)?, id))
    }

    fn message_changed(&self, scope: Scope, id: MessageId) {
        self.changes.publish(scope, Subject::Message(id));
        self.changes.publish(scope, Subject::Queue);
    }
}

const fn message_scope(place: &MessagePlace, id: MessageId) -> Scope {
    Scope::Resource {
        tenant: place.tenant,
        resource: Resource::Message(id),
    }
}

/// Why an operator did something. It is kept in the audit trail in plain text, so it must not hold an
/// address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason(String);

impl Reason {
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let text = text.trim();
        let refuse = |code, message| {
            let error = FieldError::new("reason", code, message);
            Err(Refusal::Invalid(vec![error]))
        };
        if text.is_empty() || text.chars().count() > 190 || text.contains(char::is_control) {
            return refuse(
                "invalid",
                "Give a reason of 1 to 190 characters on one line.",
            );
        }
        if text.contains('@') {
            return refuse(
                "address_not_allowed",
                "Leave addresses out: the reason is kept in the audit trail in plain text.",
            );
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Reason {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}
