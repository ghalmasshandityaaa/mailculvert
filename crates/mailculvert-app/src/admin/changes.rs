//! Tells open event streams that something changed. Carries identifiers only; whoever hears of a
//! change reads the data again under the caller's own permissions.

use mailculvert_domain::{
    id::{AccountId, MessageId, SessionId},
    permission::{Permission, Scope},
};
use tokio::sync::broadcast;

use crate::identity::{Caller, right};

/// How far a slow listener may fall behind before it is told to start over.
const BACKLOG: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    Message(MessageId),
    Queue,
    Account(AccountId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// Where the resource lies.
    pub scope: Scope,
    pub subject: Subject,
}

impl Change {
    /// Decided for every event, at the time given by [`Caller::at`].
    pub fn is_visible_to(&self, caller: &Caller) -> bool {
        match self.subject {
            // It concerns everybody, and says nothing about anybody.
            Subject::Queue if self.scope == Scope::Instance => {
                caller.holds(Permission::MessageRead)
            }
            Subject::Message(_) | Subject::Queue => {
                caller.authorize(right::MessageRead, self.scope).is_ok()
            }
            Subject::Account(_) => caller.authorize(right::ProviderRead, self.scope).is_ok(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Signal {
    Change(Change),
    /// Streams of this session must check it again now.
    SessionEnded(SessionId),
}

/// Clones share one channel. The memory is bounded by [`BACKLOG`], not by the number of listeners.
#[derive(Clone, Debug)]
pub struct Changes(broadcast::Sender<Signal>);

pub struct Subscription(broadcast::Receiver<Signal>);

impl Default for Changes {
    fn default() -> Self {
        Self(broadcast::channel(BACKLOG).0)
    }
}

impl Changes {
    /// Call it after the commit. Without listeners it does nothing.
    pub fn publish(&self, scope: Scope, subject: Subject) {
        let _ = self.0.send(Signal::Change(Change { scope, subject }));
    }

    pub fn session_ended(&self, session: SessionId) {
        let _ = self.0.send(Signal::SessionEnded(session));
    }

    pub fn subscribe(&self) -> Subscription {
        Subscription(self.0.subscribe())
    }
}

impl Subscription {
    /// `None` when signals were lost because the listener was too slow. It continues with the
    /// oldest one still kept.
    pub async fn next(&mut self) -> Option<Signal> {
        match self.0.recv().await {
            Ok(signal) => Some(signal),
            Err(broadcast::error::RecvError::Lagged(_)) => None,
            // No sender is left, so nothing will ever change again.
            Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
        }
    }
}
