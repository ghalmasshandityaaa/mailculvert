use std::net::IpAddr;

use mailculvert_domain::{
    id::{AuditId, RequestId},
    permission::{Principal, Scope},
    time::Timestamp,
};
use serde_json::Value;

use super::{Caller, random};
use crate::ports::Entropy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Principal(Principal),
    /// Somebody with a shell on the server.
    Console,
}

/// One row of `audit_entries`. The store adds sequence number and MAC, and writes `result` as
/// `success`, because the entry commits only together with the change it describes.
///
/// `before` and `after` never hold a secret, an address or message content.
#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub id: AuditId,
    pub at: Timestamp,
    pub actor: Actor,
    /// Fills the workspace and project columns.
    pub scope: Scope,
    /// Such as `account.create`.
    pub action: &'static str,
    /// The identifier of what was changed.
    pub resource: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub source: Option<IpAddr>,
    pub request: Option<RequestId>,
}

impl AuditEntry {
    /// For a command that somebody runs on the server.
    pub fn console(
        entropy: &dyn Entropy,
        at: Timestamp,
        action: &'static str,
        resource: String,
        after: Option<Value>,
    ) -> Self {
        Self {
            id: AuditId::new(at, random(entropy)),
            at,
            actor: Actor::Console,
            scope: Scope::Instance,
            action,
            resource,
            before: None,
            after,
            source: None,
            request: None,
        }
    }

    pub(crate) fn by(
        caller: &Caller,
        entropy: &dyn Entropy,
        scope: Scope,
        action: &'static str,
        resource: String,
        change: (Option<Value>, Option<Value>),
    ) -> Self {
        Self {
            id: AuditId::new(caller.now(), random(entropy)),
            at: caller.now(),
            actor: Actor::Principal(caller.principal()),
            scope,
            action,
            resource,
            before: change.0,
            after: change.1,
            source: Some(caller.source()),
            request: Some(caller.request()),
        }
    }
}
