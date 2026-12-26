//! One internal error type for everything that runs inside a transaction.

use std::error::Error;

use mailculvert_app::{
    admin::ChangeError,
    ports::{LeaseError, StoreError},
};
use mailculvert_domain::{
    permission::Denied, quota::QuotaError, rules::Problems, state::InvalidTransition,
};

pub type Source = Box<dyn Error + Send + Sync>;

#[derive(Debug)]
pub enum Fault {
    /// A deadlock, a serialization failure or a busy database. The transaction was rolled back, so
    /// running it again is safe.
    Contention(Source),
    /// A unique constraint already holds this value.
    Duplicate(Source),
    Lost,
    NotFound,
    Stale,
    LastAccount,
    LastProject,
    /// More would be given back than was used.
    BelowZero,
    /// Whoever acts lacks a right that the change needs.
    Denied(Denied),
    LastAdministrator,
    /// Something else depends on the row. The text is safe to show.
    Conflict(&'static str),
    Policy(Problems),
    Refused(InvalidTransition),
    Store(StoreError),
}

impl Fault {
    pub const fn corrupt(what: &'static str) -> Self {
        Self::Store(StoreError::Corrupt(what))
    }
}

impl From<StoreError> for Fault {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<InvalidTransition> for Fault {
    fn from(error: InvalidTransition) -> Self {
        Self::Refused(error)
    }
}

impl From<Denied> for Fault {
    fn from(denied: Denied) -> Self {
        Self::Denied(denied)
    }
}

impl From<QuotaError> for Fault {
    fn from(_: QuotaError) -> Self {
        Self::corrupt("quota limit")
    }
}

impl From<Fault> for StoreError {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Store(error) => error,
            Fault::Contention(source) | Fault::Duplicate(source) => Self::Unavailable(source),
            Fault::Refused(_) => Self::Corrupt("state transition"),
            Fault::Lost
            | Fault::NotFound
            | Fault::Stale
            | Fault::LastAccount
            | Fault::LastProject
            | Fault::BelowZero
            | Fault::Denied(_)
            | Fault::LastAdministrator
            | Fault::Conflict(_)
            | Fault::Policy(_) => Self::Corrupt("missing row"),
        }
    }
}

impl From<Fault> for LeaseError {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::Lost => Self::Lost,
            other => Self::Store(other.into()),
        }
    }
}

impl From<Fault> for ChangeError {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::NotFound => Self::NotFound,
            Fault::Stale => Self::Stale,
            Fault::Duplicate(_) => Self::Duplicate,
            Fault::LastAccount => Self::LastAccount,
            Fault::LastProject => Self::LastProject,
            Fault::BelowZero => Self::BelowZero,
            Fault::Denied(denied) => Self::Denied(denied),
            Fault::LastAdministrator => Self::LastAdministrator,
            Fault::Conflict(reason) => Self::Conflict(reason),
            Fault::Policy(problems) => Self::Policy(problems),
            Fault::Refused(error) => Self::Refused(error),
            other => Self::Store(other.into()),
        }
    }
}
