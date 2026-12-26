//! The critical store on SQLite, PostgreSQL or MySQL.
//!
//! [`Store`] implements the storage ports of `mailculvert-app`. Methods that take scopes apply them in the
//! SQL itself, so a row outside of them looks the same as one that does not exist.

mod accept;
mod admin;
mod alerts;
mod archive;
mod audit;
mod budgets;
mod catalog;
mod certificates;
mod cipher;
mod configuration;
mod copy;
mod db;
mod dialect;
mod directory;
mod dispatch;
mod error;
mod events;
mod facts;
mod history;
mod identity;
mod insight;
mod instance;
mod journal;
mod keeper;
mod keys;
mod limits;
mod locate;
mod migrate;
mod moves;
mod operate;
mod outbox;
mod outcomes;
mod personal_data;
mod policies;
mod probe;
mod quota;
mod read;
mod recipients;
mod recover;
mod restore;
mod role;
mod rotate;
mod routing;
mod scope;
mod settings;
mod sources;
mod suppressions;
mod tenancy;
#[cfg(test)]
mod tests;
mod upkeep;
mod usage;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use mailculvert_app::ports::{Entropy, StoreError};
use mailculvert_crypto::Keyring;
use mailculvert_domain::{submission::MessageClass, time::Timestamp};

pub use admin::AccountConnection;
pub use archive::{ArchiveError, HasRoom, Manifest, Totals, verify_backup};
pub use audit::AuditCheck;
pub use certificates::{CertificateAttempt, CertificateOrder};
pub use copy::ReadBody;
pub use db::{ConnectError, Db};
pub use facts::AlertFacts;
pub use instance::Instance;
pub use keeper::{BackupPlace, Keeper, back_up_before_upgrade};
pub use keys::KeyUsage;
pub use locate::{LocateError, Located, locate};
pub use migrate::{MigrateError, Upgrade};
pub use moves::{Connect, Mover, MoverConfig, undo_switch};
pub use restore::{RestoreError, Restored, restore};
pub use role::{Next, Role, RoleRow, next};
pub use rotate::Rotation;

/// The SQL layer, shared with the metrics store, which has a database of its own.
pub mod sql {
    pub use crate::{
        db::Db,
        dialect::{Arg, Dialect, Row, Tx, marks},
        error::{Fault, Source},
        migrate::{Migration, migrate},
    };
}

use error::Fault;
use journal::Ids;

/// Clones share everything.
#[derive(Clone)]
pub struct Store {
    db: Db,
    keyring: Arc<Keyring>,
    entropy: Arc<dyn Entropy>,
    /// The lane that was served last in each class. The next claim starts behind it, so that a project
    /// with a long backlog cannot keep the others waiting.
    last_served: Arc<Mutex<HashMap<MessageClass, String>>>,
}

impl Store {
    /// The database must be migrated.
    pub async fn open(
        db: Db,
        keyring: Arc<Keyring>,
        entropy: Arc<dyn Entropy>,
    ) -> Result<Self, StoreError> {
        let place = RoleRow::load(&mut db.read().await?).await?;
        if place.role != Role::Active {
            return Err(StoreError::Retired);
        }
        Ok(Self {
            db: db.fenced(place.epoch),
            keyring,
            entropy,
            last_served: Arc::default(),
        })
    }

    fn ids(&self, now: Timestamp) -> Ids<'_> {
        Ids::new(&*self.entropy, now)
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest.as_ref());
    bytes
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let digits = bytes.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    digits
        .map(|digit| char::from(DIGITS[usize::from(digit)]))
        .collect()
}

/// Sizes and counts are stored as BIGINT.
fn signed(value: u64) -> Result<i64, Fault> {
    i64::try_from(value).map_err(|_| Fault::corrupt("number out of range"))
}

/// Text from outside that must not make a statement fail: PostgreSQL refuses NUL, and short columns have
/// a limit on two of the databases.
fn clip(text: &str, max_chars: usize) -> String {
    let printable = text.chars().filter(|c| !c.is_control());
    printable.take(max_chars).collect()
}
const KEY_CHARS: usize = 191;
