//! The critical store on SQLite, PostgreSQL or MySQL.
//!
//! [`Store`] implements the storage ports of `mailculvert-app`. Methods that take scopes apply them in the
//! SQL itself, so a row outside of them looks the same as one that does not exist.

mod accept;
mod admin;
mod audit;
mod cipher;
mod db;
mod dialect;
mod dispatch;
mod error;
mod identity;
mod instance;
mod journal;
mod keys;
mod limits;
mod migrate;
mod operate;
mod policies;
mod quota;
mod read;
mod recover;
mod routing;
mod scope;
mod suppressions;
#[cfg(test)]
mod tests;
mod upkeep;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use mailculvert_app::ports::{Entropy, StoreError};
use mailculvert_crypto::Keyring;
use mailculvert_domain::{submission::MessageClass, time::Timestamp};

pub use admin::AccountConnection;
pub use audit::AuditCheck;
pub use db::Db;
pub use instance::Instance;
pub use keys::KeyUsage;
pub use migrate::MigrateError;

/// The SQL layer, shared with the metrics store, which has a database of its own.
pub mod sql {
    pub use crate::{
        db::Db,
        dialect::{Arg, Dialect, Row, Tx, marks},
        error::{Fault, Source},
        migrate::{Migration, migrate},
    };
}

use dialect::{Tx, args};
use error::Fault;
use journal::Ids;

/// Clones share everything.
#[derive(Clone)]
pub struct Store {
    db: Db,
    keyring: Arc<Keyring>,
    entropy: Arc<dyn Entropy>,
    /// The epoch this process started with. A different one in the database means it was replaced.
    epoch: i64,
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
        let epoch = stored_epoch(&mut db.read().await?, "").await?;
        Ok(Self {
            db,
            keyring,
            entropy,
            epoch,
            last_served: Arc::default(),
        })
    }

    /// Fails when the database was replaced after this process opened it. The shared lock makes a
    /// replacement wait for the transactions that passed this check.
    async fn check_epoch(&self, tx: &mut Tx) -> Result<(), Fault> {
        if stored_epoch(tx, " {SHARE}").await? == self.epoch {
            Ok(())
        } else {
            Err(StoreError::Retired.into())
        }
    }

    fn ids(&self, now: Timestamp) -> Ids<'_> {
        Ids::new(&*self.entropy, now)
    }
}

async fn stored_epoch(tx: &mut Tx, lock: &'static str) -> Result<i64, Fault> {
    let sql = format!("SELECT value FROM meta WHERE name = ?{lock}");
    let row = tx.row(sql, &args!["store_epoch"]).await?;
    row.ok_or(Fault::corrupt("store_epoch"))?.parse("value")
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
