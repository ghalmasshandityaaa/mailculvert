//! Finds the database in use, from any database that the installation ever had.

use mailculvert_app::{ports::StoreError, storage::Address};
use mailculvert_crypto::Keyring;
use mailculvert_domain::time::Timestamp;

use crate::{
    db::{ConnectError, Db},
    moves::Connect,
    role::{Next, Role, next},
};

/// More moves than anybody makes without naming the new database in the configuration.
const MAX_HOPS: u32 = 32;

pub struct Located {
    pub db: Db,
    pub address: Address,
    /// It is the one where the search began.
    pub is_first: bool,
}

/// The labels name databases without a secret.
#[derive(Debug, thiserror::Error)]
pub enum LocateError {
    /// Started from a restore or a move that did not get to its end, and that nobody can go on with from here.
    #[error("{0} holds an unfinished copy")]
    Unfinished(String),
    #[error("{at} was replaced by {by}, which cannot be opened: {error}")]
    Unreachable {
        at: String,
        by: String,
        error: ConnectError,
    },
    #[error("{0} and {1} do not agree on which of them is in use")]
    Unclear(String, String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Follows the names that databases keep of each other, and ends a switch that was interrupted. A database
/// without a schema is returned as it is: only the caller knows whether it may be a new installation.
pub async fn locate(
    mut db: Db,
    mut address: Address,
    keyring: &Keyring,
    connect: &Connect,
    now: Timestamp,
) -> Result<Located, LocateError> {
    let mut is_first = true;
    for _ in 0..MAX_HOPS {
        let role = match db.role().await? {
            Some(role) if role.role != Role::Active => role,
            _ => {
                return Ok(Located {
                    db,
                    address,
                    is_first,
                });
            }
        };
        if !role.has_peer() {
            return Err(LocateError::Unfinished(address.to_string()));
        }
        let by = role.open_peer(keyring)?;
        let peer = connect(&by)
            .await
            .map_err(|error| LocateError::Unreachable {
                at: address.to_string(),
                by: by.to_string(),
                error,
            })?;
        let unclear = || LocateError::Unclear(address.to_string(), by.to_string());
        let theirs = peer.role().await?.ok_or_else(unclear)?;
        match next(&role, &theirs) {
            Next::Follow => {}
            Next::ActivatePeer => peer.activate(&theirs, now).await?,
            Next::ActivateThis => {
                peer.close().await;
                db.activate(&role, now).await?;
                continue;
            }
            Next::Unclear => return Err(unclear()),
        }
        db.close().await;
        (db, address, is_first) = (peer, by, false);
    }
    Err(LocateError::Unclear(
        address.to_string(),
        "others".to_owned(),
    ))
}
