//! What a database is to its installation, and the one place that says which database is in use.
//!
//! A database is in use exactly when its own row in `storage_role` says `active`. The switch is one
//! transaction in the old database, which makes it `retired` and names its successor. Until then the new one
//! is a `copy`, which no gateway serves; after that, [`next`] finds the new one from either side and makes it
//! `active`. So a crash at any point leaves one answer, and there is never a moment with two.

use std::str::FromStr;

use mailculvert_app::{
    ports::StoreError,
    storage::{Address, MoveState},
};
use mailculvert_crypto::{FieldContext, Keyring, Tenant};
use mailculvert_domain::{
    id::{InstallationId, MoveId},
    time::Timestamp,
};

use crate::{
    db::{Db, End, transact},
    dialect::{Row, Tx, args},
    error::Fault,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Active,
    Copy,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    Open,
    /// No new mail, no new attempts. Everything else goes on.
    Draining,
    /// No change at all.
    Frozen,
}

impl Role {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Copy => "copy",
            Self::Retired => "retired",
        }
    }
}

impl FromStr for Role {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let mut all = [Self::Active, Self::Copy, Self::Retired].into_iter();
        all.find(|role| role.as_str() == text).ok_or(())
    }
}

impl Gate {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Draining => "draining",
            Self::Frozen => "frozen",
        }
    }
}

impl FromStr for Gate {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let mut all = [Self::Open, Self::Draining, Self::Frozen].into_iter();
        all.find(|gate| gate.as_str() == text).ok_or(())
    }
}

/// The row of `storage_role`.
#[derive(Clone, Debug)]
pub struct RoleRow {
    pub(crate) epoch: i64,
    pub role: Role,
    pub(crate) gate: Gate,
    /// `None` until a gateway has used this database.
    pub installation: Option<InstallationId>,
    pub move_id: Option<MoveId>,
    /// Of a copy: it is complete and was compared with the original.
    pub verified: bool,
    /// Names the other database without a secret.
    pub peer: Option<String>,
    peer_enc: Option<Vec<u8>>,
}

impl RoleRow {
    pub(crate) async fn load(tx: &mut Tx) -> Result<Self, Fault> {
        let row = tx.row("SELECT * FROM storage_role WHERE id = 1", &[]);
        Self::read(&row.await?.ok_or(Fault::corrupt("storage_role"))?)
    }

    /// Waits for every writing transaction and keeps new ones waiting, until this one ends.
    pub(crate) async fn lock(tx: &mut Tx) -> Result<Self, Fault> {
        if let Some(queue) = tx.dialect().close_admission() {
            tx.rows(queue, &[]).await?;
        }
        let lock = "UPDATE storage_role SET epoch = epoch WHERE id = 1";
        tx.execute(lock, &[]).await?;
        Self::load(tx).await
    }

    fn read(row: &Row) -> Result<Self, Fault> {
        Ok(Self {
            epoch: row.int("epoch")?,
            role: row.parse("role")?,
            gate: row.parse("gate")?,
            installation: row.opt_parse("installation")?,
            move_id: row.opt_parse("move_id")?,
            verified: row.flag("verified")?,
            peer: row.opt_text("peer_label")?.map(str::to_owned),
            peer_enc: row.opt_bytes("peer_enc")?.map(<[u8]>::to_vec),
        })
    }

    /// Where the other database is.
    pub(crate) fn has_peer(&self) -> bool {
        self.peer_enc.is_some()
    }

    pub fn open_peer(&self, keyring: &Keyring) -> Result<Address, StoreError> {
        let sealed = self
            .peer_enc
            .as_deref()
            .ok_or(StoreError::Corrupt("peer"))?;
        let plain = keyring
            .open_field(&PEER, sealed)
            .map_err(|error| StoreError::from(Fault::from(error)))?;
        Address::from_bytes(plain.expose())
    }
}

pub(crate) const PEER: FieldContext<'static> = FieldContext {
    table: "storage_role",
    column: "peer_enc",
    row: &"1",
    tenant: Tenant::Instance,
};

pub(crate) fn seal_peer(keyring: &Keyring, peer: &Address) -> Result<Vec<u8>, Fault> {
    Ok(keyring.seal_field(&PEER, peer.to_bytes()?.expose())?)
}

/// For whatever adds mail or starts an attempt.
pub(crate) async fn takes_mail(tx: &mut Tx) -> Result<(), Fault> {
    match RoleRow::load(tx).await?.gate {
        Gate::Open => Ok(()),
        Gate::Draining | Gate::Frozen => Err(StoreError::Paused.into()),
    }
}

/// What to do after looking at a database that is not in use, and at the one it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// The other one is in use, or knows more.
    Follow,
    /// The switch to the other one, or back to it, has happened, but the process ended before the other one was told.
    ActivatePeer,
    /// The same, for this one.
    ActivateThis,
    /// They do not belong together.
    Unclear,
}

/// The whole truth about two databases that name each other. `this` is not active.
pub fn next(this: &RoleRow, peer: &RoleRow) -> Next {
    let is_same_move = this.move_id.is_some() && this.move_id == peer.move_id;
    if this.installation != peer.installation || this.installation.is_none() {
        return Next::Unclear;
    }
    match (this.role, peer.role) {
        (Role::Active, _) => Next::Unclear,
        (_, Role::Active) => Next::Follow,
        // Retired in favor of a copy that was complete by then. Taking the switch back starts with
        // declaring the copy incomplete.
        (Role::Retired, Role::Copy) if is_same_move && peer.verified => Next::ActivatePeer,
        (Role::Retired, Role::Copy) if is_same_move => Next::ActivateThis,
        (Role::Copy, Role::Retired) if is_same_move && this.verified => Next::ActivateThis,
        (Role::Copy, Role::Retired) if is_same_move => Next::ActivatePeer,
        _ => Next::Follow,
    }
}

impl Db {
    /// `None` when the database has no schema yet.
    pub async fn role(&self) -> Result<Option<RoleRow>, StoreError> {
        let load = async {
            let mut tx = self.read().await?;
            let table = tx.dialect().find_table();
            if tx.row(table, &args!["storage_role"]).await?.is_none() {
                return Ok(None);
            }
            RoleRow::load(&mut tx).await.map(Some)
        };
        Ok(load.await?)
    }

    /// Marks a new database as belonging to an installation, before its keys are created. Keeps the first mark.
    pub async fn found(&self, installation: InstallationId) -> Result<(), StoreError> {
        let founded = transact!(self, |tx| {
            let sql =
                "UPDATE storage_role SET installation = ? WHERE id = 1 AND installation IS NULL";
            tx.execute(sql, &args![installation]).await?;
            Ok(End::Commit(()))
        });
        Ok(founded?)
    }

    /// Ends what [`next`] found half done. Several processes may try at once.
    pub async fn activate(&self, seen: &RoleRow, now: Timestamp) -> Result<(), StoreError> {
        let activated = transact!(self, |tx| {
            let found = RoleRow::lock(tx).await?;
            if found.role == Role::Active {
                return Ok(End::Rollback(()));
            }
            if (found.role, found.move_id, found.verified)
                != (seen.role, seen.move_id, seen.verified)
            {
                return Err(Fault::corrupt("storage_role changed"));
            }
            activate(tx, &found, now).await?;
            Ok(End::Commit(()))
        });
        Ok(activated?)
    }
}

async fn activate(tx: &mut Tx, before: &RoleRow, now: Timestamp) -> Result<(), Fault> {
    let sql =
        "UPDATE storage_role SET role = 'active', gate = 'open', epoch = epoch + 1, verified = 0,
                 peer_label = NULL, peer_enc = NULL WHERE id = 1";
    tx.execute(sql, &[]).await?;
    // The history came with the copy, from before the switch.
    let state = match before.role {
        Role::Copy => MoveState::Done,
        Role::Active | Role::Retired => MoveState::Undone,
    };
    tx.execute(
        "UPDATE storage_moves SET state = ?, finished_at = ?, runner = NULL, pause_micros = ? - pause_started_at,
           switched_at = CASE WHEN ? = 'done' THEN ? END WHERE id = ?",
        &args![state.as_str(), now, now, state.as_str(), now, before.move_id],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(role: Role, move_id: u8, verified: bool) -> RoleRow {
        let start = Timestamp::from_micros(0);
        RoleRow {
            epoch: 1,
            role,
            gate: Gate::Open,
            installation: Some(InstallationId::new(start, [1; 10])),
            move_id: Some(MoveId::new(start, [move_id; 10])),
            verified,
            peer: None,
            peer_enc: None,
        }
    }

    /// Whichever of the two databases the configuration names, the same one is used.
    #[test]
    fn both_sides_of_a_move_lead_to_the_same_database() {
        let retired = row(Role::Retired, 1, false);
        let whole = row(Role::Copy, 1, true);
        let partial = row(Role::Copy, 1, false);
        assert_eq!(next(&retired, &whole), Next::ActivatePeer);
        assert_eq!(next(&whole, &retired), Next::ActivateThis);
        assert_eq!(next(&retired, &partial), Next::ActivateThis);
        assert_eq!(next(&partial, &retired), Next::ActivatePeer);

        for copy in [&whole, &partial] {
            assert_eq!(next(copy, &row(Role::Active, 1, false)), Next::Follow);
        }
        // Replaced by a move after this one.
        assert_eq!(next(&retired, &row(Role::Retired, 2, false)), Next::Follow);
        assert_eq!(next(&whole, &row(Role::Retired, 2, false)), Next::Follow);
        assert_eq!(next(&retired, &row(Role::Copy, 2, true)), Next::Follow);
    }

    #[test]
    fn databases_of_two_installations_never_follow_each_other() {
        let mut other = row(Role::Active, 1, false);
        other.installation = Some(InstallationId::new(Timestamp::from_micros(0), [2; 10]));
        assert_eq!(next(&row(Role::Retired, 1, false), &other), Next::Unclear);
        other.installation = None;
        assert_eq!(next(&row(Role::Copy, 1, true), &other), Next::Unclear);
    }
}
