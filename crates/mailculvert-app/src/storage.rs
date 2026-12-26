//! Moving the installation to another database, and which database is the one in use.
//!
//! The database itself says what it is: in use, a copy that is being filled, or replaced by another one.
//! `docs/storage.md` explains the states and what can be undone.

use std::{fmt, sync::Arc, time::Duration};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::MoveId,
    permission::{Principal, Scope},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    admin::Reading,
    identity::{AuditEntry, FieldError, Proof, RECENT, Refusal, right},
    ports::{BoxFuture, Entropy, StoreError, TestStatus, TestStep},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    Postgres,
    MySql,
}

impl Engine {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::MySql => "MySQL",
        }
    }
}

/// How to reach a database server. `Debug` hides the password.
#[derive(Debug)]
pub struct ServerAddress {
    pub engine: Engine,
    /// Also the name that the certificate must have.
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: Secret<String>,
    /// Without it, only for an internal host that was allowed.
    pub encrypted: bool,
    /// The host may have a private or loopback address.
    pub allows_internal: bool,
    /// PEM, trusted besides the public ones.
    pub authorities: Option<String>,
}

/// Where a database is.
#[derive(Debug)]
pub enum Address {
    /// The file in the data directory.
    Sqlite,
    /// As the configuration gives it.
    Url(Secret<String>),
    Server(Box<ServerAddress>),
}

/// The serialized form, which exists only to be encrypted.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stored {
    Sqlite,
    Url(String),
    Server {
        engine: Engine,
        host: String,
        port: u16,
        database: String,
        username: String,
        password: String,
        encrypted: bool,
        allows_internal: bool,
        authorities: Option<String>,
    },
}

/// Names the database without a secret.
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite => f.write_str("SQLite"),
            // Another file in the data directory, for metrics.
            Self::Url(url) if url.expose().starts_with("sqlite:") => {
                write!(f, "SQLite file {}", &url.expose()["sqlite:".len()..])
            }
            Self::Url(url) => {
                let (scheme, rest) = url.expose().split_once("://").unwrap_or_default();
                let place = rest.split('?').next().unwrap_or_default();
                // A password may hold an @ that is not encoded, so everything before the last one goes.
                let place = place.rsplit('@').next().unwrap_or_default();
                let engine = if scheme == "mysql" {
                    Engine::MySql
                } else {
                    Engine::Postgres
                };
                write!(f, "{} at {place}", engine.name())
            }
            Self::Server(server) => write!(
                f,
                "{} at {}:{}/{}",
                server.engine.name(),
                server.host,
                server.port,
                server.database
            ),
        }
    }
}

impl Address {
    /// Holds the password: encrypt it at once.
    pub fn to_bytes(&self) -> Result<Secret<Vec<u8>>, StoreError> {
        let stored = match self {
            Self::Sqlite => Stored::Sqlite,
            Self::Url(url) => Stored::Url(url.expose().clone()),
            Self::Server(server) => Stored::Server {
                engine: server.engine,
                host: server.host.clone(),
                port: server.port,
                database: server.database.clone(),
                username: server.username.clone(),
                password: server.password.expose().clone(),
                encrypted: server.encrypted,
                allows_internal: server.allows_internal,
                authorities: server.authorities.clone(),
            },
        };
        let bytes = serde_json::to_vec(&stored);
        bytes
            .map(Secret::new)
            .map_err(|_| StoreError::Corrupt("database address"))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        let stored = serde_json::from_slice(bytes);
        Ok(
            match stored.map_err(|_| StoreError::Corrupt("database address"))? {
                Stored::Sqlite => Self::Sqlite,
                Stored::Url(url) => Self::Url(Secret::new(url)),
                Stored::Server {
                    engine,
                    host,
                    port,
                    database,
                    username,
                    password,
                    encrypted,
                    allows_internal,
                    authorities,
                } => Self::Server(Box::new(ServerAddress {
                    engine,
                    host,
                    port,
                    database,
                    username,
                    password: Secret::new(password),
                    encrypted,
                    allows_internal,
                    authorities,
                })),
            },
        )
    }

    fn check(&self) -> Result<(), Refusal> {
        let Self::Server(server) = self else {
            return Ok(());
        };
        let mut errors = Vec::new();
        for (path, text, most) in [
            ("host", &server.host, 253),
            ("database", &server.database, 64),
            ("username", &server.username, 128),
        ] {
            if text.trim().is_empty() || text.len() > most || text.contains(char::is_control) {
                errors.push(FieldError::new(
                    format!("target.{path}"),
                    "invalid",
                    "This is required, on one line.",
                ));
            }
        }
        if server.port == 0 {
            let message = "This is not a port.";
            errors.push(FieldError::new("target.port", "invalid", message));
        }
        if !server.encrypted && !server.allows_internal {
            errors.push(FieldError::new(
                "target.tls",
                "encryption_required",
                "Without TLS the database must be an internal one that you allow.",
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Refusal::Invalid(errors))
        }
    }
}

/// `copying` until most is there, then `ready`: the copy is kept up to date until somebody starts the pause.
/// From `draining` to the end of `finishing` nothing is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveState {
    Copying,
    Ready,
    Draining,
    Finishing,
    Done,
    Failed,
    Cancelled,
    /// The switch was taken back before anything was written.
    Undone,
}

impl MoveState {
    const ALL: [Self; 8] = [
        Self::Copying,
        Self::Ready,
        Self::Draining,
        Self::Finishing,
        Self::Done,
        Self::Failed,
        Self::Cancelled,
        Self::Undone,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Copying => "copying",
            Self::Ready => "ready",
            Self::Draining => "draining",
            Self::Finishing => "finishing",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Undone => "undone",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Copying | Self::Ready | Self::Draining | Self::Finishing
        )
    }
}

impl std::str::FromStr for MoveState {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let mut all = Self::ALL.into_iter();
        all.find(|state| state.as_str() == text).ok_or(())
    }
}

#[derive(Clone, Debug)]
pub struct MoveRecord {
    pub id: MoveId,
    pub state: MoveState,
    /// Names without secrets.
    pub source: String,
    pub target: String,
    pub started_by: String,
    pub started_at: Timestamp,
    /// Somebody asked for the switch.
    pub confirmed_at: Option<Timestamp>,
    pub cancelled_at: Option<Timestamp>,
    pub switched_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub source_deleted_at: Option<Timestamp>,
    pub rows_total: u64,
    pub rows_done: u64,
    /// How long nothing will be accepted, from what the last copy took.
    pub pause_expected: Option<Duration>,
    pub pause_started_at: Option<Timestamp>,
    pub pause: Option<Duration>,
    /// A code, see `docs/storage.md`.
    pub problem: Option<String>,
    /// What was compared before the switch.
    pub report: Option<serde_json::Value>,
}

#[derive(Clone, Debug)]
pub struct StorageStatus {
    /// The database in use, without a secret.
    pub active: String,
    /// The configuration names this database. Otherwise the start goes through the one it names.
    pub is_configured: bool,
    /// Newest first.
    pub moves: Vec<MoveRecord>,
}

#[derive(Debug)]
pub struct NewMove {
    pub id: MoveId,
    pub target: Address,
    pub started_by: Principal,
    pub now: Timestamp,
}

#[derive(Debug, thiserror::Error)]
pub enum MoveError {
    #[error("there is no such move")]
    NotFound,
    /// Another move runs, or this one is not in the state for it.
    #[error("the move is not in the right state")]
    WrongState,
    #[error("the target cannot take the data")]
    Unsuitable(Vec<TestStep>),
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub type Moving<'a, T> = BoxFuture<'a, Result<T, MoveError>>;

/// The work behind [`StorageControl`]. Each change is one transaction with its audit entry.
pub trait StorageMoves: Send + Sync + 'static {
    /// Connects and looks, and leaves nothing behind. It never fails: a problem is a failed step.
    fn check<'a>(&'a self, target: &'a Address) -> BoxFuture<'a, Vec<TestStep>>;
    fn status(&self) -> Reading<'_, StorageStatus>;
    /// Checks the target again and starts to copy.
    fn begin(&self, new: NewMove, audit: AuditEntry) -> Moving<'_, ()>;
    /// Starts the pause as soon as the copy is ready.
    fn confirm(&self, id: MoveId, now: Timestamp, audit: AuditEntry) -> Moving<'_, ()>;
    /// Until the switch.
    fn cancel(&self, id: MoveId, now: Timestamp, audit: AuditEntry) -> Moving<'_, ()>;
    /// Where the installation was before the move `id`, to move back there.
    fn previous(&self, id: MoveId) -> Moving<'_, Address>;
    /// Deletes the content of the database that the move `id` left. What remains says where the
    /// installation is now.
    fn delete_previous(&self, id: MoveId, now: Timestamp, audit: AuditEntry) -> Moving<'_, ()>;
}

#[derive(Debug)]
pub enum MoveTarget {
    Address(Address),
    /// The database that this move left.
    Previous(MoveId),
}

pub struct StorageControl {
    moves: Arc<dyn StorageMoves>,
    entropy: Arc<dyn Entropy>,
}

impl From<MoveError> for Refusal {
    fn from(error: MoveError) -> Self {
        match error {
            MoveError::NotFound => ErrorCode::NotFound.into(),
            MoveError::WrongState => ErrorCode::Conflict.into(),
            MoveError::Unsuitable(steps) => {
                let failed = steps.iter().find(|step| step.status == TestStatus::Failed);
                let code = failed.map_or("unsuitable", |step| step.name);
                let message = "This database cannot take the data. Run the check to see why.";
                Self::Invalid(vec![FieldError::new("target", code, message)])
            }
            MoveError::Store(error) => error.into(),
        }
    }
}

impl StorageControl {
    pub fn new(moves: Arc<dyn StorageMoves>, entropy: Arc<dyn Entropy>) -> Self {
        Self { moves, entropy }
    }

    pub async fn status(
        &self,
        _: Proof<'_, right::StorageManage>,
    ) -> Result<StorageStatus, Refusal> {
        Ok(self.moves.status().await?)
    }

    async fn resolve(&self, target: MoveTarget) -> Result<Address, Refusal> {
        let address = match target {
            MoveTarget::Address(address) => address,
            MoveTarget::Previous(id) => self.moves.previous(id).await?,
        };
        address.check()?;
        Ok(address)
    }

    /// Needs a recent verification, because it connects to wherever the caller says.
    pub async fn check(
        &self,
        proof: Proof<'_, right::StorageManage>,
        target: MoveTarget,
    ) -> Result<Vec<TestStep>, Refusal> {
        proof.caller().verified_within(RECENT)?;
        Ok(self.moves.check(&self.resolve(target).await?).await)
    }

    pub async fn begin(
        &self,
        proof: Proof<'_, right::StorageManage>,
        target: MoveTarget,
    ) -> Result<MoveId, Refusal> {
        proof.caller().verified_within(RECENT)?;
        let target = self.resolve(target).await?;
        let id = MoveId::new(
            proof.caller().now(),
            crate::identity::random(&*self.entropy),
        );
        let detail = json!({ "target": target.to_string() });
        let audit = self.audit(&proof, "storage.move", id, Some(detail));
        let new = NewMove {
            id,
            target,
            started_by: proof.caller().principal(),
            now: proof.caller().now(),
        };
        self.moves.begin(new, audit).await?;
        tracing::info!(event = "storage.move_started", move_id = %id);
        Ok(id)
    }

    /// Starts the pause in which nothing is accepted.
    pub async fn confirm(
        &self,
        proof: Proof<'_, right::StorageManage>,
        id: MoveId,
    ) -> Result<(), Refusal> {
        proof.caller().verified_within(RECENT)?;
        let audit = self.audit(&proof, "storage.switch", id, None);
        Ok(self.moves.confirm(id, proof.caller().now(), audit).await?)
    }

    pub async fn cancel(
        &self,
        proof: Proof<'_, right::StorageManage>,
        id: MoveId,
    ) -> Result<(), Refusal> {
        let audit = self.audit(&proof, "storage.cancel", id, None);
        Ok(self.moves.cancel(id, proof.caller().now(), audit).await?)
    }

    pub async fn delete_previous(
        &self,
        proof: Proof<'_, right::StorageManage>,
        id: MoveId,
    ) -> Result<(), Refusal> {
        proof.caller().verified_within(RECENT)?;
        let audit = self.audit(&proof, "storage.delete_previous", id, None);
        let deleted = self.moves.delete_previous(id, proof.caller().now(), audit);
        Ok(deleted.await?)
    }

    fn audit(
        &self,
        proof: &Proof<'_, right::StorageManage>,
        action: &'static str,
        id: MoveId,
        after: Option<serde_json::Value>,
    ) -> AuditEntry {
        AuditEntry::by(
            proof.caller(),
            &*self.entropy,
            Scope::Instance,
            action,
            id.to_string(),
            (None, after),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Address {
        Address::Server(Box::new(ServerAddress {
            engine: Engine::Postgres,
            host: "db.example.com".to_owned(),
            port: 5432,
            database: "mail".to_owned(),
            username: "gateway".to_owned(),
            password: Secret::new("canary-hunter2".to_owned()),
            encrypted: true,
            allows_internal: false,
            authorities: None,
        }))
    }

    #[test]
    fn the_name_of_a_database_never_holds_the_password() {
        let url = |text: &str| Address::Url(Secret::new(text.to_owned()));
        for (address, name) in [
            (server(), "PostgreSQL at db.example.com:5432/mail"),
            (
                url("postgres://u:canary-p@ss@h:1/d?sslmode=require&password=canary"),
                "PostgreSQL at h:1/d",
            ),
            (url("mysql://u:canary@h/d"), "MySQL at h/d"),
            (Address::Sqlite, "SQLite"),
        ] {
            assert_eq!(address.to_string(), name);
            assert!(!format!("{address:?}").contains("canary"));
        }
    }

    #[test]
    fn an_address_survives_its_encrypted_form() {
        let bytes = server().to_bytes().unwrap();
        let Address::Server(server) = Address::from_bytes(bytes.expose()).unwrap() else {
            panic!("another kind");
        };
        assert_eq!(server.password.expose(), "canary-hunter2");
        assert_eq!((server.port, server.encrypted), (5432, true));
        let error = Address::from_bytes(b"{\"url\": canary}").unwrap_err();
        assert!(!format!("{error:?} {error}").contains("canary"));
    }

    #[test]
    fn a_connection_without_tls_needs_an_internal_host() {
        let Address::Server(mut address) = server() else {
            unreachable!()
        };
        address.encrypted = false;
        let Err(Refusal::Invalid(errors)) = Address::Server(address).check() else {
            panic!("accepted");
        };
        assert_eq!(errors[0].path, "target.tls");
    }
}
