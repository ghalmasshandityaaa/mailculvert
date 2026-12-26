//! Master keys: a new version, using it, and the end of an old one. The gateway wraps everything again by
//! itself after a change. `docs/backup.md` is for operators.

use std::sync::Arc;

use mailculvert_crypto::{KeyUnused, Keyring, KeyringError};
use mailculvert_domain::{error::ErrorCode, permission::Scope, time::Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    admin::Reading,
    identity::{AuditEntry, Proof, RECENT, Refusal, right},
    ports::Entropy,
};

/// What one running instance says about its keys.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceKeys {
    pub known: Vec<u32>,
    pub active: u32,
    /// Versions that it sealed data under since it started. Some of that may not be committed yet.
    pub sealed: Vec<u32>,
}

impl InstanceKeys {
    pub fn of(keyring: &Keyring) -> Self {
        Self {
            known: keyring.versions(),
            active: keyring.active_version(),
            sealed: keyring.sealed_versions(),
        }
    }
}

/// Encrypted values by key version, as counted at some time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyCount {
    pub counted_at: Option<Timestamp>,
    pub values: Vec<(u32, u64)>,
    /// Values that no key opens. They keep their version from being retired.
    pub unreadable: u64,
}

impl KeyCount {
    pub fn of(&self, version: u32) -> u64 {
        let found = self.values.iter().find(|(known, _)| *known == version);
        found.map_or(0, |(_, count)| *count)
    }
}

pub trait KeyStore: Send + Sync + 'static {
    /// The latest count, without counting again.
    fn counted(&self) -> KeyCount;
    /// Counts now, which reads every encrypted value.
    fn references(&self, version: u32) -> Reading<'_, u64>;
    /// Of the other instances that run now.
    fn others(&self, now: Timestamp) -> Reading<'_, Vec<InstanceKeys>>;
    /// Backup files that still exist, by the version that opens them.
    fn backups(&self) -> Reading<'_, Vec<(u32, u64)>>;
    /// Another database of this installation is still needed and holds data under older versions.
    fn needs_older_database(&self) -> Reading<'_, bool>;
    fn record(&self, entry: AuditEntry) -> Reading<'_, ()>;
    /// Starts to wrap values again, if there are any under another version than the active one.
    fn wrap_again(&self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    Active,
    /// Opens data and seals nothing.
    Available,
    /// Only verifies audit entries.
    Retired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyVersion {
    pub version: u32,
    pub state: KeyState,
    pub values: u64,
    /// Backup files that need it.
    pub backups: u64,
    /// Running instances that must restart before it can be retired.
    pub in_use_by: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOverview {
    pub versions: Vec<KeyVersion>,
    pub counted_at: Option<Timestamp>,
    /// Values that are still to be wrapped again.
    pub remaining: u64,
    pub unreadable: u64,
}

pub struct Keys {
    keyring: Arc<Keyring>,
    store: Arc<dyn KeyStore>,
    entropy: Arc<dyn Entropy>,
}

type Allowed<'a> = Proof<'a, right::KeyManage>;

/// Who changes the keys.
pub enum KeyOperator<'a> {
    User(Allowed<'a>),
    /// Somebody with a shell on the server, at this time.
    Console(Timestamp),
}

impl KeyOperator<'_> {
    fn now(&self) -> Timestamp {
        match self {
            Self::User(proof) => proof.caller().now(),
            Self::Console(now) => *now,
        }
    }

    fn verify(&self) -> Result<(), Refusal> {
        match self {
            Self::User(proof) => proof.caller().verified_within(RECENT),
            Self::Console(_) => Ok(()),
        }
    }
}

/// Why a change of the keys was refused.
#[derive(Debug, thiserror::Error)]
pub enum KeyRefusal {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("There is no such version.")]
    Unknown,
    #[error("This version is retired. It opens nothing any more.")]
    Retired,
    #[error("This version is active. Activate another one first.")]
    Active,
    #[error(
        "Not every running instance has this version. Copy its key file to each of them first. They report it within 15 seconds."
    )]
    NotEverywhere,
    #[error("{0} encrypted values still need this version. They are being wrapped again.")]
    StillNeeded(u64),
    #[error(
        "The gateway has used this version since it started. Restart every instance, then retire it."
    )]
    RestartFirst,
    #[error(
        "The database before the last move still needs this version. Delete it first, and name the new database \
         in the configuration."
    )]
    OlderDatabase,
    #[error(
        "The gateway uses the key directory. Retire the key in the dashboard, or stop every other gateway first."
    )]
    OpenElsewhere,
}

impl KeyRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Refused(_) => "refused",
            Self::Unknown => "unknown_version",
            Self::Retired => "version_retired",
            Self::Active => "version_active",
            Self::NotEverywhere => "version_not_everywhere",
            Self::StillNeeded(_) => "version_needed",
            Self::RestartFirst => "restart_first",
            Self::OlderDatabase => "older_database",
            Self::OpenElsewhere => "keys_open_elsewhere",
        }
    }
}

impl From<crate::ports::StoreError> for KeyRefusal {
    fn from(error: crate::ports::StoreError) -> Self {
        Self::Refused(error.into())
    }
}

impl From<mailculvert_domain::error::DomainError> for KeyRefusal {
    fn from(error: mailculvert_domain::error::DomainError) -> Self {
        Self::Refused(error.into())
    }
}

impl From<KeyringError> for KeyRefusal {
    fn from(error: KeyringError) -> Self {
        match error {
            KeyringError::KeyMissing { .. } => Self::Unknown,
            KeyringError::KeyRetired { .. } => Self::Retired,
            KeyringError::KeyActive { .. } => Self::Active,
            KeyringError::KeyRecentlyUsed { .. } => Self::RestartFirst,
            KeyringError::OpenElsewhere => Self::OpenElsewhere,
            KeyringError::KeyReferenced { references, .. } => Self::StillNeeded(references),
            error => {
                tracing::error!(event = "keys.failed", %error);
                Self::Refused(ErrorCode::Internal.into())
            }
        }
    }
}

impl Keys {
    pub fn new(keyring: Arc<Keyring>, store: Arc<dyn KeyStore>, entropy: Arc<dyn Entropy>) -> Self {
        Self {
            keyring,
            store,
            entropy,
        }
    }

    /// Changes of the key directory wait for the disk.
    async fn with_keyring<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Keyring) -> Result<T, KeyringError> + Send + 'static,
    ) -> Result<T, KeyRefusal> {
        let keyring = Arc::clone(&self.keyring);
        let done = tokio::task::spawn_blocking(move || {
            // Another process may have changed the directory: a command, for example.
            keyring.refresh()?;
            work(&keyring)
        });
        let done = done.await;
        Ok(done.map_err(|_| Refusal::from(ErrorCode::Internal))??)
    }

    pub async fn overview(&self, by: &KeyOperator<'_>) -> Result<KeyOverview, Refusal> {
        let now = by.now();
        let counted = self.store.counted();
        let mut instances = self.store.others(now).await?;
        instances.push(InstanceKeys::of(&self.keyring));
        let backups = self.store.backups().await?;
        let (live, active) = (self.keyring.versions(), self.keyring.active_version());
        let versions = self.keyring.versions_with_retired().into_iter();
        let versions: Vec<KeyVersion> = versions
            .map(|version| KeyVersion {
                version,
                state: if version == active {
                    KeyState::Active
                } else if live.contains(&version) {
                    KeyState::Available
                } else {
                    KeyState::Retired
                },
                values: counted.of(version),
                backups: backups
                    .iter()
                    .find(|(known, _)| *known == version)
                    .map_or(0, |(_, count)| *count),
                in_use_by: instances
                    .iter()
                    .filter(|keys| keys.active == version || keys.sealed.contains(&version))
                    .count(),
            })
            .collect();
        let others = versions.iter().filter(|v| v.version != active);
        Ok(KeyOverview {
            remaining: others.map(|v| v.values).sum(),
            versions,
            counted_at: counted.counted_at,
            unreadable: counted.unreadable,
        })
    }

    /// The new version seals nothing until it is activated, so that it can be backed up first.
    pub async fn add(&self, by: &KeyOperator<'_>) -> Result<u32, KeyRefusal> {
        by.verify()?;
        self.audit(by, "key.add", "next".to_owned()).await?;
        self.with_keyring(Keyring::add_version).await
    }

    pub async fn activate(&self, by: &KeyOperator<'_>, version: u32) -> Result<(), KeyRefusal> {
        by.verify()?;
        let known = self.with_keyring(|keyring| Ok(keyring.versions())).await?;
        let others = self.store.others(by.now()).await?;
        // They could not read what is sealed from now on.
        if known.contains(&version) && !others.iter().all(|keys| keys.known.contains(&version)) {
            return Err(KeyRefusal::NotEverywhere);
        }
        self.audit(by, "key.activate", version.to_string()).await?;
        self.with_keyring(move |keyring| keyring.activate(version))
            .await?;
        self.store.wrap_again();
        Ok(())
    }

    /// For good: what was sealed under the version and is not in this database, such as an old backup, opens
    /// only with an export of the keys.
    pub async fn retire(&self, by: &KeyOperator<'_>, version: u32) -> Result<(), KeyRefusal> {
        by.verify()?;
        if self.keyring.active_version() == version {
            return Err(KeyRefusal::Active);
        }
        if self.store.needs_older_database().await? {
            return Err(KeyRefusal::OlderDatabase);
        }
        let others = self.store.others(by.now()).await?;
        let uses = |keys: &InstanceKeys| keys.active == version || keys.sealed.contains(&version);
        if uses(&InstanceKeys::of(&self.keyring)) || others.iter().any(uses) {
            return Err(KeyRefusal::RestartFirst);
        }
        let references = self.store.references(version).await?;
        let unused = KeyUnused::attest(version, references)?;
        self.audit(by, "key.retire", version.to_string()).await?;
        self.with_keyring(move |keyring| keyring.retire(unused))
            .await
    }

    /// Before the change: files and database cannot commit together, and an entry too many is better than a
    /// change that nobody can see.
    async fn audit(
        &self,
        by: &KeyOperator<'_>,
        action: &'static str,
        version: String,
    ) -> Result<(), KeyRefusal> {
        let entry = match by {
            KeyOperator::User(proof) => {
                let (caller, nothing) = (proof.caller(), (None, None));
                let scope = Scope::Instance;
                AuditEntry::by(caller, &*self.entropy, scope, action, version, nothing)
            }
            KeyOperator::Console(now) => {
                AuditEntry::console(&*self.entropy, *now, action, version, None)
            }
        };
        Ok(self.store.record(entry).await?)
    }
}
