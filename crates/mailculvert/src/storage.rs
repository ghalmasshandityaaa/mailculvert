//! Opens the data directory, the database and the keyring, in the order that protects the data.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::Arc,
};

use mailculvert_app::{
    admin::Changes,
    identity::{Directory, Identity, RecoveryCode, Refusal},
    ports::{Clock, Entropy},
    storage::Address,
};
use mailculvert_crypto::{
    Keyring, KeyringError, NoEncryptedData, PasswordHasher, RequiredVersions, Secret,
};
use mailculvert_domain::{error::ErrorCode, id::InstallationId};
use mailculvert_providers::egress::Egress;
use mailculvert_store::{Db, KeyUsage, Located, Store};

use crate::{
    Fatal,
    config::{Config, Database},
    custody,
    system::{SystemClock, SystemEntropy},
    web::IdentityWeb,
};

pub const DATABASE_FILE: &str = "mailculvert.db";
pub const SERVER_CONNECTIONS: u32 = 20;

pub struct Storage {
    pub db: Db,
    pub store: Store,
    pub keyring: Arc<Keyring>,
    pub address: Address,
    /// The configuration names this database, and not one that it replaced.
    pub is_configured: bool,
}

impl Storage {
    /// Creates whatever a new installation lacks.
    pub async fn open(config: &Config) -> Result<Self, Fatal> {
        prepare_directory(&config.data_dir)?;
        let found = custody::find(config, connect(config).await?, true).await?;
        custody::migrate(config, &found.db).await?;
        // Before the keys exist, so that keys without an installation always mean another database.
        let founded = found.db.found(custody::new_id(InstallationId::new)).await;
        founded.map_err(|error| Fatal::caused("the database cannot be written", error))?;
        let usage = key_usage(&found.db).await?;
        let keyring = match open_keyring(config, &usage) {
            // The proof fails when the database holds anything that only a lost key can read.
            Err(KeyringError::NoKeys) => NoEncryptedData::attest(usage.rows)
                .and_then(|proof| Keyring::create(&config.key_dir, proof)),
            other => other,
        };
        Self::with_keyring(found, keyring.map_err(|error| explain(config, error))?).await
    }

    async fn with_keyring(found: Located, keyring: Keyring) -> Result<Self, Fatal> {
        let Located {
            db,
            address,
            is_first,
        } = found;
        let keyring = Arc::new(keyring);
        let store = Store::open(db.clone(), Arc::clone(&keyring), Arc::new(SystemEntropy)).await;
        Ok(Self {
            store: store.map_err(|error| Fatal::caused("the database cannot be read", error))?,
            db,
            keyring,
            address,
            is_configured: is_first,
        })
    }

    pub fn identity(
        &self,
        config: &Config,
        password_hashes_at_once: usize,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Identity {
        Identity::new(
            Arc::new(self.store.clone()),
            Arc::clone(&self.keyring),
            Arc::new(PasswordHasher::new(password_hashes_at_once)),
            clock,
            entropy,
        )
        .with_passkeys(&config.public_url)
    }

    pub fn directory(
        &self,
        config: &Config,
        identity: Arc<Identity>,
        egress: Egress,
        changes: Changes,
    ) -> Directory {
        Directory::new(
            Arc::new(self.store.clone()),
            identity,
            Arc::new(IdentityWeb(egress)),
            changes,
            config.public_url.clone(),
        )
    }
}

pub fn prepare_directory(path: &Path) -> Result<(), Fatal> {
    let failed = |problem: &str, error: io::Error| {
        Fatal::caused(
            format!("the data directory {} {problem}", path.display()),
            error,
        )
    };
    let created = DirBuilder::new().recursive(true).mode(0o700).create(path);
    created.map_err(|error| failed("cannot be created; create it or set data_dir", error))?;
    let metadata = fs::metadata(path).map_err(|error| failed("cannot be read", error))?;
    if metadata.mode() & 0o007 != 0 {
        return Err(Fatal::new(format!(
            "the data directory {0} is open to every user of this machine; run: chmod o-rwx {0}",
            path.display()
        )));
    }
    let probe = path.join(".writable");
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
        .and_then(|_| fs::remove_file(&probe))
        .map_err(|error| {
            failed(
                "is not writable; make it belong to the user that runs mailculvert",
                error,
            )
        })
}

async fn connect(config: &Config) -> Result<Db, Fatal> {
    let (opened, advice) = match &config.database {
        Database::Sqlite => (
            Db::sqlite(&config.data_dir.join(DATABASE_FILE)).await,
            "the database file cannot be opened",
        ),
        Database::Postgres(url) => (
            Db::postgres(url.expose(), SERVER_CONNECTIONS).await,
            "PostgreSQL does not answer; check database_url",
        ),
        Database::MySql(url) => (
            Db::mysql(url.expose(), SERVER_CONNECTIONS).await,
            "MySQL does not answer; check database_url",
        ),
    };
    opened.map_err(|error| Fatal::caused(advice, error))
}

async fn key_usage(db: &Db) -> Result<KeyUsage, Fatal> {
    let usage = db.key_usage().await;
    usage.map_err(|error| Fatal::caused("the database cannot be read", error))
}

fn open_keyring(config: &Config, usage: &KeyUsage) -> Result<Keyring, KeyringError> {
    let required = RequiredVersions {
        data: &usage.data,
        audit: &usage.audit,
    };
    Keyring::open(&config.key_dir, required)
}

pub fn explain(config: &Config, error: KeyringError) -> Fatal {
    let directory = config.key_dir.display();
    let advice = match &error {
        KeyringError::KeyMissing { .. }
        | KeyringError::AuditKeyMissing { .. }
        | KeyringError::EncryptedDataExists { .. } => format!(
            "stored data cannot be decrypted; restore the backup of the key directory {directory}"
        ),
        KeyringError::Permissions { path, .. } => {
            format!(
                "the keys are not private; run: chmod go-rwx {}",
                path.display()
            )
        }
        _ => format!("the keys in {directory} cannot be used"),
    };
    Fatal::caused(advice, error)
}

/// For commands that run next to the server: neither registers an instance nor migrates nor creates
/// anything.
pub async fn open_beside(config: &Config) -> Result<Storage, Fatal> {
    const NOT_STARTED: &str = "there is no installation yet; start the gateway first";
    if matches!(config.database, Database::Sqlite) && !config.data_dir.join(DATABASE_FILE).exists()
    {
        return Err(Fatal::new(NOT_STARTED));
    }
    let found = custody::find(config, connect(config).await?, false).await?;
    let matches = found.db.check_schema().await;
    matches.map_err(|error| {
        let advice =
            "this command does not fit the database; use the version of the gateway that runs";
        Fatal::caused(advice, error)
    })?;
    match open_keyring(config, &key_usage(&found.db).await?) {
        Err(KeyringError::NoKeys) => Err(Fatal::new(NOT_STARTED)),
        other => Storage::with_keyring(found, other.map_err(|error| explain(config, error))?).await,
    }
}

/// For the command of the same name.
pub async fn setup_code(config: &Config) -> Result<Secret<String>, Fatal> {
    let storage = open_beside(config).await?;
    let identity = storage.identity(config, 1, Arc::new(SystemClock), Arc::new(SystemEntropy));
    let code = identity.issue_setup_code().await;
    storage.db.close().await;
    code.map_err(|error| match error.code() {
        ErrorCode::Conflict => Fatal::new("an administrator exists already; sign in instead"),
        _ => Fatal::caused("the setup code cannot be stored", error),
    })
}

/// For the command of the same name.
pub async fn recover_admin(config: &Config, email: &str) -> Result<RecoveryCode, Fatal> {
    let storage = open_beside(config).await?;
    let identity = storage.identity(config, 1, Arc::new(SystemClock), Arc::new(SystemEntropy));
    let egress = Egress::from_system()
        .map_err(|error| Fatal::caused("the name resolver cannot be set up", error))?;
    let directory = storage.directory(config, Arc::new(identity), egress, Changes::default());
    let code = directory.issue_admin_recovery(email).await;
    storage.db.close().await;
    code.map_err(|refusal| match refusal {
        Refusal::Invalid(errors) => {
            let message = errors
                .first()
                .map_or("it is not valid", |error| error.message.as_ref());
            Fatal::new(format!("no code was made: {message}"))
        }
        other => Fatal::caused("no code was made", other),
    })
}
