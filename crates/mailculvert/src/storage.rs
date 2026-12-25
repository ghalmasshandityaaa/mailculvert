//! Opens the data directory, the database and the keyring, in the order that protects the data.

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    sync::Arc,
};

use mailculvert_app::{
    identity::Identity,
    ports::{Clock, Entropy},
};
use mailculvert_crypto::{
    Keyring, KeyringError, NoEncryptedData, PasswordHasher, RequiredVersions, Secret,
};
use mailculvert_domain::error::ErrorCode;
use mailculvert_store::{Db, KeyUsage, MigrateError, Store};

use crate::{
    Fatal,
    config::{Config, Database},
    system::{SystemClock, SystemEntropy},
};

const DATABASE_FILE: &str = "mailculvert.db";
const SERVER_CONNECTIONS: u32 = 20;

pub struct Storage {
    pub db: Db,
    pub store: Store,
    pub keyring: Arc<Keyring>,
}

impl Storage {
    /// Creates whatever a new installation lacks.
    pub async fn open(config: &Config, clock: &dyn Clock) -> Result<Self, Fatal> {
        prepare_directory(&config.data_dir)?;
        let db = connect(config).await?;
        let migrated = db.migrate(clock.now()).await;
        migrated.map_err(|error| match error {
            MigrateError::InUse => Fatal::new(format!(
                "another instance is using the database in {}; stop it first, or use PostgreSQL or \
                 MySQL to run several",
                config.data_dir.display()
            )),
            error => Fatal::caused("the database cannot be brought up to date", error),
        })?;
        let usage = key_usage(&db).await?;
        let keyring = match open_keyring(config, &usage) {
            // The proof fails when the database holds anything that only a lost key can read.
            Err(KeyringError::NoKeys) => NoEncryptedData::attest(usage.rows)
                .and_then(|proof| Keyring::create(&config.key_dir, proof)),
            other => other,
        };
        Self::with_keyring(db, keyring.map_err(|error| explain(config, error))?).await
    }

    async fn with_keyring(db: Db, keyring: Keyring) -> Result<Self, Fatal> {
        let keyring = Arc::new(keyring);
        let store = Store::open(db.clone(), Arc::clone(&keyring), Arc::new(SystemEntropy)).await;
        Ok(Self {
            store: store.map_err(|error| Fatal::caused("the database cannot be read", error))?,
            db,
            keyring,
        })
    }

    pub fn identity(
        &self,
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
    }
}

fn prepare_directory(path: &Path) -> Result<(), Fatal> {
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

fn explain(config: &Config, error: KeyringError) -> Fatal {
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

/// For the command of the same name. Runs next to the server, so it neither registers an instance nor
/// migrates nor creates anything.
pub async fn setup_code(config: &Config) -> Result<Secret<String>, Fatal> {
    const NOT_STARTED: &str = "there is no installation yet; start the gateway first";
    if matches!(config.database, Database::Sqlite) && !config.data_dir.join(DATABASE_FILE).exists()
    {
        return Err(Fatal::new(NOT_STARTED));
    }
    let db = connect(config).await?;
    let matches = db.check_schema().await;
    matches.map_err(|error| {
        let advice =
            "this command does not fit the database; use the version of the gateway that runs";
        Fatal::caused(advice, error)
    })?;
    let keyring = open_keyring(config, &key_usage(&db).await?);
    let storage = match keyring {
        Err(KeyringError::NoKeys) => return Err(Fatal::new(NOT_STARTED)),
        other => Storage::with_keyring(db, other.map_err(|error| explain(config, error))?).await?,
    };
    let identity = storage.identity(1, Arc::new(SystemClock), Arc::new(SystemEntropy));
    let code = identity.issue_setup_code().await;
    storage.db.close().await;
    code.map_err(|error| match error.code() {
        ErrorCode::Conflict => Fatal::new("an administrator exists already; sign in instead"),
        _ => Fatal::caused("the setup code cannot be stored", error),
    })
}
