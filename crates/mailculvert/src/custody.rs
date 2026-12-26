//! Which database is in use, and the commands for moves, backups, restores and keys.

use std::{
    fs,
    io::{self, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use clap::{Args, Subcommand};
use mailculvert_app::{
    identity::AuditEntry,
    keys::{KeyOperator, KeyState, KeyStore as _, Keys},
    ports::{Clock as _, Entropy as _},
    settings::LiveSettings,
    storage::Address,
};
use mailculvert_crypto::{Keyring, KeyringError, Secret};
use mailculvert_domain::{
    id::{BackupId, InstallationId, InstanceId},
    settings::Settings,
};
use mailculvert_providers::egress::{Destination, Egress};
use mailculvert_spool::FreeSpace;
use mailculvert_store::{
    ArchiveError, BackupPlace, Connect, ConnectError, Db, Located, MigrateError, ReadBody, Role,
    Rotation, Upgrade, back_up_before_upgrade, locate, restore, undo_switch, verify_backup,
};
use serde_json::json;

use crate::{
    Fatal,
    config::{Config, Database},
    print,
    storage::{
        DATABASE_FILE, SERVER_CONNECTIONS, Storage, explain, open_beside, prepare_directory,
    },
    system::{SystemClock, SystemEntropy},
};

// Finding the database ----------------------------------------------------------------------------

/// The database that the configuration names.
pub fn configured(config: &Config) -> Address {
    match &config.database {
        Database::Sqlite => Address::Sqlite,
        Database::Postgres(url) | Database::MySql(url) => {
            Address::Url(Secret::new(url.expose().clone()))
        }
    }
}

/// Opens any address. Those that somebody entered in the dashboard go through the egress policy.
pub fn connector(config: &Config) -> Result<Connect, Fatal> {
    let egress = Egress::from_system()
        .map_err(|error| Fatal::caused("the name resolver cannot be set up", error))?;
    let file = config.data_dir.join(DATABASE_FILE);
    Ok(Arc::new(move |address| {
        let (egress, file) = (egress.clone(), file.clone());
        Box::pin(async move { open(address, &egress, &file).await })
    }))
}

async fn open(address: &Address, egress: &Egress, file: &Path) -> Result<Db, ConnectError> {
    let server = match address {
        Address::Sqlite => {
            let opened = Db::sqlite(file).await;
            return opened.map_err(|_| ConnectError::new("the database file cannot be opened"));
        }
        Address::Url(url) if url.expose().starts_with("mysql://") => {
            return Ok(Db::mysql(url.expose(), SERVER_CONNECTIONS).await?);
        }
        Address::Url(url) => {
            return Ok(Db::postgres(url.expose(), SERVER_CONNECTIONS).await?);
        }
        Address::Server(server) => server,
    };
    let refused =
        |error: mailculvert_providers::egress::EgressError| ConnectError::new(error.to_string());
    let mut egress = egress.clone();
    if server.allows_internal {
        let allowed = egress.allowing(&server.host, server.port);
        egress = allowed.map_err(refused)?;
    }
    let to = Destination {
        host: &server.host,
        port: server.port,
        internal_only: !server.encrypted,
    };
    let mut last = ConnectError::new("the database does not answer");
    for address in egress.check(to).await.map_err(refused)? {
        match Db::server(address, server, SERVER_CONNECTIONS).await {
            Ok(db) => return Ok(db),
            Err(error) => last = error,
        }
    }
    Err(last)
}

const AMBIGUOUS: &str = "refusing to start, because it is not clear which database is in use";

/// From the configured database to the one in use. `may_be_new` allows a database without an installation.
pub async fn find(config: &Config, db: Db, may_be_new: bool) -> Result<Located, Fatal> {
    let address = configured(config);
    let role = db.role().await;
    let role = role.map_err(|error| Fatal::caused("the database cannot be read", error))?;
    let is_founded = role
        .as_ref()
        .is_some_and(|role| role.installation.is_some());
    let keys = || Keyring::open(&config.key_dir, Default::default());
    if !is_founded {
        // An empty database next to the keys of an installation: a wrong address, a lost volume, or a
        // move whose old file was removed. Starting anew here would make two installations of one.
        return match keys() {
            Err(KeyringError::NoKeys) if may_be_new => Ok(Located {
                db,
                address,
                is_first: true,
            }),
            Err(KeyringError::NoKeys) => Err(Fatal::new(
                "there is no installation yet; start the gateway first",
            )),
            Err(error) => Err(explain(config, error)),
            Ok(_) => Err(Fatal::new(format!(
                "{AMBIGUOUS}: {address} holds no installation, but {} holds the keys of one. Name the \
                 database that belongs to these keys, or restore a backup into this one. To begin a new \
                 installation, use an empty key directory",
                config.key_dir.display()
            ))),
        };
    }
    if role.is_some_and(|role| role.role == Role::Active) {
        return Ok(Located {
            db,
            address,
            is_first: true,
        });
    }
    let keyring = keys().map_err(|error| explain(config, error))?;
    let found = locate(
        db,
        address,
        &keyring,
        &connector(config)?,
        SystemClock.now(),
    )
    .await;
    let found = found.map_err(|error| Fatal::caused(AMBIGUOUS, error))?;
    tracing::info!(event = "storage.followed", database = %found.address);
    Ok(found)
}

/// Brings the schema up to date. Whatever changes data has a backup first.
pub async fn migrate(config: &Config, db: &Db) -> Result<(), Fatal> {
    let failed = |error| match error {
        MigrateError::InUse => Fatal::new(format!(
            "another instance is using the database in {}; stop it first, or use PostgreSQL or MySQL to \
             run several",
            config.data_dir.display()
        )),
        MigrateError::Interrupted { .. } => Fatal::caused(
            "an earlier upgrade was interrupted; docs/storage.md tells the way out",
            error,
        ),
        error => Fatal::caused("the database cannot be brought up to date", error),
    };
    let now = SystemClock.now();
    let Upgrade::Needed { from, to } = db.upgrade().await.map_err(failed)? else {
        return db.migrate(now).await.map_err(failed);
    };
    if !matches!(db.dialect(), mailculvert_store::sql::Dialect::Sqlite) {
        if config.accept_migration != Some(to) {
            return Err(Fatal::new(format!(
                "this version changes the database from schema {from} to {to}. Make a backup, stop every \
                 instance, and start with accept_migration = {to}"
            )));
        }
        return db.migrate(now).await.map_err(failed);
    }
    let keyring = Keyring::open(&config.key_dir, Default::default());
    let keyring = Arc::new(keyring.map_err(|error| explain(config, error))?);
    let place = backup_place(config, at_start(config))?;
    let entropy = Arc::new(SystemEntropy);
    let backup = back_up_before_upgrade(db, Arc::clone(&keyring), entropy.clone(), &place, now);
    let backup = backup.await.map_err(|error| {
        Fatal::caused(
            "the backup before the upgrade failed, so nothing was changed",
            error,
        )
    })?;
    tracing::info!(
        event = "storage.backed_up_before_upgrade",
        file = backup.file(),
        from,
        to
    );
    db.migrate(now).await.map_err(failed)?;
    let store = mailculvert_store::Store::open(db.clone(), keyring, entropy).await;
    let noted = match store {
        Ok(store) => store.note_upgrade(backup).await,
        Err(error) => Err(error),
    };
    if let Err(error) = noted {
        tracing::warn!(event = "backup.not_recorded", %error);
    }
    Ok(())
}

pub fn new_id<T>(make: impl FnOnce(mailculvert_domain::time::Timestamp, [u8; 10]) -> T) -> T {
    let mut random = [0; 10];
    SystemEntropy.fill(&mut random);
    make(SystemClock.now(), random)
}

/// Bodies that are files in the data directory.
pub fn body_files(config: &Config) -> ReadBody {
    let directory: Arc<Path> = config.data_dir.join("spool").into();
    Arc::new(move |id| {
        let directory = Arc::clone(&directory);
        Box::pin(async move { mailculvert_spool::read_ciphertext(&directory, id).await })
    })
}

pub fn backup_place(config: &Config, settings: LiveSettings) -> Result<BackupPlace, Fatal> {
    let directory = config.backup_dir.clone();
    place_in(config, directory, settings)
}

/// For a command, which works before it knows what the dashboard says.
fn at_start(config: &Config) -> LiveSettings {
    config.startup.apply(Settings::default()).into()
}

fn place_in(
    config: &Config,
    directory: PathBuf,
    settings: LiveSettings,
) -> Result<BackupPlace, Fatal> {
    prepare_backups(&directory)?;
    let space = FreeSpace::new(&directory, settings).map_err(|error| {
        let advice =
            "the free space of the backup directory is not known; set disk_reserve_mb to 0";
        Fatal::caused(advice, error)
    })?;
    Ok(BackupPlace {
        directory,
        bodies: body_files(config),
        has_room: Arc::new(move || space.has_room()),
    })
}

fn prepare_backups(directory: &Path) -> Result<(), Fatal> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut private = fs::DirBuilder::new();
    let created = private.recursive(true).mode(0o700).create(directory);
    created.map_err(|error| {
        let text = format!(
            "the backup directory {} cannot be created",
            directory.display()
        );
        Fatal::caused(text, error)
    })
}

// Commands ----------------------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum StorageCommand {
    /// Show which database is in use.
    Status,
    /// Take back a move whose new database was never used. Stop the gateway first.
    Undo,
}

#[derive(Subcommand)]
pub enum BackupCommand {
    /// Write a backup now. Works while the gateway runs.
    Create {
        /// Instead of backup_dir. Retention does not touch files that a command wrote.
        #[arg(long)]
        directory: Option<PathBuf>,
    },
    /// Read a backup completely and check it. Changes nothing.
    Verify { file: PathBuf },
}

#[derive(Args)]
pub struct RestoreArguments {
    /// The backup. Its keys must be in key_dir: see `keys import`.
    file: PathBuf,
}

#[derive(Args)]
pub struct Passphrase {
    /// File with the passphrase on its first line. Without it, the passphrase is read from standard input.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// Show the versions of the master key and what needs them.
    List,
    /// Add a version without using it yet. Export the keys afterwards.
    Add,
    /// Seal new data under this version from now on.
    Activate { version: u32 },
    /// Wrap everything again under the active version. A running gateway does this by itself.
    Wrap,
    /// Destroy a master key that nothing needs any more. It still verifies audit entries.
    Retire { version: u32 },
    /// Write all keys into one file, encrypted with a passphrase. Keep it away from the backups.
    Export {
        file: PathBuf,
        #[command(flatten)]
        passphrase: Passphrase,
    },
    /// Fill an empty key directory from such a file.
    Import {
        file: PathBuf,
        #[command(flatten)]
        passphrase: Passphrase,
    },
}

/// The passphrase never is an argument, because every user of the machine can see those.
fn passphrase(from: &Passphrase) -> Result<Secret<String>, Fatal> {
    let mut text = String::new();
    let read = match &from.passphrase_file {
        Some(path) => fs::File::open(path).and_then(|mut file| file.read_to_string(&mut text)),
        None => {
            let _ = writeln!(
                io::stderr(),
                "Passphrase, on one line. It is shown while you type:"
            );
            io::stdin().read_line(&mut text)
        }
    };
    let text = Secret::new(text);
    read.map_err(|error| Fatal::caused("the passphrase cannot be read", error))?;
    let line = text.expose().lines().next().unwrap_or_default();
    Ok(Secret::new(line.to_owned()))
}

pub async fn storage(config: &Config, command: StorageCommand) -> Result<(), Fatal> {
    match command {
        StorageCommand::Status => {
            let storage = open_beside(config).await?;
            let text = if storage.is_configured {
                format!("In use: {}, as configured.", storage.address)
            } else {
                format!(
                    "In use: {}.\nThe configuration still names {}, which only points there. Name the new \
                     database in the configuration.",
                    storage.address,
                    configured(config)
                )
            };
            storage.db.close().await;
            print(&text)
        }
        StorageCommand::Undo => undo(config).await,
    }
}

async fn undo(config: &Config) -> Result<(), Fatal> {
    let connect = connector(config)?;
    let unreachable = |error| Fatal::caused("the database cannot be opened", error);
    let old = connect(&configured(config)).await.map_err(unreachable)?;
    let role = old.role().await;
    let role = role.map_err(|error| Fatal::caused("the database cannot be read", error))?;
    let role = role.filter(|role| role.role == Role::Retired);
    let role = role.ok_or_else(|| {
        Fatal::new(
            "the configured database was not replaced by a move, so there is nothing to undo",
        )
    })?;
    let keyring = Keyring::open(&config.key_dir, Default::default());
    let keyring = keyring.map_err(|error| explain(config, error))?;
    let peer = role.open_peer(&keyring);
    let peer = peer.map_err(|error| Fatal::caused("the database cannot be read", error))?;
    let new = connect(&peer).await.map_err(|error| {
        let text = format!(
            "{peer} cannot be opened, so nobody can tell whether it has taken mail. Nothing was changed"
        );
        Fatal::caused(text, error)
    })?;
    let undone = undo_switch(&old, &new, SystemClock.now()).await;
    if undone.map_err(|error| Fatal::caused("the switch was not taken back", error))? {
        print(&format!("Taken back. In use: {}.", configured(config)))
    } else {
        Err(Fatal::new(format!(
            "{peer} is in use already and may hold mail that this database does not. To go back, move the \
             installation back in the dashboard"
        )))
    }
}

pub async fn backup(config: &Config, command: BackupCommand) -> Result<(), Fatal> {
    match command {
        BackupCommand::Create { directory } => {
            let storage = open_beside(config).await?;
            let directory = directory.unwrap_or_else(|| config.backup_dir.clone());
            let place = place_in(config, directory, at_start(config))?;
            let id = new_id(BackupId::new);
            let now = SystemClock.now();
            let entry =
                AuditEntry::console(&SystemEntropy, now, "backup.create", id.to_string(), None);
            let made = storage.store.back_up(id, &place, &SystemClock, entry).await;
            storage.db.close().await;
            let (file, bytes) =
                made.map_err(|error| Fatal::caused("the backup was not made", error))?;
            print(&format!("{} ({bytes} bytes)", file.display()))
        }
        BackupCommand::Verify { file } => {
            let keyring = Keyring::open(&config.key_dir, Default::default());
            let keyring = keyring.map_err(|error| explain(config, error))?;
            let (manifest, totals) = verify_backup(&file, &keyring).await.map_err(refused)?;
            print(&format!(
                "The backup is complete.\nMade at: {}\nFrom: {}, version {}\nMessages: {}\nBodies: {}, and {} \
                 that the gateway did not have any more\nKey versions: {:?}",
                manifest.made_at(),
                manifest.database,
                manifest.program,
                totals.rows("messages"),
                totals.bodies,
                totals.bodies_missing,
                manifest.data_keys,
            ))
        }
    }
}

fn refused(error: ArchiveError) -> Fatal {
    let advice = match error {
        ArchiveError::KeyMissing(_) | ArchiveError::WrongKey(_) => {
            "the keys do not fit; import the export of the keys that belong to this backup"
        }
        _ => "the backup cannot be used",
    };
    Fatal::caused(advice, error)
}

pub async fn restore_backup(config: &Config, arguments: RestoreArguments) -> Result<(), Fatal> {
    prepare_directory(&config.data_dir)?;
    let keyring = Keyring::open(&config.key_dir, Default::default());
    let keyring = Arc::new(keyring.map_err(|error| match error {
        KeyringError::NoKeys => Fatal::new(format!(
            "{} holds no keys; run `mailculvert keys import` with the export of your keys first",
            config.key_dir.display()
        )),
        error => explain(config, error),
    })?);
    let address = configured(config);
    // The file is checked before the database is even created.
    verify_backup(&arguments.file, &keyring)
        .await
        .map_err(refused)?;
    let db = connector(config)?(&address).await;
    let db = db.map_err(|error| Fatal::caused("the database cannot be opened", error))?;
    let (id, now) = (new_id(InstallationId::new), SystemClock.now());
    let name = arguments.file.file_name().unwrap_or_default();
    let detail = json!({ "file": name.to_string_lossy() });
    let entry = AuditEntry::console(
        &SystemEntropy,
        now,
        "backup.restore",
        id.to_string(),
        Some(detail),
    );
    let entropy = Arc::new(SystemEntropy);
    let restored = restore(&arguments.file, &db, &keyring, entropy, id, now, entry).await;
    db.close().await;
    let restored = restored.map_err(|error| Fatal::caused("the backup was not restored", error))?;
    let undecided = restored.undecided;
    let mut text = format!(
        "Restored into {address}, as of {}: {} messages.\n\nNothing from the backup is sent by itself:\n\
         {:>8} messages were not finished. They may have been sent since. They are paused.\n\
         {:>8} messages were paused by an operator before the backup.\n\
         {:>8} messages have an unknown outcome.\n\
         Decide about the first ones in one place, under Backups in the dashboard.\n\n\
         What was used of each limit since the backup is not known. The same page can mark the current \
         windows as used.\n\
         Everybody has to sign in again. Credentials that were revoked after the backup work again: revoke \
         them once more.\n\
         Do not start the old installation again: it would send the same mail.",
        restored.manifest.made_at(),
        restored.totals.rows("messages"),
        undecided.paused,
        undecided.paused_before,
        undecided.held,
    );
    if !restored.audit_intact {
        text.push_str(
            "\nThe audit trail in the backup does not verify. It was restored as it was.",
        );
    }
    print(&text)
}

pub async fn keys(config: &Config, command: KeysCommand) -> Result<(), Fatal> {
    match command {
        KeysCommand::Export {
            file,
            passphrase: from,
        } => {
            let keyring = Keyring::open(&config.key_dir, Default::default());
            let keyring = keyring.map_err(|error| explain(config, error))?;
            let export = keyring.export(&passphrase(&from)?);
            let export =
                export.map_err(|error| Fatal::caused("the keys were not exported", error))?;
            let written = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&file)
                .and_then(|mut out| out.write_all(&export).and_then(|()| out.sync_all()));
            written.map_err(|error| Fatal::caused("the export cannot be written", error))?;
            print(&format!(
                "{}\nIt opens only with the passphrase. Keep both away from the backups.",
                file.display()
            ))
        }
        KeysCommand::Import {
            file,
            passphrase: from,
        } => {
            let export = fs::read(&file);
            let export =
                export.map_err(|error| Fatal::caused("the export cannot be read", error))?;
            let keyring = Keyring::import(&config.key_dir, &export, &passphrase(&from)?);
            let keyring =
                keyring.map_err(|error| Fatal::caused("the keys were not imported", error))?;
            print(&format!("Imported. Versions: {:?}", keyring.versions()))
        }
        command => change_keys(config, command).await,
    }
}

async fn change_keys(config: &Config, command: KeysCommand) -> Result<(), Fatal> {
    let Storage {
        db,
        store,
        keyring,
        is_configured,
        ..
    } = open_beside(config).await?;
    let instance = new_id(InstanceId::new);
    let rotation = Rotation::new(store, instance, is_configured, Arc::new(SystemClock));
    let keys = Keys::new(
        Arc::clone(&keyring),
        Arc::new(rotation.clone()),
        Arc::new(SystemEntropy),
    );
    let console = KeyOperator::Console(SystemClock.now());
    let failed = |error| Fatal::caused("the keys were not changed", error);
    let text = match command {
        KeysCommand::List => {
            let mut lines = Vec::new();
            let overview = keys.overview(&console).await;
            let overview =
                overview.map_err(|error| Fatal::caused("the database cannot be read", error))?;
            for version in overview.versions {
                let state = match version.state {
                    KeyState::Active => "active",
                    KeyState::Available => "available",
                    KeyState::Retired => "retired",
                };
                let values = rotation.references(version.version).await;
                let values =
                    values.map_err(|error| Fatal::caused("the database cannot be read", error))?;
                lines.push(format!(
                    "{:>4}  {state:<9}  {values} values, {} backup files",
                    version.version, version.backups
                ));
            }
            lines.join("\n")
        }
        KeysCommand::Add => {
            let version = keys.add(&console).await.map_err(failed)?;
            format!("Added version {version}. Export the keys, then activate it.")
        }
        KeysCommand::Activate { version } => {
            keys.activate(&console, version).await.map_err(failed)?;
            format!("Version {version} is active. A running gateway notices within 15 seconds.")
        }
        KeysCommand::Wrap => {
            let wrapped = rotation.wrap_all().await;
            wrapped.map_err(|error| Fatal::caused("the rotation was interrupted", error))?;
            let unreadable = rotation.counted().unreadable;
            format!("Everything is under the active version. {unreadable} values cannot be read.")
        }
        KeysCommand::Retire { version } => {
            keys.retire(&console, version).await.map_err(failed)?;
            format!(
                "Version {version} is retired. Older backups open only with an export of the keys that has it."
            )
        }
        KeysCommand::Export { .. } | KeysCommand::Import { .. } => String::new(),
    };
    db.close().await;
    print(&text)
}
