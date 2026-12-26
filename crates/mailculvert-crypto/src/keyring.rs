//! The versioned master keys and the directory that holds them.
//!
//! ```text
//! keys/            0700, shared lock while a process has the keyring open
//!   key-<version>  0600: magic 8 | version 4 | master key 32 | hash root 32 | check value 32
//!                  once retired: magic 8 | version 4 | audit key 32 | check value 32
//!   active         0600: the version that seals new data
//!   lock           taken exclusively while the directory changes
//!   tmp            a file being written
//! ```
//!
//! Every key file holds the same hash root. Address hashes and token verifiers derive from it, so they stay valid when
//! the master key changes: the verifiers could not be computed again, because the tokens are not stored.
//!
//! Audit entries cannot be sealed again either, so a retired version keeps its audit key. That key is derived one-way
//! from the master key and opens nothing.

use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

use aws_lc_rs::{constant_time::verify_slices_are_equal, hmac, rand};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::{CryptoError, Secret};

mod export;

const MAGIC: &[u8; 8] = b"mcvkey1\n";
const MASTER: usize = 12;
const ROOT: usize = 44;
const CHECK: usize = 76;
const FILE_LEN: usize = 108;

const RETIRED_MAGIC: &[u8; 8] = b"mcvaud1\n";
const AUDIT: usize = 12;
const RETIRED_CHECK: usize = 44;
const RETIRED_LEN: usize = 76;

const ACTIVE: &str = "active";
const LOCK: &str = "lock";
const TEMPORARY: &str = "tmp";

#[cfg(not(test))]
fn reached(_step: &str) {}
#[cfg(test)]
use crate::testing::reached;

#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    #[error("the key directory cannot be used")]
    Directory(#[source] io::Error),
    #[error("{} is a symbolic link", path.display())]
    Symlink { path: PathBuf },
    #[error("{} is open to other users (mode {mode:o})", path.display())]
    Permissions { path: PathBuf, mode: u32 },
    #[error("the key directory holds no key")]
    NoKeys,
    #[error("master key version {version} is missing")]
    KeyMissing { version: u32 },
    #[error("master key version {version} is retired: it only verifies audit entries")]
    KeyRetired { version: u32 },
    #[error("the key that verifies audit entries of version {version} is missing")]
    AuditKeyMissing { version: u32 },
    #[error("master key version {version} cannot be read")]
    KeyUnreadable {
        version: u32,
        #[source]
        source: io::Error,
    },
    #[error("the file of master key version {version} is damaged or belongs to another version")]
    KeyDamaged { version: u32 },
    #[error("master key version {version} comes from another installation")]
    ForeignKey { version: u32 },
    #[error("the file that names the active key version is missing or damaged")]
    ActiveUnknown,
    #[error("the key directory already holds keys")]
    KeysExist,
    #[error("another process changed the key directory; open it again")]
    Changed,
    #[error("master key version {version} is active")]
    KeyActive { version: u32 },
    /// Something sealed under it may not be committed yet, and no count can show that.
    #[error(
        "master key version {version} sealed data since this process started; restart, then retire it"
    )]
    KeyRecentlyUsed { version: u32 },
    #[error("another process has the keyring open and may still use the key")]
    OpenElsewhere,
    #[error("the database holds {rows} encrypted values, so a new keyring would lose them")]
    EncryptedDataExists { rows: u64 },
    #[error("{references} encrypted values still need master key version {version}")]
    KeyReferenced { version: u32, references: u64 },
    #[error("this is not an export of keys, or one that this version cannot read")]
    ExportMalformed,
    #[error("the passphrase is wrong, or the file is damaged")]
    ExportNotOpened,
    #[error("the passphrase needs at least {least} characters")]
    PassphraseTooShort { least: usize },
    #[error("the system random source failed")]
    Entropy,
}

/// Proof that the database holds no encrypted data, so that a first key cannot orphan any.
#[derive(Debug)]
pub struct NoEncryptedData(());

impl NoEncryptedData {
    /// `rows` is the number of encrypted values, keyed hashes and verifiers in the database.
    pub fn attest(rows: u64) -> Result<Self, KeyringError> {
        match rows {
            0 => Ok(Self(())),
            rows => Err(KeyringError::EncryptedDataExists { rows }),
        }
    }
}

/// The key versions the database refers to.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequiredVersions<'a> {
    /// Versions of bodies and encrypted columns. These need the master key.
    pub data: &'a [u32],
    /// Versions of audit entries. A retired version is enough for these.
    pub audit: &'a [u32],
}

impl RequiredVersions<'_> {
    fn check_present(&self, present: &[u32]) -> Result<(), KeyringError> {
        let missing = |required: &[u32]| required.iter().copied().find(|v| !present.contains(v));
        if let Some(version) = missing(self.data) {
            return Err(KeyringError::KeyMissing { version });
        }
        match missing(self.audit) {
            Some(version) => Err(KeyringError::AuditKeyMissing { version }),
            None => Ok(()),
        }
    }
}

/// Proof that no encrypted data needs a key version any more.
#[derive(Debug)]
pub struct KeyUnused(u32);

impl KeyUnused {
    /// `references` counts only encrypted data of that version: bodies and encrypted columns. Leave out audit entries;
    /// they stay verifiable after the version is retired. Backups are not covered.
    pub fn attest(version: u32, references: u64) -> Result<Self, KeyringError> {
        match references {
            0 => Ok(Self(version)),
            references => Err(KeyringError::KeyReferenced {
                version,
                references,
            }),
        }
    }
}

pub(crate) struct Key {
    pub(crate) version: u32,
    pub(crate) id: [u8; 4],
    pub(crate) cipher: XChaCha20Poly1305,
    pub(crate) context: hmac::Key,
    audit: Secret<[u8; 32]>,
    sealed: AtomicBool,
}

type RetiredFile = Secret<[u8; RETIRED_LEN]>;

enum Slot {
    Live(Arc<Key>),
    /// The content of its file.
    Retired(RetiredFile),
}

impl Slot {
    fn audit_key(&self) -> hmac::Key {
        let key = match self {
            Self::Live(key) => key.audit.expose().as_slice(),
            Self::Retired(file) => &file.expose()[AUDIT..RETIRED_CHECK],
        };
        hmac::Key::new(hmac::HMAC_SHA256, key)
    }
}

fn live(keys: &BTreeMap<u32, Slot>, version: u32) -> Result<&Arc<Key>, KeyringError> {
    match keys.get(&version) {
        Some(Slot::Live(key)) => Ok(key),
        Some(Slot::Retired(_)) => Err(KeyringError::KeyRetired { version }),
        None => Err(KeyringError::KeyMissing { version }),
    }
}

/// HKDF-Expand with SHA-256 (RFC 5869) for one 32-byte block.
fn derive(key: &[u8], label: &str) -> Secret<[u8; 32]> {
    let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    context.update(label.as_bytes());
    context.update(&[1]);
    let mut out = Secret::new([0; 32]);
    out.expose_mut().copy_from_slice(context.sign().as_ref());
    out
}

fn mac_key(key: &[u8], label: &str) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, derive(key, label).expose())
}

impl Key {
    fn new(version: u32, master: &[u8]) -> Self {
        let mut id = [0; 4];
        id.copy_from_slice(&derive(master, "mailculvert/v1/key-id").expose()[..4]);
        Self {
            version,
            id,
            cipher: XChaCha20Poly1305::new(
                derive(master, "mailculvert/v1/encrypt").expose().into(),
            ),
            context: mac_key(master, "mailculvert/v1/context"),
            audit: derive(master, "mailculvert/v1/audit"),
            sealed: AtomicBool::new(false),
        }
    }
}

struct Ring {
    keys: BTreeMap<u32, Slot>,
    active: Arc<Key>,
}

/// All master key versions. Share it in an `Arc`; a rotation takes effect at once for every holder.
pub struct Keyring {
    directory: PathBuf,
    /// Holds the shared lock for as long as the keyring is open.
    open: fs::File,
    ring: RwLock<Ring>,
    root: Secret<[u8; 32]>,
    pub(crate) address: hmac::Key,
    pub(crate) token: hmac::Key,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyring")
            .field("directory", &self.directory)
            .field("versions", &self.versions())
            .field("active", &self.active_version())
            .finish_non_exhaustive()
    }
}

fn key_name(version: u32) -> String {
    format!("key-{version}")
}

fn check_private(path: &Path, metadata: &fs::Metadata) -> Result<(), KeyringError> {
    if metadata.is_symlink() {
        return Err(KeyringError::Symlink {
            path: path.to_owned(),
        });
    }
    match metadata.mode() & 0o7777 {
        mode if mode & 0o077 == 0 => Ok(()),
        mode => Err(KeyringError::Permissions {
            path: path.to_owned(),
            mode,
        }),
    }
}

/// Opens the directory after checking it, and takes the shared lock.
fn open_directory(directory: &Path) -> Result<fs::File, KeyringError> {
    let metadata = fs::symlink_metadata(directory).map_err(KeyringError::Directory)?;
    check_private(directory, &metadata)?;
    let open = fs::File::open(directory).map_err(KeyringError::Directory)?;
    open.lock_shared().map_err(KeyringError::Directory)?;
    Ok(open)
}

/// Reads a small private file. The inner error is the caller's to name.
fn read_private(path: &Path, buffer: &mut [u8]) -> Result<io::Result<usize>, KeyringError> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return Ok(Err(error)),
    };
    check_private(path, &before)?;
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) => return Ok(Err(error)),
    };
    // Someone may have swapped the file for a link between the check and the open.
    match file.metadata() {
        Ok(opened) if (opened.dev(), opened.ino()) == (before.dev(), before.ino()) => {}
        Ok(_) => return Err(KeyringError::Changed),
        Err(error) => return Ok(Err(error)),
    }
    let mut len = 0;
    while len < buffer.len() {
        match file.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Ok(Err(error)),
        }
    }
    Ok(Ok(len))
}

fn check_value(file: &[u8]) -> hmac::Tag {
    let mut context =
        hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, &file[MASTER..CHECK]));
    context.update(b"mailculvert/v1/key-file");
    context.update(&file[..MASTER]);
    context.sign()
}

/// The check value also covers the hash root, which every other file holds, so a file from another installation fails.
fn retired_file(version: u32, audit: &[u8], root: &Secret<[u8; 32]>) -> RetiredFile {
    let mut file = Secret::new([0; RETIRED_LEN]);
    let bytes = file.expose_mut();
    bytes[..8].copy_from_slice(RETIRED_MAGIC);
    bytes[8..AUDIT].copy_from_slice(&version.to_be_bytes());
    bytes[AUDIT..RETIRED_CHECK].copy_from_slice(audit);
    let mut key = Secret::new([0; 64]);
    key.expose_mut()[..32].copy_from_slice(audit);
    key.expose_mut()[32..].copy_from_slice(root.expose());
    let mut context =
        hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key.expose().as_slice()));
    context.update(b"mailculvert/v1/retired-key-file");
    context.update(&bytes[..AUDIT]);
    bytes[RETIRED_CHECK..].copy_from_slice(context.sign().as_ref());
    file
}

enum KeyFile {
    /// The key and the hash root its file carries.
    Live(Key, Secret<[u8; 32]>),
    /// Not checked yet: that takes the hash root from another file.
    Retired(RetiredFile),
}

fn load(directory: &Path, version: u32) -> Result<KeyFile, KeyringError> {
    let mut file = Secret::new([0; FILE_LEN + 1]);
    let len =
        read_private(&directory.join(key_name(version)), file.expose_mut())?.map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                KeyringError::KeyMissing { version }
            } else {
                KeyringError::KeyUnreadable { version, source }
            }
        })?;
    let file = &file.expose()[..len];
    if len == RETIRED_LEN && file[..8] == *RETIRED_MAGIC {
        let mut retired = Secret::new([0; RETIRED_LEN]);
        retired.expose_mut().copy_from_slice(file);
        return Ok(KeyFile::Retired(retired));
    }
    if len != FILE_LEN
        || file[..8] != *MAGIC
        || file[8..MASTER] != version.to_be_bytes()
        || verify_slices_are_equal(check_value(file).as_ref(), &file[CHECK..]).is_err()
    {
        return Err(KeyringError::KeyDamaged { version });
    }
    let mut root = Secret::new([0; 32]);
    root.expose_mut().copy_from_slice(&file[ROOT..CHECK]);
    Ok(KeyFile::Live(Key::new(version, &file[MASTER..ROOT]), root))
}

fn load_active(directory: &Path) -> Result<u32, KeyringError> {
    let mut text = [0; 16];
    let len = read_private(&directory.join(ACTIVE), &mut text)?
        .map_err(|_| KeyringError::ActiveUnknown)?;
    std::str::from_utf8(&text[..len])
        .ok()
        .and_then(|text| text.strip_suffix('\n')?.parse().ok())
        .ok_or(KeyringError::ActiveUnknown)
}

fn versions_on_disk(directory: &Path) -> Result<Vec<u32>, KeyringError> {
    let mut versions = Vec::new();
    for entry in fs::read_dir(directory).map_err(KeyringError::Directory)? {
        let name = entry.map_err(KeyringError::Directory)?.file_name();
        let version = name
            .to_str()
            .and_then(|name| name.strip_prefix("key-")?.parse().ok());
        versions.extend(version.filter(|version| *name == *key_name(*version)));
    }
    versions.sort_unstable();
    Ok(versions)
}

/// Held while the directory changes. Waits for another process that is changing it.
fn lock_changes(directory: &Path) -> Result<fs::File, KeyringError> {
    let path = directory.join(LOCK);
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .and_then(|file| file.lock().map(|()| file))
        .map_err(KeyringError::Directory)?;
    Ok(lock)
}

/// Replaces `name` so that it holds either the old or the new content after a crash. Needs the change lock.
fn persist(directory: &Path, name: &str, content: &[u8]) -> Result<(), KeyringError> {
    let temporary = directory.join(TEMPORARY);
    let write = || {
        match fs::remove_file(&temporary) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let (first, second) = content.split_at(content.len() / 2);
        file.write_all(first)?;
        reached(&format!("{name} half written"));
        file.write_all(second)?;
        reached(&format!("{name} written"));
        file.sync_all()?;
        reached(&format!("{name} synced"));
        fs::rename(&temporary, directory.join(name))?;
        reached(&format!("{name} renamed"));
        sync_directory(directory)?;
        reached(&format!("{name} durable"));
        Ok(())
    };
    write().map_err(|error| {
        let _ = fs::remove_file(&temporary);
        KeyringError::Directory(error)
    })
}

fn sync_directory(directory: &Path) -> io::Result<()> {
    fs::File::open(directory)?.sync_all()
}

/// Creates the directory if needed, durably, and opens it.
fn prepare_directory(directory: &Path) -> Result<fs::File, KeyringError> {
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {
            let parent = directory
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty());
            sync_directory(parent.unwrap_or(Path::new("."))).map_err(KeyringError::Directory)?;
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(KeyringError::Directory(error)),
    }
    open_directory(directory)
}

/// Writes a new random master key together with the hash root.
fn persist_key(
    directory: &Path,
    version: u32,
    root: Option<&Secret<[u8; 32]>>,
) -> Result<(), KeyringError> {
    let mut file = Secret::new([0; FILE_LEN]);
    let bytes = file.expose_mut();
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..MASTER].copy_from_slice(&version.to_be_bytes());
    rand::fill(&mut bytes[MASTER..CHECK]).map_err(|_| KeyringError::Entropy)?;
    if let Some(root) = root {
        bytes[ROOT..CHECK].copy_from_slice(root.expose());
    }
    let check = check_value(bytes);
    bytes[CHECK..].copy_from_slice(check.as_ref());
    persist(directory, &key_name(version), bytes)
}

impl Keyring {
    /// Creates the key directory, if needed, and its first key.
    pub fn create(directory: &Path, _proof: NoEncryptedData) -> Result<Self, KeyringError> {
        let open = prepare_directory(directory)?;
        let changing = lock_changes(directory)?;
        if !versions_on_disk(directory)?.is_empty() {
            return Err(KeyringError::KeysExist);
        }
        // In this order a crash in between leaves no key file, and creating can start over.
        persist(directory, ACTIVE, b"1\n")?;
        persist_key(directory, 1, None)?;
        drop(changing);
        Self::load(directory, open, RequiredVersions::default())
    }

    /// Opens an existing keyring. A required version that is missing, or that is retired although data needs it, is an
    /// error that names it. This never creates a key.
    pub fn open(directory: &Path, required: RequiredVersions<'_>) -> Result<Self, KeyringError> {
        let open = match open_directory(directory) {
            Err(KeyringError::Directory(error)) if error.kind() == io::ErrorKind::NotFound => {
                required.check_present(&[])?;
                return Err(KeyringError::NoKeys);
            }
            other => other?,
        };
        Self::load(directory, open, required)
    }

    fn load(
        directory: &Path,
        open: fs::File,
        required: RequiredVersions<'_>,
    ) -> Result<Self, KeyringError> {
        let versions = versions_on_disk(directory)?;
        required.check_present(&versions)?;
        if versions.is_empty() {
            return Err(KeyringError::NoKeys);
        }
        let mut keys = BTreeMap::new();
        let mut shared: Option<Secret<[u8; 32]>> = None;
        for version in versions {
            let (key, root) = match load(directory, version)? {
                KeyFile::Live(key, root) => (key, root),
                KeyFile::Retired(file) => {
                    keys.insert(version, Slot::Retired(file));
                    continue;
                }
            };
            match &shared {
                None => shared = Some(root),
                Some(first) if first.expose() == root.expose() => {}
                Some(_) => return Err(KeyringError::ForeignKey { version }),
            }
            keys.insert(version, Slot::Live(Arc::new(key)));
        }
        for &version in required.data {
            live(&keys, version)?;
        }
        let active = live(&keys, load_active(directory)?)?.clone();
        let root = shared.ok_or(KeyringError::NoKeys)?;
        for (&version, slot) in &keys {
            if let Slot::Retired(file) = slot {
                let file = file.expose();
                let expected = retired_file(version, &file[AUDIT..RETIRED_CHECK], &root);
                verify_slices_are_equal(expected.expose(), file)
                    .map_err(|_| KeyringError::KeyDamaged { version })?;
            }
        }
        Ok(Self {
            directory: directory.to_owned(),
            open,
            ring: RwLock::new(Ring { keys, active }),
            address: mac_key(root.expose(), "mailculvert/v1/address"),
            token: mac_key(root.expose(), "mailculvert/v1/token"),
            root,
        })
    }

    /// The versions that can open data. Retired ones are left out.
    pub fn versions(&self) -> Vec<u32> {
        let ring = self.read();
        let live = ring
            .keys
            .iter()
            .filter(|(_, slot)| matches!(slot, Slot::Live(_)));
        live.map(|(version, _)| *version).collect()
    }

    /// The versions that verify audit entries.
    pub fn versions_with_retired(&self) -> Vec<u32> {
        self.read().keys.keys().copied().collect()
    }

    pub fn active_version(&self) -> u32 {
        self.read().active.version
    }

    /// Adds the next version without using it yet, so that it can be backed up or copied to other instances first.
    pub fn add_version(&self) -> Result<u32, KeyringError> {
        let _changing = self.begin_change()?;
        let last = self.versions_with_retired().last().copied();
        let version = last.map_or(1, |last| last + 1);
        persist_key(&self.directory, version, Some(&self.root))?;
        let KeyFile::Live(key, _) = load(&self.directory, version)? else {
            return Err(KeyringError::KeyDamaged { version });
        };
        self.write().keys.insert(version, Slot::Live(Arc::new(key)));
        Ok(version)
    }

    /// Takes over what another process changed in the directory: new versions and another active one. True when there
    /// was something. The sealing that is under way ends under the version it began with.
    pub fn refresh(&self) -> Result<bool, KeyringError> {
        if self.begin_change().is_ok() {
            return Ok(false);
        }
        let _changing = lock_changes(&self.directory)?;
        let known = self.versions_with_retired();
        for version in versions_on_disk(&self.directory)? {
            if known.contains(&version) {
                continue;
            }
            let KeyFile::Live(key, root) = load(&self.directory, version)? else {
                return Err(KeyringError::Changed);
            };
            if root.expose() != self.root.expose() {
                return Err(KeyringError::ForeignKey { version });
            }
            self.write().keys.insert(version, Slot::Live(Arc::new(key)));
        }
        let active = live(&self.read().keys, load_active(&self.directory)?)?.clone();
        self.write().active = active;
        Ok(true)
    }

    /// The live versions that this process sealed data under since it started.
    pub fn sealed_versions(&self) -> Vec<u32> {
        let ring = self.read();
        let live = ring.keys.values().filter_map(|slot| match slot {
            Slot::Live(key) if key.sealed.load(Ordering::Relaxed) => Some(key.version),
            _ => None,
        });
        live.collect()
    }

    /// Seals new data under `version` from now on. Older data stays readable.
    pub fn activate(&self, version: u32) -> Result<(), KeyringError> {
        let _changing = self.begin_change()?;
        let key = live(&self.read().keys, version)?.clone();
        persist(&self.directory, ACTIVE, format!("{version}\n").as_bytes())?;
        self.write().active = key;
        Ok(())
    }

    /// Replaces a master key by its audit key, for good: the version still verifies audit entries and opens no data.
    /// Refused while the version is active, while another process has the keyring open, and when this process sealed
    /// data under it: that data may be on its way into the database.
    pub fn retire(&self, KeyUnused(version): KeyUnused) -> Result<(), KeyringError> {
        let _changing = self.begin_change()?;
        let file = {
            let ring = self.read();
            let key = live(&ring.keys, version)?;
            if ring.active.version == version {
                return Err(KeyringError::KeyActive { version });
            }
            if key.sealed.load(Ordering::Relaxed) {
                return Err(KeyringError::KeyRecentlyUsed { version });
            }
            retired_file(version, key.audit.expose(), &self.root)
        };
        self.open.unlock().map_err(KeyringError::Directory)?;
        let replaced = match self.open.try_lock() {
            Ok(()) => persist(&self.directory, &key_name(version), file.expose()),
            Err(fs::TryLockError::WouldBlock) => Err(KeyringError::OpenElsewhere),
            Err(fs::TryLockError::Error(error)) => Err(KeyringError::Directory(error)),
        };
        if replaced.is_ok() {
            self.write().keys.insert(version, Slot::Retired(file));
        }
        self.open
            .unlock()
            .and_then(|()| self.open.lock_shared())
            .map_err(KeyringError::Directory)?;
        replaced
    }

    /// Takes the change lock and refuses to go on from an outdated view.
    fn begin_change(&self) -> Result<fs::File, KeyringError> {
        let changing = lock_changes(&self.directory)?;
        let current = versions_on_disk(&self.directory)? == self.versions_with_retired()
            && load_active(&self.directory)? == self.active_version();
        if current {
            Ok(changing)
        } else {
            Err(KeyringError::Changed)
        }
    }

    pub(crate) fn key(&self, version: u32) -> Result<Arc<Key>, CryptoError> {
        match self.read().keys.get(&version) {
            Some(Slot::Live(key)) => Ok(key.clone()),
            Some(Slot::Retired(_)) => Err(CryptoError::KeyRetired { version }),
            None => Err(CryptoError::KeyMissing { version }),
        }
    }

    /// Also works for a retired version.
    pub(crate) fn audit_key(&self, version: u32) -> Result<hmac::Key, CryptoError> {
        let ring = self.read();
        let slot = ring.keys.get(&version);
        slot.map(Slot::audit_key)
            .ok_or(CryptoError::KeyMissing { version })
    }

    /// Does not count as sealing: a retired version keeps its audit key.
    pub(crate) fn active_audit_key(&self) -> (u32, hmac::Key) {
        let active = self.read().active.clone();
        (active.version, Slot::Live(active).audit_key())
    }

    /// The key for sealing. Marks it as used while the ring is locked, so that `retire` cannot miss it.
    pub(crate) fn active_key(&self) -> Arc<Key> {
        let ring = self.read();
        ring.active.sealed.store(true, Ordering::Relaxed);
        ring.active.clone()
    }

    // The ring is only ever replaced by single assignments, so a poisoned lock still guards a whole ring.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Ring> {
        self.ring.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Ring> {
        self.ring.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::{
        FieldContext, Tenant,
        testing::{TestDir, child_directory, hex, keyring, kill_at, needs},
    };

    const PLACE: FieldContext<'static> = FieldContext {
        table: "accounts",
        column: "secret_enc",
        row: &"acc_1",
        tenant: Tenant::Instance,
    };

    const FROZEN_CHECK: &str = "7fe3bce524b19f0b5f875be368266a3e51415f5a21a11123f9a4adc92e81b0ec";
    const FROZEN_ADDRESS: &str = "9f6eb77f40f4dc6cf7e509e4448ff5366dd227a8073f807b6c9f8b511f76215c";
    const FROZEN_TOKEN: &str = "cfe9391969a978cb731bd5b468266a471dd62a14070f5911a707366433ce0971";
    const FROZEN_AUDIT: &str = "ed23d178a3e8e9e34df6e201a5a2ca7ccfc3ebd996f1d9d6d5426f7f370cf811";
    const FROZEN_FIELD: &str = "010000000193d32c3267026892333333333333333333333333333333333333333333333333\
        b019de7a0f12c9ca3814bed6ccd0c44c46ad8c32855a";

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `mcvaud1`, version 2, the audit key of master key 33..33, and the check value under hash root 22..22.
    const FROZEN_RETIRED: &str = "6d6376617564310a000000026bf745402b6e9f01dc238b8713a28945ef49850d909d71e4\
        3d4f9e2ec1636f2b9f7560cda8132805683e6fd971cc68c4d9b4aafa96f8562c8e47cbbdeecd327b";
    const FROZEN_RETIRED_AUDIT: &str =
        "10bb476c83d0e0ffdf3e2ea0952797d86e0c68a1c1c0408d27949113b23a09f3";

    fn unused(version: u32) -> KeyUnused {
        KeyUnused::attest(version, 0).unwrap()
    }

    fn required<'a>(data: &'a [u32], audit: &'a [u32]) -> RequiredVersions<'a> {
        RequiredVersions { data, audit }
    }

    fn proof() -> NoEncryptedData {
        NoEncryptedData::attest(0).unwrap()
    }

    /// RFC 5869, appendix A.1: the pseudorandom key and the first block of the output.
    #[test]
    fn derivation_matches_the_published_vector() {
        let prk = hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let info: String = (0xf0..=0xf9_u8).map(char::from).collect();
        // The info of the vector is not UTF-8, so this repeats `derive` with bytes.
        let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, &prk));
        context.update(&info.chars().map(|c| c as u8).collect::<Vec<_>>());
        context.update(&[1]);
        assert_eq!(
            context.sign().as_ref(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf")
        );
        // And ties `derive` to the library's own HKDF.
        let mut okm = [0; 32];
        aws_lc_rs::hkdf::Prk::new_less_safe(aws_lc_rs::hkdf::HKDF_SHA256, &prk)
            .expand(&[b"label"], aws_lc_rs::hkdf::HKDF_SHA256)
            .unwrap()
            .fill(&mut okm)
            .unwrap();
        assert_eq!(derive(&prk, "label").expose(), &okm);
    }

    #[test]
    fn creates_private_files_and_opens_them_again() {
        let dir = TestDir::new("ring-create");
        let sealed = keyring(&dir).seal_field(&PLACE, b"value").unwrap();
        assert_eq!(mode(&dir.keys()), 0o700);
        for name in ["key-1", "active", "lock"] {
            assert_eq!(mode(&dir.keys().join(name)), 0o600, "{name}");
        }
        assert!(!dir.keys().join("tmp").exists());
        let ring = Keyring::open(&dir.keys(), needs(&[1])).unwrap();
        assert_eq!(ring.open_field(&PLACE, &sealed).unwrap().expose(), b"value");
    }

    /// Installed keyrings and stored values must stay readable: the key file, every derivation and the envelope are fixed.
    /// A separate Python program computed the expected values from the formats described in this crate.
    #[test]
    fn the_stored_formats_are_frozen() {
        let dir = TestDir::new("ring-frozen");
        drop(keyring(&dir));
        let mut file = [
            MAGIC.as_slice(),
            &1_u32.to_be_bytes(),
            &[0x11; 32],
            &[0x22; 32],
        ]
        .concat();
        file.extend_from_slice(&hex(FROZEN_CHECK));
        fs::write(dir.keys().join("key-1"), file).unwrap();
        fs::write(dir.keys().join("key-2"), hex(FROZEN_RETIRED)).unwrap();
        chmod(&dir.keys().join("key-2"), 0o600);
        let ring = Keyring::open(&dir.keys(), needs(&[])).unwrap();
        assert_eq!(
            ring.open_field(&PLACE, &hex(FROZEN_FIELD))
                .unwrap()
                .expose(),
            b"frozen"
        );
        let address = "ann@example.com".parse().unwrap();
        let hash = ring.address_hash(crate::testing::workspace(1), &address);
        assert_eq!(hash.as_slice(), hex(FROZEN_ADDRESS));
        let token = "mc_api_0123456789abcdef_0123456789abcdefghjkmnpqrstvwxyz";
        assert!(ring.verify_token(
            &crate::ParsedToken::parse(token).unwrap(),
            &hex(FROZEN_TOKEN)
        ));
        for (key_version, mac) in [(1, FROZEN_AUDIT), (2, FROZEN_RETIRED_AUDIT)] {
            let audit = crate::AuditMac {
                key_version,
                mac: hex(mac).try_into().unwrap(),
            };
            let fields: [Option<&[u8]>; 2] = [Some(b"login"), None];
            assert_eq!(ring.verify_audit_mac(&[0; 32], &fields, &audit), Ok(()));
        }
    }

    #[test]
    fn creating_needs_an_empty_database_and_an_empty_directory() {
        assert!(matches!(
            NoEncryptedData::attest(3),
            Err(KeyringError::EncryptedDataExists { rows: 3 })
        ));
        let dir = TestDir::new("ring-create-twice");
        drop(keyring(&dir));
        let before = fs::read(dir.keys().join("key-1")).unwrap();
        assert!(matches!(
            Keyring::create(&dir.keys(), proof()),
            Err(KeyringError::KeysExist)
        ));
        assert_eq!(fs::read(dir.keys().join("key-1")).unwrap(), before);
    }

    #[test]
    fn a_missing_key_is_named_and_never_replaced() {
        let dir = TestDir::new("ring-missing");
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[])),
            Err(KeyringError::NoKeys)
        ));
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[4])),
            Err(KeyringError::KeyMissing { version: 4 })
        ));
        assert!(!dir.keys().exists());

        drop(keyring(&dir));
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[1, 2])),
            Err(KeyringError::KeyMissing { version: 2 })
        ));
        fs::remove_file(dir.keys().join("key-1")).unwrap();
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[1])),
            Err(KeyringError::KeyMissing { version: 1 })
        ));
        assert!(!dir.keys().join("key-1").exists());
    }

    #[test]
    fn an_unreadable_key_is_named() {
        let dir = TestDir::new("ring-unreadable");
        drop(keyring(&dir));
        let path = dir.keys().join("key-1");
        fs::remove_file(&path).unwrap();
        // Reading a directory fails for every user, also for root.
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[1])),
            Err(KeyringError::KeyUnreadable { version: 1, .. })
        ));
    }

    #[test]
    fn detects_every_damaged_byte_and_every_cut() {
        let dir = TestDir::new("ring-damage");
        drop(keyring(&dir));
        let path = dir.keys().join("key-1");
        let good = fs::read(&path).unwrap();
        for index in 0..good.len() {
            let mut bad = good.clone();
            bad[index] ^= 0x10;
            fs::write(&path, &bad).unwrap();
            assert!(
                matches!(
                    Keyring::open(&dir.keys(), needs(&[])),
                    Err(KeyringError::KeyDamaged { version: 1 })
                ),
                "{index}"
            );
        }
        for bad in [
            &good[..good.len() - 1],
            &[],
            &[good.as_slice(), &[0]].concat(),
        ] {
            fs::write(&path, bad).unwrap();
            assert!(matches!(
                Keyring::open(&dir.keys(), needs(&[])),
                Err(KeyringError::KeyDamaged { version: 1 })
            ));
        }
        // A sound key under the name of another version.
        fs::write(&path, &good).unwrap();
        fs::copy(&path, dir.keys().join("key-2")).unwrap();
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[])),
            Err(KeyringError::KeyDamaged { version: 2 })
        ));
    }

    #[test]
    fn refuses_a_key_from_another_installation() {
        let (dir, other) = (
            TestDir::new("ring-foreign"),
            TestDir::new("ring-foreign-other"),
        );
        drop(keyring(&dir));
        keyring(&other).add_version().unwrap();
        fs::copy(other.keys().join("key-2"), dir.keys().join("key-2")).unwrap();
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[])),
            Err(KeyringError::ForeignKey { version: 2 })
        ));
    }

    #[test]
    fn refuses_unsafe_permissions_and_links() {
        let dir = TestDir::new("ring-unsafe");
        drop(keyring(&dir));
        let (keys, key) = (dir.keys(), dir.keys().join("key-1"));
        for (path, bad, good) in [
            (&keys, 0o750, 0o700),
            (&key, 0o640, 0o600),
            (&keys.join("active"), 0o604, 0o600),
        ] {
            chmod(path, bad);
            let error = Keyring::open(&keys, needs(&[])).unwrap_err();
            assert!(
                matches!(&error, KeyringError::Permissions { path: p, mode } if p == path && *mode == bad),
                "{error}"
            );
            chmod(path, good);
        }
        let moved = dir.path().join("moved");
        fs::rename(&key, &moved).unwrap();
        symlink(&moved, &key).unwrap();
        assert!(
            matches!(Keyring::open(&keys, needs(&[])), Err(KeyringError::Symlink { path }) if path == key)
        );

        let link = dir.path().join("link");
        symlink(&keys, &link).unwrap();
        assert!(
            matches!(Keyring::open(&link, needs(&[])), Err(KeyringError::Symlink { path }) if path == link)
        );
        // An existing directory that others can read is not made private behind the operator's back.
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        chmod(&open, 0o755);
        assert!(matches!(
            Keyring::create(&open, proof()),
            Err(KeyringError::Permissions { mode: 0o755, .. })
        ));
    }

    #[test]
    fn a_running_process_takes_over_the_versions_of_another() {
        let dir = TestDir::new("ring-refresh");
        let first = keyring(&dir);
        let second = Keyring::open(&dir.keys(), needs(&[1])).unwrap();
        assert!(!second.refresh().unwrap());
        first.add_version().unwrap();
        assert!(second.refresh().unwrap());
        assert_eq!(
            (second.versions(), second.active_version()),
            (vec![1, 2], 1)
        );
        first.activate(2).unwrap();
        let sealed = first.seal_field(&PLACE, b"new").unwrap();
        assert_eq!(second.open_field(&PLACE, &sealed).unwrap().expose(), b"new");
        assert!(second.refresh().unwrap());
        assert_eq!(second.active_version(), 2);
        assert_eq!(first.sealed_versions(), [2]);
        assert!(second.sealed_versions().is_empty());
        assert!(!second.refresh().unwrap());
    }

    #[test]
    fn a_damaged_active_marker_is_not_guessed() {
        let dir = TestDir::new("ring-active");
        drop(keyring(&dir));
        for bad in ["", "1", "one\n", "1\n1\n"] {
            fs::write(dir.keys().join("active"), bad).unwrap();
            assert!(
                matches!(
                    Keyring::open(&dir.keys(), needs(&[])),
                    Err(KeyringError::ActiveUnknown)
                ),
                "{bad:?}"
            );
        }
        fs::write(dir.keys().join("active"), "7\n").unwrap();
        assert!(matches!(
            Keyring::open(&dir.keys(), needs(&[])),
            Err(KeyringError::KeyMissing { version: 7 })
        ));
    }

    #[test]
    fn rotation_keeps_old_data_readable_until_the_old_key_is_retired() {
        let dir = TestDir::new("ring-rotate");
        let ring = keyring(&dir);
        let old = ring.seal_field(&PLACE, b"value").unwrap();
        assert_eq!(ring.add_version().unwrap(), 2);
        assert_eq!(ring.active_version(), 1);
        assert_eq!(ring.rewrap_field(&PLACE, &old).unwrap(), None);
        ring.activate(2).unwrap();
        assert_eq!(ring.open_field(&PLACE, &old).unwrap().expose(), b"value");
        let new = ring.rewrap_field(&PLACE, &old).unwrap().unwrap();
        assert_eq!(crate::key_version_of(&new), Ok(2));

        assert!(matches!(
            KeyUnused::attest(1, 5),
            Err(KeyringError::KeyReferenced {
                version: 1,
                references: 5
            })
        ));
        assert!(matches!(
            ring.retire(unused(2)),
            Err(KeyringError::KeyActive { version: 2 })
        ));
        assert!(matches!(
            ring.retire(unused(1)),
            Err(KeyringError::KeyRecentlyUsed { version: 1 })
        ));
        drop(ring);

        let ring = Keyring::open(&dir.keys(), needs(&[2])).unwrap();
        let other_process = Keyring::open(&dir.keys(), needs(&[2])).unwrap();
        assert!(matches!(
            ring.retire(unused(1)),
            Err(KeyringError::OpenElsewhere)
        ));
        assert_eq!(ring.open_field(&PLACE, &old).unwrap().expose(), b"value");
        drop(other_process);
        ring.retire(unused(1)).unwrap();
        assert_eq!(
            ring.open_field(&PLACE, &old).unwrap_err(),
            CryptoError::KeyRetired { version: 1 }
        );
        assert_eq!(ring.open_field(&PLACE, &new).unwrap().expose(), b"value");
        // The shared lock is back, so nobody else can retire a key under this process.
        let other_process = Keyring::open(&dir.keys(), needs(&[])).unwrap();
        other_process.add_version().unwrap();
        assert!(matches!(
            other_process.retire(unused(3)),
            Err(KeyringError::OpenElsewhere)
        ));
    }

    /// A keyring with version 1 retired, a value and a body key sealed under it, and an audit entry of it.
    fn with_retired_version(dir: &TestDir) -> (Keyring, Vec<u8>, Vec<u8>, crate::AuditMac) {
        let ring = keyring(dir);
        let sealed = ring.seal_field(&PLACE, b"value").unwrap();
        let body_key = ring.body_sealer(&body()).unwrap().finish().unwrap().1;
        let audit = ring.audit_mac(&[0; 32], &[Some(b"login")]);
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        drop(ring);
        let ring = Keyring::open(&dir.keys(), needs(&[])).unwrap();
        ring.retire(unused(1)).unwrap();
        (ring, sealed, body_key.wrapped_key, audit)
    }

    fn body() -> crate::BodyContext {
        let start = mailculvert_domain::time::Timestamp::from_micros(0);
        crate::BodyContext {
            payload: mailculvert_domain::id::PayloadId::new(start, [1; 10]),
            workspace: crate::testing::workspace(1),
            project: crate::testing::project(1),
        }
    }

    #[test]
    fn a_retired_version_verifies_audit_entries_and_nothing_else() {
        let dir = TestDir::new("ring-retired");
        let (ring, sealed, body_key, audit) = with_retired_version(&dir);
        let check = |ring: &Keyring| {
            let retired = CryptoError::KeyRetired { version: 1 };
            assert_eq!(
                ring.verify_audit_mac(&[0; 32], &[Some(b"login")], &audit),
                Ok(())
            );
            assert_eq!(
                ring.verify_audit_mac(&[0; 32], &[Some(b"logout")], &audit),
                Err(CryptoError::AuditMismatch)
            );
            assert_eq!(ring.open_field(&PLACE, &sealed).unwrap_err(), retired);
            assert_eq!(ring.rewrap_field(&PLACE, &sealed).unwrap_err(), retired);
            assert_eq!(
                ring.body_opener(&body(), &body_key, 1, 0).err(),
                Some(retired)
            );
            assert_eq!(
                ring.rewrap_body_key(&body(), &body_key).unwrap_err(),
                retired
            );
            // Sealing under it would first have to make it active.
            assert!(matches!(
                ring.activate(1),
                Err(KeyringError::KeyRetired { version: 1 })
            ));
            assert!(matches!(
                ring.retire(unused(1)),
                Err(KeyringError::KeyRetired { version: 1 })
            ));
            assert_eq!((ring.versions(), ring.active_version()), (vec![2], 2));
        };
        check(&ring);
        drop(ring);
        let ring = Keyring::open(&dir.keys(), required(&[2], &[1, 2])).unwrap();
        check(&ring);
        // Its number is not given out again.
        assert_eq!(ring.add_version().unwrap(), 3);
    }

    #[test]
    fn names_versions_needed_for_data_and_for_audit_separately() {
        let dir = TestDir::new("ring-required");
        drop(with_retired_version(&dir));
        let open = |data, audit| Keyring::open(&dir.keys(), required(data, audit)).err();
        assert!(open(&[2], &[1]).is_none());
        assert!(matches!(
            open(&[1, 2], &[1]),
            Some(KeyringError::KeyRetired { version: 1 })
        ));
        assert!(matches!(
            open(&[2], &[1, 3]),
            Some(KeyringError::AuditKeyMissing { version: 3 })
        ));
        assert!(matches!(
            open(&[3], &[3]),
            Some(KeyringError::KeyMissing { version: 3 })
        ));
        let nowhere = dir.path().join("nowhere");
        assert!(matches!(
            Keyring::open(&nowhere, required(&[], &[1])),
            Err(KeyringError::AuditKeyMissing { version: 1 })
        ));
        fs::write(dir.keys().join("active"), "1\n").unwrap();
        assert!(matches!(
            open(&[], &[]),
            Some(KeyringError::KeyRetired { version: 1 })
        ));
    }

    #[test]
    fn retiring_removes_the_master_key_from_disk_and_memory() {
        let dir = TestDir::new("ring-forget");
        drop(keyring(&dir));
        let before = fs::read(dir.keys().join("key-1")).unwrap();
        let master = &before[MASTER..ROOT];
        let ring = Keyring::open(&dir.keys(), needs(&[])).unwrap();
        // An audit entry on its way into the database does not stand in the way.
        assert_eq!(ring.audit_mac(&[0; 32], &[]).key_version, 1);
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        let in_memory = Arc::downgrade(&ring.key(1).unwrap());
        ring.retire(unused(1)).unwrap();
        // The last owner is gone, and with it the ciphers, which overwrite their keys.
        assert!(in_memory.upgrade().is_none());

        let encrypt = derive(master, "mailculvert/v1/encrypt");
        let context = derive(master, "mailculvert/v1/context");
        for entry in fs::read_dir(dir.keys()).unwrap() {
            let path = entry.unwrap().path();
            let content = fs::read(&path).unwrap();
            for secret in [master, encrypt.expose(), context.expose()] {
                let found = secret
                    .windows(8)
                    .any(|part| content.windows(8).any(|window| window == part));
                assert!(!found, "{path:?}");
            }
        }
        let path = dir.keys().join("key-1");
        assert_eq!(
            (fs::read(&path).unwrap().len(), mode(&path)),
            (RETIRED_LEN, 0o600)
        );
    }

    #[test]
    fn detects_every_damaged_byte_of_a_retired_key() {
        let (dir, other) = (
            TestDir::new("ring-retired-damage"),
            TestDir::new("ring-other"),
        );
        drop(with_retired_version(&dir));
        drop(with_retired_version(&other));
        let path = dir.keys().join("key-1");
        let good = fs::read(&path).unwrap();
        let mut damaged: Vec<_> = (0..good.len())
            .map(|index| {
                let mut bad = good.clone();
                bad[index] ^= 0x10;
                bad
            })
            .collect();
        damaged.push(good[..good.len() - 1].to_vec());
        damaged.push([good.as_slice(), &[0]].concat());
        damaged.push(fs::read(other.keys().join("key-1")).unwrap());
        for bad in damaged {
            fs::write(&path, bad).unwrap();
            assert!(matches!(
                Keyring::open(&dir.keys(), needs(&[])),
                Err(KeyringError::KeyDamaged { version: 1 })
            ));
        }
    }

    #[test]
    fn a_kill_while_retiring_leaves_the_master_key_or_the_audit_key() {
        const TEST: &str =
            "keyring::tests::a_kill_while_retiring_leaves_the_master_key_or_the_audit_key";
        if let Some(directory) = child_directory() {
            let ring = Keyring::open(&directory, needs(&[])).unwrap();
            ring.retire(unused(1)).unwrap();
            return;
        }
        for (step, retired) in [
            ("half written", false),
            ("written", false),
            ("synced", false),
            ("renamed", true),
            ("durable", true),
        ] {
            let dir = TestDir::new("ring-kill-retire");
            let ring = keyring(&dir);
            let sealed = ring.seal_field(&PLACE, b"value").unwrap();
            let audit = ring.audit_mac(&[0; 32], &[Some(b"login")]);
            ring.add_version().unwrap();
            ring.activate(2).unwrap();
            drop(ring);
            kill_at(TEST, &format!("key-1 {step}"), &dir.keys());

            let ring = Keyring::open(&dir.keys(), required(&[2], &[1])).unwrap();
            let verified = ring.verify_audit_mac(&[0; 32], &[Some(b"login")], &audit);
            assert_eq!(verified, Ok(()), "{step}");
            if retired {
                let error = ring.open_field(&PLACE, &sealed).unwrap_err();
                assert_eq!(error, CryptoError::KeyRetired { version: 1 }, "{step}");
            } else {
                assert_eq!(ring.open_field(&PLACE, &sealed).unwrap().expose(), b"value");
                // Retiring can start over.
                drop(ring);
                let ring = Keyring::open(&dir.keys(), needs(&[2])).unwrap();
                ring.retire(unused(1)).unwrap();
                assert!(!dir.keys().join("tmp").exists());
            }
        }
    }

    #[test]
    fn does_not_overwrite_what_another_process_added() {
        let dir = TestDir::new("ring-stale");
        let (ring, other) = (
            keyring(&dir),
            Keyring::open(&dir.keys(), needs(&[])).unwrap(),
        );
        other.add_version().unwrap();
        let theirs = fs::read(dir.keys().join("key-2")).unwrap();
        assert!(matches!(ring.add_version(), Err(KeyringError::Changed)));
        assert_eq!(fs::read(dir.keys().join("key-2")).unwrap(), theirs);
    }

    #[test]
    fn shows_no_key() {
        let dir = TestDir::new("ring-debug");
        let ring = keyring(&dir);
        let text = format!("{ring:?} {ring:#?}");
        let file = fs::read(dir.keys().join("key-1")).unwrap();
        for secret in [&file[MASTER..ROOT], &file[ROOT..CHECK]] {
            assert!(!text.contains(&format!("{:?}", &secret[..4]).replace(['[', ']'], "")));
        }
        assert!(text.contains("active: 1") && text.contains(".."));
    }

    #[test]
    fn a_kill_during_create_leaves_a_keyring_or_a_fresh_start() {
        const TEST: &str = "keyring::tests::a_kill_during_create_leaves_a_keyring_or_a_fresh_start";
        if let Some(directory) = child_directory() {
            Keyring::create(&directory, proof()).unwrap();
            return;
        }
        for name in ["active", "key-1"] {
            for step in ["half written", "written", "synced", "renamed", "durable"] {
                let dir = TestDir::new("ring-kill-create");
                kill_at(TEST, &format!("{name} {step}"), &dir.keys());
                if name == "key-1" && ["renamed", "durable"].contains(&step) {
                    Keyring::open(&dir.keys(), needs(&[1])).unwrap();
                } else {
                    assert!(
                        matches!(
                            Keyring::open(&dir.keys(), needs(&[])),
                            Err(KeyringError::NoKeys)
                        ),
                        "{name} {step}"
                    );
                    Keyring::create(&dir.keys(), proof()).unwrap();
                }
            }
        }
    }

    #[test]
    fn a_kill_during_rotation_leaves_every_needed_key() {
        const TEST: &str = "keyring::tests::a_kill_during_rotation_leaves_every_needed_key";
        if let Some(directory) = child_directory() {
            let ring = Keyring::open(&directory, needs(&[])).unwrap();
            let version = ring.add_version().unwrap();
            ring.activate(version).unwrap();
            return;
        }
        for name in ["key-2", "active"] {
            for step in ["half written", "written", "synced", "renamed", "durable"] {
                let dir = TestDir::new("ring-kill-rotate");
                let sealed = keyring(&dir).seal_field(&PLACE, b"value").unwrap();
                kill_at(TEST, &format!("{name} {step}"), &dir.keys());
                let ring = Keyring::open(&dir.keys(), needs(&[1])).unwrap();
                let activated = name == "active" && ["renamed", "durable"].contains(&step);
                assert_eq!(
                    ring.active_version(),
                    if activated { 2 } else { 1 },
                    "{name} {step}"
                );
                assert_eq!(ring.open_field(&PLACE, &sealed).unwrap().expose(), b"value");
                // The leftover temporary file does not stand in the way.
                ring.add_version().unwrap();
                assert!(!dir.keys().join("tmp").exists());
            }
        }
    }
}
