//! Storage of encrypted message bodies: small ones travel inside the acceptance transaction, larger ones become files.
//!
//! ```text
//! spool/lock        held exclusively while a process uses the spool
//! spool/tmp/<id>    a body being written; removed at startup
//! spool/<2>/<id>    a finished body; <2> are the last two characters of the ID, which are random
//! ```

use std::{
    collections::HashSet,
    error::Error,
    fmt, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};

use mailculvert_app::{
    ports::{BoxFuture, PayloadSource, PayloadStore, SealedPayload, StoreError},
    settings::LiveSettings,
};
use mailculvert_crypto::{BodyContext, CryptoError, Keyring};
use mailculvert_domain::{id::PayloadId, submission::TenantScope, time::Timestamp};
use sysinfo::{Disk, DiskRefreshKind, Disks};

mod files;
mod reader;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
mod writer;

use files::Directories;
pub use reader::SpoolSource;
pub use writer::SpoolWriter;

/// Where finished bodies go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// Bodies up to this size go into the database row, larger ones into a file.
    Spool { inline_up_to: u64 },
    /// `payload_backend = database`: every body goes into the row, and a larger one than this is refused.
    Database { max_bytes: u64 },
}

impl Default for Placement {
    fn default() -> Self {
        Self::Spool {
            inline_up_to: 32 * 1024,
        }
    }
}

impl Placement {
    const fn is_inline(self, plain_size: u64) -> bool {
        match self {
            Self::Spool { inline_up_to } => plain_size <= inline_up_to,
            Self::Database { .. } => true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SpoolConfig {
    /// Also needed with [`Placement::Database`]: bodies stored before a change of the setting stay in files.
    pub directory: PathBuf,
    pub placement: Placement,
    /// New bodies are refused while the file system has less free space than the reserve in it. Followed while
    /// the spool is open.
    pub settings: LiveSettings,
}

/// Returns those of the given IDs that a payload row still refers to. An error deletes nothing.
pub type FindReferenced = Box<
    dyn Fn(Vec<PayloadId>) -> BoxFuture<'static, Result<HashSet<PayloadId>, StoreError>>
        + Send
        + Sync,
>;

/// A body above the limit of [`Placement::Database`]. Found inside [`StoreError::Unavailable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the body is larger than the database backend allows ({max_bytes} bytes)")]
pub struct BodyTooLarge {
    pub max_bytes: u64,
}

#[derive(Clone)]
pub struct Spool {
    inner: Arc<Inner>,
}

struct Inner {
    directories: Directories,
    placement: Placement,
    reserve: Reserve,
    keyring: Arc<Keyring>,
    find_referenced: FindReferenced,
}

impl fmt::Debug for Spool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spool")
            .field("placement", &self.inner.placement)
            .finish_non_exhaustive()
    }
}

impl Spool {
    /// Creates the directories, takes the spool for this process alone, and removes files that an earlier process left
    /// unfinished. Blocks; call it at startup.
    pub fn open(
        config: SpoolConfig,
        keyring: Arc<Keyring>,
        find_referenced: FindReferenced,
    ) -> Result<Self, StoreError> {
        let directories = Directories::open(&config.directory).map_err(io_error)?;
        let reserve = Reserve::new(&config.directory, config.settings).map_err(io_error)?;
        Ok(Self {
            inner: Arc::new(Inner {
                directories,
                placement: config.placement,
                reserve,
                keyring,
                find_referenced,
            }),
        })
    }

    /// Deletes the file of a body, if there is one. Delete the payload row first: a crash in between then leaves an
    /// orphan and not a row without its body.
    pub async fn delete(&self, id: PayloadId) -> Result<(), StoreError> {
        let inner = self.inner.clone();
        blocking(move || inner.directories.remove(id).map_err(io_error)).await
    }
}

/// The encrypted body in the file of `id`, without opening the spool: for copies and backups, also next to
/// the process that holds it. `None` without a file.
pub async fn read_ciphertext(
    directory: &Path,
    id: PayloadId,
) -> Result<Option<Vec<u8>>, StoreError> {
    let path = files::body_in(directory, id);
    blocking(move || match std::fs::read(path) {
        Ok(body) => Ok(Some(body)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error(error)),
    })
    .await
}

/// The free space below which a spool in this directory takes nothing. For a process that does not open it.
pub struct FreeSpace(Reserve);

impl FreeSpace {
    pub fn new(directory: &Path, settings: LiveSettings) -> Result<Self, StoreError> {
        let reserve = Reserve::new(directory, settings).map_err(io_error)?;
        Ok(Self(reserve))
    }

    /// Bytes that are free, and the reserve. `None` when the check is off.
    pub fn read(&self) -> Option<(u64, u64)> {
        let floor = self.0.floor()?;
        Some((self.0.available()?, floor))
    }

    pub fn has_room(&self) -> bool {
        self.0.has_room_for(0)
    }
}

impl PayloadStore for Spool {
    type Writer = SpoolWriter;

    async fn begin(&self, id: PayloadId, tenant: TenantScope) -> Result<SpoolWriter, StoreError> {
        if self.inner.reserve.floor().is_some() {
            let inner = self.inner.clone();
            blocking(move || inner.check_reserve(0)).await?;
        }
        SpoolWriter::new(self.inner.clone(), &body_context(id, &tenant))
    }

    fn source(&self, payload: SealedPayload, tenant: TenantScope) -> impl PayloadSource + 'static {
        SpoolSource::new(self.inner.clone(), payload, &tenant)
    }

    async fn discard(&self, id: PayloadId) -> Result<(), StoreError> {
        self.delete(id).await
    }

    async fn remove_orphans(&self, older_than: Timestamp) -> Result<u64, StoreError> {
        let mut removed = 0;
        for shard in files::shards() {
            let inner = self.inner.clone();
            let old = blocking(move || {
                inner
                    .directories
                    .older_than(&shard, older_than)
                    .map_err(io_error)
            })
            .await?;
            // Small enough for one SQL statement.
            for ids in old.chunks(500) {
                let referenced = (self.inner.find_referenced)(ids.to_vec()).await?;
                let orphans: Vec<_> = ids
                    .iter()
                    .copied()
                    .filter(|id| !referenced.contains(id))
                    .collect();
                removed += orphans.len() as u64;
                let inner = self.inner.clone();
                blocking(move || {
                    orphans
                        .into_iter()
                        .try_for_each(|id| inner.directories.remove(id))
                        .map_err(io_error)
                })
                .await?;
            }
        }
        if removed > 0 {
            tracing::warn!(event = "spool.orphans_removed", removed);
        }
        Ok(removed)
    }
}

impl Inner {
    /// Refuses when writing `upcoming` more bytes would use up the reserve.
    fn check_reserve(&self, upcoming: u64) -> Result<(), StoreError> {
        if self.reserve.has_room_for(upcoming) {
            Ok(())
        } else {
            Err(StoreError::Full)
        }
    }
}

struct Reserve {
    /// `None` when the system does not tell. Then only a reserve of zero is possible at the start.
    disk: Option<Mutex<Disk>>,
    settings: LiveSettings,
}

impl Reserve {
    fn new(directory: &std::path::Path, settings: LiveSettings) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let directory = directory.canonicalize()?;
        let device = directory.metadata()?.dev();
        let disks =
            Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_storage())
                .map_err(io::Error::other)?;
        // One device can be mounted several times, with a quota of its own on each mount: prefer the nearest.
        let disk = Vec::from(disks)
            .into_iter()
            .filter(|disk| disk.id() == Some(device))
            .max_by_key(|disk| {
                let mount = disk.mount_point();
                directory
                    .starts_with(mount)
                    .then(|| mount.components().count())
            })
            .map(Mutex::new);
        let reserve = Self { disk, settings };
        if reserve.disk.is_none() && reserve.floor().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the free space of the spool file system is not known",
            ));
        }
        Ok(reserve)
    }

    /// In bytes. `None` when the check is off.
    fn floor(&self) -> Option<u64> {
        let reserve = u64::from(self.settings.get().delivery.disk_reserve_mb);
        (reserve > 0).then_some(reserve * 1024 * 1024)
    }

    fn available(&self) -> Option<u64> {
        let disk = self.disk.as_ref()?.lock();
        let mut disk = disk.unwrap_or_else(PoisonError::into_inner);
        disk.refresh_specifics(DiskRefreshKind::nothing().with_storage());
        Some(disk.available_space())
    }

    fn has_room_for(&self, upcoming: u64) -> bool {
        let Some(floor) = self.floor() else {
            return true;
        };
        let free = self.available();
        free.is_none_or(|free| free >= floor.saturating_add(upcoming))
    }
}

/// The environment is not bound: the payload row has no column for it.
const fn body_context(payload: PayloadId, tenant: &TenantScope) -> BodyContext {
    BodyContext {
        payload,
        workspace: tenant.workspace,
        project: tenant.project,
    }
}

/// Runs file and cipher work away from the async executor. When the caller goes away, the work still ends, and what
/// it returns is dropped.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(unavailable)?
}

fn unavailable(error: impl Into<Box<dyn Error + Send + Sync>>) -> StoreError {
    StoreError::Unavailable(error.into())
}

fn io_error(error: io::Error) -> StoreError {
    match error.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => StoreError::Full,
        _ => unavailable(error),
    }
}

fn crypto_error(error: CryptoError) -> StoreError {
    StoreError::Corrupt(match error {
        CryptoError::Malformed => "the payload key has an unknown format",
        CryptoError::KeyVersionMismatch { .. } => {
            "the payload key was sealed under another key version"
        }
        CryptoError::WrongContext => "the payload key belongs to another payload or tenant",
        CryptoError::Damaged => "the payload key is damaged",
        CryptoError::ChunkDamaged { .. } => "a payload chunk is damaged",
        CryptoError::ChunkOutOfOrder { .. } => "a payload chunk is out of order",
        CryptoError::Truncated => "the payload is truncated",
        CryptoError::TrailingData => "the payload has data after its end",
        // An operator can put the right key back, so the mail must not be given up as damaged.
        CryptoError::KeyMissing { .. }
        | CryptoError::KeyRetired { .. }
        | CryptoError::WrongKey { .. }
        | CryptoError::Entropy
        | CryptoError::TooLarge
        | CryptoError::AuditMismatch => return unavailable(error),
    })
}
