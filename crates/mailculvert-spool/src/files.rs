//! The file protocol: write to `tmp`, sync, rename, sync both directories.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use mailculvert_domain::{id::PayloadId, time::Timestamp};

#[cfg(not(test))]
fn reached(_step: &str) {}
#[cfg(test)]
use crate::testing::reached;

/// The characters of an encoded ID.
const ALPHABET: &str = "0123456789abcdefghjkmnpqrstvwxyz";

/// The names of all directories that hold finished bodies.
pub(crate) fn shards() -> impl Iterator<Item = String> + Send {
    ALPHABET
        .chars()
        .flat_map(|a| ALPHABET.chars().map(move |b| String::from_iter([a, b])))
}

pub(crate) struct Directories {
    root: PathBuf,
    temporary: PathBuf,
    /// Keeps other processes out until this one ends, however it ends.
    _lock: File,
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn create_directory(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub(crate) fn body_in(root: &Path, id: PayloadId) -> PathBuf {
    let name = id.to_string();
    root.join(&name[name.len() - 2..]).join(name)
}

impl Directories {
    /// Creates every directory up front, so that no body can depend on a directory entry that is not durable yet.
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        create_directory(root)?;
        let parent = root
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        sync_directory(parent.unwrap_or(Path::new(".")))?;
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(root.join("lock"))?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::ResourceBusy,
                "another process uses this spool",
            ),
            TryLockError::Error(error) => error,
        })?;
        let temporary = root.join("tmp");
        create_directory(&temporary)?;
        for shard in shards() {
            create_directory(&root.join(shard))?;
        }
        sync_directory(root)?;

        let mut removed = 0_u64;
        for entry in fs::read_dir(&temporary)? {
            fs::remove_file(entry?.path())?;
            removed += 1;
        }
        if removed > 0 {
            sync_directory(&temporary)?;
            tracing::info!(event = "spool.unfinished_removed", removed);
        }
        Ok(Self {
            root: root.to_owned(),
            temporary,
            _lock: lock,
        })
    }

    pub(crate) fn body(&self, id: PayloadId) -> PathBuf {
        body_in(&self.root, id)
    }

    pub(crate) fn remove(&self, id: PayloadId) -> io::Result<()> {
        remove_if_present(&self.body(id))
    }

    /// Finished bodies in one shard last written before `limit`.
    pub(crate) fn older_than(&self, shard: &str, limit: Timestamp) -> io::Result<Vec<PayloadId>> {
        let mut old = Vec::new();
        for entry in fs::read_dir(self.root.join(shard))? {
            let entry = entry?;
            // Never touch a file that this module did not name.
            let id = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok());
            let Some(id) = id.filter(|id| self.body(*id) == entry.path()) else {
                continue;
            };
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let written = metadata
                .modified()?
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            if metadata.is_file() && Timestamp::from_micros(0).plus(written) < limit {
                old.push(id);
            }
        }
        Ok(old)
    }
}

/// A body being written. The file disappears when this is dropped before [`publish`](Self::publish) succeeds.
pub(crate) struct SpoolFile {
    file: File,
    path: PathBuf,
    id: PayloadId,
    keep: bool,
}

impl SpoolFile {
    pub(crate) fn create(directories: &Directories, id: PayloadId) -> io::Result<Self> {
        let path = directories.temporary.join(id.to_string());
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        let created = Self {
            file,
            path,
            id,
            keep: false,
        };
        reached("created");
        Ok(created)
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)?;
        reached("appended");
        Ok(())
    }

    /// Returns once the body survives a power failure under its final name.
    pub(crate) fn publish(mut self, directories: &Directories) -> io::Result<()> {
        reached("written");
        self.file.sync_all()?;
        reached("file synced");
        let body = directories.body(self.id);
        // Only one writer can hold the temporary name, so nothing can appear between this check and the rename.
        if body.try_exists()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a payload with this ID exists",
            ));
        }
        fs::rename(&self.path, &body)?;
        self.path = body;
        reached("renamed");
        sync_directory(self.path.parent().unwrap_or(&directories.root))?;
        reached("shard synced");
        sync_directory(&directories.temporary)?;
        reached("temporary directory synced");
        self.keep = true;
        Ok(())
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        if !self.keep
            && let Err(error) = remove_if_present(&self.path)
        {
            // The next start or the orphan scan removes it.
            tracing::warn!(event = "spool.discard_failed", kind = ?error.kind());
        }
    }
}
