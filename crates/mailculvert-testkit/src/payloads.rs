use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{DefaultHasher, Hasher},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use mailculvert_app::ports::{
    BoxFuture, Clock, PayloadReader, PayloadSource, PayloadStore, PayloadWriter, SealedPayload,
    StoreError,
};
use mailculvert_domain::{id::PayloadId, submission::TenantScope, time::Timestamp};

use crate::lock;

/// Larger bodies go to the spool.
pub const INLINE_LIMIT: usize = 32 * 1024;
const CHUNK: usize = 64 * 1024;

/// Keeps bodies in plain text, with a checksum in place of authenticated encryption.
#[derive(Clone)]
pub struct MemoryPayloads(Arc<Shared>);

struct Shared {
    clock: Arc<dyn Clock>,
    spool: Mutex<BTreeMap<PayloadId, (Bytes, Timestamp)>>,
    /// Payloads with a row in the critical store.
    referenced: Mutex<BTreeSet<PayloadId>>,
    damaged: Mutex<BTreeSet<PayloadId>>,
    unreadable: Mutex<BTreeSet<PayloadId>>,
    open_writers: AtomicUsize,
}

impl MemoryPayloads {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self(Arc::new(Shared {
            clock,
            spool: Mutex::default(),
            referenced: Mutex::default(),
            damaged: Mutex::default(),
            unreadable: Mutex::default(),
            open_writers: AtomicUsize::new(0),
        }))
    }

    /// From now on reading this body fails its integrity check.
    pub fn damage(&self, id: PayloadId) {
        lock(&self.0.damaged).insert(id);
    }

    /// Whether this body can be read at all, as when its key is missing for a while.
    pub fn set_readable(&self, id: PayloadId, readable: bool) {
        let mut unreadable = lock(&self.0.unreadable);
        if readable {
            unreadable.remove(&id);
        } else {
            unreadable.insert(id);
        }
    }

    /// Bodies being written, and files in the spool.
    pub fn leftovers(&self) -> (usize, usize) {
        (
            self.0.open_writers.load(Ordering::Relaxed),
            lock(&self.0.spool).len(),
        )
    }

    pub(crate) fn refer(&self, id: PayloadId) {
        lock(&self.0.referenced).insert(id);
    }
}

fn checksum(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = DefaultHasher::new();
    hasher.write(bytes);
    let mut sum = [0; 32];
    sum[..8].copy_from_slice(&hasher.finish().to_le_bytes());
    sum
}

pub struct MemoryWriter {
    shared: Arc<Shared>,
    id: PayloadId,
    bytes: Vec<u8>,
}

impl Drop for MemoryWriter {
    fn drop(&mut self) {
        self.shared.open_writers.fetch_sub(1, Ordering::Relaxed);
    }
}

impl PayloadStore for MemoryPayloads {
    type Writer = MemoryWriter;

    async fn begin(&self, id: PayloadId, _: TenantScope) -> Result<MemoryWriter, StoreError> {
        self.0.open_writers.fetch_add(1, Ordering::Relaxed);
        Ok(MemoryWriter {
            shared: Arc::clone(&self.0),
            id,
            bytes: Vec::new(),
        })
    }

    fn source(&self, payload: SealedPayload, _: TenantScope) -> impl PayloadSource + 'static {
        MemorySource {
            shared: Arc::clone(&self.0),
            payload,
        }
    }

    async fn discard(&self, id: PayloadId) -> Result<(), StoreError> {
        lock(&self.0.spool).remove(&id);
        Ok(())
    }

    async fn remove_orphans(&self, older_than: Timestamp) -> Result<u64, StoreError> {
        let referenced = lock(&self.0.referenced);
        let mut spool = lock(&self.0.spool);
        let before = spool.len();
        spool.retain(|id, (_, written_at)| referenced.contains(id) || *written_at >= older_than);
        Ok((before - spool.len()) as u64)
    }
}

impl PayloadWriter for MemoryWriter {
    async fn write(&mut self, chunk: &[u8]) -> Result<(), StoreError> {
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    async fn finish(mut self) -> Result<SealedPayload, StoreError> {
        let bytes = Bytes::from(std::mem::take(&mut self.bytes));
        let ciphertext_sha256 = checksum(&bytes);
        let plain_size = bytes.len() as u64;
        let inline = if bytes.len() <= INLINE_LIMIT {
            Some(bytes)
        } else {
            let now = self.shared.clock.now();
            lock(&self.shared.spool).insert(self.id, (bytes, now));
            None
        };
        Ok(SealedPayload {
            id: self.id,
            inline,
            wrapped_key: Bytes::from_static(b"key"),
            key_version: 1,
            ciphertext_sha256,
            plain_size,
        })
    }
}

struct MemorySource {
    shared: Arc<Shared>,
    payload: SealedPayload,
}

struct MemoryReader(Bytes);

impl PayloadSource for MemorySource {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async {
            let id = self.payload.id;
            if lock(&self.shared.unreadable).contains(&id) {
                return Err(StoreError::Unavailable("scripted failure".into()));
            }
            let spooled = || lock(&self.shared.spool).get(&id).map(|(b, _)| b.clone());
            let bytes = self.payload.inline.clone().or_else(spooled);
            let bytes = bytes.ok_or(StoreError::Corrupt("the payload is missing"))?;
            if lock(&self.shared.damaged).contains(&id)
                || checksum(&bytes) != self.payload.ciphertext_sha256
            {
                return Err(StoreError::Corrupt("the payload fails its check"));
            }
            Ok(Box::new(MemoryReader(bytes)) as Box<dyn PayloadReader>)
        })
    }

    fn plain_size(&self) -> u64 {
        self.payload.plain_size
    }
}

impl PayloadReader for MemoryReader {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async {
            let length = self.0.len().min(CHUNK);
            Ok((length > 0).then(|| self.0.split_to(length)))
        })
    }
}
