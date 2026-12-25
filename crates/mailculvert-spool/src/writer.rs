use std::{fmt, sync::Arc};

use mailculvert_app::ports::{PayloadWriter, SealedPayload, StoreError};
use mailculvert_crypto::{BodyContext, BodySealer};
use mailculvert_domain::id::PayloadId;

use crate::{
    BodyTooLarge, Inner, Placement, blocking, crypto_error, files::SpoolFile, io_error, unavailable,
};

/// Encrypts a body while it arrives. Holds one 64 KiB chunk in memory, plus the finished chunks of a body that is
/// still small enough for the database.
pub struct SpoolWriter {
    /// Absent after an error, and while a blocking task has it. A write that was cancelled never gives it back, so the
    /// body cannot continue with a gap.
    body: Option<Body>,
}

impl fmt::Debug for SpoolWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpoolWriter").finish_non_exhaustive()
    }
}

struct Body {
    inner: Arc<Inner>,
    id: PayloadId,
    sealer: BodySealer,
    /// Finished chunks, while the body may still go into the database.
    frames: Vec<u8>,
    file: Option<SpoolFile>,
}

impl SpoolWriter {
    pub(crate) fn new(inner: Arc<Inner>, context: &BodyContext) -> Result<Self, StoreError> {
        let sealer = inner.keyring.body_sealer(context).map_err(crypto_error)?;
        Ok(Self {
            body: Some(Body {
                inner,
                id: context.payload,
                sealer,
                frames: Vec::new(),
                file: None,
            }),
        })
    }

    fn take(&mut self) -> Result<Body, StoreError> {
        self.body
            .take()
            .ok_or_else(|| unavailable("an earlier write of this body did not finish"))
    }
}

impl Drop for SpoolWriter {
    fn drop(&mut self) {
        if let Some(body) = self.body.take_if(|body| body.file.is_some())
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            // Deleting a large file can take a while.
            runtime.spawn_blocking(move || drop(body));
        }
    }
}

impl PayloadWriter for SpoolWriter {
    async fn write(&mut self, mut chunk: &[u8]) -> Result<(), StoreError> {
        let mut body = self.take()?;
        if let Placement::Database { max_bytes } = body.inner.placement
            && body.sealer.plain_size() + chunk.len() as u64 > max_bytes
        {
            return Err(unavailable(BodyTooLarge { max_bytes }));
        }
        loop {
            let taken = body.sealer.push(chunk);
            chunk = &chunk[taken..];
            if chunk.is_empty() {
                break;
            }
            body = blocking(move || body.seal_chunk().map(|()| body)).await?;
        }
        self.body = Some(body);
        Ok(())
    }

    async fn finish(mut self) -> Result<SealedPayload, StoreError> {
        let body = self.take()?;
        let small = body.frames.is_empty() && body.stays_inline();
        // One chunk or less takes less time to encrypt than a change of threads is worth.
        if small {
            body.finish()
        } else {
            blocking(move || body.finish()).await
        }
    }
}

impl Body {
    fn stays_inline(&self) -> bool {
        self.file.is_none() && self.inner.placement.is_inline(self.sealer.plain_size())
    }

    /// Encrypts the full chunk. More data follows, so the body is at least one byte larger than what it has now.
    fn seal_chunk(&mut self) -> Result<(), StoreError> {
        if self.file.is_none() && !self.inner.placement.is_inline(self.sealer.plain_size() + 1) {
            self.start_file()?;
        }
        let Self {
            inner,
            sealer,
            frames,
            file,
            ..
        } = self;
        sealer
            .seal_chunk(|frame| match file {
                Some(file) => append(inner, file, frame).map_err(Failure::Store),
                None => {
                    frames.extend_from_slice(frame);
                    Ok(())
                }
            })
            .map_err(Failure::into_store)
    }

    fn start_file(&mut self) -> Result<(), StoreError> {
        self.inner.check_reserve(self.frames.len() as u64)?;
        let file = self
            .file
            .insert(SpoolFile::create(&self.inner.directories, self.id).map_err(io_error)?);
        if !self.frames.is_empty() {
            append(&self.inner, file, &std::mem::take(&mut self.frames))?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<SealedPayload, StoreError> {
        if self.file.is_none() && !self.stays_inline() {
            self.start_file()?;
        }
        let (last, sealed) = self.sealer.finish().map_err(crypto_error)?;
        let inline = match self.file {
            Some(mut file) => {
                append(&self.inner, &mut file, &last)?;
                file.publish(&self.inner.directories).map_err(io_error)?;
                None
            }
            None if self.frames.is_empty() => Some(last.into()),
            None => {
                self.frames.extend_from_slice(&last);
                Some(self.frames.into())
            }
        };
        Ok(SealedPayload {
            id: self.id,
            inline,
            wrapped_key: sealed.wrapped_key.into(),
            key_version: sealed.key_version,
            ciphertext_sha256: sealed.ciphertext_sha256,
            plain_size: sealed.plain_size,
        })
    }
}

fn append(inner: &Inner, file: &mut SpoolFile, bytes: &[u8]) -> Result<(), StoreError> {
    inner.check_reserve(bytes.len() as u64)?;
    file.append(bytes).map_err(io_error)
}

/// Lets the sealer pass on an error of its caller.
enum Failure {
    Store(StoreError),
    Crypto(mailculvert_crypto::CryptoError),
}

impl From<mailculvert_crypto::CryptoError> for Failure {
    fn from(error: mailculvert_crypto::CryptoError) -> Self {
        Self::Crypto(error)
    }
}

impl Failure {
    fn into_store(self) -> StoreError {
        match self {
            Self::Store(error) => error,
            Self::Crypto(error) => crypto_error(error),
        }
    }
}
