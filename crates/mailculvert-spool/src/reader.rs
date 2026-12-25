use std::{
    fmt,
    fs::File,
    io::{self, Read},
    sync::Arc,
};

use bytes::{Buf, Bytes, BytesMut};
use mailculvert_app::ports::{BoxFuture, PayloadReader, PayloadSource, SealedPayload, StoreError};
use mailculvert_crypto::{BodyContext, BodyOpener, CryptoError, ciphertext_len};
use mailculvert_domain::submission::TenantScope;

use crate::{Inner, blocking, body_context, crypto_error, unavailable};

pub struct SpoolSource {
    inner: Arc<Inner>,
    payload: SealedPayload,
    context: BodyContext,
}

impl SpoolSource {
    pub(crate) fn new(inner: Arc<Inner>, payload: SealedPayload, tenant: &TenantScope) -> Self {
        let context = body_context(payload.id, tenant);
        Self {
            inner,
            payload,
            context,
        }
    }
}

impl fmt::Debug for SpoolSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpoolSource")
            .field("id", &self.payload.id)
            .finish_non_exhaustive()
    }
}

impl PayloadSource for SpoolSource {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async move {
            let payload = &self.payload;
            let opener = self
                .inner
                .keyring
                .body_opener(
                    &self.context,
                    &payload.wrapped_key,
                    payload.key_version,
                    payload.plain_size,
                )
                .map_err(crypto_error)?;
            let (input, len) = match &payload.inline {
                Some(ciphertext) => (Input::Inline(ciphertext.clone()), ciphertext.len() as u64),
                None => {
                    let path = self.inner.directories.body(payload.id);
                    blocking(move || {
                        let file = File::open(path).map_err(read_error)?;
                        let len = file.metadata().map_err(read_error)?.len();
                        Ok((Input::File(file), len))
                    })
                    .await?
                }
            };
            // Known before the first byte goes out, which is better than failing in the middle of a delivery.
            match len.cmp(&ciphertext_len(payload.plain_size)) {
                std::cmp::Ordering::Less => Err(crypto_error(CryptoError::Truncated)),
                std::cmp::Ordering::Greater => Err(crypto_error(CryptoError::TrailingData)),
                std::cmp::Ordering::Equal => {
                    let body = Body {
                        opener,
                        input,
                        buffer: BytesMut::new(),
                    };
                    Ok(Box::new(SpoolReader { body: Some(body) }) as Box<dyn PayloadReader>)
                }
            }
        })
    }

    fn plain_size(&self) -> u64 {
        self.payload.plain_size
    }
}

fn read_error(error: io::Error) -> StoreError {
    match error.kind() {
        io::ErrorKind::NotFound => StoreError::Corrupt("the payload file is missing"),
        io::ErrorKind::UnexpectedEof => crypto_error(CryptoError::Truncated),
        _ => unavailable(error),
    }
}

struct SpoolReader {
    /// Absent after an error or a cancelled read, so that neither can look like the end of the body.
    body: Option<Body>,
}

struct Body {
    opener: BodyOpener,
    input: Input,
    /// Used again for the next chunk once the caller has dropped the last one.
    buffer: BytesMut,
}

enum Input {
    Inline(Bytes),
    File(File),
}

impl PayloadReader for SpoolReader {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async move {
            let mut body = self
                .body
                .take()
                .ok_or_else(|| unavailable("an earlier read of this body failed"))?;
            let (body, chunk) = match body.input {
                Input::Inline(_) => {
                    let chunk = body.next_chunk()?;
                    (body, chunk)
                }
                Input::File(_) => {
                    blocking(move || body.next_chunk().map(|chunk| (body, chunk))).await?
                }
            };
            self.body = Some(body);
            Ok(chunk)
        })
    }
}

impl Body {
    fn next_chunk(&mut self) -> Result<Option<Bytes>, StoreError> {
        let Some(len) = self.opener.next_frame_len() else {
            return Ok(None);
        };
        match &mut self.input {
            Input::Inline(rest) if rest.len() < len => {
                return Err(crypto_error(CryptoError::Truncated));
            }
            Input::Inline(rest) => self.buffer.extend_from_slice(&rest.split_to(len)),
            Input::File(file) => {
                self.buffer.resize(len, 0);
                file.read_exact(&mut self.buffer).map_err(read_error)?;
            }
        }
        let plain = self
            .opener
            .open_chunk(&mut self.buffer)
            .map_err(crypto_error)?;
        let mut chunk = self.buffer.split();
        chunk.truncate(plain.end);
        chunk.advance(plain.start);
        Ok((!chunk.is_empty()).then(|| chunk.freeze()))
    }
}
