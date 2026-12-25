//! Streaming encryption of message bodies.
//!
//! A body is a sequence of frames `chunk index 4 | ciphertext | tag 16`, each holding 64 KiB of plaintext except the
//! last one, which holds the rest. The construction is STREAM (Hoang, Reyhanitabar, Rogaway and Vizár, 2015) with
//! XChaCha20-Poly1305: the nonce of each chunk contains its position and whether it is the last one, so a missing,
//! moved or added chunk does not decrypt. The index in front of a frame only lets the error name a moved chunk.
//!
//! Every body has its own random key, so the rest of the nonce can stay zero.

use std::{mem, ops::Range};

use aead_stream::{NewStream, StreamBE32, StreamPrimitive, aead};
use aws_lc_rs::{digest, rand};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use mailculvert_domain::id::{PayloadId, ProjectId, WorkspaceId};

use crate::{
    CryptoError, FieldContext, Keyring, Secret, Tenant, envelope::push_part, key_version_of,
};

/// Plaintext bytes in every chunk but the last.
pub const BODY_CHUNK: usize = 64 * 1024;
const INDEX: usize = 4;
const TAG: usize = 16;
const FRAME: usize = INDEX + BODY_CHUNK + TAG;

type Stream = StreamBE32<XChaCha20Poly1305>;

/// Whose body it is. A body opens under no other payload ID, project or workspace.
#[derive(Clone, Copy, Debug)]
pub struct BodyContext {
    pub payload: PayloadId,
    pub workspace: WorkspaceId,
    pub project: ProjectId,
}

impl BodyContext {
    fn data_key(&self) -> FieldContext<'_> {
        FieldContext {
            table: "payloads",
            column: "data_key_enc",
            row: &self.payload,
            tenant: Tenant::Project(self.workspace, self.project),
        }
    }

    fn associated_data(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        push_part(&mut out, &"mailculvert/v1/body");
        push_part(&mut out, &self.workspace);
        push_part(&mut out, &self.project);
        push_part(&mut out, &self.payload);
        out
    }
}

/// The stored size of a body with `plain_size` bytes.
pub const fn ciphertext_len(plain_size: u64) -> u64 {
    let chunks = if plain_size == 0 {
        1
    } else {
        plain_size.div_ceil(BODY_CHUNK as u64)
    };
    plain_size + chunks * (INDEX + TAG) as u64
}

fn stream(data_key: &[u8; 32]) -> Stream {
    Stream::from_aead(XChaCha20Poly1305::new(data_key.into()), &Default::default())
}

/// Lets the AEAD work inside a longer buffer. `bytes` has room for the tag.
struct InPlace<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

impl AsRef<[u8]> for InPlace<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl AsMut<[u8]> for InPlace<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}

impl aead::Buffer for InPlace<'_> {
    fn extend_from_slice(&mut self, other: &[u8]) -> aead::Result<()> {
        let end = self.len + other.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(aead::Error)?
            .copy_from_slice(other);
        self.len = end;
        Ok(())
    }

    fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

/// What the payload row stores about a finished body.
#[derive(Clone, Debug)]
pub struct SealedBody {
    pub wrapped_key: Vec<u8>,
    pub key_version: u32,
    pub ciphertext_sha256: [u8; 32],
    pub plain_size: u64,
}

/// Encrypts one body in a single reused buffer.
///
/// Call [`push`](Self::push) until it takes less than it was given, then [`seal_chunk`](Self::seal_chunk), and go on
/// with the rest. The two are separate because `push` only copies, while `seal_chunk` is CPU work.
pub struct BodySealer {
    stream: Stream,
    associated_data: Vec<u8>,
    /// The frame being filled: the index, then plaintext.
    frame: Vec<u8>,
    index: u32,
    sha256: digest::Context,
    plain_size: u64,
    wrapped_key: Vec<u8>,
    key_version: u32,
}

impl BodySealer {
    fn new(
        context: &BodyContext,
        data_key: &[u8; 32],
        wrapped_key: Vec<u8>,
        key_version: u32,
    ) -> Self {
        Self {
            stream: stream(data_key),
            associated_data: context.associated_data(),
            frame: Vec::new(),
            index: 0,
            sha256: digest::Context::new(&digest::SHA256),
            plain_size: 0,
            wrapped_key,
            key_version,
        }
    }

    /// Plaintext bytes taken so far.
    pub const fn plain_size(&self) -> u64 {
        self.plain_size
    }

    /// Copies as much of `data` as the current chunk has room for, and returns how much that was.
    pub fn push(&mut self, data: &[u8]) -> usize {
        if self.frame.is_empty() && !data.is_empty() {
            self.start_frame(data.len());
        }
        let taken = data
            .len()
            .min((INDEX + BODY_CHUNK).saturating_sub(self.frame.len()));
        let needed = self.frame.len() + taken + TAG;
        if needed > self.frame.capacity() {
            // Doubles like a Vec does, but never past one frame.
            let capacity = needed.max((self.frame.capacity() * 2).min(FRAME));
            self.frame.reserve_exact(capacity - self.frame.len());
        }
        self.frame.extend_from_slice(&data[..taken]);
        self.plain_size += taken as u64;
        taken
    }

    fn start_frame(&mut self, expected: usize) {
        self.frame.reserve_exact(FRAME.min(INDEX + expected + TAG));
        self.frame.extend_from_slice(&self.index.to_be_bytes());
    }

    fn seal(&mut self, last: bool) -> Result<(), CryptoError> {
        if self.frame.is_empty() {
            self.start_frame(0);
        }
        let len = self.frame.len() - INDEX;
        self.frame.resize(INDEX + len + TAG, 0);
        self.stream
            .encrypt_in_place(
                self.index,
                last,
                &self.associated_data,
                &mut InPlace {
                    bytes: &mut self.frame[INDEX..],
                    len,
                },
            )
            .map_err(|_| CryptoError::TooLarge)?;
        self.sha256.update(&self.frame);
        Ok(())
    }

    /// Encrypts the current, full chunk and passes its frame to `store`. Only call it when more data follows: the last
    /// chunk is sealed by [`finish`](Self::finish).
    pub fn seal_chunk<E: From<CryptoError>>(
        &mut self,
        store: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        debug_assert_eq!(
            self.frame.len(),
            INDEX + BODY_CHUNK,
            "only the last chunk may be short"
        );
        self.seal(false)?;
        self.index = self.index.checked_add(1).ok_or(CryptoError::TooLarge)?;
        store(&self.frame)?;
        self.frame.clear();
        Ok(())
    }

    /// Encrypts the last chunk and returns its frame.
    pub fn finish(mut self) -> Result<(Vec<u8>, SealedBody), CryptoError> {
        self.seal(true)?;
        let mut ciphertext_sha256 = [0; 32];
        ciphertext_sha256.copy_from_slice(self.sha256.finish().as_ref());
        let body = SealedBody {
            wrapped_key: self.wrapped_key,
            key_version: self.key_version,
            ciphertext_sha256,
            plain_size: self.plain_size,
        };
        Ok((mem::take(&mut self.frame), body))
    }
}

/// Decrypts one body frame by frame. A frame that fails yields nothing, and no later frame opens after it.
pub struct BodyOpener {
    stream: Stream,
    associated_data: Vec<u8>,
    index: u32,
    remaining: u64,
    complete: bool,
}

impl BodyOpener {
    /// The size of the next frame, or `None` after the last one.
    pub fn next_frame_len(&self) -> Option<usize> {
        (!self.complete).then(|| INDEX + self.remaining.min(BODY_CHUNK as u64) as usize + TAG)
    }

    /// Decrypts `frame` in place and returns where the plaintext is. A frame shorter than
    /// [`next_frame_len`](Self::next_frame_len) means that the stored body ended early.
    pub fn open_chunk(&mut self, frame: &mut [u8]) -> Result<Range<usize>, CryptoError> {
        let expected = self.next_frame_len().ok_or(CryptoError::TrailingData)?;
        if frame.len() < expected {
            return Err(CryptoError::Truncated);
        }
        if frame.len() > expected {
            return Err(CryptoError::TrailingData);
        }
        let mut found = [0; INDEX];
        found.copy_from_slice(&frame[..INDEX]);
        let found = u32::from_be_bytes(found);
        if found != self.index {
            return Err(CryptoError::ChunkOutOfOrder {
                expected: self.index,
                found,
            });
        }
        let last = self.remaining <= BODY_CHUNK as u64;
        let len = expected - INDEX;
        self.stream
            .decrypt_in_place(
                self.index,
                last,
                &self.associated_data,
                &mut InPlace {
                    bytes: &mut frame[INDEX..],
                    len,
                },
            )
            .map_err(|_| CryptoError::ChunkDamaged { index: self.index })?;
        let plain = INDEX..expected - TAG;
        self.remaining -= plain.len() as u64;
        self.complete = last;
        if !last {
            self.index = self.index.checked_add(1).ok_or(CryptoError::TooLarge)?;
        }
        Ok(plain)
    }
}

impl Keyring {
    /// Starts a body with a fresh data key, wrapped by the active master key.
    pub fn body_sealer(&self, context: &BodyContext) -> Result<BodySealer, CryptoError> {
        let mut data_key = Secret::new([0; 32]);
        rand::fill(data_key.expose_mut()).map_err(|_| CryptoError::Entropy)?;
        let wrapped = self.seal_field(&context.data_key(), data_key.expose())?;
        let version = key_version_of(&wrapped)?;
        Ok(BodySealer::new(
            context,
            data_key.expose(),
            wrapped,
            version,
        ))
    }

    /// `key_version` and `plain_size` are those of the payload row.
    pub fn body_opener(
        &self,
        context: &BodyContext,
        wrapped_key: &[u8],
        key_version: u32,
        plain_size: u64,
    ) -> Result<BodyOpener, CryptoError> {
        let actual = key_version_of(wrapped_key)?;
        if actual != key_version {
            return Err(CryptoError::KeyVersionMismatch {
                declared: key_version,
                actual,
            });
        }
        let data_key = self.open_field(&context.data_key(), wrapped_key)?;
        let data_key = data_key
            .expose()
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Malformed)?;
        Ok(BodyOpener {
            stream: stream(data_key),
            associated_data: context.associated_data(),
            index: 0,
            remaining: plain_size,
            complete: false,
        })
    }

    /// Wraps a data key again under the active version and returns it with that version. The body itself does not
    /// change. `None` when nothing has to be done.
    pub fn rewrap_body_key(
        &self,
        context: &BodyContext,
        wrapped_key: &[u8],
    ) -> Result<Option<(Vec<u8>, u32)>, CryptoError> {
        let Some(wrapped) = self.rewrap_field(&context.data_key(), wrapped_key)? else {
            return Ok(None);
        };
        let version = key_version_of(&wrapped)?;
        Ok(Some((wrapped, version)))
    }
}

#[cfg(test)]
mod tests {
    use chacha20poly1305::aead::{Aead, Payload};
    use mailculvert_domain::time::Timestamp;

    use super::*;
    use crate::testing::{TestDir, hex, keyring, needs, project, workspace};

    fn context(n: u8) -> BodyContext {
        BodyContext {
            payload: PayloadId::new(Timestamp::from_micros(0), [n; 10]),
            workspace: workspace(1),
            project: project(1),
        }
    }

    fn plain(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn seal(mut sealer: BodySealer, mut plain: &[u8], piece: usize) -> (Vec<Vec<u8>>, SealedBody) {
        let mut frames = Vec::new();
        while !plain.is_empty() {
            let taken = sealer.push(&plain[..piece.min(plain.len())]);
            plain = &plain[taken..];
            if taken == 0 {
                sealer
                    .seal_chunk(|frame| {
                        frames.push(frame.to_vec());
                        Ok::<_, CryptoError>(())
                    })
                    .unwrap();
            }
        }
        let (last, body) = sealer.finish().unwrap();
        frames.push(last);
        (frames, body)
    }

    fn opener(ring: &Keyring, context: &BodyContext, body: &SealedBody) -> BodyOpener {
        ring.body_opener(
            context,
            &body.wrapped_key,
            body.key_version,
            body.plain_size,
        )
        .unwrap()
    }

    /// Reads until the first error. Returns what was released before it.
    fn read(opener: &mut BodyOpener, frames: &[Vec<u8>]) -> (Vec<u8>, Result<(), CryptoError>) {
        let mut out = Vec::new();
        for frame in frames {
            let mut frame = frame.clone();
            match opener.open_chunk(&mut frame) {
                Ok(range) => out.extend_from_slice(&frame[range]),
                Err(error) => return (out, Err(error)),
            }
        }
        let end = if opener.next_frame_len().is_some() {
            Err(CryptoError::Truncated)
        } else {
            Ok(())
        };
        (out, end)
    }

    #[test]
    fn round_trips_at_every_chunk_boundary() {
        let dir = TestDir::new("body-sizes");
        let ring = keyring(&dir);
        let context = context(1);
        for len in [
            0,
            1,
            BODY_CHUNK - 1,
            BODY_CHUNK,
            BODY_CHUNK + 1,
            3 * BODY_CHUNK,
            3 * BODY_CHUNK + 7,
        ] {
            for piece in [977, BODY_CHUNK, usize::MAX] {
                let plain = plain(len);
                let (frames, body) = seal(ring.body_sealer(&context).unwrap(), &plain, piece);
                assert_eq!(body.plain_size, len as u64);
                let stored = frames.concat();
                assert_eq!(stored.len() as u64, ciphertext_len(len as u64));
                assert_eq!(
                    digest::digest(&digest::SHA256, &stored).as_ref(),
                    body.ciphertext_sha256
                );
                assert_eq!(
                    read(&mut opener(&ring, &context, &body), &frames),
                    (plain, Ok(())),
                    "{len} {piece}"
                );
            }
        }
    }

    /// No vectors are published for STREAM with XChaCha20-Poly1305. This rebuilds each chunk from the paper's
    /// definition with the plain cipher, whose own vector is tested in `envelope`.
    #[test]
    fn frames_follow_the_stream_construction() {
        let context = context(1);
        let key = [7; 32];
        let plain = plain(2 * BODY_CHUNK + 5);
        let (frames, _) = seal(BodySealer::new(&context, &key, Vec::new(), 1), &plain, 1000);
        let cipher = XChaCha20Poly1305::new(&key.into());
        assert_eq!(frames.len(), 3);
        for (index, (frame, msg)) in frames.iter().zip(plain.chunks(BODY_CHUNK)).enumerate() {
            let mut nonce = [0; 24];
            nonce[22] = index as u8;
            nonce[23] = u8::from(index == 2);
            let aad = context.associated_data();
            let expected = cipher
                .encrypt(&nonce.into(), Payload { msg, aad: &aad })
                .unwrap();
            assert_eq!(frame[..INDEX], (index as u32).to_be_bytes());
            assert_eq!(frame[INDEX..], expected);
        }
    }

    /// Stored bodies must stay readable, so the format may not change under version 1.
    #[test]
    fn the_stored_format_is_frozen() {
        let (_, body) = seal(
            BodySealer::new(&context(1), &[7; 32], Vec::new(), 1),
            &plain(BODY_CHUNK + 100),
            1000,
        );
        assert_eq!(
            body.ciphertext_sha256.as_slice(),
            hex("a925e71fa2b9bff58a6c6627ca0b49bf9ff3853163351a87b6ecab4736f6f866")
        );
    }

    #[test]
    fn names_each_kind_of_damage_and_releases_nothing_from_a_damaged_chunk() {
        let dir = TestDir::new("body-damage");
        let ring = keyring(&dir);
        let context = context(1);
        let plain = plain(3 * BODY_CHUNK + 100);
        let (good, body) = seal(ring.body_sealer(&context).unwrap(), &plain, 5000);
        let check = |frames: &[Vec<u8>], released: usize, error: CryptoError| {
            let (out, result) = read(&mut opener(&ring, &context, &body), frames);
            assert_eq!(result, Err(error));
            assert!(
                out == plain[..released],
                "released {} bytes for {error}",
                out.len()
            );
        };

        for byte in [INDEX, INDEX + BODY_CHUNK / 2, FRAME - 1] {
            let mut frames = good.clone();
            frames[1][byte] ^= 1;
            check(&frames, BODY_CHUNK, CryptoError::ChunkDamaged { index: 1 });
            let mut frame = frames[1].clone();
            let mut opener = opener(&ring, &context, &body);
            opener.open_chunk(&mut good[0].clone()).unwrap();
            opener.open_chunk(&mut frame).unwrap_err();
            assert!(
                frame == frames[1],
                "the buffer of a damaged chunk holds decrypted data"
            );
        }

        let mut swapped = good.clone();
        swapped.swap(1, 2);
        check(
            &swapped,
            BODY_CHUNK,
            CryptoError::ChunkOutOfOrder {
                expected: 1,
                found: 2,
            },
        );
        // The same with the index repaired: the nonce still gives it away.
        swapped[1][..INDEX].copy_from_slice(&1_u32.to_be_bytes());
        check(&swapped, BODY_CHUNK, CryptoError::ChunkDamaged { index: 1 });

        check(&good[..3], 3 * BODY_CHUNK, CryptoError::Truncated);
        let mut cut = good.clone();
        cut[3].truncate(50);
        check(&cut, 3 * BODY_CHUNK, CryptoError::Truncated);
        let mut longer = good.clone();
        longer[3].push(0);
        check(&longer, 3 * BODY_CHUNK, CryptoError::TrailingData);
        let mut longer = good.clone();
        longer.push(good[3].clone());
        check(&longer, plain.len(), CryptoError::TrailingData);

        // A chunk of another body of the same project.
        let (other, _) = seal(ring.body_sealer(&context).unwrap(), &plain, 5000);
        let mut mixed = good.clone();
        mixed[2] = other[2].clone();
        check(
            &mixed,
            2 * BODY_CHUNK,
            CryptoError::ChunkDamaged { index: 2 },
        );
    }

    /// The size in the row is not authenticated, so a shortened size must not hide a truncated body.
    #[test]
    fn a_shortened_row_does_not_hide_a_truncated_body() {
        let dir = TestDir::new("body-short-row");
        let ring = keyring(&dir);
        let context = context(1);
        let (frames, body) = seal(
            ring.body_sealer(&context).unwrap(),
            &plain(3 * BODY_CHUNK),
            5000,
        );
        let body = SealedBody {
            plain_size: 2 * BODY_CHUNK as u64,
            ..body
        };
        let (out, result) = read(&mut opener(&ring, &context, &body), &frames[..2]);
        assert_eq!(
            (out.len(), result),
            (BODY_CHUNK, Err(CryptoError::ChunkDamaged { index: 1 }))
        );
    }

    #[test]
    fn a_body_opens_only_for_its_own_payload_and_tenant() {
        let dir = TestDir::new("body-tenant");
        let ring = keyring(&dir);
        let home = context(1);
        let (_, body) = seal(ring.body_sealer(&home).unwrap(), b"hello", 5);
        for other in [
            context(2),
            BodyContext {
                workspace: workspace(2),
                ..home
            },
            BodyContext {
                project: project(2),
                ..home
            },
        ] {
            let error = ring.body_opener(&other, &body.wrapped_key, 1, 5).err();
            assert_eq!(error, Some(CryptoError::WrongContext));
        }
        let error = ring.body_opener(&home, &body.wrapped_key, 2, 5).err();
        assert_eq!(
            error,
            Some(CryptoError::KeyVersionMismatch {
                declared: 2,
                actual: 1
            })
        );
    }

    #[test]
    fn wrapping_again_keeps_the_body_readable_without_the_old_key() {
        let dir = TestDir::new("body-rewrap");
        let ring = keyring(&dir);
        let context = context(1);
        let plain = plain(BODY_CHUNK + 9);
        let (frames, mut body) = seal(ring.body_sealer(&context).unwrap(), &plain, 5000);
        assert!(
            ring.rewrap_body_key(&context, &body.wrapped_key)
                .unwrap()
                .is_none()
        );
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        (body.wrapped_key, body.key_version) = ring
            .rewrap_body_key(&context, &body.wrapped_key)
            .unwrap()
            .unwrap();
        drop(ring);
        let ring = Keyring::open(&dir.keys(), needs(&[2])).unwrap();
        ring.retire(crate::KeyUnused::attest(1, 0).unwrap())
            .unwrap();
        assert_eq!(
            read(&mut opener(&ring, &context, &body), &frames),
            (plain, Ok(()))
        );
    }
}
