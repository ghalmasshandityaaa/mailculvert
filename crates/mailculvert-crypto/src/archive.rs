//! Encryption of backups: a stream of any length under a fresh key, which the active master key wraps.
//!
//! ```text
//! header   magic 8 | backup ID 16 | wrapped file key 85
//! frames   length 4, the highest bit marks the last one | ciphertext | tag 16
//! ```
//!
//! The construction is the one of message bodies (`body.rs`). Every frame authenticates the header, its own position and
//! whether it is the last one, so a changed byte, a missing or moved frame and a cut end are all found.

use aead_stream::{NewStream, StreamBE32, StreamPrimitive};
use aws_lc_rs::rand;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use mailculvert_domain::id::BackupId;

use crate::{CryptoError, FieldContext, Keyring, Secret, Tenant};

const MAGIC: &[u8; 8] = b"mcvbak1\n";
const ID: usize = 8;
const KEY: usize = 24;
/// The size of the header.
pub const ARCHIVE_HEADER: usize = KEY + 37 + 32 + 16;
/// The largest plaintext of one frame.
pub const ARCHIVE_CHUNK: usize = 64 * 1024;
/// The largest frame without its length.
pub const ARCHIVE_FRAME: usize = ARCHIVE_CHUNK + 16;

struct Position {
    stream: StreamBE32<XChaCha20Poly1305>,
    header: Vec<u8>,
    index: u32,
}

impl Position {
    fn new(file_key: &[u8; 32], header: Vec<u8>) -> Self {
        let cipher = XChaCha20Poly1305::new(file_key.into());
        Self {
            stream: StreamBE32::from_aead(cipher, &Default::default()),
            header,
            index: 0,
        }
    }

    fn advance(&mut self) -> Result<(), CryptoError> {
        self.index = self.index.checked_add(1).ok_or(CryptoError::TooLarge)?;
        Ok(())
    }
}

pub struct ArchiveSealer(Position);

pub struct ArchiveOpener(Position);

impl ArchiveSealer {
    /// Encrypts one chunk in place and appends the tag. Nothing may follow the last one.
    pub fn seal(&mut self, chunk: &mut Vec<u8>, last: bool) -> Result<(), CryptoError> {
        let at = &mut self.0;
        at.stream
            .encrypt_in_place(at.index, last, &at.header, chunk)
            .map_err(|_| CryptoError::TooLarge)?;
        at.advance()
    }
}

impl ArchiveOpener {
    /// Decrypts one frame in place and removes the tag. After an error its content is of no use.
    pub fn open(&mut self, frame: &mut Vec<u8>, last: bool) -> Result<(), CryptoError> {
        let at = &mut self.0;
        at.stream
            .decrypt_in_place(at.index, last, &at.header, frame)
            .map_err(|_| CryptoError::ChunkDamaged { index: at.index })?;
        at.advance()
    }
}

fn place(id: &BackupId) -> FieldContext<'_> {
    FieldContext {
        table: "backup file",
        column: "file_key",
        row: id,
        tenant: Tenant::Instance,
    }
}

impl Keyring {
    /// The header to write first, and what encrypts the rest.
    pub fn begin_archive(&self, id: BackupId) -> Result<(Vec<u8>, ArchiveSealer), CryptoError> {
        let mut file_key = Secret::new([0; 32]);
        rand::fill(file_key.expose_mut()).map_err(|_| CryptoError::Entropy)?;
        let mut header = Vec::with_capacity(ARCHIVE_HEADER);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&id.bits().to_be_bytes());
        header.extend_from_slice(&self.seal_field(&place(&id), file_key.expose())?);
        let position = Position::new(file_key.expose(), header.clone());
        Ok((header, ArchiveSealer(position)))
    }

    /// Fails with `Malformed` when this is not a backup, or one of a format that this version does not know.
    pub fn open_archive(
        &self,
        header: &[u8; ARCHIVE_HEADER],
    ) -> Result<(BackupId, ArchiveOpener), CryptoError> {
        if header[..ID] != *MAGIC {
            return Err(CryptoError::Malformed);
        }
        let mut bits = [0; 16];
        bits.copy_from_slice(&header[ID..KEY]);
        let id = BackupId::from_bits(u128::from_be_bytes(bits));
        let file_key = self.open_field(&place(&id), &header[KEY..])?;
        let file_key = file_key.expose().as_slice().try_into();
        let file_key = file_key.map_err(|_| CryptoError::Malformed)?;
        let position = Position::new(file_key, header.to_vec());
        Ok((id, ArchiveOpener(position)))
    }
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::time::Timestamp;

    use super::*;
    use crate::testing::{TestDir, keyring};

    fn id() -> BackupId {
        BackupId::new(Timestamp::from_micros(0), [7; 10])
    }

    fn sealed(ring: &Keyring) -> ([u8; ARCHIVE_HEADER], Vec<(Vec<u8>, bool)>) {
        let (header, mut sealer) = ring.begin_archive(id()).unwrap();
        let mut frames = Vec::new();
        for (text, last) in [("one", false), ("two", false), ("three", true)] {
            let mut frame = text.as_bytes().to_vec();
            sealer.seal(&mut frame, last).unwrap();
            frames.push((frame, last));
        }
        (header.try_into().unwrap(), frames)
    }

    fn read(
        ring: &Keyring,
        header: &[u8; ARCHIVE_HEADER],
        frames: &[(Vec<u8>, bool)],
    ) -> Result<Vec<Vec<u8>>, CryptoError> {
        let (found, mut opener) = ring.open_archive(header)?;
        assert_eq!(found, id());
        let mut plain = Vec::new();
        for (frame, last) in frames {
            let mut frame = frame.clone();
            opener.open(&mut frame, *last)?;
            plain.push(frame);
        }
        Ok(plain)
    }

    #[test]
    fn every_changed_byte_and_moved_frame_is_found() {
        let dir = TestDir::new("archive");
        let ring = keyring(&dir);
        let (header, frames) = sealed(&ring);
        let plain = read(&ring, &header, &frames).unwrap();
        assert_eq!(plain, [&b"one"[..], b"two", b"three"]);

        for byte in 0..header.len() {
            let mut bad = header;
            bad[byte] ^= 1;
            assert!(ring.open_archive(&bad).is_err(), "header byte {byte}");
        }
        for (n, (frame, _)) in frames.iter().enumerate() {
            for byte in 0..frame.len() {
                let mut bad = frames.clone();
                bad[n].0[byte] ^= 1;
                let index = n as u32;
                let expected = Err(CryptoError::ChunkDamaged { index });
                assert_eq!(read(&ring, &header, &bad), expected);
            }
        }
        let mut swapped = frames.clone();
        swapped.swap(0, 1);
        assert!(read(&ring, &header, &swapped).is_err());
        // The end of a cut file cannot be passed off as the real one.
        let mut cut = frames[..2].to_vec();
        cut[1].1 = true;
        assert!(read(&ring, &header, &cut).is_err());
        // Nor can the frames of one backup be put behind the header of another.
        let (other, _) = sealed(&ring);
        assert!(read(&ring, &other, &frames).is_err());
    }

    #[test]
    fn another_installation_is_named_as_the_cause() {
        let (dir, other) = (TestDir::new("archive-own"), TestDir::new("archive-other"));
        let (header, _) = sealed(&keyring(&dir));
        let error = keyring(&other).open_archive(&header).err();
        assert_eq!(error, Some(CryptoError::WrongKey { version: 1 }));
    }
}
