//! Keyring, encryption at rest, keyed hashes, tokens and password hashing.
//!
//! Everything here is synchronous except [`PasswordHasher`]. [`Keyring`] methods that change the key directory block
//! on `fsync`; call them outside the async executor.

mod archive;
mod body;
mod envelope;
mod hash;
mod keyring;
mod password;
mod secret;
#[cfg(test)]
mod testing;

pub use archive::{ARCHIVE_CHUNK, ARCHIVE_FRAME, ARCHIVE_HEADER, ArchiveOpener, ArchiveSealer};
pub use body::{BODY_CHUNK, BodyContext, BodyOpener, BodySealer, SealedBody, ciphertext_len};
pub use envelope::{FieldContext, Tenant, key_version_of};
pub use hash::{AuditMac, IssuedToken, ParsedToken, TokenKind};
pub use keyring::{KeyUnused, Keyring, KeyringError, NoEncryptedData, RequiredVersions};
pub use password::{PasswordError, PasswordHasher, Verdict};
pub use secret::Secret;

/// Why data could not be sealed or opened. Every kind of damage has its own variant; none carries data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("the system random source failed")]
    Entropy,
    #[error("the ciphertext has an unknown format")]
    Malformed,
    #[error("master key version {version} is not in the keyring")]
    KeyMissing { version: u32 },
    #[error("master key version {version} is retired: it only verifies audit entries")]
    KeyRetired { version: u32 },
    /// The keyring holds a different key under this version, for example one from another installation.
    #[error("master key version {version} is not the key that sealed this value")]
    WrongKey { version: u32 },
    #[error("the value was sealed under key version {actual}, but its row says {declared}")]
    KeyVersionMismatch { declared: u32, actual: u32 },
    /// The value was sealed for another table, column, row or tenant.
    #[error("the value belongs to another place")]
    WrongContext,
    #[error("the ciphertext is damaged")]
    Damaged,
    #[error("chunk {index} of the body is damaged")]
    ChunkDamaged { index: u32 },
    #[error("chunk {found} of the body is at position {expected}")]
    ChunkOutOfOrder { expected: u32, found: u32 },
    #[error("the body is truncated")]
    Truncated,
    #[error("the body has data after its end")]
    TrailingData,
    #[error("the body is too large")]
    TooLarge,
    #[error("the audit entry does not match its chain")]
    AuditMismatch,
}
