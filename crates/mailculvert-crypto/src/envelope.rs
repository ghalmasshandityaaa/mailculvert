//! Encryption of small values: secrets, addresses, envelopes and the data keys of bodies.
//!
//! `format 1 | key version 4 | key ID 4 | context tag 4 | nonce 24 | ciphertext | tag 16`
//!
//! The AEAD alone rejects every wrong key and wrong place. The key ID and the context tag only let the error say which
//! of them it was.

use std::{fmt::Display, io::Write};

use aws_lc_rs::{hmac, rand};
use chacha20poly1305::{AeadInOut, XNonce};
use mailculvert_domain::id::{ProjectId, WorkspaceId};

use crate::{CryptoError, Keyring, Secret, keyring::Key};

const FORMAT: u8 = 1;
const KEY_ID: usize = 5;
const CONTEXT_TAG: usize = 9;
const NONCE: usize = 13;
const HEADER: usize = 37;
const TAG: usize = 16;

/// Who owns a row. Not every table has a project or a workspace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tenant {
    Instance,
    Workspace(WorkspaceId),
    Project(WorkspaceId, ProjectId),
}

/// The place a value is sealed for. It opens nowhere else.
#[derive(Clone, Copy)]
pub struct FieldContext<'a> {
    pub table: &'a str,
    pub column: &'a str,
    pub row: &'a dyn Display,
    pub tenant: Tenant,
}

impl FieldContext<'_> {
    /// Length-prefixed parts, so that no two places encode to the same bytes.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192);
        push_part(&mut out, &self.table);
        push_part(&mut out, &self.column);
        push_part(&mut out, self.row);
        let (workspace, project) = match self.tenant {
            Tenant::Instance => (None, None),
            Tenant::Workspace(workspace) => (Some(workspace), None),
            Tenant::Project(workspace, project) => (Some(workspace), Some(project)),
        };
        // An absent ID is an empty part, which no ID can be.
        match workspace {
            Some(id) => push_part(&mut out, &id),
            None => push_part(&mut out, &""),
        }
        match project {
            Some(id) => push_part(&mut out, &id),
            None => push_part(&mut out, &""),
        }
        out
    }
}

pub(crate) fn push_part(out: &mut Vec<u8>, part: &dyn Display) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    // Writing to a Vec cannot fail.
    let _ = write!(out, "{part}");
    let len = (out.len() - start - 4) as u32;
    out[start..start + 4].copy_from_slice(&len.to_be_bytes());
}

/// The master key version a sealed value needs. Use it to find values that a rotation still has to wrap again.
pub fn key_version_of(sealed: &[u8]) -> Result<u32, CryptoError> {
    match sealed {
        [FORMAT, a, b, c, d, ..] if sealed.len() >= HEADER + TAG => {
            Ok(u32::from_be_bytes([*a, *b, *c, *d]))
        }
        _ => Err(CryptoError::Malformed),
    }
}

fn context_tag(key: &Key, context: &[u8]) -> [u8; 4] {
    let mut tag = [0; 4];
    tag.copy_from_slice(&hmac::sign(&key.context, context).as_ref()[..4]);
    tag
}

fn seal(key: &Key, mut context: Vec<u8>, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0; NONCE_LEN];
    rand::fill(&mut nonce).map_err(|_| CryptoError::Entropy)?;
    let mut out = Vec::with_capacity(HEADER + plaintext.len() + TAG);
    out.push(FORMAT);
    out.extend_from_slice(&key.version.to_be_bytes());
    out.extend_from_slice(&key.id);
    out.extend_from_slice(&context_tag(key, &context));
    context.extend_from_slice(&out);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(plaintext);
    let tag = key
        .cipher
        .encrypt_inout_detached(&XNonce::from(nonce), &context, (&mut out[HEADER..]).into())
        .map_err(|_| CryptoError::TooLarge)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

const NONCE_LEN: usize = HEADER - NONCE;

fn open(key: &Key, mut context: Vec<u8>, sealed: &[u8]) -> Result<Secret<Vec<u8>>, CryptoError> {
    if sealed[KEY_ID..CONTEXT_TAG] != key.id {
        return Err(CryptoError::WrongKey {
            version: key.version,
        });
    }
    if sealed[CONTEXT_TAG..NONCE] != context_tag(key, &context) {
        return Err(CryptoError::WrongContext);
    }
    context.extend_from_slice(&sealed[..NONCE]);
    let (body, tag) = sealed[HEADER..].split_at(sealed.len() - HEADER - TAG);
    let nonce = XNonce::try_from(&sealed[NONCE..HEADER]).map_err(|_| CryptoError::Malformed)?;
    let tag = tag.try_into().map_err(|_| CryptoError::Malformed)?;
    let mut plain = Secret::new(body.to_vec());
    key.cipher
        .decrypt_inout_detached(
            &nonce,
            &context,
            plain.expose_mut().as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| CryptoError::Damaged)?;
    Ok(plain)
}

impl Keyring {
    /// Seals under the active key version.
    pub fn seal_field(
        &self,
        context: &FieldContext<'_>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        seal(&self.active_key(), context.encode(), plaintext)
    }

    pub fn open_field(
        &self,
        context: &FieldContext<'_>,
        sealed: &[u8],
    ) -> Result<Secret<Vec<u8>>, CryptoError> {
        let key = self.key(key_version_of(sealed)?)?;
        open(&key, context.encode(), sealed)
    }

    /// Seals a value again under the active key version. `None` when it already is.
    pub fn rewrap_field(
        &self,
        context: &FieldContext<'_>,
        sealed: &[u8],
    ) -> Result<Option<Vec<u8>>, CryptoError> {
        if key_version_of(sealed)? == self.active_version() {
            return Ok(None);
        }
        let plaintext = self.open_field(context, sealed)?;
        self.seal_field(context, plaintext.expose()).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, aead::Payload};
    use proptest::prelude::*;

    use super::*;
    use crate::testing::{TestDir, hex, keyring, project, workspace};

    fn context(row: &dyn Display) -> FieldContext<'_> {
        FieldContext {
            table: "recipients",
            column: "address_enc",
            row,
            tenant: Tenant::Project(workspace(1), project(1)),
        }
    }

    /// draft-irtf-cfrg-xchacha-03, appendix A.3.1.
    #[test]
    fn cipher_matches_the_published_vector() {
        use chacha20poly1305::aead::Aead;
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, \
            sunscreen would be it.";
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let sealed = XChaCha20Poly1305::new(&key.into())
            .encrypt(&nonce.into(), Payload { msg, aad: &aad })
            .unwrap();
        let expected = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
            731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
            2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
            21f9664c97637da9768812f615c68b13b52e\
            c0875924c1c7987947deafd8780acf49";
        assert_eq!(sealed, hex(expected));
    }

    #[test]
    fn opens_only_in_its_own_place() {
        let dir = TestDir::new("field-place");
        let ring = keyring(&dir);
        let home = context(&"rcp_1");
        let sealed = ring.seal_field(&home, b"ann@example.com").unwrap();
        assert_eq!(
            ring.open_field(&home, &sealed).unwrap().expose(),
            b"ann@example.com"
        );

        let elsewhere = [
            FieldContext {
                row: &"rcp_2",
                ..home
            },
            FieldContext {
                table: "suppressions",
                ..home
            },
            FieldContext {
                column: "envelope_enc",
                ..home
            },
            FieldContext {
                tenant: Tenant::Project(workspace(2), project(1)),
                ..home
            },
            FieldContext {
                tenant: Tenant::Project(workspace(1), project(2)),
                ..home
            },
            FieldContext {
                tenant: Tenant::Workspace(workspace(1)),
                ..home
            },
            FieldContext {
                tenant: Tenant::Instance,
                ..home
            },
            // The boundary between two parts may not slide.
            FieldContext {
                table: "recipientsa",
                column: "ddress_enc",
                ..home
            },
        ];
        for place in elsewhere {
            assert_eq!(
                ring.open_field(&place, &sealed).unwrap_err(),
                CryptoError::WrongContext
            );
        }
    }

    #[test]
    fn the_place_is_authenticated_and_not_only_tagged() {
        let dir = TestDir::new("field-forged-tag");
        let ring = keyring(&dir);
        let (home, other) = (context(&"rcp_1"), context(&"rcp_2"));
        let mut sealed = ring.seal_field(&home, b"value").unwrap();
        let foreign = ring.seal_field(&other, b"value").unwrap();
        sealed[CONTEXT_TAG..NONCE].copy_from_slice(&foreign[CONTEXT_TAG..NONCE]);
        assert_eq!(
            ring.open_field(&other, &sealed).unwrap_err(),
            CryptoError::Damaged
        );
    }

    #[test]
    fn names_the_key_problem() {
        let (dir, foreign_dir) = (TestDir::new("field-key"), TestDir::new("field-foreign-key"));
        let (ring, foreign) = (keyring(&dir), keyring(&foreign_dir));
        let home = context(&"rcp_1");
        let mut sealed = foreign.seal_field(&home, b"value").unwrap();
        assert_eq!(
            ring.open_field(&home, &sealed).unwrap_err(),
            CryptoError::WrongKey { version: 1 }
        );
        sealed[4] = 9;
        assert_eq!(
            ring.open_field(&home, &sealed).unwrap_err(),
            CryptoError::KeyMissing { version: 9 }
        );

        // A row that claims another existing version.
        let mut sealed = ring.seal_field(&home, b"value").unwrap();
        assert_eq!(ring.add_version().unwrap(), 2);
        sealed[4] = 2;
        assert_eq!(
            ring.open_field(&home, &sealed).unwrap_err(),
            CryptoError::WrongKey { version: 2 }
        );
    }

    #[test]
    fn equal_values_do_not_look_equal() {
        let dir = TestDir::new("field-nonce");
        let ring = keyring(&dir);
        let home = context(&"rcp_1");
        let (a, b) = (
            ring.seal_field(&home, b"same").unwrap(),
            ring.seal_field(&home, b"same").unwrap(),
        );
        assert_ne!(a[NONCE..], b[NONCE..]);
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(64) })]
        #[test]
        fn rejects_every_flipped_bit_and_every_cut(plain in prop::collection::vec(any::<u8>(), 0..40), bit in any::<prop::sample::Index>()) {
            let dir = TestDir::new("field-flip");
            let ring = keyring(&dir);
            let home = context(&"rcp_1");
            let sealed = ring.seal_field(&home, &plain).unwrap();
            let mut flipped = sealed.clone();
            let bit = bit.index(sealed.len() * 8);
            flipped[bit / 8] ^= 1 << (bit % 8);
            let error = ring.open_field(&home, &flipped).unwrap_err();
            if bit / 8 >= NONCE {
                prop_assert_eq!(error, CryptoError::Damaged);
            }
            for len in 0..sealed.len() {
                prop_assert!(ring.open_field(&home, &sealed[..len]).is_err());
            }
        }
    }
}
