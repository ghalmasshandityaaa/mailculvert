//! The keys in one file, encrypted with a passphrase, to keep away from the backups.
//!
//! ```text
//! magic 8 | memory KiB 4 | passes 4 | salt 16 | nonce 24 | ciphertext | tag 16
//! plaintext: active version 4, then per version: length 4 | content of its key file
//! ```

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInOut, XNonce};

use super::*;

const EXPORT_MAGIC: &[u8; 8] = b"mcvkex1\n";
const SALT: usize = 16;
const NONCE: usize = 32;
const HEADER: usize = 56;
const TAG: usize = 16;
/// Used a few times in the life of an installation, so it may cost far more than a sign-in.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 4;
/// What a file may ask for. A forged one must not use up the memory of the machine.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_PASSES: u32 = 64;
const MIN_PASSPHRASE: usize = 12;

fn cipher(
    passphrase: &Secret<String>,
    salt: &[u8],
    memory: u32,
    passes: u32,
) -> Result<XChaCha20Poly1305, KeyringError> {
    let params =
        Params::new(memory, passes, 1, Some(32)).map_err(|_| KeyringError::ExportMalformed)?;
    let mut key = Secret::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.expose().as_bytes(), salt, key.expose_mut())
        .map_err(|_| KeyringError::ExportMalformed)?;
    Ok(XChaCha20Poly1305::new(key.expose().into()))
}

fn number(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?))
}

impl Keyring {
    /// All versions, retired ones too. Takes about a second, on purpose.
    pub fn export(&self, passphrase: &Secret<String>) -> Result<Vec<u8>, KeyringError> {
        if passphrase.expose().chars().count() < MIN_PASSPHRASE {
            return Err(KeyringError::PassphraseTooShort {
                least: MIN_PASSPHRASE,
            });
        }
        let _changing = self.begin_change()?;
        let mut plain = Secret::new(self.active_version().to_be_bytes().to_vec());
        for version in versions_on_disk(&self.directory)? {
            // Checks the file, so that a damaged one is not found out when it is needed.
            load(&self.directory, version)?;
            let mut file = Secret::new([0; FILE_LEN]);
            let path = self.directory.join(key_name(version));
            let len = read_private(&path, file.expose_mut())?
                .map_err(|source| KeyringError::KeyUnreadable { version, source })?;
            let out = plain.expose_mut();
            // Before it grows, or the old memory would keep a copy.
            let mut larger = Vec::with_capacity(out.len() + 4 + len);
            larger.extend_from_slice(out);
            larger.extend_from_slice(&(len as u32).to_be_bytes());
            larger.extend_from_slice(&file.expose()[..len]);
            plain = Secret::new(larger);
        }

        let mut out = Vec::with_capacity(HEADER + plain.expose().len() + TAG);
        out.extend_from_slice(EXPORT_MAGIC);
        out.extend_from_slice(&MEMORY_KIB.to_be_bytes());
        out.extend_from_slice(&PASSES.to_be_bytes());
        out.resize(HEADER, 0);
        rand::fill(&mut out[SALT..]).map_err(|_| KeyringError::Entropy)?;
        let cipher = cipher(passphrase, &out[SALT..NONCE], MEMORY_KIB, PASSES)?;
        let nonce = XNonce::try_from(&out[NONCE..]).map_err(|_| KeyringError::Entropy)?;
        let header = out.clone();
        let body = plain.expose_mut();
        let tag = cipher
            .encrypt_inout_detached(&nonce, &header, body.as_mut_slice().into())
            .map_err(|_| KeyringError::ExportMalformed)?;
        out.extend_from_slice(body);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Creates the key directory from an export. Refuses a directory that holds keys. Nothing is written unless the
    /// passphrase is right and the file is whole.
    pub fn import(
        directory: &Path,
        export: &[u8],
        passphrase: &Secret<String>,
    ) -> Result<Self, KeyringError> {
        if export.len() < HEADER + TAG || export[..8] != *EXPORT_MAGIC {
            return Err(KeyringError::ExportMalformed);
        }
        let (memory, passes) = (number(&export[8..]), number(&export[12..]));
        let (Some(memory @ 1..=MAX_MEMORY_KIB), Some(passes @ 1..=MAX_PASSES)) = (memory, passes)
        else {
            return Err(KeyringError::ExportMalformed);
        };
        let (header, rest) = export.split_at(HEADER);
        let (body, tag) = rest.split_at(rest.len() - TAG);
        let cipher = cipher(passphrase, &header[SALT..NONCE], memory, passes)?;
        let malformed = |_| KeyringError::ExportMalformed;
        let nonce = XNonce::try_from(&header[NONCE..]).map_err(malformed)?;
        let tag = tag.try_into().map_err(malformed)?;
        let mut plain = Secret::new(body.to_vec());
        cipher
            .decrypt_inout_detached(
                &nonce,
                header,
                plain.expose_mut().as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| KeyringError::ExportNotOpened)?;

        let mut rest = plain.expose().as_slice();
        let active = number(rest).ok_or(KeyringError::ExportMalformed)?;
        rest = &rest[4..];
        let mut files = Vec::new();
        while !rest.is_empty() {
            let len = number(rest).ok_or(KeyringError::ExportMalformed)? as usize;
            let file = rest.get(4..4 + len).filter(|file| file.len() >= MASTER);
            let file = file.ok_or(KeyringError::ExportMalformed)?;
            let version = number(&file[8..]).ok_or(KeyringError::ExportMalformed)?;
            files.push((version, file));
            rest = &rest[4 + len..];
        }

        let open = prepare_directory(directory)?;
        let changing = lock_changes(directory)?;
        if !versions_on_disk(directory)?.is_empty() {
            return Err(KeyringError::KeysExist);
        }
        for (version, file) in files {
            persist(directory, &key_name(version), file)?;
        }
        // Last: without it a directory from an interrupted import does not open.
        persist(directory, ACTIVE, format!("{active}\n").as_bytes())?;
        drop(changing);
        Self::load(directory, open, RequiredVersions::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestDir, keyring};

    fn secret(text: &str) -> Secret<String> {
        Secret::new(text.to_owned())
    }

    #[test]
    fn an_export_opens_only_with_its_passphrase_and_whole() {
        let (dir, target) = (TestDir::new("export"), TestDir::new("import"));
        let ring = keyring(&dir);
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        ring.retire(KeyUnused::attest(1, 0).unwrap()).unwrap();
        let mac = ring.audit_mac(&[0; 32], &[]);
        assert!(matches!(
            ring.export(&secret("too short")),
            Err(KeyringError::PassphraseTooShort { least: 12 })
        ));
        let passphrase = secret("a long passphrase");
        let export = ring.export(&passphrase).unwrap();
        let master = fs::read(dir.keys().join("key-2")).unwrap();
        let holds = |part: &[u8]| export.windows(part.len()).any(|found| found == part);
        assert!(!holds(&master[MASTER..ROOT]));

        let import = |export: &[u8], passphrase| {
            Keyring::import(&target.keys(), export, &secret(passphrase)).err()
        };
        assert!(matches!(
            import(&export, "a long passphrasf"),
            Some(KeyringError::ExportNotOpened)
        ));
        assert!(import(&export[..export.len() - 1], "a long passphrase").is_some());
        for byte in [0, SALT, NONCE, HEADER, export.len() - 1] {
            let mut bad = export.clone();
            bad[byte] ^= 1;
            assert!(import(&bad, "a long passphrase").is_some(), "byte {byte}");
        }
        assert!(!target.keys().exists(), "a refused import writes nothing");

        let copy = Keyring::import(&target.keys(), &export, &passphrase).unwrap();
        assert_eq!((copy.versions(), copy.active_version()), (vec![2], 2));
        assert_eq!(copy.verify_audit_mac(&[0; 32], &[], &mac), Ok(()));
        drop(copy);
        assert!(matches!(
            Keyring::import(&target.keys(), &export, &passphrase),
            Err(KeyringError::KeysExist)
        ));
    }
}
