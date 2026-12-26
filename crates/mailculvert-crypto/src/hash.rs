//! Keyed hashes: address search and suppression, the audit chain, and access tokens.

use std::fmt;

use aws_lc_rs::{constant_time::verify_slices_are_equal, hmac, rand};
use mailculvert_domain::{
    id::{UserId, WorkspaceId},
    submission::EmailAddress,
};

use crate::{CryptoError, Keyring, Secret, envelope::push_part};

/// Crockford base32 in lowercase, as in entity IDs. It has no underscore, which separates the parts of a token.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const LOOKUP_LEN: usize = 16;
const SECRET_LEN: usize = 32;
const RECOVERY_LEN: usize = 16;

fn finish(context: hmac::Context) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(context.sign().as_ref());
    out
}

/// The MAC of one audit entry and the key version its row records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditMac {
    pub key_version: u32,
    pub mac: [u8; 32],
}

fn audit_context(
    key: &hmac::Key,
    version: u32,
    previous: &[u8; 32],
    fields: &[Option<&[u8]>],
) -> hmac::Context {
    let mut context = hmac::Context::with_key(key);
    context.update(&version.to_be_bytes());
    context.update(previous);
    for field in fields {
        match field {
            None => context.update(&[0]),
            Some(value) => {
                context.update(&[1]);
                context.update(&(value.len() as u64).to_be_bytes());
                context.update(value);
            }
        }
    }
    context
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    ApiKey,
    SmtpPassword,
    Session,
    SetupCode,
    ServiceAccount,
    Invitation,
    /// Lets a super administrator back in, from the server's console.
    AdminRecovery,
}

impl TokenKind {
    const ALL: [Self; 7] = [
        Self::ApiKey,
        Self::SmtpPassword,
        Self::Session,
        Self::SetupCode,
        Self::ServiceAccount,
        Self::Invitation,
        Self::AdminRecovery,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api",
            Self::SmtpPassword => "smtp",
            Self::Session => "session",
            Self::SetupCode => "setup",
            Self::ServiceAccount => "service",
            Self::Invitation => "invite",
            Self::AdminRecovery => "recover",
        }
    }
}

/// A new token. Show `token` once; store `lookup` and `verifier`.
#[derive(Debug)]
pub struct IssuedToken {
    pub token: Secret<String>,
    pub lookup: String,
    pub verifier: [u8; 32],
}

/// A well-formed token from a client, not yet verified.
#[derive(Clone, Copy)]
pub struct ParsedToken<'a> {
    text: &'a str,
    kind: TokenKind,
}

impl fmt::Debug for ParsedToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedToken")
            .field("kind", &self.kind)
            .field("lookup", &self.lookup())
            .finish_non_exhaustive()
    }
}

impl<'a> ParsedToken<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        let (kind, rest) = text.strip_prefix("mc_")?.split_once('_')?;
        let kind = TokenKind::ALL
            .into_iter()
            .find(|known| known.as_str() == kind)?;
        let (lookup, secret) = rest.split_once('_')?;
        let well_formed = |part: &str, len| {
            part.len() == len && part.bytes().all(|byte| ALPHABET.contains(&byte))
        };
        (well_formed(lookup, LOOKUP_LEN) && well_formed(secret, SECRET_LEN))
            .then_some(Self { text, kind })
    }

    pub const fn kind(&self) -> TokenKind {
        self.kind
    }

    /// The public half, to find the row that holds the verifier.
    pub fn lookup(&self) -> &'a str {
        let end = self.text.len() - SECRET_LEN - 1;
        &self.text[end - LOOKUP_LEN..end]
    }
}

impl Keyring {
    /// For exact search and suppression. The workspace is part of the hash, so equal addresses in two workspaces do not
    /// look equal. Survives master key rotation.
    pub fn address_hash(&self, workspace: WorkspaceId, address: &EmailAddress) -> [u8; 32] {
        let mut input = Vec::with_capacity(96);
        push_part(&mut input, &workspace);
        push_part(&mut input, &address.as_str());
        let mut context = hmac::Context::with_key(&self.address);
        context.update(&input);
        finish(context)
    }

    /// `fields` are all other columns of the entry in a fixed order. The first entry follows 32 zero bytes.
    pub fn audit_mac(&self, previous: &[u8; 32], fields: &[Option<&[u8]>]) -> AuditMac {
        let (key_version, key) = self.active_audit_key();
        AuditMac {
            key_version,
            mac: finish(audit_context(&key, key_version, previous, fields)),
        }
    }

    /// Also works for entries of a retired key version.
    pub fn verify_audit_mac(
        &self,
        previous: &[u8; 32],
        fields: &[Option<&[u8]>],
        stored: &AuditMac,
    ) -> Result<(), CryptoError> {
        let version = stored.key_version;
        let key = self.audit_key(version)?;
        let expected = finish(audit_context(&key, version, previous, fields));
        verify_slices_are_equal(&expected, &stored.mac).map_err(|_| CryptoError::AuditMismatch)
    }

    /// Issues `mc_<kind>_<lookup>_<secret>` with 160 random bits in the secret.
    pub fn issue_token(&self, kind: TokenKind) -> Result<IssuedToken, CryptoError> {
        let mut random = Secret::new([0; LOOKUP_LEN + SECRET_LEN]);
        rand::fill(random.expose_mut()).map_err(|_| CryptoError::Entropy)?;
        let mut token = Secret::new(String::with_capacity(80));
        let text = token.expose_mut();
        text.push_str("mc_");
        text.push_str(kind.as_str());
        for (index, byte) in random.expose().iter().enumerate() {
            if index == 0 || index == LOOKUP_LEN {
                text.push('_');
            }
            // 256 is a multiple of 32, so every character is equally likely.
            text.push(char::from(ALPHABET[usize::from(byte % 32)]));
        }
        let end = text.len() - SECRET_LEN - 1;
        let lookup = text[end - LOOKUP_LEN..end].to_owned();
        let verifier = self.token_verifier(text);
        Ok(IssuedToken {
            token,
            lookup,
            verifier,
        })
    }

    /// Compares in constant time.
    pub fn verify_token(&self, token: &ParsedToken<'_>, verifier: &[u8]) -> bool {
        verify_slices_are_equal(&self.token_verifier(token.text), verifier).is_ok()
    }

    /// A second factor to write down: `xxxx-xxxx-xxxx-xxxx`, with 80 random bits. Show it once and store
    /// the verifier.
    pub fn issue_recovery_code(
        &self,
        user: UserId,
    ) -> Result<(Secret<String>, [u8; 32]), CryptoError> {
        let mut random = Secret::new([0; RECOVERY_LEN]);
        rand::fill(random.expose_mut()).map_err(|_| CryptoError::Entropy)?;
        let mut code = Secret::new(String::with_capacity(RECOVERY_LEN + 3));
        for (index, byte) in random.expose().iter().enumerate() {
            if index > 0 && index % 4 == 0 {
                code.expose_mut().push('-');
            }
            let digit = ALPHABET[usize::from(byte % 32)];
            code.expose_mut().push(char::from(digit));
        }
        let verifier = self
            .recovery_code_verifier(user, code.expose())
            .ok_or(CryptoError::Malformed)?;
        Ok((code, verifier))
    }

    /// `None` when the text cannot be such a code. Case, spaces and hyphens do not matter.
    pub fn recovery_code_verifier(&self, user: UserId, text: &str) -> Option<[u8; 32]> {
        let mut code = Secret::new(String::with_capacity(RECOVERY_LEN));
        for c in text.chars().filter(|c| !matches!(c, ' ' | '-')) {
            let c = c.to_ascii_lowercase();
            let known = u8::try_from(c).is_ok_and(|byte| ALPHABET.contains(&byte));
            if !known || code.expose().len() == RECOVERY_LEN {
                return None;
            }
            code.expose_mut().push(c);
        }
        if code.expose().len() < RECOVERY_LEN {
            return None;
        }
        // No token starts like this.
        let mut context = hmac::Context::with_key(&self.token);
        context.update(format!("recovery\0{user}\0").as_bytes());
        context.update(code.expose().as_bytes());
        Some(finish(context))
    }

    /// Covers the whole text, so a verifier fits neither another kind nor another lookup.
    fn token_verifier(&self, text: &str) -> [u8; 32] {
        let mut context = hmac::Context::with_key(&self.token);
        context.update(text.as_bytes());
        finish(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{TestDir, hex, keyring, needs, workspace};

    /// RFC 4231, test case 2.
    #[test]
    fn hmac_matches_the_published_vector() {
        let mut context = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, b"Jefe"));
        context.update(b"what do ya want ");
        context.update(b"for nothing?");
        assert_eq!(
            finish(context).as_slice(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn address_hashes_survive_rotation_and_differ_between_workspaces() {
        let dir = TestDir::new("hash-address");
        let ring = keyring(&dir);
        let address = |text: &str| text.parse::<EmailAddress>().unwrap();
        let before = ring.address_hash(workspace(1), &address("ann@example.com"));
        assert_eq!(
            before,
            ring.address_hash(workspace(1), &address("ann@EXAMPLE.com"))
        );
        assert_ne!(
            before,
            ring.address_hash(workspace(1), &address("bob@example.com"))
        );
        assert_ne!(
            before,
            ring.address_hash(workspace(2), &address("ann@example.com"))
        );
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        drop(ring);
        let ring = Keyring::open(&dir.keys(), needs(&[])).unwrap();
        ring.retire(crate::KeyUnused::attest(1, 0).unwrap())
            .unwrap();
        assert_eq!(
            before,
            ring.address_hash(workspace(1), &address("ann@example.com"))
        );
    }

    #[test]
    fn each_purpose_and_each_installation_has_its_own_key() {
        let (dir, other) = (
            TestDir::new("hash-purpose"),
            TestDir::new("hash-purpose-other"),
        );
        let (ring, other) = (keyring(&dir), keyring(&other));
        let key = ring.active_key();
        let audit = ring.active_audit_key().1;
        let macs = [
            &ring.address,
            &ring.token,
            &audit,
            &key.context,
            &other.address,
            &other.token,
        ]
        .map(|key| hmac::sign(key, b"same input").as_ref().to_vec());
        for (index, mac) in macs.iter().enumerate() {
            assert!(!macs[..index].contains(mac), "{index}");
        }
    }

    #[test]
    fn the_audit_chain_detects_edits_removal_and_reordering() {
        let dir = TestDir::new("hash-audit");
        let ring = keyring(&dir);
        let entries: [&[Option<&[u8]>]; 3] = [
            &[Some(b"login"), None],
            &[Some(b"create"), Some(b"")],
            &[Some(b"delete"), Some(b"x")],
        ];
        let mut previous = [0; 32];
        let macs = entries.map(|fields| {
            let mac = ring.audit_mac(&previous, fields);
            previous = mac.mac;
            mac
        });
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        assert_eq!(
            ring.verify_audit_mac(&[0; 32], entries[0], &macs[0]),
            Ok(())
        );
        assert_eq!(
            ring.verify_audit_mac(&macs[0].mac, entries[1], &macs[1]),
            Ok(())
        );
        assert_eq!(
            ring.verify_audit_mac(&macs[1].mac, entries[2], &macs[2]),
            Ok(())
        );

        let broken = Err(CryptoError::AuditMismatch);
        assert_eq!(
            ring.verify_audit_mac(&macs[0].mac, &[Some(b"create"), None], &macs[1]),
            broken
        );
        assert_eq!(
            ring.verify_audit_mac(&macs[0].mac, &[Some(b"creat"), Some(b"e")], &macs[1]),
            broken
        );
        assert_eq!(
            ring.verify_audit_mac(&macs[0].mac, entries[2], &macs[2]),
            broken
        );
        let moved = AuditMac {
            key_version: 2,
            ..macs[0]
        };
        assert_eq!(ring.verify_audit_mac(&[0; 32], entries[0], &moved), broken);
        let unknown = AuditMac {
            key_version: 3,
            ..macs[0]
        };
        assert_eq!(
            ring.verify_audit_mac(&[0; 32], entries[0], &unknown),
            Err(CryptoError::KeyMissing { version: 3 })
        );
        // New entries continue the chain under the new key.
        assert_eq!(ring.audit_mac(&macs[2].mac, entries[0]).key_version, 2);
    }

    #[test]
    fn tokens_have_the_documented_form_and_verify() {
        let dir = TestDir::new("hash-token");
        let ring = keyring(&dir);
        for kind in TokenKind::ALL {
            let issued = ring.issue_token(kind).unwrap();
            let text = issued.token.expose();
            let parts: Vec<&str> = text.split('_').collect();
            assert_eq!(parts[..3], ["mc", kind.as_str(), &issued.lookup]);
            assert_eq!((parts.len(), parts[2].len(), parts[3].len()), (4, 16, 32));
            let parsed = ParsedToken::parse(text).unwrap();
            assert_eq!(
                (parsed.kind(), parsed.lookup()),
                (kind, issued.lookup.as_str())
            );
            assert!(ring.verify_token(&parsed, &issued.verifier));
            assert!(!format!("{issued:?} {parsed:?}").contains(parts[3]));

            let other = ring.issue_token(kind).unwrap();
            assert!(!ring.verify_token(&parsed, &other.verifier));
            assert!(!ring.verify_token(&parsed, &issued.verifier[..31]));
            assert!(!ring.verify_token(&parsed, &[]));
        }
    }

    #[test]
    fn a_recovery_code_fits_one_user_however_it_is_typed() {
        let dir = TestDir::new("hash-recovery");
        let ring = keyring(&dir);
        let user = |n| UserId::new(mailculvert_domain::time::Timestamp::from_micros(0), [n; 10]);
        let (code, verifier) = ring.issue_recovery_code(user(1)).unwrap();
        let text = code.expose();
        assert_eq!(text.len(), 19);
        for typed in [
            text.clone(),
            text.to_uppercase(),
            text.replace('-', ""),
            text.replace('-', " "),
        ] {
            assert_eq!(ring.recovery_code_verifier(user(1), &typed), Some(verifier));
        }
        assert_ne!(ring.recovery_code_verifier(user(2), text), Some(verifier));
        for bad in ["", "123456", &text[1..], &format!("{text}0"), "é"] {
            assert_eq!(ring.recovery_code_verifier(user(1), bad), None, "{bad}");
        }
    }

    #[test]
    fn a_verifier_does_not_fit_another_kind() {
        let dir = TestDir::new("hash-kind");
        let ring = keyring(&dir);
        let issued = ring.issue_token(TokenKind::SmtpPassword).unwrap();
        let as_api = issued.token.expose().replace("mc_smtp_", "mc_api_");
        assert!(!ring.verify_token(&ParsedToken::parse(&as_api).unwrap(), &issued.verifier));
    }

    #[test]
    fn refuses_malformed_tokens() {
        let (lookup, secret) = ("0123456789abcdef", "0123456789abcdefghjkmnpqrstvwxyz");
        assert!(ParsedToken::parse(&format!("mc_api_{lookup}_{secret}")).is_some());
        for bad in [
            String::new(),
            "mc_api_".into(),
            format!("mc_admin_{lookup}_{secret}"),
            format!("xx_api_{lookup}_{secret}"),
            format!("mc_api_{lookup}_{secret}0"),
            format!("mc_api_{lookup}_{}", &secret[1..]),
            format!("mc_api_{lookup}_{}", secret.to_uppercase()),
            format!("mc_api_{}é_{secret}", &lookup[2..]),
            format!("mc_api_{lookup}_{secret}\n"),
        ] {
            assert!(ParsedToken::parse(&bad).is_none(), "{bad:?}");
        }
    }
}
