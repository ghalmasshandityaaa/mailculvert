//! What members hold in their hands: an authenticator app and a passkey.
#![allow(
    clippy::expect_used,
    reason = "clippy.toml allows it in test functions, but not in the tools that they use"
)]

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use mailculvert_domain::time::Timestamp;
use serde_json::{Value, json};
use totp_rs::{Algorithm, Builder, Secret};

/// The code that an authenticator app shows for a secret in base32.
///
/// # Panics
/// When the secret is not valid.
pub fn totp_code(secret: &str, now: Timestamp) -> String {
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(Secret::try_from_base32(secret).expect("no base32"))
        .with_account_name("test")
        .build();
    let totp = totp.expect("no secret");
    let seconds = u64::try_from(now.as_micros() / 1_000_000).unwrap_or(0);
    totp.generate(seconds).to_string()
}

/// Without padding.
pub fn base64url(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..=chunk.len() {
            text.push(char::from(DIGITS[(bits >> (18 - 6 * i) & 63) as usize]));
        }
    }
    text
}

/// Browser and authenticator in one: a discoverable P-256 credential that always verifies its user.
pub struct SoftPasskey {
    key: EcdsaKeyPair,
    id: [u8; 32],
    user: String,
    pub counter: u32,
    /// The page that the browser shows. A browser writes it into what is signed.
    pub origin: String,
}

const PRESENT_AND_VERIFIED: u8 = 0x05;
const HAS_CREDENTIAL: u8 = 0x40;

impl SoftPasskey {
    /// # Panics
    /// When the system has no randomness.
    pub fn new(origin: &str) -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING);
        let mut id = [0; 32];
        aws_lc_rs::rand::fill(&mut id).expect("no randomness");
        Self {
            key: key.expect("no randomness"),
            id,
            user: String::new(),
            counter: 0,
            origin: origin.to_owned(),
        }
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        let data = json!({ "type": kind, "challenge": options["challenge"], "origin": self.origin,
            "crossOrigin": false });
        data.to_string().into_bytes()
    }

    fn authenticator_data(&mut self, site: &Value, flags: u8) -> Vec<u8> {
        self.counter += 1;
        let site = site.as_str().unwrap_or_default();
        let mut data = digest(&SHA256, site.as_bytes()).as_ref().to_vec();
        data.push(flags);
        data.extend(self.counter.to_be_bytes());
        data
    }

    /// Answers `navigator.credentials.create`.
    pub fn create(&mut self, options: &Value) -> Value {
        let options = &options["publicKey"];
        options["user"]["id"]
            .as_str()
            .unwrap_or_default()
            .clone_into(&mut self.user);
        let flags = PRESENT_AND_VERIFIED | HAS_CREDENTIAL;
        let mut data = self.authenticator_data(&options["rp"]["id"], flags);
        data.extend([0; 16]);
        data.extend([0, 32]);
        data.extend(self.id);
        // COSE: an elliptic curve key for ES256 on P-256.
        let point = &self.key.public_key().as_ref()[1..];
        data.extend([0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend(&point[..32]);
        data.extend([0x22, 0x58, 0x20]);
        data.extend(&point[32..]);

        let mut attestation = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(data.len()).unwrap_or(u8::MAX));
        attestation.extend(&data);
        let id = base64url(&self.id);
        json!({ "id": id, "rawId": id, "type": "public-key", "clientExtensionResults": {}, "response": {
            "attestationObject": base64url(&attestation),
            "clientDataJSON": base64url(&self.client_data("webauthn.create", options)),
        } })
    }

    /// Answers `navigator.credentials.get`.
    ///
    /// # Panics
    /// When the system has no randomness.
    pub fn get(&mut self, options: &Value) -> Value {
        let options = &options["publicKey"];
        let data = self.authenticator_data(&options["rpId"], PRESENT_AND_VERIFIED);
        let client = self.client_data("webauthn.get", options);
        let mut signed = data.clone();
        signed.extend(digest(&SHA256, &client).as_ref());
        let signature = self.key.sign(&SystemRandom::new(), &signed);
        let signature = signature.expect("no randomness");
        let id = base64url(&self.id);
        json!({ "id": id, "rawId": id, "type": "public-key", "clientExtensionResults": {}, "response": {
            "authenticatorData": base64url(&data),
            "clientDataJSON": base64url(&client),
            "signature": base64url(signature.as_ref()),
            "userHandle": self.user,
        } })
    }
}
