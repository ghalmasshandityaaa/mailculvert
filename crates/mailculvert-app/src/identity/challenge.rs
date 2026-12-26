//! Challenges that the client carries: WebAuthn, single sign-on, and a TOTP secret on trial.
//!
//! The state is sealed, so the client can neither read nor change it, and nobody can fill the database
//! with challenges that are never answered. The transaction that accepts the answer records the
//! identifier, so an answer counts once.

use std::time::Duration;

use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{error::DomainError, time::Timestamp};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{Identity, crypto, random};

pub(super) const LIFETIME: Duration = Duration::from_secs(10 * 60);

/// What a transaction records about an answered challenge.
#[derive(Clone, Debug)]
pub struct UsedChallenge {
    pub id: String,
    /// The identifier may be forgotten then.
    pub expires_at: Timestamp,
}

#[derive(Serialize, Deserialize)]
struct Sealed<T> {
    id: String,
    expires_at: Timestamp,
    state: T,
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: &u8| char::from(*byte).to_digit(16);
    let pairs = text.as_bytes().chunks(2);
    let bytes = pairs.map(|pair| match pair {
        [high, low] => u8::try_from(digit(high)? << 4 | digit(low)?).ok(),
        _ => None,
    });
    bytes.collect()
}

/// A challenge opens only for the purpose it was made for.
fn place(purpose: &'static str) -> FieldContext<'static> {
    FieldContext {
        table: "challenge",
        column: purpose,
        row: &"",
        tenant: Tenant::Instance,
    }
}

impl Identity {
    /// Returns the identifier and what the client gets.
    pub(super) fn seal_challenge<T: Serialize>(
        &self,
        purpose: &'static str,
        state: T,
        now: Timestamp,
    ) -> Result<(String, String), DomainError> {
        let id = hex(&random::<16>(&*self.entropy));
        let sealed = Sealed {
            id: id.clone(),
            expires_at: now.plus(LIFETIME),
            state,
        };
        let plain = serde_json::to_vec(&sealed).map_err(|_| {
            tracing::error!(event = "challenge.not_serialized", purpose);
            mailculvert_domain::error::ErrorCode::Internal
        })?;
        let plain = Secret::new(plain);
        let sealed = self.keyring.seal_field(&place(purpose), plain.expose());
        Ok((id, hex(&sealed.map_err(crypto)?)))
    }

    /// `None` for anything but a challenge of this purpose that has not expired.
    pub(super) fn open_challenge<T: DeserializeOwned>(
        &self,
        purpose: &'static str,
        text: &str,
        now: Timestamp,
    ) -> Option<(UsedChallenge, T)> {
        let sealed = unhex(text)?;
        let plain = self.keyring.open_field(&place(purpose), &sealed).ok()?;
        let opened: Sealed<T> = serde_json::from_slice(plain.expose()).ok()?;
        let used = UsedChallenge {
            id: opened.id,
            expires_at: opened.expires_at,
        };
        (now < used.expires_at).then_some((used, opened.state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_text_is_read_back_and_nothing_else_is() {
        assert_eq!(unhex(&hex(&[0, 0x7F, 0xFF])), Some(vec![0, 0x7F, 0xFF]));
        for bad in ["0", "0g", "é", "+1"] {
            assert_eq!(unhex(bad), None, "{bad}");
        }
    }
}
