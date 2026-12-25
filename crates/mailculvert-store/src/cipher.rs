//! Encrypted columns and address hashes. The keys and formats are in mailculvert-crypto.

use mailculvert_app::ports::StoreError;
use mailculvert_crypto::{CryptoError, Keyring};
use mailculvert_domain::{id::WorkspaceId, submission::EmailAddress};

use crate::{error::Fault, hex};

pub(crate) const DAMAGED: Fault = Fault::corrupt("encrypted column");

impl From<CryptoError> for Fault {
    fn from(error: CryptoError) -> Self {
        match error {
            // The data may be fine, so nothing may be given up because of these.
            CryptoError::Entropy
            | CryptoError::KeyMissing { .. }
            | CryptoError::KeyRetired { .. }
            | CryptoError::WrongKey { .. } => Self::Store(StoreError::Unavailable(Box::new(error))),
            _ => DAMAGED,
        }
    }
}

/// For the `address_mac` columns. Ignores the case of the local part: hardly any server tells `Ann@` from
/// `ann@`, and a suppression must not be dodged by a capital letter.
pub(crate) fn address_mac(
    keyring: &Keyring,
    workspace: WorkspaceId,
    address: &EmailAddress,
) -> String {
    let text = address.as_str();
    let lower = text.bytes().any(|byte| byte.is_ascii_uppercase());
    let lower = lower
        .then(|| text.to_ascii_lowercase().parse().ok())
        .flatten();
    hex(&keyring.address_hash(workspace, lower.as_ref().unwrap_or(address)))
}
