//! Entity identifiers: `<prefix>_<26 Crockford base32 characters of a UUIDv7>`.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::time::Timestamp;

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
const ENCODED_LEN: usize = 26;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid identifier")]
pub struct InvalidId;

/// Builds UUIDv7 bits, so identifiers sort by creation time.
fn uuid_v7(now: Timestamp, random: [u8; 10]) -> u128 {
    let millis = u128::from(u64::try_from(now.as_micros() / 1000).unwrap_or(0) & 0xFFFF_FFFF_FFFF);
    let mut tail = [0_u8; 16];
    tail[6..].copy_from_slice(&random);
    let mut bits = (millis << 80) | u128::from_be_bytes(tail);
    bits = (bits & !(0xF << 76)) | (0x7 << 76);
    (bits & !(0x3 << 62)) | (0x2 << 62)
}

fn encode(bits: u128) -> [u8; ENCODED_LEN] {
    std::array::from_fn(|i| ALPHABET[((bits >> (5 * (ENCODED_LEN - 1 - i))) & 0x1F) as usize])
}

fn decode(text: &str) -> Result<u128, InvalidId> {
    // The first character carries only 3 bits; anything above 7 would overflow.
    if text.len() != ENCODED_LEN || text.as_bytes()[0] > b'7' {
        return Err(InvalidId);
    }
    text.bytes().try_fold(0_u128, |bits, byte| {
        let digit = ALPHABET.iter().position(|c| *c == byte).ok_or(InvalidId)?;
        Ok((bits << 5) | digit as u128)
    })
}

macro_rules! ids {
    ($($(#[$doc:meta])* $name:ident = $prefix:literal;)+) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(u128);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            /// `random` must come from a cryptographically secure source.
            pub fn new(now: Timestamp, random: [u8; 10]) -> Self {
                Self(uuid_v7(now, random))
            }

            /// The UUID.
            pub const fn bits(self) -> u128 {
                self.0
            }

            pub const fn from_bits(bits: u128) -> Self {
                Self(bits)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let text = encode(self.0);
                write!(f, "{}_{}", $prefix, std::str::from_utf8(&text).map_err(|_| fmt::Error)?)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }

        impl FromStr for $name {
            type Err = InvalidId;

            fn from_str(text: &str) -> Result<Self, InvalidId> {
                let body = text.strip_prefix($prefix).and_then(|t| t.strip_prefix('_')).ok_or(InvalidId)?;
                decode(body).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                std::borrow::Cow::<'de, str>::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
            }
        }
    )+};
}

ids! {
    WorkspaceId = "wsp";
    ProjectId = "prj";
    UserId = "usr";
    ServiceAccountId = "sva";
    /// A project API key or SMTP credential.
    CredentialId = "key";
    SourceId = "src";
    SubmissionId = "sub";
    MessageId = "msg";
    RecipientId = "rcp";
    JobId = "job";
    AttemptId = "att";
    AccountId = "acc";
    QuotaGroupId = "qgr";
    LimitId = "lim";
    ReservationId = "rsv";
    PoolId = "pol";
    PolicyId = "rte";
    SuppressionId = "sup";
    IncidentId = "inc";
    AlertRuleId = "alr";
    AlertChannelId = "alc";
    /// A maintenance window.
    MaintenanceId = "mnt";
    /// One alert on its way to one destination.
    NoticeId = "ntc";
    AuditId = "aud";
    RequestId = "req";
    PayloadId = "pay";
    RoleId = "rol";
    GrantId = "grn";
    InvitationId = "inv";
    PasskeyId = "pky";
    /// An OpenID Connect provider.
    IdentityProviderId = "idp";
    /// What links a user to an account at a provider.
    IdentityLinkId = "idn";
    ServiceTokenId = "svt";
    SessionId = "ses";
    EventId = "evt";
    OutboxId = "obx";
    /// One running process.
    InstanceId = "ins";
    SmtpSessionId = "smx";
    /// What stays the same when an installation moves to another database.
    InstallationId = "inl";
    /// One move to another database.
    MoveId = "mov";
    BackupId = "bak";
    /// Where an application hears what became of its mail.
    OutcomeTargetId = "otg";
    /// A search that somebody keeps.
    SavedFilterId = "flt";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_sorts_by_time() {
        let early = MessageId::new(Timestamp::from_micros(1_000_000), [0xFF; 10]);
        let late = MessageId::new(Timestamp::from_micros(2_000_000), [0; 10]);
        assert_eq!(early.to_string().parse(), Ok(early));
        assert!(early.to_string() < late.to_string());
    }

    #[test]
    fn matches_uuid_v7_layout() {
        let bits = uuid_v7(Timestamp::from_micros(0x0123_4567_89AB * 1000), [0xFF; 10]);
        assert_eq!(bits, 0x0123_4567_89AB_7FFF_BFFF_FFFF_FFFF_FFFF);
    }

    #[test]
    fn rejects_foreign_prefix_overflow_and_noncanonical_text() {
        let id = JobId::new(Timestamp::from_micros(0), [1; 10]).to_string();
        assert!(id.parse::<MessageId>().is_err());
        assert!(id.to_uppercase().parse::<JobId>().is_err());
        assert!("job_80000000000000000000000000".parse::<JobId>().is_err());
        assert!("job_".parse::<JobId>().is_err());
        assert!("job_é000000000000000000000000".parse::<JobId>().is_err());
    }
}
