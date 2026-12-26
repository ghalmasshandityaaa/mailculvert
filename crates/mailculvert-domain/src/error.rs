//! The error taxonomy shared by every protocol: one code, rendered for HTTP and SMTP.

use std::time::Duration;

/// Defines enums whose `as_str`, `Display`, `FromStr` and serde forms are one stable code.
macro_rules! codes {
    ($($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident = $code:literal,)+ })+) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name { $($(#[$variant_meta])* $variant,)+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code,)+ }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::error::UnknownCode;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                match text {
                    $($code => Ok(Self::$variant),)+
                    _ => Err($crate::error::UnknownCode(stringify!($name))),
                }
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                std::borrow::Cow::<'de, str>::deserialize(deserializer)?
                    .parse()
                    .map_err(serde::de::Error::custom)
            }
        }
    )+};
}
pub(crate) use codes;

/// Carries the name of the type that was being parsed, never the rejected text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown {0} code")]
pub struct UnknownCode(pub(crate) &'static str);

codes! {
    ErrorCode {
        AuthenticationRequired = "authentication_required",
        AuthenticationFailed = "authentication_failed",
        EncryptionRequired = "encryption_required",
        PermissionDenied = "permission_denied",
        NotFound = "not_found",
        SenderNotAuthorized = "sender_not_authorized",
        /// What readers see as the author, unlike the envelope sender.
        FromNotAuthorized = "from_not_authorized",
        RecipientInvalid = "recipient_invalid",
        RecipientSuppressed = "recipient_suppressed",
        TooManyRecipients = "too_many_recipients",
        MessageTooLarge = "message_too_large",
        MessageMalformed = "message_malformed",
        PolicyDenied = "policy_denied",
        NoEligibleRoute = "no_eligible_route",
        QuotaExhausted = "quota_exhausted",
        RateLimited = "rate_limited",
        CapacityExhausted = "capacity_exhausted",
        StorageUnavailable = "storage_unavailable",
        ShuttingDown = "shutting_down",
        IdempotencyConflict = "idempotency_conflict",
        Conflict = "conflict",
        ValidationFailed = "validation_failed",
        Internal = "internal",
    }
}

struct Rendering {
    retryable: bool,
    http_status: u16,
    smtp_code: u16,
    enhanced_code: &'static str,
    message: &'static str,
}

const fn retry(http: u16, smtp: u16, enhanced: &'static str, message: &'static str) -> Rendering {
    Rendering {
        retryable: true,
        http_status: http,
        smtp_code: smtp,
        enhanced_code: enhanced,
        message,
    }
}

const fn refuse(http: u16, smtp: u16, enhanced: &'static str, message: &'static str) -> Rendering {
    Rendering {
        retryable: false,
        ..retry(http, smtp, enhanced, message)
    }
}

impl ErrorCode {
    /// Numbers follow docs/research/protocols.md section 4 unless an arm cites another source.
    const fn rendering(self) -> Rendering {
        match self {
            Self::AuthenticationRequired => {
                refuse(401, 530, "5.7.0", "Authentication is required.")
            }
            Self::AuthenticationFailed => {
                refuse(401, 535, "5.7.8", "The credentials are not valid.")
            }
            Self::EncryptionRequired => {
                refuse(403, 530, "5.7.0", "An encrypted connection is required.")
            }
            // RFC 6409 sections 6.1 and 6.2: 550 5.7.1 for an identity that lacks permission.
            Self::PermissionDenied => refuse(403, 550, "5.7.1", "Permission denied."),
            // RFC 5321 section 4.2.3 (554) and RFC 3463 section 3.1 (X.0.0): no closer code exists.
            Self::NotFound => refuse(404, 554, "5.0.0", "The resource was not found."),
            Self::SenderNotAuthorized => refuse(
                403,
                550,
                "5.7.1",
                "The sender address is not allowed for this credential.",
            ),
            Self::FromNotAuthorized => refuse(
                403,
                550,
                "5.7.1",
                "The message shows an address in From or Sender that is not allowed for this credential.",
            ),
            Self::RecipientInvalid => {
                refuse(422, 501, "5.1.3", "A recipient address is not valid.")
            }
            Self::RecipientSuppressed => refuse(
                422,
                550,
                "5.7.1",
                "The recipient is on the suppression list.",
            ),
            // Not retryable unchanged, yet RFC 5321 section 4.5.3.1.10 requires a 4yz reply:
            // the client sends the excess recipients in another transaction.
            Self::TooManyRecipients => {
                refuse(422, 452, "4.5.3", "The message has too many recipients.")
            }
            Self::MessageTooLarge => refuse(413, 552, "5.3.4", "The message is too large."),
            Self::MessageMalformed => {
                refuse(422, 554, "5.6.0", "The message is not correctly formed.")
            }
            Self::PolicyDenied => refuse(403, 550, "5.7.1", "A policy denies this message."),
            // One code covers outage and misconfiguration; the temporary form loses no mail.
            Self::NoEligibleRoute => retry(503, 451, "4.4.4", "No route is available now."),
            // 451 and not 450: RFC 5321 section 4.3.2 allows it for MAIL, RCPT and DATA alike.
            Self::QuotaExhausted => retry(429, 451, "4.7.0", "The sending quota is used up."),
            Self::RateLimited => retry(429, 451, "4.7.0", "Too many requests."),
            Self::CapacityExhausted => retry(503, 451, "4.3.2", "The service is at capacity."),
            Self::StorageUnavailable => retry(503, 451, "4.3.0", "Storage is not available."),
            Self::ShuttingDown => retry(503, 421, "4.3.2", "The service is shutting down."),
            // HTTP 422: protocols.md section 8, same key with a different payload.
            Self::IdempotencyConflict => refuse(
                422,
                554,
                "5.0.0",
                "The idempotency key was already used for a different request.",
            ),
            Self::Conflict => refuse(
                409,
                554,
                "5.0.0",
                "The request conflicts with the current state.",
            ),
            // RFC 3463 section 3.6: X.5.4 is "Invalid command arguments".
            Self::ValidationFailed => refuse(422, 501, "5.5.4", "The request is not valid."),
            // RFC 5321 section 4.2.3: 451 is "local error in processing".
            Self::Internal => retry(500, 451, "4.3.0", "An internal error occurred."),
        }
    }

    /// Whether the same request, sent unchanged, can succeed later.
    pub const fn is_retryable(self) -> bool {
        self.rendering().retryable
    }

    /// Fixed text, safe to show to any caller.
    pub const fn message(self) -> &'static str {
        self.rendering().message
    }

    pub const fn http_status(self) -> u16 {
        self.rendering().http_status
    }

    pub const fn smtp_code(self) -> u16 {
        self.rendering().smtp_code
    }

    pub const fn enhanced_code(self) -> &'static str {
        self.rendering().enhanced_code
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}", .code.message())]
pub struct DomainError {
    code: ErrorCode,
    retry_after: Option<Duration>,
}

impl DomainError {
    /// Ignores the delay for a code that is not retryable: waiting would not help the caller.
    pub const fn with_retry_after(code: ErrorCode, retry_after: Duration) -> Self {
        Self {
            code,
            retry_after: if code.is_retryable() {
                Some(retry_after)
            } else {
                None
            },
        }
    }

    pub const fn code(self) -> ErrorCode {
        self.code
    }

    pub const fn retry_after(self) -> Option<Duration> {
        self.retry_after
    }
}

impl From<ErrorCode> for DomainError {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            retry_after: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips_through_text_and_json() {
        for code in ErrorCode::ALL {
            assert_eq!(code.as_str().parse(), Ok(*code));
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(json, format!("\"{code}\""));
            assert_eq!(serde_json::from_str::<ErrorCode>(&json).unwrap(), *code);
        }
        assert!("Internal".parse::<ErrorCode>().is_err());
    }

    #[test]
    fn protocols_agree_on_whether_to_retry() {
        for code in ErrorCode::ALL {
            let smtp_class = code.smtp_code() / 100;
            // RFC 2034 section 4: the enhanced class must match the reply class.
            assert!(
                code.enhanced_code().starts_with(&format!("{smtp_class}.")),
                "{code}"
            );
            if *code != ErrorCode::TooManyRecipients {
                assert_eq!(code.is_retryable(), smtp_class == 4, "{code}");
            }
            let http_retry = matches!(code.http_status(), 429 | 500 | 503);
            assert_eq!(code.is_retryable(), http_retry, "{code}");
        }
    }

    #[test]
    fn messages_fit_on_one_smtp_line() {
        for code in ErrorCode::ALL {
            let message = code.message();
            assert!(message.bytes().all(|b| (0x20..0x7F).contains(&b)), "{code}");
            assert!(message.len() < 200, "{code}");
        }
    }

    #[test]
    fn only_retryable_errors_carry_a_delay() {
        let delay = Duration::from_secs(30);
        let limited = DomainError::with_retry_after(ErrorCode::RateLimited, delay);
        assert_eq!(limited.retry_after(), Some(delay));
        let denied = DomainError::with_retry_after(ErrorCode::PolicyDenied, delay);
        assert_eq!(denied, ErrorCode::PolicyDenied.into());
    }
}
