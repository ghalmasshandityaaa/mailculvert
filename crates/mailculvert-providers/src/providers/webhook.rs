//! Events that a provider reports about messages it accepted.

use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, hmac};
use hyper::header::AUTHORIZATION;
use mailculvert_domain::{state::ProviderEvent, submission::EmailAddress, time::Timestamp};
use mailculvert_smtp::base64;

use crate::http::HeaderMap;

/// SendGrid sends the largest batches, 768 KB.
pub const MAX_WEBHOOK_BODY: usize = 1024 * 1024;

pub struct WebhookCall<'a> {
    pub headers: &'a HeaderMap,
    /// Exactly as received: signatures cover the bytes.
    pub body: &'a [u8],
    /// The last part of the URL, for a provider that does not sign.
    pub path_secret: Option<&'a str>,
}

impl WebhookCall<'_> {
    pub(super) fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }
}

/// One thing that happened to one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookEvent {
    /// Stays the same when the provider repeats the call, and differs between recipients.
    pub id: String,
    /// What the send reported as `upstream_id`.
    pub upstream_id: Option<String>,
    /// `None` when the provider does not say whom the event concerns. It is history then.
    pub recipient: Option<EmailAddress>,
    pub kind: EventKind,
    pub at: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The provider starts to deliver.
    Sent,
    Delivered,
    /// Not delivered yet; the provider keeps trying.
    Deferred,
    /// The provider has given up.
    Bounced(BounceClass),
    /// The provider never tried: the recipient is suppressed, or the content refused.
    Dropped,
    Complained,
    Unsubscribed,
    Opened,
    Clicked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceClass {
    Permanent,
    Transient,
    Undetermined,
}

impl EventKind {
    /// How the event changes the recipient; `None` for history only.
    pub const fn effect(self) -> Option<ProviderEvent> {
        match self {
            Self::Sent => Some(ProviderEvent::ProviderAccepted),
            Self::Delivered => Some(ProviderEvent::Delivered),
            Self::Bounced(_) | Self::Dropped => Some(ProviderEvent::Bounced),
            Self::Complained => Some(ProviderEvent::Complained),
            Self::Deferred | Self::Unsubscribed | Self::Opened | Self::Clicked => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WebhookRefusal {
    #[error("the account does not exist or takes no webhooks")]
    NotConfigured,
    #[error("the body is too large")]
    TooLarge,
    /// Missing, wrong, or made with another secret.
    #[error("the call is not authentic")]
    NotAuthentic,
    #[error("the call is too old or from the future")]
    Stale,
    #[error("the body is not what the provider documents")]
    Malformed,
    /// The provider should call again.
    #[error("the call cannot be checked now")]
    Unavailable,
}

pub type Events = Result<Vec<WebhookEvent>, WebhookRefusal>;

/// How a provider proves that a call is its own.
#[derive(Clone, Copy)]
pub enum Webhook {
    /// It sends none.
    None,
    /// A signature over the body, with the account secret `webhook_secret`.
    Signed(fn(&WebhookCall<'_>, &str, Timestamp) -> Events),
    /// No signature. Whoever knows the account secret `webhook_secret` is believed: it comes at the
    /// end of the URL, as the password of basic authentication, or as a bearer token. Nothing
    /// protects the body itself, and nothing detects a repetition but the event ID.
    Unsigned(fn(&WebhookCall<'_>) -> Events),
    /// Through Amazon SNS, from the topics in the setting `sns_topics`. The function gets the ID
    /// and the text of the notification.
    Sns(fn(&str, &str) -> Events),
}

/// For [`Webhook::Unsigned`].
pub(super) fn knows_secret(call: &WebhookCall<'_>, secret: &str) -> bool {
    let is_secret = |given: &[u8]| verify_slices_are_equal(given, secret.as_bytes()).is_ok();
    if call
        .path_secret
        .is_some_and(|given| is_secret(given.as_bytes()))
    {
        return true;
    }
    let Some((scheme, value)) = call
        .header(AUTHORIZATION.as_str())
        .and_then(|header| header.split_once(' '))
    else {
        return false;
    };
    let value = value.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return is_secret(value.as_bytes());
    }
    let pair = base64::decode(value.as_bytes()).filter(|_| scheme.eq_ignore_ascii_case("basic"));
    pair.is_some_and(|pair| {
        let colon = pair.iter().position(|b| *b == b':');
        colon.is_some_and(|at| is_secret(&pair[at + 1..]))
    })
}

/// Compares in constant time.
pub(super) fn is_hmac_sha256(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        &parts.concat(),
        tag,
    )
    .is_ok()
}

/// For a vendor that names no ID for one event: made of what stays the same when it calls again.
/// Hashed, because the parts name the recipient.
pub(super) fn event_id(parts: &[&str]) -> String {
    let parts = parts.join("\0");
    base64::encode(digest::digest(&digest::SHA256, parts.as_bytes()).as_ref())
}

/// Reads an RFC 3339 time.
pub(super) fn time(text: &str) -> Option<Timestamp> {
    let time: jiff::Timestamp = text.parse().ok()?;
    Some(Timestamp::from_micros(time.as_microsecond()))
}

/// One event per recipient. The ID of the call alone would make all but the first look repeated.
pub(super) fn per_recipient(
    id: &str,
    upstream_id: Option<&str>,
    recipients: &[&str],
    kind: EventKind,
    at: Timestamp,
) -> Vec<WebhookEvent> {
    let event = |id: String, recipient| WebhookEvent {
        id,
        upstream_id: upstream_id.map(str::to_owned),
        recipient,
        kind,
        at,
    };
    match recipients {
        [] => vec![event(id.to_owned(), None)],
        [one] => vec![event(id.to_owned(), one.parse().ok())],
        many => {
            let many = many.iter().enumerate();
            many.map(|(i, one)| event(format!("{id}/{i}"), one.parse().ok()))
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::headers;

    #[test]
    fn an_unsigned_call_needs_the_secret() {
        let secret = "s3cret";
        let basic = |pair: &str| format!("Basic {}", base64::encode(pair.as_bytes()));
        for (path, authorization, expected) in [
            (Some("s3cret"), None, true),
            (Some("s3cre"), None, false),
            (Some(""), None, false),
            (None, None, false),
            (None, Some("Bearer s3cret".to_owned()), true),
            (None, Some("bearer s3cret".to_owned()), true),
            (None, Some("Bearer other".to_owned()), false),
            (None, Some(basic("anyone:s3cret")), true),
            (None, Some(basic("s3cret:other")), false),
            (None, Some(basic("s3cret")), false),
            (None, Some("Basic s3cret".to_owned()), false),
            (None, Some("s3cret".to_owned()), false),
        ] {
            let headers = match &authorization {
                Some(value) => headers(&[("authorization", value)]),
                None => headers(&[]),
            };
            let call = WebhookCall {
                headers: &headers,
                body: b"",
                path_secret: path,
            };
            assert_eq!(
                knows_secret(&call, secret),
                expected,
                "{path:?} {authorization:?}"
            );
        }
    }
}
