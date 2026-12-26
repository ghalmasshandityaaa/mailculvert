//! Brevo. Read docs/research/providers-b.md section 2 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes JSON fields only. Brevo writes its own `Message-ID` and converts custom header
//!   names to Title-Case.
//! - Mail over the free quota of 300 a day is queued or dropped, not refused. A daily limit must
//!   come from the gateway's own quota.
//! - The idempotency key is a body header that lasts 30 minutes. The documentation spells it
//!   `idempotencyKey` on one page and `IdempotencyKey` on another, and which one is honoured is
//!   UNVERIFIED, so no key is sent. `duplicate_parameter` then means nothing in particular.
//! - The code for a sender that is not verified is UNVERIFIED. A refusal that speaks of a sender
//!   never ends a message.
//! - No SMTP reply is published, so no refusal ends a message unless its enhanced code is about the
//!   address itself.
//! - Whether SMTP delivers to envelope recipients that the header does not name is UNVERIFIED, so
//!   a message with any is not sent over SMTP. Whether it removes a `Bcc` field is UNVERIFIED, so
//!   we remove it.
//! - Webhooks are not signed. The secret proves who calls; nothing protects the body, and nothing
//!   detects a replayed call but the event ID. Brevo discards an event for good after any 5xx or
//!   4xx but 429, so the receiver stores it before it answers. Batched webhooks must stay off.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind, Unread},
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    routing::{Extensions, Feature, FileRules, HiddenRecipients},
    submission::{EmailAddress, HeaderMailbox, StructuredContent},
    time::Timestamp,
};
use mailculvert_smtp::client::Security;
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, HttpTransport, NOT_STRUCTURED, Refusal, SignIn,
        Stored, Unsuitable, Verdict, seconds_after, whole,
    },
    cautious,
    content::{address, file_mark},
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        event_id, per_recipient,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "brevo",
    manifest,
    connect,
    webhook: Webhook::Unsigned(receive),
};

const BASE: &str = "https://api.brevo.com/v3/";
/// The longest display name that the API takes.
const MAX_NAME: usize = 70;

/// Of the API. The attachment has a name and no content ID.
/// <https://developers.brevo.com/reference/send-transac-email>
const FILES: FileRules = FileRules {
    extensions: Extensions::Only(&[
        "xlsx", "xls", "ods", "docx", "docm", "doc", "csv", "pdf", "txt", "gif", "jpg", "jpeg",
        "png", "tif", "tiff", "rtf", "bmp", "cgm", "css", "shtml", "html", "htm", "zip", "xml",
        "ppt", "pptx", "tar", "ez", "ics", "mobi", "msg", "pub", "eps", "odt", "mp3", "m4a", "m4v",
        "wma", "ogg", "flac", "wav", "aif", "aifc", "aiff", "mp4", "mov", "avi", "mkv", "mpeg",
        "mpg", "wmv", "pkpass", "xlsm",
    ]),
    shown: false,
    ..FileRules::ANY
};

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(20_000_000),
        max_recipients: NonZeroU32::new(99),
        hidden: HiddenRecipients::Refused,
        ..cautious()
    };
    if transport == TransportKind::Http {
        manifest.hidden = HiddenRecipients::NotAlone;
        manifest.files = FILES;
        manifest.features.remove(&Feature::RawMime);
        manifest.features.remove(&Feature::NullSender);
    }
    Some(manifest)
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    // Only `receive` needs it.
    fields.secret("webhook_secret");
    match transport {
        TransportKind::Http => {
            let api_key = fields.required_secret("api_key", "secrets.api_key")?;
            fields.finish()?;
            Ok(Arc::new(HttpTransport {
                api: Brevo,
                sign_in: SignIn::Header(HeaderName::from_static("api-key"), api_key.clone()),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![api_key],
            }))
        }
        TransportKind::Smtp => {
            let login = fields.required_text("smtp_login", "settings.smtp_login")?;
            // Not the API key.
            let key = fields.required_secret("smtp_key", "secrets.smtp_key")?;
            fields.finish()?;
            let vendor = Vendor {
                host: "smtp-relay.brevo.com".to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: true,
                classify: unpublished,
                message_id: |_| None,
            };
            vendor::connect(vendor, VendorLogin::Password(login, key), context)
        }
    }
}

// Shared with the other relays of this kind -------------------------------------------------

/// For a vendor that publishes no SMTP replies: a refusal of the message or a recipient may be
/// about the account, so it ends the message only when its enhanced code is about the address.
/// The codes that the generic transport explains keep their meaning.
pub(super) fn unpublished(reply: &Reply) -> Option<Class> {
    let kept = matches!(
        reply.enhanced.as_deref(),
        Some("5.1.1" | "5.1.2" | "5.1.3" | "5.1.6" | "5.1.10" | "5.4.5")
    );
    ((550..=559).contains(&reply.code) && !kept).then_some(Class::Unsuitable)
}

/// `to`, `cc` and `bcc` of one attempt, for an API that requires `to`. Nobody may learn of a hidden
/// recipient, so one can only be moved there when it is alone.
pub(super) fn recipients(
    message: &OutboundMessage<'_>,
    content: &StructuredContent,
) -> Result<[Vec<HeaderMailbox>; 3], Unsuitable> {
    let addressed = address(message, content);
    let mut to: Vec<HeaderMailbox> = addressed.to.into_iter().cloned().collect();
    let mut cc: Vec<HeaderMailbox> = addressed.cc.into_iter().cloned().collect();
    let hidden = addressed.hidden.into_iter();
    let mut bcc: Vec<HeaderMailbox> = hidden
        .map(|address| HeaderMailbox {
            name: None,
            address: address.clone(),
        })
        .collect();
    if to.is_empty() {
        match (cc.len(), bcc.len()) {
            (1.., _) => to.append(&mut cc),
            (0, 1) => to.append(&mut bcc),
            _ => return Err(Unsuitable("only_hidden_recipients")),
        }
    }
    Ok([to, cc, bcc])
}

/// A mailbox as an object with these names for address and display name.
pub(super) fn object(mailbox: &HeaderMailbox, [email, name]: [&str; 2]) -> Value {
    let mut object = Map::new();
    object.insert(email.to_owned(), mailbox.address.as_str().into());
    if let Some(text) = mailbox.name.as_ref().filter(|n| !n.as_str().is_empty()) {
        object.insert(name.to_owned(), text.as_str().into());
    }
    object.into()
}

/// For an API with one reply address.
pub(super) fn one_reply_to(
    content: &StructuredContent,
) -> Result<Option<&HeaderMailbox>, Unsuitable> {
    match &content.reply_to[..] {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        _ => Err(Unsuitable("several_reply_to_addresses")),
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Brevo;

fn url(path: &str) -> Result<Url, Unsuitable> {
    let url = Url::parse(BASE).and_then(|base| base.join(path));
    url.map_err(|_| Unsuitable("invalid_url"))
}

fn headers() -> HeaderMap {
    HeaderMap::from_iter([
        (ACCEPT, HeaderValue::from_static("application/json")),
        (CONTENT_TYPE, HeaderValue::from_static("application/json")),
    ])
}

/// The ID without the angle brackets, which webhooks sometimes leave out.
fn bare(id: &str) -> &str {
    id.trim().trim_start_matches('<').trim_end_matches('>')
}

impl Api for Brevo {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        const KEYS: [&str; 2] = ["email", "name"];
        let Stored::Structured(content, texts) = content else {
            return Err(NOT_STRUCTURED);
        };
        let [to, cc, bcc] = recipients(message, content)?;
        let reply_to = one_reply_to(content)?;
        let mut named = to.iter().chain(&cc).chain(&bcc).chain(reply_to);
        let long = |m: &HeaderMailbox| {
            let name = m.name.as_ref();
            name.is_some_and(|n| n.as_str().chars().count() > MAX_NAME)
        };
        // Brevo would call it invalid, which ends the message; another account takes it.
        if long(&content.from) || named.any(long) {
            return Err(Unsuitable("display_name_too_long"));
        }
        let mut body = Map::new();
        body.insert("sender".to_owned(), object(&content.from, KEYS));
        for (name, list) in [("to", to), ("cc", cc), ("bcc", bcc)] {
            if !list.is_empty() {
                let list: Vec<Value> = list.iter().map(|m| object(m, KEYS)).collect();
                body.insert(name.to_owned(), list.into());
            }
        }
        if let Some(reply_to) = reply_to {
            body.insert("replyTo".to_owned(), object(reply_to, KEYS));
        }
        body.insert("subject".to_owned(), content.subject.as_str().into());
        for (name, text) in [("textContent", texts.text), ("htmlContent", texts.html)] {
            if let Some(text) = text {
                body.insert(name.to_owned(), text.into());
            }
        }
        let files = content.attachments.as_slice().iter().enumerate();
        let files = files.map(|(index, file)| {
            json!({ "name": file.name.as_str(), "content": file_mark(message, index) })
        });
        let files: Vec<Value> = files.collect();
        if !files.is_empty() {
            body.insert("attachment".to_owned(), files.into());
        }
        let mut custom = Map::new();
        for header in content.headers.as_slice() {
            let name = header.name();
            // These two tell Brevo how to send.
            if name.eq_ignore_ascii_case("sender.ip") || name.eq_ignore_ascii_case("idempotencyKey")
            {
                return Err(Unsuitable("reserved_header"));
            }
            custom.insert(name.to_owned(), header.value().as_str().into());
        }
        if !custom.is_empty() {
            body.insert("headers".to_owned(), custom.into());
        }
        Ok(Draft {
            url: url("smtp/email")?,
            headers: headers(),
            body: DraftBody::Json(Value::Object(body).to_string()),
        })
    }

    fn verdict(&self, answer: &Answer, _: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        if answer.status == 201 {
            let id = body["messageId"].as_str().map(bare);
            let id = id.filter(|id| !id.is_empty());
            return id.map_or(Verdict::Unclear, |id| Verdict::Accepted(id.to_owned()));
        }
        let code = body["code"].as_str();
        let message = body["message"].as_str().unwrap_or_default();
        let text = format!("{}: {message}", code.unwrap_or("HTTP 429"));
        if answer.status == 429 {
            let reset = answer.header("x-sib-ratelimit-reset");
            let reset = reset.and_then(|s| s.trim().parse::<u64>().ok());
            return Verdict::Refused(Refusal {
                retry_after: reset.map(|s| Duration::from_secs(s.min(86_400))),
                ..Refusal::new(Class::Throttled, text)
            });
        }
        let Some(code) = code.filter(|_| (400..500).contains(&answer.status)) else {
            return answer.by_status();
        };
        let class = match code {
            "unauthorized"
            | "api-key not found"
            | "Authentication failed"
            | "permission_denied"
            | "account_under_validation" => Class::Auth,
            "not_enough_credits" | "Insufficient credits" => Class::Quota,
            "duplicate_request" => Class::Throttled,
            // An earlier request may have been accepted.
            "Request already processed" => return Verdict::Unclear,
            "invalid_parameter" | "missing_parameter" | "out_of_range" | "bad_request" => {
                if message.to_ascii_lowercase().contains("sender") {
                    Class::Unsuitable
                } else {
                    Class::Malformed
                }
            }
            _ => Class::Unsuitable,
        };
        Verdict::Refused(Refusal::new(class, text))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: url("account")?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    /// The answer also holds the SMTP login, an address. It is not repeated.
    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(format!(
                "HTTP {} {}: {}",
                answer.status,
                body["code"].as_str().unwrap_or("without a reason"),
                body["message"].as_str().unwrap_or_default()
            ));
        }
        let Some(plans) = body["plan"].as_array() else {
            return Err("Brevo did not answer as documented.".to_owned());
        };
        let left = plans.iter().filter(|p| p["type"] != "sms");
        let left = left.filter(|p| p["creditsType"] == "sendLimit");
        let left: Vec<String> = left
            .filter_map(|p| {
                let kind = p["type"].as_str()?;
                Some(format!("{} sends left ({kind})", p["credits"].as_f64()?))
            })
            .collect();
        Ok(left.join(", "))
    }

    /// <https://developers.brevo.com/docs/limit-headers>
    fn figures(&self, answer: &Answer, sent_at: Timestamp) -> Vec<Figure> {
        let until = seconds_after(sent_at, answer.number("x-sib-ratelimit-reset"));
        let left = answer.calls_left("x-sib-ratelimit-remaining", until);
        left.into_iter().collect()
    }

    fn ask_usage(&self) -> Option<Result<HttpRequest, Unsuitable>> {
        Some(self.probe())
    }

    /// <https://developers.brevo.com/reference/get-account>. Free sends come back every day, those of a
    /// subscription every month; when exactly is not documented. With bought credits beside them, nothing
    /// ends when they do.
    fn usage(&self, answer: &Answer) -> Result<Vec<Figure>, Unread> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(answer.unread(body["message"].as_str().unwrap_or_default()));
        }
        let plans = body["plan"].as_array().ok_or(Unread::Unreadable)?;
        let plans = plans
            .iter()
            .filter(|plan| plan["creditsType"] == "sendLimit");
        let left = |kind: &str| {
            let mut plans = plans.clone().filter(|plan| plan["type"] == kind);
            plans
                .next()
                .and_then(|plan| whole(plan["credits"].as_f64()))
        };
        if left("payAsYouGo").is_some_and(|credits| credits > 0) {
            return Ok(Vec::new());
        }
        let figures = [("free", Span::Day), ("subscription", Span::Month)];
        let figures = figures.into_iter().filter_map(|(kind, span)| {
            Some(Figure {
                span,
                counted: Counted::Emails,
                used: None,
                left: Some(left(kind)?),
            })
        });
        let figures: Vec<_> = figures.collect();
        if figures.is_empty() {
            return Err(Unread::Unreadable);
        }
        Ok(figures)
    }
}

// Webhooks ----------------------------------------------------------------------------------

fn receive(call: &WebhookCall<'_>) -> Events {
    read(call.body).ok_or(WebhookRefusal::Malformed)
}

/// <https://developers.brevo.com/docs/transactional-webhooks>
fn read(body: &[u8]) -> Option<Vec<WebhookEvent>> {
    let event: Value = serde_json::from_slice(body).ok()?;
    let name = event["event"].as_str()?;
    let kind = match name {
        "request" => EventKind::Sent,
        "delivered" => EventKind::Delivered,
        "deferred" => EventKind::Deferred,
        "soft_bounce" => EventKind::Bounced(BounceClass::Transient),
        "hard_bounce" | "invalid_email" => EventKind::Bounced(BounceClass::Permanent),
        "error" => EventKind::Bounced(BounceClass::Undetermined),
        "blocked" => EventKind::Dropped,
        "spam" => EventKind::Complained,
        "unsubscribed" => EventKind::Unsubscribed,
        "opened" | "unique_opened" | "proxy_open" | "unique_proxy_open" => EventKind::Opened,
        "click" => EventKind::Clicked,
        _ => return Some(Vec::new()),
    };
    let email = event["email"].as_str()?;
    let id = bare(event["message-id"].as_str()?);
    // `ts_epoch` is in seconds in some samples and in milliseconds in others.
    let seconds = event["ts_event"].as_i64().or_else(|| {
        let epoch = event["ts_epoch"].as_i64()?;
        Some(if epoch > 100_000_000_000 {
            epoch / 1000
        } else {
            epoch
        })
    })?;
    let at = Timestamp::from_micros(seconds.saturating_mul(1_000_000));
    // `id` is the ID of the webhook, not of the event.
    let own = event_id(&[name, id, email, &seconds.to_string()]);
    Some(per_recipient(&own, Some(id), &[email], kind, at))
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;

    use super::*;
    use crate::{
        providers::conformance::{HIDDEN, HttpKit, SmtpKit, Subject, TO, unsigned_receive},
        testing::{Stored as Message, addresses},
    };

    const HOW: &str = "https://developers.brevo.com/docs/how-it-works.md";
    const SEND: &str = "https://developers.brevo.com/reference/send-transac-email.md";
    const LIMITS: &str = "https://developers.brevo.com/docs/api-limits";

    fn subject(transport: &str) -> Subject {
        let http = transport == "http";
        Subject {
            kind: "brevo",
            settings: if http {
                json!({ "transport": "http" })
            } else {
                json!({ "transport": "smtp", "smtp_login": "login@smtp-brevo.com" })
            },
            secrets: if http {
                &[("api_key", "xkeysib-Canary123")]
            } else {
                &[("smtp_key", "xsmtpsib-Canary123")]
            },
            host: if http {
                "api.brevo.com"
            } else {
                "smtp-relay.brevo.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        // Brevo documents the shape `{"code", "message"}` and its codes; only the first body with
        // `invalid_parameter` has a documented message.
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v3/smtp/email ",
            message: Message::structured("canary-body", "<p>canary-body</p>", &TO[..1], &TO[1..]),
            accepted: (
                201,
                "",
                r#"{"messageId":"<201798300811.5787683@relay.domain.com>"}"#,
                "201798300811.5787683@relay.domain.com",
            ),
            refusals: &[
                (
                    HOW,
                    400,
                    r#"{"code":"invalid_parameter","message":"Invalid email address"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"invalid_parameter","message":"sender is not valid"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"missing_parameter"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"out_of_range"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"bad_request"}"#,
                    Outcome::PermanentRejection,
                ),
                // These two are about the call, not the message.
                (
                    SEND,
                    404,
                    r#"{"code":"document_not_found"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SEND,
                    405,
                    r#"{"code":"method_not_allowed"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SEND,
                    406,
                    r#"{"code":"not_acceptable"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SEND,
                    401,
                    r#"{"code":"unauthorized"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SEND,
                    403,
                    r#"{"code":"permission_denied"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"account_under_validation"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SEND,
                    402,
                    r#"{"code":"not_enough_credits"}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"duplicate_request"}"#,
                    Outcome::Throttled,
                ),
                // No key is sent, so it says nothing about an earlier request.
                (
                    SEND,
                    400,
                    r#"{"code":"duplicate_parameter"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SEND,
                    400,
                    r#"{"code":"Request already processed"}"#,
                    Outcome::Unknown,
                ),
                (
                    LIMITS,
                    429,
                    r#"{"code":"too_many_requests"}"#,
                    Outcome::Throttled,
                ),
            ],
            refusal_saying: |text| {
                (
                    400,
                    json!({ "code": "invalid_parameter", "message": text }).to_string(),
                )
            },
            // https://developers.brevo.com/reference/get-account.md, shortened
            probes: &[
                (
                    200,
                    r#"{"plan":[{"credits":250,"creditsType":"sendLimit","type":"free"}],"relay":{"data":{"userName":"b@example.net"}}}"#,
                    true,
                ),
                (401, r#"{"code":"unauthorized"}"#, false),
                (200, "{}", false),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(head.contains("\r\napi-key: xkeysib-Canary123"), "{head}");
                let body: Value = serde_json::from_str(body).unwrap();
                let expected = json!({
                    "sender": { "email": "shop@example.com", "name": "Shop" },
                    "to": [{ "email": TO[0] }],
                    "cc": [{ "email": TO[1] }],
                    "bcc": [{ "email": HIDDEN }],
                    "subject": "canary-subject",
                    "textContent": "canary-body",
                    "htmlContent": "<p>canary-body</p>",
                });
                assert_eq!(body, expected);
            },
        };
        kit.run().await;
    }

    #[test]
    fn the_wait_of_the_rate_limit_header_is_used() {
        let answer = Answer {
            status: 429,
            headers: crate::testing::headers(&[("x-sib-ratelimit-reset", "30")]),
            body: bytes::Bytes::new(),
        };
        let Verdict::Refused(refusal) = Brevo.verdict(&answer, &[]) else {
            panic!("not refused")
        };
        assert_eq!(refusal.retry_after, Some(Duration::from_secs(30)));
    }

    #[test]
    fn a_long_name_and_a_control_header_are_left_to_another_account() {
        let long = "n".repeat(MAX_NAME + 1);
        let mut stored = Message::structured("t", "h", &["a@x.test"], &[]);
        let recipients = addresses(&["a@x.test"]);
        let draft = |stored: &Message| {
            let message = stored.message(&recipients);
            let mailculvert_domain::submission::Content::Structured(content) = message.content
            else {
                panic!("not structured");
            };
            let content = Stored::Structured(content, crate::providers::content::Texts::default());
            Brevo.draft(&message, content).err()
        };
        assert_eq!(draft(&stored), None);
        let mailculvert_domain::submission::Content::Structured(content) = &mut stored.content
        else {
            panic!("not structured");
        };
        content.from.name = Some(long.parse().unwrap());
        assert_eq!(draft(&stored), Some(Unsuitable("display_name_too_long")));
    }

    #[tokio::test]
    async fn smtp_conforms() {
        // Brevo publishes no replies; these are the standard ones.
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: ("250 Ok", None),
            refusals: &[
                (SEND, "AUTH", "535 5.7.8 no", Outcome::AuthFailure),
                (SEND, "DOT", "450 4.7.0 later", Outcome::TransientRejection),
                (SEND, "DOT", "550 no", Outcome::TransientRejection),
                (SEND, "DOT", "554 5.7.1 no", Outcome::TransientRejection),
                (SEND, "DOT", "550 5.1.1 no", Outcome::PermanentRejection),
            ],
            recipients_from_header: true,
            check: |commands, _| {
                let login = base64::encode(b"\0login@smtp-brevo.com\0xsmtpsib-Canary123");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
            },
        };
        kit.run().await;
    }

    /// The samples of <https://developers.brevo.com/docs/transactional-webhooks>, shortened. They
    /// write `xxxxx` for the webhook ID and leave commas behind, which is not JSON.
    fn sample(event: &str) -> String {
        format!(
            r#"{{"event":"{event}","email":"example@domain.com","id":1,"date":"2020-10-09 00:00:00",
            "ts":1604933619,"message-id":"201798300811.5787683@relay.domain.com",
            "ts_event":1604933654,"reason":"server is down"}}"#
        )
    }

    #[tokio::test]
    async fn events_become_our_own() {
        use BounceClass::{Permanent, Transient, Undetermined};
        for (name, kind) in [
            ("request", EventKind::Sent),
            ("delivered", EventKind::Delivered),
            ("deferred", EventKind::Deferred),
            ("soft_bounce", EventKind::Bounced(Transient)),
            ("hard_bounce", EventKind::Bounced(Permanent)),
            ("invalid_email", EventKind::Bounced(Permanent)),
            ("error", EventKind::Bounced(Undetermined)),
            ("blocked", EventKind::Dropped),
            ("spam", EventKind::Complained),
            ("unsubscribed", EventKind::Unsubscribed),
            ("opened", EventKind::Opened),
            ("unique_opened", EventKind::Opened),
            ("proxy_open", EventKind::Opened),
            ("unique_proxy_open", EventKind::Opened),
            ("click", EventKind::Clicked),
        ] {
            let events = read(sample(name).as_bytes()).unwrap();
            let [event] = &events[..] else {
                panic!("{name}: {events:?}")
            };
            assert_eq!(event.kind, kind, "{name}");
            assert_eq!(
                event.upstream_id.as_deref(),
                Some("201798300811.5787683@relay.domain.com")
            );
            assert_eq!(event.recipient, "example@domain.com".parse().ok());
            assert_eq!(event.at.as_micros(), 1_604_933_654_000_000);
        }
        // The `proxy_open` sample has milliseconds only, and brackets are dropped from the ID.
        let proxy = r#"{"event":"proxy_open","email":"example@domain.com","id":1,
            "message-id":"<a@relay.domain.com>","ts_epoch":1534486682000}"#;
        let events = read(proxy.as_bytes()).unwrap();
        assert_eq!(events[0].at.as_micros(), 1_534_486_682_000_000);
        assert_eq!(events[0].upstream_id.as_deref(), Some("a@relay.domain.com"));
        let body = sample("delivered");
        let events = unsigned_receive("brevo", json!({ "transport": "http" }), &body).await;
        assert_eq!(
            events,
            read(body.as_bytes()).unwrap(),
            "the same on a retry"
        );
        assert_ne!(events[0].id, read(sample("spam").as_bytes()).unwrap()[0].id);
        assert!(!events[0].id.contains("example"), "{}", events[0].id);
        assert_eq!(read(sample("contact").as_bytes()), Some(Vec::new()));
        for broken in ["", "[]", "{}", r#"{"event":"delivered"}"#] {
            assert_eq!(read(broken.as_bytes()), None, "{broken}");
        }
    }
}
