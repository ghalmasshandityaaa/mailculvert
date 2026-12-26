//! SendGrid: the v3 API, which takes JSON fields only, and SMTP. Read
//! docs/research/providers-a.md section 5 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP gets structured messages. Hidden recipients without any other get a personalization
//!   each, so that none sees another.
//! - SendGrid lets the `Message-ID` be set, and it is, so that a fallback keeps it.
//! - SMTP delivers to the recipients of the envelope and overrides `MAIL FROM`. Whether it removes
//!   a `Bcc` field is UNVERIFIED, so we remove it.
//! - A 401 means a bad key, or used up credits when it says so.
//! - A data residency refusal (451) is about the account, so another account may send it.
//! - The SMTP reply 552 names both a message that is too large and a full mailbox. It does not
//!   end the message.
//! - How the ID of an SMTP reply relates to `sg_message_id` is UNVERIFIED. It is kept; events may
//!   not match it.
//! - `sg_message_id` begins with `X-Message-Id`. What follows is read from the examples: a part
//!   that starts with `.filter` or `.recvd`.
//! - Delayed bounces have no message ID, and `group_resubscribe` and account status changes are no
//!   event of a message.
//! - SendGrid states no window for its signature and repeats a call for up to 24 hours. Whether it
//!   signs anew each time is UNVERIFIED, so a call may be 25 hours old. A call that is repeated
//!   inside that says the same, with the same event IDs.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use aws_lc_rs::{digest, signature};
use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind, Unread},
    render,
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    routing::{Feature, FileRules},
    submission::{EmailAddress, HeaderMailbox},
    time::Timestamp,
};
use mailculvert_smtp::{base64, client::Security};
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, HttpTransport, NOT_STRUCTURED, Refusal, SignIn,
        Stored, Unsuitable, Verdict, epoch,
    },
    cautious,
    content::{Addressed, address, file_mark},
    invalid,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        per_recipient, time,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "sendgrid",
    manifest,
    connect,
    webhook: Webhook::Signed(receive),
};

/// Set by SendGrid from its own fields, or not at all.
const RESERVED_HEADERS: [&str; 13] = [
    "x-sg-id",
    "x-sg-eid",
    "received",
    "dkim-signature",
    "content-type",
    "content-transfer-encoding",
    "to",
    "from",
    "subject",
    "reply-to",
    "cc",
    "bcc",
    "message-id",
];

/// Of the API. <https://www.twilio.com/docs/sendgrid/api-reference/mail-send/errors#attachment-errors>
const FILES: FileRules = FileRules {
    not_in_names: ";,",
    empty: false,
    ..FileRules::ANY
};

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(30_000_000),
        max_recipients: NonZeroU32::new(1000),
        ..cautious()
    };
    manifest.features.remove(&Feature::NullSender);
    if transport == TransportKind::Http {
        manifest.features.remove(&Feature::RawMime);
        manifest.files = FILES;
    }
    Some(manifest)
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    const REGION: &str = "settings.region";
    let (api, smtp) = match fields.required_text("region", REGION)?.as_str() {
        "global" => ("https://api.sendgrid.com", "smtp.sendgrid.net"),
        "eu" => ("https://api.eu.sendgrid.com", "smtp.eu.sendgrid.net"),
        _ => return Err(invalid(REGION, "this is not one of the options")),
    };
    let api_key = fields.required_secret("api_key", "secrets.api_key")?;
    // Only `receive` needs it.
    fields.secret("webhook_secret");
    fields.finish()?;
    match transport {
        TransportKind::Http => Ok(Arc::new(HttpTransport {
            api: SendGrid {
                base: Url::parse(api).map_err(|_| invalid(REGION, "not a region"))?,
            },
            sign_in: SignIn::bearer(&api_key),
            client: context.http_client()?,
            clock: Arc::clone(&context.clock),
            secrets: vec![api_key],
        })),
        TransportKind::Smtp => {
            let vendor = Vendor {
                host: smtp.to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: false,
                classify: classify_smtp,
                message_id: |text| {
                    let id = text.strip_prefix("Ok: queued as ").map(str::trim);
                    id.filter(|id| !id.is_empty())
                },
            };
            // The user name is this word for every key.
            let login = VendorLogin::Password("apikey".to_owned(), api_key);
            vendor::connect(vendor, login, context)
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct SendGrid {
    base: Url,
}

fn headers() -> HeaderMap {
    let json = HeaderValue::from_static("application/json");
    HeaderMap::from_iter([(CONTENT_TYPE, json.clone()), (ACCEPT, json)])
}

fn mailbox(mailbox: &HeaderMailbox) -> Value {
    let mut value = json!({ "email": mailbox.address.as_str() });
    if let Some(name) = mailbox.name.as_ref().filter(|n| !n.as_str().is_empty()) {
        value["name"] = name.as_str().into();
    }
    value
}

/// Who gets the message, and whom each of them sees.
fn personalizations(recipients: Addressed<'_>) -> Value {
    let mut to: Vec<Value> = recipients.to.into_iter().map(mailbox).collect();
    let mut cc: Vec<Value> = recipients.cc.into_iter().map(mailbox).collect();
    let bcc = recipients.hidden.into_iter();
    let bcc: Vec<Value> = bcc.map(|a| json!({ "email": a.as_str() })).collect();
    // `to` is required.
    if to.is_empty() {
        to.append(&mut cc);
    }
    if to.is_empty() {
        let each = bcc.into_iter().map(|one| json!({ "to": [one] }));
        return each.collect::<Vec<_>>().into();
    }
    let mut one = json!({ "to": to });
    for (name, list) in [("cc", cc), ("bcc", bcc)] {
        if !list.is_empty() {
            one[name] = list.into();
        }
    }
    json!([one])
}

impl Api for SendGrid {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        let Stored::Structured(content, texts) = content else {
            return Err(NOT_STRUCTURED);
        };
        // Both are required, and a refusal by SendGrid would end the message.
        if content.subject.as_str().is_empty() {
            return Err(Unsuitable("empty_subject"));
        }
        // The plain text comes first.
        let parts: Vec<Value> = [("text/plain", texts.text), ("text/html", texts.html)]
            .into_iter()
            .filter_map(|(kind, text)| Some((kind, text.filter(|text| !text.is_empty())?)))
            .map(|(kind, text)| json!({ "type": kind, "value": text }))
            .collect();
        if parts.is_empty() {
            return Err(Unsuitable("empty_body"));
        }
        let mut custom = Map::new();
        for header in content.headers.as_slice() {
            let name = header.name();
            if RESERVED_HEADERS
                .iter()
                .any(|r| name.eq_ignore_ascii_case(r))
            {
                return Err(Unsuitable("header_reserved_by_sendgrid"));
            }
            custom.insert(name.to_owned(), header.value().as_str().into());
        }
        let id = render::message_id(message.message, &content.from.address);
        custom.insert("Message-ID".to_owned(), format!("<{id}>").into());
        let mut body = json!({
            "personalizations": personalizations(address(message, content)),
            "from": mailbox(&content.from),
            "subject": content.subject.as_str(),
            "content": parts,
            "headers": custom,
        });
        match content.reply_to.as_slice() {
            [] => {}
            [one] => body["reply_to"] = mailbox(one),
            many => body["reply_to_list"] = many.iter().map(mailbox).collect(),
        }
        let files = content.attachments.as_slice().iter().enumerate();
        let files = files.map(|(index, file)| {
            let mut value = json!({
                "content": file_mark(message, index),
                "type": file.media_type.as_str(),
                "filename": file.name.as_str(),
                "disposition": "attachment",
            });
            if let Some(id) = &file.content_id {
                value["disposition"] = "inline".into();
                value["content_id"] = id.as_str().into();
            }
            value
        });
        let files: Vec<Value> = files.collect();
        if !files.is_empty() {
            body["attachments"] = files.into();
        }
        let url = self.base.join("/v3/mail/send");
        Ok(Draft {
            url: url.map_err(|_| Unsuitable("invalid_url"))?,
            headers: headers(),
            body: DraftBody::Json(body.to_string()),
        })
    }

    /// <https://support.sendgrid.com/hc/en-us/articles/18322114821403>
    fn verdict(&self, answer: &Answer, _: &[EmailAddress]) -> Verdict {
        if answer.status == 202 {
            let id = answer.header("x-message-id").filter(|id| !id.is_empty());
            return id.map_or(Verdict::Unclear, |id| Verdict::Accepted(id.to_owned()));
        }
        let message = messages(&answer.json());
        if message.is_empty() {
            return answer.by_status();
        }
        let lower = message.to_ascii_lowercase();
        let says = |words: &str| lower.contains(words);
        let class = match answer.status {
            400 | 406 => Class::Malformed,
            401 if says("maximum credits exceeded") => Class::Quota,
            401 => Class::Auth,
            403 if says("verified sender identity") => Class::Unsuitable,
            403 if says("temporar") || says("too many bad requests") => Class::Throttled,
            403 => Class::Auth,
            413 | 451 => Class::Unsuitable,
            429 => Class::Throttled,
            500 => Class::Transient,
            _ => return answer.by_status(),
        };
        Verdict::Refused(Refusal::new(class, message))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        let url = self.base.join("/v3/scopes");
        Ok(HttpRequest {
            method: Method::GET,
            url: url.map_err(|_| Unsuitable("invalid_url"))?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(format!("HTTP {}: {}", answer.status, messages(&body)));
        }
        let Some(scopes) = body["scopes"].as_array() else {
            return Err("SendGrid did not answer as documented.".to_owned());
        };
        if scopes.iter().any(|scope| scope == "mail.send") {
            Ok(String::new())
        } else {
            Err("The key may not send mail: it lacks the scope mail.send.".to_owned())
        }
    }

    /// <https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/rate-limits>
    fn figures(&self, answer: &Answer, _: Timestamp) -> Vec<Figure> {
        let until = epoch(answer.number("x-ratelimit-reset"), Duration::from_secs(1));
        let left = answer.calls_left("x-ratelimit-remaining", until);
        left.into_iter().collect()
    }

    fn ask_usage(&self) -> Option<Result<HttpRequest, Unsuitable>> {
        let url = self.base.join("/v3/user/credits");
        let request = url.map(|url| HttpRequest {
            method: Method::GET,
            url,
            headers: headers(),
            body: bytes::Bytes::new(),
        });
        Some(request.map_err(|_| Unsuitable("invalid_url")))
    }

    /// <https://www.twilio.com/docs/sendgrid/api-reference/users-api/retrieve-your-credit-balance>. The
    /// dates have no zone; UTC is assumed.
    fn usage(&self, answer: &Answer) -> Result<Vec<Figure>, Unread> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(answer.unread(&messages(&body)));
        }
        let used = body["used"].as_u64().ok_or(Unread::Unreadable)?;
        let bound = |name: &str| {
            let day = body[name].as_str()?;
            time(day).or_else(|| time(&format!("{day}T00:00:00Z")))
        };
        Ok(vec![Figure {
            span: Span::Between {
                since: bound("last_reset"),
                until: bound("next_reset"),
            },
            counted: Counted::Emails,
            used: Some(used),
            left: body["remain"].as_u64(),
        }])
    }
}

/// The messages of `{"errors":[{"message":…}]}`.
fn messages(body: &Value) -> String {
    let errors = body["errors"].as_array().map(Vec::as_slice);
    let messages = errors.unwrap_or_default().iter();
    let messages: Vec<&str> = messages.filter_map(|e| e["message"].as_str()).collect();
    messages.join("; ")
}

/// <https://www.twilio.com/docs/sendgrid/for-developers/sending-email/smtp-errors-and-troubleshooting>
fn classify_smtp(reply: &Reply) -> Option<Class> {
    let says = |words: &str| reply.text.to_ascii_lowercase().contains(words);
    match reply.code {
        // The sender is not verified for this account.
        403 => Some(Class::Unsuitable),
        451 if says("maximum credits exceeded") => Some(Class::Quota),
        452 if says("this hour") => Some(Class::Throttled),
        550 if says("unauthenticated senders") => Some(Class::Auth),
        550 if says("temporarily blocked") => Some(Class::Throttled),
        // Too large, or the mailbox of the recipient is full: the text names both.
        552 if says("larger than") => Some(Class::Unsuitable),
        554 if says("mail refused") => Some(Class::Policy),
        _ => None,
    }
}

// Webhooks ----------------------------------------------------------------------------------

/// Longer than the 24 hours for which SendGrid tries again.
const WINDOW: Duration = Duration::from_secs(25 * 3600);
/// How far the clock of SendGrid may be ahead of ours.
const AHEAD: Duration = Duration::from_secs(5 * 60);

/// <https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/getting-started-event-webhook-security-features>
fn receive(call: &WebhookCall<'_>, key: &str, now: Timestamp) -> Events {
    const REFUSED: WebhookRefusal = WebhookRefusal::NotAuthentic;
    let signature = call.header("x-twilio-email-event-webhook-signature");
    let signature = signature
        .and_then(|s| base64::decode(s.as_bytes()))
        .ok_or(REFUSED)?;
    let sent = call
        .header("x-twilio-email-event-webhook-timestamp")
        .ok_or(REFUSED)?;
    let key = base64::decode(key.trim().as_bytes()).ok_or(REFUSED)?;
    let mut signed = digest::Context::new(&digest::SHA256);
    signed.update(sent.as_bytes());
    signed.update(call.body);
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, key)
        .verify_digest(&signed.finish(), &signature)
        .map_err(|_| REFUSED)?;
    let sent: i64 = sent.parse().map_err(|_| WebhookRefusal::Malformed)?;
    let sent = Timestamp::from_micros(sent.saturating_mul(1_000_000));
    if now.since(sent) > WINDOW || sent.since(now) > AHEAD {
        return Err(WebhookRefusal::Stale);
    }
    read(call.body).ok_or(WebhookRefusal::Malformed)
}

/// The part of `sg_message_id` that the send reported.
fn x_message_id(id: &str) -> &str {
    let id = id.trim();
    let end = id.find(".filter").or_else(|| id.find(".recvd"));
    end.map_or(id, |end| &id[..end])
}

fn read(body: &[u8]) -> Option<Vec<WebhookEvent>> {
    let events: Vec<Value> = serde_json::from_slice(body).ok()?;
    let mut all = Vec::new();
    for event in &events {
        let kind = match event["event"].as_str().unwrap_or_default() {
            "processed" => EventKind::Sent,
            "delivered" => EventKind::Delivered,
            "deferred" => EventKind::Deferred,
            "bounce" => EventKind::Bounced(match event["type"].as_str() {
                Some("bounce") => BounceClass::Permanent,
                Some("blocked") => BounceClass::Transient,
                _ => BounceClass::Undetermined,
            }),
            "dropped" => EventKind::Dropped,
            "spamreport" | "spam report" => EventKind::Complained,
            "unsubscribe" | "group_unsubscribe" => EventKind::Unsubscribed,
            "open" => EventKind::Opened,
            "click" => EventKind::Clicked,
            // `group_resubscribe`, `account_status_change`, and whatever comes later.
            _ => continue,
        };
        // Without these it cannot be told from a repetition. The others of the batch count.
        let (Some(id), Some(at)) = (event["sg_event_id"].as_str(), event["timestamp"].as_i64())
        else {
            continue;
        };
        let upstream_id = event["sg_message_id"].as_str().map(x_message_id);
        all.extend(per_recipient(
            id,
            upstream_id,
            event["email"].as_str().as_slice(),
            kind,
            Timestamp::from_micros(at.saturating_mul(1_000_000)),
        ));
    }
    Some(all)
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::{id::MessageId, state::RecipientOutcome as Outcome};

    use super::*;
    use crate::{
        providers::conformance::{HIDDEN, HttpKit, NOW, SmtpKit, Subject, TO},
        testing::{Stored, addresses, headers},
    };

    const ERRORS: &str =
        "https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/errors";
    const SUPPORT: &str = "https://support.sendgrid.com/hc/en-us/articles/18322114821403";
    const SMTP: &str = "https://www.twilio.com/docs/sendgrid/for-developers/sending-email/smtp-errors-and-troubleshooting";

    fn subject(transport: &str) -> Subject {
        let region = if transport == "http" { "global" } else { "eu" };
        Subject {
            kind: "sendgrid",
            settings: json!({ "transport": transport, "region": region }),
            secrets: &[("api_key", "SG.Canary123")],
            host: if transport == "http" {
                "api.sendgrid.com"
            } else {
                "smtp.eu.sendgrid.net"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v3/mail/send ",
            message: Stored::structured("canary-body", "<p>canary-body</p>", &TO[..1], &TO[1..]),
            // https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send
            accepted: (
                202,
                "X-Message-Id: 14c5d75ce93.dfd.64b469\r\n",
                "",
                "14c5d75ce93.dfd.64b469",
            ),
            // The documentation gives the shape of the body and, for each status, a text.
            refusals: &[
                (
                    ERRORS,
                    400,
                    r#"{"errors":[{"field":"identifier1","message":"error message explained"}]}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SUPPORT,
                    401,
                    r#"{"errors":[{"message":"The provided authorization grant is invalid, expired, or revoked"}]}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SUPPORT,
                    401,
                    r#"{"errors":[{"message":"Maximum credits exceeded"}]}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    SUPPORT,
                    401,
                    r#"{"errors":[{"message":"Authenticated user is not authorized"}]}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SUPPORT,
                    401,
                    r#"{"errors":[{"message":"The requestor's IP address is not whitelisted"}]}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SUPPORT,
                    401,
                    r#"{"errors":[{"message":"Account Disabled"}]}"#,
                    Outcome::AuthFailure,
                ),
                (
                    SUPPORT,
                    403,
                    r#"{"errors":[{"message":"The from address does not match a verified Sender Identity"}]}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"errors":[{"message":"Too many bad requests. Temporary block"}]}"#,
                    Outcome::Throttled,
                ),
                (
                    SUPPORT,
                    403,
                    r#"{"errors":[{"message":"Access Forbidden"}]}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    406,
                    r#"{"errors":[{"message":"Missing Accept header"}]}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SUPPORT,
                    413,
                    r#"{"errors":[{"message":"Payload Too Large"}]}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    429,
                    r#"{"errors":[{"message":"too many requests"}]}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    451,
                    r#"{"errors":[{"message":"Unavailable due to data residency restrictions"}]}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    500,
                    r#"{"errors":[{"message":"Internal server error"}]}"#,
                    Outcome::TransientRejection,
                ),
            ],
            refusal_saying: |text| (400, json!({ "errors": [{ "message": text }] }).to_string()),
            // https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions/retrieve-a-list-of-scopes-for-which-this-user-has-access
            probes: &[
                (200, r#"{"scopes":["mail.send","alerts.create"]}"#, true),
                (200, r#"{"scopes":["alerts.read"]}"#, false),
                (
                    401,
                    r#"{"errors":[{"message":"The provided authorization grant is invalid, expired, or revoked"}]}"#,
                    false,
                ),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nauthorization: Bearer SG.Canary123"),
                    "{head}"
                );
                assert!(head.contains("\r\naccept: application/json"), "{head}");
                let body: Value = serde_json::from_str(body).unwrap();
                let id = MessageId::new(Timestamp::from_micros(0), [1; 10]);
                let expected = json!({
                    "personalizations": [{
                        "to": [{ "email": TO[0] }],
                        "cc": [{ "email": TO[1] }],
                        "bcc": [{ "email": HIDDEN }],
                    }],
                    "from": { "email": "shop@example.com", "name": "Shop" },
                    "subject": "canary-subject",
                    "content": [
                        { "type": "text/plain", "value": "canary-body" },
                        { "type": "text/html", "value": "<p>canary-body</p>" },
                    ],
                    "headers": { "Message-ID": format!("<{id}@example.com>") },
                });
                assert_eq!(body, expected);
            },
        };
        kit.run().await;
    }

    #[tokio::test]
    async fn smtp_conforms() {
        use Outcome::{
            AuthFailure as Auth, PermanentRejection as Gone, PolicyDenied as Policy,
            QuotaExhausted as Quota, Throttled, TransientRejection as Later,
        };
        let kit = SmtpKit {
            subject: subject("smtp"),
            // https://www.twilio.com/docs/sendgrid/for-developers/sending-email/getting-started-smtp
            accepted: ("250 Ok: queued as 0fjQ1example", Some("0fjQ1example")),
            refusals: &[
                (
                    SMTP,
                    "MAIL",
                    "403 You are not authorized to send from that email address",
                    Later,
                ),
                (
                    SMTP,
                    "DOT",
                    "421 Message from (X.X.X.X) temporarily deferred",
                    Later,
                ),
                (
                    SMTP,
                    "DOT",
                    "450 too frequent connects from X.X.X.X, please try again later.",
                    Later,
                ),
                (
                    SMTP,
                    "DOT",
                    "451 Temporary local problem - please try later",
                    Later,
                ),
                (
                    SMTP,
                    "AUTH",
                    "451 Authentication failed: Maximum credits exceeded",
                    Quota,
                ),
                (
                    SMTP,
                    "DOT",
                    "452 Too many recipients received this hour (throttled)",
                    Throttled,
                ),
                (SMTP, "AUTH", "535 Authentication failed", Auth),
                (
                    SMTP,
                    "MAIL",
                    "550 Unauthenticated senders not allowed",
                    Auth,
                ),
                (
                    SMTP,
                    "MAIL",
                    "550 You are temporarily blocked from sending emails due to repeated bad requests.",
                    Throttled,
                ),
                (
                    SMTP,
                    "RCPT",
                    "550 Requested action not taken: mailbox unavailable",
                    Gone,
                ),
                (SMTP, "RCPT", "551 User does not exist.", Gone),
                (SMTP, "RCPT", "553 Invalid/inactive user.", Gone),
                (
                    SMTP,
                    "DOT",
                    "552 This message is larger than the current system limit or the recipient's mailbox is full. Create a shorter message body or remove attachments and try sending it again.",
                    Later,
                ),
                (SMTP, "DOT", "554 ERROR: Mail refused", Policy),
            ],
            recipients_from_header: false,
            check: |commands, _| {
                let login = format!("AUTH PLAIN {}", base64::encode(b"\0apikey\0SG.Canary123"));
                assert!(commands.contains(&login), "{commands:?}");
            },
        };
        kit.run().await;
    }

    fn body_of(stored: &Stored, recipients: &[&str]) -> Value {
        let recipients = addresses(recipients);
        let message = stored.message(&recipients);
        let mailculvert_domain::submission::Content::Structured(content) = message.content else {
            panic!("not structured");
        };
        personalizations(address(&message, content))
    }

    /// No body is documented for these.
    #[test]
    fn a_gateway_error_is_unknown() {
        let api = SendGrid {
            base: Url::parse("https://api.sendgrid.com").unwrap(),
        };
        for status in [502, 504] {
            let answer = Answer {
                status,
                headers: HeaderMap::new(),
                body: r#"{"errors":[{"message":"Bad Gateway"}]}"#.into(),
            };
            assert_eq!(api.verdict(&answer, &addresses(&TO)), Verdict::Unclear);
        }
    }

    #[test]
    fn hidden_recipients_never_see_each_other() {
        let stored = Stored::structured("t", "h", &["a@x.test"], &["c@x.test"]);
        let to = |a: &str| json!([{ "email": a }]);
        assert_eq!(
            body_of(&stored, &["h@x.test", "i@x.test"]),
            json!([{ "to": to("h@x.test") }, { "to": to("i@x.test") }]),
        );
        assert_eq!(
            body_of(&stored, &["c@x.test", "h@x.test"]),
            json!([{ "to": to("c@x.test"), "bcc": to("h@x.test") }]),
        );
    }

    // Webhooks --------------------------------------------------------------------------------

    /// The public vector of
    /// <https://github.com/sendgrid/sendgrid-go/blob/main/helpers/eventwebhook/eventwebhook_test.go>.
    const KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE83T4O/n84iotIvIW4mdBgQ/7dAfSmpqIM8kF9mN1flpVKS3GRqe62gw+2fNNRaINXvVpiglSI8eNEc6wEA3F+g==";
    const SIGNATURE: &str = "MEUCIGHQVtGj+Y3LkG9fLcxf3qfI10QysgDWmMOVmxG0u6ZUAiEAyBiXDWzM+uOe5W0JuG+luQAbPIqHh89M15TluLtEZtM=";
    const SENT: i64 = 1_600_112_502;
    const BODY: &str = "[{\"email\":\"hello@world.com\",\"event\":\"dropped\",\"reason\":\"Bounced Address\",\"sg_event_id\":\"ZHJvcC0xMDk5NDkxOS1MUnpYbF9OSFN0T0doUTRrb2ZTbV9BLTA\",\"sg_message_id\":\"LRzXl_NHStOGhQ4kofSm_A.filterdrecv-p3mdw1-756b745b58-kmzbl-18-5F5FC76C-9.0\",\"smtp-id\":\"<LRzXl_NHStOGhQ4kofSm_A@ismtpd0039p1iad1.sendgrid.net>\",\"timestamp\":1600112492}]\r\n";

    fn call(signature: &str, sent: &str, body: &str, key: &str, after: i64) -> Events {
        let headers = headers(&[
            ("x-twilio-email-event-webhook-signature", signature),
            ("x-twilio-email-event-webhook-timestamp", sent),
        ]);
        let call = WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: None,
        };
        receive(
            &call,
            key,
            Timestamp::from_micros((SENT + after) * 1_000_000),
        )
    }

    #[test]
    fn the_published_vector_is_accepted_and_nothing_else() {
        use WebhookRefusal::{NotAuthentic, Stale};
        let sent = SENT.to_string();
        let expected = WebhookEvent {
            id: "ZHJvcC0xMDk5NDkxOS1MUnpYbF9OSFN0T0doUTRrb2ZTbV9BLTA".to_owned(),
            upstream_id: Some("LRzXl_NHStOGhQ4kofSm_A".to_owned()),
            recipient: Some("hello@world.com".parse().unwrap()),
            kind: EventKind::Dropped,
            at: Timestamp::from_micros(1_600_112_492_000_000),
        };
        // A repetition inside the window says the same, with the same ID.
        for after in [0, 0, 25 * 3600, -300] {
            let events = call(SIGNATURE, &sent, BODY, KEY, after);
            assert_eq!(events, Ok(vec![expected.clone()]), "{after}");
        }
        assert_eq!(call(SIGNATURE, &sent, BODY, KEY, 25 * 3600 + 1), Err(Stale));
        assert_eq!(call(SIGNATURE, &sent, BODY, KEY, -301), Err(Stale));
        let altered = BODY.replace("hello@", "other@");
        let other_key = base64::encode(&[4; 91]);
        for (signature, sent, body, key) in [
            (SIGNATURE, &*sent, &*altered, KEY),
            (SIGNATURE, &sent, BODY.trim_end(), KEY),
            (SIGNATURE, "1600112503", BODY, KEY),
            ("", &sent, BODY, KEY),
            (&SIGNATURE[4..], &sent, BODY, KEY),
            (SIGNATURE, &sent, BODY, &other_key),
            (SIGNATURE, &sent, BODY, "not a key"),
        ] {
            assert_eq!(call(signature, sent, body, key, 0), Err(NotAuthentic));
        }
        let nothing = headers(&[]);
        let unsigned = WebhookCall {
            headers: &nothing,
            body: BODY.as_bytes(),
            path_secret: None,
        };
        assert_eq!(receive(&unsigned, KEY, NOW), Err(NotAuthentic));
    }

    /// The examples of <https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/event>,
    /// shortened.
    #[test]
    fn every_documented_event_is_normalized() {
        use BounceClass::{Permanent, Transient};
        for (name, extra, expected) in [
            ("processed", "", Some(EventKind::Sent)),
            (
                "delivered",
                r#","response":"250 OK""#,
                Some(EventKind::Delivered),
            ),
            (
                "deferred",
                r#","response":"400 try again later","attempt":"5""#,
                Some(EventKind::Deferred),
            ),
            (
                "bounce",
                r#","type":"bounce","status":"5.0.0""#,
                Some(EventKind::Bounced(Permanent)),
            ),
            (
                "bounce",
                r#","type":"blocked""#,
                Some(EventKind::Bounced(Transient)),
            ),
            (
                "dropped",
                r#","reason":"Bounced Address""#,
                Some(EventKind::Dropped),
            ),
            ("spamreport", "", Some(EventKind::Complained)),
            ("spam report", "", Some(EventKind::Complained)),
            ("unsubscribe", "", Some(EventKind::Unsubscribed)),
            (
                "group_unsubscribe",
                r#","asm_group_id":10"#,
                Some(EventKind::Unsubscribed),
            ),
            (
                "open",
                r#","sg_machine_open":false"#,
                Some(EventKind::Opened),
            ),
            (
                "click",
                r#","url":"http://example.com/""#,
                Some(EventKind::Clicked),
            ),
            ("group_resubscribe", r#","asm_group_id":10"#, None),
            (
                "account_status_change",
                r#","type":"compliance_suspend""#,
                None,
            ),
        ] {
            // The `deferred` example has a space before the ID.
            let body = format!(
                r#"[{{"email":"alex@example.com","timestamp":1513299569,"event":"{name}",
                "sg_event_id":"t7LEShmowp86DTdUW8M-GQ==",
                "sg_message_id":" 14c5d75ce93.dfd.64b469.filter0001.16648.5515E0B88.0"{extra}}}]"#
            );
            let events = read(body.as_bytes()).unwrap();
            let expected = expected.map(|kind| WebhookEvent {
                id: "t7LEShmowp86DTdUW8M-GQ==".to_owned(),
                upstream_id: Some("14c5d75ce93.dfd.64b469".to_owned()),
                recipient: Some("alex@example.com".parse().unwrap()),
                kind,
                at: Timestamp::from_micros(1_513_299_569_000_000),
            });
            assert_eq!(events, Vec::from_iter(expected), "{name} {extra}");
        }
        // A delayed bounce has no message ID; an event without its own ID is left out alone.
        let batch =
            br#"[{"email":"a@example.com","timestamp":1,"event":"bounce","sg_event_id":"x"},
            {"email":"a@example.com","timestamp":1,"event":"delivered"}]"#;
        let events = read(batch).unwrap();
        assert_eq!((events.len(), events[0].upstream_id.as_deref()), (1, None));
        for broken in ["", "{}", "null"] {
            assert_eq!(read(broken.as_bytes()), None, "{broken}");
        }
    }
}
