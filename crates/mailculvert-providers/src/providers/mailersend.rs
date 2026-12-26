//! MailerSend. Read docs/research/providers-b.md section 6 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes JSON fields only. MailerSend writes its own `Message-ID`. Custom headers need a
//!   paid plan there; without one the message is refused and left to another account.
//! - SMTP drops every custom header, so a message with a field that would be lost is not sent that
//!   way. `X-Mailer` and `User-Agent` only name the sending program and may go.
//! - An unapproved account takes one recipient per field. Approved ones take 10 in `cc` and `bcc`,
//!   so a message has at most 10.
//! - A 202 can mean that nobody gets the message.
//! - A spent monthly quota is a 422, and SMTP sends every validation error as 450, including
//!   permanent ones.
//! - Whether the body of 401, 403, 421 and 429 carries the `#MS` code is UNVERIFIED; without it the
//!   status decides.
//! - Whether SMTP delivers to envelope recipients that the header does not name is UNVERIFIED, so
//!   a message with any is not sent over SMTP. Whether it removes a `Bcc` field is UNVERIFIED, so
//!   we remove it.
//! - Which token scope `/v1/api-quota` needs is UNVERIFIED.
//! - Webhooks are signed, without a time: nothing detects a replayed call but the event ID. The
//!   test call of the registration is signed with a public secret and reports nothing.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use hyper::header::{CONTENT_TYPE, HeaderValue};
use mailculvert_app::{
    ports::{
        BoxFuture, CommitPoint, OutboundMessage, PayloadSource, Reply, SendReport, StoreError,
        TestStep, Transport, TransportKind, Unread,
    },
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    routing::{Extensions, Feature, FileRules, HiddenRecipients},
    state::RecipientOutcome,
    submission::EmailAddress,
    time::Timestamp,
};
use mailculvert_smtp::client::Security;
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, HttpTransport, NOT_STRUCTURED, Refusal, SignIn,
        Stored, Unsuitable, Verdict, epoch,
    },
    brevo, cautious,
    content::file_mark,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        is_hmac_sha256, per_recipient, time,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "mailersend",
    manifest,
    connect,
    webhook: Webhook::Signed(receive),
};

const BASE: &str = "https://api.mailersend.com/v1/";

/// <https://developers.mailersend.com/api/v1/email#supported-file-types>
const FILES: FileRules = FileRules {
    extensions: Extensions::Only(&[
        "txt", "csv", "log", "css", "ics", "xml", "jpg", "jpe", "jpeg", "gif", "png", "bmp", "psd",
        "tif", "tiff", "svg", "indd", "ai", "eps", "doc", "docx", "rtf", "odt", "ott", "pdf",
        "pub", "pages", "mobi", "epub", "mp3", "m4a", "m4v", "wma", "ogg", "flac", "wav", "aif",
        "aifc", "aiff", "mp4", "mov", "avi", "mkv", "mpeg", "mpg", "wmv", "xls", "xlsx", "ods",
        "numbers", "odp", "ppt", "pptx", "pps", "key", "zip", "vcf", "eml", "p7c", "p7m", "p7s",
        "pgp", "asc", "sig",
    ]),
    ..FileRules::ANY
};

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(25_000_000),
        max_recipients: NonZeroU32::new(10),
        hidden: HiddenRecipients::Refused,
        files: FILES,
        ..cautious()
    };
    if transport == TransportKind::Http {
        manifest.hidden = HiddenRecipients::NotAlone;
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
            let token = fields.required_secret("api_token", "secrets.api_token")?;
            fields.finish()?;
            Ok(Arc::new(HttpTransport {
                api: MailerSend,
                sign_in: SignIn::bearer(&token),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![token],
            }))
        }
        TransportKind::Smtp => {
            let username = fields.required_text("username", "settings.username")?;
            let password = fields.required_secret("password", "secrets.password")?;
            fields.finish()?;
            let vendor = Vendor {
                host: "smtp.mailersend.net".to_owned(),
                port: 587,
                security: Security::StartTls,
                header: String::new(),
                recipients_from_header: true,
                classify: classify_smtp,
                message_id: |text| text.strip_prefix("Message queued as ").map(str::trim),
            };
            let login = VendorLogin::Password(username, password);
            let inner = vendor::connect(vendor, login, context)?;
            Ok(Arc::new(KeepsHeaders(inner)))
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct MailerSend;

fn url(path: &str) -> Result<Url, Unsuitable> {
    let url = Url::parse(BASE).and_then(|base| base.join(path));
    url.map_err(|_| Unsuitable("invalid_url"))
}

fn headers() -> HeaderMap {
    HeaderMap::from_iter([(CONTENT_TYPE, HeaderValue::from_static("application/json"))])
}

/// <https://developers.mailersend.com/general>. A limit of the account or its plan does not end a
/// message, and nor does a code that is not listed here.
fn class(code: &str) -> Class {
    match code {
        "MS42903" => Class::Throttled,
        "MS42901" | "MS42204" | "MS42222" | "MS42242" => Class::Quota,
        "MS40301" | "MS40302" | "MS40303" | "MS40304" | "MS40305" => Class::Auth,
        "MS42201" | "MS42202" | "MS42208" | "MS42209" | "MS42211" | "MS42215" | "MS42227"
        | "MS42228" => Class::Malformed,
        _ => Class::Unsuitable,
    }
}

/// The code at the end of an error text, as `#MS42207`.
fn code(text: &str) -> Option<&str> {
    let start = text.find("MS4")?;
    let code = &text[start..];
    let digits = code[2..].bytes().take_while(u8::is_ascii_digit).count();
    Some(&code[..2 + digits])
}

/// The class of an error answer with codes: one that does not end the message wins.
fn coded(body: &Value) -> Option<Refusal> {
    let fields = body["errors"].as_object().into_iter().flatten();
    let errors = fields.filter_map(|(_, list)| list.as_array()).flatten();
    let mut texts: Vec<&str> = errors.filter_map(Value::as_str).collect();
    if texts.is_empty() {
        texts.extend(body["message"].as_str().filter(|text| code(text).is_some()));
    }
    let classed = texts.iter().map(|text| {
        let class = code(text).map_or(Class::Unsuitable, class);
        (class, *text)
    });
    let (class, text) = classed.min_by_key(|(class, _)| *class == Class::Malformed)?;
    Some(Refusal::new(class, text.to_owned()))
}

/// What a 202 says about each recipient.
fn queued(answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
    let body = answer.json();
    let id = answer.header("x-message-id").filter(|id| !id.is_empty());
    let warnings = body["warnings"].as_array().map(Vec::as_slice);
    let warnings = warnings.unwrap_or_default();
    let refused = |text: &str| Err(Refusal::new(Class::Recipient, text.to_owned()));
    if warnings.iter().any(|w| w["type"] == "ALL_SUPPRESSED") {
        let results = recipients.iter().map(|_| refused("ALL_SUPPRESSED"));
        return Verdict::Mixed(None, results.collect());
    }
    let Some(id) = id else {
        return Verdict::Unclear;
    };
    let suppressed: Vec<&str> = warnings
        .iter()
        .filter(|w| w["type"] == "SOME_SUPPRESSED")
        .filter_map(|w| w["recipients"].as_array())
        .flatten()
        .filter_map(|r| r["email"].as_str())
        .collect();
    if suppressed.is_empty() {
        return Verdict::Accepted(id.to_owned());
    }
    let results = recipients.iter().map(|recipient| {
        let mut suppressed = suppressed.iter();
        if suppressed.any(|email| email.eq_ignore_ascii_case(recipient.as_str())) {
            refused("SOME_SUPPRESSED")
        } else {
            Ok(())
        }
    });
    Verdict::Mixed(Some(id.to_owned()), results.collect())
}

impl Api for MailerSend {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        const KEYS: [&str; 2] = ["email", "name"];
        let Stored::Structured(content, texts) = content else {
            return Err(NOT_STRUCTURED);
        };
        let [to, cc, bcc] = brevo::recipients(message, content)?;
        // It is required there, and a validation error would end the message.
        if content.subject.as_str().is_empty() {
            return Err(Unsuitable("no_subject"));
        }
        let mut body = Map::new();
        body.insert("from".to_owned(), brevo::object(&content.from, KEYS));
        for (name, list) in [("to", to), ("cc", cc), ("bcc", bcc)] {
            if !list.is_empty() {
                let list: Vec<Value> = list.iter().map(|m| brevo::object(m, KEYS)).collect();
                body.insert(name.to_owned(), list.into());
            }
        }
        if let Some(reply_to) = brevo::one_reply_to(content)? {
            body.insert("reply_to".to_owned(), brevo::object(reply_to, KEYS));
        }
        body.insert("subject".to_owned(), content.subject.as_str().into());
        for (name, text) in [("text", texts.text), ("html", texts.html)] {
            if let Some(text) = text {
                body.insert(name.to_owned(), text.into());
            }
        }
        let files = content.attachments.as_slice().iter().enumerate();
        let files = files.map(|(index, file)| {
            let mut value = json!({
                "filename": file.name.as_str(),
                "content": file_mark(message, index),
                "disposition": "attachment",
            });
            if let Some(id) = &file.content_id {
                value["disposition"] = "inline".into();
                value["id"] = id.as_str().into();
            }
            value
        });
        let files: Vec<Value> = files.collect();
        if !files.is_empty() {
            body.insert("attachments".to_owned(), files.into());
        }
        let custom = content.headers.as_slice().iter();
        let custom: Vec<Value> = custom
            .map(|h| json!({ "name": h.name(), "value": h.value().as_str() }))
            .collect();
        if !custom.is_empty() {
            body.insert("headers".to_owned(), custom.into());
        }
        Ok(Draft {
            url: url("email")?,
            headers: headers(),
            body: DraftBody::Json(Value::Object(body).to_string()),
        })
    }

    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
        if answer.status == 202 {
            return queued(answer, recipients);
        }
        // 500, 502 and 504 can come after the message was taken.
        if !(400..500).contains(&answer.status) && answer.status != 503 {
            return answer.by_status();
        }
        if let Some(refusal) = coded(&answer.json()) {
            return Verdict::Refused(refusal);
        }
        let (class, text) = match answer.status {
            401 => (Class::Auth, "HTTP 401: the API token is invalid"),
            // 421 is maintenance.
            421 | 503 => (Class::Transient, "the service is not available"),
            429 => (Class::Throttled, "HTTP 429: too many requests"),
            _ => return answer.by_status(),
        };
        Verdict::Refused(Refusal::new(class, text.to_owned()))
    }

    /// Does not count against the quota.
    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: url("api-quota")?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        let message = body["message"].as_str().unwrap_or_default();
        match (
            answer.status,
            body["remaining"].as_i64(),
            body["quota"].as_i64(),
        ) {
            (200, Some(remaining), Some(quota)) => Ok(format!(
                "{remaining} of {quota} API requests of the day left; the count restarts at {}.",
                body["reset"].as_str().unwrap_or("midnight UTC")
            )),
            (403, ..) if code(message) == Some("MS40301") => Ok(
                "MailerSend knows the token, which may not read the quota. Whether it may send \
                 was not confirmed."
                    .to_owned(),
            ),
            (status, ..) => Err(format!("HTTP {status}: {message}")),
        }
    }

    /// <https://developers.mailersend.com/general#rate-limits>
    fn figures(&self, answer: &Answer, _: Timestamp) -> Vec<Figure> {
        let until = epoch(answer.number("x-ratelimit-reset"), Duration::from_secs(1));
        let rate = answer.calls_left("x-ratelimit-remaining", until);
        let until = answer.header("x-apiquota-reset").and_then(time);
        let quota = answer.calls_left("x-apiquota-remaining", until);
        rate.into_iter().chain(quota).collect()
    }

    fn ask_usage(&self) -> Option<Result<HttpRequest, Unsuitable>> {
        Some(self.probe())
    }

    /// <https://developers.mailersend.com/guides/checking-api-quota>. It counts the calls of a UTC day. The
    /// mail of a month is not in it.
    fn usage(&self, answer: &Answer) -> Result<Vec<Figure>, Unread> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(answer.unread(body["message"].as_str().unwrap_or_default()));
        }
        let left = body["remaining"].as_u64().ok_or(Unread::Unreadable)?;
        let until = body["reset"].as_str().and_then(time);
        Ok(vec![Figure {
            span: Span::Between { since: None, until },
            counted: Counted::Requests,
            used: None,
            left: Some(left),
        }])
    }
}

// SMTP --------------------------------------------------------------------------------------

/// Every validation error is a 450, with the texts of the API joined. One that does not end the
/// message wins.
fn classify_smtp(reply: &Reply) -> Option<Class> {
    if reply.code == 421 {
        return Some(Class::Throttled);
    }
    let text = reply.text.to_ascii_lowercase();
    let says = |parts: &[&str]| parts.iter().any(|part| text.contains(part));
    let found = code(&reply.text).map(class);
    let class = if says(&["rate limit"]) {
        Class::Throttled
    } else if says(&["quota", "usage limit", "overage limit"]) {
        Class::Quota
    } else if says(&[
        "suspended",
        "switched off",
        "not allowlisted",
        "not authorized",
    ]) {
        Class::Auth
    } else if says(&[
        "must be verified",
        "recipient limit",
        "recipients limit",
        "plan or higher",
        "higher plan",
        "threshold",
        "file type",
    ]) {
        Class::Unsuitable
    } else if let Some(found) = found {
        found
    } else if says(&[
        "must provide one of",
        "must be a valid email address",
        "field is required",
        "is duplicated",
    ]) {
        Class::Malformed
    } else {
        return brevo::unpublished(reply);
    };
    Some(class)
}

/// Header fields that survive MailerSend's parsing, or that lose nothing when they do not.
const CARRIED: &[&str] = &[
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "reply-to",
    "date",
    "message-id",
    "mime-version",
    "received",
    // Replaced by the vendor's own.
    "dkim-signature",
    "x-mailer",
    "user-agent",
];
/// More than any accepted header, which is limited at submission.
const MAX_HEAD: usize = 1024 * 1024;

/// Whether the header has a field that MailerSend would drop, or lacks the subject that it wants.
async fn would_lose(source: &dyn PayloadSource) -> Result<bool, StoreError> {
    let mut reader = source.open().await?;
    let mut head = Vec::new();
    while !head.windows(4).any(|four| four == b"\r\n\r\n") && head.len() <= MAX_HEAD {
        let Some(chunk) = reader.next_chunk().await? else {
            break;
        };
        head.extend_from_slice(&chunk);
    }
    let mut has_subject = false;
    let lines = head.split(|b| *b == b'\n').map(<[u8]>::trim_ascii_end);
    for line in lines.take_while(|line| !line.is_empty()) {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            continue;
        }
        let name = line.split(|b| *b == b':').next().unwrap_or_default();
        let name = name.trim_ascii_end();
        let is = |other: &str| name.eq_ignore_ascii_case(other.as_bytes());
        has_subject |= is("subject");
        let content = name.get(..8);
        let content = content.is_some_and(|start| start.eq_ignore_ascii_case(b"content-"));
        if !content && !CARRIED.iter().any(|carried| is(carried)) {
            return Ok(true);
        }
    }
    Ok(!has_subject)
}

/// Refuses what SMTP would change before it connects.
struct KeepsHeaders(Arc<dyn Transport>);

impl Transport for KeepsHeaders {
    fn send<'a>(
        &'a self,
        message: OutboundMessage<'a>,
        commit: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(async move {
            let (reason, (outcome, level)) = match would_lose(message.body).await {
                Ok(false) => return self.0.send(message, commit).await,
                Ok(true) => ("header_would_be_dropped", Class::Unsuitable.outcome()),
                Err(_) => (
                    "payload_unreadable",
                    (
                        RecipientOutcome::PreSubmissionFailure,
                        mailculvert_domain::retry::RejectionLevel::Account,
                    ),
                ),
            };
            tracing::info!(event = "provider.smtp.not_sent", attempt = %message.attempt, reason);
            SendReport {
                recipients: vec![(outcome, None); message.recipients.len()],
                level,
                upstream_id: None,
                reply: None,
                retry_after: None,
                figures: Vec::new(),
            }
        })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        self.0.test()
    }
}

// Webhooks ----------------------------------------------------------------------------------

/// The registration test call is signed with this, whatever the secret of the webhook is.
const TEST_SECRET: &str = "test_Am3L1GuOIc4blLUuHqAPxxwkZaJyEk8G";

fn hex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let byte = |pair: &[u8]| match pair {
        [high, low] => u8::try_from(digit(*high)? * 16 + digit(*low)?).ok(),
        _ => None,
    };
    text.as_bytes().chunks(2).map(byte).collect()
}

/// <https://developers.mailersend.com/api/v1/account/webhooks>
fn receive(call: &WebhookCall<'_>, secret: &str, _: Timestamp) -> Events {
    let tag = call.header("signature").and_then(hex);
    let tag = tag.ok_or(WebhookRefusal::NotAuthentic)?;
    let is_signed = |key: &str| is_hmac_sha256(key.as_bytes(), &[call.body], &tag);
    if is_signed(secret) {
        return read(call.body).ok_or(WebhookRefusal::Malformed);
    }
    let body: Value = serde_json::from_slice(call.body).unwrap_or_default();
    if is_signed(TEST_SECRET) && body["type"] == "webhook.test" {
        return Ok(Vec::new());
    }
    Err(WebhookRefusal::NotAuthentic)
}

fn read(body: &[u8]) -> Option<Vec<WebhookEvent>> {
    let event: Value = serde_json::from_slice(body).ok()?;
    let kind = match event["type"].as_str()? {
        "activity.sent" => EventKind::Sent,
        "activity.delivered" => EventKind::Delivered,
        "activity.deferred" => EventKind::Deferred,
        "activity.soft_bounced" => EventKind::Bounced(BounceClass::Transient),
        "activity.hard_bounced" => EventKind::Bounced(BounceClass::Permanent),
        "activity.spam_complaint" => EventKind::Complained,
        "activity.unsubscribed" => EventKind::Unsubscribed,
        "activity.suppressed" => EventKind::Dropped,
        "activity.opened" | "activity.opened_unique" => EventKind::Opened,
        "activity.clicked" | "activity.clicked_unique" => EventKind::Clicked,
        _ => return Some(Vec::new()),
    };
    let data = &event["data"];
    let id = data["id"].as_str()?;
    let message = data["message_id"].as_str()?;
    let recipient = data["recipient"].as_str()?;
    let at = event["created_at"].as_str().and_then(time)?;
    Some(per_recipient(id, Some(message), &[recipient], kind, at))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::hmac;
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;

    use super::*;
    use crate::{
        providers::conformance::{
            HIDDEN, HttpKit, NOW, SmtpKit, Subject, TO, account_id, registry, stored,
        },
        testing::{Script, Stored as Message, addresses, headers as header_map},
    };

    const GENERAL: &str = "https://developers.mailersend.com/general";
    const EMAIL: &str = "https://developers.mailersend.com/api/v1/email";
    const RELAY: &str = "https://developers.mailersend.com/api/v1/email/smtp-relay";

    fn subject(transport: &str) -> Subject {
        let http = transport == "http";
        Subject {
            kind: "mailersend",
            settings: if http {
                json!({ "transport": "http" })
            } else {
                json!({ "transport": "smtp", "username": "MS_abc@trial.mlsender.net" })
            },
            secrets: if http {
                &[("api_token", "mlsn.Canary123")]
            } else {
                &[("password", "Canary-password")]
            },
            host: if http {
                "api.mailersend.com"
            } else {
                "smtp.mailersend.net"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        // Documented bodies: the 422 with `MS42207` and both warnings. For the other codes the
        // general page documents a message, which is used here in that shape; whether 401, 403 and
        // 429 answers look like this is not documented.
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v1/email ",
            message: Message::structured("canary-body", "<p>canary-body</p>", &TO[..1], &TO[1..]),
            accepted: (
                202,
                "x-message-id: 5e42957d51f1d94a1070a733\r\n",
                "",
                "5e42957d51f1d94a1070a733",
            ),
            refusals: &[
                (
                    EMAIL,
                    422,
                    r#"{"message":"The given data was invalid.","errors":{"from.email":["The from.email domain must be verified in your account to send emails. #MS42207"]}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    429,
                    r#"{"message":"Your account reached its rate limit of 120 requests/min. #MS42903"}"#,
                    Outcome::Throttled,
                ),
                // Without the code.
                (GENERAL, 429, "", Outcome::Throttled),
                (
                    GENERAL,
                    429,
                    r#"{"message":"Your account reached its API daily quota limit. #MS42901"}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"message":["Your account reached its email usage limit. #MS42204"]}}"##,
                    Outcome::QuotaExhausted,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"message":["Your trial domain reached its email quota limit. #MS42222"]}}"##,
                    Outcome::QuotaExhausted,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"message":["Your account has reached its monthly sending overage limit. #MS42242"]}}"##,
                    Outcome::QuotaExhausted,
                ),
                (GENERAL, 401, "", Outcome::AuthFailure),
                (
                    GENERAL,
                    403,
                    r##"{"message":"The custom API token you're using doesn't have the required permissions. #MS40301"}"##,
                    Outcome::AuthFailure,
                ),
                (
                    GENERAL,
                    403,
                    r##"{"message":"Your account's access to API/SMTP has been switched off. #MS40302"}"##,
                    Outcome::AuthFailure,
                ),
                (
                    GENERAL,
                    403,
                    r##"{"message":"Your account is not authorized to perform this action. #MS40303"}"##,
                    Outcome::AuthFailure,
                ),
                (
                    GENERAL,
                    403,
                    r##"{"message":"Your account is suspended, you can't do any more requests. #MS40304"}"##,
                    Outcome::AuthFailure,
                ),
                (
                    GENERAL,
                    403,
                    r##"{"message":"Your IP address is not allowlisted. #MS40305"}"##,
                    Outcome::AuthFailure,
                ),
                (
                    GENERAL,
                    403,
                    r##"{"message":"Your plan doesn't allow to send bulk emails. #MS40306"}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"to":["b is duplicated in the to recipients list. #MS42201"]}}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["Could not validate the attached file. #MS42202"]}}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"to":["The to recipient limit is exceeded. #MS42205"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["The attachments.0.content size exceeds the threshold of 25 MB. #MS42206"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"to":["The to.email must be a valid email address. #MS42208"]}}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"subject":["The subject field is required. #MS42209"]}}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["This file type is not supported. #MS42210"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"html":["You must provide one of html, text or template_id. #MS42211"]}}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["The attachment content must be a Base64 encoded string. #MS42215"]}}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["This feature requires a Hobby plan or higher. #MS42216"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["You have reached sandbox account unique recipients limit. #MS42225"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["Your default template domain must be verified. #MS42226"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"message":"JSON contains a syntax error. #MS42227"}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"message":"JSON contains a decoding error. #MS42228"}"##,
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"headers":["This feature requires a Professional plan or higher. #MS42233"]}}"##,
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    422,
                    r##"{"errors":{"a":["This feature requires a higher plan. #MS42235"]}}"##,
                    Outcome::TransientRejection,
                ),
                // A permanent error beside one that another account need not have.
                (
                    EMAIL,
                    422,
                    r##"{"errors":{"a":["x #MS42208"],"from.email":["x #MS42207"]}}"##,
                    Outcome::TransientRejection,
                ),
                (GENERAL, 421, "", Outcome::TransientRejection),
                (GENERAL, 503, "", Outcome::TransientRejection),
            ],
            refusal_saying: |text| {
                let body = json!({ "message": "x", "errors": { "to": [text] } });
                (422, body.to_string())
            },
            // https://developers.mailersend.com/guides/checking-api-quota
            probes: &[
                (
                    200,
                    r#"{"quota":1000,"remaining":752,"reset":"2023-04-15T00:00:00Z"}"#,
                    true,
                ),
                (
                    403,
                    r##"{"message":"The custom API token you're using doesn't have the required permissions. #MS40301"}"##,
                    true,
                ),
                // No body is documented for it.
                (401, "", false),
                (200, "{}", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nauthorization: Bearer mlsn.Canary123"),
                    "{head}"
                );
                let body: Value = serde_json::from_str(body).unwrap();
                let expected = json!({
                    "from": { "email": "shop@example.com", "name": "Shop" },
                    "to": [{ "email": TO[0] }],
                    "cc": [{ "email": TO[1] }],
                    "bcc": [{ "email": HIDDEN }],
                    "subject": "canary-subject",
                    "text": "canary-body",
                    "html": "<p>canary-body</p>",
                });
                assert_eq!(body, expected);
            },
        };
        kit.run().await;
    }

    #[test]
    fn a_202_is_read_for_every_recipient() {
        let recipients = addresses(&["suppressed@recipient.com", "other@x.test"]);
        let verdict = |id: Option<&str>, body: &str| {
            let headers = match id {
                Some(id) => header_map(&[("x-message-id", id)]),
                None => header_map(&[]),
            };
            let answer = Answer {
                status: 202,
                headers,
                body: body.to_owned().into(),
            };
            MailerSend.verdict(&answer, &recipients)
        };
        // The documented warnings of <https://developers.mailersend.com/api/v1/email>.
        let some = r#"{"message":"There are some warnings for your request.","warnings":[{"type":"SOME_SUPPRESSED","warning":"Some of the recipients have been suppressed.","recipients":[{"email":"suppressed@recipient.com","name":"Suppressed Recipient","reasons":["blocklisted"]}]}]}"#;
        let all = r#"{"message":"There are some warnings for your request.","warnings":[{"type":"ALL_SUPPRESSED","message":"All of the recipients provided have been suppressed.","recipients":[{"email":"suppressed@recipient.com","name":"Suppressed Recipient","reasons":["blocklisted"]}]}]}"#;
        let Verdict::Mixed(id, results) = verdict(Some("5e"), some) else {
            panic!("not mixed")
        };
        assert_eq!(id.as_deref(), Some("5e"));
        assert_eq!(results[0].as_ref().unwrap_err().class, Class::Recipient);
        assert_eq!(results[1], Ok(()));
        let Verdict::Mixed(None, results) = verdict(None, all) else {
            panic!("not mixed")
        };
        let classes = results.iter().map(|r| r.as_ref().unwrap_err().class);
        assert_eq!(classes.collect::<Vec<_>>(), [Class::Recipient; 2]);
        // Paused sending has created the message.
        assert_eq!(verdict(Some("5e"), ""), Verdict::Accepted("5e".to_owned()));
        assert_eq!(verdict(None, some), Verdict::Unclear);
    }

    #[tokio::test]
    async fn smtp_conforms() {
        // Documented: the form of a 450 and `MS42211`'s text. The other texts are those of the API,
        // which the relay page says it joins.
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: (
                "250 Message queued as 61eec2dc16ae8b627a4b87e7",
                Some("61eec2dc16ae8b627a4b87e7"),
            ),
            refusals: &[
                (RELAY, "AUTH", "535 no", Outcome::AuthFailure),
                (
                    RELAY,
                    "DOT",
                    "450 The given data was invalid. You must provide one of html, text or template_id.,You must provide one of html, text or template_id.",
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 The to.email must be a valid email address.",
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 The subject field is required.",
                    Outcome::PermanentRejection,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 The from.email domain must be verified in your account to send emails.",
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 The to.email must be a valid email address.,The from.email domain must be verified in your account to send emails.",
                    Outcome::TransientRejection,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 Your account reached its email usage limit.",
                    Outcome::QuotaExhausted,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 Your trial domain reached its email quota limit.",
                    Outcome::QuotaExhausted,
                ),
                (
                    GENERAL,
                    "DOT",
                    "450 Your account reached its rate limit of 120 requests/min.",
                    Outcome::Throttled,
                ),
                (
                    GENERAL,
                    "AUTH",
                    "421 too many connections",
                    Outcome::Throttled,
                ),
                (
                    RELAY,
                    "DOT",
                    "450 something new",
                    Outcome::TransientRejection,
                ),
                (RELAY, "DOT", "550 no", Outcome::TransientRejection),
            ],
            recipients_from_header: true,
            check: |commands, _| {
                let login = base64::encode(b"\0MS_abc@trial.mlsender.net\0Canary-password");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
            },
        };
        kit.run_starttls().await;
    }

    #[tokio::test]
    async fn a_header_that_smtp_would_drop_is_not_sent() {
        let kept = "From: a\r\nTo: b\r\nSubject: s\r\n folded: x\r\nContent-Type: text/plain\r\n\
            X-Mailer: m\r\nMessage-ID: <1@x>\r\n\r\nX-Body: 1\r\n";
        for (head, expected) in [
            (kept, false),
            ("Subject: s\r\nX-Order: 1\r\n\r\n", true),
            ("Subject: s\r\nList-Unsubscribe: <u>\r\n\r\n", true),
            ("Subject: s\r\nIn-Reply-To: <1@x>\r\n\r\n", true),
            ("From: a\r\n\r\nSubject: body\r\n", true),
        ] {
            for chunk in [1, 7, 1000] {
                let stored = Message::in_chunks(head.as_bytes(), chunk);
                assert_eq!(would_lose(&stored).await.unwrap(), expected, "{head:?}");
            }
        }
        let subject = subject("smtp");
        let account = stored(subject.kind, subject.settings, subject.secrets);
        let script = Script::new();
        let registry = registry(account, script.egress(), &[]);
        let transport = mailculvert_app::runtime::Providers::connect(&registry, account_id(), 1)
            .await
            .unwrap();
        let message = Message::raw(b"To: b@example.net\r\nSubject: s\r\nX-Order: 1\r\n\r\n");
        let recipients = addresses(&TO[..1]);
        let mut commit = crate::testing::Commit::new();
        let report = transport
            .send(message.message(&recipients), &mut commit)
            .await;
        assert_eq!(report.recipients[0].0, Outcome::TransientRejection);
        assert_eq!((commit.calls, script.dialed().len()), (0, 0));
    }

    // Webhooks --------------------------------------------------------------------------------

    const SECRET: &str = "signing-secret";

    fn signature(secret: &str, body: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
        let tag = hmac::sign(&key, body.as_bytes());
        tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn call(body: &str, signature: Option<&str>) -> Events {
        let headers = match signature {
            Some(signature) => header_map(&[("signature", signature)]),
            None => header_map(&[]),
        };
        let call = WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: Some(SECRET),
        };
        receive(&call, SECRET, NOW)
    }

    /// The payload of <https://developers.mailersend.com/api/v1/account/webhooks>.
    fn sample(event: &str) -> String {
        format!(
            r#"{{"api_version":"2026-10","type":"{event}","created_at":"2025-08-05T21:23:54.000000Z",
            "data":{{"id":"6892766a5b66e2daf3dc9155","domain_id":"yv69oxl5kl785kw2",
            "message_id":"6892766ae78995a317577aa1","email_id":"6892766a8d52ba62543d5e71",
            "type":"sent","subject":"Test email","recipient":"test@mailersend.com",
            "tags":["test","test2"],"meta":[]}}}}"#
        )
    }

    #[test]
    fn only_a_signed_and_unaltered_call_is_read() {
        let body = sample("activity.sent");
        let good = signature(SECRET, &body);
        assert_eq!(call(&body, Some(&good)).unwrap().len(), 1);
        assert_eq!(call(&body, Some(&good.to_uppercase())).unwrap().len(), 1);
        let refused = Err(WebhookRefusal::NotAuthentic);
        for signature in [
            None,
            Some(String::new()),
            Some("zz".to_owned()),
            Some(good[2..].to_owned()),
            Some(signature("other", &body)),
            // The public test secret opens nothing but the test call.
            Some(signature(TEST_SECRET, &body)),
        ] {
            assert_eq!(call(&body, signature.as_deref()), refused, "{signature:?}");
        }
        assert_eq!(call(&body.replace("sent", "open"), Some(&good)), refused);
        // https://developers.mailersend.com/api/v1/account/webhooks
        let test = r#"{"type":"webhook.test","message":"This is a ping test message","created_at":"2026-03-27T07:24:20.577080Z"}"#;
        assert_eq!(
            call(test, Some(&signature(TEST_SECRET, test))),
            Ok(Vec::new())
        );
        assert_eq!(call(test, Some(&signature("other", test))), refused);
        assert_eq!(
            call("{}", Some(&signature(SECRET, "{}"))),
            Err(WebhookRefusal::Malformed)
        );
    }

    #[tokio::test]
    async fn events_become_our_own() {
        use BounceClass::{Permanent, Transient};
        for (name, kind) in [
            ("activity.sent", EventKind::Sent),
            ("activity.delivered", EventKind::Delivered),
            ("activity.deferred", EventKind::Deferred),
            ("activity.soft_bounced", EventKind::Bounced(Transient)),
            ("activity.hard_bounced", EventKind::Bounced(Permanent)),
            ("activity.spam_complaint", EventKind::Complained),
            ("activity.unsubscribed", EventKind::Unsubscribed),
            ("activity.suppressed", EventKind::Dropped),
            ("activity.opened", EventKind::Opened),
            ("activity.opened_unique", EventKind::Opened),
            ("activity.clicked", EventKind::Clicked),
            ("activity.clicked_unique", EventKind::Clicked),
        ] {
            let expected = WebhookEvent {
                id: "6892766a5b66e2daf3dc9155".to_owned(),
                upstream_id: Some("6892766ae78995a317577aa1".to_owned()),
                recipient: Some("test@mailersend.com".parse().unwrap()),
                kind,
                at: time("2025-08-05T21:23:54Z").unwrap(),
            };
            assert_eq!(
                read(sample(name).as_bytes()),
                Some(vec![expected]),
                "{name}"
            );
        }
        for other in [
            "activity.survey_opened",
            "sender_identity.verified",
            "maintenance.start",
        ] {
            assert_eq!(read(sample(other).as_bytes()), Some(Vec::new()));
        }
        // Through the registry, with the secret of the account.
        let body = sample("activity.delivered");
        let signed = signature(SECRET, &body);
        let headers = header_map(&[("signature", &signed)]);
        let account = stored(
            "mailersend",
            json!({ "transport": "http" }),
            &[("webhook_secret", SECRET)],
        );
        let registry = registry(account, Script::new().egress(), &[]);
        let call = WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: None,
        };
        let events = registry.receive(account_id(), 1, call).await.unwrap();
        assert_eq!(events[0].kind, EventKind::Delivered);
    }
}
