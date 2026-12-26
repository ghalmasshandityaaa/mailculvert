//! Resend. Read docs/research/providers-b.md section 1 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes JSON fields only, so it gets structured messages. Resend writes its own
//!   `Message-ID`; that a custom one is kept is UNVERIFIED, so none is sent. Only recipients of the attempt are named in `to` and `cc`.
//! - Whether SMTP delivers to envelope recipients that the header does not name is UNVERIFIED, so
//!   a message with any is not sent over SMTP. Whether it removes a `Bcc` field is UNVERIFIED, so
//!   we remove it. The envelope sender is probably replaced (UNVERIFIED).
//! - A combined limit for `to`, `cc` and `bcc` is UNVERIFIED: 50 for all of them is the smallest
//!   reading.
//! - The idempotency key of SMTP is a header field. What a repeated one is answered is UNVERIFIED,
//!   so only HTTP uses keys.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use hyper::header::{CONTENT_TYPE, HeaderName, HeaderValue, USER_AGENT};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind},
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    routing::{Extensions, Feature, FileRules, HiddenRecipients},
    submission::EmailAddress,
    time::Timestamp,
};
use mailculvert_smtp::{base64, client::Security};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, HttpTransport, NOT_STRUCTURED, Refusal, SignIn,
        Stored, Unsuitable, Verdict, seconds_after,
    },
    cautious,
    content::{address, file_mark, mailbox_text},
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookRefusal, is_hmac_sha256,
        per_recipient, time,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "resend",
    manifest,
    connect,
    webhook: Webhook::Signed(receive),
};

/// <https://resend.com/docs/knowledge-base/what-attachment-types-are-not-supported.md>
const FILES: FileRules = FileRules {
    extensions: Extensions::Except(&[
        "adp", "app", "asp", "bas", "bat", "cer", "chm", "cmd", "com", "cpl", "crt", "csh", "der",
        "exe", "fxp", "gadget", "hlp", "hta", "inf", "ins", "isp", "its", "js", "jse", "ksh",
        "lib", "lnk", "mad", "maf", "mag", "mam", "maq", "mar", "mas", "mat", "mau", "mav", "maw",
        "mda", "mdb", "mde", "mdt", "mdw", "mdz", "msc", "msh", "msh1", "msh1xml", "msh2",
        "msh2xml", "mshxml", "msi", "msp", "mst", "ops", "pcd", "pif", "plg", "prf", "prg", "ps1",
        "ps1xml", "ps2", "ps2xml", "psc1", "psc2", "reg", "scf", "scr", "sct", "shb", "shs", "sys",
        "tmp", "url", "vb", "vbe", "vbs", "vps", "vsmacros", "vss", "vst", "vsw", "vxd", "ws",
        "wsc", "wsf", "wsh", "xnk",
    ]),
    ..FileRules::ANY
};

const BASE: &str = "https://api.resend.com";
const AGENT: &str = concat!("mailculvert/", env!("CARGO_PKG_VERSION"));

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        // 40 MB after base64, for the whole message.
        max_size: Some(40_000_000),
        max_recipients: NonZeroU32::new(50),
        hidden: HiddenRecipients::Refused,
        files: FILES,
        ..cautious()
    };
    if transport == TransportKind::Http {
        manifest.hidden = HiddenRecipients::NotAlone;
        manifest.features.remove(&Feature::RawMime);
        manifest.features.remove(&Feature::NullSender);
        manifest.idempotency = Some(Duration::from_secs(24 * 3600));
    }
    Some(manifest)
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    let api_key = fields.required_secret("api_key", "secrets.api_key")?;
    // Only `receive` needs it.
    fields.secret("webhook_secret");
    fields.finish()?;
    match transport {
        TransportKind::Http => Ok(Arc::new(HttpTransport {
            api: Resend,
            sign_in: SignIn::bearer(&api_key),
            client: context.http_client()?,
            clock: Arc::clone(&context.clock),
            secrets: vec![api_key],
        })),
        TransportKind::Smtp => {
            let vendor = Vendor {
                host: "smtp.resend.com".to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: true,
                classify: classify_smtp,
                message_id: |_| None,
            };
            let login = VendorLogin::Password("resend".to_owned(), api_key);
            vendor::connect(vendor, login, context)
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Resend;

fn url(path: &str) -> Result<Url, Unsuitable> {
    let url = Url::parse(BASE).and_then(|base| base.join(path));
    url.map_err(|_| Unsuitable("invalid_url"))
}

/// Without a `User-Agent`, Resend answers 403.
fn headers() -> HeaderMap {
    HeaderMap::from_iter([
        (USER_AGENT, HeaderValue::from_static(AGENT)),
        (CONTENT_TYPE, HeaderValue::from_static("application/json")),
    ])
}

impl Api for Resend {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        let Stored::Structured(content, texts) = content else {
            return Err(NOT_STRUCTURED);
        };
        let recipients = address(message, content);
        let mut to: Vec<String> = recipients.to.iter().map(|m| mailbox_text(m)).collect();
        let mut cc: Vec<String> = recipients.cc.iter().map(|m| mailbox_text(m)).collect();
        let mut bcc: Vec<&str> = recipients.hidden.iter().map(|a| a.as_str()).collect();
        if to.is_empty() {
            // `to` is required. Nobody may learn of a hidden recipient, so one can only be moved
            // there when it is alone.
            match (cc.len(), bcc.len()) {
                (1.., _) => to.append(&mut cc),
                (0, 1) => to.extend(bcc.drain(..).map(str::to_owned)),
                _ => return Err(Unsuitable("only_hidden_recipients")),
            }
        }
        let mut body = Map::new();
        body.insert("from".to_owned(), mailbox_text(&content.from).into());
        body.insert("to".to_owned(), to.into());
        body.insert("subject".to_owned(), content.subject.as_str().into());
        let reply_to: Vec<String> = content.reply_to.iter().map(mailbox_text).collect();
        for (name, list) in [
            ("cc", cc.into()),
            ("bcc", bcc.into()),
            ("reply_to", reply_to.into()),
        ] {
            let list: Value = list;
            if list.as_array().is_some_and(|list| !list.is_empty()) {
                body.insert(name.to_owned(), list);
            }
        }
        for (name, text) in [("text", texts.text), ("html", texts.html)] {
            if let Some(text) = text {
                body.insert(name.to_owned(), text.into());
            }
        }
        let custom = content.headers.as_slice().iter();
        let custom: Map<String, Value> = custom
            .map(|h| (h.name().to_owned(), h.value().as_str().into()))
            .collect();
        if !custom.is_empty() {
            body.insert("headers".to_owned(), custom.into());
        }
        let files = content.attachments.as_slice().iter().enumerate();
        let files = files.map(|(index, file)| {
            let mut value = json!({
                "filename": file.name.as_str(),
                "content": file_mark(message, index),
                "content_type": file.media_type.as_str(),
            });
            if let Some(id) = &file.content_id {
                value["content_id"] = id.as_str().into();
            }
            value
        });
        let files: Vec<Value> = files.collect();
        if !files.is_empty() {
            body.insert("attachments".to_owned(), files.into());
        }
        let mut headers = headers();
        if let Some(key) = message.idempotency_key {
            let key = HeaderValue::from_str(key).map_err(|_| Unsuitable("idempotency_key"))?;
            headers.insert(HeaderName::from_static("idempotency-key"), key);
        }
        Ok(Draft {
            url: url("/emails")?,
            headers,
            body: DraftBody::Json(Value::Object(body).to_string()),
        })
    }

    fn verdict(&self, answer: &Answer, _: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        if answer.status == 200 {
            let id = body["id"].as_str().filter(|id| !id.is_empty());
            return id.map_or(Verdict::Unclear, |id| Verdict::Accepted(id.to_owned()));
        }
        let (name, message) = (body["name"].as_str(), body["message"].as_str());
        let (Some(name), message) = (name, message.unwrap_or_default()) else {
            return answer.by_status();
        };
        let class = match (answer.status, name) {
            (429, "daily_quota_exceeded" | "monthly_quota_exceeded") => Class::Quota,
            (429, "rate_limit_exceeded") => Class::Throttled,
            (400 | 401, "validation_error") if message.contains("API key is invalid") => {
                Class::Auth
            }
            (
                401 | 403,
                "missing_api_key" | "restricted_api_key" | "suspended_api_key"
                | "invalid_permission",
            ) => Class::Auth,
            // The domain is not verified, or the account may only write to its owner. Another
            // account may be able to send it.
            (403, "validation_error") => Class::Unsuitable,
            // A type that was added to the list of [`FILES`].
            (422, "invalid_attachment") => Class::Unsuitable,
            (409, "concurrent_idempotent_requests") => Class::Transient,
            // An earlier request had this key and may have been accepted.
            (409, "invalid_idempotent_request") => return Verdict::Unclear,
            (400, "validation_error" | "invalid_idempotency_key")
            | (
                422,
                "validation_error"
                | "invalid_parameter"
                | "missing_required_field"
                | "missing_required_parameter",
            ) => Class::Malformed,
            (500, "application_error") | (503, "service_unavailable") => Class::Transient,
            _ => return answer.by_status(),
        };
        Verdict::Refused(Refusal::new(class, format!("{name}: {message}")))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: url("/domains?limit=1")?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        match (answer.status, body["name"].as_str()) {
            (200, _) => Ok(String::new()),
            // UNVERIFIED that Resend checks the key before it says this.
            (401, Some("restricted_api_key")) => Ok(
                "The key may only send, so Resend did not confirm more than that it knows it."
                    .to_owned(),
            ),
            (status, name) => Err(format!(
                "HTTP {status} {}: {}",
                name.unwrap_or("without a reason"),
                body["message"].as_str().unwrap_or_default()
            )),
        }
    }

    /// <https://resend.com/docs/api-reference/rate-limit>. The daily count is there only on the free plan and
    /// is of a UTC day. The monthly one is of a billing month, whose begin no answer tells, so it is not used.
    fn figures(&self, answer: &Answer, sent_at: Timestamp) -> Vec<Figure> {
        const DAY: i64 = 86_400_000_000;
        let until = seconds_after(sent_at, answer.number("ratelimit-reset"));
        let rate = answer.calls_left("ratelimit-remaining", until);
        let today = sent_at.as_micros().div_euclid(DAY) * DAY;
        let used = answer.number("x-resend-daily-quota").map(|used| Figure {
            span: Span::Between {
                since: Some(Timestamp::from_micros(today)),
                until: None,
            },
            counted: Counted::Emails,
            used: Some(used),
            left: None,
        });
        rate.into_iter().chain(used).collect()
    }
}

/// Resend publishes no SMTP replies. These are the messages of its API, in case it repeats them.
fn classify_smtp(reply: &Reply) -> Option<Class> {
    let text = reply.text.to_ascii_lowercase();
    if text.contains("quota") {
        Some(Class::Quota)
    } else if text.contains("too many requests") {
        Some(Class::Throttled)
    } else if text.contains("not verified") || text.contains("testing emails") {
        Some(Class::Unsuitable)
    } else {
        None
    }
}

// Webhooks ----------------------------------------------------------------------------------

/// Resend states no window. This is the one of the Standard Webhooks libraries.
const WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    created_at: String,
    data: Value,
}

/// <https://docs.svix.com/receiving/verifying-payloads/how-manual>
fn receive(call: &WebhookCall<'_>, secret: &str, now: Timestamp) -> Events {
    const REFUSED: WebhookRefusal = WebhookRefusal::NotAuthentic;
    let id = call.header("svix-id").ok_or(REFUSED)?;
    let sent = call.header("svix-timestamp").ok_or(REFUSED)?;
    let signatures = call.header("svix-signature").ok_or(REFUSED)?;
    let key = base64::decode(secret.strip_prefix("whsec_").unwrap_or(secret).as_bytes());
    let key = key.filter(|key| !key.is_empty()).ok_or(REFUSED)?;
    let signed = [id.as_bytes(), b".", sent.as_bytes(), b".", call.body];
    let is_signed = signatures.split(' ').any(|signature| {
        let tag = signature.strip_prefix("v1,");
        let tag = tag.and_then(|tag| base64::decode(tag.as_bytes()));
        tag.is_some_and(|tag| is_hmac_sha256(&key, &signed, &tag))
    });
    if !is_signed {
        return Err(REFUSED);
    }
    let sent: i64 = sent.parse().map_err(|_| WebhookRefusal::Malformed)?;
    let sent = Timestamp::from_micros(sent.saturating_mul(1_000_000));
    if now.since(sent) > WINDOW || sent.since(now) > WINDOW {
        return Err(WebhookRefusal::Stale);
    }
    read(id, call.body).ok_or(WebhookRefusal::Malformed)
}

fn read(id: &str, body: &[u8]) -> Option<Vec<super::WebhookEvent>> {
    let event: Event = serde_json::from_slice(body).ok()?;
    let kind = match event.kind.as_str() {
        "email.sent" => EventKind::Sent,
        "email.delivered" => EventKind::Delivered,
        "email.delivery_delayed" => EventKind::Deferred,
        "email.bounced" => EventKind::Bounced(match event.data["bounce"]["type"].as_str() {
            Some("Permanent") => BounceClass::Permanent,
            Some("Transient" | "Temporary") => BounceClass::Transient,
            _ => BounceClass::Undetermined,
        }),
        "email.complained" => EventKind::Complained,
        "email.suppressed" | "email.failed" => EventKind::Dropped,
        "email.opened" => EventKind::Opened,
        "email.clicked" => EventKind::Clicked,
        // Domains, contacts, received mail, and whatever comes later.
        _ => return Some(Vec::new()),
    };
    let upstream_id = event.data["email_id"].as_str()?;
    // "Array of impacted recipient email addresses".
    let to = event.data["to"].as_array()?;
    let to: Vec<&str> = to.iter().filter_map(Value::as_str).collect();
    let at = time(&event.created_at)?;
    Some(per_recipient(id, Some(upstream_id), &to, kind, at))
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::state::RecipientOutcome as Outcome;

    use super::*;
    use crate::{
        providers::{
            WebhookEvent,
            conformance::{
                HIDDEN, HttpKit, NOW, SmtpKit, Subject, TO, account_id, registry, stored,
            },
        },
        testing::{Script, Stored, addresses, headers},
    };

    const ERRORS: &str = "https://resend.com/docs/api-reference/errors.md";

    fn subject(transport: &str) -> Subject {
        Subject {
            kind: "resend",
            settings: json!({ "transport": transport }),
            secrets: &[("api_key", "re_Canary123")],
            host: if transport == "http" {
                "api.resend.com"
            } else {
                "smtp.resend.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /emails ",
            message: Stored::structured("canary-body", "<p>canary-body</p>", &TO[..1], &TO[1..]),
            // https://resend.com/docs/api-reference/emails/send-email.md
            accepted: (
                200,
                "",
                r#"{"id":"49a3999c-0ce1-4ea6-ab68-afcd6dc2e794"}"#,
                "49a3999c-0ce1-4ea6-ab68-afcd6dc2e794",
            ),
            refusals: &[
                (
                    ERRORS,
                    429,
                    r#"{"statusCode":429,"name":"rate_limit_exceeded","message":"Too many requests. Please limit the number of requests per second."}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    429,
                    r#"{"statusCode":429,"name":"daily_quota_exceeded","message":"You have exceeded your daily email sending quota."}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    ERRORS,
                    429,
                    r#"{"statusCode":429,"name":"monthly_quota_exceeded","message":"You have exceeded your monthly email sending quota."}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    ERRORS,
                    401,
                    r#"{"statusCode":401,"name":"missing_api_key","message":"Missing API Key"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    401,
                    r#"{"statusCode":401,"name":"validation_error","message":"API key is invalid"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"statusCode":400,"name":"validation_error","message":"API key is invalid"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"statusCode":403,"name":"restricted_api_key","message":"API key is not active"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"statusCode":403,"name":"suspended_api_key","message":"This API key is suspended"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"statusCode":403,"name":"validation_error","message":"The `domain.com` domain is not verified. Please, add and verify your domain."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"statusCode":403,"name":"validation_error","message":"You can only send testing emails to your own email address"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"statusCode":400,"name":"validation_error","message":"An error was found with one or more fields in the request."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    422,
                    r#"{"statusCode":422,"name":"missing_required_field","message":"The request body is missing one or more required fields."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    409,
                    r#"{"statusCode":409,"name":"concurrent_idempotent_requests","message":"There is another request in progress with the same idempotency key."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    409,
                    r#"{"statusCode":409,"name":"invalid_idempotent_request","message":"This idempotency key has been used with this HTTP method and endpoint within the last 24 hours, but the request body was modified"}"#,
                    Outcome::Unknown,
                ),
                (
                    ERRORS,
                    500,
                    r#"{"statusCode":500,"name":"application_error","message":"An unexpected error occurred."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    503,
                    r#"{"statusCode":503,"name":"service_unavailable","message":"API is temporarily unavailable"}"#,
                    Outcome::TransientRejection,
                ),
            ],
            refusal_saying: |text| {
                (
                    422,
                    json!({ "name": "validation_error", "message": text }).to_string(),
                )
            },
            // https://resend.com/docs/api-reference/domains/list-domains.md
            probes: &[
                (200, r#"{"object":"list","has_more":false,"data":[]}"#, true),
                (
                    401,
                    r#"{"statusCode":401,"name":"restricted_api_key","message":"This API key is restricted to only send emails."}"#,
                    true,
                ),
                (
                    400,
                    r#"{"statusCode":400,"name":"validation_error","message":"API key is invalid"}"#,
                    false,
                ),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nauthorization: Bearer re_Canary123"),
                    "{head}"
                );
                assert!(head.contains("\r\nuser-agent: mailculvert/"), "{head}");
                let body: Value = serde_json::from_str(body).unwrap();
                let expected = json!({
                    "from": "\"Shop\" <shop@example.com>",
                    "to": [TO[0]],
                    "cc": [TO[1]],
                    "bcc": [HIDDEN],
                    "subject": "canary-subject",
                    "text": "canary-body",
                    "html": "<p>canary-body</p>",
                });
                assert_eq!(body, expected);
            },
        };
        kit.run().await;
    }

    #[tokio::test]
    async fn smtp_conforms() {
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: ("250 Ok", None),
            // Resend publishes no replies; these repeat the messages of its API.
            refusals: &[
                (
                    ERRORS,
                    "AUTH",
                    "535 API key is invalid",
                    Outcome::AuthFailure,
                ),
                (ERRORS, "DOT", "450 Too many requests", Outcome::Throttled),
                (
                    ERRORS,
                    "DOT",
                    "550 You have exceeded your daily email sending quota.",
                    Outcome::QuotaExhausted,
                ),
                (
                    ERRORS,
                    "DOT",
                    "550 The domain is not verified.",
                    Outcome::TransientRejection,
                ),
                (ERRORS, "DOT", "550 no", Outcome::PermanentRejection),
            ],
            recipients_from_header: true,
            check: |commands, _| {
                let login = base64::encode(b"\0resend\0re_Canary123");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
            },
        };
        kit.run().await;
    }

    fn body_of(stored: &Stored, recipients: &[&str]) -> Result<Value, Unsuitable> {
        let recipients = addresses(recipients);
        let mut message = stored.message(&recipients);
        message.idempotency_key = Some("key-1");
        let mailculvert_domain::submission::Content::Structured(content) = message.content else {
            panic!("not structured");
        };
        let texts = crate::providers::content::Texts::default();
        let draft = Resend.draft(
            &message,
            crate::providers::api::Stored::Structured(content, texts),
        )?;
        assert_eq!(draft.headers["idempotency-key"], "key-1");
        let DraftBody::Json(body) = draft.body else {
            panic!("a raw body")
        };
        Ok(serde_json::from_str(&body).unwrap())
    }

    #[test]
    fn only_recipients_of_the_attempt_are_named() {
        let stored = Stored::structured("t", "h", &["a@x.test", "b@x.test"], &["c@x.test"]);
        for (recipients, to, cc, bcc) in [
            (
                &["b@x.test"][..],
                json!(["b@x.test"]),
                Value::Null,
                Value::Null,
            ),
            (&["c@x.test"], json!(["c@x.test"]), Value::Null, Value::Null),
            (
                &["c@x.test", "h@x.test"],
                json!(["c@x.test"]),
                Value::Null,
                json!(["h@x.test"]),
            ),
            (&["h@x.test"], json!(["h@x.test"]), Value::Null, Value::Null),
            (
                &["a@x.test", "c@x.test", "h@x.test", "i@x.test"],
                json!(["a@x.test"]),
                json!(["c@x.test"]),
                json!(["h@x.test", "i@x.test"]),
            ),
        ] {
            let body = body_of(&stored, recipients).unwrap();
            assert_eq!((&body["to"], &body["cc"], &body["bcc"]), (&to, &cc, &bcc));
        }
        // Each of them would see the other.
        let hidden = body_of(&stored, &["h@x.test", "i@x.test"]);
        assert_eq!(hidden, Err(Unsuitable("only_hidden_recipients")));
    }

    // Webhooks --------------------------------------------------------------------------------

    /// <https://docs.svix.com/receiving/verifying-payloads/how-manual>
    const SECRET: &str = "whsec_plJ3nmyCDGBKInavdOK15jsl";
    const ID: &str = "msg_loFOjxBNrRLzqYUf";
    const SENT: i64 = 1_731_705_121;
    const BODY: &str = r#"{"event_type":"ping","data":{"success":true}}"#;
    const SIGNATURE: &str = "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=";

    #[test]
    fn the_published_vector_is_accepted_and_nothing_else() {
        let sent = SENT.to_string();
        let two = format!("v1,{} {SIGNATURE}", base64::encode(&[0; 32]));
        let other = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for (id, time, signature, body, secret, seconds, expected) in [
            // The signature is right; the body is not an event of Resend.
            (
                ID,
                &*sent,
                SIGNATURE,
                BODY,
                SECRET,
                0,
                WebhookRefusal::Malformed,
            ),
            (
                ID,
                &sent,
                &two,
                BODY,
                SECRET,
                300,
                WebhookRefusal::Malformed,
            ),
            (
                ID,
                &sent,
                SIGNATURE,
                BODY,
                SECRET,
                301,
                WebhookRefusal::Stale,
            ),
            (
                ID,
                &sent,
                SIGNATURE,
                BODY,
                SECRET,
                -301,
                WebhookRefusal::Stale,
            ),
            (
                "msg_other",
                &sent,
                SIGNATURE,
                BODY,
                SECRET,
                0,
                WebhookRefusal::NotAuthentic,
            ),
            (
                ID,
                "1731705122",
                SIGNATURE,
                BODY,
                SECRET,
                0,
                WebhookRefusal::NotAuthentic,
            ),
            (
                ID,
                &sent,
                SIGNATURE,
                "{}",
                SECRET,
                0,
                WebhookRefusal::NotAuthentic,
            ),
            (
                ID,
                &sent,
                SIGNATURE,
                BODY,
                other,
                0,
                WebhookRefusal::NotAuthentic,
            ),
            (
                ID,
                &sent,
                SIGNATURE,
                BODY,
                "",
                0,
                WebhookRefusal::NotAuthentic,
            ),
            (ID, &sent, "", BODY, SECRET, 0, WebhookRefusal::NotAuthentic),
            (
                ID,
                &sent,
                &SIGNATURE[3..],
                BODY,
                SECRET,
                0,
                WebhookRefusal::NotAuthentic,
            ),
        ] {
            let headers = headers(&[
                ("svix-id", id),
                ("svix-timestamp", time),
                ("svix-signature", signature),
            ]);
            let call = WebhookCall {
                headers: &headers,
                body: body.as_bytes(),
                path_secret: None,
            };
            let now = Timestamp::from_micros((SENT + seconds) * 1_000_000);
            assert_eq!(
                receive(&call, secret, now),
                Err(expected),
                "{id} {time} {seconds}"
            );
        }
        let nothing = headers(&[]);
        let call = WebhookCall {
            headers: &nothing,
            body: BODY.as_bytes(),
            path_secret: None,
        };
        assert_eq!(
            receive(&call, SECRET, NOW),
            Err(WebhookRefusal::NotAuthentic)
        );
    }

    /// The payload of <https://resend.com/docs/webhooks/emails/bounced.md>, shortened.
    fn event(kind: &str, extra: &str, to: &str) -> String {
        format!(
            r#"{{"type":"{kind}","created_at":"2026-11-22T23:41:12.126Z","data":{{
            "created_at":"2026-11-22T23:41:11.894Z","email_id":"56761188-7520-42d8-8898-ff6fc54ce618",
            "from":"Acme <onboarding@resend.dev>","to":{to},"subject":"Sending this example"{extra}}}}}"#
        )
    }

    #[test]
    fn events_become_our_own() {
        use BounceClass::{Permanent, Transient, Undetermined};
        let one = r#"["delivered@resend.dev"]"#;
        for (kind, extra, expected) in [
            ("email.sent", "", EventKind::Sent),
            ("email.delivered", "", EventKind::Delivered),
            ("email.delivery_delayed", "", EventKind::Deferred),
            (
                "email.bounced",
                r#","bounce":{"type":"Permanent"}"#,
                EventKind::Bounced(Permanent),
            ),
            (
                "email.bounced",
                r#","bounce":{"type":"Temporary"}"#,
                EventKind::Bounced(Transient),
            ),
            ("email.bounced", "", EventKind::Bounced(Undetermined)),
            ("email.complained", "", EventKind::Complained),
            ("email.suppressed", "", EventKind::Dropped),
            (
                "email.failed",
                r#","failed":{"reason":"reached_daily_quota"}"#,
                EventKind::Dropped,
            ),
            ("email.opened", "", EventKind::Opened),
            ("email.clicked", "", EventKind::Clicked),
        ] {
            let events = read("msg_1", event(kind, extra, one).as_bytes()).unwrap();
            let expected = WebhookEvent {
                id: "msg_1".to_owned(),
                upstream_id: Some("56761188-7520-42d8-8898-ff6fc54ce618".to_owned()),
                recipient: Some("delivered@resend.dev".parse().unwrap()),
                kind: expected,
                at: Timestamp::from_micros(1_795_390_872_126_000),
            };
            assert_eq!(events, [expected], "{kind} {extra}");
        }
        let two = event("email.delivered", "", r#"["a@x.test","b@x.test"]"#);
        let events = read("msg_1", two.as_bytes()).unwrap();
        let ids: Vec<_> = events.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["msg_1/0", "msg_1/1"]);
        let other = event("contact.updated", "", one);
        assert_eq!(read("msg_1", other.as_bytes()), Some(Vec::new()));
        for broken in [
            "",
            "[]",
            "{}",
            r#"{"type":"email.sent","created_at":"x","data":{}}"#,
        ] {
            assert_eq!(read("msg_1", broken.as_bytes()), None, "{broken}");
        }
    }

    #[tokio::test]
    async fn the_registry_needs_the_secret_and_a_body_of_bounded_size() {
        let egress = Script::new().egress();
        let settings = json!({ "transport": "http" });
        let headers = headers(&[]);
        let huge = vec![b' '; crate::providers::MAX_WEBHOOK_BODY + 1];
        for (secrets, body, version, expected) in [
            (&[][..], &b"{}"[..], 1, WebhookRefusal::NotConfigured),
            (
                &[("webhook_secret", SECRET)],
                b"{}",
                1,
                WebhookRefusal::NotAuthentic,
            ),
            (
                &[("webhook_secret", SECRET)],
                b"{}",
                2,
                WebhookRefusal::NotConfigured,
            ),
            (
                &[("webhook_secret", SECRET)],
                &huge,
                1,
                WebhookRefusal::TooLarge,
            ),
        ] {
            let account = stored("resend", settings.clone(), secrets);
            let registry = registry(account, egress.clone(), &[]);
            let call = WebhookCall {
                headers: &headers,
                body,
                path_secret: Some(SECRET),
            };
            let result = registry.receive(account_id(), version, call).await;
            assert_eq!(result, Err(expected));
        }
    }
}
