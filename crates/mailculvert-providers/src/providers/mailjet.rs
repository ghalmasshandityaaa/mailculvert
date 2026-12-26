//! Mailjet. Read docs/research/providers-b.md section 4 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes JSON fields only. Mailjet writes its own `Message-ID`.
//! - HTTP names one message ID per recipient; the attempt keeps the first, so events about the
//!   other recipients carry IDs that the attempt does not.
//! - The US host that the SDKs name did not resolve (UNVERIFIED). It is a choice of the account,
//!   and the usual host is the default.
//! - Mailjet documents no answer for a spent allowance, and the free plan queues instead. A daily
//!   limit must come from the gateway's own quota.
//! - No SMTP reply is published, so no refusal ends a message unless its enhanced code is about the
//!   address itself.
//! - Whether SMTP delivers to envelope recipients that the header does not name is UNVERIFIED, so
//!   a message with any is not sent over SMTP. Whether it removes a `Bcc` field is UNVERIFIED, so
//!   we remove it.
//! - Webhooks are not signed. The secret proves who calls; nothing protects the body, and nothing
//!   detects a replayed call but the event ID.

use std::{num::NonZeroU32, sync::Arc};

use hyper::header::{CONTENT_TYPE, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, TransportKind},
    runtime::Manifest,
};
use mailculvert_domain::{
    routing::{Feature, HiddenRecipients},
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
        Stored, Unsuitable, Verdict,
    },
    brevo, cautious,
    content::file_mark,
    invalid,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        event_id, per_recipient,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "mailjet",
    manifest,
    connect,
    webhook: Webhook::Unsigned(receive),
};

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(15_000_000),
        max_recipients: NonZeroU32::new(50),
        hidden: HiddenRecipients::Refused,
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
    const REGION: &str = "settings.region";
    let api_key = fields.required_secret("api_key", "secrets.api_key")?;
    let secret_key = fields.required_secret("secret_key", "secrets.secret_key")?;
    // Only `receive` needs it.
    fields.secret("webhook_secret");
    match transport {
        TransportKind::Http => {
            let host = match fields.text("region", REGION)?.as_deref() {
                None | Some("global") => "api.mailjet.com",
                Some("us") => "api.us.mailjet.com",
                Some(_) => return Err(invalid(REGION, "this is not one of the options")),
            };
            fields.finish()?;
            let base = Url::parse(&format!("https://{host}/"));
            Ok(Arc::new(HttpTransport {
                api: Mailjet {
                    base: base.map_err(|_| invalid(REGION, "this is not a region"))?,
                },
                sign_in: SignIn::basic(&api_key, &secret_key),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![api_key, secret_key],
            }))
        }
        TransportKind::Smtp => {
            fields.finish()?;
            let vendor = Vendor {
                host: "in-v3.mailjet.com".to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: true,
                classify: brevo::unpublished,
                message_id: |_| None,
            };
            let login = VendorLogin::Password(String::from(api_key.as_str()), secret_key);
            vendor::connect(vendor, login, context)
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Mailjet {
    base: Url,
}

impl Mailjet {
    fn url(&self, path: &str) -> Result<Url, Unsuitable> {
        self.base.join(path).map_err(|_| Unsuitable("invalid_url"))
    }
}

fn headers() -> HeaderMap {
    HeaderMap::from_iter([(CONTENT_TYPE, HeaderValue::from_static("application/json"))])
}

/// <https://dev.mailjet.com/docs/email-api/send-api-v31/send-api-errors>. Codes about a limit of
/// Mailjet do not end a message, and nor does anything that is not listed there.
fn class(status: u16, code: &str) -> Class {
    match code {
        "mj-0001" | "mj-0015" => Class::Auth,
        "send-0006" | "send-0007" | "send-0008" => Class::Unsuitable,
        "mj-0002" | "mj-0003" | "mj-0004" | "mj-0005" | "mj-0007" | "mj-0012" | "mj-0013"
        | "send-0003" | "send-0004" | "send-0010" | "send-0012" | "send-0016" => Class::Malformed,
        _ if status == 401 || status == 403 => Class::Auth,
        _ => Class::Unsuitable,
    }
}

/// The reason of a message or a whole request. One that does not end the message wins over one
/// that does.
fn refusal(status: u16, errors: &[&Value]) -> Option<Refusal> {
    let read = |error: &&Value| {
        let code = error["ErrorCode"].as_str()?;
        let message = error["ErrorMessage"].as_str().unwrap_or_default();
        let class = class(status, code);
        Some(Refusal::new(class, format!("{code}: {message}")))
    };
    let refusals = errors.iter().filter_map(read);
    refusals.min_by_key(|r| r.class == Class::Malformed)
}

/// Everybody that a successful message of the answer names.
fn listed<'a>(messages: &[&'a Value]) -> impl Iterator<Item = &'a Value> {
    let lists = messages
        .iter()
        .flat_map(|m| [&m["To"], &m["Cc"], &m["Bcc"]]);
    lists.filter_map(Value::as_array).flatten()
}

impl Api for Mailjet {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        const KEYS: [&str; 2] = ["Email", "Name"];
        let Stored::Structured(content, texts) = content else {
            return Err(NOT_STRUCTURED);
        };
        let [to, cc, bcc] = brevo::recipients(message, content)?;
        let mut mail = Map::new();
        mail.insert("From".to_owned(), brevo::object(&content.from, KEYS));
        for (name, list) in [("To", to), ("Cc", cc), ("Bcc", bcc)] {
            if !list.is_empty() {
                let list: Vec<Value> = list.iter().map(|m| brevo::object(m, KEYS)).collect();
                mail.insert(name.to_owned(), list.into());
            }
        }
        if let Some(reply_to) = brevo::one_reply_to(content)? {
            mail.insert("ReplyTo".to_owned(), brevo::object(reply_to, KEYS));
        }
        mail.insert("Subject".to_owned(), content.subject.as_str().into());
        for (name, text) in [("TextPart", texts.text), ("HTMLPart", texts.html)] {
            if let Some(text) = text {
                mail.insert(name.to_owned(), text.into());
            }
        }
        let custom = content.headers.as_slice().iter();
        let custom: Map<String, Value> = custom
            .map(|h| (h.name().to_owned(), h.value().as_str().into()))
            .collect();
        if !custom.is_empty() {
            mail.insert("Headers".to_owned(), custom.into());
        }
        let (mut shown, mut others) = (Vec::new(), Vec::new());
        for (index, file) in content.attachments.as_slice().iter().enumerate() {
            let mut value = json!({
                "ContentType": file.media_type.as_str(),
                "Filename": file.name.as_str(),
                "Base64Content": file_mark(message, index),
            });
            if let Some(id) = &file.content_id {
                value["ContentID"] = id.as_str().into();
                shown.push(value);
            } else {
                others.push(value);
            }
        }
        for (name, list) in [("InlinedAttachments", shown), ("Attachments", others)] {
            if !list.is_empty() {
                mail.insert(name.to_owned(), list.into());
            }
        }
        let body = Map::from_iter([("Messages".to_owned(), vec![Value::Object(mail)].into())]);
        Ok(Draft {
            url: self.url("v3.1/send")?,
            headers: headers(),
            body: DraftBody::Json(Value::Object(body).to_string()),
        })
    }

    /// Every entry is read, whatever the status: an error status can hold messages that were sent.
    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        let messages = body["Messages"].as_array().map(Vec::as_slice);
        let messages = messages.unwrap_or_default();
        let sent: Vec<&Value> = messages
            .iter()
            .filter(|m| m["Status"] == "success")
            .collect();
        let errors: Vec<&Value> = messages
            .iter()
            .filter_map(|m| m["Errors"].as_array())
            .flatten()
            .collect();
        let status = answer.status;
        if !sent.is_empty() {
            let id = listed(&sent).find_map(|to| to["MessageID"].as_u64());
            let id = id.map(|id| id.to_string());
            if status == 200 && sent.len() == messages.len() {
                return id.map_or(Verdict::Unclear, Verdict::Accepted);
            }
            let was_sent = |recipient: &EmailAddress| {
                let mut emails = listed(&sent).filter_map(|to| to["Email"].as_str());
                emails.any(|email| email.eq_ignore_ascii_case(recipient.as_str()))
            };
            // An answer that says "sent" and names nobody tells nothing about anybody.
            if !recipients.iter().any(was_sent) {
                return Verdict::Unclear;
            }
            let why = refusal(status, &errors)
                .unwrap_or_else(|| Refusal::new(Class::Unsuitable, "not sent".to_owned()));
            let results = recipients.iter().map(|recipient| {
                if was_sent(recipient) {
                    Ok(())
                } else {
                    Err(why.clone())
                }
            });
            return Verdict::Mixed(id, results.collect());
        }
        let said = |class, text: &str| Verdict::Refused(Refusal::new(class, text.to_owned()));
        if status == 429 {
            return said(
                Class::Throttled,
                "HTTP 429: the API rate limit has been reached",
            );
        }
        // An error about the whole request has its fields at the top.
        let found = refusal(status, &errors).or_else(|| refusal(status, &[&body]));
        match (status, found) {
            (200 | 400..=499, Some(found)) => Verdict::Refused(found),
            (403, None) => said(Class::Auth, "HTTP 403: not authorized"),
            (500, _) if body["ErrorIdentifier"].is_string() => {
                let id = body["ErrorIdentifier"].as_str().unwrap_or_default();
                said(Class::Transient, &format!("HTTP 500, error {id}"))
            }
            _ => answer.by_status(),
        }
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: self.url("v3/REST/sender")?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        match (answer.status, body["Data"].is_array()) {
            (200, true) => Ok(String::new()),
            (200, false) => Err("Mailjet did not answer as documented.".to_owned()),
            (status, _) => Err(format!(
                "HTTP {status}: {}",
                body["ErrorMessage"].as_str().unwrap_or("without a reason")
            )),
        }
    }
}

// Webhooks ----------------------------------------------------------------------------------

fn receive(call: &WebhookCall<'_>) -> Events {
    read(call.body).ok_or(WebhookRefusal::Malformed)
}

/// One event, or an array of them when they are grouped:
/// <https://dev.mailjet.com/docs/email-api/webhooks/event-types>
fn read(body: &[u8]) -> Option<Vec<WebhookEvent>> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let events = match &value {
        Value::Array(events) => &events[..],
        Value::Object(_) => std::slice::from_ref(&value),
        _ => return None,
    };
    let mut all = Vec::new();
    for event in events {
        all.extend(read_one(event)?);
    }
    Some(all)
}

fn read_one(event: &Value) -> Option<Vec<WebhookEvent>> {
    let name = event["event"].as_str()?;
    let kind = match name {
        // The receiving server has taken it.
        "sent" => EventKind::Delivered,
        "bounce" => EventKind::Bounced(match event["hard_bounce"].as_bool() {
            Some(true) => BounceClass::Permanent,
            Some(false) => BounceClass::Transient,
            None => BounceClass::Undetermined,
        }),
        "blocked" => EventKind::Dropped,
        "spam" => EventKind::Complained,
        "unsub" => EventKind::Unsubscribed,
        "open" => EventKind::Opened,
        "click" => EventKind::Clicked,
        _ => return Some(Vec::new()),
    };
    let email = event["email"].as_str()?;
    let id = event["MessageID"].as_u64()?.to_string();
    let seconds = event["time"].as_i64()?;
    let at = Timestamp::from_micros(seconds.saturating_mul(1_000_000));
    let own = event_id(&[name, &id, email, &seconds.to_string()]);
    Some(per_recipient(&own, Some(&id), &[email], kind, at))
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;
    use serde_json::json;

    use super::*;
    use crate::{
        providers::conformance::{HIDDEN, HttpKit, SmtpKit, Subject, TO, unsigned_receive},
        testing::{Stored as Message, addresses, headers as header_map},
    };

    const ERRORS: &str = "https://dev.mailjet.com/docs/email-api/send-api-v31/send-api-errors";
    const STATUS: &str = "https://dev.mailjet.com/docs/email-api/email-api-overview/status-codes";
    const SMTP: &str = "https://dev.mailjet.com/docs/smtp-relay/smtp-overview";

    fn subject(transport: &str) -> Subject {
        Subject {
            kind: "mailjet",
            settings: json!({ "transport": transport }),
            secrets: &[("api_key", "CanaryApiKey"), ("secret_key", "CanarySecret")],
            host: if transport == "http" {
                "api.mailjet.com"
            } else {
                "in-v3.mailjet.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        // The first two bodies are the documented examples. For the other codes the page documents
        // the status and a description, which is the message here, in the documented shape. There is
        // no documented answer for a spent allowance, and none with a body for 429.
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v3.1/send ",
            message: Message::structured("canary-body", "<p>canary-body</p>", &TO[..1], &TO[1..]),
            // https://dev.mailjet.com/docs/email-api/send-api-v31/send-basic-email
            accepted: (
                200,
                "",
                r#"{"Messages":[{"Status":"success","To":[{"Email":"passenger1@mailjet.com","MessageUUID":"123","MessageID":456,"MessageHref":"https://api.mailjet.com/v3/message/456"}]}]}"#,
                "456",
            ),
            refusals: &[
                (
                    ERRORS,
                    400,
                    r#"{"ErrorIdentifier":"06df1144-c6f3-4ca7-8885-7ec5d4344113","ErrorCode":"mj-0002","ErrorMessage":"Malformed JSON, please review the syntax and properties types.","StatusCode":400}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"Messages":[{"Status":"error","Errors":[{"ErrorIdentifier":"f987008f-251a-4dff-8ffc-40f1583ad7bc","ErrorCode":"mj-0004","StatusCode":400,"ErrorMessage":"Type mismatch. Expected type \"array of emails\".","ErrorRelatedTo":["HTMLPart","TemplateID"]},{"ErrorIdentifier":"8e28ac9c-1fd7-41ad-825f-1d60bc459189","ErrorCode":"mj-0005","StatusCode":400,"ErrorMessage":"The To is mandatory but missing from the input","ErrorRelatedTo":["To"]}]}]}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"Messages":[{"Status":"error","Errors":[{"ErrorCode":"mj-0003","ErrorMessage":"a mandatory property is missing"}]}]}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"mj-0007","ErrorMessage":"an empty array is provided that cannot be empty"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"mj-0012","ErrorMessage":"an empty string value is provided"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"mj-0013","ErrorMessage":"the email address format is invalid"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0003","ErrorMessage":"none of the HTML, Text, TemplateID properties are provided"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0004","ErrorMessage":"duplicated content"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0010","ErrorMessage":"the API key can't send the provided template"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0012","ErrorMessage":"DeduplicateCampaign without CustomCampaign"}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0016","ErrorMessage":"TemplateLanguage value is missing"}"#,
                    Outcome::PermanentRejection,
                ),
                // Limits of Mailjet, which another account need not have.
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"mj-0006","ErrorMessage":"more than the maximum allowed number of characters"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"mj-0008","ErrorMessage":"more than the maximum allowed number of elements"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"mj-0011","ErrorMessage":"the payload size is over the limit"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0011","ErrorMessage":"a forbidden header is set in the Headers collection"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    400,
                    r#"{"ErrorCode":"send-0015","ErrorMessage":"the total number of recipients is over the limit"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    401,
                    r#"{"ErrorCode":"mj-0001","ErrorMessage":"API key is suspended"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    401,
                    r#"{"ErrorCode":"mj-0015","ErrorMessage":"the user did not provide valid authorization credentials"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"Messages":[{"Status":"error","Errors":[{"ErrorCode":"send-0006","ErrorMessage":"no permission to use a Sender header"}]}]}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"Messages":[{"Status":"error","Errors":[{"ErrorCode":"send-0007","ErrorMessage":"SenderID is not validated"}]}]}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"Messages":[{"Status":"error","Errors":[{"ErrorCode":"send-0008","ErrorMessage":"the sender email address is not authorized"}]}]}"#,
                    Outcome::TransientRejection,
                ),
                (
                    STATUS,
                    403,
                    r#"{"ErrorMessage":"You are not authorized to access this resource."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    STATUS,
                    429,
                    r#"{"ErrorMessage":"The API rate limit has been reached."}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    500,
                    r#"{"ErrorIdentifier":"D4DF574C-0C5F-45C7-BA52-7AA8E533C3DE"}"#,
                    Outcome::TransientRejection,
                ),
            ],
            refusal_saying: |text| {
                let body = json!({ "ErrorCode": "mj-0013", "ErrorMessage": text });
                (400, body.to_string())
            },
            // https://dev.mailjet.com/docs/email-api/senders-domains/sender-validation, shortened
            probes: &[
                (
                    200,
                    r#"{"Count":1,"Data":[{"Email":"pilot@mailjet.com","ID":1234,"Status":"Inactive"}],"Total":1}"#,
                    true,
                ),
                // No body is documented for it.
                (401, "", false),
                (200, "{}", false),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                let pair = base64::encode(b"CanaryApiKey:CanarySecret");
                assert!(
                    head.contains(&format!("\r\nauthorization: Basic {pair}")),
                    "{head}"
                );
                let body: Value = serde_json::from_str(body).unwrap();
                let expected = json!({ "Messages": [{
                    "From": { "Email": "shop@example.com", "Name": "Shop" },
                    "To": [{ "Email": TO[0] }],
                    "Cc": [{ "Email": TO[1] }],
                    "Bcc": [{ "Email": HIDDEN }],
                    "Subject": "canary-subject",
                    "TextPart": "canary-body",
                    "HTMLPart": "<p>canary-body</p>",
                }] });
                assert_eq!(body, expected);
            },
        };
        kit.run_without_quota().await;
    }

    #[test]
    fn what_an_error_status_says_was_sent_stays_sent() {
        let base = Url::parse("https://api.mailjet.com/").unwrap();
        let api = Mailjet { base };
        let recipients = addresses(&["a@x.test", "b@x.test", "c@x.test"]);
        let verdict = |status, body: Value| {
            let answer = Answer {
                status,
                headers: header_map(&[]),
                body: body.to_string().into(),
            };
            api.verdict(&answer, &recipients)
        };
        let sent = json!({ "Status": "success",
            "To": [{ "Email": "A@x.test", "MessageID": 456 }],
            "Bcc": [{ "Email": "c@x.test", "MessageID": 457 }] });
        let failed = json!({ "Status": "error",
            "Errors": [{ "ErrorCode": "mj-0013", "ErrorMessage": "bad" }] });
        for status in [200, 400, 500] {
            let body = json!({ "Messages": [sent.clone(), failed.clone()] });
            let Verdict::Mixed(id, results) = verdict(status, body) else {
                panic!("{status}: not mixed")
            };
            assert_eq!(id.as_deref(), Some("456"));
            assert_eq!(results[0], Ok(()));
            assert_eq!(results[1].as_ref().unwrap_err().class, Class::Malformed);
            assert_eq!(results[2], Ok(()));
        }
        // Sent to nobody that we know.
        let stranger = json!({ "Messages": [{ "Status": "success",
            "To": [{ "Email": "x@x.test", "MessageID": 1 }] }, failed] });
        assert_eq!(verdict(400, stranger), Verdict::Unclear);
        let nameless = json!({ "Messages": [{ "Status": "success" }] });
        assert_eq!(verdict(200, nameless), Verdict::Unclear);
    }

    #[tokio::test]
    async fn smtp_conforms() {
        // Mailjet publishes no replies; these are the standard ones.
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: ("250 Ok", None),
            refusals: &[
                (SMTP, "AUTH", "535 5.7.8 no", Outcome::AuthFailure),
                (SMTP, "DOT", "450 4.7.0 later", Outcome::TransientRejection),
                (SMTP, "DOT", "550 no", Outcome::TransientRejection),
                (SMTP, "DOT", "550 5.1.1 no", Outcome::PermanentRejection),
            ],
            recipients_from_header: true,
            check: |commands, _| {
                let login = base64::encode(b"\0CanaryApiKey\0CanarySecret");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
            },
        };
        kit.run().await;
    }

    /// The samples of <https://dev.mailjet.com/docs/email-api/webhooks/event-types>, shortened.
    fn sample(event: &str, extra: &str) -> String {
        format!(
            r#"{{"event":"{event}","time":1433333949,"MessageID":19421777835146490,
            "email":"api@mailjet.com","mj_campaign_id":7257,"CustomID":"helloworld"{extra}}}"#
        )
    }

    #[tokio::test]
    async fn events_become_our_own() {
        use BounceClass::{Permanent, Transient, Undetermined};
        for (name, extra, kind) in [
            ("sent", "", EventKind::Delivered),
            ("open", "", EventKind::Opened),
            ("click", "", EventKind::Clicked),
            (
                "bounce",
                r#","hard_bounce":true,"blocked":false"#,
                EventKind::Bounced(Permanent),
            ),
            (
                "bounce",
                r#","hard_bounce":false"#,
                EventKind::Bounced(Transient),
            ),
            ("bounce", "", EventKind::Bounced(Undetermined)),
            ("blocked", "", EventKind::Dropped),
            ("spam", "", EventKind::Complained),
            ("unsub", "", EventKind::Unsubscribed),
        ] {
            let events = read(sample(name, extra).as_bytes()).unwrap();
            let [event] = &events[..] else {
                panic!("{name}: {events:?}")
            };
            assert_eq!(event.kind, kind, "{name}");
            assert_eq!(event.upstream_id.as_deref(), Some("19421777835146490"));
            assert_eq!(event.recipient, "api@mailjet.com".parse().ok());
            assert_eq!(event.at.as_micros(), 1_433_333_949_000_000);
        }
        let grouped = format!("[{},{}]", sample("sent", ""), sample("open", ""));
        let events = unsigned_receive("mailjet", json!({ "transport": "http" }), &grouped).await;
        let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [EventKind::Delivered, EventKind::Opened]);
        assert_ne!(events[0].id, events[1].id);
        assert_eq!(read(sample("typofix", "").as_bytes()), Some(Vec::new()));
        for broken in ["", "1", "{}", "[{}]", r#"{"event":"sent"}"#] {
            assert_eq!(read(broken.as_bytes()), None, "{broken}");
        }
    }
}
