//! Postmark. Read docs/research/providers-b.md section 3 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes JSON fields only. Whether a custom `Message-ID` is kept there is UNVERIFIED, so
//!   none is sent. Over SMTP, `X-PM-KeepID` keeps ours.
//! - A 200 with `ErrorCode` 0 can say that inactive recipients are left out. Only the vendor's
//!   libraries document the text: <https://github.com/ActiveCampaign/postmark-gem/issues/89>.
//! - SMTP accepts first and validates later: a message that it took can still be refused, which only
//!   an `SMTPApiError` bounce tells, if the server has those webhooks switched on. Its reply names
//!   no ID that the vendor documents, so such an event cannot be tied to the attempt.
//! - Every message goes to the message stream of the account, so that one account serves one kind
//!   of mail.
//! - How Postmark answers a spent monthly allowance, and a sender signature that is missing, is
//!   UNVERIFIED. Such codes leave the message to another account.
//! - No SMTP reply is published, so no refusal ends a message unless its enhanced code is about the
//!   address itself.
//! - Whether SMTP delivers to envelope recipients that the header does not name is UNVERIFIED, so
//!   a message with any is not sent over SMTP. Whether it removes a `Bcc` field is UNVERIFIED, so
//!   we remove it.
//! - Webhooks are not signed. The secret proves who calls; nothing protects the body, and nothing
//!   detects a replayed call but the event ID.

use std::{num::NonZeroU32, sync::Arc};

use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, TransportKind},
    runtime::Manifest,
};
use mailculvert_domain::{
    routing::{Extensions, Feature, FileRules, HiddenRecipients},
    submission::{EmailAddress, HeaderMailbox},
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
    content::{file_mark, mailbox_text},
    invalid,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        event_id, per_recipient, time,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "postmark",
    manifest,
    connect,
    webhook: Webhook::Unsigned(receive),
};

const BASE: &str = "https://api.postmarkapp.com/";
/// The limit of each of `TextBody` and `HtmlBody`.
const MAX_PART: usize = 5_000_000;

/// <https://postmarkapp.com/developer/user-guide/send-email-with-api>
const FILES: FileRules = FileRules {
    extensions: Extensions::Except(&[
        "vbs", "exe", "bin", "bat", "chm", "com", "cpl", "crt", "hlp", "hta", "inf", "ins", "isp",
        "jse", "lnk", "mdb", "pcd", "pif", "reg", "scr", "sct", "shs", "vbe", "vba", "wsf", "wsh",
        "wsl", "msc", "msi", "msp", "mst",
    ]),
    ..FileRules::ANY
};

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(10_000_000),
        max_recipients: NonZeroU32::new(50),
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
    const STREAM: &str = "settings.message_stream";
    const TYPE: &str = "settings.stream_type";
    let token = fields.required_secret("server_token", "secrets.server_token")?;
    // Only `receive` needs it.
    fields.secret("webhook_secret");
    // It becomes part of a header line.
    let stream = fields.text("message_stream", STREAM)?;
    let is_id = |s: &String| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if stream.as_ref().is_some_and(|s| !is_id(s)) {
        return Err(invalid(STREAM, "this has only letters, digits, - and _"));
    }
    match transport {
        TransportKind::Http => {
            fields.finish()?;
            Ok(Arc::new(HttpTransport {
                api: Postmark {
                    stream: stream.unwrap_or_else(|| "outbound".to_owned()),
                },
                sign_in: SignIn::Header(
                    HeaderName::from_static("x-postmark-server-token"),
                    token.clone(),
                ),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![token],
            }))
        }
        TransportKind::Smtp => {
            // Each type has its own server.
            let (host, usual) = match fields.text("stream_type", TYPE)?.as_deref() {
                None | Some("transactional") => ("smtp.postmarkapp.com", "outbound"),
                Some("broadcast") => ("smtp-broadcasts.postmarkapp.com", "broadcast"),
                Some(_) => return Err(invalid(TYPE, "this is not one of the options")),
            };
            fields.finish()?;
            let stream = stream.as_deref().unwrap_or(usual);
            let vendor = Vendor {
                host: host.to_owned(),
                port: 587,
                security: Security::StartTls,
                header: format!("X-PM-KeepID: true\r\nX-PM-Message-Stream: {stream}\r\n"),
                recipients_from_header: true,
                classify: brevo::unpublished,
                message_id: |_| None,
            };
            // The token is both the user name and the password.
            let login = VendorLogin::Password(String::from(token.as_str()), token);
            vendor::connect(vendor, login, context)
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Postmark {
    stream: String,
}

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

fn joined(list: &[HeaderMailbox]) -> String {
    let list: Vec<String> = list.iter().map(mailbox_text).collect();
    list.join(", ")
}

/// Whether the text about inactive recipients names this address.
fn names(text: &str, address: &str) -> bool {
    let mut words = text.split([' ', ',', ':', ';', '<', '>', '(', ')', '\'', '"']);
    words.any(|word| word.trim_end_matches('.').eq_ignore_ascii_case(address))
}

/// A success, unless its message leaves recipients out.
fn accepted(id: &str, message: &str, recipients: &[EmailAddress]) -> Verdict {
    if !message.contains("inactive addresses") {
        return Verdict::Accepted(id.to_owned());
    }
    let left_out = |recipient: &EmailAddress| names(message, recipient.as_str());
    // Somebody is left out, and we cannot tell who.
    if !recipients.iter().any(left_out) {
        return Verdict::Unclear;
    }
    let results = recipients.iter().map(|recipient| {
        if left_out(recipient) {
            let text = format!("inactive: {message}");
            Err(Refusal::new(Class::Recipient, text))
        } else {
            Ok(())
        }
    });
    Verdict::Mixed(Some(id.to_owned()), results.collect())
}

impl Api for Postmark {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        let Stored::Structured(content, texts) = content else {
            return Err(NOT_STRUCTURED);
        };
        let [to, cc, bcc] = brevo::recipients(message, content)?;
        // Longer is a validation error there, which would end the message.
        let too_long = |text: &Option<String>| text.as_ref().is_some_and(|t| t.len() > MAX_PART);
        if content.subject.as_str().chars().count() > 2000
            || too_long(&texts.text)
            || too_long(&texts.html)
        {
            return Err(Unsuitable("subject_or_body_too_long"));
        }
        let mut body = Map::new();
        body.insert("From".to_owned(), mailbox_text(&content.from).into());
        for (name, list) in [
            ("To", &to[..]),
            ("Cc", &cc),
            ("Bcc", &bcc),
            ("ReplyTo", &content.reply_to),
        ] {
            if !list.is_empty() {
                body.insert(name.to_owned(), joined(list).into());
            }
        }
        body.insert("Subject".to_owned(), content.subject.as_str().into());
        for (name, text) in [("TextBody", texts.text), ("HtmlBody", texts.html)] {
            if let Some(text) = text {
                body.insert(name.to_owned(), text.into());
            }
        }
        let custom = content.headers.as_slice().iter();
        let custom: Vec<Value> = custom
            .map(|h| json!({ "Name": h.name(), "Value": h.value().as_str() }))
            .collect();
        if !custom.is_empty() {
            body.insert("Headers".to_owned(), custom.into());
        }
        let files = content.attachments.as_slice().iter().enumerate();
        let files = files.map(|(index, file)| {
            let mut value = json!({
                "Name": file.name.as_str(),
                "Content": file_mark(message, index),
                "ContentType": file.media_type.as_str(),
            });
            if let Some(id) = &file.content_id {
                value["ContentID"] = format!("cid:{}", id.as_str()).into();
            }
            value
        });
        let files: Vec<Value> = files.collect();
        if !files.is_empty() {
            body.insert("Attachments".to_owned(), files.into());
        }
        body.insert("MessageStream".to_owned(), self.stream.as_str().into());
        Ok(Draft {
            url: url("email")?,
            headers: headers(),
            body: DraftBody::Json(Value::Object(body).to_string()),
        })
    }

    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        let code = body["ErrorCode"].as_i64();
        if answer.status == 200 && code == Some(0) {
            let id = body["MessageID"].as_str().filter(|id| !id.is_empty());
            let Some(id) = id else {
                return Verdict::Unclear;
            };
            let message = body["Message"].as_str().unwrap_or_default();
            return accepted(id, message, recipients);
        }
        // Documented statuses that can come without a code. They speak of our request, which
        // another account need not send the same way, so they do not end the message.
        let by_status = match answer.status {
            429 => Some((Class::Throttled, "HTTP 429: too many requests")),
            413 => Some((Class::Unsuitable, "HTTP 413: the request is too large")),
            415 => Some((Class::Unsuitable, "HTTP 415: a request header is missing")),
            _ => None,
        };
        if let Some((class, text)) = by_status {
            return Verdict::Refused(Refusal::new(class, text.to_owned()));
        }
        let Some(code) = code else {
            return answer.by_status();
        };
        let message = body["Message"].as_str().unwrap_or_default();
        let refusal = |class| Refusal::new(class, format!("{code}: {message}"));
        let class = match code {
            10 | 422 | 1480 => Class::Auth,
            // Maintenance, and an error after which the message "in most cases" is lost.
            100 | 101 => Class::Transient,
            // Nothing was sent to anybody. Only the named addresses are inactive.
            406 => {
                let alone = recipients.len() == 1;
                let results = recipients.iter().map(|recipient| {
                    let inactive = alone || names(message, recipient.as_str());
                    Err(refusal(if inactive {
                        Class::Recipient
                    } else {
                        Class::Unsuitable
                    }))
                });
                return Verdict::Mixed(None, results.collect());
            }
            300 | 402 | 403 | 410 => Class::Malformed,
            // A file type, a pending or unapproved account, a stream.
            411 | 412 | 413 | 1235 | 1236 => Class::Unsuitable,
            _ => return answer.by_status(),
        };
        Verdict::Refused(refusal(class))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: url("server")?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    /// The answer also holds the tokens of the server. Nothing but two settings is read.
    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(format!(
                "HTTP {}: {}",
                answer.status,
                body["Message"].as_str().unwrap_or("without a reason")
            ));
        }
        let Some(smtp) = body["SmtpApiActivated"].as_bool() else {
            return Err("Postmark did not answer as documented.".to_owned());
        };
        let mut notes = Vec::new();
        if body["DeliveryType"] == "Sandbox" {
            notes.push("This is a sandbox server: it delivers nothing.");
        }
        if !smtp {
            notes.push("SMTP is switched off for this server.");
        }
        Ok(notes.join(" "))
    }
}

// Webhooks ----------------------------------------------------------------------------------

fn receive(call: &WebhookCall<'_>) -> Events {
    let trace = call.header("x-pm-webhook-trace-id");
    read(trace, call.body).ok_or(WebhookRefusal::Malformed)
}

/// <https://postmarkapp.com/developer/webhooks/webhooks-overview> and the types of
/// <https://postmarkapp.com/developer/api/bounce-api>
fn read(trace: Option<&str>, body: &[u8]) -> Option<Vec<WebhookEvent>> {
    use BounceClass::{Permanent, Transient, Undetermined};
    let event: Value = serde_json::from_slice(body).ok()?;
    let record = event["RecordType"].as_str()?;
    let kind = event["Type"].as_str().unwrap_or_default();
    let (kind_of_ours, recipient, at) = match record {
        "Delivery" => (EventKind::Delivered, "Recipient", "DeliveredAt"),
        "Bounce" => {
            let ours = match kind {
                "HardBounce" | "BadEmailAddress" => EventKind::Bounced(Permanent),
                "SoftBounce" => EventKind::Bounced(Transient),
                "Transient" | "DnsError" => EventKind::Deferred,
                "SpamNotification" | "Blocked" | "DMARCPolicy" | "VirusNotification"
                | "Unknown" => EventKind::Bounced(Undetermined),
                // Never tried. `SMTPApiError` is the late refusal of a message sent over SMTP.
                "SMTPApiError" | "ManuallyDeactivated" | "TemplateRenderingFailed" => {
                    EventKind::Dropped
                }
                "SpamComplaint" => EventKind::Complained,
                "Unsubscribe" => EventKind::Unsubscribed,
                // Auto responders and the like do not say that the message failed.
                _ => return Some(Vec::new()),
            };
            (ours, "Email", "BouncedAt")
        }
        "SpamComplaint" => (EventKind::Complained, "Email", "BouncedAt"),
        // Suppressions after a bounce or a complaint have events of their own.
        "SubscriptionChange"
            if event["SuppressSending"] == true
                && event["SuppressionReason"] == "ManualSuppression" =>
        {
            (EventKind::Unsubscribed, "Recipient", "ChangedAt")
        }
        "Open" => (EventKind::Opened, "Recipient", "ReceivedAt"),
        "Click" => (EventKind::Clicked, "Recipient", "ReceivedAt"),
        _ => return Some(Vec::new()),
    };
    let recipient = event[recipient].as_str()?;
    let when = event[at].as_str()?;
    let at = time(when)?;
    let message = event["MessageID"].as_str().filter(|id| !id.is_empty());
    let own = trace.map_or_else(
        || {
            let message = message.unwrap_or_default();
            event_id(&[record, kind, message, recipient, when])
        },
        str::to_owned,
    );
    Some(per_recipient(&own, message, &[recipient], kind_of_ours, at))
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;

    use super::*;
    use crate::{
        providers::conformance::{HIDDEN, HttpKit, SmtpKit, Subject, TO, unsigned_receive},
        testing::{Stored as Message, addresses, headers as header_map},
    };

    const OVERVIEW: &str = "https://postmarkapp.com/developer/api/overview";
    const SMTP: &str = "https://postmarkapp.com/developer/user-guide/send-email-with-smtp";

    fn subject(transport: &str) -> Subject {
        Subject {
            kind: "postmark",
            settings: json!({ "transport": transport }),
            secrets: &[("server_token", "Canary-server-token")],
            host: if transport == "http" {
                "api.postmarkapp.com"
            } else {
                "smtp.postmarkapp.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        // The overview documents the shape and, for each code, its status and a description, but no
        // body per code: the messages below are those descriptions, except for 403, which is its
        // example. It documents no answer for a spent allowance.
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /email ",
            message: Message::structured("canary-body", "<p>canary-body</p>", &TO[..1], &TO[1..]),
            // https://postmarkapp.com/developer/api/email-api
            accepted: (
                200,
                "",
                r#"{"To":"b@example.net","SubmittedAt":"2014-02-17T07:25:01.4178645-05:00","MessageID":"0a129aee-e1cd-480d-b08d-4f48548ff48d","ErrorCode":0,"Message":"OK"}"#,
                "0a129aee-e1cd-480d-b08d-4f48548ff48d",
            ),
            refusals: &[
                (
                    OVERVIEW,
                    429,
                    r#"{"Message":"Too Many Requests"}"#,
                    Outcome::Throttled,
                ),
                (
                    OVERVIEW,
                    401,
                    r#"{"ErrorCode":10,"Message":"Request does not contain a valid Server or Account token."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":422,"Message":"Invalid Server or Account."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":1480,"Message":"You are not authorized to send emails from your current IP address."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    OVERVIEW,
                    503,
                    r#"{"ErrorCode":100,"Message":"The Postmark API is offline for maintenance."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    500,
                    r#"{"ErrorCode":101,"Message":"You encountered an error that shouldn't have occurred."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":300,"Message":"Invalid email address."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":402,"Message":"Invalid JSON."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":403,"Message":"Invalid request field(s): 'From'."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":410,"Message":"You may only send up to 500 messages in a single batched request."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":411,"Message":"Attachment file type not allowed."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":412,"Message":"While your account is pending approval, all recipient addresses must share the same domain as the From address."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":413,"Message":"This account is not approved to send email."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":1235,"Message":"The stream provided does not exist on this server."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    422,
                    r#"{"ErrorCode":1236,"Message":"Sending is not supported for this stream type."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    413,
                    r#"{"Message":"Payload Too Large"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    OVERVIEW,
                    415,
                    r#"{"Message":"Unsupported Media Type"}"#,
                    Outcome::TransientRejection,
                ),
            ],
            refusal_saying: |text| {
                (
                    422,
                    json!({ "ErrorCode": 300, "Message": text }).to_string(),
                )
            },
            // https://postmarkapp.com/developer/api/server-api, shortened
            probes: &[
                (
                    200,
                    r#"{"ID":1,"Name":"Staging Testing","ApiTokens":["Canary-server-token"],"SmtpApiActivated":true,"DeliveryType":"Live"}"#,
                    true,
                ),
                (
                    401,
                    r#"{"ErrorCode":10,"Message":"Request does not contain a valid Server or Account token."}"#,
                    false,
                ),
                (200, "{}", false),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nx-postmark-server-token: Canary-server-token"),
                    "{head}"
                );
                assert!(head.contains("\r\naccept: application/json"), "{head}");
                let body: Value = serde_json::from_str(body).unwrap();
                let expected = json!({
                    "From": "\"Shop\" <shop@example.com>",
                    "To": TO[0],
                    "Cc": TO[1],
                    "Bcc": HIDDEN,
                    "Subject": "canary-subject",
                    "TextBody": "canary-body",
                    "HtmlBody": "<p>canary-body</p>",
                    "MessageStream": "outbound",
                });
                assert_eq!(body, expected);
            },
        };
        kit.run_without_quota().await;
    }

    #[test]
    fn a_success_with_an_error_code_is_none_and_inactive_recipients_are_told_apart() {
        let api = Postmark {
            stream: "outbound".to_owned(),
        };
        let recipients = addresses(&["a@x.test", "aa@x.test", "b@x.test"]);
        let verdict = |status, body: &str| {
            let answer = Answer {
                status,
                headers: header_map(&[]),
                body: body.to_owned().into(),
            };
            api.verdict(&answer, &recipients)
        };
        // The documented message of code 406, with these addresses.
        let inactive = r#"{"ErrorCode":406,"Message":"You tried to send to a recipient that has been marked as inactive. Found inactive addresses: aa@x.test. Inactive recipients are ones that have generated a hard bounce, a spam complaint, or a manual suppression. "}"#;
        for status in [200, 422] {
            let Verdict::Mixed(None, results) = verdict(status, inactive) else {
                panic!("not mixed")
            };
            let classes: Vec<_> = results
                .iter()
                .map(|r| r.as_ref().unwrap_err().class)
                .collect();
            assert_eq!(
                classes,
                [Class::Unsuitable, Class::Recipient, Class::Unsuitable]
            );
        }
        // https://github.com/ActiveCampaign/postmark-gem/issues/89, with these addresses.
        let partly = |who: &str| {
            format!(
                r#"{{"ErrorCode":0,"MessageID":"x","Message":"Message OK, but will not deliver to these inactive addresses: {who}"}}"#
            )
        };
        for who in [
            "b@x.test",
            "b@x.test.",
            "B@x.test. Inactive recipients are ones",
        ] {
            let Verdict::Mixed(Some(id), results) = verdict(200, &partly(who)) else {
                panic!("not mixed")
            };
            assert_eq!(id, "x");
            assert_eq!((&results[0], &results[1]), (&Ok(()), &Ok(())), "{who}");
            assert_eq!(results[2].as_ref().unwrap_err().class, Class::Recipient);
        }
        assert_eq!(verdict(200, &partly("z@x.test")), Verdict::Unclear);
        assert_eq!(verdict(200, r#"{"ErrorCode":0}"#), Verdict::Unclear);
        assert_eq!(verdict(200, r#"{"MessageID":"x"}"#), Verdict::Unclear);
        assert_eq!(
            verdict(200, r#"{"ErrorCode":99999,"MessageID":"x"}"#),
            Verdict::Unclear
        );
    }

    #[tokio::test]
    async fn smtp_conforms() {
        // Postmark publishes no replies; these are the standard ones.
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
            check: |commands, content| {
                let login = base64::encode(b"\0Canary-server-token\0Canary-server-token");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
                assert!(
                    content.starts_with("X-PM-KeepID: true\r\nX-PM-Message-Stream: outbound\r\n"),
                    "{content}"
                );
            },
        };
        kit.run_starttls().await;
    }

    #[tokio::test]
    async fn marketing_mail_goes_to_the_broadcast_server_and_stream() {
        let subject = Subject {
            settings: json!({ "transport": "smtp", "stream_type": "broadcast" }),
            host: "smtp-broadcasts.postmarkapp.com",
            ..subject("smtp")
        };
        let kit = SmtpKit {
            subject,
            accepted: ("250 Ok", None),
            refusals: &[],
            recipients_from_header: true,
            check: |_, content| {
                assert!(
                    content.contains("X-PM-Message-Stream: broadcast\r\n"),
                    "{content}"
                );
            },
        };
        kit.run_starttls().await;
    }

    /// The samples of the webhook pages, shortened; their addresses are hidden by the site.
    #[tokio::test]
    async fn events_become_our_own() {
        use BounceClass::{Permanent, Transient, Undetermined};
        const ID: &str = "883953f4-6105-42a2-a16a-77a8eac79483";
        const AT: &str = "2026-11-05T16:33:54.9070259Z";
        let sample = |record: &str, extra: &str| {
            format!(
                r#"{{"RecordType":"{record}","MessageStream":"outbound","ServerID":23,
                "MessageID":"{ID}","Recipient":"r@example.com","Email":"r@example.com",
                "DeliveredAt":"{AT}","BouncedAt":"{AT}","ChangedAt":"{AT}","ReceivedAt":"{AT}"{extra}}}"#
            )
        };
        let bounce = |kind: &str| sample("Bounce", &format!(r#","Type":"{kind}","ID":692560173"#));
        let mut cases = vec![
            (sample("Delivery", ""), Some(EventKind::Delivered)),
            (sample("SpamComplaint", ""), Some(EventKind::Complained)),
            (sample("Open", ""), Some(EventKind::Opened)),
            (sample("Click", ""), Some(EventKind::Clicked)),
            (sample("Inbound", ""), None),
        ];
        for (reason, suppress, kind) in [
            ("ManualSuppression", true, Some(EventKind::Unsubscribed)),
            ("ManualSuppression", false, None),
            ("HardBounce", true, None),
            ("SpamComplaint", true, None),
        ] {
            let extra = format!(r#","SuppressSending":{suppress},"SuppressionReason":"{reason}""#);
            cases.push((sample("SubscriptionChange", &extra), kind));
        }
        for (name, kind) in [
            ("HardBounce", Some(EventKind::Bounced(Permanent))),
            ("BadEmailAddress", Some(EventKind::Bounced(Permanent))),
            ("SoftBounce", Some(EventKind::Bounced(Transient))),
            ("Transient", Some(EventKind::Deferred)),
            ("DnsError", Some(EventKind::Deferred)),
            ("SpamNotification", Some(EventKind::Bounced(Undetermined))),
            ("Blocked", Some(EventKind::Bounced(Undetermined))),
            ("DMARCPolicy", Some(EventKind::Bounced(Undetermined))),
            ("VirusNotification", Some(EventKind::Bounced(Undetermined))),
            ("Unknown", Some(EventKind::Bounced(Undetermined))),
            ("SMTPApiError", Some(EventKind::Dropped)),
            ("ManuallyDeactivated", Some(EventKind::Dropped)),
            ("TemplateRenderingFailed", Some(EventKind::Dropped)),
            ("SpamComplaint", Some(EventKind::Complained)),
            ("Unsubscribe", Some(EventKind::Unsubscribed)),
            ("AutoResponder", None),
            ("Subscribe", None),
            ("AddressChange", None),
            ("OpenRelayTest", None),
            ("ChallengeVerification", None),
        ] {
            cases.push((bounce(name), kind));
        }
        for (body, kind) in cases {
            let events = read(None, body.as_bytes()).expect(&body);
            assert_eq!(events.first().map(|e| e.kind), kind, "{body}");
            for event in events {
                assert_eq!(event.upstream_id.as_deref(), Some(ID));
                assert_eq!(event.recipient, "r@example.com".parse().ok());
                assert_eq!(event.at, time(AT).unwrap());
            }
        }
        let body = sample("Delivery", "");
        let events = unsigned_receive("postmark", json!({ "transport": "http" }), &body).await;
        assert_eq!(events, read(None, body.as_bytes()).unwrap());
        let traced = read(Some("trace-1"), body.as_bytes()).unwrap();
        assert_eq!(traced[0].id, "trace-1");
        for broken in ["", "[]", "{}", r#"{"RecordType":"Delivery"}"#] {
            assert_eq!(read(None, broken.as_bytes()), None, "{broken}");
        }
    }
}
