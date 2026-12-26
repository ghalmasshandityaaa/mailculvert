//! SMTP2GO. Read docs/research/providers-b.md section 5 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes the stored bytes. The recipients come from their header, so a message with any
//!   other is not sent. Whether a `Bcc` field is removed is UNVERIFIED, so we remove it. Whether the
//!   envelope sender survives is UNVERIFIED.
//! - A 200 can report failures, and counts one message with several recipients as one. It does not
//!   say whom a failure concerns. `fastaccept`, which leaves the counts out, is switched off.
//! - SMTP sends throttling and account problems as 550, so only a known text or an enhanced code
//!   about the address ends a message.
//! - HTTP codes for a spent quota, an unverified sender or a suppressed recipient are UNVERIFIED.
//!   An error text that is one of the documented SMTP texts is read the same way.
//! - Whether SMTP delivers to envelope recipients that the header does not name is UNVERIFIED, so
//!   a message with any is not sent over SMTP. Its reply names no ID that the vendor documents.
//! - Only the geo-routed hosts are used, not the regional ones.
//! - Webhooks are not signed. The secret proves who calls; nothing protects the body, and nothing
//!   detects a replayed call but the event ID. They must be set to JSON; the default is a form.

use std::{num::NonZeroU32, sync::Arc};

use hyper::header::{ACCEPT, CONTENT_TYPE, HeaderName, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind, Unread},
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    routing::{Feature, HiddenRecipients},
    submission::EmailAddress,
    time::Timestamp,
};
use mailculvert_smtp::client::Security;
use serde_json::Value;
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, Encoding, HttpTransport, Refusal, SignIn, Stored,
        Unsuitable, Verdict,
    },
    brevo, cautious,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        event_id, per_recipient, time,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "smtp2go",
    manifest,
    connect,
    webhook: Webhook::Unsigned(receive),
};

const BASE: &str = "https://api.smtp2go.com/v3/";

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(50_000_000),
        max_recipients: NonZeroU32::new(100),
        hidden: HiddenRecipients::Refused,
        ..cautious()
    };
    if transport == TransportKind::Http {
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
                api: Smtp2go,
                sign_in: SignIn::Header(
                    HeaderName::from_static("x-smtp2go-api-key"),
                    api_key.clone(),
                ),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![api_key],
            }))
        }
        TransportKind::Smtp => {
            let username = fields.required_text("username", "settings.username")?;
            let password = fields.required_secret("password", "secrets.password")?;
            fields.finish()?;
            let vendor = Vendor {
                host: "mail.smtp2go.com".to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: true,
                classify: classify_smtp,
                message_id: |_| None,
            };
            vendor::connect(vendor, VendorLogin::Password(username, password), context)
        }
    }
}

/// The texts of <https://support.smtp2go.com/hc/en-gb/articles/13990494697369> and, for the limit
/// of an API key, of <https://developers.smtp2go.com/docs/getting-started>.
fn classify_text(text: &str) -> Option<Class> {
    let text = text.to_ascii_lowercase();
    let says = |parts: &[&str]| parts.iter().any(|part| text.contains(part));
    Some(
        if says(&["monthly email allowance", "allowance is exhausted"]) {
            Class::Quota
        } else if says(&[
            "exceeded the allowed sending",
            "rate limit",
            "ratelimit",
            "too many",
        ]) {
            Class::Throttled
        } else if says(&[
            "relay access denied",
            "not allowed to send",
            "ip allow list",
        ]) {
            Class::Auth
        } else if says(&["not verified", "allowed list", "banned list", "allow list"]) {
            Class::Unsuitable
        } else if says(&["unroutable domain", "asked not to receive"]) {
            Class::Recipient
        } else {
            return None;
        },
    )
}

/// Throttling comes as 550, so the code of a refusal decides nothing but for an address.
fn classify_smtp(reply: &Reply) -> Option<Class> {
    classify_text(&reply.text).or_else(|| brevo::unpublished(reply))
}

// HTTP --------------------------------------------------------------------------------------

struct Smtp2go;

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

/// A success answer. It counts one message as one, whatever the number of recipients.
fn counted(data: &Value, recipients: usize) -> Verdict {
    let (Some(succeeded), Some(failed)) = (data["succeeded"].as_u64(), data["failed"].as_u64())
    else {
        return Verdict::Unclear;
    };
    let failures = &data["failures"];
    let has_failures = failures.as_array().is_some_and(|list| !list.is_empty());
    match (succeeded, failed > 0 || has_failures) {
        (1.., false) => match data["email_id"].as_str().filter(|id| !id.is_empty()) {
            Some(id) => Verdict::Accepted(id.to_owned()),
            // The example of the MIME endpoint has none.
            None => Verdict::Mixed(None, vec![Ok(()); recipients]),
        },
        (0, true) => {
            let text = failures.to_string();
            let class = one_of(classify_text(&text), recipients);
            Verdict::Refused(Refusal::new(class, format!("failed: {text}")))
        }
        _ => Verdict::Unclear,
    }
}

/// Without knowing whom it concerns, a refusal of one address cannot end the message for several.
fn one_of(class: Option<Class>, recipients: usize) -> Class {
    match class {
        Some(Class::Recipient) if recipients > 1 => Class::Unsuitable,
        class => class.unwrap_or(Class::Unsuitable),
    }
}

impl Api for Smtp2go {
    const RECIPIENTS_FROM_HEADER: bool = true;

    fn draft(&self, _: &OutboundMessage<'_>, content: Stored<'_>) -> Result<Draft, Unsuitable> {
        let Stored::Raw = content else {
            return Err(Unsuitable("needs_raw_mime"));
        };
        Ok(Draft {
            url: url("email/mime")?,
            headers: headers(),
            body: DraftBody::Around(
                br#"{"fastaccept":false,"mime_email":""#.to_vec(),
                Encoding::Base64,
                br#""}"#.to_vec(),
            ),
        })
    }

    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        // The documented examples of errors come with and without `data` around them.
        let data = if body["data"].is_object() {
            &body["data"]
        } else {
            &body
        };
        if answer.status == 200 {
            return counted(data, recipients.len());
        }
        let said = |class, text: &str| Verdict::Refused(Refusal::new(class, text.to_owned()));
        match answer.status {
            401 => return said(Class::Auth, "HTTP 401: no valid API key was provided"),
            429 => return said(Class::Throttled, "HTTP 429: too many requests"),
            _ => {}
        }
        let Some(code) = data["error_code"].as_str() else {
            return answer.by_status();
        };
        let code = code.strip_prefix("E_ApiResponseCodes.").unwrap_or(code);
        let error = data["error"].as_str().unwrap_or_default();
        let class = match (answer.status, code) {
            (400 | 403, "ENDPOINT_PERMISSION_DENIED") => Class::Auth,
            (400, "NON_VALIDATING_IN_PAYLOAD") => Class::Malformed,
            (400..=499, _) => one_of(classify_text(error), recipients.len()),
            (500.., _) => Class::Transient,
            _ => return answer.by_status(),
        };
        said(class, &format!("{code}: {error}"))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::POST,
            url: url("api_keys/permissions")?,
            headers: headers(),
            body: bytes::Bytes::from_static(b"{}"),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        if answer.status != 200 {
            return Err(format!(
                "HTTP {}: {}",
                answer.status,
                body["data"]["error"].as_str().unwrap_or("without a reason")
            ));
        }
        let Some(allowed) = body["data"].as_array() else {
            return Err("SMTP2GO did not answer as documented.".to_owned());
        };
        let mut allowed = allowed.iter().filter_map(Value::as_str);
        if allowed.any(|path| path.starts_with("/email/")) {
            Ok(String::new())
        } else {
            Err("The key may not send email.".to_owned())
        }
    }

    fn ask_usage(&self) -> Option<Result<HttpRequest, Unsuitable>> {
        Some(url("stats/email_cycle").map(|url| HttpRequest {
            method: Method::POST,
            url,
            headers: headers(),
            body: bytes::Bytes::from_static(b"{}"),
        }))
    }

    /// <https://developers.smtp2go.com/reference/email-cycle>
    fn usage(&self, answer: &Answer) -> Result<Vec<Figure>, Unread> {
        let body = answer.json();
        let data = &body["data"];
        if answer.status != 200 {
            let text = data["error"].as_str().unwrap_or_default();
            let code = data["error_code"].as_str().unwrap_or_default();
            return Err(if code.ends_with("ENDPOINT_PERMISSION_DENIED") {
                Unread::Forbidden(format!("HTTP {} {text}", answer.status))
            } else {
                answer.unread(text)
            });
        }
        let used = data["cycle_used"].as_u64().ok_or(Unread::Unreadable)?;
        let bound = |name: &str| utc(data[name].as_str()?);
        Ok(vec![Figure {
            span: Span::Between {
                since: bound("cycle_start"),
                until: bound("cycle_end"),
            },
            counted: Counted::Emails,
            used: Some(used),
            left: data["cycle_remaining"].as_u64(),
        }])
    }
}

// Webhooks ----------------------------------------------------------------------------------

fn receive(call: &WebhookCall<'_>) -> Events {
    read(call.body).ok_or(WebhookRefusal::Malformed)
}

/// The documentation says "UTC timestamp" and shows none.
fn utc(text: &str) -> Option<Timestamp> {
    time(text).or_else(|| time(&format!("{text}Z")))
}

/// <https://developers.smtp2go.com/docs/webhooks-overview>
fn read(body: &[u8]) -> Option<Vec<WebhookEvent>> {
    let event: Value = serde_json::from_slice(body).ok()?;
    let name = event["event"].as_str()?;
    let kind = match name {
        "processed" => EventKind::Sent,
        "delivered" => EventKind::Delivered,
        "bounce" => EventKind::Bounced(match event["bounce"].as_str() {
            Some("hard") => BounceClass::Permanent,
            Some("soft") => BounceClass::Transient,
            _ => BounceClass::Undetermined,
        }),
        "spam" => EventKind::Complained,
        "unsubscribe" => EventKind::Unsubscribed,
        "reject" => EventKind::Dropped,
        "open" => EventKind::Opened,
        "click" => EventKind::Clicked,
        // `resubscribe`, and the events of text messages.
        _ => return Some(Vec::new()),
    };
    let email_id = event["email_id"].as_str()?;
    let recipients: Vec<&str> = match event["rcpt"].as_str() {
        Some(one) => vec![one],
        None => event["recipients"]
            .as_array()
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default(),
    };
    let when = event["time"].as_str()?;
    let at = utc(when)?;
    // `id` is the ID of the webhook.
    let own = event_id(&[name, email_id, &recipients.join(","), when]);
    Some(per_recipient(&own, Some(email_id), &recipients, kind, at))
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;
    use serde_json::json;

    use super::*;
    use crate::{
        providers::conformance::{HttpKit, RAW, SmtpKit, Subject, TO, unsigned_receive},
        testing::{Stored as Message, addresses, headers as header_map},
    };

    const SEND: &str = "https://developers.smtp2go.com/reference/send-mime-email";
    const CODES: &str = "https://developers.smtp2go.com/docs/response-codes";
    const KEYS: &str = "https://developers.smtp2go.com/docs/getting-started";
    const SMTP: &str = "https://support.smtp2go.com/hc/en-gb/articles/13990494697369";

    fn subject(transport: &str) -> Subject {
        let http = transport == "http";
        Subject {
            kind: "smtp2go",
            settings: if http {
                json!({ "transport": "http" })
            } else {
                json!({ "transport": "smtp", "username": "gateway" })
            },
            secrets: if http {
                &[("api_key", "api-Canary123")]
            } else {
                &[("password", "Canary-password")]
            },
            host: if http {
                "api.smtp2go.com"
            } else {
                "mail.smtp2go.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        // The header of this message names two, so the third recipient of the kit would be refused.
        const MESSAGE: &[u8] =
            b"From: shop@example.com\r\nTo: b@example.net, hidden@example.net\r\n\
            Cc: c@example.net\r\nSubject: canary-subject\r\n\r\ncanary-body\r\n";
        // No HTTP answer is documented for a spent quota, a limit or an unknown sender: those
        // bodies repeat the SMTP texts in the documented shape. 401 and 429 have no body documented.
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v3/email/mime ",
            message: Message::raw(MESSAGE),
            // https://developers.smtp2go.com/reference/send-standard-email; the MIME endpoint
            // documents the same answer without `email_id`.
            accepted: (
                200,
                "",
                r#"{"request_id":"aa253464-0bd0-467a-b24b-6159dcd7be60","data":{"succeeded":1,"failed":0,"failures":[],"email_id":"1u0SwL-B9zBpi9ffUq-JAB2"}}"#,
                "1u0SwL-B9zBpi9ffUq-JAB2",
            ),
            refusals: &[
                (
                    SEND,
                    400,
                    r#"{"request_id":"22e5acba-43bf-11e6-ae42-408d5cce2644","data":{"error_code":"E_ApiResponseCodes.ENDPOINT_PERMISSION_DENIED","error":"You do not have permission to access this API endpoint"}}"#,
                    Outcome::AuthFailure,
                ),
                (
                    CODES,
                    400,
                    r#"{"error":"An error occurred processing the json data you sent with the request","error_code":"E_ApiResponseCodes.NON_VALIDATING_IN_PAYLOAD","field_validation_errors":{"fieldname":"sender","message":"The field 'sender' was expecting a valid RFC-822 formatted email field"}}"#,
                    Outcome::PermanentRejection,
                ),
                (CODES, 401, "", Outcome::AuthFailure),
                (CODES, 429, "", Outcome::Throttled),
                (
                    KEYS,
                    400,
                    r#"{"data":{"error_code":"E_ApiResponseCodes.API_EXCEPTION","error":"API key ratelimit exceeded"}}"#,
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    400,
                    r#"{"data":{"error_code":"E_ApiResponseCodes.API_EXCEPTION","error":"Your monthly email allowance is exhausted"}}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    SMTP,
                    400,
                    r#"{"data":{"error_code":"E_ApiResponseCodes.API_EXCEPTION","error":"From header sender domain not verified"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    CODES,
                    402,
                    r#"{"data":{"error_code":"E_ApiResponseCodes.API_EXCEPTION","error":"Request Failed"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    CODES,
                    404,
                    r#"{"data":{"error_code":"E_ApiResponseCodes.API_EXCEPTION","error":"Not Found"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    CODES,
                    500,
                    r#"{"error":"Failed to remove the single sender email","error_code":"E_ApiResponseCodes.API_EXCEPTION"}"#,
                    Outcome::TransientRejection,
                ),
                // A 200 with failures. Its entries are not documented.
                (
                    SEND,
                    200,
                    r#"{"data":{"succeeded":0,"failed":1,"failures":[]}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SEND,
                    200,
                    r#"{"data":{"succeeded":0,"failed":1,"failures":["monthly email allowance"]}}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    SEND,
                    200,
                    r#"{"data":{"succeeded":1,"failed":1,"failures":["x"],"email_id":"1"}}"#,
                    Outcome::Unknown,
                ),
            ],
            refusal_saying: |text| {
                let data =
                    json!({ "error_code": "E_ApiResponseCodes.API_EXCEPTION", "error": text });
                (400, json!({ "data": data }).to_string())
            },
            // https://developers.smtp2go.com/reference/view-api-key-permissions
            probes: &[
                (
                    200,
                    r#"{"request_id":"f3e50113-deb2-4e54-9675-2ea497c3732e","data":["/email/send","/api_keys/view"]}"#,
                    true,
                ),
                (200, r#"{"data":["/api_keys/view"]}"#, false),
                (
                    400,
                    r#"{"data":{"error":"You do not have permission to access this API endpoint","error_code":"E_ApiResponseCodes.ENDPOINT_PERMISSION_DENIED"}}"#,
                    false,
                ),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nx-smtp2go-api-key: api-Canary123"),
                    "{head}"
                );
                let body: Value = serde_json::from_str(body).unwrap();
                assert_eq!(body["fastaccept"], false);
                let mime = body["mime_email"].as_str().unwrap();
                let mime = base64::decode(mime.as_bytes()).unwrap();
                let mime = String::from_utf8_lossy(&mime);
                assert!(mime.starts_with("From: shop@example.com\r\n"), "{mime}");
                assert!(mime.ends_with("\r\ncanary-body\r\n"), "{mime}");
            },
        };
        kit.run().await;
    }

    #[test]
    fn a_200_with_failures_is_read_for_every_recipient() {
        let one = addresses(&TO[..1]);
        let two = addresses(&TO);
        let verdict = |recipients: &[EmailAddress], body: &str| {
            let answer = Answer {
                status: 200,
                headers: header_map(&[]),
                body: body.to_owned().into(),
            };
            Smtp2go.verdict(&answer, recipients)
        };
        let class = |verdict| match verdict {
            Verdict::Refused(refusal) => refusal.class,
            other => panic!("{other:?}"),
        };
        let gone = r#"{"data":{"succeeded":0,"failed":1,"failures":["unroutable domain"]}}"#;
        assert_eq!(class(verdict(&one, gone)), Class::Recipient);
        // It does not say which of the two.
        assert_eq!(class(verdict(&two, gone)), Class::Unsuitable);
        // The documented answer of the MIME endpoint, which names no ID.
        let sent = r#"{"request_id":"aa253464","data":{"failed":0,"failures":[],"succeeded":1}}"#;
        assert_eq!(verdict(&two, sent), Verdict::Mixed(None, vec![Ok(()); 2]));
        for unclear in [
            r#"{"data":{"succeeded":0,"failed":0,"failures":[]}}"#,
            r#"{"data":{"succeeded":1,"failed":0,"failures":["x"]}}"#,
            r#"{"data":{"email_id":"1"}}"#,
        ] {
            assert_eq!(verdict(&two, unclear), Verdict::Unclear, "{unclear}");
        }
    }

    #[tokio::test]
    async fn a_hidden_recipient_is_not_sent_over_http() {
        let subject = subject("http");
        let account =
            crate::providers::conformance::stored(subject.kind, subject.settings, subject.secrets);
        let world = crate::testing::World::new(&[(subject.host, "8.8.8.8")]);
        let registry = crate::providers::conformance::registry(account, world.script.egress(), &[]);
        let transport = mailculvert_app::runtime::Providers::connect(
            &registry,
            crate::providers::conformance::account_id(),
            1,
        )
        .await
        .unwrap();
        let message = Message::raw(RAW);
        let recipients = addresses(&[TO[0], TO[1], "hidden@example.net"]);
        let mut commit = crate::testing::Commit::new();
        let report = transport
            .send(message.message(&recipients), &mut commit)
            .await;
        assert_eq!(report.recipients[0].0, Outcome::TransientRejection);
        assert_eq!((commit.calls, world.script.dialed().len()), (0, 0));
    }

    #[tokio::test]
    async fn smtp_conforms() {
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: ("250 OK", None),
            refusals: &[
                (
                    SMTP,
                    "AUTH",
                    "535 Incorrect authentication data",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 Relay access denied - please authenticate",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 That smtp username is not allowed to send",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 That IP address is not allowed to send",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 This request is coming from an IP address that isn't in the IP allow list",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 From header sender domain not verified",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 That SMTP sender is not on your allowed list",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 Sender address <shop@example.com> is on your banned list",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 Recipient <b@example.net> is not on your allow list",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 Could not complete sender verify",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "552 Your monthly email allowance is exhausted",
                    Outcome::QuotaExhausted,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 Your username has exceeded the allowed sending rate",
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 Your IP address exceeded the allowed sending",
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 username rate limit exceeded",
                    Outcome::Throttled,
                ),
                (
                    KEYS,
                    "DOT",
                    "550 API key ratelimit exceeded",
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    "AUTH",
                    "421 Too many concurrent SMTP connections",
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 unroutable domain: example.net",
                    Outcome::PermanentRejection,
                ),
                (SMTP, "DOT", "550 no", Outcome::TransientRejection),
                (SMTP, "DOT", "550 5.1.1 no", Outcome::PermanentRejection),
            ],
            recipients_from_header: true,
            check: |commands, _| {
                let login = base64::encode(b"\0gateway\0Canary-password");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
            },
        };
        kit.run().await;
    }

    /// The documentation shows no payload, so this is made of its parameters.
    fn sample(event: &str, extra: &str) -> String {
        format!(
            r#"{{"event":"{event}","time":"2026-12-25T12:00:00Z","sender":"shop@example.com",
            "rcpt":"r@example.com","email_id":"1u0SwL-B9zBpi9ffUq-JAB2","id":"7"{extra}}}"#
        )
    }

    #[tokio::test]
    async fn events_become_our_own() {
        use BounceClass::{Permanent, Transient, Undetermined};
        for (name, extra, kind) in [
            ("processed", "", EventKind::Sent),
            ("delivered", "", EventKind::Delivered),
            (
                "bounce",
                r#","bounce":"hard""#,
                EventKind::Bounced(Permanent),
            ),
            (
                "bounce",
                r#","bounce":"soft""#,
                EventKind::Bounced(Transient),
            ),
            ("bounce", "", EventKind::Bounced(Undetermined)),
            ("spam", "", EventKind::Complained),
            ("unsubscribe", "", EventKind::Unsubscribed),
            ("reject", "", EventKind::Dropped),
            ("open", "", EventKind::Opened),
            ("click", "", EventKind::Clicked),
        ] {
            let events = read(sample(name, extra).as_bytes()).unwrap();
            let [event] = &events[..] else {
                panic!("{name}: {events:?}")
            };
            assert_eq!(event.kind, kind, "{name}");
            assert_eq!(
                event.upstream_id.as_deref(),
                Some("1u0SwL-B9zBpi9ffUq-JAB2")
            );
            assert_eq!(event.recipient, "r@example.com".parse().ok());
            assert_eq!(event.at.as_micros(), 1_798_200_000_000_000);
        }
        for when in ["2026-12-25 12:00:00", "2026-12-25 12:00:00+00:00"] {
            let at = utc(when).map(Timestamp::as_micros);
            assert_eq!(at, Some(1_798_200_000_000_000), "{when}");
        }
        let body = sample("delivered", "");
        let events = unsigned_receive("smtp2go", json!({ "transport": "http" }), &body).await;
        assert_eq!(events, read(body.as_bytes()).unwrap());
        assert_eq!(read(sample("resubscribe", "").as_bytes()), Some(Vec::new()));
        // The default format is a form, which is not read.
        for broken in ["", "{}", "event=delivered&rcpt=r%40example.com"] {
            assert_eq!(read(broken.as_bytes()), None, "{broken}");
        }
    }
}
