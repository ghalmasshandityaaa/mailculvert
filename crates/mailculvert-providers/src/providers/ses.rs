//! Amazon SES. Read docs/research/providers-a.md section 3 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - SES overwrites `Date`, `Message-ID` and `Return-Path`.
//! - Whether SES removes a `Bcc` field from raw content is UNVERIFIED, so we remove it. Every
//!   recipient goes into `BccAddresses` of the envelope, which shows none of them to another.
//! - The API wants 7-bit content, so its manifest lacks 8-bit MIME. The SMTP server offers it.
//! - The limit of 40 MB may count one or two layers of base64. The HTTP limit fits both.
//! - One bad recipient refuses the whole request, so there is no partial success.
//! - `ses:SendRawEmail` may be needed besides `ses:SendEmail` (UNVERIFIED): grant both.

use std::{num::NonZeroU32, sync::Arc};

use hyper::header::{CONTENT_TYPE, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind, Unread},
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::{Counted, Figure, Span},
    routing::Feature,
    submission::{EmailAddress, EnvelopeSender},
};
use mailculvert_smtp::client::Security;
use serde_json::{Map, Value, json};
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, Encoding, HttpTransport, Refusal, SignIn, Stored,
        Unsuitable, Verdict, whole,
    },
    aws::Credentials,
    cautious, invalid, sns,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookEvent, WebhookRefusal, per_recipient, time,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "ses",
    manifest,
    connect,
    webhook: Webhook::Sns(receive),
};

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(40_000_000),
        max_recipients: NonZeroU32::new(50),
        ..cautious()
    };
    if transport == TransportKind::Http {
        manifest.max_size = Some(29_000_000);
        manifest.features.remove(&Feature::EightBitMime);
        // The API requires a source address.
        manifest.features.remove(&Feature::NullSender);
    }
    Some(manifest)
}

fn is_word(text: &str, others: &[u8]) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || others.contains(&b))
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    const REGION: &str = "settings.region";
    const KEY_ID: &str = "settings.access_key_id";
    const SET: &str = "settings.configuration_set";
    // The region becomes a part of the host name, and the others of header lines.
    let region = fields.required_text("region", REGION)?;
    if !is_word(&region, b"-") {
        return Err(invalid(REGION, "this is not an AWS region"));
    }
    let access_key_id = fields.required_text("access_key_id", KEY_ID)?;
    if !is_word(&access_key_id, b"") {
        return Err(invalid(KEY_ID, "this is not an access key ID"));
    }
    let secret = fields.required_secret("secret_access_key", "secrets.secret_access_key")?;
    let configuration_set = fields.text("configuration_set", SET)?;
    if configuration_set
        .as_ref()
        .is_some_and(|set| !is_word(set, b"-_"))
    {
        return Err(invalid(SET, "this has only letters, digits, - and _"));
    }
    if let Some(topics) = fields.text("sns_topics", "settings.sns_topics")? {
        sns::topics(&topics).ok_or(invalid("settings.sns_topics", "one is not a topic ARN"))?;
    }
    fields.finish()?;
    match transport {
        TransportKind::Http => {
            let base = Url::parse(&format!("https://email.{region}.amazonaws.com/v2/email/"));
            let api = Ses {
                base: base.map_err(|_| invalid(REGION, "this is not an AWS region"))?,
                configuration_set,
            };
            Ok(Arc::new(HttpTransport {
                api,
                sign_in: SignIn::Aws(Credentials {
                    access_key_id,
                    secret_access_key: secret.clone(),
                    region,
                    service: "ses",
                }),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![secret],
            }))
        }
        TransportKind::Smtp => {
            let header = configuration_set.map(|set| format!("X-SES-CONFIGURATION-SET: {set}\r\n"));
            let vendor = Vendor {
                host: format!("email-smtp.{region}.amazonaws.com"),
                port: 465,
                security: Security::ImplicitTls,
                header: header.unwrap_or_default(),
                recipients_from_header: false,
                classify: classify_smtp,
                message_id: |text| text.strip_prefix("Ok ").map(str::trim),
            };
            vendor::connect(
                vendor,
                VendorLogin::Password(access_key_id, secret),
                context,
            )
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Ses {
    base: Url,
    configuration_set: Option<String>,
}

impl Ses {
    fn url(&self, path: &str) -> Result<Url, Unsuitable> {
        self.base.join(path).map_err(|_| Unsuitable("invalid_url"))
    }
}

fn headers() -> HeaderMap {
    HeaderMap::from_iter([(CONTENT_TYPE, HeaderValue::from_static("application/json"))])
}

impl Api for Ses {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        let (Stored::Raw, EnvelopeSender::Mailbox(sender)) = (content, message.sender) else {
            return Err(Unsuitable("needs_raw_mime_and_a_sender"));
        };
        let recipients: Vec<&str> = message.recipients.iter().map(|r| r.as_str()).collect();
        let mut fields = Map::new();
        if let Some(set) = &self.configuration_set {
            fields.insert("ConfigurationSetName".to_owned(), set.as_str().into());
        }
        fields.insert(
            "Destination".to_owned(),
            json!({ "BccAddresses": recipients }),
        );
        // With raw content this is the envelope sender; `From` stays as the message has it:
        // https://docs.aws.amazon.com/ses/latest/dg/send-email-raw.html
        fields.insert("FromEmailAddress".to_owned(), sender.as_str().into());
        let mut before = Value::Object(fields).to_string();
        before.pop();
        before.push_str(",\"Content\":{\"Raw\":{\"Data\":\"");
        Ok(Draft {
            url: self.url("outbound-emails")?,
            headers: headers(),
            body: DraftBody::Around(before.into_bytes(), Encoding::Base64, b"\"}}}".to_vec()),
        })
    }

    fn verdict(&self, answer: &Answer, _: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        if answer.status == 200 {
            let id = body["MessageId"].as_str().filter(|id| !id.is_empty());
            return id.map_or(Verdict::Unclear, |id| Verdict::Accepted(id.to_owned()));
        }
        let Some(kind) = error_type(answer, &body) else {
            return answer.by_status();
        };
        let message = body["message"].as_str().or(body["Message"].as_str());
        let message = message.unwrap_or_default();
        let class = match kind {
            "TooManyRequestsException" | "ThrottlingException" => {
                if message.contains("Daily message quota") {
                    Class::Quota
                } else {
                    Class::Throttled
                }
            }
            "LimitExceededException" => Class::Quota,
            // The account may not send at all now; the message is not at fault.
            "AccountSuspendedException" | "SendingPausedException" => Class::Auth,
            "NotAuthorized"
            | "AccessDeniedException"
            | "UnrecognizedClientException"
            | "IncompleteSignature"
            | "InvalidSignatureException"
            | "ExpiredTokenException"
            | "OptInRequired" => Class::Auth,
            "MailFromDomainNotVerifiedException" | "RequestEntityTooLargeException" => {
                Class::Unsuitable
            }
            "MessageRejected" if message.contains("not verified") => Class::Unsuitable,
            "MessageRejected" => Class::Policy,
            // A configuration set that does not exist is not the fault of the message.
            "NotFoundException" => Class::Unsuitable,
            "BadRequestException" | "ValidationError" | "MalformedHttpRequestException" => {
                Class::Malformed
            }
            "RequestTimeoutException" | "InternalFailure" | "ServiceUnavailable" => {
                Class::Transient
            }
            _ => return answer.by_status(),
        };
        Verdict::Refused(Refusal::new(class, format!("{kind}: {message}")))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: self.url("account")?,
            headers: headers(),
            body: bytes::Bytes::new(),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        if answer.status != 200 {
            let message = body["message"].as_str().or(body["Message"].as_str());
            return Err(format!(
                "HTTP {} {}: {}",
                answer.status,
                error_type(answer, &body).unwrap_or("without a reason"),
                message.unwrap_or_default()
            ));
        }
        match body["SendingEnabled"].as_bool() {
            Some(true) => {}
            Some(false) => return Err("SES has paused sending for this account.".to_owned()),
            None => return Err("SES did not answer as documented.".to_owned()),
        }
        let quota = &body["SendQuota"];
        let number = |name: &str| quota[name].as_f64().unwrap_or_default();
        let mut detail = format!(
            "{} of {} recipients used in 24 hours, {} per second.",
            number("SentLast24Hours"),
            number("Max24HourSend"),
            number("MaxSendRate")
        );
        if body["ProductionAccessEnabled"] == Value::Bool(false) {
            detail.push_str(" The account is in the sandbox: it reaches verified recipients only.");
        }
        Ok(detail)
    }

    fn ask_usage(&self) -> Option<Result<HttpRequest, Unsuitable>> {
        Some(self.probe())
    }

    /// <https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendQuota.html>
    fn usage(&self, answer: &Answer) -> Result<Vec<Figure>, Unread> {
        let body = answer.json();
        if answer.status != 200 {
            let message = body["message"].as_str().or(body["Message"].as_str());
            return Err(answer.unread(message.unwrap_or_default()));
        }
        let number = |name: &str| body["SendQuota"][name].as_f64();
        let used = whole(number("SentLast24Hours")).ok_or(Unread::Unreadable)?;
        // -1 is no limit.
        let left = whole(number("Max24HourSend")).map(|most| most.saturating_sub(used));
        Ok(vec![Figure {
            span: Span::Rolling24Hours,
            counted: Counted::Emails,
            used: Some(used),
            left,
        }])
    }
}

/// In a header or in the body, sometimes with a namespace before it or a URL after it:
/// <https://smithy.io/2.0/aws/protocols/aws-restjson1-protocol.html>
fn error_type<'a>(answer: &'a Answer, body: &'a Value) -> Option<&'a str> {
    let named = answer.header("x-amzn-errortype");
    let named = named
        .or(body["__type"].as_str())
        .or(body["code"].as_str())?;
    let named = named.split(':').next()?;
    named.rsplit('#').next().filter(|name| !name.is_empty())
}

/// <https://docs.aws.amazon.com/ses/latest/dg/troubleshoot-smtp.html>
fn classify_smtp(reply: &Reply) -> Option<Class> {
    let text = &reply.text;
    match reply.code {
        421 if text.contains("Too many concurrent") => Some(Class::Throttled),
        454 if text.contains("Daily message quota") => Some(Class::Quota),
        454 if text.contains("Throttling") => Some(Class::Throttled),
        454 => Some(Class::Transient),
        552 => Some(Class::Unsuitable),
        554 if text.contains("Access denied") => Some(Class::Auth),
        554 if text.contains("not verified") => Some(Class::Unsuitable),
        _ => None,
    }
}

// Events ------------------------------------------------------------------------------------

/// <https://docs.aws.amazon.com/ses/latest/dg/event-publishing-retrieving-sns-contents.html>
fn receive(id: &str, message: &str) -> Events {
    let event: Value = serde_json::from_str(message).unwrap_or_default();
    // The first message of a new event destination is plain text.
    if !event.is_object() {
        return Ok(Vec::new());
    }
    read(id, &event).ok_or(WebhookRefusal::Malformed)
}

fn read(id: &str, event: &Value) -> Option<Vec<WebhookEvent>> {
    // Notifications of an identity, the older way, name the type differently.
    let name = event["eventType"]
        .as_str()
        .or(event["notificationType"].as_str());
    let mail = &event["mail"];
    let (kind, detail, recipients) = match name? {
        "Send" => (EventKind::Sent, mail, &mail["destination"]),
        "Delivery" => {
            let delivery = &event["delivery"];
            (EventKind::Delivered, delivery, &delivery["recipients"])
        }
        "Bounce" => {
            let bounce = &event["bounce"];
            let class = match bounce["bounceType"].as_str() {
                Some("Permanent") => BounceClass::Permanent,
                Some("Transient") => BounceClass::Transient,
                _ => BounceClass::Undetermined,
            };
            (
                EventKind::Bounced(class),
                bounce,
                &bounce["bouncedRecipients"],
            )
        }
        "Complaint" => {
            let complaint = &event["complaint"];
            (
                EventKind::Complained,
                complaint,
                &complaint["complainedRecipients"],
            )
        }
        "DeliveryDelay" => {
            let delay = &event["deliveryDelay"];
            (EventKind::Deferred, delay, &delay["delayedRecipients"])
        }
        "Reject" | "Rendering Failure" => (EventKind::Dropped, mail, &mail["destination"]),
        "Open" => (EventKind::Opened, &event["open"], &Value::Null),
        "Click" => (EventKind::Clicked, &event["click"], &Value::Null),
        "Subscription" => (EventKind::Unsubscribed, mail, &mail["destination"]),
        _ => return Some(Vec::new()),
    };
    let recipients = recipients.as_array().map(Vec::as_slice).unwrap_or_default();
    let recipients: Vec<&str> = recipients
        .iter()
        .filter_map(|r| r.as_str().or(r["emailAddress"].as_str()))
        .collect();
    let at = detail["timestamp"].as_str().and_then(time)?;
    Some(per_recipient(
        id,
        mail["messageId"].as_str(),
        &recipients,
        kind,
        at,
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;

    use super::*;
    use crate::{
        egress::Egress,
        providers::{
            WebhookCall,
            conformance::{
                HIDDEN, HttpKit, RAW, SmtpKit, Subject, TO, account_id, answer, registry, stored,
            },
        },
        testing::{Stored, World, headers as header_map},
    };

    const API: &str = "https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html";
    const COMMON: &str = "https://docs.aws.amazon.com/ses/latest/APIReference-V2/CommonErrors.html";
    const LIMITS: &str =
        "https://docs.aws.amazon.com/ses/latest/dg/manage-sending-quotas-errors.html";
    const SMTP: &str = "https://docs.aws.amazon.com/ses/latest/dg/troubleshoot-smtp.html";

    fn subject(transport: &str) -> Subject {
        Subject {
            kind: "ses",
            settings: json!({
                "transport": transport, "region": "us-east-1", "access_key_id": "AKIDEXAMPLE",
                "configuration_set": "events",
            }),
            secrets: &[("secret_access_key", "wJalrCanaryKEY")],
            host: if transport == "http" {
                "email.us-east-1.amazonaws.com"
            } else {
                "email-smtp.us-east-1.amazonaws.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v2/email/outbound-emails ",
            message: Stored::raw(RAW),
            accepted: (
                200,
                "",
                r#"{"MessageId":"EXAMPLE7c191be45-e9aedb9a-02f9-4d12-a87d-dd0099a07f8a-000000"}"#,
                "EXAMPLE7c191be45-e9aedb9a-02f9-4d12-a87d-dd0099a07f8a-000000",
            ),
            refusals: &[
                (
                    API,
                    429,
                    r#"{"__type":"TooManyRequestsException","message":"Too many requests have been made to the operation."}"#,
                    Outcome::Throttled,
                ),
                (
                    LIMITS,
                    400,
                    r#"{"__type":"ThrottlingException","message":"Maximum sending rate exceeded"}"#,
                    Outcome::Throttled,
                ),
                (
                    LIMITS,
                    400,
                    r#"{"__type":"ThrottlingException","message":"Maximum in-flight message depth exceeded"}"#,
                    Outcome::Throttled,
                ),
                (
                    LIMITS,
                    400,
                    r#"{"__type":"ThrottlingException","message":"Daily message quota exceeded"}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    LIMITS,
                    429,
                    r#"{"__type":"TooManyRequestsException","message":"Daily message quota exceeded"}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    API,
                    400,
                    r#"{"__type":"LimitExceededException","message":"There are too many instances of the specified resource type."}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    API,
                    400,
                    r#"{"__type":"AccountSuspendedException","message":"The message can't be sent because the account's ability to send email has been permanently restricted."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    API,
                    400,
                    r#"{"__type":"SendingPausedException","message":"The message can't be sent because the account's ability to send email is currently paused."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    API,
                    400,
                    r#"{"__type":"MailFromDomainNotVerifiedException","message":"The message can't be sent because the sending domain isn't verified."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    API,
                    400,
                    r#"{"__type":"MessageRejected","message":"The message can't be sent because it contains invalid content."}"#,
                    Outcome::PolicyDenied,
                ),
                (
                    SMTP,
                    400,
                    r#"{"__type":"MessageRejected","message":"Email address is not verified. The following identities failed the check in region US-EAST-1"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    API,
                    400,
                    r#"{"__type":"BadRequestException","message":"The input you provided is invalid."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    API,
                    404,
                    r#"{"__type":"NotFoundException","message":"The resource you attempted to access doesn't exist."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    COMMON,
                    403,
                    r#"{"__type":"AccessDeniedException","message":"You do not have sufficient access to perform this action."}"#,
                    Outcome::AuthFailure,
                ),
                (
                    COMMON,
                    403,
                    r#"{"__type":"ExpiredTokenException","message":"The security token included in the request is expired"}"#,
                    Outcome::AuthFailure,
                ),
                (
                    COMMON,
                    413,
                    r#"{"__type":"RequestEntityTooLargeException","message":"too large"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    COMMON,
                    500,
                    r#"{"__type":"InternalFailure","message":"The request processing has failed because of an unknown error."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    COMMON,
                    503,
                    r#"{"__type":"ServiceUnavailable","message":"The request has failed due to a temporary failure of the server."}"#,
                    Outcome::TransientRejection,
                ),
            ],
            refusal_saying: |text| {
                (
                    400,
                    json!({ "__type": "BadRequestException", "message": text }).to_string(),
                )
            },
            // https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_GetAccount.html
            probes: &[
                (
                    200,
                    r#"{"SendingEnabled":true,"ProductionAccessEnabled":false,"SendQuota":{"Max24HourSend":200.0,"MaxSendRate":1.0,"SentLast24Hours":5.0}}"#,
                    true,
                ),
                (200, r#"{"SendingEnabled":false,"SendQuota":{}}"#, false),
                (200, "{}", false),
                (
                    403,
                    r#"{"__type":"UnrecognizedClientException","message":"The security token included in the request is invalid."}"#,
                    false,
                ),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                let signed = "authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261225/\
                    us-east-1/ses/aws4_request, SignedHeaders=content-type;host;x-amz-date, ";
                assert!(head.contains(signed), "{head}");
                let body: Value = serde_json::from_str(body).unwrap();
                assert_eq!(body["ConfigurationSetName"], "events");
                assert_eq!(body["FromEmailAddress"], "bounce@example.com");
                let recipients = json!({ "BccAddresses": [TO[0], TO[1], HIDDEN] });
                assert_eq!(body["Destination"], recipients);
                let data = body["Content"]["Raw"]["Data"].as_str().unwrap();
                let data = base64::decode(data.as_bytes()).unwrap();
                let sent = String::from_utf8(data.to_vec()).unwrap();
                let stored = String::from_utf8(RAW.to_vec()).unwrap();
                assert_eq!(sent, stored.replace("Bcc: hidden@example.net\r\n", ""));
            },
        };
        kit.run().await;
    }

    #[tokio::test]
    async fn smtp_conforms() {
        let kit = SmtpKit {
            subject: subject("smtp"),
            // https://docs.aws.amazon.com/ses/latest/dg/send-email-smtp-client-command-line.html
            accepted: (
                "250 Ok 01000157c44f053b-61b59c11-9236-11e6-8f96-7be8aexample-000000",
                Some("01000157c44f053b-61b59c11-9236-11e6-8f96-7be8aexample-000000"),
            ),
            refusals: &[
                (
                    SMTP,
                    "GREETING",
                    "421 Too many concurrent SMTP connections",
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    "AUTH",
                    "454 Temporary authentication failure",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "AUTH",
                    "535 Authentication Credentials Invalid",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "MAIL",
                    "530 Authentication required",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "451 Temporary service failure",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "454 Throttling failure: Daily message quota exceeded",
                    Outcome::QuotaExhausted,
                ),
                (
                    SMTP,
                    "DOT",
                    "454 Throttling failure: Maximum sending rate exceeded",
                    Outcome::Throttled,
                ),
                (
                    SMTP,
                    "DOT",
                    "454 Temporary service failure",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "552 Message is too long.",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "554 Access denied: User arn:aws:iam::1:user/x is not authorized to perform ses:SendRawEmail",
                    Outcome::AuthFailure,
                ),
                (
                    SMTP,
                    "DOT",
                    "554 Message rejected: Email address is not verified.",
                    Outcome::TransientRejection,
                ),
                (
                    SMTP,
                    "DOT",
                    "554 Transaction failed",
                    Outcome::PermanentRejection,
                ),
            ],
            recipients_from_header: false,
            check: |commands, content| {
                let login = base64::encode(b"\0AKIDEXAMPLE\0wJalrCanaryKEY");
                assert!(
                    commands.contains(&format!("AUTH PLAIN {login}")),
                    "{commands:?}"
                );
                assert!(content.starts_with("X-SES-CONFIGURATION-SET: events\r\nFrom: "));
            },
        };
        kit.run().await;
    }

    #[test]
    fn the_error_type_is_found_in_every_documented_place() {
        let answer = |header: &str, body: &str| Answer {
            status: 400,
            headers: header_map(&[("x-amzn-errortype", header)][..usize::from(!header.is_empty())]),
            body: body.to_owned().into_bytes().into(),
        };
        for (header, body) in [
            ("ThrottlingException", ""),
            (
                "ThrottlingException:http://internal.amazon.com/coral/com.amazon.coral.validate/",
                "{}",
            ),
            ("", r#"{"__type":"com.amazonaws.ses#ThrottlingException"}"#),
            ("", r#"{"code":"ThrottlingException"}"#),
        ] {
            let answer = answer(header, body);
            let ses = Ses {
                base: Url::parse("https://email.us-east-1.amazonaws.com/").unwrap(),
                configuration_set: None,
            };
            let Verdict::Refused(refusal) = ses.verdict(&answer, &[]) else {
                panic!("{header} {body}");
            };
            assert_eq!(refusal.class, Class::Throttled, "{header} {body}");
        }
    }

    // Events ----------------------------------------------------------------------------------

    /// <https://docs.aws.amazon.com/ses/latest/dg/event-publishing-retrieving-sns-examples.html>
    #[test]
    fn the_documented_events_become_our_own() {
        let examples: Value =
            serde_json::from_str(include_str!("../../testdata/ses-events.json")).unwrap();
        let recipient = Some("recipient@example.com");
        for (name, kind, recipient) in [
            ("Send", EventKind::Sent, recipient),
            ("Delivery", EventKind::Delivered, recipient),
            (
                "Bounce",
                EventKind::Bounced(BounceClass::Permanent),
                recipient,
            ),
            ("Complaint", EventKind::Complained, recipient),
            ("DeliveryDelay", EventKind::Deferred, recipient),
            ("Reject", EventKind::Dropped, Some("sender@example.com")),
            ("Open", EventKind::Opened, None),
            ("Click", EventKind::Clicked, None),
            ("Subscription", EventKind::Unsubscribed, recipient),
        ] {
            let mut events = receive("id", &examples[name].to_string()).unwrap();
            assert_eq!(events.len(), 1, "{name}");
            let event = events.remove(0);
            assert_eq!(event.kind, kind, "{name}");
            assert_eq!(
                event.recipient,
                recipient.map(|r| r.parse().unwrap()),
                "{name}"
            );
            assert!(event.upstream_id.unwrap().starts_with("EXAMPLE"), "{name}");
        }
        let hello = "Successfully validated SNS topic for Amazon SES event publishing.";
        assert_eq!(receive("id", hello), Ok(Vec::new()));
        assert_eq!(receive("id", r#"{"eventType":"New"}"#), Ok(Vec::new()));
        let broken = r#"{"eventType":"Delivery","mail":{}}"#;
        assert_eq!(receive("id", broken), Err(WebhookRefusal::Malformed));
    }

    const TOPIC: &str = "arn:aws:sns:us-east-1:123456789012:events";
    /// Signed with OpenSSL, by the key of `sns-certificate.pem`.
    const CALLS: &str = include_str!("../../testdata/sns-calls.json");
    const CERTIFICATE: &str = include_str!("../../testdata/sns-certificate.pem");

    fn call(name: &str) -> Value {
        let calls: Value = serde_json::from_str(CALLS).unwrap();
        calls[name].clone()
    }

    async fn receive_one(
        egress: Egress,
        world: &World,
        topics: Value,
        body: &Value,
    ) -> Result<usize, WebhookRefusal> {
        let mut settings = subject("http").settings;
        settings["sns_topics"] = topics;
        let account = stored("ses", settings, &[]);
        let registry = registry(account, egress, std::slice::from_ref(&world.authority));
        let headers = header_map(&[]);
        let body = body.to_string();
        let call = || WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: None,
        };
        let first = registry.receive(account_id(), 1, call()).await?;
        // A repetition gives the same events and needs no second certificate.
        let second = registry.receive(account_id(), 1, call()).await?;
        assert_eq!(first, second);
        Ok(first.len())
    }

    #[tokio::test]
    async fn only_signed_calls_from_listed_topics_count() {
        let world = World::new(&[("sns.us-east-1.amazonaws.com", "8.8.8.8")]);
        let server = world
            .serve("8.8.8.8", |_| answer(200, "", CERTIFICATE))
            .await;
        let run = async |topics: &str, body: &Value| {
            receive_one(world.script.egress(), &world, json!(topics), body).await
        };
        let listed = format!("arn:aws:sns:eu-west-1:1:other, {TOPIC}");
        for name in ["sha256", "sha1", "with_subject"] {
            assert_eq!(run(&listed, &call(name)).await, Ok(1), "{name}");
        }
        assert_eq!(server.requests().len(), 3, "one certificate per registry");

        let refused = Err(WebhookRefusal::NotAuthentic);
        for (field, value) in [
            ("Message", "{}"),
            ("MessageId", "other"),
            ("Subject", "added"),
            ("Timestamp", "2026-12-25T11:59:01.000Z"),
            ("SignatureVersion", "1"),
            ("SignatureVersion", "3"),
            ("Signature", "AAAA"),
            ("Signature", "not base64"),
            ("Type", "Other"),
        ] {
            let mut changed = call("sha256");
            changed[field] = value.into();
            assert_eq!(run(TOPIC, &changed).await, refused, "{field} {value}");
        }
        assert_eq!(run(TOPIC, &call("old")).await, Err(WebhookRefusal::Stale));
        assert_eq!(
            run(TOPIC, &call("future")).await,
            Err(WebhookRefusal::Stale)
        );
        assert_eq!(run(TOPIC, &json!({})).await, Err(WebhookRefusal::Malformed));

        // Nothing is fetched for a topic that is not listed, or from anywhere else.
        let before = world.script.dialed().len();
        let other = "arn:aws:sns:us-east-1:123456789012:other";
        assert_eq!(run(other, &call("sha256")).await, refused);
        for url in [
            "http://sns.us-east-1.amazonaws.com/a.pem",
            "https://sns.us-east-1.amazonaws.com.evil.example/a.pem",
            "https://evil.example/sns.us-east-1.amazonaws.com/a.pem",
            "https://sns.us-east-1.amazonaws.com@evil.example/a.pem",
            "https://sns.us-east-1.amazonaws.com:8443/a.pem",
            "https://sns.eu-west-1.amazonaws.com/a.pem",
            "https://s3.us-east-1.amazonaws.com/a.pem",
            "https://sns.us-east-1.amazonaws.com/?x=a.pem",
            "https://sns.us-east-1.amazonaws.com/a.pem?x",
            "https://169.254.169.254/a.pem",
        ] {
            let mut changed = call("sha256");
            changed["SigningCertURL"] = url.into();
            assert_eq!(run(TOPIC, &changed).await, refused, "{url}");
        }
        assert_eq!(world.script.dialed().len(), before);
    }

    #[tokio::test]
    async fn a_subscription_is_confirmed_only_at_sns() {
        let world = World::new(&[("sns.us-east-1.amazonaws.com", "8.8.8.8")]);
        let server = world
            .serve("8.8.8.8", |_| answer(200, "", CERTIFICATE))
            .await;
        let run = async |topics: &str, body: &Value| {
            receive_one(world.script.egress(), &world, json!(topics), body).await
        };
        let confirmation = call("confirmation");
        let other = "arn:aws:sns:us-east-1:123456789012:other";
        assert_eq!(
            run(other, &confirmation).await,
            Err(WebhookRefusal::NotAuthentic)
        );
        assert!(server.requests().is_empty());
        assert_eq!(run(TOPIC, &confirmation).await, Ok(0));
        let requests = server.requests();
        let confirmed = |r: &&String| r.starts_with("GET /?Action=ConfirmSubscription&TopicArn=");
        assert_eq!(requests.iter().filter(confirmed).count(), 2);
        // Even with a valid signature.
        let evil = call("evil_confirmation");
        assert_eq!(run(TOPIC, &evil).await, Err(WebhookRefusal::NotAuthentic));
    }

    #[tokio::test]
    async fn a_certificate_that_cannot_be_fetched_is_asked_for_again() {
        let world = World::new(&[("sns.us-east-1.amazonaws.com", "8.8.8.8")]);
        let count = AtomicUsize::new(0);
        world
            .serve("8.8.8.8", move |_| {
                match count.fetch_add(1, Ordering::SeqCst) {
                    0 => answer(500, "", ""),
                    1 => answer(200, "", "<html>"),
                    _ => answer(200, "", CERTIFICATE),
                }
            })
            .await;
        let body = call("sha256");
        for expected in [
            Err(WebhookRefusal::Unavailable),
            Err(WebhookRefusal::Unavailable),
            Ok(1),
        ] {
            let result = receive_one(world.script.egress(), &world, json!(TOPIC), &body).await;
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn settings_cannot_leave_their_place() {
        let good = subject("smtp").settings;
        for (field, value) in [
            ("region", "us-east-1.evil.example/"),
            ("region", "us-east-1@evil"),
            ("access_key_id", "AKID/x"),
            ("configuration_set", "a\r\nBcc: x@y"),
            ("configuration_set", "a b"),
            ("sns_topics", "arn:aws:sqs:us-east-1:1:queue"),
            ("sns_topics", "arn:aws:sns:evil.example/:1:topic"),
        ] {
            let mut settings = good.clone();
            settings[field] = value.into();
            let account = stored("ses", settings, subject("smtp").secrets);
            let registry = registry(account.clone(), World::new(&[]).script.egress(), &[]);
            let context = registry.context((account_id(), 1), account.max_connections);
            let result = crate::providers::connect(&KIND, account, &context);
            assert_eq!(
                result.err().unwrap().field,
                format!("settings.{field}"),
                "{value}"
            );
        }
    }
}
