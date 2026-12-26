//! Mailgun: the MIME endpoint of the API, and SMTP. Read docs/research/providers-a.md section 4
//! for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - HTTP takes the recipients from its `to` fields. That SMTP delivers to the recipients of the
//!   envelope is documented. Whether a `Bcc` field is removed is UNVERIFIED, so we remove it.
//! - Whether `Message-ID` is kept is UNVERIFIED: the message goes as it is stored.
//! - What a used up allowance is answered is UNVERIFIED: it is read by the status alone.
//! - SMTP replies are not documented, so only their codes count: 5xx is permanent.
//! - Whether a domain sending key may read its domain is UNVERIFIED. A 403 to the connection test
//!   therefore passes it, and says that nothing more was confirmed.
//! - Allowances are counted per recipient or per message (UNVERIFIED): we count recipients.
//! - A webhook signature covers only its timestamp and token, **not the event**: whoever sees one
//!   call could change what it says. A token is therefore remembered with a digest of the body:
//!   the same call is accepted again and reports the same event IDs, so that a call that could not
//!   be stored is not lost, and the token with another body is refused. That memory is of one
//!   process and is empty after a restart. That Mailgun repeats a body byte for byte is
//!   UNVERIFIED; if it keeps the token and not the bytes, the repetition is refused.
//! - Mailgun tries again for 8 hours, except for `delivered`. Whether it signs anew each time is
//!   UNVERIFIED, so a call may be 9 hours old.

use std::{
    collections::BTreeMap,
    num::NonZeroU32,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use aws_lc_rs::digest;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, TransportKind},
    runtime::Manifest,
};
use mailculvert_domain::{
    quota::Figure, routing::Feature, submission::EmailAddress, time::Timestamp,
};
use mailculvert_smtp::client::Security;
use serde_json::Value;
use url::Url;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, Encoding, HttpTransport, Refusal, SignIn, Stored,
        Unsuitable, Verdict, epoch,
    },
    cautious, invalid,
    vendor::{self, Vendor, VendorLogin},
    webhook::{
        BounceClass, EventKind, Events, Webhook, WebhookCall, WebhookEvent, WebhookRefusal,
        is_hmac_sha256, per_recipient,
    },
};
use crate::http::{HeaderMap, HttpRequest, Method};

pub(super) const KIND: Kind = Kind {
    code: "mailgun",
    manifest,
    connect,
    webhook: Webhook::Signed(receive),
};

fn manifest(_: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(25_000_000),
        max_recipients: NonZeroU32::new(1000),
        ..cautious()
    };
    // Neither way lets the sender of the envelope be chosen.
    manifest.features.remove(&Feature::NullSender);
    Some(manifest)
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    const REGION: &str = "settings.region";
    let (api, smtp) = match fields.required_text("region", REGION)?.as_str() {
        "us" => ("api.mailgun.net", "smtp.mailgun.org"),
        "eu" => ("api.eu.mailgun.net", "smtp.eu.mailgun.org"),
        _ => return Err(invalid(REGION, "this is not one of the options")),
    };
    // Only `receive` needs it.
    fields.secret("webhook_secret");
    match transport {
        TransportKind::Http => {
            const DOMAIN: &str = "settings.domain";
            // A part of the path.
            let domain = fields.required_text("domain", DOMAIN)?;
            let is_name = |b: u8| b.is_ascii_alphanumeric() || b"-.".contains(&b);
            if !domain.bytes().all(is_name) || domain.starts_with('.') {
                return Err(invalid(DOMAIN, "this is not a domain name"));
            }
            let api_key = fields.required_secret("api_key", "secrets.api_key")?;
            fields.finish()?;
            let url = |path: &str| {
                let url = Url::parse(&format!("https://{api}{path}{domain}"));
                url.map_err(|_| invalid(DOMAIN, "this is not a domain name"))
            };
            let mut send = url("/v3/")?;
            send.set_path(&format!("{}/messages.mime", send.path()));
            Ok(Arc::new(HttpTransport {
                api: Mailgun {
                    send,
                    domain: url("/v4/domains/")?,
                },
                sign_in: SignIn::basic("api", &api_key),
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
                host: smtp.to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: false,
                classify: |_| None,
                message_id: |_| None,
            };
            vendor::connect(vendor, VendorLogin::Password(username, password), context)
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Mailgun {
    send: Url,
    domain: Url,
}

/// The send answers with angle brackets and webhooks without.
fn bare(id: &str) -> &str {
    id.trim_start_matches('<').trim_end_matches('>')
}

impl Api for Mailgun {
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        let Stored::Raw = content else {
            return Err(Unsuitable("needs_raw_mime"));
        };
        // Nobody who wrote the message knows the attempt, so it cannot contain the boundary.
        let boundary = format!("mailculvert-{}", message.attempt);
        let mut before = String::new();
        for recipient in message.recipients {
            before.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"to\"\r\n\r\n{}\r\n",
                recipient.as_str()
            ));
        }
        before.push_str(&format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"message\"; filename=\"message.mime\"\r\n\
             Content-Type: message/rfc822\r\n\r\n"
        ));
        let form = format!("multipart/form-data; boundary={boundary}");
        let form = HeaderValue::from_str(&form).map_err(|_| Unsuitable("boundary"))?;
        let after = format!("\r\n--{boundary}--\r\n");
        Ok(Draft {
            url: self.send.clone(),
            headers: HeaderMap::from_iter([(CONTENT_TYPE, form)]),
            body: DraftBody::Around(before.into_bytes(), Encoding::Plain, after.into_bytes()),
        })
    }

    /// <https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun.md>
    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        if answer.status == 200 {
            let id = body["id"].as_str().map(bare).filter(|id| !id.is_empty());
            return id.map_or(Verdict::Unclear, |id| Verdict::Accepted(id.to_owned()));
        }
        let message = body["message"].as_str();
        // A 401 is a text and not JSON.
        let text = message.map_or_else(
            || String::from_utf8_lossy(&answer.body).trim().to_owned(),
            str::to_owned,
        );
        let says = |words: &str| text.contains(words);
        let class = match (answer.status, message) {
            (400 | 403, _) if says("authorized recipients") || says("not allowed to send") => {
                Class::Unsuitable
            }
            (400, Some(_)) if says("'to' parameter is not a valid address") => {
                // The answer does not say which of several it is.
                if recipients.len() == 1 {
                    Class::Recipient
                } else {
                    Class::Unsuitable
                }
            }
            (400, Some(_)) => Class::Malformed,
            (401 | 403, _) => Class::Auth,
            // The domain or the region of the account is wrong.
            (404, Some(_)) => Class::Unsuitable,
            (420 | 429, _) => Class::Throttled,
            (500, Some(_)) => Class::Transient,
            _ => return answer.by_status(),
        };
        Verdict::Refused(Refusal::new(class, text))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Ok(HttpRequest {
            method: Method::GET,
            url: self.domain.clone(),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        })
    }

    fn probed(&self, answer: &Answer) -> Result<String, String> {
        let body = answer.json();
        match (answer.status, body["domain"]["state"].as_str()) {
            (200, Some("active")) => Ok(String::new()),
            (200, Some("unverified")) => Ok(
                "The domain is not verified: Mailgun limits it to 300 messages a day.".to_owned(),
            ),
            (200, Some("disabled")) => Err("Mailgun has disabled the domain.".to_owned()),
            (200, _) => Err("Mailgun did not answer as documented.".to_owned()),
            (403, _) => Ok(
                "Mailgun did not let this key read the domain, as for a key that may only send. \
                    Nothing more is confirmed."
                    .to_owned(),
            ),
            (status, _) => Err(format!(
                "HTTP {status}: {}",
                body["message"]
                    .as_str()
                    .map_or_else(|| String::from_utf8_lossy(&answer.body), Into::into)
            )),
        }
    }

    /// The reset is in milliseconds: docs/research/providers-a.md, section 4.
    fn figures(&self, answer: &Answer, _: Timestamp) -> Vec<Figure> {
        let until = epoch(answer.number("x-ratelimit-reset"), Duration::from_millis(1));
        let left = answer.calls_left("x-ratelimit-remaining", until);
        left.into_iter().collect()
    }
}

// Webhooks ----------------------------------------------------------------------------------

/// Longer than the 8 hours for which Mailgun tries again.
const WINDOW: Duration = Duration::from_secs(9 * 3600);
/// How far the clock of Mailgun may be ahead of ours.
const AHEAD: Duration = Duration::from_secs(5 * 60);

/// The time and the signature of every call that was accepted inside the window, oldest first.
///
/// shortcut: in the memory of one process, move it into the database when instances share the
/// webhooks or a replay after a restart matters.
static SEEN: Mutex<BTreeMap<(Timestamp, Vec<u8>), digest::Digest>> = Mutex::new(BTreeMap::new());

/// Whether this signature, and with it the token, is new or came with this body before.
fn is_same_call(sent: Timestamp, signature: Vec<u8>, body: &[u8], now: Timestamp) -> bool {
    let body = digest::digest(&digest::SHA256, body);
    let mut seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner);
    // What is older is refused as stale anyway.
    while let Some(oldest) = seen.first_entry()
        && now.since(oldest.key().0) > WINDOW
    {
        oldest.remove();
    }
    let known = seen.entry((sent, signature)).or_insert(body);
    known.as_ref() == body.as_ref()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| char::from(b).to_digit(16);
    let byte = |two: &[u8]| match two {
        [high, low] => u8::try_from(digit(*high)? * 16 + digit(*low)?).ok(),
        _ => None,
    };
    text.as_bytes().chunks(2).map(byte).collect()
}

/// <https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/securing-webhooks>
fn receive(call: &WebhookCall<'_>, secret: &str, now: Timestamp) -> Events {
    const REFUSED: WebhookRefusal = WebhookRefusal::NotAuthentic;
    let body: Value = serde_json::from_slice(call.body).map_err(|_| REFUSED)?;
    let signature = &body["signature"];
    let token = signature["token"].as_str().ok_or(REFUSED)?;
    // A text in the examples, a number in the table of fields.
    let sent = match &signature["timestamp"] {
        Value::String(sent) => sent.clone(),
        Value::Number(sent) => sent.to_string(),
        _ => return Err(REFUSED),
    };
    let signed = [sent.as_bytes(), token.as_bytes()];
    // A subaccount's calls are also signed with the key of the primary account.
    let tag = ["signature", "parent-signature"]
        .iter()
        .filter_map(|name| signature[*name].as_str().and_then(unhex))
        .find(|tag| is_hmac_sha256(secret.as_bytes(), &signed, tag))
        .ok_or(REFUSED)?;
    let sent: i64 = sent.parse().map_err(|_| WebhookRefusal::Malformed)?;
    let sent = Timestamp::from_micros(sent.saturating_mul(1_000_000));
    if now.since(sent) > WINDOW || sent.since(now) > AHEAD {
        return Err(WebhookRefusal::Stale);
    }
    let events = read(&body["event-data"]).ok_or(WebhookRefusal::Malformed)?;
    if !is_same_call(sent, tag, call.body, now) {
        return Err(REFUSED);
    }
    Ok(events)
}

fn read(event: &Value) -> Option<Vec<WebhookEvent>> {
    let kind = match event["event"].as_str()? {
        "accepted" => EventKind::Sent,
        "delivered" => EventKind::Delivered,
        "failed" if event["severity"].as_str() != Some("permanent") => EventKind::Deferred,
        "failed"
            if event["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with("suppress")) =>
        {
            EventKind::Dropped
        }
        "failed" => EventKind::Bounced(match event["delivery-status"]["bounce-type"].as_str() {
            Some("soft") => BounceClass::Transient,
            _ => BounceClass::Permanent,
        }),
        "rejected" => EventKind::Dropped,
        "complained" => EventKind::Complained,
        "unsubscribed" => EventKind::Unsubscribed,
        "opened" => EventKind::Opened,
        "clicked" => EventKind::Clicked,
        // `stored`, and whatever comes later.
        _ => return Some(Vec::new()),
    };
    // Seconds with a fraction.
    let seconds = event["timestamp"].as_f64()?;
    #[allow(
        clippy::cast_possible_truncation,
        reason = "a float saturates, and no time of Mailgun comes near the limits"
    )]
    let at = Timestamp::from_micros((seconds * 1e6) as i64);
    // Unique within a day only.
    let id = event["id"].as_str()?;
    let id = format!("{id}@{}", at.as_micros() / 86_400_000_000);
    let upstream_id = event["message"]["headers"]["message-id"].as_str();
    // `[REDACTED]` is no address, and the event is history then.
    let recipient = event["recipient"].as_str();
    Some(per_recipient(
        &id,
        upstream_id.map(bare),
        recipient.as_slice(),
        kind,
        at,
    ))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::hmac;
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;
    use serde_json::json;

    use super::*;
    use crate::{
        providers::conformance::{
            HIDDEN, HttpKit, NOW, SmtpKit, Subject, TO, account_id, registry, stored,
        },
        testing::{Script, Stored, addresses, headers},
    };

    const SPEC: &str =
        "https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun.md";
    const SANDBOX: &str =
        "https://documentation.mailgun.com/docs/mailgun/user-manual/domains/domains-sandbox";
    const OVERVIEW: &str =
        "https://documentation.mailgun.com/docs/mailgun/api-reference/api-overview";

    fn subject(transport: &str) -> Subject {
        let settings = if transport == "http" {
            json!({ "transport": "http", "region": "us", "domain": "mg.example.com" })
        } else {
            json!({ "transport": "smtp", "region": "eu", "username": "postmaster@mg.example.com" })
        };
        Subject {
            kind: "mailgun",
            settings,
            secrets: if transport == "http" {
                &[("api_key", "key-Canary123")]
            } else {
                &[("password", "canary-smtp-password")]
            },
            host: if transport == "http" {
                "api.mailgun.net"
            } else {
                "smtp.eu.mailgun.org"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v3/mg.example.com/messages.mime ",
            message: Stored::raw(crate::providers::conformance::RAW),
            accepted: (
                200,
                "",
                r#"{"id":"<20260203192638.000be97f99f8cea1@sample.mailgun.com>","message":"Queued. Thank you."}"#,
                "20260203192638.000be97f99f8cea1@sample.mailgun.com",
            ),
            refusals: &[
                (
                    SPEC,
                    400,
                    r#"{"message":"'to' parameter is not a valid address. please check documentation."}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SPEC,
                    400,
                    r#"{"message":"from parameter is missing."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SPEC,
                    400,
                    r#"{"message":"Need at least one of 'text', 'html', 'amp-html' or 'template' parameters specified."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SPEC,
                    400,
                    r#"{"message":"Only one parameters 'html' or 'template' is allowed."}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    SPEC,
                    400,
                    r#"{"message":"Send options (parameters starting with o:, h:, or v:) are limited to 16KB total"}"#,
                    Outcome::PermanentRejection,
                ),
                (SPEC, 401, "Forbidden", Outcome::AuthFailure),
                // The specification shows this body for other calls only.
                (
                    SPEC,
                    403,
                    r#"{"message":"Forbidden"}"#,
                    Outcome::AuthFailure,
                ),
                // The text of a `rejected` event, which the documentation shows.
                (
                    SANDBOX,
                    403,
                    r#"{"message":"Sandbox subdomains are for test purposes only. Please add your own domain or add the address to authorized recipients in Account Settings."}"#,
                    Outcome::TransientRejection,
                ),
                // The documentation shows no body for a domain that does not exist.
                (
                    OVERVIEW,
                    404,
                    r#"{"message":"Not Found"}"#,
                    Outcome::TransientRejection,
                ),
                (
                    SPEC,
                    429,
                    r#"{"message":"Domain example.com is not allowed to send: account-requests-per-sec limit exceeded, try again after 120 seconds"}"#,
                    Outcome::Throttled,
                ),
                (
                    SPEC,
                    500,
                    r#"{"message":"Internal Server Error"}"#,
                    Outcome::TransientRejection,
                ),
            ],
            refusal_saying: |text| (400, json!({ "message": text }).to_string()),
            // https://documentation.mailgun.com/_bundle/docs/mailgun/api-reference/send/mailgun.yaml
            probes: &[
                (
                    200,
                    r#"{"domain":{"name":"mg.example.com","state":"active"}}"#,
                    true,
                ),
                (
                    200,
                    r#"{"domain":{"name":"mg.example.com","state":"unverified"}}"#,
                    true,
                ),
                (
                    200,
                    r#"{"domain":{"name":"mg.example.com","state":"disabled"}}"#,
                    false,
                ),
                (403, r#"{"message":"Forbidden"}"#, true),
                (401, "Forbidden", false),
                (404, r#"{"message":"Domain not found"}"#, false),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                let login = base64::encode(b"api:key-Canary123");
                assert!(
                    head.contains(&format!("\r\nauthorization: Basic {login}")),
                    "{head}"
                );
                let (_, boundary) = head.split_once("boundary=").unwrap();
                let boundary = boundary.lines().next().unwrap();
                let to = |address| {
                    format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"to\"\r\n\r\n{address}\r\n"
                    )
                };
                let mime = std::str::from_utf8(crate::providers::conformance::RAW).unwrap();
                let mime = mime.replace("Bcc: hidden@example.net\r\n", "");
                let expected = format!(
                    "{}{}{}--{boundary}\r\nContent-Disposition: form-data; name=\"message\"; \
                     filename=\"message.mime\"\r\nContent-Type: message/rfc822\r\n\r\n{mime}\r\n\
                     --{boundary}--\r\n",
                    to(TO[0]),
                    to(TO[1]),
                    to(HIDDEN),
                );
                assert_eq!(body, expected);
            },
        };
        // Mailgun documents no answer for a used up allowance.
        kit.run_without_quota().await;
    }

    /// The documentation gives no replies, so only the classes of the codes count.
    #[tokio::test]
    async fn smtp_conforms() {
        const SMTP: &str =
            "https://documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/send-smtp";
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: ("250 Ok", None),
            refusals: &[
                (SMTP, "AUTH", "535 no", Outcome::AuthFailure),
                (SMTP, "DOT", "421 later", Outcome::TransientRejection),
                (SMTP, "DOT", "550 no", Outcome::PermanentRejection),
            ],
            recipients_from_header: false,
            check: |commands, _| {
                let login = b"\0postmaster@mg.example.com\0canary-smtp-password";
                let login = format!("AUTH PLAIN {}", base64::encode(login));
                assert!(commands.contains(&login), "{commands:?}");
            },
        };
        kit.run().await;
    }

    fn api() -> Mailgun {
        Mailgun {
            send: Url::parse("https://api.mailgun.net/v3/a/messages.mime").unwrap(),
            domain: Url::parse("https://api.mailgun.net/v4/domains/a").unwrap(),
        }
    }

    /// A 420 of the rate limit of recipients has no documented body, and one bad recipient is
    /// known only when there is one.
    #[test]
    fn some_refusals_depend_on_more_than_the_text() {
        let class = |status, body: &'static str, recipients: &[&str]| {
            let answer = Answer {
                status,
                headers: HeaderMap::new(),
                body: body.into(),
            };
            match api().verdict(&answer, &addresses(recipients)) {
                Verdict::Refused(refusal) => refusal.class,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(class(420, "", &TO), Class::Throttled);
        let invalid =
            r#"{"message":"'to' parameter is not a valid address. please check documentation."}"#;
        assert_eq!(class(400, invalid, &TO[..1]), Class::Recipient);
        assert_eq!(class(400, invalid, &TO), Class::Unsuitable);
        // A gateway lost the answer. No body is documented for these.
        for status in [502, 504] {
            let answer = Answer {
                status,
                headers: HeaderMap::new(),
                body: r#"{"message":"Bad Gateway"}"#.into(),
            };
            assert_eq!(api().verdict(&answer, &addresses(&TO)), Verdict::Unclear);
        }
    }

    // Webhooks --------------------------------------------------------------------------------

    const KEY: &str = "canary-signing-key";

    fn sign(sent: i64, token: &str) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, KEY.as_bytes());
        let tag = hmac::sign(&key, format!("{sent}{token}").as_bytes());
        tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn body(sent: i64, token: &str, signature: &str, event: &Value) -> String {
        json!({
            "signature": { "timestamp": sent.to_string(), "token": token, "signature": signature },
            "event-data": event,
        })
        .to_string()
    }

    fn call(body: &str) -> Events {
        let headers = headers(&[]);
        let call = WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: None,
        };
        receive(&call, KEY, NOW)
    }

    const NOW_SECONDS: i64 = 1_798_200_000;

    /// The delivered event of
    /// <https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhook-payloads>,
    /// shortened.
    fn delivered() -> Value {
        json!({
            "event": "delivered",
            "id": "MXcc2gEpS-eN8HfkOnmK2w",
            "timestamp": 1_770_146_431.658_528_3,
            "message": { "headers": {
                "message-id": "20260203192030.53383e583ab41f62@sample.mailgun.com"
            }},
            "recipient": "recipient@sample.mailgun.com",
            "delivery-status": { "attempt-no": 1, "code": 250, "message": "OK" },
        })
    }

    #[test]
    fn every_documented_event_is_normalized() {
        use BounceClass::{Permanent, Transient};
        for (number, (name, extra, expected)) in [
            ("accepted", json!({}), EventKind::Sent),
            ("delivered", json!({}), EventKind::Delivered),
            (
                "failed",
                json!({ "severity": "permanent", "reason": "bounce",
                    "delivery-status": { "bounce-type": "hard" } }),
                EventKind::Bounced(Permanent),
            ),
            (
                "failed",
                json!({ "severity": "permanent", "reason": "bounce",
                    "delivery-status": { "bounce-type": "soft" } }),
                EventKind::Bounced(Transient),
            ),
            (
                "failed",
                json!({ "severity": "permanent", "reason": "suppress-bounce" }),
                EventKind::Dropped,
            ),
            (
                "failed",
                json!({ "severity": "temporary", "reason": "generic" }),
                EventKind::Deferred,
            ),
            ("rejected", json!({}), EventKind::Dropped),
            ("complained", json!({}), EventKind::Complained),
            ("unsubscribed", json!({}), EventKind::Unsubscribed),
            ("opened", json!({}), EventKind::Opened),
            ("clicked", json!({}), EventKind::Clicked),
        ]
        .into_iter()
        .enumerate()
        {
            let mut event = delivered();
            event["event"] = name.into();
            for (key, value) in extra.as_object().unwrap() {
                event[key] = value.clone();
            }
            let token = format!("events-{number}");
            let body = body(NOW_SECONDS, &token, &sign(NOW_SECONDS, &token), &event);
            let events = call(&body).unwrap();
            let [event] = &events[..] else {
                panic!("{name}: {events:?}")
            };
            assert_eq!(event.kind, expected, "{name} {extra}");
            assert_eq!(event.id, "MXcc2gEpS-eN8HfkOnmK2w@20487");
            assert_eq!(event.at.as_micros() / 1_000_000, 1_770_146_431);
            assert_eq!(
                event.upstream_id.as_deref(),
                Some("20260203192030.53383e583ab41f62@sample.mailgun.com")
            );
            let recipient = "recipient@sample.mailgun.com".parse().unwrap();
            assert_eq!(event.recipient, Some(recipient));
        }
        let mut redacted = delivered();
        redacted["recipient"] = "[REDACTED]".into();
        assert_eq!(read(&redacted).unwrap()[0].recipient, None);
        let mut stored = delivered();
        stored["event"] = "stored".into();
        assert_eq!(read(&stored), Some(Vec::new()));
    }

    #[test]
    fn altered_stale_and_replayed_calls_are_refused() {
        use WebhookRefusal::{Malformed, NotAuthentic, Stale};
        let event = delivered();
        let signed = |sent: i64, token: &str| body(sent, token, &sign(sent, token), &event);
        let good = signed(NOW_SECONDS, "replay");
        let first = call(&good).unwrap();
        // Mailgun repeats a call whose events could not be stored.
        assert_eq!(call(&good), Ok(first.clone()));
        // Nothing covers the event: the token with another body stops a changed one.
        assert_eq!(
            call(&good.replace("recipient@", "attacker@")),
            Err(NotAuthentic),
        );
        assert_eq!(call(&good), Ok(first), "a refused call changes nothing");
        let signature = sign(NOW_SECONDS, "altered");
        for altered in [
            body(NOW_SECONDS, "altered!", &signature, &event),
            body(NOW_SECONDS - 1, "altered", &signature, &event),
            body(
                NOW_SECONDS,
                "altered",
                &signature.replace(&signature[..2], "zz"),
                &event,
            ),
            body(NOW_SECONDS, "altered", &signature[..62], &event),
            body(NOW_SECONDS, "altered", "", &event),
            json!({ "event-data": event }).to_string(),
            "<html>".to_owned(),
        ] {
            assert_eq!(call(&altered), Err(NotAuthentic), "{altered}");
        }
        assert_eq!(call(&signed(NOW_SECONDS - 9 * 3600 - 1, "old")), Err(Stale));
        assert!(call(&signed(NOW_SECONDS - 9 * 3600, "almost-old")).is_ok());
        assert_eq!(call(&signed(NOW_SECONDS + 301, "future")), Err(Stale));
        // A call that could not be read does not use up its token.
        let broken = body(NOW_SECONDS, "kept", &sign(NOW_SECONDS, "kept"), &json!({}));
        assert_eq!(call(&broken), Err(Malformed));
        assert!(call(&signed(NOW_SECONDS, "kept")).is_ok());
        // A subaccount: the key of the primary account is in `parent-signature`.
        let parent = signed(NOW_SECONDS, "parent").replace(
            "\"signature\":{",
            &format!(
                "\"signature\":{{\"parent-signature\":\"{}\",",
                sign(NOW_SECONDS, "parent")
            ),
        );
        let parent = parent.replace(
            &format!("\"signature\":\"{}\"", sign(NOW_SECONDS, "parent")),
            "\"signature\":\"00\"",
        );
        assert!(call(&parent).is_ok(), "{parent}");
    }

    #[tokio::test]
    async fn the_registry_passes_the_signing_key() {
        let settings = json!({ "transport": "http" });
        let account = stored("mailgun", settings, &[("webhook_secret", KEY)]);
        let registry = registry(account, Script::new().egress(), &[]);
        let token = "through-the-registry";
        let body = body(NOW_SECONDS, token, &sign(NOW_SECONDS, token), &delivered());
        let headers = headers(&[]);
        let call = WebhookCall {
            headers: &headers,
            body: body.as_bytes(),
            path_secret: None,
        };
        let events = registry.receive(account_id(), 1, call).await.unwrap();
        assert_eq!(events.len(), 1);
    }
}
