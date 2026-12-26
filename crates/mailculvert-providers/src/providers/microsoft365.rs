//! Microsoft 365: Graph `sendMail` and SMTP with OAuth, both with client credentials of the
//! worldwide cloud. Read docs/research/providers-a.md section 2 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - Microsoft reports no delivery events. A bounce arrives as mail in the sending mailbox.
//! - `sendMail` answers 202 without a message ID. A draft, sent in a second request, would have
//!   one, and nothing would ever use it, since there are no events. One request leaves less that
//!   can be unknown, needs only `Mail.Send`, and leaves no drafts behind.
//! - Graph takes 4 MB per request, which is 3 MB of MIME. A larger message would have to be
//!   rebuilt as JSON with uploaded attachments, which keeps neither its header nor its signature
//!   and needs `Mail.ReadWrite`. It is refused, and SMTP or another account may send it.
//! - The API takes the recipients from the header, and whether it removes a `Bcc` field is
//!   UNVERIFIED. It refuses a message with a recipient that `To` and `Cc` do not name. SMTP
//!   delivers to every accepted `RCPT TO` (RFC 5321), so hidden recipients go that way, without
//!   the `Bcc` field.
//! - A 502 or 504 does not say whether the message was taken, and there is no idempotency key: it
//!   is unknown, though the research lists 504 with the errors to repeat.
//! - Whether `Message-ID` is kept is UNVERIFIED: the message goes as it is stored.
//! - Basic sign-in for SMTP is being switched off, so there is only XOAUTH2.
//! - Which status Graph gives the named errors is UNVERIFIED, so they are read with any 4xx.
//! - A Conditional Access refusal, a throttled sender and a ban for spam end no message: they are
//!   about the tenant or the mailbox.
//! - The connection test proves the client secret, not the permissions or the mailbox.

use std::{num::NonZeroU32, sync::Arc};

use hyper::header::{CONTENT_TYPE, HeaderValue};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind},
    runtime::Manifest,
};
use mailculvert_domain::{
    routing::{Feature, HiddenRecipients},
    submission::EmailAddress,
};
use mailculvert_smtp::client::Security;
use url::Url;
use zeroize::Zeroizing;

use super::{
    Connected, Context, Fields, Kind,
    api::{
        Answer, Api, Class, Draft, DraftBody, Encoding, HttpTransport, Refusal, SignIn, Stored,
        Unsuitable, Verdict,
    },
    cautious, invalid,
    oauth::{Form, Grant},
    vendor::{self, Vendor, VendorLogin},
    webhook::Webhook,
};
use crate::http::{HeaderMap, HttpRequest};

pub(super) const KIND: Kind = Kind {
    code: "microsoft365",
    manifest,
    connect,
    webhook: Webhook::None,
};

/// Base64 makes 4 MB of it, the most that one Graph request may have.
const MAX_MIME: u64 = 3_000_000;

fn manifest(transport: TransportKind) -> Option<Manifest> {
    let mut manifest = Manifest {
        max_size: Some(match transport {
            TransportKind::Http => MAX_MIME,
            // The default of a mailbox; an administrator can change it.
            TransportKind::Smtp => 35_000_000,
        }),
        max_recipients: NonZeroU32::new(500),
        ..cautious()
    };
    if transport == TransportKind::Http {
        manifest.hidden = HiddenRecipients::Refused;
    }
    manifest.features.remove(&Feature::NullSender);
    Some(manifest)
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    const TENANT: &str = "settings.tenant";
    const USERNAME: &str = "settings.username";
    // The tenant and the mailbox become parts of URLs.
    let tenant = fields.required_text("tenant", TENANT)?;
    let is_tenant = |b: u8| b.is_ascii_alphanumeric() || b"-.".contains(&b);
    if !tenant.bytes().all(is_tenant) || tenant.starts_with('.') {
        return Err(invalid(TENANT, "this is not a tenant ID or domain"));
    }
    let client_id = fields.required_text("client_id", "settings.client_id")?;
    let client_secret = fields.required_secret("client_secret", "secrets.client_secret")?;
    let username = fields.required_text("username", USERNAME)?;
    if username.chars().any(char::is_control) || matches!(username.as_str(), "." | "..") {
        return Err(invalid(USERNAME, "this is not a mailbox address"));
    }
    fields.finish()?;
    let token_url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");
    let scope = match transport {
        TransportKind::Http => "https://graph.microsoft.com/.default",
        TransportKind::Smtp => "https://outlook.office365.com/.default",
    };
    let form: Form = vec![
        ("grant_type", "client_credentials".to_owned().into()),
        ("client_id", client_id.into()),
        ("client_secret", client_secret.clone()),
        ("scope", Zeroizing::new(scope.to_owned())),
    ];
    let grant = Grant::Direct(Box::new(move |_| form.clone()));
    let tokens = context.token_cache(&token_url, grant)?;
    match transport {
        TransportKind::Http => {
            const BAD: &str = "this is not a mailbox address";
            let mut url = Url::parse("https://graph.microsoft.com/v1.0/users")
                .map_err(|_| invalid(USERNAME, BAD))?;
            url.path_segments_mut()
                .map_err(|()| invalid(USERNAME, BAD))?
                .extend([username.as_str(), "sendMail"]);
            Ok(Arc::new(HttpTransport {
                api: Graph { send: url },
                sign_in: SignIn::OAuth(tokens),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets: vec![client_secret],
            }))
        }
        TransportKind::Smtp => {
            let vendor = Vendor {
                host: "smtp.office365.com".to_owned(),
                // Port 465 is not offered.
                port: 587,
                security: Security::StartTls,
                header: String::new(),
                recipients_from_header: false,
                classify: classify_smtp,
                message_id: |_| None,
            };
            vendor::connect(vendor, VendorLogin::OAuth(username, tokens), context)
        }
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Graph {
    send: Url,
}

impl Api for Graph {
    const RECIPIENTS_FROM_HEADER: bool = true;
    const SIGN_IN_IS_THE_PROOF: bool = true;

    /// <https://learn.microsoft.com/en-us/graph/outlook-send-mime-message>
    fn draft(
        &self,
        message: &OutboundMessage<'_>,
        content: Stored<'_>,
    ) -> Result<Draft, Unsuitable> {
        let Stored::Raw = content else {
            return Err(Unsuitable("needs_raw_mime"));
        };
        if message.body.plain_size() > MAX_MIME {
            return Err(Unsuitable("message_exceeds_graph_mime_limit_of_3_mb"));
        }
        let text = HeaderValue::from_static("text/plain");
        Ok(Draft {
            url: self.send.clone(),
            headers: HeaderMap::from_iter([(CONTENT_TYPE, text)]),
            body: DraftBody::Around(Vec::new(), Encoding::Base64, Vec::new()),
        })
    }

    /// <https://learn.microsoft.com/en-us/graph/errors>
    fn verdict(&self, answer: &Answer, recipients: &[EmailAddress]) -> Verdict {
        if answer.status == 202 {
            return if answer.body.is_empty() {
                // Accepted, and there is no ID.
                Verdict::Mixed(None, recipients.iter().map(|_| Ok(())).collect())
            } else {
                Verdict::Unclear
            };
        }
        let body = answer.json();
        let Some(code) = body["error"]["code"].as_str() else {
            return answer.by_status();
        };
        let class = match (answer.status, code) {
            // A gateway lost the answer, whatever it says.
            (502 | 504, _) => return Verdict::Unclear,
            (400..=499, "ErrorSendAsDenied" | "ErrorMessageSizeExceeded") => Class::Unsuitable,
            (400..=599, "ErrorQuotaExceeded" | "ErrorSubmissionQuotaExceeded") => Class::Quota,
            // The answer does not say which of several it is.
            (400..=499, "ErrorInvalidRecipients") if recipients.len() == 1 => Class::Recipient,
            (400..=499, "ErrorInvalidRecipients") => Class::Unsuitable,
            (400, _) => Class::Malformed,
            (401 | 403, _) => Class::Auth,
            (413, _) => Class::Unsuitable,
            (429, _) => Class::Throttled,
            (500 | 503, _) => Class::Transient,
            (507, _) => Class::Quota,
            _ => return answer.by_status(),
        };
        let message = body["error"]["message"].as_str().unwrap_or_default();
        Verdict::Refused(Refusal::new(class, format!("{code}: {message}")))
    }

    fn probe(&self) -> Result<HttpRequest, Unsuitable> {
        Err(Unsuitable("sign_in_only"))
    }

    fn probed(&self, _: &Answer) -> Result<String, String> {
        Ok(String::new())
    }
}

// SMTP --------------------------------------------------------------------------------------

/// Only what the code alone does not say.
/// <https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online>
fn classify_smtp(reply: &Reply) -> Option<Class> {
    match (reply.code, reply.enhanced.as_deref().unwrap_or_default()) {
        (550 | 554, "5.2.2" | "5.2.0") if reply.text.contains("QuotaExceeded") => {
            Some(Class::Quota)
        }
        (550 | 554, "5.2.2") if reply.text.contains("Submission quota") => Some(Class::Quota),
        (_, "5.1.90" | "5.7.232" | "5.7.233" | "5.7.236") => Some(Class::Quota),
        // The mailbox is throttled after repeated errors, not this message.
        (550, "5.2.251" | "5.2.252" | "5.2.253" | "5.2.254" | "5.2.255") => Some(Class::Throttled),
        // Also banned for spam.
        (_, "5.7.3" | "5.7.30" | "5.7.57" | "5.7.139" | "5.7.501" | "5.7.705" | "5.7.708") => {
            Some(Class::Auth)
        }
        (_, "5.7.60" | "5.1.8" | "5.3.4") => Some(Class::Unsuitable),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;
    use serde_json::json;

    use super::*;
    use crate::{
        providers::conformance::{HttpKit, SmtpKit, Subject, TO, account_id, registry, stored},
        testing::{Commit, Script, Stored, addresses},
    };

    const ERRORS: &str = "https://learn.microsoft.com/en-us/graph/errors";
    const MIME: &str = "https://learn.microsoft.com/en-us/graph/outlook-send-mime-message";
    /// Named for Exchange Web Services; Graph shows no body for them.
    const CODES: &str = "https://learn.microsoft.com/en-us/exchange/client-developer/web-service-reference/responsecode";
    const SMTP: &str = "https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online";
    /// Graph and SMTP take recipients from the header, so it names all of them.
    const NAMED: &[u8] = b"From: shop@example.com\r\nTo: b@example.net, hidden@example.net\r\n\
        Cc: c@example.net\r\nBcc: hidden@example.net\r\nSubject: canary-subject\r\n\r\n\
        canary-body\r\n";
    const USER: &str = "sender@contoso.com";

    fn subject(transport: &str) -> Subject {
        Subject {
            kind: "microsoft365",
            settings: json!({
                "transport": transport, "tenant": "contoso.onmicrosoft.com",
                "client_id": "535fb089-9ff3-47b6-9bfb-4f1264799865", "username": USER,
            }),
            secrets: &[("client_secret", "canary-client-secret")],
            host: if transport == "http" {
                "graph.microsoft.com"
            } else {
                "smtp.office365.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        let kit = HttpKit {
            subject: subject("http"),
            sends: "POST /v1.0/users/sender@contoso.com/sendMail ",
            message: Stored::raw(NAMED),
            // https://learn.microsoft.com/en-us/graph/api/user-sendmail: 202 and no body.
            accepted: (202, "", "", ""),
            // The documentation shows one example body, of another call. These have its shape.
            refusals: &[
                (
                    MIME,
                    400,
                    r#"{"error":{"code":"BadRequest","message":"Invalid base64 string for MIME content."}}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    401,
                    r#"{"error":{"code":"InvalidAuthenticationToken","message":"Unauthorized"}}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"error":{"code":"Forbidden","message":"insufficient_claims"}}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    413,
                    r#"{"error":{"code":"RequestEntityTooLarge","message":"Request Entity Too Large"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    429,
                    r#"{"error":{"code":"TooManyRequests","message":"Too Many Requests"}}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    500,
                    r#"{"error":{"code":"InternalServerError","message":"Internal Server Error"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    503,
                    r#"{"error":{"code":"ServiceUnavailable","message":"Service Unavailable"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    502,
                    r#"{"error":{"code":"BadGateway","message":"Bad Gateway"}}"#,
                    Outcome::Unknown,
                ),
                (
                    ERRORS,
                    504,
                    r#"{"error":{"code":"GatewayTimeout","message":"Gateway Timeout"}}"#,
                    Outcome::Unknown,
                ),
                (
                    ERRORS,
                    507,
                    r#"{"error":{"code":"InsufficientStorage","message":"Insufficient Storage"}}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    CODES,
                    403,
                    r#"{"error":{"code":"ErrorSendAsDenied","message":"denied"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    CODES,
                    400,
                    r#"{"error":{"code":"ErrorInvalidRecipients","message":"invalid"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    CODES,
                    400,
                    r#"{"error":{"code":"ErrorMessageSizeExceeded","message":"too large"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    CODES,
                    400,
                    r#"{"error":{"code":"ErrorQuotaExceeded","message":"quota"}}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    CODES,
                    400,
                    r#"{"error":{"code":"ErrorSubmissionQuotaExceeded","message":"quota"}}"#,
                    Outcome::QuotaExhausted,
                ),
            ],
            refusal_saying: |text| {
                let body = json!({ "error": { "code": "BadRequest", "message": text } });
                (400, body.to_string())
            },
            // The token endpoint: https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
            probes: &[
                (
                    200,
                    r#"{"token_type":"Bearer","expires_in":3599,"access_token":"t"}"#,
                    true,
                ),
                (401, r#"{"error":"invalid_client"}"#, false),
                (400, r#"{"error":"unauthorized_client"}"#, false),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nauthorization: Bearer kit-token"),
                    "{head}"
                );
                assert!(head.contains("\r\ncontent-type: text/plain"), "{head}");
                let sent = std::str::from_utf8(NAMED).unwrap();
                let sent = sent.replace("Bcc: hidden@example.net\r\n", "");
                assert_eq!(body, base64::encode(sent.as_bytes()));
            },
        };
        kit.run().await;
    }

    #[tokio::test]
    async fn smtp_conforms() {
        use Outcome::{
            AuthFailure as Auth, PermanentRejection as Gone, QuotaExhausted as Quota, Throttled,
            TransientRejection as Later,
        };
        let kit = SmtpKit {
            subject: subject("smtp"),
            accepted: ("250 2.0.0 OK", None),
            refusals: &[
                (SMTP, "AUTH", "535 5.7.3 Authentication unsuccessful", Auth),
                (
                    SMTP,
                    "AUTH",
                    "535 5.7.139 Authentication unsuccessful, federated STS service was unreachable.",
                    Auth,
                ),
                (
                    SMTP,
                    "AUTH",
                    "550 5.7.30 Basic authentication is not supported for Client Submission.",
                    Auth,
                ),
                (
                    SMTP,
                    "MAIL",
                    "530 5.7.57 Client not authenticated to send mail",
                    Auth,
                ),
                (
                    SMTP,
                    "MAIL",
                    "432 4.3.2 Concurrent connections limit exceeded.",
                    Throttled,
                ),
                (
                    SMTP,
                    "DOT",
                    "554 5.2.0 STOREDRV.Submission.Exception:SubmissionQuotaExceededException",
                    Quota,
                ),
                (
                    SMTP,
                    "DOT",
                    "554 5.2.2 mailbox full; STOREDRV.Submission.Exception:QuotaExceededException.MapiExceptionQuotaExceeded",
                    Quota,
                ),
                (SMTP, "DOT", "554 5.2.2 Submission quota exceeded", Quota),
                (
                    SMTP,
                    "DOT",
                    "550 5.1.90 Your message can't be sent because you've reached your daily limit for message recipients",
                    Quota,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.232 trial tenant external recipient rate limit",
                    Quota,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.233 tenant external recipient rate limit",
                    Quota,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.236 onmicrosoft.com domains daily limit",
                    Quota,
                ),
                (
                    SMTP,
                    "MAIL",
                    "550 5.2.251 Sender throttled due to continuous mailbox full errors.",
                    Throttled,
                ),
                (
                    SMTP,
                    "MAIL",
                    "550 5.2.252 Sender throttled due to continuous send as denied errors.",
                    Throttled,
                ),
                (
                    SMTP,
                    "MAIL",
                    "550 5.2.253 Sender throttled due to continuous invalid license errors.",
                    Throttled,
                ),
                (
                    SMTP,
                    "MAIL",
                    "550 5.2.254 Sender throttled due to continuous too many recipients errors.",
                    Throttled,
                ),
                (
                    SMTP,
                    "MAIL",
                    "550 5.2.255 Sender throttled due to continuous invalid recipients errors.",
                    Throttled,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.60 SMTP; Client does not have permissions to send as this sender.",
                    Later,
                ),
                (SMTP, "MAIL", "550 5.1.8 Bad outbound sender", Later),
                (SMTP, "DOT", "552 5.3.4 header size exceeds limit", Later),
                (
                    SMTP,
                    "DOT",
                    "451 4.7.500 Server busy. Please try again later.",
                    Later,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.501 Access denied, spam abuse detected",
                    Auth,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.705 Access denied, tenant has exceeded threshold",
                    Auth,
                ),
                (
                    SMTP,
                    "DOT",
                    "550 5.7.708 Access denied, traffic not accepted from this IP",
                    Auth,
                ),
                (SMTP, "RCPT", "550 5.1.1 recipient not found", Gone),
                (SMTP, "RCPT", "550 5.1.10 recipient not found", Gone),
            ],
            recipients_from_header: false,
            check: |commands, _| {
                let hidden = |c: &String| c.starts_with("RCPT") && c.contains("hidden@example.net");
                assert!(commands.iter().any(hidden), "{commands:?}");
                let login = format!("user={USER}\x01auth=Bearer kit-token\x01\x01");
                let login = format!("AUTH XOAUTH2 {}", base64::encode(login.as_bytes()));
                assert!(commands.contains(&login), "{commands:?}");
            },
        };
        kit.run_starttls().await;
    }

    #[test]
    fn a_single_bad_recipient_is_known_to_be_the_one() {
        let graph = Graph {
            send: Url::parse("https://graph.microsoft.com/v1.0/users/a/sendMail").unwrap(),
        };
        let answer = Answer {
            status: 400,
            headers: HeaderMap::new(),
            body: r#"{"error":{"code":"ErrorInvalidRecipients","message":"invalid"}}"#.into(),
        };
        let one = addresses(&TO[..1]);
        let Verdict::Refused(refusal) = graph.verdict(&answer, &one) else {
            panic!("not refused");
        };
        assert_eq!(refusal.class, Class::Recipient);
    }

    #[tokio::test]
    async fn more_than_graph_takes_is_refused_before_anything_is_connected() {
        let script = Script::new();
        let subject = subject("http");
        let account = stored(subject.kind, subject.settings, subject.secrets);
        let registry = registry(account, script.egress(), &[]);
        let transport = crate::providers::Providers::connect(&registry, account_id(), 1)
            .await
            .unwrap();
        let mut big = NAMED.to_vec();
        big.resize(3_000_001, b'x');
        let message = Stored::in_chunks(&big, 64 * 1024);
        let recipients = addresses(&[TO[0], TO[1], "hidden@example.net"]);
        let mut commit = Commit::new();
        let report = transport
            .send(message.message(&recipients), &mut commit)
            .await;
        assert_eq!(report.recipients[0].0, Outcome::TransientRejection);
        assert_eq!((commit.calls, script.dialed().len()), (0, 0));
    }
}
