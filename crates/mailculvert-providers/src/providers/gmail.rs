//! Gmail and Google Workspace. Read docs/research/providers-a.md section 1 for the sources.
//!
//! What the vendor changes, and what is not certain:
//! - Google reports no delivery events: there are no delivery, bounce or complaint webhooks. A
//!   bounce arrives as mail in the sending mailbox, which this gateway does not read.
//! - A 200 of the API does not mean sent: for some minutes after the daily limit it still says so.
//! - The limits of a day depend on the plan and nothing reads them. Set limits on the account.
//! - The API takes the recipients from the header, and whether it removes a `Bcc` field is
//!   UNVERIFIED. It refuses a message with a recipient that `To` and `Cc` do not name. SMTP, also
//!   through the relay, delivers to every accepted `RCPT TO` (RFC 5321), so hidden recipients go
//!   that way, without the `Bcc` field.
//! - A 502 or 504 does not say whether the message was taken, and there is no idempotency key: it
//!   is unknown, though the guide lists both with the errors to repeat.
//! - What happens to a `From` that is not a verified alias, and to `Message-ID`, is UNVERIFIED:
//!   the message goes as it is stored.
//! - Raw MIME goes to the upload URL, whose limit of 35 MiB is documented. The limit of the JSON
//!   form is not. The limit of `smtp.gmail.com` holds for the relay too, though it takes more.
//! - A null sender is not offered: the API has no envelope, and only the relay documents one.
//! - `gmail.send` allows no read, so the connection test of the API is a token request.
//! - The rate limit text of the API is read for `Mail sending`, the documented words of the daily
//!   limit. Its retry time has no documented form and is not read.
//! - `domainPolicy` means the administrators switched the app off: the account, not the content.
//!   Likewise an SMTP reply about the account or its setup is read as that, and no message ends
//!   with it: relay denied or not set up (`550 5.7.0`, `5.7.1`), too large (`552 5.3.4`), and
//!   too many recipients for this sender (`550 5.5.3`).

use std::{num::NonZeroU32, sync::Arc};

use hyper::header::{CONTENT_TYPE, HeaderValue};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mailculvert_app::{
    ports::{OutboundMessage, Reply, TransportKind},
    runtime::Manifest,
};
use mailculvert_domain::{
    routing::{Feature, HiddenRecipients},
    submission::EmailAddress,
    time::Timestamp,
};
use mailculvert_smtp::client::Security;
use serde::Deserialize;
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use super::{
    Connected, Context, Fields, InvalidSettings, Kind,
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
    code: "gmail",
    manifest,
    connect,
    webhook: Webhook::None,
};

const UPLOAD: &str = "https://gmail.googleapis.com/upload/gmail/v1/users/";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const SEND_SCOPE: &str = "https://www.googleapis.com/auth/gmail.send";
const SMTP_SCOPE: &str = "https://mail.google.com/";

fn manifest(transport: TransportKind) -> Option<Manifest> {
    // Google counts every recipient.
    let mut manifest = cautious();
    manifest.features.remove(&Feature::NullSender);
    let (size, recipients) = match transport {
        TransportKind::Http => {
            manifest.hidden = HiddenRecipients::Refused;
            (36_700_160, 500)
        }
        TransportKind::Smtp => (35_882_577, 100),
    };
    manifest.max_size = Some(size);
    manifest.max_recipients = NonZeroU32::new(recipients);
    Some(manifest)
}

enum Credentials {
    Token(Grant),
    Password(Zeroizing<String>),
}

fn connect(transport: TransportKind, mut fields: Fields, context: &Context) -> Connected {
    const USERNAME: &str = "settings.username";
    const SIGN_IN: &str = "settings.sign_in";
    const SERVER: &str = "settings.server";
    let username = fields.required_text("username", USERNAME)?;
    // It goes into the path of the API and into the SMTP sign-in, where \x01 separates.
    if username.chars().any(char::is_control) || matches!(username.as_str(), "." | "..") {
        return Err(invalid(USERNAME, "this is not an address"));
    }
    let scope = match transport {
        TransportKind::Http => SEND_SCOPE,
        TransportKind::Smtp => SMTP_SCOPE,
    };
    let mut secrets = Vec::new();
    let credentials = match fields.required_text("sign_in", SIGN_IN)?.as_str() {
        "oauth" => {
            let client_id = fields.required_text("client_id", "settings.client_id")?;
            let client_secret = fields.required_secret("client_secret", "secrets.client_secret")?;
            let refresh_token = fields.required_secret("refresh_token", "secrets.refresh_token")?;
            secrets.extend([client_secret.clone(), refresh_token.clone()]);
            let form: Form = vec![
                ("client_id", client_id.into()),
                ("client_secret", client_secret),
            ];
            Credentials::Token(Grant::Refresh(refresh_token, form))
        }
        "service_account" => {
            let file =
                fields.required_secret("service_account_key", "secrets.service_account_key")?;
            let account = ServiceAccount::read(&file, username.clone(), scope)?;
            secrets.push(file);
            secrets.push(account.private_key.clone());
            Credentials::Token(account.grant())
        }
        "app_password" if transport == TransportKind::Smtp => {
            let password = fields.required_secret("app_password", "secrets.app_password")?;
            Credentials::Password(password)
        }
        "app_password" => return Err(invalid(SIGN_IN, "an app password works with SMTP only")),
        _ => return Err(invalid(SIGN_IN, "this is not one of the options")),
    };
    match transport {
        TransportKind::Http => {
            let Credentials::Token(grant) = credentials else {
                return Err(invalid(SIGN_IN, "the API needs OAuth"));
            };
            fields.finish()?;
            let mut url = Url::parse(UPLOAD).map_err(|_| invalid(USERNAME, "not an address"))?;
            url.path_segments_mut()
                .map_err(|()| invalid(USERNAME, "not an address"))?
                .pop_if_empty()
                .extend([username.as_str(), "messages", "send"]);
            url.set_query(Some("uploadType=media"));
            Ok(Arc::new(HttpTransport {
                api: Gmail { send: url },
                sign_in: SignIn::OAuth(context.token_cache(TOKEN, grant)?),
                client: context.http_client()?,
                clock: Arc::clone(&context.clock),
                secrets,
            }))
        }
        TransportKind::Smtp => {
            let host = match fields.text("server", SERVER)?.as_deref() {
                None | Some("smtp.gmail.com") => "smtp.gmail.com",
                Some("smtp-relay.gmail.com") => "smtp-relay.gmail.com",
                Some(_) => return Err(invalid(SERVER, "this is not one of the options")),
            };
            fields.finish()?;
            let vendor = Vendor {
                host: host.to_owned(),
                port: 465,
                security: Security::ImplicitTls,
                header: String::new(),
                recipients_from_header: false,
                classify: classify_smtp,
                message_id: |_| None,
            };
            let login = match credentials {
                Credentials::Password(password) => VendorLogin::Password(username, password),
                Credentials::Token(grant) => {
                    VendorLogin::OAuth(username, context.token_cache(TOKEN, grant)?)
                }
            };
            vendor::connect(vendor, login, context)
        }
    }
}

// Service accounts --------------------------------------------------------------------------

/// The fields of the JSON key file that are needed.
#[derive(Deserialize)]
struct KeyFile {
    client_email: String,
    private_key: String,
}

struct ServiceAccount {
    email: String,
    private_key: Zeroizing<String>,
    key: EncodingKey,
    /// The user that the service account acts as, with domain-wide delegation.
    subject: String,
    scope: &'static str,
}

impl ServiceAccount {
    fn read(file: &str, subject: String, scope: &'static str) -> Result<Self, InvalidSettings> {
        const BAD: InvalidSettings = invalid(
            "secrets.service_account_key",
            "this is not the JSON key file of a service account",
        );
        let file: KeyFile = serde_json::from_str(file).map_err(|_| BAD)?;
        let private_key = Zeroizing::new(file.private_key);
        let account = Self {
            email: file.client_email,
            key: EncodingKey::from_rsa_pem(private_key.as_bytes()).map_err(|_| BAD)?,
            private_key,
            subject,
            scope,
        };
        // A key that cannot sign must not be found out with the first message.
        account.assertion(Timestamp::from_micros(0)).ok_or(BAD)?;
        Ok(account)
    }

    /// <https://developers.google.com/identity/protocols/oauth2/service-account>
    fn assertion(&self, now: Timestamp) -> Option<String> {
        let issued = now.as_micros() / 1_000_000;
        let claims = json!({
            "iss": self.email,
            "sub": self.subject,
            "scope": self.scope,
            "aud": TOKEN,
            "iat": issued,
            "exp": issued + 3600,
        });
        jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &self.key).ok()
    }

    fn grant(self) -> Grant {
        Grant::Direct(Box::new(move |now| {
            let jwt_bearer = "urn:ietf:params:oauth:grant-type:jwt-bearer".to_owned();
            // It signed once already. Without an assertion the token is refused.
            let assertion = self.assertion(now).unwrap_or_default();
            vec![
                ("grant_type", jwt_bearer.into()),
                ("assertion", assertion.into()),
            ]
        }))
    }
}

// HTTP --------------------------------------------------------------------------------------

struct Gmail {
    send: Url,
}

impl Api for Gmail {
    const RECIPIENTS_FROM_HEADER: bool = true;
    const SIGN_IN_IS_THE_PROOF: bool = true;

    fn draft(&self, _: &OutboundMessage<'_>, content: Stored<'_>) -> Result<Draft, Unsuitable> {
        let Stored::Raw = content else {
            return Err(Unsuitable("needs_raw_mime"));
        };
        let message = HeaderValue::from_static("message/rfc822");
        Ok(Draft {
            url: self.send.clone(),
            headers: HeaderMap::from_iter([(CONTENT_TYPE, message)]),
            body: DraftBody::Around(Vec::new(), Encoding::Plain, Vec::new()),
        })
    }

    /// <https://developers.google.com/workspace/gmail/api/guides/handle-errors>
    fn verdict(&self, answer: &Answer, _: &[EmailAddress]) -> Verdict {
        let body = answer.json();
        if answer.status == 200 {
            let id = body["id"].as_str().filter(|id| !id.is_empty());
            return id.map_or(Verdict::Unclear, |id| Verdict::Accepted(id.to_owned()));
        }
        let error = &body["error"];
        let reason = error["errors"][0]["reason"].as_str().unwrap_or_default();
        let message = error["message"].as_str().unwrap_or_default();
        let class = match (answer.status, reason) {
            (400, "badRequest") => Class::Malformed,
            (401, "authError") | (403, "domainPolicy") => Class::Auth,
            (403, "rateLimitExceeded" | "userRateLimitExceeded") => Class::Throttled,
            (403, "dailyLimitExceeded") => Class::Quota,
            (429, _) if message.contains("Mail sending") => Class::Quota,
            (429, _) if !message.is_empty() => Class::Throttled,
            (500 | 503, "backendError") => Class::Transient,
            _ => return answer.by_status(),
        };
        Verdict::Refused(Refusal::new(class, format!("{reason}: {message}")))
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
/// <https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes>
fn classify_smtp(reply: &Reply) -> Option<Class> {
    let text = reply.text.as_str();
    let says = |words: &[&str]| words.iter().any(|word| text.contains(word));
    match (reply.code, reply.enhanced.as_deref().unwrap_or_default()) {
        (450, "4.2.1") | (454, "4.7.0") => Some(Class::Throttled),
        (550, "5.7.1") if says(&["Daily SMTP relay", "has been rate limited"]) => {
            Some(Class::Quota)
        }
        // The relay or the sending address is not set up for this.
        (550, "5.7.1") if says(&["relay", "IP you're using", "IPv6"]) => Some(Class::Unsuitable),
        (550, "5.7.1") => Some(Class::Policy),
        (550, "5.7.0") if says(&["suspended"]) => Some(Class::Auth),
        (550, "5.7.0") => Some(Class::Unsuitable),
        // The sender's own domain does not pass SPF, DKIM or DMARC.
        (550, "5.7.24" | "5.7.25" | "5.7.26" | "5.7.27" | "5.7.28" | "5.7.29") => {
            Some(Class::Unsuitable)
        }
        (550, "5.7.30" | "5.7.40" | "5.5.3") | (553, "5.1.7") | (552, "5.3.4") => {
            Some(Class::Unsuitable)
        }
        (552, "5.7.0") => Some(Class::Policy),
        // The conversation went wrong, not the message.
        (501..=504 | 523 | 555, _) => Some(Class::Unsuitable),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Mutex as StdMutex,
        atomic::{AtomicUsize, Ordering},
    };

    use aws_lc_rs::{
        encoding::{AsDer, Pkcs8V1Der},
        rsa::{KeyPair, KeySize},
        signature::{KeyPair as _, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey},
    };
    use mailculvert_app::ports::{TestStatus, Transport};
    use mailculvert_domain::state::RecipientOutcome as Outcome;
    use mailculvert_smtp::base64;
    use mailculvert_testkit::TestClock;
    use serde_json::Value;

    use super::*;
    use crate::{
        egress::Egress,
        providers::{
            ProviderRegistry, Providers,
            conformance::{
                HIDDEN, HttpKit, NOW, One, SmtpKit, Subject, TO, account_id, answer, registry,
                stored,
            },
        },
        testing::{Commit, Do, Script, Server, Stored, World, addresses},
    };

    const ERRORS: &str = "https://developers.google.com/workspace/gmail/api/guides/handle-errors";
    const SMTP: &str = "https://knowledge.workspace.google.com/admin/support/troubleshooting/gmail-smtp-errors-and-codes";
    /// The API and SMTP take recipients from the header, so it names all of them.
    const NAMED: &[u8] = b"From: shop@example.com\r\nTo: b@example.net, hidden@example.net\r\n\
        Cc: c@example.net\r\nBcc: hidden@example.net\r\nSubject: canary-subject\r\n\r\n\
        canary-body\r\n";
    const USER: &str = "sender@example.com";
    const OAUTH: &[(&str, &str)] = &[
        ("client_secret", "canary-client-secret"),
        ("refresh_token", "canary-refresh-token"),
    ];

    fn subject(transport: &str, sign_in: &str) -> Subject {
        let mut settings = json!({ "transport": transport, "username": USER, "sign_in": sign_in });
        if sign_in == "oauth" {
            settings["client_id"] = "id.apps.googleusercontent.com".into();
        }
        Subject {
            kind: "gmail",
            settings,
            secrets: if sign_in == "oauth" {
                OAUTH
            } else {
                &[("app_password", "canary-app-password")]
            },
            host: if transport == "http" {
                "gmail.googleapis.com"
            } else {
                "smtp.gmail.com"
            },
        }
    }

    #[tokio::test]
    async fn the_api_conforms() {
        let kit = HttpKit {
            subject: subject("http", "oauth"),
            sends: "POST /upload/gmail/v1/users/sender@example.com/messages/send?uploadType=media ",
            message: Stored::raw(NAMED),
            // https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages
            // shows the fields of a `Message` and no example body.
            accepted: (
                200,
                "",
                r#"{"id":"18f0c7a1b2c3d4e5","threadId":"18f0c7a1b2c3d4e5","labelIds":["SENT"]}"#,
                "18f0c7a1b2c3d4e5",
            ),
            refusals: &[
                // The samples of the guide, without their trailing commas.
                (
                    ERRORS,
                    400,
                    r#"{"error":{"code":400,"errors":[{"domain":"global","location":"orderBy","locationType":"parameter","message":"Sorting is not supported for queries with fullText terms. Results are always in descending relevance order.","reason":"badRequest"}],"message":"Sorting is not supported for queries with fullText terms. Results are always in descending relevance order."}}"#,
                    Outcome::PermanentRejection,
                ),
                (
                    ERRORS,
                    401,
                    r#"{"error":{"errors":[{"domain":"global","reason":"authError","message":"Invalid Credentials","locationType":"header","location":"Authorization"}],"code":401,"message":"Invalid Credentials"}}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"error":{"errors":[{"domain":"usageLimits","reason":"dailyLimitExceeded","message":"Daily Limit Exceeded"}],"code":403,"message":"Daily Limit Exceeded"}}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"error":{"errors":[{"domain":"global","reason":"domainPolicy","message":"The domain administrators have disabled Gmail apps."}],"code":403,"message":"The domain administrators have disabled Gmail apps."}}"#,
                    Outcome::AuthFailure,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"error":{"errors":[{"domain":"usageLimits","message":"Rate Limit Exceeded","reason":"rateLimitExceeded"}],"code":403,"message":"Rate Limit Exceeded"}}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    403,
                    r#"{"error":{"errors":[{"domain":"usageLimits","reason":"userRateLimitExceeded","message":"User Rate Limit Exceeded"}],"code":403,"message":"User Rate Limit Exceeded"}}"#,
                    Outcome::Throttled,
                ),
                // For 429 the guide gives the message and no body.
                (
                    ERRORS,
                    429,
                    r#"{"error":{"code":429,"message":"User-rate limit exceeded (Mail sending)"}}"#,
                    Outcome::QuotaExhausted,
                ),
                (
                    ERRORS,
                    429,
                    r#"{"error":{"code":429,"message":"User-rate limit exceeded"}}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    429,
                    r#"{"error":{"code":429,"message":"Too many concurrent requests for user"}}"#,
                    Outcome::Throttled,
                ),
                (
                    ERRORS,
                    500,
                    r#"{"error":{"errors":[{"domain":"global","reason":"backendError","message":"Backend Error"}],"code":500,"message":"Backend Error"}}"#,
                    Outcome::TransientRejection,
                ),
                // The guide shows a body for 500 only; 502, 503 and 504 share its reason.
                (
                    ERRORS,
                    502,
                    r#"{"error":{"errors":[{"reason":"backendError"}],"code":502,"message":"Bad gateway"}}"#,
                    Outcome::Unknown,
                ),
                (
                    ERRORS,
                    503,
                    r#"{"error":{"errors":[{"reason":"backendError"}],"code":503,"message":"Service unavailable"}}"#,
                    Outcome::TransientRejection,
                ),
                (
                    ERRORS,
                    504,
                    r#"{"error":{"errors":[{"reason":"backendError"}],"code":504,"message":"Gateway timeout"}}"#,
                    Outcome::Unknown,
                ),
            ],
            refusal_saying: |text| {
                let body = json!({ "error": {
                    "errors": [{ "reason": "badRequest" }], "message": text,
                }});
                (400, body.to_string())
            },
            // The token endpoint: https://developers.google.com/identity/protocols/oauth2/web-server
            probes: &[
                (
                    200,
                    r#"{"access_token":"t","expires_in":3920,"token_type":"Bearer"}"#,
                    true,
                ),
                (400, r#"{"error":"invalid_grant"}"#, false),
                (401, r#"{"error":"invalid_client"}"#, false),
                (500, "<html>", false),
            ],
            check: |request| {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                assert!(
                    head.contains("\r\nauthorization: Bearer kit-token"),
                    "{head}"
                );
                assert!(head.contains("\r\ncontent-type: message/rfc822"), "{head}");
                let sent = std::str::from_utf8(NAMED).unwrap();
                assert_eq!(body, sent.replace("Bcc: hidden@example.net\r\n", ""));
            },
        };
        kit.run().await;
    }

    /// Every reply of the list of Google that concerns a sender.
    const REPLIES: &[(&str, &str, &str, Outcome)] = &[
        (
            SMTP,
            "AUTH",
            "535-5.7.8 no\r\n535 5.7.80 Username and Password not accepted.",
            Outcome::AuthFailure,
        ),
        (
            SMTP,
            "AUTH",
            "534 5.7.90 Application-specific password required.",
            Outcome::AuthFailure,
        ),
        (
            SMTP,
            "AUTH",
            "534 5.7.14 Please log in through your web browser and then try again.",
            Outcome::AuthFailure,
        ),
        (
            SMTP,
            "MAIL",
            "530 5.7.0 Authentication required.",
            Outcome::AuthFailure,
        ),
        (
            SMTP,
            "AUTH",
            "454 4.7.0 Too many sign-in attempts, try again later.",
            Outcome::Throttled,
        ),
        (
            SMTP,
            "AUTH",
            "454 4.7.0 Cannot sign in due to a temporary system problem. Try again later.",
            Outcome::Throttled,
        ),
        (
            SMTP,
            "DOT",
            "450 4.2.1 The user you are trying to contact is receiving email too quickly.",
            Outcome::Throttled,
        ),
        (
            SMTP,
            "DOT",
            "450 4.2.1 Peak SMTP relay limit exceeded for this customer.",
            Outcome::Throttled,
        ),
        (
            SMTP,
            "DOT",
            "421 4.7.28 Gmail has detected an unusual rate of email.",
            Outcome::Throttled,
        ),
        (
            SMTP,
            "DOT",
            "421 4.4.5 Server busy, try again later.",
            Outcome::Throttled,
        ),
        (
            SMTP,
            "DOT",
            "451 4.3.0 Email server has temporarily rejected this message.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "421 4.3.0 Temporary System Problem. Try again later.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "421 4.7.0 Connection expired, try reconnecting.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "RCPT",
            "452 4.5.3 Your message has too many recipients.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.4.5 Daily user sending limit exceeded.",
            Outcome::QuotaExhausted,
        ),
        (
            SMTP,
            "DOT",
            "550 5.4.5 Daily SMTP relay limit exceeded for user.",
            Outcome::QuotaExhausted,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 Daily SMTP relay sending limit exceeded for this customer.",
            Outcome::QuotaExhausted,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 This email has been rate limited.",
            Outcome::QuotaExhausted,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 This message is likely unsolicited email.",
            Outcome::PolicyDenied,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 The user or domain that you are sending to (or from) has a policy that prohibits the email that you sent.",
            Outcome::PolicyDenied,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 Messages with multiple addresses in the From: header are not accepted.",
            Outcome::PolicyDenied,
        ),
        (
            SMTP,
            "MAIL",
            "550 5.7.1 Invalid credentials for relay 192.0.2.1.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 The IP you're using to send email is not authorized to send email directly to our servers.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.1 This message does not meet IPv6 sending guidelines regarding PTR records and authentication.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "MAIL",
            "550 5.7.0 Email relay denied 192.0.2.1. Invalid credentials for relay for one of the domains.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "MAIL",
            "550 5.7.0 Email sending denied.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "MAIL",
            "550 5.7.0 Email relay denied 192.0.2.1. The sending email account has been temporarily suspended due to abuse.",
            Outcome::AuthFailure,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.24 The SPF record of the sending domain has one or more suspicious entries.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.25 The sending IP address doesn't have a PTR record.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.26 This email has been blocked because the sender is unauthenticated.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.27 This message was blocked because it didn't pass SPF authentication.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.28 There is an unusual rate of unsolicited email originating from your IP address.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.29 This message was blocked because it wasn't sent over a TLS connection.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.30 This message was blocked because it didn't pass DKIM authentication.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.7.40 The sending domain doesn't have a DMARC record.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "MAIL",
            "553 5.1.7 The sender address is not a valid RFC 5321 address.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "552 5.3.4 Your message exceeded Google's message size limits.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "552 5.7.0 This message was blocked because its content presents a potential security issue.",
            Outcome::PolicyDenied,
        ),
        (
            SMTP,
            "DOT",
            "555 5.5.2 Syntax error.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "550 5.5.3 Too many recipients for this sender.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "502 5.5.1 Unrecognized command.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "MAIL",
            "504 5.7.40 Unrecognized authentication type.",
            Outcome::TransientRejection,
        ),
        (
            SMTP,
            "DOT",
            "554 5.6.0 Email message is malformed. Not accepted.",
            Outcome::PermanentRejection,
        ),
        (
            SMTP,
            "RCPT",
            "550 5.1.1 The email account that you tried to reach does not exist.",
            Outcome::PermanentRejection,
        ),
        (
            SMTP,
            "RCPT",
            "553 5.1.2 We weren't able to find the recipient domain.",
            Outcome::PermanentRejection,
        ),
        (
            SMTP,
            "RCPT",
            "550 5.2.1 The email account that you tried to reach is inactive.",
            Outcome::PermanentRejection,
        ),
    ];

    #[tokio::test]
    async fn smtp_with_an_app_password_conforms() {
        let kit = SmtpKit {
            subject: subject("smtp", "app_password"),
            accepted: ("250 2.0.0 OK 1700000000 d9443c01a7336-1 - gsmtp", None),
            refusals: REPLIES,
            recipients_from_header: false,
            check: |commands, _| {
                let hidden = |c: &String| c.starts_with("RCPT") && c.contains(HIDDEN);
                assert!(commands.iter().any(hidden), "{commands:?}");
                let login = format!("\0{USER}\0canary-app-password");
                let login = format!("AUTH PLAIN {}", base64::encode(login.as_bytes()));
                assert!(commands.contains(&login), "{commands:?}");
            },
        };
        kit.run().await;
    }

    #[tokio::test]
    async fn smtp_with_oauth_conforms() {
        let kit = SmtpKit {
            subject: subject("smtp", "oauth"),
            accepted: ("250 2.0.0 OK", None),
            refusals: &REPLIES[..4],
            recipients_from_header: false,
            check: |commands, _| {
                let login = format!("user={USER}\x01auth=Bearer kit-token\x01\x01");
                let login = format!("AUTH XOAUTH2 {}", base64::encode(login.as_bytes()));
                assert!(commands.contains(&login), "{commands:?}");
            },
        };
        kit.run().await;
    }

    // Sign-in -----------------------------------------------------------------------------------

    struct Gateway {
        transport: Arc<dyn Transport>,
        tokens: Arc<Server>,
        api: Arc<Server>,
        clock: Arc<TestClock>,
        saved: Arc<StdMutex<Vec<String>>>,
        registry: ProviderRegistry,
    }

    /// An account whose token endpoint gives the answers in order and repeats the last.
    async fn gateway(
        settings: Value,
        secrets: &[(&str, &str)],
        tokens: &[(u16, String)],
        api: impl Fn(&str) -> Do + Send + Sync + 'static,
    ) -> Gateway {
        let world = World::new(&[
            ("gmail.googleapis.com", "8.8.8.8"),
            ("oauth2.googleapis.com", "9.9.9.9"),
        ]);
        let answers = tokens.to_vec();
        let turn = AtomicUsize::new(0);
        let tokens = world.serve("9.9.9.9", move |_| {
            let (status, body) =
                &answers[turn.fetch_add(1, Ordering::SeqCst).min(answers.len() - 1)];
            answer(*status, "", body)
        });
        let tokens = tokens.await;
        let api = world.serve("8.8.8.8", api).await;
        let accounts = One::new(stored("gmail", settings, secrets));
        let saved = Arc::clone(&accounts.saved);
        let clock = Arc::new(TestClock::new(NOW));
        let hello = "gateway.example.com".parse().unwrap();
        let mut registry = ProviderRegistry::new(
            accounts,
            world.script.egress(),
            hello,
            Arc::clone(&clock) as _,
        );
        registry.authorities = vec![world.authority.clone()];
        let transport = registry.connect(account_id(), 1).await.unwrap();
        Gateway {
            transport,
            tokens,
            api,
            clock,
            saved,
            registry,
        }
    }

    fn issued(token: &str) -> (u16, String) {
        let body = json!({ "access_token": token, "expires_in": 3600 });
        (200, body.to_string())
    }

    async fn oauth_gateway(
        tokens: &[(u16, String)],
        api: impl Fn(&str) -> Do + Send + Sync + 'static,
    ) -> Gateway {
        let settings = subject("http", "oauth").settings;
        gateway(settings, OAUTH, tokens, api).await
    }

    fn sent(_: &str) -> Do {
        answer(200, "", r#"{"id":"18f0c7a1b2c3d4e5"}"#)
    }

    /// The outcome of one message, and how often the commit point was passed.
    async fn send(gateway: &Gateway) -> (Outcome, usize) {
        let (recipients, message) = (
            addresses(&TO),
            Stored::raw(b"To: b@example.net\r\nCc: c@example.net\r\n\r\nx"),
        );
        let mut commit = Commit::new();
        let report = gateway
            .transport
            .send(message.message(&recipients), &mut commit)
            .await;
        (report.recipients[0].0, commit.calls)
    }

    #[tokio::test]
    async fn a_revoked_grant_sends_nothing() {
        let revoked = (400, r#"{"error":"invalid_grant"}"#.to_owned());
        let gateway = oauth_gateway(&[issued("t1"), revoked], sent).await;
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        gateway.clock.jump(std::time::Duration::from_secs(3600));
        assert_eq!(send(&gateway).await, (Outcome::AuthFailure, 0));
        assert_eq!(gateway.api.requests().len(), 1);
        let steps = gateway.transport.test().await;
        assert_eq!(steps[0].status, TestStatus::Failed, "{steps:?}");
        assert_eq!(gateway.api.requests().len(), 1);
    }

    #[tokio::test]
    async fn a_token_is_renewed_while_sending() {
        let down = (503, "<html>".to_owned());
        let turn = AtomicUsize::new(0);
        // The third request is refused although its token has not expired.
        let gateway = oauth_gateway(
            &[issued("t1"), issued("t2"), issued("t3"), down],
            move |request| {
                if turn.fetch_add(1, Ordering::SeqCst) == 2 {
                    let body = r#"{"error":{"errors":[{"reason":"authError"}],"code":401,"message":"Invalid Credentials"}}"#;
                    answer(401, "", body)
                } else {
                    sent(request)
                }
            },
        )
        .await;
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        gateway.clock.jump(std::time::Duration::from_secs(3600));
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        assert_eq!(send(&gateway).await, (Outcome::AuthFailure, 1));
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        let used = gateway.api.requests();
        for (request, token) in used.iter().zip(["t1", "t2", "t2", "t3"]) {
            let authorization = format!("authorization: Bearer {token}\r\n");
            assert!(request.contains(&authorization), "{request}");
        }
        gateway.clock.jump(std::time::Duration::from_secs(3600));
        assert_eq!(send(&gateway).await, (Outcome::PreSubmissionFailure, 0));
        assert_eq!(gateway.api.requests().len(), 4);
    }

    #[tokio::test]
    async fn a_token_that_google_repeats_is_not_reported() {
        let gateway = oauth_gateway(&[issued("canary-access-token")], |_| {
            let body = r#"{"error":{"errors":[{"reason":"badRequest"}],"message":"no canary-access-token"}}"#;
            answer(400, "", body)
        })
        .await;
        let (recipients, message) = (
            addresses(&TO),
            Stored::raw(b"To: b@example.net\r\nCc: c@example.net\r\n\r\nx"),
        );
        let report = gateway
            .transport
            .send(message.message(&recipients), &mut Commit::new())
            .await;
        let shown = format!("{report:?}");
        assert!(shown.contains("[redacted]"), "{shown}");
        assert!(!shown.contains("canary-access-token"), "{shown}");
    }

    #[tokio::test]
    async fn a_rotated_refresh_token_is_saved_and_used() {
        let rotated = r#"{"access_token":"t1","expires_in":3600,"refresh_token":"rotated-2"}"#;
        let gateway = oauth_gateway(&[(200, rotated.to_owned()), issued("t2")], sent).await;
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        assert_eq!(*gateway.saved.lock().unwrap(), ["rotated-2"]);
        gateway.clock.jump(std::time::Duration::from_secs(3600));
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        let requests = gateway.tokens.requests();
        let form = "grant_type=refresh_token&refresh_token=canary-refresh-token\
            &client_id=id.apps.googleusercontent.com&client_secret=canary-client-secret";
        assert!(requests[0].ends_with(form), "{}", requests[0]);
        assert!(
            requests[1].contains("refresh_token=rotated-2&"),
            "{}",
            requests[1]
        );
    }

    /// Such as an account test beside the dispatcher.
    #[tokio::test]
    async fn two_transports_of_an_account_share_one_token() {
        let rotated = r#"{"access_token":"t1","expires_in":3600,"refresh_token":"rotated-2"}"#;
        let mut gateway = oauth_gateway(&[(200, rotated.to_owned()), issued("t2")], sent).await;
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        let second = gateway.registry.connect(account_id(), 1).await.unwrap();
        let first = std::mem::replace(&mut gateway.transport, second);
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        assert_eq!(gateway.tokens.requests().len(), 1);
        drop(first);
    }

    /// A key made for this run, as the JSON file of Google holds it, and its public half.
    fn key_file() -> (String, Vec<u8>) {
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = AsDer::<Pkcs8V1Der<'_>>::as_der(&pair).unwrap();
        let text = base64::encode(der.as_ref());
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            lines.join("\n")
        );
        let file = json!({
            "type": "service_account",
            "client_email": "robot@project.iam.gserviceaccount.com",
            "private_key": pem,
        });
        (file.to_string(), pair.public_key().as_ref().to_vec())
    }

    fn url_base64(text: &str) -> Vec<u8> {
        let mut text = text.replace('-', "+").replace('_', "/");
        while !text.len().is_multiple_of(4) {
            text.push('=');
        }
        base64::decode(text.as_bytes()).unwrap().to_vec()
    }

    #[tokio::test]
    async fn a_service_account_signs_a_new_assertion_for_the_user() {
        let (file, public) = key_file();
        let settings =
            json!({ "transport": "http", "username": USER, "sign_in": "service_account" });
        let secrets = [("service_account_key", file.as_str())];
        let gateway = gateway(settings, &secrets, &[issued("t1")], sent).await;
        assert_eq!(send(&gateway).await, (Outcome::Accepted, 1));
        let request = gateway.tokens.requests().remove(0);
        let grant = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=";
        let (_, assertion) = request.split_once(grant).unwrap();
        let (signed, signature) = assertion.rsplit_once('.').unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
            .verify(signed.as_bytes(), &url_base64(signature))
            .unwrap();
        let (header, claims) = signed.split_once('.').unwrap();
        let header: Value = serde_json::from_slice(&url_base64(header)).unwrap();
        assert_eq!(header["alg"], "RS256");
        let claims: Value = serde_json::from_slice(&url_base64(claims)).unwrap();
        let now = NOW.as_micros() / 1_000_000;
        assert_eq!(
            claims,
            json!({
                "iss": "robot@project.iam.gserviceaccount.com",
                "sub": USER,
                "scope": "https://www.googleapis.com/auth/gmail.send",
                "aud": "https://oauth2.googleapis.com/token",
                "iat": now,
                "exp": now + 3600,
            })
        );
    }

    /// The names that the tests use must be the ones that the form sends.
    fn assert_in_form(settings: &Value, secrets: &[(&str, &str)]) {
        let form = mailculvert_app::admin::ProviderManifest::find("gmail").unwrap();
        let has = |name: &str, secret| {
            let fields = form.fields.iter();
            fields
                .into_iter()
                .any(|f| f.name == name && f.secret == secret)
        };
        for name in settings.as_object().unwrap().keys() {
            assert!(has(name, false), "{name}");
        }
        for (name, _) in secrets {
            assert!(has(name, true), "{name}");
        }
    }

    fn problem(settings: &Value, secrets: &[(&str, &str)]) -> Option<&'static str> {
        let account = stored("gmail", settings.clone(), secrets);
        let egress: Egress = Script::new().egress();
        let registry = registry(account.clone(), egress, &[]);
        let context = registry.context((account_id(), 1), account.max_connections);
        let kind = crate::providers::find(&account.provider).unwrap();
        let problem = crate::providers::connect(kind, account, &context).err();
        problem.map(|problem| {
            assert!(!format!("{problem}").contains("canary"));
            problem.field
        })
    }

    #[tokio::test]
    async fn every_sign_in_needs_its_own_fields_and_no_others() {
        let (file, _) = key_file();
        let key = [("service_account_key", file.as_str())];
        let password = [("app_password", "canary")];
        let with = |transport: &str, sign_in: &str| subject(transport, sign_in).settings;
        for transport in ["http", "smtp"] {
            assert_eq!(problem(&with(transport, "oauth"), OAUTH), None);
            assert_eq!(problem(&with(transport, "service_account"), &key), None);
        }
        let mut relay = with("smtp", "app_password");
        relay["server"] = "smtp-relay.gmail.com".into();
        assert_eq!(problem(&relay, &password), None);
        assert_in_form(&relay, &password);
        assert_in_form(&with("http", "oauth"), OAUTH);
        assert_in_form(&with("http", "service_account"), &key);
        let mut other = relay.clone();
        other["server"] = "mx.example.com".into();
        assert_eq!(problem(&other, &password), Some("settings.server"));
        let mut control = with("smtp", "app_password");
        control["username"] = "a\u{1}auth=canary".into();
        assert_eq!(problem(&control, &password), Some("settings.username"));
        let mut no_client = with("http", "oauth");
        no_client.as_object_mut().unwrap().remove("client_id");
        assert_eq!(problem(&no_client, OAUTH), Some("settings.client_id"));
        for (settings, secrets, field) in [
            (
                with("http", "app_password"),
                &password[..],
                "settings.sign_in",
            ),
            (with("http", "canary"), &[], "settings.sign_in"),
            (with("http", "oauth"), &OAUTH[..1], "secrets.refresh_token"),
            (
                with("http", "service_account"),
                &[],
                "secrets.service_account_key",
            ),
            (
                with("http", "service_account"),
                &[("service_account_key", "canary")],
                "secrets.service_account_key",
            ),
            (
                with("http", "service_account"),
                &[(
                    "service_account_key",
                    r#"{"client_email":"canary","private_key":"canary"}"#,
                )],
                "secrets.service_account_key",
            ),
            (
                with("smtp", "app_password"),
                &OAUTH[..1],
                "secrets.app_password",
            ),
        ] {
            assert_eq!(problem(&settings, secrets), Some(field), "{settings}");
        }
    }
}
