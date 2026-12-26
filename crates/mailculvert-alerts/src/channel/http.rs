//! Telegram, Discord, Slack and the generic webhook. Each builds one request and reads one answer.
//!
//! Sources, read on 2026-12-25:
//! - Telegram: <https://core.telegram.org/bots/api#sendmessage>, `#html-style`, `#making-requests` and
//!   `#responseparameters`; <https://core.telegram.org/bots/faq#my-bot-is-hitting-limits-how-do-i-avoid-this>
//! - Discord: <https://github.com/discord/discord-api-docs>, files `resources/webhook`, `resources/message`
//!   (allowed mentions), `topics/rate-limits` and `reference` (user agent, message formatting) below
//!   `developers`
//! - Slack: <https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/>,
//!   <https://docs.slack.dev/messaging/formatting-message-text/>,
//!   <https://docs.slack.dev/apis/web-api/rate-limits/>

use std::fmt::Write as _;

use aws_lc_rs::hmac;
use bytes::Bytes;
use mailculvert_crypto::Secret;
use mailculvert_domain::time::Timestamp;
use mailculvert_providers::http::{
    HeaderMap, HttpClient, HttpError, HttpRequest, HttpResponse, Method, StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::{Trouble, TroubleKind, fields::Fields};
use crate::notice::{Markup, Notice, rfc3339};

/// Discord wants this form (reference, "User Agent"); the others take any.
const USER_AGENT: &str = concat!("DiscordBot (mailculvert, ", env!("CARGO_PKG_VERSION"), ")");
const MIN_SIGNING_SECRET: usize = 16;

/// The URL can hold a secret, so this has no `Debug`.
pub(crate) enum Endpoint {
    Telegram {
        url: Secret<String>,
        chat: Value,
    },
    Discord {
        url: Secret<String>,
    },
    Slack {
        url: Secret<String>,
    },
    Webhook {
        url: Url,
        key: hmac::Key,
        allows_internal: bool,
    },
}

// Settings ----------------------------------------------------------------------------------

pub(super) fn telegram(fields: &mut Fields) -> Option<Endpoint> {
    let token = fields.secret("bot_token");
    let chat = fields.text("chat_id");
    // It becomes part of the path.
    let is_token = |token: &str| {
        token.split_once(':').is_some_and(|(id, key)| {
            let is_key = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_digit())
                && !key.is_empty()
                && key.bytes().all(is_key)
        })
    };
    let token = token.filter(|token| {
        let valid = is_token(token.expose());
        if !valid {
            fields.invalid("bot_token", "A bot token looks like 123456:ABC-DEF.");
        }
        valid
    });
    let chat = chat.and_then(|chat| match (chat.parse::<i64>(), chat.strip_prefix('@')) {
        (Ok(id), _) => Some(json!(id)),
        (_, Some(name)) if !name.is_empty() => Some(json!(chat)),
        _ => {
            fields.invalid("chat_id", "This is a number, or a name that starts with @.");
            None
        }
    });
    let token = token?;
    let url = format!("https://api.telegram.org/bot{}/sendMessage", token.expose());
    Some(Endpoint::Telegram {
        url: Secret::new(url),
        chat: chat?,
    })
}

/// The path of a webhook URL on exactly this host.
fn webhook_path(fields: &mut Fields, host: &str) -> Option<Secret<String>> {
    let given = fields.secret("webhook_url")?;
    let url = Url::parse(given.expose()).ok()?;
    let is_ours = url.scheme() == "https"
        && url.host_str() == Some(host)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    is_ours.then(|| Secret::new(url.path().to_owned()))
}

pub(super) fn discord(fields: &mut Fields) -> Option<Endpoint> {
    let path = webhook_path(fields, "discord.com");
    let parts = path.as_ref().and_then(|path| {
        // `/api/webhooks/<id>/<token>`, with or without a version after `/api`.
        let (_, rest) = path.expose().split_once("/webhooks/")?;
        let (id, token) = rest.trim_end_matches('/').split_once('/')?;
        let is_token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        let valid = !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
            && !token.is_empty()
            && token.bytes().all(is_token);
        valid.then_some((id, token))
    });
    let Some((id, token)) = parts else {
        fields.invalid(
            "webhook_url",
            "This is a URL like https://discord.com/api/webhooks/ID/TOKEN.",
        );
        return None;
    };
    // Without `wait`, a message that is not saved gives no error.
    let url = format!("https://discord.com/api/v10/webhooks/{id}/{token}?wait=true");
    Some(Endpoint::Discord {
        url: Secret::new(url),
    })
}

pub(super) fn slack(fields: &mut Fields) -> Option<Endpoint> {
    let path = webhook_path(fields, "hooks.slack.com");
    let path = path.filter(|path| path.expose().starts_with("/services/"));
    let Some(path) = path else {
        fields.invalid(
            "webhook_url",
            "This is a URL like https://hooks.slack.com/services/T000/B000/XXXX.",
        );
        return None;
    };
    let url = format!("https://hooks.slack.com{}", path.expose());
    Some(Endpoint::Slack {
        url: Secret::new(url),
    })
}

pub(super) fn webhook(fields: &mut Fields) -> Option<Endpoint> {
    let allows_internal = super::allows_internal(fields);
    let url = fields.parsed::<Url>("url", "This is not a valid URL.");
    let url = url.filter(|url| {
        let has_login = !url.username().is_empty() || url.password().is_some();
        let is_encrypted = url.scheme() == "https" || (url.scheme() == "http" && allows_internal);
        if has_login || !is_encrypted {
            fields.invalid(
                "url",
                "This is an https URL without a user name. Without encryption, only an approved \
                 address in your own network can be used.",
            );
        }
        !has_login && is_encrypted
    });
    let secret = fields.secret("signing_secret").filter(|secret| {
        let is_long = secret.expose().len() >= MIN_SIGNING_SECRET;
        if !is_long {
            fields.invalid("signing_secret", "Use at least 16 characters.");
        }
        is_long
    });
    Some(Endpoint::Webhook {
        url: url?,
        key: hmac::Key::new(hmac::HMAC_SHA256, secret?.expose().as_bytes()),
        allows_internal,
    })
}

// Texts -------------------------------------------------------------------------------------

/// An entity such as `code` cannot contain a mention, link or command (`#formatting-options`). "All <, > and & symbols that are
/// not a part of a tag or an HTML entity must be replaced".
const TELEGRAM: Markup = Markup {
    name: |name| format!("<code>{}</code>", entities(name)),
    strong: ("<b>", "</b>"),
    limit: 4096,
};

/// Inline code shows markdown, mentions and links as text. Only a backtick could end it.
const DISCORD: Markup = Markup {
    name: |name| format!("`{}`", without_backticks(name)),
    strong: ("**", "**"),
    limit: 2000,
};

/// Inline code against formatting, entities against `<!here>` and other control sequences. Longer texts
/// are split into several messages.
const SLACK: Markup = Markup {
    name: |name| format!("`{}`", entities(&without_backticks(name))),
    strong: ("*", "*"),
    limit: 4000,
};

/// Inline code needs something in it, or its marks become text.
fn without_backticks(name: &str) -> String {
    let name = name.replace('`', "'");
    if name.trim().is_empty() {
        "?".to_owned()
    } else {
        name
    }
}

fn entities(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

// Exchange ----------------------------------------------------------------------------------

/// What Telegram and Discord say about a refusal.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Refusal {
    parameters: Parameters,
    retry_after: Option<f64>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Parameters {
    retry_after: Option<f64>,
    migrate_to_chat_id: Option<i64>,
}

impl Endpoint {
    pub const fn allows_internal(&self) -> bool {
        matches!(
            self,
            Self::Webhook {
                allows_internal: true,
                ..
            }
        )
    }

    /// Host and port of a webhook.
    pub fn address(&self) -> Option<(String, u16)> {
        match self {
            Self::Webhook { url, .. } => {
                Some((url.host_str()?.to_owned(), url.port_or_known_default()?))
            }
            _ => None,
        }
    }

    pub async fn send(
        &self,
        client: &HttpClient,
        notice: &Notice,
        now: Timestamp,
    ) -> Result<(), Trouble> {
        let request = self.request(notice, now);
        let request = request.ok_or_else(|| Trouble::give_up("The request cannot be written."))?;
        let response = client.fetch(request).await.map_err(|e| unreachable(&e))?;
        self.read(response).await
    }

    fn request(&self, notice: &Notice, now: Timestamp) -> Option<HttpRequest> {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().ok()?);
        headers.insert("user-agent", USER_AGENT.parse().ok()?);
        let (url, body) = match self {
            Self::Telegram { url, chat } => (
                url.expose().parse().ok()?,
                json!({
                    "chat_id": chat,
                    "text": notice.write(&TELEGRAM),
                    "parse_mode": "HTML",
                    "link_preview_options": { "is_disabled": true },
                }),
            ),
            Self::Discord { url } => (
                url.expose().parse().ok()?,
                json!({
                    "content": notice.write(&DISCORD),
                    "allowed_mentions": { "parse": [] },
                }),
            ),
            Self::Slack { url } => (
                url.expose().parse().ok()?,
                json!({ "text": notice.write(&SLACK) }),
            ),
            Self::Webhook { url, .. } => {
                let mut notice_json = json!(notice);
                notice_json["at"] = json!(rfc3339(notice.at));
                (url.clone(), json!({ "version": 1, "notice": notice_json }))
            }
        };
        let body = serde_json::to_vec(&body).ok()?;
        if let Self::Webhook { key, .. } = self {
            let seconds = now.as_micros().div_euclid(1_000_000).to_string();
            headers.insert(
                "mailculvert-signature",
                sign(key, &seconds, &body).parse().ok()?,
            );
            headers.insert("mailculvert-timestamp", seconds.parse().ok()?);
            headers.insert("mailculvert-notice-id", notice.id.to_string().parse().ok()?);
        }
        Some(HttpRequest {
            method: Method::POST,
            url,
            headers,
            body: Bytes::from(body),
        })
    }

    async fn read(&self, response: HttpResponse) -> Result<(), Trouble> {
        let status = response.status;
        let header = response.headers.get("retry-after");
        let header = header.and_then(|value| value.to_str().ok()?.trim().parse::<f64>().ok());
        if status.is_success() {
            return Ok(());
        }
        // A body that cannot be read only costs the details.
        let body = response.body().await.unwrap_or_default();
        let refusal = match self {
            Self::Telegram { .. } | Self::Discord { .. } => serde_json::from_slice(&body),
            Self::Slack { .. } | Self::Webhook { .. } => Ok(Refusal::default()),
        };
        let refusal: Refusal = refusal.unwrap_or_default();
        if refusal.parameters.migrate_to_chat_id.is_some() {
            return Err(Trouble::give_up(
                "The Telegram group became a supergroup and has a new chat ID.",
            ));
        }
        let text = format!("The service answered {}.", status.as_u16());
        let is_server = status.is_server_error();
        if status == StatusCode::TOO_MANY_REQUESTS || is_server {
            let wait = refusal.parameters.retry_after;
            let wait = wait.or(refusal.retry_after).into_iter().chain(header);
            let wait = wait.filter(|s| s.is_finite() && *s > 0.0).reduce(f64::max);
            // Rounded up. A float that is too large becomes the largest number.
            #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let kind = wait.map_or(TroubleKind::Retry, |s| TroubleKind::Wait(s.ceil() as u64));
            return Err(Trouble { kind, text });
        }
        if status == StatusCode::REQUEST_TIMEOUT {
            return Err(Trouble::retry(text));
        }
        // The token or URL is wrong, the bot was removed, or the format is refused. Discord restricts
        // clients that keep calling a webhook after a 404. A redirect is not followed either.
        Err(Trouble::give_up(text))
    }
}

/// `v1=` and the HMAC-SHA256 of `<timestamp>.<body>` in lowercase hexadecimal.
fn sign(key: &hmac::Key, seconds: &str, body: &[u8]) -> String {
    let mut context = hmac::Context::with_key(key);
    context.update(seconds.as_bytes());
    context.update(b".");
    context.update(body);
    let mut text = "v1=".to_owned();
    for byte in context.sign().as_ref() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

pub(super) fn unreachable(error: &HttpError) -> Trouble {
    use mailculvert_providers::egress::EgressError as E;
    // These texts name a rule or a kind of failure, never the URL.
    match error {
        HttpError::Url(_)
        | HttpError::Egress(
            E::InvalidHost | E::NotAllowed(_) | E::Forbidden(_) | E::NeedsEncryption,
        ) => Trouble::give_up(format!("The destination cannot be used: {error}.")),
        // The text of the source could come from the other side.
        HttpError::Tls(_) => Trouble::retry("The TLS handshake failed."),
        _ => Trouble::retry(format!("The service cannot be reached: {error}.")),
    }
}
