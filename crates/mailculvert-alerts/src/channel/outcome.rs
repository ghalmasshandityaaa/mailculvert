//! One attempt to tell an application what became of its mail.

use std::time::Duration;

use aws_lc_rs::hmac;
use bytes::Bytes;
use mail_builder::{
    MessageBuilder,
    headers::{date::Date, raw::Raw},
};
use mailculvert_app::{
    outcomes::{Call, OutcomeMail, OutcomeSender, Undelivered},
    ports::BoxFuture,
};
use mailculvert_domain::error::{DomainError, ErrorCode};
use mailculvert_providers::http::{HeaderMap, HttpClient, HttpRequest, Method};
use mailculvert_smtp::base64;
use url::Url;

use super::{GatewayMessage, LIMITS, Outbound, SEND_TIMEOUT, http::unreachable};

const USER_AGENT: &str = concat!("mailculvert/", env!("CARGO_PKG_VERSION"));

fn problem(text: impl Into<String>) -> Undelivered {
    Undelivered {
        text: text.into(),
        wait: None,
    }
}

/// `v1,` and the Base64 of the HMAC-SHA256 of `<id>.<timestamp>.<body>`:
/// <https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md>
fn sign(secret: &str, id: &str, seconds: &str, body: &[u8]) -> Option<String> {
    let secret = base64::decode(secret.strip_prefix("whsec_")?.as_bytes())?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let mut context = hmac::Context::with_key(&key);
    for part in [id.as_bytes(), b".", seconds.as_bytes(), b".", body] {
        context.update(part);
    }
    Some(format!("v1,{}", base64::encode(context.sign().as_ref())))
}

fn request(url: Url, call: Call<'_>) -> Option<HttpRequest> {
    let seconds = call.at.as_micros().div_euclid(1_000_000).to_string();
    let signature = sign(call.secret, &call.id, &seconds, &call.body)?;
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().ok()?);
    headers.insert("user-agent", USER_AGENT.parse().ok()?);
    headers.insert("webhook-id", call.id.parse().ok()?);
    headers.insert("webhook-timestamp", seconds.parse().ok()?);
    headers.insert("webhook-signature", signature.parse().ok()?);
    Some(HttpRequest {
        method: Method::POST,
        url,
        headers,
        body: Bytes::from(call.body),
    })
}

impl Outbound {
    async fn call_out(&self, call: Call<'_>) -> Result<(), Undelivered> {
        let url: Url = call
            .url
            .parse()
            .map_err(|_| problem("The URL is not valid."))?;
        let client = if call.allow_internal {
            let host = url.host_str().unwrap_or_default();
            let port = url.port_or_known_default().unwrap_or_default();
            let egress = self.egress.allowing(host, port);
            let egress = egress.map_err(|_| problem("The host of the URL is not valid."))?;
            let client = HttpClient::new(egress, self.authorities.clone(), LIMITS);
            client.map_err(|_| problem("TLS cannot be set up."))?
        } else {
            self.http.clone()
        };
        let request = request(url, call).ok_or_else(|| problem("The call cannot be written."))?;
        let response = client.fetch(request).await;
        let response = response.map_err(|error| problem(unreachable(&error).text))?;
        if response.status.is_success() {
            return Ok(());
        }
        let wait = response.headers.get("retry-after");
        let wait = wait.and_then(|value| value.to_str().ok()?.trim().parse().ok());
        Err(Undelivered {
            text: format!("The application answered {}.", response.status.as_u16()),
            wait: wait.map(Duration::from_secs),
        })
    }
}

impl OutcomeSender for Outbound {
    fn call<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<(), Undelivered>> {
        Box::pin(async move {
            let called = tokio::time::timeout(SEND_TIMEOUT, self.call_out(call)).await;
            called.unwrap_or_else(|_| Err(problem("The application did not answer in time.")))
        })
    }

    fn mail<'a>(&'a self, mail: OutcomeMail<'a>) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let mime = MessageBuilder::new()
                .from(mail.from.as_str())
                .to(mail.to.as_str())
                .subject(format!("[Mailculvert] {}", mail.subject))
                .date(Date::new(mail.at.as_micros().div_euclid(1_000_000)))
                .message_id(format!("{}@{}", mail.key, mail.from.domain()))
                // RFC 3834: nobody's vacation notice should answer.
                .header("Auto-Submitted", Raw::new("auto-generated"))
                .text_body(mail.text)
                .write_to_vec()
                .map_err(|_| ErrorCode::Internal)?;
            let message = GatewayMessage {
                key: mail.key,
                tenant: mail.tenant,
                from: mail.from,
                to: mail.to,
                mime,
            };
            self.gateway.submit(message).await
        })
    }
}
