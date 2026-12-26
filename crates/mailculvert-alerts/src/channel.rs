//! Where notices go: the form and settings of each kind of channel, and one attempt to send.
//!
//! HTTP goes through [`HttpClient`] and SMTP through the SMTP client, both over the egress policy.

mod email;
mod fields;
pub(crate) mod http;
mod outcome;

use std::{num::NonZeroUsize, sync::Arc, time::Duration};

use mailculvert_app::{
    admin::{ALLOW_INTERNAL, Field, FieldKind},
    identity::FieldError,
    ports::BoxFuture,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::DomainError,
    id::NoticeId,
    submission::{DomainName, EmailAddress, TenantScope},
    time::Timestamp,
};
use mailculvert_providers::{
    egress::Egress,
    http::{HttpClient, HttpLimits},
};
use mailculvert_smtp::client::{SmtpAccount, SmtpTransport};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::notice::Notice;
use fields::Fields;

const LIMITS: HttpLimits = HttpLimits {
    time: Duration::from_secs(10),
    body: 64 * 1024,
};
/// For one notice, everything included.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);

// Forms -------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// Email through an SMTP server that has nothing to do with the gateway's own sending.
    Smtp,
    /// Email through the queue of the gateway.
    Gateway,
    Telegram,
    Discord,
    Slack,
    Webhook,
}

impl ChannelKind {
    /// Whether a notice needs an address. The others lead to one place.
    pub const fn is_email(self) -> bool {
        matches!(self, Self::Smtp | Self::Gateway)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ChannelForm {
    pub kind: ChannelKind,
    pub name: &'static str,
    pub fields: &'static [Field],
    /// Shown next to the form.
    pub advice: &'static str,
    /// Whether an instance administrator may allow a destination in the internal network.
    pub may_be_internal: bool,
}

const fn field(name: &'static str, label: &'static str, kind: FieldKind) -> Field {
    Field {
        name,
        label,
        kind,
        required: true,
        secret: false,
        transport: None,
    }
}

const fn secret(name: &'static str, label: &'static str) -> Field {
    Field {
        secret: true,
        ..field(name, label, FieldKind::Text)
    }
}

const fn optional(field: Field) -> Field {
    Field {
        required: false,
        ..field
    }
}

/// In the order the dashboard shows them.
pub const CHANNELS: &[ChannelForm] = &[
    ChannelForm {
        kind: ChannelKind::Smtp,
        name: "Email through its own server",
        fields: &[
            field("host", "Host", FieldKind::Text),
            field("port", "Port", FieldKind::Port),
            field(
                "tls",
                "Encryption",
                FieldKind::Select(&[
                    ("implicit", "TLS from the start"),
                    ("starttls", "STARTTLS"),
                    ("none", "None, inside your own network only"),
                ]),
            ),
            optional(field("username", "Username", FieldKind::Text)),
            optional(secret("password", "Password")),
            field("from", "Sender address", FieldKind::Text),
        ],
        advice: "Use a server and a sign-in that no sending account of the gateway uses.",
        may_be_internal: true,
    },
    ChannelForm {
        kind: ChannelKind::Gateway,
        name: "Email through the gateway",
        fields: &[
            field("workspace_id", "Workspace", FieldKind::Text),
            field("project_id", "Project", FieldKind::Text),
            field(
                "environment",
                "Environment",
                FieldKind::Select(&[
                    ("production", "Production"),
                    ("staging", "Staging"),
                    ("development", "Development"),
                ]),
            ),
            field("from", "Sender address", FieldKind::Text),
        ],
        advice: "It stops when the gateway cannot deliver. A rule about delivery needs another channel.",
        may_be_internal: false,
    },
    ChannelForm {
        kind: ChannelKind::Telegram,
        name: "Telegram",
        fields: &[
            secret("bot_token", "Bot token"),
            field("chat_id", "Chat ID or @channel name", FieldKind::Text),
        ],
        advice: "Create a bot with @BotFather and add it to the chat.",
        may_be_internal: false,
    },
    ChannelForm {
        kind: ChannelKind::Discord,
        name: "Discord",
        fields: &[secret("webhook_url", "Webhook URL")],
        advice: "Create the webhook in the settings of the Discord channel, under Integrations.",
        may_be_internal: false,
    },
    ChannelForm {
        kind: ChannelKind::Slack,
        name: "Slack",
        fields: &[secret("webhook_url", "Webhook URL")],
        advice: "Create an app with an incoming webhook for the Slack channel.",
        may_be_internal: false,
    },
    ChannelForm {
        kind: ChannelKind::Webhook,
        name: "Webhook",
        fields: &[
            field("url", "URL", FieldKind::Text),
            secret("signing_secret", "Signing secret"),
        ],
        advice: "The URL is not kept secret. Check the signature instead, as docs/alerts.md describes.",
        may_be_internal: true,
    },
];

impl ChannelForm {
    pub fn find(kind: ChannelKind) -> Option<&'static Self> {
        CHANNELS.iter().find(|form| form.kind == kind)
    }
}

/// Checked settings with their secrets. Deliberately without `Debug`.
pub(crate) enum Settings {
    Smtp(email::SmtpSettings),
    Gateway(email::GatewaySettings),
    Http(http::Endpoint),
}

impl Settings {
    /// The errors name fields and never repeat a value.
    pub fn parse(
        kind: ChannelKind,
        settings: &Map<String, Value>,
        secrets: Vec<(String, Secret<String>)>,
    ) -> Result<Self, Vec<FieldError>> {
        let mut fields = Fields::new(kind, settings, secrets);
        let parsed = match kind {
            ChannelKind::Smtp => email::SmtpSettings::parse(&mut fields).map(Self::Smtp),
            ChannelKind::Gateway => email::GatewaySettings::parse(&mut fields).map(Self::Gateway),
            ChannelKind::Telegram => http::telegram(&mut fields).map(Self::Http),
            ChannelKind::Discord => http::discord(&mut fields).map(Self::Http),
            ChannelKind::Slack => http::slack(&mut fields).map(Self::Http),
            ChannelKind::Webhook => http::webhook(&mut fields).map(Self::Http),
        };
        fields.finish(parsed)
    }

    /// Where the mail of a gateway channel belongs.
    pub const fn tenant(&self) -> Option<TenantScope> {
        match self {
            Self::Gateway(settings) => Some(settings.tenant),
            _ => None,
        }
    }
}

// Sending -----------------------------------------------------------------------------------

/// One alert mail for the queue of the gateway.
pub struct GatewayMessage<'a> {
    /// The idempotency key: the same notice again must not become a second message.
    pub key: NoticeId,
    pub tenant: TenantScope,
    pub from: &'a EmailAddress,
    pub to: &'a EmailAddress,
    /// Complete, with CRLF line ends.
    pub mime: Vec<u8>,
}

/// The submission path of the gateway, for alert mail of class `notification`.
pub trait GatewayMail: Send + Sync + 'static {
    /// Success means accepted, not delivered. A sender that the project may not use is refused.
    fn submit<'a>(&'a self, message: GatewayMessage<'a>) -> BoxFuture<'a, Result<(), DomainError>>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TroubleKind {
    /// The service asked to wait at least so many seconds.
    Wait(u64),
    Retry,
    /// Repeating cannot help until somebody changes the channel.
    GiveUp,
}

/// Why a notice did not arrive. The text is our own, with at most a status code: a service could
/// repeat a secret in its answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{text}")]
pub struct Trouble {
    pub kind: TroubleKind,
    pub text: String,
}

impl Trouble {
    pub(crate) fn retry(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            kind: TroubleKind::Retry,
            text,
        }
    }

    pub(crate) fn give_up(text: impl Into<String>) -> Self {
        let text = text.into();
        Self {
            kind: TroubleKind::GiveUp,
            text,
        }
    }
}

/// What all channels share. Clones share connections.
#[derive(Clone)]
pub struct Outbound {
    egress: Egress,
    http: HttpClient,
    /// Trusted besides the system's. Empty but in tests.
    authorities: Vec<CertificateDer<'static>>,
    hello: DomainName,
    gateway: Arc<dyn GatewayMail>,
}

impl Outbound {
    /// Reads the system's certificate authorities from disk. `hello` is the public host name of the
    /// gateway.
    pub fn new(
        egress: Egress,
        hello: DomainName,
        gateway: Arc<dyn GatewayMail>,
    ) -> Result<Self, rustls::Error> {
        Self::trusting(egress, hello, gateway, Vec::new())
    }

    pub(crate) fn trusting(
        egress: Egress,
        hello: DomainName,
        gateway: Arc<dyn GatewayMail>,
        authorities: Vec<CertificateDer<'static>>,
    ) -> Result<Self, rustls::Error> {
        Ok(Self {
            http: HttpClient::new(egress.clone(), authorities.clone(), LIMITS)?,
            egress,
            authorities,
            hello,
            gateway,
        })
    }

    pub(crate) const fn hello(&self) -> &DomainName {
        &self.hello
    }
}

/// A channel that can send now. Deliberately without `Debug`.
pub(crate) enum Ready {
    Smtp(SmtpTransport, EmailAddress),
    Gateway(email::GatewaySettings, Arc<dyn GatewayMail>),
    Http(http::Endpoint, HttpClient),
}

impl Ready {
    /// May read certificate authorities from disk.
    pub fn connect(settings: Settings, outbound: &Outbound) -> Result<Self, Trouble> {
        const HOST: &str = "The host is not a valid name or address.";
        const TLS: &str = "TLS cannot be set up.";
        match settings {
            Settings::Gateway(settings) => {
                Ok(Self::Gateway(settings, Arc::clone(&outbound.gateway)))
            }
            Settings::Http(endpoint) if !endpoint.allows_internal() => {
                Ok(Self::Http(endpoint, outbound.http.clone()))
            }
            Settings::Http(endpoint) => {
                let (host, port) = endpoint.address().ok_or_else(|| Trouble::give_up(HOST))?;
                let egress = outbound.egress.allowing(&host, port);
                let egress = egress.map_err(|_| Trouble::give_up(HOST))?;
                let client = HttpClient::new(egress, outbound.authorities.clone(), LIMITS);
                let client = client.map_err(|_| Trouble::give_up(TLS))?;
                Ok(Self::Http(endpoint, client))
            }
            Settings::Smtp(settings) => {
                let egress = if settings.allows_internal {
                    let egress = outbound.egress.allowing(&settings.host, settings.port);
                    egress.map_err(|_| Trouble::give_up(HOST))?
                } else {
                    outbound.egress.clone()
                };
                let account = SmtpAccount {
                    host: settings.host,
                    port: settings.port,
                    security: settings.security,
                    authorities: outbound.authorities.clone(),
                    login: settings.login,
                    hello: outbound.hello.clone(),
                    max_connections: NonZeroUsize::MIN,
                };
                let transport = SmtpTransport::new(account, Arc::new(egress));
                let transport = transport.map_err(|error| Trouble::give_up(error.to_string()))?;
                Ok(Self::Smtp(transport, settings.from))
            }
        }
    }

    /// One attempt. `to` is there for a channel that needs an address.
    pub async fn send(
        &self,
        notice: &Notice,
        to: Option<&EmailAddress>,
        now: Timestamp,
    ) -> Result<(), Trouble> {
        const NO_ADDRESS: &str = "An email needs an address.";
        let sending = async {
            match self {
                Self::Http(endpoint, client) => endpoint.send(client, notice, now).await,
                Self::Smtp(transport, from) => {
                    let to = to.ok_or_else(|| Trouble::give_up(NO_ADDRESS))?;
                    email::send_smtp(transport, from, to, notice).await
                }
                Self::Gateway(settings, gateway) => {
                    let to = to.ok_or_else(|| Trouble::give_up(NO_ADDRESS))?;
                    email::send_gateway(&**gateway, settings, to, notice).await
                }
            }
        };
        let sent = tokio::time::timeout(SEND_TIMEOUT, sending).await;
        sent.unwrap_or_else(|_| Err(Trouble::retry("The service did not answer in time.")))
    }
}

/// Settings of the channel that lets its own host and port be an internal address.
fn allows_internal(fields: &mut Fields) -> bool {
    fields.flag(ALLOW_INTERNAL)
}
