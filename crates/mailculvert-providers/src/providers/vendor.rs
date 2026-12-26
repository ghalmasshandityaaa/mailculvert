//! The SMTP side of a vendor: a preset server on top of the generic transport, and the vendor's own
//! meaning of replies.

use std::sync::Arc;

use mailculvert_app::ports::{
    BoxFuture, CommitPoint, OutboundMessage, Reply, SendReport, TestStatus, TestStep, Transport,
};
use mailculvert_domain::{retry::RejectionLevel, state::RecipientOutcome};
use mailculvert_smtp::client::{Login, Security, SmtpAccount, SmtpTransport};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::{
    Context, InvalidSettings,
    api::{Class, OTHER_RECIPIENTS, Unsuitable},
    content::{WithoutBcc, header_names_all},
    invalid,
    oauth::{TokenCache, TokenError},
};
use crate::egress::Egress;

pub struct Vendor {
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// Complete header lines to put in front of every message, or nothing.
    pub header: String,
    /// The vendor takes the recipients from the header, or does not say what it does with others.
    pub recipients_from_header: bool,
    /// Only for refusals that the reply code alone does not explain.
    pub classify: fn(&Reply) -> Option<Class>,
    /// Finds the message ID in the text of the last reply.
    pub message_id: fn(&str) -> Option<&str>,
}

pub enum VendorLogin {
    Password(String, Zeroizing<String>),
    /// The user name and its tokens.
    OAuth(String, Arc<TokenCache>),
}

type Current = Option<(Zeroizing<String>, Arc<SmtpTransport>)>;

enum Inner {
    Fixed(Arc<SmtpTransport>),
    /// A token is fixed for the life of a transport, so each new one gets a new transport.
    OAuth {
        account: Box<SmtpAccount>,
        egress: Egress,
        username: String,
        tokens: Arc<TokenCache>,
        current: Mutex<Current>,
    },
}

struct VendorTransport {
    vendor: Vendor,
    inner: Inner,
}

/// Reads the certificate authorities from disk.
pub fn connect(
    vendor: Vendor,
    login: VendorLogin,
    context: &Context,
) -> Result<Arc<dyn Transport>, InvalidSettings> {
    let mut account = SmtpAccount {
        host: vendor.host.clone(),
        port: vendor.port,
        security: vendor.security,
        authorities: context.authorities.clone(),
        login: None,
        hello: context.hello.clone(),
        max_connections: context.max_connections,
    };
    let egress = context.egress.clone();
    let inner = match login {
        VendorLogin::Password(username, password) => {
            account.login = Some(Login::Password { username, password });
            let transport = SmtpTransport::new(account, Arc::new(egress));
            let transport = transport.map_err(|_| invalid("settings", "TLS cannot be set up"));
            Inner::Fixed(Arc::new(transport?))
        }
        VendorLogin::OAuth(username, tokens) => Inner::OAuth {
            account: Box::new(account),
            egress,
            username,
            tokens,
            current: Mutex::default(),
        },
    };
    Ok(Arc::new(VendorTransport { vendor, inner }))
}

impl Inner {
    async fn current(&self) -> Result<Arc<SmtpTransport>, TokenError> {
        let (account, egress, username, tokens, current) = match self {
            Self::Fixed(transport) => return Ok(Arc::clone(transport)),
            Self::OAuth {
                account,
                egress,
                username,
                tokens,
                current,
            } => (account, egress, username, tokens, current),
        };
        let token = tokens.token().await?;
        let mut current = current.lock().await;
        if let Some((known, transport)) = &*current
            && *known == token
        {
            return Ok(Arc::clone(transport));
        }
        let mut account = SmtpAccount::clone(account);
        account.login = Some(Login::OAuth2 {
            username: username.clone(),
            token: token.clone(),
        });
        let egress = Arc::new(egress.clone());
        // Reads the certificate authorities from disk.
        let built = tokio::task::spawn_blocking(|| SmtpTransport::new(account, egress)).await;
        let built = built
            .ok()
            .and_then(Result::ok)
            .ok_or(TokenError::Unavailable)?;
        let transport = Arc::new(built);
        *current = Some((token, Arc::clone(&transport)));
        Ok(transport)
    }
}

impl VendorTransport {
    async fn deliver(
        &self,
        message: OutboundMessage<'_>,
        commit: &mut dyn CommitPoint,
    ) -> SendReport {
        let count = message.recipients.len();
        let unsent = |(outcome, level): (RecipientOutcome, RejectionLevel), reason: &str| {
            tracing::info!(event = "provider.smtp.not_sent", attempt = %message.attempt, reason);
            SendReport {
                recipients: vec![(outcome, None); count],
                level,
                upstream_id: None,
                reply: None,
                retry_after: None,
                figures: Vec::new(),
            }
        };
        let not_sent = (
            RecipientOutcome::PreSubmissionFailure,
            RejectionLevel::Account,
        );
        if self.vendor.recipients_from_header {
            match header_names_all(&message).await {
                Ok(true) => {}
                Ok(false) => {
                    let Unsuitable(reason) = OTHER_RECIPIENTS;
                    return unsent(Class::Unsuitable.outcome(), reason);
                }
                Err(_) => return unsent(not_sent, "payload_unreadable"),
            }
        }
        let transport = match self.inner.current().await {
            Ok(transport) => transport,
            Err(TokenError::Refused) => {
                return unsent(Class::Auth.outcome(), "credentials_refused");
            }
            Err(TokenError::Unavailable) => return unsent(not_sent, "token_unavailable"),
        };
        let body = WithoutBcc {
            source: message.body,
            prefix: &self.vendor.header,
        };
        let message = OutboundMessage {
            body: &body,
            ..message
        };
        let report = transport.send(message, commit).await;
        if let Inner::OAuth { tokens, .. } = &self.inner
            && report
                .recipients
                .iter()
                .any(|(o, _)| *o == RecipientOutcome::AuthFailure)
        {
            tokens.discard().await;
        }
        self.explain(report)
    }

    fn explain(&self, mut report: SendReport) -> SendReport {
        let classify = self.vendor.classify;
        for (outcome, reply) in &mut report.recipients {
            match (&*outcome, reply) {
                (RecipientOutcome::Accepted | RecipientOutcome::Unknown, _) | (_, None) => {}
                (_, Some(reply)) => {
                    if let Some(class) = classify(reply) {
                        *outcome = class.outcome().0;
                    }
                }
            }
        }
        if let Some(reply) = &report.reply {
            if reply.code / 100 == 2 {
                let id = (self.vendor.message_id)(&reply.text);
                report.upstream_id = id.map(str::to_owned);
            } else if let Some(class) = classify(reply) {
                report.level = class.outcome().1;
            }
        }
        report
    }
}

impl Transport for VendorTransport {
    fn send<'a>(
        &'a self,
        message: OutboundMessage<'a>,
        commit: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(self.deliver(message, commit))
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async move {
            match self.inner.current().await {
                Ok(transport) => transport.test().await,
                Err(error) => vec![TestStep {
                    name: "sign_in",
                    status: TestStatus::Failed,
                    detail: error.to_string(),
                    duration: std::time::Duration::ZERO,
                }],
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mailculvert_smtp::base64;
    use mailculvert_testkit::TestClock;
    use serde_json::json;

    use super::*;
    use crate::{
        providers::{
            SecretUpdate,
            conformance::{NOW, One, RAW, TO, account_id, registry, smtp_server, stored},
            oauth::{Grant, Origin},
        },
        testing::{Commit, Stored, World, addresses, ok},
    };

    /// The second token is asked for because the server refuses the first before it expires.
    #[tokio::test]
    async fn a_refused_token_is_replaced_and_signs_in_again() {
        let tokens_site = World::new(&[("login.example", "9.9.9.9")]);
        let count = AtomicUsize::new(0);
        let login = tokens_site.serve("9.9.9.9", move |_| {
            let turn = count.fetch_add(1, Ordering::SeqCst);
            let body = json!({ "access_token": format!("token-{turn}"), "expires_in": 3600 });
            ok(&body.to_string())
        });
        let login = login.await;
        let world = World::new(&[("smtp.example", "8.8.8.8")]);
        let sign_in = |token: &str| {
            let text = format!("user=me@example.com\x01auth=Bearer {token}\x01\x01");
            format!("AUTH XOAUTH2 {}", base64::encode(text.as_bytes()))
        };
        let old = sign_in("token-0");
        let talk = smtp_server(&world, move |command| {
            if command.starts_with("EHLO") {
                Some("250-ready\r\n250-8BITMIME\r\n250 AUTH LOGIN XOAUTH2".to_owned())
            } else {
                (command == old).then(|| "535 5.7.3 expired".to_owned())
            }
        });
        let talk = talk.await;

        let account = stored("smtp", json!({}), &[]);
        let connections = account.max_connections;
        let mail = registry(
            account.clone(),
            world.script.egress(),
            std::slice::from_ref(&world.authority),
        );
        let context = mail.context((account_id(), 1), connections);
        let authority = [tokens_site.authority.clone()];
        let site = registry(account.clone(), tokens_site.script.egress(), &authority);
        let client = site
            .context((account_id(), 1), connections)
            .http_client()
            .unwrap();
        let tokens = TokenCache::new(
            client,
            Arc::new(TestClock::new(NOW)),
            "https://login.example/token".parse().unwrap(),
            Grant::Direct(Box::new(|_| Vec::new())),
            Origin {
                accounts: Arc::new(One::new(account)),
                update: SecretUpdate {
                    account: account_id(),
                    version: 1,
                    field: "refresh_token",
                },
            },
        );
        let vendor = Vendor {
            host: "smtp.example".to_owned(),
            port: 465,
            security: Security::ImplicitTls,
            header: String::new(),
            recipients_from_header: false,
            classify: |_| None,
            message_id: |_| None,
        };
        let login_with = VendorLogin::OAuth("me@example.com".to_owned(), tokens);
        let transport = connect(vendor, login_with, &context).unwrap();
        let (recipients, message) = (addresses(&TO), Stored::raw(RAW));
        for expected in [
            RecipientOutcome::AuthFailure,
            RecipientOutcome::Accepted,
            RecipientOutcome::Accepted,
        ] {
            let mut commit = Commit::new();
            let sent = transport.send(message.message(&recipients), &mut commit);
            assert_eq!(sent.await.recipients[0].0, expected);
        }
        assert_eq!(login.requests().len(), 2);
        let commands = talk.lock().unwrap().commands.clone();
        let used = commands.iter().filter(|c| c.starts_with("AUTH"));
        let used: Vec<&String> = used.collect();
        assert_eq!(used, [&sign_in("token-0"), &sign_in("token-1")]);
    }
}
