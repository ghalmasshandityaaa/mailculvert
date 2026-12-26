//! Delivery to an upstream SMTP server.

mod classify;
mod connection;
mod connector;
mod pool;

use std::{num::NonZeroUsize, sync::Arc};

use bytes::Bytes;
use mailculvert_app::ports::{
    BoxFuture, CommitPoint, OutboundMessage, PayloadReader, Reply, SendReport, TestStatus,
    TestStep, Transport,
};
use mailculvert_domain::{
    retry::RejectionLevel,
    state::RecipientOutcome,
    submission::{Content, DomainName, EnvelopeSender},
};
use rustls::pki_types::{CertificateDer, InvalidDnsNameError, ServerName};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

pub use connector::{Connector, Destination, UncheckedConnector};

use crate::reply::Secrets;
use classify::{Stage, classify};
use connection::{Connection, Failure};
use pool::Pool;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    ImplicitTls,
    /// Required: a server that does not offer it gets nothing.
    StartTls,
    /// For a destination inside the operator's own network only. The [`Connector`] must refuse
    /// any other address, and sign-in is not possible.
    InternalPlaintext,
}

/// Deliberately without `Debug`.
#[derive(Clone)]
pub enum Login {
    /// PLAIN where offered, else LOGIN.
    Password {
        username: String,
        password: Zeroizing<String>,
    },
    /// XOAUTH2. The token is fixed: build a new transport when it is renewed.
    OAuth2 {
        username: String,
        token: Zeroizing<String>,
    },
}

#[derive(Clone)]
pub struct SmtpAccount {
    /// A host name or IP address. The server's certificate must be valid for exactly this.
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// When not empty, only these are trusted, and the system's authorities are not.
    pub authorities: Vec<CertificateDer<'static>>,
    pub login: Option<Login>,
    /// The name to give in EHLO.
    pub hello: DomainName,
    pub max_connections: NonZeroUsize,
}

#[derive(Debug, thiserror::Error)]
pub enum InvalidAccount {
    #[error("the host is not a valid name or address")]
    Host(#[from] InvalidDnsNameError),
    #[error("sign-in needs an encrypted connection")]
    LoginWithoutTls,
    #[error("the certificate authorities cannot be used")]
    Tls(#[from] rustls::Error),
}

/// One account. Clones nothing per message and keeps idle connections for the next one.
pub struct SmtpTransport {
    pool: Arc<Pool>,
}

impl SmtpTransport {
    /// Reads the system's certificate authorities from disk if the account names none.
    pub fn new(
        account: SmtpAccount,
        connector: Arc<dyn Connector>,
    ) -> Result<Self, InvalidAccount> {
        let name = ServerName::try_from(account.host.clone())?;
        let tls = if account.security == Security::InternalPlaintext {
            if account.login.is_some() {
                return Err(InvalidAccount::LoginWithoutTls);
            }
            None
        } else {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?;
            let config = if account.authorities.is_empty() {
                config.with_platform_verifier()?
            } else {
                let mut roots = rustls::RootCertStore::empty();
                for authority in &account.authorities {
                    roots.add(authority.clone())?;
                }
                config.with_root_certificates(roots)
            };
            let config = Arc::new(config.with_no_client_auth());
            Some((TlsConnector::from(config), name))
        };
        Ok(Self {
            pool: Arc::new(Pool::new(account, tls, connector)),
        })
    }

    async fn deliver(
        &self,
        message: &OutboundMessage<'_>,
        commit: &mut dyn CommitPoint,
    ) -> SendReport {
        let mut addresses: Vec<&str> = message.recipients.iter().map(|r| r.as_str()).collect();
        if let EnvelopeSender::Mailbox(sender) = message.sender {
            addresses.push(sender.as_str());
        }
        let secrets = Secrets {
            account: self.pool.secrets(),
            message: &addresses,
        };
        let mut attempt = Attempt {
            message,
            secrets,
            decided: vec![None; message.recipients.len()],
        };
        let rest = match attempt.run(&self.pool, commit).await {
            Ok(rest) => rest,
            Err(failure) => attempt.explain(failure),
        };
        attempt.report(rest)
    }
}

impl Transport for SmtpTransport {
    fn send<'a>(
        &'a self,
        message: OutboundMessage<'a>,
        commit: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(async move { self.deliver(&message, commit).await })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async move {
            let mut steps = Vec::new();
            match self.pool.connect(&mut steps).await {
                Ok(connection) => connection.quit().await,
                Err(failure) => {
                    let secrets = Secrets {
                        account: self.pool.secrets(),
                        message: &[],
                    };
                    if let Some(step) = steps.last_mut() {
                        step.status = TestStatus::Failed;
                        step.detail = failure.describe(&secrets);
                    }
                }
            }
            for name in connection::STEPS {
                if !steps.iter().any(|step| step.name == name) {
                    steps.push(TestStep {
                        name,
                        status: TestStatus::Skipped,
                        detail: String::new(),
                        duration: std::time::Duration::ZERO,
                    });
                }
            }
            steps
        })
    }
}

/// What applies to every recipient without a result of its own.
struct Rest {
    outcome: RecipientOutcome,
    level: RejectionLevel,
    reply: Option<Reply>,
}

struct Attempt<'a> {
    message: &'a OutboundMessage<'a>,
    secrets: Secrets<'a>,
    /// Recipients refused one by one. They keep this result whatever happens later.
    decided: Vec<Option<(RecipientOutcome, Reply)>>,
}

impl Attempt<'_> {
    async fn run(
        &mut self,
        pool: &Arc<Pool>,
        commit: &mut dyn CommitPoint,
    ) -> Result<Rest, Failure> {
        if let Content::Structured(_) = self.message.content {
            return Err(Failure::Unsuitable("structured_content"));
        }
        // Opened first: when storage fails, no connection is disturbed.
        let mut body = self.open_body().await?;
        let _permit = pool.permit().await;
        let mut connection = loop {
            let idle = pool.take_idle().await;
            let was_idle = idle.is_some();
            let mut connection = match idle {
                Some(connection) => connection,
                None => pool.connect(&mut Vec::new()).await?,
            };
            match self.envelope(&mut connection).await {
                Ok(()) => break connection,
                // The server may close an idle connection at any time. No transaction was open,
                // so another connection can take over.
                Err(failure)
                    if was_idle && !connection.has_transaction() && failure.is_disconnect() => {}
                Err(failure) => {
                    pool.put_back(connection);
                    return Err(failure);
                }
            }
        };
        if self.decided.iter().all(Option::is_some) {
            if connection.reset().await.is_ok() {
                pool.put_back(connection);
            }
            // Never used: every recipient has its own result.
            return Ok(Rest {
                outcome: RecipientOutcome::PreSubmissionFailure,
                level: RejectionLevel::Recipient,
                reply: None,
            });
        }
        if let Err(failure) = connection.start_data().await {
            if connection.reset().await.is_ok() {
                pool.put_back(connection);
            }
            return Err(failure);
        }
        connection.send_body(body.as_mut()).await?;
        if commit.commit().await.is_err() {
            // Dropping the connection without the final dot makes the server discard the message.
            return Err(Failure::Broken("commit_refused", String::new()));
        }
        let reply = connection.finish_data().await;
        let rest = match &reply {
            Ok(reply) if reply.code / 100 == 2 => Rest {
                outcome: RecipientOutcome::Accepted,
                level: RejectionLevel::Account,
                reply: Some(reply.sanitized(&self.secrets)),
            },
            Ok(reply) => {
                let reply = reply.sanitized(&self.secrets);
                Rest {
                    outcome: classify(Stage::Message, &reply),
                    level: RejectionLevel::Account,
                    reply: Some(reply),
                }
            }
            Err(failure) => {
                tracing::warn!(event = "smtp.client.outcome_unknown", attempt = %self.message.attempt, reason = failure.reason());
                Rest {
                    outcome: RecipientOutcome::Unknown,
                    level: RejectionLevel::Account,
                    reply: None,
                }
            }
        };
        if reply.is_ok() {
            pool.put_back(connection);
        }
        Ok(rest)
    }

    async fn open_body(&self) -> Result<Box<dyn PayloadReader>, Failure> {
        let opened = self.message.body.open().await;
        opened.map_err(|_| Failure::Broken("payload_unreadable", String::new()))
    }

    /// Everything up to the RCPT replies. Fills `decided` for recipients that were refused.
    async fn envelope(&mut self, connection: &mut Connection) -> Result<(), Failure> {
        let size = self.message.body.plain_size();
        if connection.max_size().is_some_and(|max| size > max) {
            return Err(Failure::Unsuitable("message_exceeds_server_limit"));
        }
        if !connection.takes_eight_bit() && self.has_eight_bit().await? {
            return Err(Failure::Unsuitable("server_lacks_8bitmime"));
        }
        let replies = connection
            .envelope(self.message.sender, self.message.recipients, size)
            .await?;
        for (decided, reply) in self.decided.iter_mut().zip(replies) {
            if reply.code / 100 != 2 {
                let reply = reply.sanitized(&self.secrets);
                *decided = Some((classify(Stage::Recipient, &reply), reply));
            }
        }
        Ok(())
    }

    /// Reads the whole body, but only for the rare server without 8BITMIME.
    async fn has_eight_bit(&self) -> Result<bool, Failure> {
        let mut body = self.open_body().await?;
        while let Some(chunk) = next_chunk(body.as_mut()).await? {
            if !chunk.is_ascii() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn explain(&self, failure: Failure) -> Rest {
        tracing::info!(event = "smtp.client.not_sent", attempt = %self.message.attempt, reason = failure.reason());
        let (outcome, level, reply) = match failure {
            Failure::Refused(stage, reply) => {
                let reply = reply.sanitized(&self.secrets);
                (
                    classify(stage, &reply),
                    RejectionLevel::Account,
                    Some(reply),
                )
            }
            Failure::Broken(..) => (
                RecipientOutcome::PreSubmissionFailure,
                RejectionLevel::Account,
                None,
            ),
            // Another account may be able to send it, and this one is not to blame.
            Failure::Unsuitable(_) => (
                RecipientOutcome::TransientRejection,
                RejectionLevel::Recipient,
                None,
            ),
            // No server may ever get this content.
            Failure::Unsendable => (
                RecipientOutcome::PermanentRejection,
                RejectionLevel::Recipient,
                None,
            ),
        };
        Rest {
            outcome,
            level,
            reply,
        }
    }

    fn report(self, rest: Rest) -> SendReport {
        SendReport {
            recipients: self
                .decided
                .into_iter()
                .map(|decided| match decided {
                    Some((outcome, reply)) => (outcome, Some(reply)),
                    None => (rest.outcome, rest.reply.clone()),
                })
                .collect(),
            level: rest.level,
            // SMTP has no field for it; the reply text usually names one.
            upstream_id: None,
            reply: rest.reply,
            retry_after: None,
            figures: Vec::new(),
        }
    }
}

async fn next_chunk(body: &mut dyn PayloadReader) -> Result<Option<Bytes>, Failure> {
    let chunk = body.next_chunk().await;
    chunk.map_err(|_| Failure::Broken("payload_unreadable", String::new()))
}
