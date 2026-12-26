//! Sending with the real client to a real listener.

use std::{net::SocketAddr, sync::Arc};

use mailculvert_app::ports::{
    BoxFuture, CommitPoint, LeaseError, OutboundMessage, PayloadSource, SendReport, Transport,
};
use mailculvert_domain::{
    id::{AttemptId, MessageId},
    submission::{BodyRef, Content, EmailAddress, EnvelopeSender, RawContent},
};
use mailculvert_smtp::{
    client::{Login, Security, SmtpAccount, SmtpTransport, UncheckedConnector},
    server::TlsMode,
};
use tokio::net::TcpListener;

use super::{Fixture, NOW};

struct Always;
impl CommitPoint for Always {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        Box::pin(async { Ok(()) })
    }
}

pub fn account(address: SocketAddr, security: Security) -> SmtpAccount {
    SmtpAccount {
        host: address.ip().to_string(),
        port: address.port(),
        security,
        authorities: vec![],
        login: None,
        hello: "gateway.example.com".parse().unwrap(),
        max_connections: 1.try_into().unwrap(),
    }
}

pub fn login() -> Option<Login> {
    Some(Login::Password {
        username: "app".into(),
        password: "secret".to_owned().into(),
    })
}

pub fn transport(account: SmtpAccount) -> SmtpTransport {
    SmtpTransport::new(account, Arc::new(UncheckedConnector)).unwrap()
}

/// Our own server on a random port, and a client that is set up for it.
pub async fn listen(fixture: &Fixture, mode: TlsMode) -> SmtpTransport {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(Arc::clone(&fixture.server).serve(listener, mode, fixture.shutdown.clone()));
    let security = match mode {
        TlsMode::Implicit => Security::ImplicitTls,
        TlsMode::StartTls => Security::StartTls,
    };
    transport(SmtpAccount {
        authorities: vec![fixture.certificate.der.clone()],
        login: login(),
        ..account(address, security)
    })
}

pub async fn deliver(
    transport: &SmtpTransport,
    recipients: &[EmailAddress],
    body: &dyn PayloadSource,
) -> SendReport {
    let content = Content::RawMime(RawContent {
        body: BodyRef {
            sha256: [0; 32],
            size: body.plain_size(),
        },
        authors: "a@example.com".parse::<EmailAddress>().unwrap().into(),
    });
    let sender = EnvelopeSender::Mailbox("a@example.com".parse().unwrap());
    let message = OutboundMessage {
        message: MessageId::new(NOW, [1; 10]),
        attempt: AttemptId::new(NOW, [1; 10]),
        sender: &sender,
        recipients,
        content: &content,
        body,
        idempotency_key: None,
    };
    transport.send(message, &mut Always).await
}
