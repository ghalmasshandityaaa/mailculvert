//! Client and server together, and with Mailpit.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/deliver.rs"]
mod deliver;
mod support;
#[path = "support/upstream.rs"]
mod upstream;

use std::{net::SocketAddr, time::Duration};

use deliver::*;
use mailculvert_app::ports::{TestStatus, Transport};
use mailculvert_domain::state::RecipientOutcome;
use mailculvert_smtp::{
    client::{Security, SmtpAccount},
    server::TlsMode,
};
use proptest::{
    collection::vec,
    prelude::*,
    strategy::ValueTree,
    test_runner::{Config, TestRunner},
};
use support::*;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use upstream::{Body, addresses};

/// Submit, store with the `Received` header in front, send on: only the header is new.
#[tokio::test]
async fn a_message_passes_through_both_sides_byte_for_byte() {
    let gateway = fixture();
    let provider = fixture_with(|_, identity| identity.allows_null_sender = true);
    let onward = listen(&provider, TlsMode::StartTls).await;
    let mut client = gateway.signed_in().await;
    let original = b"From: a@example.com\r\nSubject:  odd   spacing \r\n\tfolded\r\n\r\n\
        .\x00leading dot\r\n..\r\n\xff\xfe\r\n\r\n \r\n";
    let stuffed = b"From: a@example.com\r\nSubject:  odd   spacing \r\n\tfolded\r\n\r\n\
        ..\x00leading dot\r\n...\r\n\xff\xfe\r\n\r\n \r\n";
    client.ask("MAIL FROM:<a@example.com>", 250).await;
    client.ask("RCPT TO:<b@example.net>", 250).await;
    client.data(stuffed, 250).await;
    let stored = gateway.accepted().remove(0);
    let mut expected = stored.received.clone().into_bytes();
    expected.extend_from_slice(original);
    let to = addresses(&["b@example.net", "suppressed@example.net"]);
    let report = deliver(
        &onward,
        &to,
        &Body::from(&*[stored.received.as_bytes(), &stored.body].concat()),
    )
    .await;
    assert_eq!(report.recipients[0].0, RecipientOutcome::Accepted);
    assert_eq!(report.recipients[1].0, RecipientOutcome::PermanentRejection);
    let arrived = provider.accepted().remove(0);
    assert_eq!(arrived.body, expected);
    assert_eq!(arrived.recipients, ["b@example.net"]);
    assert_eq!(arrived.declared, Some(expected.len() as u64));
}

/// Dot stuffing over a real connection, with any bytes in lines of any allowed length.
#[tokio::test]
async fn random_bodies_arrive_unchanged() {
    let fixture = fixture();
    let transport = listen(&fixture, TlsMode::Implicit).await;
    let to = addresses(&["b@example.net"]);
    let byte = any::<u8>().prop_filter("not a newline", |b| !matches!(b, b'\r' | b'\n'));
    let dots =
        proptest::sample::select(vec![&b"."[..], b"..", b".x", b""]).prop_map(<[u8]>::to_vec);
    let line = prop_oneof![3 => dots, 3 => vec(byte.clone(), 0..60), 1 => vec(byte, 900..=998)];
    let lines = vec(line, 0..60);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        proptest::test_runner::TestRng::deterministic_rng(
            proptest::test_runner::RngAlgorithm::ChaCha,
        ),
    );
    for _ in 0..200 {
        let mut content = b"From: a@example.com\r\n\r\n".to_vec();
        for line in lines.new_tree(&mut runner).unwrap().current() {
            content.extend_from_slice(&line);
            content.extend_from_slice(b"\r\n");
        }
        let report = deliver(&transport, &to, &Body::from(&content[..])).await;
        assert_eq!(report.recipients[0].0, RecipientOutcome::Accepted);
        let arrived = fixture.sink.log.lock().unwrap().accepted.pop().unwrap();
        assert!(arrived.body == content, "{:?}\n{:?}", arrived.body, content);
    }
}

// Mailpit ---------------------------------------------------------------------------------------

struct Mailpit {
    container: ContainerAsync<GenericImage>,
    smtp: SocketAddr,
    http: SocketAddr,
}

async fn mailpit(certificate: &Certificate, arguments: &[&str]) -> Mailpit {
    let tls = ["--smtp-tls-cert", "/cert.pem", "--smtp-tls-key", "/key.pem"];
    let container = GenericImage::new("axllent/mailpit", "v1.35.1")
        .with_exposed_port(1025.tcp())
        .with_exposed_port(8025.tcp())
        .with_wait_for(WaitFor::message_on_either_std("accessible via"))
        .with_copy_to("/cert.pem", certificate.pem.clone().into_bytes())
        .with_copy_to("/key.pem", certificate.key_pem.clone().into_bytes())
        .with_cmd(
            arguments
                .iter()
                .chain(if arguments.is_empty() {
                    &[][..]
                } else {
                    &tls[..]
                })
                .copied(),
        )
        .with_startup_timeout(Duration::from_secs(30))
        .start()
        .await
        .unwrap();
    let smtp = container.get_host_port_ipv4(1025).await.unwrap();
    let http = container.get_host_port_ipv4(8025).await.unwrap();
    let local = |port| SocketAddr::from(([127, 0, 0, 1], port));
    Mailpit {
        smtp: local(smtp),
        http: local(http),
        container,
    }
}

impl Mailpit {
    async fn get(&self, path: &str) -> Vec<u8> {
        let mut stream = TcpStream::connect(self.http).await.unwrap();
        let request = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = vec![];
        stream.read_to_end(&mut response).await.unwrap();
        assert!(
            response.starts_with(b"HTTP/1.0 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        let body = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        response.split_off(body)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mailpit_takes_our_mail_in_every_security_mode() {
    let certificate = certificate(&["localhost", "127.0.0.1"]);
    let content = b"From: a@example.com\r\nTo: b@example.net, c@example.net\r\n\
        Message-ID: <one@example.com>\r\nSubject: dots\r\n\r\n.\r\n..two\r\nb\xc3\xbccher\r\n";
    for (security, arguments) in [
        (Security::InternalPlaintext, &[][..]),
        (
            Security::StartTls,
            &["--smtp-auth-accept-any", "--smtp-require-starttls"][..],
        ),
        (
            Security::ImplicitTls,
            &["--smtp-auth-accept-any", "--smtp-require-tls"][..],
        ),
    ] {
        let mailpit = mailpit(&certificate, arguments).await;
        let encrypted = security != Security::InternalPlaintext;
        let transport = transport(SmtpAccount {
            authorities: vec![certificate.der.clone()],
            login: if encrypted { login() } else { None },
            ..account(mailpit.smtp, security)
        });
        // Mailpit logs that it is ready before its SMTP port is; Docker accepts and resets until then.
        let ready = async {
            while transport
                .test()
                .await
                .iter()
                .any(|s| s.status == TestStatus::Failed)
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(20), ready)
            .await
            .unwrap();
        let to = addresses(&["b@example.net", "c@example.net"]);
        for _ in 0..2 {
            let report = deliver(&transport, &to, &Body::from(&content[..])).await;
            let outcomes: Vec<_> = report.recipients.iter().map(|r| r.0).collect();
            assert_eq!(
                outcomes,
                [RecipientOutcome::Accepted; 2],
                "{security:?} {report:?}"
            );
            let text = report.reply.unwrap().text;
            let id = text.rsplit(' ').next().unwrap();
            let raw = mailpit.get(&format!("/api/v1/message/{id}/raw")).await;
            // Mailpit puts its own fields in front, and must hold ours as they were sent.
            assert!(
                raw.ends_with(content),
                "{security:?}: {}",
                String::from_utf8_lossy(&raw)
            );
        }
        mailpit.container.rm().await.unwrap();
    }
}
