//! Both provider kinds, over the real network path, to a real Mailpit.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used)]

use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use hyper::{HeaderMap, Method};
use mailculvert_app::{
    admin::ALLOW_INTERNAL,
    ports::{
        BoxFuture, CommitPoint, LeaseError, OutboundMessage, PayloadReader, PayloadSource,
        StoreError, TestStatus, Transport,
    },
    runtime::Providers,
};
use mailculvert_domain::{
    id::{AccountId, AttemptId, MessageId},
    state::RecipientOutcome,
    submission::{BodyRef, Content, EmailAddress, EnvelopeSender, RawContent},
    time::Timestamp,
};
use mailculvert_providers::{
    egress::Egress,
    http::{HttpClient, HttpLimits, HttpRequest},
    providers::{AccountSource, ProviderRegistry, SecretUpdate, StoredAccount},
};
use mailculvert_testkit::TestClock;
use serde_json::{Value, json};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use zeroize::Zeroizing;

const NOW: Timestamp = Timestamp::from_micros(0);
const CONTENT: &[u8] = b"From: a@example.com\r\nTo: b@example.net, c@example.net\r\n\
    Message-ID: <one@example.com>\r\nSubject: dots\r\n\r\n.\r\n..two\r\n";

struct One(StoredAccount);
impl AccountSource for One {
    fn load(
        &self,
        _: AccountId,
        _: i64,
    ) -> BoxFuture<'_, Result<Option<StoredAccount>, StoreError>> {
        Box::pin(async { Ok(Some(self.0.clone())) })
    }

    fn save_secret(
        &self,
        _: SecretUpdate,
        _: Zeroizing<String>,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }
}

struct Body(Option<Bytes>);
impl PayloadReader for Body {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async { Ok(self.0.take()) })
    }
}
impl PayloadSource for Body {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async { Ok(Box::new(Self(self.0.clone())) as Box<dyn PayloadReader>) })
    }
    fn plain_size(&self) -> u64 {
        CONTENT.len() as u64
    }
}

#[derive(Default)]
struct Commits(AtomicU32);
impl CommitPoint for Commits {
    fn commit(&mut self) -> BoxFuture<'_, Result<(), LeaseError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(()) })
    }
}

async fn mailpit() -> ContainerAsync<GenericImage> {
    GenericImage::new("axllent/mailpit", "v1.35.1")
        .with_exposed_port(1025.tcp())
        .with_exposed_port(8025.tcp())
        .with_wait_for(WaitFor::message_on_either_std("accessible via"))
        .with_startup_timeout(Duration::from_secs(30))
        .start()
        .await
        .unwrap()
}

async fn transport(provider: &str, settings: Value) -> Arc<dyn Transport> {
    let account = StoredAccount {
        provider: provider.parse().unwrap(),
        settings: settings.as_object().unwrap().clone(),
        secrets: Vec::new(),
        max_connections: NonZeroUsize::MIN,
    };
    let hello = "gateway.example.com".parse().unwrap();
    let egress = Egress::from_system().unwrap();
    let clock = Arc::new(TestClock::new(NOW));
    let registry = ProviderRegistry::new(One(account), egress, hello, clock);
    let id = AccountId::new(NOW, [1; 10]);
    registry.connect(id, 1).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_kinds_deliver_to_mailpit() {
    let container = mailpit().await;
    let smtp = container.get_host_port_ipv4(1025).await.unwrap();
    let http = container.get_host_port_ipv4(8025).await.unwrap();
    let reader = Egress::from_system()
        .unwrap()
        .allowing("127.0.0.1", http)
        .unwrap();
    let limits = HttpLimits {
        time: Duration::from_secs(5),
        body: 100_000,
    };
    let reader = HttpClient::new(reader, vec![], limits).unwrap();
    for (kind, settings) in [
        (
            "mailpit",
            json!({ "host": "localhost", "port": smtp, "tls": "none" }),
        ),
        (
            "smtp",
            json!({ "host": "127.0.0.1", "port": smtp, "tls": "none" }),
        ),
    ] {
        // Without the allowance the same settings lead nowhere.
        let steps = transport(kind, settings.clone()).await.test().await;
        assert_eq!(steps[0].status, TestStatus::Failed, "{kind}");
        assert!(steps[0].detail.contains("without encryption"), "{steps:?}");

        let mut settings = settings;
        settings[ALLOW_INTERNAL] = json!(true);
        let transport = transport(kind, settings).await;
        // Mailpit logs that it is ready before its SMTP port is.
        let ready = async {
            loop {
                let steps = transport.test().await;
                if steps.iter().all(|s| s.status != TestStatus::Failed) {
                    break steps;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let ready = tokio::time::timeout(Duration::from_secs(20), ready).await;
        let passed = ready
            .unwrap()
            .iter()
            .filter(|s| s.status == TestStatus::Passed)
            .count();
        assert_eq!(passed, 2, "connect and greeting");

        let to: Vec<EmailAddress> = ["b@example.net", "c@example.net"]
            .map(|a| a.parse().unwrap())
            .to_vec();
        let mut commits = Commits::default();
        let message = OutboundMessage {
            message: MessageId::new(NOW, [1; 10]),
            attempt: AttemptId::new(NOW, [1; 10]),
            sender: &EnvelopeSender::Mailbox("a@example.com".parse().unwrap()),
            recipients: &to,
            content: &Content::RawMime(RawContent {
                body: BodyRef {
                    sha256: [0; 32],
                    size: CONTENT.len() as u64,
                },
                authors: "a@example.com".parse::<EmailAddress>().unwrap().into(),
            }),
            body: &Body(Some(Bytes::from_static(CONTENT))),
            idempotency_key: None,
        };
        let report = transport.send(message, &mut commits).await;
        let outcomes: Vec<_> = report.recipients.iter().map(|r| r.0).collect();
        assert_eq!(
            outcomes,
            [RecipientOutcome::Accepted; 2],
            "{kind} {report:?}"
        );
        assert_eq!(commits.0.into_inner(), 1);

        let reply = report.reply.unwrap().text;
        let id = reply.rsplit(' ').next().unwrap();
        let url = format!("http://127.0.0.1:{http}/api/v1/message/{id}/raw");
        let request = HttpRequest {
            method: Method::GET,
            url: url.parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        };
        let response = reader.fetch(request).await.unwrap();
        assert_eq!(response.status, 200);
        let raw = response.body().await.unwrap();
        assert!(raw.ends_with(CONTENT), "{kind}");
    }
    container.rm().await.unwrap();
}
