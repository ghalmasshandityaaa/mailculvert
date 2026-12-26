//! The queues of ElasticMQ, which speaks the protocol of SQS.
//!
//! It checks no signature, has no TLS, throttles nothing and never delivers twice by itself, so none of that is
//! proven here.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    ports::{BoxFuture, TestStatus},
    sources::{SourceKinds, SourceState, StoredSource},
};
use mailculvert_providers::{
    egress::Egress,
    http::{HeaderMap, HeaderValue, HttpClient, HttpLimits, HttpRequest, Method},
};
use serde_json::{Value, json};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

use crate::{
    kit::{Harness, message, messages},
    relay::{Relay, STARTUP, limit},
    scenarios,
    world::{
        CANARY, Connection, Installation, Mood, World, assert_clean_logs, assert_no_canary, until,
    },
};

const ACCOUNT: &str = "000000000000";
const CONFIGURATION: &str = r#"include classpath("application.conf")
rest-sqs { enabled = true, bind-port = 9324, bind-hostname = "0.0.0.0", sqs-limits = relaxed }
"#;

/// Calls the server. Without a signature.
#[derive(Clone)]
struct Api {
    http: HttpClient,
    port: u16,
}

impl Api {
    fn new(port: u16) -> Self {
        let egress = Egress::from_system().unwrap();
        let egress = egress.allowing("127.0.0.1", port).unwrap();
        let limits = HttpLimits {
            time: Duration::from_secs(30),
            body: 64 * 1024 * 1024,
        };
        let http = HttpClient::new(egress, Vec::new(), limits).unwrap();
        Self { http, port }
    }

    /// `None` when the server is gone.
    async fn send(&self, action: &str, body: Vec<u8>) -> Option<(u16, Vec<u8>)> {
        let mut headers = HeaderMap::new();
        let target = format!("AmazonSQS.{action}");
        headers.insert("x-amz-target", target.parse().unwrap());
        let kind = HeaderValue::from_static("application/x-amz-json-1.0");
        headers.insert("content-type", kind);
        let request = HttpRequest {
            method: Method::POST,
            url: format!("http://127.0.0.1:{}/", self.port).parse().unwrap(),
            headers,
            body: body.into(),
        };
        let response = self.http.fetch(request).await.ok()?;
        let status = response.status.as_u16();
        Some((status, response.body().await.ok()?.to_vec()))
    }

    async fn call(&self, action: &str, body: Value) -> Value {
        let answer = self.send(action, body.to_string().into_bytes()).await;
        let (status, body) = answer.unwrap();
        let said = String::from_utf8_lossy(&body).into_owned();
        assert_eq!(status, 200, "{action}: {said}");
        serde_json::from_slice(&body).unwrap_or_default()
    }
}

/// Messages of which a copy is left when they are deleted, as it happens with SQS: the ID, and the handle once
/// the deletion was asked for.
type Survivors = Arc<Mutex<BTreeMap<String, Option<String>>>>;

/// Stands before the server and hides survivors instead of deleting them. Everything else passes.
async fn door(api: Api, survivors: Survivors) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(pass(stream, api.clone(), Arc::clone(&survivors)));
        }
    });
    port
}

async fn pass(stream: TcpStream, api: Api, survivors: Survivors) -> Option<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let (mut action, mut length, mut is_signed) = (String::new(), 0, false);
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.ok()? == 0 {
                return None;
            }
            let Some((name, value)) = line.trim().split_once(": ") else {
                if line == "\r\n" {
                    break;
                }
                continue;
            };
            match name.to_ascii_lowercase().as_str() {
                "x-amz-target" => action = value.split_once('.')?.1.to_owned(),
                "content-length" => length = value.parse().ok()?,
                "authorization" => is_signed = value.starts_with("AWS4-HMAC-SHA256 Credential=AK"),
                _ => {}
            }
        }
        assert!(is_signed, "{action} is not signed");
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.ok()?;
        if action == "DeleteMessage" {
            let mut asked: Value = serde_json::from_slice(&body).unwrap();
            let handle = asked["ReceiptHandle"].as_str().unwrap().to_owned();
            let mut survivors = survivors.lock().unwrap();
            let survivor = survivors.get_mut(handle.split('#').next().unwrap());
            if let Some(survivor @ None) = survivor {
                *survivor = Some(handle);
                asked["VisibilityTimeout"] = 40_000.into();
                action = "ChangeMessageVisibility".to_owned();
                body = asked.to_string().into_bytes();
            }
        }
        let (status, answer) = api.send(&action, body).await?;
        let head = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\n\r\n",
            answer.len()
        );
        stream.write_all(head.as_bytes()).await.ok()?;
        stream.write_all(&answer).await.ok()?;
        stream.flush().await.ok()?;
    }
}

struct Sqs {
    _container: ContainerAsync<GenericImage>,
    api: Api,
    /// The gateway's way in.
    relay: Relay,
    survivors: Survivors,
    is_fifo: bool,
    round: AtomicU32,
}

impl Sqs {
    async fn start(is_fifo: bool) -> Self {
        let container = GenericImage::new("softwaremill/elasticmq-native", "1.7.1")
            .with_exposed_port(9324.tcp())
            .with_wait_for(WaitFor::message_on_stdout("started in"))
            .with_copy_to("/opt/elasticmq.conf", CONFIGURATION.as_bytes().to_vec())
            .with_host_config_modifier(limit(400))
            .with_startup_timeout(STARTUP)
            .start()
            .await
            .unwrap();
        let api = Api::new(container.get_host_port_ipv4(9324).await.unwrap());
        let survivors = Survivors::default();
        let relay = Relay::start().await;
        relay.lead_to(door(api.clone(), Arc::clone(&survivors)).await);
        Self {
            _container: container,
            api,
            relay,
            survivors,
            is_fifo,
            round: AtomicU32::new(0),
        }
    }

    fn suffix(&self) -> &'static str {
        if self.is_fifo { ".fifo" } else { "" }
    }

    fn queue(&self) -> String {
        let round = self.round.load(Ordering::SeqCst);
        format!("mail-{round}{}", self.suffix())
    }

    fn refusals(&self) -> String {
        let round = self.round.load(Ordering::SeqCst);
        format!("mail-{round}-refused{}", self.suffix())
    }

    fn url(&self, queue: &str) -> String {
        format!("http://127.0.0.1:{}/{ACCOUNT}/{queue}", self.api.port)
    }

    async fn create(&self, queue: &str, mut attributes: Value) {
        if self.is_fifo {
            attributes["FifoQueue"] = "true".into();
        }
        let body = json!({ "QueueName": queue, "Attributes": attributes });
        self.api.call("CreateQueue", body).await;
    }

    async fn create_with_redrive(&self, max_receives: u32) {
        self.create(&self.refusals(), json!({})).await;
        let policy = json!({
            "deadLetterTargetArn": format!("arn:aws:sqs:elasticmq:{ACCOUNT}:{}", self.refusals()),
            "maxReceiveCount": max_receives,
        });
        let attributes = json!({ "RedrivePolicy": policy.to_string() });
        self.create(&self.queue(), attributes).await;
    }

    async fn waiting(&self, queue: &str) -> u64 {
        let body = json!({ "QueueUrl": self.url(queue), "AttributeNames": ["All"] });
        let answer = self.api.call("GetQueueAttributes", body).await;
        let count = |name: &str| {
            let text = answer["Attributes"][name].as_str().unwrap();
            text.parse::<u64>().unwrap()
        };
        count("ApproximateNumberOfMessages")
            + count("ApproximateNumberOfMessagesNotVisible")
            + count("ApproximateNumberOfMessagesDelayed")
    }

    /// Takes everything out of a queue.
    async fn take(&self, queue: &str) -> Vec<Value> {
        let mut taken = Vec::new();
        while self.waiting(queue).await > 0 {
            let body = json!({
                "QueueUrl": self.url(queue), "MaxNumberOfMessages": 10,
                "MessageSystemAttributeNames": ["All"], "MessageAttributeNames": ["All"],
            });
            let mut answer = self.api.call("ReceiveMessage", body).await;
            for message in answer["Messages"].as_array_mut().unwrap() {
                let body = json!({
                    "QueueUrl": self.url(queue), "ReceiptHandle": message["ReceiptHandle"],
                });
                self.api.call("DeleteMessage", body).await;
                taken.push(message.take());
            }
        }
        taken
    }

    fn entry(&self, name: &str, body: &str) -> Value {
        let mut entry = json!({ "MessageBody": body });
        if self.is_fifo {
            entry["MessageGroupId"] = name.into();
            entry["MessageDeduplicationId"] = name.into();
        }
        entry
    }
}

impl Harness for Sqs {
    fn connection(&self) -> Connection {
        Connection {
            kind: "sqs",
            settings: json!({
                "host": "127.0.0.1", "port": self.relay.port, "tls": "none", "region": "elasticmq",
                "account": ACCOUNT, "queue": self.queue(), "access_key_id": "AKCANARY",
                "visibility_seconds": 10, "allow_internal_destination": true,
            }),
            password: Some("canary-secret-key".to_owned()),
        }
    }

    fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
        Box::pin(async {
            self.round.fetch_add(1, Ordering::SeqCst);
            self.survivors.lock().unwrap().clear();
            self.create_with_redrive(1000).await;
        })
    }

    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let url = self.url(&self.queue());
            for (batch, messages) in messages.chunks(10).enumerate() {
                let entries = messages.iter().enumerate().map(|(n, (name, body))| {
                    let mut entry = self.entry(name, body);
                    entry["Id"] = format!("{batch}-{n}").into();
                    entry
                });
                let entries: Vec<_> = entries.collect();
                let count = entries.len();
                let body = json!({ "QueueUrl": url, "Entries": entries });
                let sent = self.api.call("SendMessageBatch", body).await;
                let sent = sent["Successful"].as_array().unwrap();
                assert_eq!(sent.len(), count);
                if let [(name, _)] = messages
                    && name == "a"
                {
                    let id = sent[0]["MessageId"].as_str().unwrap().to_owned();
                    self.survivors.lock().unwrap().insert(id, None);
                }
            }
        })
    }

    /// The copy that was left appears again.
    fn deliver_again<'a>(&'a self, (name, _): &'a (String, String)) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            assert_eq!(name, "a");
            let survivor = std::mem::take(&mut *self.survivors.lock().unwrap());
            let handle = survivor.into_values().next().unwrap().unwrap();
            let body = json!({
                "QueueUrl": self.url(&self.queue()), "ReceiptHandle": handle, "VisibilityTimeout": 0,
            });
            self.api.call("ChangeMessageVisibility", body).await;
        })
    }

    fn left(&self) -> BoxFuture<'_, u64> {
        Box::pin(async {
            let waiting = self.waiting(&self.queue()).await;
            let survivors = self.survivors.lock().unwrap();
            waiting - survivors.values().flatten().count() as u64
        })
    }

    fn refused(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async {
            let taken = self.take(&self.refusals()).await;
            let code = |message: &Value| {
                let attribute = &message["MessageAttributes"]["x-mailculvert-refusal"];
                attribute["StringValue"].as_str().unwrap().to_owned()
            };
            taken.iter().map(code).collect()
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async { self.relay.cut() })
    }
}

mod containers {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqs() {
        scenarios::run(&Sqs::start(false).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqs_fifo() {
        scenarios::run(&Sqs::start(true).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqs_ten_thousand_with_crashes() {
        scenarios::ten_thousand(&Sqs::start(false).await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_particular_to_sqs() {
        let source = Sqs::start(false).await;
        weak_connections(&source).await;
        attributes_of_a_message(&source).await;
        without_a_redrive_policy(&source).await;
        a_dead_letter_queue_that_does_not_work(&source).await;
        sqs_moves_what_came_too_often(&source).await;
        visibility_outlives_a_slow_gateway(&source).await;
        assert_clean_logs();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_deduplication_id_counts_longer_than_at_sqs() {
        let source = Sqs::start(true).await;
        let installation = Installation::create().await;
        source.clear(&installation).await;
        let world = installation.start(&source.connection(), Mood::Normal).await;
        source.publish(&messages("m", 3)).await;
        until("all are stored", async || {
            installation.messages().await == 3
        })
        .await;
        until("the queue is empty", async || source.left().await == 0).await;
        // A new queue of the same name has forgotten the IDs, like SQS after five minutes.
        let queue = json!({ "QueueUrl": source.url(&source.queue()) });
        source.api.call("DeleteQueue", queue).await;
        source.create_with_redrive(1000).await;
        source.publish(&messages("m", 4)).await;
        until("the new one is stored", async || {
            installation.messages().await == 4
        })
        .await;
        until("the others are recognized", async || {
            world.health().duplicates == 3
        })
        .await;
        world.stop().await;
    }
}

/// Whether the test passes, and what it says.
async fn test(world: &World, connection: &Connection) -> (bool, String) {
    let stored = StoredSource {
        record: connection.record(),
        secrets: connection.secrets(),
    };
    let mut steps = world.instances[0].test(stored).await.unwrap();
    assert_no_canary(&format!("{steps:?}"));
    let last = steps.pop().unwrap();
    (last.status == TestStatus::Passed, last.detail)
}

async fn weak_connections(source: &Sqs) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("m")]).await;
    let good = source.connection();
    let missing = good
        .clone()
        .with("queue", json!(format!("{CANARY}-nowhere")));
    let world = installation.start(&missing, Mood::Normal).await;
    until("the source fails", async || {
        world.state() == Some(SourceState::Failing)
    })
    .await;
    let (passed, said) = test(&world, &good).await;
    assert!(passed && said.contains("has a dead-letter queue"), "{said}");
    for (bad, expected) in [
        (missing, "the queue cannot be used (code QueueDoesNotExist)"),
        (
            good.clone().with("allow_internal_destination", json!(null)),
            "a connection without encryption",
        ),
        (
            good.clone().with("tls", json!("verify")),
            "the TLS handshake failed",
        ),
        // The environment of this process has none.
        (
            good.clone().with("credentials", json!("role")),
            "the gateway's container has no role",
        ),
        (
            good.clone()
                .with("credentials", json!("role"))
                .with("allow_internal_destination", json!(null)),
            "credentials: An instance administrator",
        ),
    ] {
        let (passed, said) = test(&world, &bad).await;
        assert!(!passed && said.starts_with(expected), "{expected}: {said}");
    }
    assert_eq!(source.left().await, 1);
    world.stop().await;
}

async fn attributes_of_a_message(source: &Sqs) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let envelope = json!({
        "version": "v1", "sender": "shop@example.com", "recipients": ["ann@example.net"],
    });
    let mime =
        "From: shop@example.com\r\nMessage-ID: <1@example.com>\r\nSubject: canary\r\n\r\nHello\r\n";
    let text = |text: String| json!({ "DataType": "String", "StringValue": text });
    for body in [
        json!({
            "QueueUrl": source.url(&source.queue()), "MessageBody": mime,
            "MessageAttributes": { "mailculvert-envelope": text(envelope.to_string()) },
        }),
        json!({
            "QueueUrl": source.url(&source.queue()), "MessageBody": "canary, not JSON",
            "MessageAttributes": { "order": text("7".to_owned()) },
        }),
    ] {
        source.api.call("SendMessage", body).await;
    }
    let world = installation.start(&source.connection(), Mood::Normal).await;
    until("one is stored", async || installation.messages().await == 1).await;
    until("one is refused", async || world.health().refused == 1).await;
    let sql = "SELECT COUNT(*) FROM messages WHERE external_message_id = '<1@example.com>'";
    assert_eq!(installation.count(sql).await, 1);
    world.stop().await;
    let refused = source.take(&source.refusals()).await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["Body"], "canary, not JSON");
    let attributes = &refused[0]["MessageAttributes"];
    assert_eq!(attributes["order"]["StringValue"], "7");
    assert!(attributes["x-mailculvert-reason"]["StringValue"].is_string());
}

async fn without_a_redrive_policy(source: &Sqs) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.create("plain", json!({})).await;
    for body in ["canary, not JSON", &message("good").1] {
        let body = json!({ "QueueUrl": source.url("plain"), "MessageBody": body });
        source.api.call("SendMessage", body).await;
    }
    let connection = source.connection().with("queue", json!("plain"));
    let world = installation.start(&connection, Mood::Normal).await;
    until("one is refused", async || world.health().refused == 1).await;
    until("one is stored", async || installation.messages().await == 1).await;
    until("the queue is empty", async || {
        source.waiting("plain").await == 0
    })
    .await;
    assert_eq!(world.journal.quarantined.lock().unwrap().len(), 1);
    let (passed, said) = test(&world, &connection).await;
    assert!(passed && said.contains("no redrive policy"), "{said}");
    world.stop().await;
}

async fn a_dead_letter_queue_that_does_not_work(source: &Sqs) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    let refusals = json!({ "QueueUrl": source.url(&source.refusals()) });
    source.api.call("DeleteQueue", refusals).await;
    let world = installation.start(&source.connection(), Mood::Normal).await;
    let bad = ("bad".to_owned(), "canary, not JSON".to_owned());
    source.publish(&[bad]).await;
    source.publish(&messages("m", 5)).await;
    until("the others are stored", async || {
        installation.messages().await == 5
    })
    .await;
    until("it is reported", async || {
        let problem = world.health().problem;
        problem.is_some_and(|text| text.contains("refused messages"))
    })
    .await;
    assert_eq!((source.left().await, world.health().refused), (1, 0));
    source.create(&source.refusals(), json!({})).await;
    until("it is refused", async || world.health().refused == 1).await;
    until("the queue is empty", async || source.left().await == 0).await;
    world.stop().await;
    assert_eq!(source.refused().await, ["validation_failed"]);
}

/// The queue's own rule, which works without the gateway.
async fn sqs_moves_what_came_too_often(source: &Sqs) {
    let installation = Installation::create().await;
    source.round.fetch_add(1, Ordering::SeqCst);
    source.create_with_redrive(3).await;
    source.publish(&[message("bad")]).await;
    let mood = Mood::FailFor("bad".to_owned());
    let world = installation.start(&source.connection(), mood).await;
    until("SQS has moved it", async || {
        source.waiting(&source.refusals()).await == 1
    })
    .await;
    assert_eq!((world.health().retried, world.health().refused), (3, 0));
    let (passed, said) = test(&world, &source.connection()).await;
    assert!(passed && said.contains("maxReceiveCount is low"), "{said}");
    world.stop().await;
}

/// Longer than the visibility timeout, which must therefore be renewed: SQS gives the message to nobody else.
async fn visibility_outlives_a_slow_gateway(source: &Sqs) {
    let installation = Installation::create().await;
    source.clear(&installation).await;
    source.publish(&[message("m")]).await;
    let slow = Mood::Slow(Duration::from_secs(14));
    let mut world = installation.start(&source.connection(), slow).await;
    world.add_instance();
    until("it is stored", async || installation.messages().await == 1).await;
    until("it is settled", async || source.left().await == 0).await;
    let counts = world.instances.iter().map(|instance| {
        let health = instance.health().remove(0);
        (health.accepted, health.duplicates)
    });
    let sum = counts.fold((0, 0), |sum, (accepted, duplicates)| {
        (sum.0 + accepted, sum.1 + duplicates)
    });
    assert_eq!(sum, (1, 0));
    world.stop().await;
}
