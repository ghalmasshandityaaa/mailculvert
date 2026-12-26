//! RabbitMQ 4 with a quorum queue, over TLS.

#[cfg(feature = "containers")]
/// A certificate for 127.0.0.1 that signs itself, and its key. PEM.
pub fn certificate() -> (String, String) {
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    (made.cert.pem(), made.signing_key.serialize_pem())
}

#[cfg(feature = "containers")]
mod containers {
    use std::time::Duration;

    use lapin::{
        BasicProperties, Channel, ConnectionProperties,
        options::{
            BasicGetOptions, BasicPublishOptions, ConfirmSelectOptions, QueueDeclareOptions,
            QueueDeleteOptions,
        },
        types::{AMQPValue, FieldTable},
    };
    use mailculvert_app::{
        ports::{BoxFuture, TestStatus},
        sources::{SourceKinds, SourceState, StoredSource},
    };
    use mailculvert_domain::{error::ErrorCode, id::SourceId};
    use mailculvert_testkit::fixture;
    use serde_json::json;
    use testcontainers::{
        ContainerAsync, GenericImage, ImageExt,
        core::{ExecCommand, IntoContainerPort, WaitFor},
        runners::AsyncRunner,
    };

    use super::certificate;
    use crate::{
        kit::{Harness, document, message, messages},
        scenarios,
        world::{
            CANARY, Connection, Installation, Mood, assert_clean_logs, assert_no_canary, until,
        },
    };

    const PASSWORD: &str = "canary-broker-password";
    const QUEUE: &str = "mail";
    const REFUSED: &str = "mail-refused";
    const CONFIGURATION: &str = "listeners.tcp.default = 5672
listeners.ssl.default = 5671
ssl_options.cacertfile = /cert.pem
ssl_options.certfile = /cert.pem
ssl_options.keyfile = /key.pem
ssl_options.verify = verify_none
default_user = shop
default_pass = canary-broker-password
";

    struct RabbitMq {
        container: ContainerAsync<GenericImage>,
        /// Without encryption, for the application.
        port: u16,
        connection: Connection,
    }

    impl RabbitMq {
        async fn start() -> Self {
            let (certificate, key) = certificate();
            let container = GenericImage::new("rabbitmq", "4.3.9-management-alpine")
                .with_exposed_port(5671.tcp())
                .with_exposed_port(5672.tcp())
                .with_wait_for(WaitFor::message_on_stdout("Server startup complete"))
                .with_copy_to("/cert.pem", certificate.clone().into_bytes())
                .with_copy_to("/key.pem", key.into_bytes())
                .with_copy_to(
                    "/etc/rabbitmq/conf.d/90-test.conf",
                    CONFIGURATION.as_bytes().to_vec(),
                )
                // How often a quorum queue counts its messages for `left`. The default is 5 seconds.
                .with_env_var(
                    "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS",
                    "-rabbit quorum_tick_interval 200",
                )
                .with_startup_timeout(Duration::from_secs(120))
                .start()
                .await
                .unwrap();
            let port = container.get_host_port_ipv4(5672).await.unwrap();
            let encrypted = container.get_host_port_ipv4(5671).await.unwrap();
            Self {
                container,
                port,
                connection: Connection {
                    kind: "rabbitmq",
                    settings: json!({
                        "host": "127.0.0.1", "port": encrypted, "tls": "verify", "username": "shop",
                        "certificate_authorities": certificate, "queue": QUEUE,
                        "dead_letter_queue": REFUSED, "allow_internal_destination": true,
                    }),
                    password: Some(PASSWORD.to_owned()),
                },
            }
        }

        /// A new connection each time, because `disconnect` ends all of them.
        async fn channel(&self) -> (lapin::Connection, Channel) {
            let uri = format!("amqp://shop:{PASSWORD}@127.0.0.1:{}/%2f", self.port);
            let options = ConnectionProperties::default();
            let connection = lapin::Connection::connect(&uri, options).await.unwrap();
            let channel = connection.create_channel().await.unwrap();
            channel
                .confirm_select(ConfirmSelectOptions::default())
                .await
                .unwrap();
            (connection, channel)
        }

        async fn send(&self, body: &str, properties: BasicProperties) {
            let (_connection, channel) = self.channel().await;
            let options = BasicPublishOptions::default();
            let sent = channel.basic_publish(
                "".into(),
                QUEUE.into(),
                options,
                body.as_bytes(),
                properties,
            );
            assert!(sent.await.unwrap().await.unwrap().is_ack());
        }

        /// New and empty queues, with these arguments for the one that is read.
        async fn declare(&self, arguments: &[(&str, AMQPValue)]) {
            let (_connection, channel) = self.channel().await;
            for (queue, arguments) in [(QUEUE, arguments), (REFUSED, &[])] {
                let options = QueueDeleteOptions::default();
                channel.queue_delete(queue.into(), options).await.unwrap();
                self.declare_queue(queue, arguments).await;
            }
        }

        async fn declare_queue(&self, queue: &str, arguments: &[(&str, AMQPValue)]) {
            let (_connection, channel) = self.channel().await;
            let mut table = FieldTable::default();
            table.insert(
                "x-queue-type".into(),
                AMQPValue::LongString("quorum".into()),
            );
            for (name, value) in arguments {
                table.insert((*name).into(), value.clone());
            }
            let options = QueueDeclareOptions::durable();
            channel
                .queue_declare(queue.into(), options, table)
                .await
                .unwrap();
        }

        async fn control(&self, command: &[&str]) -> String {
            let arguments = ["rabbitmqctl", "-q"].iter().chain(command).copied();
            let mut done = self
                .container
                .exec(ExecCommand::new(arguments))
                .await
                .unwrap();
            String::from_utf8(done.stdout_to_vec().await.unwrap()).unwrap()
        }

        /// Takes the refused messages out and returns them.
        async fn take_refused(&self) -> Vec<(BasicProperties, Vec<u8>)> {
            let (_connection, channel) = self.channel().await;
            let mut taken = Vec::new();
            let options = BasicGetOptions { no_ack: true };
            while let Some(got) = channel.basic_get(REFUSED.into(), options).await.unwrap() {
                taken.push((got.delivery.properties, got.delivery.data));
            }
            taken
        }
    }

    impl Harness for RabbitMq {
        fn connection(&self) -> Connection {
            self.connection.clone()
        }

        fn clear<'a>(&'a self, _: &'a Installation) -> BoxFuture<'a, ()> {
            Box::pin(self.declare(&[("x-delivery-limit", AMQPValue::LongInt(-1))]))
        }

        fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let (_connection, channel) = self.channel().await;
                for (name, body) in messages {
                    let properties = BasicProperties::default()
                        .with_message_id(name.as_str().into())
                        .with_delivery_mode(2);
                    let options = BasicPublishOptions::default();
                    let body = body.as_bytes();
                    let sent =
                        channel.basic_publish("".into(), QUEUE.into(), options, body, properties);
                    sent.await.unwrap();
                }
                assert!(channel.wait_for_confirms().await.unwrap().is_empty());
            })
        }

        /// As a producer does that saw no confirm.
        fn deliver_again<'a>(&'a self, message: &'a (String, String)) -> BoxFuture<'a, ()> {
            self.publish(std::slice::from_ref(message))
        }

        fn left(&self) -> BoxFuture<'_, u64> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                let list = self
                    .control(&["list_queues", "name", "messages", "--no-table-headers"])
                    .await;
                let line = list.lines().find_map(|line| line.strip_prefix("mail\t"));
                line.unwrap().trim().parse().unwrap()
            })
        }

        fn refused(&self) -> BoxFuture<'_, Vec<String>> {
            Box::pin(async {
                let taken = self.take_refused().await;
                let codes = taken.iter().map(|(properties, _)| {
                    let headers = properties.headers().clone().unwrap();
                    match headers.inner().get("x-mailculvert-refusal") {
                        Some(AMQPValue::LongString(code)) => code.to_string(),
                        other => panic!("{other:?}"),
                    }
                });
                codes.collect()
            })
        }

        fn disconnect(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {
                self.control(&["close_all_connections", "test"]).await;
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rabbitmq() {
        scenarios::run(&RabbitMq::start().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rabbitmq_ten_thousand_with_crashes() {
        scenarios::ten_thousand(&RabbitMq::start().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_particular_to_rabbitmq() {
        let source = RabbitMq::start().await;
        weak_connections(&source).await;
        envelope_in_a_header(&source).await;
        refused_messages(&source).await;
        the_prefetch_follows_the_number_of_sources(&source).await;
        without_a_dead_letter_queue(&source).await;
        a_missing_dead_letter_queue(&source).await;
        an_outage_uses_up_no_deliveries(&source).await;
        assert_clean_logs();
    }

    async fn weak_connections(source: &RabbitMq) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        source.publish(&[message("a")]).await;
        let good = source.connection();
        let mut wrong_password = good.clone();
        wrong_password.password = Some(format!("{CANARY}-wrong"));
        let world = installation.start(&wrong_password, Mood::Normal).await;
        until("the refusal is known", async || {
            world.health().credentials_refused
        })
        .await;
        until("the source fails", async || {
            world.state() == Some(SourceState::Failing)
        })
        .await;
        let test = async |connection: &Connection| {
            let stored = StoredSource {
                record: connection.record(),
                secrets: connection.secrets(),
            };
            let steps = world.instances[0].test(stored).await.unwrap();
            assert_no_canary(&format!("{steps:?}"));
            let failed = steps
                .into_iter()
                .find(|step| step.status == TestStatus::Failed);
            failed.map(|step| step.detail)
        };
        assert_eq!(test(&good).await, None);
        for (bad, expected) in [
            (wrong_password, "the connection or the sign-in failed"),
            (
                good.clone().with("certificate_authorities", json!(null)),
                "the TLS handshake failed",
            ),
            (
                good.clone().with("host", json!("localhost")),
                "the TLS handshake failed",
            ),
            (
                good.clone().with("allow_internal_destination", json!(null)),
                "the host has",
            ),
            (
                good.clone().with("queue", json!("nowhere")),
                "the queue cannot be used",
            ),
            (
                good.clone().with("dead_letter_queue", json!("nowhere")),
                "the queue for refused",
            ),
        ] {
            let problem = test(&bad).await.unwrap();
            assert!(problem.starts_with(expected), "{problem}");
        }
        assert_eq!(source.left().await, 1);
        world.stop().await;
    }

    async fn envelope_in_a_header(source: &RabbitMq) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        let envelope = json!({
            "version": "v1", "sender": "shop@example.com", "recipients": ["ann@example.net"],
        });
        let mut headers = FieldTable::default();
        let text = AMQPValue::LongString(envelope.to_string().into());
        headers.insert("mailculvert-envelope".into(), text);
        let properties = BasicProperties::default()
            .with_message_id("raw".into())
            .with_headers(headers);
        let mime = "From: shop@example.com\r\nMessage-ID: <1@example.com>\r\nSubject: canary\r\n\r\nHello\r\n";
        source.send(mime, properties).await;
        let world = installation.start(&source.connection(), Mood::Normal).await;
        until("it is stored", async || installation.messages().await == 1).await;
        let sql = "SELECT COUNT(*) FROM messages WHERE external_message_id = '<1@example.com>'";
        assert_eq!(installation.count(sql).await, 1);
        world.stop().await;
    }

    /// The copy keeps what the producer set, also a user ID that only the producer may use.
    async fn refused_messages(source: &RabbitMq) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        let properties = BasicProperties::default()
            .with_message_id("bad".into())
            .with_user_id("shop".into())
            .with_content_type("text/plain".into());
        source.send("canary, not JSON", properties.clone()).await;
        // Nothing would tell a redelivery of this one apart.
        source
            .send(&document("a").to_string(), BasicProperties::default())
            .await;
        source
            .send(
                "canary, not JSON",
                properties.with_message_id("bad2".into()),
            )
            .await;
        let world = installation.start(&source.connection(), Mood::Normal).await;
        until("they are refused", async || world.health().refused == 3).await;
        until("the queue is empty", async || source.left().await == 0).await;
        world.stop().await;
        let refused = source.take_refused().await;
        assert_eq!(refused.len(), 3);
        let id = |properties: &BasicProperties| properties.message_id().clone();
        let first = refused
            .iter()
            .find(|(properties, _)| id(properties) == Some("bad".into()));
        let (properties, body) = first.unwrap();
        assert_eq!(body, b"canary, not JSON");
        assert_eq!(*properties.content_type(), Some("text/plain".into()));
        assert_eq!(installation.messages().await, 0);
    }

    /// On the same connection, and without losing what the broker has sent already.
    async fn the_prefetch_follows_the_number_of_sources(source: &RabbitMq) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        let mood = Mood::Slow(Duration::from_millis(20));
        let world = installation.start(&source.connection(), mood).await;
        // For the gateway of the tests, of the 50 in the settings.
        let prefetch_is = async |wanted: &str| {
            let what = format!("a prefetch of {wanted}");
            until(&what, async || {
                let columns = ["list_consumers", "prefetch_count", "--no-table-headers"];
                source.control(&columns).await.trim() == wanted
            })
            .await;
        };
        let connections = async || {
            let list = source.control(&["list_connections", "pid"]).await;
            list.lines().map(str::to_owned).collect::<Vec<_>>()
        };
        prefetch_is("16").await;
        let before = connections().await;
        source.publish(&messages("m", 200)).await;
        let others = (8..11).map(|n| {
            let mut other = source
                .connection()
                .with("host", json!("nowhere.invalid"))
                .record();
            other.id = SourceId::new(fixture::START, [n; 10]);
            other
        });
        world.inputs.set.lock().unwrap().sources.extend(others);
        world.instances[0].refresh();
        prefetch_is("4").await;
        world.inputs.set.lock().unwrap().sources.truncate(1);
        world.instances[0].refresh();
        prefetch_is("16").await;
        until("all are stored", async || {
            installation.messages().await == 200
        })
        .await;
        until("the queue is empty", async || source.left().await == 0).await;
        installation.assert_consistent(200).await;
        assert_eq!(connections().await, before);
        assert_eq!(world.health().duplicates, 0);
        world.stop().await;
    }

    async fn without_a_dead_letter_queue(source: &RabbitMq) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        source
            .publish(&[
                ("bad".to_owned(), "canary, not JSON".to_owned()),
                message("good"),
            ])
            .await;
        let connection = source.connection().with("dead_letter_queue", json!(null));
        let world = installation.start(&connection, Mood::Normal).await;
        until("one is refused", async || world.health().refused == 1).await;
        until("one is stored", async || installation.messages().await == 1).await;
        until("the queue is empty", async || source.left().await == 0).await;
        {
            let quarantined = world.journal.quarantined.lock().unwrap();
            assert_eq!(quarantined.len(), 1);
            assert_eq!(quarantined[0].code, ErrorCode::ValidationFailed);
            assert_eq!(quarantined[0].size, 16);
            assert!(quarantined[0].position.is_some());
        }
        world.stop().await;
        assert!(source.refused().await.is_empty());
    }

    /// The message stays, the others pass, and the dashboard says why.
    async fn a_missing_dead_letter_queue(source: &RabbitMq) {
        let installation = Installation::create().await;
        source.clear(&installation).await;
        let world = installation.start(&source.connection(), Mood::Normal).await;
        until("it runs", async || {
            world.state() == Some(SourceState::Running)
        })
        .await;
        source.control(&["delete_queue", REFUSED]).await;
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
        source.declare_queue(REFUSED, &[]).await;
        until("it is refused", async || world.health().refused == 1).await;
        until("the queue is empty", async || source.left().await == 0).await;
        assert_eq!(world.health().problem, None);
        world.stop().await;
        assert_eq!(source.refused().await, ["validation_failed"]);
    }

    /// With the usual limit of 20 the queue deletes a message that it had to deliver too often. While the
    /// gateway cannot store anything, it must therefore keep the messages instead of returning them.
    async fn an_outage_uses_up_no_deliveries(source: &RabbitMq) {
        let installation = Installation::create().await;
        source
            .declare(&[("x-delivery-limit", AMQPValue::LongInt(2))])
            .await;
        source.publish(&messages("m", 10)).await;
        let mood = Mood::Fail(ErrorCode::StorageUnavailable);
        let world = installation.start(&source.connection(), mood).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(world.state(), Some(SourceState::Waiting));
        world.set_mood(Mood::Normal);
        until("all are stored", async || {
            installation.messages().await == 10
        })
        .await;
        until("the queue is empty", async || source.left().await == 0).await;
        world.stop().await;
    }
}
