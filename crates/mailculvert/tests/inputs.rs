//! Inputs and alerts of the real program, with a real broker, a real outbox table and a real Mailpit. Needs
//! Docker.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in their helpers"
)]

mod support;

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::hmac;
use axum::{Router, body::Bytes, extract::State, http::HeaderMap, routing::post};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use support::{
    Api, Installation, Login, Mailpit, RECIPIENT, SENDER, Smtp, eventually, message, set_up, within,
};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ExecCommand, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::sleep,
};

const BROKER_PASSWORD: &str = "canary-broker-password";
const TABLE_PASSWORD: &str = "canary-table-password";
const SIGNING_SECRET: &str = "canary-signing-secret-0123456789";
const CONTACT: &str = "canary-contact@example.org";
const INPUTS: &str = "/api/v1/inputs";
const ALERTS: &str = "/api/v1/alerts";
const QUEUE: &str = "mail";

/// Free now. Something else could take it, which is rare enough for a test.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

// The broker, through its management API ---------------------------------------------------------

struct RabbitMq {
    _container: ContainerAsync<GenericImage>,
    client: Client,
    amqp: u16,
    management: String,
}

impl RabbitMq {
    async fn start() -> Self {
        let container = GenericImage::new("rabbitmq", "4.3.9-management-alpine")
            .with_exposed_port(5672.tcp())
            .with_exposed_port(15672.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Server startup complete"))
            .with_env_var("RABBITMQ_DEFAULT_USER", "shop")
            .with_env_var("RABBITMQ_DEFAULT_PASS", BROKER_PASSWORD)
            .with_startup_timeout(Duration::from_secs(120))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(15672).await.unwrap();
        let this = Self {
            amqp: container.get_host_port_ipv4(5672).await.unwrap(),
            management: format!("http://127.0.0.1:{port}/api"),
            client: Client::new(),
            _container: container,
        };
        let queue = json!({ "durable": true,
            "arguments": { "x-queue-type": "quorum", "x-delivery-limit": -1 } });
        let path = format!("queues/%2f/{QUEUE}");
        eventually("the queue", async || {
            this.ask(Method::PUT, &path, &queue).await.map(|_| ())
        })
        .await;
        this
    }

    async fn ask(&self, method: Method, path: &str, body: &Value) -> Option<Value> {
        let request = self
            .client
            .request(method, format!("{}/{path}", self.management))
            .basic_auth("shop", Some(BROKER_PASSWORD))
            .json(body);
        let response = request.send().await.ok()?;
        let is_good = response.status().is_success();
        let text = response.text().await.ok()?;
        is_good.then(|| serde_json::from_str(&text).unwrap_or_default())
    }

    async fn publish(&self, id: &str, body: &Value) {
        let message = json!({ "routing_key": QUEUE, "payload": body.to_string(), "payload_encoding": "string",
            "properties": { "message_id": id, "delivery_mode": 2 } });
        let path = "exchanges/%2f/amq.default/publish";
        let sent = self.ask(Method::POST, path, &message).await.unwrap();
        assert_eq!(sent["routed"], true);
    }

    fn source(&self, project: &Value) -> Value {
        json!({ "action": "create", "project_id": project, "environment": "development", "enabled": true,
            "source": {
                "kind": "rabbitmq", "name": "Orders", "secrets": { "password": BROKER_PASSWORD },
                "settings": { "host": "127.0.0.1", "port": self.amqp, "tls": "none", "username": "shop",
                    "queue": QUEUE },
                "senders": ["@example.com"], "classes": ["transactional"], "max_size": 100_000,
                "max_recipients": 10, "concurrency": 8, "prefetch": 32, "allow_internal_destination": true,
            } })
    }
}

/// Version 1 of the message contract. The subject is the token.
fn document(token: &str) -> Value {
    json!({ "version": "v1", "sender": SENDER, "recipients": [RECIPIENT],
        "content": { "from": { "address": SENDER }, "subject": token, "text": "canary-body" } })
}

// The outbox table -------------------------------------------------------------------------------

struct Outbox {
    container: ContainerAsync<GenericImage>,
    port: u16,
}

impl Outbox {
    /// With the table and the permissions of the documentation.
    async fn start() -> Self {
        let script = include_str!("../../../docs/outbox/postgres.sql");
        let script = script.replace("change-me", TABLE_PASSWORD);
        let container = GenericImage::new("postgres", "18")
            .with_exposed_port(5432.tcp())
            .with_wait_for(WaitFor::message_on_stdout(
                "PostgreSQL init process complete",
            ))
            .with_wait_for(WaitFor::message_on_stderr("ready to accept connections"))
            .with_env_var("POSTGRES_PASSWORD", "canary-database")
            .with_copy_to(
                "/docker-entrypoint-initdb.d/outbox.sql",
                script.into_bytes(),
            )
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        Self { container, port }
    }

    async fn insert(&self, token: &str) {
        let sql = format!(
            "INSERT INTO mail_outbox (payload) VALUES ('{}')",
            document(token)
        );
        let command = [
            "psql",
            "-U",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            &sql,
        ];
        let mut done = self
            .container
            .exec(ExecCommand::new(command))
            .await
            .unwrap();
        let output = done.stdout_to_vec().await.unwrap();
        assert!(String::from_utf8_lossy(&output).contains("INSERT 0 1"));
    }

    fn source(&self, project: &Value) -> Value {
        json!({ "action": "create", "project_id": project, "environment": "development", "enabled": true,
            "source": {
                "kind": "postgres_outbox", "name": "Shop table", "secrets": { "password": TABLE_PASSWORD },
                "settings": { "host": "127.0.0.1", "port": self.port, "tls": "none",
                    "username": "mailculvert_source", "database": "postgres", "table": "mail_outbox" },
                "senders": ["@example.com"], "classes": ["transactional"], "max_size": 100_000,
                "max_recipients": 10, "concurrency": 2, "prefetch": 4, "allow_internal_destination": true,
            } })
    }
}

// The gateway ------------------------------------------------------------------------------------

/// A second connection as the same person.
fn again(api: &Api) -> Api {
    Api {
        client: api.client.clone(),
        base: api.base.clone(),
        session: api.session.clone(),
    }
}

async fn change(api: &mut Api, changes: Value) -> Value {
    let version = api.get(INPUTS).await["version"].clone();
    let (status, body) = api.patch(INPUTS, &version, changes).await;
    assert_eq!(status, 200, "{body}");
    body
}

fn switch(input: &str, enabled: bool) -> Value {
    json!({ "action": input, "enabled": enabled })
}

async fn project(api: &mut Api) -> Value {
    api.get("/api/v1/projects").await["items"][0]["id"].clone()
}

async fn api_key(installation: &mut Installation, api: &mut Api) -> String {
    let project = project(api).await;
    let key = json!({ "project_id": project, "environment": "development", "kind": "api", "name": "rest",
        "allowed_senders": ["@example.com"], "allowed_classes": ["transactional"], "allowed_networks": [],
        "delivery_mode": "durable", "expires_at": null });
    let issued = api.post("/api/v1/credentials", key, 201).await;
    let secret = issued["secret"].as_str().unwrap().to_owned();
    installation.secrets.push(secret.clone());
    secret
}

async fn submit(client: &Client, base: &str, key: &str, token: &str) -> (u16, Value) {
    let mail = json!({ "from": { "address": SENDER }, "to": [{ "address": RECIPIENT }], "subject": token,
        "text": "canary-body" });
    let request = client.post(format!("{base}/v1/messages"));
    let response = request.bearer_auth(key).json(&mail).send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap())
}

/// The subject that [`message`] writes, after Mailpit unfolded it.
fn mail_subject(token: &str) -> String {
    format!("{}  {token}", support::SUBJECT)
}

async fn state_of(api: &mut Api, subject: &str) -> Option<Value> {
    let all = api.list("/api/v1/messages?limit=200").await;
    for summary in all {
        let path = format!("/api/v1/messages/{}", summary["id"].as_str().unwrap());
        let timeline = api.get(&format!("{path}/timeline")).await;
        if timeline.to_string().contains(subject) {
            return Some(json!({ "message": summary, "timeline": timeline }));
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread")]
async fn inputs_change_while_mail_is_being_submitted() {
    let (mailpit, broker, outbox) =
        tokio::join!(Mailpit::start(), RabbitMq::start(), Outbox::start());
    let mut installation = Installation::new("inputs");
    for secret in [BROKER_PASSWORD, TABLE_PASSWORD] {
        installation.secrets.push(secret.to_owned());
    }
    // A listener that is closed and opened again needs a port of its own.
    for key in ["SMTP_LISTEN", "SMTPS_LISTEN"] {
        installation.set(key, format!("127.0.0.1:{}", free_port()));
    }
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let key = api_key(&mut installation, &mut api).await;
    let project = project(&mut api).await;
    let certificate = installation.certificate();

    // Both keep on sending through everything that follows, and write down what was accepted.
    let accepted: Arc<Mutex<HashSet<String>>> = Arc::default();
    let is_over = Arc::new(AtomicBool::new(false));
    let rest = {
        let (accepted, is_over) = (Arc::clone(&accepted), Arc::clone(&is_over));
        let (client, base, key) = (api.client.clone(), api.base.clone(), key.clone());
        tokio::spawn(async move {
            let mut refused = 0;
            for n in 0.. {
                if is_over.load(Ordering::Relaxed) {
                    break;
                }
                let token = format!("rest-{n}");
                match submit(&client, &base, &key, &token).await {
                    (202, _) => drop(accepted.lock().unwrap().insert(token)),
                    (403, problem) => {
                        assert_eq!(problem["code"], "input_disabled");
                        refused += 1;
                    }
                    other => panic!("{other:?}"),
                }
                sleep(Duration::from_millis(20)).await;
            }
            refused
        })
    };
    let smtp = {
        let (accepted, is_over) = (Arc::clone(&accepted), Arc::clone(&is_over));
        let (address, certificate) = (gateway.smtp, certificate.clone());
        let Login { username, password } = login.clone();
        tokio::spawn(async move {
            let login = Login { username, password };
            let mut n = 0;
            while !is_over.load(Ordering::Relaxed) {
                let Ok(mut session) = Smtp::start_tls(address, &certificate).await else {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if session.try_sign_in(&login).await.is_err() {
                    continue;
                }
                for _ in 0..5 {
                    n += 1;
                    let token = format!("smtp-{n}");
                    match session.send(&message(&token)).await {
                        Ok(reply) if reply.starts_with("250") => {
                            accepted.lock().unwrap().insert(mail_subject(&token));
                        }
                        _ => break,
                    }
                }
            }
        })
    };
    sleep(Duration::from_millis(500)).await;

    // SMTP only.
    change(&mut api, json!([switch("rest", false)])).await;
    eventually("REST to be off", async || {
        let (status, body) = submit(&api.client, &api.base, &key, "canary-unused").await;
        (status == 403 && body["code"] == "input_disabled").then_some(())
    })
    .await;
    // Whoever is in the middle of a message may finish it.
    let mut slow = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    slow.sign_in(&login).await.unwrap();
    for command in [
        format!("MAIL FROM:<{SENDER}>"),
        format!("RCPT TO:<{RECIPIENT}>"),
        "DATA".to_owned(),
    ] {
        slow.ask(&command).await.unwrap();
    }
    // REST only.
    change(
        &mut api,
        json!([switch("smtp", false), switch("rest", true)]),
    )
    .await;
    eventually("SMTP to be off", async || {
        TcpStream::connect(gateway.smtp)
            .await
            .is_err()
            .then_some(())
    })
    .await;
    assert!(TcpStream::connect(gateway.smtps).await.is_err());
    let stuffed = message("slow").replace("\r\n.", "\r\n..");
    let reply = slow.ask(&format!("{stuffed}.")).await.unwrap();
    assert!(reply.starts_with("250"), "{reply}");
    accepted.lock().unwrap().insert(mail_subject("slow"));
    let (status, _) = submit(&api.client, &api.base, &key, "rest-alone").await;
    assert_eq!(status, 202);

    // The last input stays, also when two people turn off one of two each.
    let before = api.get(INPUTS).await;
    let (status, problem) = api
        .patch(INPUTS, &before["version"], json!([switch("rest", false)]))
        .await;
    assert_eq!((status, &problem["code"]), (409, &json!("last_input")));
    assert_eq!(api.get(INPUTS).await, before);
    let two = change(&mut api, json!([switch("smtp", true)])).await;
    let mut other = again(&api);
    let (one, two) = tokio::join!(
        api.patch(INPUTS, &two["version"], json!([switch("smtp", false)])),
        other.patch(INPUTS, &two["version"], json!([switch("rest", false)])),
    );
    let mut statuses = [one.0, two.0];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 412], "{one:?} {two:?}");
    let left = api.get(INPUTS).await;
    assert_ne!(left["smtp"], left["rest"], "one of them is left: {left}");

    // Everything at once.
    let all = json!([
        switch("smtp", true),
        switch("rest", true),
        broker.source(&project),
        outbox.source(&project),
    ]);
    let inputs = change(&mut api, all).await;
    let source = |inputs: &Value, name: &str| {
        let sources = inputs["sources"].as_array().unwrap();
        let found = sources.iter().find(|source| source["name"] == name);
        found.unwrap().clone()
    };
    let orders = source(&inputs, "Orders")["id"].as_str().unwrap().to_owned();
    let test = format!("/api/v1/sources/{orders}/test");
    let report = api.post(&test, Value::Null, 200).await;
    assert_eq!(report["ok"], true, "{report}");
    eventually("both sources", async || {
        let inputs = api.get(INPUTS).await;
        let is_running = |name| source(&inputs, name)["status"] == "running";
        (is_running("Orders") && is_running("Shop table")).then_some(())
    })
    .await;
    for n in 0..20 {
        let token = format!("broker-{n}");
        broker.publish(&token, &document(&token)).await;
        accepted.lock().unwrap().insert(token);
    }
    for n in 0..3 {
        let token = format!("table-{n}");
        outbox.insert(&token).await;
        accepted.lock().unwrap().insert(token);
    }
    let submissions = || accepted.lock().unwrap().len();
    let so_far = submissions();
    eventually("mail over all inputs", async || {
        (submissions() > so_far + 30).then_some(())
    })
    .await;
    is_over.store(true, Ordering::Relaxed);
    smtp.await.unwrap();
    assert!(rest.await.unwrap() > 0, "REST was off for a while");
    accepted.lock().unwrap().insert("rest-alone".to_owned());

    let accepted = accepted.lock().unwrap().clone();
    let arrived = within(Duration::from_secs(120), "all mail", async || {
        let arrived = mailpit.subjects().await;
        accepted
            .iter()
            .all(|token| arrived.contains_key(token))
            .then_some(arrived)
    })
    .await;
    let twice: Vec<_> = arrived.iter().filter(|(_, count)| **count > 1).collect();
    assert!(twice.is_empty(), "{twice:?}");

    // Where a message came from.
    let from_broker = state_of(&mut api, "Accepted from the source Orders").await;
    assert_eq!(
        from_broker.unwrap()["message"]["state"],
        "provider_accepted"
    );

    // Refused, and the source has no place for it.
    let mut wrong = document("canary-refused-subject");
    wrong["sender"] = json!("canary-stranger@elsewhere.example");
    broker.publish("canary-refused-id", &wrong).await;
    let refused = eventually("the quarantine", async || {
        let page = api.get("/api/v1/quarantine").await;
        (page["items"] != json!([])).then_some(page)
    })
    .await;
    let entry = &refused["items"][0];
    assert_eq!(entry["source_name"], "Orders");
    assert_eq!(entry["code"], "sender_not_authorized");
    assert!(!entry["reason"].as_str().unwrap().is_empty());
    assert!(!refused.to_string().contains("canary"), "{refused}");

    // What waits is not sent any more once its sender is not allowed.
    let place = json!({ "project_id": project, "environment": "development" });
    let mut pause = place.clone();
    pause["reason"] = json!("test");
    api.post("/api/v1/queue/pause", pause, 200).await;
    broker.publish("revoked", &document("revoked")).await;
    let waiting = "/api/v1/messages?state=queued";
    eventually("the message to be stored", async || {
        (api.list(waiting).await.len() == 1).then_some(())
    })
    .await;
    let mut edited = broker.source(&project)["source"].clone();
    edited["senders"] = json!(["@elsewhere.example"]);
    let edit = json!([{ "action": "edit", "id": orders, "source": edited }]);
    let edited = change(&mut api, edit).await;
    assert!(!edited.to_string().contains("canary"), "{edited}");
    api.post("/api/v1/queue/resume", place, 204).await;
    eventually("the refusal", async || {
        (api.list(waiting).await.is_empty()).then_some(())
    })
    .await;
    let newest = api.get("/api/v1/messages?limit=1").await;
    assert_ne!(newest["items"][0]["state"], "provider_accepted");
    assert!(!mailpit.subjects().await.contains_key("revoked"));

    let (status, took) = gateway.terminate().await;
    assert!(status.success());
    assert!(took < Duration::from_secs(40), "{took:?}");
    installation.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kill_while_taking_from_a_broker_neither_loses_nor_repeats() {
    const MESSAGES: usize = 600;
    let (mailpit, broker) = tokio::join!(Mailpit::start(), RabbitMq::start());
    let mut installation = Installation::new("broker-kill");
    installation.secrets.push(BROKER_PASSWORD.to_owned());
    let mut gateway = installation.start().await;
    let (mut api, _) = set_up(&mut installation, &gateway, &mailpit).await;
    let project = project(&mut api).await;
    // This is about taking. What a kill does to a message on its way out is the subject of `crash.rs`.
    let place = json!({ "project_id": project, "environment": "development" });
    let mut pause = place.clone();
    pause["reason"] = json!("test");
    api.post("/api/v1/queue/pause", pause, 200).await;
    for n in 0..MESSAGES {
        let token = format!("kill-{n}");
        broker.publish(&token, &document(&token)).await;
    }
    // Without SMTP, which must also be so after each start.
    let only = json!([switch("smtp", false), broker.source(&project)]);
    change(&mut api, only).await;
    let stored = async |api: &mut Api| api.list("/api/v1/messages?limit=200").await.len();
    let mut kills = Vec::new();
    for wanted in [1, 100, 250, 400] {
        let at = eventually("some messages", async || {
            let stored = stored(&mut api).await;
            (stored >= wanted).then_some(stored)
        })
        .await;
        kills.push(at);
        gateway.kill().await;
        gateway = installation.start().await;
        assert_eq!(gateway.smtp.port(), 0, "no listener was opened");
        api = Api::new(&gateway, api.session);
    }
    assert!(
        kills.iter().any(|at| (1..MESSAGES).contains(at)),
        "no kill came while messages were taken: {kills:?}"
    );
    eventually("the rest", async || {
        (stored(&mut api).await >= MESSAGES).then_some(())
    })
    .await;
    // Everything that the broker gave again has been answered.
    eventually("an empty queue", async || {
        let queue = format!("queues/%2f/{QUEUE}");
        let queue = broker.ask(Method::GET, &queue, &Value::Null).await?;
        (queue["messages"] == 0).then_some(())
    })
    .await;
    assert_eq!(stored(&mut api).await, MESSAGES);
    api.post("/api/v1/queue/resume", place, 204).await;
    within(Duration::from_secs(120), "all mail", async || {
        (mailpit.count().await >= MESSAGES as u64).then_some(())
    })
    .await;
    let arrived = mailpit.subjects().await;
    assert_eq!(arrived.len(), MESSAGES);
    assert!(arrived.values().all(|count| *count == 1));
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// The most memory that the process had so far, in MiB.
fn peak_memory(process: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
    let kib = line.unwrap().trim().trim_end_matches(" kB");
    kib.parse::<u64>().unwrap() / 1024
}

/// Messages that are not acknowledged when the process ends for want of memory end the next one as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_queue_of_huge_messages_neither_fills_the_memory_nor_comes_back() {
    const HUGE: usize = 100;
    const SIZE: usize = 9 * 1024 * 1024;
    // Close to what the management API takes at most. All of them are 900 MiB.
    let body = Value::from("A".repeat(SIZE));
    let (mailpit, broker) = tokio::join!(Mailpit::start(), RabbitMq::start());
    let mut installation = Installation::new("huge");
    installation.secrets.push(BROKER_PASSWORD.to_owned());
    for n in 0..HUGE {
        broker.publish(&format!("huge-{n}"), &body).await;
    }
    broker.publish("good-1", &document("good-1")).await;
    let gateway = installation.start().await;
    let (mut api, _) = set_up(&mut installation, &gateway, &mailpit).await;
    let project = project(&mut api).await;
    let mut source = broker.source(&project);
    source["source"]["prefetch"] = json!(1000);
    // Slower than the broker sends, so that they pile up wherever nothing limits them.
    source["source"]["rate_per_second"] = json!(5);
    change(&mut api, json!([source])).await;
    let is_empty = async || {
        let queue = format!("queues/%2f/{QUEUE}");
        let queue = broker.ask(Method::GET, &queue, &Value::Null).await?;
        (queue["messages"] == 0).then_some(())
    };
    let arrived = async |token: &str| {
        within(Duration::from_secs(120), "the good message", async || {
            (mailpit.subjects().await.get(token) == Some(&1)).then_some(())
        })
        .await;
    };
    arrived("good-1").await;
    within(Duration::from_secs(120), "an empty queue", &is_empty).await;
    let peak = peak_memory(gateway.child.id());
    println!("the gateway took {peak} MiB");
    assert!(peak < 500, "the gateway took {peak} MiB");

    // Refused for good, with a reason, and gone after a restart.
    assert!(gateway.terminate().await.0.success());
    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    broker.publish("good-2", &document("good-2")).await;
    arrived("good-2").await;
    let refused = api.list("/api/v1/quarantine?limit=50").await;
    assert_eq!(refused.len(), HUGE);
    for message in refused {
        assert_eq!(message["code"], "message_too_large");
        assert!(message["size_bytes"].as_u64().unwrap() > SIZE as u64);
    }
    let peak = peak_memory(gateway.child.id());
    assert!(peak < 300, "the messages came back: {peak} MiB");
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// An SMTP server that does not let the gateway in while it is told to.
async fn picky_smtp(refuses: Arc<AtomicBool>) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let refuses = Arc::clone(&refuses);
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut is_body = false;
                let mut reply = "220 ready";
                loop {
                    if !reply.is_empty() {
                        let line = format!("{reply}\r\n");
                        stream.write_all(line.as_bytes()).await?;
                    }
                    let mut line = String::new();
                    if stream.read_line(&mut line).await? == 0 {
                        return std::io::Result::Ok(());
                    }
                    let command = line.trim_end().to_ascii_uppercase();
                    reply = match command.split(' ').next().unwrap_or_default() {
                        "." if is_body => {
                            is_body = false;
                            "250 taken"
                        }
                        _ if is_body => "",
                        "EHLO" => "250-picky\r\n250 8BITMIME",
                        "MAIL" if refuses.load(Ordering::Relaxed) => {
                            "530 5.7.0 Authentication required"
                        }
                        "DATA" => {
                            is_body = true;
                            "354 go on"
                        }
                        _ => "250 fine",
                    };
                }
            });
        }
    });
    address
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_credentials_are_an_incident_until_they_work() {
    let refuses = Arc::new(AtomicBool::new(false));
    let (mailpit, broker) = tokio::join!(Mailpit::start(), RabbitMq::start());
    let provider = picky_smtp(Arc::clone(&refuses)).await;
    let mut installation = Installation::new("refused");
    for secret in [BROKER_PASSWORD, "canary-wrong"] {
        installation.secrets.push(secret.to_owned());
    }
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;

    // Quicker than for people.
    let alerting = api.get(ALERTS).await;
    let mut rules = alerting["rules"].as_array().unwrap().iter();
    let rule = rules.find(|rule| rule["condition"]["kind"] == "credential_trouble");
    let mut rule = rule.unwrap().clone();
    rule["action"] = json!("put_rule");
    rule["clear_seconds"] = json!(1);
    rule.as_object_mut().unwrap().remove("scope");
    let (status, saved) = api.patch(ALERTS, &alerting["version"], json!([rule])).await;
    assert_eq!(status, 200, "{saved}");

    // The one account sends through the picky server from now on.
    let account = api.get("/api/v1/accounts").await["items"][0].clone();
    let settings = json!({
        "name": "Relay", "settings": { "host": "127.0.0.1", "port": provider.port() }, "secrets": {},
        "senders": ["@example.com"], "max_concurrency": 1, "allow_internal_destination": true,
    });
    let version = account["version"].clone();
    let account = account["id"].as_str().unwrap().to_owned();
    let url = format!("{}/api/v1/accounts/{account}", api.base);
    api.change(&url, &version, settings).await;

    refuses.store(true, Ordering::Relaxed);
    let project = project(&mut api).await;
    let mut source = broker.source(&project);
    source["source"]["secrets"]["password"] = json!("canary-wrong");
    let inputs = change(&mut api, json!([source.clone()])).await;
    let source_id = inputs["sources"][0]["id"].as_str().unwrap().to_owned();
    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    let mut send = async |token: &str| {
        let reply = smtp.send(&message(token)).await.unwrap();
        assert!(reply.starts_with("250"), "{reply}");
    };
    send("refused-1").await;

    let of_state = async |api: &mut Api, state: &str| {
        let path = format!("/api/v1/incidents?limit=50&state={state}");
        let mut found = api.list(&path).await;
        found.retain(|incident| incident["condition"] == "credential_trouble");
        found
    };
    let open = eventually("both incidents", async || {
        let open = of_state(&mut api, "open").await;
        (open.len() == 2).then_some(open)
    })
    .await;
    for (kind, id, name) in [
        ("account", &account, "Relay"),
        ("source", &source_id, "Orders"),
    ] {
        let one = open.iter().find(|one| one["subject"]["kind"] == kind);
        let one = one.unwrap();
        assert_eq!(one["subject"]["id"], id.as_str());
        assert_eq!(
            (&one["name"], &one["detail"]),
            (&json!(name), &json!("refused"))
        );
    }

    // Both are put right, and nobody touches the incidents.
    refuses.store(false, Ordering::Relaxed);
    let mut edit = source;
    edit["action"] = json!("edit");
    edit["id"] = json!(source_id);
    edit["source"]["secrets"]["password"] = json!(BROKER_PASSWORD);
    for field in ["project_id", "environment", "enabled"] {
        edit.as_object_mut().unwrap().remove(field);
    }
    change(&mut api, json!([edit])).await;
    send("refused-2").await;
    within(Duration::from_secs(90), "both to be over", async || {
        let resolved = of_state(&mut api, "resolved").await;
        (resolved.len() == 2 && of_state(&mut api, "open").await.is_empty()).then_some(())
    })
    .await;
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// What the scripted receiver got: which path, whether the signature was right, and the notice.
type Calls = Arc<Mutex<Vec<(&'static str, bool, Value)>>>;

async fn receive(path: &'static str, calls: Calls, headers: HeaderMap, body: Bytes) {
    let text = |name: &str| headers[name].to_str().unwrap().to_owned();
    // As docs/alerts.md tells receivers to do it.
    let mut signed = text("mailculvert-timestamp").into_bytes();
    signed.push(b'.');
    signed.extend_from_slice(&body);
    let key = hmac::Key::new(hmac::HMAC_SHA256, SIGNING_SECRET.as_bytes());
    let digest = hmac::sign(&key, &signed);
    let digest: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let is_genuine = text("mailculvert-signature") == format!("v1={digest}");
    let notice = serde_json::from_slice::<Value>(&body).unwrap()["notice"].clone();
    calls.lock().unwrap().push((path, is_genuine, notice));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_outage_is_one_incident_that_people_hear_of() {
    let calls = Calls::default();
    let first = async |State(calls): State<Calls>, headers: HeaderMap, body: Bytes| {
        receive("first", calls, headers, body).await;
    };
    let second = async |State(calls): State<Calls>, headers: HeaderMap, body: Bytes| {
        receive("second", calls, headers, body).await;
    };
    let receiver = Router::new()
        .route("/first", post(first))
        .route("/second", post(second))
        .with_state(Arc::clone(&calls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, receiver).await });

    let mailpit = Mailpit::start_on(free_port(), free_port()).await;
    let mut installation = Installation::new("alerts");
    for secret in [SIGNING_SECRET, CONTACT] {
        installation.secrets.push(secret.to_owned());
    }
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;

    let alerting = api.get(ALERTS).await;
    let rules = alerting["rules"].as_array().unwrap();
    let rule = rules
        .iter()
        .find(|rule| rule["condition"]["kind"] == "account_unhealthy");
    let rule = rule.unwrap()["id"].clone();
    // New ones, made by the client, so that the rule can name them in the same request.
    let id = |n: char| format!("alc_{}{n}", "0".repeat(25));
    let channel = |n: char, path: &str| {
        json!({ "action": "put_channel", "id": id(n), "kind": "webhook", "name": path,
            "settings": { "url": format!("http://{address}/{path}") },
            "secrets": { "signing_secret": SIGNING_SECRET }, "allow_internal_destination": true })
    };
    let mail = json!({ "action": "put_channel", "id": id('3'), "kind": "smtp", "name": "own mail",
        "settings": { "host": "mail.example.org", "port": 465, "tls": "implicit", "from": CONTACT },
        "secrets": {} });
    let changes = json!([channel('1', "first"), channel('2', "second"), mail, {
        "action": "put_rule", "id": rule, "name": "Account unhealthy", "enabled": true,
        "severity": "critical", "condition": { "kind": "account_unhealthy" }, "hold_seconds": 1,
        "clear_seconds": 2, "escalate_after_seconds": 60,
        "notify": [{ "kind": "in_app" }, { "kind": "channel", "channel": id('1') }],
        "escalate_to": [{ "kind": "channel", "channel": id('2') }],
    }]);
    let (status, saved) = api.patch(ALERTS, &alerting["version"], changes).await;
    assert_eq!(status, 200, "{saved}");
    assert!(!saved.to_string().contains(SIGNING_SECRET));
    let test = format!("/api/v1/alert-channels/{}/test", id('1'));
    let sent = api.post(&test, json!({}), 200).await;
    assert_eq!(sent, json!({ "arrived": true, "trouble": null }));
    // The gateway's own mail is a message like any other, of a class that is not urgent.
    let place = api.get("/api/v1/projects").await["items"][0].clone();
    let own = json!([{ "action": "put_channel", "id": id('4'), "kind": "gateway", "name": "own queue",
        "settings": { "workspace_id": place["workspace_id"], "project_id": place["id"],
            "environment": "development", "from": SENDER } }]);
    let (status, saved) = api.patch(ALERTS, &saved["version"], own).await;
    assert_eq!(status, 200, "{saved}");
    let test = format!("/api/v1/alert-channels/{}/test", id('4'));
    let sent = api.post(&test, json!({ "address": CONTACT }), 200).await;
    assert_eq!(sent["arrived"], true, "{sent}");
    eventually("the alert mail", async || {
        let subjects = mailpit.subjects().await;
        subjects
            .keys()
            .any(|s| s.starts_with("[Mailculvert]"))
            .then_some(())
    })
    .await;
    let mail = state_of(&mut api, "as an alert of the gateway")
        .await
        .unwrap();
    assert_eq!(mail["message"]["class"], "notification");

    // Somebody who may read everything, but in another environment.
    let project = project(&mut api).await;
    let invitation = json!({ "email": "canary-guest@example.com", "role": "viewer", "project_id": project,
        "environment": "staging" });
    let invited = api.post("/api/v1/invitations", invitation, 201).await;
    let token = invited["link"].as_str().unwrap().split_once('#').unwrap().1;
    installation.secrets.push(token.to_owned());
    let mut guest = Api::new(&gateway, None);
    let accept = json!({ "token": token, "display_name": "Guest", "password": support::PASSWORD });
    guest.post("/api/v1/invitations/accept", accept, 201).await;

    let mut events = {
        let session = api.session.as_ref().unwrap();
        let request = api.client.get(format!("{}/api/v1/events", api.base));
        let request = request.header("cookie", &session.cookie);
        request.send().await.unwrap()
    };
    mailpit.container.stop().await.unwrap();
    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    for n in 0..10 {
        let reply = smtp.send(&message(&format!("outage-{n}"))).await.unwrap();
        assert!(reply.starts_with("250"), "{reply}");
    }
    let of_account = |incidents: Vec<Value>| -> Vec<Value> {
        let mut incidents = incidents;
        incidents.retain(|incident| incident["condition"] == "account_unhealthy");
        incidents
    };
    let incident = within(Duration::from_secs(90), "the incident", async || {
        of_account(api.list("/api/v1/incidents?limit=50").await).pop()
    })
    .await;
    assert_eq!(incident["state"], "open");
    assert_eq!(incident["name"], "Mailpit");
    let told = |path: &str, kind: &str| {
        let calls = calls.lock().unwrap();
        let of_kind = calls
            .iter()
            .filter(|(p, _, n)| *p == path && n["kind"] == kind);
        of_kind.cloned().collect::<Vec<_>>()
    };
    let opened = eventually("the notice", async || told("first", "opened").pop()).await;
    let opened_at = std::time::Instant::now();
    assert!(opened.1, "the signature is valid");
    assert_eq!(opened.2["subjects"][0]["name"], "Mailpit");
    let live = tokio::time::timeout(Duration::from_secs(10), async {
        let mut seen = String::new();
        while !seen.contains("incident.changed") {
            seen += &String::from_utf8_lossy(&events.chunk().await.unwrap().unwrap());
        }
    });
    live.await.unwrap();

    let path = format!("/api/v1/incidents/{}", incident["id"].as_str().unwrap());
    let (status, _) = guest.call(Method::GET, &path, Value::Null).await;
    // The account is shared by the instance, so the guest hears that something is wrong, without a name.
    assert_eq!(status, 200);
    let seen = guest.get(&path).await;
    assert_eq!(seen["incident"]["subject"], Value::Null);
    assert_eq!(
        (&seen["history"], &seen["deliveries"]),
        (&json!([]), &json!([]))
    );
    assert!(!seen.to_string().contains("Mailpit"), "{seen}");

    let acknowledge = json!({ "reason": "looking at it" });
    api.post(&format!("{path}/acknowledge"), acknowledge, 204)
        .await;
    // Past the time of the escalation, and of a second incident if there were one.
    sleep(Duration::from_secs(70).saturating_sub(opened_at.elapsed())).await;
    assert!(told("second", "escalated").is_empty());
    assert_eq!(told("first", "opened").len(), 1);
    let all = of_account(api.list("/api/v1/incidents?limit=50").await);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0]["state"], "acknowledged");

    mailpit.container.start().await.unwrap();
    let recovered = within(Duration::from_secs(150), "the recovery", async || {
        told("first", "recovered").pop()
    })
    .await;
    assert!(recovered.1, "the signature is valid");
    // The receiver has a notice a moment before the gateway writes down that it was sent.
    let report = eventually("all notices to be marked as sent", async || {
        let report = api.get(&path).await;
        let mut deliveries = report["deliveries"].as_array().unwrap().iter();
        let all_sent = deliveries.all(|one| one["state"] == "sent");
        all_sent.then_some(report)
    })
    .await;
    assert_eq!(report["incident"]["state"], "resolved");
    let steps = report["history"].as_array().unwrap().iter();
    let steps: Vec<_> = steps.map(|step| step["kind"].as_str().unwrap()).collect();
    assert_eq!(steps, ["opened", "acknowledged", "resolved"]);
    assert!(!report["deliveries"].as_array().unwrap().is_empty());
    let notices = api.list("/api/v1/notices?limit=50").await;
    assert!(notices.iter().any(|notice| notice["kind"] == "resolved"));

    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}
