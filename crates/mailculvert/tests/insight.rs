//! What providers report back, and what people see of the gateway, through the real program: real SQLite, a
//! real Mailpit, and a container that stands in for Resend, Amazon SES and Amazon SNS under their names.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::hmac;
use mailculvert_domain::id::{PolicyId, ProjectId};
use mailculvert_store::{Db, sql::Arg};
use mailculvert_testkit::fixture;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use support::*;

const RESEND_KEY: &[u8] = b"canary-webhook-key-of-resend-24b";
const TOPIC: &str = "arn:aws:sns:us-east-1:123456789012:events";
const HOSTS: [&str; 3] = [
    "api.resend.com",
    "email.us-east-1.amazonaws.com",
    "sns.us-east-1.amazonaws.com",
];

fn run(program: &str, arguments: &[&str]) -> Vec<u8> {
    let output = Command::new(program).args(arguments).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{program} {arguments:?}: {error}");
    output.stdout
}

/// Answers on port 443 of an address that is public in the eyes of the gateway, inside of a network of its
/// own.
struct Cloud {
    name: String,
    directory: PathBuf,
}

impl Cloud {
    async fn start(installation: &mut Installation) -> Self {
        let directory = installation.directory.join("cloud");
        fs::create_dir(&directory).unwrap();
        let file = |name: &str| directory.join(name).display().to_string();
        let names = HOSTS.map(|host| format!("DNS:{host}")).join(",");
        let (ca, ca_key) = (file("ca.pem"), file("ca.key"));
        let new = [
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        ];
        let own = ["-subj", "/CN=Test CA", "-keyout", &ca_key, "-out", &ca];
        run("openssl", &[&new[..], &own].concat());
        for (name, subject, more) in [
            ("server", "/CN=cloud", format!("subjectAltName={names}")),
            (
                "sns",
                "/CN=sns.amazonaws.com",
                "subjectAltName=DNS:sns.amazonaws.com".to_owned(),
            ),
        ] {
            let (key, pem) = (file(&format!("{name}.key")), file(&format!("{name}.pem")));
            let own = [
                "-subj",
                subject,
                "-addext",
                &more,
                "-keyout",
                &key,
                "-out",
                &pem,
                "-CA",
                &ca,
                "-CAkey",
                &ca_key,
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "extendedKeyUsage=serverAuth",
            ];
            run("openssl", &[&new[..], &own].concat());
        }
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cloud.py");
        fs::copy(script, directory.join("cloud.py")).unwrap();

        let name = format!("mailculvert-cloud-{}", std::process::id());
        // One that no run in parallel has.
        let third = std::process::id() % 250 + 1;
        let (subnet, address) = (format!("11.77.{third}.0/24"), format!("11.77.{third}.10"));
        run("docker", &["network", "create", "--subnet", &subnet, &name]);
        let this = Self { name, directory };
        let mount = format!("{}:/cloud:ro", this.directory.display());
        run(
            "docker",
            &[
                "run",
                "-d",
                "--name",
                &this.name,
                "--network",
                &this.name,
                "--ip",
                &address,
                "-v",
                &mount,
                "python:3.14-slim",
                "python",
                "/cloud/cloud.py",
            ],
        );
        eventually("the cloud", async || {
            let logs = run("docker", &["logs", &this.name]);
            logs.starts_with(b"ready").then_some(())
        })
        .await;
        let hosts = HOSTS.map(|host| format!("{address} {host}\n")).concat();
        let path = this.directory.join("hosts");
        fs::write(&path, format!("127.0.0.1 localhost\n{hosts}")).unwrap();
        installation.hosts = Some(path);
        installation.set_variable("SSL_CERT_FILE", ca);
        this
    }

    /// What Amazon SNS would sign.
    fn sign(&self, text: &str) -> String {
        let key = self.directory.join("sns.key").display().to_string();
        let mut signer = Command::new("openssl")
            .args(["dgst", "-sha256", "-sign", &key])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        signer
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        base64(&signer.wait_with_output().unwrap().stdout)
    }

    fn notification(&self, id: &str, event: &Value) -> Value {
        let (message, at) = (event.to_string(), now());
        let text = format!(
            "Message\n{message}\nMessageId\n{id}\nTimestamp\n{at}\nTopicArn\n{TOPIC}\nType\nNotification\n"
        );
        json!({ "Type": "Notification", "MessageId": id, "TopicArn": TOPIC, "Message": message,
            "Timestamp": at, "SignatureVersion": "2", "Signature": self.sign(&text),
            "SigningCertURL": "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-1.pem" })
    }
}

impl Drop for Cloud {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
        let _ = Command::new("docker")
            .args(["network", "rm", &self.name])
            .output();
    }
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now() -> String {
    let text = run("date", &["-u", "+%Y-%m-%dT%H:%M:%S.000Z"]);
    String::from_utf8(text).unwrap().trim().to_owned()
}

/// Calls the gateway like a provider: no session, no origin.
struct Provider {
    client: Client,
    /// Of an account, as the dashboard shows it, but at the port of this test.
    address: String,
}

/// Without what differs by design.
type Answer = (u16, Value);

impl Provider {
    async fn new(api: &mut Api, gateway: &Gateway, account: &str) -> Self {
        let events = api.get(&format!("/api/v1/accounts/{account}/events")).await;
        let shown = events["address"].as_str().unwrap();
        let path = shown.strip_prefix("http://localhost:8080").unwrap();
        Self {
            client: Client::new(),
            address: format!("http://{}{path}", gateway.http),
        }
    }

    async fn call(&self, address: &str, headers: &[(&str, String)], body: String) -> Answer {
        let mut request = self.client.post(address).body(body);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let reply = request.send().await.unwrap();
        let status = reply.status().as_u16();
        let mut body: Value =
            serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap_or_default();
        if let Some(body) = body.as_object_mut() {
            body.remove("request_id");
        }
        (status, body)
    }

    fn signed(id: &str, body: &str) -> [(&'static str, String); 3] {
        let at = seconds();
        let key = hmac::Key::new(hmac::HMAC_SHA256, RESEND_KEY);
        let tag = hmac::sign(&key, format!("{id}.{at}.{body}").as_bytes());
        [
            ("svix-id", id.to_owned()),
            ("svix-timestamp", at.to_string()),
            ("svix-signature", format!("v1,{}", base64(tag.as_ref()))),
        ]
    }

    async fn resend(&self, id: &str, kind: &str, upstream: &str, to: &str) -> u16 {
        let body = json!({ "type": kind, "created_at": now(),
            "data": { "email_id": upstream, "to": [to], "bounce": { "type": "Permanent" } } });
        let body = body.to_string();
        self.call(&self.address, &Self::signed(id, &body), body)
            .await
            .0
    }
}

struct World {
    api: Api,
    project: String,
    key: String,
    base: String,
}

impl World {
    /// Hands a message in over REST and returns its identifier.
    async fn submit(&self, from: &str, to: &str, subject: &str, html: Option<&str>) -> String {
        let body = json!({ "from": { "address": from }, "to": [{ "address": to }], "subject": subject,
            "text": format!("{BODY} {subject}"), "html": html });
        let request = Client::new().post(format!("{}/v1/messages", self.base));
        let reply = request
            .bearer_auth(&self.key)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = reply.status().as_u16();
        let reply: Value = reply.json().await.unwrap();
        assert_eq!(status, 202, "{reply}");
        reply["message_id"].as_str().unwrap().to_owned()
    }

    async fn reaches(&mut self, message: &str, state: &str) {
        let path = format!("/api/v1/messages/{message}");
        let api = &mut self.api;
        let mut last = Value::Null;
        for _ in 0..1500 {
            last = api.get(&path).await["state"].clone();
            if last == state {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the message is {last}, not {state}");
    }

    async fn upstream(&mut self, message: &str) -> String {
        let path = format!("/api/v1/messages/{message}/attempts");
        let attempts = self.api.get(&path).await;
        let last = attempts["items"].as_array().unwrap().last().unwrap();
        last["upstream_id"].as_str().unwrap().to_owned()
    }

    async fn account(&mut self, provider: &str, settings: Value, secrets: Value) -> String {
        let account = json!({ "provider": provider, "name": provider, "workspace_id": null,
            "settings": settings, "secrets": secrets, "senders": ["@example.com"], "max_concurrency": 4,
            "allow_internal_destination": false });
        let account = self.api.post("/api/v1/accounts", account, 201).await;
        let id = account["id"].as_str().unwrap().to_owned();
        let report = self
            .api
            .post(&format!("/api/v1/accounts/{id}/test"), Value::Null, 200)
            .await;
        assert_eq!(report["ok"], true, "{report}");
        let enable = json!({ "state": "enabled", "acknowledge_last_account": false });
        self.api
            .post(&format!("/api/v1/accounts/{id}/state"), enable, 200)
            .await;
        id
    }
}

fn data(installation: &Installation) -> PathBuf {
    installation.directory.join("data")
}

async fn number(db: &Db, sql: &'static str) -> i64 {
    let mut tx = db.read().await.unwrap();
    let rows = tx.rows(sql, &[]).await.unwrap();
    rows[0].int("n").unwrap()
}

async fn total(api: &mut Api, measure: &str) -> i64 {
    let from = seconds() - 3600;
    let from = run(
        "date",
        &["-u", "-d", &format!("@{from}"), "+%Y-%m-%dT%H:%M:%SZ"],
    );
    let from = String::from_utf8(from).unwrap();
    let path = format!("/api/v1/metrics?measure={measure}&from={}", from.trim());
    let (status, answer) = api.call(Method::GET, &path, Value::Null).await;
    if status != 200 {
        return -1;
    }
    answer["total"]["value"]
        .as_f64()
        .map_or(0, |value| value as i64)
}

/// Each measure beside a count over the tables.
const MEASURES: [(&str, &str); 11] = [
    ("accepted_messages", "SELECT COUNT(*) AS n FROM messages"),
    (
        "replayed_messages",
        "SELECT COUNT(*) AS n FROM messages WHERE parent_message_id IS NOT NULL",
    ),
    (
        "accepted_recipients",
        "SELECT COUNT(*) AS n FROM recipients",
    ),
    (
        "attempts",
        "SELECT COUNT(*) AS n FROM attempts WHERE phase = 'finished'",
    ),
    (
        "throttles",
        "SELECT COUNT(*) AS n FROM attempts WHERE outcome = 'throttled'",
    ),
    (
        "retries",
        "SELECT COUNT(*) AS n FROM attempts WHERE ordinal > 1",
    ),
    (
        "fallbacks",
        "SELECT COUNT(*) AS n FROM attempts a JOIN attempts b ON b.job_id = a.job_id
         AND b.ordinal = a.ordinal - 1 WHERE a.account_id <> b.account_id",
    ),
    (
        "provider_accepted",
        "SELECT COUNT(*) AS n FROM message_events WHERE kind = 'recipient_state'
         AND detail LIKE '%\"to\":\"provider_accepted\"%'",
    ),
    (
        "delivered",
        "SELECT COUNT(*) AS n FROM message_events WHERE kind = 'recipient_state'
         AND detail LIKE '%\"to\":\"delivered\"%'",
    ),
    (
        "bounces",
        "SELECT COUNT(*) AS n FROM message_events WHERE kind = 'recipient_state'
         AND detail LIKE '%\"to\":\"bounced\"%'",
    ),
    (
        "unknown_attempts",
        "SELECT COUNT(*) AS n FROM attempts WHERE outcome = 'unknown'",
    ),
];

/// Waits until everything is counted, and compares the metrics and the overview with the tables.
async fn counts_agree(api: &mut Api, db: &Db) -> Vec<(&'static str, i64)> {
    let mut expected = Vec::new();
    for (measure, sql) in MEASURES {
        expected.push((measure, number(db, sql).await));
    }
    let mut found = Vec::new();
    for _ in 0..100 {
        found.clear();
        for (measure, _) in MEASURES {
            found.push((measure, total(api, measure).await));
        }
        if found == expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(found, expected, "metrics and tables");
    let overview = api.get("/api/v1/overview").await["messages"].clone();
    let mut tx = db.read().await.unwrap();
    let states = "SELECT state, COUNT(*) AS n FROM messages GROUP BY state";
    for row in tx.rows(states, &[]).await.unwrap() {
        let state = row.text("state").unwrap();
        assert_eq!(
            overview["states"][state],
            row.int("n").unwrap(),
            "{state}: {overview}"
        );
    }
    assert_eq!(overview["accepted"], expected[0].1);
    let parts = [
        "delivered",
        "provider_accepted",
        "partial",
        "failed",
        "unknown",
        "waiting",
    ];
    let sum: i64 = parts
        .iter()
        .map(|part| overview[part].as_i64().unwrap())
        .sum();
    assert_eq!(sum, expected[0].1);
    expected
}

fn files(directory: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path());
    entries
        .flat_map(|path| {
            if path.is_dir() {
                files(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

fn problems(answer: &Value) -> Vec<String> {
    let items = answer["items"].as_array().unwrap().iter();
    items
        .map(|problem| problem["name"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_events_change_messages_and_every_count_agrees() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("insight");
    let cloud = Cloud::start(&mut installation).await;
    let gateway = installation.start().await;
    let (mut api, _) = set_up(&mut installation, &gateway, &mailpit).await;
    let mailpit_account = api.get("/api/v1/accounts").await["items"][0]["id"].clone();
    let project = api.get("/api/v1/projects").await["items"][0].clone();
    let (workspace, project) = (project["workspace_id"].clone(), project["id"].clone());
    let credential = json!({ "project_id": project, "environment": "development", "kind": "api",
        "name": "app", "allowed_senders": ["@example.com"], "allowed_classes": ["transactional"],
        "allowed_networks": [], "delivery_mode": "durable", "expires_at": null });
    let issued = api.post("/api/v1/credentials", credential, 201).await;
    let key = issued["secret"].as_str().unwrap().to_owned();
    installation.secrets.push(key.clone());
    let mut world = World {
        api,
        project: project.as_str().unwrap().to_owned(),
        key,
        base: format!("http://{}", gateway.http),
    };
    let webhook_secret = format!("whsec_{}", base64(RESEND_KEY));
    installation.secrets.push(webhook_secret.clone());
    let secrets = json!({ "api_key": "re_canary" });
    let resend = world
        .account("resend", json!({ "transport": "http" }), secrets)
        .await;
    let settings = json!({ "transport": "http", "region": "us-east-1", "access_key_id": "AKIAEXAMPLE",
        "sns_topics": TOPIC });
    let ses = world
        .account(
            "ses",
            settings,
            json!({ "secret_access_key": "canary-aws" }),
        )
        .await;

    // Resend shows its signing secret only after it knows the address.
    let shown = world.api.get("/api/v1/accounts?limit=50").await;
    let of = |id: &str| {
        let mut accounts = shown["items"].as_array().unwrap().iter();
        accounts.find(|account| account["id"] == id).unwrap()["events"].clone()
    };
    assert_eq!(
        of(&resend),
        json!({ "supported": true, "configured": false, "last_event_at": null })
    );
    assert_eq!(of(&ses)["configured"], true);
    let path = format!("{}/api/v1/accounts/{resend}/events", world.base);
    let version = world
        .api
        .get(&format!("/api/v1/accounts/{resend}/events"))
        .await["version"]
        .clone();
    let changed = world
        .api
        .change(&path, &version, json!({ "webhook_secret": webhook_secret }))
        .await;
    assert_eq!(changed["configured"], true, "{changed}");

    let (first, second, third) = (
        fixture::pool_id(1),
        fixture::pool_id(2),
        fixture::pool_id(3),
    );
    let pool = |id: &dyn std::fmt::Display, account: &Value, fallback: Value| {
        json!({ "id": id.to_string(), "name": id.to_string(), "strategy": "weighted_random",
            "members": [{ "target": account, "weight": 1, "priority": 1, "cost": null }],
            "fallback": fallback })
    };
    let fallback = json!([{ "pool": third.to_string(), "on": ["throttled"] }]);
    let fourth = fixture::pool_id(4);
    let document = json!({
        "rules": [
            { "name": "ses", "when": { "sender": "ses@example.com" }, "action": { "use_pool": second.to_string() } },
            { "name": "fallback", "when": { "sender": "fallback@example.com" },
                "action": { "use_pool": fourth.to_string() } },
        ],
        "default": { "use_pool": first.to_string() },
        "pools": [
            pool(&first, &json!(resend), json!([])),
            pool(&second, &json!(ses), json!([])),
            pool(&third, &mailpit_account, json!([])),
            pool(&fourth, &json!(resend), fallback),
        ],
        "limits": { "max_attempts": 5, "max_elapsed_seconds": 600, "cooldown_seconds": 1 },
        "sampling": { "min_attempts": 100, "window_seconds": 60, "max_age_seconds": 60 },
    });
    let policy = json!({ "workspace_id": workspace, "name": "Test", "document": document });
    let policy = world.api.post("/api/v1/policies", policy, 201).await;
    let policy: PolicyId = policy["id"].as_str().unwrap().parse().unwrap();
    let place = json!({ "project_id": world.project, "environment": "development" });
    world
        .api
        .post(&format!("/api/v1/policies/{policy}/bind"), place, 200)
        .await;

    // A webhook of Resend.
    let resend_calls = Provider::new(&mut world.api, &gateway, &resend).await;
    installation
        .secrets
        .push(resend_calls.address.rsplit('/').next().unwrap().to_owned());
    let one = world.submit(SENDER, RECIPIENT, SUBJECT, None).await;
    world.reaches(&one, "provider_accepted").await;
    let upstream = world.upstream(&one).await;
    assert_eq!(
        resend_calls
            .resend("msg_1", "email.delivered", &upstream, RECIPIENT)
            .await,
        200
    );
    world.reaches(&one, "delivered").await;
    let before = world.api.get("/api/v1/suppressions").await;
    assert_eq!(before["items"], json!([]));
    assert_eq!(
        resend_calls
            .resend("msg_2", "email.bounced", &upstream, RECIPIENT)
            .await,
        200
    );
    world.reaches(&one, "bounced").await;
    let suppressed = world.api.get("/api/v1/suppressions").await;
    assert_eq!(
        suppressed["items"].as_array().unwrap().len(),
        1,
        "{suppressed}"
    );

    // A notification of Amazon SES.
    let ses_calls = Provider::new(&mut world.api, &gateway, &ses).await;
    let two = world
        .submit("ses@example.com", "bob@example.net", "hello", None)
        .await;
    world.reaches(&two, "provider_accepted").await;
    let upstream = world.upstream(&two).await;
    let mail =
        json!({ "messageId": upstream, "destination": ["bob@example.net"], "timestamp": now() });
    let delivery = json!({ "eventType": "Delivery", "mail": mail,
        "delivery": { "timestamp": now(), "recipients": ["bob@example.net"] } });
    let bounce = json!({ "eventType": "Bounce", "mail": mail, "bounce": { "timestamp": now(),
        "bounceType": "Permanent", "bouncedRecipients": [{ "emailAddress": "bob@example.net" }] } });
    let delivered = cloud.notification("n-1", &delivery).to_string();
    let answer = ses_calls
        .call(&ses_calls.address, &[], delivered.clone())
        .await;
    assert_eq!(answer.0, 200, "{answer:?}");
    world.reaches(&two, "delivered").await;
    let bounced = cloud.notification("n-2", &bounce).to_string();
    assert_eq!(
        ses_calls
            .call(&ses_calls.address, &[], bounced.clone())
            .await
            .0,
        200
    );
    world.reaches(&two, "bounced").await;

    // A retry, a fallback to Mailpit, and a message that fails and is replayed.
    let three = world
        .submit(SENDER, "carl@example.net", "throttled once", None)
        .await;
    world.reaches(&three, "provider_accepted").await;
    let four = world
        .submit(
            "fallback@example.com",
            "dora@example.net",
            "throttled always",
            None,
        )
        .await;
    world.reaches(&four, "provider_accepted").await;
    let five = world
        .submit(SENDER, "emil@example.net", "rejected once", None)
        .await;
    world.reaches(&five, "rejected").await;
    let replay = json!({ "message_ids": [five], "reason": "test" });
    let replayed = world.api.post("/api/v1/replays", replay, 200).await;
    let result = &replayed["items"][0];
    let replayed = result["replay_id"].as_str();
    let replayed = replayed
        .unwrap_or_else(|| panic!("no replay: {result}"))
        .to_owned();
    world.reaches(&replayed, "provider_accepted").await;

    let db = Db::sqlite(&data(&installation).join("mailculvert.db"))
        .await
        .unwrap();
    let totals = counts_agree(&mut world.api, &db).await;
    println!("{totals:?}");
    let value = |name| {
        totals
            .iter()
            .find(|(measure, _)| *measure == name)
            .unwrap()
            .1
    };
    for (measure, least) in [
        ("retries", 2),
        ("fallbacks", 1),
        ("replayed_messages", 1),
        ("bounces", 2),
    ] {
        assert!(value(measure) >= least, "{measure}: {totals:?}");
    }

    // The same calls again change nothing.
    let events = number(&db, "SELECT COUNT(*) AS n FROM message_events").await;
    let upstream = world.upstream(&one).await;
    for (id, kind) in [("msg_1", "email.delivered"), ("msg_2", "email.bounced")] {
        assert_eq!(
            resend_calls.resend(id, kind, &upstream, RECIPIENT).await,
            200
        );
    }
    for body in [delivered, bounced] {
        assert_eq!(ses_calls.call(&ses_calls.address, &[], body).await.0, 200);
    }
    assert_eq!(
        number(&db, "SELECT COUNT(*) AS n FROM message_events").await,
        events
    );
    assert_eq!(counts_agree(&mut world.api, &db).await, totals);

    // Whatever is wrong with a call, the caller hears the same.
    let good = json!({ "type": "email.sent", "created_at": now(), "data": { "email_id": "x", "to": ["y"] } });
    let good = good.to_string();
    let signed = |body: &str| Provider::signed("msg_9", body);
    let (account, _) = resend_calls.address.rsplit_once('/').unwrap();
    let wrong_path = format!("{account}/0000000000000000000000000000000000000000");
    let nobody = resend_calls
        .address
        .replace(&resend, "acc_01jzzzzzzzzzzzzzzzzzzzzzzz");
    let own = &resend_calls.address;
    let mut forged = signed(&good);
    forged[2].1 = format!("v1,{}", base64(&[0; 32]));
    let refusals = [
        resend_calls
            .call(&wrong_path, &signed(&good), good.clone())
            .await,
        resend_calls
            .call(&nobody, &signed(&good), good.clone())
            .await,
        resend_calls.call(own, &forged, good.clone()).await,
        resend_calls.call(own, &[], good.clone()).await,
        resend_calls.call(own, &signed("{}"), "{}".to_owned()).await,
        resend_calls
            .call(own, &signed(&good), "x".repeat(1024 * 1024 + 1))
            .await,
    ];
    println!("{:?}", refusals[0]);
    assert_eq!(refusals[0].0, 404);
    assert!(
        refusals.iter().all(|refusal| *refusal == refusals[0]),
        "{refusals:?}"
    );
    let shown = world
        .api
        .get(&format!("/api/v1/accounts/{resend}/events"))
        .await;
    assert_eq!(shown["refused_calls"], 5, "{shown}");
    assert!(shown["last_event_at"].is_string());
    let renewed = format!("/api/v1/accounts/{resend}/events/renew");
    world.api.post(&renewed, Value::Null, 200).await;
    let old = resend_calls.call(own, &signed(&good), good.clone()).await;
    assert_eq!(old, refusals[0], "the old address");

    // The trouble leads to its messages.
    let overview = world.api.get("/api/v1/overview").await;
    let troubles = overview["account_troubles"].as_array().unwrap();
    let throttled = troubles
        .iter()
        .find(|trouble| trouble["outcome"] == "throttled")
        .unwrap();
    let path = format!("/api/v1/messages?account_id={resend}&outcome=throttled&limit=50");
    let affected = world.api.list(&path).await;
    assert_eq!(throttled["messages"], affected.len() as u64);
    assert_eq!(affected.len(), 2);
    let period = &overview["messages"];
    let bounds = |name: &str| period[name].as_str().unwrap().to_owned();
    let (from, to) = (bounds("from"), bounds("to"));
    let during = format!("{path}&attempt_from={from}&attempt_to={to}");
    assert_eq!(world.api.list(&during).await, affected);
    let earlier = format!("{path}&attempt_to={from}");
    assert!(world.api.list(&earlier).await.is_empty());
    let alone = format!("/api/v1/messages?attempt_from={from}");
    let (status, _) = world.api.call(Method::GET, &alone, Value::Null).await;
    assert_eq!(status, 422, "a time of what?");

    // Search finds the address, and the disk does not show it.
    for query in [
        format!("recipient={RECIPIENT}"),
        format!("q={one}"),
        format!("q={}", world.upstream(&one).await),
        format!("domain=example.net&account_id={resend}&state=bounced"),
    ] {
        let found = world
            .api
            .list(&format!("/api/v1/messages?{query}&limit=50"))
            .await;
        let ids: Vec<_> = found.iter().map(|message| &message["id"]).collect();
        assert_eq!(ids, [&json!(one)], "{query}");
    }
    let filter = json!({ "name": "Ann", "filter": { "recipient": RECIPIENT } });
    world.api.post("/api/v1/session/filters", filter, 201).await;
    let kept = world.api.get("/api/v1/session/filters").await;
    assert_eq!(kept["items"][0]["filter"]["recipient"], RECIPIENT);

    hostile_html_is_harmless(&mut world).await;
    a_foreign_member_sees_nothing(&mut installation, &gateway, &mut world, &db, &one, &resend)
        .await;

    // The log, the audit trail, and the readings of the machine.
    let logs = world.api.get("/api/v1/logs?event=webhook&level=warn").await;
    let refused = logs["items"].as_array().unwrap();
    assert!(!refused.is_empty() && refused.iter().all(|e| e["event"] == "webhook.refused"));
    assert!(data(&installation).join("logs/mailculvert.log").exists());
    let chain = world
        .api
        .post("/api/v1/audit/chain", Value::Null, 200)
        .await;
    assert_eq!(chain["intact"], true);
    let runtime = world.api.get("/api/v1/metrics/runtime").await;
    for gauge in [
        "pool_connections",
        "smtp_sessions",
        "workers",
        "queue_depth",
        "data_bytes",
    ] {
        let mut readings = runtime["items"].as_array().unwrap().iter();
        let reading = readings.find(|reading| reading["gauge"] == gauge).unwrap();
        assert!(reading["value"].is_number(), "{reading}");
    }

    // Killed and started again, it counts the same.
    let totals = counts_agree(&mut world.api, &db).await;
    let session = world.api.session.clone();
    gateway.kill().await;
    let gateway = installation.start().await;
    world.api = Api::new(&gateway, session);
    world.base = format!("http://{}", gateway.http);
    assert_eq!(counts_agree(&mut world.api, &db).await, totals);

    losing_the_metrics_stops_nothing(&installation, &mut world).await;

    // Somebody writes into the database past the gateway.
    let mut tx = db.begin().await.unwrap();
    let forged = "UPDATE audit_entries SET action = 'forged' WHERE seq = 2";
    tx.execute(forged, &[]).await.unwrap();
    tx.commit().await.unwrap();
    let chain = world
        .api
        .post("/api/v1/audit/chain", Value::Null, 200)
        .await;
    assert_eq!(
        (&chain["intact"], &chain["broken_at"]),
        (&json!(false), &json!(2))
    );
    let named = problems(&world.api.get("/api/v1/problems").await);
    assert_eq!(named, ["audit_chain_broken"]);

    let (status, _) = gateway.terminate().await;
    assert!(status.success());
    for path in files(&data(&installation)) {
        let bytes = fs::read(&path).unwrap();
        let shows = |text: &str| {
            bytes
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        assert!(
            !shows("canary-recipient"),
            "{} shows the address",
            path.display()
        );
    }
    installation.assert_no_secret_was_logged();
}

async fn hostile_html_is_harmless(world: &mut World) {
    let html = "<html><head><base href=\"https://evil.example/\"><meta http-equiv=\"refresh\" \
        content=\"0;url=https://evil.example/\"><style>@import url(https://evil.example/a.css);</style>\
        <link rel=stylesheet href=https://evil.example/b.css></head><body onload=\"alert(1)\">\
        <p style=\"background:url(https://evil.example/c.png)\" onclick=alert(1)>Hello</p>\
        <script>alert(1)</script><svg onload=alert(1)><script>alert(1)</script></svg>\
        <img src=https://evil.example/pixel.gif onerror=alert(1) alt=logo>\
        <form action=https://evil.example/><input name=password><button>Go</button></form>\
        <a href=\"javascript:alert(1)\">link</a><iframe src=https://evil.example/></iframe></body></html>";
    let id = world
        .submit(SENDER, "hostile@example.net", "hostile", Some(html))
        .await;
    let content = world
        .api
        .get(&format!("/api/v1/messages/{id}/content"))
        .await;
    let shown = content["html"].as_str().unwrap();
    let (head, body) = shown.split_once("<body>").unwrap();
    assert!(head.contains("default-src 'none'"), "{head}");
    assert!(body.contains("Hello") && content["blocked_images"] == 1);
    for bad in [
        "<script", "<svg", "<style", "<base", "<meta", "<link", "<form", "<input", "<button",
        "<iframe", " on", "src=", "href=", "style=", "action=",
    ] {
        assert!(!body.contains(bad), "{bad}: {body}");
    }
    let source = format!("{}/api/v1/messages/{id}/source", world.base);
    let (headers, raw) = world.api.download(&source).await;
    assert!(
        headers.contains("attachment") && headers.contains("message/rfc822"),
        "{headers}"
    );
    assert!(raw.contains("Subject: hostile"));
    let entries = world.api.get(&format!("/api/v1/audit?resource={id}")).await;
    let actions: Vec<_> = entries["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["action"])
        .collect();
    assert_eq!(actions, ["message.download", "message.read_content"]);
    world.reaches(&id, "provider_accepted").await;
}

/// An administrator of another project in the same workspace.
async fn a_foreign_member_sees_nothing(
    installation: &mut Installation,
    gateway: &Gateway,
    world: &mut World,
    db: &Db,
    message: &str,
    account: &str,
) {
    let other = ProjectId::new(fixture::START, [7; 10]);
    let mut tx = db.begin().await.unwrap();
    let new = "INSERT INTO projects (id, workspace_id, name, created_at)
               SELECT ?, workspace_id, 'other', created_at FROM projects LIMIT 1";
    tx.execute(new, &[Arg::from(other)]).await.unwrap();
    tx.commit().await.unwrap();
    let projects = world.api.get("/api/v1/projects").await;
    let invited = json!({ "email": "canary-foreign@example.com", "role": "admin",
        "workspace_id": projects["items"][0]["workspace_id"], "project_id": other.to_string() });
    let invited = world.api.post("/api/v1/invitations", invited, 201).await;
    let link = invited["link"].as_str().unwrap();
    let token = link.split_once('#').unwrap().1.to_owned();
    installation.secrets.push(token.clone());
    let mut foreign = Api::new(gateway, None);
    let accept = json!({ "token": token, "display_name": "Eve", "password": PASSWORD });
    foreign
        .post("/api/v1/invitations/accept", accept, 201)
        .await;

    let mut stream = foreign
        .stream(&format!("{}/api/v1/events", world.base))
        .await;
    let mut administrator = world
        .api
        .stream(&format!("{}/api/v1/events", world.base))
        .await;
    let own = format!("project_id={}", world.project);
    for path in [
        format!("/api/v1/messages/{message}/content"),
        format!("/api/v1/messages/{message}/source"),
        format!("/api/v1/messages?{own}"),
        format!("/api/v1/messages/export?{own}"),
        format!("/api/v1/overview?{own}"),
        format!("/api/v1/metrics?measure=delivered&{own}"),
        format!("/api/v1/metrics/export?measure=delivered&{own}"),
        format!("/api/v1/metrics/cost?{own}"),
        format!("/api/v1/metrics/anomaly?measure=delivered&{own}"),
        format!("/api/v1/audit?{own}"),
        format!("/api/v1/audit/export?{own}"),
        format!("/api/v1/accounts/{account}/events"),
        "/api/v1/logs".to_owned(),
        "/api/v1/audit/chain".to_owned(),
        "/api/v1/metrics/runtime".to_owned(),
        "/api/v1/metrics/database".to_owned(),
    ] {
        let (status, answer) = foreign.call(Method::GET, &path, Value::Null).await;
        assert!(status == 403 || status == 404, "{path}: {status} {answer}");
    }
    let overview = foreign.get("/api/v1/overview").await;
    assert_eq!(overview["messages"]["accepted"], 0, "{overview}");
    assert_eq!(overview["account_troubles"], json!([]));
    assert_eq!(overview["waiting"], json!([]));
    for query in [
        format!("q={message}"),
        format!("recipient={RECIPIENT}"),
        String::new(),
    ] {
        let found = foreign.get(&format!("/api/v1/messages?{query}")).await;
        assert_eq!(found["items"], json!([]), "{query}");
    }
    for (measure, _) in MEASURES {
        assert_eq!(total(&mut foreign, measure).await, 0, "{measure}");
    }
    assert_eq!(
        foreign.get("/api/v1/session/filters").await["items"],
        json!([])
    );
    assert_eq!(
        problems(&foreign.get("/api/v1/problems").await),
        Vec::<String>::new()
    );
    let cost = foreign.get("/api/v1/metrics/cost").await;
    assert_eq!(cost["accounts"], json!([]));
    let export = format!(
        "{}/api/v1/metrics/export?measure=attempts&group_by=account",
        world.base
    );
    let (_, export) = foreign.download(&export).await;
    assert!(!export.contains(account), "{export}");
    let (_, trail) = foreign
        .download(&format!("{}/api/v1/audit/export", world.base))
        .await;
    let trail: Vec<Value> = serde_json::from_str(&trail).unwrap();
    let is_own = |entry: &Value| entry["project_id"] == other.to_string();
    assert!(trail.iter().all(is_own), "{trail:?}");

    // While somebody else's message goes its way, the stream says nothing.
    let id = world
        .submit(SENDER, "quiet@example.net", "quiet", None)
        .await;
    world.reaches(&id, "provider_accepted").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let heard = administrator.heard().await;
    assert!(heard.contains("message.changed") && heard.contains("log.changed"));
    let heard = stream.heard().await;
    assert!(
        !heard.contains("message.changed") && !heard.contains("log.changed"),
        "{heard}"
    );
}

async fn losing_the_metrics_stops_nothing(installation: &Installation, world: &mut World) {
    fs::remove_file(data(installation).join("metrics.db")).unwrap();
    eventually("the problem to be named", async || {
        let named = problems(&world.api.get("/api/v1/problems").await);
        (named == ["metrics_lost"]).then_some(())
    })
    .await;
    let overview = world.api.get("/api/v1/overview").await;
    assert_eq!(overview["problems"][0]["name"], "metrics_lost");
    let (status, _) = world
        .api
        .call(Method::GET, "/api/v1/metrics?measure=attempts", Value::Null)
        .await;
    assert_eq!(status, 503, "no numbers, which is not zero");
    assert_eq!(world.api.get("/readyz").await["ready"], true);
    let id = world
        .submit(SENDER, "still@example.net", "still sent", None)
        .await;
    world.reaches(&id, "provider_accepted").await;
    let database = world.api.get("/api/v1/metrics/database").await;
    assert_eq!(database["problem"]["name"], "metrics_lost");
    assert!(
        database["waiting_events"].as_u64().unwrap() > 0,
        "{database}"
    );

    let file = json!({ "target": { "kind": "sqlite" } });
    world
        .api
        .post("/api/v1/metrics/database/start-over", file.clone(), 204)
        .await;
    eventually("the new database", async || {
        // The events that waited are not lost.
        (total(&mut world.api, "accepted_messages").await == 1).then_some(())
    })
    .await;
    assert!(problems(&world.api.get("/api/v1/problems").await).is_empty());

    // A move keeps the numbers.
    let before = world.api.get("/api/v1/metrics/database").await["database_id"].clone();
    world
        .api
        .post("/api/v1/metrics/database/move", file, 202)
        .await;
    let done = eventually("the move", async || {
        let status = world.api.get("/api/v1/metrics/database").await;
        (status["latest_move"]["state"] != "running").then_some(status)
    })
    .await;
    assert_eq!(done["latest_move"]["state"], "done", "{done}");
    assert_ne!(done["database_id"], before);
    eventually("the numbers after the move", async || {
        (total(&mut world.api, "accepted_messages").await == 1).then_some(())
    })
    .await;
}

/// Without a metrics database nobody takes the events out, and the critical store must not grow for ever.
#[tokio::test(flavor = "multi_thread")]
async fn the_outbox_stays_within_its_limit_while_the_metrics_are_gone() {
    const LIMIT: i64 = 500_000;
    let installation = Installation::new("insight-outbox");
    let gateway = installation.start().await;
    let metrics = data(&installation).join("metrics.db");
    let db = Db::sqlite(&data(&installation).join("mailculvert.db"))
        .await
        .unwrap();
    // The file is there before it is the active database. Until then a missing one is simply made again.
    let active = "SELECT COUNT(*) AS n FROM metrics_consumer WHERE database_id IS NOT NULL";
    eventually("the first metrics", async || {
        (number(&db, active).await == 1).then_some(())
    })
    .await;
    gateway.terminate().await;
    fs::remove_file(metrics).unwrap();
    let mut tx = db.begin().await.unwrap();
    let fill = "WITH RECURSIVE numbers (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < 501000)
        INSERT INTO outbox (id, topic, body, created_at)
        SELECT 'obx_' || printf('%026d', n), 'metrics', '{}', CAST(? AS INTEGER) FROM numbers";
    let at = i64::try_from(seconds()).unwrap() * 1_000_000;
    tx.execute(fill, &[Arg::from(at)]).await.unwrap();
    tx.commit().await.unwrap();
    let count = "SELECT COUNT(*) AS n FROM outbox WHERE topic = 'metrics'";
    assert!(number(&db, count).await > LIMIT);
    let gateway = installation.start().await;
    eventually("the outbox to shrink", async || {
        let left = number(&db, count).await;
        (left <= LIMIT).then_some(())
    })
    .await;
    assert!(
        !data(&installation).join("metrics.db").exists(),
        "it was not made again"
    );
    assert!(installation.output().contains("metrics.unavailable"));
    db.close().await;
    let (status, _) = gateway.terminate().await;
    assert!(status.success());
}
