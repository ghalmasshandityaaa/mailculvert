//! The program as an operator runs it: first start, configuration errors, restarts.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used)]

mod support;

use std::{
    fs,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use mailculvert_app::ports::Clock;
use mailculvert_domain::time::Timestamp;
use mailculvert_testkit::oidc::{CLIENT, CLIENT_SECRET, ScriptedIdp};
use reqwest::Method;
use serde_json::{Value, json};
use support::*;
use testcontainers::{
    GenericImage, ImageExt,
    core::{IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};

#[tokio::test(flavor = "multi_thread")]
async fn the_first_message_arrives_unchanged_and_survives_a_restart() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("first-message");
    let gateway = installation.start().await;
    println!("ready after {:?}", gateway.started_in);
    let mut api = Api::new(&gateway, None);
    let ready = api.get("/readyz").await;
    assert_eq!(
        (&ready["ready"], &ready["live_traffic_ready"]),
        (&true.into(), &false.into())
    );

    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let refused = installation.run("setup-code");
    assert!(!refused.status.success() && refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("administrator exists"));

    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    let sent = message("first");
    let reply = smtp.send(&sent).await.unwrap();
    assert!(reply.starts_with("250"), "{reply}");
    let id = eventually("the message", async || {
        Some(mailpit.messages().await.get("first")?[0].clone())
    })
    .await;
    let raw = mailpit.raw(&id).await;
    assert!(
        raw.ends_with(sent.as_bytes()),
        "{}",
        String::from_utf8_lossy(&raw)
    );

    let accepted = reply.split_whitespace().last().unwrap().to_owned();
    let path = format!("/api/v1/messages/{accepted}");
    eventually("the result", async || {
        (api.get(&path).await["state"] == "provider_accepted").then_some(())
    })
    .await;
    let timeline = api.list(&format!("{path}/timeline?limit=50")).await;
    let kinds: Vec<_> = timeline.iter().filter_map(|e| e["kind"].as_str()).collect();
    println!("timeline: {kinds:?}");
    assert!(kinds.len() >= 3, "{kinds:?}");
    let before = (
        api.get("/api/v1/accounts").await,
        api.get("/api/v1/credentials").await,
    );

    // Synchronous mode answers after the delivery, over the other listener.
    let synchronous = credential(&mut installation, &mut api, "synchronous").await;
    let mut smtps = Smtp::implicit_tls(gateway.smtps, &certificate)
        .await
        .unwrap();
    smtps.sign_in(&synchronous).await.unwrap();
    let reply = smtps.send(&message("second")).await.unwrap();
    assert!(reply.starts_with("250"), "{reply}");
    assert!(mailpit.messages().await.contains_key("second"));
    for command in ["MAIL FROM:<>", "RCPT TO:<ann@example.net>", "DATA"] {
        let reply = smtps.ask(command).await.unwrap();
        assert!(reply.starts_with(['2', '3']), "{command}: {reply}");
    }
    let reply = smtps.ask(&format!("{}.", message("bounce"))).await.unwrap();
    assert!(reply.starts_with("250"), "{reply}");
    assert!(mailpit.messages().await.contains_key("bounce"));

    // A session that waits for its next command is told that the server goes away.
    let (status, took) = gateway.terminate().await;
    assert!(status.success(), "{status}");
    assert!(took < Duration::from_secs(10), "{took:?}");
    let farewell = smtp.ask("").await.unwrap();
    assert!(farewell.starts_with("421"), "{farewell}");

    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session.clone());
    assert_eq!(api.get("/api/v1/accounts").await, before.0);
    let credentials = api.list("/api/v1/credentials?limit=50").await;
    assert_eq!(credentials.len(), 2);
    assert!(credentials.contains(&before.1["items"][0]));
    assert_eq!(api.get(&path).await["state"], "provider_accepted");
    assert_eq!(installation.certificate(), certificate);

    // Nobody listens any more, so the message fails before anything was sent and is not kept.
    mailpit.container.stop().await.unwrap();
    let mut smtps = Smtp::implicit_tls(gateway.smtps, &certificate)
        .await
        .unwrap();
    smtps.sign_in(&synchronous).await.unwrap();
    let reply = smtps.send(&message("third")).await.unwrap();
    assert!(reply.starts_with("451"), "{reply}");
    assert_eq!(api.list("/api/v1/messages?state=dead").await.len(), 1);

    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// A server that takes the whole message and hangs up instead of answering. Counts the messages.
async fn silent_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&taken);
    tokio::spawn(async move {
        loop {
            let mut stream = BufReader::new(listener.accept().await.unwrap().0);
            let counted = Arc::clone(&counted);
            tokio::spawn(async move {
                stream.write_all(b"220 test\r\n").await?;
                let (mut line, mut reads_body) = (String::new(), false);
                while stream.read_line(&mut line).await? > 0 {
                    if reads_body && line == ".\r\n" {
                        counted.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    if !reads_body {
                        reads_body = line.starts_with("DATA");
                        let reply = match reads_body {
                            true => "354 go on\r\n",
                            false if line.starts_with("EHLO") => "250-test\r\n250 8BITMIME\r\n",
                            false => "250 ok\r\n",
                        };
                        stream.write_all(reply.as_bytes()).await?;
                    }
                    line.clear();
                }
                std::io::Result::Ok(())
            });
        }
    });
    (address, taken)
}

/// Whether the provider has the message is unknown. It is held, also when another account could send it and
/// after a crash, until a person decides.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_is_never_sent_again_by_itself() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("lost-answer");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let state = |state: &str| json!({ "state": state, "acknowledge_last_account": true });
    let accounts = api.get("/api/v1/accounts").await;
    let healthy_id = accounts["items"][0]["id"].clone();
    let healthy = format!("/api/v1/accounts/{}", healthy_id.as_str().unwrap());
    api.post(&format!("{healthy}/state"), state("disabled"), 200)
        .await;
    let (silent, taken) = silent_server().await;
    let account = json!({
        "provider": "mailpit", "name": "Silent", "workspace_id": null, "secrets": {},
        "settings": { "host": "127.0.0.1", "port": silent.port() },
        "senders": ["@example.com"], "max_concurrency": 10, "allow_internal_destination": true,
    });
    let account = api.post("/api/v1/accounts", account, 201).await;
    // Both can send the message, so that only the rule holds it back.
    let policy = api.get("/api/v1/policies").await["items"][0].clone();
    let version = format!(
        "/api/v1/policies/{}/versions/{}",
        policy["id"].as_str().unwrap(),
        policy["active_version"]
    );
    let mut document = api.get(&version).await["document"].clone();
    document["pools"][0]["members"] =
        json!([{ "target": account["id"] }, { "target": healthy_id }]);
    let policy =
        json!({ "workspace_id": policy["workspace_id"], "name": "Both", "document": document });
    let policy = api.post("/api/v1/policies", policy, 201).await;
    let project = api.get("/api/v1/projects").await["items"][0]["id"].clone();
    let bind = format!("/api/v1/policies/{}/bind", policy["id"].as_str().unwrap());
    let place = json!({ "project_id": project, "environment": "development" });
    api.post(&bind, place, 200).await;
    let account = format!("/api/v1/accounts/{}", account["id"].as_str().unwrap());
    let report = api.post(&format!("{account}/test"), Value::Null, 200).await;
    assert_eq!(report["ok"], true, "{report}");
    api.post(&format!("{account}/state"), state("enabled"), 200)
        .await;

    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    let reply = smtp.send(&message("lost")).await.unwrap();
    let id = reply.split_whitespace().last().unwrap();
    let path = format!("/api/v1/messages/{id}");
    eventually("the message is held", async || {
        (api.get(&path).await["state"] == "unknown").then_some(())
    })
    .await;

    api.post(&format!("{healthy}/test"), Value::Null, 200).await;
    api.post(&format!("{healthy}/state"), state("enabled"), 200)
        .await;
    gateway.kill().await;
    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session.clone());
    // Another message shows that the gateway sends, and that this one is passed over.
    api.post(&format!("{account}/state"), state("disabled"), 200)
        .await;
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    smtp.send(&message("next")).await.unwrap();
    eventually("the next message", async || {
        mailpit.messages().await.contains_key("next").then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(api.get(&path).await["state"], "unknown");
    assert_eq!(taken.load(Ordering::Relaxed), 1);
    assert!(!mailpit.messages().await.contains_key("lost"));

    let resolve = format!("{path}/resolve");
    let risk = |known: bool| json!({ "resolution": "resend", "acknowledge_duplicate_risk": known, "reason": "They never got it" });
    api.post(&resolve, risk(false), 422).await;
    api.post(&resolve, risk(true), 200).await;
    eventually("the message that was sent again", async || {
        (mailpit.messages().await.get("lost")?.len() == 1).then_some(())
    })
    .await;
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

#[tokio::test]
async fn refuses_to_start_when_it_would_do_harm() {
    let mut installation = Installation::new("refusals");
    let early = installation.run("setup-code");
    assert!(!early.status.success());
    assert!(
        !installation.directory.join("data").exists(),
        "it creates nothing"
    );

    let gateway = installation.start().await;
    let second = installation.refusal();
    assert!(
        second.contains("another instance is using the database"),
        "{second}"
    );
    installation.set("HTTP_LISTEN", gateway.http.to_string());
    assert!(installation.run("healthcheck").status.success());
    assert!(
        installation.run("setup-code").status.success(),
        "it now stores a verifier"
    );
    gateway.terminate().await;
    assert!(!installation.run("healthcheck").status.success());

    let key = installation.directory.join("keys/key-1");
    let saved = fs::read(&key).unwrap();
    fs::remove_file(&key).unwrap();
    let missing = installation.refusal();
    assert!(missing.contains("version 1 is missing"), "{missing}");
    assert!(missing.contains("restore the backup"), "{missing}");
    assert!(!key.exists(), "no new key may hide the loss");
    fs::write(&key, saved).unwrap();
    let open = installation.refusal();
    assert!(open.contains("chmod go-rwx"), "{open}");

    installation.set("WORKERS", "many");
    let invalid = installation.refusal();
    assert!(invalid.contains("workers"), "{invalid}");
}

#[tokio::test]
async fn a_taken_address_is_named_and_the_process_ends() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut installation = Installation::new("taken-address");
    installation.set("SMTPS_LISTEN", taken.local_addr().unwrap().to_string());
    let text = installation.refusal();
    assert!(
        text.contains("smtps_listen cannot use the address"),
        "{text}"
    );
}

#[tokio::test]
async fn a_replaced_certificate_is_used_without_dropping_sessions() {
    let mut installation = Installation::new("certificate");
    let issue = || rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let (old, new) = (issue(), issue());
    let certificate = installation.directory.join("cert.pem");
    let private_key = installation.directory.join("key.pem");
    let install = |issued: &rcgen::CertifiedKey<rcgen::KeyPair>| {
        fs::write(&certificate, issued.cert.pem()).unwrap();
        fs::write(&private_key, issued.signing_key.serialize_pem()).unwrap();
    };
    install(&old);
    installation.set("TLS_CERTIFICATE", &certificate);
    installation.set("TLS_PRIVATE_KEY", &private_key);
    let gateway = installation.start().await;
    let mut session = Smtp::start_tls(gateway.smtp, old.cert.der()).await.unwrap();
    install(&new);
    eventually("the new certificate", async || {
        Smtp::start_tls(gateway.smtp, new.cert.der()).await.ok()
    })
    .await;
    assert!(session.ask("NOOP").await.unwrap().starts_with("250"));
    assert!(CertificateDer::from_pem_file(&certificate).unwrap() == *new.cert.der());
    gateway.kill().await;
}

#[tokio::test]
async fn a_second_signal_ends_the_shutdown_at_once() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("second-signal");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    // Message data that never ends keeps the shutdown waiting.
    for command in [
        format!("MAIL FROM:<{SENDER}>"),
        format!("RCPT TO:<{RECIPIENT}>"),
        "DATA".into(),
    ] {
        smtp.ask(&command).await.unwrap();
    }
    gateway.signal("-TERM");
    eventually("the shutdown", async || {
        installation
            .output()
            .contains("process.stopping")
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (status, took) = gateway.terminate().await;
    assert!(!status.success());
    assert!(took < Duration::from_secs(3), "{took:?}");

    let gateway = installation.start().await;
    api = Api::new(&gateway, api.session);
    let (_, messages) = api.call(Method::GET, "/api/v1/messages", Value::Null).await;
    assert_eq!(messages["items"], Value::Array(Vec::new()));
    gateway.kill().await;
}

/// The first administrator, signed in.
async fn first_administrator(installation: &mut Installation, gateway: &Gateway) -> Api {
    let code = installation.run("setup-code").stdout;
    let code = String::from_utf8(code).unwrap().trim().to_owned();
    let admin =
        json!({ "code": code, "email": ADMIN, "display_name": "Ann", "password": PASSWORD });
    let mut api = Api::new(gateway, None);
    api.post("/api/v1/setup/admin", admin, 201).await;
    installation.secrets.push(code);
    api
}

#[tokio::test]
async fn an_administrator_comes_back_through_the_host_while_the_server_runs() {
    let mut installation = Installation::new("recovery");
    let early = installation.run("recover-admin someone@example.com");
    assert!(!early.status.success() && early.stdout.is_empty());
    let gateway = installation.start().await;
    let mut api = first_administrator(&mut installation, &gateway).await;
    let options = api.get("/api/v1/session/options").await;
    assert_eq!(options["passkeys"], true);

    let unknown = installation.run("recover-admin nobody@example.com");
    assert!(!unknown.status.success() && unknown.stdout.is_empty());
    let issued = installation.run(&format!("recover-admin {ADMIN}"));
    assert!(issued.status.success(), "{issued:?}");
    let code = String::from_utf8(issued.stdout).unwrap().trim().to_owned();
    let hint = String::from_utf8(issued.stderr).unwrap();
    assert!(
        hint.contains("15 minutes") && !hint.contains(&code),
        "{hint}"
    );
    installation.secrets.push(code.clone());

    let (status, _) = api.call(Method::GET, "/api/v1/session", Value::Null).await;
    assert_eq!(status, 401, "the command ends the sessions of that user");
    let new = "canary-new-password-1177";
    installation.secrets.push(new.to_owned());
    let body = json!({ "code": code, "password": new });
    let mut api = Api::new(&gateway, None);
    api.post("/api/v1/recovery", body.clone(), 201).await;
    api.get("/api/v1/members").await;
    let mut again = Api::new(&gateway, None);
    again.post("/api/v1/recovery", body, 422).await;
    let sign_in = |password: &str| json!({ "email": ADMIN, "password": password });
    again.post("/api/v1/session", sign_in(PASSWORD), 401).await;
    again.post("/api/v1/session", sign_in(new), 200).await;

    let database = installation.directory.join("data/mailculvert.db");
    let db = mailculvert_store::Db::sqlite(&database).await.unwrap();
    let mut tx = db.read().await.unwrap();
    let sql = "SELECT action, actor_kind, resource || COALESCE(after_value, '') AS text FROM audit_entries
               WHERE action LIKE 'admin_recovery.%' ORDER BY seq";
    let entries = tx.rows(sql, &[]).await.unwrap();
    let entries: Vec<_> = entries
        .iter()
        .map(|row| {
            let text = row.text("text").unwrap();
            assert!(!text.contains("canary") && !text.contains(&code), "{text}");
            (row.text("action").unwrap(), row.text("actor_kind").unwrap())
        })
        .collect();
    assert_eq!(
        entries[0],
        ("admin_recovery.create", "console"),
        "{entries:?}"
    );
    assert_eq!(entries[1].0, "admin_recovery.complete");
    assert_eq!(entries.len(), 2);
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        Timestamp::from_micros(since.as_micros() as i64)
    }
}

/// Over real connections, through the rules for destinations.
#[tokio::test]
async fn an_identity_provider_in_the_own_network_needs_permission() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp = ScriptedIdp::new(&issuer, Arc::new(SystemClock));
    tokio::spawn(idp.clone().serve(listener));
    let mut installation = Installation::new("identity-provider");
    let gateway = installation.start().await;
    let mut api = first_administrator(&mut installation, &gateway).await;
    let provider = |internal: bool| {
        json!({ "name": "Company", "issuer": issuer, "client_id": CLIENT, "client_secret": CLIENT_SECRET,
            "groups_claim": "groups", "domains": ["example.com"], "satisfies_second_factor": false, "rules": [],
            "allow_internal_destination": internal, "enabled": true })
    };
    api.post("/api/v1/identity-providers", provider(false), 422)
        .await;
    let provider = api
        .post("/api/v1/identity-providers", provider(true), 201)
        .await;

    let client = reqwest::Client::new();
    let base = format!("http://{}", gateway.http);
    let send = async |path: &str, cookie: Option<&str>, body: Value| {
        let request = client.post(format!("{base}/api/v1/session/oidc{path}"));
        let request = request.header("origin", &base).json(&body);
        let request = match cookie {
            Some(cookie) => request.header("cookie", cookie),
            None => request,
        };
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200);
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .to_owned();
        (cookie, response.json::<Value>().await.unwrap())
    };
    let body = json!({ "identity_provider_id": provider["id"] });
    let (cookie, departure) = send("", None, body).await;
    let link = departure["authorization_url"].as_str().unwrap().parse();
    let person = json!({ "sub": "canary", "email": RECIPIENT.replace("net", "com"), "email_verified": true });
    let answer = idp.sign_in(&link.unwrap(), person);
    let body = json!({ "identity_provider_id": answer.provider, "state": answer.state, "code": answer.code });
    let (_, session) = send("/complete", cookie.split(';').next(), body).await;
    assert_eq!(session["user"]["email"], "canary-recipient@example.com");
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// Two instances may share a server database, and the URL with its password can come from a file.
#[tokio::test(flavor = "multi_thread")]
async fn two_instances_work_on_one_postgres_database() {
    let database = GenericImage::new("postgres", "18")
        .with_exposed_port(5432.tcp())
        // The image starts the server once to set it up, and then for good.
        .with_wait_for(WaitFor::message_on_stdout(
            "PostgreSQL init process complete",
        ))
        .with_wait_for(WaitFor::message_on_stderr("ready to accept connections"))
        .with_env_var("POSTGRES_PASSWORD", "canary-database")
        .start()
        .await
        .unwrap();
    let port = database.get_host_port_ipv4(5432).await.unwrap();
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("postgres");
    let url = installation.directory.join("url");
    let text = format!("postgres://postgres:canary-database@127.0.0.1:{port}/postgres\n");
    fs::write(&url, text).unwrap();
    installation.set("DATABASE_URL_FILE", &url);
    let first = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &first, &mailpit).await;

    installation.set("DATA_DIR", installation.directory.join("second"));
    let second = installation.start().await;
    first.terminate().await;
    let pem = installation
        .directory
        .join("second/tls/mailculvert.localhost.pem");
    let certificate = CertificateDer::from_pem_file(pem).unwrap();
    let mut smtp = Smtp::start_tls(second.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();
    assert!(
        smtp.send(&message("shared"))
            .await
            .unwrap()
            .starts_with("250")
    );
    api = Api::new(&second, api.session);
    eventually("the message", async || {
        let sent = api.list("/api/v1/messages?state=provider_accepted").await;
        (sent.len() == 1).then_some(())
    })
    .await;
    assert!(mailpit.messages().await.contains_key("shared"));
    assert!(second.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_stalls_costs_log_events_and_nothing_else() {
    let installation = Installation::new("stalled-log");
    let gateway = installation.start().await;
    installation.stalled.store(true, Ordering::Relaxed);
    // More events than the queue and the pipe hold.
    let mut clients = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let mut api = Api::new(&gateway, None);
        clients.spawn(async move {
            for _ in 0..1500 {
                api.call(Method::GET, "/healthz", Value::Null).await;
            }
        });
    }
    while let Some(finished) = clients.join_next().await {
        finished.unwrap();
    }
    installation.stalled.store(false, Ordering::Relaxed);
    eventually("the count of dropped events", async || {
        installation
            .output()
            .contains("log.events_dropped")
            .then_some(())
    })
    .await;
    assert!(gateway.terminate().await.0.success());
}

/// A change in the dashboard counts in a gateway that runs, and survives a restart. A start-up key goes before it.
#[tokio::test(flavor = "multi_thread")]
async fn settings_count_without_a_restart() {
    let mut installation = Installation::new("live-settings");
    installation.set("DISK_RESERVE_MB", "7");
    let gateway = installation.start().await;
    let code = installation.run("setup-code").stdout;
    let code = String::from_utf8(code).unwrap().trim().to_owned();
    let mut api = Api::new(&gateway, None);
    let admin =
        json!({ "code": code, "email": ADMIN, "display_name": "Ann", "password": PASSWORD });
    api.post("/api/v1/setup/admin", admin, 201).await;
    let path = "/api/v1/settings";
    let before = api.get(path).await;
    assert_eq!(before["version"], 0);
    assert_eq!(before["pinned"][0]["path"], "delivery.disk_reserve_mb");
    let startup = api.get("/api/v1/settings/startup").await;
    let startup = startup["items"].as_array().unwrap();
    let reserve = startup.iter().find(|s| s["key"] == "disk_reserve_mb");
    let reserve = reserve.unwrap();
    assert_eq!(
        (&reserve["value"], &reserve["source"]),
        (&json!("7"), &json!("variable"))
    );

    let certificate = installation.certificate();
    let mut old = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    let session = api.session.clone().unwrap();
    let changes = json!({ "delivery": { "max_message_bytes": 70_000 }, "dashboard": { "time_zone": "Asia/Jakarta" } });
    let changed = api
        .client
        .patch(format!("{}{path}", api.base))
        .header("origin", &api.base)
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("if-match", "\"0\"")
        .json(&json!({ "changes": changes, "reason": "smaller" }))
        .send()
        .await
        .unwrap();
    assert_eq!(changed.status(), 200);
    eventually("a new session with the new size", async || {
        let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.ok()?;
        let offer = smtp.offers().await.ok()?;
        offer.contains("SIZE 70000").then_some(())
    })
    .await;
    // One that was open keeps what it was told.
    let offer = old.offers().await.unwrap();
    assert!(
        offer.contains("SIZE") && !offer.contains("SIZE 70000"),
        "{offer}"
    );
    assert_eq!(
        api.get("/api/v1/session").await["time_zone"],
        "Asia/Jakarta"
    );

    gateway.terminate().await;
    let gateway = installation.start().await;
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    let offer = smtp.offers().await.unwrap();
    assert!(offer.contains("SIZE 70000"), "{offer}");
    installation.assert_no_secret_was_logged();
}
