//! The data moves to another database, is backed up and restored, and gets new keys, while the real program
//! runs.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout)]

mod support;

use std::{
    collections::HashSet,
    fs,
    net::SocketAddr,
    path::Path,
    process::Output,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use reqwest::Method;
use serde_json::{Value, json};
use support::*;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ExecCommand, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{task::JoinSet, time::sleep};

const DATABASE_PASSWORD: &str = "canary-database";

struct Server {
    container: ContainerAsync<GenericImage>,
    engine: &'static str,
    port: u16,
}

impl Server {
    async fn postgres() -> Self {
        let container = GenericImage::new("postgres", "18")
            .with_exposed_port(5432.tcp())
            // The image starts the server once to set it up, and then for good.
            .with_wait_for(WaitFor::message_on_stdout(
                "PostgreSQL init process complete",
            ))
            .with_wait_for(WaitFor::message_on_stderr("ready to accept connections"))
            .with_env_var("POSTGRES_PASSWORD", DATABASE_PASSWORD)
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let engine = "postgres";
        Self {
            container,
            engine,
            port,
        }
    }

    async fn mysql() -> Self {
        let ready = "port: 3306  MySQL Community Server";
        let container = GenericImage::new("mysql", "8.4")
            .with_exposed_port(3306.tcp())
            .with_wait_for(WaitFor::message_on_stderr(ready))
            .with_env_var("MYSQL_ROOT_PASSWORD", DATABASE_PASSWORD)
            .with_env_var("MYSQL_DATABASE", "mail")
            .with_startup_timeout(Duration::from_secs(120))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(3306).await.unwrap();
        let engine = "mysql";
        Self {
            container,
            engine,
            port,
        }
    }

    async fn postgres_with(certificate: &str, key: &str) -> Self {
        let start =
            "install -o postgres -m 600 /key.pem /tls.key && install -o postgres /cert.pem /tls.crt
                     exec docker-entrypoint.sh postgres -c ssl=on -c ssl_key_file=/tls.key \
                     -c ssl_cert_file=/tls.crt";
        let container = GenericImage::new("postgres", "18")
            .with_entrypoint("sh")
            .with_exposed_port(5432.tcp())
            // During the setup it listens on a socket only.
            .with_wait_for(WaitFor::message_on_stderr(
                "listening on IPv4 address \"0.0.0.0\", port 5432",
            ))
            .with_copy_to("/cert.pem", certificate.as_bytes().to_vec())
            .with_copy_to("/key.pem", key.as_bytes().to_vec())
            .with_env_var("POSTGRES_PASSWORD", DATABASE_PASSWORD)
            .with_cmd(["-c", start])
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let engine = "postgres";
        Self {
            container,
            engine,
            port,
        }
    }

    async fn mysql_with(certificate: &str, key: &str) -> Self {
        let container = GenericImage::new("mysql", "8.4")
            .with_exposed_port(3306.tcp())
            .with_wait_for(WaitFor::message_on_stderr(
                "port: 3306  MySQL Community Server",
            ))
            .with_copy_to("/cert.pem", certificate.as_bytes().to_vec())
            .with_copy_to("/key.pem", key.as_bytes().to_vec())
            .with_env_var("MYSQL_ROOT_PASSWORD", DATABASE_PASSWORD)
            .with_env_var("MYSQL_DATABASE", "mail")
            .with_cmd(["--ssl-cert=/cert.pem", "--ssl-key=/key.pem"])
            .with_startup_timeout(Duration::from_secs(120))
            .start()
            .await
            .unwrap();
        let port = container.get_host_port_ipv4(3306).await.unwrap();
        let engine = "mysql";
        Self {
            container,
            engine,
            port,
        }
    }

    fn target(&self) -> Value {
        let (username, database) = match self.engine {
            "postgres" => ("postgres", "postgres"),
            _ => ("root", "mail"),
        };
        json!({ "kind": "server", "engine": self.engine, "host": "127.0.0.1", "port": self.port,
            "database": database, "username": username, "password": DATABASE_PASSWORD, "tls": false,
            "allow_internal_destination": true, "certificate_authorities": null })
    }

    fn url(&self) -> String {
        let target = self.target();
        let part = |name: &str| target[name].as_str().unwrap().to_owned();
        let (user, database) = (part("username"), part("database"));
        let engine = self.engine;
        format!(
            "{engine}://{user}:{DATABASE_PASSWORD}@127.0.0.1:{}/{database}",
            self.port
        )
    }

    async fn sql(&self, sql: &str) {
        let command = match self.engine {
            "postgres" => vec!["psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-c", sql],
            _ => vec!["mysql", "-uroot", "-pcanary-database", "-e", sql],
        };
        let mut done = self
            .container
            .exec(ExecCommand::new(command))
            .await
            .unwrap();
        let errors = done.stderr_to_vec().await.unwrap();
        let code = done.exit_code().await.unwrap();
        assert_eq!(code, Some(0), "{}", String::from_utf8_lossy(&errors));
    }
}

#[track_caller]
fn succeeded(output: &Output) -> String {
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[track_caller]
fn refused(output: &Output) -> String {
    assert!(!output.status.success());
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Submits until it is told to stop, over connections that it opens again when they end.
struct Load {
    clients: JoinSet<()>,
    stop: Arc<AtomicBool>,
    accepted: Arc<Mutex<Vec<(String, Instant)>>>,
}

impl Load {
    fn start(gateway: &Gateway, installation: &Installation, login: &Login, name: &str) -> Self {
        let (accepted, stop) = (Arc::default(), Arc::new(AtomicBool::new(false)));
        let mut clients = JoinSet::new();
        for client in 0..4 {
            let (address, certificate) = (gateway.smtp, installation.certificate());
            let (login, stop) = (login.clone(), Arc::clone(&stop));
            let accepted: Arc<Mutex<Vec<(String, Instant)>>> = Arc::clone(&accepted);
            let name = format!("{name}-{client}");
            clients.spawn(async move {
                let mut n = 0;
                while !stop.load(Ordering::Relaxed) {
                    let session = async {
                        let mut smtp = Smtp::start_tls(address, &certificate).await?;
                        smtp.try_sign_in(&login).await?;
                        while !stop.load(Ordering::Relaxed) {
                            // A new token for each try: without a 250 nobody knows about the last one.
                            n += 1;
                            let token = format!("{name}-{n}");
                            let reply = smtp.send(&message(&token)).await?;
                            if !reply.starts_with("250") {
                                return Err(std::io::Error::other(reply));
                            }
                            accepted.lock().unwrap().push((token, Instant::now()));
                            sleep(Duration::from_millis(20)).await;
                        }
                        std::io::Result::Ok(())
                    };
                    if session.await.is_err() {
                        sleep(Duration::from_millis(50)).await;
                    }
                }
            });
        }
        Self {
            clients,
            stop,
            accepted,
        }
    }

    async fn some_more(&self) {
        let before = self.accepted.lock().unwrap().len();
        eventually("more mail to be accepted", async || {
            (self.accepted.lock().unwrap().len() >= before + 20).then_some(())
        })
        .await;
    }

    async fn end(mut self) -> Vec<(String, Instant)> {
        self.stop.store(true, Ordering::Relaxed);
        while let Some(done) = self.clients.join_next().await {
            done.unwrap();
        }
        std::mem::take(&mut *self.accepted.lock().unwrap())
    }
}

fn longest_gap(accepted: &[(String, Instant)]) -> Duration {
    let mut times: Vec<_> = accepted.iter().map(|(_, at)| *at).collect();
    times.sort();
    let gaps = times.windows(2).map(|pair| pair[1] - pair[0]);
    gaps.max().unwrap_or_default()
}

/// Like [`Api::get`], but waits while the gateway changes over.
async fn storage(api: &mut Api) -> Value {
    eventually("the storage page", async || {
        let asked = api.try_call(Method::GET, "/api/v1/storage", Value::Null);
        let (status, body) = asked.await.ok()?;
        (status == 200).then_some(body)
    })
    .await
}

async fn begin(api: &mut Api, target: Value) -> String {
    let body = json!({ "target": target });
    let checked = api.post("/api/v1/storage/check", body.clone(), 200).await;
    assert_eq!(checked["ok"], true, "{checked}");
    let begun = api.post("/api/v1/storage/moves", body, 202).await;
    begun["id"].as_str().unwrap().to_owned()
}

async fn state_is(api: &mut Api, id: &str, states: &[&str]) -> Value {
    // After a kill, a lease of the dead process has to end first.
    let patience = Duration::from_secs(150);
    within(
        patience,
        &format!("the move to be {states:?}"),
        async || {
            let found = storage(api).await;
            let moves = found["moves"].as_array().unwrap();
            let this = moves.iter().find(|one| one["id"] == id)?.clone();
            assert_ne!(this["state"], "failed", "{this}");
            // The old gateway still answers right after the switch.
            if this["state"] == "done" && found["active"] != this["target"] {
                return None;
            }
            states.iter().any(|s| this["state"] == *s).then_some(this)
        },
    )
    .await
}

async fn switch(api: &mut Api, id: &str) -> Value {
    state_is(api, id, &["ready"]).await;
    let path = format!("/api/v1/storage/moves/{id}/switch");
    api.post(&path, Value::Null, 202).await;
    state_is(api, id, &["done"]).await
}

/// Everything accepted has arrived once, or is held because nobody can know.
async fn complete(api: &mut Api, mailpit: &Mailpit, accepted: &[String]) -> usize {
    // A slow machine may take long for the backlog. What must not happen is that nothing arrives any more.
    loop {
        let arrived = mailpit.count().await;
        let settled = eventually(
            "the messages to settle, or one more to arrive",
            async || {
                for state in ["queued", "sending", "deferred", "queued", "sending"] {
                    let path = format!("/api/v1/messages?state={state}&limit=1");
                    let page = api.get(&path).await;
                    if !page["items"].as_array().unwrap().is_empty() {
                        return (mailpit.count().await > arrived).then_some(false);
                    }
                }
                Some(true)
            },
        );
        if settled.await {
            break;
        }
    }
    let mut held = HashSet::new();
    for summary in api.list("/api/v1/messages?state=unknown&limit=200").await {
        let path = format!("/api/v1/messages/{}", summary["id"].as_str().unwrap());
        let id = api.get(&path).await["external_message_id"].clone();
        let id = id.as_str().unwrap().trim_matches(['<', '>']);
        held.insert(id.strip_suffix("@example.com").unwrap().to_owned());
    }
    let messages = mailpit.messages().await;
    let is_lost = |token: &&String| !messages.contains_key(*token) && !held.contains(*token);
    let lost: Vec<_> = accepted.iter().filter(is_lost).collect();
    assert!(lost.is_empty(), "lost: {lost:?}");
    let twice: Vec<_> = messages.iter().filter(|(_, ids)| ids.len() > 1).collect();
    assert!(twice.is_empty(), "sent twice: {twice:?}");
    held.len()
}

async fn limit(api: &mut Api) -> String {
    let projects = api.get("/api/v1/projects").await;
    let owner = json!({ "kind": "project", "id": projects["items"][0]["id"] });
    let body = json!({ "owner": owner, "purpose": "cap", "unit": "messages", "cap": 1_000_000,
        "period": { "kind": "rolling_24_hours" } });
    let limit = api.post("/api/v1/limits", body, 201).await;
    limit["id"].as_str().unwrap().to_owned()
}

async fn consumed(api: &mut Api, limit: &str) -> u64 {
    let found = api.get(&format!("/api/v1/limits/{limit}")).await;
    assert_eq!(found["reserved"], 0, "{found}");
    found["consumed"].as_u64().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_data_moves_through_all_databases_while_mail_flows() {
    let (postgres, mysql, mailpit) =
        tokio::join!(Server::postgres(), Server::mysql(), Mailpit::start());
    let mut installation = Installation::new("moves");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let limit = limit(&mut api).await;

    let load = Load::start(&gateway, &installation, &login, "load");
    load.some_more().await;
    let mut last = String::new();
    for target in [
        postgres.target(),
        mysql.target(),
        json!({ "kind": "sqlite" }),
    ] {
        // The file of the start is one that a move left, so the last step is the way back.
        let id = begin(&mut api, target.clone()).await;
        load.some_more().await;
        let done = switch(&mut api, &id).await;
        println!(
            "to {}: {} rows, pause {} ms, {} ms were expected",
            target["kind"], done["rows_total"], done["pause_ms"], done["expected_pause_ms"]
        );
        assert_eq!(done["bodies_missing"], 0, "{done}");
        load.some_more().await;
        last = id;
    }
    let accepted = load.end().await;
    for line in installation.output().lines() {
        if line.contains("storage.switched") {
            println!("{line}");
        }
    }
    let gap = longest_gap(&accepted);
    println!("{} accepted, longest gap {gap:?}", accepted.len());
    let tokens: Vec<_> = accepted.into_iter().map(|(token, _)| token).collect();
    let held = complete(&mut api, &mailpit, &tokens).await;
    assert_eq!(held, 0, "an orderly change leaves no doubt");
    // Each message was counted once, in whichever database it was.
    assert_eq!(consumed(&mut api, &limit).await, mailpit.count().await);

    let shown = succeeded(&installation.run("storage status"));
    assert!(shown.contains("as configured"), "{shown}");
    let path = format!("/api/v1/storage/moves/{last}/source");
    let (status, body) = api.call(Method::DELETE, &path, Value::Null).await;
    assert_eq!(status, 204, "{body}");
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// Kills the program in each phase of a move and starts it again, with the configuration of the beginning.
#[tokio::test(flavor = "multi_thread")]
async fn killed_while_the_data_moves() {
    let (postgres, mailpit) = tokio::join!(Server::postgres(), Mailpit::start());
    let mut installation = Installation::new("killed-moving");
    let mut gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let limit = limit(&mut api).await;
    let mut accepted = Vec::new();
    let mut held = 0;
    // The delay after the switch was asked for. None: killed while it copies.
    let moments = [None, Some(0), Some(150), Some(400)];
    for (round, moment) in moments.into_iter().enumerate() {
        let load = Load::start(&gateway, &installation, &login, &format!("round{round}"));
        load.some_more().await;
        let is_in_file = storage(&mut api).await["active"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("sqlite");
        let target = if is_in_file {
            postgres.target()
        } else {
            json!({ "kind": "sqlite" })
        };
        let id = begin(&mut api, target).await;
        if let Some(delay) = moment {
            state_is(&mut api, &id, &["ready"]).await;
            let path = format!("/api/v1/storage/moves/{id}/switch");
            api.post(&path, Value::Null, 202).await;
            sleep(Duration::from_millis(delay)).await;
        }
        gateway.kill().await;
        accepted.extend(load.end().await.into_iter().map(|(token, _)| token));

        gateway = installation.start().await;
        api = Api::new(&gateway, api.session);
        let found = storage(&mut api).await;
        let this = found["moves"].as_array().unwrap().iter();
        let this = this.clone().find(|one| one["id"] == id.as_str()).unwrap();
        println!(
            "round {round}, {moment:?}: {} in {}",
            this["state"], found["active"]
        );
        // It goes on by itself, and still knows whether the switch was asked for.
        if moment.is_none() {
            switch(&mut api, &id).await;
        } else {
            state_is(&mut api, &id, &["done"]).await;
        }
        held = complete(&mut api, &mailpit, &accepted).await;
    }
    let counted = consumed(&mut api, &limit).await;
    let delivered = mailpit.count().await;
    // A held message keeps what it reserved, because it may have been sent.
    let range = delivered..=delivered + held as u64;
    assert!(range.contains(&counted), "{counted} is not in {range:?}");
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_cannot_be_used_is_refused() {
    let (postgres, mysql) = tokio::join!(Server::postgres(), Server::mysql());
    let limited = "CREATE ROLE limited LOGIN PASSWORD 'canary-database'";
    postgres.sql(limited).await;
    postgres.sql("CREATE DATABASE theirs").await;
    let limited =
        "CREATE USER limited IDENTIFIED BY 'canary-database'; GRANT SELECT ON mail.* TO limited";
    mysql.sql(limited).await;
    let mut installation = Installation::new("unusable-targets");
    let gateway = installation.start().await;
    let mut api = administrator(&mut installation, &gateway).await;
    let change = |server: &Server, changes: Value| {
        let mut target = server.target();
        let fields = target.as_object_mut().unwrap();
        fields.extend(changes.as_object().unwrap().clone());
        target
    };
    let theirs = json!({ "username": "limited", "database": "theirs" });
    for (what, step, target) in [
        (
            "password",
            "connection",
            change(&postgres, json!({ "password": "wrong" })),
        ),
        (
            "password",
            "connection",
            change(&mysql, json!({ "password": "wrong" })),
        ),
        ("permission", "permissions", change(&postgres, theirs)),
        (
            "permission",
            "permissions",
            change(&mysql, json!({ "username": "limited" })),
        ),
        (
            "no TLS",
            "connection",
            change(&postgres, json!({ "tls": true })),
        ),
        // MySQL has a certificate of its own, which nobody vouches for.
        ("TLS", "connection", change(&mysql, json!({ "tls": true }))),
        (
            "not allowed",
            "connection",
            change(
                &postgres,
                json!({ "tls": true,
            "allow_internal_destination": false }),
            ),
        ),
        (
            "no server",
            "connection",
            change(&postgres, json!({ "port": 1 })),
        ),
    ] {
        let body = json!({ "target": target });
        let checked = api.post("/api/v1/storage/check", body.clone(), 200).await;
        let steps = checked["steps"].as_array().unwrap().iter();
        let failed = steps.clone().find(|one| one["status"] == "failed");
        let failed = failed.unwrap_or_else(|| panic!("{what} passed: {checked}"));
        println!("{} {what}: {}", body["target"]["engine"], failed["detail"]);
        assert_eq!(failed["name"], step, "{what}: {checked}");
        api.post("/api/v1/storage/moves", body, 422).await;
    }
    let found = storage(&mut api).await;
    assert_eq!(found["moves"], json!([]));
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}

/// An authority that nobody knows, and a certificate of it for `localhost` with its key.
fn authority() -> [String; 3] {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let name = rcgen::DnType::CommonName;
    params
        .distinguished_name
        .push(name, "Authority of the test");
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    let server = server.signed_by(&key, &issuer).unwrap();
    [issuer.pem(), server.pem(), key.serialize_pem()]
}

/// Verified by name and authority, as a target that somebody enters and as the configured URL.
#[tokio::test(flavor = "multi_thread")]
async fn the_data_moves_over_verified_tls() {
    let [ca, certificate, key] = authority();
    let ((postgres, mysql), mailpit) = tokio::join!(
        async {
            tokio::join!(
                Server::postgres_with(&certificate, &key),
                Server::mysql_with(&certificate, &key)
            )
        },
        Mailpit::start()
    );
    let mut installation = Installation::new("verified-tls");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let verified = |server: &Server, host: &str, ca: Option<&String>| {
        let mut target = server.target();
        target["host"] = json!(host);
        target["tls"] = json!(true);
        target["certificate_authorities"] = json!(ca);
        target
    };
    let load = Load::start(&gateway, &installation, &login, "tls");
    for server in [&postgres, &mysql] {
        // Without the authority, and for a name that is not in the certificate.
        for wrong in [
            verified(server, "localhost", None),
            verified(server, "127.0.0.1", Some(&ca)),
        ] {
            let body = json!({ "target": wrong });
            let checked = api.post("/api/v1/storage/check", body, 200).await;
            assert_eq!(checked["ok"], false, "{checked}");
            let detail = checked["steps"][0]["detail"].as_str().unwrap();
            assert!(detail.contains("TLS"), "{detail}");
        }
        load.some_more().await;
        let id = begin(&mut api, verified(server, "localhost", Some(&ca))).await;
        switch(&mut api, &id).await;
    }
    load.some_more().await;
    let accepted = load.end().await.into_iter().map(|(token, _)| token);
    let accepted: Vec<_> = accepted.collect();
    complete(&mut api, &mailpit, &accepted).await;
    assert!(gateway.terminate().await.0.success());
    assert!(
        !installation
            .output()
            .contains("storage.server_not_verified")
    );

    let file = installation.directory.join("ca.pem");
    fs::write(&file, &ca).unwrap();
    let port = mysql.port;
    let url = |more: &str| {
        format!(
            "mysql://root:{DATABASE_PASSWORD}@localhost:{port}/mail?ssl-mode=VERIFY_IDENTITY{more}"
        )
    };
    installation.set("DATABASE_URL", url(""));
    let unknown = installation.refusal();
    assert!(
        unknown.contains("ssl-ca=") && unknown.contains("ssl-mode=REQUIRED"),
        "{unknown}"
    );
    installation.set("DATABASE_URL", url(&format!("&ssl-ca={}", file.display())));
    let gateway = installation.start().await;
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

/// A container has an address of its own, so it stands for a server on another machine.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_elsewhere_is_not_trusted_unasked() {
    let (postgres, mysql) = tokio::join!(Server::postgres(), Server::mysql());
    for (server, port, words, mode) in [
        (&postgres, 5432, "sslmode=require", "sslmode=disable"),
        (&mysql, 3306, "ssl-mode=REQUIRED", "ssl-mode=REQUIRED"),
    ] {
        let mut installation = Installation::new(&format!("elsewhere-{}", server.engine));
        let address = server.container.get_bridge_ip_address().await.unwrap();
        let url = server.url().replace("127.0.0.1", &address.to_string());
        let url = url.replace(&format!(":{}/", server.port), &format!(":{port}/"));
        installation.set("DATABASE_URL", &url);
        let refused = installation.refusal();
        assert!(refused.contains(words), "{refused}");
        assert!(!refused.contains(DATABASE_PASSWORD), "{refused}");
        installation.set("DATABASE_URL", format!("{url}?{mode}"));
        let gateway = installation.start().await;
        assert!(gateway.terminate().await.0.success());
        let output = installation.output();
        let noted = output
            .lines()
            .find(|line| line.contains("storage.server_not_verified"));
        assert!(noted.is_some_and(|line| line.contains("WARN")), "{noted:?}");
        installation.assert_no_secret_was_logged();
    }
}

async fn administrator(installation: &mut Installation, gateway: &Gateway) -> Api {
    let code = succeeded(&installation.run("setup-code"));
    let code = code.trim().to_owned();
    installation.secrets.push(code.clone());
    let mut api = Api::new(gateway, None);
    let admin =
        json!({ "code": code, "email": ADMIN, "display_name": "Ann", "password": PASSWORD });
    api.post("/api/v1/setup/admin", admin, 201).await;
    api
}

#[tokio::test]
async fn a_start_with_an_unclear_database_is_refused() {
    let mut installation = Installation::new("unclear");
    installation.start().await.terminate().await;
    let file = installation.directory.join("data/mailculvert.db");
    let aside = installation.directory.join("aside.db");
    fs::rename(&file, &aside).unwrap();
    // The keys of an installation, and a database that holds none.
    let unclear = installation.refusal();
    assert!(unclear.contains("not clear which database"), "{unclear}");
    assert!(unclear.contains("restore a backup"), "{unclear}");
    let again = installation.refusal();
    assert_eq!(unclear, again, "the refusal must not found an installation");
    fs::remove_file(&file).unwrap();
    fs::rename(&aside, &file).unwrap();
    installation.start().await.terminate().await;
    // Going the other way: nothing to undo.
    let nothing = refused(&installation.run("storage undo"));
    assert!(nothing.contains("nothing to undo"), "{nothing}");
    installation.set("BACKUP_DIR", "somewhere");
    assert!(installation.refusal().contains("backup_dir"));
}

fn passphrase(directory: &Path) -> String {
    let file = directory.join("passphrase");
    fs::write(&file, "canary passphrase for keys\n").unwrap();
    file.display().to_string()
}

/// From an installation with paused mail to a clean host, with the commands of `docs/backup.md`.
async fn restored_into(name: &str, server: Option<Server>) {
    let mailpit = Mailpit::start().await;
    let mut old = Installation::new(&format!("{name}-old"));
    let gateway = old.start().await;
    let (mut api, login) = set_up(&mut old, &gateway, &mailpit).await;
    let limit = limit(&mut api).await;
    let send = async |address: SocketAddr, tokens: &[&str]| {
        let mut smtp = Smtp::start_tls(address, &old.certificate()).await.unwrap();
        smtp.try_sign_in(&login).await.unwrap();
        for token in tokens {
            let reply = smtp.send(&message(token)).await.unwrap();
            assert!(reply.starts_with("250"), "{reply}");
        }
    };
    send(gateway.smtp, &["sent-1", "sent-2"]).await;
    let sent = eventually("two deliveries", async || {
        let sent = api.list("/api/v1/messages?state=provider_accepted").await;
        let is_over = sent.iter().all(|one| one["finished_at"].is_string());
        (sent.len() == 2 && is_over).then_some(sent)
    })
    .await;
    let projects = api.get("/api/v1/projects").await;
    let place = json!({ "project_id": projects["items"][0]["id"], "environment": "development" });
    let mut pause = place.clone();
    pause["reason"] = json!("test");
    api.post("/api/v1/queue/pause", pause, 200).await;
    send(gateway.smtp, &["waits-1", "waits-2", "waits-3"]).await;

    let phrase = passphrase(&old.directory);
    let export = old.directory.join("keys.export").display().to_string();
    succeeded(&old.run(&format!("keys export {export} --passphrase-file {phrase}")));
    let made = succeeded(&old.run("backup create"));
    let backup = made.split_whitespace().next().unwrap().to_owned();
    let verified = succeeded(&old.run(&format!("backup verify {backup}")));
    assert!(verified.contains("Messages: 5"), "{verified}");
    let accounts = api.get("/api/v1/accounts").await;
    // The old host is lost.
    gateway.kill().await;

    let mut new = Installation::new(&format!("{name}-new"));
    if let Some(server) = &server {
        let url = new.directory.join("url");
        fs::write(&url, server.url()).unwrap();
        new.set("DATABASE_URL_FILE", &url);
    }
    let no_keys = refused(&new.run(&format!("restore {backup}")));
    assert!(no_keys.contains("keys import"), "{no_keys}");
    succeeded(&new.run(&format!("keys import {export} --passphrase-file {phrase}")));
    let shown = succeeded(&new.run(&format!("restore {backup}")));
    println!("{shown}");
    assert!(shown.contains("3 messages were not finished"), "{shown}");
    let twice = refused(&new.run(&format!("restore {backup}")));
    assert!(twice.contains("not restored"), "{twice}");

    let gateway = new.start().await;
    // Everybody signs in again.
    let mut api = Api::new(&gateway, api.session);
    let (status, _) = api.call(Method::GET, "/api/v1/accounts", Value::Null).await;
    assert_eq!(status, 401);
    api.session = None;
    let who = json!({ "email": ADMIN, "password": PASSWORD });
    api.post("/api/v1/session", who, 200).await;
    assert_eq!(api.get("/api/v1/accounts").await, accounts);
    let still = api.list("/api/v1/messages?state=provider_accepted").await;
    assert_eq!(still, sent);
    assert_eq!(consumed(&mut api, &limit).await, 2);
    let found = api.get("/api/v1/restoration").await;
    assert_eq!((&found["paused"], &found["held"]), (&json!(3), &json!(0)));
    // Not even without the pause of the operator.
    api.post("/api/v1/queue/resume", place, 204).await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(mailpit.count().await, 2);

    let release = json!({ "decision": "release", "reason": "checked" });
    let (status, body) = api
        .call(Method::POST, "/api/v1/restoration/decide", release.clone())
        .await;
    assert_eq!(status, 422, "somebody must accept the risk: {body}");
    let mut release = release;
    release["acknowledge_duplicate_risk"] = json!(true);
    let decided = api.post("/api/v1/restoration/decide", release, 200).await;
    assert_eq!(decided["messages"], 3);
    // The credential still opens the gateway, and the bodies are whole.
    let certificate = new.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.try_sign_in(&login).await.unwrap();
    assert!(smtp.send(&message("new")).await.unwrap().starts_with("250"));
    let tokens = ["sent-1", "sent-2", "waits-1", "waits-2", "waits-3", "new"].map(str::to_owned);
    complete(&mut api, &mailpit, &tokens).await;
    let arrived = mailpit.messages().await;
    let raw = mailpit.raw(&arrived["waits-2"][0]).await;
    assert!(raw.ends_with(message("waits-2").as_bytes()));
    let marked = json!({ "reason": "unknown use" });
    let marked = api.post("/api/v1/restoration/quotas", marked, 200).await;
    assert_eq!(marked["limits"], 1);
    let exhausted = api.get(&format!("/api/v1/limits/{limit}")).await;
    assert_eq!(exhausted["remaining"], 0, "{exhausted}");
    assert!(gateway.terminate().await.0.success());
    old.assert_no_secret_was_logged();
    new.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_is_restored_on_a_clean_host() {
    restored_into("restore-sqlite", None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_is_restored_into_postgres() {
    restored_into("restore-postgres", Some(Server::postgres().await)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_is_restored_into_mysql() {
    restored_into("restore-mysql", Some(Server::mysql().await)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_master_key_is_replaced_while_the_gateway_runs() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("rotation");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let load = Load::start(&gateway, &installation, &login, "rotation");
    load.some_more().await;
    assert!(succeeded(&installation.run("keys add")).contains("version 2"));
    // Only when the gateway has read the new file, so that it can open what others seal.
    eventually("the gateway to know the key", async || {
        let activated = installation.run("keys activate 2");
        activated.status.success().then_some(())
    })
    .await;
    // The gateway notices on its own, and wraps everything again.
    let shown = eventually("the rotation", async || {
        let keys = api.get("/api/v1/keys").await;
        let old = &keys["versions"][0];
        (old["state"] == "available" && old["values"] == 0 && keys["counted_at"].is_string())
            .then_some(keys)
    })
    .await;
    assert_eq!(shown["remaining"], 0, "{shown}");
    let early = refused(&installation.run("keys retire 1"));
    assert!(early.contains("Restart every instance"), "{early}");
    load.some_more().await;
    let tokens = load.end().await.into_iter().map(|(token, _)| token);
    let tokens: Vec<_> = tokens.collect();
    assert!(gateway.terminate().await.0.success());
    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    succeeded(&installation.run("keys wrap"));
    let beside = refused(&installation.run("keys retire 1"));
    assert!(beside.contains("in the dashboard"), "{beside}");
    api.post("/api/v1/keys/1/retire", Value::Null, 204).await;
    let listed = succeeded(&installation.run("keys list"));
    assert!(listed.contains("retired"), "{listed}");
    complete(&mut api, &mailpit, &tokens).await;
    assert!(gateway.terminate().await.0.success());
    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    api.get("/api/v1/accounts").await;
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}
