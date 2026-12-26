//! The data moves to another database, is backed up and restored, and gets new keys, while the real program
//! runs.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout)]

mod support;

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};

use mailculvert_store::Db;
use reqwest::Method;
use serde_json::{Value, json};
use support::{world::*, *};
use tokio::{
    task::{LocalSet, spawn_local},
    time::sleep,
};

#[tokio::test(flavor = "multi_thread")]
async fn the_data_moves_through_all_databases_while_mail_flows() {
    let servers = tokio::join!(Server::postgres(), Server::mysql(), Mailpit::start());
    let servers = Rc::new(servers);
    let installation = Installation::new("moves");
    let file = installation.directory.join("data/mailculvert.db");
    let test = async {
        let test = move_through_all(Rc::clone(&servers), installation);
        let Err(failure) = spawn_local(test).await else {
            return;
        };
        // What the databases hold explains a failure that nobody can repeat.
        println!("SQLite:\n{}", state_of_file(file).await);
        for server in [&servers.0, &servers.1] {
            println!("{}:", server.engine);
            for sql in STATE {
                println!("{}", server.ask(sql).await);
            }
        }
        std::panic::resume_unwind(failure.into_panic());
    };
    LocalSet::new().run_until(test).await;
}

/// The role, the moves and the queue.
const STATE: [&str; 3] = [
    "SELECT role, gate, epoch FROM storage_role",
    "SELECT id, state, problem, confirmed_at, pause_started_at, switched_at FROM storage_moves",
    "SELECT state, reason, COUNT(*) AS n FROM jobs GROUP BY state, reason",
];

async fn state_of_file(file: PathBuf) -> String {
    let read = async {
        let db = Db::sqlite(&file).await.ok()?;
        let mut tx = db.begin().await.ok()?;
        let mut text = String::new();
        for (sql, columns) in STATE.iter().zip([
            &["role", "gate"][..],
            &["id", "state", "problem"],
            &["state", "reason"],
        ]) {
            for row in tx.rows(*sql, &[]).await.ok()? {
                for column in columns {
                    text += row.opt_text(column).ok()?.unwrap_or("-");
                    text.push(' ');
                }
                if columns.contains(&"reason") {
                    text += &row.int("n").ok()?.to_string();
                }
                text.push('\n');
            }
        }
        Some(text)
    };
    read.await.unwrap_or_else(|| "cannot be read".to_owned())
}

async fn move_through_all(servers: Rc<(Server, Server, Mailpit)>, mut installation: Installation) {
    let (postgres, mysql, mailpit) = &*servers;
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, mailpit).await;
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
    let gap = longest_gap(&accepted);
    println!("{} accepted, longest gap {gap:?}", accepted.len());
    let tokens: Vec<_> = accepted.into_iter().map(|(token, _)| token).collect();
    let held = complete(&mut api, mailpit, &tokens).await;
    assert_eq!(held, 0, "an orderly change leaves no doubt");
    // Each message was counted once, in whichever database it was.
    assert_eq!(consumed(&mut api, &limit).await, mailpit.count().await);

    let shown = succeeded(&installation.run("storage status"));
    assert!(shown.contains("as configured"), "{shown}");
    let path = format!("/api/v1/storage/moves/{last}/source");
    let asked = Instant::now();
    let (status, body) = api.call(Method::DELETE, &path, Value::Null).await;
    println!("the old data was deleted in {:?}", asked.elapsed());
    assert_eq!(status, 204, "{body}");
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn killed_while_the_data_moves_to_and_from_postgres() {
    killed_while_the_data_moves(Server::postgres().await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn killed_while_the_data_moves_to_and_from_mysql() {
    killed_while_the_data_moves(Server::mysql().await).await;
}

/// Kills the program in each phase of a move and starts it again, with the configuration of the beginning.
async fn killed_while_the_data_moves(server: Server) {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new(&format!("killed-moving-{}", server.engine));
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
            server.target()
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
