//! What breaks around the gateway: disks, database servers, connections, upgrades. After each fault every
//! accepted message arrives once or is held as unknown, and the gateway goes on by itself.
//!
//! These take long and need Docker, strace and user namespaces, so CI runs them at night:
//! `cargo nextest run -p mailculvert --test faults --run-ignored all`

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout)]

mod support;

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use reqwest::Method;
use serde_json::{Value, json};
use support::{world::*, *};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

async fn finish(
    mut gateway: Gateway,
    installation: &Installation,
    api: &mut Api,
    mailpit: &Mailpit,
    load: Load,
) {
    let alive = gateway.child.try_wait().unwrap().is_none();
    assert!(alive, "the gateway must survive");
    let accepted: Vec<_> = load
        .end()
        .await
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    let held = complete(api, mailpit, &accepted).await;
    println!("{} accepted, {held} held as unknown", accepted.len());
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}

// Disk --------------------------------------------------------------------------------------------------

/// Small file systems that only the gateway sees, because mounting needs a namespace.
/// They have room for more than a fast machine submits: bodies stay after the delivery, backups hold them too, and the
/// WAL of the database grows while a backup reads.
struct Disks {
    holder: Child,
    data: PathBuf,
}

impl Disks {
    fn mount(installation: &mut Installation) -> Self {
        let data = installation.directory.join("data");
        fs::create_dir(&data).unwrap();
        let script = r#"
            small() { mkdir -p "$1" && mount -t tmpfs -o "size=$2,mode=700" tmpfs "$1"; }
            small "$0" 256m && small "$0/spool" 64m && small "$0/logs" 4m && small "$0/backups" 64m &&
            touch "$0/mounted" && exec sleep infinity"#;
        let holder = Command::new("unshare")
            .args(["-rm", "sh", "-c", script])
            .arg(&data)
            .spawn()
            .unwrap();
        let pid = holder.id().to_string();
        let words = ["nsenter", "-t", &pid, "-U", "-m", "--preserve-credentials"];
        installation.through = words.map(Into::into).into();
        let root = format!("/proc/{pid}/root");
        let directory = installation.directory.strip_prefix("/").unwrap();
        installation.seen = Path::new(&root).join(directory);
        while !installation.seen.join("data/mounted").exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { holder, data }
    }

    fn run(&self, script: &str, place: &str) {
        let pid = self.holder.id().to_string();
        let done = Command::new("nsenter")
            .args([
                "-t",
                &pid,
                "-U",
                "-m",
                "--preserve-credentials",
                "sh",
                "-c",
                script,
            ])
            .arg(self.data.join(place))
            .stderr(Stdio::null())
            .status();
        done.unwrap();
    }

    fn fill(&self, place: &str) {
        let script =
            "dd if=/dev/zero bs=64k >> \"$0/ballast\"; dd if=/dev/zero bs=512 >> \"$0/ballast\"";
        self.run(script, place);
    }

    fn free(&self, place: &str) {
        self.run("rm \"$0/ballast\"", place);
    }
}

impl Drop for Disks {
    fn drop(&mut self) {
        let _ = self.holder.kill();
        let _ = self.holder.wait();
    }
}

/// Waits until nothing is accepted any more.
async fn stands_still(load: &Load) {
    eventually("a full disk to refuse mail", async || {
        let before = load.accepted.lock().unwrap().len();
        sleep(Duration::from_secs(3)).await;
        (load.accepted.lock().unwrap().len() == before).then_some(())
    })
    .await;
}

async fn backup(api: &mut Api) -> Value {
    let id = api.post("/api/v1/backups", Value::Null, 202).await["id"].clone();
    eventually("the backup to end", async || {
        let found = api.get("/api/v1/backups").await;
        let mut all = found["backups"].as_array().unwrap().iter();
        let this = all.find(|one| one["id"] == id)?;
        (this["state"] != "running").then(|| this.clone())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn every_disk_fills_up_and_is_free_again() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("full-disks");
    let disks = Disks::mount(&mut installation);
    // The reserve would refuse mail long before the disk is full.
    installation.set("DISK_RESERVE_MB", "0");
    installation.set("LOG_LEVEL", "info");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    // Every body is a file.
    let load = Load::of_size(&gateway, &installation, &login, "disk", 40_000);
    load.some_more().await;

    println!("spool");
    disks.fill("spool");
    stands_still(&load).await;
    disks.free("spool");
    load.some_more().await;

    println!("logs");
    disks.fill("logs");
    load.some_more().await;
    disks.free("logs");

    println!("backups");
    disks.fill("backups");
    let failed = backup(&mut api).await;
    assert_eq!(failed["state"], "failed", "{failed}");
    load.some_more().await;
    disks.free("backups");
    let done = backup(&mut api).await;
    assert_eq!(done["state"], "done", "{done}");

    println!("database");
    disks.fill("");
    stands_still(&load).await;
    disks.free("");
    load.some_more().await;
    finish(gateway, &installation, &mut api, &mailpit, load).await;
}

/// strace shows that a body and its message are on the disk before the client hears 250. What a loss of power
/// takes is only what was not synced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn mail_is_on_the_disk_before_it_is_confirmed() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("synced");
    let trace = installation.directory.join("trace");
    let calls =
        "trace=write,writev,pwrite64,sendto,sendmsg,fsync,fdatasync,rename,renameat,renameat2";
    let words = ["strace", "-D", "-f", "-yy", "-s", "0", "-e", calls, "-o"];
    installation.through = words.map(Into::into).into();
    installation.through.push(trace.clone().into());
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let projects = api.get("/api/v1/projects").await;
    let pause = json!({ "project_id": projects["items"][0]["id"], "environment": "development",
        "reason": "test" });
    api.post("/api/v1/queue/pause", pause, 200).await;
    let mut smtp = Smtp::start_tls(gateway.smtp, &installation.certificate())
        .await
        .unwrap();
    smtp.try_sign_in(&login).await.unwrap();
    sleep(Duration::from_secs(1)).await;
    let before = fs::read_to_string(&trace).unwrap().len();
    let text = message("synced") + &"filler\r\n".repeat(8000);
    assert!(smtp.send(&text).await.unwrap().starts_with("250"));
    sleep(Duration::from_secs(1)).await;
    let text = fs::read_to_string(&trace).unwrap();
    let smtp = gateway.smtp.port();
    gateway.kill().await;

    // (call, begin, end), because calls of several threads overlap.
    let mut calls: Vec<(String, usize, usize)> = Vec::new();
    for (at, line) in text[before..].lines().enumerate() {
        let (pid, call) = line.split_once(' ').unwrap();
        let call = call.trim_start();
        if call.starts_with("<... ") {
            let mut open = calls.iter_mut().rev();
            if let Some(open) =
                open.find(|(known, _, end)| *end == usize::MAX && known.starts_with(pid))
            {
                open.2 = at;
            }
        } else {
            let end = if call.contains("<unfinished") {
                usize::MAX
            } else {
                at
            };
            calls.push((format!("{pid} {call}"), at, end));
        }
    }
    let after = |from: usize, what: &str, is: &dyn Fn(&str) -> bool| {
        let found = calls
            .iter()
            .find(|(call, begin, _)| *begin >= from && is(call));
        found.unwrap_or_else(|| panic!("no {what} after line {from}"))
    };
    let syncs = |call: &str, path: &str| call.contains("sync(") && call.contains(path);
    let written = after(0, "body", &|c| {
        c.contains(" write(") && c.contains("/spool/tmp/")
    });
    let synced = after(written.1, "sync of the body", &|c| syncs(c, "/spool/tmp/"));
    let named = after(synced.2, "rename", &|c| {
        c.contains(" rename") && c.contains("/spool/")
    });
    let entered = after(named.2, "sync of the directory", &|c| syncs(c, "/spool/"));
    let row = after(entered.2, "row", &|c| {
        c.contains("write") && c.contains("mailculvert.db-wal")
    });
    let durable = after(row.1, "sync of the row", &|c| {
        syncs(c, "mailculvert.db-wal")
    });
    let client = format!(":{smtp}->");
    let reply = calls
        .iter()
        .rev()
        .find(|(call, ..)| {
            call.contains("send") && call.contains(&client)
                || call.contains("write") && call.contains(&client)
        })
        .unwrap();
    println!("{written:?}\n{synced:?}\n{named:?}\n{entered:?}\n{row:?}\n{durable:?}\n{reply:?}");
    assert!(durable.2 < reply.1, "confirmed before it was durable");
}

// Database servers --------------------------------------------------------------------------------------

/// Between the gateway and its database. The server can move to another port behind it.
struct Proxy {
    port: u16,
    server: Arc<Mutex<SocketAddr>>,
    /// Every so many commits, the answer to one is lost. 0 is never.
    cut_every: Arc<AtomicUsize>,
    cuts: Arc<AtomicUsize>,
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

impl Proxy {
    async fn to(port: u16) -> Self {
        let listener = TcpListener::bind(local(0)).await.unwrap();
        let this = Self {
            port: listener.local_addr().unwrap().port(),
            server: Arc::new(Mutex::new(local(port))),
            cut_every: Arc::default(),
            cuts: Arc::default(),
        };
        let (server, every, cuts) = (
            this.server.clone(),
            this.cut_every.clone(),
            this.cuts.clone(),
        );
        let commits = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let (client, _) = listener.accept().await.unwrap();
                let address = *server.lock().unwrap();
                let (every, commits, cuts) = (every.clone(), commits.clone(), cuts.clone());
                tokio::spawn(async move {
                    if let Ok(server) = TcpStream::connect(address).await {
                        let _ = forward(client, server, &every, &commits, &cuts).await;
                    }
                });
            }
        });
        this
    }
}

async fn forward(
    mut client: TcpStream,
    mut server: TcpStream,
    every: &AtomicUsize,
    commits: &AtomicUsize,
    cuts: &AtomicUsize,
) -> std::io::Result<()> {
    let (mut asked, mut answered) = (vec![0; 64 * 1024], vec![0; 64 * 1024]);
    loop {
        tokio::select! {
            read = client.read(&mut asked) => {
                let sent = &asked[..read?];
                if sent.is_empty() {
                    return Ok(());
                }
                server.write_all(sent).await?;
                let is_commit = sent.windows(6).any(|word| word == b"COMMIT")
                    && !sent.windows(9).any(|word| word == b"COMMITTED");
                let every = every.load(Ordering::Relaxed);
                if is_commit && every > 0 && commits.fetch_add(1, Ordering::Relaxed).is_multiple_of(every) {
                    // The server has done it, and nobody hears about that.
                    let _ = timeout(Duration::from_secs(5), server.read(&mut answered)).await;
                    cuts.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
            }
            read = server.read(&mut answered) => {
                let sent = &answered[..read?];
                if sent.is_empty() {
                    return Ok(());
                }
                client.write_all(sent).await?;
            }
        }
    }
}

/// Without TLS, so that the proxy can read along.
async fn behind_a_proxy(name: &str, server: &Server) -> (Proxy, Installation) {
    let proxy = Proxy::to(server.port).await;
    let mut url = server
        .url()
        .replace(&format!(":{}/", server.port), &format!(":{}/", proxy.port));
    if server.engine == "mysql" {
        // The usual sign-in of MySQL needs TLS.
        let user = "CREATE USER plain IDENTIFIED WITH mysql_native_password BY 'canary-database';
                    GRANT ALL ON mail.* TO plain";
        server.sql(user).await;
        url = url.replace("root:", "plain:") + "?ssl-mode=DISABLED";
    }
    let mut installation = Installation::new(&format!("{name}-{}", server.engine));
    installation.set("DATABASE_URL", url);
    (proxy, installation)
}

async fn answers_to_commits_are_lost(server: Server) {
    let mailpit = Mailpit::start().await;
    let (proxy, mut installation) = behind_a_proxy("cut", &server).await;
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let load = Load::start(&gateway, &installation, &login, "cut");
    load.some_more().await;
    proxy.cut_every.store(20, Ordering::Relaxed);
    eventually("many cuts", async || {
        (proxy.cuts.load(Ordering::Relaxed) >= 40).then_some(())
    })
    .await;
    proxy.cut_every.store(0, Ordering::Relaxed);
    load.some_more().await;
    println!(
        "{} commits without an answer",
        proxy.cuts.load(Ordering::Relaxed)
    );
    finish(gateway, &installation, &mut api, &mailpit, load).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn answers_to_commits_of_postgres_are_lost() {
    answers_to_commits_are_lost(Server::postgres().await).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn answers_to_commits_of_mysql_are_lost() {
    answers_to_commits_are_lost(Server::mysql_with_plain_sign_in().await).await;
}

async fn the_server_is_killed(server: Server) {
    let mailpit = Mailpit::start().await;
    let (proxy, mut installation) = behind_a_proxy("server-killed", &server).await;
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let load = Load::start(&gateway, &installation, &login, "server");
    let docker = |words: &[&str]| {
        let mut docker = Command::new("docker");
        let docker = docker.args(words).arg(server.container.id());
        assert!(docker.stdout(Stdio::null()).status().unwrap().success());
    };
    for _ in 0..3 {
        load.some_more().await;
        docker(&["kill", "-s", "KILL"]);
        sleep(Duration::from_secs(3)).await;
        docker(&["start"]);
        let inside = if server.engine == "postgres" {
            5432
        } else {
            3306
        };
        let port = server.container.get_host_port_ipv4(inside).await.unwrap();
        *proxy.server.lock().unwrap() = local(port);
    }
    load.some_more().await;
    finish(gateway, &installation, &mut api, &mailpit, load).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn postgres_is_killed_under_load() {
    the_server_is_killed(Server::postgres().await).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn mysql_is_killed_under_load() {
    the_server_is_killed(Server::mysql_with_plain_sign_in().await).await;
}

// Moves and upgrades ------------------------------------------------------------------------------------

/// The new database fails right after the old one has handed over, and `storage undo` takes that back.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn a_switch_to_a_database_that_fails_is_taken_back() {
    let (postgres, mailpit) = tokio::join!(Server::postgres(), Mailpit::start());
    let mut installation = Installation::new("undone");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let load = Load::start(&gateway, &installation, &login, "before");
    load.some_more().await;
    let id = begin(&mut api, postgres.target()).await;
    state_is(&mut api, &id, &["ready"]).await;
    let refuse = "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS
        'BEGIN RAISE EXCEPTION ''not now''; END'";
    postgres.sql(refuse).await;
    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON storage_role FOR EACH ROW
        WHEN (NEW.role = 'active') EXECUTE FUNCTION refuse()";
    postgres.sql(refuse).await;
    let path = format!("/api/v1/storage/moves/{id}/switch");
    api.post(&path, Value::Null, 202).await;
    eventually("the switch", async || {
        installation
            .output()
            .contains("storage.switched")
            .then_some(())
    })
    .await;
    gateway.kill().await;
    let mut accepted: Vec<_> = load
        .end()
        .await
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    println!("{}", installation.refusal());

    println!("{}", succeeded(&installation.run("storage undo")));
    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    let found = storage(&mut api).await;
    assert_eq!(found["moves"][0]["state"], "undone", "{found}");
    assert!(
        found["active"].as_str().unwrap().contains("SQLite"),
        "{found}"
    );
    let again = refused(&installation.run("storage undo"));
    assert!(again.contains("nothing to undo"), "{again}");
    let load = Load::start(&gateway, &installation, &login, "after");
    load.some_more().await;
    accepted.extend(load.end().await.into_iter().map(|(token, _)| token));
    complete(&mut api, &mailpit, &accepted).await;
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}

/// This program with one more migration, built from a copy of the source.
fn next_version() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let program = Path::new(env!("CARGO_BIN_EXE_mailculvert"));
    let target = program.parent().unwrap().parent().unwrap();
    let copy = target.join("next-version");
    let _ = fs::remove_dir_all(&copy);
    fs::create_dir_all(copy.join("web")).unwrap();
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "crates",
        "migrations",
        "docs",
        "web/dist",
    ] {
        let done = Command::new("cp")
            .arg("-r")
            .args([root.join(name), copy.join(name)])
            .status();
        assert!(done.unwrap().success(), "{name}");
    }
    let change = |name: &str, from: &str, to: &str| {
        let text = fs::read_to_string(copy.join(name)).unwrap();
        assert!(text.contains(from), "{name}");
        fs::write(copy.join(name), text.replacen(from, to, 1)).unwrap();
    };
    let last = "source: include_str!(\"../../../migrations/critical/0001_core.sql\"),\n}";
    let next = format!(
        "{last}, Migration {{ version: 2, source: \"CREATE TABLE newer (x BIGINT NOT NULL) {{TABLE}};
         ALTER TABLE accounts ADD COLUMN newer BIGINT NOT NULL DEFAULT 7;\" }}"
    );
    change("crates/mailculvert-store/src/migrate.rs", last, &next);
    // Another name, because both programs end up in the same directory.
    let bin = "[[bin]]\nname = \"mailculvert-next\"\npath = \"src/main.rs\"\n\n[dev-dependencies]";
    change("crates/mailculvert/Cargo.toml", "[dev-dependencies]", bin);
    let built = Command::new(env!("CARGO"))
        .args([
            "build",
            "--offline",
            "-p",
            "mailculvert",
            "--bin",
            "mailculvert-next",
        ])
        .current_dir(&copy)
        .env("CARGO_TARGET_DIR", target)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    program.with_file_name("mailculvert-next")
}

/// One test, because the newer version is built only once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs at night"]
async fn a_newer_version_changes_the_schema() {
    let next = next_version();
    sqlite_is_backed_up_first(&next).await;
    mysql_needs_a_word_and_survives_an_interruption(&next).await;
}

async fn sqlite_is_backed_up_first(next: &Path) {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("upgraded-sqlite");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let load = Load::start(&gateway, &installation, &login, "old");
    load.some_more().await;
    let mut accepted: Vec<_> = load
        .end()
        .await
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    let accounts = api.get("/api/v1/accounts").await["items"][0]["id"].clone();
    gateway.terminate().await;

    let old = std::mem::replace(&mut installation.program, next.to_owned());
    // Without a backup nothing changes.
    let backups = installation.directory.join("data/backups");
    let _ = fs::remove_dir_all(&backups);
    fs::write(&backups, "in the way").unwrap();
    let refused = installation.refusal();
    assert!(refused.contains("backup"), "{refused}");
    fs::remove_file(&backups).unwrap();

    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    assert_eq!(
        api.get("/api/v1/accounts").await["items"][0]["id"],
        accounts
    );
    let found = api.get("/api/v1/backups").await;
    let mut made = found["backups"].as_array().unwrap().iter();
    let made = made.find(|one| one["cause"] == "upgrade").unwrap();
    assert_eq!(made["state"], "done", "{made}");
    let file = backups.join(made["file"].as_str().unwrap());
    let verified = installation.run(&format!("backup verify {}", file.display()));
    println!("{}", succeeded(&verified));
    let load = Load::start(&gateway, &installation, &login, "new");
    load.some_more().await;
    accepted.extend(load.end().await.into_iter().map(|(token, _)| token));
    complete(&mut api, &mailpit, &accepted).await;
    gateway.terminate().await;
    installation.program = old;
    let refused = installation.refusal();
    assert!(refused.contains("knows only 1"), "{refused}");
}

/// The way out is that of `docs/storage.md`, step by step.
async fn mysql_needs_a_word_and_survives_an_interruption(next: &Path) {
    const SIGN_IN: &str = "-uroot -pcanary-database";
    let (mysql, mailpit) = tokio::join!(Server::mysql(), Mailpit::start());
    let mut installation = Installation::new("upgraded-mysql");
    installation.set("DATABASE_URL", mysql.url());
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let projects = api.get("/api/v1/projects").await;
    let mut place =
        json!({ "project_id": projects["items"][0]["id"], "environment": "development" });
    let resume = place.clone();
    place["reason"] = json!("test");
    api.post("/api/v1/queue/pause", place, 200).await;
    let load = Load::start(&gateway, &installation, &login, "waits");
    load.some_more().await;
    let accepted: Vec<_> = load
        .end()
        .await
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    gateway.terminate().await;

    installation.program = next.to_owned();
    let refused = installation.refusal();
    assert!(refused.contains("accept_migration = 2"), "{refused}");
    let dump = format!("mysqldump {SIGN_IN} --single-transaction --hex-blob mail > /dump.sql");
    mysql.exec(vec!["sh", "-c", &dump]).await;
    installation.set("ACCEPT_MIGRATION", "2");
    // The second statement of the migration waits for this lock, and is killed there.
    let interrupt = async {
        sleep(Duration::from_secs(2)).await;
        let mut started = installation.launch();
        sleep(Duration::from_secs(8)).await;
        started.kill().unwrap();
        started.wait().unwrap();
    };
    let lock = "LOCK TABLES mail.accounts READ; SELECT SLEEP(14)";
    tokio::join!(mysql.sql(lock), interrupt);
    let refused = installation.refusal();
    println!("{refused}");
    assert!(
        refused.contains("interrupted") && refused.contains("docs/storage.md"),
        "{refused}"
    );

    mysql
        .sql("DROP DATABASE mail; CREATE DATABASE mail CHARACTER SET utf8mb4")
        .await;
    let load = format!("mysql {SIGN_IN} mail < /dump.sql");
    mysql.exec(vec!["sh", "-c", &load]).await;
    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    assert_eq!(mailpit.count().await, 0);
    let (status, body) = api.call(Method::POST, "/api/v1/queue/resume", resume).await;
    assert_eq!(status, 204, "{body}");
    let held = complete(&mut api, &mailpit, &accepted).await;
    assert_eq!((held, mailpit.count().await as usize), (0, accepted.len()));
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}
