//! Database servers, mail that keeps coming in, and moves of the data.

use std::{
    collections::HashSet,
    process::Output,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use reqwest::Method;
use serde_json::{Value, json};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ExecCommand, IntoContainerPort, WaitFor},
    runners::AsyncRunner,
};
use tokio::{task::JoinSet, time::sleep};

use super::*;

pub const DATABASE_PASSWORD: &str = "canary-database";

pub struct Server {
    pub container: ContainerAsync<GenericImage>,
    pub engine: &'static str,
    pub port: u16,
}

impl Server {
    pub async fn postgres() -> Self {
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

    pub async fn mysql() -> Self {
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

    pub async fn postgres_with(certificate: &str, key: &str) -> Self {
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

    /// For clients without TLS, which cannot use the sign-in that MySQL prefers.
    pub async fn mysql_with_plain_sign_in() -> Self {
        let ready = "port: 3306  MySQL Community Server";
        let container = GenericImage::new("mysql", "8.4")
            .with_exposed_port(3306.tcp())
            .with_wait_for(WaitFor::message_on_stderr(ready))
            .with_env_var("MYSQL_ROOT_PASSWORD", DATABASE_PASSWORD)
            .with_env_var("MYSQL_DATABASE", "mail")
            .with_cmd(["--mysql-native-password=ON"])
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

    pub async fn mysql_with(certificate: &str, key: &str) -> Self {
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

    pub fn target(&self) -> Value {
        let (username, database) = match self.engine {
            "postgres" => ("postgres", "postgres"),
            _ => ("root", "mail"),
        };
        json!({ "kind": "server", "engine": self.engine, "host": "127.0.0.1", "port": self.port,
            "database": database, "username": username, "password": DATABASE_PASSWORD, "tls": false,
            "allow_internal_destination": true, "certificate_authorities": null })
    }

    pub fn url(&self) -> String {
        let target = self.target();
        let part = |name: &str| target[name].as_str().unwrap().to_owned();
        let (user, database) = (part("username"), part("database"));
        let engine = self.engine;
        format!(
            "{engine}://{user}:{DATABASE_PASSWORD}@127.0.0.1:{}/{database}",
            self.port
        )
    }

    fn client<'a>(&self, sql: &'a str) -> Vec<&'a str> {
        match self.engine {
            "postgres" => vec!["psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-c", sql],
            _ => vec!["mysql", "-uroot", "-pcanary-database", "mail", "-e", sql],
        }
    }

    pub async fn sql(&self, sql: &str) {
        self.exec(self.client(sql)).await;
    }

    /// What the server answers, or why it does not.
    pub async fn ask(&self, sql: &str) -> String {
        let command = ExecCommand::new(self.client(sql));
        let mut done = self.container.exec(command).await.unwrap();
        let mut text = done.stdout_to_vec().await.unwrap();
        text.extend(done.stderr_to_vec().await.unwrap());
        String::from_utf8_lossy(&text).into_owned()
    }

    pub async fn exec(&self, command: Vec<&str>) {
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
pub fn succeeded(output: &Output) -> String {
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[track_caller]
pub fn refused(output: &Output) -> String {
    assert!(!output.status.success());
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// Submits until it is told to stop, over connections that it opens again when they end.
pub struct Load {
    clients: JoinSet<()>,
    stop: Arc<AtomicBool>,
    pub accepted: Arc<Mutex<Vec<(String, Instant)>>>,
}

impl Load {
    pub fn start(
        gateway: &Gateway,
        installation: &Installation,
        login: &Login,
        name: &str,
    ) -> Self {
        Self::of_size(gateway, installation, login, name, 0)
    }

    /// Bodies above 32 KB are files.
    pub fn of_size(
        gateway: &Gateway,
        installation: &Installation,
        login: &Login,
        name: &str,
        more: usize,
    ) -> Self {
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
                            let text = message(&token) + &"filler\r\n".repeat(more / 8);
                            let reply = smtp.send(&text).await?;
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

    pub async fn some_more(&self) {
        let before = self.accepted.lock().unwrap().len();
        eventually("more mail to be accepted", async || {
            (self.accepted.lock().unwrap().len() >= before + 20).then_some(())
        })
        .await;
    }

    pub async fn end(mut self) -> Vec<(String, Instant)> {
        self.stop.store(true, Ordering::Relaxed);
        while let Some(done) = self.clients.join_next().await {
            done.unwrap();
        }
        std::mem::take(&mut *self.accepted.lock().unwrap())
    }
}

pub fn longest_gap(accepted: &[(String, Instant)]) -> Duration {
    let mut times: Vec<_> = accepted.iter().map(|(_, at)| *at).collect();
    times.sort();
    let gaps = times.windows(2).map(|pair| pair[1] - pair[0]);
    gaps.max().unwrap_or_default()
}

/// Like [`Api::get`], but waits while the gateway changes over.
pub async fn storage(api: &mut Api) -> Value {
    eventually("the storage page", async || {
        let asked = api.try_call(Method::GET, "/api/v1/storage", Value::Null);
        let (status, body) = asked.await.ok()?;
        (status == 200).then_some(body)
    })
    .await
}

pub async fn begin(api: &mut Api, target: Value) -> String {
    let body = json!({ "target": target });
    let checked = api.post("/api/v1/storage/check", body.clone(), 200).await;
    assert_eq!(checked["ok"], true, "{checked}");
    let begun = api.post("/api/v1/storage/moves", body, 202).await;
    begun["id"].as_str().unwrap().to_owned()
}

pub async fn state_is(api: &mut Api, id: &str, states: &[&str]) -> Value {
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

pub async fn switch(api: &mut Api, id: &str) -> Value {
    state_is(api, id, &["ready"]).await;
    let path = format!("/api/v1/storage/moves/{id}/switch");
    api.post(&path, Value::Null, 202).await;
    state_is(api, id, &["done"]).await
}

/// Waits until no job is open. A slow machine may take long for that, but not without anything arriving. All
/// states come from one query: asked for one after the other, a job that changes its state is overlooked.
pub async fn settle(api: &mut Api, mailpit: &Mailpit) {
    loop {
        let arrived = mailpit.count().await;
        let what = "the messages to settle, or one more to arrive";
        // Longer than the lease of a process that was killed.
        let settled = within(Duration::from_secs(90), what, async || {
            let queue = api.get("/api/v1/queue").await;
            let mut parts = queue["items"].as_array().unwrap().iter();
            let is_open = |part: &Value| {
                let state = part["state"].as_str().unwrap();
                ["scheduled", "queued", "leased", "deferred"].contains(&state)
            };
            if parts.any(is_open) {
                (mailpit.count().await > arrived).then_some(false)
            } else {
                Some(true)
            }
        });
        if settled.await {
            return;
        }
    }
}

/// Everything accepted has arrived once, or is held because nobody can know.
pub async fn complete(api: &mut Api, mailpit: &Mailpit, accepted: &[String]) -> usize {
    settle(api, mailpit).await;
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

pub async fn limit(api: &mut Api) -> String {
    let projects = api.get("/api/v1/projects").await;
    let owner = json!({ "kind": "project", "id": projects["items"][0]["id"] });
    let body = json!({ "owner": owner, "purpose": "cap", "unit": "messages", "cap": 1_000_000,
        "period": { "kind": "rolling_24_hours" } });
    let limit = api.post("/api/v1/limits", body, 201).await;
    limit["id"].as_str().unwrap().to_owned()
}

pub async fn consumed(api: &mut Api, limit: &str) -> u64 {
    let found = api.get(&format!("/api/v1/limits/{limit}")).await;
    assert_eq!(found["reserved"], 0, "{found}");
    found["consumed"].as_u64().unwrap()
}
