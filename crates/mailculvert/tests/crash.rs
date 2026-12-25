//! What happens to accepted mail when the process ends at a bad moment.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic, clippy::print_stdout)]

mod support;

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use support::*;
use tokio::task::JoinSet;

const BATCH: usize = 200;
const CLIENTS: usize = 20;
/// Less than the minute for which an account rests after a failure of its own: a crash is not one.
const RECOVERY: Duration = Duration::from_secs(30);

/// Submits a batch over parallel sessions. Adds a token once its message got a 250.
fn submit(
    gateway: &Gateway,
    installation: &Installation,
    login: &Login,
    round: usize,
) -> (JoinSet<()>, Arc<Mutex<Vec<String>>>) {
    let accepted = Arc::new(Mutex::new(Vec::new()));
    let mut clients = JoinSet::new();
    for client in 0..CLIENTS {
        let (address, certificate) = (gateway.smtp, installation.certificate());
        let (login, accepted) = (login.clone(), Arc::clone(&accepted));
        clients.spawn(async move {
            let work = async {
                let mut smtp = Smtp::start_tls(address, &certificate).await?;
                smtp.sign_in(&login).await?;
                for n in 0..BATCH / CLIENTS {
                    let token = format!("{round}-{client}-{n}");
                    let reply = smtp.send(&message(&token)).await?;
                    if reply.starts_with("250") {
                        accepted.lock().unwrap().push(token);
                    }
                }
                std::io::Result::Ok(())
            };
            // The process may be killed at any time.
            let _ = work.await;
        });
    }
    (clients, accepted)
}

/// Waits until every message is final or held, and returns the tokens of the held ones.
async fn settled(api: &mut Api) -> HashSet<String> {
    eventually("the messages to settle", async || {
        // Twice, because a message may move on while this asks.
        for state in ["queued", "sending", "deferred", "queued", "sending"] {
            let page = api
                .get(&format!("/api/v1/messages?state={state}&limit=1"))
                .await;
            if !page["items"].as_array().unwrap().is_empty() {
                return None;
            }
        }
        Some(())
    })
    .await;
    let mut held = HashSet::new();
    for summary in api.list("/api/v1/messages?state=unknown&limit=200").await {
        let path = format!("/api/v1/messages/{}", summary["id"].as_str().unwrap());
        let id = api.get(&path).await["external_message_id"]
            .as_str()
            .unwrap()
            .to_owned();
        held.insert(
            id.trim_matches(['<', '>'])
                .strip_suffix("@example.com")
                .unwrap()
                .to_owned(),
        );
    }
    held
}

fn repeated(messages: &HashMap<String, Vec<String>>) -> Vec<&String> {
    let repeated = messages.iter().filter(|(_, ids)| ids.len() > 1);
    repeated.map(|(token, _)| token).collect()
}

/// Kills the process once per moment, and checks after every restart that nothing accepted is lost
/// and nothing was sent twice.
async fn kill_at(name: &str, moments: &[(usize, u64)]) {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new(name);
    let mut gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let mut all = Vec::new();
    for (round, (accepted_before, delivered_before)) in moments.iter().enumerate() {
        let delivered = mailpit.count().await;
        let (mut clients, accepted) = submit(&gateway, &installation, &login, round);
        eventually("the moment to kill", async || {
            let enough = accepted.lock().unwrap().len() >= *accepted_before;
            (enough && mailpit.count().await >= delivered + delivered_before).then_some(())
        })
        .await;
        gateway.kill().await;
        let arrived = mailpit.count().await - delivered;
        while clients.join_next().await.is_some() {}
        let accepted = std::mem::take(&mut *accepted.lock().unwrap());

        gateway = installation.start().await;
        api = Api::new(&gateway, api.session);
        let restarted = Instant::now();
        let held = settled(&mut api).await;
        let settled_in = restarted.elapsed();
        let messages = mailpit.messages().await;
        println!(
            "round {round}: killed after {} accepted and {arrived} delivered; settled {:?} after the restart; \
             {} held so far",
            accepted.len(),
            settled_in,
            held.len(),
        );
        assert!(settled_in < RECOVERY, "{settled_in:?}");
        all.extend(accepted);
        let is_lost = |token: &&String| !messages.contains_key(*token) && !held.contains(*token);
        let lost: Vec<_> = all.iter().filter(is_lost).collect();
        assert!(lost.is_empty(), "lost: {lost:?}");
        assert_eq!(repeated(&messages), Vec::<&String>::new(), "sent twice");
    }
    gateway.kill().await;
    installation.assert_no_secret_was_logged();
}

// Ten moments, in four tests that can run at the same time.

#[tokio::test(flavor = "multi_thread")]
async fn killed_early_while_accepting() {
    kill_at("killed-early", &[(1, 0), (20, 0), (60, 0)]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn killed_late_while_accepting() {
    kill_at("killed-late", &[(110, 0), (160, 0)]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn killed_while_accepting_and_delivering() {
    kill_at("killed-both", &[(0, 1), (0, 40)]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn killed_while_delivering() {
    kill_at(
        "killed-delivering",
        &[(BATCH, 80), (BATCH, 120), (BATCH, 170)],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_termination_during_delivery_is_orderly() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("terminated");
    let gateway = installation.start().await;
    let (api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let (mut clients, accepted) = submit(&gateway, &installation, &login, 0);
    eventually("deliveries", async || {
        (mailpit.count().await >= 30).then_some(())
    })
    .await;
    let (status, took) = gateway.terminate().await;
    let delivered = mailpit.count().await;
    println!("ended with {status} after {took:?}, {delivered} delivered");
    assert!(status.success(), "{status}");
    assert!(took < Duration::from_secs(40), "{took:?}");
    while clients.join_next().await.is_some() {}

    let gateway = installation.start().await;
    let mut api = Api::new(&gateway, api.session);
    let held = settled(&mut api).await;
    assert!(held.is_empty(), "an orderly end leaves no doubt: {held:?}");
    let messages = mailpit.messages().await;
    let accepted = accepted.lock().unwrap().clone();
    assert!(accepted.iter().all(|token| messages.contains_key(token)));
    assert_eq!(repeated(&messages), Vec::<&String>::new());
    assert!(gateway.terminate().await.0.success());
    installation.assert_no_secret_was_logged();
}
