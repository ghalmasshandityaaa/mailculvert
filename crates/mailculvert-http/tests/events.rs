//! The event stream over a real connection.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::time::Duration;

use mailculvert_app::admin::Subject;
use mailculvert_domain::permission::{BuiltinRole, Resource, Scope};
use mailculvert_testkit::fixture;
use reqwest::{Method, Response};
use support::{Browser, Site, message_id, project, site, site_with, workspace};

struct Stream {
    response: Response,
    buffer: String,
}

impl Stream {
    async fn open(browser: &Browser) -> Self {
        let request = browser.request(Method::GET, "/api/v1/events");
        let response = request.send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["content-type"], "text/event-stream");
        let buffer = String::new();
        let mut stream = Self { response, buffer };
        // The first block has only the ID. After it, the subscription exists.
        assert_eq!(stream.block().await.unwrap().trim(), "id: live");
        stream
    }

    /// Up to the next empty line, or `None` at the end of the stream.
    async fn block(&mut self) -> Option<String> {
        loop {
            if let Some((block, rest)) = self.buffer.split_once("\n\n") {
                let block = block.to_owned();
                self.buffer = rest.to_owned();
                return Some(block);
            }
            let chunk = tokio::time::timeout(Duration::from_secs(10), self.response.chunk());
            let chunk = chunk.await.expect("nothing arrived").ok()??;
            self.buffer.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    }

    async fn event(&mut self) -> Option<String> {
        let block = self.block().await?;
        let name = block
            .lines()
            .find_map(|line| line.strip_prefix("event: "))?;
        let data = block.lines().find_map(|line| line.strip_prefix("data: "))?;
        Some(format!("{name} {data}"))
    }
}

/// Announces a change of message `n`, in tenant `n`.
fn change(site: &Site, n: u8) -> String {
    let resource = Resource::Message(message_id(n));
    let tenant = fixture::tenant(n);
    let scope = Scope::Resource { tenant, resource };
    let subject = Subject::Message(message_id(n));
    site.changes.publish(scope, subject);
    format!(r#"message.changed {{"id":"{}"}}"#, message_id(n))
}

#[tokio::test]
async fn a_stream_shows_only_the_callers_scopes() {
    let site = site().await;
    let one = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let two = site.user(2, BuiltinRole::Viewer, project(2), None).await;
    let (mut first, mut second) = (Stream::open(&one).await, Stream::open(&two).await);
    let foreign = change(&site, 2);
    let own = change(&site, 1);
    let account = fixture::account_id(1);
    site.changes
        .publish(workspace(1), Subject::Account(account));
    // Had the first stream shown the change in workspace 2, it would come first.
    assert_eq!(first.event().await, Some(own));
    let expected = format!(r#"account.changed {{"id":"{account}"}}"#);
    assert_eq!(first.event().await, Some(expected));
    assert_eq!(second.event().await, Some(foreign));
}

#[tokio::test]
async fn an_order_for_the_queue_reaches_those_who_see_that_part() {
    let site = site().await;
    for n in [1, 2] {
        site.furnish(n);
        site.equip(n).await;
    }
    let one = site
        .user(1, BuiltinRole::Operator, workspace(1), None)
        .await;
    let two = site
        .user(2, BuiltinRole::Operator, workspace(2), None)
        .await;
    let (mut first, mut second) = (Stream::open(&one).await, Stream::open(&two).await);
    let part = serde_json::json!({ "project_id": fixture::tenant(1).project,
        "environment": "production", "reason": "test" });
    one.post("/api/v1/queue/pause", &part).await.is(200);
    let event = first.event().await.unwrap();
    assert!(event.starts_with("queue.changed "), "{event}");
    // Had the second stream shown the pause of workspace 1, it would come first.
    let own = change(&site, 2);
    assert_eq!(second.event().await, Some(own));
}

#[tokio::test]
async fn an_expired_grant_ends_on_an_open_stream_at_once() {
    // The regular check is far away, so only the check of each event can notice.
    let hour = Duration::from_secs(3600);
    let site = site_with(|config| config.stream_recheck = hour, None).await;
    let browser = site
        .user(1, BuiltinRole::Viewer, workspace(1), Some(60))
        .await;
    let witness = site.user(2, BuiltinRole::Viewer, workspace(1), None).await;
    let (mut stream, mut control) = (Stream::open(&browser).await, Stream::open(&witness).await);
    let shown = change(&site, 1);
    assert_eq!(stream.event().await, Some(shown.clone()));
    assert_eq!(control.event().await, Some(shown.clone()));
    site.clock.jump(Duration::from_secs(60));
    change(&site, 1);
    assert_eq!(control.event().await, Some(shown));
    assert_eq!(stream.event().await, None, "the grant has expired");
}

#[tokio::test]
async fn a_stream_ends_with_its_session() {
    let hour = Duration::from_secs(3600);
    let site = site_with(|config| config.stream_recheck = hour, None).await;
    let browser = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let other = site.user(2, BuiltinRole::Viewer, workspace(1), None).await;
    let (mut stream, mut control) = (Stream::open(&browser).await, Stream::open(&other).await);
    browser.delete("/api/v1/session").await.is(204);
    assert_eq!(stream.event().await, None);
    let shown = change(&site, 1);
    assert_eq!(control.event().await, Some(shown));
}

#[tokio::test]
async fn a_stream_ends_when_somebody_takes_the_session_or_a_right() {
    // Only the change itself can end it.
    let hour = Duration::from_secs(3600);
    let site = site_with(|config| config.stream_recheck = hour, None).await;
    let owner = site
        .user(1, BuiltinRole::SuperAdmin, Scope::Instance, None)
        .await;
    let member = site.user(2, BuiltinRole::Viewer, workspace(1), None).await;
    let mut other = site.browser();
    other.sign_in("user2@example.com").await;
    let mut stream = Stream::open(&other).await;
    let mut control = Stream::open(&member).await;
    let sessions = member.get("/api/v1/sessions").await.is(200).json();
    let sessions = sessions["items"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    let foreign = sessions.iter().find(|session| session["current"] == false);
    let id = foreign.unwrap()["id"].as_str().unwrap();
    member
        .delete(&format!("/api/v1/sessions/{id}"))
        .await
        .is(204);
    assert_eq!(stream.event().await, None);
    let shown = change(&site, 1);
    assert_eq!(control.event().await, Some(shown));

    let id = member.get("/api/v1/session").await.json()["user"]["id"].clone();
    let path = format!("/api/v1/members/{}", id.as_str().unwrap());
    let grant = owner.get(&path).await.is(200).json()["grants"][0]["id"].clone();
    let path = format!("/api/v1/grants/{}", grant.as_str().unwrap());
    owner.delete(&path).await.is(204);
    assert_eq!(control.event().await, None);
}

#[tokio::test]
async fn the_regular_check_notices_what_another_process_changed() {
    let soon = Duration::from_millis(50);
    let site = site_with(|config| config.stream_recheck = soon, None).await;
    let browser = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let mut stream = Stream::open(&browser).await;
    site.sql("UPDATE users SET disabled_at = 1", &[]).await;
    assert_eq!(stream.event().await, None);
}

#[tokio::test]
async fn a_slow_client_is_told_to_start_over() {
    let site = site().await;
    let browser = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let mut stream = Stream::open(&browser).await;
    // One thread runs client and server, so nothing is delivered during this loop.
    let mut shown = String::new();
    for _ in 0..1000 {
        shown = change(&site, 1);
    }
    assert_eq!(stream.event().await.as_deref(), Some("resync {}"));
    assert_eq!(stream.event().await, Some(shown), "and it goes on");
}

#[tokio::test]
async fn a_reconnecting_browser_loads_everything_again() {
    let site = site().await;
    let browser = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let request = browser.request(Method::GET, "/api/v1/events");
    let response = request.header("last-event-id", "live").send().await;
    let mut stream = Stream {
        response: response.unwrap(),
        buffer: String::new(),
    };
    assert_eq!(stream.event().await.as_deref(), Some("resync {}"));
}

#[tokio::test]
async fn streams_are_limited_and_give_their_place_back() {
    let limits = |config: &mut mailculvert_http::Config| {
        config.max_streams = 3;
        config.max_streams_per_session = 2;
    };
    let site = site_with(limits, None).await;
    let one = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let two = site.user(2, BuiltinRole::Viewer, workspace(1), None).await;
    let first = Stream::open(&one).await;
    let _second = Stream::open(&one).await;
    let reply = one.get("/api/v1/events").await;
    reply.problem(429, "rate_limited");
    let _third = Stream::open(&two).await;
    let reply = two.get("/api/v1/events").await;
    reply.problem(503, "capacity_exhausted");
    drop(first);
    for _ in 0..100 {
        let request = one.request(Method::GET, "/api/v1/events");
        if request.send().await.unwrap().status() == 200 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the place of a closed stream stays taken");
}

#[tokio::test]
async fn a_shutdown_ends_streams_and_the_server() {
    let site = site().await;
    let browser = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let mut stream = Stream::open(&browser).await;
    site.stopping.cancel();
    assert_eq!(stream.event().await, None);
    let ended = tokio::time::timeout(Duration::from_secs(10), site.server);
    ended.await.expect("the server goes on").unwrap();
}
