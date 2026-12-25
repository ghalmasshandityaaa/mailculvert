//! Clients that send too much, too slowly or not at all.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{sync::Arc, time::Duration};

use mailculvert_app::{
    ports::BoxFuture,
    submit::{Envelope, Structured, SubmitError, Submitted, Submitter},
};
use mailculvert_http::{Incoming, Intake};
use reqwest::Method;
use serde_json::json;
use support::{site, site_with};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Never answers, or panics when the sender is `panic@example.com`.
struct Broken;

impl Intake for Broken {
    fn begin<'a>(
        &'a self,
        _: Submitter,
        _: Envelope,
        _: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Incoming>, SubmitError>> {
        Box::pin(async { unreachable!("these tests send JSON") })
    }

    fn structured<'a>(
        &'a self,
        _: Submitter,
        envelope: Envelope,
        _: Structured<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>> {
        let sender = serde_json::to_string(&envelope.sender).unwrap();
        assert!(!sender.contains("panic"), "secret-canary");
        Box::pin(std::future::pending())
    }
}

fn mail(from: &str) -> serde_json::Value {
    json!({ "from": { "address": from }, "to": [{ "address": "ann@example.net" }], "subject": "S", "text": "T" })
}

#[tokio::test]
async fn work_that_hangs_or_panics_gives_its_place_back() {
    let limits = |config: &mut mailculvert_http::Config| {
        config.max_requests = 1;
        config.submission_timeout = Duration::from_millis(400);
    };
    let site = site_with(limits, Some(Arc::new(Broken))).await;
    let app = site.application(site.api_key(1, 1, |_| {}));
    let reply = app.post("/v1/messages", &mail("panic@example.com")).await;
    let reply = reply.problem(500, "internal");
    assert!(!reply.text.contains("canary"));

    let hanging = tokio::spawn({
        let app = app.clone();
        async move { app.post("/v1/messages", &mail("app@example.com")).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let refused = app.get("/api/v1/setup").await;
    refused.problem(503, "capacity_exhausted");
    let late = hanging.await.unwrap();
    late.problem(503, "capacity_exhausted");
    app.get("/api/v1/setup").await.is(200);
}

#[tokio::test]
async fn large_requests_are_refused_without_being_read() {
    let site = site().await;
    let browser = site.browser();
    let body = json!({ "email": "x".repeat(300 * 1024), "password": "x" });
    let reply = browser.post("/api/v1/session", &body).await;
    reply.problem(413, "message_too_large");
    let reply = browser.request(Method::POST, "/api/v1/session").body("{}");
    let reply = browser.send(reply).await;
    reply.problem(422, "validation_failed");
}

async fn exchange(address: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = vec![0; 4096];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut answer));
    let length = read.await.expect("no answer").unwrap_or(0);
    String::from_utf8_lossy(&answer[..length]).into_owned()
}

#[tokio::test]
async fn a_body_that_stalls_ends_the_request() {
    let idle = Duration::from_millis(200);
    let site = site_with(|config| config.body_idle_timeout = idle, None).await;
    let request = format!(
        "POST /api/v1/session HTTP/1.1\r\nHost: {0}\r\nOrigin: http://{0}\r\n\
         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"email\"",
        site.address
    );
    let answer = exchange(site.address, &request).await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert!(answer.contains("The request body stalled."), "{answer}");
}

#[tokio::test]
async fn headers_are_limited_in_number_and_size() {
    let site = site().await;
    let start = format!("GET /healthz HTTP/1.1\r\nHost: {}\r\n", site.address);
    let good = exchange(site.address, &format!("{start}\r\n")).await;
    assert!(good.starts_with("HTTP/1.1 200"), "{good}");
    let many = "x: y\r\n".repeat(100);
    let large = format!("x: {}\r\n", "y".repeat(200 * 1024));
    for headers in [many, large] {
        let answer = exchange(site.address, &format!("{start}{headers}\r\n")).await;
        let length = headers.len();
        assert!(answer.starts_with("HTTP/1.1 431"), "{length}: {answer}");
    }
}
