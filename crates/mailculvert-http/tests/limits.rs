//! Clients that send too much, too slowly or not at all.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{net::IpAddr, sync::Arc, time::Duration};

use futures_util::{StreamExt, stream};

use mailculvert_app::{
    ports::BoxFuture,
    submit::{Envelope, Structured, SubmitError, Submitted, Submitter},
};
use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_http::{Config, Incoming, Intake};
use mailculvert_testkit::fixture;
use reqwest::{Body, Method, RequestBuilder};
use serde_json::json;
use support::{
    Browser, Reply, Site,
    inputs::{MAX_BODY, source_id},
    message_id, project, site, site_with,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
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
    let limits = |config: &mut Config| {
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
    let status = format!("/v1/messages/{}", message_id(1));
    let refused = app.get(&status).await;
    refused.problem(503, "capacity_exhausted");
    app.get("/api/v1/setup").await.is(200);
    let late = hanging.await.unwrap();
    late.problem(503, "capacity_exhausted");
    app.get(&status).await.problem(404, "not_found");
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
    let short = Duration::from_millis(200);
    let site = site_with(|config| config.arrival_timeout = short, None).await;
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

/// Begins a body and never ends it.
fn stalled(first: Vec<u8>) -> Body {
    let first = stream::once(async { Ok::<_, std::io::Error>(first) });
    Body::wrap_stream(first.chain(stream::pending()))
}

fn webhook(from: &Browser, n: u8, body: Body) -> RequestBuilder {
    let path = format!("/v1/sources/{}/messages", source_id(n));
    let request = from.http.post(format!("{}{path}", from.base));
    let request = request.header("webhook-id", "1");
    let request = request.header("webhook-timestamp", "1");
    request.header("webhook-signature", "good").body(body)
}

fn sign_in(from: &Browser, body: Body) -> RequestBuilder {
    let request = from.request(Method::POST, "/api/v1/session");
    request
        .header("content-type", "application/json")
        .body(body)
}

/// One HTTP/2 connection for all requests.
fn over_http2(site: &Site) -> Browser {
    let http = reqwest::Client::builder().http2_prior_knowledge();
    Browser {
        http: http.build().unwrap(),
        ..site.browser()
    }
}

/// From another address of this machine.
fn from(browser: Browser, address: &str) -> Browser {
    let address: IpAddr = address.parse().unwrap();
    let http = reqwest::Client::builder().local_address(address);
    Browser {
        http: http.build().unwrap(),
        ..browser
    }
}

type Pending = JoinHandle<Reply>;

fn send(from: &Browser, request: RequestBuilder) -> Pending {
    let from = from.clone();
    tokio::spawn(async move { from.send(request).await })
}

/// Until exactly `left` of the requests have no answer.
async fn until_open(requests: &[Pending], left: usize) {
    let open = || requests.iter().filter(|r| !r.is_finished()).count();
    for _ in 0..500 {
        if open() <= left {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Were too many ended, it would show a moment later.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(open(), left);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_uploads_of_strangers_stop_nobody() {
    // The uploads stay open for longer than the test takes, unless others need their places.
    let time = Duration::from_secs(60);
    let site = site_with(|config| config.arrival_timeout = time, None).await;
    site.furnish(1);
    site.equip(1).await;
    let owner = site.user(1, BuiltinRole::SuperAdmin, Scope::Instance, None);
    let owner = owner.await;
    let events = format!("/api/v1/accounts/{}/events", fixture::account_id(1));
    let events = owner.get(&events).await.is(200).json();
    let events = events["address"].as_str().unwrap();
    let events = &events[events.find("/webhooks/").unwrap()..];
    let app = site.application(site.api_key(1, 1, |_| {}));

    // More than all places of the gateway, over few connections and from the address that everybody here has.
    let strangers: Vec<_> = (0..6).map(|_| over_http2(&site)).collect();
    let (mut sign_ins, mut sources, mut unproven) = (Vec::new(), Vec::new(), Vec::new());
    for (n, stranger) in strangers.iter().enumerate() {
        for _ in 0..60 {
            if n < 4 {
                let request = sign_in(stranger, stalled(b"{".to_vec()));
                sign_ins.push(send(stranger, request));
            } else {
                let request = webhook(stranger, 1, stalled(b"{".to_vec()));
                sources.push(send(stranger, request));
            }
        }
        let wrong = Browser {
            bearer: Some("wrong".to_owned()),
            ..stranger.clone()
        };
        let request = wrong.request(Method::POST, "/v1/messages");
        unproven.push(send(&wrong, request.body(stalled(b"{".to_vec()))));
        let path = format!("/webhooks/{}/wrong", fixture::account_id(2));
        let request = stranger.request(Method::POST, &path);
        unproven.push(send(stranger, request.body(stalled(b"{".to_vec()))));
        let request = webhook(stranger, 9, stalled(b"{".to_vec()));
        unproven.push(send(stranger, request));
    }
    // Each has its part of the places, and those that prove nothing are not even read.
    until_open(&sign_ins, 32).await;
    until_open(&sources, 32).await;
    until_open(&unproven, 0).await;

    let plain = site.browser();
    plain.get("/healthz").await.is(200);
    plain.get("/readyz").await.is(200);
    plain.get("/api/v1/setup").await.is(200);
    owner.get("/api/v1/session").await.is(200);
    app.post("/v1/messages", &mail("app@example.com"))
        .await
        .is(202);
    for n in [1, 2] {
        let request = webhook(&plain, n, "{}".into());
        plain.send(request).await.is(200);
    }
    let request = plain.request(Method::POST, events).body("genuine");
    plain.send(request).await.is(200);
    let mut colleague = site.user(2, BuiltinRole::Operator, project(1), None).await;
    colleague.sign_in("user2@example.com").await;

    // Two at the address and one at the source had to make room.
    let ended = |uploads: Vec<Pending>| uploads.into_iter().filter(Pending::is_finished);
    let ended: Vec<_> = ended(sign_ins).chain(ended(sources)).collect();
    assert!(
        ended.len() < 240 + 120 - 2 * 25,
        "the others are still open"
    );
    for upload in ended {
        upload.await.unwrap().problem(503, "capacity_exhausted");
    }
}

#[tokio::test]
async fn a_client_network_has_only_its_part_of_the_places() {
    let limits = |config: &mut Config| {
        config.max_public_requests = 4;
        config.max_public_requests_per_network = 3;
    };
    let site = site_with(limits, None).await;
    let stranger = from(site.browser(), "127.0.0.2");
    let neighbour = from(site.browser(), "127.0.0.3");
    let slow = |from: &Browser| send(from, sign_in(from, stalled(b"{".to_vec())));
    let kept = [slow(&neighbour)];
    until_open(&kept, 1).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(slow(&stranger));
    }
    until_open(&held, 3).await;
    until_open(&kept, 1).await;
    // Another one gets its place from who has the most, although all are taken.
    site.browser().get("/api/v1/setup").await.is(200);
    until_open(&held, 2).await;
    until_open(&kept, 1).await;
}

#[tokio::test]
async fn a_source_uses_only_its_own_memory() {
    let site = site().await;
    let stranger = site.browser();
    let large = || vec![b'x'; MAX_BODY - 10];
    let slow = || [send(&stranger, webhook(&stranger, 1, stalled(large())))];
    let sender = site.browser();
    let mut held = slow();
    let mut busy = None;
    for _ in 0..200 {
        let reply = sender.send(webhook(&sender, 1, large().into())).await;
        if held[0].is_finished() {
            // The other one was faster, so it is this one that found no memory.
            held = slow();
        } else if reply.status == 503 {
            busy = Some(reply);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    busy.unwrap().problem(503, "capacity_exhausted");
    let other = webhook(&sender, 2, vec![b'x'; MAX_BODY].into());
    sender.send(other).await.is(200);
    // Small pieces cost only what they are, so what is left is enough for these.
    let pieces = stream::iter((0..10).map(|_| Ok::<_, std::io::Error>("x")));
    let small = webhook(&sender, 1, Body::wrap_stream(pieces));
    sender.send(small).await.is(200);
    until_open(&held, 1).await;
}

#[tokio::test]
async fn two_sources_cannot_keep_the_memory_from_a_third() {
    let site = site().await;
    let stranger = site.browser();
    let slow = |n| webhook(&stranger, n, stalled(vec![b'x'; MAX_BODY - 10]));
    let held = [send(&stranger, slow(1)), send(&stranger, slow(2))];
    let sender = site.browser();
    // Each of the two has all that one source gets, as soon as a small body does not fit any more.
    for n in [1, 2] {
        let mut is_full = false;
        for _ in 0..200 {
            let small = webhook(&sender, n, vec![b'x'; 100].into());
            is_full = sender.send(small).await.status == 503;
            if is_full {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(is_full);
    }
    until_open(&held, 2).await;
    for _ in 0..3 {
        let large = webhook(&sender, 3, vec![b'x'; MAX_BODY].into());
        sender.send(large).await.is(200);
    }
    until_open(&held, 1).await;
}

#[tokio::test]
async fn one_api_key_leaves_places_for_others() {
    let limits = |config: &mut Config| {
        config.max_requests = 6;
        config.spare_requests = 2;
    };
    let site = site_with(limits, None).await;
    let first = site.application(site.api_key(1, 1, |_| {}));
    let second = site.application(site.api_key(2, 2, |_| {}));
    let member = site.user(1, BuiltinRole::Operator, project(1), None).await;
    let slow = |app: &Browser| {
        let request = app.request(Method::POST, "/v1/messages");
        let request = request.header("content-type", "application/json");
        send(app, request.body(stalled(b"{".to_vec())))
    };
    // Alone it can have six. One more is refused, and pushes out none of its own.
    let many: Vec<_> = (0..7).map(|_| slow(&first)).collect();
    until_open(&many, 6).await;
    for _ in 0..3 {
        let message = mail("app@example.com");
        second.post("/v1/messages", &message).await.is(202);
        member.get("/api/v1/session").await.is(200);
    }
    until_open(&many, 6).await;
    // Of eight places, half go to the other one when it needs them.
    let others: Vec<_> = (0..4).map(|_| slow(&second)).collect();
    until_open(&many, 4).await;
    until_open(&others, 4).await;
    // Somebody else still gets in.
    member.get("/api/v1/session").await.is(200);
    for upload in many.into_iter().filter(Pending::is_finished) {
        upload.await.unwrap().problem(503, "capacity_exhausted");
    }
}

#[tokio::test]
async fn work_that_hangs_for_one_key_does_not_stop_another() {
    let limits = |config: &mut Config| {
        config.max_requests = 3;
        config.spare_requests = 1;
    };
    let site = site_with(limits, Some(Arc::new(Broken))).await;
    let first = site.application(site.api_key(1, 1, |_| {}));
    let second = site.application(site.api_key(2, 2, |_| {}));
    let request = |app: &Browser| {
        let request = app.request(Method::POST, "/v1/messages");
        send(app, request.json(&mail("app@example.com")))
    };
    let hanging: Vec<_> = (0..4).map(|_| request(&first)).collect();
    until_open(&hanging, 3).await;
    let status = format!("/v1/messages/{}", message_id(1));
    second.get(&status).await.problem(404, "not_found");
    until_open(&hanging, 3).await;
}

/// Whether the gateway closes the connection within `time`.
async fn is_closed(stream: &mut TcpStream, time: Duration) -> bool {
    let mut byte = [0; 1024];
    let end = async { while stream.read(&mut byte).await.is_ok_and(|read| read > 0) {} };
    tokio::time::timeout(time, end).await.is_ok()
}

#[tokio::test]
async fn a_new_connection_ends_the_one_that_was_idle_longest() {
    let limits = |config: &mut Config| config.max_connections_per_network = 2;
    let site = site_with(limits, None).await;
    let member = site.user(1, BuiltinRole::Operator, project(1), None).await;
    let request = member.request(Method::GET, "/api/v1/events");
    let mut events = request.send().await.unwrap();
    assert_eq!(events.status(), 200);
    events.chunk().await.unwrap().unwrap();

    let mut idle = TcpStream::connect(site.address).await.unwrap();
    for _ in 0..5 {
        let mut next = TcpStream::connect(site.address).await.unwrap();
        assert!(is_closed(&mut idle, Duration::from_secs(5)).await);
        let request = format!("GET /healthz HTTP/1.1\r\nHost: {}\r\n\r\n", site.address);
        next.write_all(request.as_bytes()).await.unwrap();
        let mut answer = [0; 12];
        next.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"HTTP/1.1 200");
        idle = next;
    }
    // The stream works for somebody signed in and is still there.
    let more = tokio::time::timeout(Duration::from_millis(200), events.chunk());
    assert!(!matches!(more.await, Ok(Ok(None) | Err(_))));
}

#[tokio::test]
async fn a_full_gateway_still_says_how_it_is() {
    let limits = |config: &mut Config| config.max_connections = 1;
    let site = site_with(limits, None).await;
    let member = site.user(1, BuiltinRole::Operator, project(1), None).await;
    let request = member.request(Method::GET, "/api/v1/events");
    let mut events = request.send().await.unwrap();
    assert_eq!(events.status(), 200);
    events.chunk().await.unwrap().unwrap();

    // Nobody can take the reserve for long.
    let mut idle = Vec::new();
    for _ in 0..40 {
        idle.push(TcpStream::connect(site.address).await.unwrap());
    }
    let stranger = site.browser();
    stranger.get("/healthz").await.is(200);
    stranger.get("/readyz").await.is(200);
    let refused = stranger.get("/api/v1/setup").await;
    refused.problem(503, "capacity_exhausted");
    drop(events);
    drop(member);
    for _ in 0..200 {
        if site.browser().get("/api/v1/setup").await.status == 200 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the connection did not come back");
}

#[tokio::test]
async fn idle_connections_end_although_they_answer_pings() {
    let idle = Duration::from_millis(1500);
    let site = site_with(|config| config.connection_idle_timeout = idle, None).await;
    let mut silent = TcpStream::connect(site.address).await.unwrap();
    assert!(is_closed(&mut silent, idle * 5).await);

    let mut stream = TcpStream::connect(site.address).await.unwrap();
    let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    stream.write_all(&settings).await.unwrap();
    let mut pings = 0;
    let talk = async {
        loop {
            let mut head = [0; 9];
            if stream.read_exact(&mut head).await.is_err() {
                break;
            }
            let [_, high, low, kind, flags, ..] = head;
            let mut payload = vec![0; usize::from(u16::from_be_bytes([high, low]))];
            if stream.read_exact(&mut payload).await.is_err() {
                break;
            }
            const SETTINGS: u8 = 4;
            const PING: u8 = 6;
            if flags & 1 == 0 && [SETTINGS, PING].contains(&kind) {
                pings += u32::from(kind == PING);
                head[4] = 1;
                let answer: &[u8] = if kind == PING { &payload } else { &[] };
                head[2] = u8::try_from(answer.len()).unwrap();
                let _ = stream.write_all(&[&head[..], answer].concat()).await;
            }
        }
    };
    let ended = tokio::time::timeout(idle * 5, talk).await;
    assert!(ended.is_ok(), "still open after {pings} pings");
    assert!(pings > 0);
}
