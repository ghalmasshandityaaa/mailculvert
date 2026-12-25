use hyper::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, HOST, HeaderName};
use mailculvert_app::ports::LeaseError;
use tokio::net::TcpListener;

use super::*;
use crate::testing::{Commit, Do, Script, Server, World, ok, redirect, serve};
use std::sync::atomic::{AtomicUsize, Ordering};

const LIMITS: HttpLimits = HttpLimits {
    time: Duration::from_secs(5),
    body: 1000,
};
const API: &str = "https://api.example/send?x=1";
const KEY: HeaderName = HeaderName::from_static("x-provider-key");

/// `api.example` and `other.example` with a trusted certificate, and a client for them.
struct Site {
    world: World,
    client: HttpClient,
}

impl std::ops::Deref for Site {
    type Target = World;
    fn deref(&self) -> &World {
        &self.world
    }
}

fn world_with(limits: HttpLimits) -> Site {
    let world = World::new(&[("api.example", "8.8.8.8"), ("other.example", "9.9.9.9")]);
    let authorities = vec![world.authority.clone()];
    let client = HttpClient::new(world.script.egress(), authorities, limits).unwrap();
    Site { world, client }
}

fn world() -> Site {
    world_with(LIMITS)
}

fn request(method: Method, url: &str) -> HttpRequest {
    let has_body = method == Method::POST;
    HttpRequest {
        method,
        url: url.parse().unwrap(),
        headers: HeaderMap::from_iter([
            (AUTHORIZATION, HeaderValue::from_static("Bearer canary")),
            (KEY, HeaderValue::from_static("canary")),
            (ACCEPT, HeaderValue::from_static("application/json")),
        ]),
        body: Bytes::from_static(if has_body { b"{}" } else { b"" }),
    }
}

fn post() -> HttpRequest {
    request(Method::POST, API)
}

async fn text(response: HttpResponse) -> String {
    String::from_utf8(response.body().await.unwrap().to_vec()).unwrap()
}

fn has(request: &str, header: &str) -> bool {
    request.lines().any(|line| line.starts_with(header))
}

// Requests ------------------------------------------------------------------------------------

#[tokio::test]
async fn a_request_arrives_as_given_with_our_own_framing() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| ok("done")).await;
    let mut request = post();
    request
        .headers
        .insert(HOST, HeaderValue::from_static("evil"));
    request
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    let chunked = HeaderValue::from_static("chunked");
    request.headers.insert(header::TRANSFER_ENCODING, chunked);
    let response = world.client.fetch(request).await.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(text(response).await, "done");
    let request = server.requests().remove(0);
    assert!(
        request.starts_with("POST /send?x=1 HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.ends_with("\r\n\r\n{}"), "{request}");
    assert!(has(&request, "authorization: Bearer canary"));
    for (name, expected) in [
        ("host:", "host: api.example"),
        ("content-length:", "content-length: 2"),
    ] {
        let lines: Vec<_> = request.lines().filter(|l| l.starts_with(name)).collect();
        assert_eq!(lines, [expected]);
    }
    assert!(!has(&request, "transfer-encoding"));
}

#[tokio::test]
async fn unusable_urls_are_refused() {
    let world = world();
    for (url, refused) in [
        ("ftp://api.example/", "Url"),
        ("file:///etc/passwd", "Url"),
        ("https://user:canary@api.example/", "Url"),
        ("https://user@api.example/", "Url"),
        // No encryption, no allowance.
        ("http://api.example/", "NeedsEncryption"),
        ("https://127.0.0.1/", "NotAllowed(Loopback)"),
        ("https://0x7f.1/", "NotAllowed(Loopback)"),
        ("https://[::ffff:10.0.0.1]/", "NotAllowed(Private)"),
        ("https://[fe80::1]/", "Forbidden(LinkLocal)"),
        ("https://2852039166/latest/meta-data", "Forbidden(Metadata)"),
    ] {
        let error = world
            .client
            .fetch(request(Method::GET, url))
            .await
            .err()
            .unwrap();
        let shown = format!("{error:?} {error}");
        assert!(shown.contains(refused), "{url}: {shown}");
        assert!(!shown.contains("canary"));
        assert_eq!(error.outcome(), RecipientOutcome::PreSubmissionFailure);
    }
    assert!(world.script.dialed().is_empty());
}

#[tokio::test]
async fn an_allowed_internal_service_is_reached_without_encryption() {
    let server = serve(None, |_| ok("inside")).await;
    let script = Script::new();
    script.name("hooks.internal", &[&["10.0.0.5"]]);
    script.route("10.0.0.5", server.address);
    let egress = script.egress().allowing("hooks.internal", 8080).unwrap();
    let client = HttpClient::new(egress, vec![], LIMITS).unwrap();
    let url = "http://hooks.internal:8080/";
    let response = client.fetch(request(Method::GET, url)).await.unwrap();
    assert_eq!(text(response).await, "inside");
    assert!(has(&server.requests()[0], "host: hooks.internal:8080"));
}

#[tokio::test]
async fn an_untrusted_certificate_gets_nothing() {
    let (world, stranger) = (world(), world());
    let server = stranger.serve("8.8.8.8", |_| ok("")).await;
    world.script.route("8.8.8.8", server.address);
    let mut commit = Commit::new();
    let error = world.client.send(post(), &mut commit).await.err().unwrap();
    assert!(matches!(error, HttpError::Tls(_)), "{error:?}");
    assert_eq!(error.outcome(), RecipientOutcome::PreSubmissionFailure);
    assert_eq!(commit.calls, 0);
    assert!(server.requests().is_empty());
}

// The commit point ----------------------------------------------------------------------------

#[tokio::test]
async fn a_refused_connection_is_known_before_the_commit_point() {
    let world = world();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    world.script.route("8.8.8.8", address);
    let mut commit = Commit::new();
    let error = world.client.send(post(), &mut commit).await.err().unwrap();
    let refused = EgressError::Unreachable(std::io::ErrorKind::ConnectionRefused);
    assert!(
        matches!(error, HttpError::Egress(e) if e == refused),
        "{error:?}"
    );
    assert_eq!(error.outcome(), RecipientOutcome::PreSubmissionFailure);
    assert_eq!(commit.calls, 0);
}

#[tokio::test]
async fn the_connection_exists_and_is_silent_when_commit_runs() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| ok("")).await;
    let seen = Arc::clone(&server);
    let mut commit = Commit::doing(move || {
        let seen = Arc::clone(&seen);
        async move {
            // Time for bytes that should not be there.
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!((seen.connections(), seen.requests().len()), (1, 0));
            Ok(())
        }
    });
    let response = world.client.send(post(), &mut commit).await.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!((commit.calls, server.requests().len()), (1, 1));
}

#[tokio::test]
async fn a_refused_commit_sends_nothing() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| ok("")).await;
    let mut commit = Commit::doing(async || Err(LeaseError::Lost));
    let error = world.client.send(post(), &mut commit).await.err().unwrap();
    assert!(matches!(error, HttpError::CommitRefused));
    assert_eq!(error.outcome(), RecipientOutcome::PreSubmissionFailure);
    server.wait_closed(1).await;
    assert!(server.requests().is_empty());
}

// Pooled connections --------------------------------------------------------------------------

/// Fills the pool with one connection, which the server closes while the next attempt commits.
async fn send_on_a_dying_connection(world: &Site, server: &Arc<Server>) -> (Commit, SendResult) {
    let response = world.client.send(post(), &mut Commit::new()).await.unwrap();
    text(response).await;
    let dying = Arc::clone(server);
    let mut commit = Commit::doing(move || {
        let dying = Arc::clone(&dying);
        async move {
            dying.close.notify_one();
            dying.wait_closed(1).await;
            Ok(())
        }
    });
    let result = world.client.send(post(), &mut commit).await;
    (commit, result)
}

type SendResult = Result<HttpResponse, HttpError>;

#[tokio::test]
async fn a_request_that_a_dead_connection_never_took_goes_out_once_on_a_new_one() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| ok("done")).await;
    let (commit, result) = send_on_a_dying_connection(&world, &server).await;
    assert_eq!(text(result.unwrap()).await, "done");
    assert_eq!(commit.calls, 1);
    assert_eq!((server.connections(), server.requests().len()), (2, 2));
}

#[tokio::test]
async fn a_dead_connection_that_cannot_be_replaced_is_a_known_failure() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| ok("done")).await;
    // Lookups after the first find a host that refuses.
    world
        .script
        .name("api.example", &[&["8.8.8.8"], &["1.1.1.1"]]);
    let (commit, result) = send_on_a_dying_connection(&world, &server).await;
    let error = result.err().unwrap();
    assert_eq!(error.outcome(), RecipientOutcome::PreSubmissionFailure);
    assert_eq!(commit.calls, 1);
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn a_request_that_was_written_is_never_repeated() {
    let world = world();
    let count = AtomicUsize::new(0);
    let server = world.serve("8.8.8.8", move |_| {
        match count.fetch_add(1, Ordering::SeqCst) {
            0 => ok(""),
            _ => Do::Close,
        }
    });
    let server = server.await;
    // The first round leaves a pooled connection, the second uses it, the third needs a new one.
    let first = world.client.send(post(), &mut Commit::new()).await.unwrap();
    text(first).await;
    for round in 1..=2 {
        let mut commit = Commit::new();
        let error = world.client.send(post(), &mut commit).await.err().unwrap();
        assert!(matches!(error, HttpError::NoResponse), "{error:?}");
        assert_eq!(error.outcome(), RecipientOutcome::Unknown);
        assert_eq!(commit.calls, 1);
        assert_eq!(
            (server.connections(), server.requests().len()),
            (round, round + 1)
        );
    }
}

#[tokio::test]
async fn idle_connections_are_reused_bounded_and_closed() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| ok("")).await;
    let other = world.serve("9.9.9.9", |_| ok("")).await;
    for _ in 0..3 {
        text(world.client.fetch(post()).await.unwrap()).await;
    }
    assert_eq!(server.connections(), 1);
    // Another origin never gets this connection.
    let elsewhere = request(Method::GET, "https://other.example/");
    text(world.client.fetch(elsewhere).await.unwrap()).await;
    assert_eq!((server.connections(), other.connections()), (1, 1));
    // Six at the same time: the pool keeps four.
    let mut responses = Vec::new();
    for _ in 0..6 {
        responses.push(world.client.fetch(post()).await.unwrap());
    }
    assert_eq!(server.connections(), 6);
    for response in responses {
        text(response).await;
    }
    server.wait_closed(2).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(server.closed.available_permits(), 0);
    tokio::time::pause();
    tokio::time::advance(pool::MAX_IDLE).await;
    tokio::time::resume();
    server.wait_closed(4).await;
    other.wait_closed(1).await;
}

#[tokio::test]
async fn a_connection_that_the_server_ends_is_not_kept() {
    let world = world();
    let bye = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let server = world
        .serve("8.8.8.8", |_| Do::ReplyAndClose(bye.to_owned()))
        .await;
    for _ in 0..2 {
        text(world.client.fetch(post()).await.unwrap()).await;
    }
    assert_eq!(server.connections(), 2);
}

// Limits --------------------------------------------------------------------------------------

#[tokio::test]
async fn a_response_is_limited_in_size_and_time() {
    const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffff\r\n";
    const OPEN_ENDED: &str = "HTTP/1.1 200 OK\r\n\r\n";
    const SIZED: &str = "HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n";
    let limits = HttpLimits {
        time: Duration::from_millis(400),
        ..LIMITS
    };
    let world = world_with(limits);
    let endless = |text: &'static str| move || Do::Endless(text.to_owned());
    let drip = || Do::Drip(OPEN_ENDED.to_owned());
    let cases: [(Box<dyn Fn() -> Do + Send + Sync>, BodyError); 4] = [
        (Box::new(endless(CHUNKED)), BodyError::TooLarge),
        (Box::new(endless(OPEN_ENDED)), BodyError::TooLarge),
        (Box::new(endless(SIZED)), BodyError::TooLarge),
        (Box::new(drip), BodyError::Timeout),
    ];
    for (answer, expected) in cases {
        let server = world.serve("8.8.8.8", move |_| answer()).await;
        let started = Instant::now();
        let response = world.client.send(post(), &mut Commit::new()).await.unwrap();
        // The status is known, whatever happens to the rest.
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.body().await, Err(expected));
        assert!(started.elapsed() < Duration::from_secs(3));
        server.wait_closed(1).await;
    }
    let exact = "x".repeat(limits.body);
    let body = exact.clone();
    world.serve("8.8.8.8", move |_| ok(&body)).await;
    let response = world.client.fetch(post()).await.unwrap();
    assert_eq!(text(response).await, exact);
}

#[tokio::test]
async fn a_response_that_never_starts_leaves_the_outcome_unknown() {
    let limits = HttpLimits {
        time: Duration::from_millis(200),
        ..LIMITS
    };
    let world = world_with(limits);
    for (answer, is_timeout) in [
        (
            Box::new(|| Do::Hang) as Box<dyn Fn() -> Do + Send + Sync>,
            true,
        ),
        (
            Box::new(|| Do::Drip("HTTP/1.1 200 OK\r\nX: ".to_owned())),
            true,
        ),
        (
            Box::new(|| Do::Endless("HTTP/1.1 200 OK\r\nX: ".to_owned())),
            false,
        ),
        (Box::new(|| Do::Reply("SMTP\r\n\r\n".to_owned())), false),
    ] {
        let server = world.serve("8.8.8.8", move |_| answer()).await;
        let error = world
            .client
            .send(post(), &mut Commit::new())
            .await
            .err()
            .unwrap();
        assert_eq!(
            matches!(error, HttpError::ResponseTimeout),
            is_timeout,
            "{error:?}"
        );
        assert_eq!(error.outcome(), RecipientOutcome::Unknown);
        server.wait_closed(1).await;
    }
}

// Redirects -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_redirect_is_only_followed_when_asked() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| redirect(302, "/next")).await;
    let response = world.client.fetch(request(Method::GET, API)).await.unwrap();
    assert_eq!(response.status, StatusCode::FOUND);
    text(response).await;
    let sent = world.client.send(post(), &mut Commit::new()).await.unwrap();
    assert_eq!(sent.status, StatusCode::FOUND);
    assert_eq!(server.requests().len(), 2);
}

#[tokio::test]
async fn a_redirect_passes_the_policy_again() {
    let world = world();
    world.script.name("inside.example", &[&["10.0.0.5"]]);
    for (target, refused) in [
        ("https://inside.example/", "NotAllowed(Private)"),
        ("https://127.0.0.1/", "NotAllowed(Loopback)"),
        ("https://0x7f000001/", "NotAllowed(Loopback)"),
        ("//[::1]/", "NotAllowed(Loopback)"),
        ("https://169.254.169.254/latest", "Forbidden(Metadata)"),
        ("http://api.example/", "it leaves https"),
        ("HTTP://other.example/", "it leaves https"),
        ("ftp://other.example/", "it leaves https"),
        ("https://user:canary@other.example/", "user name"),
        ("https://", "not a valid URL"),
    ] {
        let server = world.serve("8.8.8.8", move |_| redirect(302, target)).await;
        let get = request(Method::GET, API);
        let error = world.client.fetch_following(get).await.err().unwrap();
        let shown = format!("{error:?} {error}");
        assert!(shown.contains(refused), "{target}: {shown}");
        assert!(!shown.contains("canary"));
        assert_eq!(server.requests().len(), 1);
    }
    assert!(world.script.dialed().iter().all(|a| a == "8.8.8.8:443"));
}

#[tokio::test]
async fn a_redirect_loop_ends() {
    let world = world();
    let server = world.serve("8.8.8.8", |_| redirect(307, API)).await;
    let error = world.client.fetch_following(post()).await.err().unwrap();
    assert!(matches!(error, HttpError::Redirect("there are too many")));
    assert_eq!(server.requests().len(), MAX_REDIRECTS + 1);
}

#[tokio::test]
async fn credentials_stay_with_their_origin() {
    let world = world();
    let api = world.serve("8.8.8.8", |request| {
        match request.split(' ').nth(1).unwrap() {
            "/send?x=1" => redirect(302, "/same"),
            "/same" => redirect(302, "https://other.example/away"),
            _ => ok("back"),
        }
    });
    let api = api.await;
    let back = "https://api.example/back";
    let other = world.serve("9.9.9.9", move |_| redirect(302, back)).await;
    let get = request(Method::GET, API);
    let response = world.client.fetch_following(get).await.unwrap();
    assert_eq!(text(response).await, "back");
    let secrets = |request: &str| {
        [
            has(request, "authorization"),
            has(request, "x-provider-key"),
        ]
    };
    let api = api.requests();
    assert_eq!(secrets(&api[0]), [true; 2]);
    assert_eq!(secrets(&api[1]), [true; 2]);
    // Whoever controls the other host also controls where it leads.
    assert_eq!(secrets(&api[2]), [false; 2]);
    let away = &other.requests()[0];
    assert_eq!(secrets(away), [false; 2]);
    assert!(has(away, "accept: application/json"));
    assert!(!away.contains("canary"));
}

/// The same host on another port is another service.
#[tokio::test]
async fn another_port_is_another_origin() {
    let world = world();
    let server = world.serve("8.8.8.8", |request| {
        if request.contains("host: api.example:8443") {
            ok("")
        } else {
            redirect(302, "https://api.example:8443/")
        }
    });
    let server = server.await;
    let get = request(Method::GET, API);
    text(world.client.fetch_following(get).await.unwrap()).await;
    assert_eq!(server.connections(), 2);
    assert!(!server.requests()[1].contains("canary"));
}

#[tokio::test]
async fn method_and_body_follow_the_status() {
    for (method, status, expected) in [
        (Method::POST, 301, "GET"),
        (Method::POST, 302, "GET"),
        (Method::POST, 303, "GET"),
        (Method::POST, 307, "POST"),
        (Method::POST, 308, "POST"),
        (Method::PUT, 302, "PUT"),
        (Method::PUT, 303, "GET"),
        (Method::HEAD, 303, "HEAD"),
    ] {
        let world = world();
        let answer = move |request: &str| {
            if request.contains("/next") {
                ok("")
            } else {
                redirect(status, "/next")
            }
        };
        let server = world.serve("8.8.8.8", answer).await;
        let mut request = request(method, API);
        request
            .headers
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        world.client.fetch_following(request).await.unwrap();
        let next = server.requests().remove(1);
        assert!(
            next.starts_with(&format!("{expected} /next ")),
            "{status}: {next}"
        );
        assert_eq!(next.ends_with("{}"), expected == "POST", "{next}");
        assert_eq!(has(&next, "content-type"), expected != "GET", "{next}");
    }
}

#[tokio::test]
async fn a_body_is_not_sent_to_another_host() {
    let world = world();
    let away = "https://other.example/";
    world.serve("8.8.8.8", move |_| redirect(307, away)).await;
    let other = world.serve("9.9.9.9", |_| ok("")).await;
    let error = world.client.fetch_following(post()).await.err().unwrap();
    assert!(matches!(error, HttpError::Redirect(_)), "{error:?}");
    assert_eq!(other.connections(), 0);
}
