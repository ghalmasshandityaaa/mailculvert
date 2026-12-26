//! The managed certificate over the API, its challenges, and the listener with HTTPS.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{sync::Arc, time::Duration};

use axum::{Router, routing::get};
use mailculvert_app::ports::Clock as _;
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::InstanceId,
    permission::{BuiltinRole, Scope},
};
use mailculvert_http::Config;
use mailculvert_store::CertificateAttempt;
use mailculvert_testkit::fixture::START;
use reqwest::{Client, Method, StatusCode, redirect::Policy};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs::default_provider,
    pki_types::{PrivateKeyDer, pem::PemObject},
};
use serde_json::{Value, json};
use support::{Browser, Site, site, site_with};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn owner(site: &Site) -> Browser {
    let owner = site.user(1, BuiltinRole::SuperAdmin, Scope::Instance, None);
    owner.await
}

/// Lets an attempt fail, after which the authority wants no order for a time.
async fn fail(site: &Site, blocked: Duration) {
    let (store, own) = (&site.store, InstanceId::new(START, [1; 10]));
    let plan = store.managed_certificate().await.unwrap().unwrap().plan;
    let taken = store.take_certificate_order(own, &plan, START).await;
    assert!(taken.unwrap().is_some());
    let failed = CertificateAttempt::Failed {
        problem: "Connection refused".to_owned(),
        attempt_at: START.plus(Duration::from_secs(300)),
        blocked_until: START.plus(blocked),
        keeps_order: false,
    };
    let finished = store.finish_certificate_order(own, failed, START);
    finished.await.unwrap();
}

#[tokio::test]
async fn an_operator_sees_the_certificate_and_tries_again() {
    let site = site().await;
    let owner = owner(&site).await;
    let shown = owner.get("/api/v1/certificate").await.is(200).json();
    assert_eq!(shown["source"], "generated");
    assert_eq!(shown["names"], json!(["localhost"]));
    assert_eq!(shown["managed"]["state"], "waiting");
    assert_eq!(shown["managed"]["names"], json!(["mx.example.com"]));

    fail(&site, Duration::from_secs(60)).await;
    let shown = owner.get("/api/v1/certificate").await.is(200).json();
    assert_eq!(shown["managed"]["state"], "failing");
    assert_eq!(shown["managed"]["last_error"], "Connection refused");
    let early = owner.post("/api/v1/certificate/renew", &Value::Null).await;
    let early = early.problem(429, "rate_limited");
    // The clock goes on.
    let wait: u64 = early.header("retry-after").parse().unwrap();
    assert!((1..=60).contains(&wait), "{wait}");
    site.clock.jump(Duration::from_secs(61));
    let now = owner.post("/api/v1/certificate/renew", &Value::Null).await;
    now.is(202);
    let managed = site.store.managed_certificate().await.unwrap().unwrap();
    assert!(managed.next_attempt_at() <= site.clock.now());
    let trail = owner.get("/api/v1/audit").await.is(200);
    assert!(trail.text.contains("certificate.renew"));
}

#[tokio::test]
async fn a_challenge_is_answered_for_anybody_who_knows_it() {
    let site = site().await;
    let answer = Secret::new("Token_1-a.thumbprint".to_owned());
    let kept = site
        .store
        .keep_challenge_answer("Token_1-a", &answer, START);
    kept.await.unwrap();
    let stranger = Browser {
        origin: None,
        ..site.browser()
    };
    let path = |token: &str| format!("/.well-known/acme-challenge/{token}");
    let reply = stranger.get(&path("Token_1-a")).await.is(200);
    assert_eq!(reply.text, answer.expose().as_str());
    for unknown in ["token_1-a", "x", "%00", "..%2F", &"x".repeat(5000)] {
        let reply = stranger.get(&path(unknown)).await;
        reply.problem(404, "not_found");
    }
}

fn tls(certificate: &rcgen::CertifiedKey<rcgen::KeyPair>) -> Arc<ServerConfig> {
    let key = PrivateKeyDer::from_pem_slice(certificate.signing_key.serialize_pem().as_bytes());
    let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key.unwrap());
    let mut config = config.unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

#[tokio::test]
async fn the_https_listener_speaks_both_versions_and_ends_silent_handshakes() {
    let issued = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let router = Router::new().route("/", get(async || "secure"));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut config = Config::new("mx.example.com".parse().unwrap());
    config.max_connections_per_network = 2;
    let stopping = CancellationToken::new();
    let serving = tokio::spawn(mailculvert_http::serve(
        listener,
        Some(tls(&issued)),
        router,
        config,
        stopping.clone(),
        Duration::from_secs(2),
    ));
    let url = format!("https://localhost:{}/", address.port());
    let root = reqwest::Certificate::from_der(issued.cert.der()).unwrap();
    let client = || Client::builder().tls_certs_only([root.clone()]);
    // Whoever connects and says nothing gives way to others.
    let mut silent = Vec::new();
    for _ in 0..5 {
        silent.push(tokio::net::TcpStream::connect(address).await.unwrap());
    }
    for (client, version) in [
        (client(), reqwest::Version::HTTP_2),
        (client().http1_only(), reqwest::Version::HTTP_11),
    ] {
        let reply = client.build().unwrap().get(&url).send().await.unwrap();
        assert_eq!(reply.version(), version);
        assert_eq!(reply.text().await.unwrap(), "secure");
    }
    let plain = reqwest::get(format!("http://{address}/")).await;
    assert!(plain.is_err(), "it takes nothing without TLS");
    stopping.cancel();
    serving.await.unwrap();
}

#[tokio::test]
async fn the_redirect_moves_pages_and_refuses_data() {
    let strict = |config: &mut Config| {
        config.redirect_to_https = true;
        config.public_url = "https://mail.example.com/".to_owned();
        config.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()];
    };
    let site = site_with(strict, None).await;
    let http = Client::builder().redirect(Policy::none()).build().unwrap();
    let send = async |method: Method, path: &str, proto: Option<&str>| {
        let request = http.request(method, format!("http://{}{path}", site.address));
        let request = match proto {
            Some(proto) => request.header("x-forwarded-proto", proto),
            None => request,
        };
        request.send().await.unwrap()
    };
    let moved = send(Method::GET, "//evil.example/messages?q=1", None).await;
    assert_eq!(moved.status(), StatusCode::TEMPORARY_REDIRECT);
    let target = moved.headers()["location"].to_str().unwrap();
    assert_eq!(
        target,
        "https://mail.example.com//evil.example/messages?q=1"
    );
    assert!(!moved.headers().contains_key("strict-transport-security"));
    for path in ["/v1/messages", "/api/v1/session"] {
        let refused = send(Method::POST, path, None).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let challenge = "/.well-known/acme-challenge/unknown";
    assert_eq!(send(Method::GET, challenge, None).await.status(), 404);
    assert_eq!(send(Method::GET, "/healthz", None).await.status(), 200);
    let secure = send(Method::GET, "/api/v1/setup", Some("https")).await;
    assert_eq!(secure.status(), 200);
    assert!(secure.headers().contains_key("strict-transport-security"));
}
