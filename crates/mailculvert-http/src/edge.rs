//! What happens to every request before and after its handler: identity of the request and the client,
//! the time limit, errors, security headers and the log line.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use mailculvert_app::identity::Visit;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::RequestId,
};
use tokio::time::Instant;

use crate::{
    App, Config, certificate,
    places::{Hold, Place},
    problem::Failure,
};

const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const FORWARDED_FOR: &str = "x-forwarded-for";
const FORWARDED_PROTO: &str = "x-forwarded-proto";
const MAX_EXTERNAL_ID: usize = 128;

/// The other end of the TCP connection.
#[derive(Clone, Copy, Debug)]
pub struct Peer(pub SocketAddr);

/// The TCP connection of a request. Missing when the router runs without [`crate::serve`].
#[derive(Clone)]
pub struct Link {
    pub place: Arc<Place<IpAddr>>,
    /// Accepted beyond the limits, so that somebody can still ask how the gateway is.
    pub health_only: bool,
    /// The connection itself is TLS.
    pub encrypted: bool,
}

impl Link {
    /// Keeps the connection open for somebody who has proved who they are.
    pub fn hold(request: &axum::http::Extensions) -> Option<Hold<IpAddr>> {
        request.get::<Self>()?.place.hold()
    }
}

/// What is known about a request before anybody looks at who sent it.
#[derive(Clone, Debug)]
pub struct Arrival {
    pub request: RequestId,
    /// The client's own `X-Request-Id`, if it is usable.
    pub external: Option<String>,
    pub source: IpAddr,
    /// The client used TLS, as a trusted proxy says.
    pub secure: bool,
}

impl Arrival {
    pub fn visit(&self, headers: &HeaderMap) -> Visit {
        let user_agent = headers.get(header::USER_AGENT);
        let user_agent = user_agent.and_then(|value| value.to_str().ok());
        Visit {
            request: self.request,
            source: self.source,
            user_agent: user_agent.unwrap_or_default().to_owned(),
        }
    }
}

/// Client address, and whether the client used HTTPS. Forwarding headers count only when a configured proxy sent them, and
/// only up to the first address that is not such a proxy: anybody can write the rest.
fn origin(config: &Config, peer: IpAddr, encrypted: bool, headers: &HeaderMap) -> (IpAddr, bool) {
    let mut source = peer.to_canonical();
    if !config.trusts(source) {
        return (source, encrypted);
    }
    let hops = headers.get_all(FORWARDED_FOR).iter().rev();
    let hops = hops.flat_map(|line| line.to_str().unwrap_or("?").rsplit(','));
    for hop in hops {
        let Ok(address) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        source = address.to_canonical();
        if !config.trusts(source) {
            break;
        }
    }
    let scheme = headers.get_all(FORWARDED_PROTO).iter().next_back();
    let scheme = scheme.and_then(|line| line.to_str().ok()?.rsplit(',').next());
    let secure = scheme.map_or(encrypted, |scheme| {
        scheme.trim().eq_ignore_ascii_case("https")
    });
    (source, secure)
}

fn external_id(headers: &HeaderMap) -> Option<String> {
    let id = headers.get(REQUEST_ID)?.to_str().ok()?;
    let usable =
        (1..=MAX_EXTERNAL_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic());
    usable.then(|| id.to_owned())
}

pub fn is_health(path: &str) -> bool {
    matches!(path, "/healthz" | "/readyz")
}

pub async fn edge(State(app): State<App>, mut request: Request, next: Next) -> Response {
    let started = Instant::now();
    let peer = request.extensions().get::<Peer>();
    let peer = peer.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |peer| peer.0.ip());
    let link = request.extensions().get::<Link>();
    let encrypted = link.is_some_and(|link| link.encrypted);
    let (source, secure) = origin(&app.config, peer, encrypted, request.headers());
    let id = RequestId::new(app.clock.now(), app.random());
    let arrival = Arrival {
        request: id,
        external: external_id(request.headers()),
        source,
        secure,
    };
    request.extensions_mut().insert(arrival);
    let method = request.method().clone();
    // The pattern and never the path or query, which can hold an address.
    let route = request.extensions().get::<MatchedPath>().cloned();
    let path = request.uri().path();
    let is_api = path.starts_with("/api/") || path.starts_with("/v1/");
    let limit = if path.starts_with("/v1/") {
        app.config.submission_timeout
    } else {
        app.config.request_timeout
    };
    let is_health = is_health(path);
    let is_live = is_api || is_health;
    let link = request.extensions().get::<Link>();
    let is_refused = link.is_some_and(|link| link.health_only) && !is_health;

    // A certificate authority comes without TLS, and so does whoever asks from this machine how it is.
    let must_encrypt = app.config.redirect_to_https
        && !secure
        && !is_health
        && !path.starts_with(certificate::CHALLENGES);

    let mut response = if is_refused {
        overloaded().render(id)
    } else if must_encrypt {
        use_https(&app, &request, id)
    } else {
        match tokio::time::timeout(limit, next.run(request)).await {
            Ok(response) => response,
            Err(_) => {
                let detail = "The request took too long.";
                Failure::with_detail(ErrorCode::CapacityExhausted, detail).render(id)
            }
        }
    };
    if let Some(failure) = response.extensions_mut().remove::<Arc<Failure>>() {
        let allow = response.headers_mut().remove(header::ALLOW);
        response = failure.render(id);
        response
            .headers_mut()
            .extend(allow.map(|allow| (header::ALLOW, allow)));
    }
    decorate(&app, response.headers_mut(), id, secure, is_live);

    let route = route.as_ref().map_or("unmatched", MatchedPath::as_str);
    let status = response.status().as_u16();
    let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if response.status().is_server_error() {
        tracing::warn!(event = "http.request", request = %id, %method, route, status, millis);
    } else {
        tracing::info!(event = "http.request", request = %id, %method, route, status, millis);
    }
    response
}

/// Sends browsers to the public address. Anything but a page load has sent what it had to say already, and must
/// not get used to that.
fn use_https(app: &App, request: &Request, id: RequestId) -> Response {
    let target = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    let target = format!("{}{target}", app.config.public_url.trim_end_matches('/'));
    match HeaderValue::from_str(&target) {
        Ok(target) if matches!(*request.method(), Method::GET | Method::HEAD) => {
            // Not permanent: browsers would keep it after somebody switched it off.
            (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, target)]).into_response()
        }
        _ => {
            let detail = "This address takes no data without encryption. Use the HTTPS address, and replace \
                          the password, token or key that was sent here.";
            Failure::with_detail(ErrorCode::PermissionDenied, detail).render(id)
        }
    }
}

pub fn overloaded() -> Failure {
    let wait = Duration::from_secs(1);
    DomainError::with_retry_after(ErrorCode::CapacityExhausted, wait).into()
}

fn decorate(app: &App, headers: &mut HeaderMap, id: RequestId, secure: bool, is_live: bool) {
    const FIXED: [(&str, &str); 6] = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        ),
    ];
    for (name, value) in FIXED {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    headers.insert(header::CONTENT_SECURITY_POLICY, app.content_policy.clone());
    if secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    if is_live {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if let Ok(id) = HeaderValue::from_str(&id.to_string()) {
        headers.insert(REQUEST_ID, id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in lines {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    #[test]
    fn tls_counts_unless_a_trusted_proxy_says_otherwise() {
        let mut config = Config::new("mx.example.com".parse().unwrap());
        let ip = "10.0.0.1".parse().unwrap();
        let plain = headers(&[(FORWARDED_PROTO, "http")]);
        assert!(
            origin(&config, ip, true, &plain).1,
            "anybody can write that"
        );
        config.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(!origin(&config, ip, true, &plain).1);
        assert!(origin(&config, ip, true, &headers(&[])).1);
    }

    #[test]
    fn forwarding_headers_count_only_from_a_trusted_proxy() {
        let mut config = Config::new("mx.example.com".parse().unwrap());
        let forged = headers(&[(FORWARDED_FOR, "198.51.100.1"), (FORWARDED_PROTO, "https")]);
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(
            origin(&config, ip("10.0.0.1"), false, &forged),
            (ip("10.0.0.1"), false),
            "off by default"
        );

        config.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()];
        for (lines, expected) in [
            (vec![], ("10.0.0.1", false)),
            (
                vec![(FORWARDED_FOR, "198.51.100.1"), (FORWARDED_PROTO, "https")],
                ("198.51.100.1", true),
            ),
            // The client wrote the first entry; the proxies appended the others.
            (
                vec![(FORWARDED_FOR, "127.0.0.1, 198.51.100.1, 10.0.0.2")],
                ("198.51.100.1", false),
            ),
            (
                vec![
                    (FORWARDED_FOR, "127.0.0.1"),
                    (FORWARDED_FOR, "198.51.100.1"),
                ],
                ("198.51.100.1", false),
            ),
            (
                vec![(FORWARDED_FOR, "198.51.100.1, nonsense, 10.0.0.2")],
                ("10.0.0.2", false),
            ),
            (vec![(FORWARDED_PROTO, "https, http")], ("10.0.0.1", false)),
        ] {
            let (source, secure) = origin(&config, ip("::ffff:10.0.0.1"), false, &headers(&lines));
            assert_eq!((source, secure), (ip(expected.0), expected.1), "{lines:?}");
        }
        assert_eq!(
            origin(&config, ip("192.0.2.1"), false, &forged),
            (ip("192.0.2.1"), false)
        );
    }
}
