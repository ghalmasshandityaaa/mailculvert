//! Connections: limits on headers, time and number, and an orderly end.

use std::{net::SocketAddr, pin::pin, sync::Arc, task, time::Duration};

use axum::{Router, body::HttpBody, http::Request};
use bytes::Bytes;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::{conn::auto::Builder, graceful::GracefulConnection},
    service::TowerToHyperService,
};
use mailculvert_app::identity::network;
use rustls::ServerConfig;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    time::Instant,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tower::Service;

use crate::{
    Config,
    edge::{Link, Peer},
    places::Places,
};

/// Connections beyond the limits, which only answer how the gateway is and end soon.
const RESERVE: usize = 16;
const RESERVE_TIME: Duration = Duration::from_secs(5);
const MAX_HEADERS: usize = 64;
/// For HTTP/1 a soft limit: hyper checks it between two reads from the socket.
const MAX_HEADER_BYTES: u32 = 32 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP2_STREAMS: u32 = 64;

/// Adds what is known about the connection to each of its requests.
#[derive(Clone)]
struct Connection {
    router: Router,
    peer: Peer,
    link: Link,
}

impl<B> Service<Request<B>> for Connection
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<axum::BoxError>,
{
    type Response = <Router as Service<Request<B>>>::Response;
    type Error = <Router as Service<Request<B>>>::Error;
    type Future = <Router as Service<Request<B>>>::Future;

    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> task::Poll<Result<(), Self::Error>> {
        <Router as Service<Request<B>>>::poll_ready(&mut self.router, cx)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        self.link.place.touch();
        request.extensions_mut().insert(self.peer);
        request.extensions_mut().insert(self.link.clone());
        self.router.call(request)
    }
}

/// Serves the router of the same configuration until `stopping`, then gives running requests until `grace` is
/// over.
///
/// When a client network has all its connections, or there is none left at all, a new one ends the one that
/// was idle longest. Those that work for somebody signed in are kept. Each listener counts for itself.
///
/// With `tls` it speaks HTTPS only.
pub async fn serve(
    listener: TcpListener,
    tls: Option<Arc<ServerConfig>>,
    router: Router,
    config: Config,
    stopping: CancellationToken,
    grace: Duration,
) {
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEADER_BYTES as usize);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADER_BYTES)
        .max_concurrent_streams(MAX_HTTP2_STREAMS)
        .keep_alive_interval(config.connection_idle_timeout / 3);
    let builder = Arc::new(builder);
    let tls = tls.map(TlsAcceptor::from);
    let share = config.max_connections_per_network;
    let connections = Arc::new(Places::new(config.max_connections, share));
    let reserve = Arc::new(Places::new(RESERVE, RESERVE));
    let tasks = TaskTracker::new();
    loop {
        let accepted = tokio::select! {
            biased;
            () = stopping.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer): (_, SocketAddr) = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                // Out of file descriptors, most likely: closing connections will free some.
                tracing::error!(event = "http.accept_failed", kind = %error.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let from = network(peer.ip());
        // Behind a proxy are many clients, and it ends its connections itself.
        let is_proxy = config.trusts(peer.ip());
        let share = if is_proxy {
            config.max_connections
        } else {
            share
        };
        let (place, health_only) = match connections.enter_within(from, share) {
            Some(place) => (place, false),
            None => {
                tracing::warn!(event = "http.connections_exhausted");
                match reserve.enter(from) {
                    Some(place) => (place, true),
                    None => continue,
                }
            }
        };
        let kept = is_proxy.then(|| place.hold());
        let link = Link {
            place,
            health_only,
            encrypted: tls.is_some(),
        };
        // Answers are written whole; waiting to fill a packet only adds delay.
        let _ = stream.set_nodelay(true);
        let service = Connection {
            router: router.clone(),
            peer: Peer(peer),
            link: link.clone(),
        };
        let (idle, stopping) = (config.connection_idle_timeout, stopping.clone());
        let (builder, tls) = (Arc::clone(&builder), tls.clone());
        tasks.spawn(async move {
            match tls {
                None => attend(&builder, stream, service, &link, idle, &stopping).await,
                Some(tls) => {
                    let handshake = tokio::time::timeout(HEADER_TIMEOUT, tls.accept(stream));
                    // A failure here is a client that does not trust the certificate or speaks no TLS.
                    let stream = tokio::select! {
                        stream = handshake => stream,
                        () = link.place.pushed_out() => return,
                        () = stopping.cancelled() => return,
                    };
                    if let Ok(Ok(stream)) = stream {
                        attend(&builder, stream, service, &link, idle, &stopping).await;
                    }
                }
            }
            drop(kept);
        });
    }
    drop(listener);
    tasks.close();
    if tokio::time::timeout(grace, tasks.wait()).await.is_err() {
        tracing::warn!(event = "http.connections_aborted");
    }
}

async fn attend(
    builder: &Builder<TokioExecutor>,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    service: Connection,
    link: &Link,
    idle: Duration,
    stopping: &CancellationToken,
) {
    let service = TowerToHyperService::new(service);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    run(connection, link, idle, stopping).await;
}

/// Ends when the connection does, or when it has to. Dropping the connection closes it.
async fn run(
    connection: impl GracefulConnection,
    link: &Link,
    idle: Duration,
    stopping: &CancellationToken,
) {
    let mut connection = pin!(connection);
    let opened = Instant::now();
    let unused = link.place.unused_since();
    let mut is_stopping = false;
    // Since when the client knows that it should go.
    let mut asked = None;
    loop {
        let since = link.place.unused_since();
        // hyper waits for ever for the first byte, and with HTTP/2 also for the first request.
        let allowed = if since == unused && asked.is_none() {
            idle.min(HEADER_TIMEOUT)
        } else {
            idle
        };
        let end = if link.health_only {
            Some(opened + RESERVE_TIME)
        } else {
            since.map(|since| asked.map_or(since, |asked| since.max(asked)) + allowed)
        };
        let now = Instant::now();
        if end.is_some_and(|end| end <= now) {
            if asked.is_some() || link.health_only {
                return;
            }
            asked = Some(now);
            connection.as_mut().graceful_shutdown();
            continue;
        }
        tokio::select! {
            // An error here is a client that went away or did not speak HTTP.
            _ = connection.as_mut() => return,
            () = link.place.pushed_out() => return,
            () = stopping.cancelled(), if !is_stopping => {
                is_stopping = true;
                connection.as_mut().graceful_shutdown();
            }
            () = tokio::time::sleep_until(end.unwrap_or(now + idle)) => {}
        }
    }
}
