//! The HTTP/1.1 client for providers, webhooks and alerts. It connects only through [`Egress`],
//! reads no proxy settings, and keeps no cookies.

mod pool;
#[cfg(test)]
mod tests;

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::{
    body::Incoming,
    client::conn::http1::{self, SendRequest},
    header,
};
use hyper_util::rt::TokioIo;
use mailculvert_app::ports::CommitPoint;
use mailculvert_domain::state::RecipientOutcome;
use mailculvert_smtp::BoxStream;
use rustls::{
    ClientConfig,
    pki_types::{CertificateDer, ServerName},
};
use rustls_platform_verifier::Verifier;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;
use url::{Host, Position, Url};

pub use hyper::{
    HeaderMap, Method, StatusCode,
    header::{HeaderValue, InvalidHeaderValue},
};

use crate::egress::{Destination, Egress, EgressError, host_text, parse_host};
use pool::Pool;

const TLS_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REDIRECTS: usize = 5;
const MAX_HEAD: usize = 64 * 1024;

/// Deliberately without `Debug`: the URL, the headers and the body can hold credentials.
#[derive(Clone)]
pub struct HttpRequest {
    pub method: Method,
    /// `http` is possible only to an allowed internal destination.
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Bytes,
}

#[derive(Clone, Copy, Debug)]
pub struct HttpLimits {
    /// From the first byte of the request to the last byte of the response.
    pub time: Duration,
    /// Bytes of the response body.
    pub body: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("the URL cannot be used: {0}")]
    Url(&'static str),
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("the TLS handshake failed: {0}")]
    Tls(#[source] std::io::Error),
    #[error("the TLS handshake took too long")]
    TlsTimeout,
    #[error("the commit point was refused")]
    CommitRefused,
    #[error("the server closed the connection before the request")]
    NotWritten,
    #[error("the connection ended without a response")]
    NoResponse,
    #[error("the response took too long")]
    ResponseTimeout,
    #[error("the redirect is not followed: {0}")]
    Redirect(&'static str),
}

impl HttpError {
    /// What this means for a message: unknown as soon as any byte of the request may have reached
    /// the server.
    pub const fn outcome(&self) -> RecipientOutcome {
        match self {
            Self::Url(_)
            | Self::Egress(_)
            | Self::Tls(_)
            | Self::TlsTimeout
            | Self::CommitRefused
            | Self::NotWritten => RecipientOutcome::PreSubmissionFailure,
            Self::NoResponse | Self::ResponseTimeout | Self::Redirect(_) => {
                RecipientOutcome::Unknown
            }
        }
    }
}

/// The status had already arrived, so whether the server accepted the request is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BodyError {
    #[error("the response is too large")]
    TooLarge,
    #[error("the response took too long")]
    Timeout,
    #[error("the connection ended within the response")]
    Interrupted,
}

/// Where a connection leads. Requests share a connection only when all of it is equal.
#[derive(Clone, PartialEq, Eq)]
struct Origin {
    is_https: bool,
    host: Host,
    port: u16,
}

impl Origin {
    fn of(url: &Url) -> Result<Self, HttpError> {
        let is_https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(HttpError::Url("only https and http are supported")),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(HttpError::Url(
                "it must not contain a user name or password",
            ));
        }
        let host = parse_host(url.host_str().unwrap_or_default())?;
        let port = url.port_or_known_default();
        Ok(Self {
            is_https,
            host,
            port: port.ok_or(HttpError::Url("it has no port"))?,
        })
    }
}

/// Dropping it closes the connection at once, whatever is still on its way.
struct Connection {
    sender: SendRequest<Full<Bytes>>,
    _driver: AbortOnDropHandle<()>,
}

struct Shared {
    egress: Egress,
    tls: TlsConnector,
    limits: HttpLimits,
    pool: Arc<Pool>,
}

/// Clones share the idle connections.
#[derive(Clone)]
pub struct HttpClient(Arc<Shared>);

impl HttpClient {
    /// Trusts the system's certificate authorities, which it reads from disk, and `authorities`.
    pub fn new(
        egress: Egress,
        authorities: Vec<CertificateDer<'static>>,
        limits: HttpLimits,
    ) -> Result<Self, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Verifier::new_with_extra_roots(authorities, Arc::clone(&provider))?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            // The name is about custom verifiers in general; this one checks everything.
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self(Arc::new(Shared {
            egress,
            tls: TlsConnector::from(Arc::new(config)),
            limits,
            pool: Arc::default(),
        })))
    }

    /// For a request that makes a provider accept a message. `commit` runs once, after the
    /// connection including TLS is established and before the first byte of the request.
    ///
    /// When the server turns out to have closed the connection and nothing of the request was
    /// written, it goes out on one new connection instead. As soon as writing has started, a
    /// failure is final and [`HttpError::outcome`] is unknown.
    pub async fn send(
        &self,
        request: HttpRequest,
        commit: &mut dyn CommitPoint,
    ) -> Result<HttpResponse, HttpError> {
        self.exchange(request, Some(commit)).await
    }

    /// For a request that is not tied to a message. A redirect is returned like any response.
    pub async fn fetch(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.exchange(request, None).await
    }

    /// Like [`Self::fetch`], but follows up to five redirects. Another origin gets neither the
    /// body nor any header but `Accept` and `User-Agent`.
    pub async fn fetch_following(
        &self,
        mut request: HttpRequest,
    ) -> Result<HttpResponse, HttpError> {
        for _ in 0..=MAX_REDIRECTS {
            let response = self.fetch(request.clone()).await?;
            if !request.redirect(&response)? {
                return Ok(response);
            }
        }
        Err(HttpError::Redirect("there are too many"))
    }

    async fn exchange(
        &self,
        request: HttpRequest,
        commit: Option<&mut dyn CommitPoint>,
    ) -> Result<HttpResponse, HttpError> {
        let origin = Origin::of(&request.url)?;
        let mut request = request.into_message()?;
        let mut connection = match self.0.pool.take(&origin) {
            Some(connection) => connection,
            None => self.connect(&origin).await?,
        };
        if let Some(commit) = commit {
            let committed = commit.commit().await;
            committed.map_err(|_| HttpError::CommitRefused)?;
        }
        let mut may_reconnect = true;
        loop {
            let deadline = Instant::now() + self.0.limits.time;
            let sending = connection.sender.try_send_request(request);
            let mut error = match timeout_at(deadline, sending).await {
                Ok(Ok(response)) => {
                    let (head, body) = response.into_parts();
                    return Ok(HttpResponse {
                        status: head.status,
                        headers: head.headers,
                        body,
                        client: self.clone(),
                        origin,
                        connection,
                        deadline,
                    });
                }
                Ok(Err(error)) => error,
                Err(_) => return Err(HttpError::ResponseTimeout),
            };
            // hyper gives the request back only if it never began to write it.
            request = error.take_message().ok_or(HttpError::NoResponse)?;
            if !std::mem::take(&mut may_reconnect) {
                return Err(HttpError::NotWritten);
            }
            connection = self.connect(&origin).await?;
        }
    }

    async fn connect(&self, origin: &Origin) -> Result<Connection, HttpError> {
        let host = host_text(&origin.host);
        let to = Destination {
            host: &host,
            port: origin.port,
            internal_only: !origin.is_https,
        };
        let stream = self.0.egress.open(to).await?;
        let stream: BoxStream = if origin.is_https {
            let name = ServerName::try_from(host);
            let name = name.map_err(|_| HttpError::Url("the host is not a valid name"))?;
            let handshake = timeout(TLS_TIMEOUT, self.0.tls.connect(name, stream)).await;
            let stream = handshake.map_err(|_| HttpError::TlsTimeout)?;
            Box::new(stream.map_err(HttpError::Tls)?)
        } else {
            Box::new(stream)
        };
        // Sends nothing.
        let (sender, connection) = http1::Builder::new()
            .max_buf_size(MAX_HEAD)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| HttpError::NotWritten)?;
        let driver = tokio::spawn(async move {
            // The sender gets the error too.
            let _ = connection.await;
        });
        Ok(Connection {
            sender,
            _driver: AbortOnDropHandle::new(driver),
        })
    }
}

impl HttpRequest {
    /// What the `Host` header will be, for signatures that cover it.
    pub(crate) fn host_header(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        HeaderValue::from_str(&self.url[Position::BeforeHost..Position::AfterPort])
    }

    fn into_message(self) -> Result<hyper::Request<Full<Bytes>>, HttpError> {
        const UNUSABLE: HttpError = HttpError::Url("it is not valid in a request");
        let host = self.host_header().map_err(|_| UNUSABLE)?;
        let mut message = hyper::Request::new(Full::new(self.body));
        *message.method_mut() = self.method;
        let target = &self.url[Position::BeforePath..Position::AfterQuery];
        *message.uri_mut() = target.parse().map_err(|_| UNUSABLE)?;
        let headers = message.headers_mut();
        *headers = self.headers;
        // hyper frames the message. A header that contradicts it could smuggle a second request
        // into a shared connection.
        for name in [
            header::CONNECTION,
            header::CONTENT_LENGTH,
            header::TE,
            header::TRAILER,
            header::TRANSFER_ENCODING,
            header::UPGRADE,
        ] {
            headers.remove(name);
        }
        headers.insert(header::HOST, host);
        Ok(message)
    }

    /// Turns this into the request that the redirect asks for; `false` if it is not a redirect.
    fn redirect(&mut self, response: &HttpResponse) -> Result<bool, HttpError> {
        let status = response.status.as_u16();
        let location = match (status, response.headers.get(header::LOCATION)) {
            (301 | 302 | 303 | 307 | 308, Some(location)) => location,
            _ => return Ok(false),
        };
        let next = location.to_str().ok().and_then(|l| self.url.join(l).ok());
        let next = next.ok_or(HttpError::Redirect("its target is not a valid URL"))?;
        if self.url.scheme() == "https" && next.scheme() != "https" {
            return Err(HttpError::Redirect("it leaves https"));
        }
        // RFC 9110 sections 15.4.2 to 15.4.4.
        if (status == 303 && self.method != Method::HEAD)
            || (matches!(status, 301 | 302) && self.method == Method::POST)
        {
            self.method = Method::GET;
            self.body = Bytes::new();
            for name in [
                header::CONTENT_TYPE,
                header::CONTENT_ENCODING,
                header::CONTENT_LANGUAGE,
                header::CONTENT_LOCATION,
            ] {
                self.headers.remove(name);
            }
        }
        if Origin::of(&next)? != Origin::of(&self.url)? {
            if !self.body.is_empty() {
                return Err(HttpError::Redirect(
                    "it would send the body to another host",
                ));
            }
            // Every provider has its own header for its key, so only harmless ones are kept.
            let harmless = [header::ACCEPT, header::USER_AGENT];
            let kept = harmless.map(|name| (self.headers.remove(&name), name));
            self.headers.clear();
            for (value, name) in kept {
                if let Some(value) = value {
                    self.headers.insert(name, value);
                }
            }
        }
        self.url = next;
        Ok(true)
    }
}

/// Dropping it before the body was read closes the connection.
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    body: Incoming,
    client: HttpClient,
    origin: Origin,
    connection: Connection,
    deadline: Instant,
}

impl HttpResponse {
    pub async fn body(mut self) -> Result<Bytes, BodyError> {
        let shared = &self.client.0;
        let body = Limited::new(self.body, shared.limits.body).collect();
        let body = match timeout_at(self.deadline, body).await {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(error)) if error.is::<LengthLimitError>() => return Err(BodyError::TooLarge),
            Ok(Err(_)) => return Err(BodyError::Interrupted),
            Err(_) => return Err(BodyError::Timeout),
        };
        // An error means that the server wants the connection closed.
        let ready = timeout_at(self.deadline, self.connection.sender.ready()).await;
        if let Ok(Ok(())) = ready {
            shared.pool.put(self.origin, self.connection);
        }
        Ok(body)
    }
}
