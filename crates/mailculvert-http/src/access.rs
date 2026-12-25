//! Every route comes with an [`Access`]. It is checked before the handler runs, and there is no way to
//! add a route without one.

use std::sync::Arc;

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, Method, header, request::Parts},
    middleware::Next,
    response::Response,
};
use mailculvert_app::{
    admin::{Credential, CredentialKind},
    identity::Session,
};
use mailculvert_domain::{error::ErrorCode, permission::Permission};

use crate::{App, edge::Arrival, problem::Failure};

pub const COOKIE: &str = "mc_session";
const CSRF: &str = "x-csrf-token";

/// Who may call a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anybody. The handler reveals nothing about tenants.
    Public,
    /// Everybody with a session. The handler shows only what belongs to the caller.
    SignedIn,
    /// A session that holds the permission somewhere. The handler then checks the exact scope, because
    /// the use cases demand the proof.
    Needs(Permission),
    /// An API key of a project.
    ApiKey,
}

pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    let lines = headers.get_all(header::COOKIE).iter();
    let pairs = lines.flat_map(|line| line.to_str().unwrap_or_default().split(';'));
    pairs
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE).then_some(value))
}

/// Browsers send `Origin` with every request that is not a GET or HEAD. One that names another site,
/// or none, is refused. The host is compared, because behind a proxy that is not configured the
/// scheme is unknown.
fn is_same_origin(request: &Request, arrival: &Arrival) -> bool {
    let headers = request.headers();
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let host = request
        .uri()
        .authority()
        .map(|authority| authority.as_str());
    let (Some(origin), Some(host)) = (text(header::ORIGIN), host.or(text(header::HOST))) else {
        return false;
    };
    let (origin, default_port) = match origin.split_once("://") {
        Some(("https", rest)) => (rest, ":443"),
        Some(("http", rest)) if !arrival.secure => (rest, ":80"),
        _ => return false,
    };
    let strip = |text: &str| {
        let text = text.strip_suffix(default_port).unwrap_or(text);
        text.to_ascii_lowercase()
    };
    strip(origin) == strip(host)
}

pub async fn guard(
    State((app, access)): State<(App, Access)>,
    mut request: Request,
    next: Next,
) -> Result<Response, Failure> {
    let arrival = request.extensions().get::<Arrival>();
    let arrival = arrival.cloned().ok_or(ErrorCode::Internal)?;
    if access == Access::ApiKey {
        let key = bearer(request.headers()).ok_or(ErrorCode::AuthenticationRequired)?;
        let access = &app.credentials;
        let checked = access.check(CredentialKind::Api, None, key, arrival.source);
        let credential = Arc::new(checked.await?);
        request.extensions_mut().insert(credential);
        return Ok(next.run(request).await);
    }

    let changes_state = !matches!(*request.method(), Method::GET | Method::HEAD);
    if changes_state && !is_same_origin(&request, &arrival) {
        return Err(Failure::with_detail(
            ErrorCode::PermissionDenied,
            "The request does not come from this site.",
        ));
    }
    if access == Access::Public {
        return Ok(next.run(request).await);
    }
    let cookie = session_cookie(request.headers()).ok_or(ErrorCode::AuthenticationRequired)?;
    let visit = arrival.visit(request.headers());
    let session = app.identity.authenticate(cookie, &visit).await?;
    if changes_state {
        let token = request.headers().get(CSRF);
        let token = token.and_then(|value| value.to_str().ok());
        if !token.is_some_and(|token| session.accepts_csrf_token(token)) {
            return Err(Failure::with_detail(
                ErrorCode::PermissionDenied,
                "The CSRF token is missing or wrong. Load the page again.",
            ));
        }
    }
    if let Access::Needs(permission) = access
        && !session.caller.holds(permission)
    {
        return Err(ErrorCode::PermissionDenied.into());
    }
    request.extensions_mut().insert(session);
    Ok(next.run(request).await)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, key) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| key.trim())
}

/// Something that [`guard`] or the edge left for the handler. Missing only when the route is
/// registered with the wrong [`Access`].
fn left<T: Clone + Send + Sync + 'static>(parts: &Parts) -> Result<T, Failure> {
    let found = parts.extensions.get::<T>().cloned();
    found.ok_or_else(|| ErrorCode::Internal.into())
}

pub struct SignedIn(pub Session);

impl<S: Sync> FromRequestParts<S> for SignedIn {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        left(parts).map(Self)
    }
}

pub struct Key(pub Arc<Credential>);

impl<S: Sync> FromRequestParts<S> for Key {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        left(parts).map(Self)
    }
}

impl<S: Sync> FromRequestParts<S> for Arrival {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        left(parts)
    }
}
