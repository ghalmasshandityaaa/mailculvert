//! Every route comes with an [`Access`]. It is checked before the handler runs, and there is no way to
//! add a route without one.

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{
    body::{Body, HttpBody},
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, Method, header, request::Parts},
    middleware::Next,
    response::Response,
};
use futures_util::StreamExt;
use mailculvert_app::{
    admin::{Credential, CredentialKind},
    identity::{Caller, Session, network},
};
use mailculvert_domain::{
    error::ErrorCode,
    permission::{Permission, Principal},
};

use crate::{
    App,
    edge::{Arrival, Link, is_health, overloaded},
    extract::{MAX_JSON, read_unproven},
    places::{Arriving, Hold, Place},
    problem::Failure,
};

pub const COOKIE: &str = "mc_session";
const CSRF: &str = "x-csrf-token";

/// Who may call a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Anybody. The handler reveals nothing about tenants.
    Public,
    /// A person with a session. For what they do with their own account.
    Member,
    /// Everybody with a session or a token of a service account. The handler shows only what belongs to
    /// the caller.
    SignedIn,
    /// Like [`Access::SignedIn`], with the permission somewhere. The handler then checks the exact scope,
    /// because the use cases demand the proof.
    Needs(Permission),
    /// Somebody outside without a session: a provider that reports events, or the sender of a signed webhook
    /// source. The handler checks the path or the signature.
    Provider,
    /// An API key of a project.
    ApiKey,
}

pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    cookie(headers, COOKIE)
}

pub fn cookie<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    let lines = headers.get_all(header::COOKIE).iter();
    let pairs = lines.flat_map(|line| line.to_str().unwrap_or_default().split(';'));
    pairs
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == wanted).then_some(value))
}

/// Browsers send `Origin` with every request that is not a GET or HEAD. One that names another site,
/// or none, is refused. The host is compared, because behind a proxy that is not configured the
/// scheme is unknown.
fn is_same_origin(parts: &Parts, arrival: &Arrival) -> bool {
    let headers = &parts.headers;
    let text = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let host = parts.uri.authority().map(|authority| authority.as_str());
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

/// How long a verified caller waits for its part when others have all places.
const PATIENCE: Duration = Duration::from_secs(5);

/// Nobody gets one of the places for signed-in people and applications without proof of who they are. Until
/// then a request has only what [`App::check`] or a place among the strangers allows.
pub async fn guard(
    State((app, access)): State<(App, Access)>,
    request: Request,
    next: Next,
) -> Result<Response, Failure> {
    let (mut parts, body) = request.into_parts();
    let arrival = parts.extensions.get::<Arrival>();
    let arrival = arrival.cloned().ok_or(ErrorCode::Internal)?;
    match access {
        // Whoever calls must know the path, and its provider must have signed the call. The handler finds out.
        Access::Provider => return Ok(next.run(Request::from_parts(parts, body)).await),
        Access::Public => return stranger(&app, &arrival, parts, body, next).await,
        _ => {}
    }
    let caller = app.check(prove(&app, access, &mut parts, &arrival));
    let caller = caller.await?;
    let hold = app.verified.enter_fairly(caller, PATIENCE).await;
    let hold = hold.ok_or_else(overloaded)?;
    let connection = Link::hold(&parts.extensions);
    parts.extensions.insert(Memory(Arc::clone(hold.place())));
    let body = Arriving::watch(body, hold.place());
    let response = tokio::select! {
        biased;
        // Only while the handler waits for more of the body, so it is as if the client had gone away.
        () = hold.place().pushed_out() => return Err(overloaded()),
        response = next.run(Request::from_parts(parts, body)) => response,
    };
    Ok(hold_while_sending(response, connection))
}

/// Everything that a stranger can make long is over before the handler begins.
async fn stranger(
    app: &App,
    arrival: &Arrival,
    parts: Parts,
    mut body: Body,
    next: Next,
) -> Result<Response, Failure> {
    let changes_state = changes_state(&parts);
    if changes_state && !is_same_origin(&parts, arrival) {
        return Err(foreign_origin());
    }
    if is_health(parts.uri.path()) {
        return Ok(next.run(Request::from_parts(parts, body)).await);
    }
    let place = app.strangers.enter(network(arrival.source));
    let place = place.ok_or_else(overloaded)?;
    if changes_state {
        let read = read_unproven(app, &place, &parts.headers, body, MAX_JSON as u64);
        body = Body::from(read.await?);
    }
    let _hold = place.hold().ok_or_else(overloaded)?;
    Ok(next.run(Request::from_parts(parts, body)).await)
}

/// A response of unknown length is a stream, which goes on after its handler.
fn hold_while_sending(response: Response, hold: Option<Hold<IpAddr>>) -> Response {
    if response.body().size_hint().exact().is_some() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let pieces = body.into_data_stream().inspect(move |_| {
        let _ = &hold;
    });
    Response::from_parts(parts, Body::from_stream(pieces))
}

fn changes_state(parts: &Parts) -> bool {
    !matches!(parts.method, Method::GET | Method::HEAD)
}

fn foreign_origin() -> Failure {
    Failure::with_detail(
        ErrorCode::PermissionDenied,
        "The request does not come from this site.",
    )
}

/// Finds out who calls and leaves it for the handler. All sessions of a user are the same principal.
async fn prove(
    app: &App,
    access: Access,
    parts: &mut Parts,
    arrival: &Arrival,
) -> Result<Principal, Failure> {
    let headers = &parts.headers;
    if access == Access::ApiKey {
        let key = bearer(headers).ok_or(ErrorCode::AuthenticationRequired)?;
        let access = &app.credentials;
        let checked = access.check(CredentialKind::Api, None, key, arrival.source);
        let credential = Arc::new(checked.await?);
        let verified = Principal::Credential(credential.id);
        parts.extensions.insert(credential);
        return Ok(verified);
    }
    if headers.contains_key(header::AUTHORIZATION) {
        let caller = service_account(app, access, headers, arrival).await?;
        let verified = caller.principal();
        parts.extensions.insert(Authenticated { caller });
        return Ok(verified);
    }

    let changes_state = changes_state(parts);
    if changes_state && !is_same_origin(parts, arrival) {
        return Err(foreign_origin());
    }
    let cookie = session_cookie(headers).ok_or(ErrorCode::AuthenticationRequired)?;
    let visit = arrival.visit(headers);
    let session = app.identity.authenticate(cookie, &visit).await?;
    if changes_state {
        let token = headers.get(CSRF);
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
    let caller = session.caller.clone();
    let verified = caller.principal();
    parts.extensions.insert(Authenticated { caller });
    parts.extensions.insert(session);
    Ok(verified)
}

/// No browser sends a token by itself, so neither origin nor CSRF token are needed. With a cookie it would
/// be unclear who acts.
async fn service_account(
    app: &App,
    access: Access,
    headers: &HeaderMap,
    arrival: &Arrival,
) -> Result<Caller, Failure> {
    if session_cookie(headers).is_some() {
        return Err(Failure::with_detail(
            ErrorCode::AuthenticationFailed,
            "Send either a session cookie or a token, not both.",
        ));
    }
    let token = bearer(headers).ok_or(ErrorCode::AuthenticationRequired)?;
    let caller = app
        .directory
        .authenticate_service(token, arrival.request, arrival.source)
        .await?;
    match access {
        Access::Member => Err(Failure::with_detail(
            ErrorCode::PermissionDenied,
            "This is for members with a session only.",
        )),
        Access::Needs(permission) if !caller.holds(permission) => {
            Err(ErrorCode::PermissionDenied.into())
        }
        _ => Ok(caller),
    }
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

/// A member or a service account.
#[derive(Clone)]
pub struct Authenticated {
    pub caller: Caller,
}

pub struct SignedIn(pub Authenticated);

impl<S: Sync> FromRequestParts<S> for SignedIn {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        left(parts).map(Self)
    }
}

/// The session of a member. Only for routes with [`Access::Member`].
pub struct Member(pub Session);

impl<S: Sync> FromRequestParts<S> for Member {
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

/// Where a handler counts what it keeps of a large body.
#[derive(Clone)]
pub struct Memory(pub Arc<Place<Principal>>);

impl<S: Sync> FromRequestParts<S> for Memory {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        left(parts)
    }
}

impl<S: Sync> FromRequestParts<S> for Arrival {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Failure> {
        left(parts)
    }
}
