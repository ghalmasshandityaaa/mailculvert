//! Ways in without a session: passkeys, identity providers, invitations and recovery. A sign-in with a
//! password is in [`crate::sessions`].

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mailculvert_app::identity::{Departure, PasskeyAnswer, Return};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, id::IdentityProviderId};
use serde::Deserialize;
use serde_json::Value;
use utoipa::ToSchema;

use crate::{
    App,
    access::{cookie, session_cookie},
    edge::Arrival,
    extract::{Json, parse_id},
    problem::{Failure, Problem},
    sessions::signed_in,
    views::{self, directory},
};

/// Holds the state of a sign-in at a provider. The page that the provider returns to is one of ours, and
/// sends the answer on from there, so the cookie can be strict.
const FLOW: &str = "mc_flow";
const FLOW_LIFETIME: u32 = 600;

// Does not derive `Debug`, because of the answer. The same holds for the other bodies here.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyResponse {
    /// From the challenge that was answered.
    pub challenge: String,
    /// The `PublicKeyCredential` that the browser returned, with binary values in base64url.
    #[schema(value_type = std::collections::BTreeMap<String, Value>)]
    pub credential: Value,
}

impl From<PasskeyResponse> for PasskeyAnswer {
    fn from(response: PasskeyResponse) -> Self {
        Self {
            challenge: response.challenge,
            credential: response.credential,
        }
    }
}

fn flow_cookie(value: &str, lifetime: u32, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{FLOW}={value}; Path=/api/v1/session; HttpOnly; SameSite=Strict; Max-Age={lifetime}{secure}"
    )
}

pub fn departed(departure: &Departure, arrival: &Arrival) -> Response {
    let cookie = flow_cookie(departure.cookie.expose(), FLOW_LIFETIME, arrival.secure);
    let body = axum::Json(directory::Departure {
        authorization_url: departure.url.to_string(),
    });
    ([(header::SET_COOKIE, cookie)], body).into_response()
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProviderReturn {
    /// The last part of the address that the provider sent the browser to.
    identity_provider_id: String,
    /// The rest is from the query of that address.
    state: String,
    code: String,
    /// The issuer, which some providers add (RFC 9207). It must be passed on when it is there.
    iss: Option<String>,
}

/// Without the cookie nobody asked for this answer in this browser.
pub fn returned(headers: &HeaderMap, body: ProviderReturn) -> Result<Return, Failure> {
    let flow = cookie(headers, FLOW).ok_or(ErrorCode::AuthenticationFailed)?;
    Ok(Return {
        provider: parse_id("identity_provider_id", &body.identity_provider_id)?,
        issuer: body.iss,
        cookie: Secret::new(flow.to_owned()),
        state: body.state,
        code: Secret::new(body.code),
    })
}

/// The browser needs the state no longer.
pub fn arrived(mut response: Response, arrival: &Arrival) -> Response {
    if let Ok(cookie) = flow_cookie("", 0, arrival.secure).parse() {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

/// What the sign-in page can offer.
#[utoipa::path(get, path = "/api/v1/session/options", tag = "session",
    responses((status = 200, body = directory::SignInOptions)))]
pub async fn options(
    State(app): State<App>,
) -> Result<axum::Json<directory::SignInOptions>, Failure> {
    Ok(axum::Json(app.directory.sign_in_options().await?.into()))
}

/// For a passkey, as the only way to sign in, as a second factor, or to confirm who is there. The same for
/// everybody, so it does not say who has an account.
#[utoipa::path(post, path = "/api/v1/session/passkey/challenge", tag = "session",
    responses((status = 200, body = directory::PasskeyChallenge), (status = 409, body = Problem)))]
pub async fn passkey_challenge(
    State(app): State<App>,
) -> Result<axum::Json<directory::PasskeyChallenge>, Failure> {
    Ok(axum::Json(app.identity.passkey_challenge()?.into()))
}

/// Signs in with a passkey alone.
#[utoipa::path(post, path = "/api/v1/session/passkey", tag = "session", request_body = PasskeyResponse,
    responses((status = 200, body = views::Session), (status = 401, body = Problem), (status = 429, body = Problem)))]
pub async fn sign_in_with_passkey(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<PasskeyResponse>,
) -> Result<Response, Failure> {
    let visit = arrival.visit(&headers);
    let cookie = session_cookie(&headers);
    let session = app
        .identity
        .sign_in_with_passkey(body.into(), cookie, &visit);
    Ok(signed_in(&app, StatusCode::OK, &session.await?, &arrival))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BeginProviderSignIn {
    identity_provider_id: String,
    /// The token of an invitation, for somebody without an account here.
    invitation: Option<String>,
}

/// Starts a sign-in at an identity provider.
#[utoipa::path(post, path = "/api/v1/session/oidc", tag = "session", request_body = BeginProviderSignIn,
    responses((status = 200, body = directory::Departure), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn begin_provider_sign_in(
    State(app): State<App>,
    arrival: Arrival,
    Json(body): Json<BeginProviderSignIn>,
) -> Result<Response, Failure> {
    let id: IdentityProviderId = parse_id("identity_provider_id", &body.identity_provider_id)?;
    let departure = app.directory.begin_provider_sign_in(id, body.invitation);
    Ok(departed(&departure.await?, &arrival))
}

/// Finishes it. Every cause of a refusal gives the same answer.
#[utoipa::path(post, path = "/api/v1/session/oidc/complete", tag = "session", request_body = ProviderReturn,
    responses((status = 200, body = views::Session), (status = 401, body = Problem), (status = 409, body = Problem)))]
pub async fn complete_provider_sign_in(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<ProviderReturn>,
) -> Result<Response, Failure> {
    let visit = arrival.visit(&headers);
    let back = returned(&headers, body)?;
    let session = app
        .directory
        .complete_provider_sign_in(back, session_cookie(&headers), &visit)
        .await?;
    let response = signed_in(&app, StatusCode::OK, &session, &arrival);
    Ok(arrived(response, &arrival))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInvitation {
    /// What follows the number sign in the link.
    token: String,
    display_name: String,
    /// At least 12 characters.
    password: String,
}

/// Creates the account that an invitation is for, and signs in. Somebody who has one signs in and uses
/// `/api/v1/invitations/join`.
#[utoipa::path(post, path = "/api/v1/invitations/accept", tag = "invitations", request_body = AcceptInvitation,
    responses((status = 201, body = views::Session), (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn accept_invitation(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<AcceptInvitation>,
) -> Result<Response, Failure> {
    let visit = arrival.visit(&headers);
    let (token, password) = (Secret::new(body.token), Secret::new(body.password));
    let session = app
        .directory
        .accept_invitation(&token, body.display_name, password, &visit)
        .await?;
    Ok(signed_in(&app, StatusCode::CREATED, &session, &arrival))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecoverAdministrator {
    /// From `mailculvert recover-admin`.
    code: String,
    /// Used only when the code creates a new administrator.
    display_name: Option<String>,
    /// At least 12 characters.
    password: String,
}

/// Uses a code from the server's console: sets a new password, removes every other way to sign in to the
/// account, ends its sessions, and signs in.
#[utoipa::path(post, path = "/api/v1/recovery", tag = "setup", request_body = RecoverAdministrator,
    responses((status = 201, body = views::Session), (status = 422, body = Problem)))]
pub async fn recover_administrator(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<RecoverAdministrator>,
) -> Result<Response, Failure> {
    let visit = arrival.visit(&headers);
    let (code, password) = (Secret::new(body.code), Secret::new(body.password));
    let session = app
        .directory
        .recover_administrator(&code, body.display_name, password, &visit)
        .await?;
    Ok(signed_in(&app, StatusCode::CREATED, &session, &arrival))
}
