//! What members do with their own account: password, second factors, sessions, links.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::id::{EventId, IdentityLinkId, PasskeyId, SessionId};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::Member,
    edge::Arrival,
    entry::{PasskeyResponse, ProviderReturn, arrived, departed, returned},
    extract::{Id, Json, Query, parse_id, parse_position},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{directory as views, time},
};

// Does not derive `Debug`, because of the passwords. The same holds for the other bodies here.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangePassword {
    /// Needed unless the user never had one.
    current_password: Option<String>,
    /// At least 12 characters.
    new_password: String,
}

/// Ends every other session.
#[utoipa::path(post, path = "/api/v1/session/password", tag = "session", request_body = ChangePassword,
    responses((status = 204), (status = 401, body = Problem), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn change_password(
    State(app): State<App>,
    Member(session): Member,
    Json(body): Json<ChangePassword>,
) -> Result<StatusCode, Failure> {
    let current = body.current_password.map(Secret::new);
    let new = Secret::new(body.new_password);
    app.directory
        .change_password(&session, current, new)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/session/factors", tag = "session",
    responses((status = 200, body = views::Factors), (status = 403, body = Problem)))]
pub async fn factors(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<views::Factors>, Failure> {
    Ok(axum::Json(app.directory.factors(&session).await?.into()))
}

/// Starts to set up an authenticator app. Nothing changes until its first code is confirmed.
#[utoipa::path(post, path = "/api/v1/session/totp", tag = "session",
    responses((status = 200, body = views::TotpEnrollment), (status = 403, body = Problem)))]
pub async fn enroll_totp(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<views::TotpEnrollment>, Failure> {
    let enrollment = app.directory.enroll_totp(&session)?;
    Ok(axum::Json(views::TotpEnrollment {
        challenge: enrollment.challenge,
        secret: enrollment.secret.expose().clone(),
        url: enrollment.url.expose().clone(),
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmTotp {
    challenge: String,
    code: String,
}

/// Turns the authenticator app on. An earlier one stops working.
#[utoipa::path(post, path = "/api/v1/session/totp/confirm", tag = "session", request_body = ConfirmTotp,
    responses((status = 200, body = views::Enrolled), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn confirm_totp(
    State(app): State<App>,
    Member(session): Member,
    Json(body): Json<ConfirmTotp>,
) -> Result<axum::Json<views::Enrolled>, Failure> {
    let code = Secret::new(body.code);
    let codes = app.directory.confirm_totp(&session, &body.challenge, code);
    Ok(axum::Json(codes.await?.into()))
}

#[utoipa::path(delete, path = "/api/v1/session/totp", tag = "session",
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn remove_totp(
    State(app): State<App>,
    Member(session): Member,
) -> Result<StatusCode, Failure> {
    app.directory.remove_totp(&session).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(post, path = "/api/v1/session/passkeys/challenge", tag = "session",
    responses((status = 200, body = views::PasskeyChallenge), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn enroll_passkey(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<views::PasskeyChallenge>, Failure> {
    let challenge = app.directory.enroll_passkey(&session).await?;
    Ok(axum::Json(challenge.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddPasskey {
    /// Such as the device it is on.
    name: String,
    passkey: PasskeyResponse,
}

#[utoipa::path(post, path = "/api/v1/session/passkeys", tag = "session", request_body = AddPasskey,
    responses((status = 201, body = views::Enrolled), (status = 403, body = Problem), (status = 409, body = Problem),
        (status = 422, body = Problem)))]
pub async fn confirm_passkey(
    State(app): State<App>,
    Member(session): Member,
    Json(body): Json<AddPasskey>,
) -> Result<(StatusCode, axum::Json<views::Enrolled>), Failure> {
    let answer = body.passkey.into();
    let (_, codes) = app
        .directory
        .confirm_passkey(&session, body.name, answer)
        .await?;
    Ok((StatusCode::CREATED, axum::Json(codes.into())))
}

#[utoipa::path(delete, path = "/api/v1/session/passkeys/{id}", tag = "session", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn remove_passkey(
    State(app): State<App>,
    Member(session): Member,
    Id(id): Id<PasskeyId>,
) -> Result<StatusCode, Failure> {
    app.directory.remove_passkey(&session, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ten new recovery codes. The old ones stop working.
#[utoipa::path(post, path = "/api/v1/session/recovery-codes", tag = "session",
    responses((status = 200, body = views::Enrolled), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn renew_recovery_codes(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<views::Enrolled>, Failure> {
    let codes = app.directory.renew_recovery_codes(&session).await?;
    Ok(axum::Json(Some(codes).into()))
}

/// The caller's sessions, newest first.
#[utoipa::path(get, path = "/api/v1/sessions", tag = "session",
    responses((status = 200, body = Page<views::OpenSession>), (status = 403, body = Problem)))]
pub async fn sessions(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<Page<views::OpenSession>>, Failure> {
    let open = app.directory.sessions(&session).await?.into_iter();
    let open = open.map(|other| views::OpenSession {
        id: other.id.to_string(),
        current: other.id == session.id,
        created_at: time(other.created_at),
        last_seen_at: time(other.last_seen_at),
        expires_at: time(other.expires_at),
        source: other.source,
        user_agent: other.user_agent,
    });
    Ok(axum::Json(whole(open.collect())))
}

#[utoipa::path(delete, path = "/api/v1/sessions/{id}", tag = "session", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn revoke_session(
    State(app): State<App>,
    Member(session): Member,
    Id(id): Id<SessionId>,
) -> Result<StatusCode, Failure> {
    app.directory.revoke_sessions(&session, Some(id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends all sessions of the caller but the current one.
#[utoipa::path(delete, path = "/api/v1/sessions", tag = "session",
    responses((status = 204), (status = 403, body = Problem)))]
pub async fn revoke_other_sessions(
    State(app): State<App>,
    Member(session): Member,
) -> Result<StatusCode, Failure> {
    app.directory.revoke_sessions(&session, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// The caller's sign-ins, also failed ones, newest first.
#[utoipa::path(get, path = "/api/v1/session/history", tag = "session", params(HistoryQuery),
    responses((status = 200, body = Page<views::SignInEvent>), (status = 403, body = Problem)))]
pub async fn history(
    State(app): State<App>,
    Member(session): Member,
    Query(query): Query<HistoryQuery>,
) -> Result<axum::Json<Page<views::SignInEvent>>, Failure> {
    let paging = Paging::new(&("sign_ins", &query), query.limit)?;
    let before = paging.position(query.cursor.as_deref(), parse_position::<EventId>)?;
    let logins = app.directory.history(&session, before, paging.fetch());
    let position = |login: &mailculvert_app::identity::PastLogin| {
        format!("{}/{}", login.at.as_micros(), login.id)
    };
    Ok(axum::Json(paging.page(logins.await?, position, Into::into)))
}

/// Accounts at identity providers that open the caller's account.
#[utoipa::path(get, path = "/api/v1/session/identities", tag = "session",
    responses((status = 200, body = Page<views::IdentityLink>), (status = 403, body = Problem)))]
pub async fn links(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<Page<views::IdentityLink>>, Failure> {
    let links = app.directory.links(&session).await?.into_iter();
    Ok(axum::Json(whole(links.map(Into::into).collect())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BeginLink {
    identity_provider_id: String,
}

/// Starts to link an account at a provider to the caller.
#[utoipa::path(post, path = "/api/v1/session/identities", tag = "session", request_body = BeginLink,
    responses((status = 200, body = views::Departure), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn begin_link(
    State(app): State<App>,
    Member(session): Member,
    arrival: Arrival,
    Json(body): Json<BeginLink>,
) -> Result<Response, Failure> {
    let id = parse_id("identity_provider_id", &body.identity_provider_id)?;
    let departure = app.directory.begin_link(&session, id).await?;
    Ok(departed(&departure, &arrival))
}

#[utoipa::path(post, path = "/api/v1/session/identities/complete", tag = "session", request_body = ProviderReturn,
    responses((status = 204), (status = 401, body = Problem), (status = 409, body = Problem)))]
pub async fn complete_link(
    State(app): State<App>,
    Member(session): Member,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<ProviderReturn>,
) -> Result<Response, Failure> {
    let back = returned(&headers, body)?;
    app.directory.complete_link(&session, back).await?;
    Ok(arrived(StatusCode::NO_CONTENT.into_response(), &arrival))
}

#[utoipa::path(delete, path = "/api/v1/session/identities/{id}", tag = "session", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn unlink(
    State(app): State<App>,
    Member(session): Member,
    Id(id): Id<IdentityLinkId>,
) -> Result<StatusCode, Failure> {
    app.directory.unlink(&session, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinInvitation {
    token: String,
}

/// Accepts an invitation for the address of the caller.
#[utoipa::path(post, path = "/api/v1/invitations/join", tag = "invitations", request_body = JoinInvitation,
    responses((status = 204), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn join(
    State(app): State<App>,
    Member(session): Member,
    Json(body): Json<JoinInvitation>,
) -> Result<StatusCode, Failure> {
    let token = Secret::new(body.token);
    app.directory.join(&session, &token).await?;
    Ok(StatusCode::NO_CONTENT)
}
