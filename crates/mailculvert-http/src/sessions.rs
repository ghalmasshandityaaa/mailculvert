//! First run, sign-in and sessions, and what every signed-in user may read.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mailculvert_app::{
    admin::PROVIDERS,
    identity::{self, Factor, FirstAdministrator},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::id::ProjectId;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::{COOKIE, Member, SignedIn, session_cookie},
    edge::Arrival,
    entry::PasskeyResponse,
    extract::{Json, Query},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views,
};

/// The browser keeps the cookie long after the session has ended, also after signing out. It opens
/// nothing then, but shows that this browser has signed in before, so failed sign-ins of others
/// cannot lock its user out.
const COOKIE_LIFETIME: u32 = 180 * 86_400;

// Does not derive `Debug`, because of the password. The same holds for the next ones.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateAdministrator {
    /// From `mailculvert setup-code`.
    code: String,
    email: String,
    display_name: String,
    /// At least 12 characters.
    password: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    email: String,
    password: String,
    /// From the authenticator app, or a recovery code. For somebody with a second factor, this or `passkey`
    /// is needed. An answer never says that only this was missing.
    code: Option<String>,
    passkey: Option<PasskeyResponse>,
}

/// Somebody with a second factor must give `code` or `passkey`; the others give the password.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    password: Option<String>,
    code: Option<String>,
    passkey: Option<PasskeyResponse>,
}

fn factor(
    code: Option<String>,
    passkey: Option<PasskeyResponse>,
) -> Result<Option<Factor>, Failure> {
    match (code, passkey) {
        (Some(_), Some(_)) => Err(Failure::field(
            "passkey",
            "too_many",
            "Give either a code or a passkey.",
        )),
        (code, None) => Ok(code.map(Secret::new).map(Factor::Code)),
        (None, passkey) => Ok(passkey.map(|passkey| Factor::Passkey(passkey.into()))),
    }
}

pub fn signed_in(
    app: &App,
    status: StatusCode,
    signed_in: &identity::SignedIn,
    arrival: &Arrival,
) -> Response {
    let cookie = format!(
        "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={COOKIE_LIFETIME}{}",
        signed_in.cookie.expose(),
        if arrival.secure { "; Secure" } else { "" }
    );
    let body = axum::Json(views::Session::new(&signed_in.session, app.time_zone()));
    (status, [(header::SET_COOKIE, cookie)], body).into_response()
}

/// How far the installation is. Without a session only `needs_admin` or `complete`.
#[utoipa::path(get, path = "/api/v1/setup", tag = "setup", responses((status = 200, body = views::Setup)))]
pub async fn setup_state(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
) -> Result<axum::Json<views::Setup>, Failure> {
    let state = if !app.identity.has_administrator().await? {
        views::SetupState::NeedsAdmin
    } else {
        let visit = arrival.visit(&headers);
        let session = match session_cookie(&headers) {
            Some(cookie) => app.identity.recheck(cookie, &visit).await.ok(),
            None => None,
        };
        match session {
            Some(_) => {
                let progress = app.admin.setup_progress(app.clock.now()).await?;
                mailculvert_app::admin::SetupState::from(progress).into()
            }
            None => views::SetupState::Complete,
        }
    };
    Ok(axum::Json(views::Setup { state }))
}

/// Creates the first administrator and signs in.
#[utoipa::path(post, path = "/api/v1/setup/admin", tag = "setup", request_body = CreateAdministrator,
    responses((status = 201, body = views::Session), (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn create_administrator(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<CreateAdministrator>,
) -> Result<Response, Failure> {
    let request = FirstAdministrator {
        code: Secret::new(body.code),
        email: body.email,
        display_name: body.display_name,
        password: Secret::new(body.password),
    };
    let visit = arrival.visit(&headers);
    let created = app
        .identity
        .create_first_administrator(request, &visit)
        .await?;
    Ok(signed_in(&app, StatusCode::CREATED, &created, &arrival))
}

/// Signs in with a password, and the second factor of whoever has one. Every cause of a refusal gives the same answer.
#[utoipa::path(post, path = "/api/v1/session", tag = "session", request_body = SignIn,
    responses((status = 200, body = views::Session), (status = 401, body = Problem), (status = 429, body = Problem)))]
pub async fn sign_in(
    State(app): State<App>,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<SignIn>,
) -> Result<Response, Failure> {
    let visit = arrival.visit(&headers);
    let password = Secret::new(body.password);
    let factor = factor(body.code, body.passkey)?;
    let cookie = session_cookie(&headers);
    let created = app
        .identity
        .sign_in_with_factor(&body.email, password, factor, cookie, &visit)
        .await?;
    Ok(signed_in(&app, StatusCode::OK, &created, &arrival))
}

/// The current session, with the CSRF token.
#[utoipa::path(get, path = "/api/v1/session", tag = "session",
    responses((status = 200, body = views::Session), (status = 401, body = Problem)))]
pub async fn read_session(
    State(app): State<App>,
    Member(session): Member,
) -> axum::Json<views::Session> {
    axum::Json(views::Session::new(&session, app.time_zone()))
}

/// Confirms who is there, for actions that need a recent verification. Also shows the second factor in a
/// session that began without it.
#[utoipa::path(post, path = "/api/v1/session/verify", tag = "session", request_body = Verification,
    responses((status = 204), (status = 401, body = Problem), (status = 429, body = Problem)))]
pub async fn verify(
    State(app): State<App>,
    Member(session): Member,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<Verification>,
) -> Result<StatusCode, Failure> {
    let visit = arrival.visit(&headers);
    let factor = factor(body.code, body.passkey)?;
    let password = body.password.map(Secret::new);
    app.identity
        .verify(&session, password, factor, &visit)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/api/v1/session", tag = "session",
    responses((status = 204), (status = 401, body = Problem)))]
pub async fn sign_out(
    State(app): State<App>,
    Member(session): Member,
    arrival: Arrival,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    let visit = arrival.visit(&headers);
    app.identity.sign_out(&session, &visit).await?;
    app.admin.changes().session_ended(session.id);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ProjectQuery {
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// The projects in which the caller has any grant, archived ones included.
#[utoipa::path(get, path = "/api/v1/projects", tag = "projects", params(ProjectQuery),
    responses((status = 200, body = Page<views::Project>)))]
pub async fn projects(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ProjectQuery>,
) -> Result<axum::Json<Page<views::Project>>, Failure> {
    let paging = Paging::new(&("projects", &query), query.limit)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<ProjectId>().ok())?;
    let projects = app.admin.projects(&session.caller, after, paging.fetch());
    let page = paging.page(
        projects.await?,
        |(project, _)| project.id.to_string(),
        |(project, environments)| views::Project {
            environments,
            ..project.into()
        },
    );
    Ok(axum::Json(page))
}

/// What can be configured for each kind of provider.
#[utoipa::path(get, path = "/api/v1/providers", tag = "accounts",
    responses((status = 200, body = Page<views::ProviderManifest>)))]
pub async fn providers() -> axum::Json<Page<views::ProviderManifest>> {
    axum::Json(whole(PROVIDERS.iter().map(Into::into).collect()))
}
