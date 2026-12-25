//! First run, sign-in and sessions, and what every signed-in user may read.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use mailculvert_app::{
    admin::PROVIDERS,
    identity::{self, FirstAdministrator},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::id::ProjectId;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::{COOKIE, SignedIn, session_cookie},
    edge::Arrival,
    extract::{Json, Query},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views,
};

/// The browser keeps the cookie long after the session has ended, also after signing out. It opens
/// nothing then, but shows that this browser has signed in before, so failed sign-ins of others
/// cannot lock its user out.
const COOKIE_LIFETIME: u32 = 180 * 86_400;

// Does not derive `Debug`, because of the password. The same holds for the next two.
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
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VerifyPassword {
    password: String,
}

fn signed_in(status: StatusCode, signed_in: &identity::SignedIn, arrival: &Arrival) -> Response {
    let cookie = format!(
        "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={COOKIE_LIFETIME}{}",
        signed_in.cookie.expose(),
        if arrival.secure { "; Secure" } else { "" }
    );
    let body = axum::Json(views::Session::from(&signed_in.session));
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
    Ok(signed_in(StatusCode::CREATED, &created, &arrival))
}

/// Signs in with a password. Every cause of a refusal gives the same answer.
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
    let cookie = session_cookie(&headers);
    let created = app
        .identity
        .sign_in(&body.email, password, cookie, &visit)
        .await?;
    Ok(signed_in(StatusCode::OK, &created, &arrival))
}

/// The current session, with the CSRF token.
#[utoipa::path(get, path = "/api/v1/session", tag = "session",
    responses((status = 200, body = views::Session), (status = 401, body = Problem)))]
pub async fn read_session(SignedIn(session): SignedIn) -> axum::Json<views::Session> {
    axum::Json(views::Session::from(&session))
}

/// Confirms the password again, for actions that need a recent verification.
#[utoipa::path(post, path = "/api/v1/session/verify", tag = "session", request_body = VerifyPassword,
    responses((status = 204), (status = 401, body = Problem), (status = 429, body = Problem)))]
pub async fn verify(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    arrival: Arrival,
    headers: HeaderMap,
    Json(body): Json<VerifyPassword>,
) -> Result<StatusCode, Failure> {
    let visit = arrival.visit(&headers);
    let password = Secret::new(body.password);
    app.identity.verify(&session, password, &visit).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(delete, path = "/api/v1/session", tag = "session",
    responses((status = 204), (status = 401, body = Problem)))]
pub async fn sign_out(
    State(app): State<App>,
    SignedIn(session): SignedIn,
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
    #[serde(skip_serializing)]
    limit: Option<u32>,
    #[serde(skip_serializing)]
    cursor: Option<String>,
}

/// The projects in which the caller has any grant.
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
            id: project.id.to_string(),
            workspace_id: project.workspace.to_string(),
            name: project.name,
            environments,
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
