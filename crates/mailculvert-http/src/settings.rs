//! Settings that change while the gateway runs, the start-up configuration beside them, and both ways of the
//! configuration as a file.

use axum::{
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use mailculvert_app::{
    configuration::ConfigurationFile,
    identity::{Proof, right},
    operate::Reason,
    settings::SettingsChange,
};
use mailculvert_domain::{error::ErrorCode, permission::Scope};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::{Authenticated, SignedIn},
    extract::{Json, Query, read_json, required_if_match},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::settings as views,
};

/// Of a configuration with everything in it.
const MAX_FILE: usize = 8 * 1024 * 1024;

fn allowed(session: &Authenticated) -> Result<Proof<'_, right::SettingsManage>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    Ok(proof)
}

/// The settings that count in every gateway, and which of them this one overrides.
#[utoipa::path(get, path = "/api/v1/settings", tag = "settings",
    responses((status = 200, body = views::CurrentSettings), (status = 403, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::CurrentSettings>, Failure> {
    let proof = allowed(&session)?;
    let stored = app.settings.current(&proof).await?;
    let view = views::CurrentSettings::new(stored, app.settings.startup(&proof));
    Ok(axum::Json(view))
}

/// The configuration that this gateway was started with. A secret or an address of a database is only `set`.
#[utoipa::path(get, path = "/api/v1/settings/startup", tag = "settings",
    responses((status = 200, body = Page<views::StartupValue>), (status = 403, body = Problem)))]
pub async fn startup(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<Page<views::StartupValue>>, Failure> {
    let startup = app.settings.startup(&allowed(&session)?);
    let values = startup.settings.iter().map(Into::into);
    Ok(axum::Json(whole(values.collect())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeSettings {
    /// Only what changes, by section and name: `{"retention": {"body_days": 7}}`.
    #[schema(value_type = Object)]
    changes: Map<String, Value>,
    /// Kept with the version and in the audit trail, so without personal data.
    reason: String,
}

/// Makes a new version. Every gateway follows it within seconds.
#[utoipa::path(patch, path = "/api/v1/settings", tag = "settings", request_body = ChangeSettings,
    params(("If-Match" = String, Header)),
    responses((status = 200, body = views::CurrentSettings), (status = 403, body = Problem), (status = 412, body = Problem),
        (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    headers: HeaderMap,
    Json(body): Json<ChangeSettings>,
) -> Result<axum::Json<views::CurrentSettings>, Failure> {
    let change = SettingsChange::Values(body.changes);
    save(&app, &session, &headers, change, &body.reason).await
}

async fn save(
    app: &App,
    session: &Authenticated,
    headers: &HeaderMap,
    change: SettingsChange,
    reason: &str,
) -> Result<axum::Json<views::CurrentSettings>, Failure> {
    let proof = allowed(session)?;
    let (based_on, reason) = (required_if_match(headers)?, Reason::parse(reason)?);
    let saved = app
        .settings
        .change(&proof, based_on, change, reason)
        .await?;
    let view = views::CurrentSettings::new(saved, app.settings.startup(&proof));
    Ok(axum::Json(view))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewSettings {
    /// As in the change.
    #[schema(value_type = Option<Object>)]
    changes: Option<Map<String, Value>>,
    /// Instead of `changes`: what going back to this version would do.
    version: Option<i64>,
}

/// What would change, and what would be deleted because of it. Changes nothing.
#[utoipa::path(post, path = "/api/v1/settings/preview", tag = "settings", request_body = PreviewSettings,
    responses((status = 200, body = views::SettingsEffects), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn preview(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<PreviewSettings>,
) -> Result<axum::Json<views::SettingsEffects>, Failure> {
    let change = match (body.changes, body.version) {
        (Some(changes), None) => SettingsChange::Values(changes),
        (None, Some(version)) => SettingsChange::Version(version),
        _ => {
            let message = "Give either changes or a version.";
            return Err(Failure::field("changes", "invalid", message));
        }
    };
    let found = app.settings.preview(&allowed(&session)?, change).await?;
    Ok(axum::Json(found.into()))
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct VersionQuery {
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// Newest first, each with what it changed.
#[utoipa::path(get, path = "/api/v1/settings/versions", tag = "settings", params(VersionQuery),
    responses((status = 200, body = Page<views::SettingsVersion>), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn versions(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<VersionQuery>,
) -> Result<axum::Json<Page<views::SettingsVersion>>, Failure> {
    let paging = Paging::new(&("settings", &query), query.limit)?;
    let before = paging.position(query.cursor.as_deref(), |version| version.parse().ok())?;
    let found = app
        .settings
        .versions(&allowed(&session)?, before, paging.fetch())
        .await?;
    let page = paging.page(found, |(stored, _)| stored.version.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreSettings {
    reason: String,
}

/// Goes back to the values of an earlier version, 0 for the defaults. That makes a new version.
#[utoipa::path(post, path = "/api/v1/settings/versions/{version}/restore", tag = "settings", request_body = RestoreSettings,
    params(("version" = i64, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::CurrentSettings), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn restore(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Path(version): Path<String>,
    headers: HeaderMap,
    Json(body): Json<RestoreSettings>,
) -> Result<axum::Json<views::CurrentSettings>, Failure> {
    let version = version.parse().map_err(|_| ErrorCode::NotFound)?;
    let change = SettingsChange::Version(version);
    save(&app, &session, &headers, change, &body.reason).await
}

// The file --------------------------------------------------------------------------------

/// Settings, provider accounts without secrets, routing policies and limits, as a file for another installation.
/// Also needs `provider.manage`, `route.manage` and `quota.manage` for the whole instance.
#[utoipa::path(get, path = "/api/v1/configuration/export", tag = "settings",
    responses((status = 200, body = Object), (status = 403, body = Problem)))]
pub async fn export(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<Response, Failure> {
    let file = app.configuration.export(&allowed(&session)?).await?;
    let mut response = axum::Json(file).into_response();
    let name = HeaderValue::from_static("attachment; filename=\"configuration.json\"");
    response
        .headers_mut()
        .insert(header::CONTENT_DISPOSITION, name);
    Ok(response)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewImport {
    /// As it was exported.
    #[schema(value_type = Object)]
    file: Value,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportConfiguration {
    #[schema(value_type = Object)]
    file: Value,
    /// From the preview of this file.
    fingerprint: String,
    reason: String,
}

fn file(value: Value) -> Result<ConfigurationFile, Failure> {
    serde_json::from_value(value).map_err(|_| {
        let message = "This is not a configuration that a gateway of this version has exported.";
        Failure::field("file", "invalid", message)
    })
}

/// Checks the file as a whole and names everything that is wrong. Changes nothing.
#[utoipa::path(post, path = "/api/v1/configuration/import/preview", tag = "settings", request_body = PreviewImport,
    responses((status = 200, body = views::ImportedConfiguration), (status = 403, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn preview_import(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    request: Request,
) -> Result<axum::Json<views::ImportedConfiguration>, Failure> {
    let proof = allowed(&session)?;
    let (parts, body) = request.into_parts();
    let idle = app.config.body_idle_timeout;
    let body: PreviewImport = read_json(&parts.headers, body, MAX_FILE, idle).await?;
    let plan = app.configuration.preview(&proof, file(body.file)?).await?;
    Ok(axum::Json(plan.into()))
}

/// All of the file, or nothing. 412 when the file or this installation changed since the preview.
#[utoipa::path(post, path = "/api/v1/configuration/import", tag = "settings", request_body = ImportConfiguration,
    responses((status = 200, body = views::ImportedConfiguration), (status = 403, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn import(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    request: Request,
) -> Result<axum::Json<views::ImportedConfiguration>, Failure> {
    let proof = allowed(&session)?;
    let (parts, body) = request.into_parts();
    let idle = app.config.body_idle_timeout;
    let body: ImportConfiguration = read_json(&parts.headers, body, MAX_FILE, idle).await?;
    let reason = Reason::parse(&body.reason)?;
    let done = app
        .configuration
        .import(&proof, file(body.file)?, &body.fingerprint, reason);
    Ok(axum::Json(done.await?.into()))
}
