//! Addresses that get no mail.

use axum::{extract::State, http::StatusCode};
use mailculvert_app::{
    identity::{Caller, right},
    operate::{Reason, SuppressionDraft, SuppressionFilter},
};
use mailculvert_domain::{id::SuppressionId, permission::Scope};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_time},
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{self, Addresses, operate},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct SuppressionQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// A complete address.
    address: Option<String>,
    /// Shows complete addresses where the caller holds `message.read_sensitive`. Audited.
    #[serde(default, skip_serializing_if = "crate::page::always")]
    reveal: bool,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/suppressions", tag = "suppressions", params(SuppressionQuery),
    responses((status = 200, body = Page<operate::Suppression>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<SuppressionQuery>,
) -> Result<axum::Json<Page<operate::Suppression>>, Failure> {
    let caller = &session.caller;
    let paging = Paging::new(&("suppressions", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(caller, workspace, project, None).await?;
    let reach = caller.reach(right::MessageRead, within)?;
    let address = query.address.as_deref().map(str::parse).transpose();
    let filter = SuppressionFilter {
        address: address
            .map_err(|_| Failure::field("address", "invalid", "This is not a complete address."))?,
    };
    let after = paging.position(query.cursor.as_deref(), |id| {
        id.parse::<SuppressionId>().ok()
    })?;
    let found = app
        .operations
        .suppressions(&reach, &filter, after, paging.fetch())
        .await?;
    let shown = found.iter().take(paging.limit as usize);
    let revealed = shown
        .map(|suppression| (suppression.id, suppression.scope()))
        .filter(|(_, scope)| views::addresses_for(caller, query.reveal, *scope) == Addresses::Full);
    app.admin
        .record_reveal(caller, "suppression.reveal", revealed)
        .await?;
    let page = paging.page(
        found,
        |suppression| suppression.id.to_string(),
        |suppression| {
            let addresses = views::addresses_for(caller, query.reveal, suppression.scope());
            operate::Suppression::new(suppression, addresses)
        },
    );
    Ok(axum::Json(page))
}

/// For one project, or without it for the whole workspace.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AddSuppression {
    workspace_id: String,
    project_id: Option<String>,
    address: String,
    reason: String,
    expires_at: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportSuppressions {
    workspace_id: String,
    project_id: Option<String>,
    /// 1 to 1000.
    addresses: Vec<String>,
    reason: String,
    expires_at: Option<String>,
}

async fn place(
    app: &App,
    caller: &Caller,
    workspace: &str,
    project: Option<&str>,
) -> Result<Scope, Failure> {
    app.within(caller, Some(workspace), project, None).await
}

fn draft(
    addresses: Vec<String>,
    reason: &str,
    expires_at: Option<&str>,
) -> Result<SuppressionDraft, Failure> {
    let expires_at = expires_at.map(|text| parse_time("expires_at", text));
    Ok(SuppressionDraft {
        addresses,
        reason: Reason::parse(reason)?,
        expires_at: expires_at.transpose()?,
    })
}

/// 409 when the address is on the list already.
#[utoipa::path(post, path = "/api/v1/suppressions", tag = "suppressions", request_body = AddSuppression,
    responses((status = 201, body = operate::Suppression), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn add(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<AddSuppression>,
) -> Result<(StatusCode, axum::Json<operate::Suppression>), Failure> {
    let caller = &session.caller;
    let scope = place(&app, caller, &body.workspace_id, body.project_id.as_deref()).await?;
    let proof = caller.authorize(right::QueueControl, scope)?;
    let draft = draft(vec![body.address], &body.reason, body.expires_at.as_deref())?;
    let added = app.operations.add_suppression(proof, draft).await?;
    let view = operate::Suppression::new(added, Addresses::Masked);
    Ok((StatusCode::CREATED, axum::Json(view)))
}

/// Adds what is new, keeps what is there, and names what is no address. Repeating it changes nothing.
#[utoipa::path(post, path = "/api/v1/suppressions/import", tag = "suppressions", request_body = ImportSuppressions,
    responses((status = 200, body = operate::SuppressionImport), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn import(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<ImportSuppressions>,
) -> Result<axum::Json<operate::SuppressionImport>, Failure> {
    let caller = &session.caller;
    let scope = place(&app, caller, &body.workspace_id, body.project_id.as_deref()).await?;
    let proof = caller.authorize(right::QueueControl, scope)?;
    let draft = draft(body.addresses, &body.reason, body.expires_at.as_deref())?;
    let imported = app.operations.import_suppressions(proof, draft).await?;
    Ok(axum::Json(imported.into()))
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RemoveQuery {
    reason: String,
}

#[utoipa::path(delete, path = "/api/v1/suppressions/{id}", tag = "suppressions", params(("id" = String, Path), RemoveQuery),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn remove(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<SuppressionId>,
    Query(query): Query<RemoveQuery>,
) -> Result<StatusCode, Failure> {
    let scope = app
        .operations
        .locate_suppression(&session.caller, id)
        .await?;
    let proof = session.caller.authorize(right::QueueControl, scope)?;
    let reason = Reason::parse(&query.reason)?;
    app.operations.remove_suppression(proof, id, reason).await?;
    Ok(StatusCode::NO_CONTENT)
}
