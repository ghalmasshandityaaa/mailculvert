//! Service accounts, their tokens, and what ends by itself.

use std::time::Duration;

use axum::{extract::State, http::StatusCode};
use mailculvert_app::identity::{ServiceTokenDraft, right};
use mailculvert_domain::{
    id::{ServiceAccountId, ServiceTokenId},
    permission::Principal,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Pair, Query, parse_time},
    members::{SetDisabled, WhereQuery, workspace_scope},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::directory as views,
};

const MAX_DAYS: u32 = 366;

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ServiceAccountQuery {
    workspace_id: Option<String>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/service-accounts", tag = "service accounts", params(ServiceAccountQuery),
    responses((status = 200, body = Page<views::ServiceAccount>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ServiceAccountQuery>,
) -> Result<axum::Json<Page<views::ServiceAccount>>, Failure> {
    let paging = Paging::new(&("service_accounts", &query), query.limit)?;
    let within = workspace_scope(query.workspace_id.as_deref())?;
    let reach = session.caller.reach(right::MemberManage, within)?;
    let after = paging.position(query.cursor.as_deref(), |id| {
        id.parse::<ServiceAccountId>().ok()
    })?;
    let accounts = app
        .directory
        .service_accounts(&reach, after, paging.fetch())
        .await?;
    let page = paging.page(accounts, |account| account.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateServiceAccount {
    /// Null for an account of the instance.
    workspace_id: Option<String>,
    name: String,
}

/// It can do nothing until it gets a grant through `POST /api/v1/grants`.
#[utoipa::path(post, path = "/api/v1/service-accounts", tag = "service accounts", request_body = CreateServiceAccount,
    responses((status = 201, body = views::ServiceAccount), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateServiceAccount>,
) -> Result<(StatusCode, axum::Json<views::ServiceAccount>), Failure> {
    let scope = workspace_scope(body.workspace_id.as_deref())?;
    let proof = session.caller.authorize(right::MemberManage, scope)?;
    let account = app
        .directory
        .create_service_account(proof, body.name)
        .await?;
    Ok((StatusCode::CREATED, axum::Json(account.into())))
}

#[utoipa::path(get, path = "/api/v1/service-accounts/{id}", tag = "service accounts", params(("id" = String, Path)),
    responses((status = 200, body = views::ServiceAccount), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ServiceAccountId>,
) -> Result<axum::Json<views::ServiceAccount>, Failure> {
    let caller = &session.caller;
    let account = app.directory.locate_service_account(caller, id).await?;
    caller.authorize(right::MemberManage, account.scope())?;
    Ok(axum::Json(account.into()))
}

/// What the account may do at a place, and through which grant.
#[utoipa::path(get, path = "/api/v1/service-accounts/{id}/permissions", tag = "service accounts",
    params(("id" = String, Path), WhereQuery),
    responses((status = 200, body = Page<views::EffectivePermission>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn permissions(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ServiceAccountId>,
    Query(place): Query<WhereQuery>,
) -> Result<axum::Json<Page<views::EffectivePermission>>, Failure> {
    let caller = &session.caller;
    let account = app.directory.locate_service_account(caller, id).await?;
    caller.authorize(right::MemberManage, account.scope())?;
    let (workspace, project) = (place.workspace_id.as_deref(), place.project_id.as_deref());
    let scope = app.within(caller, workspace, project, place.environment);
    let held = app.directory.preview(
        Principal::ServiceAccount(id),
        &account.grants,
        scope.await?,
        caller.now(),
    );
    Ok(axum::Json(whole(
        held.into_iter().map(Into::into).collect(),
    )))
}

#[utoipa::path(post, path = "/api/v1/service-accounts/{id}/state", tag = "service accounts", params(("id" = String, Path)),
    request_body = SetDisabled,
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn set_disabled(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ServiceAccountId>,
    Json(body): Json<SetDisabled>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let account = app.directory.locate_service_account(caller, id).await?;
    let proof = caller.authorize(right::MemberManage, account.scope())?;
    app.directory
        .set_service_account_disabled(proof, id, body.disabled)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// With its grants and tokens.
#[utoipa::path(delete, path = "/api/v1/service-accounts/{id}", tag = "service accounts", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn remove(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ServiceAccountId>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let account = app.directory.locate_service_account(caller, id).await?;
    let proof = caller.authorize(right::MemberManage, account.scope())?;
    app.directory.remove_service_account(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateServiceToken {
    name: String,
    /// Addresses or ranges such as `192.0.2.0/24`. Everywhere when empty.
    allowed_networks: Vec<String>,
    /// At most 366 days from now.
    expires_at: String,
}

/// The answer is the only place where the token appears. Several can work at once, for a change without a
/// gap. Whoever issues one must hold everything that the account holds.
#[utoipa::path(post, path = "/api/v1/service-accounts/{id}/tokens", tag = "service accounts",
    params(("id" = String, Path)), request_body = CreateServiceToken,
    responses((status = 201, body = views::IssuedServiceToken), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn issue_token(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ServiceAccountId>,
    Json(body): Json<CreateServiceToken>,
) -> Result<(StatusCode, axum::Json<views::IssuedServiceToken>), Failure> {
    let caller = &session.caller;
    let account = app.directory.locate_service_account(caller, id).await?;
    let proof = caller.authorize(right::MemberManage, account.scope())?;
    let draft = ServiceTokenDraft {
        name: body.name,
        allowed_networks: body.allowed_networks,
        expires_at: parse_time("expires_at", &body.expires_at)?,
    };
    let issued = app.directory.issue_service_token(proof, id, draft).await?;
    let view = views::IssuedServiceToken {
        token: issued.token.into(),
        secret: issued.secret.expose().clone(),
    };
    Ok((StatusCode::CREATED, axum::Json(view)))
}

#[utoipa::path(delete, path = "/api/v1/service-accounts/{id}/tokens/{token}", tag = "service accounts",
    params(("id" = String, Path), ("token" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn revoke_token(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Pair(id, token): Pair<ServiceAccountId, ServiceTokenId>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let account = app.directory.locate_service_account(caller, id).await?;
    let proof = caller.authorize(right::MemberManage, account.scope())?;
    app.directory.revoke_service_token(proof, id, token).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ExpiringQuery {
    /// From 1 to 366. The default is 30.
    within_days: Option<u32>,
}

/// Credentials and service account tokens of the caller's scopes that end soon, the next one first. At
/// most 200.
#[utoipa::path(get, path = "/api/v1/credentials/expiring", tag = "credentials", params(ExpiringQuery),
    responses((status = 200, body = Page<views::ExpiringCredential>), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn expiring(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ExpiringQuery>,
) -> Result<axum::Json<Page<views::ExpiringCredential>>, Failure> {
    let days = query.within_days.unwrap_or(30);
    if !(1..=MAX_DAYS).contains(&days) {
        let message = "This is a number from 1 to 366.";
        return Err(Failure::field("within_days", "invalid", message));
    }
    let within = Duration::from_secs(u64::from(days) * 86_400);
    let found = app.directory.expiring(&session.caller, within, 200).await?;
    Ok(axum::Json(whole(
        found.into_iter().map(Into::into).collect(),
    )))
}
