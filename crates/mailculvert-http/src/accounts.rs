use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{admin::AccountDraft, identity::right};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{AccountId, WorkspaceId},
    permission::Scope,
    routing::Cost,
    state::AccountState,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, if_match, parse_id, required_if_match},
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{self, code},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AccountQuery {
    workspace_id: Option<String>,
    #[serde(skip_serializing)]
    limit: Option<u32>,
    #[serde(skip_serializing)]
    cursor: Option<String>,
}

// Does not derive `Debug`, because of the secrets.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateAccount {
    provider: String,
    name: String,
    /// Null for an account that the whole instance shares.
    workspace_id: Option<String>,
    #[schema(value_type = BTreeMap<String, Value>)]
    settings: Map<String, Value>,
    /// By field name. Never returned.
    secrets: BTreeMap<String, String>,
    /// Addresses, or domains written as `@example.com`.
    senders: Vec<String>,
    max_concurrency: u32,
    /// Lets exactly this host and port be a private address. Needs `settings.manage`.
    allow_internal_destination: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeAccountState {
    /// `enabled`, `draining` or `disabled`.
    #[schema(value_type = code::AccountState)]
    state: AccountState,
    /// Needed to stop the last account that can send.
    acknowledge_last_account: bool,
}

#[utoipa::path(get, path = "/api/v1/accounts", tag = "accounts", params(AccountQuery),
    responses((status = 200, body = Page<views::Account>), (status = 403, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<AccountQuery>,
) -> Result<axum::Json<Page<views::Account>>, Failure> {
    let paging = Paging::new(&("accounts", &query), query.limit)?;
    let within = match &query.workspace_id {
        None => Scope::Instance,
        Some(id) => Scope::Workspace {
            workspace: parse_id("workspace_id", id)?,
        },
    };
    let reach = session.caller.reach(right::ProviderRead, within)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<AccountId>().ok())?;
    let accounts = app.admin.accounts(&reach, after, paging.fetch()).await?;
    let page = paging.page(accounts, |account| account.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// Creates a draft. It carries mail only after a passed test and after it is enabled.
#[utoipa::path(post, path = "/api/v1/accounts", tag = "accounts", request_body = CreateAccount,
    responses((status = 201, body = views::Account), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateAccount>,
) -> Result<(StatusCode, axum::Json<views::Account>), Failure> {
    let scope = match &body.workspace_id {
        None => Scope::Instance,
        Some(id) => Scope::Workspace {
            workspace: parse_id::<WorkspaceId>("workspace_id", id)?,
        },
    };
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let secrets = body.secrets.into_iter();
    let draft = AccountDraft {
        provider: body.provider,
        name: body.name,
        settings: body.settings,
        secrets: secrets
            .map(|(name, value)| (name, Secret::new(value)))
            .collect(),
        senders: body.senders,
        max_concurrency: body.max_concurrency,
        allow_internal_destination: body.allow_internal_destination,
    };
    let account = app.admin.create_account(proof, draft).await?;
    Ok((StatusCode::CREATED, axum::Json(account.into())))
}

/// Checks destination, encryption and sign-in. Sends no mail.
#[utoipa::path(post, path = "/api/v1/accounts/{id}/test", tag = "accounts", params(("id" = String, Path)),
    responses((status = 200, body = views::AccountTest), (status = 404, body = Problem)))]
pub async fn test(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
) -> Result<axum::Json<views::AccountTest>, Failure> {
    let scope = app.admin.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let report = app.admin.test_account(proof, id).await?;
    Ok(axum::Json(report.into()))
}

/// `If-Match` with the version is optional here and refused with 412 when it is old.
#[utoipa::path(post, path = "/api/v1/accounts/{id}/state", tag = "accounts", request_body = ChangeAccountState,
    params(("id" = String, Path), ("If-Match" = Option<String>, Header)),
    responses((status = 200, body = views::Account), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem)))]
pub async fn change_state(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
    headers: HeaderMap,
    Json(body): Json<ChangeAccountState>,
) -> Result<axum::Json<views::Account>, Failure> {
    let scope = app.admin.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let account = app
        .admin
        .change_account_state(
            proof,
            id,
            body.state,
            body.acknowledge_last_account,
            if_match(&headers)?,
        )
        .await?;
    Ok(axum::Json(account.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetAccountCost {
    /// Per message or recipient, whichever the provider charges for. Null when it is not known.
    #[schema(value_type = Option<views::Money>)]
    cost: Option<Cost>,
}

/// The price that routing by cost compares.
#[utoipa::path(put, path = "/api/v1/accounts/{id}/cost", tag = "accounts", request_body = SetAccountCost,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::Account), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn set_cost(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
    headers: HeaderMap,
    Json(body): Json<SetAccountCost>,
) -> Result<axum::Json<views::Account>, Failure> {
    let scope = app.admin.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let version = required_if_match(&headers)?;
    if body
        .cost
        .is_some_and(|cost| i64::try_from(cost.micros).is_err())
    {
        return Err(Failure::field(
            "cost.micros",
            "invalid",
            "This is too large.",
        ));
    }
    let account = app
        .admin
        .set_account_cost(proof, id, body.cost, version)
        .await?;
    Ok(axum::Json(account.into()))
}
