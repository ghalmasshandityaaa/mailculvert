use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    admin::{Account, AccountDraft},
    identity::right,
    tenancy::{AccountAccess, SenderAccess},
};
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
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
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

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignSender {
    /// A sender of the account.
    pattern: String,
    workspace_ids: Vec<String>,
}

fn sender_access(field: &str, body: &[AssignSender]) -> Result<Vec<SenderAccess>, Failure> {
    let entries = body.iter().enumerate().map(|(i, sender)| {
        let invalid = |_| {
            let text = "A sender is an address, or a domain written as @example.com.";
            Failure::field(format!("{field}[{i}].pattern"), "invalid", text)
        };
        let ids = sender.workspace_ids.iter().enumerate();
        let ids = ids.map(|(j, id)| parse_id(&format!("{field}[{i}].workspace_ids[{j}]"), id));
        Ok(SenderAccess {
            pattern: sender.pattern.parse().map_err(invalid)?,
            workspaces: ids.collect::<Result<_, _>>()?,
        })
    });
    entries.collect()
}

/// The accounts of the caller's scopes, and those that the instance shares with a workspace there. Of the
/// latter, only what it takes to route mail to them is shown.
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
    let id = |(account, _): &(Account, bool)| account.id.to_string();
    let page = paging.page(accounts, id, |(account, only_uses)| {
        let view = views::Account::from(account);
        if only_uses { view.for_users() } else { view }
    });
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

// Does not derive `Debug`, because of the secrets.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EditAccount {
    name: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    settings: Map<String, Value>,
    /// By field name. One that is left out stays as it is, and an empty text removes it. When the server
    /// changes that the account connects to, all of them are needed again.
    #[serde(default)]
    secrets: BTreeMap<String, String>,
    senders: Vec<String>,
    /// For an account that the instance shares: which workspaces may use a sender. One that is not named keeps
    /// its workspaces. A new one is for nobody while several workspaces may use the account.
    #[serde(default)]
    sender_access: Vec<AssignSender>,
    max_concurrency: u32,
    allow_internal_destination: bool,
}

/// Replaces everything but the provider. An account that is enabled or draining gets other settings or secrets
/// only if they pass its test now, and goes on with the old ones until then: 422 with the code
/// `account_test_failed` means that nothing was changed. Any other account needs a new test after that.
#[utoipa::path(put, path = "/api/v1/accounts/{id}", tag = "accounts", request_body = EditAccount,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::Account), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn edit(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
    headers: HeaderMap,
    Json(body): Json<EditAccount>,
) -> Result<axum::Json<views::Account>, Failure> {
    let scope = app.tenancy.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let version = required_if_match(&headers)?;
    let sender_access = sender_access("sender_access", &body.sender_access)?;
    let secrets = body.secrets.into_iter();
    let draft = AccountDraft {
        // It keeps the one it has.
        provider: String::new(),
        name: body.name,
        settings: body.settings,
        secrets: secrets
            .map(|(name, value)| (name, Secret::new(value)))
            .collect(),
        senders: body.senders,
        max_concurrency: body.max_concurrency,
        allow_internal_destination: body.allow_internal_destination,
    };
    let edited = app
        .tenancy
        .edit_account(proof, id, version, draft, sender_access);
    Ok(axum::Json(edited.await?.into()))
}

/// Deletes an account that never sent. One that did is archived: it keeps its name in the history and loses
/// its secrets. 409 while it is enabled or draining, or while a routing policy names it.
#[utoipa::path(delete, path = "/api/v1/accounts/{id}", tag = "accounts",
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::AccountRemoval), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 409, body = Problem), (status = 412, body = Problem)))]
pub async fn remove(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
    headers: HeaderMap,
) -> Result<axum::Json<views::AccountRemoval>, Failure> {
    let scope = app.tenancy.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let version = required_if_match(&headers)?;
    let removal = app.tenancy.remove_account(proof, id, version).await?;
    Ok(axum::Json(removal.into()))
}

/// Which workspaces may send through an account of the instance.
#[utoipa::path(get, path = "/api/v1/accounts/{id}/access", tag = "accounts", params(("id" = String, Path)),
    responses((status = 200, body = views::AccountAccess), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn access(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
) -> Result<axum::Json<views::AccountAccess>, Failure> {
    let scope = app.tenancy.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    Ok(axum::Json(
        app.tenancy.account_access(proof, id).await?.into(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeAccountAccess {
    /// Also workspaces that are created later. Then `workspace_ids` is empty.
    everybody: bool,
    workspace_ids: Vec<String>,
    /// Which workspaces may use a sender. One that is not named keeps those that still have access. A workspace
    /// without any sender cannot send through the account.
    #[serde(default)]
    senders: Vec<AssignSender>,
    /// Needed when a workspace is left without any enabled account.
    acknowledge_last_account: bool,
}

/// A workspace that is left out begins no attempt through the account from now on. `If-Match` takes the version
/// of the account.
#[utoipa::path(put, path = "/api/v1/accounts/{id}/access", tag = "accounts", request_body = ChangeAccountAccess,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::AccountAccess), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change_access(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
    headers: HeaderMap,
    Json(body): Json<ChangeAccountAccess>,
) -> Result<axum::Json<views::AccountAccess>, Failure> {
    let scope = app.tenancy.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let workspaces = body.workspace_ids.iter().enumerate();
    let workspaces = workspaces.map(|(i, id)| parse_id(&format!("workspace_ids[{i}]"), id));
    let access = AccountAccess {
        everybody: body.everybody,
        workspaces: workspaces.collect::<Result<_, _>>()?,
        senders: sender_access("senders", &body.senders)?,
        version: required_if_match(&headers)?,
    };
    let acknowledged = body.acknowledge_last_account;
    let changed = app.tenancy.change_access(proof, id, access, acknowledged);
    Ok(axum::Json(changed.await?.into()))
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
