//! Workspaces, projects and quota groups. Who may use a shared account is in [`crate::accounts`].

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    identity::right,
    tenancy::{GroupDraft, WaitingMail},
};
use mailculvert_domain::{
    id::{AccountId, ProjectId, QuotaGroupId, WorkspaceId},
    permission::Scope,
    submission::Environment,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_id, required_if_match},
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{self, code},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NameWorkspace {
    name: String,
}

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum WaitingChoice {
    /// It is still sent, retries included.
    Send,
    /// What no provider has yet is cancelled.
    Cancel,
}

impl From<WaitingChoice> for WaitingMail {
    fn from(choice: WaitingChoice) -> Self {
        match choice {
            WaitingChoice::Send => Self::Send,
            WaitingChoice::Cancel => Self::Cancel,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Archive {
    /// What becomes of mail that was accepted before.
    #[schema(inline)]
    waiting_mail: WaitingChoice,
    /// Needed when nothing could take mail any more: in the workspace, or for a workspace in the instance.
    acknowledge_last_project: bool,
}

/// The workspaces in which the caller has any grant, archived ones included.
#[utoipa::path(get, path = "/api/v1/workspaces", tag = "projects", params(ListQuery),
    responses((status = 200, body = Page<views::Workspace>)))]
pub async fn workspaces(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ListQuery>,
) -> Result<axum::Json<Page<views::Workspace>>, Failure> {
    let paging = Paging::new(&("workspaces", &query), query.limit)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<WorkspaceId>().ok())?;
    let found = app
        .tenancy
        .workspaces(&session.caller, after, paging.fetch());
    let page = paging.page(found.await?, |w| w.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// Only for administrators of the instance.
#[utoipa::path(post, path = "/api/v1/workspaces", tag = "projects", request_body = NameWorkspace,
    responses((status = 201, body = views::Workspace), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn create_workspace(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<NameWorkspace>,
) -> Result<(StatusCode, axum::Json<views::Workspace>), Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::SettingsManage, Scope::Instance)?;
    let created = app.tenancy.create_workspace(proof, body.name).await?;
    Ok((StatusCode::CREATED, axum::Json(created.into())))
}

#[utoipa::path(put, path = "/api/v1/workspaces/{id}", tag = "projects", request_body = NameWorkspace,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::Workspace), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn rename_workspace(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(workspace): Id<WorkspaceId>,
    headers: HeaderMap,
    Json(body): Json<NameWorkspace>,
) -> Result<axum::Json<views::Workspace>, Failure> {
    let scope = Scope::Workspace { workspace };
    let proof = session.caller.authorize(right::ProjectManage, scope)?;
    let version = required_if_match(&headers)?;
    let renamed = app
        .tenancy
        .rename_workspace(proof, workspace, version, body.name);
    Ok(axum::Json(renamed.await?.into()))
}

/// Works like archiving every project in it. Only for administrators of the instance.
#[utoipa::path(post, path = "/api/v1/workspaces/{id}/archive", tag = "projects", request_body = Archive,
    params(("id" = String, Path)),
    responses((status = 200, body = views::Workspace), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn archive_workspace(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(workspace): Id<WorkspaceId>,
    Json(body): Json<Archive>,
) -> Result<axum::Json<views::Workspace>, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::SettingsManage, Scope::Instance)?;
    let archived = app.tenancy.archive_workspace(
        proof,
        workspace,
        body.waiting_mail.into(),
        body.acknowledge_last_project,
    );
    Ok(axum::Json(archived.await?.into()))
}

/// Projects that were archived by themselves stay archived.
#[utoipa::path(post, path = "/api/v1/workspaces/{id}/unarchive", tag = "projects", params(("id" = String, Path)),
    responses((status = 200, body = views::Workspace), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn unarchive_workspace(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(workspace): Id<WorkspaceId>,
) -> Result<axum::Json<views::Workspace>, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::SettingsManage, Scope::Instance)?;
    let opened = app.tenancy.unarchive_workspace(proof, workspace).await?;
    Ok(axum::Json(opened.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProject {
    workspace_id: String,
    name: String,
    /// Those in use, at least one.
    #[schema(value_type = Vec<code::Environment>)]
    environments: Vec<Environment>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeProject {
    name: String,
    /// One can be left out when it has no working credential, no enabled source and no waiting mail.
    #[schema(value_type = Vec<code::Environment>)]
    environments: Vec<Environment>,
}

/// Its environments get a default policy when the workspace has an enabled account that can serve them.
#[utoipa::path(post, path = "/api/v1/projects", tag = "projects", request_body = CreateProject,
    responses((status = 201, body = views::Project), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn create_project(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateProject>,
) -> Result<(StatusCode, axum::Json<views::Project>), Failure> {
    let workspace = parse_id("workspace_id", &body.workspace_id)?;
    let scope = Scope::Workspace { workspace };
    let proof = session.caller.authorize(right::ProjectManage, scope)?;
    let created = app
        .tenancy
        .create_project(proof, workspace, body.name, &body.environments);
    Ok((StatusCode::CREATED, axum::Json(created.await?.into())))
}

#[utoipa::path(put, path = "/api/v1/projects/{id}", tag = "projects", request_body = ChangeProject,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::Project), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change_project(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ProjectId>,
    headers: HeaderMap,
    Json(body): Json<ChangeProject>,
) -> Result<axum::Json<views::Project>, Failure> {
    let scope = app.tenancy.locate_project(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProjectManage, scope)?;
    let version = required_if_match(&headers)?;
    let changed = app
        .tenancy
        .change_project(proof, id, version, body.name, &body.environments);
    Ok(axum::Json(changed.await?.into()))
}

/// The project takes no new mail: its credentials are refused and its sources stop. Everything stays
/// readable.
#[utoipa::path(post, path = "/api/v1/projects/{id}/archive", tag = "projects", request_body = Archive,
    params(("id" = String, Path)),
    responses((status = 200, body = views::Project), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn archive_project(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ProjectId>,
    Json(body): Json<Archive>,
) -> Result<axum::Json<views::Project>, Failure> {
    let scope = app.tenancy.locate_project(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProjectManage, scope)?;
    let archived = app.tenancy.archive_project(
        proof,
        id,
        body.waiting_mail.into(),
        body.acknowledge_last_project,
    );
    Ok(axum::Json(archived.await?.into()))
}

/// Credentials and sources work again as before.
#[utoipa::path(post, path = "/api/v1/projects/{id}/unarchive", tag = "projects", params(("id" = String, Path)),
    responses((status = 200, body = views::Project), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn unarchive_project(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<ProjectId>,
) -> Result<axum::Json<views::Project>, Failure> {
    let scope = app.tenancy.locate_project(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProjectManage, scope)?;
    let opened = app.tenancy.unarchive_project(proof, id).await?;
    Ok(axum::Json(opened.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateQuotaGroup {
    /// Every account of the group is at this provider.
    provider: String,
    name: String,
    account_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeQuotaGroup {
    name: String,
    /// All of them: whoever is left out leaves the group.
    account_ids: Vec<String>,
}

fn group_draft(name: String, accounts: &[String]) -> Result<GroupDraft, Failure> {
    let accounts = accounts.iter().enumerate();
    let accounts = accounts.map(|(i, id)| parse_id::<AccountId>(&format!("account_ids[{i}]"), id));
    Ok(GroupDraft {
        name,
        accounts: accounts.collect::<Result<_, _>>()?,
    })
}

/// Groups can have accounts of several workspaces, so they are for the whole instance only. Their limits are
/// in `GET /api/v1/limits` of everybody whose mail counts there.
#[utoipa::path(get, path = "/api/v1/quota-groups", tag = "quotas", params(ListQuery),
    responses((status = 200, body = Page<views::QuotaGroup>), (status = 403, body = Problem)))]
pub async fn groups(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ListQuery>,
) -> Result<axum::Json<Page<views::QuotaGroup>>, Failure> {
    let paging = Paging::new(&("quota_groups", &query), query.limit)?;
    let caller = &session.caller;
    let proof = caller.authorize(right::QuotaRead, Scope::Instance)?;
    let after = paging.position(query.cursor.as_deref(), |id| {
        id.parse::<QuotaGroupId>().ok()
    })?;
    let found = app.tenancy.groups(proof, after, paging.fetch()).await?;
    let page = paging.page(found, |group| group.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// For accounts of one organization at a provider. Give the group its limit with `POST /api/v1/limits` and the
/// owner `quota_group`. What the accounts sent before does not count.
#[utoipa::path(post, path = "/api/v1/quota-groups", tag = "quotas", request_body = CreateQuotaGroup,
    responses((status = 201, body = views::QuotaGroup), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn create_group(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateQuotaGroup>,
) -> Result<(StatusCode, axum::Json<views::QuotaGroup>), Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::QuotaManage, Scope::Instance)?;
    let draft = group_draft(body.name, &body.account_ids)?;
    let created = app.tenancy.create_group(proof, &body.provider, draft);
    Ok((StatusCode::CREATED, axum::Json(created.await?.into())))
}

#[utoipa::path(put, path = "/api/v1/quota-groups/{id}", tag = "quotas", request_body = ChangeQuotaGroup,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::QuotaGroup), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change_group(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<QuotaGroupId>,
    headers: HeaderMap,
    Json(body): Json<ChangeQuotaGroup>,
) -> Result<axum::Json<views::QuotaGroup>, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::QuotaManage, Scope::Instance)?;
    let version = required_if_match(&headers)?;
    let draft = group_draft(body.name, &body.account_ids)?;
    let changed = app.tenancy.change_group(proof, id, version, draft).await?;
    Ok(axum::Json(changed.into()))
}

/// Deletes its limits too. The accounts stay, with their own limits.
#[utoipa::path(delete, path = "/api/v1/quota-groups/{id}", tag = "quotas",
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 412, body = Problem)))]
pub async fn delete_group(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<QuotaGroupId>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::QuotaManage, Scope::Instance)?;
    let version = required_if_match(&headers)?;
    app.tenancy.delete_group(proof, id, version).await?;
    Ok(StatusCode::NO_CONTENT)
}
