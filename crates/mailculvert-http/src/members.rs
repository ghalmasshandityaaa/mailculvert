//! Members, grants, custom roles, invitations, and the rules for signing in.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::identity::{InvitationDraft, RoleDraft, RoleRef, SecuritySettings, right};
use mailculvert_domain::{
    id::{GrantId, InvitationId, RoleId, UserId, WorkspaceId},
    permission::{Permission, Principal, Scope},
    submission::Environment,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_id, parse_time, required_if_match},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{code, directory as views},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PlaceQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// A place without a page.
#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct WhereQuery {
    pub workspace_id: Option<String>,
    pub project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    pub environment: Option<Environment>,
}

pub fn parse_role(path: &str, text: &str) -> Result<RoleRef, Failure> {
    text.parse().map_err(|_| {
        let message = "This is the code of a builtin role, or the identifier of a custom one.";
        Failure::field(path, "invalid", message)
    })
}

/// Members with a grant inside the place, or everywhere that the caller manages.
#[utoipa::path(get, path = "/api/v1/members", tag = "members", params(PlaceQuery),
    responses((status = 200, body = Page<views::Member>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<PlaceQuery>,
) -> Result<axum::Json<Page<views::Member>>, Failure> {
    let paging = Paging::new(&("members", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session.caller.reach(right::MemberManage, within.await?)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<UserId>().ok())?;
    let members = app.directory.members(&reach, after, paging.fetch()).await?;
    let page = paging.page(members, |member| member.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[utoipa::path(get, path = "/api/v1/members/{id}", tag = "members", params(("id" = String, Path)),
    responses((status = 200, body = views::Member), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<UserId>,
) -> Result<axum::Json<views::Member>, Failure> {
    let reach = session.caller.reach(right::MemberManage, Scope::Instance)?;
    Ok(axum::Json(app.directory.member(&reach, id).await?.into()))
}

/// What the member may do at a place, and through which grant. Counts grants that the caller manages.
#[utoipa::path(get, path = "/api/v1/members/{id}/permissions", tag = "members", params(("id" = String, Path), WhereQuery),
    responses((status = 200, body = Page<views::EffectivePermission>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn permissions(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<UserId>,
    Query(place): Query<WhereQuery>,
) -> Result<axum::Json<Page<views::EffectivePermission>>, Failure> {
    let caller = &session.caller;
    let reach = caller.reach(right::MemberManage, Scope::Instance)?;
    let member = app.directory.member(&reach, id).await?;
    let (workspace, project) = (place.workspace_id.as_deref(), place.project_id.as_deref());
    let scope = app.within(caller, workspace, project, place.environment);
    let held = app.directory.preview(
        Principal::User(id),
        &member.grants,
        scope.await?,
        caller.now(),
    );
    Ok(axum::Json(whole(
        held.into_iter().map(Into::into).collect(),
    )))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDisabled {
    pub disabled: bool,
}

/// Turns a member off or on, for the whole instance. Turning off ends the sessions.
#[utoipa::path(post, path = "/api/v1/members/{id}/state", tag = "members", params(("id" = String, Path)),
    request_body = SetDisabled,
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn set_disabled(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<UserId>,
    Json(body): Json<SetDisabled>,
) -> Result<StatusCode, Failure> {
    let proof = session
        .caller
        .authorize(right::MemberManage, Scope::Instance)?;
    app.directory
        .set_member_disabled(proof, id, body.disabled)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Takes away all grants inside the place. Without a place the user is deleted.
#[utoipa::path(delete, path = "/api/v1/members/{id}", tag = "members", params(("id" = String, Path), WhereQuery),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn remove(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<UserId>,
    Query(place): Query<WhereQuery>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let (workspace, project) = (place.workspace_id.as_deref(), place.project_id.as_deref());
    let scope = app.within(caller, workspace, project, place.environment);
    let proof = caller.authorize(right::MemberManage, scope.await?)?;
    app.directory.remove_member(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    /// A member or a service account.
    principal_id: String,
    /// The code of a builtin role, or the identifier of a custom one.
    role: String,
    /// Without any place, the grant is for the whole instance.
    workspace_id: Option<String>,
    project_id: Option<String>,
    #[schema(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    expires_at: Option<String>,
}

/// Gives a role to somebody whom the caller can see. Nobody can give a permission that they lack, or for
/// longer than they have it.
#[utoipa::path(post, path = "/api/v1/grants", tag = "members", request_body = CreateGrant,
    responses((status = 201, body = views::Grant), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn create_grant(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateGrant>,
) -> Result<(StatusCode, axum::Json<views::Grant>), Failure> {
    let caller = &session.caller;
    let principal: Principal = parse_id("principal_id", &body.principal_id)?;
    let role = parse_role("role", &body.role)?;
    let end = body.expires_at.as_deref();
    let end = end.map(|text| parse_time("expires_at", text)).transpose()?;
    let (workspace, project) = (body.workspace_id.as_deref(), body.project_id.as_deref());
    let scope = app.within(caller, workspace, project, body.environment);
    let proof = caller.authorize(right::MemberManage, scope.await?)?;
    let grant = app.directory.add_grant(proof, principal, role, end).await?;
    Ok((StatusCode::CREATED, axum::Json(grant.into())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeGrant {
    /// Null for no end.
    expires_at: Option<String>,
}

/// Changes when a grant ends. For another role or place, create a new one and remove this one.
#[utoipa::path(put, path = "/api/v1/grants/{id}", tag = "members", params(("id" = String, Path)), request_body = ChangeGrant,
    responses((status = 200, body = views::Grant), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn change_grant(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<GrantId>,
    Json(body): Json<ChangeGrant>,
) -> Result<axum::Json<views::Grant>, Failure> {
    let end = body.expires_at.as_deref();
    let end = end.map(|text| parse_time("expires_at", text)).transpose()?;
    let scope = app.directory.locate_grant(&session.caller, id).await?;
    let proof = session.caller.authorize(right::MemberManage, scope)?;
    let grant = app.directory.set_grant_expiry(proof, id, end).await?;
    Ok(axum::Json(grant.into()))
}

#[utoipa::path(delete, path = "/api/v1/grants/{id}", tag = "members", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn remove_grant(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<GrantId>,
) -> Result<StatusCode, Failure> {
    let scope = app.directory.locate_grant(&session.caller, id).await?;
    let proof = session.caller.authorize(right::MemberManage, scope)?;
    app.directory.remove_grant(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RoleQuery {
    workspace_id: Option<String>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

pub fn workspace_scope(id: Option<&str>) -> Result<Scope, Failure> {
    Ok(match id {
        None => Scope::Instance,
        Some(id) => Scope::Workspace {
            workspace: parse_id::<WorkspaceId>("workspace_id", id)?,
        },
    })
}

/// Custom roles that the caller can give to somebody.
#[utoipa::path(get, path = "/api/v1/roles", tag = "members", params(RoleQuery),
    responses((status = 200, body = Page<views::CustomRole>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn roles(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<RoleQuery>,
) -> Result<axum::Json<Page<views::CustomRole>>, Failure> {
    let paging = Paging::new(&("roles", &query), query.limit)?;
    let within = workspace_scope(query.workspace_id.as_deref())?;
    let reach = session.caller.reach(right::MemberManage, within)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<RoleId>().ok())?;
    let roles = app.directory.roles(&reach, after, paging.fetch()).await?;
    let page = paging.page(roles, |role| role.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateRole {
    /// Null for a role that every workspace can use.
    workspace_id: Option<String>,
    name: String,
    /// Only what the caller holds without an end.
    #[schema(value_type = Vec<code::Permission>)]
    permissions: Vec<Permission>,
}

#[utoipa::path(post, path = "/api/v1/roles", tag = "members", request_body = CreateRole,
    responses((status = 201, body = views::CustomRole), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn create_role(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateRole>,
) -> Result<(StatusCode, axum::Json<views::CustomRole>), Failure> {
    let scope = workspace_scope(body.workspace_id.as_deref())?;
    let proof = session.caller.authorize(right::RoleManage, scope)?;
    let draft = RoleDraft {
        name: body.name,
        permissions: body.permissions,
    };
    let role = app.directory.create_role(proof, draft).await?;
    Ok((StatusCode::CREATED, axum::Json(role.into())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeRole {
    name: String,
    #[schema(value_type = Vec<code::Permission>)]
    permissions: Vec<Permission>,
}

/// Counts at once for everybody who has the role.
#[utoipa::path(put, path = "/api/v1/roles/{id}", tag = "members", request_body = ChangeRole,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::CustomRole), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change_role(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<RoleId>,
    headers: HeaderMap,
    Json(body): Json<ChangeRole>,
) -> Result<axum::Json<views::CustomRole>, Failure> {
    let scope = app.directory.locate_role(&session.caller, id).await?;
    let proof = session.caller.authorize(right::RoleManage, scope)?;
    let version = required_if_match(&headers)?;
    let draft = RoleDraft {
        name: body.name,
        permissions: body.permissions,
    };
    let role = app.directory.change_role(proof, id, version, draft).await?;
    Ok(axum::Json(role.into()))
}

/// Refused while anything uses the role.
#[utoipa::path(delete, path = "/api/v1/roles/{id}", tag = "members", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn remove_role(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<RoleId>,
) -> Result<StatusCode, Failure> {
    let scope = app.directory.locate_role(&session.caller, id).await?;
    let proof = session.caller.authorize(right::RoleManage, scope)?;
    app.directory.remove_role(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Those that can still be accepted.
#[utoipa::path(get, path = "/api/v1/invitations", tag = "invitations", params(PlaceQuery),
    responses((status = 200, body = Page<views::Invitation>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn invitations(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<PlaceQuery>,
) -> Result<axum::Json<Page<views::Invitation>>, Failure> {
    let paging = Paging::new(&("invitations", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session.caller.reach(right::MemberManage, within.await?)?;
    let after = paging.position(query.cursor.as_deref(), |id| {
        id.parse::<InvitationId>().ok()
    })?;
    let invitations = app.directory.invitations(&reach, after, paging.fetch());
    let page = paging.page(invitations.await?, |i| i.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateInvitation {
    email: String,
    role: String,
    /// Without any place, the role is for the whole instance.
    workspace_id: Option<String>,
    project_id: Option<String>,
    #[schema(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    /// When the role ends. The invitation itself lasts seven days.
    grant_expires_at: Option<String>,
}

/// The answer is the only place where the link appears. The invitation is worth no more than what its
/// author may give when it is accepted.
#[utoipa::path(post, path = "/api/v1/invitations", tag = "invitations", request_body = CreateInvitation,
    responses((status = 201, body = views::IssuedInvitation), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn invite(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateInvitation>,
) -> Result<(StatusCode, axum::Json<views::IssuedInvitation>), Failure> {
    let caller = &session.caller;
    let end = body.grant_expires_at.as_deref();
    let end = end.map(|text| parse_time("grant_expires_at", text));
    let draft = InvitationDraft {
        email: body.email,
        role: parse_role("role", &body.role)?,
        grant_expires_at: end.transpose()?,
    };
    let (workspace, project) = (body.workspace_id.as_deref(), body.project_id.as_deref());
    let scope = app.within(caller, workspace, project, body.environment);
    let proof = caller.authorize(right::MemberManage, scope.await?)?;
    let invited = app.directory.invite(proof, draft).await?;
    let view = views::IssuedInvitation {
        invitation: invited.invitation.into(),
        link: invited.link.expose().clone(),
    };
    Ok((StatusCode::CREATED, axum::Json(view)))
}

#[utoipa::path(delete, path = "/api/v1/invitations/{id}", tag = "invitations", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn revoke_invitation(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<InvitationId>,
) -> Result<StatusCode, Failure> {
    let reach = session.caller.reach(right::MemberManage, Scope::Instance)?;
    app.directory.revoke_invitation(&reach, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/security", tag = "security",
    responses((status = 200, body = views::Security), (status = 403, body = Problem)))]
pub async fn security(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Security>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    Ok(axum::Json(app.directory.security(proof).await?.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeSecurity {
    /// Members without a second factor then have no rights until they set one up.
    require_second_factor: bool,
    /// Can be turned off only while a super administrator has a passkey or a linked identity provider.
    password_sign_in: bool,
}

#[utoipa::path(put, path = "/api/v1/security", tag = "security", request_body = ChangeSecurity,
    params(("If-Match" = String, Header)),
    responses((status = 200, body = views::Security), (status = 403, body = Problem), (status = 409, body = Problem),
        (status = 412, body = Problem)))]
pub async fn change_security(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    headers: HeaderMap,
    Json(body): Json<ChangeSecurity>,
) -> Result<axum::Json<views::Security>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    let settings = SecuritySettings {
        require_second_factor: body.require_second_factor,
        password_sign_in: body.password_sign_in,
        version: required_if_match(&headers)?,
    };
    let changed = app.directory.change_security(proof, settings).await?;
    Ok(axum::Json(changed.into()))
}

#[utoipa::path(get, path = "/api/v1/workspaces/{id}/security", tag = "security", params(("id" = String, Path)),
    responses((status = 200, body = views::WorkspaceSecurity), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn workspace_security(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(workspace): Id<WorkspaceId>,
) -> Result<axum::Json<views::WorkspaceSecurity>, Failure> {
    let scope = Scope::Workspace { workspace };
    let proof = session.caller.authorize(right::MemberManage, scope)?;
    let required = app.directory.workspace_requires_second_factor(proof);
    Ok(axum::Json(views::WorkspaceSecurity {
        require_second_factor: required.await?,
    }))
}

/// Then counts for everybody with rights that reach into the workspace, also for instance administrators.
#[utoipa::path(put, path = "/api/v1/workspaces/{id}/security", tag = "security", params(("id" = String, Path)),
    request_body = views::WorkspaceSecurity,
    responses((status = 200, body = views::WorkspaceSecurity), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn change_workspace_security(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(workspace): Id<WorkspaceId>,
    Json(body): Json<views::WorkspaceSecurity>,
) -> Result<axum::Json<views::WorkspaceSecurity>, Failure> {
    let scope = Scope::Workspace { workspace };
    let proof = session.caller.authorize(right::MemberManage, scope)?;
    let required = body.require_second_factor;
    app.directory
        .set_workspace_second_factor(proof, required)
        .await?;
    Ok(axum::Json(body))
}
