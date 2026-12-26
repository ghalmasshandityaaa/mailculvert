//! Routing policies and the simulator.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    identity::right,
    operate::{Hypothetical, RouteChoice, SimulationMessage},
};
use mailculvert_domain::{
    error::ErrorCode,
    id::{PolicyId, WorkspaceId},
    permission::Scope,
    routing::PolicyDocument,
    submission::{Environment, MessageClass},
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_id, required_if_match},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{code, document, operate as views},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PolicyQuery {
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

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct VersionQuery {
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DifferenceQuery {
    from: u32,
    to: u32,
}

/// Policies of the caller's workspaces, and those that route mail of the caller's projects.
#[utoipa::path(get, path = "/api/v1/policies", tag = "routing", params(PolicyQuery),
    responses((status = 200, body = Page<views::RoutingPolicy>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<PolicyQuery>,
) -> Result<axum::Json<Page<views::RoutingPolicy>>, Failure> {
    let paging = Paging::new(&("policies", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session.caller.reach(right::RouteRead, within.await?)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<PolicyId>().ok())?;
    let policies = app
        .operations
        .policies(&reach, after, paging.fetch())
        .await?;
    let page = paging.page(policies, |policy| policy.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreatePolicy {
    workspace_id: String,
    name: String,
    #[schema(value_type = document::PolicyDocument)]
    document: PolicyDocument,
}

/// Creates version 1. It routes nothing until it is bound to a project environment. A 422 lists every
/// problem with its place in the document.
#[utoipa::path(post, path = "/api/v1/policies", tag = "routing", request_body = CreatePolicy,
    responses((status = 201, body = views::RoutingPolicy), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreatePolicy>,
) -> Result<(StatusCode, axum::Json<views::RoutingPolicy>), Failure> {
    let workspace = parse_id::<WorkspaceId>("workspace_id", &body.workspace_id)?;
    let proof = session
        .caller
        .authorize(right::RouteManage, Scope::Workspace { workspace })?;
    let policy = app
        .operations
        .create_policy(proof, body.name, body.document)
        .await?;
    Ok((StatusCode::CREATED, axum::Json(policy.into())))
}

#[utoipa::path(get, path = "/api/v1/policies/{id}", tag = "routing", params(("id" = String, Path)),
    responses((status = 200, body = views::RoutingPolicy), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<PolicyId>,
) -> Result<axum::Json<views::RoutingPolicy>, Failure> {
    let reach = session.caller.reach(right::RouteRead, Scope::Instance)?;
    Ok(axum::Json(app.operations.policy(&reach, id).await?.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SavePolicy {
    /// Keeps the name when it is left out.
    name: Option<String>,
    #[schema(value_type = document::PolicyDocument)]
    document: PolicyDocument,
}

/// Saves the next version and makes it active. A 422 lists every problem with its place in the document.
#[utoipa::path(put, path = "/api/v1/policies/{id}", tag = "routing", request_body = SavePolicy,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::RoutingPolicy), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn save(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<PolicyId>,
    headers: HeaderMap,
    Json(body): Json<SavePolicy>,
) -> Result<axum::Json<views::RoutingPolicy>, Failure> {
    let scope = app.operations.locate_policy(&session.caller, id).await?;
    let proof = session.caller.authorize(right::RouteManage, scope)?;
    let edit = required_if_match(&headers)?;
    let policy = app
        .operations
        .save_policy(proof, id, edit, body.name, body.document);
    Ok(axum::Json(policy.await?.into()))
}

/// Newest first.
#[utoipa::path(get, path = "/api/v1/policies/{id}/versions", tag = "routing", params(("id" = String, Path), VersionQuery),
    responses((status = 200, body = Page<views::PolicyVersion>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn versions(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<PolicyId>,
    Query(query): Query<VersionQuery>,
) -> Result<axum::Json<Page<views::PolicyVersion>>, Failure> {
    let paging = Paging::new(&("policy_versions", id, &query), query.limit)?;
    let before = paging.position(query.cursor.as_deref(), |version| version.parse().ok())?;
    let reach = session.caller.reach(right::RouteRead, Scope::Instance)?;
    let versions = app
        .operations
        .policy_versions(&reach, id, before, paging.fetch())
        .await?;
    let page = paging.page(versions, |version| version.version.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[utoipa::path(get, path = "/api/v1/policies/{id}/versions/{version}", tag = "routing",
    params(("id" = String, Path), ("version" = u32, Path)),
    responses((status = 200, body = views::StoredPolicy), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn version(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    path: Result<Path<(String, u32)>, axum::extract::rejection::PathRejection>,
) -> Result<axum::Json<views::StoredPolicy>, Failure> {
    let Path((id, version)) = path.map_err(|_| ErrorCode::NotFound)?;
    let id = id.parse::<PolicyId>().map_err(|_| ErrorCode::NotFound)?;
    let reach = session.caller.reach(right::RouteRead, Scope::Instance)?;
    let policy = app
        .operations
        .policy_document(&reach, id, Some(version))
        .await?;
    Ok(axum::Json(policy.into()))
}

/// What changes from one version to another.
#[utoipa::path(get, path = "/api/v1/policies/{id}/difference", tag = "routing",
    params(("id" = String, Path), DifferenceQuery),
    responses((status = 200, body = Page<views::PolicyDifference>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn difference(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<PolicyId>,
    Query(query): Query<DifferenceQuery>,
) -> Result<axum::Json<Page<views::PolicyDifference>>, Failure> {
    let reach = session.caller.reach(right::RouteRead, Scope::Instance)?;
    let found = app
        .operations
        .compare_policies(&reach, id, query.from, query.to)
        .await?;
    Ok(axum::Json(whole(
        found.into_iter().map(Into::into).collect(),
    )))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ActivatePolicy {
    version: u32,
}

/// Makes any saved version active, after a new check for every environment that the policy serves.
#[utoipa::path(post, path = "/api/v1/policies/{id}/activate", tag = "routing", request_body = ActivatePolicy,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::RoutingPolicy), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn activate(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<PolicyId>,
    headers: HeaderMap,
    Json(body): Json<ActivatePolicy>,
) -> Result<axum::Json<views::RoutingPolicy>, Failure> {
    let scope = app.operations.locate_policy(&session.caller, id).await?;
    let proof = session.caller.authorize(right::RouteManage, scope)?;
    let edit = required_if_match(&headers)?;
    let policy = app
        .operations
        .activate_policy(proof, id, edit, body.version)
        .await?;
    Ok(axum::Json(policy.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindPolicy {
    project_id: String,
    #[schema(value_type = code::Environment)]
    environment: Environment,
}

/// Routes the mail of this environment by this policy from now on, instead of any other.
#[utoipa::path(post, path = "/api/v1/policies/{id}/bind", tag = "routing", request_body = BindPolicy,
    params(("id" = String, Path)),
    responses((status = 200, body = views::RoutingPolicy), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn bind(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<PolicyId>,
    Json(body): Json<BindPolicy>,
) -> Result<axum::Json<views::RoutingPolicy>, Failure> {
    let caller = &session.caller;
    let scope = app.operations.locate_policy(caller, id).await?;
    let proof = caller.authorize(right::RouteManage, scope)?;
    let project = parse_id("project_id", &body.project_id)?;
    let tenant = app.admin.tenant(caller, project, body.environment).await?;
    let policy = app.operations.bind_policy(proof, id, tenant).await?;
    Ok(axum::Json(policy.into()))
}

/// A message that does not exist.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HypotheticalMessage {
    /// Empty for the null sender.
    sender: String,
    /// The address in the `From` field. The sender when it is left out, so the null sender needs it.
    from: Option<String>,
    /// Whom `To` and `Cc` name.
    recipients: Vec<String>,
    /// Recipients whom nobody else sees.
    #[serde(default)]
    hidden: Vec<String>,
    /// File names. Some providers refuse some types.
    #[serde(default)]
    attachments: Vec<String>,
    #[schema(value_type = code::MessageClass)]
    class: MessageClass,
    size_bytes: u64,
    credential_id: Option<String>,
    /// Submitted as MIME, which not every provider takes.
    #[serde(default)]
    raw_mime: bool,
    #[serde(default)]
    eight_bit: bool,
}

/// Either `message_id`, or `message` with `project_id` and `environment`. Routes by `draft`, or by
/// `policy_id` with `policy_version`, or by the policy that is bound to the environment.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Simulate {
    project_id: Option<String>,
    #[schema(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    message_id: Option<String>,
    message: Option<HypotheticalMessage>,
    policy_id: Option<String>,
    /// The active one when it is left out.
    policy_version: Option<u32>,
    #[schema(value_type = Option<document::PolicyDocument>)]
    draft: Option<PolicyDocument>,
}

/// Shows how a message would be routed now, with the code and the live state that route real mail. Sends
/// and changes nothing.
#[utoipa::path(post, path = "/api/v1/routing/simulate", tag = "routing", request_body = Simulate,
    responses((status = 200, body = views::Simulation), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn simulate(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<Simulate>,
) -> Result<axum::Json<views::Simulation>, Failure> {
    let caller = &session.caller;
    let route = match (body.policy_id, body.policy_version, body.draft) {
        (None, None, None) => RouteChoice::Bound,
        (Some(id), version, None) => RouteChoice::Policy(parse_id("policy_id", &id)?, version),
        (None, None, Some(draft)) => RouteChoice::Draft(Box::new(draft)),
        _ => {
            let message = "Give a policy_id, a draft, or neither.";
            return Err(Failure::field("draft", "ambiguous", message));
        }
    };
    let messages = match body.message_id {
        Some(_) => Some(caller.reach(right::MessageRead, Scope::Instance)?),
        None => None,
    };
    let (tenant, message) = match (
        body.message_id,
        body.message,
        body.project_id,
        body.environment,
    ) {
        (Some(id), None, None, None) => {
            let id = parse_id("message_id", &id)?;
            let reach = messages.as_ref().ok_or(ErrorCode::NotFound)?;
            let tenant = app.operations.environment_of(reach, id).await?;
            (tenant, SimulationMessage::Stored(id))
        }
        (None, Some(message), Some(project), Some(environment)) => {
            let project = parse_id("project_id", &project)?;
            let tenant = app.admin.tenant(caller, project, environment).await?;
            let credential = message.credential_id.as_deref();
            let credential = credential.map(|id| parse_id("message.credential_id", id));
            let message = Hypothetical {
                sender: message.sender,
                from: message.from,
                recipients: message.recipients,
                hidden: message.hidden,
                attachments: message.attachments,
                class: message.class,
                size: message.size_bytes,
                credential: credential.transpose()?,
                raw_mime: message.raw_mime,
                eight_bit: message.eight_bit,
            };
            (tenant, SimulationMessage::New(message))
        }
        _ => {
            let message = "Give a message_id, or a message with project_id and environment.";
            return Err(Failure::field("message", "required", message));
        }
    };
    let proof = caller.authorize(right::RouteRead, Scope::Environment(tenant))?;
    let policies = caller.reach(right::RouteRead, Scope::Instance)?;
    let result = app
        .operations
        .simulate(proof, &policies, messages.as_ref(), route, message);
    Ok(axum::Json(result.await?.into()))
}
