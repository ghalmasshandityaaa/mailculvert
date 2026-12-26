//! Where applications hear what became of their mail.

use std::collections::BTreeSet;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    identity::right,
    outcomes::{DestinationDraft, OutcomeTarget, TargetDraft},
};
use mailculvert_domain::{id::OutcomeTargetId, outcome::OutcomeEvent, submission::Environment};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, required_if_match},
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{
        code,
        outcomes::{ChangedTarget, OutcomeTarget as View, TargetTest},
    },
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct TargetQuery {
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

// Does not derive `Debug`, because of the secret.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetDestination {
    /// Gets a signed call.
    Webhook {
        url: String,
        /// `whsec_` and 24 to 64 bytes in Base64. Left out, the one so far stays while the URL does, and
        /// otherwise the gateway makes one.
        secret: Option<String>,
        /// Lets the URL lead into your own network. Needs `settings.manage` and a recent verification.
        #[serde(default)]
        allow_internal_destination: bool,
    },
    /// Gets a report, at most every 15 minutes, once somebody has confirmed the address.
    Mail {
        /// An address that an account of the project may send as.
        from: String,
        to: String,
    },
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetSettings {
    destination: TargetDestination,
    /// At least one. For mail only `failed`, `bounced` and `complained`.
    #[schema(value_type = Vec<code::OutcomeEvent>)]
    events: BTreeSet<OutcomeEvent>,
    enabled: bool,
    /// Complete addresses of recipients. Needs `message.read_sensitive`, and ends when you lose it.
    #[serde(default)]
    shows_addresses: bool,
}

impl From<TargetSettings> for TargetDraft {
    fn from(settings: TargetSettings) -> Self {
        Self {
            destination: match settings.destination {
                TargetDestination::Webhook {
                    url,
                    secret,
                    allow_internal_destination,
                } => DestinationDraft::Webhook {
                    url,
                    secret,
                    allow_internal: allow_internal_destination,
                },
                TargetDestination::Mail { from, to } => DestinationDraft::Mail { from, to },
            },
            events: settings.events,
            enabled: settings.enabled,
            shows_addresses: settings.shows_addresses,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateTarget {
    project_id: String,
    #[schema(value_type = code::Environment)]
    environment: Environment,
    destination: TargetDestination,
    #[schema(value_type = Vec<code::OutcomeEvent>)]
    events: BTreeSet<OutcomeEvent>,
    enabled: bool,
    #[serde(default)]
    shows_addresses: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmTarget {
    code: String,
}

fn changed((target, secret): (OutcomeTarget, Option<String>)) -> axum::Json<ChangedTarget> {
    axum::Json(ChangedTarget {
        target: target.into(),
        secret,
    })
}

#[utoipa::path(get, path = "/api/v1/outcome-targets", tag = "outcomes", params(TargetQuery),
    responses((status = 200, body = Page<View>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<TargetQuery>,
) -> Result<axum::Json<Page<View>>, Failure> {
    let paging = Paging::new(&("outcome_targets", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session
        .caller
        .reach(right::CredentialManage, within.await?)?;
    let after = paging.position(query.cursor.as_deref(), |id| {
        id.parse::<OutcomeTargetId>().ok()
    })?;
    let found = app.outcomes.targets(&reach, after, paging.fetch()).await?;
    let page = paging.page(found, |target| target.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// One of each kind for a project environment. The signing secret is shown only here, and only when the gateway
/// made it.
#[utoipa::path(post, path = "/api/v1/outcome-targets", tag = "outcomes", request_body = CreateTarget,
    responses((status = 201, body = ChangedTarget), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateTarget>,
) -> Result<(StatusCode, axum::Json<ChangedTarget>), Failure> {
    let caller = &session.caller;
    let project = Some(body.project_id.as_str());
    let scope = app.within(caller, None, project, Some(body.environment));
    let proof = caller.authorize(right::CredentialManage, scope.await?)?;
    let settings = TargetSettings {
        destination: body.destination,
        events: body.events,
        enabled: body.enabled,
        shows_addresses: body.shows_addresses,
    };
    let created = app.outcomes.create(proof, settings.into()).await?;
    Ok((StatusCode::CREATED, changed(created)))
}

/// Replaces the settings. Another address must be confirmed again. Whoever changes a target answers for the
/// addresses that it shows. Switched off, it forgets what waits.
#[utoipa::path(put, path = "/api/v1/outcome-targets/{id}", tag = "outcomes", request_body = TargetSettings,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = ChangedTarget), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<OutcomeTargetId>,
    headers: HeaderMap,
    Json(body): Json<TargetSettings>,
) -> Result<axum::Json<ChangedTarget>, Failure> {
    let scope = app.outcomes.locate(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    let version = required_if_match(&headers)?;
    let new = app.outcomes.change(proof, id, version, body.into()).await?;
    Ok(changed(new))
}

#[utoipa::path(delete, path = "/api/v1/outcome-targets/{id}", tag = "outcomes",
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 412, body = Problem)))]
pub async fn remove(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<OutcomeTargetId>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    let scope = app.outcomes.locate(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    let version = required_if_match(&headers)?;
    app.outcomes.remove(proof, id, version).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Calls the webhook once with `type` `test` and no events.
#[utoipa::path(post, path = "/api/v1/outcome-targets/{id}/test", tag = "outcomes", params(("id" = String, Path)),
    responses((status = 200, body = TargetTest), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn test(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<OutcomeTargetId>,
) -> Result<axum::Json<TargetTest>, Failure> {
    let scope = app.outcomes.locate(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    let tested = app.outcomes.test(proof, id).await?;
    Ok(axum::Json(TargetTest {
        ok: tested.is_ok(),
        problem: tested.err(),
    }))
}

/// Sends a code to the address of a mail target, at most once a minute.
#[utoipa::path(post, path = "/api/v1/outcome-targets/{id}/code", tag = "outcomes", params(("id" = String, Path)),
    responses((status = 202), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn send_code(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<OutcomeTargetId>,
) -> Result<StatusCode, Failure> {
    let scope = app.outcomes.locate(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    app.outcomes.send_code(proof, id).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Takes the code that the address got. Five wrong ones, or 30 minutes, end it.
#[utoipa::path(post, path = "/api/v1/outcome-targets/{id}/confirm", tag = "outcomes", request_body = ConfirmTarget,
    params(("id" = String, Path)),
    responses((status = 200, body = View), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn confirm(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<OutcomeTargetId>,
    Json(body): Json<ConfirmTarget>,
) -> Result<axum::Json<View>, Failure> {
    let scope = app.outcomes.locate(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    let target = app.outcomes.confirm(proof, id, &body.code).await?;
    Ok(axum::Json(target.into()))
}
