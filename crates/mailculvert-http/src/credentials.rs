use std::time::Duration;

use axum::{extract::State, http::StatusCode};
use mailculvert_app::{
    admin::{self, CredentialDraft},
    identity::right,
};
use mailculvert_domain::{
    id::CredentialId,
    permission::Scope,
    submission::{DeliveryMode, Environment, MessageClass},
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_id, parse_time},
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{self, code},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CredentialQuery {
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

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateCredential {
    project_id: String,
    #[schema(value_type = code::Environment)]
    environment: Environment,
    kind: views::CredentialKind,
    name: String,
    /// Addresses, or domains written as `@example.com`.
    allowed_senders: Vec<String>,
    /// Also allows the empty sender `<>` of bounces and automatic replies. The `From` field is checked all the same.
    #[serde(default)]
    null_sender: bool,
    /// `otp`, `authentication` and `reset` need `class.high_priority`.
    #[schema(value_type = Vec<code::MessageClass>)]
    allowed_classes: Vec<MessageClass>,
    /// Addresses or ranges such as `192.0.2.0/24`. Everywhere when empty.
    allowed_networks: Vec<String>,
    #[schema(value_type = code::DeliveryMode)]
    delivery_mode: DeliveryMode,
    expires_at: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/credentials", tag = "credentials", params(CredentialQuery),
    responses((status = 200, body = Page<views::Credential>), (status = 403, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<CredentialQuery>,
) -> Result<axum::Json<Page<views::Credential>>, Failure> {
    let paging = Paging::new(&("credentials", &query), query.limit)?;
    let within = app
        .within(
            &session.caller,
            query.workspace_id.as_deref(),
            query.project_id.as_deref(),
            query.environment,
        )
        .await?;
    let reach = session.caller.reach(right::CredentialManage, within)?;
    let after = paging.position(query.cursor.as_deref(), |id| {
        id.parse::<CredentialId>().ok()
    })?;
    let credentials = app.admin.credentials(&reach, after, paging.fetch()).await?;
    let page = paging.page(credentials, |c| c.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// Issues an API key or an SMTP credential. The answer is the only place where the secret appears.
#[utoipa::path(post, path = "/api/v1/credentials", tag = "credentials", request_body = CreateCredential,
    responses((status = 201, body = views::IssuedCredential), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateCredential>,
) -> Result<(StatusCode, axum::Json<views::IssuedCredential>), Failure> {
    let project = parse_id("project_id", &body.project_id)?;
    let caller = &session.caller;
    let tenant = app.admin.tenant(caller, project, body.environment).await?;
    let proof = caller.authorize(right::CredentialManage, Scope::Environment(tenant))?;
    let expires_at = body.expires_at.as_deref();
    let expires_at = expires_at.map(|text| parse_time("expires_at", text));
    let draft = CredentialDraft {
        kind: match body.kind {
            views::CredentialKind::Api => admin::CredentialKind::Api,
            views::CredentialKind::Smtp => admin::CredentialKind::Smtp,
        },
        name: body.name,
        allowed_senders: body.allowed_senders,
        null_sender: body.null_sender,
        allowed_classes: body.allowed_classes,
        allowed_networks: body.allowed_networks,
        delivery_mode: body.delivery_mode,
        expires_at: expires_at.transpose()?,
    };
    let issued = app.admin.issue_credential(proof, draft).await?;
    Ok((StatusCode::CREATED, axum::Json(issued_view(&app, issued))))
}

fn issued_view(app: &App, issued: admin::Issued) -> views::IssuedCredential {
    let endpoint = match issued.credential.kind {
        admin::CredentialKind::Smtp => Some(app.config.smtp_endpoint.clone()),
        admin::CredentialKind::Api => None,
    };
    views::IssuedCredential {
        username: issued.credential.lookup.clone(),
        secret: issued.secret.expose().clone(),
        credential: issued.credential.into(),
        smtp_endpoint: endpoint,
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateCredential {
    /// How long the secret so far still works, at most 30 days. 0 ends it at once.
    overlap_seconds: u32,
}

/// Issues another secret for the same credential. An earlier one than the last stops working at once.
#[utoipa::path(post, path = "/api/v1/credentials/{id}/rotate", tag = "credentials", params(("id" = String, Path)),
    request_body = RotateCredential,
    responses((status = 200, body = views::IssuedCredential), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn rotate(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<CredentialId>,
    Json(body): Json<RotateCredential>,
) -> Result<axum::Json<views::IssuedCredential>, Failure> {
    let scope = app.admin.locate_credential(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    let overlap = Duration::from_secs(body.overlap_seconds.into());
    let issued = app.admin.rotate_credential(proof, id, overlap).await?;
    Ok(axum::Json(issued_view(&app, issued)))
}

/// Takes effect with the next sign-in or request that uses the credential.
#[utoipa::path(delete, path = "/api/v1/credentials/{id}", tag = "credentials", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn revoke(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<CredentialId>,
) -> Result<StatusCode, Failure> {
    let scope = app.admin.locate_credential(&session.caller, id).await?;
    let proof = session.caller.authorize(right::CredentialManage, scope)?;
    app.admin.revoke_credential(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
