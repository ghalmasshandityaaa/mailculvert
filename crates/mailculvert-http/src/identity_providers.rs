//! OpenID Connect providers.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::identity::{Caller, ProviderDraft, ProviderRule, right};
use mailculvert_crypto::Secret;
use mailculvert_domain::{id::IdentityProviderId, permission::Scope};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, required_if_match},
    members::parse_role,
    page::{Page, whole},
    problem::{Failure, Problem},
    views::directory as views,
};

// Does not derive `Debug`, because of the secret.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveIdentityProvider {
    name: String,
    /// Exactly as the provider writes it, such as `https://id.example.com`.
    issuer: String,
    client_id: String,
    /// Never returned. Null keeps the stored one; it must be given again when the issuer changes.
    client_secret: Option<String>,
    /// The claim of the ID token that lists the groups, such as `groups`.
    groups_claim: String,
    /// Whoever has an address in one of these, verified by the provider, becomes a member with the first
    /// sign-in. Empty: only by invitation.
    domains: Vec<String>,
    /// Only what the caller could give to somebody for good.
    rules: Vec<views::ProviderRule>,
    /// The provider checks a second factor itself, so none is asked for here.
    satisfies_second_factor: bool,
    /// Lets the host and port of the provider be a private address, also without encryption.
    allow_internal_destination: bool,
    enabled: bool,
}

async fn draft(
    app: &App,
    caller: &Caller,
    body: SaveIdentityProvider,
) -> Result<ProviderDraft, Failure> {
    let mut rules = Vec::with_capacity(body.rules.len());
    for (index, rule) in body.rules.into_iter().enumerate() {
        let (workspace, project) = (rule.workspace_id.as_deref(), rule.project_id.as_deref());
        rules.push(ProviderRule {
            role: parse_role(&format!("rules[{index}].role"), &rule.role)?,
            scope: app
                .within(caller, workspace, project, rule.environment)
                .await?,
            group: rule.group,
        });
    }
    Ok(ProviderDraft {
        name: body.name,
        issuer: body.issuer,
        client_id: body.client_id,
        client_secret: body.client_secret.map(Secret::new),
        groups_claim: body.groups_claim,
        domains: body.domains,
        rules,
        satisfies_second_factor: body.satisfies_second_factor,
        allow_internal: body.allow_internal_destination,
        enabled: body.enabled,
    })
}

#[utoipa::path(get, path = "/api/v1/identity-providers", tag = "security",
    responses((status = 200, body = Page<views::IdentityProvider>), (status = 403, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<Page<views::IdentityProvider>>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    let all = app.directory.identity_providers(proof).await?.into_iter();
    Ok(axum::Json(whole(all.map(Into::into).collect())))
}

#[utoipa::path(post, path = "/api/v1/identity-providers", tag = "security", request_body = SaveIdentityProvider,
    responses((status = 201, body = views::IdentityProvider), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<SaveIdentityProvider>,
) -> Result<(StatusCode, axum::Json<views::IdentityProvider>), Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    let draft = draft(&app, &session.caller, body).await?;
    let saved = app.directory.save_identity_provider(proof, None, draft);
    Ok((StatusCode::CREATED, axum::Json(saved.await?.into())))
}

#[utoipa::path(get, path = "/api/v1/identity-providers/{id}", tag = "security", params(("id" = String, Path)),
    responses((status = 200, body = views::IdentityProvider), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<IdentityProviderId>,
) -> Result<axum::Json<views::IdentityProvider>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    let provider = app.directory.identity_provider(proof, id).await?;
    Ok(axum::Json(provider.into()))
}

/// Rights that came through the provider end, and come back by the new rules with the next sign-in.
#[utoipa::path(put, path = "/api/v1/identity-providers/{id}", tag = "security", request_body = SaveIdentityProvider,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::IdentityProvider), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<IdentityProviderId>,
    headers: HeaderMap,
    Json(body): Json<SaveIdentityProvider>,
) -> Result<axum::Json<views::IdentityProvider>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    let version = required_if_match(&headers)?;
    if version < 1 {
        return Err(mailculvert_app::identity::Refusal::Stale.into());
    }
    let draft = draft(&app, &session.caller, body).await?;
    let saved = app
        .directory
        .save_identity_provider(proof, Some((id, version)), draft)
        .await?;
    Ok(axum::Json(saved.into()))
}

/// Members can then no longer sign in through it, and lose the rights that it gave.
#[utoipa::path(delete, path = "/api/v1/identity-providers/{id}", tag = "security", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn remove(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<IdentityProviderId>,
) -> Result<StatusCode, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    app.directory.remove_identity_provider(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
