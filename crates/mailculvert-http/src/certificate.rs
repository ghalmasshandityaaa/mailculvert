//! The certificate of the TLS listeners, and the proof for its authority that a name leads here.

use axum::{
    extract::{Path, State},
    http::{StatusCode, header},
    response::IntoResponse,
};
use mailculvert_app::identity::right;
use mailculvert_domain::{error::ErrorCode, permission::Scope};

use crate::{
    App,
    access::SignedIn,
    problem::{Failure, Problem},
    views::certificate as views,
};

/// Below this an authority asks over plain HTTP, on port 80 of the name (RFC 8555 section 8.3).
pub const CHALLENGES: &str = "/.well-known/acme-challenge/";

/// For the certificate authority. The answer is no secret.
#[utoipa::path(get, path = "/.well-known/acme-challenge/{token}", tag = "certificate",
    params(("token" = String, Path)),
    responses((status = 200, body = String, content_type = "application/octet-stream"),
        (status = 404, body = Problem)))]
pub async fn challenge(
    State(app): State<App>,
    Path(token): Path<String>,
) -> Result<impl IntoResponse, Failure> {
    let answer = app
        .certificates
        .challenge_answer(&token, app.clock.now())
        .await?;
    let answer = answer.ok_or(ErrorCode::NotFound)?;
    let kind = [(header::CONTENT_TYPE, "application/octet-stream")];
    Ok((kind, answer.expose().clone()))
}

/// What the gateway that answers shows to its clients, and how the renewal goes. Never the private key.
#[utoipa::path(get, path = "/api/v1/certificate", tag = "certificate",
    responses((status = 200, body = views::TlsCertificate), (status = 403, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::TlsCertificate>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    Ok(axum::Json(app.certificates.overview(proof).await?.into()))
}

/// Orders a new certificate now. 409 when the certificate is not managed, and 429 while the authority wants no
/// orders.
#[utoipa::path(post, path = "/api/v1/certificate/renew", tag = "certificate",
    responses((status = 202), (status = 403, body = Problem), (status = 409, body = Problem),
        (status = 429, body = Problem)))]
pub async fn renew(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<StatusCode, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    app.certificates.renew_now(proof).await?;
    Ok(StatusCode::ACCEPTED)
}
