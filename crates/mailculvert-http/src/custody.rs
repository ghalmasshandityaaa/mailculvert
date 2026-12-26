//! Where the data is and how it is kept: moves to another database, backups, what a restore left to decide,
//! and master keys.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    admin::TestReport,
    backup::{BackupSettings, RestoredMail},
    identity::{Caller, right},
    keys::{KeyOperator, KeyRefusal},
    operate::Reason,
    ports::TestStatus,
    storage::{Address, Engine, MoveTarget, ServerAddress},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::DomainError, id::MoveId, permission::Scope};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, parse_id, required_if_match},
    problem::{Failure, Problem},
    views::{AccountTest, custody as views},
};

// Storage -------------------------------------------------------------------------------------

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum EngineName {
    Postgres,
    Mysql,
}

/// Does not derive `Debug`, because of the password.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageTarget {
    Server {
        engine: EngineName,
        /// Also the name that the certificate must have.
        host: String,
        port: u16,
        database: String,
        username: String,
        /// Stored encrypted, and never returned.
        password: String,
        /// Without TLS the host must be internal and allowed.
        tls: bool,
        /// Lets exactly this host and port be a private address.
        allow_internal_destination: bool,
        /// PEM, trusted besides the public ones.
        certificate_authorities: Option<String>,
    },
    /// The file in the data directory of the gateway. It serves one instance.
    Sqlite,
    /// The database that this move left. Going back is a move in the other direction, which copies everything
    /// again: the old database does not have the mail that came since.
    Previous { move_id: String },
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TargetRequest {
    pub target: StorageTarget,
}

impl TryFrom<StorageTarget> for MoveTarget {
    type Error = Failure;

    fn try_from(target: StorageTarget) -> Result<Self, Failure> {
        Ok(match target {
            StorageTarget::Server {
                engine,
                host,
                port,
                database,
                username,
                password,
                tls,
                allow_internal_destination,
                certificate_authorities,
            } => Self::Address(Address::Server(Box::new(ServerAddress {
                engine: match engine {
                    EngineName::Postgres => Engine::Postgres,
                    EngineName::Mysql => Engine::MySql,
                },
                host,
                port,
                database,
                username,
                password: Secret::new(password),
                encrypted: tls,
                allows_internal: allow_internal_destination,
                authorities: certificate_authorities,
            }))),
            StorageTarget::Sqlite => Self::Address(Address::Sqlite),
            StorageTarget::Previous { move_id } => {
                Self::Previous(parse_id("target.move_id", &move_id)?)
            }
        })
    }
}

/// The database in use, and the moves to and from it.
#[utoipa::path(get, path = "/api/v1/storage", tag = "storage",
    responses((status = 200, body = views::Storage), (status = 403, body = Problem)))]
pub async fn status(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Storage>, Failure> {
    let proof = session
        .caller
        .authorize(right::StorageManage, Scope::Instance)?;
    Ok(axum::Json(app.storage.status(proof).await?.into()))
}

/// Connects to a database and tells whether it can take the installation. Leaves nothing behind.
#[utoipa::path(post, path = "/api/v1/storage/check", tag = "storage", request_body = TargetRequest,
    responses((status = 200, body = AccountTest), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn check(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<TargetRequest>,
) -> Result<axum::Json<AccountTest>, Failure> {
    let proof = session
        .caller
        .authorize(right::StorageManage, Scope::Instance)?;
    let steps = app.storage.check(proof, body.target.try_into()?).await?;
    let report = TestReport {
        ok: steps.iter().all(|step| step.status != TestStatus::Failed),
        steps,
    };
    Ok(axum::Json(report.into()))
}

/// Checks the target again and starts to copy, while mail flows. Nothing changes over before the switch.
#[utoipa::path(post, path = "/api/v1/storage/moves", tag = "storage", request_body = TargetRequest,
    responses((status = 202, body = views::Started), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn begin_move(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<TargetRequest>,
) -> Result<(StatusCode, axum::Json<views::Started>), Failure> {
    let proof = session
        .caller
        .authorize(right::StorageManage, Scope::Instance)?;
    let id = app.storage.begin(proof, body.target.try_into()?).await?;
    let started = views::Started { id: id.to_string() };
    Ok((StatusCode::ACCEPTED, axum::Json(started)))
}

/// Starts the pause as soon as the copy is ready, and then switches. New mail gets a temporary error meanwhile.
#[utoipa::path(post, path = "/api/v1/storage/moves/{id}/switch", tag = "storage", params(("id" = String, Path)),
    responses((status = 202), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn switch(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MoveId>,
) -> Result<StatusCode, Failure> {
    let proof = session
        .caller
        .authorize(right::StorageManage, Scope::Instance)?;
    app.storage.confirm(proof, id).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Until the switch. The database in use stays as it is.
#[utoipa::path(post, path = "/api/v1/storage/moves/{id}/cancel", tag = "storage", params(("id" = String, Path)),
    responses((status = 202), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn cancel_move(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MoveId>,
) -> Result<StatusCode, Failure> {
    let proof = session
        .caller
        .authorize(right::StorageManage, Scope::Instance)?;
    app.storage.cancel(proof, id).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Deletes the data in the database that this move left. What stays is a note that says where it moved.
#[utoipa::path(delete, path = "/api/v1/storage/moves/{id}/source", tag = "storage", params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn delete_source(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MoveId>,
) -> Result<StatusCode, Failure> {
    let proof = session
        .caller
        .authorize(right::StorageManage, Scope::Instance)?;
    app.storage.delete_previous(proof, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// Backups -------------------------------------------------------------------------------------

/// Files, settings, and whether the last backup failed or is overdue.
#[utoipa::path(get, path = "/api/v1/backups", tag = "backups",
    responses((status = 200, body = views::Backups), (status = 403, body = Problem)))]
pub async fn backups(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Backups>, Failure> {
    let proof = session
        .caller
        .authorize(right::BackupManage, Scope::Instance)?;
    Ok(axum::Json(app.backups.overview(proof).await?.into()))
}

/// Starts a backup now. The list shows how it went.
#[utoipa::path(post, path = "/api/v1/backups", tag = "backups",
    responses((status = 202, body = views::Started), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn create_backup(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<(StatusCode, axum::Json<views::Started>), Failure> {
    let proof = session
        .caller
        .authorize(right::BackupManage, Scope::Instance)?;
    let id = app.backups.request(proof).await?;
    let started = views::Started { id: id.to_string() };
    Ok((StatusCode::ACCEPTED, axum::Json(started)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeBackupSettings {
    /// Null makes backups only on request.
    every_hours: Option<u32>,
    /// How many files stay.
    keep: u32,
}

#[utoipa::path(put, path = "/api/v1/backups/settings", tag = "backups", request_body = ChangeBackupSettings,
    params(("If-Match" = String, Header)),
    responses((status = 200, body = views::Backups), (status = 403, body = Problem), (status = 412, body = Problem),
        (status = 422, body = Problem)))]
pub async fn change_backup_settings(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    headers: HeaderMap,
    Json(body): Json<ChangeBackupSettings>,
) -> Result<axum::Json<views::Backups>, Failure> {
    let proof = session
        .caller
        .authorize(right::BackupManage, Scope::Instance)?;
    let settings = BackupSettings {
        every_hours: body.every_hours,
        keep: body.keep,
        version: required_if_match(&headers)?,
    };
    let changed = app.backups.change_settings(proof, settings).await?;
    Ok(axum::Json(changed.into()))
}

/// What a restore left to decide. 404 when this installation was never restored.
#[utoipa::path(get, path = "/api/v1/restoration", tag = "backups",
    responses((status = 200, body = views::Restoration), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn restoration(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Restoration>, Failure> {
    let proof = session
        .caller
        .authorize(right::BackupManage, Scope::Instance)?;
    let found = app.backups.restoration(proof).await?;
    let found = found.ok_or(mailculvert_domain::error::ErrorCode::NotFound)?;
    Ok(axum::Json(found.into()))
}

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RestoredDecision {
    /// Send them. What was sent after the backup is sent a second time.
    Release,
    Cancel,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DecideRestored {
    decision: RestoredDecision,
    /// Must be true to release.
    #[serde(default)]
    acknowledge_duplicate_risk: bool,
    reason: String,
}

/// Decides about every message that the restore paused.
#[utoipa::path(post, path = "/api/v1/restoration/decide", tag = "backups", request_body = DecideRestored,
    responses((status = 200, body = views::Decided), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn decide_restored(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<DecideRestored>,
) -> Result<axum::Json<views::Decided>, Failure> {
    let proof = session
        .caller
        .authorize(right::BackupManage, Scope::Instance)?;
    let what = match body.decision {
        RestoredDecision::Release => RestoredMail::Release,
        RestoredDecision::Cancel => RestoredMail::Cancel,
    };
    let (acknowledged, reason) = (
        body.acknowledge_duplicate_risk,
        Reason::parse(&body.reason)?,
    );
    let decided = app
        .backups
        .decide_restored(proof, what, acknowledged, reason);
    let messages = decided.await?;
    Ok(axum::Json(views::Decided { messages }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MarkQuotas {
    reason: String,
}

/// Uses up the current window of every limit, because nobody knows what was sent since the backup.
#[utoipa::path(post, path = "/api/v1/restoration/quotas", tag = "backups", request_body = MarkQuotas,
    responses((status = 200, body = views::MarkedQuotas), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn mark_quotas(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<MarkQuotas>,
) -> Result<axum::Json<views::MarkedQuotas>, Failure> {
    let proof = session
        .caller
        .authorize(right::BackupManage, Scope::Instance)?;
    let reason = Reason::parse(&body.reason)?;
    let limits = app.backups.mark_quotas_used(proof, reason).await?;
    Ok(axum::Json(views::MarkedQuotas { limits }))
}

// Keys ----------------------------------------------------------------------------------------

fn key_operator(caller: &Caller) -> Result<KeyOperator<'_>, DomainError> {
    let proof = caller.authorize(right::KeyManage, Scope::Instance)?;
    Ok(KeyOperator::User(proof))
}

/// The versions of the master key, and how far everything is wrapped under the active one.
#[utoipa::path(get, path = "/api/v1/keys", tag = "keys",
    responses((status = 200, body = views::Keys), (status = 403, body = Problem)))]
pub async fn keys(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Keys>, Failure> {
    let operator = key_operator(&session.caller)?;
    Ok(axum::Json(app.keys.overview(&operator).await?.into()))
}

/// Adds a version without using it, so that the keys can be exported first.
#[utoipa::path(post, path = "/api/v1/keys", tag = "keys",
    responses((status = 201, body = views::AddedKey), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn add_key(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<(StatusCode, axum::Json<views::AddedKey>), Failure> {
    let version = app.keys.add(&key_operator(&session.caller)?).await?;
    Ok((StatusCode::CREATED, axum::Json(views::AddedKey { version })))
}

fn version(text: &str) -> Result<u32, KeyRefusal> {
    text.parse().map_err(|_| KeyRefusal::Unknown)
}

/// Seals new data under this version from now on, and wraps everything else again.
#[utoipa::path(post, path = "/api/v1/keys/{version}/activate", tag = "keys", params(("version" = u32, Path)),
    responses((status = 202), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn activate_key(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Path(text): Path<String>,
) -> Result<StatusCode, Failure> {
    let operator = key_operator(&session.caller)?;
    app.keys.activate(&operator, version(&text)?).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Destroys a master key that nothing needs any more. Every instance must have restarted since it was active.
#[utoipa::path(post, path = "/api/v1/keys/{version}/retire", tag = "keys", params(("version" = u32, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 409, body = Problem)))]
pub async fn retire_key(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Path(text): Path<String>,
) -> Result<StatusCode, Failure> {
    let operator = key_operator(&session.caller)?;
    app.keys.retire(&operator, version(&text)?).await?;
    Ok(StatusCode::NO_CONTENT)
}
