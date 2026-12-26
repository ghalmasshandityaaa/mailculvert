//! The overview, known problems, the audit trail, the log, sending domains, kept searches, and what a
//! message says.

use std::{collections::BTreeMap, time::Duration};

use axum::{
    body::Body,
    extract::State,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures_util::{Stream, stream};
use mailculvert_app::{
    identity::{Caller, right},
    insight::{LogFilter, OverviewPeriod, TrailEntry, TrailExport, TrailFilter},
    ports::StoreError,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::{MessageId, SavedFilterId, WorkspaceId},
    permission::{Permission, Scope},
    submission::Environment,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::{Member, SignedIn},
    extract::{Id, Json, Query, parse_id, parse_time},
    messages::MessageQuery,
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{
        code,
        insight::{self as views, KnownProblem},
    },
};

const DAY: Duration = Duration::from_secs(86_400);
const MAX_PERIOD: Duration = Duration::from_secs(400 * 86_400);

/// From the texts of a query: the last day when nothing is said.
pub fn period(
    from: Option<&str>,
    to: Option<&str>,
    now: Timestamp,
) -> Result<(Timestamp, Timestamp), Failure> {
    let to = to.map_or(Ok(now), |to| parse_time("to", to))?;
    let day = i64::try_from(DAY.as_micros()).unwrap_or(i64::MAX);
    let usual = Timestamp::from_micros(to.as_micros().saturating_sub(day));
    let from = from.map_or(Ok(usual), |from| parse_time("from", from))?;
    if from >= to {
        return Err(Failure::field(
            "from",
            "invalid",
            "This is not before the end.",
        ));
    }
    Ok((from, to))
}

// Overview --------------------------------------------------------------------------------

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct OverviewQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    /// A day before the end when left out.
    from: Option<String>,
    /// Now when left out. A period has at most 400 days.
    to: Option<String>,
}

async fn known_problems(app: &App, caller: &Caller) -> Result<Vec<KnownProblem>, Failure> {
    let mut problems = Vec::new();
    if caller.holds(Permission::MetricsRead) {
        problems.extend(app.metrics.trouble().map(KnownProblem::metrics));
    }
    if let Ok(proof) = caller.authorize(right::AuditRead, Scope::Instance) {
        let check = app.insights.chain_check(proof).await?;
        let broken = check.filter(|check| check.result.is_err());
        problems.extend(broken.as_ref().map(KnownProblem::broken_chain));
    }
    Ok(problems)
}

/// What the first page shows: the mail of a period beside the one before, what waits, and what is in the way.
#[utoipa::path(get, path = "/api/v1/overview", tag = "insight", params(OverviewQuery),
    responses((status = 200, body = views::Overview), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn overview(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<OverviewQuery>,
) -> Result<axum::Json<views::Overview>, Failure> {
    let caller = &session.caller;
    let (from, to) = period(query.from.as_deref(), query.to.as_deref(), caller.now())?;
    if to.since(from) > MAX_PERIOD {
        return Err(Failure::field(
            "from",
            "too_long",
            "A period has at most 400 days.",
        ));
    }
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app
        .within(caller, workspace, project, query.environment)
        .await?;
    let reach = caller.reach(right::MessageRead, within)?;
    let found = app
        .insights
        .overview(&reach, within, OverviewPeriod { from, to });
    let found = found.await?;
    let problems = known_problems(&app, caller).await?;
    Ok(axum::Json(views::Overview::new(found, problems)))
}

/// What is wrong with the gateway itself, as far as the caller may know.
#[utoipa::path(get, path = "/api/v1/problems", tag = "insight",
    responses((status = 200, body = Page<KnownProblem>)))]
pub async fn problems(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<Page<KnownProblem>>, Failure> {
    Ok(axum::Json(whole(
        known_problems(&app, &session.caller).await?,
    )))
}

// Audit trail -----------------------------------------------------------------------------

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// At or after this time.
    from: Option<String>,
    /// Before this time.
    to: Option<String>,
    /// The complete identifier of a member, service account or credential, or `console`.
    actor: Option<String>,
    /// Such as `account.create`, or `account` for all that begin with it.
    action: Option<String>,
    /// A complete identifier.
    resource: Option<String>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

impl AuditQuery {
    fn filter(&self) -> Result<TrailFilter, Failure> {
        let time = |path, text: &Option<String>| {
            let text = text.as_deref();
            text.map(|text| parse_time(path, text)).transpose()
        };
        Ok(TrailFilter {
            from: time("from", &self.from)?,
            to: time("to", &self.to)?,
            actor: self.actor.clone(),
            action: self.action.clone(),
            resource: self.resource.clone(),
        })
    }
}

/// Newest first.
#[utoipa::path(get, path = "/api/v1/audit", tag = "audit", params(AuditQuery),
    responses((status = 200, body = Page<views::AuditTrailEntry>), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn trail(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<AuditQuery>,
) -> Result<axum::Json<Page<views::AuditTrailEntry>>, Failure> {
    let paging = Paging::new(&("audit", &query), query.limit)?;
    let filter = query.filter()?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app
        .within(&session.caller, workspace, project, None)
        .await?;
    let reach = session.caller.reach(right::AuditRead, within)?;
    let before = paging.position(query.cursor.as_deref(), |seq| seq.parse().ok())?;
    let entries = app
        .insights
        .trail(&reach, &filter, before, paging.fetch())
        .await?;
    let page = paging.page(entries, |entry| entry.seq.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// The last time the whole chain was walked. The gateway does it every six hours.
#[utoipa::path(get, path = "/api/v1/audit/chain", tag = "audit",
    responses((status = 200, body = views::AuditChainCheck), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn chain(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::AuditChainCheck>, Failure> {
    let proof = session
        .caller
        .authorize(right::AuditRead, Scope::Instance)?;
    let check = app.insights.chain_check(proof).await?;
    let check = check.ok_or_else(|| {
        Failure::with_detail(ErrorCode::NotFound, "The chain was not checked yet.")
    })?;
    Ok(axum::Json(check.into()))
}

/// Walks the whole chain now.
#[utoipa::path(post, path = "/api/v1/audit/chain", tag = "audit",
    responses((status = 200, body = views::AuditChainCheck), (status = 403, body = Problem)))]
pub async fn check_chain(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::AuditChainCheck>, Failure> {
    let proof = session
        .caller
        .authorize(right::AuditRead, Scope::Instance)?;
    Ok(axum::Json(app.insights.check_chain(proof).await?.into()))
}

/// An answer that is written while it is read. When the stream fails the connection breaks off, so that half
/// a file does not look like a whole one.
pub fn download(
    parts: impl Stream<Item = Result<Bytes, impl std::error::Error + Send + Sync + 'static>>
    + Send
    + 'static,
    content_type: &'static str,
    name: &str,
) -> Response {
    let mut response = Body::from_stream(parts).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    // The names are ours, and have only letters, digits and signs that need no quoting.
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

struct TrailFile {
    export: TrailExport,
    is_first: bool,
    is_over: bool,
}

impl TrailFile {
    async fn next(&mut self) -> Result<Option<Bytes>, StoreError> {
        if self.is_over {
            return Ok(None);
        }
        let entries: Vec<TrailEntry> = self.export.next_page().await?;
        let mut text = String::new();
        if std::mem::take(&mut self.is_first) {
            text.push('[');
        } else if !entries.is_empty() {
            text.push(',');
        }
        self.is_over = entries.is_empty();
        let entries = entries.into_iter().map(views::AuditTrailEntry::from);
        let entries = entries.map(|entry| serde_json::to_string(&entry).unwrap_or_default());
        text.push_str(&entries.collect::<Vec<_>>().join(",\n"));
        if self.is_over {
            text.push(']');
        }
        Ok(Some(text.into()))
    }
}

/// All entries that fit, as one JSON list. The export itself is an entry of the trail.
#[utoipa::path(get, path = "/api/v1/audit/export", tag = "audit", params(AuditQuery),
    responses((status = 200, body = Vec<views::AuditTrailEntry>), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn export_trail(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<AuditQuery>,
) -> Result<Response, Failure> {
    let caller = &session.caller;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(caller, workspace, project, None).await?;
    let read = caller.reach(right::AuditRead, within)?;
    let export = caller.reach(right::ExportCreate, within)?;
    let export = app
        .insights
        .export_trail(read, &export, query.filter()?, within)
        .await?;
    let file = TrailFile {
        export,
        is_first: true,
        is_over: false,
    };
    let parts = stream::try_unfold(file, |mut file| async {
        Ok::<_, StoreError>(file.next().await?.map(|part| (part, file)))
    });
    Ok(download(parts, "application/json", "audit.json"))
}

// Log -------------------------------------------------------------------------------------

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct LogQuery {
    /// `error`, `warn`, `info`, `debug` or `trace`: this level and what is worse.
    level: Option<String>,
    /// A complete name, or its beginning up to a dot, such as `account`.
    event: Option<String>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// The latest events of the application log of this process, newest first. `log.changed` in the event stream
/// says that there are new ones.
#[utoipa::path(get, path = "/api/v1/logs", tag = "insight", params(LogQuery),
    responses((status = 200, body = views::RecentLogs), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn logs(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<LogQuery>,
) -> Result<axum::Json<views::RecentLogs>, Failure> {
    let proof = session
        .caller
        .authorize(right::SettingsManage, Scope::Instance)?;
    let paging = Paging::new(&("logs", &query), query.limit)?;
    let level = query.level.as_deref().map(|level| {
        let known = views::LEVELS.iter().position(|known| *known == level);
        let known = known.and_then(|at| u8::try_from(at + 1).ok());
        known.ok_or_else(|| Failure::field("level", "invalid", "There is no such level."))
    });
    let filter = LogFilter {
        level: level.transpose()?,
        event: query.event.clone(),
    };
    let before = paging.position(query.cursor.as_deref(), |seq| seq.parse().ok())?;
    let found = app
        .insights
        .recent_logs(proof, &filter, before, paging.fetch() as usize)?;
    let page = paging.page(
        found.events,
        |e| e.seq.to_string(),
        |e| views::LogEntry::from(&*e),
    );
    Ok(axum::Json(views::RecentLogs {
        items: page.items,
        next_cursor: page.next_cursor,
        dropped_events: found.dropped,
        kept_from: found.kept_from.map(crate::views::time),
    }))
}

// Sending domains -------------------------------------------------------------------------

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DomainQuery {
    workspace_id: Option<String>,
}

fn owner(workspace: Option<&str>) -> Result<Scope, Failure> {
    Ok(match workspace {
        None => Scope::Instance,
        Some(id) => Scope::Workspace {
            workspace: parse_id::<WorkspaceId>("workspace_id", id)?,
        },
    })
}

/// The domains that the caller's accounts send for, each with its last diagnosis.
#[utoipa::path(get, path = "/api/v1/domains", tag = "domains", params(DomainQuery),
    responses((status = 200, body = Page<views::SendingDomain>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn domains(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<DomainQuery>,
) -> Result<axum::Json<Page<views::SendingDomain>>, Failure> {
    let within = owner(query.workspace_id.as_deref())?;
    let reach = session.caller.reach(right::ProviderRead, within)?;
    let found = app.insights.sending_domains(&reach).await?;
    let now = session.caller.now();
    let domains = found
        .into_iter()
        .map(|domain| views::SendingDomain::new(domain, now));
    Ok(axum::Json(whole(domains.collect())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DiagnoseDomain {
    /// Whose accounts send for it. Null for accounts that the instance shares.
    workspace_id: Option<String>,
    domain: String,
    /// The DKIM selectors that its mail is signed with. Those of the last time when left out.
    selectors: Option<Vec<String>>,
}

/// Looks up SPF, DKIM, DMARC and MX now. Takes up to 20 seconds, and is allowed ten times in ten minutes.
#[utoipa::path(post, path = "/api/v1/domains/diagnose", tag = "domains", request_body = DiagnoseDomain,
    responses((status = 200, body = views::SendingDomain), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem), (status = 429, body = Problem)))]
pub async fn diagnose(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<DiagnoseDomain>,
) -> Result<axum::Json<views::SendingDomain>, Failure> {
    let scope = owner(body.workspace_id.as_deref())?;
    let proof = session.caller.authorize(right::ProviderRead, scope)?;
    let domain = body.domain.parse();
    let domain =
        domain.map_err(|_| Failure::field("domain", "invalid", "This is not a domain name."))?;
    let found = app
        .insights
        .diagnose_domain(proof, domain, body.selectors)
        .await?;
    Ok(axum::Json(views::SendingDomain::new(
        found,
        session.caller.now(),
    )))
}

// Kept searches ---------------------------------------------------------------------------

/// Searches that the member keeps, by name.
#[utoipa::path(get, path = "/api/v1/session/filters", tag = "session",
    responses((status = 200, body = Page<views::SavedFilter>)))]
pub async fn filters(
    State(app): State<App>,
    Member(session): Member,
) -> Result<axum::Json<Page<views::SavedFilter>>, Failure> {
    let found = app.insights.saved_filters(&session).await?;
    Ok(axum::Json(whole(
        found.into_iter().map(Into::into).collect(),
    )))
}

// Does not derive `Debug`, because the filter can name a recipient.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveFilter {
    name: String,
    /// Parameters for `GET /api/v1/messages`, without `limit`, `cursor` and `reveal`.
    filter: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Saved {
    pub id: String,
}

#[utoipa::path(post, path = "/api/v1/session/filters", tag = "session", request_body = SaveFilter,
    responses((status = 201, body = Saved), (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn save_filter(
    State(app): State<App>,
    Member(session): Member,
    Json(body): Json<SaveFilter>,
) -> Result<(StatusCode, axum::Json<Saved>), Failure> {
    MessageQuery::check(&body.filter)?;
    let filter = serde_json::to_string(&body.filter).map_err(|_| ErrorCode::Internal)?;
    let id = app
        .insights
        .save_filter(&session, body.name, Secret::new(filter))
        .await?;
    Ok((
        StatusCode::CREATED,
        axum::Json(Saved { id: id.to_string() }),
    ))
}

#[utoipa::path(delete, path = "/api/v1/session/filters/{id}", tag = "session", params(("id" = String, Path)),
    responses((status = 204), (status = 404, body = Problem)))]
pub async fn delete_filter(
    State(app): State<App>,
    Member(session): Member,
    Id(id): Id<SavedFilterId>,
) -> Result<StatusCode, Failure> {
    app.insights.delete_filter(&session, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// Content ---------------------------------------------------------------------------------

/// What the message says. Audited.
#[utoipa::path(get, path = "/api/v1/messages/{id}/content", tag = "messages", params(("id" = String, Path)),
    responses((status = 200, body = views::MessageContent), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem)))]
pub async fn content(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Result<axum::Json<views::MessageContent>, Failure> {
    let scope = app.insights.locate_message(&session.caller, id).await?;
    let proof = session
        .caller
        .authorize(right::MessageReadSensitive, scope)?;
    let content = app.insights.message_content(proof, id).await?;
    Ok(axum::Json(content.into()))
}

/// The whole message as it goes to a provider, as a file. Audited.
#[utoipa::path(get, path = "/api/v1/messages/{id}/source", tag = "messages", params(("id" = String, Path)),
    responses((status = 200, content_type = "message/rfc822", body = String), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn source(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Result<Response, Failure> {
    let scope = app.insights.locate_message(&session.caller, id).await?;
    let proof = session
        .caller
        .authorize(right::MessageReadSensitive, scope)?;
    let source = app.insights.message_source(proof, id).await?;
    let parts = stream::try_unfold(source, |mut source| async {
        Ok::<_, StoreError>(source.next().await?.map(|part| (part, source)))
    });
    Ok(download(parts, "message/rfc822", &format!("{id}.eml")))
}
