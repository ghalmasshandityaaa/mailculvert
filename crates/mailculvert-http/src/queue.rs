//! The queue, orders for one message, unknown outcomes, dead letters and replays.

use axum::{extract::State, http::StatusCode};
use mailculvert_app::{
    identity::right,
    operate::{
        DeadLetterCursor, DeadLetterFilter, JobFilter, QueuePart, Reason, ReplayOptions,
        ReplayOutcome, Selection,
    },
};
use mailculvert_domain::{
    id::{JobId, MessageId},
    permission::Scope,
    state::{DuplicateRiskAcknowledged, JobState, OperatorOrder, UnknownResolution},
    submission::{Environment, MessageClass},
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_id, parse_position, parse_time},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{code, operate as views},
};

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ScopeQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct JobQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    /// Without it, every job that has not ended.
    #[param(value_type = Option<code::JobState>)]
    state: Option<JobState>,
    #[param(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// Depth and age of the queue by project environment, class and state.
#[utoipa::path(get, path = "/api/v1/queue", tag = "queue", params(ScopeQuery),
    responses((status = 200, body = Page<views::QueueDepth>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn depths(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ScopeQuery>,
) -> Result<axum::Json<Page<views::QueueDepth>>, Failure> {
    let within = app.within_query(&session.caller, &query).await?;
    let reach = session.caller.reach(right::MessageRead, within)?;
    let depths = app.operations.queue_depths(&reach).await?;
    let now = session.caller.now();
    let depths = depths.into_iter();
    Ok(axum::Json(whole(
        depths.map(|d| views::QueueDepth::new(d, now)).collect(),
    )))
}

/// Oldest first.
#[utoipa::path(get, path = "/api/v1/queue/jobs", tag = "queue", params(JobQuery),
    responses((status = 200, body = Page<views::QueuedJob>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn jobs(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<JobQuery>,
) -> Result<axum::Json<Page<views::QueuedJob>>, Failure> {
    let paging = Paging::new(&("jobs", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session.caller.reach(right::MessageRead, within.await?)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<JobId>().ok())?;
    let filter = JobFilter {
        state: query.state,
        class: query.class,
    };
    let jobs = app
        .operations
        .queue_jobs(&reach, filter, after, paging.fetch());
    let page = paging.page(jobs.await?, |job| job.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// Parts of the queue that are paused, with those that cover the caller's from outside.
#[utoipa::path(get, path = "/api/v1/queue/pauses", tag = "queue", params(ScopeQuery),
    responses((status = 200, body = Page<views::QueuePause>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn pauses(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<ScopeQuery>,
) -> Result<axum::Json<Page<views::QueuePause>>, Failure> {
    let within = app.within_query(&session.caller, &query).await?;
    let reach = session.caller.reach(right::MessageRead, within)?;
    let pauses = app.operations.queue_pauses(&reach).await?;
    Ok(axum::Json(whole(
        pauses.into_iter().map(Into::into).collect(),
    )))
}

/// A project environment, a class of the whole instance, or one class of one environment.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PauseQueue {
    project_id: Option<String>,
    #[schema(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    #[schema(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
    reason: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResumeQueue {
    project_id: Option<String>,
    #[schema(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    #[schema(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
}

impl App {
    async fn within_query(
        &self,
        caller: &mailculvert_app::identity::Caller,
        query: &ScopeQuery,
    ) -> Result<Scope, Failure> {
        let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
        self.within(caller, workspace, project, query.environment)
            .await
    }

    async fn queue_part(
        &self,
        caller: &mailculvert_app::identity::Caller,
        project: Option<&str>,
        environment: Option<Environment>,
        class: Option<MessageClass>,
    ) -> Result<QueuePart, Failure> {
        let tenant = match (project, environment) {
            (None, None) => None,
            (Some(project), Some(environment)) => {
                let project = parse_id("project_id", project)?;
                Some(self.admin.tenant(caller, project, environment).await?)
            }
            _ => {
                let message = "Give project_id and environment together, or neither.";
                return Err(Failure::field("environment", "incomplete", message));
            }
        };
        Ok(QueuePart { tenant, class })
    }
}

/// Nothing of this part is started from now on. Attempts that are running end by themselves.
#[utoipa::path(post, path = "/api/v1/queue/pause", tag = "queue", request_body = PauseQueue,
    responses((status = 200, body = views::PausedQueue), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn pause_queue(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<PauseQueue>,
) -> Result<axum::Json<views::PausedQueue>, Failure> {
    let caller = &session.caller;
    let project = body.project_id.as_deref();
    let part = app
        .queue_part(caller, project, body.environment, body.class)
        .await?;
    let proof = caller.authorize(right::QueueControl, part.scope())?;
    let reason = Reason::parse(&body.reason)?;
    let in_progress = app.operations.pause_queue(proof, part, reason).await?;
    Ok(axum::Json(views::PausedQueue { in_progress }))
}

#[utoipa::path(post, path = "/api/v1/queue/resume", tag = "queue", request_body = ResumeQueue,
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn resume_queue(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<ResumeQueue>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let project = body.project_id.as_deref();
    let part = app
        .queue_part(caller, project, body.environment, body.class)
        .await?;
    let proof = caller.authorize(right::QueueControl, part.scope())?;
    app.operations.resume_queue(proof, part).await?;
    Ok(StatusCode::NO_CONTENT)
}

type Ordered = Result<axum::Json<views::OrderResult>, Failure>;

async fn order(
    app: &App,
    session: &crate::access::Authenticated,
    id: MessageId,
    order: OperatorOrder,
) -> Ordered {
    let scope = app.operations.locate_message(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QueueControl, scope)?;
    let outcome = app.operations.order_message(proof, id, order).await?;
    Ok(axum::Json(outcome.into()))
}

#[utoipa::path(post, path = "/api/v1/messages/{id}/pause", tag = "queue", params(("id" = String, Path)),
    responses((status = 200, body = views::OrderResult), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn pause(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Ordered {
    order(&app, &session, id, OperatorOrder::Pause).await
}

#[utoipa::path(post, path = "/api/v1/messages/{id}/resume", tag = "queue", params(("id" = String, Path)),
    responses((status = 200, body = views::OrderResult), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn resume(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Ordered {
    order(&app, &session, id, OperatorOrder::Resume).await
}

/// Stops everything that was not handed over yet. The answer says whether some of it may have been.
#[utoipa::path(post, path = "/api/v1/messages/{id}/cancel", tag = "queue", params(("id" = String, Path)),
    responses((status = 200, body = views::OrderResult), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn cancel(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Ordered {
    order(&app, &session, id, OperatorOrder::Cancel).await
}

// Unknown outcomes ------------------------------------------------------------------------

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct UnknownQuery {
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

/// Messages that a provider may or may not have. Oldest first.
#[utoipa::path(get, path = "/api/v1/unknown-outcomes", tag = "queue", params(UnknownQuery),
    responses((status = 200, body = Page<views::UnknownOutcome>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn unknown_outcomes(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<UnknownQuery>,
) -> Result<axum::Json<Page<views::UnknownOutcome>>, Failure> {
    let paging = Paging::new(&("unknown", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session
        .caller
        .reach(right::MessageResolveUnknown, within.await?)?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<JobId>().ok())?;
    let held = app
        .operations
        .held_messages(&reach, after, paging.fetch())
        .await?;
    let page = paging.page(held, |held| held.job.to_string(), Into::into);
    Ok(axum::Json(page))
}

#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The provider has it. Nothing is sent again.
    Accepted,
    /// Send it again. Recipients may get it twice.
    Resend,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveUnknown {
    #[schema(inline)]
    resolution: Resolution,
    /// Must be true to send again.
    #[serde(default)]
    acknowledge_duplicate_risk: bool,
    reason: String,
}

/// Decides about every recipient of the message whose outcome is unknown.
#[utoipa::path(post, path = "/api/v1/messages/{id}/resolve", tag = "queue", request_body = ResolveUnknown,
    params(("id" = String, Path)),
    responses((status = 200, body = views::Resolved), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn resolve(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
    Json(body): Json<ResolveUnknown>,
) -> Result<axum::Json<views::Resolved>, Failure> {
    let scope = app.operations.locate_message(&session.caller, id).await?;
    let proof = session
        .caller
        .authorize(right::MessageResolveUnknown, scope)?;
    let resolution = match body.resolution {
        Resolution::Accepted => UnknownResolution::Accepted,
        Resolution::Resend if body.acknowledge_duplicate_risk => {
            UnknownResolution::Resend(DuplicateRiskAcknowledged::confirmed_by_operator())
        }
        Resolution::Resend => {
            return Err(Failure::field(
                "acknowledge_duplicate_risk",
                "required",
                "Recipients may get this message twice. Set this to true to accept that.",
            ));
        }
    };
    let reason = Reason::parse(&body.reason)?;
    let state = app
        .operations
        .resolve_unknown(proof, id, resolution, reason)
        .await?;
    Ok(axum::Json(views::Resolved { state }))
}

// Dead letters ----------------------------------------------------------------------------

#[derive(Deserialize, Serialize, IntoParams, ToSchema)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct DeadLetterQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    #[schema(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    reason: Option<String>,
    /// With an attempt through this provider.
    provider: Option<String>,
    #[param(value_type = Option<code::MessageClass>)]
    #[schema(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
    /// Ended at or after this time.
    from: Option<String>,
    /// Ended before this time.
    to: Option<String>,
    /// Not for a replay, which takes as many as one request allows.
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

impl DeadLetterQuery {
    fn filter(&self) -> Result<DeadLetterFilter, Failure> {
        let time = |path, text: &Option<String>| {
            let text = text.as_deref();
            text.map(|text| parse_time(path, text)).transpose()
        };
        let provider = self.provider.as_deref().map(str::parse).transpose();
        Ok(DeadLetterFilter {
            reason: self.reason.clone(),
            provider: provider.map_err(|_| {
                Failure::field("provider", "invalid", "This is not the code of a provider.")
            })?,
            class: self.class,
            from: time("from", &self.from)?,
            to: time("to", &self.to)?,
        })
    }

    fn paging(&self, limit: Option<u32>) -> Result<Paging, Failure> {
        Paging::new(&("dead_letters", self), limit)
    }

    fn after(&self, paging: &Paging) -> Result<Option<DeadLetterCursor>, Failure> {
        let after = paging.position(self.cursor.as_deref(), parse_position)?;
        Ok(after.map(|(ended_at, message)| DeadLetterCursor { ended_at, message }))
    }
}

fn position(cursor: DeadLetterCursor) -> String {
    format!("{}/{}", cursor.ended_at.as_micros(), cursor.message)
}

/// Messages that ended without reaching everybody. Latest first.
#[utoipa::path(get, path = "/api/v1/dead-letters", tag = "queue", params(DeadLetterQuery),
    responses((status = 200, body = Page<views::DeadLetter>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn dead_letters(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<DeadLetterQuery>,
) -> Result<axum::Json<Page<views::DeadLetter>>, Failure> {
    let paging = query.paging(query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session.caller.reach(right::MessageReplay, within.await?)?;
    let (after, filter) = (query.after(&paging)?, query.filter()?);
    let letters = app
        .operations
        .dead_letters(&reach, &filter, after, paging.fetch());
    let cursor = |letter: &mailculvert_app::operate::DeadLetter| {
        position(DeadLetterCursor {
            ended_at: letter.ended_at,
            message: letter.message,
        })
    };
    Ok(axum::Json(paging.page(letters.await?, cursor, Into::into)))
}

/// Either `message_ids` with 1 to 200 messages, or `filter`, which takes the first 200 it finds.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewReplay {
    message_ids: Option<Vec<String>>,
    filter: Option<DeadLetterQuery>,
    send_at: Option<String>,
    /// Needed for messages that have expired. One-time codes and links cannot get a later one.
    expires_at: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateReplay {
    message_ids: Option<Vec<String>>,
    filter: Option<DeadLetterQuery>,
    send_at: Option<String>,
    /// Needed for messages that have expired. One-time codes and links cannot get a later one.
    expires_at: Option<String>,
    reason: String,
}

type Replays = Result<axum::Json<Page<views::ReplayResult>>, Failure>;

/// `reason` is missing for a preview.
async fn replay_messages(
    app: &App,
    caller: &mailculvert_app::identity::Caller,
    request: PreviewReplay,
    reason: Option<&str>,
) -> Replays {
    let time = |path, text: Option<String>| text.map(|text| parse_time(path, &text)).transpose();
    let options = ReplayOptions {
        send_at: time("send_at", request.send_at)?,
        expires_at: time("expires_at", request.expires_at)?,
    };
    let reason = reason.map(Reason::parse).transpose()?;
    let (within, paging, selection) = match (request.message_ids, request.filter) {
        (Some(messages), None) => {
            let messages = messages
                .iter()
                .enumerate()
                .map(|(i, id)| parse_id::<MessageId>(&format!("message_ids[{i}]"), id));
            let messages = messages.collect::<Result<_, _>>()?;
            (Scope::Instance, None, Selection::Messages(messages))
        }
        (None, Some(query)) => {
            if query.limit.is_some() {
                let message = "A replay takes as many as one request allows.";
                return Err(Failure::field("filter.limit", "not_allowed", message));
            }
            let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
            let within = app
                .within(caller, workspace, project, query.environment)
                .await?;
            let paging = query.paging(None)?;
            let selection = Selection::Filter(query.filter()?, query.after(&paging)?);
            (within, Some(paging), selection)
        }
        _ => {
            let message = "Give either message_ids or filter.";
            return Err(Failure::field("message_ids", "required", message));
        }
    };
    let reach = caller.reach(right::MessageReplay, within)?;
    let operations = &app.operations;
    let (outcomes, next): (Vec<ReplayOutcome>, _) = match reason {
        None => {
            operations
                .preview_replay(&reach, selection, options)
                .await?
        }
        Some(reason) => {
            operations
                .replay(&reach, selection, options, reason)
                .await?
        }
    };
    let next = paging.zip(next);
    Ok(axum::Json(Page {
        items: outcomes.into_iter().map(Into::into).collect(),
        next_cursor: next.map(|(paging, next)| paging.cursor(&position(next))),
    }))
}

/// Says for each message whether it can be replayed, and why not. Changes nothing.
#[utoipa::path(post, path = "/api/v1/replays/preview", tag = "queue", request_body = PreviewReplay,
    responses((status = 200, body = Page<views::ReplayResult>), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn preview_replay(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<PreviewReplay>,
) -> Replays {
    replay_messages(&app, &session.caller, body, None).await
}

/// Creates a new message for each, for the recipients that never got the original. Repeating the request
/// creates nothing more and names the messages that exist.
#[utoipa::path(post, path = "/api/v1/replays", tag = "queue", request_body = CreateReplay,
    responses((status = 200, body = Page<views::ReplayResult>), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn replay(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateReplay>,
) -> Replays {
    let request = PreviewReplay {
        message_ids: body.message_ids,
        filter: body.filter,
        send_at: body.send_at,
        expires_at: body.expires_at,
    };
    replay_messages(&app, &session.caller, request, Some(&body.reason)).await
}

/// Cancels a replay that was not sent yet, like any message.
#[utoipa::path(delete, path = "/api/v1/replays/{id}", tag = "queue", params(("id" = String, Path)),
    responses((status = 200, body = views::OrderResult), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 409, body = Problem)))]
pub async fn cancel_replay(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Ordered {
    let scope = app.operations.locate_message(&session.caller, id).await?;
    let proof = session.caller.authorize(right::MessageReplay, scope)?;
    let outcome = app.operations.cancel_replay(proof, id).await?;
    Ok(axum::Json(outcome.into()))
}
