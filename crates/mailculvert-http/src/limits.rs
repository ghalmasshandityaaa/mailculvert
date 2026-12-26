//! Quota limits.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    identity::{Caller, Reach, right},
    operate::{LimitDraft, LimitEdit, LimitUse, Reason, Statement},
};
use mailculvert_domain::{
    id::LimitId,
    permission::Scope,
    quota::{Period, Purpose, Unit},
    submission::Environment,
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, required_if_match},
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{code, document, operate as views, time},
};

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct LimitQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    #[serde(skip_serializing_if = "crate::page::always")]
    pub limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

impl LimitQuery {
    /// What the caller may see of what is asked for, and where the page begins.
    pub async fn reach<'a>(
        &self,
        app: &App,
        caller: &'a Caller,
        paging: &Paging,
    ) -> Result<(Reach<'a, right::QuotaRead>, Option<LimitId>), Failure> {
        let (workspace, project) = (self.workspace_id.as_deref(), self.project_id.as_deref());
        let within = app.within(caller, workspace, project, self.environment);
        let reach = caller.reach(right::QuotaRead, within.await?)?;
        let after = paging.position(self.cursor.as_deref(), |id| id.parse::<LimitId>().ok())?;
        Ok((reach, after))
    }
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct HistoryQuery {
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

fn view(reach: &Reach<'_, right::QuotaRead>, limit: LimitUse) -> views::QuotaLimit {
    let is_shared = limit.is_shared(reach);
    views::QuotaLimit::new(limit, is_shared)
}

/// Every limit that counts mail of the caller's scopes, with what is left of it.
#[utoipa::path(get, path = "/api/v1/limits", tag = "quotas", params(LimitQuery),
    responses((status = 200, body = Page<views::QuotaLimit>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<LimitQuery>,
) -> Result<axum::Json<Page<views::QuotaLimit>>, Failure> {
    let paging = Paging::new(&("limits", &query), query.limit)?;
    let (reach, after) = query.reach(&app, &session.caller, &paging).await?;
    let limits = app.operations.limits(&reach, after, paging.fetch()).await?;
    let id = |limit: &LimitUse| limit.record.limit.id().to_string();
    let page = paging.page(limits, id, |limit| view(&reach, limit));
    Ok(axum::Json(page))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateLimit {
    owner: views::LimitOwnerRef,
    #[schema(value_type = views::LimitPurpose)]
    purpose: Purpose,
    #[schema(value_type = views::LimitUnit)]
    unit: Unit,
    cap: u64,
    #[schema(value_type = document::Period)]
    period: Period,
    /// A part of the cap that others need who send through the same provider account.
    #[serde(default)]
    kept_free: u64,
    /// Asks the provider regularly how much it counts. Left out, that happens when the credentials that send are
    /// enough for it.
    follows_provider: Option<bool>,
}

/// Starts to count now: what was sent before does not count.
#[utoipa::path(post, path = "/api/v1/limits", tag = "quotas", request_body = CreateLimit,
    responses((status = 201, body = views::QuotaLimit), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateLimit>,
) -> Result<(StatusCode, axum::Json<views::QuotaLimit>), Failure> {
    let owner = body
        .owner
        .parse()
        .ok_or_else(|| Failure::field("owner.id", "invalid", "This is not a valid identifier."))?;
    let scope = app.operations.locate_owner(&session.caller, &owner).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let draft = LimitDraft {
        purpose: body.purpose,
        unit: body.unit,
        cap: body.cap,
        period: body.period,
        kept_free: body.kept_free,
        follows_provider: body.follows_provider,
    };
    let limit = app.operations.create_limit(proof, owner, draft).await?;
    let view = views::QuotaLimit::new(limit, false);
    Ok((StatusCode::CREATED, axum::Json(view)))
}

#[utoipa::path(get, path = "/api/v1/limits/{id}", tag = "quotas", params(("id" = String, Path)),
    responses((status = 200, body = views::QuotaLimit), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
) -> Result<axum::Json<views::QuotaLimit>, Failure> {
    let reach = session.caller.reach(right::QuotaRead, Scope::Instance)?;
    let limit = app.operations.limit(&reach, id).await?;
    Ok(axum::Json(view(&reach, limit)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeLimit {
    cap: u64,
    #[schema(value_type = document::Period)]
    period: Period,
    /// Stays when it is left out, like the next one.
    kept_free: Option<u64>,
    follows_provider: Option<bool>,
}

/// A cap below the current use stops further sending. With another period, everything that counted until
/// now counts in full in the new one, until that ends.
#[utoipa::path(put, path = "/api/v1/limits/{id}", tag = "quotas", request_body = ChangeLimit,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = views::QuotaLimit), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    headers: HeaderMap,
    Json(body): Json<ChangeLimit>,
) -> Result<axum::Json<views::QuotaLimit>, Failure> {
    let scope = app.operations.locate_limit(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let version = required_if_match(&headers)?;
    let edit = LimitEdit {
        cap: body.cap,
        period: body.period,
        kept_free: body.kept_free,
        follows_provider: body.follows_provider,
    };
    let limit = app.operations.change_limit(proof, id, version, edit);
    Ok(axum::Json(views::QuotaLimit::new(limit.await?, false)))
}

#[utoipa::path(delete, path = "/api/v1/limits/{id}", tag = "quotas",
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 412, body = Problem)))]
pub async fn delete(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    let scope = app.operations.locate_limit(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let version = required_if_match(&headers)?;
    app.operations.delete_limit(proof, id, version).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdjustLimit {
    /// Added to what is used. A negative number gives back, at most what was used.
    delta: i64,
    reason: String,
}

/// Corrects what counts as used in the current period.
#[utoipa::path(post, path = "/api/v1/limits/{id}/adjustments", tag = "quotas", request_body = AdjustLimit,
    params(("id" = String, Path)),
    responses((status = 200, body = views::QuotaLimit), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn adjust(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    Json(body): Json<AdjustLimit>,
) -> Result<axum::Json<views::QuotaLimit>, Failure> {
    let scope = app.operations.locate_limit(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let reason = Reason::parse(&body.reason)?;
    let limit = app
        .operations
        .adjust_limit(proof, id, body.delta, reason)
        .await?;
    Ok(axum::Json(views::QuotaLimit::new(limit, false)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StateUsage {
    /// What the provider shows as used in the current period, or `remaining`. Exactly one of them.
    used: Option<u64>,
    remaining: Option<u64>,
    /// When it showed that, at most a day ago. Now, if it is left out.
    #[schema(value_type = Option<String>)]
    read_at: Option<jiff::Timestamp>,
    reason: String,
}

/// Corrects the count by what the provider shows, for an account through which others send too. Afterwards no more
/// is free than either side says. It replaces the reading before it, so it can also give back what that one took,
/// but never what the gateway itself counted. `elsewhere` of the answer is the difference.
#[utoipa::path(post, path = "/api/v1/limits/{id}/readings", tag = "quotas", request_body = StateUsage,
    params(("id" = String, Path)),
    responses((status = 200, body = views::QuotaLimit), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn state_usage(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    Json(body): Json<StateUsage>,
) -> Result<axum::Json<views::QuotaLimit>, Failure> {
    let scope = app.operations.locate_limit(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let statement = match (body.used, body.remaining) {
        (Some(used), None) => Statement::Used(used),
        (None, Some(left)) => Statement::Left(left),
        _ => {
            let message = "Give what is used, or what remains, and not both.";
            return Err(Failure::field("used", "invalid", message));
        }
    };
    let reason = Reason::parse(&body.reason)?;
    let read_at = body
        .read_at
        .map(|at| Timestamp::from_micros(at.as_microsecond()));
    let limit = app
        .operations
        .state_usage(proof, id, statement, read_at, reason)
        .await?;
    Ok(axum::Json(views::QuotaLimit::new(limit, false)))
}

/// Newest first. A limit that others use too is `not_found` here.
#[utoipa::path(get, path = "/api/v1/limits/{id}/adjustments", tag = "quotas", params(("id" = String, Path), HistoryQuery),
    responses((status = 200, body = Page<views::LimitAdjustment>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn adjustments(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    Query(query): Query<HistoryQuery>,
) -> Result<axum::Json<Page<views::LimitAdjustment>>, Failure> {
    let paging = Paging::new(&("adjustments", id, &query), query.limit)?;
    let before = paging.position(query.cursor.as_deref(), |id| Some(id.to_owned()))?;
    let reach = session.caller.reach(right::QuotaRead, Scope::Instance)?;
    let found = app
        .operations
        .limit_adjustments(&reach, id, before, paging.fetch())
        .await?;
    let page = paging.page(found, |adjustment| adjustment.id.clone(), Into::into);
    Ok(axum::Json(page))
}

/// Use by period, newest first. A limit that others use too is `not_found` here.
#[utoipa::path(get, path = "/api/v1/limits/{id}/history", tag = "quotas", params(("id" = String, Path), HistoryQuery),
    responses((status = 200, body = Page<views::LimitPeriod>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn history(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    Query(query): Query<HistoryQuery>,
) -> Result<axum::Json<Page<views::LimitPeriod>>, Failure> {
    let paging = Paging::new(&("limit_history", id, &query), query.limit)?;
    let parse = |at: &str| at.parse().ok().map(Timestamp::from_micros);
    let before = paging.position(query.cursor.as_deref(), parse)?;
    let reach = session.caller.reach(right::QuotaRead, Scope::Instance)?;
    let found = app
        .operations
        .limit_history(&reach, id, before, paging.fetch())
        .await?;
    let page = paging.page(
        found,
        |(at, _)| at.as_micros().to_string(),
        |(at, usage)| views::LimitPeriod {
            at: time(at),
            consumed: usage.consumed,
            reserved: usage.reserved,
            elsewhere: usage.elsewhere,
        },
    );
    Ok(axum::Json(page))
}
