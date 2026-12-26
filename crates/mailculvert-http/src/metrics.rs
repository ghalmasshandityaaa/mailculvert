//! Numbers over time, what the process uses, and where the numbers are kept.

use std::num::NonZeroU16;

use axum::{extract::State, http::StatusCode, response::Response};
use mailculvert_app::{
    identity::{Caller, right},
    storage::MoveTarget as StorageMove,
};
use mailculvert_domain::{
    error::ErrorCode, permission::Scope, quota::Zone, submission::Environment, time::Timestamp,
};
use mailculvert_metrics::{
    Compare, CostQuery, DEFAULT_MIN_SAMPLE, Dimension, ExportQuery, Format, MAX_SERIES, Measure,
    MetricsRefusal, MoveTarget, Order, Query as Question, QueryError, Step,
};
use serde::Deserialize;
use utoipa::IntoParams;

use crate::{
    App,
    access::SignedIn,
    custody::TargetRequest,
    extract::{Json, Query, parse_id, parse_time},
    insight::{download, period},
    page::{Page, whole},
    problem::{Failure, Problem},
    views::{code, metrics as views},
};

impl From<MetricsRefusal> for Failure {
    fn from(refusal: MetricsRefusal) -> Self {
        let field = |path: &str, message| Self::field(path, "invalid", message);
        match refusal {
            MetricsRefusal::Refused(refusal) => refusal.into(),
            MetricsRefusal::Query(error) => match error {
                QueryError::EmptyRange => field("from", "This is not before the end."),
                QueryError::RangeTooLong => field("from", "The range is longer than 1100 days."),
                QueryError::TooManyPoints => {
                    field("step", "There would be too many points. Use a wider step.")
                }
                QueryError::TooMuchData => {
                    field("step", "This reads too much. Use a wider step or a filter.")
                }
                QueryError::Grouping => {
                    field("group_by", "Group by at most three dimensions, each once.")
                }
                QueryError::NotApplicable(_) => {
                    field("measure", "It cannot be grouped or filtered like this.")
                }
                QueryError::ZoneMisaligned => {
                    field("time_zone", "The stored days do not fit this time zone.")
                }
                QueryError::TimeOutOfRange => field("from", "This time is out of range."),
                QueryError::Store(_) => ErrorCode::StorageUnavailable.into(),
            },
        }
    }
}

/// What every question about numbers can be narrowed to. Several values are separated by commas.
#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct MetricQuery {
    /// One of the measures in `docs/metrics.md`, such as `delivered` or `queue_wait_p95`. A cost needs none.
    measure: Option<String>,
    /// A day before the end when left out.
    from: Option<String>,
    /// Now when left out.
    to: Option<String>,
    /// `whole`, `day`, `week`, `month`, or minutes and hours such as `5m` and `1h`. `whole` when left out.
    step: Option<String>,
    /// Where days begin, such as `Europe/Berlin`. `UTC` when left out.
    time_zone: Option<String>,
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    class: Option<String>,
    ingress: Option<String>,
    provider: Option<String>,
    account_id: Option<String>,
    outcome: Option<String>,
    /// Up to three of `workspace`, `project`, `environment`, `class`, `ingress`, `provider`, `account` and
    /// `outcome`.
    group_by: Option<String>,
    /// `previous`, `day_before` or `week_before`.
    compare: Option<String>,
    /// How many series, by their value over the whole range. At most 50.
    top: Option<usize>,
    /// Lists the lowest values first instead of the highest.
    #[serde(default)]
    lowest: bool,
    /// Rates and quantiles of fewer samples are null. 20 when left out.
    min_sample: Option<u64>,
    /// For a cost: compares with this account.
    reference_account_id: Option<String>,
    /// For an export: `csv` or `json`. `csv` when left out.
    format: Option<String>,
}

fn invalid(path: &str, message: &'static str) -> Failure {
    Failure::field(path, "invalid", message)
}

fn parse_step(text: &str) -> Option<Step> {
    let number = |text: &str| text.parse::<NonZeroU16>().ok();
    match text {
        "whole" => Some(Step::Whole),
        "day" => Some(Step::Day),
        "week" => Some(Step::Week),
        "month" => Some(Step::Month),
        _ => match (text.strip_suffix('m'), text.strip_suffix('h')) {
            (Some(minutes), _) => number(minutes).map(Step::Minutes),
            (_, Some(hours)) => number(hours).map(Step::Hours),
            _ => None,
        },
    }
}

impl MetricQuery {
    async fn within(&self, app: &App, caller: &Caller) -> Result<Scope, Failure> {
        let (workspace, project) = (self.workspace_id.as_deref(), self.project_id.as_deref());
        app.within(caller, workspace, project, self.environment)
            .await
    }

    fn filter(&self) -> Vec<(Dimension, Vec<String>)> {
        let given = [
            (Dimension::Class, &self.class),
            (Dimension::Ingress, &self.ingress),
            (Dimension::Provider, &self.provider),
            (Dimension::Account, &self.account_id),
            (Dimension::Outcome, &self.outcome),
        ];
        let given = given.into_iter().filter_map(|(dimension, values)| {
            let values = values.as_deref()?.split(',').map(str::to_owned);
            Some((dimension, values.collect()))
        });
        given.collect()
    }

    fn zone(&self) -> Result<Zone, Failure> {
        let name = self.time_zone.as_deref().unwrap_or("UTC");
        let zone = name.parse();
        zone.map_err(|_| invalid("time_zone", "There is no such time zone."))
    }

    fn measure(&self) -> Result<Measure, Failure> {
        let measure = self.measure.as_deref().and_then(|text| text.parse().ok());
        measure.ok_or_else(|| invalid("measure", "There is no such measure."))
    }

    fn question(&self, now: Timestamp) -> Result<Question, Failure> {
        let (from, to) = period(self.from.as_deref(), self.to.as_deref(), now)?;
        let step = self.step.as_deref().map_or(Some(Step::Whole), parse_step);
        let step = step.ok_or_else(|| invalid("step", "This is not a step."))?;
        let mut question = Question::new(self.measure()?, from..to, step, self.zone()?);
        question.filter = self.filter();
        if let Some(names) = &self.group_by {
            let dimensions = names.split(',').map(str::parse);
            let dimensions: Result<_, _> = dimensions.collect();
            question.group_by =
                dimensions.map_err(|_| invalid("group_by", "There is no such dimension."))?;
        }
        question.compare = match self.compare.as_deref() {
            None => None,
            Some("previous") => Some(Compare::Previous),
            Some("day_before") => Some(Compare::DaysBefore(1)),
            Some("week_before") => Some(Compare::DaysBefore(7)),
            Some(_) => return Err(invalid("compare", "There is no such comparison.")),
        };
        question.top = self.top.unwrap_or(MAX_SERIES).clamp(1, MAX_SERIES);
        if self.lowest {
            question.order = Order::Lowest;
        }
        question.min_sample = self.min_sample.unwrap_or(DEFAULT_MIN_SAMPLE);
        Ok(question)
    }
}

/// One measure over time, as a list of the highest or lowest, or beside an earlier time.
#[utoipa::path(get, path = "/api/v1/metrics", tag = "metrics", params(MetricQuery),
    responses((status = 200, body = views::MetricAnswer), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem), (status = 503, body = Problem)))]
pub async fn query(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<MetricQuery>,
) -> Result<axum::Json<views::MetricAnswer>, Failure> {
    let caller = &session.caller;
    let within = query.within(&app, caller).await?;
    let reach = caller.reach(right::MetricsRead, within)?;
    let question = query.question(caller.now())?;
    Ok(axum::Json(
        app.metrics.query(&reach, &question).await?.into(),
    ))
}

/// Whether the hour of `to` is unusual. Only for measures that are counts.
#[utoipa::path(get, path = "/api/v1/metrics/anomaly", tag = "metrics", params(MetricQuery),
    responses((status = 200, body = views::MetricAnomaly), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem), (status = 503, body = Problem)))]
pub async fn anomaly(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<MetricQuery>,
) -> Result<axum::Json<views::MetricAnomaly>, Failure> {
    let caller = &session.caller;
    let within = query.within(&app, caller).await?;
    let reach = caller.reach(right::MetricsRead, within)?;
    let Measure::Count(count) = query.measure()? else {
        return Err(invalid(
            "measure",
            "Only a count can be compared like this.",
        ));
    };
    let moment = query.to.as_deref();
    let moment = moment.map_or(Ok(caller.now()), |to| parse_time("to", to))?;
    let (filter, zone) = (query.filter(), query.zone()?);
    let found = app.metrics.anomaly(&reach, count, &filter, &zone, moment);
    Ok(axum::Json(found.await?.into()))
}

/// What the mail cost, from the prices of the accounts that the caller may see.
#[utoipa::path(get, path = "/api/v1/metrics/cost", tag = "metrics", params(MetricQuery),
    responses((status = 200, body = views::CostEstimate), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem), (status = 503, body = Problem)))]
pub async fn cost(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<MetricQuery>,
) -> Result<axum::Json<views::CostEstimate>, Failure> {
    let caller = &session.caller;
    let within = query.within(&app, caller).await?;
    let reach = caller.reach(right::MetricsRead, within)?;
    let prices = caller.reach(right::ProviderRead, Scope::Instance).ok();
    let (from, to) = period(query.from.as_deref(), query.to.as_deref(), caller.now())?;
    let reference = query.reference_account_id.as_deref();
    let reference = reference.map(|id| parse_id("reference_account_id", id));
    let asked = CostQuery {
        range: from..to,
        zone: query.zone()?,
        filter: query.filter(),
        reference: reference.transpose()?,
    };
    let report = app.metrics.cost(&reach, prices.as_ref(), asked).await?;
    Ok(axum::Json(report.into()))
}

/// The answer as a file. It needs `export.create` too, and is audited.
#[utoipa::path(get, path = "/api/v1/metrics/export", tag = "metrics", params(MetricQuery),
    responses((status = 200, content_type = "text/csv", body = String), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem), (status = 503, body = Problem)))]
pub async fn export(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<MetricQuery>,
) -> Result<Response, Failure> {
    let caller = &session.caller;
    let within = query.within(&app, caller).await?;
    let reach = caller.reach(right::MetricsRead, within)?;
    let export = caller.reach(right::ExportCreate, within)?;
    let (format, content_type, name) = match query.format.as_deref() {
        None | Some("csv") => (Format::Csv, "text/csv; charset=utf-8", "metrics.csv"),
        Some("json") => (Format::Json, "application/json", "metrics.json"),
        Some(_) => return Err(invalid("format", "This is neither csv nor json.")),
    };
    let order = ExportQuery {
        query: query.question(caller.now())?,
        format,
        within,
    };
    let file = app.metrics.export(&reach, &export, order).await?;
    Ok(download(file, content_type, name))
}

/// What the process, its container and the host use now.
#[utoipa::path(get, path = "/api/v1/metrics/runtime", tag = "metrics",
    responses((status = 200, body = Page<views::RuntimeReading>), (status = 403, body = Problem)))]
pub async fn runtime(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<Page<views::RuntimeReading>>, Failure> {
    let proof = session
        .caller
        .authorize(right::MetricsRead, Scope::Instance)?;
    let readings = app.metrics.runtime(proof).await?;
    Ok(axum::Json(whole(
        readings.into_iter().map(Into::into).collect(),
    )))
}

fn target(request: TargetRequest) -> Result<MoveTarget, Failure> {
    Ok(match StorageMove::try_from(request.target)? {
        StorageMove::Address(mailculvert_app::storage::Address::Sqlite) => MoveTarget::File,
        StorageMove::Address(address) => MoveTarget::Address(address),
        StorageMove::Previous(_) => {
            return Err(invalid(
                "target.kind",
                "Metrics do not go back to an earlier database.",
            ));
        }
    })
}

/// The database of the metrics, and the last move since the gateway started.
#[utoipa::path(get, path = "/api/v1/metrics/database", tag = "metrics",
    responses((status = 200, body = views::MetricsDatabase), (status = 403, body = Problem)))]
pub async fn database(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::MetricsDatabase>, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::StorageManage, Scope::Instance)?;
    Ok(axum::Json(app.metrics.status(proof).await?.into()))
}

/// Whether the metrics can go there. `sqlite` is a new file in the data directory; `previous` is not possible.
#[utoipa::path(post, path = "/api/v1/metrics/database/check", tag = "metrics", request_body = TargetRequest,
    responses((status = 204), (status = 403, body = Problem), (status = 422, body = Problem)))]
pub async fn check_database(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<TargetRequest>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::StorageManage, Scope::Instance)?;
    app.metrics.check_target(proof, &target(body)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts to copy the metrics, and then changes over. Mail does not notice.
#[utoipa::path(post, path = "/api/v1/metrics/database/move", tag = "metrics", request_body = TargetRequest,
    responses((status = 202), (status = 403, body = Problem), (status = 409, body = Problem),
        (status = 422, body = Problem)))]
pub async fn move_database(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<TargetRequest>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::StorageManage, Scope::Instance)?;
    app.metrics.start_move(proof, &target(body)?).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Goes on with an empty database after the one in use was lost. Gives up the numbers so far, except those of
/// events that still wait.
#[utoipa::path(post, path = "/api/v1/metrics/database/start-over", tag = "metrics", request_body = TargetRequest,
    responses((status = 204), (status = 403, body = Problem), (status = 409, body = Problem),
        (status = 422, body = Problem)))]
pub async fn start_over(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<TargetRequest>,
) -> Result<StatusCode, Failure> {
    let caller = &session.caller;
    let proof = caller.authorize(right::StorageManage, Scope::Instance)?;
    app.metrics.start_over(proof, &target(body)?).await?;
    Ok(StatusCode::NO_CONTENT)
}
