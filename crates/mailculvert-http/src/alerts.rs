//! Alert rules, channels and maintenance windows, and the incidents they lead to.

use std::collections::BTreeMap;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_alerts::{
    AlertChange, CHANNELS, ChannelDraft, ChannelKind, Condition, IncidentCursor, IncidentFilter,
    IncidentState, Maintenance, Rule, Schedule, Severity, Target,
};
use mailculvert_app::{
    identity::{Caller, FieldError},
    operate::Reason,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{AlertChannelId, EventId, IncidentId},
    quota::Zone,
    rules::Name,
    submission::{EmailAddress, Environment},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Loose, Query, parse_id, parse_position, required_if_match},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{
        alerts::{self as views, schema},
        code,
    },
};

const MAX_CHANGES: usize = 50;

/// What can be configured for each kind of channel.
#[utoipa::path(get, path = "/api/v1/alert-channel-kinds", tag = "alerts",
    responses((status = 200, body = Page<views::AlertChannelKind>), (status = 403, body = Problem)))]
pub async fn kinds() -> axum::Json<Page<views::AlertChannelKind>> {
    axum::Json(whole(CHANNELS.iter().map(Into::into).collect()))
}

/// Rules, channels and maintenance windows of the caller's scopes, and what is wrong with them.
#[utoipa::path(get, path = "/api/v1/alerts", tag = "alerts",
    responses((status = 200, body = views::Alerting), (status = 403, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Alerting>, Failure> {
    let overview = app.alerts.overview(&session.caller).await?;
    Ok(axum::Json(overview.into()))
}

// `id` may be a new one that the client made: so a rule can name a channel of the same request.

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutRule {
    /// Left out for a new one.
    id: Option<String>,
    /// All three are left out for the whole instance.
    workspace_id: Option<String>,
    project_id: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<code::Environment>)]
    environment: Loose<Option<Environment>>,
    #[schema(value_type = String)]
    name: Loose<Name>,
    enabled: bool,
    #[schema(value_type = schema::Severity)]
    severity: Loose<Severity>,
    #[schema(value_type = schema::AlertCondition)]
    condition: Loose<Condition>,
    /// How long the condition must hold before an incident opens.
    #[schema(value_type = u32)]
    hold_seconds: Loose<u32>,
    /// How long it must stay clear before the incident is resolved.
    #[schema(value_type = u32)]
    clear_seconds: Loose<u32>,
    #[schema(value_type = Vec<schema::AlertTarget>)]
    notify: Vec<Value>,
    #[serde(default)]
    #[schema(value_type = Option<u32>)]
    escalate_after_seconds: Loose<Option<u32>>,
    #[serde(default)]
    #[schema(value_type = Vec<schema::AlertTarget>)]
    escalate_to: Vec<Value>,
    #[serde(default)]
    #[schema(value_type = Option<u32>)]
    remind_every_seconds: Loose<Option<u32>>,
}

// Does not derive `Debug`, because of the secrets.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutChannel {
    /// Left out for a new one.
    id: Option<String>,
    /// All three are left out for the whole instance.
    workspace_id: Option<String>,
    project_id: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<code::Environment>)]
    environment: Loose<Option<Environment>>,
    /// Kind and scope cannot change later.
    #[schema(value_type = schema::ChannelKind)]
    kind: Loose<ChannelKind>,
    name: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    settings: Map<String, Value>,
    /// By field name. Never returned. Null removes the one that is stored. One that is not named stays while the
    /// settings do; after a change of the settings it must be named.
    #[serde(default)]
    secrets: BTreeMap<String, Option<String>>,
    /// Lets exactly this host and port be a private address. Needs `settings.manage`.
    #[serde(default)]
    allow_internal_destination: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutWindow {
    /// Left out for a new one.
    id: Option<String>,
    /// All three are left out for the whole instance.
    workspace_id: Option<String>,
    project_id: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<code::Environment>)]
    environment: Loose<Option<Environment>>,
    #[schema(value_type = String)]
    name: Loose<Name>,
    /// Such as `Europe/Berlin`.
    #[schema(value_type = String)]
    zone: Loose<Zone>,
    #[schema(value_type = schema::MaintenanceSchedule)]
    schedule: Loose<Schedule>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemovePart {
    id: String,
}

/// `put_…` adds, or replaces what has the same ID.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AlertOrder {
    PutRule(Box<PutRule>),
    RemoveRule(RemovePart),
    PutChannel(Box<PutChannel>),
    /// Refused while a rule uses it.
    RemoveChannel(RemovePart),
    PutWindow(Box<PutWindow>),
    RemoveWindow(RemovePart),
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeAlerting {
    #[schema(min_items = 1, max_items = 50)]
    changes: Vec<AlertOrder>,
}

/// Names the address when only that is wrong.
fn targets(values: Vec<Value>, path: &str, errors: &mut Vec<FieldError>) -> Vec<Target> {
    let mut targets = Vec::with_capacity(values.len());
    for (n, value) in values.into_iter().enumerate() {
        let address = value.get("address").and_then(Value::as_str);
        let is_address_wrong = address.is_some_and(|a| a.parse::<EmailAddress>().is_err());
        match serde_json::from_value(value) {
            Ok(target) => targets.push(target),
            Err(_) if is_address_wrong => errors.push(FieldError::new(
                format!("{path}[{n}].address"),
                "invalid",
                "This is not an email address.",
            )),
            Err(_) => errors.push(FieldError::new(
                format!("{path}[{n}]"),
                "invalid",
                "This is not a valid target.",
            )),
        }
    }
    targets
}

/// `None` with the reasons in `errors`.
async fn change_of(
    app: &App,
    caller: &Caller,
    index: usize,
    order: AlertOrder,
    errors: &mut Vec<FieldError>,
) -> Result<Option<AlertChange>, Failure> {
    let path = format!("changes[{index}].id");
    let at = |name: &str| format!("changes[{index}].{name}");
    let scope = async |workspace: Option<String>, project: Option<String>, environment| {
        let (workspace, project) = (workspace.as_deref(), project.as_deref());
        app.within(caller, workspace, project, environment).await
    };
    // In each of them every value is asked for before one can end this, so that all wrong ones are named.
    Ok(Some(match order {
        AlertOrder::PutRule(rule) => {
            let environment = rule.environment.at(at("environment"), errors);
            let name = rule.name.at(at("name"), errors);
            let severity = rule.severity.at(at("severity"), errors);
            let condition = rule.condition.at(at("condition"), errors);
            let hold = rule.hold_seconds.at(at("hold_seconds"), errors);
            let clear = rule.clear_seconds.at(at("clear_seconds"), errors);
            let after = rule.escalate_after_seconds;
            let after = after.at(at("escalate_after_seconds"), errors);
            let every = rule.remind_every_seconds;
            let every = every.at(at("remind_every_seconds"), errors);
            let notify = targets(rule.notify, &at("notify"), errors);
            let escalate_to = targets(rule.escalate_to, &at("escalate_to"), errors);
            let (Some(environment), Some(name), Some(severity), Some(condition)) =
                (environment, name, severity, condition)
            else {
                return Ok(None);
            };
            let (Some(hold_seconds), Some(clear_seconds), Some(after), Some(every)) =
                (hold, clear, after, every)
            else {
                return Ok(None);
            };
            let scope = scope(rule.workspace_id, rule.project_id, environment).await?;
            AlertChange::PutRule(Box::new(Rule {
                id: match rule.id {
                    Some(id) => parse_id(&path, &id)?,
                    None => app.alerts.new_rule_id(caller),
                },
                scope,
                name,
                enabled: rule.enabled,
                severity,
                condition,
                hold_seconds,
                clear_seconds,
                notify,
                escalate_after_seconds: after,
                escalate_to,
                remind_every_seconds: every,
            }))
        }
        AlertOrder::RemoveRule(part) => AlertChange::RemoveRule(parse_id(&path, &part.id)?),
        AlertOrder::PutChannel(channel) => {
            let environment = channel.environment.at(at("environment"), errors);
            let kind = channel.kind.at(at("kind"), errors);
            let (Some(environment), Some(kind)) = (environment, kind) else {
                return Ok(None);
            };
            let scope = scope(channel.workspace_id, channel.project_id, environment);
            let secrets = channel.secrets.into_iter();
            AlertChange::PutChannel {
                id: match channel.id {
                    Some(id) => parse_id(&path, &id)?,
                    None => app.alerts.new_channel_id(caller),
                },
                scope: scope.await?,
                draft: ChannelDraft {
                    kind,
                    name: channel.name,
                    settings: channel.settings,
                    secrets: secrets
                        .map(|(name, value)| (name, value.map(Secret::new)))
                        .collect(),
                    allow_internal_destination: channel.allow_internal_destination,
                },
            }
        }
        AlertOrder::RemoveChannel(part) => AlertChange::RemoveChannel(parse_id(&path, &part.id)?),
        AlertOrder::PutWindow(window) => {
            let environment = window.environment.at(at("environment"), errors);
            let name = window.name.at(at("name"), errors);
            let zone = window.zone.at(at("zone"), errors);
            let schedule = window.schedule.at(at("schedule"), errors);
            let (Some(environment), Some(name), Some(zone), Some(schedule)) =
                (environment, name, zone, schedule)
            else {
                return Ok(None);
            };
            let scope = scope(window.workspace_id, window.project_id, environment).await?;
            AlertChange::PutWindow(Box::new(Maintenance {
                id: match window.id {
                    Some(id) => parse_id(&path, &id)?,
                    None => app.alerts.new_window_id(caller),
                },
                scope,
                name,
                zone,
                schedule,
            }))
        }
        AlertOrder::RemoveWindow(part) => AlertChange::RemoveWindow(parse_id(&path, &part.id)?),
    }))
}

/// Makes all changes or none.
///
/// A rule about delivery that nothing but the gateway's own mail would tell of is refused with the field
/// code `only_through_gateway`; with a notice in the dashboard besides, it is saved and listed in `concerns`.
/// Removing a channel that a rule uses is refused with 409 and the code `channel_in_use`.
#[utoipa::path(patch, path = "/api/v1/alerts", tag = "alerts", request_body = ChangeAlerting,
    params(("If-Match" = String, Header)),
    responses((status = 200, body = views::Alerting), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    headers: HeaderMap,
    Json(body): Json<ChangeAlerting>,
) -> Result<axum::Json<views::Alerting>, Failure> {
    let version = required_if_match(&headers)?;
    if !(1..=MAX_CHANGES).contains(&body.changes.len()) {
        return Err(Failure::field(
            "changes",
            "invalid",
            "Give 1 to 50 changes.",
        ));
    }
    let mut changes = Vec::with_capacity(body.changes.len());
    let mut errors = Vec::new();
    for (index, order) in body.changes.into_iter().enumerate() {
        changes.extend(change_of(&app, &session.caller, index, order, &mut errors).await?);
    }
    if !errors.is_empty() {
        return Err(Failure::fields(errors));
    }
    let changed = app.alerts.change(&session.caller, version, changes).await?;
    Ok(axum::Json(changed.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestAlertChannel {
    /// For an email channel, and only for one.
    #[schema(value_type = Option<String>)]
    address: Option<EmailAddress>,
}

/// Sends one test notice now, past the hourly limit.
#[utoipa::path(post, path = "/api/v1/alert-channels/{id}/test", tag = "alerts", request_body = TestAlertChannel,
    params(("id" = String, Path)),
    responses((status = 200, body = views::AlertChannelTest), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn test_channel(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AlertChannelId>,
    Json(body): Json<TestAlertChannel>,
) -> Result<axum::Json<views::AlertChannelTest>, Failure> {
    let sent = app
        .alerts
        .test_channel(&session.caller, id, body.address)
        .await?;
    Ok(axum::Json(views::AlertChannelTest {
        arrived: sent.is_none(),
        trouble: sent.map(|trouble| trouble.text),
    }))
}

// Incidents -----------------------------------------------------------------------------------

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct IncidentQuery {
    /// Left out for incidents in every state.
    #[param(value_type = Option<schema::IncidentState>)]
    state: Option<IncidentState>,
    /// Left out for incidents of every severity.
    #[param(value_type = Option<schema::Severity>)]
    severity: Option<Severity>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// Newest first. Who sees an incident needs, where its subject lies, the permission to read that subject.
#[utoipa::path(get, path = "/api/v1/incidents", tag = "alerts", params(IncidentQuery),
    responses((status = 200, body = Page<views::Incident>), (status = 401, body = Problem)))]
pub async fn incidents(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<IncidentQuery>,
) -> Result<axum::Json<Page<views::Incident>>, Failure> {
    let paging = Paging::new(&("incidents", &query), query.limit)?;
    let after = paging.position(query.cursor.as_deref(), |text| {
        let (opened_at, id) = parse_position(text)?;
        Some(IncidentCursor { opened_at, id })
    })?;
    let filter = IncidentFilter {
        state: query.state,
        severity: query.severity,
    };
    let found = app
        .alerts
        .incidents(&session.caller, filter, after, paging.fetch())
        .await?;
    let position =
        |i: &mailculvert_alerts::IncidentView| format!("{}/{}", i.opened_at.as_micros(), i.id);
    Ok(axum::Json(paging.page(found, position, Into::into)))
}

#[utoipa::path(get, path = "/api/v1/incidents/{id}", tag = "alerts", params(("id" = String, Path)),
    responses((status = 200, body = views::IncidentReport), (status = 401, body = Problem),
        (status = 404, body = Problem)))]
pub async fn incident(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<IncidentId>,
) -> Result<axum::Json<views::IncidentReport>, Failure> {
    let found = app.alerts.incident(&session.caller, id).await?;
    Ok(axum::Json(found.into()))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OperateIncident {
    /// 1 to 190 characters without an address, for the history.
    reason: Option<String>,
}

impl OperateIncident {
    fn reason(&self) -> Result<Option<Reason>, Failure> {
        let reason = self.reason.as_deref().map(Reason::parse);
        Ok(reason.transpose()?)
    }
}

/// Stops reminders and escalation.
#[utoipa::path(post, path = "/api/v1/incidents/{id}/acknowledge", tag = "alerts", request_body = OperateIncident,
    params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn acknowledge(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<IncidentId>,
    Json(body): Json<OperateIncident>,
) -> Result<StatusCode, Failure> {
    let reason = body.reason()?;
    app.alerts.acknowledge(&session.caller, id, reason).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Resolves it now. If the condition still holds, another incident opens after the usual time.
#[utoipa::path(post, path = "/api/v1/incidents/{id}/close", tag = "alerts", request_body = OperateIncident,
    params(("id" = String, Path)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 422, body = Problem)))]
pub async fn close(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<IncidentId>,
    Json(body): Json<OperateIncident>,
) -> Result<StatusCode, Failure> {
    let reason = body.reason()?;
    app.alerts.close(&session.caller, id, reason).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct NoticeQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

/// The notices of the dashboard, newest first, about incidents that the caller may see.
#[utoipa::path(get, path = "/api/v1/notices", tag = "alerts", params(NoticeQuery),
    responses((status = 200, body = Page<views::InAppNotice>), (status = 401, body = Problem)))]
pub async fn notices(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<NoticeQuery>,
) -> Result<axum::Json<Page<views::InAppNotice>>, Failure> {
    let paging = Paging::new(&"notices", query.limit)?;
    let after = paging.position(query.cursor.as_deref(), parse_position::<EventId>)?;
    let found = app
        .alerts
        .in_app(&session.caller, after, paging.fetch())
        .await?;
    let position = |n: &mailculvert_alerts::InAppView| format!("{}/{}", n.at.as_micros(), n.group);
    Ok(axum::Json(paging.page(found, position, Into::into)))
}
