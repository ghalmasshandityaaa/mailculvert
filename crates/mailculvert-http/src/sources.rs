//! Through what mail comes in: SMTP, REST and sources, and the endpoint of signed webhook sources.

use std::collections::{BTreeMap, BTreeSet};

use axum::{
    body::Body,
    extract::{Path, State},
    http::{Extensions, HeaderMap, StatusCode},
};
use mailculvert_app::{
    admin::Subject,
    identity::{Caller, FieldError, right},
    sources::{InputChange, InputSet, SOURCES, SourceDraft, WebhookAnswer, WebhookRequest},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::{EventId, SourceId},
    permission::Scope,
    submission::{Environment, MessageClass, TenantScope},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App, Called,
    access::SignedIn,
    edge::{Link, overloaded},
    extract::{Id, Json, Loose, Query, parse_id, read_unproven, required_if_match},
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    views::{AccountTest, code, sources as views},
};

/// What can be configured for each kind of source.
#[utoipa::path(get, path = "/api/v1/source-kinds", tag = "inputs",
    responses((status = 200, body = Page<views::SourceKind>), (status = 403, body = Problem)))]
pub async fn kinds() -> axum::Json<Page<views::SourceKind>> {
    axum::Json(whole(SOURCES.iter().map(Into::into).collect()))
}

fn view(app: &App, set: InputSet) -> axum::Json<views::Inputs> {
    let health = app.sources.health(&set.sources);
    axum::Json(views::Inputs::new(set, health))
}

/// The switches for SMTP and REST, and the sources of the caller's scopes with their health.
#[utoipa::path(get, path = "/api/v1/inputs", tag = "inputs",
    responses((status = 200, body = views::Inputs), (status = 403, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
) -> Result<axum::Json<views::Inputs>, Failure> {
    let set = app.sources.inputs(&session.caller).await?;
    Ok(view(&app, set))
}

// Does not derive `Debug`, because of the secrets.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SourceConfiguration {
    /// Cannot change later.
    kind: String,
    name: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    settings: Map<String, Value>,
    /// By field name. Never returned. Null removes the one that is stored. One that is not named stays while the
    /// settings do; after a change of the settings it must be named.
    #[serde(default)]
    secrets: BTreeMap<String, Option<String>>,
    /// Addresses, or domains written as `@example.com`.
    senders: Vec<String>,
    /// Allows the null sender `<>`.
    #[serde(default)]
    null_sender: bool,
    #[schema(value_type = Vec<code::MessageClass>)]
    classes: Loose<BTreeSet<MessageClass>>,
    /// Bytes of one message.
    #[schema(value_type = u64)]
    max_size: Loose<u64>,
    #[schema(value_type = u32)]
    max_recipients: Loose<u32>,
    /// Messages worked on at the same time.
    #[schema(value_type = u32)]
    concurrency: Loose<u32>,
    /// Messages taken before they are acknowledged. Not below the concurrency.
    #[schema(value_type = u32)]
    prefetch: Loose<u32>,
    #[serde(default)]
    #[schema(value_type = Option<u32>)]
    rate_per_second: Loose<Option<u32>>,
    /// Lets exactly this host and port be a private address. Needs `settings.manage`.
    #[serde(default)]
    allow_internal_destination: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum InputOrder {
    /// Needs `settings.manage`, like `rest`.
    Smtp {
        enabled: bool,
    },
    Rest {
        enabled: bool,
    },
    Create {
        project_id: String,
        #[schema(value_type = code::Environment)]
        environment: Loose<Environment>,
        enabled: bool,
        source: Box<SourceConfiguration>,
    },
    Edit {
        id: String,
        source: Box<SourceConfiguration>,
    },
    Enable {
        id: String,
        enabled: bool,
    },
    /// For maintenance. A paused source takes nothing and still counts as an enabled input.
    Pause {
        id: String,
        paused: bool,
    },
    Remove {
        id: String,
    },
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeInputs {
    #[schema(min_items = 1, max_items = 50)]
    changes: Vec<InputOrder>,
}

const MAX_CHANGES: usize = 50;

impl SourceConfiguration {
    /// `None` with the reasons in `errors`.
    fn draft(self, index: usize, errors: &mut Vec<FieldError>) -> Option<SourceDraft> {
        let path = |name: &str| format!("changes[{index}].source.{name}");
        // Each is asked for before one of them can end this, so that all wrong ones are named.
        let classes = self.classes.at(path("classes"), errors);
        let max_size = self.max_size.at(path("max_size"), errors);
        let max_recipients = self.max_recipients.at(path("max_recipients"), errors);
        let concurrency = self.concurrency.at(path("concurrency"), errors);
        let prefetch = self.prefetch.at(path("prefetch"), errors);
        let rate_per_second = self.rate_per_second.at(path("rate_per_second"), errors);
        let secrets = self.secrets.into_iter();
        Some(SourceDraft {
            kind: self.kind,
            name: self.name,
            settings: self.settings,
            secrets: secrets
                .map(|(name, value)| (name, value.map(Secret::new)))
                .collect(),
            senders: self.senders,
            null_sender: self.null_sender,
            classes: classes?,
            max_size: max_size?,
            max_recipients: max_recipients?,
            concurrency: concurrency?,
            prefetch: prefetch?,
            rate_per_second: rate_per_second?,
            allow_internal_destination: self.allow_internal_destination,
        })
    }
}

async fn tenant(
    app: &App,
    caller: &Caller,
    project: &str,
    environment: Environment,
) -> Result<TenantScope, Failure> {
    match app
        .within(caller, None, Some(project), Some(environment))
        .await?
    {
        Scope::Environment(tenant) => Ok(tenant),
        _ => Err(ErrorCode::Internal.into()),
    }
}

/// `None` with the reasons in `errors`.
async fn change_of(
    app: &App,
    caller: &Caller,
    index: usize,
    order: InputOrder,
    errors: &mut Vec<FieldError>,
) -> Result<Option<InputChange>, Failure> {
    let id = |text: &str| parse_id::<SourceId>(&format!("changes[{index}].id"), text);
    Ok(Some(match order {
        InputOrder::Smtp { enabled } => InputChange::Smtp(enabled),
        InputOrder::Rest { enabled } => InputChange::Rest(enabled),
        InputOrder::Create {
            project_id,
            environment,
            enabled,
            source,
        } => {
            let environment = environment.at(format!("changes[{index}].environment"), errors);
            let (Some(draft), Some(environment)) = (source.draft(index, errors), environment)
            else {
                return Ok(None);
            };
            InputChange::Create {
                id: app.sources.new_id(caller),
                tenant: tenant(app, caller, &project_id, environment).await?,
                enabled,
                draft,
            }
        }
        InputOrder::Edit { id: text, source } => {
            let Some(draft) = source.draft(index, errors) else {
                return Ok(None);
            };
            InputChange::Edit {
                id: id(&text)?,
                draft,
            }
        }
        InputOrder::Enable { id: text, enabled } => InputChange::Enable(id(&text)?, enabled),
        InputOrder::Pause { id: text, paused } => InputChange::Pause(id(&text)?, paused),
        InputOrder::Remove { id: text } => InputChange::Remove(id(&text)?),
    }))
}

/// Makes all changes or none, and only the result counts: one request can replace the last input by another.
///
/// A 422 lists every problem of every change. Disabling the last input is refused with 409 and the code
/// `last_input`. The change takes effect without a restart; what is being submitted is finished.
#[utoipa::path(patch, path = "/api/v1/inputs", tag = "inputs", request_body = ChangeInputs,
    params(("If-Match" = String, Header)),
    responses((status = 200, body = views::Inputs), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 409, body = Problem), (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    headers: HeaderMap,
    Json(body): Json<ChangeInputs>,
) -> Result<axum::Json<views::Inputs>, Failure> {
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
    let set = app
        .sources
        .change(&session.caller, version, changes)
        .await?;
    app.admin
        .changes()
        .publish(Scope::Instance, Subject::Inputs);
    Ok(view(&app, set))
}

/// Checks destination, encryption, sign-in and what the source reads from. Takes no message.
#[utoipa::path(post, path = "/api/v1/sources/{id}/test", tag = "inputs", params(("id" = String, Path)),
    responses((status = 200, body = AccountTest), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn test(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<SourceId>,
) -> Result<axum::Json<AccountTest>, Failure> {
    let report = app.sources.test(&session.caller, id).await?;
    Ok(axum::Json(report.into()))
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct QuarantineQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    source_id: Option<String>,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

/// Refused messages of sources that have no place for them, newest first, for 30 days. The reason is kept, and
/// nothing of the message.
#[utoipa::path(get, path = "/api/v1/quarantine", tag = "inputs", params(QuarantineQuery),
    responses((status = 200, body = Page<views::QuarantineEntry>), (status = 403, body = Problem),
        (status = 404, body = Problem)))]
pub async fn quarantine(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<QuarantineQuery>,
) -> Result<axum::Json<Page<views::QuarantineEntry>>, Failure> {
    let paging = Paging::new(&("quarantine", &query), query.limit)?;
    let (workspace, project) = (query.workspace_id.as_deref(), query.project_id.as_deref());
    let within = app.within(&session.caller, workspace, project, query.environment);
    let reach = session.caller.reach(right::MessageRead, within.await?)?;
    let source = query.source_id.as_deref();
    let source = source.map(|id| parse_id("source_id", id)).transpose()?;
    let after = paging.position(query.cursor.as_deref(), |id| id.parse::<EventId>().ok())?;
    let found = app
        .sources
        .quarantined(&reach, source, after, paging.fetch())
        .await?;
    let page = paging.page(found, |message| message.id.to_string(), Into::into);
    Ok(axum::Json(page))
}

/// For the senders of a signed webhook source, as in the Standard Webhooks specification.
///
/// 200 says that the message is stored, now or before. 401 is the answer to every wrong signature, also for a
/// source that does not exist.
#[utoipa::path(post, path = "/v1/sources/{id}/messages", tag = "submission", request_body = Object,
    params(("id" = String, Path), ("webhook-id" = String, Header), ("webhook-timestamp" = String, Header),
        ("webhook-signature" = String, Header)),
    responses((status = 200), (status = 401, body = Problem), (status = 413, body = Problem),
        (status = 422, body = Problem), (status = 503, body = Problem)))]
pub async fn receive(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    extensions: Extensions,
    body: Body,
) -> Result<StatusCode, Failure> {
    // Something that is no identifier looks like a source that does not exist.
    let id = id.parse().map_err(|_| ErrorCode::AuthenticationFailed)?;
    let header = |name| {
        let value = headers.get(name).and_then(|value| value.to_str().ok());
        value.map(str::to_owned)
    };
    let mut request = WebhookRequest {
        id: header("webhook-id"),
        timestamp: header("webhook-timestamp"),
        signature: header("webhook-signature"),
        body: Vec::new(),
    };
    // Whoever does not even claim to have signed it is not worth reading.
    if request.id.is_none() || request.timestamp.is_none() || request.signature.is_none() {
        return Err(ErrorCode::AuthenticationFailed.into());
    }
    // An unknown source ends here, whatever its body. Only withholding the body shows a caller the
    // difference, and nobody can guess an identifier with more than 70 random bits.
    let admitted = app.check(async { app.webhooks.admit(id).await.map_err(refusal) });
    let admitted = admitted.await?;
    let place = app.callers.enter(Called::Source(id));
    let place = place.ok_or_else(overloaded)?;
    let _connection = Link::hold(&extensions);
    let limit = app.webhooks.max_body();
    request.body = read_unproven(&app, &place, &headers, body, limit).await?;
    // The place and its memory are given back when the message is stored.
    let _hold = place.hold().ok_or_else(overloaded)?;
    match admitted.receive(request).await {
        WebhookAnswer::Accepted => Ok(StatusCode::OK),
        refused => Err(refusal(refused)),
    }
}

fn refusal(answer: WebhookAnswer) -> Failure {
    match answer {
        WebhookAnswer::Unauthorized => ErrorCode::AuthenticationFailed.into(),
        WebhookAnswer::TooLarge => ErrorCode::MessageTooLarge.into(),
        WebhookAnswer::Unavailable => ErrorCode::StorageUnavailable.into(),
        // Every refusal has this status, and the code says why.
        WebhookAnswer::Refused(code) => {
            Failure::from(code).with_status(StatusCode::UNPROCESSABLE_ENTITY)
        }
        WebhookAnswer::Accepted => ErrorCode::Internal.into(),
    }
}
