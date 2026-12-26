//! Messages for the dashboard, and its test message.

use std::collections::BTreeMap;

use axum::{extract::State, http::StatusCode, response::Response};
use bytes::Bytes;
use futures_util::stream;
use mailculvert_app::{
    admin::{MessageCursor, MessageFilter, TestDraft},
    identity::right,
    ports::StoreError,
    submit::{Body, Structured},
};
use mailculvert_domain::{
    error::ErrorCode,
    id::MessageId,
    permission::Scope,
    state::{AttemptOutcome, MessageState},
    submission::{
        DomainName, EmailAddress, EnvelopeSender, Environment, HeaderMailbox, HeaderText, Headers,
        MessageClass,
    },
};
use mailculvert_metrics::cell;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Query, parse_id, parse_position, parse_time},
    insight::download,
    page::{Page, Paging, whole},
    problem::{Failure, Problem},
    submission::{SubmissionResult, submit_structured},
    views::{self, Addresses, code},
};

const MAX_QUERY: usize = 200;
const TEST_SUBJECT: &str = "Mailculvert test message";
const TEST_TEXT: &str = "This message shows that Mailculvert can send mail through this account.\n";

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct MessageQuery {
    workspace_id: Option<String>,
    project_id: Option<String>,
    /// Only together with `project_id`.
    #[param(value_type = Option<code::Environment>)]
    environment: Option<Environment>,
    #[param(value_type = Option<code::MessageState>)]
    state: Option<MessageState>,
    #[param(value_type = Option<code::MessageClass>)]
    class: Option<MessageClass>,
    /// Messages with an attempt through this account.
    account_id: Option<String>,
    /// Messages with an attempt that ended like this, through `account_id` if that is given.
    #[param(value_type = Option<code::AttemptOutcome>)]
    outcome: Option<AttemptOutcome>,
    /// That attempt began at or after this time. Only together with `account_id` or `outcome`.
    attempt_from: Option<String>,
    /// That attempt began before this time. Only together with `account_id` or `outcome`.
    attempt_to: Option<String>,
    /// The complete domain of a recipient.
    domain: Option<String>,
    /// Accepted at or after this time.
    from: Option<String>,
    /// Accepted before this time.
    to: Option<String>,
    /// A complete message, submission, request, SMTP session, job, attempt or upstream identifier.
    q: Option<String>,
    /// A complete recipient address.
    recipient: Option<String>,
    /// For an export: `csv` or `json`. `csv` when left out.
    #[serde(skip_serializing_if = "crate::page::always")]
    format: Option<String>,
    /// Shows complete addresses where the caller holds `message.read_sensitive`. Audited.
    #[serde(default, skip_serializing_if = "crate::page::always")]
    reveal: bool,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct RevealQuery {
    /// Shows complete addresses if the caller holds `message.read_sensitive`. Audited.
    #[serde(default)]
    reveal: bool,
}

#[derive(Deserialize, Serialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct TimelineQuery {
    /// Also lists internal steps, which say nothing that another entry does not.
    #[serde(default)]
    bookkeeping: bool,
    #[serde(skip_serializing_if = "crate::page::always")]
    limit: Option<u32>,
    #[serde(skip_serializing_if = "crate::page::always")]
    cursor: Option<String>,
}

impl MessageQuery {
    /// Whether a list could be asked for with these parameters.
    pub fn check(parameters: &BTreeMap<String, String>) -> Result<(), Failure> {
        let invalid = |message| Failure::field("filter", "invalid", message);
        let is_kept =
            |name: &String| !["format", "reveal", "limit", "cursor"].contains(&name.as_str());
        if !parameters.keys().all(is_kept) {
            return Err(invalid(
                "A kept search has no format, reveal, limit or cursor.",
            ));
        }
        let text = serde_json::to_value(parameters).map_err(|_| ErrorCode::Internal)?;
        let query = Self::deserialize(text);
        let query = query.map_err(|_| invalid("The message list does not take this."))?;
        query.filter().map(|_| ())
    }

    fn filter(&self) -> Result<MessageFilter, Failure> {
        let time = |path, text: &Option<String>| {
            let text = text.as_deref();
            text.map(|text| parse_time(path, text)).transpose()
        };
        let recipient = self.recipient.as_deref().map(str::parse::<EmailAddress>);
        let recipient = recipient.transpose().map_err(|_| {
            Failure::field("recipient", "invalid", "This is not a complete address.")
        })?;
        if self.q.as_ref().is_some_and(|q| q.len() > MAX_QUERY) {
            return Err(Failure::field("q", "too_long", "This is too long."));
        }
        let is_about_attempts = self.account_id.is_some() || self.outcome.is_some();
        for (name, given) in [
            ("attempt_from", &self.attempt_from),
            ("attempt_to", &self.attempt_to),
        ] {
            if given.is_some() && !is_about_attempts {
                let message = "Give an account or an outcome with it.";
                return Err(Failure::field(name, "invalid", message));
            }
        }
        let account = self.account_id.as_deref();
        let domain = self.domain.as_deref().map(str::parse::<DomainName>);
        Ok(MessageFilter {
            state: self.state,
            class: self.class,
            account: account.map(|id| parse_id("account_id", id)).transpose()?,
            outcome: self.outcome,
            attempt_from: time("attempt_from", &self.attempt_from)?,
            attempt_to: time("attempt_to", &self.attempt_to)?,
            domain: domain.transpose().map_err(|_| {
                Failure::field("domain", "invalid", "This is not a complete domain.")
            })?,
            from: time("from", &self.from)?,
            to: time("to", &self.to)?,
            query: self.q.clone(),
            recipient,
        })
    }
}

/// Newest first.
#[utoipa::path(get, path = "/api/v1/messages", tag = "messages", params(MessageQuery),
    responses((status = 200, body = Page<views::MessageSummary>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<MessageQuery>,
) -> Result<axum::Json<Page<views::MessageSummary>>, Failure> {
    let caller = &session.caller;
    let paging = Paging::new(&("messages", &query), query.limit)?;
    let filter = query.filter()?;
    let within = app
        .within(
            caller,
            query.workspace_id.as_deref(),
            query.project_id.as_deref(),
            query.environment,
        )
        .await?;
    let reach = caller.reach(right::MessageRead, within)?;
    let after = paging.position(query.cursor.as_deref(), parse_position)?;
    let after = after.map(|(created_at, id)| MessageCursor { created_at, id });
    let messages = app
        .admin
        .messages(&reach, &filter, after, paging.fetch())
        .await?;
    let shown = messages.iter().take(paging.limit as usize);
    let revealed = shown
        .map(|message| (message.id, message.scope()))
        .filter(|(_, scope)| views::addresses_for(caller, query.reveal, *scope) == Addresses::Full);
    app.admin
        .record_reveal(caller, "message.reveal", revealed)
        .await?;
    let page = paging.page(
        messages,
        |message| format!("{}/{}", message.created_at.as_micros(), message.id),
        |message| {
            let addresses = views::addresses_for(caller, query.reveal, message.scope());
            views::MessageSummary::new(message, addresses)
        },
    );
    Ok(axum::Json(page))
}

fn csv(messages: &[views::MessageSummary]) -> String {
    let mut text =
        "id,submission_id,parent_message_id,project_id,environment,class,state,ingress,sender,\
         recipients_preview,recipient_count,size_bytes,created_at,expires_at,finished_at\r\n"
            .to_owned();
    for message in messages {
        let cells = [
            cell(&message.id),
            cell(&message.submission_id),
            cell(message.parent_message_id.as_deref().unwrap_or_default()),
            cell(&message.project_id),
            cell(message.environment.as_str()),
            cell(message.class.as_str()),
            cell(message.state.as_str()),
            cell(&message.ingress),
            cell(&message.sender),
            cell(&message.recipients_preview.join(" ")),
            message.recipient_count.to_string(),
            message.size_bytes.to_string(),
            cell(&message.created_at),
            cell(&message.expires_at),
            cell(message.finished_at.as_deref().unwrap_or_default()),
        ];
        text.push_str(&cells.join(","));
        text.push_str("\r\n");
    }
    text
}

/// The list as a file, newest first, with masked addresses. Takes the filters of the list, but not `reveal`,
/// `limit` or `cursor`. More than 10,000 messages are refused. It needs `export.create` too, and is audited.
#[utoipa::path(get, path = "/api/v1/messages/export", tag = "messages", params(MessageQuery),
    responses((status = 200, body = Vec<views::MessageSummary>), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn export(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<MessageQuery>,
) -> Result<Response, Failure> {
    let caller = &session.caller;
    let is_csv = match query.format.as_deref() {
        None | Some("csv") => true,
        Some("json") => false,
        Some(_) => {
            let message = "This is neither csv nor json.";
            return Err(Failure::field("format", "invalid", message));
        }
    };
    for (name, is_given) in [
        ("reveal", query.reveal),
        ("limit", query.limit.is_some()),
        ("cursor", query.cursor.is_some()),
    ] {
        if is_given {
            let message = "An export is always whole, and its addresses are masked.";
            return Err(Failure::field(name, "invalid", message));
        }
    }
    let filter = query.filter()?;
    let within = app
        .within(
            caller,
            query.workspace_id.as_deref(),
            query.project_id.as_deref(),
            query.environment,
        )
        .await?;
    let reach = caller.reach(right::MessageRead, within)?;
    let export = caller.reach(right::ExportCreate, within)?;
    let messages = app
        .admin
        .export_messages(&reach, &export, &filter, within)
        .await?;
    let messages: Vec<_> = messages
        .into_iter()
        .map(|message| views::MessageSummary::new(message, Addresses::Masked))
        .collect();
    let (text, content_type, name) = if is_csv {
        (csv(&messages), "text/csv; charset=utf-8", "messages.csv")
    } else {
        let text = serde_json::to_string(&messages).map_err(|_| ErrorCode::Internal)?;
        (text, "application/json", "messages.json")
    };
    let file = stream::iter([Ok::<_, StoreError>(Bytes::from(text))]);
    Ok(download(file, content_type, name))
}

#[utoipa::path(get, path = "/api/v1/messages/{id}", tag = "messages", params(("id" = String, Path), RevealQuery),
    responses((status = 200, body = views::Message), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
    Query(query): Query<RevealQuery>,
) -> Result<axum::Json<views::Message>, Failure> {
    let caller = &session.caller;
    let reach = caller.reach(right::MessageRead, Scope::Instance)?;
    let message = app.admin.message(&reach, id).await?;
    let scope = message.summary.scope();
    let addresses = views::addresses_for(caller, query.reveal, scope);
    if addresses == Addresses::Full {
        app.admin
            .record_reveal(caller, "message.reveal", [(id, scope)])
            .await?;
    }
    Ok(axum::Json(views::Message::new(message, addresses)))
}

/// Oldest first.
#[utoipa::path(get, path = "/api/v1/messages/{id}/timeline", tag = "messages",
    params(("id" = String, Path), TimelineQuery),
    responses((status = 200, body = Page<views::TimelineEvent>), (status = 404, body = Problem)))]
pub async fn timeline(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
    Query(query): Query<TimelineQuery>,
) -> Result<axum::Json<Page<views::TimelineEvent>>, Failure> {
    // A message rarely has more events than the largest page, and the dashboard reads only one.
    let limit = query.limit.or(Some(200));
    let paging = Paging::new(&("timeline", id, &query), limit)?;
    let after = paging.position(query.cursor.as_deref(), parse_position)?;
    let reach = session.caller.reach(right::MessageRead, Scope::Instance)?;
    let events = app
        .admin
        .timeline(&reach, id, after, paging.fetch(), query.bookkeeping)
        .await?;
    let page = paging.page(
        events,
        |entry| format!("{}/{}", entry.event.at.as_micros(), entry.event.id),
        Into::into,
    );
    Ok(axum::Json(page))
}

/// Oldest first, all on one page: a policy limits how many there can be.
#[utoipa::path(get, path = "/api/v1/messages/{id}/attempts", tag = "messages", params(("id" = String, Path)),
    responses((status = 200, body = Page<views::Attempt>), (status = 404, body = Problem)))]
pub async fn attempts(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<MessageId>,
) -> Result<axum::Json<Page<views::Attempt>>, Failure> {
    let reach = session.caller.reach(right::MessageRead, Scope::Instance)?;
    let attempts = app.admin.attempts(&reach, id).await?;
    Ok(axum::Json(whole(
        attempts.into_iter().map(Into::into).collect(),
    )))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendTest {
    project_id: String,
    #[schema(value_type = code::Environment)]
    environment: Environment,
    account_id: String,
    from: String,
    to: String,
}

/// Sends one short message through exactly this account.
#[utoipa::path(post, path = "/api/v1/messages/test", tag = "messages", request_body = SendTest,
    responses((status = 202, body = SubmissionResult), (status = 403, body = Problem),
        (status = 404, body = Problem), (status = 422, body = Problem)))]
pub async fn send_test(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<SendTest>,
) -> Result<(StatusCode, axum::Json<SubmissionResult>), Failure> {
    let caller = &session.caller;
    let project = parse_id("project_id", &body.project_id)?;
    let account = parse_id("account_id", &body.account_id)?;
    let tenant = app.admin.tenant(caller, project, body.environment).await?;
    let proof = caller.authorize(right::MessageTest, Scope::Environment(tenant))?;
    let draft = TestDraft {
        account,
        from: body.from,
        to: body.to,
    };
    let (submitter, envelope) = app.admin.prepare_test(proof, draft).await?;
    let EnvelopeSender::Mailbox(from) = envelope.sender.clone() else {
        return Err(ErrorCode::Internal.into());
    };
    let mailbox = |address| HeaderMailbox {
        name: None,
        address,
    };
    let subject = HeaderText::try_from(TEST_SUBJECT.to_owned());
    let message = Structured {
        from: mailbox(from),
        reply_to: Vec::new(),
        to: envelope.recipients.iter().cloned().map(mailbox).collect(),
        cc: Vec::new(),
        subject: subject.map_err(|_| ErrorCode::Internal)?,
        headers: Headers::default(),
        body: Body::Text(TEST_TEXT),
        attachments: Vec::new(),
    };
    submit_structured(&app, submitter, envelope, message).await
}
