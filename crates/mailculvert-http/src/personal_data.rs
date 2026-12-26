//! What the gateway holds about one person. The address is always in the body: a URL would end up in the logs of
//! every proxy.

use axum::{extract::State, response::Response};
use bytes::Bytes;
use futures_util::stream;
use mailculvert_app::{
    identity::{Proof, right},
    operate::Reason,
    personal_data::{ErasureOptions, PersonalExport},
    ports::StoreError,
};
use mailculvert_domain::{id::WorkspaceId, permission::Scope};
use serde::Deserialize;
use serde_json::Value;
use utoipa::ToSchema;

use crate::{
    App,
    access::{Authenticated, SignedIn},
    extract::{Json, parse_id},
    insight::download,
    problem::{Failure, Problem},
    views::{personal_data as views, time},
};

fn allowed<'a>(
    session: &'a Authenticated,
    workspace: &str,
) -> Result<Proof<'a, right::PersonalDataManage>, Failure> {
    let workspace = parse_id::<WorkspaceId>("workspace_id", workspace)?;
    let scope = Scope::Workspace { workspace };
    Ok(session.caller.authorize(right::PersonalDataManage, scope)?)
}

// Does not derive `Debug`, because of the address. So do the others.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PersonOf {
    workspace_id: String,
    /// Complete.
    address: String,
}

/// How much there is and from when, what would stay after an erasure, and what waits. Audited without the address.
#[utoipa::path(post, path = "/api/v1/personal-data/find", tag = "personal data", request_body = PersonOf,
    responses((status = 200, body = views::PersonalFindings), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn find(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<PersonOf>,
) -> Result<axum::Json<views::PersonalFindings>, Failure> {
    let proof = allowed(&session, &body.workspace_id)?;
    let found = app.personal_data.find(&proof, &body.address).await?;
    Ok(axum::Json(found.into()))
}

struct File {
    export: PersonalExport,
    /// What comes before the messages.
    head: Option<String>,
    is_over: bool,
}

impl File {
    async fn next(&mut self) -> Result<Option<Bytes>, StoreError> {
        if self.is_over {
            return Ok(None);
        }
        let page = self.export.next_page().await?;
        self.is_over = page.is_empty();
        let mut text = match self.head.take() {
            Some(head) => head,
            None if self.is_over => String::new(),
            None => ",\n".to_owned(),
        };
        let messages = page.into_iter().map(views::ExportedMessage::from);
        let messages = messages.map(|message| serde_json::to_string(&message).unwrap_or_default());
        text.push_str(&messages.collect::<Vec<_>>().join(",\n"));
        if self.is_over {
            text.push_str("]}");
        }
        Ok(Some(text.into()))
    }
}

/// All of it as one file, without content and without the addresses of others. Audited without the address.
#[utoipa::path(post, path = "/api/v1/personal-data/export", tag = "personal data", request_body = PersonOf,
    responses((status = 200, body = views::PersonalDataFile), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn export(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<PersonOf>,
) -> Result<Response, Failure> {
    let proof = allowed(&session, &body.workspace_id)?;
    let export = app.personal_data.export(&proof, &body.address).await?;
    let suppressions = export.suppressions.iter();
    let suppressions: Vec<_> = suppressions.map(views::ExportedSuppression::from).collect();
    let text = |value: Value| value.to_string();
    let head = format!(
        "{{\"workspace_id\":{},\"address\":{},\"exported_at\":{},\"suppressions\":{},\"messages\":[",
        text(body.workspace_id.into()),
        text(export.address().as_str().into()),
        text(time(session.caller.now()).into()),
        serde_json::to_string(&suppressions).unwrap_or_default(),
    );
    let file = File {
        export,
        head: Some(head),
        is_over: false,
    };
    let parts = stream::try_unfold(file, |mut file| async {
        Ok::<_, StoreError>(file.next().await?.map(|part| (part, file)))
    });
    Ok(download(parts, "application/json", "personal-data.json"))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ErasePerson {
    workspace_id: String,
    address: String,
    /// Cancels messages to or from the address that have not ended, for all their recipients.
    cancel_waiting: bool,
    /// Keeps a hash of the address, which only refuses mail to it. Without it, suppressions of the address go too.
    do_not_mail: bool,
    /// Kept in the audit trail, so without the name of the person.
    reason: String,
}

/// Takes the address and the content out of messages that have ended. Counts and times stay. It cannot be undone.
#[utoipa::path(post, path = "/api/v1/personal-data/erase", tag = "personal data", request_body = ErasePerson,
    responses((status = 200, body = views::ErasedData), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn erase(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<ErasePerson>,
) -> Result<axum::Json<views::ErasedData>, Failure> {
    let proof = allowed(&session, &body.workspace_id)?;
    let options = ErasureOptions {
        cancel_waiting: body.cancel_waiting,
        do_not_mail: body.do_not_mail,
    };
    let reason = Reason::parse(&body.reason)?;
    let erased = app
        .personal_data
        .erase(&proof, &body.address, options, reason);
    Ok(axum::Json(erased.await?.into()))
}
