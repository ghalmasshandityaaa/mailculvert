//! Events that providers send. The path holds a secret, and it is checked before the body is read.

use axum::{
    body::Body,
    extract::{Path, State},
    http::{Extensions, HeaderMap, StatusCode},
};
use mailculvert_app::{
    events::WebhookEvent,
    identity::right,
    insight::{CallRefusal, EventCall, EventSettings, EventSetup},
    ports::BoxFuture,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::AccountId,
};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::{
    App, Called,
    access::SignedIn,
    edge::{Arrival, Link, overloaded},
    extract::{Id, Json, read_unproven, required_if_match},
    problem::{Failure, Problem},
    views::insight::AccountEvents,
};

/// SendGrid sends the largest batches, 768 KB.
pub const MAX_BODY: u64 = 1024 * 1024;

/// Why the body of a call was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// Not signed by the provider, too old, or not what it documents. The text is for the log.
    Refused(&'static str),
    /// It cannot be checked now. The provider should call again.
    Unavailable,
}

/// Checks a call the way its provider signs it.
pub trait EventReceiver: Send + Sync + 'static {
    /// The path of the call was right. An empty list is a success too: the provider only wanted to hear
    /// that somebody is there.
    fn receive<'a>(
        &'a self,
        call: &'a EventCall,
        headers: &'a HeaderMap,
        body: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<WebhookEvent>, Rejection>>;
}

impl From<CallRefusal> for Failure {
    fn from(refusal: CallRefusal) -> Self {
        match refusal {
            CallRefusal::Refused => ErrorCode::NotFound.into(),
            CallRefusal::TooMany(wait) => {
                DomainError::with_retry_after(ErrorCode::RateLimited, wait).into()
            }
            CallRefusal::Unavailable => ErrorCode::StorageUnavailable.into(),
        }
    }
}

/// For providers, not for people: the address is shown with the account. A wrong path, signature or body
/// all get the same 404. A 2xx says that the events are stored.
#[utoipa::path(post, path = "/webhooks/{account}/{secret}", tag = "webhooks",
    params(("account" = String, Path), ("secret" = String, Path)), request_body = String,
    responses((status = 200), (status = 404, body = Problem), (status = 429, body = Problem),
        (status = 503, body = Problem)))]
pub async fn receive(
    State(app): State<App>,
    Path((account, secret)): Path<(String, String)>,
    arrival: Arrival,
    headers: HeaderMap,
    extensions: Extensions,
    body: Body,
) -> Result<StatusCode, Failure> {
    let now = app.clock.now();
    let admitted = app
        .insights
        .admit_call(&account, &secret, arrival.source, now);
    let call = app.check(async { Ok(admitted.await?) }).await?;
    let refuse = |reason| Failure::from(app.insights.refuse_call(&call, reason));
    let place = app.callers.enter(Called::Account(call.account));
    let place = place.ok_or_else(overloaded)?;
    let _connection = Link::hold(&extensions);
    let read = read_unproven(&app, &place, &headers, body, MAX_BODY);
    let body = match read.await {
        Err(failure) if failure.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return Err(refuse("too_large"));
        }
        read => read?,
    };
    let _hold = place.hold().ok_or_else(overloaded)?;
    let events = match app.receiver.receive(&call, &headers, &body).await {
        Ok(events) => events,
        Err(Rejection::Refused(reason)) => return Err(refuse(reason)),
        Err(Rejection::Unavailable) => return Err(CallRefusal::Unavailable.into()),
    };
    app.insights.record_call(&call, &events, now).await?;
    Ok(StatusCode::OK)
}

fn view(app: &App, setup: EventSetup) -> axum::Json<AccountEvents> {
    axum::Json(AccountEvents::new(&app.config.public_url, setup))
}

/// The address to enter at the provider, and whether its events arrive. Who knows the address can call it.
#[utoipa::path(get, path = "/api/v1/accounts/{id}/events", tag = "accounts", params(("id" = String, Path)),
    responses((status = 200, body = AccountEvents), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn setup(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
) -> Result<axum::Json<AccountEvents>, Failure> {
    let scope = app.admin.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let setup = app.insights.event_setup(&proof, id).await?;
    Ok(view(&app, setup))
}

/// Makes a new address. The one so far stops working at once.
#[utoipa::path(post, path = "/api/v1/accounts/{id}/events/renew", tag = "accounts", params(("id" = String, Path)),
    responses((status = 200, body = AccountEvents), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn renew(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
) -> Result<axum::Json<AccountEvents>, Failure> {
    let scope = app.admin.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let setup = app.insights.renew_event_path(proof, id).await?;
    Ok(view(&app, setup))
}

// Does not derive `Debug`, because of the secret.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeAccountEvents {
    /// What the provider signs its calls with. Left out, the one so far stays; empty, it is removed.
    webhook_secret: Option<String>,
    /// For Amazon SES: the ARNs of the topics, separated by commas. As for the secret.
    sns_topics: Option<String>,
}

/// Many providers show their signing secret only after they know the address, so it can be added later.
#[utoipa::path(put, path = "/api/v1/accounts/{id}/events", tag = "accounts", request_body = ChangeAccountEvents,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = AccountEvents), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<AccountId>,
    headers: HeaderMap,
    Json(body): Json<ChangeAccountEvents>,
) -> Result<axum::Json<AccountEvents>, Failure> {
    let scope = app.admin.locate_account(&session.caller, id).await?;
    let proof = session.caller.authorize(right::ProviderManage, scope)?;
    let version = required_if_match(&headers)?;
    let settings = EventSettings {
        secret: body.webhook_secret.map(Secret::new),
        topics: body.sns_topics,
    };
    let changed = app
        .insights
        .change_event_settings(proof, id, version, settings);
    Ok(view(&app, changed.await?))
}
