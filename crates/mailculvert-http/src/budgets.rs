//! Budgets.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
};
use mailculvert_app::{
    identity::{Caller, Refusal, right},
    operate::{BudgetDraft, BudgetUse},
};
use mailculvert_domain::{
    id::LimitId,
    permission::Scope,
    quota::Zone,
    routing::{Cost, Currency},
    submission::MessageClass,
};
use serde::Deserialize;
use utoipa::ToSchema;

use crate::{
    App,
    access::SignedIn,
    extract::{Id, Json, Loose, Query, required_if_match},
    limits::LimitQuery,
    page::{Page, Paging},
    problem::{Failure, Problem},
    views::{self, code, operate::Budget},
};

fn view(caller: &Caller, budget: BudgetUse) -> Budget {
    let hides_amounts = budget.hides_amounts(caller);
    Budget::new(budget, hides_amounts)
}

/// The budgets of the caller's scopes. One that is wider also covers others, and is not listed.
#[utoipa::path(get, path = "/api/v1/budgets", tag = "quotas", params(LimitQuery),
    responses((status = 200, body = Page<Budget>), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn list(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Query(query): Query<LimitQuery>,
) -> Result<axum::Json<Page<Budget>>, Failure> {
    let paging = Paging::new(&("budgets", &query), query.limit)?;
    let (reach, after) = query.reach(&app, &session.caller, &paging).await?;
    let budgets = app
        .operations
        .budgets(&reach, after, paging.fetch())
        .await?;
    let id = |budget: &BudgetUse| budget.record.limit.id().to_string();
    let page = paging.page(budgets, id, |budget| view(&session.caller, budget));
    Ok(axum::Json(page))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Amount {
    micros: Loose<u64>,
    currency: Loose<Currency>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateBudget {
    owner: views::operate::BudgetOwnerRef,
    /// For each calendar month. Only accounts with a price in this currency count.
    #[schema(value_type = views::Money)]
    amount: Amount,
    /// IANA name of the time zone in which months begin.
    #[schema(value_type = String)]
    zone: Loose<Zone>,
    /// Mail of these classes waits when the money is spent, until the next month. Empty to only watch.
    #[schema(value_type = Vec<code::MessageClass>)]
    stops: Vec<MessageClass>,
    /// Millionths that this month has cost already. Left out, the budget counts from now.
    spent_before_micros: Option<u64>,
}

/// Also needs `provider.read` on the instance when mail in it may go through a priced account that the instance
/// shares, because the price of such an account is not shown to its users.
#[utoipa::path(post, path = "/api/v1/budgets", tag = "quotas", request_body = CreateBudget,
    responses((status = 201, body = Budget), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 422, body = Problem)))]
pub async fn create(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Json(body): Json<CreateBudget>,
) -> Result<(StatusCode, axum::Json<Budget>), Failure> {
    let owner = body
        .owner
        .parse()
        .ok_or_else(|| Failure::field("owner.id", "invalid", "This is not a valid identifier."))?;
    let scope = app.operations.locate_owner(&session.caller, &owner).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let mut errors = Vec::new();
    let micros = body.amount.micros.at("amount.micros", &mut errors);
    let currency = body.amount.currency.at("amount.currency", &mut errors);
    let zone = body.zone.at("zone", &mut errors);
    let (Some(micros), Some(currency), Some(zone)) = (micros, currency, zone) else {
        return Err(Refusal::Invalid(errors).into());
    };
    let draft = BudgetDraft {
        amount: Cost { micros, currency },
        zone,
        stops: body.stops,
        spent_before: body.spent_before_micros,
    };
    let budget = app.operations.create_budget(proof, owner, draft).await?;
    let budget = view(&session.caller, budget);
    Ok((StatusCode::CREATED, axum::Json(budget)))
}

#[utoipa::path(get, path = "/api/v1/budgets/{id}", tag = "quotas", params(("id" = String, Path)),
    responses((status = 200, body = Budget), (status = 403, body = Problem), (status = 404, body = Problem)))]
pub async fn read(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
) -> Result<axum::Json<Budget>, Failure> {
    let reach = session.caller.reach(right::QuotaRead, Scope::Instance)?;
    let budget = app.operations.budget(&reach, id).await?;
    Ok(axum::Json(view(&session.caller, budget)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeBudget {
    amount_micros: u64,
    #[schema(value_type = Vec<code::MessageClass>)]
    stops: Vec<MessageClass>,
}

/// Owner, currency and time zone stay, and so does what was spent. Mail that waits for money goes on when there is
/// enough now.
#[utoipa::path(put, path = "/api/v1/budgets/{id}", tag = "quotas", request_body = ChangeBudget,
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 200, body = Budget), (status = 403, body = Problem), (status = 404, body = Problem),
        (status = 412, body = Problem), (status = 422, body = Problem)))]
pub async fn change(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    headers: HeaderMap,
    Json(body): Json<ChangeBudget>,
) -> Result<axum::Json<Budget>, Failure> {
    let scope = app.operations.locate_budget(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let version = required_if_match(&headers)?;
    let budget = app
        .operations
        .change_budget(proof, id, version, body.amount_micros, body.stops)
        .await?;
    Ok(axum::Json(view(&session.caller, budget)))
}

#[utoipa::path(delete, path = "/api/v1/budgets/{id}", tag = "quotas",
    params(("id" = String, Path), ("If-Match" = String, Header)),
    responses((status = 204), (status = 403, body = Problem), (status = 404, body = Problem), (status = 412, body = Problem)))]
pub async fn delete(
    State(app): State<App>,
    SignedIn(session): SignedIn,
    Id(id): Id<LimitId>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    let scope = app.operations.locate_budget(&session.caller, id).await?;
    let proof = session.caller.authorize(right::QuotaManage, scope)?;
    let version = required_if_match(&headers)?;
    app.operations.delete_budget(proof, id, version).await?;
    Ok(StatusCode::NO_CONTENT)
}
