//! All routes, each with who may call it.

use axum::{
    Router,
    extract::State,
    http::{Method, header},
    middleware::from_fn_with_state,
    response::{IntoResponse, Response},
};
use mailculvert_domain::{error::ErrorCode, permission::Permission};
use tokio_util::sync::CancellationToken;
use tower_http::catch_panic::CatchPanicLayer;
use utoipa::{
    OpenApi,
    openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme},
};
use utoipa_axum::{
    router::{OpenApiRouter, UtoipaMethodRouter},
    routes,
};

use crate::{
    Access, App, Config, Services, access::guard, accounts, credentials, dashboard, edge::edge,
    events, health, limits, messages, policies, problem::Failure, queue, sessions, submission,
    suppressions,
};

#[derive(OpenApi)]
#[openapi(info(
    title = "Mailculvert",
    description = "Self-hosted transactional email gateway. Management under /api/v1 with a session cookie, \
        mail submission under /v1 with a project API key."
))]
struct Description;

/// The type is the rule: a route cannot get in without its access.
type Routes = Vec<(Access, UtoipaMethodRouter<App>)>;

fn management() -> Routes {
    use Access::{Needs, Public, SignedIn};
    use Permission as P;
    vec![
        (Public, routes!(health::healthz)),
        (Public, routes!(health::readyz)),
        (Public, routes!(description)),
        (Public, routes!(sessions::setup_state)),
        (Public, routes!(sessions::create_administrator)),
        (Public, routes!(sessions::sign_in)),
        (SignedIn, routes!(sessions::read_session)),
        (SignedIn, routes!(sessions::sign_out)),
        (SignedIn, routes!(sessions::verify)),
        (SignedIn, routes!(sessions::projects)),
        (Needs(P::ProviderRead), routes!(sessions::providers)),
        (Needs(P::ProviderRead), routes!(accounts::list)),
        (Needs(P::ProviderManage), routes!(accounts::create)),
        (Needs(P::ProviderManage), routes!(accounts::test)),
        (Needs(P::ProviderManage), routes!(accounts::change_state)),
        (Needs(P::ProviderManage), routes!(accounts::set_cost)),
        (Needs(P::CredentialManage), routes!(credentials::list)),
        (Needs(P::CredentialManage), routes!(credentials::create)),
        (Needs(P::CredentialManage), routes!(credentials::revoke)),
        (Needs(P::MessageTest), routes!(messages::send_test)),
        (Needs(P::MessageRead), routes!(messages::list)),
        (Needs(P::MessageRead), routes!(messages::read)),
        (Needs(P::MessageRead), routes!(messages::timeline)),
        (Needs(P::MessageRead), routes!(messages::attempts)),
        (Needs(P::MessageRead), routes!(queue::depths)),
        (Needs(P::MessageRead), routes!(queue::jobs)),
        (Needs(P::MessageRead), routes!(queue::pauses)),
        (Needs(P::QueueControl), routes!(queue::pause_queue)),
        (Needs(P::QueueControl), routes!(queue::resume_queue)),
        (Needs(P::QueueControl), routes!(queue::pause)),
        (Needs(P::QueueControl), routes!(queue::resume)),
        (Needs(P::QueueControl), routes!(queue::cancel)),
        (
            Needs(P::MessageResolveUnknown),
            routes!(queue::unknown_outcomes),
        ),
        (Needs(P::MessageResolveUnknown), routes!(queue::resolve)),
        (Needs(P::MessageReplay), routes!(queue::dead_letters)),
        (Needs(P::MessageReplay), routes!(queue::preview_replay)),
        (Needs(P::MessageReplay), routes!(queue::replay)),
        (Needs(P::MessageReplay), routes!(queue::cancel_replay)),
        (Needs(P::RouteRead), routes!(policies::list)),
        (Needs(P::RouteManage), routes!(policies::create)),
        (Needs(P::RouteRead), routes!(policies::read)),
        (Needs(P::RouteManage), routes!(policies::save)),
        (Needs(P::RouteRead), routes!(policies::versions)),
        (Needs(P::RouteRead), routes!(policies::version)),
        (Needs(P::RouteRead), routes!(policies::difference)),
        (Needs(P::RouteManage), routes!(policies::activate)),
        (Needs(P::RouteManage), routes!(policies::bind)),
        (Needs(P::RouteRead), routes!(policies::simulate)),
        (Needs(P::QuotaRead), routes!(limits::list)),
        (Needs(P::QuotaManage), routes!(limits::create)),
        (Needs(P::QuotaRead), routes!(limits::read)),
        (Needs(P::QuotaManage), routes!(limits::change)),
        (Needs(P::QuotaManage), routes!(limits::delete)),
        (Needs(P::QuotaRead), routes!(limits::adjustments)),
        (Needs(P::QuotaManage), routes!(limits::adjust)),
        (Needs(P::QuotaRead), routes!(limits::history)),
        (Needs(P::MessageRead), routes!(suppressions::list)),
        (Needs(P::QueueControl), routes!(suppressions::add)),
        (Needs(P::QueueControl), routes!(suppressions::import)),
        (Needs(P::QueueControl), routes!(suppressions::remove)),
        (SignedIn, routes!(events::events)),
    ]
}

fn rest_submission() -> Routes {
    vec![
        (Access::ApiKey, routes!(submission::submit)),
        (Access::ApiKey, routes!(submission::submit_batch)),
        (Access::ApiKey, routes!(submission::status)),
    ]
}

/// Method, path and access of every route.
pub fn table() -> Vec<(Method, String, Access)> {
    let all = management().into_iter().chain(rest_submission());
    let mut table = Vec::new();
    for (access, (_, paths, _)) in all {
        for (path, item) in paths.paths {
            let operations = [
                (Method::GET, item.get),
                (Method::POST, item.post),
                (Method::PUT, item.put),
                (Method::PATCH, item.patch),
                (Method::DELETE, item.delete),
            ];
            let present = operations.into_iter().filter(|(_, o)| o.is_some());
            table.extend(present.map(|(method, _)| (method, path.clone(), access)));
        }
    }
    table
}

fn describe(routes: Routes) -> utoipa::openapi::OpenApi {
    let empty = OpenApiRouter::<App>::with_openapi(Description::openapi());
    let all = routes
        .into_iter()
        .fold(empty, |router, (_, route)| router.routes(route));
    let mut description = all.into_openapi();
    let components = description.components.get_or_insert_default();
    let key = HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build();
    components.add_security_scheme("api_key", SecurityScheme::Http(key));
    let cookie = ApiKey::Cookie(ApiKeyValue::new(crate::access::COOKIE));
    components.add_security_scheme("session", SecurityScheme::ApiKey(cookie));
    description
}

/// The OpenAPI document of all routes, as JSON.
pub fn openapi() -> String {
    let mut all = management();
    all.extend(rest_submission());
    let mut text = describe(all).to_pretty_json().unwrap_or_default();
    text.push('\n');
    text
}

/// This document.
#[utoipa::path(get, path = "/api/v1/openapi.json", tag = "health", responses((status = 200, body = Object)))]
async fn description(State(app): State<App>) -> Response {
    let json = [(header::CONTENT_TYPE, "application/json")];
    (json, app.openapi.clone()).into_response()
}

pub fn router(config: Config, services: Services, stopping: CancellationToken) -> Router {
    let has_submission = config.rest_submission;
    let app = App::new(config, services, stopping);
    let mut all = management();
    if has_submission {
        all.extend(rest_submission());
    }
    let mut router = Router::new();
    for (access, (_, paths, handler)) in all {
        let handler = handler.layer(from_fn_with_state((app.clone(), access), guard));
        for path in paths.paths.keys() {
            router = router.route(path, handler.clone());
        }
    }
    router
        .fallback(dashboard::fallback)
        .method_not_allowed_fallback(async || Failure::method_not_allowed())
        .layer(CatchPanicLayer::custom(
            |_: Box<dyn std::any::Any + Send>| {
                // The payload can hold request data, so it is not logged.
                tracing::error!(event = "http.panic");
                Failure::from(ErrorCode::Internal).into_response()
            },
        ))
        .layer(from_fn_with_state(app.clone(), edge))
        .with_state(app)
}
