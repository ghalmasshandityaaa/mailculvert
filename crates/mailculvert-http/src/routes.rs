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
    Access, App, Config, Services, access::guard, accounts, alerts, budgets, certificate,
    credentials, custody, dashboard, edge::edge, entry, events, health, identity_providers,
    insight, limits, members, messages, metrics, outcomes, own, personal_data, policies,
    problem::Failure, queue, service_accounts, sessions, settings, sources, submission,
    suppressions, tenancy, webhooks,
};

#[derive(OpenApi)]
#[openapi(info(
    title = "Mailculvert",
    description = "Self-hosted transactional email gateway. Management under /api/v1 with a session cookie \
        or a service account token, \
        mail submission under /v1 with a project API key."
))]
struct Description;

/// The type is the rule: a route cannot get in without its access.
type Routes = Vec<(Access, UtoipaMethodRouter<App>)>;

fn management() -> Routes {
    use Access::{Member, Needs, Provider, Public, SignedIn};
    use Permission as P;
    vec![
        (Public, routes!(health::healthz)),
        (Public, routes!(health::readyz)),
        (Public, routes!(description)),
        (Public, routes!(certificate::challenge)),
        (Public, routes!(sessions::setup_state)),
        (Public, routes!(sessions::create_administrator)),
        (Public, routes!(sessions::sign_in)),
        (Public, routes!(entry::options)),
        (Public, routes!(entry::passkey_challenge)),
        (Public, routes!(entry::sign_in_with_passkey)),
        (Public, routes!(entry::begin_provider_sign_in)),
        (Public, routes!(entry::complete_provider_sign_in)),
        (Public, routes!(entry::accept_invitation)),
        (Public, routes!(entry::recover_administrator)),
        (Member, routes!(sessions::read_session)),
        (Member, routes!(sessions::sign_out)),
        (Member, routes!(sessions::verify)),
        (Member, routes!(own::change_password)),
        (Member, routes!(own::factors)),
        (Member, routes!(own::enroll_totp)),
        (Member, routes!(own::confirm_totp)),
        (Member, routes!(own::remove_totp)),
        (Member, routes!(own::enroll_passkey)),
        (Member, routes!(own::confirm_passkey)),
        (Member, routes!(own::remove_passkey)),
        (Member, routes!(own::renew_recovery_codes)),
        (Member, routes!(own::sessions)),
        (Member, routes!(own::revoke_session)),
        (Member, routes!(own::revoke_other_sessions)),
        (Member, routes!(own::history)),
        (Member, routes!(own::links)),
        (Member, routes!(own::begin_link)),
        (Member, routes!(own::complete_link)),
        (Member, routes!(own::unlink)),
        (Member, routes!(own::join)),
        (Needs(P::MemberManage), routes!(members::list)),
        (Needs(P::MemberManage), routes!(members::read)),
        (Needs(P::MemberManage), routes!(members::permissions)),
        (Needs(P::MemberManage), routes!(members::set_disabled)),
        (Needs(P::MemberManage), routes!(members::remove)),
        (Needs(P::MemberManage), routes!(members::create_grant)),
        (Needs(P::MemberManage), routes!(members::change_grant)),
        (Needs(P::MemberManage), routes!(members::remove_grant)),
        (Needs(P::MemberManage), routes!(members::roles)),
        (Needs(P::RoleManage), routes!(members::create_role)),
        (Needs(P::RoleManage), routes!(members::change_role)),
        (Needs(P::RoleManage), routes!(members::remove_role)),
        (Needs(P::MemberManage), routes!(members::invitations)),
        (Needs(P::MemberManage), routes!(members::invite)),
        (Needs(P::MemberManage), routes!(members::revoke_invitation)),
        (Needs(P::MemberManage), routes!(members::workspace_security)),
        (
            Needs(P::MemberManage),
            routes!(members::change_workspace_security),
        ),
        (Needs(P::SettingsManage), routes!(members::security)),
        (Needs(P::SettingsManage), routes!(members::change_security)),
        (Needs(P::SettingsManage), routes!(settings::read)),
        (Needs(P::SettingsManage), routes!(settings::change)),
        (Needs(P::SettingsManage), routes!(settings::startup)),
        (Needs(P::SettingsManage), routes!(settings::preview)),
        (Needs(P::SettingsManage), routes!(settings::versions)),
        (Needs(P::SettingsManage), routes!(settings::restore)),
        (Needs(P::SettingsManage), routes!(settings::export)),
        (Needs(P::SettingsManage), routes!(settings::preview_import)),
        (Needs(P::SettingsManage), routes!(settings::import)),
        (Needs(P::PersonalDataManage), routes!(personal_data::find)),
        (Needs(P::PersonalDataManage), routes!(personal_data::export)),
        (Needs(P::PersonalDataManage), routes!(personal_data::erase)),
        (Needs(P::SettingsManage), routes!(identity_providers::list)),
        (
            Needs(P::SettingsManage),
            routes!(identity_providers::create),
        ),
        (Needs(P::SettingsManage), routes!(identity_providers::read)),
        (
            Needs(P::SettingsManage),
            routes!(identity_providers::change),
        ),
        (
            Needs(P::SettingsManage),
            routes!(identity_providers::remove),
        ),
        (Needs(P::MemberManage), routes!(service_accounts::list)),
        (Needs(P::MemberManage), routes!(service_accounts::create)),
        (Needs(P::MemberManage), routes!(service_accounts::read)),
        (
            Needs(P::MemberManage),
            routes!(service_accounts::permissions),
        ),
        (
            Needs(P::MemberManage),
            routes!(service_accounts::set_disabled),
        ),
        (
            Needs(P::MemberManage),
            routes!(service_accounts::issue_token),
        ),
        (
            Needs(P::MemberManage),
            routes!(service_accounts::revoke_token),
        ),
        (Needs(P::MemberManage), routes!(service_accounts::remove)),
        // Shows the part of it that the caller manages.
        (
            Needs(P::CredentialManage),
            routes!(service_accounts::expiring),
        ),
        (SignedIn, routes!(sessions::projects)),
        (Needs(P::ProjectManage), routes!(tenancy::create_project)),
        (Needs(P::ProjectManage), routes!(tenancy::change_project)),
        (Needs(P::ProjectManage), routes!(tenancy::archive_project)),
        (Needs(P::ProjectManage), routes!(tenancy::unarchive_project)),
        (SignedIn, routes!(tenancy::workspaces)),
        (Needs(P::SettingsManage), routes!(tenancy::create_workspace)),
        (Needs(P::ProjectManage), routes!(tenancy::rename_workspace)),
        (
            Needs(P::SettingsManage),
            routes!(tenancy::archive_workspace),
        ),
        (
            Needs(P::SettingsManage),
            routes!(tenancy::unarchive_workspace),
        ),
        (Needs(P::ProviderRead), routes!(sessions::providers)),
        (Needs(P::ProviderRead), routes!(accounts::list)),
        (Needs(P::ProviderManage), routes!(accounts::create)),
        (Needs(P::ProviderManage), routes!(accounts::test)),
        (Needs(P::ProviderManage), routes!(accounts::change_state)),
        (Needs(P::ProviderManage), routes!(accounts::set_cost)),
        (Needs(P::ProviderManage), routes!(accounts::edit)),
        (Needs(P::ProviderManage), routes!(accounts::remove)),
        (Needs(P::ProviderManage), routes!(accounts::access)),
        (Needs(P::ProviderManage), routes!(accounts::change_access)),
        (Needs(P::CredentialManage), routes!(credentials::list)),
        (Needs(P::CredentialManage), routes!(credentials::create)),
        (Needs(P::CredentialManage), routes!(credentials::rotate)),
        (Needs(P::CredentialManage), routes!(credentials::revoke)),
        (Needs(P::CredentialManage), routes!(outcomes::list)),
        (Needs(P::CredentialManage), routes!(outcomes::create)),
        (Needs(P::CredentialManage), routes!(outcomes::change)),
        (Needs(P::CredentialManage), routes!(outcomes::test)),
        (Needs(P::CredentialManage), routes!(outcomes::send_code)),
        (Needs(P::CredentialManage), routes!(outcomes::confirm)),
        (Needs(P::CredentialManage), routes!(outcomes::remove)),
        (Needs(P::MessageTest), routes!(messages::send_test)),
        (Needs(P::MessageRead), routes!(messages::list)),
        (Needs(P::ExportCreate), routes!(messages::export)),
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
        (Needs(P::QuotaManage), routes!(limits::state_usage)),
        (Needs(P::QuotaRead), routes!(budgets::list)),
        (Needs(P::QuotaManage), routes!(budgets::create)),
        (Needs(P::QuotaRead), routes!(budgets::read)),
        (Needs(P::QuotaManage), routes!(budgets::change)),
        (Needs(P::QuotaManage), routes!(budgets::delete)),
        (Needs(P::QuotaRead), routes!(tenancy::groups)),
        (Needs(P::QuotaManage), routes!(tenancy::create_group)),
        (Needs(P::QuotaManage), routes!(tenancy::change_group)),
        (Needs(P::QuotaManage), routes!(tenancy::delete_group)),
        (Needs(P::MessageRead), routes!(suppressions::list)),
        (Needs(P::QueueControl), routes!(suppressions::add)),
        (Needs(P::QueueControl), routes!(suppressions::import)),
        (Needs(P::QueueControl), routes!(suppressions::remove)),
        (Member, routes!(events::events)),
        (Needs(P::StorageManage), routes!(custody::status)),
        (Needs(P::StorageManage), routes!(custody::check)),
        (Needs(P::StorageManage), routes!(custody::begin_move)),
        (Needs(P::StorageManage), routes!(custody::switch)),
        (Needs(P::StorageManage), routes!(custody::cancel_move)),
        (Needs(P::StorageManage), routes!(custody::delete_source)),
        (Needs(P::BackupManage), routes!(custody::backups)),
        (Needs(P::BackupManage), routes!(custody::create_backup)),
        (
            Needs(P::BackupManage),
            routes!(custody::change_backup_settings),
        ),
        (Needs(P::BackupManage), routes!(custody::restoration)),
        (Needs(P::BackupManage), routes!(custody::decide_restored)),
        (Needs(P::BackupManage), routes!(custody::mark_quotas)),
        (Needs(P::SettingsManage), routes!(certificate::read)),
        (Needs(P::SettingsManage), routes!(certificate::renew)),
        (Needs(P::KeyManage), routes!(custody::keys)),
        (Needs(P::KeyManage), routes!(custody::add_key)),
        (Needs(P::KeyManage), routes!(custody::activate_key)),
        (Needs(P::KeyManage), routes!(custody::retire_key)),
        (Provider, routes!(webhooks::receive)),
        (Needs(P::ProviderManage), routes!(webhooks::setup)),
        (Needs(P::ProviderManage), routes!(webhooks::renew)),
        (Needs(P::ProviderManage), routes!(webhooks::change)),
        (Needs(P::MessageRead), routes!(insight::overview)),
        (SignedIn, routes!(insight::problems)),
        (Needs(P::AuditRead), routes!(insight::trail)),
        (Needs(P::AuditRead), routes!(insight::chain)),
        (Needs(P::AuditRead), routes!(insight::check_chain)),
        (Needs(P::ExportCreate), routes!(insight::export_trail)),
        (Needs(P::SettingsManage), routes!(insight::logs)),
        (Needs(P::ProviderRead), routes!(insight::domains)),
        (Needs(P::ProviderRead), routes!(insight::diagnose)),
        (Member, routes!(insight::filters)),
        (Member, routes!(insight::save_filter)),
        (Member, routes!(insight::delete_filter)),
        (Needs(P::MessageReadSensitive), routes!(insight::content)),
        (Needs(P::MessageReadSensitive), routes!(insight::source)),
        (Needs(P::MetricsRead), routes!(metrics::query)),
        (Needs(P::MetricsRead), routes!(metrics::anomaly)),
        (Needs(P::MetricsRead), routes!(metrics::cost)),
        (Needs(P::ExportCreate), routes!(metrics::export)),
        (Needs(P::MetricsRead), routes!(metrics::runtime)),
        (Needs(P::StorageManage), routes!(metrics::database)),
        (Needs(P::StorageManage), routes!(metrics::check_database)),
        (Needs(P::StorageManage), routes!(metrics::move_database)),
        (Needs(P::StorageManage), routes!(metrics::start_over)),
        (Needs(P::ProviderRead), routes!(sources::kinds)),
        (Needs(P::ProviderRead), routes!(sources::read)),
        (Needs(P::SourceManage), routes!(sources::change)),
        (Needs(P::SourceManage), routes!(sources::test)),
        (Needs(P::MessageRead), routes!(sources::quarantine)),
        (Needs(P::AlertManage), routes!(alerts::kinds)),
        (Needs(P::AlertManage), routes!(alerts::read)),
        (Needs(P::AlertManage), routes!(alerts::change)),
        (Needs(P::AlertManage), routes!(alerts::test_channel)),
        (SignedIn, routes!(alerts::incidents)),
        (SignedIn, routes!(alerts::incident)),
        (Needs(P::IncidentAcknowledge), routes!(alerts::acknowledge)),
        (Needs(P::IncidentAcknowledge), routes!(alerts::close)),
        (SignedIn, routes!(alerts::notices)),
    ]
}

fn rest_submission() -> Routes {
    vec![
        (Access::ApiKey, routes!(submission::submit)),
        (Access::ApiKey, routes!(submission::submit_batch)),
        (Access::ApiKey, routes!(submission::status)),
        (Access::Provider, routes!(sources::receive)),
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
    let app = App::new(config, services, stopping);
    let mut all = management();
    all.extend(rest_submission());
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
