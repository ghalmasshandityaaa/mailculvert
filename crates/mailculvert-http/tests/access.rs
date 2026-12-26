//! Every route against every kind of caller, compared with the table in architecture section 9.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::collections::BTreeSet;

use mailculvert_app::ports::Clock as _;
use mailculvert_domain::{
    id::{IdentityLinkId, MoveId, PasskeyId, QuotaGroupId, SavedFilterId, SessionId},
    permission::{BuiltinRole, Permission, Scope},
    submission::MessageClass,
};
use mailculvert_http::{Access, table};
use mailculvert_testkit::{factor::totp_code, fixture};
use reqwest::Method;
use serde_json::{Value, json};
use support::{
    PASSWORD, budget_id, credential_id, grant_id,
    inputs::{channel_id, incident_id, source_id},
    invitation_id, limit_id, member_id, message_id, policy_document, policy_id, project,
    provider_id, replay_id, role_id, service, service_account_id, service_token_id, site,
    suppression_id, target_id, workspace,
};

use BuiltinRole::{Admin, Developer, Operator, SuperAdmin, Viewer};

const EVERYBODY: &[BuiltinRole] = &[SuperAdmin, Admin, Operator, Developer, Viewer];
const MANAGERS: &[BuiltinRole] = &[SuperAdmin, Admin];
const OPERATORS: &[BuiltinRole] = &[SuperAdmin, Admin, Operator];
const BUILDERS: &[BuiltinRole] = &[SuperAdmin, Admin, Developer];

/// Copied from the architecture by hand, so that a wrong role definition is noticed too.
fn allowed(permission: Permission) -> &'static [BuiltinRole] {
    use Permission as P;
    match permission {
        P::MessageRead | P::ProviderRead | P::RouteRead | P::QuotaRead => EVERYBODY,
        P::MetricsRead => EVERYBODY,
        P::AuditRead | P::ExportCreate => MANAGERS,
        // An administrator gets it only as a custom role.
        P::MessageReadSensitive => &[SuperAdmin],
        P::ProviderManage | P::RouteManage | P::QuotaManage => MANAGERS,
        P::MessageReplay | P::MessageResolveUnknown | P::QueueControl => OPERATORS,
        P::CredentialManage | P::MessageTest | P::MessageSubmit => BUILDERS,
        P::ProjectManage => MANAGERS,
        P::MemberManage | P::RoleManage | P::PersonalDataManage => MANAGERS,
        P::SourceManage | P::AlertManage => MANAGERS,
        P::IncidentAcknowledge => OPERATORS,
        P::SettingsManage | P::StorageManage | P::BackupManage | P::KeyManage => &[SuperAdmin],
        other => panic!("{other} is new here: add its row from architecture section 9"),
    }
}

/// How a route behaves toward somebody who holds the permission, but not where the resource is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// It names a resource of tenant 1.
    Resource,
    /// It has nothing that belongs to a tenant, or shows only the caller's own.
    Own,
    /// It is about the whole instance, so a role in a workspace is not enough.
    Instance,
}

struct Sample {
    path: String,
    body: Option<Value>,
    success: u16,
    reach: Reach,
    /// The version for `If-Match`.
    version: Option<u32>,
}

/// One valid request for tenant 1 for every route.
fn sample(method: &Method, route: &str) -> Sample {
    let tenant = fixture::tenant(1);
    let (project, account) = (tenant.project, fixture::account_id(1));
    let message = message_id(1);
    let new = |path: String, body, success, reach| Sample {
        path,
        body,
        success,
        reach,
        version: None,
    };
    let own = |body, success| new(route.to_owned(), body, success, Reach::Own);
    let resource = |path: String, body, success| new(path, body, success, Reach::Resource);
    let in_project = format!("project_id={project}&environment=production");
    match (method.as_str(), route) {
        ("GET", "/healthz" | "/readyz" | "/api/v1/openapi.json" | "/api/v1/setup") => {
            own(None, 200)
        }
        ("POST", "/api/v1/setup/admin") => own(
            Some(
                json!({ "code": "x", "email": "a@example.com", "display_name": "A", "password": PASSWORD }),
            ),
            409,
        ),
        ("POST", "/api/v1/session") => own(
            Some(json!({ "email": "nobody@example.com", "password": PASSWORD })),
            401,
        ),
        ("GET", "/api/v1/session" | "/api/v1/projects" | "/api/v1/providers") => own(None, 200),
        ("GET", "/api/v1/credentials/expiring") => own(None, 200),
        ("POST", "/api/v1/credentials/{id}/rotate") => resource(
            format!("/api/v1/credentials/{}/rotate", credential_id(1)),
            Some(json!({ "overlap_seconds": 60 })),
            200,
        ),
        ("DELETE", "/api/v1/session") => own(None, 204),
        ("POST", "/api/v1/session/verify") => own(Some(json!({ "password": PASSWORD })), 204),
        // The stream never ends, so this request is refused only after the access check.
        ("GET", "/api/v1/events") => own(None, 200),
        ("GET", "/api/v1/accounts") => resource(
            format!("{route}?workspace_id={}", tenant.workspace),
            None,
            200,
        ),
        ("POST", "/api/v1/accounts") => resource(
            route.to_owned(),
            Some(json!({
                "provider": "smtp", "name": "New", "workspace_id": tenant.workspace,
                "settings": { "host": "mx.example.com", "port": 465, "tls": "implicit" }, "secrets": {},
                "senders": ["@example.com"], "max_concurrency": 5, "allow_internal_destination": false,
            })),
            201,
        ),
        ("POST", "/api/v1/accounts/{id}/test") => {
            resource(format!("/api/v1/accounts/{account}/test"), None, 200)
        }
        ("POST", "/api/v1/accounts/{id}/state") => resource(
            format!("/api/v1/accounts/{account}/state"),
            Some(json!({ "state": "draining", "acknowledge_last_account": true })),
            200,
        ),
        ("GET", "/api/v1/credentials" | "/api/v1/messages" | "/api/v1/messages/export") => {
            resource(format!("{route}?{in_project}"), None, 200)
        }
        ("POST", "/api/v1/credentials") => resource(
            route.to_owned(),
            Some(json!({
                "project_id": project, "environment": "production", "kind": "api", "name": "New",
                "allowed_senders": ["@example.com"], "allowed_classes": ["transactional"],
                "allowed_networks": [], "delivery_mode": "durable", "expires_at": null,
            })),
            201,
        ),
        ("DELETE", "/api/v1/credentials/{id}") => resource(
            format!("/api/v1/credentials/{}", credential_id(1)),
            None,
            204,
        ),
        ("POST", "/api/v1/messages/test") => resource(
            route.to_owned(),
            Some(json!({
                "project_id": project, "environment": "production", "account_id": account,
                "from": "test@example.com", "to": "ann@example.net",
            })),
            202,
        ),
        (
            "GET",
            "/api/v1/messages/{id}"
            | "/api/v1/messages/{id}/timeline"
            | "/api/v1/messages/{id}/attempts",
        ) => resource(route.replace("{id}", &message.to_string()), None, 200),
        ("POST", "/v1/messages") => own(Some(mail()), 202),
        ("POST", "/v1/messages/batch") => own(Some(json!({ "messages": [mail()] })), 202),
        _ if account_route(method, route).is_some() => account_route(method, route).unwrap(),
        _ if people_route(method, route).is_some() => people_route(method, route).unwrap(),
        _ if custody_route(method, route).is_some() => custody_route(method, route).unwrap(),
        _ if settings_route(method, route).is_some() => settings_route(method, route).unwrap(),
        _ if insight_route(method, route).is_some() => insight_route(method, route).unwrap(),
        _ if input_route(method, route).is_some() => input_route(method, route).unwrap(),
        _ if tenancy_route(method, route).is_some() => tenancy_route(method, route).unwrap(),
        _ if operator_route(method, route).is_some() => operator_route(method, route).unwrap(),
        ("GET", "/v1/messages/{id}") => resource(format!("/v1/messages/{message}"), None, 200),
        other => panic!("{other:?} has no sample: add one, so that its access is tested"),
    }
}

/// Samples for ways in, and for what members do with their own account. Many name something that does not
/// exist: that they get as far as saying so is the point.
fn account_route(method: &Method, route: &str) -> Option<Sample> {
    let passkey = json!({ "challenge": "x", "credential": {} });
    let back = json!({ "identity_provider_id": provider_id(9), "state": "x", "code": "x" });
    let provider = json!({ "identity_provider_id": provider_id(9) });
    let unknown = route.replace("{id}", &SessionId::new(fixture::START, [9; 10]).to_string());
    let (body, success) = match (method.as_str(), route.strip_prefix("/api/v1/")?) {
        ("GET", "session/options") | ("POST", "session/passkey/challenge") => (None, 200),
        ("POST", "session/passkey") => (Some(passkey), 401),
        ("POST", "session/oidc") => (Some(provider), 404),
        ("POST", "session/oidc/complete" | "session/identities/complete") => (Some(back), 401),
        ("POST", "invitations/accept") => {
            let body = json!({ "token": "x", "display_name": "A", "password": PASSWORD });
            (Some(body), 422)
        }
        ("POST", "recovery") => (Some(json!({ "code": "x", "password": PASSWORD })), 422),
        ("POST", "session/password") => {
            let body = json!({ "current_password": PASSWORD, "new_password": PASSWORD });
            (Some(body), 204)
        }
        ("GET", "session/factors" | "session/history" | "session/identities" | "sessions")
        | ("POST", "session/totp" | "session/passkeys/challenge") => (None, 200),
        ("POST", "session/totp/confirm") => (Some(json!({ "challenge": "x", "code": "x" })), 422),
        ("POST", "session/passkeys") => (Some(json!({ "name": "A", "passkey": passkey })), 422),
        ("POST", "session/recovery-codes") => (None, 409),
        ("POST", "session/identities") => (Some(provider), 404),
        ("POST", "invitations/join") => (Some(json!({ "token": "x" })), 422),
        ("DELETE", "sessions") => (None, 204),
        ("DELETE", "sessions/{id}") => return Some(own((unknown, None, 404, None))),
        ("DELETE", "session/totp") => (None, 404),
        ("DELETE", "session/passkeys/{id}") => {
            let id = PasskeyId::new(fixture::START, [9; 10]).to_string();
            return Some(own((route.replace("{id}", &id), None, 404, None)));
        }
        ("DELETE", "session/identities/{id}") => {
            let id = IdentityLinkId::new(fixture::START, [9; 10]).to_string();
            return Some(own((route.replace("{id}", &id), None, 404, None)));
        }
        _ => return None,
    };
    Some(own((route.to_owned(), body, success, None)))
}

/// Samples for the management of members and service accounts.
fn people_route(method: &Method, route: &str) -> Option<Sample> {
    let workspace = fixture::tenant(1).workspace;
    let id = |id: &dyn ToString| route.replace("{id}", &id.to_string());
    let list = format!("{route}?workspace_id={workspace}");
    let provider = json!({ "name": "canary-1", "issuer": "https://id.example.com", "client_id": "mailculvert",
        "client_secret": null, "groups_claim": "groups", "domains": [], "rules": [],
        "satisfies_second_factor": false, "allow_internal_destination": false, "enabled": true });
    let role = json!({ "name": "New", "permissions": ["message.read"] });
    let (reach, path, body, success, version) = match (
        method.as_str(),
        route.strip_prefix("/api/v1/")?,
    ) {
        ("GET", "members" | "roles" | "invitations" | "service-accounts") => {
            (Reach::Resource, list, None, 200, None)
        }
        ("GET", "members/{id}") => (Reach::Resource, id(&member_id(1)), None, 200, None),
        ("GET", "members/{id}/permissions") => {
            let path = format!("{}?workspace_id={workspace}", id(&member_id(1)));
            (Reach::Resource, path, None, 200, None)
        }
        ("POST", "members/{id}/state") => {
            let body = json!({ "disabled": true });
            (Reach::Instance, id(&member_id(1)), Some(body), 204, None)
        }
        ("DELETE", "members/{id}") => {
            let path = format!("{}?workspace_id={workspace}", id(&member_id(1)));
            (Reach::Resource, path, None, 204, None)
        }
        ("POST", "grants") => {
            let body = json!({ "principal_id": member_id(1), "role": "viewer", "workspace_id": workspace });
            (Reach::Resource, route.to_owned(), Some(body), 201, None)
        }
        ("PUT", "grants/{id}") => {
            let body = json!({ "expires_at": null });
            (Reach::Resource, id(&grant_id(1)), Some(body), 200, None)
        }
        ("DELETE", "grants/{id}") => (Reach::Resource, id(&grant_id(1)), None, 204, None),
        ("POST", "roles") => {
            let mut body = role;
            body["workspace_id"] = json!(workspace);
            (Reach::Resource, route.to_owned(), Some(body), 201, None)
        }
        ("PUT", "roles/{id}") => (Reach::Resource, id(&role_id(1)), Some(role), 200, Some(1)),
        ("DELETE", "roles/{id}") => (Reach::Resource, id(&role_id(1)), None, 204, None),
        ("POST", "invitations") => {
            let body =
                json!({ "email": "new@example.com", "role": "viewer", "workspace_id": workspace });
            (Reach::Resource, route.to_owned(), Some(body), 201, None)
        }
        ("DELETE", "invitations/{id}") => (Reach::Resource, id(&invitation_id(1)), None, 204, None),
        ("GET", "workspaces/{id}/security") => (Reach::Resource, id(&workspace), None, 200, None),
        ("PUT", "workspaces/{id}/security") => {
            let body = json!({ "require_second_factor": false });
            (Reach::Resource, id(&workspace), Some(body), 200, None)
        }
        ("POST", "service-accounts") => {
            let body = json!({ "workspace_id": workspace, "name": "New" });
            (Reach::Resource, route.to_owned(), Some(body), 201, None)
        }
        ("GET", "service-accounts/{id}") => {
            (Reach::Resource, id(&service_account_id(1)), None, 200, None)
        }
        ("GET", "service-accounts/{id}/permissions") => {
            let path = format!("{}?workspace_id={workspace}", id(&service_account_id(1)));
            (Reach::Resource, path, None, 200, None)
        }
        ("POST", "service-accounts/{id}/state") => {
            let body = json!({ "disabled": true });
            (
                Reach::Resource,
                id(&service_account_id(1)),
                Some(body),
                204,
                None,
            )
        }
        ("DELETE", "service-accounts/{id}") => {
            (Reach::Resource, id(&service_account_id(1)), None, 204, None)
        }
        ("POST", "service-accounts/{id}/tokens") => {
            let end = "2026-08-01T00:00:00Z";
            let body = json!({ "name": "New", "allowed_networks": [], "expires_at": end });
            (
                Reach::Resource,
                id(&service_account_id(1)),
                Some(body),
                201,
                None,
            )
        }
        ("DELETE", "service-accounts/{id}/tokens/{token}") => {
            let path =
                id(&service_account_id(1)).replace("{token}", &service_token_id(1).to_string());
            (Reach::Resource, path, None, 204, None)
        }
        ("GET", "security" | "identity-providers") => {
            (Reach::Instance, route.to_owned(), None, 200, None)
        }
        ("PUT", "security") => {
            let body = json!({ "require_second_factor": false, "password_sign_in": true });
            (Reach::Instance, route.to_owned(), Some(body), 200, Some(1))
        }
        ("POST", "identity-providers") => {
            (Reach::Instance, route.to_owned(), Some(provider), 201, None)
        }
        ("GET", "identity-providers/{id}") => {
            (Reach::Instance, id(&provider_id(1)), None, 200, None)
        }
        ("PUT", "identity-providers/{id}") => (
            Reach::Instance,
            id(&provider_id(1)),
            Some(provider),
            200,
            Some(1),
        ),
        ("DELETE", "identity-providers/{id}") => {
            (Reach::Instance, id(&provider_id(1)), None, 204, None)
        }
        _ => return None,
    };
    Some(Sample {
        path,
        body,
        success,
        reach,
        version,
    })
}

/// Samples for storage, backups and keys. There is no move and nothing was restored; `custody.rs` has both.
fn custody_route(method: &Method, route: &str) -> Option<Sample> {
    let unknown = MoveId::new(fixture::START, [9; 10]).to_string();
    let target = json!({ "target": { "kind": "previous", "move_id": unknown } });
    let (body, success, version) = match (method.as_str(), route.strip_prefix("/api/v1/")?) {
        ("GET", "storage" | "backups" | "keys") => (None, 200, None),
        ("POST", "storage/check" | "storage/moves") => (Some(target), 404, None),
        ("POST", "storage/moves/{id}/switch" | "storage/moves/{id}/cancel") => (None, 409, None),
        ("DELETE", "storage/moves/{id}/source") => (None, 404, None),
        ("POST", "backups") => (None, 202, None),
        ("PUT", "backups/settings") => {
            let body = json!({ "every_hours": 12, "keep": 3 });
            (Some(body), 200, Some(1))
        }
        ("GET", "restoration") => (None, 404, None),
        ("POST", "restoration/decide") => {
            let body = json!({ "decision": "cancel", "reason": "test" });
            (Some(body), 404, None)
        }
        ("POST", "restoration/quotas") => (Some(json!({ "reason": "test" })), 404, None),
        ("POST", "keys") => (None, 201, None),
        ("POST", "keys/{version}/activate" | "keys/{version}/retire") => (None, 404, None),
        _ => return None,
    };
    Some(Sample {
        path: route.replace("{id}", &unknown).replace("{version}", "99"),
        body,
        success,
        reach: Reach::Instance,
        version,
    })
}

/// Samples for the settings, the configuration as a file, and the data of one person.
fn settings_route(method: &Method, route: &str) -> Option<Sample> {
    let workspace = fixture::tenant(1).workspace;
    let person = json!({ "workspace_id": workspace, "address": "nobody@example.net" });
    let erasure = json!({ "workspace_id": workspace, "address": "nobody@example.net",
        "cancel_waiting": true, "do_not_mail": true, "reason": "test" });
    let changes = json!({ "retention": { "body_days": 7 } });
    let file = json!({ "format": 1, "exported_at": 0, "names": {}, "settings": {}, "accounts": [],
        "policies": [], "limits": [] });
    let (body, success, version) = match (method.as_str(), route.strip_prefix("/api/v1/")?) {
        ("GET", "settings" | "settings/startup" | "settings/versions" | "configuration/export") => {
            (None, 200, None)
        }
        ("PATCH", "settings") => {
            let body = json!({ "changes": changes, "reason": "test" });
            (Some(body), 200, Some(0))
        }
        ("POST", "settings/preview") => (Some(json!({ "changes": changes })), 200, None),
        ("POST", "settings/versions/{version}/restore") => {
            (Some(json!({ "reason": "test" })), 200, Some(1))
        }
        ("POST", "configuration/import/preview") => (Some(json!({ "file": file })), 200, None),
        // It is not the one of a preview.
        ("POST", "configuration/import") => {
            let body = json!({ "file": file, "fingerprint": "x", "reason": "test" });
            (Some(body), 412, None)
        }
        ("POST", "personal-data/find" | "personal-data/export") => (Some(person), 200, None),
        ("POST", "personal-data/erase") => (Some(erasure), 200, None),
        _ => return None,
    };
    let is_person = route.contains("personal-data");
    Some(Sample {
        path: route.replace("{version}", "0"),
        body,
        success,
        reach: if is_person {
            Reach::Resource
        } else {
            Reach::Instance
        },
        version,
    })
}

/// Samples for what people look at to know how the gateway does.
fn insight_route(method: &Method, route: &str) -> Option<Sample> {
    let tenant = fixture::tenant(1);
    let id = |id: &dyn ToString| route.replace("{id}", &id.to_string());
    let in_workspace = format!("{route}?workspace_id={}", tenant.workspace);
    let in_project = format!(
        "{route}?project_id={}&environment=production",
        tenant.project
    );
    let measured = format!("{in_project}&measure=delivered");
    let account = fixture::account_id(1);
    let plain = || route.to_owned();
    let file = json!({ "target": { "kind": "sqlite" } });
    use Reach::{Instance, Own, Resource};
    let (reach, path, body, success, version) = match (method.as_str(), route) {
        ("POST", "/webhooks/{account}/{secret}") => {
            let path = format!("/webhooks/{account}/wrong");
            (Own, path, Some(json!({})), 404, None)
        }
        ("GET", "/api/v1/accounts/{id}/events")
        | ("POST", "/api/v1/accounts/{id}/events/renew") => {
            (Resource, id(&account), None, 200, None)
        }
        // After it was edited.
        ("PUT", "/api/v1/accounts/{id}/events") => {
            (Resource, id(&account), Some(json!({})), 200, Some(2))
        }
        ("GET", "/api/v1/overview") => (Resource, in_project, None, 200, None),
        ("GET", "/api/v1/problems") => (Own, plain(), None, 200, None),
        ("GET", "/api/v1/audit" | "/api/v1/audit/export" | "/api/v1/domains") => {
            (Resource, in_workspace, None, 200, None)
        }
        ("GET", "/.well-known/acme-challenge/{token}") => {
            let path = route.replace("{token}", "unknown");
            (Own, path, None, 404, None)
        }
        ("GET", "/api/v1/certificate") => (Instance, plain(), None, 200, None),
        ("POST", "/api/v1/certificate/renew") => (Instance, plain(), None, 202, None),
        // Nobody checked it yet.
        ("GET", "/api/v1/audit/chain") => (Instance, plain(), None, 404, None),
        ("POST", "/api/v1/audit/chain") => (Instance, plain(), None, 200, None),
        ("GET", "/api/v1/logs" | "/api/v1/metrics/runtime" | "/api/v1/metrics/database") => {
            (Instance, plain(), None, 200, None)
        }
        ("POST", "/api/v1/domains/diagnose") => {
            let body = json!({ "workspace_id": tenant.workspace, "domain": "example.com" });
            (Resource, plain(), Some(body), 200, None)
        }
        ("GET", "/api/v1/session/filters") => (Own, plain(), None, 200, None),
        ("POST", "/api/v1/session/filters") => {
            let body = json!({ "name": "Bounces", "filter": { "state": "bounced" } });
            (Own, plain(), Some(body), 201, None)
        }
        ("DELETE", "/api/v1/session/filters/{id}") => {
            let unknown = SavedFilterId::new(fixture::START, [9; 10]);
            (Own, id(&unknown), None, 404, None)
        }
        ("GET", "/api/v1/messages/{id}/content" | "/api/v1/messages/{id}/source") => {
            (Resource, id(&message_id(1)), None, 200, None)
        }
        (
            "GET",
            "/api/v1/metrics"
            | "/api/v1/metrics/anomaly"
            | "/api/v1/metrics/cost"
            | "/api/v1/metrics/export",
        ) => (Resource, measured, None, 200, None),
        ("POST", "/api/v1/metrics/database/check") => (Instance, plain(), Some(file), 204, None),
        ("POST", "/api/v1/metrics/database/move") => (Instance, plain(), Some(file), 202, None),
        // It works, so there is nothing to give up.
        ("POST", "/api/v1/metrics/database/start-over") => {
            (Instance, plain(), Some(file), 409, None)
        }
        _ => return None,
    };
    Some(Sample {
        path,
        body,
        success,
        reach,
        version,
    })
}

/// Samples for inputs and alerts. The versions are those after both tenants were connected.
fn input_route(method: &Method, route: &str) -> Option<Sample> {
    let tenant = fixture::tenant(1);
    let id = |id: &dyn ToString| route.replace("{id}", &id.to_string());
    let plain = || route.to_owned();
    use Reach::{Own, Resource};
    let (reach, path, body, success, version) = match (method.as_str(), route) {
        ("GET", "/api/v1/source-kinds" | "/api/v1/inputs") => (Own, plain(), None, 200, None),
        ("PATCH", "/api/v1/inputs") => {
            let pause = json!({ "action": "pause", "id": source_id(1), "paused": true });
            let body = json!({ "changes": [pause] });
            (Resource, plain(), Some(body), 200, Some(3))
        }
        ("POST", "/api/v1/sources/{id}/test") => (Resource, id(&source_id(1)), None, 200, None),
        ("GET", "/api/v1/quarantine") => {
            let path = format!("{route}?project_id={}", tenant.project);
            (Resource, path, None, 200, None)
        }
        // Not signed.
        ("POST", "/v1/sources/{id}/messages") => {
            (Own, id(&source_id(1)), Some(json!({})), 401, None)
        }
        ("GET", "/api/v1/alert-channel-kinds" | "/api/v1/alerts") => {
            (Own, plain(), None, 200, None)
        }
        ("PATCH", "/api/v1/alerts") => {
            let schedule = json!({ "repeats": "once", "from": "2026-03-01T22:00:00", "to": "2026-03-01T23:00:00" });
            let window = json!({ "action": "put_window", "workspace_id": tenant.workspace, "name": "Upgrade",
                "zone": "Europe/Berlin", "schedule": schedule });
            let body = json!({ "changes": [window] });
            (Resource, plain(), Some(body), 200, Some(2))
        }
        ("POST", "/api/v1/alert-channels/{id}/test") => {
            let body = json!({ "address": "ops@example.net" });
            (Resource, id(&channel_id(1)), Some(body), 200, None)
        }
        ("GET", "/api/v1/incidents" | "/api/v1/notices") => (Own, plain(), None, 200, None),
        // What everybody with a session may ask, and nobody may see: `inputs.rs` has incidents of others.
        ("GET", "/api/v1/incidents/{id}") => (Own, id(&incident_id(9)), None, 404, None),
        ("POST", "/api/v1/incidents/{id}/acknowledge" | "/api/v1/incidents/{id}/close") => {
            (Resource, id(&incident_id(1)), Some(json!({})), 204, None)
        }
        _ => return None,
    };
    Some(Sample {
        path,
        body,
        success,
        reach,
        version,
    })
}

/// Samples for workspaces, projects, quota groups, and editing accounts, all on the store of the operators.
fn tenancy_route(method: &Method, route: &str) -> Option<Sample> {
    let tenant = fixture::tenant(1);
    let id = |id: &dyn ToString| route.replace("{id}", &id.to_string());
    let plain = || route.to_owned();
    let (workspace, project) = (id(&tenant.workspace), id(&tenant.project));
    let account = id(&fixture::account_id(1));
    let unknown = id(&QuotaGroupId::new(fixture::START, [9; 10]));
    let all = json!(["development", "staging", "production"]);
    let archive = json!({ "waiting_mail": "send", "acknowledge_last_project": true });
    use Reach::{Instance, Own, Resource};
    let (reach, path, body, success, version) = match (
        method.as_str(),
        route.strip_prefix("/api/v1/")?,
    ) {
        ("GET", "workspaces") => (Own, plain(), None, 200, None),
        ("POST", "workspaces") => (Instance, plain(), Some(json!({ "name": "New" })), 201, None),
        ("PUT", "workspaces/{id}") => {
            let body = json!({ "name": "canary-1" });
            (Resource, workspace, Some(body), 200, Some(1))
        }
        ("POST", "workspaces/{id}/archive") => (Instance, workspace, Some(archive), 200, None),
        ("POST", "workspaces/{id}/unarchive") => (Instance, workspace, None, 200, None),
        ("POST", "projects") => {
            let body =
                json!({ "workspace_id": tenant.workspace, "name": "New", "environments": all });
            (Resource, plain(), Some(body), 201, None)
        }
        ("PUT", "projects/{id}") => {
            let body = json!({ "name": "canary-1", "environments": all });
            (Resource, project, Some(body), 200, Some(1))
        }
        ("POST", "projects/{id}/archive") => (Resource, project, Some(archive), 200, None),
        ("POST", "projects/{id}/unarchive") => (Resource, project, None, 200, None),
        ("PUT", "accounts/{id}") => {
            let body = json!({ "name": "canary-1", "senders": ["@example.com"], "max_concurrency": 5,
                "settings": { "host": "mx.example.com", "port": 465, "tls": "implicit" },
                "allow_internal_destination": false });
            (Resource, account, Some(body), 200, Some(1))
        }
        // It belongs to a workspace, so there is nobody to share it with.
        ("GET", "accounts/{id}/access") => (Resource, account, None, 409, None),
        ("PUT", "accounts/{id}/access") => {
            let body = json!({ "everybody": true, "workspace_ids": [], "acknowledge_last_account": false });
            (Resource, account, Some(body), 409, Some(2))
        }
        // A policy names it.
        ("DELETE", "accounts/{id}") => (Resource, account, None, 409, Some(3)),
        ("GET", "quota-groups") => (Instance, plain(), None, 200, None),
        ("POST", "quota-groups") => {
            let body = json!({ "provider": "smtp", "name": "New", "account_ids": [] });
            (Instance, plain(), Some(body), 201, None)
        }
        ("PUT", "quota-groups/{id}") => {
            let body = json!({ "name": "New", "account_ids": [] });
            (Instance, unknown, Some(body), 404, Some(1))
        }
        ("DELETE", "quota-groups/{id}") => (Instance, unknown, None, 404, Some(1)),
        _ => return None,
    };
    Some(Sample {
        path,
        body,
        success,
        reach,
        version,
    })
}

/// Samples for the routes that work on the store of the operators. Those of one resource come in the
/// order of the route table, so each finds what the one before it left.
fn operator_route(method: &Method, route: &str) -> Option<Sample> {
    let tenant = fixture::tenant(1);
    let (workspace, project) = (tenant.workspace, tenant.project);
    let place = json!({ "project_id": project, "environment": "production" });
    let with = |more: Value| {
        let mut body = place.as_object().unwrap().clone();
        body.extend(more.as_object().unwrap().clone());
        Some(Value::Object(body))
    };
    let document = serde_json::to_value(policy_document(1)).unwrap();
    let list = format!("{route}?project_id={project}");
    let id = |id: &dyn ToString| route.replace("{id}", &id.to_string());
    let message = message_id(1);
    let replays = json!({ "message_ids": [message], "reason": "test" });
    let (path, body, success, version) = match (method.as_str(), route.strip_prefix("/api/v1/")?) {
        (
            "GET",
            "queue" | "queue/jobs" | "queue/pauses" | "unknown-outcomes" | "dead-letters"
            | "policies" | "limits" | "budgets" | "suppressions" | "outcome-targets",
        ) => (list, None, 200, None),
        ("POST", "queue/pause") => (
            route.to_owned(),
            with(json!({ "reason": "test" })),
            200,
            None,
        ),
        ("POST", "queue/resume") => (route.to_owned(), with(json!({})), 204, None),
        ("POST", "messages/{id}/pause" | "messages/{id}/resume" | "messages/{id}/cancel") => {
            (id(&message), None, 200, None)
        }
        // Its outcome is not unknown.
        ("POST", "messages/{id}/resolve") => {
            let body = json!({ "resolution": "accepted", "reason": "test" });
            (id(&message), Some(body), 409, None)
        }
        ("POST", "replays/preview") => {
            let body = json!({ "message_ids": [message] });
            let sample = (route.to_owned(), Some(body), 200, None);
            return Some(own(sample));
        }
        ("POST", "replays") => return Some(own((route.to_owned(), Some(replays), 200, None))),
        ("DELETE", "replays/{id}") => (id(&replay_id(1)), None, 200, None),
        ("POST", "policies") => {
            let body = json!({ "workspace_id": workspace, "name": "New", "document": document });
            (route.to_owned(), Some(body), 201, None)
        }
        ("GET", "policies/{id}" | "policies/{id}/versions") => (id(&policy_id(1)), None, 200, None),
        ("GET", "policies/{id}/versions/{version}") => {
            (id(&policy_id(1)).replace("{version}", "1"), None, 200, None)
        }
        ("GET", "policies/{id}/difference") => (
            format!("{}?from=1&to=1", id(&policy_id(1))),
            None,
            200,
            None,
        ),
        ("PUT", "policies/{id}") => (
            id(&policy_id(1)),
            Some(json!({ "document": document })),
            200,
            Some(1),
        ),
        ("POST", "policies/{id}/activate") => (
            id(&policy_id(1)),
            Some(json!({ "version": 1 })),
            200,
            Some(2),
        ),
        ("POST", "policies/{id}/bind") => (id(&policy_id(1)), Some(place), 200, None),
        ("POST", "routing/simulate") => {
            let message = json!({ "sender": "app@example.com", "recipients": ["ann@example.net"],
                "class": "transactional", "size_bytes": 1000 });
            (
                route.to_owned(),
                with(json!({ "message": message })),
                200,
                None,
            )
        }
        ("POST", "limits") => {
            let body = json!({ "owner": { "kind": "workspace", "id": workspace }, "purpose": "cap",
                "unit": "messages", "cap": 5, "period": { "kind": "hour" } });
            (route.to_owned(), Some(body), 201, None)
        }
        ("GET", "limits/{id}" | "limits/{id}/adjustments" | "limits/{id}/history") => {
            (id(&limit_id(1)), None, 200, None)
        }
        ("POST", "limits/{id}/adjustments") => (
            id(&limit_id(1)),
            Some(json!({ "delta": 1, "reason": "test" })),
            200,
            None,
        ),
        ("PUT", "limits/{id}") => {
            let body = json!({ "cap": 5, "period": { "kind": "minute" } });
            (id(&limit_id(1)), Some(body), 200, Some(1))
        }
        // It lies in the project, and nobody else uses it.
        ("POST", "limits/{id}/readings") => (
            id(&limit_id(1)),
            Some(json!({ "used": 1, "reason": "test" })),
            422,
            None,
        ),
        ("POST", "budgets") => {
            let body = json!({ "owner": { "kind": "project", "id": project }, "zone": "UTC", "stops": [],
                "amount": { "micros": 5, "currency": "USD" } });
            (route.to_owned(), Some(body), 201, None)
        }
        ("GET", "budgets/{id}") => (id(&budget_id(1)), None, 200, None),
        ("PUT", "budgets/{id}") => {
            let body = json!({ "amount_micros": 5, "stops": ["marketing"] });
            (id(&budget_id(1)), Some(body), 200, Some(1))
        }
        ("DELETE", "budgets/{id}") => (id(&budget_id(1)), None, 204, Some(2)),
        ("DELETE", "limits/{id}") => (id(&limit_id(1)), None, 204, Some(2)),
        ("POST", "suppressions") => {
            let body = json!({ "workspace_id": workspace, "project_id": project,
                "address": "one@example.net", "reason": "test" });
            (route.to_owned(), Some(body), 201, None)
        }
        ("POST", "suppressions/import") => {
            let body = json!({ "workspace_id": workspace, "addresses": ["two@example.net"], "reason": "test" });
            (route.to_owned(), Some(body), 200, None)
        }
        ("DELETE", "suppressions/{id}") => (
            format!("{}?reason=test", id(&suppression_id(1))),
            None,
            204,
            None,
        ),
        ("POST", "outcome-targets") => {
            let destination = json!({ "kind": "webhook", "url": "https://app.example.com/mail" });
            let body =
                with(json!({ "destination": destination, "events": ["failed"], "enabled": true }));
            (route.to_owned(), body, 201, None)
        }
        ("PUT", "outcome-targets/{id}") => {
            let destination =
                json!({ "kind": "mail", "from": "app@example.com", "to": "canary-1@example.com" });
            let body = json!({ "destination": destination, "events": ["failed"], "enabled": true });
            (id(&target_id(1)), Some(body), 200, Some(1))
        }
        // An address is tested with its code.
        ("POST", "outcome-targets/{id}/test") => (id(&target_id(1)), None, 409, None),
        ("POST", "outcome-targets/{id}/code") => (id(&target_id(1)), None, 202, None),
        ("POST", "outcome-targets/{id}/confirm") => (
            id(&target_id(1)),
            Some(json!({ "code": "wrong" })),
            422,
            None,
        ),
        ("DELETE", "outcome-targets/{id}") => (id(&target_id(1)), None, 204, Some(2)),
        ("PUT", "accounts/{id}/cost") => {
            let body = json!({ "cost": { "micros": 100, "currency": "USD" } });
            (id(&fixture::account_id(1)), Some(body), 200, Some(1))
        }
        _ => return None,
    };
    Some(Sample {
        path,
        body,
        success,
        reach: Reach::Resource,
        version,
    })
}

/// A foreign message is reported like one that does not exist, and the request succeeds.
fn own((path, body, success, version): (String, Option<Value>, u16, Option<u32>)) -> Sample {
    Sample {
        path,
        body,
        success,
        reach: Reach::Own,
        version,
    }
}

fn mail() -> Value {
    json!({ "from": { "address": "app@example.com" }, "to": [{ "address": "ann@example.net" }],
        "subject": "Hello", "text": "Hello" })
}

/// Requests that take something away come last, so that the others still find it.
fn routes() -> Vec<(Method, String, Access)> {
    let mut routes = table();
    routes.sort_by_key(|(method, path, _)| {
        (
            *method == Method::DELETE,
            path.ends_with("archive"),
            path.ends_with("/state"),
            path == "/api/v1/session",
        )
    });
    routes
}

#[derive(Clone, Copy)]
enum Who {
    Anonymous,
    /// With this role on workspace 1.
    Member(BuiltinRole),
    /// An administrator of workspace 2.
    OtherWorkspace,
    /// A developer of another project in workspace 1.
    OtherProject,
    /// A super administrator of the whole instance.
    Owner,
    /// A service account with this role on workspace 1.
    Service(BuiltinRole),
}

fn expected(who: Who, method: &Method, route: &str, access: Access, sample: &Sample) -> u16 {
    use Permission as P;
    let permission = match (access, who) {
        // Only a browser signs somebody in, and it names its origin.
        (Access::Public, Who::Service(_)) if *method != Method::GET => return 403,
        (Access::Public, _) => return sample.success,
        (Access::Provider, _) => return sample.success,
        (Access::ApiKey, _) | (_, Who::Anonymous) => return 401,
        (Access::Member, Who::Service(_)) => return 403,
        (Access::Member | Access::SignedIn, _) => return sample.success,
        // A builtin role gives these to people only.
        (
            Access::Needs(
                P::MemberManage | P::RoleManage | P::SettingsManage | P::PersonalDataManage,
            ),
            Who::Service(_),
        ) => return 403,
        // A test message has a person who sent it.
        (Access::Needs(P::MessageTest), Who::Service(role))
            if allowed(P::MessageTest).contains(&role) =>
        {
            return 409;
        }
        (Access::Needs(permission), _) => permission,
    };
    let (role, inside) = match who {
        Who::Member(role) | Who::Service(role) => (role, true),
        Who::Owner => return sample.success,
        Who::OtherWorkspace => (Admin, false),
        Who::OtherProject => (Developer, false),
        Who::Anonymous => unreachable!(),
    };
    // In a workspace that the caller partly belongs to, a list shows that part.
    let partly = matches!(who, Who::OtherProject)
        && *method == Method::GET
        && matches!(route, "/api/v1/accounts" | "/api/v1/domains");
    if !allowed(permission).contains(&role) || sample.reach == Reach::Instance {
        403
    } else if inside || partly || sample.reach == Reach::Own {
        sample.success
    } else {
        404
    }
}

#[tokio::test]
async fn every_route_follows_the_permission_table() {
    let mut callers: Vec<_> = EVERYBODY.iter().map(|role| Who::Member(*role)).collect();
    callers.extend([
        Who::Anonymous,
        Who::OtherWorkspace,
        Who::OtherProject,
        Who::Owner,
    ]);
    callers.extend([Admin, Developer].map(Who::Service));
    let mut wrong = Vec::new();
    for who in callers {
        let site = site().await;
        site.furnish(1);
        site.furnish(2);
        site.equip(1).await;
        site.equip(2).await;
        site.populate(1).await;
        site.populate(2).await;
        site.connect(1).await;
        site.connect(2).await;
        // Project 3 is a second one in workspace 1.
        let mut third = fixture::tenant(3);
        third.workspace = fixture::tenant(1).workspace;
        site.admin.add_project(third, "third");
        site.found(third).await;
        // Without a super administrator, nobody could take any right away.
        site.user(99, SuperAdmin, Scope::Instance, None).await;
        // A developer may not issue a key for the classes that need more.
        site.api_key(1, 1, |credential| {
            credential.allowed_classes = vec![MessageClass::Transactional];
        });
        let browser = match who {
            Who::Anonymous => site.browser(),
            Who::Member(role) => site.user(1, role, workspace(1), None).await,
            Who::OtherWorkspace => site.user(1, Admin, workspace(2), None).await,
            Who::OtherProject => {
                let scope = Scope::Project {
                    workspace: third.workspace,
                    project: third.project,
                };
                site.user(1, Developer, scope, None).await
            }
            Who::Owner => site.user(1, SuperAdmin, Scope::Instance, None).await,
            Who::Service(role) => {
                let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
                service(&site, &owner, role, &[]).await
            }
        };
        let foreign = matches!(who, Who::OtherWorkspace | Who::OtherProject);
        for (method, route, access) in routes() {
            let sample = sample(&method, &route);
            let expected = expected(who, &method, &route, access, &sample);
            let name = match who {
                Who::Anonymous => "anonymous".to_owned(),
                Who::Member(role) => role.to_string(),
                Who::OtherWorkspace => "other workspace".to_owned(),
                Who::OtherProject => "other project".to_owned(),
                Who::Owner => "owner".to_owned(),
                Who::Service(role) => format!("service account as {role}"),
            };
            let mut request = browser.request(method.clone(), &sample.path);
            if let Some(body) = &sample.body {
                request = request.json(body);
            }
            if let Some(version) = sample.version {
                request = request.header("if-match", format!("\"{version}\""));
            }
            if route == "/api/v1/events" {
                let status = request.send().await.unwrap().status().as_u16();
                if status != expected {
                    wrong.push(format!("{name}: {route} gave {status}, not {expected}"));
                }
                continue;
            }
            let reply = browser.send(request).await;
            let status = reply.status.as_u16();
            if status != expected {
                let text = &reply.text;
                wrong.push(format!(
                    "{name}: {method} {route} gave {status}, not {expected}: {text}"
                ));
            }
            if foreign && reply.text.contains("canary-1") {
                wrong.push(format!("{name}: {method} {route} shows a foreign resource"));
            }
            if status >= 400 {
                let problem = reply.json();
                assert_eq!(problem["request_id"], reply.header("x-request-id"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn an_api_key_reaches_only_submission_in_its_own_environment() {
    let site = site().await;
    site.furnish(1);
    site.furnish(2);
    let own = site.application(site.api_key(11, 1, |_| {}));
    let foreign = site.application(site.api_key(12, 2, |_| {}));
    let staging = site.application(site.api_key(13, 1, |credential| {
        credential.tenant.environment = "staging".parse().unwrap();
    }));
    for (method, route, access) in routes() {
        let sample = sample(&method, &route);
        let reply = own.call(method, &sample.path, sample.body.as_ref()).await;
        match access {
            Access::ApiKey => assert_eq!(reply.status, sample.success, "{route}"),
            Access::Public | Access::Provider => {}
            // Without an Origin a change is refused before anybody looks at the caller.
            _ => assert!(matches!(reply.status.as_u16(), 401 | 403), "{route}"),
        }
    }
    let path = format!("/v1/messages/{}", message_id(1));
    foreign.get(&path).await.problem(404, "not_found");
    staging.get(&path).await.problem(404, "not_found");
}

#[tokio::test]
async fn lists_without_a_filter_show_only_the_callers_own() {
    let site = site().await;
    site.furnish(1);
    site.furnish(2);
    let member = site.user(1, Admin, workspace(1), None).await;
    let narrow = site.user(2, Developer, project(2), None).await;
    let owner = site.user(3, SuperAdmin, Scope::Instance, None).await;
    let seen = async |browser: &support::Browser, path: &str| {
        let items = browser.get(path).await.is(200).json();
        let ids = items["items"].as_array().unwrap().iter();
        let ids = ids.map(|item| item["id"].as_str().unwrap().to_owned());
        ids.collect::<BTreeSet<_>>()
    };
    let ids = |all: &[&dyn ToString]| all.iter().map(|id| id.to_string()).collect::<BTreeSet<_>>();
    let (one, two) = (fixture::tenant(1).project, fixture::tenant(2).project);
    assert_eq!(seen(&member, "/api/v1/projects").await, ids(&[&one]));
    assert_eq!(seen(&narrow, "/api/v1/projects").await, ids(&[&two]));
    assert_eq!(seen(&owner, "/api/v1/projects").await, ids(&[&one, &two]));
    let (one, two) = (message_id(1), message_id(2));
    assert_eq!(seen(&member, "/api/v1/messages").await, ids(&[&one]));
    assert_eq!(seen(&narrow, "/api/v1/messages").await, ids(&[&two]));
    assert_eq!(seen(&owner, "/api/v1/messages").await, ids(&[&one, &two]));
    let (one, two) = (credential_id(1), credential_id(2));
    assert_eq!(seen(&member, "/api/v1/credentials").await, ids(&[&one]));
    assert_eq!(seen(&narrow, "/api/v1/credentials").await, ids(&[&two]));
    let account = fixture::account_id(1);
    assert_eq!(seen(&member, "/api/v1/accounts").await, ids(&[&account]));
    assert_eq!(seen(&narrow, "/api/v1/accounts").await, ids(&[]));
}

#[tokio::test]
async fn an_expired_grant_opens_nothing() {
    let site = site().await;
    site.furnish(1);
    let browser = site.user(1, Admin, workspace(1), Some(60)).await;
    browser.get("/api/v1/messages").await.is(200);
    site.clock.jump(std::time::Duration::from_secs(60));
    let reply = browser.get("/api/v1/messages").await;
    reply.problem(403, "permission_denied");
    let path = format!("/api/v1/messages/{}", message_id(1));
    browser.get(&path).await.problem(403, "permission_denied");
    let session = browser.get("/api/v1/session").await.is(200).json();
    assert_eq!(session["grants"], json!([]));
}

/// Somebody who passed only the first factor, for example with the account at a provider.
#[tokio::test]
async fn a_session_without_its_second_factor_opens_nothing() {
    let site = site().await;
    site.furnish(1);
    site.equip(1).await;
    site.populate(1).await;
    let own = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let mut other = site.browser();
    other.sign_in("user1@example.com").await;
    let body = json!({ "name": "canary-1", "filter": { "q": "canary-1" } });
    own.post("/api/v1/session/filters", &body).await.is(201);
    let started = own.post("/api/v1/session/totp", &Value::Null).await;
    let started = started.is(200).json();
    let code = totp_code(started["secret"].as_str().unwrap(), site.clock.now());
    let body = json!({ "challenge": started["challenge"], "code": code });
    let confirmed = own.post("/api/v1/session/totp/confirm", &body).await;
    confirmed.is(200);

    for (method, route, access) in routes() {
        let sample = sample(&method, &route);
        let expected = match (access, method.as_str(), route.as_str()) {
            (Access::Public | Access::Provider | Access::ApiKey, ..) => continue,
            // Who is there, the way to show the factor, and the way out. The stream shows only what the
            // grants allow, and there are none.
            (_, "GET", "/api/v1/session" | "/api/v1/events") => continue,
            (_, "DELETE", "/api/v1/session") => continue,
            // Refused for the password alone.
            (_, "POST", "/api/v1/session/verify") => 401,
            // No browser left for a provider, which is noticed first.
            (_, "POST", "/api/v1/session/identities/complete") => 401,
            (Access::SignedIn, ..) => sample.success,
            _ => 403,
        };
        let reply = other.call(method.clone(), &sample.path, sample.body.as_ref());
        let reply = reply.await;
        assert_eq!(
            reply.status.as_u16(),
            expected,
            "{method} {route}: {}",
            reply.text
        );
        assert!(!reply.text.contains("canary"), "{method} {route}");
    }
}
