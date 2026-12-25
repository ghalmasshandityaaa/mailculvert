//! Every route against every kind of caller, compared with the table in architecture section 9.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::collections::BTreeSet;

use mailculvert_domain::permission::{BuiltinRole, Permission, Scope};
use mailculvert_http::{Access, table};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{
    PASSWORD, credential_id, limit_id, message_id, policy_document, policy_id, project, replay_id,
    site, suppression_id, workspace,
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
        P::ProviderManage | P::RouteManage | P::QuotaManage => MANAGERS,
        P::MessageReplay | P::MessageResolveUnknown | P::QueueControl => OPERATORS,
        P::CredentialManage | P::MessageTest | P::MessageSubmit => BUILDERS,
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
        ("GET", "/api/v1/credentials" | "/api/v1/messages") => {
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
        _ if operator_route(method, route).is_some() => operator_route(method, route).unwrap(),
        ("GET", "/v1/messages/{id}") => resource(format!("/v1/messages/{message}"), None, 200),
        other => panic!("{other:?} has no sample: add one, so that its access is tested"),
    }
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
            | "policies" | "limits" | "suppressions",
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
}

fn expected(who: Who, method: &Method, route: &str, access: Access, sample: &Sample) -> u16 {
    let permission = match (access, who) {
        (Access::Public, _) => return sample.success,
        (Access::ApiKey, _) | (_, Who::Anonymous) => return 401,
        (Access::SignedIn, _) => return sample.success,
        (Access::Needs(permission), _) => permission,
    };
    let (role, inside) = match who {
        Who::Member(role) => (role, true),
        Who::OtherWorkspace => (Admin, false),
        Who::OtherProject => (Developer, false),
        Who::Anonymous => unreachable!(),
    };
    // In a workspace that the caller partly belongs to, a list shows that part.
    let partly =
        matches!(who, Who::OtherProject) && (method, route) == (&Method::GET, "/api/v1/accounts");
    if !allowed(permission).contains(&role) {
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
    callers.extend([Who::Anonymous, Who::OtherWorkspace, Who::OtherProject]);
    let mut wrong = Vec::new();
    for who in callers {
        let site = site().await;
        site.furnish(1);
        site.furnish(2);
        site.equip(1).await;
        site.equip(2).await;
        // Project 3 is a second one in workspace 1.
        let mut third = fixture::tenant(3);
        third.workspace = fixture::tenant(1).workspace;
        site.admin.add_project(third, "third");
        site.found(third).await;
        // Somebody must exist, or setup would be open.
        site.user(99, Viewer, workspace(2), None).await;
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
            Access::Public => {}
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
