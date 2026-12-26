//! Inputs, signed webhooks, alert rules, incidents and notices.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::sync::atomic::Ordering;

use mailculvert_domain::{
    permission::{BuiltinRole, Scope},
    submission::TenantScope,
};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{
    Browser, Reply, Site,
    inputs::{MAX_BODY, channel_id, incident_id, source_id},
    message_id, site, workspace,
};

async fn patch(browser: &Browser, path: &str, version: i64, changes: Value) -> Reply {
    let request = browser
        .request(Method::PATCH, path)
        .header("if-match", format!("\"{version}\""))
        .json(&json!({ "changes": changes }));
    browser.send(request).await
}

fn source(tenant: TenantScope, change: impl FnOnce(&mut Value)) -> Value {
    let mut source = json!({
        "kind": "rabbitmq", "name": "Orders",
        "settings": { "host": "mq.example.com", "port": 5671, "tls": "verify", "username": "app",
            "queue": "mail" },
        "secrets": { "password": "secret-of-the-broker" },
        "senders": ["@example.com"], "classes": ["transactional"], "max_size": 1000,
        "max_recipients": 10, "concurrency": 2, "prefetch": 4,
    });
    change(&mut source);
    json!({ "action": "create", "project_id": tenant.project, "environment": "production", "enabled": true,
        "source": source })
}

async fn owner(site: &Site) -> Browser {
    let owner = site.user(1, BuiltinRole::SuperAdmin, Scope::Instance, None);
    owner.await
}

#[tokio::test]
async fn one_request_replaces_the_last_input() {
    let site = site().await;
    site.furnish(1);
    site.found(fixture::tenant(1)).await;
    let owner = owner(&site).await;
    let inputs = owner.get("/api/v1/inputs").await.is(200).json();
    let version = inputs["version"].as_i64().unwrap();
    assert_eq!(
        (&inputs["smtp"], &inputs["rest"]),
        (&json!(true), &json!(true))
    );

    let off =
        json!([{ "action": "smtp", "enabled": false }, { "action": "rest", "enabled": false }]);
    let refused = patch(&owner, "/api/v1/inputs", version, off.clone()).await;
    refused.problem(409, "last_input");
    let same = owner.get("/api/v1/inputs").await.json();
    assert_eq!(same, inputs, "nothing changed");

    let mut changes = off.as_array().unwrap().clone();
    changes.push(source(fixture::tenant(1), |_| {}));
    let changed = patch(&owner, "/api/v1/inputs", version, json!(changes)).await;
    let changed = changed.is(200);
    assert!(!changed.text.contains("secret-of-the-broker"));
    let changed = changed.json();
    assert_eq!(changed["version"], version + 1);
    let [one] = &changed["sources"].as_array().unwrap()[..] else {
        panic!("{changed}");
    };
    assert_eq!(one["status"], "starting");
    assert_eq!(one["secrets_set"], json!(["password"]));
    let stale = patch(
        &owner,
        "/api/v1/inputs",
        version,
        json!([{ "action": "smtp", "enabled": true }]),
    );
    stale.await.is(412);
    // The last one now is the source.
    let id = one["id"].as_str().unwrap();
    let remove = json!([{ "action": "remove", "id": id }]);
    let refused = patch(&owner, "/api/v1/inputs", version + 1, remove).await;
    refused.problem(409, "last_input");
    // A pause for maintenance is no switch: it is still an enabled input.
    let pause = json!([{ "action": "pause", "id": id, "paused": true }]);
    let paused = patch(&owner, "/api/v1/inputs", version + 1, pause).await;
    let paused = paused.is(200).json();
    let one = &paused["sources"][0];
    assert_eq!(
        (&one["status"], &one["enabled"]),
        (&json!("paused"), &json!(true))
    );
}

#[tokio::test]
async fn all_problems_of_a_change_come_at_once() {
    let site = site().await;
    site.furnish(1);
    site.found(fixture::tenant(1)).await;
    let owner = owner(&site).await;
    let tenant = fixture::tenant(1);
    let changes = json!([
        source(tenant, |source| {
            source["name"] = json!("");
            source["settings"]["port"] = json!(0);
        }),
        { "action": "smtp", "enabled": true },
        source(tenant, |source| source["classes"] = json!([])),
    ]);
    let refused = patch(&owner, "/api/v1/inputs", 1, changes).await;
    let paths = refused.problem(422, "validation_failed").paths();
    for path in [
        "changes[0].source.name",
        "changes[0].source.settings.port",
        "changes[2].source.classes",
    ] {
        assert!(paths.iter().any(|found| found == path), "{path}: {paths:?}");
    }
    let malformed = json!([source(tenant, |source| {
        source["max_size"] = json!("canary");
        source["classes"] = json!(["canary"]);
    })]);
    let malformed = patch(&owner, "/api/v1/inputs", 1, malformed).await;
    assert!(!malformed.text.contains("canary"), "{}", malformed.text);
    let malformed = malformed.problem(422, "validation_failed").paths();
    let expected = ["changes[0].source.classes", "changes[0].source.max_size"];
    assert_eq!(malformed, expected);
    patch(&owner, "/api/v1/inputs", 1, json!([])).await.is(422);
    let bare = json!({ "changes": [{ "action": "smtp", "enabled": true }] });
    let bare = owner
        .call(Method::PATCH, "/api/v1/inputs", Some(&bare))
        .await;
    assert_eq!(bare.problem(422, "validation_failed").paths(), ["If-Match"]);
}

#[tokio::test]
async fn a_workspace_cannot_have_more_than_fifty_sources() {
    let site = site().await;
    for n in [1, 2] {
        site.furnish(n);
        site.found(fixture::tenant(n)).await;
    }
    let owner = owner(&site).await;
    let version = owner.get("/api/v1/inputs").await.json()["version"].clone();
    let version = version.as_i64().unwrap();
    let nth = |tenant: u8, n: usize| {
        source(fixture::tenant(tenant), |source| {
            source["settings"]["queue"] = json!(format!("mail-{n}"));
        })
    };
    let fifty: Vec<_> = (0..50).map(|n| nth(1, n)).collect();
    let full = patch(&owner, "/api/v1/inputs", version, json!(fifty)).await;
    full.is(200);
    let changes = json!([nth(2, 50), nth(1, 50)]);
    let refused = patch(&owner, "/api/v1/inputs", version + 1, changes).await;
    let refused = refused.problem(422, "validation_failed").json();
    let errors = refused["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{refused}");
    assert_eq!(errors[0]["path"], "changes[1].source");
    assert_eq!(errors[0]["code"], "too_many_sources");
    let other = patch(&owner, "/api/v1/inputs", version + 1, json!([nth(2, 50)])).await;
    other.is(200);
}

#[tokio::test]
async fn a_disabled_rest_input_says_so_and_the_rest_goes_on() {
    let site = site().await;
    site.furnish(1);
    let app = site.application(site.api_key(1, 1, |_| {}));
    let mail = json!({ "from": { "address": "app@example.com" }, "to": [{ "address": "ann@example.net" }],
        "subject": "Hello", "text": "Hello" });
    app.post("/v1/messages", &mail).await.is(202);
    site.rest.store(false, Ordering::Relaxed);
    let refused = app.post("/v1/messages", &mail).await;
    let refused = refused.problem(403, "input_disabled").json();
    assert_eq!(refused["retryable"], false);
    let batch = json!({ "messages": [mail] });
    let refused = app.post("/v1/messages/batch", &batch).await;
    refused.problem(403, "input_disabled");
    // Only for those who hold a key: the others learn nothing about the gateway.
    let nobody = site.application("wrong".to_owned());
    nobody.post("/v1/messages", &mail).await.is(401);
    app.get(&format!("/v1/messages/{}", message_id(1)))
        .await
        .is(200);
    app.get("/api/v1/setup").await.is(200);
    site.rest.store(true, Ordering::Relaxed);
    app.post("/v1/messages", &mail).await.is(202);
}

#[tokio::test]
async fn a_signed_webhook_is_read_only_as_far_as_allowed() {
    let site = site().await;
    let sender = site.browser();
    let call = async |id: &str, signature: Option<&str>, body: Vec<u8>| {
        let mut request = sender
            .http
            .post(format!("{}/v1/sources/{id}/messages", sender.base));
        if let Some(signature) = signature {
            request = request
                .header("webhook-id", "1")
                .header("webhook-timestamp", "1")
                .header("webhook-signature", signature);
        }
        sender.send(request.body(body)).await
    };
    let id = source_id(1).to_string();
    call(&id, Some("good"), b"{}".to_vec()).await.is(200);
    for (id, signature) in [
        (id.as_str(), None),
        (id.as_str(), Some("wrong")),
        ("no-identifier", Some("good")),
        (source_id(9).to_string().as_str(), Some("good")),
    ] {
        let refused = call(id, signature, b"{}".to_vec()).await;
        refused.problem(401, "authentication_failed");
    }
    let large = call(&id, Some("good"), vec![b'x'; MAX_BODY + 1]).await;
    large.problem(413, "message_too_large");
    let away = call(&id, Some("away"), b"{}".to_vec()).await;
    away.problem(503, "storage_unavailable");
    let refused = call(&id, Some("refused"), b"{}".to_vec()).await;
    refused.problem(422, "sender_not_authorized");

    // The memory of each call is free again, or these would not fit.
    for _ in 0..10 {
        call(&id, Some("good"), vec![b'x'; MAX_BODY]).await.is(200);
    }
}

#[tokio::test]
async fn a_member_of_another_project_sees_neither_sources_nor_incidents() {
    let site = site().await;
    for n in [1, 2] {
        site.furnish(n);
        site.equip(n).await;
        site.connect(n).await;
    }
    // Project 3 lies in workspace 1, and the incident about its account in tenant 1.
    let mut third = fixture::tenant(3);
    third.workspace = fixture::tenant(1).workspace;
    site.admin.add_project(third, "third");
    site.found(third).await;
    let project = |tenant: TenantScope| Scope::Project {
        workspace: tenant.workspace,
        project: tenant.project,
    };
    let own = Scope::Environment(fixture::tenant(1));
    site.incident(4, own, "canary-1").await;
    let paths = [
        "/api/v1/inputs".to_owned(),
        "/api/v1/quarantine".to_owned(),
        "/api/v1/incidents".to_owned(),
        "/api/v1/notices".to_owned(),
    ];
    let neighbour = site.user(1, BuiltinRole::Operator, project(third), None);
    let neighbour = neighbour.await;
    for path in &paths {
        let seen = neighbour.get(path).await.is(200);
        assert!(!seen.text.contains("canary"), "{path}: {}", seen.text);
    }
    for path in [
        format!("/api/v1/incidents/{}", incident_id(4)),
        format!("/api/v1/incidents/{}", incident_id(1)),
    ] {
        neighbour.get(&path).await.problem(404, "not_found");
    }
    let acknowledge = format!("/api/v1/incidents/{}/acknowledge", incident_id(4));
    let refused = neighbour.post(&acknowledge, &json!({})).await;
    refused.problem(404, "not_found");

    let member = site.user(2, BuiltinRole::Operator, workspace(1), None);
    let member = member.await;
    for path in &paths {
        let seen = member.get(path).await.is(200).text;
        assert!(seen.contains("canary-1"), "{path}: {seen}");
        assert!(!seen.contains("canary-2"), "{path}: {seen}");
        // Where it was at the source can hold anything, such as a file name.
        assert!(!seen.contains("canary-position"), "{path}: {seen}");
    }
    let refused = member.get("/api/v1/quarantine").await.json();
    assert_eq!(refused["items"][0]["reason"], "The subject is not valid.");
}

#[tokio::test]
async fn an_incident_is_acknowledged_once_and_then_closed() {
    let site = site().await;
    site.furnish(1);
    site.equip(1).await;
    site.connect(1).await;
    let operator = site.user(1, BuiltinRole::Operator, workspace(1), None);
    let operator = operator.await;
    let path = format!("/api/v1/incidents/{}", incident_id(1));
    let act = async |step: &str, reason: &str| {
        let body = json!({ "reason": reason });
        operator.post(&format!("{path}/{step}"), &body).await
    };
    act("acknowledge", "ann@example.net asked").await.is(422);
    act("acknowledge", "looking").await.is(204);
    act("acknowledge", "again").await.problem(409, "conflict");
    act("close", "replaced the account").await.is(204);
    act("close", "again").await.problem(409, "conflict");
    let report = operator.get(&path).await.is(200).json();
    assert_eq!(report["incident"]["state"], "resolved");
    let steps: Vec<_> = report["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| (step["kind"].as_str().unwrap(), step["reason"].clone()))
        .collect();
    let expected = [
        ("opened", Value::Null),
        ("acknowledged", json!("looking")),
        ("closed", json!("replaced the account")),
    ];
    assert_eq!(steps, expected);
    let count = async |filter: &str| {
        let found = operator.get(&format!("/api/v1/incidents?{filter}")).await;
        found.is(200).json()["items"].as_array().unwrap().len()
    };
    assert_eq!(count("state=open").await, 0);
    assert_eq!(count("severity=warning").await, 1);
    assert_eq!(count("severity=critical").await, 0);
}

#[tokio::test]
async fn a_delivery_rule_needs_more_than_the_gateway_itself() {
    let site = site().await;
    site.furnish(1);
    site.equip(1).await;
    site.connect(1).await;
    let admin = site.user(1, BuiltinRole::Admin, workspace(1), None).await;
    let rule = |notify: Value| {
        json!([{ "action": "put_rule", "workspace_id": fixture::tenant(1).workspace, "name": "Down",
            "enabled": true, "severity": "critical", "condition": { "kind": "account_unhealthy" },
            "hold_seconds": 0, "clear_seconds": 60, "notify": notify }])
    };
    let contact =
        json!({ "kind": "contact", "channel": channel_id(1), "address": "ops@example.net" });
    let refused = patch(&admin, "/api/v1/alerts", 1, rule(json!([contact]))).await;
    let refused = refused.problem(422, "validation_failed").json();
    assert_eq!(refused["errors"][0]["code"], "only_through_gateway");

    let warned = rule(json!([contact, { "kind": "in_app" }]));
    let saved = patch(&admin, "/api/v1/alerts", 1, warned).await.is(200);
    let saved = saved.json();
    let [rule] = &saved["rules"].as_array().unwrap()[..] else {
        panic!("only those of the own workspace: {saved}");
    };
    assert_eq!(saved["version"], 2);
    let concern = json!([{ "kind": "only_through_gateway", "rule_id": rule["id"] }]);
    assert_eq!(saved["concerns"], concern);

    let remove = json!([{ "action": "remove_channel", "id": channel_id(1) }]);
    let used = patch(&admin, "/api/v1/alerts", 2, remove).await;
    let used = used.problem(409, "channel_in_use").json();
    assert!(used["detail"].as_str().unwrap().contains("Down"), "{used}");

    // Every malformed value is named, and none is repeated.
    let place = fixture::tenant(1).workspace;
    let malformed = json!([
        { "action": "put_window", "workspace_id": place, "name": "Upgrade", "zone": "Mars/canary",
            "schedule": { "repeats": "once", "from": "canary", "to": "2026-03-01T23:00:00" } },
        { "action": "put_rule", "workspace_id": place, "name": "Down", "enabled": true, "severity": "canary",
            "condition": { "kind": "queue_depth" }, "hold_seconds": "canary", "clear_seconds": 60,
            "notify": [{ "kind": "in_app" }, { "kind": "contact", "channel": channel_id(1), "address": "canary" }] },
    ]);
    let malformed = patch(&admin, "/api/v1/alerts", 2, malformed).await;
    assert!(!malformed.text.contains("canary"), "{}", malformed.text);
    let malformed = malformed.problem(422, "validation_failed").paths();
    let expected = [
        "changes[0].zone",
        "changes[0].schedule",
        "changes[1].severity",
        "changes[1].condition",
        "changes[1].hold_seconds",
        "changes[1].notify[1].address",
    ];
    assert_eq!(malformed, expected);

    // The path names the field that is wrong.
    let mut wrong = json!([{ "action": "remove_rule", "id": rule["id"] }]);
    let bad = json!({ "action": "put_rule", "workspace_id": fixture::tenant(1).workspace, "name": "Down",
        "enabled": true, "severity": "critical", "condition": { "kind": "queue_depth", "messages": 0 },
        "hold_seconds": 0, "clear_seconds": 60, "notify": [{ "kind": "in_app" }] });
    wrong.as_array_mut().unwrap().push(bad);
    let wrong = patch(&admin, "/api/v1/alerts", 2, wrong).await;
    let wrong = wrong.problem(422, "validation_failed").paths();
    assert_eq!(wrong, ["changes[1].condition"]);

    let test = format!("/api/v1/alert-channels/{}/test", channel_id(1));
    admin.post(&test, &json!({})).await.is(422);
    let sent = admin
        .post(&test, &json!({ "address": "ops@example.net" }))
        .await;
    let sent = sent.is(200).json();
    assert_eq!(sent, json!({ "arrived": true, "trouble": null }));
}
