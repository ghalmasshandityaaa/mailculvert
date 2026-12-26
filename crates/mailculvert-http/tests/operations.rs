//! What operators do over HTTP, on a real store.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use mailculvert_domain::{
    id::MessageId,
    permission::{BuiltinRole, Scope},
};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{
    Browser, Reply, Site, limit_id, message_id, policy_document, policy_id, project, site,
    suppression_id, workspace,
};

/// A site with tenant 1 and an administrator of its workspace.
async fn managed() -> (Site, Browser) {
    let site = site().await;
    site.furnish(1);
    site.equip(1).await;
    let admin = site.user(1, BuiltinRole::Admin, workspace(1), None).await;
    (site, admin)
}

async fn change(
    browser: &Browser,
    method: Method,
    path: &str,
    version: u32,
    body: &Value,
) -> Reply {
    let request = browser.request(method, path).json(body);
    let request = request.header("if-match", format!("\"{version}\""));
    browser.send(request).await
}

fn fields(problem: &Reply) -> Vec<(String, String)> {
    let problem = problem.json();
    let errors = problem["errors"].as_array().unwrap().iter();
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    errors
        .map(|error| (text(&error["path"]), text(&error["code"])))
        .collect()
}

#[tokio::test]
async fn an_order_says_what_it_did_and_a_second_cancel_is_a_conflict() {
    let (_site, admin) = managed().await;
    let path = |order: &str| format!("/api/v1/messages/{}/{order}", message_id(1));
    let paused = admin.post(&path("pause"), &json!({})).await.is(200).json();
    let expected = json!({ "state": "paused", "in_effect": true, "may_have_been_sent": false });
    assert_eq!(paused, expected);
    let queue = "/api/v1/queue/jobs?state=paused";
    let jobs = admin.get(queue).await.is(200).json();
    assert_eq!(jobs["items"][0]["message_id"], json!(message_id(1)));
    let cancelled = admin.post(&path("cancel"), &json!({})).await.is(200).json();
    assert_eq!(cancelled["state"], "cancelled");
    let again = admin.post(&path("resume"), &json!({})).await;
    again.problem(409, "conflict");
}

#[tokio::test]
async fn a_paused_environment_is_shown_with_its_reason() {
    let (_site, admin) = managed().await;
    let place = json!({ "project_id": fixture::tenant(1).project, "environment": "production" });
    let mut pause = place.clone();
    pause["reason"] = json!("Provider incident");
    let paused = admin.post("/api/v1/queue/pause", &pause).await.is(200);
    assert_eq!(paused.json(), json!({ "in_progress": 0 }));
    let pauses = admin.get("/api/v1/queue/pauses").await.is(200).json();
    assert_eq!(pauses["items"][0]["reason"], "Provider incident");
    let depths = admin.get("/api/v1/queue").await.is(200).json();
    assert_eq!(depths["items"][0]["paused"], true);
    admin.post("/api/v1/queue/resume", &place).await.is(204);
    let pauses = admin.get("/api/v1/queue/pauses").await.is(200).json();
    assert_eq!(pauses["items"], json!([]));
    // A class of the whole instance also holds mail of others.
    let class = json!({ "class": "marketing", "reason": "x" });
    let refused = admin.post("/api/v1/queue/pause", &class).await;
    refused.problem(403, "permission_denied");
}

#[tokio::test]
async fn sending_again_needs_the_acknowledgement_in_the_request() {
    let (_site, admin) = managed().await;
    let path = format!("/api/v1/messages/{}/resolve", message_id(1));
    let mut body = json!({ "resolution": "resend", "reason": "They have nothing" });
    let refused = admin
        .post(&path, &body)
        .await
        .problem(422, "validation_failed");
    let expected = (
        "acknowledge_duplicate_risk".to_owned(),
        "required".to_owned(),
    );
    assert_eq!(fields(&refused), [expected]);
    body["acknowledge_duplicate_risk"] = json!(true);
    // The outcome of this message is not unknown.
    admin.post(&path, &body).await.problem(409, "conflict");
}

#[tokio::test]
async fn a_replay_answers_for_each_message() {
    let (_site, admin) = managed().await;
    let missing = message_id(77);
    let body = json!({ "message_ids": [message_id(1), missing], "reason": "Try again" });
    let replays = admin.post("/api/v1/replays", &body).await.is(200).json();
    let refusals: Vec<_> = replays["items"].as_array().unwrap().iter().collect();
    assert_eq!(refusals[0]["refusal"], "not_finished");
    assert_eq!(refusals[1]["refusal"], "not_found");
    let both = json!({ "message_ids": [missing], "filter": {}, "reason": "x" });
    let refused = admin.post("/api/v1/replays", &both).await;
    refused.problem(422, "validation_failed");
}

#[tokio::test]
async fn of_two_operators_who_save_one_version_one_gets_412() {
    let (_site, admin) = managed().await;
    let path = format!("/api/v1/policies/{}", policy_id(1));
    let body = json!({ "document": policy_document(1) });
    let blind = admin.call(Method::PUT, &path, Some(&body)).await;
    let blind = blind.problem(422, "validation_failed");
    assert_eq!(fields(&blind)[0].0, "If-Match");
    let (first, second) = tokio::join!(
        change(&admin, Method::PUT, &path, 1, &body),
        change(&admin, Method::PUT, &path, 1, &body),
    );
    let mut statuses = [first.status.as_u16(), second.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 412]);
    let policy = admin.get(&path).await.is(200).json();
    let versions = (&policy["version"], &policy["active_version"]);
    assert_eq!(versions, (&json!(2), &json!(2)));
}

#[tokio::test]
async fn a_policy_is_refused_with_every_problem_and_its_place() {
    let (_site, admin) = managed().await;
    let mut document = json!(policy_document(1));
    let member = fixture::account_id(9);
    document["pools"][0]["members"] = json!([{ "target": member }]);
    document["rules"] = json!([{ "name": "Empty", "when": { "all": [] }, "action": "deny" }]);
    let path = format!("/api/v1/policies/{}", policy_id(1));
    let body = json!({ "document": document });
    let refused = change(&admin, Method::PUT, &path, 1, &body).await;
    let refused = fields(&refused.problem(422, "validation_failed"));
    assert!(refused.len() >= 2, "{refused:?}");
    let paths: Vec<_> = refused.iter().map(|(path, _)| path.as_str()).collect();
    assert!(paths.iter().any(|path| path.contains("rules")), "{paths:?}");
    assert!(paths.iter().any(|path| path.contains("pools")), "{paths:?}");
}

#[tokio::test]
async fn a_draft_is_simulated_without_an_identity_of_its_own() {
    let (site, admin) = managed().await;
    let body = json!({ "project_id": fixture::tenant(1).project, "environment": "production",
        "draft": policy_document(1),
        "message": { "sender": "app@example.com", "recipients": ["ann@example.net"],
            "class": "transactional", "size_bytes": 1000 } });
    let result = admin
        .post("/api/v1/routing/simulate", &body)
        .await
        .is(200)
        .json();
    let route = &result["routes"][0];
    assert_eq!(route["policy_id"], Value::Null);
    assert_eq!(route["route"], "send");
    assert_eq!(
        route["selected"]["account_id"],
        json!(fixture::account_id(1))
    );
    assert!(site.providers.delivered().is_empty());

    // The account speaks SMTP, which takes any file but not every size.
    let mut with_files = body.clone();
    with_files["message"]["hidden"] = json!(["bob@example.net"]);
    with_files["message"]["attachments"] = json!(["bill.pdf"]);
    let path = "/api/v1/routing/simulate";
    let result = admin.post(path, &with_files).await.is(200).json();
    assert_eq!(result["routes"][0]["route"], "send");
    with_files["message"]["attachments"] = json!(["../bill.pdf"]);
    let refused = admin.post(path, &with_files).await;
    let refused = fields(&refused.problem(422, "validation_failed"));
    assert_eq!(refused[0].0, "attachments[0]");
}

#[tokio::test]
async fn a_shared_limit_shows_a_tenant_only_what_is_left() {
    let (site, admin) = managed().await;
    let owner = json!({ "kind": "workspace", "id": fixture::tenant(1).workspace });
    let body = json!({ "owner": owner, "purpose": "cap", "unit": "messages", "cap": 100,
        "period": { "kind": "hour" } });
    let created = admin.post("/api/v1/limits", &body).await.is(201).json();
    let path = format!("/api/v1/limits/{}", created["id"].as_str().unwrap());
    let used = json!({ "delta": 30, "reason": "Sent elsewhere" });
    let adjustments = format!("{path}/adjustments");
    let limit = admin.post(&adjustments, &used).await.is(200).json();
    assert_eq!(
        (&limit["consumed"], &limit["is_shared"]),
        (&json!(30), &json!(false))
    );
    let viewer = site.user(2, BuiltinRole::Viewer, project(1), None).await;
    let limit = viewer.get(&path).await.is(200).json();
    assert_eq!(
        (&limit["remaining"], &limit["is_shared"]),
        (&json!(70), &json!(true))
    );
    assert_eq!(
        (&limit["consumed"], &limit["reserved"]),
        (&Value::Null, &Value::Null)
    );
    viewer.get(&adjustments).await.problem(404, "not_found");
}

#[tokio::test]
async fn a_cap_below_the_use_leaves_nothing_and_a_stale_change_is_refused() {
    let (_site, admin) = managed().await;
    let path = format!("/api/v1/limits/{}", limit_id(1));
    let used = json!({ "delta": 8, "reason": "Sent elsewhere" });
    let adjusted = admin.post(&format!("{path}/adjustments"), &used).await;
    adjusted.is(200);
    let body = json!({ "cap": 5, "period": { "kind": "hour" } });
    let lowered = change(&admin, Method::PUT, &path, 1, &body)
        .await
        .is(200)
        .json();
    assert_eq!(
        (&lowered["consumed"], &lowered["remaining"]),
        (&json!(8), &json!(0))
    );
    let stale = change(&admin, Method::PUT, &path, 1, &body).await;
    stale.problem(412, "conflict");
}

#[tokio::test]
async fn a_wrong_budget_names_the_fields_of_the_request() {
    let (site, admin) = managed().await;
    let owner = json!({ "kind": "project", "id": fixture::tenant(1).project });
    let good = json!({ "owner": owner, "amount": { "micros": 5, "currency": "USD" }, "zone": "UTC",
        "stops": [] });
    for (pointer, value, paths) in [
        ("/zone", json!("Mars/Olympus"), vec!["zone"]),
        ("/amount/currency", json!("usd"), vec!["amount.currency"]),
        ("/amount/micros", json!("5"), vec!["amount.micros"]),
        ("/amount/micros", json!(0), vec!["amount.micros"]),
        (
            "/amount",
            json!({ "micros": -1, "currency": 1 }),
            vec!["amount.micros", "amount.currency"],
        ),
        (
            "/spent_before_micros",
            json!(6),
            vec!["spent_before_micros"],
        ),
    ] {
        let mut body = good.clone();
        body["spent_before_micros"] = Value::Null;
        *body.pointer_mut(pointer).unwrap() = value;
        let refused = admin.post("/api/v1/budgets", &body).await;
        assert_eq!(refused.problem(422, "validation_failed").paths(), paths);
    }
    admin.post("/api/v1/budgets", &good).await.is(201);
    let path = format!("/api/v1/budgets/{}", support::budget_id(1));
    let body = json!({ "amount_micros": 0, "stops": [] });
    let refused = change(&admin, Method::PUT, &path, 1, &body).await;
    let refused = refused.problem(422, "validation_failed");
    assert_eq!(refused.paths(), ["amount_micros"]);
    drop(site);
}

#[tokio::test]
async fn an_export_has_the_filters_of_the_list_and_no_address() {
    let (site, admin) = managed().await;
    let path = "/api/v1/messages/export";
    {
        let mut rows = site.admin.rows();
        let summary = &mut rows.messages.get_mut(&message_id(1)).unwrap().summary;
        summary.sender = "=cmd@example.com".to_owned().try_into().unwrap();
        // Text of the store, which could come from anywhere one day.
        summary.ingress = "=1+1".to_owned();
    }
    let file = admin.get(path).await.is(200);
    assert_eq!(file.header("content-type"), "text/csv; charset=utf-8");
    assert_eq!(
        file.header("content-disposition"),
        "attachment; filename=\"messages.csv\""
    );
    let lines: Vec<&str> = file.text.split("\r\n").collect();
    assert_eq!(lines.len(), 3, "{}", file.text);
    assert!(lines[0].starts_with("id,submission_id,") && lines[2].is_empty());
    assert_eq!(
        lines[0].split(',').count(),
        lines[1].split(',').count(),
        "{}",
        file.text
    );
    assert!(lines[1].starts_with(&message_id(1).to_string()));
    assert!(lines[1].contains(",'=1+1,'=***@example.com,c***@example.net,1,1234,"));

    let list = admin.get("/api/v1/messages").await.is(200).json();
    let same = admin.get(&format!("{path}?format=json")).await.is(200);
    assert_eq!(same.json(), list["items"]);
    let none = format!("{path}?format=json&state=bounced");
    assert_eq!(admin.get(&none).await.is(200).json(), json!([]));
    for (query, field) in [
        ("format=xml", "format"),
        ("reveal=true", "reveal"),
        ("limit=5", "limit"),
        ("cursor=x", "cursor"),
        ("domain=no domain", "domain"),
    ] {
        let refused = admin.get(&format!("{path}?{query}")).await;
        let refused = refused.problem(422, "validation_failed");
        assert_eq!(refused.paths(), [field]);
    }
    let exports = || {
        let actions = site.admin.actions();
        actions.iter().filter(|a| **a == "message.export").count()
    };
    assert_eq!(exports(), 3, "only what was given out");

    // One more than fits.
    {
        let mut rows = site.admin.rows();
        let message = rows.messages[&message_id(1)].clone();
        for n in 0..10_000_u32 {
            let mut random = [7; 10];
            random[..4].copy_from_slice(&n.to_be_bytes());
            let mut message = message.clone();
            message.summary.id = MessageId::new(fixture::START, random);
            rows.messages.insert(message.summary.id, message);
        }
    }
    let refused = admin.get(path).await.problem(422, "validation_failed");
    assert_eq!(refused.paths(), ["filter"]);
    site.admin.rows().messages.remove(&message_id(1));
    let file = admin.get(path).await.is(200);
    assert_eq!(file.text.lines().count(), 10_001);
}

#[tokio::test]
async fn suppressed_addresses_are_masked_unless_an_entitled_caller_asks() {
    let (site, admin) = managed().await;
    let owner = site
        .user(2, BuiltinRole::SuperAdmin, Scope::Instance, None)
        .await;
    let path = "/api/v1/suppressions";
    let reveals = || {
        let actions = site.admin.actions();
        actions
            .iter()
            .filter(|a| **a == "suppression.reveal")
            .count()
    };
    let masked = admin
        .get(&format!("{path}?reveal=true"))
        .await
        .is(200)
        .json();
    assert_eq!(masked["items"][0]["address"], "c***@example.net");
    assert_eq!(reveals(), 0);
    let full = owner
        .get(&format!("{path}?reveal=true"))
        .await
        .is(200)
        .json();
    assert_eq!(full["items"][0]["address"], "canary-1@example.net");
    assert_eq!(reveals(), 1);

    let add = json!({ "workspace_id": fixture::tenant(1).workspace,
        "project_id": fixture::tenant(1).project, "address": "canary-1@example.net", "reason": "Again" });
    admin.post(path, &add).await.problem(409, "conflict");
    let import = json!({ "workspace_id": fixture::tenant(1).workspace,
        "addresses": ["new@example.net", "no address", "new@example.net"], "reason": "Moved" });
    let imported = admin
        .post(&format!("{path}/import"), &import)
        .await
        .is(200)
        .json();
    assert_eq!(
        imported,
        json!({ "added": 1, "already_present": 1, "invalid": [1] })
    );
    let one = format!("{path}/{}", suppression_id(1));
    admin.delete(&one).await.problem(422, "validation_failed");
    admin.delete(&format!("{one}?reason=Mistake")).await.is(204);
    admin
        .delete(&format!("{one}?reason=Mistake"))
        .await
        .problem(404, "not_found");
}
