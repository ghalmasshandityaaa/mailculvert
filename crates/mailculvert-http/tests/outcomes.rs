//! What an application hears of its mail, from the settings to the call.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{sync::Arc, time::Duration};

use mailculvert_app::outcomes::OutcomeStore as _;
use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{Browser, Reply, Site, message_id, replay_id, site, target_id, workspace};

const PATH: &str = "/api/v1/outcome-targets";

async fn equipped() -> (Site, Browser) {
    let site = site().await;
    site.furnish(1);
    site.equip(1).await;
    let admin = site.user(1, BuiltinRole::Admin, workspace(1), None).await;
    (site, admin)
}

fn webhook(url: &str) -> Value {
    json!({ "project_id": fixture::tenant(1).project, "environment": "production",
        "destination": { "kind": "webhook", "url": url },
        "events": ["failed", "bounced"], "enabled": true })
}

/// The same without the place, for a change.
fn settings(mut body: Value) -> Value {
    body.as_object_mut().unwrap().remove("project_id");
    body.as_object_mut().unwrap().remove("environment");
    body
}

async fn change(browser: &Browser, path: &str, version: u32, body: &Value) -> Reply {
    let request = browser.request(Method::PUT, path).json(body);
    let request = request.header("if-match", format!("\"{version}\""));
    browser.send(request).await
}

/// Lets the gateway deliver until `is_done`.
async fn deliver(site: &Site, is_done: impl Fn() -> bool) {
    let running = tokio::spawn(Arc::clone(&site.outcomes).run());
    let done = async {
        // A call that is not confirmed yet would come again.
        let is_confirmed = async || {
            let targets = site.store.targets(&[Scope::Instance], None, 10).await;
            targets.unwrap().iter().all(|one| one.health.waiting == 0)
        };
        while !is_done() || !is_confirmed().await {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(20), done).await;
    running.abort();
    done.expect("nothing was delivered");
}

async fn cancel(admin: &Browser, message: impl ToString) {
    let path = format!("/api/v1/messages/{}/cancel", message.to_string());
    admin.post(&path, &json!({})).await.is(200);
}

#[tokio::test]
async fn a_webhook_hears_of_a_failure_and_shows_an_address_only_to_the_entitled() {
    let (site, admin) = equipped().await;
    let created = admin
        .post(PATH, &webhook("https://app.example.com/a"))
        .await;
    let created = created.is(201).json();
    assert!(created["secret"].as_str().unwrap().starts_with("whsec_"));
    let list = admin.get(PATH).await.is(200);
    assert!(!list.text.contains("whsec_"), "{}", list.text);
    let again = admin
        .post(PATH, &webhook("https://app.example.com/b"))
        .await;
    again.problem(409, "conflict");

    cancel(&admin, message_id(1)).await;
    let calls = || site.told.calls.lock().unwrap().clone();
    deliver(&site, || calls().len() == 1).await;
    let call = &calls()[0];
    assert_eq!(
        (&call["version"], &call["type"]),
        (&json!(1), &json!("outcomes"))
    );
    assert_eq!(call["project_id"], json!(fixture::tenant(1).project));
    let event = &call["events"][0];
    assert_eq!(event["event"], "failed");
    assert_eq!(event["state"], "cancelled");
    assert_eq!(event["message_id"], json!(message_id(1)));
    assert_eq!(event["recipient"], "a***@example.net");

    let id = created["target"]["id"].as_str().unwrap();
    let path = format!("{PATH}/{id}");
    let mut open = settings(webhook("https://app.example.com/a"));
    open["shows_addresses"] = json!(true);
    let refused = change(&admin, &path, 1, &open).await;
    refused.problem(403, "permission_denied");
    let owner = site
        .user(2, BuiltinRole::SuperAdmin, Scope::Instance, None)
        .await;
    let changed = change(&owner, &path, 1, &open).await.is(200).json();
    assert_eq!(changed["secret"], Value::Null, "the one so far stays");
    cancel(&admin, replay_id(1)).await;
    deliver(&site, || calls().len() == 2).await;
    let event = &calls()[1]["events"][0];
    assert_eq!(event["recipient"], "ann@example.net");
    assert_eq!(event["replay_of"], json!(message_id(1)));
    let waiting = async || admin.get(&format!("{PATH}?limit=10")).await.is(200).json();
    let list = waiting().await;
    let target = list["items"].as_array().unwrap();
    let target = target.iter().find(|one| one["id"] == id).unwrap();
    assert_eq!(
        (&target["failures"], &target["lost"]),
        (&json!(0), &json!(0))
    );
}

#[tokio::test]
async fn settings_name_every_wrong_field_and_internal_places_need_the_owner() {
    let (_site, admin) = equipped().await;
    let mut wrong = webhook("http://app.example.com/a");
    wrong["destination"]["secret"] = json!("whsec_c2hvcnQ=");
    wrong["events"] = json!([]);
    let reply = admin.post(PATH, &wrong).await;
    let reply = reply.problem(422, "validation_failed");
    let expected = ["destination.url", "destination.secret", "events"];
    assert_eq!(reply.paths(), expected);
    assert!(!reply.text.contains("c2hvcnQ"));
    let mut internal = webhook("http://10.0.0.1/a");
    internal["destination"]["allow_internal_destination"] = json!(true);
    let refused = admin.post(PATH, &internal).await;
    refused.problem(403, "permission_denied");
    let mut mail = webhook("");
    mail["destination"] = json!({ "kind": "mail", "from": "app@example.com", "to": "nobody" });
    mail["events"] = json!(["delivered"]);
    let reply = admin.post(PATH, &mail).await;
    let reply = reply.problem(422, "validation_failed");
    assert_eq!(reply.paths(), ["destination.to", "events"]);
}

#[tokio::test]
async fn a_test_says_what_the_application_answered() {
    let (site, admin) = equipped().await;
    let refusing = webhook("https://app.example.com/refused");
    let created = admin.post(PATH, &refusing).await.is(201).json();
    let id = created["target"]["id"].as_str().unwrap();
    let path = format!("{PATH}/{id}/test");
    let tested = admin.post(&path, &json!({})).await.is(200).json();
    let problem = "The application answered 500.";
    assert_eq!(tested, json!({ "ok": false, "problem": problem }));
    let call = site.told.calls.lock().unwrap().pop().unwrap();
    assert_eq!(
        (&call["type"], &call["events"]),
        (&json!("test"), &json!([]))
    );
}

#[tokio::test]
async fn an_address_gets_a_report_only_after_it_was_confirmed() {
    let (site, admin) = equipped().await;
    let path = format!("{PATH}/{}", target_id(1));
    let mails = || site.told.mail.lock().unwrap().clone();
    cancel(&admin, message_id(1)).await;
    admin
        .post(&format!("{path}/code"), &json!({}))
        .await
        .is(202);
    let text = mails().pop().unwrap();
    let (_, code) = text.split_once("Code: ").unwrap();
    let code = &code[..8];
    let confirm = format!("{path}/confirm");
    let wrong = admin.post(&confirm, &json!({ "code": "x" })).await;
    let wrong = wrong.problem(422, "validation_failed");
    assert_eq!(wrong.paths(), ["code"]);
    let target = admin.post(&confirm, &json!({ "code": code })).await;
    let target = target.is(200).json();
    assert!(target["destination"]["verified_at"].is_string());

    cancel(&admin, replay_id(1)).await;
    // Reports are gathered for a minute.
    site.clock.jump(Duration::from_secs(61));
    deliver(&site, || mails().len() == 2).await;
    let report = mails().pop().unwrap();
    let id = replay_id(1).to_string();
    for part in ["a***@example.net", "cancelled", &id] {
        assert!(report.contains(part), "{part}: {report}");
    }
    assert!(
        !report.contains(&message_id(1).to_string()),
        "that was before"
    );
    assert!(!report.contains("ann@example.net"));
}
