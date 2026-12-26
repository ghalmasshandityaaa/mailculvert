//! Moving the data, backups and master keys, as an administrator does it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::time::Duration;

use mailculvert_domain::permission::{BuiltinRole::SuperAdmin, Scope};
use reqwest::Method;
use serde_json::{Value, json};
use support::{Browser, site};

/// Asks until something is so.
async fn until(browser: &Browser, path: &str, is_so: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..1000 {
        let found = browser.get(path).await.is(200).json();
        if is_so(&found) {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{path} never got there")
}

#[tokio::test]
async fn an_administrator_moves_the_data() {
    let site = site().await;
    let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let target = json!({ "target": { "kind": "sqlite" } });

    let checked = owner.post("/api/v1/storage/check", &target).await.is(200);
    assert_eq!(checked.json()["ok"], true, "{}", checked.text);
    let begun = owner.post("/api/v1/storage/moves", &target).await.is(202);
    let id = begun.json()["id"].as_str().unwrap().to_owned();
    let again = owner.post("/api/v1/storage/moves", &target).await;
    assert_eq!(again.status, 409, "{}", again.text);

    let mover = site.jobs.0.clone();
    let mover = tokio::spawn(async move { mover.run().await });
    let ready = |found: &Value| found["moves"][0]["state"] == "ready";
    let found = until(&owner, "/api/v1/storage", ready).await;
    assert_eq!(found["moves"][0]["id"], id);
    assert!(found["moves"][0]["expected_pause_ms"].is_u64(), "{found}");
    // Nobody can delete what is in use.
    let source = format!("/api/v1/storage/moves/{id}/source");
    let refused = owner.call(Method::DELETE, &source, None).await;
    refused.problem(404, "not_found");

    let switch = format!("/api/v1/storage/moves/{id}/switch");
    owner.call(Method::POST, &switch, None).await.is(202);
    // It ends because this gateway has to start again with the other database.
    let ended = tokio::time::timeout(Duration::from_secs(20), mover).await;
    ended.expect("the switch").unwrap();
    // The old database takes nothing any more.
    let late = owner.call(Method::POST, "/api/v1/keys", None).await;
    assert_eq!(late.status, 503, "{}", late.text);
}

#[tokio::test]
async fn a_password_is_never_shown_again() {
    let site = site().await;
    let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let mut target = json!({ "target": { "kind": "server", "engine": "postgres", "host": "db.example.com",
        "port": 5432, "database": "mail", "username": "mail", "password": "canary-password", "tls": true,
        "allow_internal_destination": false, "certificate_authorities": null } });
    let begun = owner.post("/api/v1/storage/moves", &target).await.is(202);
    let shown = owner.get("/api/v1/storage").await.is(200);
    assert!(shown.text.contains("db.example.com"));
    assert!(!(begun.text + &shown.text).contains("canary-password"));
    // Without TLS it must be an internal database that somebody allowed.
    target["target"]["tls"] = json!(false);
    let refused = owner.post("/api/v1/storage/check", &target).await;
    assert_eq!(
        refused.problem(422, "validation_failed").paths(),
        ["target.tls"]
    );
}

#[tokio::test]
async fn an_administrator_makes_a_backup() {
    let site = site().await;
    let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let keeper = site.jobs.1.clone();
    let _keeper = tokio::spawn(async move { keeper.run().await });
    // The first one is due at once.
    let done = |found: &Value| found["backups"][0]["state"] == "done";
    until(&owner, "/api/v1/backups", done).await;
    let begun = owner.call(Method::POST, "/api/v1/backups", None).await;
    let id = begun.is(202).json()["id"].clone();
    let found = until(&owner, "/api/v1/backups", |found| {
        done(found) && found["backups"][0]["id"] == id
    });
    let found = found.await;
    assert_eq!(found["backups"][0]["cause"], "request");
    assert!(found["backups"][0]["file"].is_string() && found["failed"].is_null());
    assert_eq!(found["overdue"], false);
}

#[tokio::test]
async fn an_administrator_replaces_the_master_key() {
    let site = site().await;
    let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
    // Something that is stored under the first key: the address of the target.
    let target = json!({ "target": { "kind": "sqlite" } });
    owner.post("/api/v1/storage/moves", &target).await.is(202);
    let added = owner.call(Method::POST, "/api/v1/keys", None).await.is(201);
    assert_eq!(added.json()["version"], 2);
    let shown = owner.get("/api/v1/keys").await.is(200).json();
    let states = shown["versions"].as_array().unwrap().iter();
    let states: Vec<_> = states.map(|key| key["state"].as_str().unwrap()).collect();
    assert_eq!(states, ["active", "available"]);
    let activate = "/api/v1/keys/2/activate";
    owner.call(Method::POST, activate, None).await.is(202);
    // The gateway has not wrapped everything again yet.
    let retire = "/api/v1/keys/1/retire";
    let refused = owner.call(Method::POST, retire, None).await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    let refused = owner
        .call(Method::POST, "/api/v1/keys/2/retire", None)
        .await;
    assert_eq!(refused.status, 409, "{}", refused.text);
}
