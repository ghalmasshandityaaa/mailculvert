//! Settings, retention, personal data and the configuration as a file, as an administrator uses them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{path::Path, time::Duration};

use bytes::Bytes;
use mailculvert_app::{
    admin::AdminStore as _,
    ports::{AcceptRequest, Accepted, Clock as _, SealedPayload, SubmissionStore as _},
};
use mailculvert_domain::{
    id::*,
    permission::{
        BuiltinRole::{Admin, Operator, SuperAdmin},
        Scope,
    },
    submission::*,
    time::Timestamp,
};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{Browser, Reply, Site, credential_id, site, workspace};

const DAY: u64 = 86_400;
const PERSON: &str = "Dewi.Canary@person.example";

async fn patch(browser: &Browser, version: i64, changes: Value) -> Reply {
    let body = json!({ "changes": changes, "reason": "test" });
    let request = browser.request(Method::PATCH, "/api/v1/settings");
    let request = request.header("if-match", format!("\"{version}\""));
    browser.send(request.json(&body)).await
}

fn id(n: u8) -> [u8; 10] {
    let mut id = [200; 10];
    id[0] = n;
    id
}

/// Puts message `n` into the store of the site, from tenant 1. `None` when it is refused, because the recipient
/// is suppressed.
async fn accept(site: &Site, n: u8, sender: &str, recipient: &str) -> Option<MessageId> {
    let now = site.clock.now();
    let parts = SubmissionParts {
        version: ContractVersion::V1,
        tenant: fixture::tenant(1),
        origin: Origin::Smtp {
            credential: credential_id(1),
        },
        sender: sender.to_owned().try_into().unwrap(),
        recipients: vec![recipient.parse::<EmailAddress>().unwrap()]
            .try_into()
            .unwrap(),
        class: MessageClass::Transactional,
        mode: DeliveryMode::Durable,
        received_at: now,
        send_at: None,
        expires_at: None,
        idempotency_key: None,
        content: Content::RawMime(RawContent {
            body: BodyRef {
                sha256: [1; 32],
                size: 77,
            },
            authors: "app@example.com".parse::<EmailAddress>().unwrap().into(),
        }),
    };
    let message = MessageId::new(now, id(n));
    let request = AcceptRequest {
        submission_id: SubmissionId::new(now, id(n)),
        message_id: message,
        job_id: JobId::new(now, id(n)),
        recipient_ids: vec![RecipientId::new(now, id(n))],
        request_id: RequestId::new(now, id(n)),
        external_request_id: None,
        external_message_id: None,
        smtp_session_id: None,
        client: None,
        parent_message_id: None,
        submission: parts.try_into().unwrap(),
        payload: SealedPayload {
            id: PayloadId::new(now, id(n)),
            inline: Some(Bytes::from_static(b"sealed")),
            wrapped_key: Bytes::from_static(b"key"),
            key_version: 1,
            ciphertext_sha256: [2; 32],
            plain_size: 77,
        },
        fingerprint: [n; 32],
        idempotency_expires_at: now.plus(Duration::from_secs(DAY)),
        lease: None,
    };
    match site.store.accept(request).await.unwrap() {
        Accepted::Created { .. } => Some(message),
        Accepted::Suppressed => None,
        other => panic!("not accepted: {other:?}"),
    }
}

/// Ends it as a worker would.
async fn end(site: &Site, message: MessageId, at: Timestamp) {
    for sql in [
        "UPDATE messages SET state = 'delivered', finished_at = ? WHERE id = ?",
        "UPDATE recipients SET state = 'delivered', updated_at = ? WHERE message_id = ?",
        "UPDATE jobs SET state = 'done', run_at = ? WHERE message_id = ?",
    ] {
        site.sql(sql, &[at.into(), message.into()]).await;
    }
}

async fn purge(site: &Site) {
    while site
        .store
        .purge_expired(site.clock.now(), 100)
        .await
        .unwrap()
        > 0
    {}
}

#[tokio::test]
async fn one_of_two_administrators_changes_the_settings() {
    let site = site().await;
    let one = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let other = site.user(2, SuperAdmin, Scope::Instance, None).await;
    let shown = one.get("/api/v1/settings").await.is(200).json();
    assert_eq!(shown["version"], 0);
    assert_eq!(shown["settings"]["retention"]["history_days"], 90);
    // What this gateway was started with goes before the stored value, and says so.
    let pinned = json!([{ "path": "delivery.workers", "value": 4, "key": "workers" }]);
    assert_eq!(shown["pinned"], pinned);

    let (a, b) = tokio::join!(
        patch(&one, 0, json!({ "retention": { "body_days": 7 } })),
        patch(&other, 0, json!({ "smtp": { "max_sessions": 100 } })),
    );
    let mut results = [a.status.as_u16(), b.status.as_u16()];
    results.sort_unstable();
    assert_eq!(results, [200, 412], "{} {}", a.text, b.text);

    // All that is wrong is named, and nothing of it counts.
    let wrong = json!({ "retention": { "body_days": 0 }, "smtp": { "data_timeout_seconds": 1 } });
    let refused = patch(&one, 1, wrong).await;
    let mut paths = refused.problem(422, "validation_failed").paths();
    paths.sort();
    assert_eq!(paths, ["retention.body_days", "smtp.data_timeout_seconds"]);
    let shown = one.get("/api/v1/settings").await.is(200).json();
    assert_eq!(shown["version"], 1);
    let versions = one.get("/api/v1/settings/versions").await.is(200).json();
    assert_eq!(versions["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        versions["items"][0]["differences"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let restore = one
        .request(Method::POST, "/api/v1/settings/versions/0/restore")
        .header("if-match", "\"1\"")
        .json(&json!({ "reason": "back" }));
    let back = one.send(restore).await.is(200).json();
    assert_eq!(
        (&back["version"], &back["reason"]),
        (&json!(2), &json!("back"))
    );
    assert_eq!(back["settings"]["retention"]["body_days"], 30);

    // It can delete what nobody brings back.
    site.clock.jump(Duration::from_secs(700));
    let late = patch(&one, 2, json!({ "retention": { "body_days": 7 } })).await;
    assert_eq!(late.status, 403);
    assert_eq!(
        late.json()["code"],
        "verification_required",
        "{}",
        late.text
    );
}

#[tokio::test]
async fn a_shorter_retention_deletes_only_what_the_preview_named() {
    let site = site().await;
    site.equip(1).await;
    for (n, age) in [(1, 60), (2, 40), (3, 5)] {
        let message = accept(&site, n, "app@example.com", "ann@example.net")
            .await
            .unwrap();
        let now = site.clock.now().as_micros();
        let ended = now - age * 86_400_000_000;
        end(&site, message, Timestamp::from_micros(ended)).await;
        site.sql(
            "UPDATE payloads SET created_at = ? WHERE id = ?",
            &[ended.into(), PayloadId::new(site.clock.now(), id(n)).into()],
        )
        .await;
        site.sql("DELETE FROM idempotency_records", &[]).await;
    }
    let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let count = async |sql| site.texts(sql).await.len();
    let messages = "SELECT id AS value FROM messages WHERE size_bytes = 77";
    purge(&site).await;
    assert_eq!(count(messages).await, 3, "at most 90 days old");

    let changes = json!({ "retention": { "history_days": 30, "body_days": 30 } });
    let preview = json!({ "changes": changes });
    let preview = owner.post("/api/v1/settings/preview", &preview).await;
    let preview = preview.is(200).json();
    let expected = json!([{ "kind": "messages_deleted", "count": 2 }]);
    assert_eq!(
        preview["effects"], expected,
        "the bodies went after 30 days"
    );
    assert_eq!(count(messages).await, 3, "a preview deletes nothing");
    patch(&owner, 0, changes).await.is(200);
    purge(&site).await;
    assert_eq!(count(messages).await, 1);

    // The trail loses its beginning too, and still passes.
    let old = mailculvert_app::identity::AuditEntry {
        id: AuditId::new(site.clock.now(), id(1)),
        at: site.clock.now(),
        actor: mailculvert_app::identity::Actor::Console,
        scope: Scope::Instance,
        action: "test",
        resource: String::new(),
        before: None,
        after: None,
        source: None,
        request: None,
    };
    site.clock.jump(Duration::from_secs(731 * DAY));
    let late = mailculvert_app::identity::AuditEntry {
        id: AuditId::new(site.clock.now(), id(2)),
        at: site.clock.now(),
        ..old
    };
    site.store.record(vec![late]).await.unwrap();
    purge(&site).await;
    let mut owner = site.browser();
    owner.sign_in("user1@example.com").await;
    let check = owner.call(Method::POST, "/api/v1/audit/chain", None).await;
    let check = check.is(200).json();
    assert_eq!(
        (&check["intact"], &check["entries"]),
        (&json!(true), &json!(2)),
        "the last one and the sign-in"
    );
    assert!(check["removed_until"].is_string());
}

/// How often one of the texts is in a file of the directory.
fn search(directory: &Path, texts: &[&str]) -> usize {
    let files = std::fs::read_dir(directory).unwrap().map(Result::unwrap);
    let files = files.filter(|file| file.file_name().to_string_lossy().starts_with("site.db"));
    let mut found = 0;
    for file in files {
        let bytes = std::fs::read(file.path()).unwrap();
        for text in texts {
            let parts = bytes.windows(text.len());
            found += parts.filter(|part| *part == text.as_bytes()).count();
        }
    }
    found
}

#[tokio::test]
async fn a_person_is_found_exported_and_erased() {
    let site = site().await;
    site.equip(1).await;
    site.found(fixture::tenant(2)).await;
    let ended = accept(&site, 1, "app@example.com", PERSON).await.unwrap();
    end(&site, ended, site.clock.now()).await;
    let waiting = accept(&site, 2, "app@example.com", PERSON).await.unwrap();
    let admin = site.user(1, Admin, workspace(1), None).await;
    let of = |n: u8| json!({ "workspace_id": fixture::tenant(n).workspace, "address": PERSON });
    let find = "/api/v1/personal-data/find";

    let found = admin.post(find, &of(1)).await.is(200);
    assert!(!found.text.contains("Canary"), "{}", found.text);
    let found = found.json();
    let received = &found["found"][0];
    assert_eq!(
        (&received["kind"], &received["count"]),
        (&json!("messages_received"), &json!(2))
    );
    assert_eq!(found["waiting"], json!({ "messages": 1, "with_others": 0 }));

    // Somebody of another workspace learns nothing, neither here nor about the own one.
    let stranger = site.user(2, Admin, workspace(2), None).await;
    stranger.post(find, &of(1)).await.problem(404, "not_found");
    let nothing = stranger.post(find, &of(2)).await.is(200).json();
    assert_eq!(nothing["found"], json!([]));
    assert_eq!(nothing["waiting"]["messages"], 0);
    let owner = site.user(4, SuperAdmin, Scope::Instance, None).await;
    let operator = site.user(3, Operator, workspace(1), None).await;
    let denied = operator.post(find, &of(1)).await;
    denied.problem(403, "permission_denied");

    let export = admin.post("/api/v1/personal-data/export", &of(1)).await;
    let export = export.is(200);
    assert!(
        export
            .header("content-disposition")
            .contains("personal-data.json")
    );
    let export = export.json();
    assert_eq!(export["address"], PERSON);
    assert_eq!(export["messages"].as_array().unwrap().len(), 2);
    assert_eq!(export["messages"][0]["received"]["state"], "delivered");

    let mut erasure = of(1);
    erasure["cancel_waiting"] = json!(false);
    erasure["do_not_mail"] = json!(true);
    erasure["reason"] = json!("request 17");
    let erased = admin.post("/api/v1/personal-data/erase", &erasure).await;
    let erased = erased.is(200).json();
    assert_eq!(
        (&erased["messages"], &erased["waiting"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(erased["complete"], true);
    let states = "SELECT state AS value FROM messages WHERE size_bytes = 77 ORDER BY id";
    assert_eq!(
        site.texts(states).await,
        ["delivered", "queued"],
        "{waiting} waits"
    );
    // A later message to the person is refused.
    let refused = accept(&site, 3, "app@example.com", PERSON).await;
    assert_eq!(refused, None);
    // Whoever looks at the message learns what became of its content.
    let content = format!("/api/v1/messages/{ended}/content");
    owner.get(&content).await.problem(409, "conflict");

    erasure["cancel_waiting"] = json!(true);
    erasure["do_not_mail"] = json!(false);
    let erased = admin.post("/api/v1/personal-data/erase", &erasure).await;
    let erased = erased.is(200).json();
    assert_eq!(
        (&erased["cancelled"], &erased["waiting"]),
        (&json!(1), &json!(0))
    );
    let found = admin.post(find, &of(1)).await.is(200).json();
    assert_eq!(found["found"], json!([]));
    let lower = PERSON.to_ascii_lowercase();
    assert_eq!(
        search(site.directory_path(), &[PERSON, lower.as_str(), "Canary"]),
        0
    );
    assert!(search(site.directory_path(), &["example.net", "erased.invalid"]) > 0);
    let check = "SELECT action AS value FROM audit_entries WHERE action LIKE 'personal_data.%' ORDER BY seq";
    let actions = site.texts(check).await;
    assert_eq!(
        actions
            .iter()
            .filter(|a| *a == "personal_data.find")
            .count(),
        3
    );
}

#[tokio::test]
async fn an_import_with_one_wrong_entry_changes_nothing() {
    let site = site().await;
    site.equip(1).await;
    let owner = site.user(1, SuperAdmin, Scope::Instance, None).await;
    let file = owner.get("/api/v1/configuration/export").await.is(200);
    let mut file = file.json();
    assert_eq!(file["policies"].as_array().unwrap().len(), 1);
    // As if another installation had one policy and other settings.
    file["settings"]["retention"]["body_days"] = json!(9);
    file["policies"][0]["name"] = json!("Another");
    let good = file.clone();
    let mut second = file["policies"][0].clone();
    second["name"] = json!("Broken");
    second["document"]["pools"][0]["members"] = json!([]);
    file["policies"].as_array_mut().unwrap().push(second);

    let state = async || {
        let mut state = site
            .texts("SELECT name AS value FROM routing_policies")
            .await;
        state.extend(
            site.texts("SELECT reason AS value FROM setting_versions")
                .await,
        );
        state
    };
    let before = state().await;
    let import = "/api/v1/configuration/import";
    let preview = "/api/v1/configuration/import/preview";
    let refused = owner.post(preview, &json!({ "file": file })).await;
    let paths = refused.problem(422, "validation_failed").paths();
    assert!(paths[0].starts_with("policies[1].document"), "{paths:?}");
    let plan = owner.post(preview, &json!({ "file": good })).await;
    let fingerprint = plan.is(200).json()["fingerprint"].clone();
    // The fingerprint belongs to the other file.
    let body = json!({ "file": file, "fingerprint": fingerprint, "reason": "move" });
    assert_eq!(owner.post(import, &body).await.status, 412);
    assert_eq!(state().await, before);

    let body = json!({ "file": good, "fingerprint": fingerprint, "reason": "move" });
    let done = owner.post(import, &body).await.is(200).json();
    let actions: Vec<_> = done["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap(),
                item["action"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        actions,
        [
            ("settings", "change"),
            ("account", "keep"),
            ("policy", "create"),
            ("limit", "keep")
        ]
    );
    assert_eq!(state().await.len(), before.len() + 2);
}
