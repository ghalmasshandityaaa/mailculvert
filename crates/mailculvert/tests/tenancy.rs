//! Several workspaces on one gateway: shared accounts and their senders, quota groups, edited accounts and
//! archived projects. The real program with a real Mailpit. Needs Docker.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in their helpers"
)]

mod support;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use aws_lc_rs::hmac;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use support::{
    Api, Gateway, Installation, Login, Mailpit, PASSWORD, RECIPIENT, SENDER, Smtp, base64,
    eventually, message, set_up, within,
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    time::sleep,
};

/// Passes connections on to Mailpit, or closes them while it is shut.
struct Gate {
    address: SocketAddr,
    is_shut: Arc<AtomicBool>,
}

impl Gate {
    async fn before(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let is_shut = Arc::new(AtomicBool::new(false));
        let shut = Arc::clone(&is_shut);
        tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                if shut.load(Ordering::Relaxed) {
                    continue;
                }
                tokio::spawn(async move {
                    let mut server = TcpStream::connect(target).await.unwrap();
                    // Either side may hang up.
                    let _ = copy_bidirectional(&mut client, &mut server).await;
                });
            }
        });
        Self { address, is_shut }
    }
}

struct Tenant {
    workspace: String,
    project: String,
    key: String,
}

fn text(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

async fn issue(
    installation: &mut Installation,
    api: &mut Api,
    project: &str,
    kind: &str,
    sender: &str,
) -> Login {
    let body = json!({ "project_id": project, "environment": "development", "kind": kind, "name": kind,
        "allowed_senders": [sender], "allowed_classes": ["transactional"], "allowed_networks": [],
        "delivery_mode": "durable", "expires_at": null });
    let issued = api.post("/api/v1/credentials", body, 201).await;
    let login = Login {
        username: text(&issued["username"]),
        password: text(&issued["secret"]),
    };
    installation.secrets.push(login.password.clone());
    login
}

/// Another workspace with a project and an API key.
async fn found(installation: &mut Installation, api: &mut Api, name: &str) -> Tenant {
    let workspace = json!({ "name": name });
    let workspace = api.post("/api/v1/workspaces", workspace, 201).await;
    let project = json!({ "workspace_id": workspace["id"], "name": name,
        "environments": ["development", "production"] });
    let project = api.post("/api/v1/projects", project, 201).await;
    let project = text(&project["id"]);
    Tenant {
        workspace: text(&workspace["id"]),
        key: issue(installation, api, &project, "api", "@example.com")
            .await
            .password,
        project,
    }
}

/// An administrator of the workspace and of nothing else.
async fn member(
    installation: &mut Installation,
    gateway: &Gateway,
    api: &mut Api,
    tenant: &Tenant,
) -> Api {
    let email = format!("canary-{}@example.com", tenant.workspace.to_lowercase());
    let invited = json!({ "email": email, "role": "admin", "workspace_id": tenant.workspace,
        "project_id": null });
    let invited = api.post("/api/v1/invitations", invited, 201).await;
    let link = text(&invited["link"]);
    let token = link.split_once('#').unwrap().1.to_owned();
    installation.secrets.push(token.clone());
    let mut member = Api::new(gateway, None);
    let accept = json!({ "token": token, "display_name": "Eve", "password": PASSWORD });
    member.post("/api/v1/invitations/accept", accept, 201).await;
    member
}

async fn submit(api: &Api, key: &str, subject: &str) -> (u16, Value) {
    let mail = json!({ "from": { "address": SENDER }, "to": [{ "address": RECIPIENT }],
        "subject": subject, "text": "canary-body" });
    let request = Client::new().post(format!("{}/v1/messages", api.base));
    let answer = request.bearer_auth(key).json(&mail).send().await.unwrap();
    (answer.status().as_u16(), answer.json().await.unwrap())
}

async fn accepted(api: &Api, key: &str, subject: &str) -> String {
    let (status, body) = submit(api, key, subject).await;
    assert_eq!(status, 202, "{body}");
    text(&body["message_id"])
}

async fn arrives(mailpit: &Mailpit, subject: &str) {
    within(Duration::from_secs(200), subject, async || {
        mailpit.subjects().await.get(subject).map(|_| ())
    })
    .await;
}

async fn account(api: &mut Api, id: &str) -> Value {
    let accounts = api.list("/api/v1/accounts?limit=100").await;
    let found = accounts.into_iter().find(|account| account["id"] == id);
    found.unwrap()
}

/// Shares the account with these workspaces, and gives its sender to the ones after them.
async fn share(api: &mut Api, id: &str, workspaces: &[&str], senders: &[&str]) {
    let path = format!("/api/v1/accounts/{id}/access");
    let version = api.get(&path).await["version"].clone();
    let body = json!({ "everybody": false, "workspace_ids": workspaces, "acknowledge_last_account": true,
        "senders": [{ "pattern": "@example.com", "workspace_ids": senders }] });
    let url = format!("{}{path}", api.base);
    let changed = api.change(&url, &version, body).await;
    assert_eq!(changed["senders"][0]["workspace_ids"], json!(senders));
}

async fn put(api: &Api, path: &str, version: &Value, body: &Value) -> (u16, Value) {
    let session = api.session.as_ref().unwrap();
    let request = api.client.put(format!("{}{path}", api.base));
    let request = request
        .header("origin", &api.base)
        .header("cookie", &session.cookie)
        .header("x-csrf-token", &session.csrf)
        .header("if-match", format!("\"{version}\""));
    let answer = request.json(body).send().await.unwrap();
    (answer.status().as_u16(), answer.json().await.unwrap())
}

/// What the simulator says about a message of the tenant, without anything that differs between two calls.
async fn simulated(api: &mut Api, tenant: &Tenant, sender: &str) -> Value {
    let body = json!({ "project_id": tenant.project, "environment": "development",
        "message": { "sender": sender, "recipients": [RECIPIENT], "class": "transactional",
            "size_bytes": 1000 } });
    let answer = api.post("/api/v1/routing/simulate", body, 200).await;
    answer["routes"][0].clone()
}

async fn test_message(api: &mut Api, tenant: &Tenant, account: &str, from: &str) -> (u16, Value) {
    let body = json!({ "project_id": tenant.project, "environment": "development",
        "account_id": account, "from": from, "to": RECIPIENT });
    let (status, mut answer) = api.call(Method::POST, "/api/v1/messages/test", body).await;
    if let Some(answer) = answer.as_object_mut() {
        answer.remove("request_id");
        answer.remove("instance");
    }
    (status.as_u16(), answer)
}

async fn attempts(api: &mut Api, message: &str) -> usize {
    let path = format!("/api/v1/messages/{message}/attempts");
    api.get(&path).await["items"].as_array().unwrap().len()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_account_serves_chosen_workspaces_as_their_own_senders() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("tenancy-shared");
    let gateway = installation.start().await;
    let (mut api, _) = set_up(&mut installation, &gateway, &mailpit).await;
    let capture = text(&api.get("/api/v1/accounts").await["items"][0]["id"]);
    // An account that only captures sends as nobody, so its senders are not asked. This one is a relay.
    let settings = |port: u16| json!({ "host": "127.0.0.1", "port": port, "tls": "none" });
    let new = json!({ "provider": "smtp", "name": "Relay", "workspace_id": null, "secrets": {},
        "settings": settings(mailpit.smtp.port()), "senders": ["@example.com"], "max_concurrency": 10,
        "allow_internal_destination": true });
    let shared = api.post("/api/v1/accounts", new, 201).await;
    let id = text(&shared["id"]);
    let path = format!("/api/v1/accounts/{id}");
    api.post(&format!("{path}/test"), Value::Null, 200).await;
    let enable = json!({ "state": "enabled", "acknowledge_last_account": false });
    api.post(&format!("{path}/state"), enable, 200).await;
    let first = api.get("/api/v1/projects").await["items"][0].clone();
    let first = Tenant {
        workspace: text(&first["workspace_id"]),
        project: text(&first["id"]),
        key: String::new(),
    };
    // With one workspace, nobody has to choose.
    let owners = &shared["senders"][0]["workspace_ids"];
    assert_eq!(*owners, json!([first.workspace]));

    let second = found(&mut installation, &mut api, "Second").await;
    let third = found(&mut installation, &mut api, "Third").await;
    share(&mut api, &capture, &[&first.workspace], &[&first.workspace]).await;
    share(
        &mut api,
        &id,
        &[&first.workspace, &second.workspace],
        &[&first.workspace],
    )
    .await;
    let mut user = member(&mut installation, &gateway, &mut api, &second).await;
    let mut stranger = member(&mut installation, &gateway, &mut api, &third).await;

    // The second may use the account, but not the sender of the first, and does not hear that it exists.
    let listed = user.get("/api/v1/accounts").await["items"][0].clone();
    assert_eq!(
        (&listed["id"], &listed["details_hidden"]),
        (&json!(id), &json!(true))
    );
    assert_eq!(
        (&listed["senders"], &listed["settings"]),
        (&json!([]), &json!({}))
    );
    let taken = test_message(&mut user, &second, &id, SENDER).await;
    let unknown = test_message(&mut user, &second, &id, "app@nowhere.example").await;
    assert_eq!(taken.0, 422, "{}", taken.1);
    assert_eq!(taken, unknown);
    let taken = simulated(&mut user, &second, SENDER).await;
    assert_eq!(taken["selected"], Value::Null, "{taken}");
    assert!(taken.to_string().contains("sender_not_verified"), "{taken}");
    let unknown = simulated(&mut user, &second, "app@nowhere.example").await;
    assert_eq!(taken["exclusions"], unknown["exclusions"]);
    assert_eq!(test_message(&mut api, &first, &id, SENDER).await.0, 202);

    share(
        &mut api,
        &id,
        &[&first.workspace, &second.workspace],
        &[&second.workspace],
    )
    .await;
    let listed = user.get("/api/v1/accounts").await["items"][0].clone();
    assert_eq!(listed["senders"][0]["pattern"], "@example.com");
    assert_eq!(listed["senders"][0]["workspace_ids"], Value::Null);
    let selected = simulated(&mut user, &second, SENDER).await;
    assert_eq!(selected["selected"]["account_id"], json!(id), "{selected}");
    accepted(&api, &second.key, "second").await;
    arrives(&mailpit, "second").await;

    // For the third there is no such account.
    assert_eq!(stranger.get("/api/v1/accounts").await["items"], json!([]));
    let hidden = test_message(&mut stranger, &third, &id, SENDER).await;
    let nowhere = format!("{}0000", &id[..id.len() - 4]);
    let missing = test_message(&mut stranger, &third, &nowhere, SENDER).await;
    assert_eq!(hidden.0, 404);
    assert_eq!(hidden, missing);
    let simulation = simulated(&mut stranger, &third, SENDER).await;
    assert_eq!(simulation["selected"], Value::Null, "{simulation}");
    let limits = stranger.get("/api/v1/limits").await;
    assert!(!limits.to_string().contains(&id));
    let policies = user.get("/api/v1/policies").await;
    let policy = format!("/api/v1/policies/{}", text(&policies["items"][0]["id"]));
    let version = user.get(&policy).await["active_version"].clone();
    let document = user.get(&format!("{policy}/versions/{version}")).await["document"].clone();
    let draft = json!({ "project_id": third.project, "environment": "development", "draft": document,
        "message": { "sender": SENDER, "recipients": [RECIPIENT], "class": "transactional",
            "size_bytes": 1000 } });
    let simulate = "/api/v1/routing/simulate";
    let (status, refused) = stranger.call(Method::POST, simulate, draft).await;
    assert_eq!(status, 422, "{refused}");
    assert!(
        refused.to_string().contains("members[0].target"),
        "{refused}"
    );

    // Now the way to Mailpit leads through a gate, tried in the edit, so the account goes on sending.
    let gate = Gate::before(mailpit.smtp).await;
    let before = account(&mut api, &id).await;
    let edit = json!({ "name": "Through a gate", "secrets": {}, "senders": ["@example.com"],
        "settings": settings(gate.address.port()), "max_concurrency": 10,
        "allow_internal_destination": true });
    gate.is_shut.store(true, Ordering::Relaxed);
    let (status, refused) = put(&api, &path, &before["version"], &edit).await;
    assert_eq!(
        (status, &refused["code"]),
        (422, &json!("account_test_failed"))
    );
    assert_eq!(account(&mut api, &id).await, before);
    gate.is_shut.store(false, Ordering::Relaxed);
    let (status, edited) = put(&api, &path, &before["version"], &edit).await;
    assert_eq!(
        (status, &edited["state"]),
        (200, &json!("enabled")),
        "{edited}"
    );
    assert_eq!(
        edited["senders"][0]["workspace_ids"],
        json!([second.workspace])
    );

    // One attempt fails. Then the account is taken away, and later only the sender: no second attempt.
    gate.is_shut.store(true, Ordering::Relaxed);
    let message = accepted(&api, &second.key, "between").await;
    eventually("the first attempt", async || {
        let page = api
            .get(&format!("/api/v1/messages/{message}/attempts"))
            .await;
        let is_over = page["items"][0]["finished_at"].is_string();
        is_over.then_some(())
    })
    .await;
    share(&mut api, &id, &[&first.workspace], &[]).await;
    gate.is_shut.store(false, Ordering::Relaxed);
    sleep(Duration::from_secs(75)).await;
    assert_eq!(attempts(&mut api, &message).await, 1);
    share(
        &mut api,
        &id,
        &[&first.workspace, &second.workspace],
        &[&first.workspace],
    )
    .await;
    sleep(Duration::from_secs(75)).await;
    assert_eq!(attempts(&mut api, &message).await, 1);
    share(
        &mut api,
        &id,
        &[&first.workspace, &second.workspace],
        &[&second.workspace],
    )
    .await;
    arrives(&mailpit, "between").await;
    assert_eq!(attempts(&mut api, &message).await, 2);
    gateway.terminate().await;
    installation.assert_no_secret_was_logged();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_has_one_limit_and_an_archived_project_takes_nothing() {
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("tenancy-archive");
    let gateway = installation.start().await;
    let (mut api, _) = set_up(&mut installation, &gateway, &mailpit).await;
    let tenant = found(&mut installation, &mut api, "Second").await;

    // Three accounts of the workspace, of one organization at the provider.
    let mut accounts = Vec::new();
    for name in ["One", "Two", "Three"] {
        let new = json!({ "provider": "mailpit", "name": name, "workspace_id": tenant.workspace, "secrets": {},
            "settings": { "host": "127.0.0.1", "port": mailpit.smtp.port() }, "max_concurrency": 10,
            "senders": ["@example.com"], "allow_internal_destination": true });
        let id = text(&api.post("/api/v1/accounts", new, 201).await["id"]);
        let path = format!("/api/v1/accounts/{id}");
        api.post(&format!("{path}/test"), Value::Null, 200).await;
        let enable = json!({ "state": "enabled", "acknowledge_last_account": false });
        api.post(&format!("{path}/state"), enable, 200).await;
        accounts.push(id);
    }
    let policies = api.list("/api/v1/policies?limit=100").await;
    let bound = |policy: &&Value| {
        let text = policy.to_string();
        text.contains(&tenant.project) && text.contains("development")
    };
    let policy = policies.iter().find(bound).unwrap();
    let path = format!("/api/v1/policies/{}", text(&policy["id"]));
    let current = api.get(&path).await;
    let version = current["active_version"].clone();
    let mut document = api.get(&format!("{path}/versions/{version}")).await["document"].clone();
    let members = accounts.iter().map(|id| json!({ "target": id }));
    document["pools"][0]["members"] = members.collect();
    document["pools"][0]["strategy"] = json!("round_robin");
    let saved = json!({ "document": document });
    let (status, saved) = put(&api, &path, &current["version"], &saved).await;
    assert_eq!(status, 200, "{saved}");

    let group = json!({ "provider": "mailpit", "name": "Organization", "account_ids": accounts });
    let group = api.post("/api/v1/quota-groups", group, 201).await;
    let limit = json!({ "owner": { "kind": "quota_group", "id": group["id"] }, "purpose": "cap",
        "unit": "messages", "cap": 1, "period": { "kind": "rolling_24_hours" } });
    let limit = text(&api.post("/api/v1/limits", limit, 201).await["id"]);
    for n in 0..30 {
        accepted(&api, &tenant.key, &format!("compete-{n}")).await;
    }
    let used = format!("/api/v1/limits/{limit}");
    eventually("the only unit", async || {
        (api.get(&used).await["consumed"] == 1).then_some(())
    })
    .await;
    sleep(Duration::from_secs(5)).await;
    assert_eq!(mailpit.count().await, 1);
    let mut user = member(&mut installation, &gateway, &mut api, &tenant).await;
    let seen = user.list("/api/v1/limits?limit=100").await;
    let seen = seen.iter().find(|seen| seen["id"] == limit).unwrap();
    assert_eq!(
        (&seen["is_shared"], &seen["consumed"]),
        (&json!(true), &Value::Null)
    );

    // An edit cannot send a stored password to another server.
    let new = json!({ "provider": "smtp", "name": "Relay", "workspace_id": tenant.workspace,
        "secrets": { "password": "canary-relay-password" }, "senders": ["@example.com"], "max_concurrency": 1,
        "settings": { "host": "smtp.example.com", "port": 465, "tls": "implicit", "username": "app" },
        "allow_internal_destination": false });
    let relay = api.post("/api/v1/accounts", new, 201).await;
    let mut edit = json!({ "name": "Relay", "secrets": {}, "senders": ["@example.com"], "max_concurrency": 1,
        "settings": { "host": "elsewhere.example.com", "port": 465, "tls": "implicit", "username": "app" },
        "allow_internal_destination": false });
    let path = format!("/api/v1/accounts/{}", text(&relay["id"]));
    let (status, refused) = put(&api, &path, &relay["version"], &edit).await;
    assert_eq!(status, 422);
    assert!(
        refused.to_string().contains("secrets.password"),
        "{refused}"
    );
    edit["secrets"]["password"] = json!("canary-other-password");
    let (status, edited) = put(&api, &path, &relay["version"], &edit).await;
    assert_eq!(
        (status, &edited["state"]),
        (200, &json!("draft")),
        "{edited}"
    );
    assert!(!edited.to_string().contains("canary-other"));

    // Archived: no SMTP, no REST, no source. What waits is cancelled, and the history stays.
    let login = issue(
        &mut installation,
        &mut api,
        &tenant.project,
        "smtp",
        "@example.com",
    )
    .await;
    let certificate = installation.certificate();
    let mut open = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    open.sign_in(&login).await.unwrap();
    let archive = |acknowledge: bool| json!({ "waiting_mail": "cancel", "acknowledge_last_project": acknowledge });
    let path = format!("/api/v1/projects/{}", tenant.project);
    let refused = api
        .post(&format!("{path}/archive"), archive(false), 409)
        .await;
    assert_eq!(refused["code"], "last_project");
    let archived = api
        .post(&format!("{path}/archive"), archive(true), 200)
        .await;
    assert!(archived["archived_at"].is_string());
    let refused = open.send(&message("open")).await;
    let refused = refused.unwrap_or_else(|error| error.to_string());
    assert!(refused.starts_with('5'), "{refused}");
    let mut late = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    let refused = late.try_sign_in(&login).await.unwrap_err().to_string();
    assert!(refused.starts_with("535"), "{refused}");
    assert_eq!(submit(&api, &tenant.key, "late").await.0, 401);
    let source = json!({ "action": "create", "project_id": tenant.project, "environment": "development",
        "enabled": false, "source": { "kind": "rabbitmq", "name": "Orders", "secrets": { "password": "canary-x" },
            "settings": { "host": "127.0.0.1", "port": 1, "tls": "none", "queue": "mail", "username": "shop" },
            "senders": ["@example.com"], "classes": ["transactional"], "max_size": 100_000, "max_recipients": 1,
            "concurrency": 1, "prefetch": 1, "allow_internal_destination": true } });
    let version = api.get("/api/v1/inputs").await["version"].clone();
    let (status, refused) = api.patch("/api/v1/inputs", &version, json!([source])).await;
    assert_eq!(status, 409, "{refused}");
    let query = format!("/api/v1/messages?project_id={}&limit=100", tenant.project);
    eventually("the cancellation", async || {
        let history = api.list(&query).await;
        assert_eq!(history.len(), 30);
        let is = |state: &str| history.iter().filter(|m| m["state"] == state).count();
        (is("cancelled") == 29 && is("provider_accepted") == 1).then_some(())
    })
    .await;
    assert_eq!(user.list(&query).await.len(), 30);

    api.post(&format!("{path}/unarchive"), Value::Null, 200)
        .await;
    late.sign_in(&login).await.unwrap();
    accepted(&api, &tenant.key, "again").await;
    gateway.terminate().await;
    installation.assert_no_secret_was_logged();
}

/// The account sends for both, so only the gateway keeps one from writing as the other.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_writes_as_a_sender_of_another_workspace() {
    const OTHER: &str = "ceo@other.example";
    const SOURCE_KEY: &[u8] = b"canary-webhook-key-of-a-source";
    let mailpit = Mailpit::start().await;
    let mut installation = Installation::new("tenancy-from");
    let gateway = installation.start().await;
    let (mut api, login) = set_up(&mut installation, &gateway, &mailpit).await;
    let first = api.get("/api/v1/projects").await["items"][0].clone();
    let (own, project) = (text(&first["workspace_id"]), text(&first["id"]));
    let second = found(&mut installation, &mut api, "Second").await;
    let id = text(&api.get("/api/v1/accounts").await["items"][0]["id"]);
    share(&mut api, &id, &[&own, &second.workspace], &[&own]).await;
    let edit = json!({ "name": "Shared", "secrets": {}, "senders": ["@example.com", "@other.example"],
        "sender_access": [{ "pattern": "@example.com", "workspace_ids": [own] },
            { "pattern": "@other.example", "workspace_ids": [second.workspace] }],
        "settings": { "host": "127.0.0.1", "port": mailpit.smtp.port() }, "max_concurrency": 10,
        "allow_internal_destination": true });
    let version = account(&mut api, &id).await["version"].clone();
    let (status, edited) = put(&api, &format!("/api/v1/accounts/{id}"), &version, &edit).await;
    assert_eq!(status, 200, "{edited}");

    let mime = |token: &str, from: &str| message(token).replacen(SENDER, from, 1);
    let certificate = installation.certificate();
    let mut smtp = Smtp::start_tls(gateway.smtp, &certificate).await.unwrap();
    smtp.sign_in(&login).await.unwrap();

    let base = api.base.clone();
    let rest = async |key: &str, sender: &str, mime: String| {
        let request = Client::new().post(format!("{base}/v1/messages"));
        let request = request.header("content-type", "message/rfc822");
        let request = request
            .header("x-envelope-from", sender)
            .header("x-envelope-to", RECIPIENT);
        let answer = request.bearer_auth(key).body(mime).send().await.unwrap();
        (
            answer.status().as_u16(),
            answer.json::<Value>().await.unwrap(),
        )
    };
    let key = issue(&mut installation, &mut api, &project, "api", "@example.com")
        .await
        .password;
    let other_key = issue(
        &mut installation,
        &mut api,
        &second.project,
        "api",
        "@other.example",
    )
    .await;

    let secret = base64(SOURCE_KEY);
    installation.secrets.push(secret.clone());
    let source = json!({ "action": "create", "project_id": project, "environment": "development",
        "enabled": true, "source": { "kind": "webhook", "name": "Orders", "secrets": { "secret": secret },
            "settings": {}, "senders": ["@example.com"], "classes": ["transactional"], "max_size": 100_000,
            "max_recipients": 1, "concurrency": 1, "prefetch": 1, "allow_internal_destination": false } });
    let version = api.get("/api/v1/inputs").await["version"].clone();
    let (status, inputs) = api.patch("/api/v1/inputs", &version, json!([source])).await;
    assert_eq!(status, 200, "{inputs}");
    let source = text(&inputs["sources"][0]["id"]);
    let base = api.base.clone();
    let push = async |id: &str, mime: String| {
        let body = json!({ "version": "v1", "sender": SENDER, "recipients": [RECIPIENT],
            "mime_base64": base64(mime.as_bytes()) });
        let body = body.to_string();
        let at = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_secs();
        let signing = hmac::Key::new(hmac::HMAC_SHA256, SOURCE_KEY);
        let tag = hmac::sign(&signing, format!("{id}.{at}.{body}").as_bytes());
        let request = Client::new().post(format!("{base}/v1/sources/{source}/messages"));
        let request = request
            .header("webhook-id", id)
            .header("webhook-timestamp", at)
            .header("webhook-signature", format!("v1,{}", base64(tag.as_ref())));
        let answer = request.body(body).send().await.unwrap();
        (
            answer.status().as_u16(),
            answer.json::<Value>().await.unwrap_or_default(),
        )
    };

    // What each input refuses, and what it takes on the same connection.
    let refused = smtp.send(&mime("smtp-foreign", OTHER)).await.unwrap();
    assert!(refused.starts_with("550 5.7.1"), "{refused}");
    let taken = smtp.send(&mime("smtp-own", SENDER)).await.unwrap();
    assert!(taken.starts_with("250"), "{taken}");
    for sender in [SENDER, "<>"] {
        // The key has no right to the null sender, which is asked first.
        let code = if sender == SENDER {
            "from_not_authorized"
        } else {
            "sender_not_authorized"
        };
        let (status, refused) = rest(&key, sender, mime("rest-foreign", OTHER)).await;
        assert_eq!((status, &refused["code"]), (403, &json!(code)));
    }
    assert_eq!(rest(&key, SENDER, mime("rest-own", SENDER)).await.0, 202);
    assert_eq!(
        rest(&other_key.password, OTHER, mime("rest-other", OTHER))
            .await
            .0,
        202
    );
    // It takes requests once the change has reached its runner.
    eventually("the source", async || {
        (push("1", mime("push-own", SENDER)).await.0 == 200).then_some(())
    })
    .await;
    let (status, refused) = push("2", mime("push-foreign", OTHER)).await;
    assert_eq!(status, 422, "{refused}");
    assert!(
        refused.to_string().contains("from_not_authorized"),
        "{refused}"
    );
    let quarantine = api
        .get(&format!("/api/v1/quarantine?project_id={project}"))
        .await;
    assert_eq!(
        quarantine["items"].as_array().unwrap().len(),
        1,
        "{quarantine}"
    );
    assert!(
        quarantine.to_string().contains("from_not_authorized"),
        "{quarantine}"
    );

    for token in ["smtp-own", "rest-own", "rest-other", "push-own"] {
        arrives(&mailpit, &format!("{}  {token}", support::SUBJECT)).await;
    }
    assert_eq!(mailpit.count().await, 4);
    gateway.terminate().await;
    installation.assert_no_secret_was_logged();
}
