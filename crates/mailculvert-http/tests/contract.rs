//! The shape of the API: the OpenAPI document, the dashboard's types, lists, versions, and the files of
//! the dashboard itself.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{path::Path, process::Command, time::Duration};

use mailculvert_domain::{
    id::EventId,
    permission::{BuiltinRole, Scope},
    quota::Period,
    routing::PolicyDocument,
};
use mailculvert_testkit::fixture;
use reqwest::Method;
use serde_json::{Value, json};
use support::{message_id, site, site_with, workspace};

const WEB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web");

#[test]
fn the_committed_openapi_document_is_current() {
    let committed = std::fs::read_to_string(format!("{WEB}/openapi.json")).unwrap_or_default();
    assert!(
        committed == mailculvert_http::openapi(),
        "run: cargo run -p mailculvert-http --example openapi"
    );
}

/// The TypeScript type of a schema, for the part of JSON Schema that utoipa writes for this API.
fn typescript(schema: &Value) -> String {
    if let Some(reference) = schema["$ref"].as_str() {
        return reference.rsplit('/').next().unwrap().to_owned();
    }
    let join = |parts: &Value, by: &str| {
        let parts = parts.as_array().unwrap().iter().map(typescript);
        format!("({})", parts.collect::<Vec<_>>().join(by))
    };
    if schema["allOf"].is_array() {
        return join(&schema["allOf"], " & ");
    }
    if schema["oneOf"].is_array() {
        return join(&schema["oneOf"], " | ");
    }
    if schema["enum"].is_array() {
        let values = schema["enum"].as_array().unwrap().iter();
        return values.map(Value::to_string).collect::<Vec<_>>().join(" | ");
    }
    let of = |kind: &str| match kind {
        "null" => "null".to_owned(),
        "string" => "string".to_owned(),
        "integer" | "number" => "number".to_owned(),
        "boolean" => "boolean".to_owned(),
        "array" => format!("Array<{}>", typescript(&schema["items"])),
        "object" => match schema["properties"].as_object() {
            None => {
                let values = &schema["additionalProperties"];
                format!("Record<string, {}>", typescript(values))
            }
            Some(properties) => {
                let required = schema["required"].as_array().cloned().unwrap_or_default();
                let fields = properties.iter().map(|(name, field)| {
                    let mark = if required.iter().any(|r| r == name) {
                        ""
                    } else {
                        "?"
                    };
                    format!("{name}{mark}: {}", typescript(field))
                });
                format!("{{ {} }}", fields.collect::<Vec<_>>().join("; "))
            }
        },
        other => panic!("unexpected type {other}"),
    };
    match &schema["type"] {
        Value::String(kind) => of(kind),
        Value::Array(kinds) => {
            let kinds = kinds.iter().map(|kind| of(kind.as_str().unwrap()));
            kinds.collect::<Vec<_>>().join(" | ")
        }
        _ => "unknown".to_owned(),
    }
}

/// A policy with every condition, as the domain writes it.
fn policy_documents() -> Value {
    let (account, pool) = (fixture::account_id(1), fixture::pool_id(1));
    let price = json!({ "micros": 100, "currency": "USD" });
    let document = json!({
        "rules": [{ "name": "all", "action": { "use_pool": pool }, "when": { "all": [
            "always",
            { "any": [{ "not": { "sender": "@example.com" } }, { "recipient_domain": "example.net" }] },
            { "project": fixture::tenant(1).project },
            { "environment": "production" },
            { "credential": support::credential_id(1) },
            { "class": "transactional" },
            { "size_above": 10 },
            { "recipients_above": 10 },
            { "time_of_day": { "zone": "Europe/Berlin", "from": "22:00:00", "until": "06:00:00" } },
            { "weekday": { "zone": "Europe/Berlin", "days": ["monday"] } },
            { "remaining_quota_below": { "target": account, "percent": 10 } },
            { "health": { "target": account, "is": "healthy" } },
            { "latency_above": { "target": pool, "millis": 10 } },
            { "cost_above": { "target": account, "cost": price } },
        ] } }, { "name": "none", "when": "always", "action": "capture" }],
        "default": "deny",
        "pools": [{ "id": pool, "name": "one", "strategy": "weighted_random",
            "members": [{ "target": account, "weight": 2, "priority": 1, "cost": price }],
            "fallback": [{ "pool": fixture::pool_id(2), "on": ["throttled"] }] }],
        "limits": { "max_attempts": 3, "max_elapsed_seconds": 60, "cooldown_seconds": 5 },
        "sampling": { "min_attempts": 5, "window_seconds": 60, "max_age_seconds": 60 },
    });
    let full: PolicyDocument = serde_json::from_value(document).unwrap();
    json!([full, support::policy_document(1)])
}

fn periods() -> Value {
    let zone = "Europe/Berlin";
    let periods = json!([
        { "kind": "second" }, { "kind": "minute" }, { "kind": "hour" }, { "kind": "rolling_24_hours" },
        { "kind": "day", "zone": zone, "at": "00:00:00" },
        { "kind": "week", "zone": zone, "starts_on": "monday", "at": "00:00:00" },
        { "kind": "month", "zone": zone, "day": 1, "at": "00:00:00" },
        { "kind": "custom", "zone": zone, "first": "2026-01-31", "at": "00:00:00", "every": { "days": 3 } },
        { "kind": "custom", "zone": zone, "first": "2026-01-31", "at": "00:00:00", "every": { "months": 1 } },
        { "kind": "sliding", "length": 600 },
    ]);
    let periods: Vec<Period> = serde_json::from_value(periods).unwrap();
    json!(periods)
}

/// Every condition, as the alerting crate writes it.
fn conditions() -> Value {
    let mut conditions: Vec<_> = mailculvert_alerts::default_rules()
        .into_iter()
        .map(|rule| rule.condition)
        .collect();
    conditions.push(mailculvert_alerts::Condition::QuotaLow {
        remaining_percent: 10,
        runs_out_within_minutes: None,
    });
    json!(conditions)
}

fn targets() -> Value {
    let channel = support::inputs::channel_id(1);
    let workspace = fixture::tenant(1).workspace;
    let targets = json!([
        { "kind": "in_app" }, { "kind": "channel", "channel": channel },
        { "kind": "contact", "channel": channel, "address": "ops@example.net" },
        { "kind": "members", "channel": channel, "role": { "builtin": "admin" } },
        { "kind": "members", "channel": channel, "role": { "custom": { "workspace": workspace, "name": "On call" } } },
        { "kind": "members", "channel": channel, "role": { "custom": { "workspace": null, "name": "On call" } } },
    ]);
    let targets: Vec<mailculvert_alerts::Target> = serde_json::from_value(targets).unwrap();
    json!(targets)
}

/// `openapi-typescript`, which the dashboard will use, does not run with its TypeScript 7 yet. So the
/// types are written here, and the dashboard's own compiler decides whether they fit.
#[test]
fn responses_fit_the_types_of_the_dashboard() {
    let api: Value = serde_json::from_str(&mailculvert_http::openapi()).unwrap();
    let mut code = format!("import type * as Web from '{WEB}/src/lib/types'\n");
    for (name, schema) in api["components"]["schemas"].as_object().unwrap() {
        code.push_str(&format!("type {name} = {}\n", typescript(schema)));
    }
    code.push_str("type Fits<_Dashboard, _Api extends _Dashboard> = true\n");
    // Every response body the dashboard reads, by its route, so that a route cannot return another type.
    for (method, route, dashboard) in [
        ("get", "/api/v1/setup", "{ state: Web.SetupState }"),
        ("get", "/api/v1/session", "Web.Session"),
        ("get", "/api/v1/projects", "Web.Page<Web.Project>"),
        ("post", "/api/v1/projects", "Web.Project"),
        ("put", "/api/v1/projects/{id}", "Web.Project"),
        ("post", "/api/v1/projects/{id}/archive", "Web.Project"),
        ("post", "/api/v1/projects/{id}/unarchive", "Web.Project"),
        ("get", "/api/v1/workspaces", "Web.Page<Web.Workspace>"),
        ("post", "/api/v1/workspaces", "Web.Workspace"),
        ("put", "/api/v1/workspaces/{id}", "Web.Workspace"),
        ("post", "/api/v1/workspaces/{id}/archive", "Web.Workspace"),
        ("post", "/api/v1/workspaces/{id}/unarchive", "Web.Workspace"),
        ("get", "/api/v1/quota-groups", "Web.Page<Web.QuotaGroup>"),
        ("post", "/api/v1/quota-groups", "Web.QuotaGroup"),
        ("put", "/api/v1/quota-groups/{id}", "Web.QuotaGroup"),
        ("put", "/api/v1/accounts/{id}", "Web.Account"),
        ("delete", "/api/v1/accounts/{id}", "Web.AccountRemoval"),
        ("get", "/api/v1/accounts/{id}/access", "Web.AccountAccess"),
        ("put", "/api/v1/accounts/{id}/access", "Web.AccountAccess"),
        ("get", "/api/v1/providers", "Web.Page<Web.ProviderManifest>"),
        ("get", "/api/v1/accounts", "Web.Page<Web.Account>"),
        ("post", "/api/v1/accounts", "Web.Account"),
        ("post", "/api/v1/accounts/{id}/test", "Web.AccountTest"),
        ("post", "/api/v1/accounts/{id}/state", "Web.Account"),
        ("get", "/api/v1/credentials", "Web.Page<Web.Credential>"),
        ("post", "/api/v1/credentials", "Web.IssuedCredential"),
        ("post", "/api/v1/messages/test", "{ message_id: string }"),
        ("get", "/api/v1/messages", "Web.Page<Web.MessageSummary>"),
        ("get", "/api/v1/messages/export", "Web.MessageSummary[]"),
        ("get", "/api/v1/messages/{id}", "Web.Message"),
        (
            "get",
            "/api/v1/messages/{id}/timeline",
            "Web.Page<Web.TimelineEvent>",
        ),
        (
            "get",
            "/api/v1/messages/{id}/attempts",
            "Web.Page<Web.Attempt>",
        ),
        ("get", "/api/v1/queue", "Web.Page<Web.QueueDepth>"),
        ("get", "/api/v1/queue/jobs", "Web.Page<Web.QueuedJob>"),
        ("get", "/api/v1/queue/pauses", "Web.Page<Web.QueuePause>"),
        ("post", "/api/v1/queue/pause", "{ in_progress: number }"),
        ("post", "/api/v1/messages/{id}/cancel", "Web.OrderResult"),
        (
            "get",
            "/api/v1/unknown-outcomes",
            "Web.Page<Web.UnknownOutcome>",
        ),
        (
            "post",
            "/api/v1/messages/{id}/resolve",
            "{ state: Web.JobState }",
        ),
        ("get", "/api/v1/dead-letters", "Web.Page<Web.DeadLetter>"),
        (
            "post",
            "/api/v1/replays/preview",
            "Web.Page<Web.ReplayResult>",
        ),
        ("post", "/api/v1/replays", "Web.Page<Web.ReplayResult>"),
        ("get", "/api/v1/policies", "Web.Page<Web.RoutingPolicy>"),
        ("put", "/api/v1/policies/{id}", "Web.RoutingPolicy"),
        (
            "get",
            "/api/v1/policies/{id}/versions",
            "Web.Page<Web.PolicyVersion>",
        ),
        (
            "get",
            "/api/v1/policies/{id}/versions/{version}",
            "Web.StoredPolicy",
        ),
        (
            "get",
            "/api/v1/policies/{id}/difference",
            "Web.Page<Web.PolicyDifference>",
        ),
        ("post", "/api/v1/routing/simulate", "Web.Simulation"),
        ("get", "/api/v1/limits", "Web.Page<Web.QuotaLimit>"),
        ("put", "/api/v1/limits/{id}", "Web.QuotaLimit"),
        ("post", "/api/v1/limits/{id}/readings", "Web.QuotaLimit"),
        ("get", "/api/v1/budgets", "Web.Page<Web.Budget>"),
        (
            "get",
            "/api/v1/limits/{id}/adjustments",
            "Web.Page<Web.LimitAdjustment>",
        ),
        (
            "get",
            "/api/v1/limits/{id}/history",
            "Web.Page<Web.LimitPeriod>",
        ),
        ("get", "/api/v1/suppressions", "Web.Page<Web.Suppression>"),
        (
            "post",
            "/api/v1/suppressions/import",
            "Web.SuppressionImport",
        ),
        (
            "get",
            "/api/v1/outcome-targets",
            "Web.Page<Web.OutcomeTarget>",
        ),
        (
            "put",
            "/api/v1/outcome-targets/{id}",
            "Web.ChangedOutcomeTarget",
        ),
        (
            "post",
            "/api/v1/outcome-targets/{id}/test",
            "Web.OutcomeTargetTest",
        ),
        ("get", "/api/v1/accounts/{id}/events", "Web.AccountEvents"),
        (
            "post",
            "/api/v1/accounts/{id}/events/renew",
            "Web.AccountEvents",
        ),
        ("put", "/api/v1/accounts/{id}/events", "Web.AccountEvents"),
        ("get", "/api/v1/overview", "Web.Overview"),
        ("get", "/api/v1/problems", "Web.Page<Web.KnownProblem>"),
        ("get", "/api/v1/audit", "Web.Page<Web.AuditEntry>"),
        ("get", "/api/v1/audit/export", "Web.AuditEntry[]"),
        ("get", "/api/v1/audit/chain", "Web.AuditChainCheck"),
        ("post", "/api/v1/audit/chain", "Web.AuditChainCheck"),
        ("get", "/api/v1/logs", "Web.RecentLogs"),
        ("get", "/api/v1/domains", "Web.Page<Web.SendingDomain>"),
        ("post", "/api/v1/domains/diagnose", "Web.SendingDomain"),
        (
            "get",
            "/api/v1/session/filters",
            "Web.Page<Web.SavedFilter>",
        ),
        ("post", "/api/v1/session/filters", "{ id: string }"),
        ("get", "/api/v1/messages/{id}/content", "Web.MessageContent"),
        ("get", "/api/v1/metrics", "Web.MetricAnswer"),
        ("get", "/api/v1/metrics/anomaly", "Web.MetricAnomaly"),
        ("get", "/api/v1/metrics/cost", "Web.CostEstimate"),
        (
            "get",
            "/api/v1/metrics/runtime",
            "Web.Page<Web.RuntimeReading>",
        ),
        ("get", "/api/v1/metrics/database", "Web.MetricsDatabase"),
        ("get", "/api/v1/source-kinds", "Web.Page<Web.SourceKind>"),
        ("get", "/api/v1/inputs", "Web.Inputs"),
        ("patch", "/api/v1/inputs", "Web.Inputs"),
        ("post", "/api/v1/sources/{id}/test", "Web.AccountTest"),
        (
            "get",
            "/api/v1/quarantine",
            "Web.Page<Web.QuarantinedMessage>",
        ),
        (
            "get",
            "/api/v1/alert-channel-kinds",
            "Web.Page<Web.AlertChannelKind>",
        ),
        ("get", "/api/v1/alerts", "Web.Alerting"),
        ("patch", "/api/v1/alerts", "Web.Alerting"),
        (
            "post",
            "/api/v1/alert-channels/{id}/test",
            "Web.AlertChannelTest",
        ),
        ("get", "/api/v1/incidents", "Web.Page<Web.Incident>"),
        ("get", "/api/v1/incidents/{id}", "Web.IncidentReport"),
        ("get", "/api/v1/notices", "Web.Page<Web.InAppNotice>"),
        ("get", "/api/v1/storage", "Web.Storage"),
        ("post", "/api/v1/storage/check", "Web.AccountTest"),
        ("post", "/api/v1/storage/moves", "{ id: string }"),
        ("get", "/api/v1/backups", "Web.Backups"),
        ("post", "/api/v1/backups", "{ id: string }"),
        ("put", "/api/v1/backups/settings", "Web.Backups"),
        ("get", "/api/v1/restoration", "Web.Restoration"),
        ("post", "/api/v1/restoration/decide", "{ messages: number }"),
        ("post", "/api/v1/restoration/quotas", "{ limits: number }"),
        ("get", "/api/v1/certificate", "Web.TlsCertificate"),
        ("get", "/api/v1/keys", "Web.MasterKeys"),
        ("post", "/api/v1/keys", "{ version: number }"),
        ("get", "/api/v1/settings", "Web.CurrentSettings"),
        ("patch", "/api/v1/settings", "Web.CurrentSettings"),
        (
            "get",
            "/api/v1/settings/startup",
            "Web.Page<Web.StartupValue>",
        ),
        ("post", "/api/v1/settings/preview", "Web.SettingsEffects"),
        (
            "get",
            "/api/v1/settings/versions",
            "Web.Page<Web.SettingsVersion>",
        ),
        (
            "post",
            "/api/v1/settings/versions/{version}/restore",
            "Web.CurrentSettings",
        ),
        (
            "post",
            "/api/v1/configuration/import/preview",
            "Web.ImportedConfiguration",
        ),
        (
            "post",
            "/api/v1/configuration/import",
            "Web.ImportedConfiguration",
        ),
        ("post", "/api/v1/personal-data/find", "Web.PersonalFindings"),
        ("post", "/api/v1/personal-data/erase", "Web.ErasedData"),
        ("get", "/api/v1/session/options", "Web.SignInOptions"),
        (
            "post",
            "/api/v1/session/passkey/challenge",
            "Web.PasskeyChallenge",
        ),
        ("post", "/api/v1/session/passkey", "Web.Session"),
        (
            "post",
            "/api/v1/session/oidc",
            "{ authorization_url: string }",
        ),
        ("post", "/api/v1/session/oidc/complete", "Web.Session"),
        ("post", "/api/v1/invitations/accept", "Web.Session"),
        ("post", "/api/v1/recovery", "Web.Session"),
        ("get", "/api/v1/session/factors", "Web.Factors"),
        ("post", "/api/v1/session/totp", "Web.TotpEnrollment"),
        ("post", "/api/v1/session/totp/confirm", "Web.Enrolled"),
        (
            "post",
            "/api/v1/session/passkeys/challenge",
            "Web.PasskeyChallenge",
        ),
        ("post", "/api/v1/session/passkeys", "Web.Enrolled"),
        ("post", "/api/v1/session/recovery-codes", "Web.Enrolled"),
        ("get", "/api/v1/sessions", "Web.Page<Web.OpenSession>"),
        (
            "get",
            "/api/v1/session/history",
            "Web.Page<Web.SignInEvent>",
        ),
        (
            "get",
            "/api/v1/session/identities",
            "Web.Page<Web.IdentityLink>",
        ),
        (
            "post",
            "/api/v1/session/identities",
            "{ authorization_url: string }",
        ),
        ("get", "/api/v1/members", "Web.Page<Web.Member>"),
        (
            "get",
            "/api/v1/members/{id}/permissions",
            "Web.Page<Web.EffectivePermission>",
        ),
        ("post", "/api/v1/grants", "Web.Grant"),
        ("get", "/api/v1/roles", "Web.Page<Web.CustomRole>"),
        ("get", "/api/v1/invitations", "Web.Page<Web.Invitation>"),
        ("post", "/api/v1/invitations", "Web.IssuedInvitation"),
        ("get", "/api/v1/security", "Web.Security"),
        (
            "get",
            "/api/v1/workspaces/{id}/security",
            "{ require_second_factor: boolean }",
        ),
        (
            "get",
            "/api/v1/identity-providers",
            "Web.Page<Web.IdentityProvider>",
        ),
        (
            "get",
            "/api/v1/service-accounts",
            "Web.Page<Web.ServiceAccount>",
        ),
        (
            "post",
            "/api/v1/service-accounts/{id}/tokens",
            "Web.IssuedServiceToken",
        ),
        (
            "post",
            "/api/v1/credentials/{id}/rotate",
            "Web.IssuedCredential",
        ),
        (
            "get",
            "/api/v1/credentials/expiring",
            "Web.Page<Web.ExpiringCredential>",
        ),
    ] {
        let responses = api["paths"][route][method]["responses"]
            .as_object()
            .unwrap();
        let (_, success) = responses.iter().find(|(s, _)| s.starts_with('2')).unwrap();
        let body = typescript(&success["content"]["application/json"]["schema"]);
        assert_ne!(body, "unknown", "{method} {route}");
        let name = format!("{method}{route}").replace(|c: char| !c.is_alphanumeric(), "_");
        code.push_str(&format!("export type {name} = Fits<{dashboard}, {body}>\n"));
    }
    // What the domain writes must be what the document describes, for the dashboard too.
    for owner in ["", "Web."] {
        for (name, values) in [
            ("PolicyDocument", policy_documents()),
            ("Period", periods()),
            ("AlertCondition", conditions()),
            ("AlertTarget", targets()),
        ] {
            let constant = format!("{owner}{name}").replace('.', "_");
            code.push_str(&format!(
                "export const {constant}s: {owner}{name}[] = {values}\n"
            ));
        }
    }
    code.push_str("// @ts-expect-error: proves that a difference is an error\n");
    code.push_str("export type wrong = Fits<Web.Account, Project>\n");

    let directory = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let file = directory.join("dashboard-types.ts");
    std::fs::write(&file, code).unwrap();
    let compiler = format!("{WEB}/node_modules/.bin/tsc");
    let result = Command::new(&compiler)
        .args(["--noEmit", "--strict", "--skipLibCheck", "--ignoreConfig"])
        .args([
            "--module",
            "esnext",
            "--moduleResolution",
            "bundler",
            "--types",
            "",
        ])
        .arg(&file)
        .output();
    let result =
        result.unwrap_or_else(|_| panic!("{compiler} is missing: run pnpm install in web"));
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(result.status.success(), "{text}");
}

#[tokio::test]
async fn lists_go_page_by_page_and_cursors_belong_to_their_filter() {
    let site = site().await;
    site.furnish(1);
    let template = site.admin.rows().messages[&message_id(1)].clone();
    for n in 2..=5 {
        let mut message = template.clone();
        message.summary.id = message_id(n);
        // Two at the same time, so the order needs the ID.
        let seconds = Duration::from_secs(u64::from(n / 2));
        message.summary.created_at = fixture::START.plus(seconds);
        site.admin.rows().messages.insert(message_id(n), message);
    }
    let browser = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let mut seen = Vec::new();
    let mut path = "/api/v1/messages?limit=2".to_owned();
    let mut cursor = Value::Null;
    loop {
        let page = browser.get(&path).await.is(200).json();
        let items = page["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        seen.extend(items.iter().map(|m| m["id"].as_str().unwrap().to_owned()));
        let Some(next) = page["next_cursor"].as_str() else {
            break;
        };
        path = format!("/api/v1/messages?limit=2&cursor={next}");
        cursor = json!(next);
    }
    let expected: Vec<_> = [5, 4, 3, 2, 1].map(|n| message_id(n).to_string()).into();
    assert_eq!(seen, expected);

    let cursor = cursor.as_str().unwrap();
    for bad in [
        format!("/api/v1/messages?state=queued&cursor={cursor}"),
        format!("/api/v1/projects?cursor={cursor}"),
        "/api/v1/messages?cursor=x".to_owned(),
        "/api/v1/messages?limit=0".to_owned(),
        "/api/v1/messages?limit=201".to_owned(),
        "/api/v1/messages?stat=queued".to_owned(),
        "/api/v1/messages?state=nonsense".to_owned(),
        "/api/v1/messages?environment=production".to_owned(),
        "/api/v1/messages?project_id=prj_x".to_owned(),
        "/api/v1/messages?from=yesterday".to_owned(),
    ] {
        browser.get(&bad).await.problem(422, "validation_failed");
    }
    let from = "/api/v1/messages?from=2026-01-01T00:00:00Z&q=msg_none";
    assert_eq!(browser.get(from).await.is(200).json()["items"], json!([]));
}

#[tokio::test]
async fn an_account_changes_only_for_the_version_that_was_seen() {
    let site = site().await;
    site.furnish(1);
    let browser = site.user(1, BuiltinRole::Admin, workspace(1), None).await;
    let path = format!("/api/v1/accounts/{}/state", fixture::account_id(1));
    let set = |state: &str, acknowledge: bool, version: Option<&str>| {
        let body = json!({ "state": state, "acknowledge_last_account": acknowledge });
        let mut request = browser.request(Method::POST, &path).json(&body);
        if let Some(version) = version {
            request = request.header("if-match", version);
        }
        let browser = browser.clone();
        async move { browser.send(request).await }
    };
    set("disabled", true, Some("\"0\""))
        .await
        .problem(412, "conflict");
    set("disabled", true, Some("1"))
        .await
        .problem(422, "validation_failed");
    set("disabled", false, None)
        .await
        .problem(409, "last_account");
    let changed = set("disabled", true, Some("\"1\"")).await.is(200).json();
    assert_eq!(changed["state"], "disabled");
    assert_eq!(changed["version"], 2);
    assert_eq!(changed["blocked_reasons"], json!(["account_not_enabled"]));
    set("enabled", true, None).await.problem(409, "conflict");
    set("draft", true, None)
        .await
        .problem(422, "validation_failed");
    set("nonsense", true, None)
        .await
        .problem(422, "validation_failed");
}

#[tokio::test]
async fn addresses_are_masked_until_somebody_entitled_asks_and_that_is_audited() {
    let site = site().await;
    site.furnish(1);
    let owner = site
        .user(1, BuiltinRole::SuperAdmin, Scope::Instance, None)
        .await;
    let admin = site.user(2, BuiltinRole::Admin, workspace(1), None).await;
    let one = format!("/api/v1/messages/{}", message_id(1));
    let reveals = || {
        let actions = site.admin.actions();
        actions.iter().filter(|a| **a == "message.reveal").count()
    };
    let masked = json!("c***@example.net");
    for path in [one.clone(), format!("{one}?reveal=true")] {
        let message = admin.get(&path).await.is(200).json();
        assert_eq!(message["recipients"][0]["address"], masked);
        assert_eq!(message["sensitive"], false);
    }
    let message = owner.get(&one).await.is(200).json();
    assert_eq!(message["recipients_preview"], json!([masked]));
    assert_eq!(reveals(), 0);
    let message = owner.get(&format!("{one}?reveal=true")).await.json();
    assert_eq!(message["recipients"][0]["address"], "canary-1@example.net");
    assert_eq!(message["sensitive"], true);
    assert_eq!(reveals(), 1);
    let list = owner.get("/api/v1/messages?reveal=true").await.json();
    let preview = &list["items"][0]["recipients_preview"];
    assert_eq!(*preview, json!(["canary-1@example.net"]));
    assert_eq!(reveals(), 2);
}

#[tokio::test]
async fn a_timeline_lists_internal_steps_only_when_asked() {
    let site = site().await;
    site.furnish(1);
    {
        let mut rows = site.admin.rows();
        let events = rows.timeline.get_mut(&message_id(1)).unwrap();
        let mut leased = events[0].clone();
        leased.id = EventId::new(fixture::START, [200; 10]);
        leased.kind = "job_state".to_owned();
        leased.detail = json!({ "from": "queued", "to": "leased" });
        events.push(leased);
    }
    let viewer = site.user(1, BuiltinRole::Viewer, workspace(1), None).await;
    let path = format!("/api/v1/messages/{}/timeline", message_id(1));
    let short = viewer.get(&path).await.is(200).json();
    assert_eq!(short["items"].as_array().unwrap().len(), 1);
    assert_eq!(short["items"][0]["kind"], "accepted");
    let full = viewer.get(&format!("{path}?bookkeeping=true")).await;
    let full = full.is(200).json();
    assert_eq!(full["items"][1]["summary"], "job state");
}

#[tokio::test]
async fn a_new_installation_is_ready_but_not_for_live_traffic() {
    let site = site().await;
    let browser = site.browser();
    browser.get("/healthz").await.is(200);
    let ready = browser.get("/readyz").await.is(200).json();
    assert_eq!(
        (&ready["ready"], &ready["live_traffic_ready"]),
        (&json!(true), &json!(false))
    );
    site.furnish(1);
    let ready = browser.get("/readyz").await.is(200).json();
    assert_eq!(ready["live_traffic_ready"], true);
    for check in ready["checks"].as_array().unwrap() {
        assert_eq!(check["status"], "passed", "{check}");
    }
}

#[tokio::test]
async fn answers_carry_security_headers_and_request_ids() {
    let site = site().await;
    let browser = site.browser();
    let mut ids = std::collections::BTreeSet::new();
    for path in [
        "/",
        "/healthz",
        "/api/v1/setup",
        "/api/v1/nothing",
        "/api/v1/session",
    ] {
        let request = browser
            .request(Method::GET, path)
            .header("x-request-id", "mine");
        let reply = browser.send(request).await;
        let policy = reply.header("content-security-policy");
        assert!(
            policy.starts_with("default-src 'none'; script-src 'self';"),
            "{policy}"
        );
        assert!(!policy.contains("unsafe"), "{policy}");
        assert_eq!(reply.header("x-content-type-options"), "nosniff");
        assert_eq!(reply.header("x-frame-options"), "DENY");
        assert_eq!(reply.header("referrer-policy"), "no-referrer");
        assert!(reply.header("x-request-id").starts_with("req_"));
        ids.insert(reply.header("x-request-id").to_owned());
        if path != "/" {
            assert_eq!(reply.header("cache-control"), "no-store", "{path}");
        }
    }
    assert_eq!(ids.len(), 5);
}

#[tokio::test]
async fn unknown_paths_and_methods_are_problems() {
    let site = site().await;
    let browser = site.browser();
    browser
        .get("/api/v1/nothing")
        .await
        .problem(404, "not_found");
    browser.get("/v1/nothing").await.problem(404, "not_found");
    let reply = browser
        .delete("/api/v1/providers")
        .await
        .problem(405, "not_found");
    assert_eq!(reply.header("allow"), "GET,HEAD");
    let description = browser.get("/api/v1/openapi.json").await.is(200);
    assert_eq!(description.text, mailculvert_http::openapi());
}

#[tokio::test]
async fn the_dashboard_answers_its_own_routes_only() {
    let site = site().await;
    let browser = site.browser();
    let index = browser.get("/").await.is(200);
    assert!(index.header("content-type").starts_with("text/html"));
    for path in [
        "/messages",
        "/messages/msg_1",
        "/accounts?project=x",
        "/setup",
    ] {
        assert_eq!(browser.get(path).await.is(200).text, index.text, "{path}");
    }
    for path in ["/assets/missing.js", "/favicon.ico", "/assets/", "/.env"] {
        browser.get(path).await.problem(404, "not_found");
    }
    browser.delete("/messages").await.problem(404, "not_found");
    let Some((_, script)) = index.text.split_once("src=\"/assets/") else {
        // Built without web/dist: the page has to say so.
        assert!(index.text.contains("no dashboard"));
        return;
    };
    assert_eq!(index.header("cache-control"), "no-cache");
    let script = script.split('"').next().unwrap();
    let script = browser.get(&format!("/assets/{script}")).await.is(200);
    assert_eq!(
        script.header("cache-control"),
        "max-age=31536000, immutable"
    );
    assert!(script.header("content-type").contains("javascript"));
    let policy = index.header("content-security-policy");
    assert!(
        policy.contains("style-src 'self' 'sha256-"),
        "Sonner's style: {policy}"
    );
}

#[tokio::test]
async fn overload_is_refused_at_once_but_health_still_answers() {
    let none = |config: &mut mailculvert_http::Config| {
        config.max_requests = 0;
        config.max_public_requests = 0;
    };
    let site = site_with(none, None).await;
    let browser = site.browser();
    let app = site.application(site.api_key(1, 1, |_| {}));
    for reply in [
        browser.get("/api/v1/setup").await,
        app.get(&format!("/v1/messages/{}", message_id(1))).await,
    ] {
        let reply = reply.problem(503, "capacity_exhausted");
        assert_eq!(reply.header("retry-after"), "1");
    }
    browser.get("/healthz").await.is(200);
}
