//! What the API returns. Names and shapes follow `docs/api-contract.md`; the dashboard's types are
//! checked against the schema of these.

use std::collections::BTreeMap;

use mailculvert_app::{admin, identity, ports};
use mailculvert_domain::{
    permission::{Grant, Role, Scope, ScopeColumns},
    routing::AccountKind,
    state::{AccountHealth, AccountState, BreakerState, MessageState, RecipientState},
    submission::{EmailAddress, EnvelopeSender, Environment, MessageClass},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

/// Schemas of the domain's code enums, which know nothing about OpenAPI.
pub mod code {
    use mailculvert_domain::{state, submission};
    use utoipa::{
        PartialSchema, ToSchema,
        openapi::{ObjectBuilder, RefOr, Schema, schema::Type},
    };

    macro_rules! codes {
        ($($name:ident: $source:path;)+) => {$(
            pub struct $name;

            impl PartialSchema for $name {
                fn schema() -> RefOr<Schema> {
                    use $source as Source;
                    let codes = Source::ALL.iter().map(|code| code.as_str());
                    ObjectBuilder::new().schema_type(Type::String).enum_values(Some(codes)).into()
                }
            }

            impl ToSchema for $name {}
        )+};
    }

    codes! {
        Environment: submission::Environment;
        MessageClass: submission::MessageClass;
        DeliveryMode: submission::DeliveryMode;
        AccountState: state::AccountState;
        AccountHealth: state::AccountHealth;
        BreakerState: state::BreakerState;
        MessageState: state::MessageState;
        RecipientState: state::RecipientState;
    }
}

/// RFC 3339 in UTC with microseconds.
pub fn time(at: Timestamp) -> String {
    let at = jiff::Timestamp::from_microsecond(at.as_micros());
    let at = at.unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    at.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

fn texts<T: ToString>(items: impl IntoIterator<Item = T>) -> Vec<String> {
    items.into_iter().map(|item| item.to_string()).collect()
}

// Setup, sessions, projects -------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SetupState {
    NeedsAdmin,
    NeedsAccount,
    NeedsCredential,
    NeedsTest,
    Complete,
}

impl From<admin::SetupState> for SetupState {
    fn from(state: admin::SetupState) -> Self {
        match state {
            admin::SetupState::NeedsAccount => Self::NeedsAccount,
            admin::SetupState::NeedsCredential => Self::NeedsCredential,
            admin::SetupState::NeedsTest => Self::NeedsTest,
            admin::SetupState::Complete => Self::Complete,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Setup {
    pub state: SetupState,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct User {
    pub id: String,
    pub email: String,
    pub display_name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionGrant {
    pub role: String,
    /// Empty for the whole instance; otherwise `workspace_id`, `project_id`, `environment` and
    /// `resource_id`, as far as they narrow the grant.
    pub scope: BTreeMap<&'static str, String>,
    pub permissions: Vec<String>,
    #[schema(required)]
    pub expires_at: Option<String>,
}

impl From<&Grant> for SessionGrant {
    fn from(grant: &Grant) -> Self {
        let columns = ScopeColumns::from(grant.scope());
        let scope = [
            ("workspace_id", columns.workspace.map(|id| id.to_string())),
            ("project_id", columns.project.map(|id| id.to_string())),
            ("environment", columns.environment.map(|e| e.to_string())),
            ("resource_id", columns.resource.map(|id| id.to_string())),
        ];
        let scope = scope.into_iter().filter_map(|(k, v)| Some((k, v?)));
        Self {
            role: match grant.role() {
                Role::Builtin(role) => role.to_string(),
                Role::Custom(role) => role.name().to_owned(),
            },
            scope: scope.collect(),
            permissions: texts(grant.role().permissions().iter()),
            expires_at: grant.expires_at().map(time),
        }
    }
}

// Does not derive `Debug`, because of the token.
#[derive(Serialize, ToSchema)]
pub struct Session {
    pub user: User,
    /// Send it back as `X-CSRF-Token` with every request that changes something.
    pub csrf_token: String,
    pub verified_at: String,
    /// Only those in force.
    pub grants: Vec<SessionGrant>,
}

impl From<&identity::Session> for Session {
    fn from(session: &identity::Session) -> Self {
        Self {
            user: User {
                id: session.user.id.to_string(),
                email: session.user.email.clone(),
                display_name: session.user.display_name.clone(),
            },
            csrf_token: session.csrf_token().to_owned(),
            verified_at: time(session.verified_at),
            grants: session.caller.grants().map(SessionGrant::from).collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Project {
    pub id: String,
    pub workspace_id: String,
    pub name: String,
    #[schema(value_type = Vec<code::Environment>)]
    pub environments: Vec<Environment>,
}

// Providers and accounts ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProviderFieldKind {
    Text,
    Number,
    Select,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderOption {
    pub value: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderField {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: ProviderFieldKind,
    pub required: bool,
    /// Send it in `secrets`, not in `settings`.
    pub secret: bool,
    /// The choice of the field `transport` that this one exists for. Null for every choice.
    #[schema(required)]
    pub transport: Option<&'static str>,
    pub options: Vec<ProviderOption>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderManifest {
    pub kind: &'static str,
    pub name: &'static str,
    pub transports: Vec<&'static str>,
    pub fields: Vec<ProviderField>,
    pub capture_only: bool,
    pub verification: &'static str,
}

impl From<&admin::ProviderManifest> for ProviderManifest {
    fn from(manifest: &admin::ProviderManifest) -> Self {
        let fields = manifest.fields.iter().map(|field| {
            let (kind, options) = match field.kind {
                admin::FieldKind::Text => (ProviderFieldKind::Text, &[][..]),
                admin::FieldKind::Port => (ProviderFieldKind::Number, &[][..]),
                admin::FieldKind::Select(options) => (ProviderFieldKind::Select, options),
            };
            let options = options.iter();
            ProviderField {
                name: field.name,
                label: field.label,
                kind,
                required: field.required,
                secret: field.secret,
                transport: field.transport,
                options: options
                    .map(|(value, label)| ProviderOption { value, label })
                    .collect(),
            }
        });
        Self {
            kind: manifest.kind,
            name: manifest.name,
            transports: manifest.transports.to_vec(),
            fields: fields.collect(),
            capture_only: manifest.capture_only,
            verification: manifest.verification,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountSender {
    pub pattern: String,
    #[schema(required)]
    pub verified_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Account {
    pub id: String,
    /// Null for an account shared by the instance.
    #[schema(required)]
    pub workspace_id: Option<String>,
    pub provider: String,
    pub name: String,
    #[schema(value_type = code::AccountState)]
    pub state: AccountState,
    #[schema(value_type = code::AccountHealth)]
    pub health: AccountHealth,
    #[schema(value_type = code::BreakerState)]
    pub breaker: BreakerState,
    #[schema(value_type = BTreeMap<String, Value>)]
    pub settings: Value,
    /// Names of the secrets that are stored. Their values are never returned.
    pub secrets_set: Vec<String>,
    pub senders: Vec<AccountSender>,
    pub max_concurrency: u32,
    pub capture_only: bool,
    pub version: i64,
    pub blocked_reasons: Vec<String>,
}

impl From<admin::Account> for Account {
    fn from(account: admin::Account) -> Self {
        let senders = account
            .senders
            .iter()
            .map(|(pattern, verified)| AccountSender {
                pattern: String::from(pattern.clone()),
                verified_at: verified.map(time),
            });
        Self {
            id: account.id.to_string(),
            workspace_id: account.workspace.map(|id| id.to_string()),
            provider: account.provider.as_str().to_owned(),
            state: account.state,
            health: match account.breaker {
                BreakerState::Closed => AccountHealth::Healthy,
                BreakerState::HalfOpen => AccountHealth::Degraded,
                BreakerState::Open => AccountHealth::Unhealthy,
            },
            breaker: account.breaker,
            senders: senders.collect(),
            max_concurrency: account.max_concurrency,
            capture_only: account.kind == AccountKind::CaptureOnly,
            version: account.version,
            blocked_reasons: texts(account.blocked_reasons()),
            name: account.name,
            settings: account.settings,
            secrets_set: account.secrets_set,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountTestStep {
    pub name: &'static str,
    pub status: StepStatus,
    pub detail: String,
    pub duration_ms: f64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountTest {
    pub ok: bool,
    pub steps: Vec<AccountTestStep>,
}

impl From<admin::TestReport> for AccountTest {
    fn from(report: admin::TestReport) -> Self {
        let steps = report.steps.into_iter().map(|step| AccountTestStep {
            name: step.name,
            status: match step.status {
                ports::TestStatus::Passed => StepStatus::Passed,
                ports::TestStatus::Failed => StepStatus::Failed,
                ports::TestStatus::Skipped => StepStatus::Skipped,
            },
            detail: step.detail,
            duration_ms: step.duration.as_secs_f64() * 1000.0,
        });
        Self {
            ok: report.ok,
            steps: steps.collect(),
        }
    }
}

// Credentials -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Api,
    Smtp,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Credential {
    pub id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    pub kind: CredentialKind,
    pub name: String,
    /// The public half: the SMTP username.
    pub username: String,
    pub allowed_senders: Vec<String>,
    #[schema(value_type = Vec<code::MessageClass>)]
    pub allowed_classes: Vec<MessageClass>,
    pub allowed_networks: Vec<String>,
    pub created_at: String,
    #[schema(required)]
    pub expires_at: Option<String>,
    #[schema(required)]
    pub revoked_at: Option<String>,
}

impl From<admin::Credential> for Credential {
    fn from(credential: admin::Credential) -> Self {
        let senders = credential.allowed_senders.into_iter();
        Self {
            id: credential.id.to_string(),
            project_id: credential.tenant.project.to_string(),
            environment: credential.tenant.environment,
            kind: match credential.kind {
                admin::CredentialKind::Api => CredentialKind::Api,
                admin::CredentialKind::Smtp => CredentialKind::Smtp,
            },
            name: credential.name,
            username: credential.lookup,
            allowed_senders: senders.map(String::from).collect(),
            allowed_classes: credential.allowed_classes,
            allowed_networks: texts(credential.allowed_networks),
            created_at: time(credential.created_at),
            expires_at: credential.expires_at.map(time),
            revoked_at: credential.revoked_at.map(time),
        }
    }
}

/// The addresses that clients should use. Docker may map the ports to others.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct SmtpEndpoint {
    pub host: String,
    pub starttls_port: u16,
    pub tls_port: u16,
}

// Does not derive `Debug`, because of the secret.
#[derive(Serialize, ToSchema)]
pub struct IssuedCredential {
    pub credential: Credential,
    pub username: String,
    /// Shown here once and never again.
    pub secret: String,
    /// Null for an API key.
    #[schema(required)]
    pub smtp_endpoint: Option<SmtpEndpoint>,
}

// Messages --------------------------------------------------------------------------------

/// Shows addresses in full, or as `j***@example.com`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addresses {
    Full,
    Masked,
}

impl Addresses {
    fn show(self, address: &EmailAddress) -> String {
        match self {
            Self::Full => address.as_str().to_owned(),
            Self::Masked => address.masked().to_string(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MessageSummary {
    pub id: String,
    pub submission_id: String,
    #[schema(required)]
    pub parent_message_id: Option<String>,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    #[schema(value_type = code::MessageState)]
    pub state: MessageState,
    pub ingress: String,
    /// Empty for the null sender.
    pub sender: String,
    pub recipients_preview: Vec<String>,
    pub recipient_count: u32,
    pub size_bytes: u64,
    pub created_at: String,
    pub expires_at: String,
    #[schema(required)]
    pub finished_at: Option<String>,
    /// Whether the addresses are complete.
    pub sensitive: bool,
}

impl MessageSummary {
    pub fn new(message: admin::MessageSummary, addresses: Addresses) -> Self {
        let preview = message.recipients_preview.iter();
        Self {
            id: message.id.to_string(),
            submission_id: message.submission_id.to_string(),
            parent_message_id: message.parent_message_id.map(|id| id.to_string()),
            project_id: message.tenant.project.to_string(),
            environment: message.tenant.environment,
            class: message.class,
            state: message.state,
            ingress: message.ingress,
            sender: match &message.sender {
                EnvelopeSender::Null => String::new(),
                EnvelopeSender::Mailbox(address) => addresses.show(address),
            },
            recipients_preview: preview.map(|address| addresses.show(address)).collect(),
            recipient_count: message.recipient_count,
            size_bytes: message.size_bytes,
            created_at: time(message.created_at),
            expires_at: time(message.expires_at),
            finished_at: message.finished_at.map(time),
            sensitive: addresses == Addresses::Full,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Recipient {
    pub id: String,
    pub address: String,
    #[schema(value_type = code::RecipientState)]
    pub state: RecipientState,
    #[schema(required)]
    pub reason: Option<String>,
    #[schema(required)]
    pub smtp_code: Option<u16>,
    #[schema(required)]
    pub enhanced_code: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Message {
    #[serde(flatten)]
    pub summary: MessageSummary,
    pub recipients: Vec<Recipient>,
    pub request_id: String,
    #[schema(required)]
    pub external_message_id: Option<String>,
}

impl Message {
    pub fn new(message: admin::MessageDetail, addresses: Addresses) -> Self {
        let recipients = message.recipients.into_iter().map(|recipient| Recipient {
            id: recipient.id.to_string(),
            address: addresses.show(&recipient.address),
            state: recipient.state,
            reason: recipient.reason,
            smtp_code: recipient.smtp_code,
            enhanced_code: recipient.enhanced_code,
            updated_at: time(recipient.updated_at),
        });
        Self {
            recipients: recipients.collect(),
            request_id: message.request_id.to_string(),
            external_message_id: message.external_message_id,
            summary: MessageSummary::new(message.summary, addresses),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TimelineEvent {
    pub id: String,
    pub at: String,
    pub kind: String,
    #[schema(required)]
    pub recipient_id: Option<String>,
    #[schema(required)]
    pub attempt_id: Option<String>,
    pub summary: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    pub detail: Value,
}

impl From<admin::TimelineEvent> for TimelineEvent {
    fn from(event: admin::TimelineEvent) -> Self {
        Self {
            id: event.id.to_string(),
            at: time(event.at),
            recipient_id: event.recipient_id.map(|id| id.to_string()),
            attempt_id: event.attempt_id.map(|id| id.to_string()),
            summary: summarize(&event.kind, &event.detail),
            kind: event.kind,
            detail: event.detail,
        }
    }
}

/// One sentence for an event of the store's journal. A kind this version does not know keeps its code.
fn summarize(kind: &str, detail: &Value) -> String {
    let words = |field: &str| {
        let code = detail.get(field).and_then(Value::as_str);
        code.map(|code| code.replace('_', " "))
    };
    let because = words("reason").map_or_else(String::new, |reason| format!(": {reason}"));
    match (kind, words("to"), words("outcome")) {
        ("accepted", ..) => "Accepted and stored".to_owned(),
        ("job_state", Some(to), _) => format!("Delivery is now {to}{because}"),
        ("recipient_state", Some(to), _) => format!("A recipient is now {to}{because}"),
        ("attempt_prepared", ..) => "An account was chosen and quota reserved".to_owned(),
        ("attempt_committing", ..) => "Handing the message over to the provider".to_owned(),
        ("attempt_finished", _, Some(outcome)) => format!("The attempt ended: {outcome}"),
        _ => kind.replace('_', " "),
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExcludedAccount {
    pub account_id: String,
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AccountScore {
    pub account_id: String,
    pub score: i64,
}

#[derive(Debug, Default, Serialize, ToSchema)]
pub struct RoutingDecision {
    /// Pools from the outermost to the one that holds the account.
    pub path: Vec<String>,
    pub strategy: String,
    pub excluded: Vec<ExcludedAccount>,
    /// Accounts that would be tried next.
    pub fallback: Vec<String>,
    pub scores: Vec<AccountScore>,
}

/// The parts of the domain's `Decision` that the dashboard shows.
mod stored {
    use serde::Deserialize;

    #[derive(Default, Deserialize)]
    #[serde(default)]
    pub struct Decision {
        pub route: Route,
        pub exclusions: Vec<Exclusion>,
        pub scores: Vec<PoolScores>,
    }

    #[derive(Default, Deserialize)]
    #[serde(default)]
    pub struct Route {
        pub selected: Option<Step>,
        pub fallbacks: Vec<Step>,
    }

    #[derive(Deserialize)]
    pub struct Step {
        pub account: String,
        pub pools: Vec<String>,
    }

    #[derive(Deserialize)]
    pub struct Exclusion {
        pub account: String,
        pub reasons: Vec<String>,
    }

    #[derive(Deserialize)]
    pub struct PoolScores {
        pub pool: String,
        pub strategy: String,
        pub members: Vec<MemberScore>,
    }

    #[derive(Deserialize)]
    pub struct MemberScore {
        pub target: String,
        pub value: Option<i64>,
    }
}

impl RoutingDecision {
    fn new(decision: Value) -> Self {
        let stored: stored::Decision = match serde_json::from_value(decision) {
            Ok(stored) => stored,
            Err(_) => {
                tracing::error!(event = "attempt.decision_unreadable");
                return Self::default();
            }
        };
        let path = stored
            .route
            .selected
            .map_or_else(Vec::new, |step| step.pools);
        let inner = stored
            .scores
            .into_iter()
            .find(|s| path.last() == Some(&s.pool));
        let (strategy, members) =
            inner.map_or_else(Default::default, |pool| (pool.strategy, pool.members));
        let excluded = stored.exclusions.into_iter().filter_map(|exclusion| {
            Some(ExcludedAccount {
                account_id: exclusion.account,
                reason: exclusion.reasons.into_iter().next()?,
            })
        });
        let scores = members.into_iter().filter_map(|member| {
            Some(AccountScore {
                account_id: member.target,
                score: member.value?,
            })
        });
        Self {
            path,
            strategy,
            excluded: excluded.collect(),
            fallback: stored
                .route
                .fallbacks
                .into_iter()
                .map(|s| s.account)
                .collect(),
            scores: scores.collect(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Attempt {
    pub id: String,
    pub ordinal: u32,
    pub account_id: String,
    pub account_name: String,
    pub phase: String,
    #[schema(required)]
    pub outcome: Option<String>,
    #[schema(required)]
    pub upstream_id: Option<String>,
    #[schema(required)]
    pub smtp_code: Option<u16>,
    #[schema(required)]
    pub enhanced_code: Option<String>,
    #[schema(required)]
    pub error: Option<String>,
    pub started_at: String,
    #[schema(required)]
    pub finished_at: Option<String>,
    pub policy_id: String,
    pub policy_version: u32,
    pub decision: RoutingDecision,
}

impl From<admin::AttemptRecord> for Attempt {
    fn from(attempt: admin::AttemptRecord) -> Self {
        Self {
            id: attempt.id.to_string(),
            ordinal: attempt.ordinal,
            account_id: attempt.account_id.to_string(),
            account_name: attempt.account_name,
            phase: attempt.phase.to_string(),
            outcome: attempt.outcome.map(|outcome| outcome.to_string()),
            upstream_id: attempt.upstream_id,
            smtp_code: attempt.smtp_code,
            enhanced_code: attempt.enhanced_code,
            error: attempt.error,
            started_at: time(attempt.started_at),
            finished_at: attempt.finished_at.map(time),
            policy_id: attempt.policy_id.to_string(),
            policy_version: attempt.policy_version,
            decision: RoutingDecision::new(attempt.decision),
        }
    }
}

/// Where a list row lies, for whoever decides about its addresses.
pub fn addresses_for(caller: &identity::Caller, reveal: bool, scope: Scope) -> Addresses {
    if reveal && admin::may_reveal(caller, scope) {
        Addresses::Full
    } else {
        Addresses::Masked
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn times_have_microseconds_and_a_z() {
        let at = Timestamp::from_micros(1_767_225_600_000_001);
        assert_eq!(time(at), "2026-01-01T00:00:00.000001Z");
        assert_eq!(
            time(Timestamp::from_micros(0)),
            "1970-01-01T00:00:00.000000Z"
        );
    }

    #[test]
    fn a_stored_decision_becomes_the_dashboard_form() {
        let decision = RoutingDecision::new(json!({
            "policy": "rte_1", "policy_version": 1, "recipients": [0], "rule": null, "exploration": null, "cursors": {},
            "route": {
                "kind": "send",
                "selected": { "account": "acc_1", "pools": ["pol_1", "pol_2"], "on": null },
                "fallbacks": [{ "account": "acc_2", "pools": ["pol_3"], "on": ["throttled"] }],
            },
            "exclusions": [{ "account": "acc_3", "reasons": ["breaker_open", "quota_exhausted"] }],
            "scores": [
                { "pool": "pol_1", "strategy": "priority", "members": [] },
                { "pool": "pol_2", "strategy": "round_robin", "members": [
                    { "target": "acc_1", "value": 7, "basis": "exact" },
                    { "target": "acc_3", "value": null, "basis": "no_data" },
                ] },
            ],
        }));
        assert_eq!(
            serde_json::to_value(decision).unwrap(),
            json!({
                "path": ["pol_1", "pol_2"], "strategy": "round_robin", "fallback": ["acc_2"],
                "excluded": [{ "account_id": "acc_3", "reason": "breaker_open" }],
                "scores": [{ "account_id": "acc_1", "score": 7 }],
            })
        );
        let denied = RoutingDecision::new(json!({ "route": { "kind": "deny" } }));
        assert!(denied.path.is_empty());
    }

    #[test]
    fn events_read_as_sentences() {
        for (kind, detail, text) in [
            (
                "accepted",
                json!({ "recipients": 1 }),
                "Accepted and stored",
            ),
            (
                "job_state",
                json!({ "from": "leased", "to": "held", "reason": "outcome_unknown" }),
                "Delivery is now held: outcome unknown",
            ),
            (
                "attempt_finished",
                json!({ "outcome": "transient_rejection" }),
                "The attempt ended: transient rejection",
            ),
            ("something_new", json!({}), "something new"),
        ] {
            assert_eq!(summarize(kind, &detail), text);
        }
    }
}
