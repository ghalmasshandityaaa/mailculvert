//! The overview, the audit trail, the log, sending domains, kept searches and the content of messages.

use std::collections::BTreeMap;

use mailculvert_app::insight;
use mailculvert_domain::{
    state::{AccountState, AttemptOutcome},
    submission::MessageClass,
    time::Timestamp,
};
use mailculvert_metrics::Trouble;
use serde::Serialize;
use serde_json::{Map, Value};
use utoipa::ToSchema;

use super::{code, operate::QuotaLimit, texts, time};

// Provider events -------------------------------------------------------------------------

// Does not derive `Debug`, because of the address.
#[derive(Serialize, ToSchema)]
pub struct AccountEvents {
    /// The provider can report events.
    pub supported: bool,
    /// Its calls can be checked, so they are taken.
    pub configured: bool,
    /// Enter this at the provider. Keep it private: its last part is a secret.
    pub address: String,
    #[schema(required)]
    pub last_event_at: Option<String>,
    /// Calls that were refused since the gateway started. Some of them can come from anybody.
    pub refused_calls: u64,
    #[schema(required)]
    pub sns_topics: Option<String>,
    /// For `If-Match`.
    pub version: i64,
}

impl AccountEvents {
    pub fn new(public_url: &str, setup: insight::EventSetup) -> Self {
        let account = setup.account;
        let base = public_url.trim_end_matches('/');
        let topics = account.settings.get("sns_topics").and_then(Value::as_str);
        Self {
            supported: account.supports_events(),
            configured: account.takes_events(),
            address: format!("{base}/webhooks/{}/{}", account.id, setup.path.expose()),
            last_event_at: account.last_event_at.map(time),
            refused_calls: setup.refused_calls,
            sns_topics: topics.map(str::to_owned),
            version: account.version,
        }
    }
}

// Overview --------------------------------------------------------------------------------

/// Messages that were accepted in the period, each once, by its state now. The parts add up to `accepted`.
#[derive(Debug, Serialize, ToSchema)]
pub struct MessageCounts {
    pub from: String,
    pub to: String,
    pub accepted: u64,
    /// The provider said so.
    pub delivered: u64,
    /// A provider took them, and has not said more. This is not delivery.
    pub provider_accepted: u64,
    /// Accepted for some recipients, and failed for others.
    pub partial: u64,
    pub failed: u64,
    pub unknown: u64,
    pub waiting: u64,
    /// The same by exact state.
    pub states: BTreeMap<&'static str, u64>,
}

impl MessageCounts {
    fn new(period: insight::OverviewPeriod, counts: insight::MessageCounts) -> Self {
        Self {
            from: time(period.from),
            to: time(period.to),
            accepted: counts.accepted,
            delivered: counts.delivered,
            provider_accepted: counts.provider_accepted,
            partial: counts.partial,
            failed: counts.failed,
            unknown: counts.unknown,
            waiting: counts.waiting,
            states: counts.states,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WaitingClass {
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    pub messages: u64,
    /// When the oldest one was accepted.
    pub oldest_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BlockedAccount {
    pub id: String,
    pub name: String,
    pub provider: String,
    #[schema(value_type = code::AccountState)]
    pub state: AccountState,
    pub blocked_reasons: Vec<String>,
}

/// `GET /api/v1/messages` with this `account_id` and `outcome` lists the messages.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountTrouble {
    pub account_id: String,
    pub account_name: String,
    #[schema(value_type = code::AttemptOutcome)]
    pub outcome: AttemptOutcome,
    pub attempts: u64,
    pub messages: u64,
    pub last_at: String,
}

/// Something is wrong with the gateway itself, while mail goes on.
#[derive(Debug, Serialize, ToSchema)]
pub struct KnownProblem {
    /// Stable: `metrics_unavailable`, `metrics_lost` or `audit_chain_broken`.
    pub name: &'static str,
    pub detail: &'static str,
    pub since: String,
}

impl KnownProblem {
    pub fn metrics((since, trouble): (Timestamp, Trouble)) -> Self {
        let (name, detail) = match trouble {
            Trouble::Unavailable => (
                "metrics_unavailable",
                "The metrics database does not answer. Mail goes on, and the numbers follow when it is back.",
            ),
            Trouble::Lost => (
                "metrics_lost",
                "The metrics database is gone. Mail goes on. Put it back, or start over with an empty one.",
            ),
        };
        Self {
            name,
            detail,
            since: time(since),
        }
    }

    pub fn broken_chain(check: &insight::ChainCheck) -> Self {
        Self {
            name: "audit_chain_broken",
            detail: "Somebody changed or removed entries of the audit trail outside of the gateway.",
            since: time(check.checked_at),
        }
    }
}

/// A part that is null needs a permission that the caller does not have.
#[derive(Debug, Serialize, ToSchema)]
pub struct Overview {
    pub messages: MessageCounts,
    /// The period of the same length right before.
    pub messages_before: MessageCounts,
    pub waiting: Vec<WaitingClass>,
    #[schema(required)]
    pub blocked_accounts: Option<Vec<BlockedAccount>>,
    /// At most a fifth is left.
    #[schema(required)]
    pub low_limits: Option<Vec<QuotaLimit>>,
    pub account_troubles: Vec<AccountTrouble>,
    pub problems: Vec<KnownProblem>,
}

impl Overview {
    pub fn new(found: insight::Overview, problems: Vec<KnownProblem>) -> Self {
        let blocked = |account: insight::BlockedAccount| BlockedAccount {
            id: account.id.to_string(),
            name: account.name,
            provider: account.provider,
            state: account.state,
            blocked_reasons: texts(account.reasons),
        };
        let limits = |limits: Vec<_>| {
            let limits = limits.into_iter();
            limits
                .map(|(limit, shared)| QuotaLimit::new(limit, shared))
                .collect()
        };
        let waiting = found.waiting.into_iter().map(|class| WaitingClass {
            class: class.class,
            messages: class.jobs,
            oldest_at: time(class.oldest_at),
        });
        let troubles = found.troubles.into_iter().map(|trouble| AccountTrouble {
            account_id: trouble.account.to_string(),
            account_name: trouble.account_name,
            outcome: trouble.outcome,
            attempts: trouble.attempts,
            messages: trouble.messages,
            last_at: time(trouble.last_at),
        });
        Self {
            messages: MessageCounts::new(found.period, found.current),
            messages_before: MessageCounts::new(found.period.previous(), found.before),
            waiting: waiting.collect(),
            blocked_accounts: found
                .blocked_accounts
                .map(|accounts| accounts.into_iter().map(blocked).collect()),
            low_limits: found.low_limits.map(limits),
            account_troubles: troubles.collect(),
            problems,
        }
    }
}

// Audit trail -----------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditTrailEntry {
    /// The number in the chain.
    pub seq: i64,
    pub id: String,
    pub at: String,
    /// `user`, `service_account`, `credential`, or `console` for a command on the server.
    pub actor_kind: String,
    pub actor_id: String,
    #[schema(required)]
    pub workspace_id: Option<String>,
    #[schema(required)]
    pub project_id: Option<String>,
    pub action: String,
    /// The identifier of what was changed.
    pub resource: String,
    #[schema(required, value_type = Option<BTreeMap<String, Value>>)]
    pub before: Option<Value>,
    #[schema(required, value_type = Option<BTreeMap<String, Value>>)]
    pub after: Option<Value>,
    #[schema(required)]
    pub source: Option<String>,
    #[schema(required)]
    pub request_id: Option<String>,
}

impl From<insight::TrailEntry> for AuditTrailEntry {
    fn from(entry: insight::TrailEntry) -> Self {
        // Always an object, also when somebody wrote something else into the database.
        let object = |value: Option<Value>| match value {
            None | Some(Value::Object(_)) => value,
            Some(other) => Some(serde_json::json!({ "value": other })),
        };
        Self {
            seq: entry.seq,
            id: entry.id,
            at: time(entry.at),
            actor_kind: entry.actor_kind,
            actor_id: entry.actor_id,
            workspace_id: entry.workspace_id,
            project_id: entry.project_id,
            action: entry.action,
            resource: entry.resource,
            before: object(entry.before),
            after: object(entry.after),
            source: entry.source,
            request_id: entry.request_id,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditChainCheck {
    pub checked_at: String,
    pub duration_ms: f64,
    pub intact: bool,
    /// Null for a broken chain.
    #[schema(required)]
    pub entries: Option<u64>,
    /// The first number at which the chain does not hold.
    #[schema(required)]
    pub broken_at: Option<i64>,
    /// Retention has removed the entries up to this time. Null when all are there.
    #[schema(required)]
    pub removed_until: Option<String>,
}

impl From<insight::ChainCheck> for AuditChainCheck {
    fn from(check: insight::ChainCheck) -> Self {
        Self {
            checked_at: time(check.checked_at),
            duration_ms: check.duration.as_secs_f64() * 1000.0,
            intact: check.result.is_ok(),
            entries: check.result.ok(),
            broken_at: check.result.err(),
            removed_until: check.removed_until.map(time),
        }
    }
}

// Log -------------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct LogEntry {
    pub seq: u64,
    pub at: String,
    /// `error`, `warn`, `info`, `debug` or `trace`.
    pub level: &'static str,
    pub target: String,
    /// Stable, such as `account.created`. Empty for an event of a library.
    pub event: String,
    #[schema(value_type = BTreeMap<String, Value>)]
    pub fields: Map<String, Value>,
}

pub const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

impl From<&insight::LogEvent> for LogEntry {
    fn from(event: &insight::LogEvent) -> Self {
        let level = usize::from(event.level.clamp(1, 5)) - 1;
        Self {
            seq: event.seq,
            at: time(event.at),
            level: LEVELS[level],
            target: event.target.clone(),
            event: event.event.clone(),
            fields: event.fields.clone(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecentLogs {
    /// Newest first.
    pub items: Vec<LogEntry>,
    #[schema(required)]
    pub next_cursor: Option<String>,
    /// Events that never reached the log files or the standard output, because writing was too slow.
    pub dropped_events: u64,
    /// How far back this view goes. The files in the data directory go further.
    #[schema(required)]
    pub kept_from: Option<String>,
}

// Sending domains -------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct DnsRecord {
    pub name: String,
    /// `txt`, `cname` or `mx`.
    pub kind: String,
    /// Null when it is particular to the account at the provider.
    #[schema(required)]
    pub value: Option<String>,
    #[schema(required)]
    pub note: Option<String>,
}

impl From<insight::DomainRecord> for DnsRecord {
    fn from(record: insight::DomainRecord) -> Self {
        Self {
            name: record.name,
            kind: record.kind,
            value: record.value,
            note: record.note,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DnsFinding {
    /// `spf`, `dkim`, `dmarc`, `mx` or `return_path`.
    pub check: String,
    /// `pass`, `warn`, `fail` or `unknown`.
    pub status: String,
    pub code: String,
    pub name: String,
    /// As found in DNS: text that anybody can have written.
    #[schema(required)]
    pub record: Option<String>,
    pub message: String,
    #[schema(required)]
    pub publish: Option<DnsRecord>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderDnsRecords {
    pub provider: String,
    pub records: Vec<DnsRecord>,
    pub sources: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DomainReport {
    pub checked_at: String,
    pub age_seconds: u64,
    pub selectors: Vec<String>,
    pub findings: Vec<DnsFinding>,
    pub setup: Vec<ProviderDnsRecords>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SendingDomain {
    /// Whose accounts send for it. Null for accounts that the instance shares.
    #[schema(required)]
    pub workspace_id: Option<String>,
    pub domain: String,
    pub providers: Vec<String>,
    /// Null before the first diagnosis.
    #[schema(required)]
    pub report: Option<DomainReport>,
}

impl SendingDomain {
    pub fn new(found: insight::SendingDomain, now: Timestamp) -> Self {
        let report = found.report.map(|report| DomainReport {
            checked_at: time(report.checked_at),
            age_seconds: now.since(report.checked_at).as_secs(),
            selectors: report.selectors,
            findings: report
                .check
                .findings
                .into_iter()
                .map(|finding| DnsFinding {
                    check: finding.check,
                    status: finding.status,
                    code: finding.code,
                    name: finding.name,
                    record: finding.record,
                    message: finding.message,
                    publish: finding.publish.map(Into::into),
                })
                .collect(),
            setup: report
                .check
                .setup
                .into_iter()
                .map(|setup| ProviderDnsRecords {
                    provider: setup.provider,
                    records: setup.records.into_iter().map(Into::into).collect(),
                    sources: setup.sources,
                })
                .collect(),
        });
        Self {
            workspace_id: found.workspace.map(|id| id.to_string()),
            domain: found.domain.as_str().to_owned(),
            providers: found
                .providers
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect(),
            report,
        }
    }
}

// Kept searches and content ---------------------------------------------------------------

// Does not derive `Debug`, because the filter can name a recipient.
#[derive(Serialize, ToSchema)]
pub struct SavedFilter {
    pub id: String,
    pub name: String,
    /// Parameters for `GET /api/v1/messages`.
    pub filter: BTreeMap<String, String>,
    pub created_at: String,
}

impl From<insight::SavedFilter> for SavedFilter {
    fn from(saved: insight::SavedFilter) -> Self {
        Self {
            id: saved.id.to_string(),
            name: saved.name,
            filter: serde_json::from_str(saved.filter.expose()).unwrap_or_default(),
            created_at: time(saved.created_at),
        }
    }
}

// The content of messages does not derive `Debug` anywhere here.
#[derive(Serialize, ToSchema)]
pub struct MessageHeader {
    pub name: String,
    pub value: String,
}

#[derive(Serialize, ToSchema)]
pub struct MessageAttachment {
    #[schema(required)]
    pub name: Option<String>,
    #[schema(required)]
    pub content_type: Option<String>,
    pub size_bytes: u64,
}

#[derive(Serialize, ToSchema)]
pub struct MessageContent {
    #[schema(required)]
    pub subject: Option<String>,
    pub headers: Vec<MessageHeader>,
    #[schema(required)]
    pub text: Option<String>,
    /// A document without scripts, styles, forms, links and pictures. Show it only as `srcdoc` of a frame
    /// with an empty `sandbox` all the same.
    #[schema(required)]
    pub html: Option<String>,
    /// Pictures that were left out of `html`.
    pub blocked_images: u32,
    pub attachments: Vec<MessageAttachment>,
    /// Something was too long to be shown whole.
    pub truncated: bool,
}

impl From<insight::MessageContent> for MessageContent {
    fn from(content: insight::MessageContent) -> Self {
        let headers = content.headers.into_iter();
        let attachments = content.attachments.into_iter();
        Self {
            subject: content.subject,
            headers: headers
                .map(|(name, value)| MessageHeader { name, value })
                .collect(),
            text: content.text,
            html: content.html,
            blocked_images: content.blocked_images,
            attachments: attachments
                .map(|attachment| MessageAttachment {
                    name: attachment.name,
                    content_type: attachment.content_type,
                    size_bytes: attachment.size_bytes,
                })
                .collect(),
            truncated: content.truncated,
        }
    }
}
