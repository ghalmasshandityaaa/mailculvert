//! Where applications hear what became of their mail.

use mailculvert_app::outcomes::{self, Destination};
use mailculvert_domain::{outcome::OutcomeEvent, submission::Environment};
use serde::Serialize;
use utoipa::ToSchema;

use super::{code, time};

#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutcomeDestination {
    /// The secret is never shown again.
    Webhook {
        url: String,
        allow_internal_destination: bool,
    },
    Mail {
        from: String,
        to: String,
        /// When somebody confirmed the address. Until then it gets nothing but the code.
        #[schema(required)]
        verified_at: Option<String>,
    },
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OutcomeTarget {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    pub destination: OutcomeDestination,
    #[schema(value_type = Vec<code::OutcomeEvent>)]
    pub events: Vec<OutcomeEvent>,
    pub enabled: bool,
    /// Asked for. It counts while the one who set it up may read addresses.
    pub shows_addresses: bool,
    pub version: i64,
    /// Events that are not delivered yet.
    pub waiting: u64,
    /// Failed calls in a row.
    pub failures: u32,
    /// Why the last call failed. Empty after one that worked.
    #[schema(required)]
    pub problem: Option<String>,
    #[schema(required)]
    pub last_sent_at: Option<String>,
    /// Events that were dropped because they could not be delivered within a day.
    pub lost: u64,
}

impl From<outcomes::OutcomeTarget> for OutcomeTarget {
    fn from(target: outcomes::OutcomeTarget) -> Self {
        let verified_at = target.verified_at.map(time);
        Self {
            id: target.id.to_string(),
            workspace_id: target.tenant.workspace.to_string(),
            project_id: target.tenant.project.to_string(),
            environment: target.tenant.environment,
            destination: match target.destination {
                Destination::Webhook {
                    url,
                    allow_internal,
                    ..
                } => OutcomeDestination::Webhook {
                    url,
                    allow_internal_destination: allow_internal,
                },
                Destination::Mail { from, to } => OutcomeDestination::Mail {
                    from: from.as_str().to_owned(),
                    to: to.as_str().to_owned(),
                    verified_at,
                },
            },
            events: target.events.into_iter().collect(),
            enabled: target.enabled,
            shows_addresses: target.shows_addresses,
            version: target.version,
            waiting: target.health.waiting,
            failures: target.health.failures,
            problem: target.health.problem,
            last_sent_at: target.health.last_sent_at.map(time),
            lost: target.health.lost,
        }
    }
}

// Does not derive `Debug`, because of the secret.
#[derive(Serialize, ToSchema)]
pub struct ChangedTarget {
    pub target: OutcomeTarget,
    /// For checking the signatures. Only when the gateway just made it, and only this once.
    #[schema(required)]
    pub secret: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TargetTest {
    pub ok: bool,
    #[schema(required)]
    pub problem: Option<String>,
}
