//! The metric events in the outbox: flat JSON objects with a `kind`. Fields that are not listed here are
//! ignored. An event that cannot be read is counted as a gap and never stops the ones behind it.

use mailculvert_domain::{
    id::{AccountId, ProjectId, WorkspaceId},
    quota::Provider,
    state::{AttemptOutcome, RecipientState},
    submission::{Environment, MessageClass},
    time::Timestamp,
};
use serde::{Deserialize, Deserializer};

use crate::catalogue::Ingress;

impl<'de> Deserialize<'de> for Ingress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
        code.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct Place {
    pub workspace: WorkspaceId,
    pub project: ProjectId,
    pub environment: Environment,
    pub class: MessageClass,
    pub ingress: Ingress,
}

/// The account behind an attempt or an acceptance.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
pub(crate) struct Through {
    pub account: AccountId,
    #[cfg_attr(test, serde(serialize_with = "code"))]
    pub provider: Provider,
    /// Whether this account reported deliveries when the attempt was made.
    pub reports_delivery: bool,
}

#[cfg(test)]
fn code<S: serde::Serializer>(provider: &Provider, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(provider.as_str())
}

/// Why there was an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
#[serde(rename_all = "snake_case")]
pub(crate) enum Trigger {
    First,
    /// The next part of a long recipient list. None of its recipients were tried before.
    Batch,
    /// Recipients of an earlier attempt again, through the same account.
    Retry,
    /// The same through another account.
    Fallback,
}

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum MetricEvent {
    /// Written with the message. A replay is a message of its own.
    MessageAccepted {
        #[serde(flatten)]
        place: Place,
        recipients: u32,
        replay: bool,
        at: Timestamp,
    },
    AttemptFinished {
        #[serde(flatten)]
        place: Place,
        #[serde(flatten)]
        through: Through,
        outcome: AttemptOutcome,
        trigger: Trigger,
        recipients: u32,
        accepted: u32,
        /// When the job was due. `None` when the attempt followed another one under the same lease.
        due_at: Option<Timestamp>,
        /// The later one of acceptance and the requested send time.
        ready_at: Timestamp,
        started_at: Timestamp,
        finished_at: Timestamp,
    },
    /// Recipients of one message that changed into the same state, once for each change.
    RecipientsChanged {
        #[serde(flatten)]
        place: Place,
        /// The account that accepted them, `None` before that.
        #[serde(flatten)]
        through: Option<Through>,
        state: RecipientState,
        recipients: u32,
        /// When the provider accepted them, for `provider_accepted` and everything after it. For any
        /// other state the time of the change.
        at: Timestamp,
        ready_at: Timestamp,
        /// The provider's own time, for a change that it reported.
        occurred_at: Option<Timestamp>,
    },
    /// Left by the outbox in place of events it had to drop.
    Gap {
        from: Timestamp,
        to: Timestamp,
        events: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACE: &str = r#""workspace":"wsp_00000000000000000000000001","project":"prj_00000000000000000000000001",
        "environment":"production","class":"otp","ingress":"connector""#;
    const THROUGH: &str =
        r#""account":"acc_00000000000000000000000001","provider":"ses","reports_delivery":true"#;

    /// The bodies as `mailculvert-store` writes them (journal.rs, dispatch.rs, outbox.rs). An event that
    /// does not fit becomes a gap, so a change on either side has to fail here.
    #[test]
    fn reads_what_the_critical_store_writes() {
        let read = |fields: &str| serde_json::from_str::<MetricEvent>(&format!("{{{fields}}}"));
        let accepted =
            format!(r#""kind":"message_accepted",{PLACE},"recipients":2,"replay":false,"at":5"#);
        assert!(matches!(
            read(&accepted).unwrap(),
            MetricEvent::MessageAccepted { recipients: 2, .. }
        ));
        for trigger in ["first", "batch", "retry", "fallback"] {
            let attempt = format!(
                r#""kind":"attempt_finished",{PLACE},{THROUGH},"outcome":"partial","trigger":"{trigger}",
                "recipients":3,"accepted":1,"due_at":null,"ready_at":1,"started_at":2,"finished_at":3"#
            );
            assert!(matches!(
                read(&attempt).unwrap(),
                MetricEvent::AttemptFinished { due_at: None, .. }
            ));
        }
        let changed = r#""kind":"recipients_changed","recipients":1,"at":3,"ready_at":1"#;
        let sending = format!(r#"{changed},{PLACE},"state":"sending","occurred_at":null"#);
        assert!(matches!(
            read(&sending).unwrap(),
            MetricEvent::RecipientsChanged { through: None, .. }
        ));
        let delivered =
            format!(r#"{changed},{PLACE},{THROUGH},"state":"delivered","occurred_at":4"#);
        assert!(matches!(
            read(&delivered).unwrap(),
            MetricEvent::RecipientsChanged {
                through: Some(_),
                occurred_at: Some(_),
                ..
            }
        ));
        assert!(matches!(
            read(r#""kind":"gap","from":1,"to":2,"events":3"#).unwrap(),
            MetricEvent::Gap { events: 3, .. }
        ));
    }
}
