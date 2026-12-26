//! What providers report about messages after they took them (architecture section 3).

use mailculvert_domain::{
    id::AccountId, state::ProviderEvent, submission::EmailAddress, time::Timestamp,
};

use crate::ports::{BoxFuture, StoreError};

/// One thing that happened to one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookEvent {
    /// Stays the same when the provider repeats the call, and differs between recipients.
    pub id: String,
    /// What the send reported as `upstream_id`.
    pub upstream_id: Option<String>,
    /// `None` when the provider does not say whom the event concerns. It is history then.
    pub recipient: Option<EmailAddress>,
    pub kind: EventKind,
    pub at: Timestamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// The provider starts to deliver.
    Sent,
    Delivered,
    /// Not delivered yet; the provider keeps trying.
    Deferred,
    /// The provider has given up.
    Bounced(BounceClass),
    /// The provider never tried: the recipient is suppressed, or the content refused.
    Dropped,
    Complained,
    Unsubscribed,
    Opened,
    Clicked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceClass {
    Permanent,
    Transient,
    Undetermined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown kind of event")]
pub struct UnknownEventKind;

impl EventKind {
    const ALL: [Self; 11] = [
        Self::Sent,
        Self::Delivered,
        Self::Deferred,
        Self::Bounced(BounceClass::Permanent),
        Self::Bounced(BounceClass::Transient),
        Self::Bounced(BounceClass::Undetermined),
        Self::Dropped,
        Self::Complained,
        Self::Unsubscribed,
        Self::Opened,
        Self::Clicked,
    ];

    /// How the event changes the recipient; `None` for history only.
    pub const fn effect(self) -> Option<ProviderEvent> {
        match self {
            Self::Sent => Some(ProviderEvent::ProviderAccepted),
            Self::Delivered => Some(ProviderEvent::Delivered),
            Self::Bounced(_) | Self::Dropped => Some(ProviderEvent::Bounced),
            Self::Complained => Some(ProviderEvent::Complained),
            Self::Deferred | Self::Unsubscribed | Self::Opened | Self::Clicked => None,
        }
    }

    /// The recipient gets no more mail from the project. A bounce that may pass, and a message that the
    /// provider itself held back, are no reason for that.
    pub const fn suppresses(self) -> bool {
        matches!(
            self,
            Self::Bounced(BounceClass::Permanent) | Self::Complained | Self::Unsubscribed
        )
    }

    /// As stored, and the reason of what the event causes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Deferred => "deferred",
            Self::Bounced(BounceClass::Permanent) => "hard_bounce",
            Self::Bounced(BounceClass::Transient) => "soft_bounce",
            Self::Bounced(BounceClass::Undetermined) => "bounce",
            Self::Dropped => "dropped",
            Self::Complained => "complaint",
            Self::Unsubscribed => "unsubscribe",
            Self::Opened => "opened",
            Self::Clicked => "clicked",
        }
    }
}

impl std::str::FromStr for EventKind {
    type Err = UnknownEventKind;

    fn from_str(text: &str) -> Result<Self, UnknownEventKind> {
        let mut all = Self::ALL.into_iter();
        all.find(|kind| kind.as_str() == text)
            .ok_or(UnknownEventKind)
    }
}

pub trait ProviderEventStore: Send + Sync + 'static {
    /// Stores what the provider of `account` reported, and applies it: the states of the recipients, a
    /// hold that is over, and the suppression list of the project. A repeated event changes nothing. One
    /// that comes before the result of its attempt is kept, and applied together with the result.
    ///
    /// The provider may hear that its call succeeded only after this returned. After an error some of the
    /// events may be stored already; the provider repeats the call, and only the others are added.
    fn record_events<'a>(
        &'a self,
        account: AccountId,
        events: &'a [WebhookEvent],
        now: Timestamp,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
}
