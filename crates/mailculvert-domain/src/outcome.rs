//! What an application can hear about its mail after it was accepted.

use crate::{error::codes, state::RecipientState};

codes! {
    #[derive(PartialOrd, Ord)]
    OutcomeEvent {
        /// The gateway has given up, or never sent it. The state says why.
        Failed = "failed",
        ProviderAccepted = "provider_accepted",
        Delivered = "delivered",
        /// After a provider had accepted it.
        Bounced = "bounced",
        Complained = "complained",
    }
}

impl OutcomeEvent {
    /// `None` for a state that is not the end of anything.
    pub const fn of(state: RecipientState) -> Option<Self> {
        use RecipientState as S;
        Some(match state {
            S::Rejected | S::Suppressed | S::Expired | S::Cancelled | S::Dead => Self::Failed,
            S::ProviderAccepted => Self::ProviderAccepted,
            S::Delivered => Self::Delivered,
            S::Bounced => Self::Bounced,
            S::Complained => Self::Complained,
            S::Queued | S::Sending | S::Deferred | S::Unknown => return None,
        })
    }

    /// Somebody did not get the message, or did not want it.
    pub const fn is_trouble(self) -> bool {
        matches!(self, Self::Failed | Self::Bounced | Self::Complained)
    }
}
