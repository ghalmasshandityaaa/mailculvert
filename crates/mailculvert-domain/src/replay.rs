//! What may be sent again as a new message (architecture section 3).
//!
//! The preview and the transaction that creates the replay both ask [`check`], so they cannot disagree.

use crate::{
    error::codes,
    state::{JobState, RecipientState},
    submission::MessageClass,
    time::Timestamp,
};

codes! {
    /// Why a message cannot be replayed.
    ReplayRefusal {
        /// Outside the caller's scopes, or nowhere at all.
        NotFound = "not_found",
        /// It may still be sent by itself, or an unknown outcome has to be resolved first.
        NotFinished = "not_finished",
        /// The earlier replay takes its place. If that one failed too, replay that one.
        AlreadyReplayed = "already_replayed",
        /// Every recipient was accepted, or may have been.
        NothingToReplay = "nothing_to_replay",
        PayloadDeleted = "payload_deleted",
        PayloadDamaged = "payload_damaged",
        /// A one-time code or link that has lapsed. No new expiry can revive it.
        ExpiredForGood = "expired_for_good",
        /// Give a new expiry to replay it.
        Expired = "expired",
        SenderNotAuthorized = "sender_not_authorized",
        /// Every recipient left is on the suppression list.
        RecipientSuppressed = "recipient_suppressed",
        /// The routing policy denies or captures it.
        PolicyDenied = "policy_denied",
        /// The project is archived, or does not use the environment any more.
        ProjectClosed = "project_closed",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayRecipient {
    pub state: RecipientState,
    /// An attempt for it ended as accepted or unknown at any time, whatever happened after that.
    pub was_handed_over: bool,
    pub suppressed: bool,
}

/// The stored facts the decision depends on.
#[derive(Clone, Debug)]
pub struct ReplaySource {
    pub job: JobState,
    pub class: MessageClass,
    pub expires_at: Timestamp,
    pub has_replay: bool,
    pub payload_deleted: bool,
    pub payload_damaged: bool,
    pub sender_allowed: bool,
    /// The project takes new mail in this environment.
    pub project_open: bool,
    pub recipients: Vec<ReplayRecipient>,
}

/// What the operator asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayTerms {
    pub now: Timestamp,
    pub send_at: Option<Timestamp>,
    /// Without it, the replay expires when the original does.
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replay {
    /// Positions of the recipients the new message has, with those that start as `suppressed`.
    pub recipients: Vec<usize>,
    pub send_at: Option<Timestamp>,
    pub expires_at: Timestamp,
}

/// Routing is not checked here, because it depends on live accounts.
pub fn check(source: &ReplaySource, terms: ReplayTerms) -> Result<Replay, ReplayRefusal> {
    if !source.job.is_terminal() {
        return Err(ReplayRefusal::NotFinished);
    }
    if source.has_replay {
        return Err(ReplayRefusal::AlreadyReplayed);
    }
    let left: Vec<usize> = source
        .recipients
        .iter()
        .enumerate()
        .filter(|(_, r)| never_handed_over(r))
        .map(|(position, _)| position)
        .collect();
    if left.is_empty() {
        return Err(ReplayRefusal::NothingToReplay);
    }
    if !source.project_open {
        return Err(ReplayRefusal::ProjectClosed);
    }
    if source.payload_deleted {
        return Err(ReplayRefusal::PayloadDeleted);
    }
    if source.payload_damaged {
        return Err(ReplayRefusal::PayloadDamaged);
    }

    let due_at = terms.send_at.unwrap_or(terms.now).max(terms.now);
    let expires_at = if source.class.is_urgent() {
        if source.expires_at <= due_at {
            return Err(ReplayRefusal::ExpiredForGood);
        }
        // It may end sooner, never later.
        let wanted = terms.expires_at.unwrap_or(source.expires_at);
        wanted.min(source.expires_at)
    } else {
        terms.expires_at.unwrap_or(source.expires_at)
    };
    if expires_at <= due_at {
        return Err(ReplayRefusal::Expired);
    }
    if !source.sender_allowed {
        return Err(ReplayRefusal::SenderNotAuthorized);
    }
    if left.iter().all(|i| source.recipients[*i].suppressed) {
        return Err(ReplayRefusal::RecipientSuppressed);
    }
    Ok(Replay {
        recipients: left,
        send_at: terms.send_at.filter(|at| *at > terms.now),
        expires_at,
    })
}

const fn never_handed_over(recipient: &ReplayRecipient) -> bool {
    !recipient.was_handed_over
        && matches!(
            recipient.state,
            RecipientState::Rejected
                | RecipientState::Suppressed
                | RecipientState::Expired
                | RecipientState::Cancelled
                | RecipientState::Dead
        )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const NOW: Timestamp = Timestamp::from_micros(1_000_000_000);

    fn later(seconds: u64) -> Timestamp {
        NOW.plus(Duration::from_secs(seconds))
    }

    fn recipient(state: RecipientState) -> ReplayRecipient {
        ReplayRecipient {
            state,
            was_handed_over: false,
            suppressed: false,
        }
    }

    fn source(states: &[RecipientState]) -> ReplaySource {
        ReplaySource {
            job: JobState::Dead,
            class: MessageClass::Transactional,
            expires_at: later(100),
            has_replay: false,
            payload_deleted: false,
            payload_damaged: false,
            sender_allowed: true,
            project_open: true,
            recipients: states.iter().map(|state| recipient(*state)).collect(),
        }
    }

    const AT_ONCE: ReplayTerms = ReplayTerms {
        now: NOW,
        send_at: None,
        expires_at: None,
    };

    #[test]
    fn only_recipients_without_any_hand_over_are_included() {
        for state in RecipientState::ALL {
            let mut one = source(&[*state]);
            let failed = matches!(
                state.as_str(),
                "rejected" | "suppressed" | "expired" | "cancelled" | "dead"
            );
            assert_eq!(check(&one, AT_ONCE).is_ok(), failed, "{state}");
            // An operator sent an unknown one again, and that attempt failed.
            one.recipients[0].was_handed_over = true;
            let refused = check(&one, AT_ONCE).unwrap_err();
            assert_eq!(refused, ReplayRefusal::NothingToReplay, "{state}");
        }
        let mixed = source(&[
            RecipientState::ProviderAccepted,
            RecipientState::Dead,
            RecipientState::Unknown,
            RecipientState::Rejected,
        ]);
        assert_eq!(check(&mixed, AT_ONCE).unwrap().recipients, [1, 3]);
    }

    #[test]
    fn an_open_job_is_not_replayed() {
        for job in JobState::ALL {
            let mut open = source(&[RecipientState::Dead]);
            open.job = *job;
            assert_eq!(check(&open, AT_ONCE).is_ok(), job.is_terminal(), "{job}");
        }
    }

    #[test]
    fn short_lived_messages_are_never_revived() {
        let revive = ReplayTerms {
            expires_at: Some(later(5000)),
            ..AT_ONCE
        };
        for class in MessageClass::ALL {
            let mut old = source(&[RecipientState::Expired]);
            (old.class, old.expires_at) = (*class, NOW);
            let expected = if class.is_urgent() {
                Err(ReplayRefusal::ExpiredForGood)
            } else {
                Ok(later(5000))
            };
            assert_eq!(check(&old, revive).map(|r| r.expires_at), expected);
            let still = check(&old, AT_ONCE).unwrap_err();
            assert!(matches!(
                still,
                ReplayRefusal::Expired | ReplayRefusal::ExpiredForGood
            ));

            old.expires_at = later(100);
            let end = check(&old, revive).unwrap().expires_at;
            let kept = if class.is_urgent() { 100 } else { 5000 };
            assert_eq!(end, later(kept), "{class}");
            let too_late = ReplayTerms {
                send_at: Some(later(100)),
                ..AT_ONCE
            };
            assert!(check(&old, too_late).is_err(), "{class}");
        }
    }

    #[test]
    fn every_fact_has_its_own_reason() {
        let refused = |change: fn(&mut ReplaySource)| {
            let mut source = source(&[RecipientState::Dead, RecipientState::Dead]);
            change(&mut source);
            check(&source, AT_ONCE).unwrap_err()
        };
        assert_eq!(
            refused(|s| s.has_replay = true),
            ReplayRefusal::AlreadyReplayed
        );
        assert_eq!(
            refused(|s| s.project_open = false),
            ReplayRefusal::ProjectClosed
        );
        assert_eq!(
            refused(|s| s.payload_deleted = true),
            ReplayRefusal::PayloadDeleted
        );
        assert_eq!(
            refused(|s| s.payload_damaged = true),
            ReplayRefusal::PayloadDamaged
        );
        assert_eq!(
            refused(|s| s.sender_allowed = false),
            ReplayRefusal::SenderNotAuthorized
        );
        assert_eq!(
            refused(|s| s.recipients.iter_mut().for_each(|r| r.suppressed = true)),
            ReplayRefusal::RecipientSuppressed
        );
        let mut some = source(&[RecipientState::Dead, RecipientState::Dead]);
        some.recipients[0].suppressed = true;
        assert_eq!(check(&some, AT_ONCE).unwrap().recipients, [0, 1]);
    }
}
