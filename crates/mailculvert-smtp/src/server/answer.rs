//! Replies of the server.

use std::borrow::Cow;

use mailculvert_app::ports::Reply;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::MessageId,
    state::RecipientState,
};

use super::Completion;
use crate::reply::split_enhanced;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    code: u16,
    enhanced: Cow<'static, str>,
    text: Cow<'static, str>,
}

impl Answer {
    /// For what the protocol itself prescribes; docs/research/protocols.md gives the codes.
    pub const fn fixed(code: u16, enhanced: &'static str, text: &'static str) -> Self {
        Self {
            code,
            enhanced: Cow::Borrowed(enhanced),
            text: Cow::Borrowed(text),
        }
    }

    /// The numbers of a domain error with a text that says more.
    pub const fn because(code: ErrorCode, text: &'static str) -> Self {
        Self::fixed(code.smtp_code(), code.enhanced_code(), text)
    }

    pub const fn code(&self) -> u16 {
        self.code
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        let line = format!("{} {} {}\r\n", self.code, self.enhanced, self.text);
        out.extend_from_slice(line.as_bytes());
    }
}

impl From<DomainError> for Answer {
    fn from(error: DomainError) -> Self {
        Self::because(error.code(), error.code().message())
    }
}

impl From<ErrorCode> for Answer {
    fn from(code: ErrorCode) -> Self {
        Self::because(code, code.message())
    }
}

/// Nothing was sent to this recipient, and nothing ever will be.
const fn is_given_up(state: RecipientState) -> bool {
    matches!(
        state,
        RecipientState::Rejected
            | RecipientState::Suppressed
            | RecipientState::Expired
            | RecipientState::Cancelled
            | RecipientState::Dead
    )
}

impl From<Completion> for Answer {
    fn from(completion: Completion) -> Self {
        match completion {
            Completion::Stored(id) => accepted(id, 0, 0),
            Completion::Attempted { id, recipients } => attempted(id, &recipients),
        }
    }
}

fn accepted(id: MessageId, failed: usize, of: usize) -> Answer {
    let text = if failed == 0 {
        format!("Accepted as {id}")
    } else {
        format!("Accepted as {id}; {failed} of {of} recipients failed")
    };
    Answer {
        code: 250,
        enhanced: Cow::Borrowed("2.0.0"),
        text: Cow::Owned(text),
    }
}

/// The rule is documented on [`Completion::Attempted`].
fn attempted(id: MessageId, recipients: &[(RecipientState, Option<Reply>)]) -> Answer {
    let failed = recipients
        .iter()
        .filter(|(state, _)| is_given_up(*state))
        .count();
    if failed < recipients.len() || recipients.is_empty() {
        return accepted(id, failed, recipients.len());
    }
    let is_final = |state| matches!(state, RecipientState::Rejected | RecipientState::Suppressed);
    let temporary = recipients.iter().any(|(state, _)| !is_final(*state));
    let (code, class, unspecific, text) = if temporary {
        (
            451,
            '4',
            "4.0.0",
            "The message could not be delivered now and was not kept.",
        )
    } else {
        (554, '5', "5.0.0", "Every recipient was refused.")
    };
    let enhanced = recipients
        .iter()
        .filter_map(|(_, reply)| reply.as_ref()?.enhanced.as_deref())
        .find(|text| {
            text.starts_with(class) && split_enhanced(text).is_some_and(|(_, rest)| rest.is_empty())
        });
    Answer {
        code,
        enhanced: enhanced.map_or(Cow::Borrowed(unspecific), |text| {
            Cow::Owned(text.to_owned())
        }),
        text: Cow::Borrowed(text),
    }
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::time::Timestamp;

    use super::*;
    use RecipientState as R;

    fn answer(states: &[(R, Option<&str>)]) -> (u16, String) {
        let recipients = states
            .iter()
            .map(|(state, enhanced)| {
                let reply = enhanced.map(|enhanced| Reply {
                    code: 550,
                    enhanced: Some(enhanced.to_owned()),
                    text: "provider text".into(),
                });
                (*state, reply)
            })
            .collect();
        let id = MessageId::new(Timestamp::from_micros(0), [0; 10]);
        let answer = Answer::from(Completion::Attempted { id, recipients });
        assert!(
            !answer.text.contains("provider"),
            "provider text stays inside"
        );
        (answer.code, answer.enhanced.into_owned())
    }

    #[test]
    fn success_whenever_a_resend_could_duplicate() {
        for states in [
            &[R::ProviderAccepted][..],
            &[R::ProviderAccepted, R::Rejected],
            &[R::Dead, R::ProviderAccepted],
            &[R::Unknown],
            &[R::Rejected, R::Unknown],
            &[R::Deferred],
            &[R::Rejected, R::Deferred],
            &[R::Sending],
        ] {
            let states: Vec<_> = states.iter().map(|state| (*state, None)).collect();
            assert_eq!(answer(&states).0, 250, "{states:?}");
        }
    }

    #[test]
    fn failure_only_when_nothing_was_or_will_be_sent() {
        assert_eq!(
            answer(&[(R::Rejected, Some("5.1.1")), (R::Suppressed, None)]),
            (554, "5.1.1".into())
        );
        assert_eq!(answer(&[(R::Suppressed, None)]), (554, "5.0.0".into()));
        // The client may try again: the refused one is refused again, the other gets a chance.
        assert_eq!(
            answer(&[(R::Rejected, Some("5.1.1")), (R::Dead, Some("4.3.2"))]),
            (451, "4.3.2".into())
        );
        assert_eq!(
            answer(&[(R::Rejected, Some("5.x\r\n250 "))]),
            (554, "5.0.0".into())
        );
    }
}
