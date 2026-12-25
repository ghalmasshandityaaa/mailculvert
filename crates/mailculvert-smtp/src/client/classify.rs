//! From a reply to a domain outcome (docs/research/protocols.md section 3.3).

use mailculvert_app::ports::Reply;
use mailculvert_domain::state::RecipientOutcome;

/// What the server refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Greeting, EHLO or STARTTLS: nothing about the message was known yet.
    Connection,
    SignIn,
    /// MAIL, DATA or the message data.
    Message,
    Recipient,
}

/// Only the codes count, never the text.
pub(crate) fn classify(stage: Stage, reply: &Reply) -> RecipientOutcome {
    let enhanced = reply.enhanced.as_deref().unwrap_or_default();
    // Accounts that lost their sign-in answer with these at any stage.
    if matches!(reply.code, 525 | 530 | 534 | 535 | 538) {
        return RecipientOutcome::AuthFailure;
    }
    if reply.code < 500 {
        // 432 and 454: too many connections (Microsoft 365), sending rate (Amazon SES).
        let throttled = matches!(enhanced, "4.3.2" | "4.4.5" | "4.7.28")
            || reply.code == 432
            || (reply.code == 454 && stage == Stage::Message);
        return if throttled {
            RecipientOutcome::Throttled
        } else {
            RecipientOutcome::TransientRejection
        };
    }
    match stage {
        // The message is not at fault, so it must not be given up.
        Stage::Connection => RecipientOutcome::PreSubmissionFailure,
        Stage::SignIn => RecipientOutcome::AuthFailure,
        // X.4.5 is congestion of the system; Google uses it for the daily limit.
        _ if enhanced == "5.4.5" => RecipientOutcome::QuotaExhausted,
        // Too many recipients: the rest can go in another transaction. RFC 5321 section
        // 4.5.3.1.10 asks to treat 552 the same way, unless the server says it means the mailbox.
        Stage::Recipient if enhanced == "5.5.3" || (reply.code == 552 && enhanced.is_empty()) => {
            RecipientOutcome::TransientRejection
        }
        Stage::Message | Stage::Recipient => RecipientOutcome::PermanentRejection,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RecipientOutcome as O;

    #[test]
    fn follows_the_codes() {
        for (stage, code, enhanced, expected) in [
            (Stage::Connection, 421, "", O::TransientRejection),
            (Stage::Connection, 554, "5.7.1", O::PreSubmissionFailure),
            (Stage::Connection, 432, "4.3.2", O::Throttled),
            (Stage::SignIn, 535, "5.7.8", O::AuthFailure),
            (Stage::SignIn, 550, "5.7.30", O::AuthFailure),
            (Stage::SignIn, 454, "4.7.0", O::TransientRejection),
            (Stage::Message, 530, "5.7.57", O::AuthFailure),
            (Stage::Message, 454, "", O::Throttled),
            (Stage::Message, 421, "4.7.28", O::Throttled),
            (Stage::Message, 451, "4.3.0", O::TransientRejection),
            (Stage::Message, 550, "5.4.5", O::QuotaExhausted),
            (Stage::Message, 550, "5.7.1", O::PermanentRejection),
            (Stage::Message, 552, "", O::PermanentRejection),
            (Stage::Recipient, 550, "5.1.1", O::PermanentRejection),
            (Stage::Recipient, 450, "4.2.1", O::TransientRejection),
            (Stage::Recipient, 452, "4.5.3", O::TransientRejection),
            (Stage::Recipient, 552, "", O::TransientRejection),
            (Stage::Recipient, 552, "5.2.2", O::PermanentRejection),
            (Stage::Recipient, 550, "5.5.3", O::TransientRejection),
        ] {
            let reply = Reply {
                code,
                enhanced: (!enhanced.is_empty()).then(|| enhanced.to_owned()),
                // Text must not decide.
                text: "250 accepted, quota exceeded, throttled".into(),
            };
            assert_eq!(
                classify(stage, &reply),
                expected,
                "{stage:?} {code} {enhanced}"
            );
        }
    }
}
