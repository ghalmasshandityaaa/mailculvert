//! What happened to a message, told to somebody who does not know the states inside of the gateway.
//!
//! "Accepted by" means that a provider took the message over. "Delivered" is said only when the provider
//! reported a delivery.

use mailculvert_domain::{
    id::{AttemptId, EventId, MessageId},
    permission::Scope,
    time::Timestamp,
};
use serde_json::Value;

use super::{AdminStore, Reading, TimelineEvent};

/// Events read at once. A message rarely has more.
const PAGE: u32 = 500;
/// So many events after one can still belong to its sentence.
const LOOKAHEAD: usize = 64;

#[derive(Clone, Debug)]
pub struct TimelineEntry {
    pub event: TimelineEvent,
    /// One sentence. `None` for bookkeeping, which says nothing that another entry does not.
    pub summary: Option<String>,
}

/// At most `limit` entries behind `after`; `None` when the message is not visible.
pub(super) fn read<'a>(
    store: &'a dyn AdminStore,
    scopes: &'a [Scope],
    id: MessageId,
    mut after: Option<(Timestamp, EventId)>,
    limit: u32,
    bookkeeping: bool,
) -> Reading<'a, Option<Vec<TimelineEntry>>> {
    Box::pin(async move {
        let mut entries = Vec::new();
        loop {
            let Some(events) = store.timeline(scopes, id, after, PAGE).await? else {
                return Ok(None);
            };
            let is_last = events.len() < PAGE as usize;
            // The end of a full page is read again, because what follows it is not known yet.
            let told = if is_last {
                events.len()
            } else {
                events.len() - LOOKAHEAD
            };
            for position in 0..told {
                let summary = tell(&events, position);
                if summary.is_some() || bookkeeping {
                    let event = events[position].clone();
                    entries.push(TimelineEntry { event, summary });
                }
                if entries.len() == limit as usize {
                    return Ok(Some(entries));
                }
            }
            if is_last {
                return Ok(Some(entries));
            }
            after = Some((events[told - 1].at, events[told - 1].id));
        }
    })
}

fn code<'a>(event: &'a TimelineEvent, field: &str) -> Option<&'a str> {
    event.detail.get(field).and_then(Value::as_str)
}

fn number(event: &TimelineEvent, field: &str) -> Option<u64> {
    event.detail.get(field).and_then(Value::as_u64)
}

fn recipients(count: u64) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} recipient{plural}")
}

fn tell(events: &[TimelineEvent], position: usize) -> Option<String> {
    let event = &events[position];
    let text = match event.kind.as_str() {
        "accepted" => return Some(tell_acceptance(event)),
        "attempt_committing" => {
            return Some(format!("Sent to {}", account(event)));
        }
        "attempt_finished" => return Some(tell_attempt(event, &events[position + 1..])),
        "job_state" => tell_job(event, &events[..position])?,
        "recipient_state" => return tell_recipients(events, position),
        "order_requested" => match code(event, "order")? {
            "pause" => "An operator asked to pause it. This counts before the next attempt",
            "cancel" => "An operator asked to cancel it. This counts before the next attempt",
            _ => "An operator withdrew the pause",
        },
        "unknown_resolved" => match code(event, "resolution")? {
            "resend" => "An operator had it sent again and accepted that it may arrive twice",
            _ => "An operator recorded that the provider accepted it",
        },
        "replayed" => {
            return Some(format!("Sent again as {}", code(event, "replay")?));
        }
        "personal_data_erased" => {
            "An address and the content were erased, because a person asked for it"
        }
        "attempt_prepared" => return None,
        // Written by a later version.
        other => return Some(other.replace('_', " ")),
    };
    Some(text.to_owned())
}

fn account(event: &TimelineEvent) -> &str {
    event.account_name.as_deref().unwrap_or("the provider")
}

fn tell_acceptance(event: &TimelineEvent) -> String {
    let way = match (code(event, "ingress"), code(event, "source_name")) {
        (Some("smtp"), _) => " over SMTP",
        (Some("rest"), _) => " over the REST API",
        (Some("connector"), Some(name)) => &format!(" from the source {name}"),
        (Some("connector"), None) => " from a connector",
        (Some("test"), _) => " as a test message",
        (Some("alert"), _) => " as an alert of the gateway",
        _ => "",
    };
    match code(event, "replay_of") {
        Some(original) => format!("Created to send {original} again, and stored"),
        None => format!("Accepted{way} and stored"),
    }
}

/// What the gateway did after an attempt that left something to send.
enum After<'a> {
    Trying(&'a str),
    TryingAgain,
    Waiting,
    Nothing,
}

fn after<'a>(own: Option<AttemptId>, name: Option<&str>, later: &'a [TimelineEvent]) -> After<'a> {
    for event in later {
        match event.kind.as_str() {
            "attempt_prepared" => {
                return match event.account_name.as_deref() {
                    Some(next) if Some(next) != name => After::Trying(next),
                    _ => After::TryingAgain,
                };
            }
            "job_state" => {
                return match code(event, "to") {
                    Some("deferred") => After::Waiting,
                    _ => After::Nothing,
                };
            }
            _ if event.attempt_id == own => {}
            _ => return After::Nothing,
        }
    }
    After::Nothing
}

fn tell_attempt(event: &TimelineEvent, later: &[TimelineEvent]) -> String {
    let name = account(event);
    let what = match code(event, "outcome") {
        Some("accepted") => {
            return match number(event, "accepted") {
                Some(count) => format!("{name} accepted it for {}", recipients(count)),
                None => format!("{name} accepted it"),
            };
        }
        Some("unknown") => {
            return format!("Connection to {name} lost after hand-over, held to avoid a duplicate");
        }
        Some("partial") => match (number(event, "accepted"), number(event, "recipients")) {
            (Some(accepted), Some(all)) => {
                format!("{name} accepted it for {accepted} of {}", recipients(all))
            }
            _ => format!("{name} accepted it for some recipients"),
        },
        Some("pre_submission_failure") => format!("It could not be handed over to {name}"),
        Some("transient_rejection") => format!("{name} refused it for now"),
        Some("throttled") => format!("Rate limited by {name}"),
        Some("quota_exhausted") => format!("The quota at {name} is used up"),
        Some("auth_failure") => format!("{name} refused the sign-in"),
        Some("permanent_rejection") => return format!("{name} refused it for good"),
        Some("policy_denied") => return format!("{name} refused it because of a policy"),
        _ => format!("The attempt through {name} ended"),
    };
    match after(event.attempt_id, event.account_name.as_deref(), later) {
        After::Trying(next) => format!("{what}, trying {next}"),
        After::TryingAgain => format!("{what}, trying again"),
        After::Waiting => format!("{what}, will try again later"),
        After::Nothing => what,
    }
}

fn tell_job(event: &TimelineEvent, earlier: &[TimelineEvent]) -> Option<&'static str> {
    let reason = code(event, "reason");
    Some(match (code(event, "to")?, reason) {
        ("deferred", Some("no_eligible_route")) => {
            // It can wait for a free account many times in a row, which is one piece of news.
            let mut before = earlier.iter().rev();
            let before = before.find(|event| code(event, "to") != Some("leased"));
            if before.is_some_and(|before| is_alike(before, event)) {
                return None;
            }
            "No account can take it right now, waiting for one"
        }
        ("queued", Some("lease_expired")) => {
            "The gateway stopped while it worked on this message, and starts over"
        }
        ("queued", _) if code(event, "from") == Some("paused") => "Resumed by an operator",
        ("paused", _) => "Paused by an operator",
        ("cancelled", _) => "Cancelled by an operator. Nothing more will be sent",
        ("expired", _) => "Expired. Nothing more will be sent",
        ("done", Some("sender")) => {
            "The sender may no longer send from this address. Nothing more will be sent"
        }
        ("dead", Some("max_attempts")) => "Given up after the last allowed attempt",
        ("dead", Some("max_elapsed")) => "Given up, because the time for attempts is over",
        ("dead" | "held", Some("payload_integrity" | "envelope_integrity")) => {
            "Given up, because the stored message is damaged"
        }
        ("dead", _) => "Given up. Nothing more will be sent",
        // Another entry tells the news, or there is none.
        _ => return None,
    })
}

/// The same kind of change for the same reason.
fn is_alike(one: &TimelineEvent, other: &TimelineEvent) -> bool {
    let what = |event| (code(event, "to"), code(event, "reason"));
    one.kind == other.kind && what(one) == what(other)
}

/// Recipients that change together make one entry, which the first of them carries.
fn tell_recipients(events: &[TimelineEvent], position: usize) -> Option<String> {
    let event = &events[position];
    if position > 0 && is_alike(&events[position - 1], event) {
        return None;
    }
    let alike = events[position..].iter().take_while(|e| is_alike(e, event));
    let who = recipients(alike.count() as u64);
    Some(match (code(event, "to")?, code(event, "reason")) {
        ("delivered", _) => format!("The provider reports a delivery to {who}"),
        ("bounced", _) => format!("The provider reports that it came back from {who}"),
        ("complained", _) => format!("Reported as spam by {who}"),
        ("suppressed", _) => format!("Nothing is sent to {who} on the suppression list"),
        ("rejected", Some("policy_denied")) if event.attempt_id.is_none() => {
            format!("The routing policy does not allow sending it to {who}")
        }
        ("cancelled", Some("captured")) => {
            format!("The routing policy keeps it for inspection, away from {who}")
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde_json::json;

    use super::*;

    /// Attempt 1 is through Resend, attempt 2 through Brevo.
    fn event(kind: &str, attempt: u8, detail: Value) -> TimelineEvent {
        let at = Timestamp::from_micros(0);
        let names = [None, Some("Resend"), Some("Brevo")];
        TimelineEvent {
            id: EventId::new(at, [0; 10]),
            at,
            kind: kind.to_owned(),
            recipient_id: None,
            attempt_id: (attempt > 0).then(|| AttemptId::new(at, [attempt; 10])),
            account_name: names[usize::from(attempt)].map(str::to_owned),
            detail,
        }
    }

    fn told(events: &[TimelineEvent]) -> Vec<String> {
        (0..events.len()).filter_map(|i| tell(events, i)).collect()
    }

    fn job(from: &str, to: &str, reason: Option<&str>) -> TimelineEvent {
        static FENCE: AtomicU32 = AtomicU32::new(0);
        let fence = FENCE.fetch_add(1, Ordering::Relaxed);
        let detail = json!({ "from": from, "to": to, "reason": reason, "fence": fence });
        event("job_state", 0, detail)
    }

    fn finished(attempt: u8, outcome: &str, accepted: u64, all: u64) -> TimelineEvent {
        let detail = json!({ "outcome": outcome, "accepted": accepted, "recipients": all });
        event("attempt_finished", attempt, detail)
    }

    #[test]
    fn a_fallback_reads_as_a_story_without_internal_states() {
        let recipient = json!({ "from": "sending", "to": "deferred", "reason": "throttled" });
        let story = told(&[
            event(
                "accepted",
                0,
                json!({ "ingress": "smtp", "recipients": 2, "size": 9 }),
            ),
            job("queued", "leased", None),
            event("attempt_prepared", 1, json!({})),
            event("attempt_committing", 1, json!({})),
            finished(1, "throttled", 0, 2),
            event("recipient_state", 1, recipient),
            event("attempt_prepared", 2, json!({})),
            event("attempt_committing", 2, json!({})),
            finished(2, "accepted", 2, 2),
            job("leased", "done", None),
        ]);
        assert_eq!(
            story,
            [
                "Accepted over SMTP and stored",
                "Sent to Resend",
                "Rate limited by Resend, trying Brevo",
                "Sent to Brevo",
                "Brevo accepted it for 2 recipients",
            ]
        );
    }

    #[test]
    fn an_unknown_outcome_says_why_the_message_is_held() {
        let story = told(&[
            finished(1, "unknown", 0, 1),
            job("leased", "held", Some("unknown_outcome")),
            event("unknown_resolved", 0, json!({ "resolution": "resend" })),
            job("held", "queued", None),
        ]);
        assert_eq!(
            story,
            [
                "Connection to Resend lost after hand-over, held to avoid a duplicate",
                "An operator had it sent again and accepted that it may arrive twice",
            ]
        );
    }

    #[test]
    fn waiting_for_an_account_is_told_once() {
        let wait = || job("leased", "deferred", Some("no_eligible_route"));
        let story = told(&[
            finished(1, "transient_rejection", 0, 1),
            job("leased", "deferred", Some("transient_rejection")),
            job("deferred", "leased", None),
            wait(),
            job("deferred", "leased", None),
            wait(),
            job("deferred", "leased", None),
            job("leased", "expired", Some("expired")),
        ]);
        assert_eq!(
            story,
            [
                "Resend refused it for now, will try again later",
                "No account can take it right now, waiting for one",
                "Expired. Nothing more will be sent",
            ]
        );
    }

    #[test]
    fn delivered_is_said_only_when_the_provider_reported_it() {
        for outcome in mailculvert_domain::state::AttemptOutcome::ALL {
            let text = told(&[finished(1, outcome.as_str(), 1, 2)]).join("");
            assert!(!text.is_empty() && !text.contains('_'), "{text}");
            assert!(!text.to_lowercase().contains("deliver"), "{text}");
        }
        let accepted =
            json!({ "from": "sending", "to": "provider_accepted", "reason": "accepted" });
        assert!(told(&[event("recipient_state", 1, accepted)]).is_empty());
        let delivered = json!({ "from": "provider_accepted", "to": "delivered" });
        let told = told(&[event("recipient_state", 0, delivered)]);
        assert_eq!(told, ["The provider reports a delivery to 1 recipient"]);
    }

    #[test]
    fn recipients_that_change_together_make_one_entry() {
        let detail = json!({ "from": "queued", "to": "suppressed", "reason": "suppressed" });
        let story = told(&vec![event("recipient_state", 0, detail); 3]);
        assert_eq!(
            story,
            ["Nothing is sent to 3 recipients on the suppression list"]
        );
    }

    #[test]
    fn a_kind_of_a_later_version_keeps_its_name() {
        assert_eq!(
            told(&[event("something_new", 0, json!({}))]),
            ["something new"]
        );
    }
}
