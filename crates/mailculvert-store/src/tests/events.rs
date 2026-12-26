//! Provider events: what they change, when they come early or twice, and whom they do not concern.

use mailculvert_app::{
    events::{BounceClass, EventKind, ProviderEventStore as _, WebhookEvent},
    ports::{ClaimedJob, DispatchStore as _, Prepared, ReleaseJob},
};
use mailculvert_domain::{
    id::AttemptId,
    state::{JobState, RecipientOutcome as Outcome, RecipientState as State},
    submission::SubmissionParts,
    time::Timestamp,
};

use super::{
    metrics::{assert_counted, emitted, upstream},
    support::{Backend, Site, Started, add_account, add_site, at, pending, request, site},
};
use crate::{db::transact, dialect::args, dispatch::NEVER};

pub const HARD: EventKind = EventKind::Bounced(BounceClass::Permanent);
const SOFT: EventKind = EventKind::Bounced(BounceClass::Transient);

/// About `person<n>@recipient.example`.
pub fn event(
    id: &str,
    attempt: AttemptId,
    person: usize,
    kind: EventKind,
    at: Timestamp,
) -> WebhookEvent {
    WebhookEvent {
        id: id.to_owned(),
        upstream_id: Some(upstream(attempt)),
        recipient: Some(format!("person{person}@recipient.example").parse().unwrap()),
        kind,
        at,
    }
}

pub async fn record(site: &Site, events: &[WebhookEvent], now: i64) {
    let recorded = site.store.record_events(site.account, events, at(now));
    recorded.await.unwrap();
}

/// Submits a message, and starts an attempt that has passed its commit point.
pub async fn sent(site: &Site, recipients: usize) -> (ClaimedJob, Started) {
    let job = site.submit_leased(recipients).await;
    let started = site.start(&job, at(1)).await;
    let marked = site
        .store
        .mark_committing(job.lease, started.attempt, at(2));
    marked.await.unwrap();
    (job, started)
}

pub async fn settle(site: &Site, started: &Started, outcomes: &[Outcome]) {
    let settlement = started.settlement(outcomes, at(3));
    site.store.settle_attempt(settlement).await.unwrap();
}

pub async fn release(site: &Site, job: &ClaimedJob, state: JobState, run_at: Timestamp) {
    let release = ReleaseJob {
        lease: job.lease,
        state,
        reason: None,
        run_at,
        failed_attempts: 1,
        recipients: Vec::new(),
        now: at(4),
    };
    site.store.release(release).await.unwrap();
}

async fn reasons(site: &Site) -> Vec<String> {
    let rows = site
        .rows("SELECT reason FROM suppressions ORDER BY reason", &[])
        .await;
    rows.iter()
        .map(|row| row.text("reason").unwrap().to_owned())
        .collect()
}

pub async fn events_raise_a_recipient_and_never_lower_it(backend: &Backend) {
    let site = site(backend).await;
    let (job, started) = sent(&site, 3).await;
    settle(&site, &started, &[Outcome::Accepted; 3]).await;
    release(&site, &job, JobState::Done, NEVER).await;
    let id = started.attempt;
    let events = [
        event("1", id, 0, SOFT, at(10)),
        // Sent out of order.
        event("2", id, 0, EventKind::Delivered, at(9)),
        event("3", id, 1, EventKind::Delivered, at(9)),
        event("4", id, 1, EventKind::Opened, at(11)),
        event("5", id, 2, EventKind::Deferred, at(9)),
    ];
    record(&site, &events, 20).await;
    let states = [State::Bounced, State::Delivered, State::ProviderAccepted];
    assert_eq!(site.recipient_states(job.message_id).await, states);
    let late = [
        event("6", id, 0, EventKind::Delivered, at(12)),
        event("7", id, 1, EventKind::Sent, at(12)),
        event("8", id, 2, EventKind::Complained, at(12)),
    ];
    record(&site, &late, 21).await;
    let states = [State::Bounced, State::Delivered, State::Complained];
    assert_eq!(site.recipient_states(job.message_id).await, states);
    let history = "recipient_events WHERE recipient_id IS NOT NULL AND address_enc IS NULL";
    assert_eq!(site.count(history).await, 8, "late events are history");
    let sql = "SELECT reason FROM recipients ORDER BY position";
    let rows = site.rows(sql, &[]).await;
    let reasons = rows.iter().map(|row| row.opt_text("reason").unwrap());
    let reasons: Vec<_> = reasons.collect();
    assert_eq!(reasons, [Some("soft_bounce"), None, Some("complaint")]);
    let message = site.rows("SELECT state FROM messages", &[]).await;
    assert_ne!(message[0].text("state").unwrap(), "provider_accepted");
    assert_counted(&site, &emitted(&site).await).await;
}

pub async fn a_repeated_call_changes_nothing(backend: &Backend) {
    let site = site(backend).await;
    let (job, started) = sent(&site, 2).await;
    settle(&site, &started, &[Outcome::Accepted; 2]).await;
    release(&site, &job, JobState::Done, NEVER).await;
    let long = "x".repeat(300);
    let calls = [
        event("1", started.attempt, 0, HARD, at(9)),
        event(&long, started.attempt, 1, EventKind::Delivered, at(9)),
        event("1", started.attempt, 0, HARD, at(9)),
        // For another gateway behind the same account.
        WebhookEvent {
            upstream_id: Some("elsewhere".to_owned()),
            ..event("2", started.attempt, 0, HARD, at(9))
        },
    ];
    // The provider did not wait for the first answer.
    let store = &site.store;
    let (one, two) = tokio::join!(
        store.record_events(site.account, &calls, at(10)),
        store.record_events(site.account, &calls, at(10))
    );
    one.unwrap();
    two.unwrap();
    let before = site.dump().await;
    assert_eq!(site.count("recipient_events").await, 3);
    assert_eq!(reasons(&site).await, ["hard_bounce"]);
    // An operator allowed the address again, and the provider repeats the old event.
    site.run("DELETE FROM suppressions", &[]).await;
    record(&site, &calls, 99).await;
    assert!(reasons(&site).await.is_empty());
    let unchanged: Vec<_> = before
        .into_iter()
        .filter(|line| !line.starts_with("suppressions"))
        .collect();
    assert_eq!(site.dump().await, unchanged);
}

pub async fn an_event_before_its_result_is_applied_with_it(backend: &Backend) {
    let site = site(backend).await;
    let (job, started) = sent(&site, 3).await;
    let early = [
        event("1", started.attempt, 0, EventKind::Delivered, at(2)),
        event("2", started.attempt, 1, HARD, at(2)),
        event("3", started.attempt, 7, EventKind::Delivered, at(2)),
    ];
    for _ in 0..2 {
        record(&site, &early, 2).await;
    }
    assert_eq!(
        site.recipient_states(job.message_id).await,
        [State::Sending; 3]
    );
    let waiting = "recipient_events WHERE recipient_id IS NULL AND address_enc IS NOT NULL
                   AND waiting_until IS NOT NULL";
    assert_eq!(site.count(waiting).await, 3);

    // The worker saw a timeout for the first one, but the provider has it.
    let outcomes = [Outcome::Unknown, Outcome::Accepted, Outcome::Accepted];
    settle(&site, &started, &outcomes).await;
    let states = [State::Delivered, State::Bounced, State::ProviderAccepted];
    assert_eq!(site.recipient_states(job.message_id).await, states);
    assert_eq!(site.count(waiting).await, 0);
    let forgotten = "recipient_events WHERE recipient_id IS NULL AND address_enc IS NULL";
    assert_eq!(site.count(forgotten).await, 1, "not a recipient");
    assert_eq!(reasons(&site).await, ["hard_bounce"]);
    let all = emitted(&site).await;
    assert_counted(&site, &all).await;
    let delivered = all.iter().find(|event| event["state"] == "delivered");
    let delivered = delivered.unwrap();
    assert_eq!(delivered["occurred_at"], serde_json::json!(at(2)));
    assert_eq!(delivered["at"], serde_json::json!(at(3)));
}

/// Two attempts of one call, and one of them settles between the two looks for them.
pub async fn an_event_is_kept_while_its_neighbor_is_settled(backend: &Backend) {
    let site = site(backend).await;
    let (_, open) = sent(&site, 1).await;
    let (_, settled) = sent(&site, 1).await;
    settle(&site, &settled, &[Outcome::Accepted]).await;
    let events = [open.attempt, settled.attempt].map(|attempt| {
        event(
            &attempt.to_string(),
            attempt,
            0,
            EventKind::Delivered,
            at(4),
        )
    });
    let early: Vec<_> = events.iter().collect();
    let (store, account) = (&site.store, site.account);
    let left = transact!(store.db, |tx| store.keep(tx, account, &early, at(4)).await);
    assert_eq!(left.unwrap(), [&events[1]]);
    let waiting = "recipient_events WHERE waiting_until IS NOT NULL";
    assert_eq!(site.count(waiting).await, 1);
}

pub async fn an_event_and_its_result_never_miss_each_other(backend: &Backend) {
    let site = site(backend).await;
    for round in 0..25 {
        let (job, started) = sent(&site, 1).await;
        let name = format!("race-{round}");
        let events = [event(
            &name,
            started.attempt,
            0,
            EventKind::Delivered,
            at(2),
        )];
        let settlement = started.settlement(&[Outcome::Accepted], at(3));
        let (store, account) = (site.store.clone(), site.account);
        let settling = tokio::spawn(async move { store.settle_attempt(settlement).await });
        let store = site.store.clone();
        let recording =
            tokio::spawn(async move { store.record_events(account, &events, at(3)).await });
        settling.await.unwrap().unwrap();
        recording.await.unwrap().unwrap();
        let states = site.recipient_states(job.message_id).await;
        assert_eq!(states, [State::Delivered], "round {round}");
    }
    assert_counted(&site, &emitted(&site).await).await;
}

pub async fn an_event_ends_a_hold(backend: &Backend) {
    let site = site(backend).await;
    let (job, started) = sent(&site, 3).await;
    let outcomes = [Outcome::Unknown, Outcome::Unknown, Outcome::Throttled];
    settle(&site, &started, &outcomes).await;
    release(&site, &job, JobState::Held, NEVER).await;
    let id = started.attempt;
    record(&site, &[event("1", id, 0, EventKind::Sent, at(5))], 5).await;
    assert_eq!(site.job(job.message_id).await.0, "held", "one is unknown");
    record(&site, &[event("2", id, 1, EventKind::Delivered, at(6))], 6).await;
    let (state, run_at, _) = site.job(job.message_id).await;
    assert_eq!((state.as_str(), run_at), ("queued", at(6).as_micros()));
    // Only the one that never got it is left.
    let next = site.claim(at(7), 1).await.remove(0);
    assert_eq!(pending(&next), [started.recipients[2]]);

    let (job, started) = sent(&site, 1).await;
    settle(&site, &started, &[Outcome::Unknown]).await;
    release(&site, &job, JobState::Held, NEVER).await;
    let delivered = event("3", started.attempt, 0, EventKind::Delivered, at(8));
    record(&site, &[delivered], 8).await;
    assert_eq!(site.job(job.message_id).await.0, "done");
    let finished = "messages WHERE state = 'delivered' AND finished_at IS NOT NULL";
    assert_eq!(site.count(finished).await, 1);
    assert_counted(&site, &emitted(&site).await).await;
}

/// The event comes between the result of the attempt and the end of the lease.
pub async fn a_worker_accepts_that_an_event_was_faster(backend: &Backend) {
    let site = site(backend).await;
    for (outcomes, wanted, expected) in [
        (vec![Outcome::Unknown], JobState::Held, "done"),
        (
            vec![Outcome::Unknown, Outcome::Throttled],
            JobState::Held,
            "queued",
        ),
        (vec![Outcome::Throttled], JobState::Deferred, "done"),
        (vec![Outcome::Throttled; 2], JobState::Deferred, "deferred"),
    ] {
        let (job, started) = sent(&site, outcomes.len()).await;
        settle(&site, &started, &outcomes).await;
        let name = started.attempt.to_string();
        let events = [event(
            &name,
            started.attempt,
            0,
            EventKind::Delivered,
            at(3),
        )];
        record(&site, &events, 3).await;
        release(&site, &job, wanted, NEVER).await;
        let (state, run_at, _) = site.job(job.message_id).await;
        assert_eq!(state, expected, "{outcomes:?}");
        // Nobody would ever look at a queued job with the time of a hold.
        assert!(state != "queued" || run_at == at(4).as_micros());
    }
}

pub async fn events_stay_inside_their_account_and_project(backend: &Backend) {
    let one = site(backend).await;
    let two = add_site(&one.store).await;
    let shared = add_account(&one.store, None, None).await;
    let send = async |site: &Site| {
        let job = site.submit_leased(1).await;
        let recipients = pending(&job);
        let prepared = site.prepare(job.lease, shared, &recipients, at(1)).await;
        let Ok((attempt, Prepared::Ready { reserved })) = prepared else {
            panic!("{prepared:?}");
        };
        let marked = site.store.mark_committing(job.lease, attempt, at(2));
        marked.await.unwrap();
        let started = Started {
            lease: job.lease,
            attempt,
            recipients,
            reserved,
        };
        settle(site, &started, &[Outcome::Accepted]).await;
        (job.message_id, attempt)
    };
    let (mine, attempt) = send(&one).await;
    let (theirs, _) = send(&two).await;
    let states = async || {
        let mut states = one.recipient_states(mine).await;
        states.extend(two.recipient_states(theirs).await);
        states
    };

    // Another account cannot speak about it, nor can anybody about an address that it did not go to.
    record(&one, &[event("1", attempt, 0, HARD, at(5))], 5).await;
    let stranger = [event("2", attempt, 9, HARD, at(5))];
    one.store
        .record_events(shared, &stranger, at(5))
        .await
        .unwrap();
    let nobody = WebhookEvent {
        recipient: None,
        ..event("3", attempt, 0, HARD, at(5))
    };
    one.store
        .record_events(shared, &[nobody], at(5))
        .await
        .unwrap();
    assert_eq!(states().await, [State::ProviderAccepted; 2]);
    assert!(reasons(&one).await.is_empty());

    // The same address got mail from both workspaces.
    let bounced = [event("4", attempt, 0, HARD, at(5))];
    one.store
        .record_events(shared, &bounced, at(5))
        .await
        .unwrap();
    assert_eq!(states().await, [State::Bounced, State::ProviderAccepted]);
    let sql = "SELECT id FROM suppressions WHERE workspace_id = ? AND project_key = ?";
    let own = args![one.tenant.workspace, one.tenant.project];
    assert_eq!(one.rows(sql, &own).await.len(), 1);
    assert_eq!(one.count("suppressions").await, 1);
    use mailculvert_app::ports::Accepted;
    let refused = one.accept(request(one.parts(1))).await;
    assert!(matches!(refused, Accepted::Suppressed));
    two.submit(1).await;
}

pub async fn hard_bounces_complaints_and_unsubscribes_suppress(backend: &Backend) {
    let site = site(backend).await;
    let kinds = [
        HARD,
        SOFT,
        EventKind::Bounced(BounceClass::Undetermined),
        EventKind::Dropped,
        EventKind::Complained,
        EventKind::Unsubscribed,
        EventKind::Delivered,
    ];
    let (_, started) = sent(&site, kinds.len()).await;
    settle(&site, &started, &vec![Outcome::Accepted; kinds.len()]).await;
    // Ends by itself soon, but a hard bounce does not.
    let person = "person0@recipient.example".parse().unwrap();
    site.suppress(&person).await;
    let sql = "UPDATE suppressions SET expires_at = ?";
    site.run(sql, &args![at(50)]).await;
    let events: Vec<_> = kinds
        .into_iter()
        .enumerate()
        .map(|(i, kind)| event(&i.to_string(), started.attempt, i, kind, at(5)))
        .collect();
    record(&site, &events, 5).await;
    let expected = ["complaint", "hard_bounce", "unsubscribe"];
    assert_eq!(reasons(&site).await, expected);
    let lasting = "suppressions WHERE expires_at IS NULL";
    assert_eq!(site.count(lasting).await, 3);
    let parts = SubmissionParts {
        received_at: at(60),
        ..site.parts(kinds.len())
    };
    let next = request(parts);
    let message = next.message_id;
    site.accept(next).await;
    let states = site.recipient_states(message).await;
    let stopped = states.iter().map(|state| *state == State::Suppressed);
    let stopped: Vec<_> = stopped.collect();
    assert_eq!(stopped, [true, false, false, false, true, true, false]);
}

pub async fn an_event_that_nobody_claims_loses_its_address(backend: &Backend) {
    let site = site(backend).await;
    let (_, started) = sent(&site, 1).await;
    let early = [event("1", started.attempt, 0, HARD, at(0))];
    record(&site, &early, 0).await;
    let day = 86_400;
    let purge = async |now| site.store.purge_expired(at(now), 10).await.unwrap();
    assert_eq!(purge(day - 1).await, 0);
    assert_eq!(purge(day).await, 1);
    assert_eq!(purge(day).await, 0);
    let forgotten = "recipient_events WHERE address_enc IS NULL AND waiting_until IS NULL";
    assert_eq!(site.count(forgotten).await, 1);
}

pub async fn a_delivered_message_is_no_dead_letter(backend: &Backend) {
    let site = site(backend).await;
    let (job, started) = sent(&site, 2).await;
    settle(&site, &started, &[Outcome::Throttled; 2]).await;
    let release = ReleaseJob {
        lease: job.lease,
        state: JobState::Dead,
        reason: Some("max_attempts"),
        run_at: NEVER,
        failed_attempts: 1,
        recipients: started
            .recipients
            .iter()
            .map(|id| (*id, State::Dead, "max_attempts"))
            .collect(),
        now: at(4),
    };
    site.store.release(release).await.unwrap();
    let dead = "messages WHERE dead_at IS NOT NULL AND dead_reason IS NOT NULL";
    let id = started.attempt;
    record(&site, &[event("1", id, 0, EventKind::Delivered, at(5))], 5).await;
    assert_eq!(site.count(dead).await, 1, "one is still missing");
    record(&site, &[event("2", id, 1, EventKind::Delivered, at(6))], 6).await;
    assert_eq!(site.count(dead).await, 0);
    assert_eq!(site.job(job.message_id).await.0, "dead");
}
