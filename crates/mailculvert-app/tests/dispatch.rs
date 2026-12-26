//! The worker loop against sections 5 to 8 of the architecture.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod common;

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use common::{LEASE, World};
use mail_parser::MessageParser;
use mailculvert_app::{ports::Clock, render::message_id, submit::Submitted};
use mailculvert_domain::{
    id::{MessageId, UserId},
    quota::{LimitOwner, Unit, Usage},
    routing::{Feature, HiddenRecipients, Strategy},
    state::{
        AttemptOutcome, AttemptPhase, JobState, OperatorOrder, RecipientOutcome as O,
        RecipientState as R,
    },
    submission::{Content, MessageClass, Origin},
    time::Timestamp,
};
use mailculvert_testkit::{
    Delivered, JobView, Operation, Point, StoreFault, Trouble, Turn, fixture,
};

const ANN: &str = "ann@example.net";
const BOB: &str = "bob@example.net";
const TRANSACTIONAL: MessageClass = MessageClass::Transactional;
const NEVER: Timestamp = Timestamp::from_micros(i64::MAX);

fn account(n: u8) -> mailculvert_domain::id::AccountId {
    fixture::account_id(n)
}

fn refuse(outcome: O) -> Turn {
    Turn::Fail(Point::Connect, Trouble::Refuse(outcome))
}

/// Accounts of all attempts of the job, in order.
fn accounts(world: &World, message: MessageId) -> Vec<mailculvert_domain::id::AccountId> {
    let attempts = world.job(message).attempts;
    attempts.iter().map(|a| a.account).collect()
}

#[tokio::test(start_paused = true)]
async fn each_outcome_leads_to_the_state_and_quota_it_requires() {
    use AttemptOutcome as A;
    let disconnect = |point| Turn::Fail(point, Trouble::Disconnect);
    let cases = [
        (
            Turn::Accept,
            A::Accepted,
            JobState::Done,
            R::ProviderAccepted,
        ),
        (
            disconnect(Point::Connect),
            A::PreSubmissionFailure,
            JobState::Deferred,
            R::Deferred,
        ),
        (
            disconnect(Point::Body),
            A::PreSubmissionFailure,
            JobState::Deferred,
            R::Deferred,
        ),
        (
            refuse(O::TransientRejection),
            A::TransientRejection,
            JobState::Deferred,
            R::Deferred,
        ),
        (
            refuse(O::Throttled),
            A::Throttled,
            JobState::Deferred,
            R::Deferred,
        ),
        (
            refuse(O::QuotaExhausted),
            A::QuotaExhausted,
            JobState::Deferred,
            R::Deferred,
        ),
        (
            refuse(O::AuthFailure),
            A::AuthFailure,
            JobState::Deferred,
            R::Deferred,
        ),
        (
            refuse(O::PermanentRejection),
            A::PermanentRejection,
            JobState::Done,
            R::Rejected,
        ),
        (
            refuse(O::PolicyDenied),
            A::PolicyDenied,
            JobState::Done,
            R::Rejected,
        ),
        (
            disconnect(Point::Committed),
            A::Unknown,
            JobState::Held,
            R::Unknown,
        ),
        (
            disconnect(Point::Accepted),
            A::Unknown,
            JobState::Held,
            R::Unknown,
        ),
        // The reply to the final dot refuses the message: known, although committed.
        (
            Turn::Fail(Point::Committed, Trouble::Refuse(O::TransientRejection)),
            A::TransientRejection,
            JobState::Deferred,
            R::Deferred,
        ),
        // After the commit nobody can claim that nothing was submitted.
        (
            Turn::Fail(Point::Committed, Trouble::Refuse(O::PreSubmissionFailure)),
            A::Unknown,
            JobState::Held,
            R::Unknown,
        ),
    ];
    for (turn, outcome, state, recipient) in cases {
        let world = World::new(&[1]);
        let owner = LimitOwner::Account(account(1));
        let limit = fixture::limit(1, owner, Unit::Messages, 10).unwrap();
        world.store.put_limit(limit.clone());
        world.providers.script(account(1), [turn.clone()]);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        let job = world.settled(message).await;
        assert_eq!(job.state, state, "{turn:?}");
        assert_eq!(job.recipients, [recipient], "{turn:?}");
        assert_eq!(job.attempts.len(), 1, "{turn:?}");
        assert_eq!(job.attempts[0].outcome, Some(outcome), "{turn:?}");
        let consumed = u64::from(matches!(outcome, A::Accepted | A::Unknown));
        let usage = Usage {
            consumed,
            ..Usage::default()
        };
        assert_eq!(world.store.usage(limit.id()), usage, "{turn:?}");
        let left_work = !matches!(state, JobState::Done);
        assert_eq!(job.failed_attempts, u32::from(left_work), "{turn:?}");
        if state == JobState::Held {
            assert_eq!(job.run_at, NEVER, "{turn:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn another_account_takes_over_only_where_no_duplicate_or_bypass_is_possible() {
    for outcome in O::ALL {
        let world = World::new(&[1, 2]);
        let turn = match outcome {
            O::Accepted => Turn::Accept,
            O::Unknown => Turn::Fail(Point::Accepted, Trouble::Disconnect),
            outcome => refuse(*outcome),
        };
        world.providers.usually(account(1), turn);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        let job = world.settled(message).await;
        if outcome.is_retryable() {
            assert_eq!(job.state, JobState::Done, "{outcome}");
            assert_eq!(accounts(&world, message), [account(1), account(2)]);
            // At once and under the same lease.
            assert_eq!(world.store.claims().len(), 1, "{outcome}");
            assert!(world.elapsed() < Duration::from_secs(1), "{outcome}");
        } else {
            assert_eq!(accounts(&world, message), [account(1)], "{outcome}");
        }
        assert!(world.deliveries(ANN) <= 1, "{outcome}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_fallback_pool_opens_only_for_its_outcomes() {
    for (outcome, opens) in [(O::Throttled, true), (O::TransientRejection, false)] {
        let world = World::new(&[1, 2]);
        let mut first = fixture::pool(1, &[1]).unwrap();
        first.fallback = vec![fixture::fallback(2, &[AttemptOutcome::Throttled])];
        world.route(vec![first, fixture::pool(2, &[2]).unwrap()]);
        world.providers.script(account(1), [refuse(outcome)]);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        world
            .until("delivery", |world| world.deliveries(ANN) == 1)
            .await;
        let second = if opens { account(2) } else { account(1) };
        assert_eq!(accounts(&world, message), [account(1), second], "{outcome}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_failing_message_is_given_up_after_the_allowed_attempts() {
    let world = World::new(&[1]);
    world
        .providers
        .usually(account(1), refuse(O::TransientRejection));
    world.start();
    let message = world.send(TRANSACTIONAL, &[ANN]).await;
    world
        .until("the end", |world| world.job(message).state.is_terminal())
        .await;
    let job = world.job(message);
    assert_eq!(job.state, JobState::Dead);
    assert_eq!(job.reason, Some("max_attempts"));
    assert_eq!(job.recipients, [R::Dead]);
    assert_eq!(job.attempts.len(), 5);
}

#[tokio::test(start_paused = true)]
async fn only_the_recipients_that_failed_are_tried_again() {
    let world = World::new(&[1]);
    world.providers.script(
        account(1),
        [Turn::PerRecipient(vec![
            O::Accepted,
            O::TransientRejection,
            O::PermanentRejection,
        ])],
    );
    world.start();
    let message = world
        .send(TRANSACTIONAL, &[ANN, BOB, "eve@example.net"])
        .await;
    world
        .until("the end", |world| world.job(message).state.is_terminal())
        .await;
    let job = world.job(message);
    assert_eq!(
        job.recipients,
        [R::ProviderAccepted, R::ProviderAccepted, R::Rejected]
    );
    assert_eq!(job.attempts[0].outcome, Some(AttemptOutcome::Partial));
    assert_eq!((world.deliveries(ANN), world.deliveries(BOB)), (1, 1));
    assert_eq!(world.deliveries("eve@example.net"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_long_recipient_list_is_split_under_one_lease() {
    let world = World::new(&[1]);
    world.start();
    let addresses: Vec<String> = (0..100).map(|i| format!("user{i}@example.net")).collect();
    let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
    let message = world.send(TRANSACTIONAL, &addresses).await;
    let job = world.settled(message).await;
    assert_eq!(job.state, JobState::Done);
    assert_eq!(job.attempts.len(), 2);
    assert_eq!(job.failed_attempts, 0);
    assert_eq!(world.store.claims().len(), 1);
    assert!(addresses.iter().all(|a| world.deliveries(a) == 1));
}

/// A provider that needs a visible recipient would show the hidden ones to each other.
#[tokio::test(start_paused = true)]
async fn hidden_recipients_get_a_message_each_where_they_cannot_hide() {
    let hidden = [ANN, "bob@example.net", "eve@example.net"];
    let only_hidden = async |world: &World| {
        let envelope = fixture::envelope(TRANSACTIONAL, &hidden).unwrap();
        let sent = world
            .submit_structured(envelope, common::structured(&[]))
            .await;
        let Ok(Submitted::Created { message, .. }) = sent else {
            panic!("not accepted");
        };
        message
    };
    let world = World::with(&[1], |m| m.hidden = HiddenRecipients::NotAlone);
    world.start();
    let message = only_hidden(&world).await;
    assert_eq!(world.settled(message).await.state, JobState::Done);
    let delivered = world.providers.delivered();
    let each: Vec<_> = delivered.iter().map(|d| d.recipients.len()).collect();
    assert_eq!(each, [1, 1, 1]);
    assert!(hidden.iter().all(|a| world.deliveries(a) == 1));

    // An account that cannot send to them is passed over, and tried for everybody else.
    let world = World::with(&[1], |m| m.hidden = HiddenRecipients::Refused);
    let waiting = only_hidden(&world).await;
    let shown = world.send_structured(&[ANN]).await;
    world.start();
    world.settled(shown).await;
    assert_eq!(world.providers.delivered().len(), 1);
    assert!(world.job(waiting).attempts.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_refused_reservation_moves_on_to_the_next_account() {
    let world = World::new(&[1, 2]);
    let owner = LimitOwner::Account(account(1));
    let limit = fixture::limit(1, owner, Unit::Messages, 1).unwrap();
    world.store.put_limit(limit);
    let mut messages = Vec::new();
    for i in 0..6 {
        let to = format!("user{i}@example.net");
        messages.push(world.send(TRANSACTIONAL, &[to.as_str()]).await);
    }
    world.start();
    for message in &messages {
        let job = world.settled(*message).await;
        assert_eq!(job.state, JobState::Done);
        assert_eq!(job.failed_attempts, 0);
        assert_eq!(job.attempts.len(), 1);
    }
    let delivered = world.providers.delivered();
    let first = delivered.iter().filter(|d| d.account == account(1));
    assert_eq!(first.count(), 1);
}

#[tokio::test(start_paused = true)]
async fn waiting_for_quota_ends_at_the_reset_and_is_not_an_attempt() {
    let world = World::new(&[1]);
    let owner = LimitOwner::Account(account(1));
    let limit = fixture::limit(1, owner, Unit::Messages, 1).unwrap();
    world.store.put_limit(limit);
    world.start();
    let first = world.send(TRANSACTIONAL, &[ANN]).await;
    world.settled(first).await;
    let second = world.send(TRANSACTIONAL, &[BOB]).await;
    let job = world.settled(second).await;
    assert_eq!((job.state, job.failed_attempts), (JobState::Deferred, 0));
    assert!(job.attempts.is_empty());
    let reset = fixture::START.plus(Duration::from_secs(3600));
    assert!(job.run_at >= reset, "{:?}", job.run_at);
    world
        .until("delivery", |world| world.deliveries(BOB) == 1)
        .await;
    assert!(world.elapsed() < Duration::from_secs(3600 + 5));
}

#[tokio::test(start_paused = true)]
async fn a_message_that_loses_the_race_for_the_last_unit_waits_for_the_reset() {
    let world = World::new(&[1]);
    let owner = LimitOwner::Account(account(1));
    let limit = fixture::limit(1, owner, Unit::Messages, 1).unwrap();
    world.store.put_limit(limit);
    // Both are claimed together, so both see one unit left.
    let first = world.send(TRANSACTIONAL, &[ANN]).await;
    let second = world.send(MessageClass::Notification, &[BOB]).await;
    world.start();
    let jobs = [world.settled(first).await, world.settled(second).await];
    let log = world.store.log().into_iter();
    let prepares = log.filter(|(op, _)| *op == Operation::Prepare).count();
    assert_eq!(prepares, 2);
    let waiting = jobs.iter().find(|job| job.state == JobState::Deferred);
    let reset = fixture::START.plus(Duration::from_secs(3600));
    assert!(waiting.unwrap().run_at >= reset);
}

#[tokio::test(start_paused = true)]
async fn a_message_without_a_policy_waits_for_one() {
    let world = World::new(&[1]);
    world.start();
    let envelope = fixture::envelope(TRANSACTIONAL, &[ANN]).unwrap();
    let message = world.send_as(2, envelope).await;
    assert_eq!(world.settled(message).await.state, JobState::Deferred);
    let policy = fixture::policy(2, vec![fixture::pool(1, &[1]).unwrap()]).unwrap();
    world.store.put_policy(fixture::tenant(2), policy);
    world
        .until("delivery", |world| world.deliveries(ANN) == 1)
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_stalled_account_does_not_slow_down_another() {
    // Two tenants with an account each. The first one stalls with more mail than any limit.
    async fn time_for_second(first_stalls: bool) -> Duration {
        let world = World::new(&[1]);
        world.account(fixture::account(1, 20).unwrap());
        world.account(fixture::account(2, 4).unwrap());
        let policy = fixture::policy(2, vec![fixture::pool(1, &[2]).unwrap()]).unwrap();
        world.store.put_policy(fixture::tenant(2), policy);
        if first_stalls {
            world
                .providers
                .usually(account(1), Turn::Fail(Point::Body, Trouble::Stall));
        }
        let second = Turn::AcceptAfter(Duration::from_millis(100));
        world.providers.usually(account(2), second);
        for i in 0..200 {
            let to = format!("a{i}@example.net");
            world.send(TRANSACTIONAL, &[to.as_str()]).await;
        }
        for i in 0..200 {
            let to = format!("b{i}@example.org");
            let envelope = fixture::envelope(TRANSACTIONAL, &[to.as_str()]).unwrap();
            world.send_as(2, envelope).await;
        }
        world.start();
        world
            .until("the second tenant is served", |world| {
                let delivered = world.providers.delivered();
                delivered.iter().filter(|d| d.account == account(2)).count() == 200
            })
            .await;
        world.elapsed()
    }
    let alone = time_for_second(false).await;
    let beside_a_stall = time_for_second(true).await;
    // Both must be near the bound of the account itself: 200 messages, 3 bulk permits, 100 ms.
    assert!(
        beside_a_stall <= alone.mul_f64(1.1),
        "{alone:?} alone, {beside_a_stall:?} beside a stalled account"
    );
}

#[tokio::test(start_paused = true)]
async fn a_backlog_behind_a_stalled_account_costs_little() {
    let world = World::new(&[1]);
    world.account(fixture::account(1, 20).unwrap());
    world
        .providers
        .usually(account(1), Turn::Fail(Point::Body, Trouble::Stall));
    for i in 0..500 {
        let to = format!("user{i}@example.net");
        world.send(TRANSACTIONAL, &[to.as_str()]).await;
    }
    world.start();
    tokio::time::sleep(Duration::from_secs(600)).await;
    let releases = world.store.log().into_iter();
    let releases = releases.filter(|(op, _)| *op == Operation::Release).count();
    // Two a second from the queue, two that may come back early, and the first seconds.
    assert!(releases < 600 * 4 + 1500, "{releases}");
}

/// Backlog behind a small account must use what the account can do.
#[tokio::test(start_paused = true)]
async fn a_backlog_keeps_its_account_busy() {
    for (permits, bulk_permits) in [(1, 1), (4, 3)] {
        let world = World::new(&[1]);
        world.account(fixture::account(1, permits).unwrap());
        let latency = Duration::from_millis(50);
        world
            .providers
            .usually(account(1), Turn::AcceptAfter(latency));
        for i in 0..400 {
            let to = format!("user{i}@example.net");
            world.send(TRANSACTIONAL, &[to.as_str()]).await;
        }
        world.start();
        world
            .until("all are sent", |world| {
                world.providers.delivered().len() == 400
            })
            .await;
        let ideal = latency * 400 / bulk_permits;
        let actual = world.elapsed();
        assert!(actual < ideal * 2, "{actual:?}, ideal {ideal:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn urgent_mail_starts_within_bounded_rounds_and_marketing_still_moves() {
    // One permit is the hardest case: nothing can be reserved on the account.
    for (permits, millis) in [(1, 500), (1, 50), (8, 500)] {
        let world = World::new(&[1]);
        world.account(fixture::account(1, permits).unwrap());
        world
            .providers
            .usually(account(1), Turn::AcceptAfter(Duration::from_millis(millis)));
        for i in 0..2000 {
            let to = format!("m{i}@example.net");
            world.send(MessageClass::Marketing, &[to.as_str()]).await;
        }
        world.start();
        world
            .until("the overload", |world| {
                world.providers.delivered().len() > 20
            })
            .await;
        for round in 0..20 {
            let asked_at = world.clock.now();
            let marketing = world.providers.delivered().len();
            let claims = |world: &World| {
                let log = world.store.log();
                log.iter().filter(|(op, _)| *op == Operation::Claim).count()
            };
            let before = claims(&world);
            let otp = world.send(MessageClass::Otp, &[ANN]).await;
            world
                .until("the otp is claimed", |world| world.job(otp).fence > 0)
                .await;
            assert!(claims(&world) - before <= 8, "round {round}");
            world
                .until("the otp is delivered", |world| {
                    world.job(otp).state == JobState::Done
                })
                .await;
            let waited = world.clock.now().since(asked_at);
            assert!(
                waited < Duration::from_secs(3),
                "{waited:?} with {permits} permits of {millis} ms in round {round}"
            );
            world
                .until("marketing moves on", |world| {
                    world.providers.delivered().len() > marketing + 2
                })
                .await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_urgent_mail_does_not_lock_out_the_other_classes() {
    for permits in [1, 8] {
        let world = World::new(&[1]);
        world.account(fixture::account(1, permits).unwrap());
        world
            .providers
            .usually(account(1), Turn::AcceptAfter(Duration::from_millis(500)));
        for i in 0..3000 {
            let to = format!("o{i}@example.net");
            world.send(MessageClass::Otp, &[to.as_str()]).await;
        }
        world.start();
        world
            .until("the flood", |world| world.providers.delivered().len() > 20)
            .await;
        let mut marketing = Vec::new();
        for i in 0..5 {
            let to = format!("m{i}@example.net");
            marketing.push(world.send(MessageClass::Marketing, &[to.as_str()]).await);
        }
        let asked_at = world.clock.now();
        world
            .until("marketing is sent", |world| {
                marketing
                    .iter()
                    .all(|m| world.job(*m).state == JobState::Done)
            })
            .await;
        let waited = world.clock.now().since(asked_at);
        assert!(waited < Duration::from_secs(120), "{waited:?}, {permits}");
        // A backlog must not turn into a storm of claims that lead nowhere.
        let released = world.store.log().into_iter();
        let released = released.filter(|(op, _)| *op == Operation::Release).count();
        let sent = world.providers.delivered().len();
        assert!(released < 5000 + 4 * sent, "{released} for {sent} sent");
        let still_waiting = |job: JobView| !job.state.is_terminal();
        assert!(world.store.jobs().into_iter().any(still_waiting));
    }
}

#[tokio::test(start_paused = true)]
async fn every_class_and_project_progresses_under_overload() {
    let world = World::new(&[1]);
    let bulk = [
        MessageClass::Transactional,
        MessageClass::Notification,
        MessageClass::Marketing,
    ];
    world.account(fixture::account(1, 1000).unwrap());
    for class in bulk.into_iter().chain([MessageClass::Otp]) {
        for i in 0..400 {
            let to = format!("{class}{i}@example.net");
            world.send(class, &[to.as_str()]).await;
        }
    }
    let policy = fixture::policy(2, vec![fixture::pool(1, &[1]).unwrap()]).unwrap();
    world.store.put_policy(fixture::tenant(2), policy);
    let mut small = Vec::new();
    for i in 0..5 {
        let to = format!("small{i}@example.org");
        let envelope = fixture::envelope(MessageClass::Marketing, &[to.as_str()]).unwrap();
        small.push(world.send_as(2, envelope).await);
    }
    world.start();
    world
        .until("everything is claimed", |world| {
            world.store.claims().len() >= 1605
        })
        .await;
    let claims = world.store.claims();
    let early = &claims[..400];
    let count = |class| early.iter().filter(|(c, _)| *c == class).count();
    let [transactional, notification, marketing] = bulk.map(count);
    assert!(marketing >= 15, "{marketing}");
    assert!(notification > marketing, "{notification} and {marketing}");
    assert!(transactional > notification);
    assert!(count(MessageClass::Otp) > transactional);
    // The project with 5 messages is not behind the 400 of the other one.
    let last = claims
        .iter()
        .filter(|(class, _)| *class == MessageClass::Marketing)
        .position(|(_, message)| *message == small[4]);
    assert!(last.unwrap() <= 12, "{last:?}");
}

#[tokio::test(start_paused = true)]
async fn an_expired_message_is_never_sent() {
    let within = |seconds| Some(fixture::START.plus(Duration::from_secs(seconds)));

    // While it waits for a retry. The account works again before the message expires.
    let world = World::new(&[1]);
    world.providers.script(account(1), [refuse(O::Throttled)]);
    world.start();
    let mut envelope = fixture::envelope(TRANSACTIONAL, &[ANN]).unwrap();
    // The cooldown of the only account is longer than the message lives.
    envelope.expires_at = within(30);
    let message = world.send_as(1, envelope).await;
    world
        .until("the end", |world| world.job(message).state.is_terminal())
        .await;
    assert_eq!(world.job(message).state, JobState::Expired);
    assert_eq!(world.job(message).recipients, [R::Expired]);

    // While no worker runs, with a retry already planned before the expiry.
    let world = World::new(&[1]);
    let mut envelope = fixture::envelope(TRANSACTIONAL, &[ANN]).unwrap();
    envelope.expires_at = within(100);
    let message = world.send_as(1, envelope).await;
    world.clock.jump(Duration::from_secs(100));
    world.start();
    assert_eq!(world.settled(message).await.state, JobState::Expired);
    assert!(world.providers.started().is_empty());

    // While its body is on the way.
    let world = World::new(&[1, 2]);
    let slow = Turn::AcceptAfter(Duration::from_secs(200));
    world.providers.script(account(1), [slow]);
    world.start();
    let mut envelope = fixture::envelope(TRANSACTIONAL, &[ANN]).unwrap();
    envelope.expires_at = within(100);
    let message = world.send_as(1, envelope).await;
    assert_eq!(world.settled(message).await.state, JobState::Expired);
    assert_eq!(world.providers.delivered().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_lost_lease_stops_the_attempt_without_a_write() {
    let slow = Turn::AcceptAfter(LEASE / 2);
    let stalls = [Point::Committed, Point::Accepted].map(|p| Turn::Fail(p, Trouble::Stall));
    for turn in [slow].into_iter().chain(stalls) {
        let world = World::new(&[1]);
        world.providers.script(account(1), [turn.clone()]);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(world.providers.started().len(), 1);
        world.store.steal(message);
        let (job, before) = (world.job(message), world.store.log().len());
        // Long enough for the slow attempt to go on, and shorter than the lease.
        tokio::time::sleep(LEASE * 3 / 4).await;
        let after = world.store.log().split_off(before);
        let touched: Vec<Operation> = after
            .into_iter()
            .filter(|(_, touched)| *touched == Some(job.id))
            .map(|(operation, _)| operation)
            .collect();
        // The renewal that finds out, and then not even a refused write.
        assert_eq!(touched, [Operation::Renew], "{turn:?}");
        assert_eq!(world.job(message).attempts, job.attempts, "{turn:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_lease_lives_as_long_as_a_slow_attempt() {
    let world = World::new(&[1]);
    let slow = Turn::AcceptAfter(LEASE * 10);
    world.providers.script(account(1), [slow]);
    // Storage failures in between must not end it either.
    world.store.fail(
        Operation::Renew,
        [StoreFault::Fail, StoreFault::FailAfterCommit],
    );
    world.start();
    let message = world.send(TRANSACTIONAL, &[ANN]).await;
    let job = world.settled(message).await;
    assert_eq!((job.state, job.fence), (JobState::Done, 1));
    assert_eq!(job.attempts.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_transport_that_never_returns_does_not_keep_the_job_for_ever() {
    for (point, state) in [
        (Point::Body, JobState::Done),
        (Point::Committed, JobState::Held),
    ] {
        let world = World::new(&[1]);
        world
            .providers
            .script(account(1), [Turn::Fail(point, Trouble::Stall)]);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        tokio::time::sleep(Duration::from_secs(2 * 3600)).await;
        assert_eq!(world.job(message).state, state, "{point:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_finishes_running_attempts_and_starts_none() {
    let world = World::new(&[1]);
    world
        .providers
        .usually(account(1), Turn::AcceptAfter(Duration::from_secs(5)));
    world.start();
    let addresses: Vec<String> = (0..100).map(|i| format!("user{i}@example.net")).collect();
    let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
    let message = world.send(TRANSACTIONAL, &addresses).await;
    world
        .until("the attempt", |world| world.providers.started().len() == 1)
        .await;
    world.front.shutdown(Duration::from_secs(30)).await;
    // The first batch is recorded, and the second goes back to the queue at once.
    let job = world.job(message);
    assert_eq!(job.state, JobState::Queued);
    assert_eq!(job.attempts.len(), 1);
    assert_eq!(job.attempts[0].outcome, Some(AttemptOutcome::Accepted));
    let accepted = job.recipients.iter().filter(|r| r.is_accepted());
    assert_eq!(accepted.count(), 50);

    tokio::spawn(world.instance(2, 8).run());
    assert_eq!(world.settled(message).await.state, JobState::Done);
    assert!(addresses.iter().all(|a| world.deliveries(a) == 1));
}

#[tokio::test(start_paused = true)]
async fn an_aborted_attempt_is_recovered_from_its_phase() {
    for (point, phase, state) in [
        (Point::Body, AttemptPhase::Prepared, JobState::Done),
        (Point::Committed, AttemptPhase::Committing, JobState::Held),
        (Point::Accepted, AttemptPhase::Committing, JobState::Held),
    ] {
        let world = World::new(&[1]);
        let owner = LimitOwner::Account(account(1));
        let limit = fixture::limit(1, owner, Unit::Messages, 10).unwrap();
        world.store.put_limit(limit.clone());
        world
            .providers
            .script(account(1), [Turn::Fail(point, Trouble::Stall)]);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        world.front.shutdown(Duration::from_secs(10)).await;
        assert!(world.elapsed() >= Duration::from_secs(11));
        let job = world.job(message);
        assert_eq!(job.state, JobState::Leased, "{point:?}");
        assert_eq!(job.attempts[0].phase, phase, "{point:?}");

        tokio::spawn(world.instance(2, 8).run());
        world.at_rest(message).await;
        assert_eq!(world.job(message).state, state, "{point:?}");
        assert!(world.deliveries(ANN) <= 1, "{point:?}");
        let usage = Usage {
            consumed: 1,
            ..Usage::default()
        };
        assert_eq!(world.store.usage(limit.id()), usage, "{point:?}");
    }
}

/// Stops the process before and after every write of a delivery, then lets another one recover.
#[tokio::test(start_paused = true)]
async fn a_crash_at_any_write_neither_loses_nor_repeats_the_message() {
    use Operation::{Claim, MarkCommitting, Prepare, Recheck, Release, RoutingInputs, Settle};
    for operation in [
        Claim,
        Recheck,
        RoutingInputs,
        Prepare,
        MarkCommitting,
        Settle,
        Release,
    ] {
        for fault in [StoreFault::Hang, StoreFault::HangAfterCommit] {
            let world = World::new(&[1]);
            let message = world.send(TRANSACTIONAL, &[ANN]).await;
            world.store.fail(operation, [fault]);
            let first = world.instance(1, 8);
            let running = tokio::spawn(Arc::clone(&first).run());
            tokio::time::sleep(Duration::from_secs(1)).await;
            // A hanging claim holds up the shutdown until the process is killed.
            running.abort();
            first.shutdown(Duration::ZERO).await;

            tokio::spawn(world.instance(2, 8).run());
            let job = world.at_rest(message).await;
            let at = format!("{operation:?} {fault:?}");
            let sent_unrecorded = matches!(
                (operation, fault),
                (MarkCommitting, StoreFault::HangAfterCommit) | (Settle, StoreFault::Hang)
            );
            if sent_unrecorded {
                assert_eq!(job.state, JobState::Held, "{at}");
                assert_eq!(job.recipients, [R::Unknown], "{at}");
            } else {
                assert_eq!(job.state, JobState::Done, "{at}");
                assert_eq!(world.deliveries(ANN), 1, "{at}");
            }
            assert!(world.deliveries(ANN) <= 1, "{at}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_result_is_recorded_even_when_storage_fails_at_first() {
    for fault in [StoreFault::Fail, StoreFault::FailAfterCommit] {
        for operation in [Operation::Settle, Operation::Release] {
            let world = World::new(&[1]);
            world.store.fail(operation, [fault, fault, fault]);
            world.start();
            let message = world.send(TRANSACTIONAL, &[ANN]).await;
            assert_eq!(world.settled(message).await.state, JobState::Done);
            assert_eq!(world.providers.started().len(), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn orders_and_suppressions_count_between_two_batches() {
    type Act = fn(&World, MessageId);
    let cases: [(Act, JobState, R); 4] = [
        (
            |world, message| world.store.ask(message, OperatorOrder::Cancel),
            JobState::Cancelled,
            R::Cancelled,
        ),
        (
            |world, message| world.store.ask(message, OperatorOrder::Pause),
            JobState::Paused,
            R::Queued,
        ),
        (
            |world, message| world.store.revoke_sender(message),
            JobState::Done,
            R::Rejected,
        ),
        (
            |world, _| {
                for i in 50..100 {
                    world.store.suppress(&format!("user{i}@example.net"));
                }
            },
            JobState::Done,
            R::Suppressed,
        ),
    ];
    for (act, state, rest) in cases {
        let world = World::new(&[1]);
        world
            .providers
            .usually(account(1), Turn::AcceptAfter(Duration::from_secs(5)));
        world.start();
        let addresses: Vec<String> = (0..100).map(|i| format!("user{i}@example.net")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let message = world.send(TRANSACTIONAL, &addresses).await;
        world
            .until("the attempt", |world| world.providers.started().len() == 1)
            .await;
        act(&world, message);
        let job = world.settled(message).await;
        assert_eq!(job.state, state);
        assert!(
            job.recipients[..50]
                .iter()
                .all(|r| *r == R::ProviderAccepted)
        );
        assert!(job.recipients[50..].iter().all(|r| *r == rest), "{state}");
        assert_eq!(world.providers.started().len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn an_idempotency_key_resolves_an_unknown_outcome_without_a_duplicate() {
    let documented = Duration::from_secs(24 * 3600);
    for point in [Point::Committed, Point::Accepted] {
        let world = World::with(&[1, 2], |manifest| manifest.idempotency = Some(documented));
        let lost = Turn::Fail(point, Trouble::Disconnect);
        world.providers.script(account(1), [lost.clone(), lost]);
        world.start();
        let message = world.send(TRANSACTIONAL, &[ANN, BOB]).await;
        world
            .until("the end", |world| world.job(message).state.is_terminal())
            .await;
        let job = world.job(message);
        assert_eq!(job.state, JobState::Done, "{point:?}");
        assert_eq!(accounts(&world, message), [account(1); 3], "{point:?}");
        assert_eq!((world.deliveries(ANN), world.deliveries(BOB)), (1, 1));
    }
}

#[tokio::test(start_paused = true)]
async fn a_partly_answered_replay_is_not_repeated() {
    let documented = Duration::from_secs(24 * 3600);
    let world = World::with(&[1], |manifest| manifest.idempotency = Some(documented));
    let half = Turn::PerRecipient(vec![O::Accepted, O::Unknown]);
    let lost = Turn::Fail(Point::Accepted, Trouble::Disconnect);
    world.providers.script(account(1), [lost, half]);
    world.start();
    let message = world.send(TRANSACTIONAL, &[ANN, BOB]).await;
    world
        .until("the replay", |world| world.providers.started().len() == 2)
        .await;
    tokio::time::sleep(LEASE * 10).await;
    let job = world.job(message);
    assert_eq!((job.state, job.run_at), (JobState::Held, NEVER));
    assert_eq!(job.reason, Some("unknown_outcome"));
    assert_eq!(job.recipients, [R::ProviderAccepted, R::Unknown]);
    assert_eq!(world.providers.started().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn no_replay_after_the_documented_window() {
    let documented = Duration::from_secs(1800);
    let world = World::with(&[1], |manifest| manifest.idempotency = Some(documented));
    let lost = Turn::Fail(Point::Accepted, Trouble::Disconnect);
    world.providers.script(account(1), [lost]);
    let first = world.instance(2, 8);
    tokio::spawn(Arc::clone(&first).run());
    let message = world.send(TRANSACTIONAL, &[ANN]).await;
    let job = world.settled(message).await;
    assert_eq!(job.state, JobState::Held);
    assert!(job.run_at < NEVER);
    first.shutdown(Duration::ZERO).await;
    // Every worker is down until the provider has forgotten the key.
    world.clock.jump(documented);
    world.start();
    world
        .until("the replay is dropped", |world| {
            world.job(message).run_at == NEVER
        })
        .await;
    assert_eq!(world.job(message).state, JobState::Held);
    assert_eq!(world.providers.started().len(), 1);
}

/// The only account would be rested after five failures, and `healthy` would have to wait.
#[tokio::test(start_paused = true)]
async fn an_unreadable_body_does_not_blame_the_account_and_ends_only_when_damaged() {
    for damaged in [true, false] {
        let world = World::new(&[1]);
        let owner = LimitOwner::Account(account(1));
        let limit = fixture::limit(1, owner, Unit::Messages, 100).unwrap();
        world.store.put_limit(limit.clone());
        let mut messages = Vec::new();
        for _ in 0..10 {
            messages.push(world.send(TRANSACTIONAL, &[ANN]).await);
        }
        let payloads = world.store.payload_ids();
        for payload in &payloads {
            if damaged {
                world.payloads.damage(*payload);
            } else {
                world.payloads.set_readable(*payload, false);
            }
        }
        world.start();
        for message in &messages {
            let job = world.settled(*message).await;
            let outcome = job.attempts[0].outcome;
            assert_eq!(outcome, Some(AttemptOutcome::PreSubmissionFailure));
            if damaged {
                assert_eq!(job.state, JobState::Dead);
                assert_eq!(job.reason, Some("payload_integrity"));
            } else {
                assert_eq!(job.state, JobState::Deferred);
            }
        }
        assert_eq!(world.store.usage(limit.id()), Usage::default());
        let healthy = world.send(TRANSACTIONAL, &[BOB]).await;
        assert_eq!(world.settled(healthy).await.state, JobState::Done);

        for payload in &payloads {
            world.payloads.set_readable(*payload, true);
        }
        for message in &messages {
            let job = world.at_rest(*message).await;
            let end = if damaged {
                JobState::Dead
            } else {
                JobState::Done
            };
            assert_eq!(job.state, end);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_changed_account_gets_a_new_transport_and_a_broken_one_is_left_out() {
    let world = World::new(&[1, 2]);
    world.start();
    let first = world.send(TRANSACTIONAL, &[ANN]).await;
    world.settled(first).await;
    let again = world.send(TRANSACTIONAL, &[ANN]).await;
    world.settled(again).await;
    assert_eq!(world.providers.connects(), [(account(1), 1)]);

    let mut changed = fixture::account(1, 100).unwrap();
    changed.version = 2;
    world.account(changed);
    world.providers.refuse_connect(account(1));
    let second = world.send(TRANSACTIONAL, &[BOB]).await;
    assert_eq!(world.settled(second).await.state, JobState::Done);
    assert_eq!(accounts(&world, second), [account(2)]);
    assert!(world.providers.connects().contains(&(account(1), 2)));
}

#[tokio::test(start_paused = true)]
async fn a_transport_that_skips_the_commit_cannot_cause_a_resend() {
    let world = World::new(&[1]);
    world
        .providers
        .script(account(1), [Turn::AcceptWithoutCommit]);
    world.start();
    let message = world.send(TRANSACTIONAL, &[ANN]).await;
    let job = world.settled(message).await;
    assert_eq!(job.recipients, [R::ProviderAccepted]);
    assert_eq!(world.deliveries(ANN), 1);
}

#[tokio::test(start_paused = true)]
async fn a_failing_account_is_rested_and_probed() {
    let world = World::new(&[1, 2]);
    world
        .providers
        .usually(account(1), Turn::Fail(Point::Connect, Trouble::Disconnect));
    world.start();
    for i in 0..50 {
        let to = format!("user{i}@example.net");
        let message = world.send(TRANSACTIONAL, &[to.as_str()]).await;
        assert_eq!(world.settled(message).await.state, JobState::Done);
    }
    let tried = |world: &World| {
        let started = world.providers.started();
        started.iter().filter(|(a, _)| *a == account(1)).count()
    };
    assert_eq!(tried(&world), 5);
    world.providers.usually(account(1), Turn::Accept);
    tokio::time::sleep(Duration::from_secs(31)).await;
    for _ in 0..3 {
        let message = world.send(TRANSACTIONAL, &[ANN]).await;
        world.settled(message).await;
    }
    assert_eq!(tried(&world), 8);
}

#[tokio::test(start_paused = true)]
async fn refused_credentials_are_known_until_the_provider_takes_them() {
    let world = World::new(&[1]);
    let turns = [
        (refuse(O::AuthFailure), true),
        // Says nothing about the credentials.
        (Turn::Fail(Point::Connect, Trouble::Disconnect), true),
        (refuse(O::PermanentRejection), false),
        (refuse(O::AuthFailure), true),
        (Turn::Accept, false),
    ];
    world.start();
    for (turn, is_refused) in turns {
        world.providers.usually(account(1), turn.clone());
        let before = world.providers.started().len();
        world.send(TRANSACTIONAL, &[ANN]).await;
        world
            .until("an attempt", |world| {
                world.providers.started().len() > before
            })
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let expected = if is_refused { vec![account(1)] } else { vec![] };
        assert_eq!(world.front.refused_accounts(), expected, "{turn:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn parallel_jobs_share_a_rotation_exactly_and_it_survives_a_restart() {
    let world = World::new(&[1, 2, 3]);
    let mut pool = fixture::pool(1, &[1, 2, 3]).unwrap();
    pool.strategy = Strategy::RoundRobin;
    world.route(vec![pool]);
    for i in 0..31 {
        let to = format!("user{i}@example.net");
        world.send(TRANSACTIONAL, &[to.as_str()]).await;
    }
    world.start();
    let uses = |world: &World| {
        let started = world.providers.started();
        [1, 2, 3].map(|n| started.iter().filter(|(a, _)| *a == account(n)).count())
    };
    world
        .until("all are sent", |world| {
            world.providers.delivered().len() == 31
        })
        .await;
    assert_eq!(uses(&world), [11, 10, 10]);
    world.front.shutdown(LEASE).await;
    let second = world.instance(2, 8);
    let message = world.send_through_store(TRANSACTIONAL, ANN).await;
    tokio::spawn(second.run());
    world.settled(message).await;
    assert_eq!(uses(&world), [11, 11, 10]);
}

#[tokio::test(start_paused = true)]
async fn eight_bit_content_goes_only_to_an_account_that_takes_it() {
    let world = World::with(&[1], |manifest| {
        manifest.features = BTreeSet::from([Feature::RawMime]);
    });
    world.start();
    let submitter = fixture::submitter(fixture::tenant(1)).unwrap();
    let envelope = fixture::envelope(TRANSACTIONAL, &[ANN]).unwrap();
    let mut draft = world
        .front
        .submit(submitter, envelope, b"")
        .await
        .ok()
        .unwrap();
    draft
        .write("Subject: x\r\n\r\ncafé\r\n".as_bytes())
        .await
        .unwrap();
    draft
        .finish(fixture::scan("app@example.com").unwrap())
        .await
        .unwrap();
    let seven_bit = world.send(TRANSACTIONAL, &[BOB]).await;
    assert_eq!(world.settled(seven_bit).await.state, JobState::Done);
    let other = world
        .store
        .jobs()
        .into_iter()
        .find(|j| j.message != seven_bit);
    assert_eq!(
        world.settled(other.unwrap().message).await.state,
        JobState::Deferred
    );
    assert_eq!(world.deliveries(ANN), 0);
}

#[tokio::test(start_paused = true)]
async fn a_test_message_stays_on_its_account() {
    // The second tenant has no policy.
    for tenant in [1, 2] {
        for lasting in [false, true] {
            let world = World::new(&[2, 1]);
            let refuse = refuse(O::TransientRejection);
            if lasting {
                world.providers.usually(account(1), refuse);
            } else {
                world.providers.script(account(1), [refuse]);
            }
            world.start();
            let mut submitter = fixture::submitter(fixture::tenant(tenant)).unwrap();
            submitter.origin = Origin::Test {
                user: UserId::new(fixture::START, [1; 10]),
                account: account(1),
            };
            let envelope = fixture::envelope(TRANSACTIONAL, &[ANN]).unwrap();
            let draft = world.front.submit(submitter, envelope, b"").await;
            let mut draft = draft.ok().unwrap();
            draft.write(common::BODY).await.unwrap();
            draft
                .finish(fixture::scan("app@example.com").unwrap())
                .await
                .unwrap();
            let message = world.store.jobs()[0].message;
            let job = world.at_rest(message).await;
            let (state, attempts) = if lasting {
                (JobState::Dead, 5)
            } else {
                (JobState::Done, 2)
            };
            assert_eq!(job.state, state);
            assert_eq!(accounts(&world, message), vec![account(1); attempts]);
        }
    }
}

/// The `Message-ID` that a recipient sees. An account that takes JSON is told it by the adapter.
fn seen_id(delivered: &Delivered) -> String {
    match &delivered.content {
        Content::Structured(content) => message_id(delivered.message, &content.from.address),
        Content::RawMime(_) => {
            let parsed = MessageParser::new().parse(&delivered.body[..]).unwrap();
            assert_eq!(parsed.subject(), Some("Größe"));
            parsed.message_id().unwrap().to_owned()
        }
    }
}

#[tokio::test(start_paused = true)]
async fn each_account_gets_the_form_it_takes_with_one_message_id() {
    let world = World::new(&[1, 2]);
    world.json_account(1);
    let half = Turn::PerRecipient(vec![O::Accepted, O::TransientRejection]);
    world.providers.script(account(1), [half]);
    world.start();
    let message = world.send_structured(&[ANN, BOB]).await;
    assert_eq!(world.settled(message).await.state, JobState::Done);
    let delivered = world.providers.delivered();
    let [json, mime] = delivered.as_slice() else {
        panic!("{delivered:?}");
    };
    assert_eq!((json.account, mime.account), (account(1), account(2)));
    assert!(matches!(json.content, Content::Structured(_)));
    assert_eq!(json.body[..], b"Hello\n<p>Hello</p>"[..]);
    assert!(matches!(mime.content, Content::RawMime(_)));
    assert_eq!(seen_id(json), seen_id(mime));
}

#[tokio::test(start_paused = true)]
async fn a_message_in_mime_goes_only_to_an_account_that_takes_it() {
    let world = World::new(&[1, 2]);
    world.json_account(1);
    world.start();
    let message = world.send(TRANSACTIONAL, &[ANN]).await;
    world.settled(message).await;
    assert_eq!(accounts(&world, message), [account(2)]);
}

#[tokio::test(start_paused = true)]
async fn another_process_sends_the_same_bytes() {
    let world = World::new(&[1]);
    let half = Turn::PerRecipient(vec![O::Accepted, O::TransientRejection]);
    world.providers.script(account(1), [half]);
    world.start();
    let message = world.send_structured(&[ANN, BOB]).await;
    assert_eq!(world.settled(message).await.state, JobState::Deferred);
    world.front.shutdown(Duration::ZERO).await;
    tokio::spawn(world.instance(2, 8).run());
    world.at_rest(message).await;
    let delivered = world.providers.delivered();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0].body, delivered[1].body);
}

#[tokio::test(start_paused = true)]
async fn the_size_limit_of_an_account_applies_to_the_written_message() {
    let sent = World::new(&[1]);
    sent.start();
    sent.send_structured(&[ANN]).await;
    sent.until("delivery", |world| world.deliveries(ANN) == 1)
        .await;
    let size = sent.providers.delivered()[0].body.len() as u64;
    for (max_size, state) in [(size, JobState::Done), (size - 1, JobState::Deferred)] {
        let world = World::with(&[1], |manifest| manifest.max_size = Some(max_size));
        let owner = LimitOwner::Account(account(1));
        let limit = fixture::limit(1, owner, Unit::Bytes, 1_000_000).unwrap();
        world.store.put_limit(limit.clone());
        world.start();
        let message = world.send_structured(&[ANN]).await;
        assert_eq!(world.settled(message).await.state, state);
        let consumed = if state == JobState::Done { size } else { 0 };
        assert_eq!(world.store.usage(limit.id()).consumed, consumed);
    }
}

#[tokio::test(start_paused = true)]
async fn an_unreadable_structured_body_waits_and_a_damaged_one_ends() {
    let world = World::new(&[1]);
    let message = world.send_structured(&[ANN]).await;
    let payload = world.store.payload_ids()[0];
    world.payloads.set_readable(payload, false);
    world.start();
    let job = world.settled(message).await;
    assert_eq!((job.state, job.failed_attempts), (JobState::Deferred, 0));
    world.payloads.set_readable(payload, true);
    world.payloads.damage(payload);
    let job = world.at_rest(message).await;
    assert_eq!(job.state, JobState::Dead);
    assert_eq!(job.reason, Some("payload_integrity"));
    assert!(world.providers.started().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_idle_process_polls_rarely_and_still_finds_foreign_work() {
    let world = World::new(&[1]);
    world.start();
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let claims = || world.store.log().into_iter();
    let claims = claims().filter(|(op, _)| *op == Operation::Claim).count();
    // Two claims ask for all six classes.
    assert!(claims <= 2 * (3600 / 8) + 20, "{claims}");

    // Accepted by a process that stops before it can send.
    let asked_at = world.clock.now();
    world.send_through_store(MessageClass::Otp, ANN).await;
    world
        .until("delivery", |world| world.deliveries(ANN) == 1)
        .await;
    let waited = world.clock.now().since(asked_at);
    assert!(waited <= Duration::from_secs(9), "{waited:?}");

    // Its own is sent at once, also at a planned time.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let asked_at = world.clock.now();
    let mut envelope = fixture::envelope(TRANSACTIONAL, &[BOB]).unwrap();
    envelope.send_at = Some(asked_at.plus(Duration::from_secs(100)));
    world.send_as(1, envelope).await;
    world
        .until("delivery", |world| world.deliveries(BOB) == 1)
        .await;
    let waited = world.clock.now().since(asked_at);
    assert!(waited < Duration::from_millis(100_500), "{waited:?}");
}
