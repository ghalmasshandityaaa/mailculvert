//! The product's promise, under random failures of providers, storage and workers.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod common;

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use common::{LEASE, World, audit};
use mailculvert_app::{
    admin::ChangeError,
    operate::{MessageControl as _, NewQueuePause, QueuePart, Reason, Replayed},
    ports::Clock as _,
};
use mailculvert_domain::{
    id::MessageId,
    quota::{LimitOwner, Unit},
    state::{JobState, OperatorOrder, RecipientOutcome as O, RecipientState as R},
    submission::MessageClass,
    time::Timestamp,
};
use mailculvert_testkit::{JobView, Operation, Point, SLOW, StoreFault, Trouble, Turn, fixture};
use proptest::{prelude::*, sample::select};

const NEVER: Timestamp = Timestamp::from_micros(i64::MAX);

/// Everything a transport may do that keeps its contract. One that delivers without calling
/// `commit` leaves no trace if its worker dies in that moment, so nothing could protect from it.
fn turns() -> impl Strategy<Value = Turn> {
    let points = select(vec![
        Point::Connect,
        Point::Body,
        Point::Committed,
        Point::Accepted,
    ]);
    let refusals = select(vec![
        O::PreSubmissionFailure,
        O::TransientRejection,
        O::Throttled,
        O::QuotaExhausted,
        O::AuthFailure,
        O::PermanentRejection,
        O::PolicyDenied,
    ]);
    let troubles = prop_oneof![
        3 => Just(Trouble::Disconnect),
        2 => Just(Trouble::Stall),
        3 => refusals.clone().prop_map(Trouble::Refuse),
    ];
    let outcomes = prop_oneof![2 => Just(O::Accepted), 1 => refusals];
    prop_oneof![
        2 => Just(Turn::Accept),
        2 => (0..200_u64).prop_map(|s| Turn::AcceptAfter(Duration::from_secs(s))),
        6 => (points, troubles).prop_map(|(point, trouble)| match (point, trouble) {
            // A provider that has accepted does not refuse afterwards.
            (Point::Accepted, Trouble::Refuse(_)) => Turn::Fail(point, Trouble::Disconnect),
            (point, trouble) => Turn::Fail(point, trouble),
        }),
        3 => prop::collection::vec(outcomes, 1..6).prop_map(Turn::PerRecipient),
    ]
}

#[derive(Clone, Debug)]
enum Step {
    Submit {
        recipients: usize,
        structured: bool,
    },
    Wait {
        seconds: u64,
    },
    /// Kills one worker process and starts another.
    Restart {
        worker: usize,
        grace: u64,
    },
    Steal {
        message: usize,
    },
    /// The wall clock of all processes moves on, but no timer fires: leases end unnoticed.
    Suspend {
        seconds: u64,
    },
    /// What operators do, to any message or replay so far.
    Order {
        message: usize,
        order: OperatorOrder,
    },
    Resolve {
        message: usize,
        resend: bool,
    },
    Replay {
        message: usize,
    },
    PauseQueue {
        paused: bool,
    },
}

fn steps() -> impl Strategy<Value = Step> {
    prop_oneof![
        5 => (1..6_usize, any::<bool>()).prop_map(|(recipients, structured)| Step::Submit { recipients, structured }),
        4 => (0..150_u64).prop_map(|seconds| Step::Wait { seconds }),
        2 => (0..3_usize, 0..20_u64).prop_map(|(worker, grace)| Step::Restart { worker, grace }),
        1 => (0..20_usize).prop_map(|message| Step::Steal { message }),
        1 => (1..200_u64).prop_map(|seconds| Step::Suspend { seconds }),
        4 => (0..20_usize, select(OperatorOrder::ALL)).prop_map(|(message, order)| Step::Order { message, order }),
        4 => (0..20_usize, any::<bool>()).prop_map(|(message, resend)| Step::Resolve { message, resend }),
        3 => (0..20_usize).prop_map(|message| Step::Replay { message }),
        1 => any::<bool>().prop_map(|paused| Step::PauseQueue { paused }),
    ]
}

#[derive(Clone, Debug)]
struct Plan {
    seed: u64,
    store_failures: u64,
    idempotent: bool,
    turns: Vec<(u8, Turn)>,
    steps: Vec<Step>,
}

fn plans() -> impl Strategy<Value = Plan> {
    (
        any::<u64>(),
        0..25_u64,
        any::<bool>(),
        prop::collection::vec((1..4_u8, turns()), 0..40),
        prop::collection::vec(steps(), 1..35),
    )
        .prop_map(|(seed, store_failures, idempotent, turns, steps)| Plan {
            seed,
            store_failures,
            idempotent,
            turns,
            steps,
        })
}

async fn run(plan: Plan) {
    let started = tokio::time::Instant::now();
    let world = World::with(&[1, 2, 3], |manifest| {
        manifest.max_recipients = std::num::NonZeroU32::new(3);
        manifest.idempotency = plan.idempotent.then_some(Duration::from_secs(3600));
    });
    // It is passed over for MIME messages, and takes its turn for structured ones.
    world.json_account(2);
    let owner = LimitOwner::Workspace(fixture::tenant(1).workspace);
    let limit = fixture::limit(1, owner, Unit::Recipients, 20).unwrap();
    world.store.put_limit(limit.clone());
    for (account, turn) in &plan.turns {
        let account = fixture::account_id(*account);
        world.providers.script(account, [turn.clone()]);
    }
    let mut workers = Vec::new();
    let mut instances = 1..=u8::MAX;
    let mut start = || {
        let worker = world.instance(instances.next().unwrap(), 4);
        tokio::spawn(Arc::clone(&worker).run());
        worker
    };
    for _ in 0..3 {
        workers.push(start());
    }

    let mut messages = Vec::new();
    // Operator decisions, by message.
    let mut resent: BTreeMap<MessageId, usize> = BTreeMap::new();
    let mut marked = BTreeSet::new();
    let everything = QueuePart {
        tenant: Some(fixture::tenant(1)),
        class: None,
    };
    let any_message = |number: usize| {
        let jobs = world.store.jobs();
        Some(jobs.get(number % jobs.len().max(1))?.message)
    };
    for (i, step) in plan.steps.iter().enumerate() {
        match step {
            Step::Submit {
                recipients,
                structured,
            } => {
                let to: Vec<String> = (0..*recipients)
                    .map(|r| format!("m{i}r{r}@example.net"))
                    .collect();
                let refs: Vec<&str> = to.iter().map(String::as_str).collect();
                world.store.chaos(0, 0);
                let message = if *structured {
                    world.send_structured(&refs).await
                } else {
                    world.send(MessageClass::Transactional, &refs).await
                };
                messages.push((message, to));
                world
                    .store
                    .chaos(plan.seed.wrapping_add(i as u64), plan.store_failures);
            }
            Step::Wait { seconds } => tokio::time::sleep(Duration::from_secs(*seconds)).await,
            Step::Restart { worker, grace } => {
                workers[*worker].shutdown(Duration::from_secs(*grace)).await;
                workers[*worker] = start();
            }
            Step::Steal { message } => {
                if let Some((message, _)) = messages.get(*message) {
                    world.store.steal(*message);
                }
            }
            Step::Suspend { seconds } => world.clock.jump(Duration::from_secs(*seconds)),
            Step::Order { message, order } => {
                if let Some(message) = any_message(*message) {
                    let _ = world.order(message, *order).await;
                }
            }
            Step::Resolve { message, resend } => {
                let Some(message) = any_message(*message) else {
                    continue;
                };
                // After a storage error nobody knows whether it counted.
                let refused = |error| matches!(error, ChangeError::Refused(_));
                if !world.resolve(message, *resend).await.is_err_and(refused) {
                    if *resend {
                        *resent.entry(message).or_default() += 1;
                    } else {
                        marked.insert(message);
                    }
                }
            }
            Step::Replay { message } => {
                if let Some(message) = any_message(*message) {
                    let day = world.clock.now().plus(Duration::from_secs(24 * 3600));
                    let _ = world.replay(message, i as u8, Some(day)).await;
                }
            }
            Step::PauseQueue { paused: true } => {
                let pause = NewQueuePause {
                    part: everything,
                    reason: Reason::parse("test").unwrap(),
                    now: world.clock.now(),
                };
                let _ = world.store.pause_queue(pause, audit()).await;
            }
            Step::PauseQueue { paused: false } => {
                let _ = world.store.resume_queue(everything, audit()).await;
            }
        }
    }

    // The trouble ends. Whatever is not held must now come to an end by itself.
    world.store.chaos(0, 0);
    let _ = world.store.resume_queue(everything, audit()).await;
    tokio::time::sleep(LEASE * 3).await;
    for worker in &workers {
        worker.shutdown(Duration::ZERO).await;
    }
    let _last = start();
    // Held jobs with a due time are replays that still have to happen.
    let at_rest = |job: JobView| {
        job.state.is_terminal() || (job.state == JobState::Held && job.run_at == NEVER)
    };
    while !world.store.jobs().into_iter().all(at_rest) {
        let days = started.elapsed().as_secs() / (24 * 3600);
        assert!(days < 6, "no end: {:#?}", world.store.jobs());
        for job in world.store.jobs() {
            if job.state == JobState::Paused {
                world
                    .order(job.message, OperatorOrder::Resume)
                    .await
                    .unwrap();
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }

    let log = world.store.log();
    let claims = log.iter().filter(|(op, _)| *op == Operation::Claim).count();
    // Four processes that poll once a second, and what the jobs themselves cause. With four
    // workers an idle poll takes three claims to ask for all six classes.
    let seconds = started.elapsed().as_secs() as usize + 1;
    let bound = 4 * 3 * seconds + 200 * (world.store.jobs().len() + 1);
    assert!(claims <= bound, "{claims} claims in {seconds} s");

    let mut copies: BTreeMap<String, usize> = BTreeMap::new();
    for delivered in world.providers.delivered() {
        for recipient in delivered.recipients {
            *copies.entry(recipient.as_str().to_owned()).or_default() += 1;
        }
    }
    let jobs = world.store.jobs();
    let mut parents = BTreeSet::new();
    for job in &jobs {
        if let Some(parent) = job.parent {
            assert!(parents.insert(parent), "{parent} was replayed twice");
        }
    }
    // An address belongs to one submitted message and its replays.
    for address in messages.iter().flat_map(|(_, to)| to) {
        let copies = copies.get(address).copied().unwrap_or(0);
        let mut states = Vec::new();
        let (mut resends, mut is_marked) = (0, false);
        for job in &jobs {
            let mut own = job.addresses.iter().zip(&job.recipients);
            let Some((_, state)) = own.find(|(own, _)| own.as_str() == address) else {
                continue;
            };
            let waits = matches!(state, R::Queued | R::Deferred);
            // One unknown recipient holds the job, and the others wait with it.
            assert!(
                !waits || job.recipients.contains(&R::Unknown),
                "{address} was forgotten: {job:#?}"
            );
            states.push(*state);
            resends += resent.get(&job.message).copied().unwrap_or(0);
            is_marked |= marked.contains(&job.message);
        }
        let arrived = states.contains(&R::ProviderAccepted);
        // Without an accepted risk, an accepted or unknown recipient got at most one copy, and any
        // other got none. Each accepted risk may add one.
        let most = resends + usize::from(arrived || states.contains(&R::Unknown));
        let least = usize::from(arrived && !is_marked);
        assert!(
            (least..=most).contains(&copies),
            "{address} is {states:?} with {copies} copies after {resends} resends: {jobs:#?}"
        );
    }
    assert_eq!(world.store.usage(limit.id()).reserved, 0);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn a_recipient_never_gets_two_copies_and_never_gets_lost(plan in plans()) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(run(plan));
    }
}

#[derive(Clone, Copy, Debug)]
enum Act {
    Order(OperatorOrder),
    Resolve,
    Replay,
}

/// Slows the worker down at every step of an attempt, and lets an operator act in that moment.
#[tokio::test(start_paused = true)]
async fn no_order_at_any_step_of_an_attempt_leads_to_a_second_copy() {
    use Operation::{Claim, MarkCommitting, Prepare, Recheck, Release, RoutingInputs, Settle};
    let steps = [
        Claim,
        Recheck,
        RoutingInputs,
        Prepare,
        MarkCommitting,
        Settle,
        Release,
    ];
    let acts = [
        Act::Order(OperatorOrder::Pause),
        Act::Order(OperatorOrder::Resume),
        Act::Order(OperatorOrder::Cancel),
        Act::Resolve,
        Act::Replay,
    ];
    let lost = Turn::Fail(Point::Accepted, Trouble::Disconnect);
    for turn in [Turn::Accept, lost, Turn::PerRecipient(vec![O::Throttled])] {
        for step in steps {
            for fault in [StoreFault::Slow, StoreFault::SlowAfterCommit] {
                for act in acts {
                    let at = format!("{turn:?}, {step:?} {fault:?}, {act:?}");
                    let world = World::new(&[1, 2]);
                    let account = fixture::account_id(1);
                    world.providers.script(account, [turn.clone()]);
                    let to = ["ann@example.net", "bob@example.net"];
                    let message = world.send(MessageClass::Transactional, &to).await;
                    world.store.fail(step, [fault]);
                    world.start();
                    tokio::time::sleep(SLOW / 2).await;
                    let before = world.job(message).state;
                    let was_leased = before == JobState::Leased;
                    let is_busy = was_leased || before == JobState::Held;
                    match act {
                        Act::Order(order) => {
                            let outcome = world.order(message, order).await;
                            if let Ok(outcome) = outcome {
                                assert_eq!(outcome.in_effect, !is_busy, "{at}");
                                let sent = world.deliveries(to[0]) + world.deliveries(to[1]) > 0;
                                assert!(outcome.may_have_been_sent || !sent, "{at}");
                                if order == OperatorOrder::Cancel && outcome.in_effect {
                                    assert_eq!(outcome.state, JobState::Cancelled, "{at}");
                                }
                            }
                        }
                        Act::Resolve => {
                            // Only an outcome that is known to be unknown can be resolved.
                            let result = world.resolve(message, true).await;
                            assert!(!was_leased || result.is_err(), "{at}");
                        }
                        Act::Replay => {
                            let result = world.replay(message, 1, None).await.unwrap();
                            assert!(!was_leased || result != Replayed::Created, "{at}");
                        }
                    }
                    tokio::time::sleep(LEASE * 3).await;
                    if world.job(message).state == JobState::Paused {
                        world.order(message, OperatorOrder::Resume).await.unwrap();
                    }
                    let end = world.at_rest(message).await;
                    // The one thing that may add a copy is a resend that somebody accepted.
                    let resent = matches!(act, Act::Resolve) && end.state != JobState::Held;
                    let _ = world.replay(message, 2, None).await;
                    tokio::time::sleep(LEASE).await;
                    for (address, state) in to.iter().zip(&end.recipients) {
                        let copies = world.deliveries(address);
                        let most = if resent { 2 } else { 1 };
                        assert!(
                            copies <= most,
                            "{address} got {copies} copies: {at}: {end:#?}"
                        );
                        let missing = *state == R::ProviderAccepted && copies == 0;
                        assert!(!missing, "{address} got nothing: {at}: {end:#?}");
                    }
                }
            }
        }
    }
}
