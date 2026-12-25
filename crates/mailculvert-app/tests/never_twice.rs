//! The product's promise, under random failures of providers, storage and workers.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod common;

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use common::{LEASE, World};
use mailculvert_domain::{
    quota::{LimitOwner, Unit},
    state::{JobState, RecipientOutcome as O, RecipientState as R},
    submission::MessageClass,
    time::Timestamp,
};
use mailculvert_testkit::{JobView, Operation, Point, Trouble, Turn, fixture};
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
}

fn steps() -> impl Strategy<Value = Step> {
    prop_oneof![
        5 => (1..6_usize, any::<bool>()).prop_map(|(recipients, structured)| Step::Submit { recipients, structured }),
        4 => (0..150_u64).prop_map(|seconds| Step::Wait { seconds }),
        2 => (0..3_usize, 0..20_u64).prop_map(|(worker, grace)| Step::Restart { worker, grace }),
        1 => (0..20_usize).prop_map(|message| Step::Steal { message }),
        1 => (1..200_u64).prop_map(|seconds| Step::Suspend { seconds }),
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
        prop::collection::vec(steps(), 1..25),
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
        }
    }

    // The trouble ends. Whatever is not held must now come to an end by itself.
    world.store.chaos(0, 0);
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
        assert!(days < 5, "no end: {:#?}", world.store.jobs());
        tokio::time::sleep(Duration::from_secs(60)).await;
    }

    let log = world.store.log();
    let claims = log.iter().filter(|(op, _)| *op == Operation::Claim).count();
    // Four processes that poll once a second, and what the jobs themselves cause. With four
    // workers an idle poll takes three claims to ask for all six classes.
    let seconds = started.elapsed().as_secs() as usize + 1;
    let bound = 4 * 3 * seconds + 200 * (messages.len() + 1);
    assert!(claims <= bound, "{claims} claims in {seconds} s");

    let mut copies: BTreeMap<String, usize> = BTreeMap::new();
    for delivered in world.providers.delivered() {
        for recipient in delivered.recipients {
            *copies.entry(recipient.as_str().to_owned()).or_default() += 1;
        }
    }
    for (message, to) in &messages {
        let job = world.job(*message);
        for (address, state) in to.iter().zip(&job.recipients) {
            let copies = copies.get(address).copied().unwrap_or(0);
            let expected = match state {
                R::ProviderAccepted => 1..=1,
                R::Unknown => 0..=1,
                R::Rejected | R::Dead | R::Expired => 0..=0,
                // One unknown recipient holds the job, and the others wait with it.
                R::Queued | R::Deferred if job.recipients.contains(&R::Unknown) => 0..=0,
                other => panic!("{other} is not an end: {job:#?}"),
            };
            assert!(
                expected.contains(&copies),
                "{address} is {state} with {copies} copies: {job:#?}"
            );
        }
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
