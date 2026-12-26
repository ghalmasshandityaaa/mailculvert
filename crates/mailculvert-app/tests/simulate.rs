//! The simulator against the live dispatcher: the same decision, and nothing changed by asking.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::{LEASE, TestDispatcher, World, audit};
use mailculvert_app::{
    dispatch::{Config, Dispatcher},
    operate::{
        Engine as _, MessageControl as _, NewQueuePause, QueuePart, Reason, SimulatedMessage,
        Simulation,
    },
    ports::{Clock as _, Entropy},
};
use mailculvert_domain::{
    id::InstanceId,
    quota::{LimitOwner, Unit},
    routing::{Cost, Decision, Fallback, Member, Policy, Pool, Route, Strategy as Order, Target},
    rules::{Action, Condition, Name, Rule},
    state::{AccountState, AttemptOutcome, RecipientOutcome as O, RecipientState as R},
    submission::MessageClass,
};
use mailculvert_testkit::{Operation, SeededEntropy, Turn, fixture};
use proptest::{prelude::*, sample::select};

const SEED: [u8; 8] = [7, 1, 9, 3, 5, 2, 8, 6];

/// Every route gets the same seed. Only route seeds and delays have 8 bytes.
struct OneSeed(SeededEntropy);

impl Entropy for OneSeed {
    fn fill(&self, bytes: &mut [u8]) {
        match <&mut [u8; 8]>::try_from(&mut *bytes) {
            Ok(seed) => *seed = SEED,
            Err(_) => self.0.fill(bytes),
        }
    }
}

#[derive(Clone, Debug)]
struct AccountPlan {
    state: AccountState,
    concurrency: u32,
    takes_mime: bool,
    owns_sender: bool,
    cost: Option<u64>,
    free: u64,
    cap: Option<u64>,
}

#[derive(Clone, Debug)]
struct Plan {
    accounts: Vec<AccountPlan>,
    /// Strategy, then weight and priority of each account, for two pools.
    pools: Vec<(Order, Vec<(u16, u16)>)>,
    rules: Vec<(u8, u8)>,
    /// Mail before the question, with what the providers do.
    history: Vec<(u8, bool)>,
    turns: Vec<(u8, O)>,
    probe: (MessageClass, bool, usize),
}

fn plans() -> impl Strategy<Value = Plan> {
    let account = (
        prop_oneof![5 => Just(AccountState::Enabled), 1 => Just(AccountState::Draining)],
        1..6_u32,
        prop::bool::weighted(0.8),
        prop::bool::weighted(0.9),
        prop::option::of(0..500_u64),
        0..3_u64,
        prop::option::of(1..12_u64),
    );
    let account = account.prop_map(
        |(state, concurrency, takes_mime, owns_sender, cost, free, cap)| AccountPlan {
            state,
            concurrency,
            takes_mime,
            owns_sender,
            cost,
            free,
            cap,
        },
    );
    let members = prop::collection::vec((0..4_u16, 0..3_u16), 4);
    let outcomes = select(vec![
        O::Accepted,
        O::Throttled,
        O::TransientRejection,
        O::AuthFailure,
    ]);
    (
        prop::collection::vec(account, 1..5),
        prop::collection::vec((select(Order::ALL), members), 2),
        prop::collection::vec((0..7_u8, 0..4_u8), 0..4),
        prop::collection::vec((0..4_u8, any::<bool>()), 0..12),
        prop::collection::vec((1..5_u8, outcomes), 0..30),
        (select(MessageClass::ALL), any::<bool>(), 1..8_usize),
    )
        .prop_map(|(accounts, pools, rules, history, turns, probe)| Plan {
            accounts,
            pools,
            rules,
            history,
            turns,
            probe,
        })
}

fn condition(kind: u8) -> Condition {
    match kind {
        0 => Condition::Class(MessageClass::Otp),
        1 => Condition::RecipientDomain("one.example".parse().unwrap()),
        2 => Condition::SizeAbove(400),
        3 => Condition::RecipientsAbove(3),
        4 => Condition::Health {
            target: Target::Account(fixture::account_id(1)),
            is: mailculvert_domain::state::AccountHealth::Unhealthy,
        },
        5 => Condition::CostAbove {
            target: Target::Pool(fixture::pool_id(1)),
            cost: price(100),
        },
        _ => Condition::RemainingQuotaBelow {
            target: Target::Account(fixture::account_id(1)),
            percent: 50,
        },
    }
}

fn price(micros: u64) -> Cost {
    Cost {
        micros,
        currency: "USD".parse().unwrap(),
    }
}

fn policy(plan: &Plan) -> Policy {
    let pool = |n: u8| {
        let (strategy, numbers) = &plan.pools[usize::from(n) - 1];
        let members = (1..=plan.accounts.len() as u8).zip(numbers);
        let mut members: Vec<Member> = members
            .map(|(account, (weight, priority))| Member {
                target: Target::Account(fixture::account_id(account)),
                weight: *weight,
                priority: *priority,
                cost: None,
            })
            .collect();
        members[0].weight = members[0].weight.max(1);
        Pool {
            id: fixture::pool_id(n),
            name: Name::try_from(format!("pool {n}")).unwrap(),
            strategy: *strategy,
            members,
            fallback: if n == 1 {
                vec![Fallback {
                    pool: fixture::pool_id(2),
                    on: [AttemptOutcome::QuotaExhausted, AttemptOutcome::Throttled].into(),
                }]
            } else {
                Vec::new()
            },
        }
    };
    let mut draft = fixture::draft(1, vec![pool(1), pool(2)]);
    draft.rules = plan
        .rules
        .iter()
        .map(|(when, action)| Rule {
            name: Name::try_from("rule".to_owned()).unwrap(),
            when: condition(*when),
            action: match action {
                0 => Action::UsePool(fixture::pool_id(1)),
                1 | 2 => Action::UsePool(fixture::pool_id(2)),
                _ => Action::Deny,
            },
        })
        .collect();
    Policy::try_from(draft).unwrap()
}

fn setup(plan: &Plan) -> (World, Arc<TestDispatcher>) {
    let world = World::with(&[1], |manifest| {
        manifest.max_recipients = std::num::NonZeroU32::new(3);
    });
    for (n, account) in (1..).zip(&plan.accounts) {
        let mut record = fixture::account(n, account.concurrency).unwrap();
        if !account.takes_mime {
            record.provider = fixture::JSON_PROVIDER.parse().unwrap();
        }
        if !account.owns_sender {
            record.senders.clear();
        }
        record.state = account.state;
        record.cost = account.cost.map(price);
        record.free_allowance = account.free;
        world.account(record);
        if let Some(cap) = account.cap {
            let owner = LimitOwner::Account(fixture::account_id(n));
            let limit = fixture::limit(n, owner, Unit::Messages, cap).unwrap();
            world.store.put_limit(limit);
        }
    }
    world.store.put_policy(fixture::tenant(1), policy(plan));
    for (account, outcome) in &plan.turns {
        let turn = Turn::PerRecipient(vec![*outcome; 3]);
        world
            .providers
            .script(fixture::account_id(*account), [turn]);
    }
    let dispatcher = Dispatcher::new(
        Arc::new(world.store.clone()),
        world.payloads.clone(),
        world.providers.clone(),
        world.clock.clone(),
        Arc::new(OneSeed(SeededEntropy::new(5))),
        Config {
            instance: InstanceId::new(fixture::START, [5; 10]),
            lease: LEASE,
            settings: fixture::settings(4),
            poll: Duration::from_secs(1),
            hostname: "mx.example.com".parse().unwrap(),
        },
    );
    (world, dispatcher.unwrap())
}

static SENT: AtomicUsize = AtomicUsize::new(0);

async fn compare(plan: Plan) {
    let (world, live) = setup(&plan);
    tokio::spawn(Arc::clone(&live).run());
    for (class, structured) in &plan.history {
        if *structured {
            world.send_structured(&["past@one.example"]).await;
        } else {
            let class = MessageClass::ALL[usize::from(*class)];
            world.send(class, &["past@two.example"]).await;
        }
        live.wake();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // The queue is paused, so that the message waits while the question is asked.
    let part = QueuePart {
        tenant: Some(fixture::tenant(1)),
        class: None,
    };
    let pause = NewQueuePause {
        part,
        reason: Reason::parse("test").unwrap(),
        now: world.clock.now(),
    };
    world.store.pause_queue(pause, audit()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (class, structured, count) = plan.probe;
    let to: Vec<String> = (0..count)
        .map(|i| format!("new{i}@{}.example", if i % 3 == 0 { "one" } else { "two" }))
        .collect();
    let to: Vec<&str> = to.iter().map(String::as_str).collect();
    let message = if structured {
        world.send_structured(&to).await
    } else {
        world.send(class, &to).await
    };

    let tenant = fixture::tenant(1);
    let scopes = [mailculvert_domain::permission::Scope::Environment(tenant)];
    let ask = async || {
        let stored = world
            .store
            .stored_message(&scopes, message, world.clock.now());
        let stored = stored.await.unwrap().unwrap();
        let simulation = Simulation {
            policy: None,
            message: SimulatedMessage::Stored(Box::new(stored)),
            seed: u64::from_ne_bytes(SEED),
        };
        live.simulate(simulation).await.unwrap()
    };
    let before = format!("{:?}", world.store.jobs());
    let (writes, started) = (world.store.log().len(), world.providers.started().len());
    let simulated = ask().await;
    for _ in 0..3 {
        assert_eq!(ask().await, simulated, "asking changed the answer");
    }
    assert_eq!(format!("{:?}", world.store.jobs()), before);
    assert_eq!(world.providers.started().len(), started);
    let log = world.store.log();
    assert!(
        log[writes..]
            .iter()
            .all(|(op, _)| *op == Operation::RoutingInputs)
    );

    world.store.resume_queue(part, audit()).await.unwrap();
    live.wake();
    tokio::time::sleep(Duration::from_millis(1)).await;
    let decided = world.store.decisions();
    let decided = decided.iter().find(|(id, _)| *id == message);
    // Groups that are denied are closed before the first attempt.
    let expected: Vec<&Decision> = simulated
        .iter()
        .take_while(|decision| matches!(decision.route, Route::Deny))
        .collect();
    let job = world.job(message);
    for position in expected.iter().flat_map(|decision| &decision.recipients) {
        assert_eq!(job.recipients[*position], R::Rejected, "{simulated:#?}");
    }
    match (simulated.get(expected.len()), decided) {
        (Some(simulated), Some((_, live))) if simulated.selected().is_some() => {
            SENT.fetch_add(1, Ordering::Relaxed);
            let mut simulated = simulated.clone();
            // One attempt takes three recipients at most. The simulator names the whole group.
            simulated.recipients.truncate(live.recipients.len());
            if expected.is_empty() {
                assert_eq!(*live, simulated);
            } else {
                // Positions count only recipients that are still pending.
                assert_eq!(live.route, simulated.route);
                assert_eq!(live.rule, simulated.rule);
            }
        }
        (
            Some(Decision {
                route: Route::Unavailable { .. },
                ..
            })
            | None,
            None,
        ) => {}
        (simulated, live) => panic!("{simulated:#?} but live {live:#?}, {job:#?}"),
    }
}

#[test]
fn the_simulator_decides_like_the_dispatcher() {
    let config = ProptestConfig {
        cases: 1000,
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    proptest!(config, |(plan in plans())| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(compare(plan));
    });
    // Otherwise most cases would compare nothing.
    let sent = SENT.load(Ordering::Relaxed);
    assert!(
        sent > 500,
        "only {sent} of 1000 questions led to an attempt"
    );
}
