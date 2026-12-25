use mailculvert_app::ports::{ClaimedJob, DispatchStore as _, Prepared};
use mailculvert_domain::{
    id::{AccountId, QuotaGroupId},
    quota::{LimitOwner, Period, SlidingLength, Unit},
    state::RecipientOutcome as Outcome,
};
use proptest::{prelude::*, test_runner::TestRunner};
use tokio::task::JoinSet;

use crate::dialect::args;

use super::support::{Backend, Site, Started, add_account, add_limit, at, new_id, pending, site};

/// Spends all but one unit, then lets a thousand jobs reserve at the same time.
async fn race(site: &Site, accounts: &[AccountId]) {
    let spend = site.submit_leased(4).await;
    let (_, prepared) = site
        .prepare(spend.lease, accounts[0], &pending(&spend), at(1))
        .await
        .unwrap();
    assert!(matches!(prepared, Prepared::Ready { .. }));

    let mut submissions = JoinSet::new();
    for _ in 0..1000 {
        let site = site.clone();
        submissions.spawn(async move { site.submit_leased(1).await });
    }
    let jobs = submissions.join_all().await;
    let mut attempts = JoinSet::new();
    for (i, job) in jobs.into_iter().enumerate() {
        let (site, account) = (site.clone(), accounts[i % accounts.len()]);
        attempts.spawn(async move {
            let prepared = site
                .prepare(job.lease, account, &pending(&job), at(2))
                .await;
            match prepared.unwrap().1 {
                Prepared::Ready { .. } => 1,
                Prepared::QuotaExhausted(_) => 0,
                Prepared::AccountChanged => panic!("nobody changed the account"),
            }
        });
    }
    let ready: u32 = attempts.join_all().await.into_iter().sum();
    assert_eq!(ready, 1);
    assert_eq!(site.count("attempts").await, 2);
    let buckets = site.rows("SELECT consumed, reserved FROM quota_buckets", &[]);
    let buckets = buckets.await;
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].int("reserved").unwrap(), 5);
    site.assert_quota_sums().await;
}

pub async fn last_unit_goes_to_one_of_a_thousand(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Account(site.account);
    add_limit(&site.store, owner, Unit::Recipients, 5, Period::Hour).await;
    race(&site, &[site.account]).await;
}

pub async fn accounts_of_one_group_share_the_last_unit(backend: &Backend) {
    let site = site(backend).await;
    let group = new_id!(QuotaGroupId);
    let create = "INSERT INTO quota_groups (id, provider, name) VALUES (?, 'smtp', 'shared')";
    site.run(create, &args![group]).await;
    let workspace = Some(site.tenant.workspace);
    let accounts = [
        add_account(&site.store, workspace, Some(group)).await,
        add_account(&site.store, workspace, Some(group)).await,
    ];
    let owner = LimitOwner::QuotaGroup(group);
    add_limit(&site.store, owner, Unit::Recipients, 5, Period::Hour).await;
    race(&site, &accounts).await;
}

pub async fn exhausted_limit_reserves_nothing_anywhere(backend: &Backend) {
    let site = site(backend).await;
    let project = LimitOwner::Project(site.tenant.project);
    let credential = LimitOwner::Credential(site.credential);
    let wide = LimitOwner::Provider("smtp".parse().unwrap());
    add_limit(&site.store, wide, Unit::Bytes, 1_000_000, Period::Hour).await;
    add_limit(&site.store, project, Unit::Messages, 100, Period::Minute).await;
    let narrow = add_limit(&site.store, credential, Unit::Recipients, 1, Period::Hour).await;
    let job = site.submit_leased(2).await;
    let before = site.dump().await;
    let (_, prepared) = site
        .prepare(job.lease, site.account, &pending(&job), at(1))
        .await
        .unwrap();
    match prepared {
        Prepared::QuotaExhausted(limit) => assert_eq!(limit.id(), narrow),
        other => panic!("sold more than there is: {other:?}"),
    }
    assert_eq!(site.dump().await, before);
}

pub async fn sliding_window_counts_every_bucket_inside_it(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Account(site.account);
    let period = Period::Sliding {
        length: SlidingLength::try_from(120).unwrap(),
    };
    add_limit(&site.store, owner, Unit::Recipients, 2, period).await;
    // Buckets are 2 seconds wide, so one unit falls into each of two buckets.
    let room = async |now: i64| {
        let job = site.submit_leased(1).await;
        let recipients = pending(&job);
        let prepared = site.prepare(job.lease, site.account, &recipients, at(now));
        matches!(prepared.await.unwrap().1, Prepared::Ready { .. })
    };
    assert!(room(1).await);
    assert!(room(40).await);
    assert!(!room(60).await);
    assert!(!room(121).await, "the first bucket is still partly inside");
    assert!(room(122).await);
    assert!(!room(123).await);
}

#[derive(Clone, Debug)]
enum Step {
    Submit {
        recipients: usize,
    },
    Prepare {
        job: usize,
    },
    Commit {
        job: usize,
    },
    Settle {
        job: usize,
        outcomes: [Outcome; 3],
    },
    /// All workers disappear and their leases run out.
    Crash,
    Wait {
        seconds: i64,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let outcome = prop::sample::select(Outcome::ALL);
    let job = 0..4_usize;
    prop_oneof![
        3 => (1..4_usize).prop_map(|recipients| Step::Submit { recipients }),
        5 => job.clone().prop_map(|job| Step::Prepare { job }),
        3 => job.clone().prop_map(|job| Step::Commit { job }),
        5 => (job, prop::array::uniform3(outcome)).prop_map(|(job, outcomes)| Step::Settle { job, outcomes }),
        1 => Just(Step::Crash),
        2 => (1..90_i64).prop_map(|seconds| Step::Wait { seconds }),
    ]
}

struct Work {
    job: ClaimedJob,
    started: Option<(Started, bool)>,
}

async fn play(site: &Site, steps: &[Step], clock: &mut i64) {
    let mut open: Vec<Work> = Vec::new();
    for step in steps {
        let now = at(*clock);
        match step {
            Step::Submit { recipients } => {
                // The lease outlasts the case; only `Crash` ends it.
                let job = site.submit_leased(*recipients).await;
                let far = at(*clock + 1_000_000);
                site.store.renew(job.lease, far).await.unwrap();
                open.push(Work { job, started: None });
            }
            Step::Prepare { job } => {
                let Some(work) = open.get_mut(*job) else {
                    continue;
                };
                if work.started.is_some() {
                    continue;
                }
                let recipients = pending(&work.job);
                let (attempt, prepared) = site
                    .prepare(work.job.lease, site.account, &recipients, now)
                    .await
                    .unwrap();
                if let Prepared::Ready { reserved } = prepared {
                    let started = Started {
                        lease: work.job.lease,
                        attempt,
                        recipients,
                        reserved,
                    };
                    work.started = Some((started, false));
                }
            }
            Step::Commit { job } => {
                if let Some(Work {
                    started: Some((started, committing @ false)),
                    ..
                }) = open.get_mut(*job)
                {
                    let marked = site
                        .store
                        .mark_committing(started.lease, started.attempt, now);
                    marked.await.unwrap();
                    *committing = true;
                }
            }
            Step::Settle { job, outcomes } => {
                if !open.get(*job).is_some_and(|work| work.started.is_some()) {
                    continue;
                }
                let (started, committing) = open.remove(*job).started.unwrap();
                let mut outcomes = outcomes[..started.recipients.len()].to_vec();
                for outcome in &mut outcomes {
                    let before = *outcome == Outcome::PreSubmissionFailure;
                    let after = matches!(outcome, Outcome::Accepted | Outcome::Unknown);
                    if committing && before {
                        *outcome = Outcome::Throttled;
                    } else if !committing && after {
                        *outcome = Outcome::PreSubmissionFailure;
                    }
                }
                let settlement = started.settlement(&outcomes, now);
                site.store.settle_attempt(settlement).await.unwrap();
            }
            Step::Crash => {
                *clock += 2_000_000;
                site.store.recover_expired(at(*clock), 100).await.unwrap();
                open.clear();
            }
            Step::Wait { seconds } => *clock += seconds,
        }
        site.assert_quota_sums().await;
    }
    *clock += 2_000_000;
    site.store.recover_expired(at(*clock), 100).await.unwrap();
    site.assert_quota_sums().await;
    let reserved = "SELECT limit_id FROM quota_buckets WHERE reserved <> 0";
    assert!(site.rows(reserved, &[]).await.is_empty(), "leaked quota");
}

pub async fn sums_match_reservations_after_any_sequence(backend: &Backend) {
    let site = site(backend).await;
    let workspace = LimitOwner::Workspace(site.tenant.workspace);
    let account = LimitOwner::Account(site.account);
    let sliding = Period::Sliding {
        length: SlidingLength::try_from(120).unwrap(),
    };
    add_limit(&site.store, workspace, Unit::Messages, 3, Period::Minute).await;
    add_limit(&site.store, account.clone(), Unit::Recipients, 6, sliding).await;
    add_limit(&site.store, account, Unit::Bytes, 1_000_000, Period::Hour).await;
    let config = ProptestConfig {
        cases: if backend.is_sqlite() { 48 } else { 24 },
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let clock = std::cell::Cell::new(0);
    let runtime = tokio::runtime::Handle::current();
    let result = TestRunner::new(config).run(&prop::collection::vec(step(), 1..25), |steps| {
        let mut now = clock.get();
        let played = tokio::task::block_in_place(|| {
            runtime.block_on(async {
                // A task, so that a failed assertion becomes an error that proptest can shrink.
                let site = site.clone();
                let task = tokio::spawn(async move {
                    play(&site, &steps, &mut now).await;
                    now
                });
                task.await
            })
        });
        match played {
            Ok(now) => {
                clock.set(now);
                Ok(())
            }
            Err(error) => Err(TestCaseError::fail(error.to_string())),
        }
    });
    result.unwrap();
}
