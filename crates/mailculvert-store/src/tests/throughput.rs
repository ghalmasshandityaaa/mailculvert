//! Measurements, not checks. Run with `--release --run-ignored only throughput`.

use std::time::Instant;

use mailculvert_app::ports::{DispatchStore as _, ReleaseJob};
use mailculvert_domain::{
    quota::{LimitOwner, Period, Unit},
    state::{JobState, RecipientOutcome},
};
use tokio::task::JoinSet;

use super::support::{Backend, Site, add_limit, at, request, site};
use crate::dispatch::NEVER;

const MESSAGES: usize = 4000;
const WORKERS: usize = 32;

async fn in_parallel<F: Future<Output = ()> + Send + 'static>(
    site: &Site,
    work: impl Fn(Site, usize) -> F,
) -> f64 {
    let start = Instant::now();
    let mut tasks = JoinSet::new();
    for _ in 0..WORKERS {
        tasks.spawn(work(site.clone(), MESSAGES / WORKERS));
    }
    tasks.join_all().await;
    MESSAGES as f64 / start.elapsed().as_secs_f64()
}

async fn accept(site: Site, count: usize) {
    for _ in 0..count {
        let mut request = request(site.parts(1));
        request.payload.inline = Some(vec![7; 8 * 1024].into());
        site.accept(request).await;
    }
}

async fn deliver(site: Site, count: usize) {
    for _ in 0..count {
        let jobs = site.claim(at(1), 1).await;
        let job = &jobs[0];
        let started = site.start(job, at(2)).await;
        site.store
            .mark_committing(job.lease, started.attempt, at(3))
            .await
            .unwrap();
        let settlement = started.settlement(&[RecipientOutcome::Accepted], at(4));
        site.store.settle_attempt(settlement).await.unwrap();
        let release = ReleaseJob {
            lease: job.lease,
            state: JobState::Done,
            reason: None,
            run_at: NEVER,
            failed_attempts: 0,
            recipients: Vec::new(),
            now: at(5),
        };
        site.store.release(release).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn throughput() {
    let backend = Backend::sqlite();
    let site = site(&backend).await;
    let mode = site.store.db.begin().await.unwrap();
    let mut mode = mode;
    let row = mode.row("PRAGMA synchronous", &[]).await.unwrap().unwrap();
    assert_eq!(row.int("synchronous").unwrap(), 2, "not FULL");
    let row = mode.row("PRAGMA journal_mode", &[]).await.unwrap().unwrap();
    assert_eq!(row.text("journal_mode").unwrap(), "wal");
    mode.rollback().await.unwrap();
    let owner = LimitOwner::Account(site.account);
    add_limit(&site.store, owner, Unit::Messages, 1_000_000, Period::Hour).await;
    println!(
        "acceptances per second: {:.0}",
        in_parallel(&site, accept).await
    );
    println!(
        "claim-to-settle cycles per second: {:.0}",
        in_parallel(&site, deliver).await
    );
    let start = Instant::now();
    let usage = site.store.db.key_usage().await.unwrap();
    let per_million = start.elapsed().as_secs_f64() * 1e6 / MESSAGES as f64;
    assert_eq!(usage.data, [1]);
    println!("key usage, seconds per million messages: {per_million:.1}");
}
