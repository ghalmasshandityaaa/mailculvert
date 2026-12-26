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

/// Copies the only finished message `copies` times, with everything that belongs to it.
async fn copy(site: &Site, copies: usize) {
    const TABLES: [&str; 10] = [
        "payloads",
        "submissions",
        "messages",
        "message_authors",
        "recipients",
        "jobs",
        "attempts",
        "attempt_recipients",
        "quota_reservations",
        "message_events",
    ];
    for first in (0..copies).step_by(10_000) {
        let mut tx = site.store.db.begin().await.unwrap();
        for table in TABLES {
            let columns = tx.rows(format!("PRAGMA table_info({table})"), &[]);
            let columns = columns.await.unwrap();
            let columns = columns.iter().map(|row| row.text("name").unwrap());
            let columns: Vec<_> = columns.collect();
            let values = columns.iter().map(|column| match *column {
                // A message has several of them.
                "id" if table == "message_events" => {
                    "substr(s.id, 1, 4) || printf('%020d%06d', i, s.rowid)".to_owned()
                }
                "id"
                | "message_id"
                | "submission_id"
                | "payload_id"
                | "attempt_id"
                | "recipient_id"
                | "job_id"
                | "accepted_attempt_id" => {
                    format!("substr(s.{column}, 1, 4) || printf('%026d', i)")
                }
                other => format!("s.{other}"),
            });
            let values: Vec<_> = values.collect();
            let sql = format!(
                "INSERT INTO {table} ({}) WITH RECURSIVE n(i) AS (
                   SELECT {first} UNION ALL SELECT i + 1 FROM n WHERE i < {}),
                   s AS MATERIALIZED (SELECT rowid, * FROM {table} WHERE {})
                 SELECT {} FROM n CROSS JOIN s",
                columns.join(", "),
                first + 9_999,
                // The original, and none of the copies.
                format_args!(
                    "{} NOT LIKE '____000000%'",
                    if columns.contains(&"id") {
                        "id"
                    } else {
                        columns[0]
                    }
                ),
                values.join(", "),
            );
            tx.execute(sql, &[]).await.unwrap();
        }
        tx.commit().await.unwrap();
    }
}

/// The time of every acceptance until `work` is done, while others deliver.
async fn latencies(site: &Site, work: impl Future<Output = ()>) -> Vec<std::time::Duration> {
    use std::sync::{Arc, Mutex};
    let taken = Arc::new(Mutex::new(Vec::new()));
    let mut tasks = JoinSet::new();
    for _ in 0..4 {
        let (site, taken) = (site.clone(), Arc::clone(&taken));
        tasks.spawn(async move {
            loop {
                let started = Instant::now();
                accept(site.clone(), 1).await;
                taken.lock().unwrap().push(started.elapsed());
                deliver(site.clone(), 1).await;
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        });
    }
    work.await;
    tasks.shutdown().await;
    let mut taken = std::mem::take(&mut *taken.lock().unwrap());
    taken.sort();
    taken
}

/// Mail flows while the history of 20,000 messages is deleted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn removal_of_history() {
    const OLD: usize = 20_000;
    let backend = Backend::sqlite();
    let site = site(&backend).await;
    let owner = LimitOwner::Account(site.account);
    add_limit(&site.store, owner, Unit::Messages, 1_000_000, Period::Hour).await;
    accept(site.clone(), 1).await;
    deliver(site.clone(), 1).await;
    let gone = "UPDATE payloads SET body_enc = NULL, deleted_at = 1";
    site.run(gone, &[]).await;
    let copying = Instant::now();
    copy(&site, OLD).await;
    println!("copied in {:?}", copying.elapsed());
    let old = "messages WHERE id LIKE 'msg_000000%'";
    assert_eq!(site.count(old).await, OLD as i64);
    let show = |what: &str, taken: &[std::time::Duration]| {
        let at = |part: usize| taken[(taken.len() - 1) * part / 1000];
        println!(
            "{what}: {} acceptances, median {:?}, p99 {:?}, longest {:?}",
            taken.len(),
            at(500),
            at(990),
            at(1000)
        );
    };
    let quiet = tokio::time::sleep(std::time::Duration::from_secs(10));
    show("before", &latencies(&site, quiet).await);
    let started = Instant::now();
    let purge = async {
        // Mail from today stays.
        while site
            .store
            .purge_expired(at(100 * 86_400), 500)
            .await
            .unwrap()
            > 0
            && site.count(old).await > 0
        {}
    };
    let taken = latencies(&site, purge).await;
    println!("{OLD} old messages gone in {:?}", started.elapsed());
    show("during", &taken);
    assert_eq!(site.count(old).await, 0);
}
