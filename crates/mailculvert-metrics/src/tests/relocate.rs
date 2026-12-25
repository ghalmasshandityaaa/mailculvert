use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use mailculvert_domain::time::Timestamp;
use tokio_util::sync::CancellationToken;

use super::support::{
    Backend, Bench, Directory, FixedClock, SqlOutbox, World, activate_first, at, consumer,
    contents, drain, open, seconds,
};
use crate::{BacklogLimit, Metrics, MoveError, Outbox as _, Retention};

const PER_ROUND: i64 = 25;

fn now() -> Timestamp {
    at("2026-05-04T10:00:00Z")
}

/// Moves through all the databases while events keep coming, and compares with a run without a move.
async fn move_through(backends: &[&Backend]) {
    let directory = Directory::new();
    let outbox = SqlOutbox::open(&directory.path().join("critical"), now()).await;
    let calm = SqlOutbox::open(&directory.path().join("calm"), now()).await;
    let clock = FixedClock::new(now());
    let first = open(&backends[0].empty().await, "UTC", 1, now()).await;
    activate_first(&*outbox, &first).await;
    let limit = BacklogLimit::default();
    let metrics = Metrics::new(outbox.clone(), clock.clone(), Retention::default(), limit);
    let metrics = Arc::new(metrics);
    let stop = CancellationToken::new();
    let running = {
        let (metrics, stop) = (metrics.clone(), stop.clone());
        tokio::spawn(async move {
            let open = move |_| -> mailculvert_app::ports::BoxFuture<'static, _> {
                let first = first.clone();
                Box::pin(async move { Ok(first) })
            };
            metrics.run(open, stop).await;
        })
    };
    let is_moved = Arc::new(AtomicBool::new(false));
    let writing = {
        let (outbox, calm) = (outbox.clone(), calm.clone());
        let is_moved = is_moved.clone();
        tokio::spawn(async move {
            let world = World::new(5);
            for round in 0.. {
                if is_moved.load(Ordering::SeqCst) {
                    break;
                }
                let events = (0..PER_ROUND).map(|i| {
                    let moment = seconds(now(), -round * 97 - i);
                    world.row(&world.event(moment), moment)
                });
                let events: Vec<_> = events.collect();
                calm.write(&events).await;
                outbox.write(&events).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
    };
    while metrics.store().is_none() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut last = None;
    for (seed, backend) in (2..).zip(&backends[1..]) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let to = open(&backend.empty().await, "UTC", seed, now()).await;
        let moved = metrics.move_to(to.clone()).await.unwrap();
        assert!(moved.counters > 0);
        last = Some(to);
    }
    is_moved.store(true, Ordering::SeqCst);
    writing.await.unwrap();
    while outbox.backlog().await.unwrap().events > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.cancel();
    running.await.unwrap();

    let expected = open(&Backend::sqlite().empty().await, "UTC", 9, now()).await;
    activate_first(&*calm, &expected).await;
    drain(&mut consumer(&expected, &calm, &clock)).await;
    assert_eq!(contents(&last.unwrap()).await, contents(&expected).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moves_while_events_arrive() {
    let backend = Backend::sqlite();
    move_through(&[&backend, &backend, &backend]).await;
}

#[cfg(feature = "containers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn moves_between_all_databases_while_events_arrive() {
    let (sqlite, postgres) = (Backend::sqlite(), Backend::postgres().await);
    let mysql = Backend::mysql().await;
    let route = [
        &sqlite, &postgres, &mysql, &sqlite, &mysql, &postgres, &sqlite,
    ];
    move_through(&route).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_to_the_wrong_place_changes_nothing() {
    let backend = Backend::sqlite();
    let bench = Bench::new(&backend, "UTC", now()).await;
    let event = bench.world.event(now());
    bench.send(&[event]).await;
    bench.drain().await;
    let before = contents(&bench.store).await;

    let used = Bench::new(&backend, "UTC", now()).await;
    used.send(&[used.world.event(now())]).await;
    used.drain().await;
    let kept = contents(&used.store).await;
    let elsewhere = open(&backend.empty().await, "Asia/Jakarta", 3, now()).await;
    let unused = open(&backend.empty().await, "UTC", 4, now()).await;
    let (outbox, clock) = (&*bench.outbox, &*bench.clock);
    let refused = bench.store.move_to(&used.store, outbox, clock).await;
    assert!(matches!(refused, Err(MoveError::NotEmpty)));
    let refused = bench.store.move_to(&elsewhere, outbox, clock).await;
    assert!(matches!(refused, Err(MoveError::ZoneDiffers)));
    let refused = unused.move_to(&elsewhere, outbox, clock).await;
    assert!(matches!(refused, Err(MoveError::NotActive)));
    // A copy that lost a row is noticed.
    let mut tx = bench.store.db.begin().await.unwrap();
    let sql = "UPDATE counters SET changed = -5 WHERE level = 0";
    assert!(tx.execute(sql, &[]).await.unwrap() > 0);
    tx.commit().await.unwrap();
    let refused = bench.store.move_to(&unused, outbox, clock).await;
    assert!(matches!(refused, Err(MoveError::Mismatch)));

    assert_eq!(outbox.active().await.unwrap(), Some(bench.store.id()));
    assert_eq!(contents(&bench.store).await, before);
    assert_eq!(contents(&used.store).await, kept);
    bench.send(&[bench.world.event(now())]).await;
    bench.drain().await;
    assert_ne!(contents(&bench.store).await, before);
}
