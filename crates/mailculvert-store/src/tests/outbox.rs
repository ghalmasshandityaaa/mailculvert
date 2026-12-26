//! The outbox of metric events, as its consumer uses it.

use std::time::Duration;

use mailculvert_app::{
    metrics::{Activation, BacklogLimit, Confirmation, DatabaseId, Outbox as _},
    ports::{DispatchStore as _, ReleaseJob},
};
use mailculvert_domain::{
    id::OutboxId,
    state::{JobState, RecipientOutcome as Outcome},
    time::Timestamp,
};
use serde_json::{Value, json};
use tokio::task::JoinSet;

use super::support::{Backend, Site, SystemEntropy, at, random_bytes, site};
use crate::{Store, dialect::Tx, dialect::args, dispatch::NEVER};

/// Makes a new metrics database the active one.
pub async fn activate(store: &Store) -> DatabaseId {
    let to = DatabaseId::new(&SystemEntropy);
    let from = store.active().await.unwrap();
    let at_batch = None;
    let change = Activation { from, at_batch, to };
    assert!(store.activate(change).await.unwrap());
    to
}

async fn write(tx: &mut Tx, now: Timestamp) -> OutboxId {
    let id = OutboxId::new(now, random_bytes());
    let row = args![id, "metrics", "{}", now];
    tx.insert("outbox (id, topic, body, created_at)", &[row])
        .await
        .unwrap();
    id
}

async fn add(site: &Site, now: Timestamp) -> OutboxId {
    let mut tx = site.store.db.begin().await.unwrap();
    let id = write(&mut tx, now).await;
    tx.commit().await.unwrap();
    id
}

async fn read(site: &Site, limit: u32) -> Vec<OutboxId> {
    let events = site.store.read(limit).await.unwrap();
    events.iter().map(|event| event.id).collect()
}

pub async fn an_event_that_commits_late_is_not_skipped(backend: &Backend) {
    let site = site(backend).await;
    let by = activate(&site.store).await;
    if backend.is_sqlite() {
        // Transactions that write run one after the other, but the order of their times can differ.
        let newer = add(&site, at(2)).await;
        assert_eq!(read(&site, 10).await, [newer]);
        site.store.confirm(by, 1, &[newer]).await.unwrap();
        let older = add(&site, at(1)).await;
        assert_eq!(read(&site, 10).await, [older]);
        return;
    }
    let mut slow = site.store.db.begin().await.unwrap();
    let older = write(&mut slow, at(1)).await;
    let newer = add(&site, at(2)).await;
    assert_eq!(read(&site, 10).await, [newer], "and does not wait");
    let confirmed = site.store.confirm(by, 1, &[newer]).await.unwrap();
    assert_eq!(confirmed, Confirmation::Done);
    slow.commit().await.unwrap();
    assert_eq!(read(&site, 10).await, [older]);
}

pub async fn only_the_active_database_confirms(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let [one, two] = [(); 2].map(|()| DatabaseId::new(&SystemEntropy));
    let change = |from, at_batch, to| Activation { from, at_batch, to };
    assert_eq!(store.active().await.unwrap(), None);
    let events = [
        add(&site, at(1)).await,
        add(&site, at(2)).await,
        add(&site, at(3)).await,
    ];
    let early = store.confirm(one, 1, &events).await.unwrap();
    assert_eq!(early, Confirmation::Superseded);
    assert!(
        !store
            .activate(change(Some(two), Some(0), one))
            .await
            .unwrap()
    );
    assert!(store.activate(change(None, Some(0), one)).await.unwrap());
    assert!(!store.activate(change(None, Some(0), two)).await.unwrap());
    assert_eq!(store.active().await.unwrap(), Some(one));

    // Exactly the named ones go, also when one of them is gone already.
    for _ in 0..2 {
        let done = store.confirm(one, 7, &events[1..2]).await.unwrap();
        assert_eq!(done, Confirmation::Done);
        assert_eq!(read(&site, 10).await, [events[0], events[2]]);
    }
    assert_eq!(read(&site, 1).await, [events[0]]);
    // An earlier batch that is confirmed again does not turn the position back.
    store.confirm(one, 3, &[]).await.unwrap();
    assert!(
        !store
            .activate(change(Some(one), Some(6), two))
            .await
            .unwrap()
    );
    assert!(
        store
            .activate(change(Some(one), Some(7), two))
            .await
            .unwrap()
    );
    let late = store.confirm(one, 8, &events).await.unwrap();
    assert_eq!(late, Confirmation::Superseded);
    assert_eq!(
        read(&site, 10).await,
        [events[0], events[2]],
        "kept for the other"
    );
    store.confirm(two, 8, &events).await.unwrap();
    assert!(read(&site, 10).await.is_empty());
    // Gives up a database whose position nobody knows any more.
    assert!(store.activate(change(Some(two), None, one)).await.unwrap());
}

fn limit(max_events: u64, seconds: u64) -> BacklogLimit {
    BacklogLimit {
        max_events,
        max_age: Duration::from_secs(seconds),
    }
}

pub async fn a_full_outbox_drops_the_oldest_and_counts_them(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let by = activate(store).await;
    let mut events = Vec::new();
    for second in 0..10 {
        events.push(add(&site, at(second)).await);
    }
    let gap = async || {
        let sql = "SELECT id, body FROM outbox WHERE topic = 'metrics.gap'";
        let rows = site.rows(sql, &[]).await;
        assert!(rows.len() <= 1);
        let row = rows.first();
        row.map(|row| {
            (
                row.parse::<OutboxId>("id").unwrap(),
                row.json::<Value>("body").unwrap(),
            )
        })
    };
    assert_eq!(store.trim(limit(10, 9), at(9)).await.unwrap(), 0);
    assert_eq!(gap().await, None);

    assert_eq!(store.trim(limit(7, 100), at(9)).await.unwrap(), 3);
    let (first, body) = gap().await.unwrap();
    let expected = json!({ "kind": "gap", "from": at(0), "to": at(2), "events": 3 });
    assert_eq!(body, expected);
    // In the place of what is missing.
    let mut left = vec![first];
    left.extend(&events[3..]);
    assert_eq!(read(&site, 20).await, left);
    let backlog = store.backlog().await.unwrap();
    assert_eq!((backlog.events, backlog.oldest_at), (7, Some(at(3))));
    assert_eq!(store.trim(limit(7, 100), at(9)).await.unwrap(), 0);
    assert_eq!(gap().await.unwrap().0, first);

    // By age this time, and with the gap from before.
    assert_eq!(store.trim(limit(7, 4), at(9)).await.unwrap(), 2);
    let (second, body) = gap().await.unwrap();
    let expected = json!({ "kind": "gap", "from": at(0), "to": at(4), "events": 5 });
    assert_eq!(body, expected);
    let mut left = vec![second];
    left.extend(&events[5..]);
    assert_eq!(read(&site, 20).await, left);

    // A consumer that had read the events confirms them after they were dropped.
    store.confirm(by, 1, &events[..5]).await.unwrap();
    assert_eq!(read(&site, 20).await, left, "the gap is still to be told");
    store.confirm(by, 2, &left).await.unwrap();
    assert_eq!(store.backlog().await.unwrap(), Default::default());
    assert_eq!(gap().await, None);
}

async fn deliver(site: &Site, count: usize) {
    for _ in 0..count {
        let message = site.submit(1).await;
        let job = loop {
            // Another worker may have taken this one and left its own.
            if let Some(job) = site.claim(at(1), 1).await.pop() {
                break job;
            }
            assert_ne!(site.job(message).await.0, "queued");
        };
        let started = site.start(&job, at(2)).await;
        let marked = site
            .store
            .mark_committing(job.lease, started.attempt, at(3));
        marked.await.unwrap();
        let settlement = started.settlement(&[Outcome::Accepted], at(4));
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

/// Nobody reads. Two instances keep the outbox small while others send.
pub async fn dispatch_goes_on_while_nobody_reads(backend: &Backend) {
    const MOST: u64 = 25;
    let site = site(backend).await;
    let mut workers = JoinSet::new();
    for _ in 0..4 {
        let site = site.clone();
        workers.spawn(async move { deliver(&site, 25).await });
    }
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let mut trimmers = JoinSet::new();
    for _ in 0..2 {
        let (site, stopped) = (site.clone(), stopped.clone());
        trimmers.spawn(async move {
            let mut lost = 0;
            while !*stopped.borrow() {
                lost += site.store.trim(limit(MOST, 1000), at(6)).await.unwrap();
                tokio::task::yield_now().await;
            }
            lost
        });
    }
    while let Some(worker) = workers.join_next().await {
        worker.unwrap();
    }
    stop.send(true).unwrap();
    let mut lost: u64 = trimmers.join_all().await.into_iter().sum();
    lost += site.store.trim(limit(MOST, 1000), at(6)).await.unwrap();
    assert_eq!(site.count("jobs WHERE state = 'done'").await, 100);
    assert_eq!(site.store.backlog().await.unwrap().events, MOST);
    // Accepted, sending, attempted, accepted by the provider.
    assert_eq!(lost + MOST, 400);
    let sql = "SELECT body FROM outbox WHERE topic = 'metrics.gap'";
    let told = site.rows(sql, &[]).await.into_iter().map(|row| {
        let gap: Value = row.json("body").unwrap();
        gap["events"].as_u64().unwrap()
    });
    assert_eq!(told.sum::<u64>(), lost);
}
