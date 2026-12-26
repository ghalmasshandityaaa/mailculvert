use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use mailculvert_domain::{state::AttemptOutcome, time::Timestamp};
use mailculvert_store::MigrateError;
use tokio_util::sync::CancellationToken;

use super::support::{
    Backend, Bench, FixedClock, INSTANCE, NEW_YORK, SqlOutbox, World, at, consumer, contents,
    drain, open, seconds, zone,
};
use crate::{
    BacklogLimit, Count, Dimension, Measure, Metrics, Note, Outbox as _, Query, Retention, Step,
    Trouble,
    catalogue::Counter,
    consumer::{Consumer, Progress},
    event::{MetricEvent, Trigger},
    series::Caps,
};

const START: &str = "2026-02-20T05:00:00Z";
const DAYS: i64 = 40;

/// Counts the events one by one, in the plainest way: by counter and the text of every dimension value.
#[derive(Default)]
struct Direct(HashMap<(i64, i64, i64, String), u64>);

const HOURLY: Step = Step::Hours(std::num::NonZeroU16::MIN);

fn values(event: &MetricEvent) -> (Timestamp, [String; 8], Vec<(Counter, u64)>) {
    let (place, through, outcome, at, counts) = match event {
        MetricEvent::MessageAccepted {
            place,
            recipients,
            replay,
            at,
        } => {
            let mut counts = vec![
                (Counter::Messages, 1),
                (Counter::Submitted, u64::from(*recipients)),
            ];
            if *replay {
                counts.push((Counter::ReplayedMessages, 1));
            }
            (place, None, "none", at, counts)
        }
        MetricEvent::AttemptFinished {
            place,
            through,
            outcome,
            trigger,
            recipients,
            accepted,
            finished_at,
            ..
        } => {
            let mut counts = vec![
                (Counter::Attempts, 1),
                (Counter::Tried, u64::from(*recipients)),
            ];
            if *accepted > 0 {
                counts.push((Counter::HandedOver, u64::from(*accepted)));
            }
            if matches!(trigger, Trigger::Retry | Trigger::Fallback) {
                counts.push((Counter::Retries, 1));
            }
            if *trigger == Trigger::Fallback {
                counts.push((Counter::Fallbacks, 1));
            }
            let through = Some(through.clone());
            (place, through, outcome.as_str(), finished_at, counts)
        }
        MetricEvent::RecipientsChanged {
            place,
            through,
            state,
            recipients,
            at,
            ..
        } => {
            let counts = vec![(Counter::Reached, u64::from(*recipients))];
            (place, through.clone(), state.as_str(), at, counts)
        }
        MetricEvent::Gap { .. } => unreachable!(),
    };
    let (provider, account) = through.map_or(("none".into(), "none".into()), |through| {
        let provider = through.provider.as_str().to_owned();
        (provider, through.account.to_string())
    });
    let values = [
        place.workspace.to_string(),
        place.project.to_string(),
        place.environment.to_string(),
        place.class.to_string(),
        place.ingress.as_str().to_owned(),
        provider,
        account,
        outcome.to_owned(),
    ];
    (*at, values, counts)
}

/// The start of the minute, hour and day in New York, which is always whole hours away from UTC.
fn buckets(moment: Timestamp) -> [i64; 3] {
    let micros = moment.as_micros();
    let zoned = jiff::Timestamp::from_microsecond(micros).unwrap();
    let day = zoned.in_tz(NEW_YORK).unwrap().start_of_day().unwrap();
    let day = day.timestamp().as_microsecond();
    [
        micros - micros % 60_000_000,
        micros - micros % 3_600_000_000,
        day,
    ]
}

impl Direct {
    fn count(&mut self, event: &MetricEvent) {
        let (at, values, counts) = values(event);
        for (level, bucket) in (0..).zip(buckets(at)) {
            for (counter, amount) in &counts {
                for (dimension, value) in values.iter().enumerate() {
                    let value = format!("{dimension} {value}");
                    let key = (level, *counter as i64, bucket, value);
                    *self.0.entry(key).or_default() += amount;
                }
            }
        }
    }
}

/// The same numbers as the database has them.
async fn stored(bench: &Bench) -> HashMap<(i64, i64, i64, String), u64> {
    let mut found = HashMap::new();
    for (i, dimension) in Dimension::ALL.iter().enumerate() {
        let sql = format!(
            "SELECT c.level, c.metric, c.bucket_at, s.{0} AS name, CAST(SUM(c.value) AS {{INT}}) AS total
             FROM counters c JOIN series s ON s.id = c.series_id
             GROUP BY c.level, c.metric, c.bucket_at, s.{0}",
            dimension.as_str()
        );
        let mut tx = bench.store.db.read().await.unwrap();
        for row in tx.rows(sql, &[]).await.unwrap() {
            let [level, metric, bucket] =
                ["level", "metric", "bucket_at"].map(|name| row.int(name).unwrap());
            let name = format!("{i} {}", row.text("name").unwrap());
            found.insert((level, metric, bucket, name), row.number("total").unwrap());
        }
    }
    found
}

pub async fn totals_equal_a_direct_count(backend: &Backend) {
    // On SQLite the full number; the servers run the same code with less.
    let events = if matches!(backend, Backend::Sqlite(_)) {
        100_000
    } else {
        20_000
    };
    let start = at(START);
    let end = seconds(start, DAYS * 86_400);
    let bench = Bench::new(backend, NEW_YORK, start).await;
    let mut direct = Direct::default();
    // Mail comes in bursts. The days include the change to summer time.
    let bursts: Vec<i64> = (0..150)
        .map(|_| i64::try_from(bench.world.below(DAYS.unsigned_abs() * 1440)).unwrap())
        .collect();
    let mut made = 0;
    while made < events {
        let mut rows = Vec::with_capacity(5000);
        for _ in 0..5000 {
            let within = i64::try_from(bench.world.below(60)).unwrap();
            let moment = seconds(start, bench.world.pick(&bursts) * 60 + within);
            let event = bench.world.event(moment);
            direct.count(&event);
            rows.push(bench.world.row(&event, start));
        }
        made += rows.len();
        bench.outbox.write(&rows).await;
    }
    bench.clock.set(end);
    let started = std::time::Instant::now();
    bench.drain().await;
    eprintln!("{events} events in {:?}", started.elapsed());
    assert_eq!(stored(&bench).await, direct.0);
    eprintln!("counted after {:?}", started.elapsed());

    let mut answers = Vec::new();
    for (dimension, count) in questions() {
        for step in [Step::Day, HOURLY] {
            answers.push(ask(&bench, count, dimension, step, start..end).await);
        }
    }
    eprintln!("asked after {:?}", started.elapsed());
    // Only days are left of the older half, and hours of the newer one.
    let retention = Retention {
        minutes: 1,
        hours: 41,
        days: 800,
    };
    assert!(bench.store.expire(retention, end).await.unwrap());
    direct.0.retain(|(level, _, bucket, _), _| {
        *level > 0 || *bucket >= end.as_micros() - 86_400_000_000
    });
    assert_eq!(stored(&bench).await, direct.0);
    let mut answers = answers.into_iter();
    for (dimension, count) in questions() {
        for step in [Step::Day, HOURLY] {
            let again = ask(&bench, count, dimension, step, start..end).await;
            assert_eq!(Some(again), answers.next());
        }
    }
}

/// Every measure, and every dimension at least once.
fn questions() -> impl Iterator<Item = (Dimension, Count)> {
    let dimensions = Dimension::ALL.iter().cycle();
    let pairs = Count::ALL.iter().zip(dimensions);
    let of = |(count, dimension): (&Count, &Dimension)| {
        let is_possible = Measure::Count(*count).has(*dimension);
        let dimension = if is_possible {
            *dimension
        } else {
            Dimension::Project
        };
        (dimension, *count)
    };
    pairs.map(of)
}

/// The nonzero points by group.
async fn ask(
    bench: &Bench,
    count: Count,
    dimension: Dimension,
    step: Step,
    range: std::ops::Range<Timestamp>,
) -> Vec<(Vec<String>, i64, u64)> {
    let mut query = Query::new(Measure::Count(count), range, step, zone(NEW_YORK));
    query.group_by = vec![dimension];
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    assert_eq!(answer.omitted_series, 0);
    let mut points = Vec::new();
    let mut sum = 0;
    for line in answer.series {
        let own: u64 = line.points.iter().map(|point| point.sample).sum();
        assert_eq!(own, line.total.sample);
        sum += own;
        let some = line.points.iter().filter(|point| point.sample > 0);
        points.extend(some.map(|p| (line.key.clone(), p.start.as_micros(), p.sample)));
    }
    assert_eq!(sum, answer.total.sample);
    points
}

pub async fn two_consumers_count_every_event_once(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", now).await;
    let events: Vec<_> = (0..2000)
        .map(|i| bench.world.event(seconds(now, -i)))
        .collect();
    bench.send(&events).await;
    let messages = events
        .iter()
        .filter(|event| matches!(event, MetricEvent::MessageAccepted { .. }));
    let messages = messages.count() as f64;
    let work = |mut one: Consumer| async move {
        one.batch = 37;
        drain(&mut one).await;
    };
    tokio::join!(work(bench.consumer()), work(bench.consumer()));
    let range = seconds(now, -3600)..seconds(now, 60);
    let measure = Measure::Count(Count::AcceptedMessages);
    let query = Query::new(measure, range, Step::Whole, zone("UTC"));
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    assert_eq!(answer.total.value, Some(messages));
}

/// IDs are made before the transaction commits, so an older one can appear behind a newer one.
pub async fn an_event_that_commits_late_is_not_lost(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", now).await;
    let event = accepted(&bench.world, 0, now, 1);
    let slow = bench.world.row(&event, seconds(now, -2));
    let quick = bench.world.row(&event, now);
    let mut consumer = bench.consumer();
    bench.outbox.write(&[quick]).await;
    assert_eq!(consumer.step().await.unwrap(), Progress::Added(1));
    bench.outbox.write(&[slow]).await;
    assert_eq!(consumer.step().await.unwrap(), Progress::Added(1));
    // Until the time an event can take to commit is over, the numbers do not claim to be complete.
    let state = bench.store.state().await.unwrap();
    assert_eq!(state.complete_to, Some(seconds(now, -10)));
}

pub fn accepted(world: &World, tenant: usize, at: Timestamp, recipients: u32) -> MetricEvent {
    MetricEvent::MessageAccepted {
        place: world.place(tenant),
        recipients,
        replay: false,
        at,
    }
}

pub fn attempt(
    world: &World,
    (tenant, account): (usize, usize),
    outcome: AttemptOutcome,
    finished_at: Timestamp,
) -> MetricEvent {
    let started_at = seconds(finished_at, -1);
    MetricEvent::AttemptFinished {
        place: world.place(tenant),
        through: world.through(account),
        outcome,
        trigger: Trigger::First,
        recipients: 2,
        accepted: match outcome {
            AttemptOutcome::Accepted => 2,
            AttemptOutcome::Partial => 1,
            _ => 0,
        },
        due_at: Some(started_at),
        ready_at: started_at,
        started_at,
        finished_at,
    }
}

pub async fn more_values_than_allowed_are_folded_and_counted(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", now).await;
    let caps = Caps {
        values: [2, 5000, 100, 1],
        series: 100,
    };
    let (outbox, clock) = (bench.outbox.clone(), bench.clock.clone());
    let mut consumer = Consumer::new(bench.store.clone(), outbox, clock, caps);
    for tenant in 0..6 {
        let account = tenant % 3;
        let attempt = attempt(
            &bench.world,
            (tenant, account),
            AttemptOutcome::Accepted,
            now,
        );
        bench.send(&[attempt]).await;
        drain(&mut consumer).await;
    }
    let range = seconds(now, -60)..seconds(now, 60);
    let ask = |dimension| {
        let measure = Measure::Count(Count::Attempts);
        let mut query = Query::new(measure, range.clone(), Step::Whole, zone("UTC"));
        query.group_by = vec![dimension];
        query
    };
    let by_workspace = ask(Dimension::Workspace);
    let answer = bench.store.query(INSTANCE, &by_workspace).await.unwrap();
    assert!(answer.folded);
    assert_eq!(answer.total.value, Some(6.0));
    let lines: Vec<_> = answer
        .series
        .iter()
        .map(|l| (l.key[0].clone(), l.total.sample))
        .collect();
    assert_eq!(lines.len(), 3);
    assert!(lines.contains(&("other".to_owned(), 2)));
    let by_account = bench.store.query(INSTANCE, &ask(Dimension::Account)).await;
    let by_account = by_account.unwrap().series;
    assert_eq!(by_account[0].key, ["other"]);
    assert_eq!(by_account[0].total.sample, 4);
    // Whoever may have mail among the folded rows is told so.
    let hidden = [mailculvert_domain::permission::Scope::Environment(
        bench.world.tenants[5],
    )];
    let answer = bench.store.query(&hidden, &by_workspace).await.unwrap();
    assert!(answer.folded && answer.series.is_empty());
}

pub async fn an_outage_leaves_a_gap_and_a_bounded_outbox(backend: &Backend) {
    let start = at("2026-05-04T10:00:00Z");
    let directory = super::support::Directory::new();
    let outbox = SqlOutbox::open(&directory.path().join("critical"), start).await;
    let clock = FixedClock::new(start);
    let world = World::new(1);
    // One message every minute: at 10:00, 10:01, and so on.
    let rows = (0..100).map(|minute| {
        let moment = seconds(start, minute * 60);
        world.row(&accepted(&world, 0, moment, 1), moment)
    });
    let rows: Vec<_> = rows.collect();
    let limit = BacklogLimit {
        max_events: 30,
        max_age: Duration::from_secs(86_400),
    };
    let metrics = Metrics::new(outbox.clone(), clock.clone(), Retention::default(), limit);
    let is_up = std::sync::Arc::new(AtomicBool::new(false));
    let url = backend.empty().await;
    let connect = {
        let is_up = is_up.clone();
        move |_| -> mailculvert_app::ports::BoxFuture<'static, _> {
            let (is_up, url) = (is_up.load(Ordering::SeqCst), url.clone());
            Box::pin(async move {
                if is_up {
                    return Ok(open(&url, "UTC", 7, start).await);
                }
                // Nothing listens there.
                let nowhere = "postgres://nobody@127.0.0.1:1/metrics";
                let error = mailculvert_store::Db::postgres(nowhere, 1).await;
                Err(MigrateError::from(error.unwrap_err()))
            })
        }
    };
    let stop = CancellationToken::new();
    for (i, rows) in rows.chunks(50).enumerate() {
        outbox.write(rows).await;
        clock.set(rows.last().unwrap().1);
        let run = metrics.run(&connect, stop.clone());
        assert!(
            tokio::time::timeout(Duration::from_millis(1500), run)
                .await
                .is_err()
        );
        let backlog = outbox.backlog().await.unwrap();
        assert_eq!(backlog.events, 31, "30 events and the gap, round {i}");
        assert!(metrics.store().is_none());
    }
    let gone = |_| -> mailculvert_app::ports::BoxFuture<'static, _> {
        Box::pin(async { Err(crate::lost()) })
    };
    let run = metrics.run(gone, stop.clone());
    let _ = tokio::time::timeout(Duration::from_millis(500), run).await;
    let trouble = metrics.trouble().map(|(_, what)| what);
    assert_eq!(trouble, Some(Trouble::Lost));

    is_up.store(true, Ordering::SeqCst);
    clock.set(seconds(start, 7200));
    let run = async {
        let work = metrics.run(&connect, stop.clone());
        let watch = async {
            while outbox.backlog().await.unwrap().events > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // The position is confirmed; the store is there until the end.
            let store = metrics.store().unwrap();
            stop.cancel();
            store
        };
        tokio::join!(work, watch).1
    };
    let store = tokio::time::timeout(Duration::from_secs(60), run);
    let store = store.await.unwrap();
    assert_eq!(metrics.trouble(), None);
    let ten_minutes = Step::Minutes(10.try_into().unwrap());
    let measure = Measure::Count(Count::AcceptedMessages);
    let range = start..seconds(start, 6000);
    let query = Query::new(measure, range, ten_minutes, zone("UTC"));
    let answer = store.query(INSTANCE, &query).await.unwrap();
    let lost: Vec<_> = answer
        .gaps
        .iter()
        .map(|gap| (gap.from, gap.to, gap.events))
        .collect();
    assert_eq!(lost, [(start, seconds(start, 69 * 60), Some(70))]);
    let points = &answer.series[0].points;
    for (i, point) in points.iter().enumerate() {
        let expected = if i < 7 {
            (None, Some(Note::Gap))
        } else {
            (Some(10.0), None)
        };
        assert_eq!((point.value, point.note), expected, "point {i}");
    }
    assert_eq!(answer.total.note, Some(Note::Gap));
}

pub async fn unusable_events_are_counted_and_do_not_block(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", now).await;
    let good = bench.world.row(&accepted(&bench.world, 0, now, 1), now);
    let far = Timestamp::from_micros(i64::MAX);
    let mut rows = vec![bench.world.row(&accepted(&bench.world, 0, far, 1), now)];
    for body in [
        "not json",
        r#"{"kind":"surprise"}"#,
        r#"{"kind":"message_accepted","workspace":"someone@example.com"}"#,
    ] {
        let id = bench.world.outbox_id(now);
        rows.push((id, now, body.to_owned()));
    }
    rows.push(good);
    bench.outbox.write(&rows).await;
    drain(&mut consumer(&bench.store, &bench.outbox, &bench.clock)).await;
    let lines = contents(&bench.store).await;
    assert!(lines.contains(&"gap 4".to_owned()));
    assert!(lines.iter().all(|line| !line.contains('@')));
    // One message and one recipient at three levels.
    assert_eq!(lines.len(), 7);
}
