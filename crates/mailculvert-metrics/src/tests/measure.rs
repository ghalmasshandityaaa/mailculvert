//! Figures for docs/metrics.md. Run in release mode with `--run-ignored only --no-capture`.

use std::{num::NonZeroU16, time::Instant};

use mailculvert_domain::{state::AttemptOutcome, state::RecipientState, time::Timestamp};

use super::{
    consumer::{accepted, attempt},
    support::{Backend, Bench, INSTANCE, at, seconds, zone},
};
use crate::{Count, Dimension, Measure, Quantile, Query, Step, Timing, event::MetricEvent};

const MESSAGES: i64 = 1_000_000;
const DAYS: i64 = 30;

/// A month of mail: a million messages from 6 tenants through 4 accounts, one recipient and one attempt
/// each, all reported as delivered by three of the accounts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a measurement"]
async fn a_month_with_a_million_messages() {
    let start = at("2026-05-01T00:00:00Z");
    let end = seconds(start, DAYS * 86_400);
    let backend = Backend::sqlite();
    let bench = Bench::new(&backend, "UTC", start).await;
    let mut consumer = bench.consumer();
    let mut spent = std::time::Duration::ZERO;
    let mut events = 0;
    let mut expired = start;
    for part in 0..MESSAGES / 2000 {
        let mut rows = Vec::with_capacity(8000);
        for i in 0..2000 {
            let nth = part * 2000 + i;
            let moment = seconds(start, nth * DAYS * 86_400 / MESSAGES);
            let world = &bench.world;
            let tenant = usize::try_from(world.below(6)).unwrap();
            let account = usize::try_from(world.below(4)).unwrap();
            let mut sent = attempt(world, (tenant, account), AttemptOutcome::Accepted, moment);
            if let MetricEvent::AttemptFinished { started_at, .. } = &mut sent {
                let millis = i64::try_from(50 + world.below(400) * world.below(8)).unwrap();
                *started_at = Timestamp::from_micros(moment.as_micros() - millis * 1000);
            }
            let reached = |state| MetricEvent::RecipientsChanged {
                place: world.place(tenant),
                through: Some(world.through(account)),
                state,
                recipients: 1,
                at: moment,
                ready_at: moment,
                occurred_at: Some(seconds(moment, 3)),
            };
            let mut all = vec![
                accepted(world, tenant, moment, 1),
                sent,
                reached(RecipientState::ProviderAccepted),
            ];
            if account < 3 {
                all.push(reached(RecipientState::Delivered));
            }
            rows.extend(all.iter().map(|event| world.row(event, moment)));
        }
        events += rows.len();
        let now = rows.last().unwrap().1;
        bench.outbox.write(&rows).await;
        bench.clock.set(now);
        let started = Instant::now();
        super::support::drain(&mut consumer).await;
        spent += started.elapsed();
        if now.since(expired).as_secs() > 86_400 {
            bench
                .store
                .expire(crate::Retention::default(), now)
                .await
                .unwrap();
            expired = now;
        }
    }
    let rate = events as f64 / spent.as_secs_f64();
    eprintln!("{events} events in {spent:?}: {rate:.0} per second");
    let mut tx = bench.store.db.read().await.unwrap();
    let size = tx
        .rows(
            "SELECT page_count * page_size AS size FROM pragma_page_count(), pragma_page_size()",
            &[],
        )
        .await
        .unwrap();
    let mib = size[0].int("size").unwrap() as f64 / 1_048_576.0;
    eprintln!("{mib:.1} MiB for {MESSAGES} messages in {DAYS} days");
    for sql in [
        "SELECT level, COUNT(*) AS n FROM counters GROUP BY level",
        "SELECT level, COUNT(*) AS n FROM sketches GROUP BY level",
    ] {
        let rows = tx.rows(sql, &[]).await.unwrap();
        let rows: Vec<_> = rows
            .iter()
            .map(|r| (r.int("level").unwrap(), r.int("n").unwrap()))
            .collect();
        eprintln!("{sql}: {rows:?}");
    }
    let hourly = Step::Hours(NonZeroU16::MIN);
    let latency = Measure::Quantile(Timing::AttemptLatency, Quantile::P99);
    for (name, measure, step, group) in [
        (
            "delivered by day and account",
            Measure::Count(Count::Delivered),
            Step::Day,
            vec![Dimension::Account],
        ),
        (
            "attempts by hour and account",
            Measure::Count(Count::Attempts),
            hourly,
            vec![Dimension::Account],
        ),
        ("p99 latency by day", latency, Step::Day, vec![]),
        (
            "p99 latency by hour and account",
            latency,
            hourly,
            vec![Dimension::Account],
        ),
    ] {
        let mut query = Query::new(measure, start..end, step, zone("UTC"));
        query.group_by = group;
        let mut times = Vec::new();
        for _ in 0..5 {
            let started = Instant::now();
            bench.store.query(INSTANCE, &query).await.unwrap();
            times.push(started.elapsed());
        }
        times.sort();
        eprintln!("{name}: {:?}", times[2]);
    }
}
