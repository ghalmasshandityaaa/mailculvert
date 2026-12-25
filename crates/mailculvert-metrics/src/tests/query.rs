use std::num::NonZeroU16;

use futures_util::TryStreamExt as _;
use mailculvert_domain::{
    permission::{Resource, Scope},
    state::{AttemptOutcome, RecipientState},
    time::Timestamp,
};

use super::{
    consumer::{accepted, attempt},
    support::{Backend, Bench, INSTANCE, NEW_YORK, World, at, seconds, zone},
};
use crate::{
    Compare, Count, Dimension, Format, Measure, Note, Order, Point, Quantile, Query, QueryError,
    Ratio, Reporting, Step, Timing, event::MetricEvent,
};

const HOURLY: Step = Step::Hours(NonZeroU16::MIN);

fn count(count: Count, range: std::ops::Range<Timestamp>, step: Step) -> Query {
    Query::new(Measure::Count(count), range, step, zone("UTC"))
}

/// The value with at least this share of all values at or below it.
fn exact(sorted: &[u64], fraction: f64) -> f64 {
    let rank = (fraction * sorted.len() as f64).ceil() as usize;
    sorted[rank.max(1) - 1] as f64
}

pub async fn quantiles_of_merged_ranges_stay_within_one_percent(backend: &Backend) {
    let start = at("2026-05-04T00:00:00Z");
    let end = seconds(start, 3 * 86_400);
    let bench = Bench::new(backend, "UTC", start).await;
    let mut attempts = Vec::new();
    let mut events = Vec::new();
    for _ in 0..6000 {
        let world = &bench.world;
        let moment = seconds(start, i64::try_from(world.below(432) * 600).unwrap());
        // From a millisecond to an hour, most of them short. Two accounts of very different speed.
        let account = usize::try_from(world.below(2)).unwrap();
        let size = [1000, 60_000][account];
        let millis = 1 + world.below(size) * world.below(60) / (1 + world.below(30));
        let mut event = attempt(world, (0, account), AttemptOutcome::Accepted, moment);
        if let MetricEvent::AttemptFinished { started_at, .. } = &mut event {
            let micros = i64::try_from(millis).unwrap() * 1000;
            *started_at = Timestamp::from_micros(moment.as_micros() - micros);
        }
        attempts.push((moment, account, millis));
        events.push(event);
    }
    bench.send(&events).await;
    bench.clock.set(seconds(end, 60));
    bench.drain().await;
    let hours = |hours: i64| seconds(start, hours * 3600);
    let mut worst = 0.0_f64;
    for (range, step) in [
        (start..end, Step::Whole),
        (start..end, Step::Day),
        (hours(5)..hours(29), HOURLY),
        (hours(7)..hours(66), Step::Whole),
        (hours(1)..hours(20), Step::Minutes(30.try_into().unwrap())),
    ] {
        for quantile in Quantile::ALL {
            let measure = Measure::Quantile(Timing::AttemptLatency, *quantile);
            let mut query = Query::new(measure, range.clone(), step, zone("UTC"));
            query.min_sample = 1;
            query.group_by = vec![Dimension::Account];
            let grouped = bench.store.query(INSTANCE, &query).await.unwrap();
            query.group_by.clear();
            let whole = bench.store.query(INSTANCE, &query).await.unwrap();
            assert_eq!(whole.total, grouped.total);
            let lines = grouped.series.iter().chain(&whole.series);
            for line in lines {
                let account = line.key.first().map(|key| {
                    let mut all = bench.world.accounts.iter();
                    all.position(|(id, _)| id.to_string() == *key).unwrap()
                });
                for point in line.points.iter().chain([&line.total]) {
                    let of_point = attempts.iter().filter(|(at, through, _)| {
                        (point.start..point.end).contains(at)
                            && account.is_none_or(|account| account == *through)
                    });
                    let mut values: Vec<_> = of_point.map(|(.., millis)| *millis).collect();
                    values.sort_unstable();
                    assert_eq!(point.sample, values.len() as u64);
                    let Some(value) = point.value else { continue };
                    let exact = exact(&values, quantile.fraction());
                    assert!(value >= exact && value <= exact * 1.01, "{value} {exact}");
                    worst = worst.max(value / exact - 1.0);
                }
            }
        }
    }
    eprintln!("largest error {:.2} percent", worst * 100.0);
}

pub async fn a_tenant_sees_only_its_own_traffic(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", now).await;
    let world = &bench.world;
    let mut events = Vec::new();
    // Tenants 0 and 1 share a workspace. Tenant 2 sends far more through the same account.
    for (tenant, attempts) in [(0, 30), (1, 40), (2, 500)] {
        for i in 0..attempts {
            for days in [0, 1] {
                let moment = seconds(now, -i - 60 - days * 86_400);
                let outcome = if tenant == 2 {
                    AttemptOutcome::Throttled
                } else {
                    AttemptOutcome::Accepted
                };
                events.push(attempt(world, (tenant, 0), outcome, moment));
                events.push(accepted(world, tenant, moment, 1));
            }
        }
    }
    bench.clock.set(seconds(now, -100_000));
    bench.send(&events[..1]).await;
    bench.drain().await;
    bench.clock.set(now);
    bench.send(&events[1..]).await;
    bench.drain().await;

    let tenant = world.tenants[0];
    let others = [world.tenants[2], world.tenants[4]];
    let own = [Scope::Workspace {
        workspace: tenant.workspace,
    }];
    let project = [Scope::Project {
        workspace: tenant.workspace,
        project: tenant.project,
    }];
    let range = seconds(now, -3600)..now;
    for (scopes, expected) in [(&own, 70.0), (&project, 30.0)] {
        for dimension in Dimension::ALL {
            let mut query = count(
                Count::Attempts,
                range.clone(),
                Step::Minutes(NonZeroU16::MIN),
            );
            query.group_by = vec![*dimension, Dimension::Project]
                .into_iter()
                .take(if *dimension == Dimension::Project {
                    1
                } else {
                    2
                })
                .collect();
            query.compare = Some(Compare::DaysBefore(1));
            let answer = bench.store.query(scopes, &query).await.unwrap();
            assert_eq!(answer.total.value, Some(expected));
            let before = answer.comparison.as_ref().unwrap();
            assert_eq!(before.total.value, Some(expected));
            let text = serde_json::to_string(&answer).unwrap();
            let exported = bench.store.export(scopes.to_vec(), query, Format::Csv);
            let exported: Vec<_> = exported.await.unwrap().try_collect().await.unwrap();
            let file = String::from_utf8(exported.concat()).unwrap();
            for other in others {
                for text in [&text, &file] {
                    assert!(!text.contains(&other.workspace.to_string()));
                    assert!(!text.contains(&other.project.to_string()));
                    assert!(!text.contains("throttled"));
                }
            }
            let mut sum = 0;
            for line in file.lines().skip(1) {
                sum += line.rsplit(',').nth(1).unwrap().parse::<u64>().unwrap();
            }
            assert_eq!(sum as f64, expected);
        }
        // The other tenant's failures do not show in the health of the shared account.
        let measure = Measure::Ratio(Ratio::ThrottleRate);
        let mut query = Query::new(measure, range.clone(), Step::Whole, zone("UTC"));
        query.group_by = vec![Dimension::Account];
        let answer = bench.store.query(scopes, &query).await.unwrap();
        assert_eq!(answer.series[0].total.value, Some(0.0));
        let latency = Measure::Quantile(Timing::AttemptLatency, Quantile::P50);
        let query = Query::new(latency, range.clone(), Step::Whole, zone("UTC"));
        let answer = bench.store.query(scopes, &query).await.unwrap();
        assert_eq!(answer.total.sample as f64, expected);
    }

    // Asking for somebody else, or without a right, finds nothing.
    let mut query = count(Count::Attempts, range, Step::Whole);
    query.filter = vec![(Dimension::Workspace, vec![others[0].workspace.to_string()])];
    let single = Scope::Resource {
        tenant: others[0],
        resource: Resource::Message(mailculvert_domain::id::MessageId::new(now, [1; 10])),
    };
    for scopes in [&own[..], &[], &[single]] {
        let answer = bench.store.query(scopes, &query).await.unwrap();
        assert_eq!(answer.total.sample, 0);
    }
}

pub async fn days_follow_the_clock_changes(backend: &Backend) {
    // The database keeps days of UTC, and the question is about New York.
    let bench = Bench::new(backend, "UTC", at("2026-01-01T00:00:00Z")).await;
    let one_per_hour = |from: Timestamp, hours: i64| {
        let moments = (0..hours).map(move |hour| seconds(from, hour * 3600 + 1800));
        moments
            .map(|moment| accepted(&bench.world, 0, moment, 1))
            .collect::<Vec<_>>()
    };
    let spring = at("2026-03-07T05:00:00Z");
    let autumn = at("2026-10-31T04:00:00Z");
    let mut events = one_per_hour(spring, 80);
    events.extend(one_per_hour(autumn, 80));
    bench.send(&events[..1]).await;
    bench.drain().await;
    bench.clock.set(at("2026-11-10T00:00:00Z"));
    bench.send(&events[1..]).await;
    bench.drain().await;
    for (from, hours) in [(spring, [24.0, 23.0, 24.0]), (autumn, [24.0, 25.0, 24.0])] {
        let mut query = count(
            Count::AcceptedMessages,
            from..seconds(from, 71 * 3600),
            Step::Day,
        );
        query.zone = zone(NEW_YORK);
        let answer = bench.store.query(INSTANCE, &query).await.unwrap();
        assert_eq!(answer.zone.as_str(), NEW_YORK);
        let points = &answer.series[0].points;
        for (point, hours) in points.iter().zip(hours) {
            let length = point.end.since(point.start).as_secs_f64() / 3600.0;
            assert_eq!((point.value, length), (Some(hours), hours));
        }
        assert_eq!(points.len(), 3);
        // A comparison takes whole local days, not 71 or 73 hours.
        query.compare = Some(Compare::Previous);
        let answer = bench.store.query(INSTANCE, &query).await.unwrap();
        assert_eq!(answer.comparison.unwrap().series[0].points.len(), 3);
    }
}

pub async fn unknown_times_are_absent_and_not_zero(backend: &Backend) {
    let start = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", start).await;
    bench.drain().await;
    let moment = seconds(start, 5400);
    bench.clock.set(moment);
    bench.send(&[accepted(&bench.world, 0, moment, 3)]).await;
    bench.drain().await;
    let range = seconds(start, -3600)..seconds(start, 4 * 3600);
    let query = count(Count::AcceptedRecipients, range.clone(), HOURLY);
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    let state = |point: &Point| (point.value, point.note);
    let states: Vec<_> = answer.series[0].points.iter().map(state).collect();
    assert_eq!(
        states,
        [
            (None, Some(Note::Missing)),
            (Some(0.0), None),
            (Some(3.0), Some(Note::Partial)),
            (None, Some(Note::Missing)),
            (None, Some(Note::Missing)),
        ]
    );
    assert_eq!(answer.complete_to, Some(seconds(moment, -10)));
    // Half an hour of the running hour has passed, less the ten seconds.
    let per_minute = Measure::PerMinute(Count::AcceptedRecipients);
    let query = Query::new(per_minute, range.clone(), HOURLY, zone("UTC"));
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    assert_eq!(
        answer.series[0].points[2].value,
        Some(3.0 / (1790.0 / 60.0))
    );
    let measure = Measure::Ratio(Ratio::Availability);
    let query = Query::new(measure, range, Step::Whole, zone("UTC"));
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    assert_eq!(state(&answer.total), (None, Some(Note::TooFew)));
}

fn reached(
    world: &World,
    account: usize,
    state: RecipientState,
    n: u32,
    at: Timestamp,
) -> MetricEvent {
    MetricEvent::RecipientsChanged {
        place: world.place(0),
        through: Some(world.through(account)),
        state,
        recipients: n,
        at,
        ready_at: at,
        occurred_at: Some(at),
    }
}

pub async fn delivery_rates_leave_silent_accounts_out(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "UTC", seconds(now, -86_400)).await;
    bench.drain().await;
    bench.clock.set(seconds(now, 60));
    let at = seconds(now, -600);
    // Account 3 never reports. The attempt itself delivers nothing, whatever its outcome.
    let events = [
        attempt(&bench.world, (0, 0), AttemptOutcome::Accepted, at),
        reached(&bench.world, 0, RecipientState::ProviderAccepted, 100, at),
        reached(&bench.world, 0, RecipientState::Delivered, 90, at),
        reached(&bench.world, 0, RecipientState::Bounced, 4, at),
        reached(&bench.world, 1, RecipientState::ProviderAccepted, 10, at),
        reached(&bench.world, 3, RecipientState::ProviderAccepted, 300, at),
    ];
    bench.send(&events).await;
    bench.drain().await;
    let range = seconds(now, -3600)..now;
    let mut query = Query::new(
        Measure::Ratio(Ratio::DeliveryRate),
        range.clone(),
        Step::Whole,
        zone("UTC"),
    );
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    assert_eq!(answer.total.value, Some(90.0 / 110.0));
    let silent = Reporting {
        accounts: 3,
        silent_accounts: 1,
        recipients: 410,
        silent_recipients: 300,
    };
    assert_eq!(answer.reporting, Some(silent));
    // Ten recipients are too few to rank an account by.
    query.group_by = vec![Dimension::Account];
    query.order = Order::Lowest;
    let answer = bench.store.query(INSTANCE, &query).await.unwrap();
    let values: Vec<_> = answer.series.iter().map(|line| line.total.value).collect();
    assert_eq!(values, [Some(0.9), None]);
    assert_eq!(answer.series[1].total.note, Some(Note::TooFew));
    let delivered = count(Count::Delivered, range, Step::Whole);
    let answer = bench.store.query(INSTANCE, &delivered).await.unwrap();
    assert_eq!(answer.total.value, Some(90.0));
}

pub async fn limits_are_enforced(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let bench = Bench::new(backend, "Asia/Kolkata", now).await;
    let ask = async |query: Query| bench.store.query(INSTANCE, &query).await;
    let days = |days: i64| seconds(now, -days * 86_400)..now;
    let query = |days_back, step| count(Count::Attempts, days(days_back), step);
    assert!(matches!(
        ask(query(0, Step::Day)).await,
        Err(QueryError::EmptyRange)
    ));
    assert!(matches!(
        ask(query(1101, Step::Month)).await,
        Err(QueryError::RangeTooLong)
    ));
    let minutes = Step::Minutes(NonZeroU16::MIN);
    assert!(matches!(
        ask(query(30, minutes)).await,
        Err(QueryError::TooManyPoints)
    ));
    let mut grouped = query(1, HOURLY);
    grouped.group_by = vec![Dimension::Class, Dimension::Class];
    assert!(matches!(ask(grouped).await, Err(QueryError::Grouping)));
    let mut messages = count(Count::AcceptedMessages, days(1), HOURLY);
    messages.filter = vec![(Dimension::Account, vec!["x".to_owned()])];
    let refused = ask(messages).await;
    assert!(matches!(
        refused,
        Err(QueryError::NotApplicable(Dimension::Account))
    ));
    // Hours of India are half an hour off those of UTC. Only the minutes fit both.
    let answer = ask(query(1, HOURLY)).await.unwrap();
    assert_eq!(answer.level, crate::Level::Minute);

    // More groups than an answer holds: the rest is counted, and the total has everything.
    let mut events = Vec::new();
    for i in 0..60_u8 {
        let id = mailculvert_domain::id::AccountId::new(now, [i; 10]);
        for _ in 0..=i {
            let mut event = attempt(&bench.world, (0, 0), AttemptOutcome::Accepted, now);
            if let MetricEvent::AttemptFinished { through, .. } = &mut event {
                through.account = id;
            }
            events.push(event);
        }
    }
    bench.send(&events).await;
    bench.drain().await;
    let mut top = query(1, Step::Whole);
    top.range.end = seconds(now, 60);
    top.group_by = vec![Dimension::Account];
    let answer = ask(top.clone()).await.unwrap();
    assert_eq!((answer.series.len(), answer.omitted_series), (50, 10));
    assert_eq!(answer.total.sample, 1830);
    top.top = 3;
    let answer = ask(top).await.unwrap();
    let values: Vec<_> = answer.series.iter().map(|line| line.total.sample).collect();
    assert_eq!(values, [60, 59, 58]);
}

pub async fn exports_hold_every_point(backend: &Backend) {
    let start = at("2026-05-04T00:00:00Z");
    let bench = Bench::new(backend, "UTC", start).await;
    let events: Vec<_> = (0..300)
        .map(|i| {
            attempt(
                &bench.world,
                (0, i % 2),
                AttemptOutcome::Accepted,
                seconds(start, i64::try_from(i).unwrap() * 600),
            )
        })
        .collect();
    bench.send(&events).await;
    let end = seconds(start, 50 * 3600);
    bench.clock.set(seconds(end, 60));
    bench.drain().await;
    let mut query = count(Count::Attempts, start..end, HOURLY);
    query.group_by = vec![Dimension::Provider];
    let file = async |format| {
        let stream = bench.store.export(INSTANCE.to_vec(), query.clone(), format);
        let parts: Vec<_> = stream.await.unwrap().try_collect().await.unwrap();
        assert!(parts.len() > 3);
        String::from_utf8(parts.concat()).unwrap()
    };
    let csv = file(Format::Csv).await;
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some("start,end,provider,measure,unit,value,sample,note")
    );
    assert_eq!(
        lines.next(),
        Some(
            "2026-05-04T00:00:00.000000Z,2026-05-04T01:00:00.000000Z,resend,attempts,attempts,3,3,"
        )
    );
    assert_eq!(csv.lines().count(), 101);
    let json: serde_json::Value = serde_json::from_str(&file(Format::Json).await).unwrap();
    assert_eq!(json["time_zone"], "UTC");
    let rows = json["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 100);
    let sum: u64 = rows.iter().map(|row| row["sample"].as_u64().unwrap()).sum();
    assert_eq!(sum, 300);
}

#[test]
fn every_measure_has_a_code_of_its_own() {
    for measure in Measure::all() {
        assert_eq!(measure.code().parse(), Ok(measure));
    }
}
