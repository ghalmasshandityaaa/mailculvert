use mailculvert_app::operate::{LimitRecord, LimitUse};
use mailculvert_domain::{
    id::{LimitId, WorkspaceId},
    permission::Scope,
    quota::{
        Charge, ChargeBasis, ChargingRule, Limit, LimitOwner, Period, Purpose, RecentUse, Unit,
        Usage,
    },
    routing::Cost,
    state::AttemptOutcome as Outcome,
};

use super::{
    consumer::{accepted, attempt},
    support::{Backend, Bench, INSTANCE, NEW_YORK, at, seconds, zone},
};
use crate::{AccountPrice, Confidence, Count, Doubt, Money, PriceSource, QuotaStatus, Verdict};

pub async fn an_unusual_hour_stands_out(backend: &Backend) {
    // 9:00 in New York on Mondays. The clocks change on 8 March, between the weeks.
    let hours = [
        "2026-02-09T14:00:00Z",
        "2026-02-16T14:00:00Z",
        "2026-02-23T14:00:00Z",
        "2026-03-02T14:00:00Z",
        "2026-03-09T13:00:00Z",
        "2026-03-16T13:00:00Z",
    ]
    .map(at);
    let bench = Bench::new(backend, NEW_YORK, seconds(hours[0], -3600)).await;
    bench.drain().await;
    let mail = |hour: usize, messages: i64| {
        let moments = (0..messages).map(move |i| seconds(hours[hour], i));
        let events = moments.map(|moment| accepted(&bench.world, 0, moment, 1));
        events.collect::<Vec<_>>()
    };
    for (hour, messages) in [100, 110, 95, 105, 100].into_iter().enumerate() {
        bench.send(&mail(hour, messages)).await;
    }
    bench.clock.set(seconds(hours[5], 1800));
    bench.drain().await;
    let judge = async |hour: usize| {
        let moment = seconds(hours[hour], 60);
        let count = Count::AcceptedMessages;
        let zone = zone(NEW_YORK);
        let judged = bench.store.anomaly(INSTANCE, count, &[], &zone, moment);
        judged.await.unwrap()
    };
    assert_eq!(judge(5).await.verdict, Verdict::Incomplete);
    bench.send(&mail(5, 300)).await;
    bench.clock.set(seconds(hours[5], 4000));
    bench.drain().await;
    let high = judge(5).await;
    assert_eq!((high.verdict, high.weeks), (Verdict::High, 5));
    assert_eq!((high.value, high.usual), (Some(300.0), Some(100.0)));
    // The spread is the square root of 100, because the weeks themselves differ by less.
    assert_eq!(high.score, Some(20.0));
    assert_eq!(judge(4).await.verdict, Verdict::Usual);
    let early = judge(3).await;
    assert_eq!((early.verdict, early.weeks), (Verdict::NotEnoughHistory, 3));
}

pub async fn costs_never_mix_currencies(backend: &Backend) {
    let now = at("2026-05-04T10:00:00Z");
    let start = seconds(now, -3600);
    let bench = Bench::new(backend, "UTC", seconds(start, -60)).await;
    bench.drain().await;
    let sent = seconds(now, -600);
    let mut events = Vec::new();
    for (account, outcome, times) in [
        (0, Outcome::Accepted, 10),
        (0, Outcome::Partial, 1),
        (0, Outcome::PreSubmissionFailure, 5),
        (0, Outcome::Throttled, 3),
        (1, Outcome::Accepted, 10),
        (2, Outcome::Accepted, 4),
    ] {
        for _ in 0..times {
            events.push(attempt(&bench.world, (0, account), outcome, sent));
        }
    }
    bench.clock.set(seconds(now, 60));
    bench.send(&events).await;
    bench.drain().await;
    let price = |account: usize, micros, currency: &str, basis| AccountPrice {
        account: bench.world.accounts[account].0,
        cost: Cost {
            micros,
            currency: currency.parse().unwrap(),
        },
        charging: ChargingRule {
            basis,
            rejected: Charge::Free,
            failed: Charge::Free,
        },
        source: PriceSource::Operator,
        since: Some(start),
    };
    let prices = [
        price(0, 100, "USD", ChargeBasis::PerRecipient),
        price(1, 500, "EUR", ChargeBasis::PerMessage),
        price(2, 1000, "USD", ChargeBasis::PerMessage),
    ];
    let reference = Some(prices[2].account);
    let ask = async |prices: &[AccountPrice]| {
        let range = (start..now, &zone("UTC"));
        let report = bench.store.cost(INSTANCE, &[], range, prices, reference);
        report.await.unwrap()
    };
    let report = ask(&prices).await;
    let money = |micros, currency: &str| Money {
        micros,
        currency: currency.parse().unwrap(),
    };
    // 21 recipients at 100 and 4 messages at 1000; 10 messages at 500.
    assert_eq!(report.totals, [money(5000, "EUR"), money(6100, "USD")]);
    assert_eq!(
        (report.confidence, &report.doubts[..]),
        (Confidence::High, &[][..])
    );
    // 11 messages through the reference would have cost 11000 instead of 2100. Euros are not compared.
    let saving = report.saving.unwrap();
    assert_eq!(saving.micros, 8900);
    assert_eq!(saving.left_out, [prices[1].account.to_string()]);

    let report = ask(&prices[1..]).await;
    assert_eq!(
        (report.confidence, &report.doubts[..]),
        (Confidence::Low, &[Doubt::Unpriced][..])
    );
    let unpriced = report.accounts.iter().find(|a| a.cost.is_none()).unwrap();
    assert_eq!((unpriced.attempts, unpriced.charged_units), (19, None));
}

#[test]
fn a_shared_limit_shows_only_what_is_left() {
    let now = at("2026-05-04T10:00:00Z");
    let workspace = WorkspaceId::new(now, [1; 10]);
    let owner = LimitOwner::Provider("ses".parse().unwrap());
    let id = LimitId::new(now, [2; 10]);
    let limit = Limit::new(id, owner, Unit::Messages, 1000, Period::Hour).unwrap();
    let usage = Usage {
        consumed: 900,
        reserved: 10,
        elsewhere: 0,
    };
    let recent = RecentUse {
        since: seconds(now, -600),
        amount: 200,
        attempts: 200,
    };
    let status = LimitUse {
        forecast: limit.forecast(now, usage, recent).unwrap(),
        record: LimitRecord {
            limit,
            purpose: Purpose::Cap,
            scope: Scope::Instance,
            follows_provider: false,
            version: 1,
        },
        reading: None,
        usage,
        next_reset_at: seconds(now, 3600),
    };
    let own = QuotaStatus::new(&status, INSTANCE);
    assert_eq!((own.remaining, own.consumed), (90, Some(900)));
    assert!(own.forecast.is_some());
    let shared = QuotaStatus::new(&status, &[Scope::Workspace { workspace }]);
    assert_eq!(
        (shared.remaining, shared.consumed, shared.forecast),
        (90, None, None)
    );
}
