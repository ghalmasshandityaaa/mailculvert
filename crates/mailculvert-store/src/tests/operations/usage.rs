//! What others use at the provider, and budgets.

use mailculvert_app::{
    operate::{BudgetDraft, BudgetUse, LimitStore as _, NewStatement, ProviderReading, Statement},
    ports::{DispatchStore as _, Prepared, Unread},
    usage::UsageReader,
};
use mailculvert_domain::{
    quota::{Counted, Figure, ReadingState, Span, Usage},
    routing::ExclusionReason,
};

use super::*;
use crate::tests::support::{Started, add_limit, at, entry, pending, site};

fn used(used: u64) -> Figure {
    Figure {
        span: Span::Rolling24Hours,
        counted: Counted::Emails,
        used: Some(used),
        left: None,
    }
}

fn usd(micros: u64) -> Cost {
    Cost {
        micros,
        currency: "USD".parse().unwrap(),
    }
}

impl Desk {
    fn reader(&self) -> UsageReader {
        UsageReader {
            store: Arc::new(self.store.clone()),
            providers: Arc::new(self.providers.clone()),
            engine: self.worker.clone(),
            clock: self.clock.clone(),
            entropy: Arc::new(SystemEntropy),
            changes: Changes::default(),
        }
    }

    /// Makes an account one of a provider that can be asked with the credentials that send.
    async fn can_be_asked(&self, account: AccountId) {
        let sql = r#"UPDATE accounts SET provider = 'brevo', settings = '{"transport":"http"}' WHERE id = ?"#;
        exec(&self.store, sql, &args![account]).await;
    }

    async fn used(&self, id: LimitId) -> Usage {
        self.limit(&self.owner, id).await.unwrap().0.usage
    }

    async fn reading(&self, id: LimitId) -> ProviderReading {
        let limit = self.limit(&self.owner, id).await.unwrap().0;
        limit.reading.expect("the limit follows its provider")
    }

    async fn price(&self, account: AccountId, cost: Cost) {
        let sql = "UPDATE accounts SET cost_micros = ?, cost_currency = ? WHERE id = ?";
        let values = args![cost.micros as i64, cost.currency.to_string(), account];
        exec(&self.store, sql, &values).await;
    }

    async fn create_budget(
        &self,
        by: &Session,
        owner: LimitOwner,
        micros: u64,
        stops: Vec<MessageClass>,
    ) -> Result<BudgetUse, Refusal> {
        let caller = by.caller.at(self.clock.now());
        let scope = self.operations.locate_owner(&caller, &owner).await?;
        let proof = caller.authorize(right::QuotaManage, scope)?;
        let draft = BudgetDraft {
            amount: usd(micros),
            zone: "UTC".parse().unwrap(),
            stops,
            spent_before: None,
        };
        self.operations.create_budget(proof, owner, draft).await
    }

    async fn budget(&self, by: &Session, id: LimitId) -> Result<BudgetUse, Refusal> {
        let caller = by.caller.at(self.clock.now());
        let reach = caller.reach(right::QuotaRead, Scope::Instance).unwrap();
        self.operations.budget(&reach, id).await
    }
}

pub async fn a_stated_count_corrects_both_ways_beside_reservations(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Account(site.account);
    let limit = add_limit(&site.store, owner, Unit::Recipients, 100, Period::Hour).await;
    let state = async |statement, seconds| {
        let new = NewStatement {
            scope: Scope::Instance,
            id: limit,
            statement,
            read_at: at(seconds),
            reason: reason(),
            actor: "test".to_owned(),
            now: at(seconds),
        };
        let stated = site.store.state_usage(new, entry("limit.reading"));
        stated.await.unwrap();
    };
    let usage = async || {
        let found = site.store.limit(&[Scope::Instance], limit, at(50)).await;
        let found = found.unwrap().unwrap();
        (found.usage, found.record.limit.remaining(found.usage))
    };
    let reserve = async |jobs: usize, seconds: i64| {
        let mut leased = Vec::new();
        for _ in 0..jobs {
            leased.push(site.submit_leased(1).await);
        }
        let mut attempts = JoinSet::new();
        for job in leased {
            let site = site.clone();
            attempts.spawn(async move {
                let recipients = pending(&job);
                let prepared = site.prepare(job.lease, site.account, &recipients, at(seconds));
                let (attempt, prepared) = prepared.await.unwrap();
                match prepared {
                    Prepared::Ready { reserved } => Some(Started {
                        lease: job.lease,
                        attempt,
                        recipients,
                        reserved,
                    }),
                    Prepared::QuotaExhausted(_) => None,
                    Prepared::AccountChanged => panic!("nobody changed the account"),
                }
            });
        }
        let started = attempts.join_all().await;
        started.into_iter().flatten().collect::<Vec<_>>()
    };

    // Up and down again while others reserve: nothing of theirs is lost.
    let (started, ()) = tokio::join!(reserve(20, 1), async {
        for count in [40, 10, 60, 0, 30] {
            state(Statement::Used(count), 1).await;
        }
    });
    assert_eq!(started.len(), 20);
    let (now, left) = usage().await;
    assert_eq!((now.consumed, now.reserved, now.elsewhere), (0, 20, 30));
    assert_eq!(left, 50);
    for started in &started {
        let marked = site
            .store
            .mark_committing(started.lease, started.attempt, at(2));
        marked.await.unwrap();
        let settlement = started.settlement(&[RecipientOutcome::Accepted], at(2));
        site.store.settle_attempt(settlement).await.unwrap();
    }
    site.assert_quota_sums().await;

    // The provider has 5 left, and 30 jobs want them.
    state(Statement::Left(5), 10).await;
    let (now, left) = usage().await;
    assert_eq!((now.consumed, now.elsewhere, left), (20, 75, 5));
    let started = reserve(30, 11).await;
    assert_eq!(started.len(), 5);
    assert_eq!(usage().await.1, 0);
    // It counted less than we did, so our count stands.
    state(Statement::Used(3), 12).await;
    let (now, left) = usage().await;
    assert_eq!((now.consumed, now.reserved, now.elsewhere), (20, 5, 0));
    assert_eq!(left, 75);
    // Nor does a number beyond every cap break anything.
    state(Statement::Used(u64::MAX), 13).await;
    assert_eq!(usage().await.1, 0);
    assert!(reserve(1, 14).await.is_empty());
    site.assert_quota_sums().await;
}

pub async fn what_the_gateway_sent_is_not_counted_twice(backend: &Backend) {
    let desk = desk(backend).await;
    let id = desk
        .create_limit(
            LimitOwner::Account(desk.account),
            Purpose::Cap,
            100,
            Period::Rolling24Hours,
        )
        .await;
    let caller = |desk: &Desk| desk.owner.caller.at(desk.clock.now());
    let state = async |read_at: Option<Timestamp>, statement| {
        let caller = caller(&desk);
        let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
        let stated = desk
            .operations
            .state_usage(proof, id, statement, read_at, reason());
        stated.await
    };
    desk.start();
    let send = async |n: u8| {
        let message = desk.send(&[&format!("user{n}@example.net")]).await;
        desk.until(message, |state| state == JobState::Done).await;
    };
    send(1).await;
    send(2).await;
    desk.clock.advance(Duration::from_secs(60));
    let looked = desk.clock.now();
    desk.clock.advance(Duration::from_secs(60));
    send(3).await;
    desk.clock.advance(Duration::from_secs(60));
    // The third message left after somebody looked.
    let stated = state(Some(looked), Statement::Used(50)).await.unwrap();
    assert_eq!((stated.usage.consumed, stated.usage.elsewhere), (3, 48));
    let stated = state(None, Statement::Used(50)).await.unwrap();
    assert_eq!((stated.usage.consumed, stated.usage.elsewhere), (3, 47));
    let reach = desk.owner.caller.reach(right::QuotaRead, Scope::Instance);
    let reach = reach.unwrap();
    let history = desk.operations.limit_adjustments(&reach, id, None, 10);
    let mut changes: Vec<_> = history.await.unwrap().iter().map(|a| a.delta).collect();
    changes.sort_unstable();
    assert_eq!(changes, [-1, 48]);

    let future = desk.clock.now().plus(Duration::from_secs(60));
    desk.clock.advance(Duration::from_secs(1));
    let early = state(Some(future), Statement::Used(1)).await;
    desk.clock.advance(Duration::from_secs(86_400));
    let late = state(Some(looked), Statement::Used(1)).await;
    for refused in [early, late] {
        assert!(matches!(refused, Err(Refusal::Invalid(errors)) if errors[0].path == "read_at"));
    }

    // What is kept free for others is theirs, and not a second time on top of what they used.
    let version = desk.limit(&desk.owner, id).await.unwrap().0.record.version;
    let caller = caller(&desk);
    let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
    let keeping = LimitEdit {
        kept_free: Some(30),
        ..edit(100, Period::Rolling24Hours)
    };
    let changed = desk.operations.change_limit(proof, id, version, keeping);
    let limit = changed.await.unwrap().record.limit;
    for (elsewhere, left) in [(0, 70), (20, 70), (40, 60)] {
        let usage = Usage {
            elsewhere,
            ..Usage::default()
        };
        assert_eq!(limit.remaining(usage), left);
    }
    let caller = desk.owner.caller.at(desk.clock.now());
    let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
    let all = LimitEdit {
        kept_free: Some(100),
        ..edit(100, Period::Rolling24Hours)
    };
    let refused = desk.operations.change_limit(proof, id, version + 1, all);
    assert!(matches!(refused.await, Err(Refusal::Invalid(_))));
}

pub async fn a_reading_corrects_both_ways_and_a_failed_one_nothing(backend: &Backend) {
    let desk = desk(backend).await;
    desk.can_be_asked(desk.account).await;
    let id = desk
        .create_limit(
            LimitOwner::Account(desk.account),
            Purpose::Cap,
            100,
            Period::Rolling24Hours,
        )
        .await;
    assert_eq!(desk.reading(id).await.state, ReadingState::Waiting);
    desk.start();
    let first = desk.send(&["first@example.net"]).await;
    desk.until(first, |state| state == JobState::Done).await;
    desk.clock.advance(Duration::from_secs(1));

    let (one, other) = (desk.reader(), desk.reader());
    desk.providers.counts(desk.account, Ok(vec![used(100)]));
    let asked = tokio::join!(one.pass(), other.pass());
    let asked = [asked.0.unwrap(), asked.1.unwrap()];
    assert_eq!(asked.iter().filter(|asked| **asked).count(), 1, "one asks");
    let usage = desk.used(id).await;
    assert_eq!((usage.consumed, usage.elsewhere), (1, 99));
    let blocked = desk.send(&["blocked@example.net"]).await;
    desk.until(blocked, |state| state == JobState::Deferred)
        .await;

    // Whatever goes wrong, the last figure stays, and the next question comes later and later.
    let mut waits = Vec::new();
    for (answer, state) in [
        (
            Err(Unread::Unreachable("no route".to_owned())),
            ReadingState::Unreachable,
        ),
        (Err(Unread::Unreadable), ReadingState::Unreadable),
        (
            Err(Unread::Forbidden("no scope".to_owned())),
            ReadingState::Forbidden,
        ),
        (Ok(Vec::new()), ReadingState::NoMatch),
    ] {
        let due = desk.reading(id).await.next_at.unwrap();
        if due > desk.clock.now() {
            assert!(!one.pass().await.unwrap(), "asked before its time");
        }
        desk.clock.advance(due.since(desk.clock.now()));
        desk.providers.counts(desk.account, answer);
        assert!(one.pass().await.unwrap());
        let reading = desk.reading(id).await;
        assert_eq!(reading.state, state);
        waits.push(reading.next_at.unwrap().since(desk.clock.now()));
        if state != ReadingState::Forbidden {
            continue;
        }
        assert_eq!(reading.detail.as_deref(), Some("no scope"));
        // Nobody waits a day after the permission was given.
        let caller = desk.owner.caller.at(desk.clock.now());
        let proof = caller.authorize(right::QuotaManage, workspace(1)).unwrap();
        let same = edit(100, Period::Rolling24Hours);
        let changed = desk.operations.change_limit(proof, id, 1, same).await;
        assert_eq!(changed.unwrap().usage.elsewhere, 99);
        assert!(desk.reading(id).await.next_at.unwrap() <= desk.clock.now());
        desk.clock.advance(Duration::from_secs(1));
    }
    assert!(waits[1] > Duration::from_secs(20 * 60), "{waits:?}");
    assert!(waits[2] > Duration::from_secs(19 * 3600), "{waits:?}");
    assert_eq!(desk.used(id).await.elsewhere, 99);
    // It may just be looked at again, and must go back to waiting.
    desk.until(blocked, |state| state == JobState::Deferred)
        .await;

    // Less than we counted: only what others had used comes back, and what waits goes on at once.
    let due = desk.reading(id).await.next_at.unwrap();
    desk.clock.advance(due.since(desk.clock.now()));
    desk.providers.counts(desk.account, Ok(vec![used(0)]));
    assert!(one.pass().await.unwrap());
    let usage = desk.used(id).await;
    assert_eq!((usage.consumed >= 1, usage.elsewhere), (true, 0));
    desk.until(blocked, |state| state == JobState::Done).await;
}

pub async fn what_comes_with_an_answer_only_takes_room_away(backend: &Backend) {
    let desk = desk(backend).await;
    let id = desk
        .create_limit(
            LimitOwner::Account(desk.account),
            Purpose::Cap,
            10,
            Period::Hour,
        )
        .await;
    desk.start();
    let left = |left| Figure {
        span: Span::Between {
            since: None,
            until: Some(fixture::START.plus(Duration::from_secs(7200))),
        },
        counted: Counted::Requests,
        used: None,
        left: Some(left),
    };
    for (n, said, elsewhere) in [(1, 3, 6), (2, 9, 6), (3, 0, 7)] {
        desk.providers.mentions(desk.account, vec![left(said)]);
        let message = desk.send(&[&format!("user{n}@example.net")]).await;
        desk.until(message, |state| state == JobState::Done).await;
        for _ in 0..300 {
            if desk.used(id).await.elsewhere == elsewhere {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let usage = desk.used(id).await;
        assert_eq!((usage.consumed, usage.elsewhere), (n, elsewhere));
        desk.clock.advance(Duration::from_secs(2));
    }
    let blocked = desk.send(&["blocked@example.net"]).await;
    desk.until(blocked, |state| state == JobState::Deferred)
        .await;
}

pub async fn a_group_is_asked_through_one_account(backend: &Backend) {
    let desk = desk(backend).await;
    let group = new_id!(QuotaGroupId);
    let sql = "INSERT INTO quota_groups (id, provider, name) VALUES (?, 'brevo', 'group')";
    exec(&desk.store, sql, &args![group]).await;
    let second = add_account(&desk.store, Some(tenant().workspace), Some(group)).await;
    let sql = "UPDATE accounts SET quota_group_id = ? WHERE id = ?";
    exec(&desk.store, sql, &args![group, desk.account]).await;
    for account in [desk.account, second] {
        desk.can_be_asked(account).await;
        desk.providers.counts(account, Ok(vec![used(40)]));
    }
    let owner = LimitOwner::QuotaGroup(group);
    let id = desk
        .create_limit(owner, Purpose::Cap, 100, Period::Rolling24Hours)
        .await;
    let reader = desk.reader();
    assert!(reader.pass().await.unwrap());
    assert!(!reader.pass().await.unwrap());
    assert_eq!(desk.used(id).await.elsewhere, 40);
    // One that may not ask leaves it to the other.
    desk.clock.advance(Duration::from_secs(3600));
    let refused = || Err(Unread::Forbidden(String::new()));
    let (first, _) = desk.providers.connects()[0];
    desk.providers.counts(first, refused());
    let other = if first == second {
        desk.account
    } else {
        second
    };
    desk.providers.counts(other, Ok(vec![used(50)]));
    while reader.pass().await.unwrap() {}
    assert_eq!(desk.used(id).await.elsewhere, 50);
    assert_eq!(desk.reading(id).await.state, ReadingState::Read);
}

pub async fn a_budget_stops_marketing_and_lets_a_code_through(backend: &Backend) {
    let desk = desk(backend).await;
    desk.price(desk.account, usd(400)).await;
    let owner = LimitOwner::Project(tenant().project);
    let stops = vec![MessageClass::Marketing];
    let budget = desk.create_budget(&desk.owner, owner, 1000, stops.clone());
    let budget = budget.await.unwrap();
    let id = budget.record.limit.id();
    assert!(budget.uncounted.is_empty());
    desk.start();
    let send = async |class, n: u8| {
        let to = format!("user{n}@example.net");
        desk.submit(class, &[&to], None).await.unwrap()
    };
    for n in 0..2 {
        let message = send(MessageClass::Marketing, n).await;
        desk.until(message, |state| state == JobState::Done).await;
    }
    let blocked = send(MessageClass::Marketing, 3).await;
    desk.until(blocked, |state| state == JobState::Deferred)
        .await;
    let code = send(MessageClass::Authentication, 4).await;
    desk.until(code, |state| state == JobState::Done).await;
    let spent = desk.budget(&desk.owner, id).await.unwrap().usage;
    assert_eq!(
        (spent.consumed, spent.reserved),
        (1200, 0),
        "it still counts"
    );
    let facts = desk.store.alert_facts(desk.clock.now()).await.unwrap();
    let facts = facts.snapshot.budgets.unwrap();
    assert_eq!((facts[0].spent, facts[0].budget), (1200, 1000));

    // The simulator says the same, with the reason.
    let caller = &desk.owner.caller;
    let reach = caller.reach(right::RouteRead, Scope::Instance).unwrap();
    let simulate = async |class| {
        let proof = caller.authorize(right::RouteRead, Scope::Environment(tenant()));
        let message = SimulationMessage::New(Hypothetical {
            sender: "app@sender.example".to_owned(),
            from: None,
            recipients: vec!["ann@example.net".to_owned()],
            hidden: vec![],
            attachments: vec![],
            class,
            size: 1000,
            credential: None,
            raw_mime: true,
            eight_bit: false,
        });
        let proof = proof.unwrap();
        let simulated = desk
            .operations
            .simulate(proof, &reach, None, RouteChoice::Bound, message);
        simulated.await.unwrap().decisions.remove(0)
    };
    let marketing = simulate(MessageClass::Marketing).await;
    assert_eq!(marketing.selected(), None);
    let reasons = &marketing.exclusions[0].reasons;
    assert_eq!(reasons, &[ExclusionReason::BudgetReached]);
    let code = simulate(MessageClass::Authentication).await;
    assert_eq!(code.selected(), Some(desk.account));

    // More money lets the waiting mail go at once.
    let caller = caller.at(desk.clock.now());
    let scope = desk.operations.locate_budget(&caller, id).await.unwrap();
    let proof = caller.authorize(right::QuotaManage, scope).unwrap();
    let changed = desk.operations.change_budget(proof, id, 1, 5000, stops);
    changed.await.unwrap();
    desk.until(blocked, |state| state == JobState::Done).await;
    let spent = desk.budget(&desk.owner, id).await.unwrap().usage;
    assert_eq!(spent.consumed, 1600);

    // It is no limit to those routes, and nothing of it reaches another workspace.
    let stranger = session(&desk, 6, BuiltinRole::Admin, workspace(2)).await;
    assert_eq!(
        desk.budget(&stranger, id).await.unwrap_err(),
        ErrorCode::NotFound.into()
    );
    assert!(desk.limit(&desk.owner, id).await.is_err());
}

pub async fn the_price_of_a_shared_account_stays_hidden(backend: &Backend) {
    let desk = desk(backend).await;
    let shared = add_account(&desk.store, None, None).await;
    let owner = LimitOwner::Workspace(tenant().workspace);
    let admin = session(&desk, 5, BuiltinRole::Admin, workspace(1)).await;
    let own = desk.create_budget(&admin, owner.clone(), 1000, Vec::new());
    let own = own.await.unwrap();
    assert!(!own.hides_amounts(&admin.caller));
    assert_eq!(own.uncounted.len(), 2, "neither account has a price");

    desk.price(shared, usd(7)).await;
    let id = own.record.limit.id();
    let budget = desk.budget(&admin, id).await.unwrap();
    assert!(budget.hides_amounts(&admin.caller));
    assert!(!budget.hides_amounts(&desk.owner.caller));
    let refused = desk.create_budget(&admin, owner.clone(), 1000, Vec::new());
    assert_eq!(
        refused.await.unwrap_err(),
        ErrorCode::PermissionDenied.into()
    );
    desk.create_budget(&desk.owner, owner, 1000, Vec::new())
        .await
        .unwrap();
    // Nor what others sent through it.
    let limit = desk
        .create_limit(
            LimitOwner::Account(shared),
            Purpose::Cap,
            100,
            Period::Rolling24Hours,
        )
        .await;
    assert!(desk.limit(&admin, limit).await.unwrap().1);
    let scope = desk.operations.locate_limit(&admin.caller, limit).await;
    let refused = admin.caller.authorize(right::QuotaManage, scope.unwrap());
    assert!(refused.is_err());
}
