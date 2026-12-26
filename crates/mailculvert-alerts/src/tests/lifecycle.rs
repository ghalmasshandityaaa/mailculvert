//! Incidents and notices, step by step, without a store and with a time that the test sets.

use mailculvert_app::identity::Actor;
use mailculvert_domain::permission::{BuiltinRole, Scope};
use mailculvert_testkit::SeededEntropy;

use super::support::*;
use crate::{
    state::{FOR_CRITICAL, PER_HOUR, State, Step, Watches},
    *,
};

struct Lab {
    configuration: Configuration,
    members: Vec<Member>,
    state: State,
    watches: Watches,
    entropy: SeededEntropy,
}

impl Lab {
    fn new(rules: Vec<Rule>) -> Self {
        Self {
            configuration: Configuration {
                rules,
                ..Configuration::default()
            },
            members: Vec::new(),
            state: State::default(),
            watches: Watches::default(),
            entropy: SeededEntropy::new(1),
        }
    }

    fn step(&mut self, now: mailculvert_domain::time::Timestamp) -> Step<'_> {
        Step::new(
            &mut self.state,
            &self.configuration,
            &self.members,
            &self.entropy,
            now,
        )
    }

    fn see(&mut self, now: mailculvert_domain::time::Timestamp, facts: &Snapshot) -> Change {
        let mut step = Step::new(
            &mut self.state,
            &self.configuration,
            &self.members,
            &self.entropy,
            now,
        );
        step.observe(&mut self.watches, facts);
        step.finish()
    }
}

fn events(change: &Change) -> Vec<EventKind> {
    change.events.iter().map(|event| event.kind).collect()
}

fn notices(change: &Change) -> Vec<(NoticeKind, u8)> {
    let channel = |d: &Delivery| (1..9).find(|n| channel_id(*n) == d.to.channel).unwrap();
    let sent = change.deliveries.iter();
    let sent = sent.filter(|d| d.state == DeliveryState::Pending);
    sent.map(|d| (d.notice.kind, channel(d))).collect()
}

fn one_broken() -> Snapshot {
    broken_accounts(vec![broken_account(1, Scope::Instance, "main")])
}

fn account_rule() -> Rule {
    rule(1, Condition::AccountUnhealthy, vec![to_channel(1)])
}

const ONE_MICRO: i64 = 1;

fn just_before(t: mailculvert_domain::time::Timestamp) -> mailculvert_domain::time::Timestamp {
    mailculvert_domain::time::Timestamp::from_micros(t.as_micros() - ONE_MICRO)
}

#[test]
fn a_flapping_value_gives_one_incident() {
    let mut lab = Lab::new(vec![account_rule()]);
    let mut opened = 0;
    let mut told = Vec::new();
    let mut run = |lab: &mut Lab, t: i64, facts: &Snapshot| {
        let change = lab.see(at(t), facts);
        opened += change
            .events
            .iter()
            .filter(|e| e.kind == EventKind::Opened)
            .count();
        told.extend(notices(&change));
    };
    for t in (0..=120).step_by(10) {
        run(&mut lab, t, &one_broken());
    }
    // Two hours of 100 seconds broken, 100 seconds fine.
    for t in (130..7200).step_by(10) {
        let facts = if t / 100 % 2 == 0 {
            one_broken()
        } else {
            healthy()
        };
        run(&mut lab, t, &facts);
    }
    for t in (7200..8000).step_by(10) {
        run(&mut lab, t, &healthy());
    }
    assert_eq!(opened, 1);
    assert_eq!(told, [(NoticeKind::Opened, 1), (NoticeKind::Recovered, 1)]);
    assert!(lab.state.incidents.is_empty());
}

#[test]
fn a_short_failure_opens_nothing() {
    let mut lab = Lab::new(vec![account_rule()]);
    for t in 0..1000 {
        // Never 60 seconds in a row.
        let facts = if t % 59 == 0 { healthy() } else { one_broken() };
        assert!(lab.see(at(t), &facts).is_empty());
    }
}

#[test]
fn every_step_happens_at_its_exact_time() {
    let mut lab = Lab::new(vec![Rule {
        escalate_after_seconds: Some(600),
        escalate_to: vec![to_channel(2)],
        remind_every_seconds: Some(900),
        ..account_rule()
    }]);
    let broken = one_broken();
    assert!(lab.see(at(0), &broken).is_empty());
    assert!(lab.see(just_before(at(60)), &broken).is_empty());
    let change = lab.see(at(60), &broken);
    assert_eq!(events(&change), [EventKind::Opened]);
    assert_eq!(notices(&change), [(NoticeKind::Opened, 1)]);

    assert!(lab.see(just_before(at(660)), &broken).is_empty());
    let change = lab.see(at(660), &broken);
    assert_eq!(events(&change), [EventKind::Escalated]);
    assert_eq!(notices(&change), [(NoticeKind::Escalated, 2)]);

    // Counted from the last notice, and to both groups from now on.
    assert!(lab.see(just_before(at(1560)), &broken).is_empty());
    let change = lab.see(at(1560), &broken);
    assert_eq!(events(&change), [EventKind::Reminded]);
    let both = [(NoticeKind::Reminder, 1), (NoticeKind::Reminder, 2)];
    assert_eq!(notices(&change), both);

    assert!(lab.see(at(2000), &healthy()).is_empty());
    assert!(lab.see(just_before(at(2300)), &healthy()).is_empty());
    let change = lab.see(at(2300), &healthy());
    assert_eq!(events(&change), [EventKind::Resolved]);
    let both = [(NoticeKind::Recovered, 1), (NoticeKind::Recovered, 2)];
    assert_eq!(notices(&change), both);
    let incident = &change.incidents[0];
    assert_eq!(incident.state, IncidentState::Resolved);
    assert_eq!(
        (
            incident.opened_at,
            incident.escalated_at,
            incident.resolved_at
        ),
        (at(60), Some(at(660)), Some(at(2300)))
    );
    assert!(lab.state.incidents.is_empty());
}

fn operator() -> Actor {
    let user = member(9, BuiltinRole::Operator, Scope::Instance, None).user;
    Actor::Principal(mailculvert_domain::permission::Principal::User(user))
}

#[test]
fn acknowledging_stops_escalation_and_reminders() {
    let mut lab = Lab::new(vec![Rule {
        hold_seconds: 0,
        escalate_after_seconds: Some(600),
        escalate_to: vec![to_channel(2)],
        remind_every_seconds: Some(300),
        ..account_rule()
    }]);
    let key = *{
        lab.see(at(0), &one_broken());
        lab.state.incidents.keys().next().unwrap()
    };
    let mut step = lab.step(at(10));
    step.acknowledge(&key, operator(), Some("looking".to_owned()))
        .unwrap();
    assert!(step.acknowledge(&key, operator(), None).is_err());
    let change = step.finish();
    let event = &change.events[0];
    assert_eq!(event.kind, EventKind::Acknowledged);
    assert_eq!(event.actor, Some(operator()));
    assert_eq!(event.note.as_deref(), Some("looking"));
    for t in 11..5000 {
        let change = lab.see(at(t), &one_broken());
        assert!(change.events.is_empty() && change.deliveries.is_empty());
    }
    lab.see(at(5000), &healthy());
    let change = lab.see(at(5300), &healthy());
    assert_eq!(notices(&change), [(NoticeKind::Recovered, 1)]);
}

#[test]
fn a_closed_incident_opens_again_only_after_the_usual_time() {
    let mut lab = Lab::new(vec![account_rule()]);
    lab.see(at(0), &one_broken());
    lab.see(at(60), &one_broken());
    let (key, first) = {
        let (key, incident) = lab.state.incidents.iter().next().unwrap();
        (*key, incident.id)
    };
    let mut watches = std::mem::take(&mut lab.watches);
    let mut step = lab.step(at(100));
    step.close(&key, operator(), None, &mut watches).unwrap();
    let change = step.finish();
    lab.watches = watches;
    assert_eq!(events(&change), [EventKind::Closed]);
    assert_eq!(change.events[0].actor, Some(operator()));
    assert_eq!(notices(&change), [(NoticeKind::Closed, 1)]);
    assert!(lab.see(at(159), &one_broken()).is_empty());
    let change = lab.see(at(160), &one_broken());
    assert_eq!(events(&change), [EventKind::Opened]);
    assert_ne!(change.incidents[0].id, first);
}

#[test]
fn not_knowing_neither_opens_nor_resolves() {
    let mut lab = Lab::new(vec![account_rule()]);
    let blind = Snapshot::default();
    for t in 0..100 {
        assert!(lab.see(at(t), &blind).is_empty());
    }
    lab.see(at(100), &one_broken());
    lab.see(at(160), &one_broken());
    assert_eq!(lab.state.incidents.len(), 1);
    lab.see(at(200), &healthy());
    assert!(lab.see(at(400), &blind).is_empty());
    assert!(lab.see(at(500), &healthy()).is_empty());
    assert!(lab.see(at(799), &healthy()).is_empty());
    assert_eq!(events(&lab.see(at(800), &healthy())), [EventKind::Resolved]);
}

#[test]
fn a_rule_that_ends_takes_its_incidents_along() {
    let mut lab = Lab::new(vec![Rule {
        hold_seconds: 0,
        ..account_rule()
    }]);
    lab.see(at(0), &one_broken());
    lab.configuration.rules[0].enabled = false;
    let change = lab.see(at(1), &one_broken());
    assert_eq!(events(&change), [EventKind::RuleEnded]);
    assert!(change.deliveries.is_empty() && lab.state.incidents.is_empty());
}

/// Sundays from 01:00 to 04:00 in Berlin.
fn night() -> Maintenance {
    serde_json::from_value(serde_json::json!({
        "id": mailculvert_domain::id::MaintenanceId::new(at(0), [1; 10]),
        "scope": Scope::Instance,
        "name": "Sunday night",
        "zone": "Europe/Berlin",
        "schedule": { "repeats": "weekly", "days": ["sunday"], "from": "01:00", "to": "04:00" },
    }))
    .unwrap()
}

#[test]
fn a_window_across_daylight_saving_records_and_tells_later() {
    // The clock goes from 02:00 to 03:00 on 29 March, so 04:00 is 02:00 UTC and not 03:00.
    // On 25 October it is 03:00 UTC.
    for (start, end) in [
        ("2026-03-29T00:30:00Z", "2026-03-29T02:00:00Z"),
        ("2026-10-25T00:30:00Z", "2026-10-25T03:00:00Z"),
    ] {
        let mut lab = Lab::new(vec![Rule {
            hold_seconds: 0,
            escalate_after_seconds: Some(600),
            escalate_to: vec![to_channel(2)],
            ..account_rule()
        }]);
        lab.configuration.windows.push(night());
        let change = lab.see(utc(start), &one_broken());
        let window = night().id;
        assert_eq!(
            events(&change),
            [EventKind::Opened, EventKind::Suppressed(window)]
        );
        assert!(change.deliveries.is_empty());
        let end = utc(end);
        let mut now = utc(start).plus(std::time::Duration::from_secs(60));
        while now < end {
            assert!(lab.see(now, &one_broken()).is_empty(), "{now:?}");
            now = now.plus(std::time::Duration::from_secs(60));
        }
        assert!(lab.see(just_before(end), &one_broken()).is_empty());
        let change = lab.see(end, &one_broken());
        assert_eq!(events(&change), [EventKind::Announced]);
        assert_eq!(notices(&change), [(NoticeKind::Opened, 1)]);
        // Nobody could acknowledge before.
        let ten_minutes = end.plus(std::time::Duration::from_secs(600));
        assert!(lab.see(just_before(ten_minutes), &one_broken()).is_empty());
        let change = lab.see(ten_minutes, &one_broken());
        assert_eq!(notices(&change), [(NoticeKind::Escalated, 2)]);
    }
}

#[test]
fn an_incident_that_ends_inside_a_window_is_only_history() {
    let mut lab = Lab::new(vec![Rule {
        hold_seconds: 0,
        clear_seconds: 0,
        ..account_rule()
    }]);
    let window = night();
    lab.configuration.windows.push(window.clone());
    lab.see(utc("2026-06-07T00:00:00Z"), &one_broken());
    let change = lab.see(utc("2026-06-07T00:10:00Z"), &healthy());
    assert_eq!(events(&change), [EventKind::Resolved]);
    assert!(change.deliveries.is_empty());
    // Known before the window, over inside of it.
    lab.see(utc("2026-06-13T22:00:00Z"), &one_broken());
    let change = lab.see(utc("2026-06-14T00:10:00Z"), &healthy());
    let expected = [EventKind::Resolved, EventKind::Suppressed(window.id)];
    assert_eq!(events(&change), expected);
    assert!(change.deliveries.is_empty());
}

#[test]
fn ten_thousand_subjects_give_one_notice() {
    let mut lab = Lab::new(vec![Rule {
        hold_seconds: 0,
        clear_seconds: 0,
        ..account_rule()
    }]);
    let many = (0..10_000).map(|n| broken_account(n, Scope::Instance, &format!("account {n}")));
    let change = lab.see(at(0), &broken_accounts(many.collect()));
    assert_eq!(
        (change.incidents.len(), change.events.len()),
        (10_000, 10_000)
    );
    assert_eq!(notices(&change), [(NoticeKind::Opened, 1)]);
    let notice = &change.deliveries[0].notice;
    assert_eq!((notice.subjects.len(), notice.more), (10, 9_990));
    let change = lab.see(at(1), &healthy());
    assert_eq!(notices(&change), [(NoticeKind::Recovered, 1)]);
}

#[test]
fn subjects_that_fail_one_by_one_meet_the_hourly_limit() {
    let mut lab = Lab::new(vec![
        Rule {
            hold_seconds: 0,
            severity: Severity::Warning,
            ..account_rule()
        },
        Rule {
            hold_seconds: 0,
            ..rule(2, Condition::StorageUnavailable, vec![to_channel(1)])
        },
    ]);
    lab.configuration.channels.push(webhook_channel(1));
    let mut told = Vec::new();
    let mut withheld = 0;
    let mut accounts = Vec::new();
    for n in 0..10_000_u32 {
        accounts.push(broken_account(n, Scope::Instance, "x"));
    }
    // Twenty more every five seconds.
    for tick in 0..500 {
        let now = (usize::try_from(tick).unwrap() + 1) * 20;
        let change = lab.see(at(tick * 5), &broken_accounts(accounts[..now].to_vec()));
        told.extend(notices(&change));
        let held = change.deliveries.iter();
        withheld += held.filter(|d| d.state == DeliveryState::Withheld).count();
    }
    let for_warnings = usize::try_from(PER_HOUR - FOR_CRITICAL).unwrap();
    assert_eq!(told.len(), for_warnings);
    assert_eq!(withheld, 500 - for_warnings);
    // Something critical still gets through.
    let all = broken_accounts(accounts);
    let down = Snapshot {
        storage_available: false,
        ..all.clone()
    };
    assert_eq!(
        notices(&lab.see(at(2500), &down)),
        [(NoticeKind::Opened, 1)]
    );
    assert!(notices(&lab.see(at(3599), &down)).is_empty());
    let change = lab.see(at(3600), &down);
    assert_eq!(notices(&change), [(NoticeKind::Summary, 1)]);
    assert_eq!(change.deliveries[0].notice.withheld, withheld as u64);
    for t in (3601..11_000).step_by(600) {
        assert!(notices(&lab.see(at(t), &down)).is_empty(), "{t}");
    }
}

fn webhook_channel(n: u8) -> Channel {
    Channel {
        id: channel_id(n),
        scope: Scope::Instance,
        kind: ChannelKind::Webhook,
        name: "hook".to_owned().try_into().unwrap(),
        settings: serde_json::Map::new(),
        secrets_set: Vec::new(),
    }
}

#[test]
fn members_hear_only_of_what_they_may_see() {
    let viewers = Target::Members {
        channel: channel_id(1),
        role: RoleChoice::Builtin(BuiltinRole::Viewer),
    };
    let mut lab = Lab::new(vec![Rule {
        hold_seconds: 0,
        ..rule(1, Condition::NoEligibleRoute, vec![viewers])
    }]);
    let viewer = |n, scope, end| member(n, BuiltinRole::Viewer, scope, end);
    lab.members = vec![
        viewer(1, Scope::Instance, None),
        viewer(2, in_workspace(1), None),
        viewer(3, in_project(1, 1), None),
        // Not these: another project, another workspace, a grant that has ended, another role.
        viewer(4, in_project(1, 2), None),
        viewer(5, in_workspace(2), None),
        viewer(6, in_project(1, 1), Some(at(0))),
        member(7, BuiltinRole::Admin, in_project(1, 1), None),
    ];
    let tenant = tenant(1, 1);
    let facts = Snapshot {
        routes: Some(vec![RouteFact {
            about: About {
                subject: Subject::Environment(tenant),
                scope: Scope::Environment(tenant),
                shared_with: Vec::new(),
                name: "Shop".to_owned(),
            },
            eligible_accounts: 0,
        }]),
        ..healthy()
    };
    let change = lab.see(at(0), &facts);
    let mut told: Vec<_> = change
        .deliveries
        .iter()
        .map(|d| d.to.address.as_ref().unwrap().as_str())
        .collect();
    told.sort_unstable();
    let expected = [
        "member1@example.com",
        "member2@example.com",
        "member3@example.com",
    ];
    assert_eq!(told, expected);
    // The rule is the instance's, so its name is not for the others.
    for delivery in &change.deliveries {
        let is_first = delivery.to.address.as_ref().unwrap().as_str() == expected[0];
        assert_eq!(delivery.notice.rule.is_some(), is_first);
    }
}

#[test]
fn a_shared_account_is_not_named_to_a_tenant() {
    let viewers = Target::Members {
        channel: channel_id(1),
        role: RoleChoice::Builtin(BuiltinRole::Viewer),
    };
    let mut own = rule(2, Condition::AccountUnhealthy, vec![to_channel(2)]);
    own.scope = in_workspace(1);
    own.hold_seconds = 0;
    let all = Rule {
        hold_seconds: 0,
        ..rule(1, Condition::AccountUnhealthy, vec![viewers])
    };
    let mut lab = Lab::new(vec![all, own]);
    lab.members = vec![
        member(1, BuiltinRole::Viewer, Scope::Instance, None),
        member(2, BuiltinRole::Viewer, in_project(1, 1), None),
        member(3, BuiltinRole::Viewer, in_workspace(2), None),
    ];
    let mut shared = broken_account(1, Scope::Instance, "secret-vendor-account");
    shared.about.shared_with = vec![workspace(1)];
    let change = lab.see(at(0), &broken_accounts(vec![shared]));
    let named = |delivery: &Delivery| {
        let text = serde_json::to_string(&delivery.notice).unwrap();
        (
            text.contains("secret-vendor-account"),
            text.contains("acc_"),
            delivery.notice.unnamed,
        )
    };
    let to = |address: &str| {
        let mut all = change.deliveries.iter();
        all.find(|d| d.to.address.as_ref().is_some_and(|a| a.as_str() == address))
    };
    assert_eq!(named(to("member1@example.com").unwrap()), (true, true, 0));
    assert_eq!(named(to("member2@example.com").unwrap()), (false, false, 1));
    assert!(to("member3@example.com").is_none());
    let place = change
        .deliveries
        .iter()
        .find(|d| d.to.channel == channel_id(2));
    assert_eq!(named(place.unwrap()), (false, false, 1));
}

#[test]
fn every_condition_has_a_default_rule_that_can_open() {
    let rules = default_rules();
    assert_eq!(rules.len(), 17);
    assert!(
        rules
            .iter()
            .all(|r| r.enabled && r.notify == [Target::InApp])
    );
    assert!(rules.iter().all(|r| r.condition.is_valid()));
    let json = serde_json::to_string(&rules).unwrap();
    assert_eq!(serde_json::from_str::<Vec<Rule>>(&json).unwrap(), rules);

    let tenant = tenant(1, 1);
    let about = |subject| About {
        subject,
        scope: Scope::Environment(tenant),
        shared_with: Vec::new(),
        name: "x".to_owned(),
    };
    let route = || about(Subject::Environment(tenant));
    let class = mailculvert_domain::submission::MessageClass::Otp;
    let queue = || about(Subject::Queue { tenant, class });
    let bad = Snapshot {
        storage_available: false,
        quotas: Some(vec![QuotaFact {
            about: route(),
            remaining: 10,
            cap: 100,
            runs_out_at: None,
        }]),
        queues: Some(vec![QueueFact {
            about: queue(),
            class,
            messages: 10_001,
            oldest_at: at(-61),
        }]),
        accounts: Some(vec![broken_account(1, Scope::Instance, "x")]),
        routes: Some(vec![RouteFact {
            about: route(),
            eligible_accounts: 0,
        }]),
        failures: Some(vec![FailureFact {
            about: route(),
            sent: 1000,
            bounced: 51,
            complained: 2,
        }]),
        unknown_outcomes: Some(vec![UnknownFact {
            about: route(),
            waiting: 1,
        }]),
        dead_letters: Some(vec![DeadLetterFact {
            about: route(),
            added_in_last_hour: 10,
        }]),
        connectors: Some(vec![ConnectorFact {
            about: route(),
            is_down: false,
            lag: Some(10_001),
        }]),
        disk: Some(DiskFact {
            free_bytes: 150,
            reserve_bytes: 100,
        }),
        credentials: Some(vec![CredentialFact {
            about: route(),
            expires_at: Some(at(14 * 86_400)),
            refused: false,
        }]),
        audit_chain_intact: Some(false),
        metrics_until: Some(at(-901)),
        budgets: Some(vec![BudgetFact {
            about: route(),
            spent: 100,
            budget: 100,
        }]),
        backup: Some(BackupFact {
            failed: false,
            overdue: true,
        }),
    };
    let good = Snapshot {
        storage_available: true,
        quotas: Some(vec![QuotaFact {
            about: route(),
            remaining: 11,
            cap: 100,
            runs_out_at: Some(at(3601)),
        }]),
        queues: Some(vec![QueueFact {
            about: queue(),
            class,
            messages: 10_000,
            oldest_at: at(-60),
        }]),
        accounts: Some(vec![AccountFact {
            health: mailculvert_domain::state::AccountHealth::Healthy,
            ..broken_account(1, Scope::Instance, "x")
        }]),
        routes: Some(vec![RouteFact {
            about: route(),
            eligible_accounts: 1,
        }]),
        failures: Some(vec![
            FailureFact {
                about: route(),
                sent: 1000,
                bounced: 50,
                complained: 1,
            },
            // Too few to say anything.
            FailureFact {
                about: queue(),
                sent: 199,
                bounced: 199,
                complained: 199,
            },
        ]),
        unknown_outcomes: Some(vec![UnknownFact {
            about: route(),
            waiting: 0,
        }]),
        dead_letters: Some(vec![DeadLetterFact {
            about: route(),
            added_in_last_hour: 9,
        }]),
        connectors: Some(vec![ConnectorFact {
            about: route(),
            is_down: false,
            lag: Some(10_000),
        }]),
        disk: Some(DiskFact {
            free_bytes: 151,
            reserve_bytes: 100,
        }),
        credentials: Some(vec![CredentialFact {
            about: route(),
            expires_at: Some(at(14 * 86_400 + 1)),
            refused: false,
        }]),
        audit_chain_intact: Some(true),
        metrics_until: Some(at(-900)),
        budgets: Some(vec![BudgetFact {
            about: route(),
            spent: 99,
            budget: 100,
        }]),
        backup: Some(BackupFact {
            failed: false,
            overdue: false,
        }),
    };
    for rule in &rules {
        let count = |facts| rule.condition.findings(facts, at(0)).unwrap().len();
        assert_eq!(
            (count(&bad), count(&good)),
            (1, 0),
            "{}",
            rule.name.as_str()
        );
        let blind = Snapshot {
            storage_available: true,
            ..Snapshot::default()
        };
        let known = rule.condition.findings(&blind, at(0)).is_some();
        assert_eq!(known, rule.condition == Condition::StorageUnavailable);
    }
}
