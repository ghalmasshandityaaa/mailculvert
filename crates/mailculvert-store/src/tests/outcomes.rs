//! What applications hear about their mail: when an event waits, who may see an address, and what is kept.

use std::time::Duration;

use mailculvert_app::{
    admin::ChangeError,
    identity::AuditEntry,
    outcomes::{Claimed, Destination, KEPT, OutcomeStore as _, OutcomeTarget, Settled},
};
use mailculvert_domain::{
    id::{GrantId, NoticeId, OutboxId, OutcomeTargetId, UserId},
    outcome::OutcomeEvent as Event,
    permission::{Principal, Scope},
    state::{JobState, RecipientOutcome as Outcome, RecipientState as State},
    submission::{Origin, SubmissionParts},
    time::Timestamp,
};

use super::{
    events::{HARD, event, record, release, sent, settle},
    support::{Backend, INSTANCE, Site, add_site, at, entry, new_id, request, site},
};
use crate::{dialect::args, dispatch::NEVER};

const SECRET: &str = "whsec_Y2FuYXJ5LWNhbmFyeS1jYW5hcnktY2FuYXJ5";

fn audit(site: &Site) -> AuditEntry {
    AuditEntry {
        scope: Scope::Environment(site.tenant),
        ..entry("test.target")
    }
}

fn target(site: &Site, destination: Destination, events: &[Event], by: UserId) -> OutcomeTarget {
    OutcomeTarget {
        id: new_id!(OutcomeTargetId),
        tenant: site.tenant,
        destination,
        events: events.iter().copied().collect(),
        enabled: true,
        shows_addresses: true,
        set_up_by: Principal::User(by),
        verified_at: None,
        version: 1,
        health: Default::default(),
    }
}

fn webhook() -> Destination {
    Destination::Webhook {
        url: "https://app.example.com/mail".to_owned(),
        secret: SECRET.to_owned(),
        allow_internal: false,
    }
}

fn mail(to: &str) -> Destination {
    Destination::Mail {
        from: "app@sender.example".parse().unwrap(),
        to: to.parse().unwrap(),
    }
}

async fn create(site: &Site, destination: Destination, events: &[Event]) -> OutcomeTarget {
    let new = target(site, destination, events, new_id!(UserId));
    let created = site.store.create_target(new.clone(), at(0), audit(site));
    created.await.unwrap();
    new
}

async fn claim(site: &Site, now: i64) -> Vec<Claimed> {
    let claimed = site.store.claim_targets(at(now), at(now + 60), 10);
    claimed.await.unwrap()
}

async fn waiting(site: &Site, id: OutcomeTargetId) -> Vec<(Event, State)> {
    let found = site.store.outcomes(id, 100).await.unwrap();
    found.iter().map(|one| (one.event, one.state)).collect()
}

fn delivered<'a>(target: &Claimed, ids: &'a [OutboxId], now: i64) -> Settled<'a> {
    Settled {
        id: target.id,
        lease: target.lease,
        delivered: ids,
        problem: None,
        now: at(now),
        next: at(now),
        until: None,
    }
}

/// One message: the first recipient is accepted and bounces later, the second is refused.
async fn send(site: &Site) {
    // The bounce of the one before keeps mail from the address.
    site.run("DELETE FROM suppressions", &[]).await;
    let (job, started) = sent(site, 2).await;
    let outcomes = [Outcome::Accepted, Outcome::PermanentRejection];
    settle(site, &started, &outcomes).await;
    release(site, &job, JobState::Done, NEVER).await;
    let id = started.attempt.to_string();
    let bounce = event(&id, started.attempt, 0, HARD, at(9));
    record(site, &[bounce], 20).await;
}

pub async fn each_target_hears_what_it_asked_for(backend: &Backend) {
    let site = site(backend).await;
    let other = add_site(&site.store).await;
    let app = create(&site, webhook(), Event::ALL).await;
    let person = create(&site, mail("ops@example.com"), &[Event::Bounced]).await;
    let stranger = create(&other, webhook(), Event::ALL).await;
    send(&site).await;
    let heard = site.store.outcomes(app.id, 100).await.unwrap();
    let mut events: Vec<_> = heard.iter().map(|one| (one.event, one.state)).collect();
    assert_eq!(events.pop(), Some((Event::Bounced, State::Bounced)));
    events.sort_by_key(|(event, _)| *event);
    let first = [
        (Event::Failed, State::Rejected),
        (Event::ProviderAccepted, State::ProviderAccepted),
    ];
    assert_eq!(events, first);
    let bounced = heard.last().unwrap();
    assert_eq!(bounced.at, at(9), "the time of the provider");
    let address = bounced.address.as_ref().unwrap();
    assert_eq!(address.as_str(), "person0@recipient.example");
    assert!(waiting(&site, stranger.id).await.is_empty());
    // Nobody has confirmed the address yet, so nothing is kept for it either.
    assert!(waiting(&site, person.id).await.is_empty());
    site.run("UPDATE outcome_targets SET verified_at = 1", &[])
        .await;
    send(&site).await;
    assert_eq!(
        waiting(&site, person.id).await,
        [(Event::Bounced, State::Bounced)]
    );
    // The metrics still get theirs, and only theirs.
    use mailculvert_app::metrics::Outbox as _;
    let metrics = site.store.read(100).await.unwrap();
    assert!(!metrics.is_empty());
    assert!(metrics.iter().all(|event| event.body.contains("\"kind\"")));
}

/// Otherwise a report that bounces would be reported, and so on.
pub async fn nobody_hears_about_mail_of_the_gateway_itself(backend: &Backend) {
    let site = site(backend).await;
    let app = create(&site, webhook(), Event::ALL).await;
    let suppressed = "person0@recipient.example".parse().unwrap();
    site.suppress(&suppressed).await;
    let own = SubmissionParts {
        origin: Origin::Alert {
            notice: new_id!(NoticeId),
        },
        ..site.parts(2)
    };
    site.accept(request(own)).await;
    assert!(waiting(&site, app.id).await.is_empty());
    site.accept(request(site.parts(2))).await;
    let refused = [(Event::Failed, State::Suppressed)];
    assert_eq!(waiting(&site, app.id).await, refused);
}

pub async fn a_target_is_served_by_one_gateway_until_it_is_done(backend: &Backend) {
    let site = site(backend).await;
    let app = create(&site, webhook(), Event::ALL).await;
    assert!(claim(&site, 30).await.is_empty(), "nothing waits");
    send(&site).await;
    let (one, two) = tokio::join!(claim(&site, 30), claim(&site, 30));
    let mut claimed = [one, two].concat();
    assert_eq!(claimed.len(), 1);
    let first = claimed.remove(0);
    assert_eq!(first.project, site_name(&site).await);
    // The gateway died with the lease, and another one takes over.
    let second = claim(&site, 91).await.remove(0);
    let all = site.store.outcomes(app.id, 100).await.unwrap();
    let ids: Vec<OutboxId> = all.iter().map(|one| one.id).collect();
    let late = site.store.settle_target(delivered(&first, &ids, 92));
    assert!(!late.await.unwrap());
    assert_eq!(waiting(&site, app.id).await.len(), 3);
    let done = site.store.settle_target(delivered(&second, &ids[..2], 92));
    assert!(done.await.unwrap());
    let left = [(Event::Bounced, State::Bounced)];
    assert_eq!(waiting(&site, app.id).await, left);
    assert_eq!(claim(&site, 93).await.len(), 1);
}

async fn site_name(site: &Site) -> String {
    let rows = site.rows("SELECT id, name FROM projects", &[]).await;
    let project = site.tenant.project.to_string();
    let mut mine = rows.iter().filter(|row| row.text("id").unwrap() == project);
    mine.next().unwrap().text("name").unwrap().to_owned()
}

pub async fn a_target_that_fails_waits_and_drops_what_is_too_old(backend: &Backend) {
    let site = site(backend).await;
    let app = create(&site, webhook(), Event::ALL).await;
    send(&site).await;
    let target = claim(&site, 30).await.remove(0);
    let failed = |target: &Claimed, now: Timestamp| Settled {
        id: target.id,
        lease: target.lease,
        delivered: &[],
        problem: Some("The application answered 500."),
        now,
        next: now.plus(Duration::from_secs(30)),
        until: None,
    };
    let settled = site.store.settle_target(failed(&target, at(31)));
    assert!(settled.await.unwrap());
    assert!(claim(&site, 60).await.is_empty());
    let again = claim(&site, 61).await.remove(0);
    assert_eq!(again.failures, 1);
    let look = async || {
        let found = site.store.target(INSTANCE, app.id).await;
        found.unwrap().unwrap().health
    };
    let health = look().await;
    assert_eq!((health.waiting, health.lost, health.failures), (3, 0, 1));
    // The IDs carry the times of the transactions, 3 and 20 seconds after the start.
    let then = at(10).plus(KEPT);
    let settled = site.store.settle_target(failed(&again, then));
    assert!(settled.await.unwrap());
    let health = look().await;
    assert_eq!((health.waiting, health.lost, health.failures), (1, 2, 2));
    assert_eq!(health.problem.unwrap(), "The application answered 500.");
}

pub async fn an_address_is_shown_while_whoever_asked_may_read_it(backend: &Backend) {
    let site = site(backend).await;
    let user = new_id!(UserId);
    let new = "INSERT INTO users (id, email, display_name, created_at) VALUES (?, 'ann@example.com', 'Ann', 0)";
    site.run(new, &args![user]).await;
    let grant =
        "INSERT INTO role_grants (id, principal_kind, principal_id, role, granted_by, created_at)
                 VALUES (?, 'user', ?, 'super_admin', 'console', 0)";
    site.run(grant, &args![new_id!(GrantId), user]).await;
    let new = target(&site, webhook(), Event::ALL, user);
    let created = site.store.create_target(new, at(0), audit(&site));
    created.await.unwrap();
    send(&site).await;
    assert!(claim(&site, 30).await[0].shows_addresses);
    site.run("UPDATE users SET disabled_at = 1", &[]).await;
    assert!(!claim(&site, 91).await[0].shows_addresses);
    site.run("UPDATE users SET disabled_at = NULL", &[]).await;
    site.run("UPDATE role_grants SET role = 'admin'", &[]).await;
    assert!(!claim(&site, 152).await[0].shows_addresses);
}

pub async fn a_changed_or_removed_target_forgets_what_it_must(backend: &Backend) {
    let site = site(backend).await;
    let mut app = create(&site, webhook(), Event::ALL).await;
    let twice = target(&site, webhook(), Event::ALL, new_id!(UserId));
    let twice = site.store.create_target(twice, at(0), audit(&site)).await;
    assert!(matches!(twice, Err(ChangeError::Duplicate)));
    send(&site).await;
    let claimed = claim(&site, 30).await.remove(0);
    let change =
        async |new: &OutcomeTarget| site.store.change_target(new.clone(), audit(&site)).await;
    change(&app).await.unwrap();
    assert!(matches!(change(&app).await, Err(ChangeError::Stale)));
    let all = site.store.outcomes(app.id, 100).await.unwrap();
    let ids: Vec<OutboxId> = all.iter().map(|one| one.id).collect();
    let settled = site.store.settle_target(delivered(&claimed, &ids, 31));
    assert!(!settled.await.unwrap(), "it went to the old place");
    assert_eq!(waiting(&site, app.id).await.len(), 3);
    (app.version, app.enabled) = (2, false);
    change(&app).await.unwrap();
    assert!(waiting(&site, app.id).await.is_empty());
    send(&site).await;
    assert!(waiting(&site, app.id).await.is_empty(), "it is off");
    (app.version, app.enabled) = (3, true);
    change(&app).await.unwrap();
    send(&site).await;
    let scope = Scope::Environment(site.tenant);
    let elsewhere = Scope::Environment(add_site(&site.store).await.tenant);
    let remove = |scope, version| {
        site.store
            .remove_target(scope, app.id, version, audit(&site))
    };
    let foreign = remove(elsewhere, 4).await;
    assert!(matches!(foreign, Err(ChangeError::NotFound)));
    assert!(matches!(remove(scope, 3).await, Err(ChangeError::Stale)));
    remove(scope, 4).await.unwrap();
    assert!(waiting(&site, app.id).await.is_empty());
}

pub async fn events_that_nobody_fetches_are_removed(backend: &Backend) {
    let site = site(backend).await;
    let app = create(&site, webhook(), Event::ALL).await;
    send(&site).await;
    let metrics = "outbox WHERE topic = 'metrics'";
    let before = site.count(metrics).await;
    assert!(before > 0);
    let purge = async |now: Timestamp| {
        while site.store.purge_expired(now, 100).await.unwrap() > 0 {}
    };
    purge(at(20).plus(KEPT)).await;
    assert_eq!(waiting(&site, app.id).await.len(), 3);
    purge(at(21).plus(KEPT * 2)).await;
    assert!(waiting(&site, app.id).await.is_empty());
    assert_eq!(site.count(metrics).await, before);
}

pub async fn an_address_is_confirmed_with_its_code(backend: &Backend) {
    let site = site(backend).await;
    let mut person = create(&site, mail("ops@example.com"), &[Event::Bounced]).await;
    let send_code = async |code: &str, now: i64| {
        let kept = site
            .store
            .keep_code(person.id, code, at(now), at(now + 1800), audit(&site));
        kept.await
    };
    let confirm = async |code: &str, now: i64| {
        let done = site
            .store
            .confirm_address(person.id, code, at(now), audit(&site));
        done.await.unwrap()
    };
    assert!(!confirm("00000000", 0).await, "there is no code");
    send_code("12345678", 0).await.unwrap();
    let soon = send_code("87654321", 59).await;
    assert!(matches!(soon, Err(ChangeError::Conflict(_))));
    assert!(!confirm("12345678", 1800).await, "it is over");
    for _ in 0..4 {
        assert!(!confirm("00000000", 60).await);
    }
    // The sixth guess is refused even if it is right.
    send_code("87654321", 60).await.unwrap();
    for _ in 0..5 {
        assert!(!confirm("12345678", 61).await);
    }
    assert!(!confirm("87654321", 62).await);
    send_code("11112222", 120).await.unwrap();
    assert!(confirm("11112222", 121).await);
    assert!(!confirm("11112222", 122).await, "it works once");
    let verified = async || {
        let found = site.store.target(INSTANCE, person.id).await;
        found.unwrap().unwrap().verified_at
    };
    assert_eq!(verified().await, Some(at(121)));
    person.version = 2;
    person.destination = mail("somebody@example.com");
    let changed = site.store.change_target(person.clone(), audit(&site));
    changed.await.unwrap();
    assert_eq!(verified().await, None);
}

/// For the tests that move or reseal everything.
pub async fn furnish(site: &Site) {
    let person = create(site, mail("ops@example.com"), &[Event::Bounced]).await;
    let kept = site
        .store
        .keep_code(person.id, "12345678", at(0), at(1800), audit(site));
    kept.await.unwrap();
}

pub async fn opens(site: &Site) {
    let targets = site.store.targets(INSTANCE, None, 10).await.unwrap();
    let to = match &targets[0].destination {
        Destination::Mail { to, .. } => to.as_str(),
        Destination::Webhook { .. } => "",
    };
    assert_eq!(to, "ops@example.com");
    let mut audit = audit(site);
    audit.scope = Scope::Environment(targets[0].tenant);
    let wrong = site.store.confirm_address(targets[0].id, "0", at(1), audit);
    assert!(!wrong.await.unwrap(), "the code opens, and is another one");
}
