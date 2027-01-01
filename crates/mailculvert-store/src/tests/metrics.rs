//! Metric events must say exactly what the tables say.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use mailculvert_app::{
    events::{BounceClass, EventKind, ProviderEventStore as _, WebhookEvent},
    metrics::{Confirmation, Outbox as _},
    operate::{MessageControl as _, ReplayIds, ReplayOrder, Replayed, ResolveUnknown},
    ports::{Accepted, DispatchStore as _, LeaseError, Prepared, ReleaseJob},
};
use mailculvert_domain::{
    id::*,
    permission::Scope,
    replay::ReplayTerms,
    state::{
        DuplicateRiskAcknowledged, JobState, OperatorOrder, RecipientOutcome as Outcome,
        RecipientState as State, UnknownResolution,
    },
    submission::{EmailAddress, SubmissionParts},
    time::Timestamp,
};
use proptest::{
    prelude::*,
    test_runner::{TestCaseError, TestRunner},
};
use serde_json::{Value, json};

use super::{
    outbox::activate,
    support::{
        Backend, INSTANCE, Site, Started, add_account, at, entry, new_id, pending, request, site,
    },
};
use crate::{dialect::args, dispatch::NEVER};

pub fn upstream(attempt: AttemptId) -> String {
    format!("upstream-{attempt}")
}

/// The metric events that nobody took yet, in order.
pub async fn emitted(site: &Site) -> Vec<Value> {
    let sql = "SELECT body FROM outbox WHERE topic = 'metrics' ORDER BY id";
    let rows = site.rows(sql, &[]).await;
    rows.iter().map(|row| row.json("body").unwrap()).collect()
}

fn text(event: &Value, field: &str) -> String {
    event[field].as_str().unwrap_or("-").to_owned()
}

fn number(event: &Value, field: &str) -> i64 {
    event[field].as_i64().unwrap()
}

/// Compares the events with a count over the tables. `events` are all that there ever were.
pub async fn assert_counted(site: &Site, events: &[Value]) {
    let of = |kind: &str| {
        let events = events.iter().filter(move |event| event["kind"] == kind);
        events.collect::<Vec<_>>()
    };
    let known = [
        of("message_accepted"),
        of("attempt_finished"),
        of("recipients_changed"),
    ];
    assert_eq!(known.iter().map(Vec::len).sum::<usize>(), events.len());
    let [accepted, attempts, changed] = known;

    let mut told: Vec<String> = accepted
        .iter()
        .map(|e| {
            let place = ["workspace", "project", "environment", "class", "ingress"];
            let place = place.map(|field| text(e, field));
            format!("{place:?} {} {} {}", e["replay"], e["recipients"], e["at"])
        })
        .collect();
    let sql = "SELECT m.workspace_id, m.project_id, m.environment, m.class, s.ingress, m.parent_message_id,
                 m.created_at, (SELECT COUNT(*) FROM recipients r WHERE r.message_id = m.id) AS n
               FROM messages m JOIN submissions s ON s.id = m.submission_id";
    let rows = site.rows(sql, &[]).await;
    let mut stored: Vec<String> = rows
        .iter()
        .map(|row| {
            let place = [
                "workspace_id",
                "project_id",
                "environment",
                "class",
                "ingress",
            ];
            let place = place.map(|column| row.text(column).unwrap());
            let replay = row.opt_text("parent_message_id").unwrap().is_some();
            let (n, at) = (row.int("n").unwrap(), row.int("created_at").unwrap());
            format!("{place:?} {replay} {n} {at}")
        })
        .collect();
    told.sort();
    stored.sort();
    assert_eq!(told, stored, "accepted messages");

    let mut told: Vec<String> = attempts
        .iter()
        .map(|e| {
            let texts = ["project", "ingress", "account", "provider", "outcome"];
            let texts = texts.map(|field| text(e, field));
            let times = [
                "recipients",
                "accepted",
                "ready_at",
                "started_at",
                "finished_at",
            ];
            let times = times.map(|field| number(e, field));
            let reports = i64::from(e["reports_delivery"].as_bool().unwrap());
            format!("{texts:?} {times:?} {reports}")
        })
        .collect();
    let sql = "SELECT m.project_id, s.ingress, a.account_id, c.provider, a.outcome, j.ready_at, a.started_at,
                 a.finished_at, a.reports_delivery,
                 (SELECT COUNT(*) FROM attempt_recipients x WHERE x.attempt_id = a.id) AS recipients,
                 (SELECT COUNT(*) FROM attempt_recipients x WHERE x.attempt_id = a.id
                    AND x.outcome = 'accepted') AS accepted
               FROM attempts a JOIN accounts c ON c.id = a.account_id JOIN jobs j ON j.id = a.job_id
               JOIN messages m ON m.id = a.message_id JOIN submissions s ON s.id = m.submission_id
               WHERE a.phase = 'finished'";
    let rows = site.rows(sql, &[]).await;
    let mut stored: Vec<String> = rows
        .iter()
        .map(|row| {
            let texts = ["project_id", "ingress", "account_id", "provider", "outcome"];
            let texts = texts.map(|column| row.text(column).unwrap());
            let times = [
                "recipients",
                "accepted",
                "ready_at",
                "started_at",
                "finished_at",
            ];
            let times = times.map(|column| row.int(column).unwrap());
            let reports = row.int("reports_delivery").unwrap();
            format!("{texts:?} {times:?} {reports}")
        })
        .collect();
    told.sort();
    stored.sort();
    assert_eq!(told, stored, "finished attempts");

    let mut told = BTreeMap::<String, i64>::new();
    let mut entered = BTreeMap::<String, i64>::new();
    for e in &changed {
        let state = text(e, "state");
        *entered.entry(state.clone()).or_default() += number(e, "recipients");
        let key = format!(
            "{state} {} {} {}",
            text(e, "account"),
            e["at"],
            e["ready_at"]
        );
        *told.entry(key).or_default() += number(e, "recipients");
    }
    let mut stored = BTreeMap::<String, i64>::new();
    let mut left = BTreeMap::<String, i64>::new();
    let sql = "SELECT e.detail, e.at, j.ready_at, a.account_id, a.finished_at FROM message_events e
               JOIN jobs j ON j.message_id = e.message_id JOIN recipients r ON r.id = e.recipient_id
               LEFT JOIN attempts a ON a.id = r.accepted_attempt_id WHERE e.kind = 'recipient_state'";
    for row in site.rows(sql, &[]).await {
        let detail: Value = row.json("detail").unwrap();
        *left.entry(text(&detail, "from")).or_default() += 1;
        let state = text(&detail, "to");
        let ready = row.int("ready_at").unwrap();
        let (account, at) = if state.parse::<State>().unwrap().is_accepted() {
            let account = row.text("account_id").unwrap();
            (account, row.int("finished_at").unwrap())
        } else {
            ("-", row.int("at").unwrap())
        };
        *stored
            .entry(format!("{state} {account} {at} {ready}"))
            .or_default() += 1;
    }
    let sql = "SELECT a.started_at, j.ready_at, COUNT(*) AS n FROM attempts a JOIN jobs j ON j.id = a.job_id
               JOIN attempt_recipients x ON x.attempt_id = a.id GROUP BY a.id, a.started_at, j.ready_at";
    let mut sending = 0;
    for row in site.rows(sql, &[]).await {
        let [at, ready, n] = ["started_at", "ready_at", "n"].map(|column| row.int(column).unwrap());
        sending += n;
        *stored.entry(format!("sending - {at} {ready}")).or_default() += n;
    }
    assert_eq!(told, stored, "changed recipients");

    // The timeline and the metrics have one source. The stored states prove that it misses no change.
    let mut now = BTreeMap::<String, i64>::new();
    for row in site
        .rows(
            "SELECT state, COUNT(*) AS n FROM recipients GROUP BY state",
            &[],
        )
        .await
    {
        now.insert(row.text("state").unwrap().to_owned(), row.int("n").unwrap());
    }
    let get = |counts: &BTreeMap<String, i64>, state: State| {
        counts.get(state.as_str()).copied().unwrap_or(0)
    };
    let remains = |state| get(&entered, state) - get(&left, state);
    for state in State::ALL.iter().filter(|state| !state.is_pending()) {
        assert_eq!(get(&now, *state), remains(*state), "{state}");
    }
    let waiting = get(&now, State::Queued) + get(&now, State::Deferred);
    let accepted: i64 = accepted.iter().map(|e| number(e, "recipients")).sum();
    let expected = accepted + remains(State::Queued) + remains(State::Deferred) - sending;
    assert_eq!(waiting, expected, "pending recipients");
}

/// How far a worker gets before it disappears.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
enum Until {
    Prepared,
    Committing,
    Settled,
    Released,
}

#[derive(Clone, Debug)]
enum Step {
    Submit {
        recipients: usize,
        listed: bool,
        later: bool,
    },
    Work {
        outcomes: [Outcome; 4],
        /// The first recipient alone, then the others.
        apart: bool,
        other_account: bool,
        until: Until,
        give_up: bool,
    },
    Report {
        message: usize,
        recipient: usize,
        kind: EventKind,
        again: bool,
    },
    Cancel {
        message: usize,
    },
    Resolve {
        message: usize,
        resend: bool,
    },
    Replay {
        message: usize,
    },
    Crash,
    Read {
        limit: u32,
    },
}

const KINDS: [EventKind; 7] = [
    EventKind::Sent,
    EventKind::Delivered,
    EventKind::Bounced(BounceClass::Permanent),
    EventKind::Bounced(BounceClass::Transient),
    EventKind::Complained,
    EventKind::Unsubscribed,
    EventKind::Opened,
];

fn step() -> impl Strategy<Value = Step> {
    let until = prop::sample::select(vec![
        Until::Prepared,
        Until::Committing,
        Until::Settled,
        Until::Released,
        Until::Released,
        Until::Released,
    ]);
    let outcomes = prop::array::uniform4(prop::sample::select(Outcome::ALL));
    let message = 0..12_usize;
    prop_oneof![
        5 => (1..4_usize, any::<bool>(), any::<bool>()).prop_map(|(recipients, listed, later)| {
            Step::Submit { recipients, listed, later }
        }),
        9 => (outcomes, any::<bool>(), any::<bool>(), until, any::<bool>()).prop_map(
            |(outcomes, apart, other_account, until, give_up)| {
                Step::Work { outcomes, apart, other_account, until, give_up }
            }
        ),
        9 => (message.clone(), 0..4_usize, prop::sample::select(&KINDS[..]), any::<bool>()).prop_map(
            |(message, recipient, kind, again)| Step::Report { message, recipient, kind, again }
        ),
        1 => message.clone().prop_map(|message| Step::Cancel { message }),
        2 => (message.clone(), any::<bool>())
            .prop_map(|(message, resend)| Step::Resolve { message, resend }),
        2 => message.prop_map(|message| Step::Replay { message }),
        2 => Just(Step::Crash),
        2 => (1..12_u32).prop_map(|limit| Step::Read { limit }),
    ]
}

/// Reaches every trigger and every state but `expired`, which the random sequences do only with luck.
fn every_trigger_and_state() -> Vec<Step> {
    let work = |first: [Outcome; 3], apart: bool, give_up: bool| Step::Work {
        outcomes: [first[0], first[1], first[2], Outcome::Accepted],
        apart,
        other_account: true,
        until: Until::Released,
        give_up,
    };
    let report = |kind: EventKind| Step::Report {
        message: 0,
        recipient: 0,
        kind,
        again: false,
    };
    let submit = |recipients: usize, listed: bool| Step::Submit {
        recipients,
        listed,
        later: false,
    };
    let mixed = [
        Outcome::Accepted,
        Outcome::Throttled,
        Outcome::PermanentRejection,
    ];
    vec![
        submit(3, true),
        work(mixed, false, false),
        report(EventKind::Delivered),
        report(EventKind::Bounced(BounceClass::Permanent)),
        report(EventKind::Complained),
        work([Outcome::Throttled; 3], false, true),
        submit(2, false),
        // Each recipient alone, the second one through the other account.
        work([Outcome::Throttled; 3], true, false),
        // Both through the first account, which is a fallback for the second recipient.
        work([Outcome::Unknown; 3], false, false),
        Step::Resolve {
            message: 0,
            resend: true,
        },
        Step::Cancel { message: 0 },
        Step::Replay { message: 1 },
    ]
}

/// What stays from one sequence to the next.
#[derive(Clone)]
struct World {
    site: Site,
    other: AccountId,
    clock: i64,
    batch: i64,
    /// What the consumer has read.
    taken: Vec<Value>,
}

fn address(text: String) -> EmailAddress {
    text.parse().unwrap()
}

impl World {
    async fn submit(&mut self, recipients: usize, listed: bool, later: bool) {
        // Everybody has another address, so that a bounce does not stop the messages after it.
        let mut to: Vec<EmailAddress> = (0..recipients)
            .map(|i| address(format!("p{}-{i}@recipient.example", self.clock)))
            .collect();
        if listed {
            to.push(address("listed@recipient.example".to_owned()));
        }
        let now = at(self.clock);
        let parts = SubmissionParts {
            recipients: to.try_into().unwrap(),
            received_at: now,
            send_at: later.then(|| at(self.clock + 1)),
            ..self.site.parts(1)
        };
        let accepted = self.site.accept(request(parts)).await;
        assert!(matches!(accepted, Accepted::Created { .. }));
    }

    async fn work(
        &mut self,
        outcomes: [Outcome; 4],
        (apart, other_account, give_up): (bool, bool, bool),
        until: Until,
    ) {
        let site = &self.site;
        let mut jobs = site.claim(at(self.clock), 1).await;
        let Some(job) = jobs.pop() else { return };
        let mut waiting = pending(&job);
        waiting.retain(|id| job.recipients.iter().any(|r| r.id == *id && !r.suppressed));
        let mut batches = vec![waiting.clone()];
        if apart && waiting.len() > 1 {
            batches = vec![waiting[..1].to_vec(), waiting[1..].to_vec()];
        }
        batches.retain(|batch| !batch.is_empty());
        for (tries, recipients) in batches.into_iter().enumerate() {
            self.clock += 1;
            let account = if other_account && tries > 0 {
                self.other
            } else {
                site.account
            };
            let prepared = site
                .prepare(job.lease, account, &recipients, at(self.clock))
                .await;
            let (attempt, reserved) = match prepared {
                Ok((attempt, Prepared::Ready { reserved })) => (attempt, reserved),
                // An event has moved a recipient on.
                Err(LeaseError::Lost) => return,
                other => panic!("{other:?}"),
            };
            if until == Until::Prepared {
                return;
            }
            let marked = site
                .store
                .mark_committing(job.lease, attempt, at(self.clock));
            marked.await.unwrap();
            if until == Until::Committing {
                return;
            }
            let started = Started {
                lease: job.lease,
                attempt,
                recipients,
                reserved,
            };
            let mut outcomes = outcomes[..started.recipients.len()].to_vec();
            for outcome in &mut outcomes {
                if *outcome == Outcome::PreSubmissionFailure {
                    *outcome = Outcome::Throttled;
                }
            }
            self.clock += 1;
            let settlement = started.settlement(&outcomes, at(self.clock));
            for _ in 0..2 {
                site.store.settle_attempt(settlement.clone()).await.unwrap();
            }
        }
        if until == Until::Settled {
            return;
        }
        let states = site.recipient_states(job.message_id).await;
        let has_unknown = states.contains(&State::Unknown);
        let waits = states.iter().any(|state| state.is_pending());
        let mut release = ReleaseJob {
            lease: job.lease,
            state: JobState::Done,
            reason: None,
            run_at: NEVER,
            failed_attempts: 1,
            recipients: Vec::new(),
            now: at(self.clock),
        };
        if has_unknown {
            release.state = JobState::Held;
        } else if waits && give_up {
            release.state = JobState::Dead;
            release.reason = Some("max_attempts");
            let ids = job.recipients.iter().map(|r| r.id).zip(states);
            let left = ids.filter(|(_, state)| state.is_pending());
            release.recipients = left
                .map(|(id, _)| (id, State::Dead, "max_attempts"))
                .collect();
        } else if waits {
            release.state = JobState::Deferred;
            release.run_at = at(self.clock + 1);
        }
        site.store.release(release).await.unwrap();
    }

    /// Of the messages of this sequence, the newest first.
    async fn message(&self, back: usize) -> Option<MessageId> {
        let sql = "SELECT id FROM messages ORDER BY created_at DESC, id DESC LIMIT 12";
        let rows = self.site.rows(sql, &[]).await;
        rows.get(back).map(|row| row.parse("id").unwrap())
    }

    async fn report(&self, message: usize, recipient: usize, kind: EventKind, again: bool) {
        let site = &self.site;
        let Some(message) = self.message(message).await else {
            return;
        };
        // The attempt may still be open: then the event is early.
        let sql = "SELECT id, account_id FROM attempts WHERE message_id = ? ORDER BY ordinal DESC LIMIT 1";
        let rows = site.rows(sql, &args![message]).await;
        let Some(row) = rows.first() else { return };
        let attempt: AttemptId = row.parse("id").unwrap();
        let sql = "SELECT r.id, r.address_enc, r.message_id FROM attempt_recipients x
                   JOIN recipients r ON r.id = x.recipient_id WHERE x.attempt_id = ? ORDER BY r.position";
        let rows = site.rows(sql, &args![attempt]).await;
        let to: RecipientId = rows[recipient % rows.len()].parse("id").unwrap();
        let event = WebhookEvent {
            id: format!("{to}-{}", kind.as_str()),
            upstream_id: Some(upstream(attempt)),
            recipient: Some(site.address(to).await),
            kind,
            at: at(self.clock - 1),
        };
        let account = row.parse("account_id").unwrap();
        for _ in 0..=u8::from(again) {
            let events = std::slice::from_ref(&event);
            site.store
                .record_events(account, events, at(self.clock))
                .await
                .unwrap();
        }
    }

    async fn read(&mut self, limit: u32) {
        let events = self.site.store.read(limit).await.unwrap();
        let ids: Vec<_> = events.iter().map(|event| event.id).collect();
        let bodies = events
            .iter()
            .map(|event| serde_json::from_str(&event.body).unwrap());
        self.taken.extend(bodies.collect::<Vec<Value>>());
        self.batch += 1;
        let by = self.site.store.active().await.unwrap().unwrap();
        let confirmed = self.site.store.confirm(by, self.batch, &ids).await;
        assert_eq!(confirmed.unwrap(), Confirmation::Done);
    }

    async fn play(&mut self, steps: &[Step]) {
        for step in steps {
            self.clock += 1;
            let now = at(self.clock);
            match *step {
                Step::Submit {
                    recipients,
                    listed,
                    later,
                } => self.submit(recipients, listed, later).await,
                Step::Work {
                    outcomes,
                    apart,
                    other_account,
                    until,
                    give_up,
                } => {
                    let options = (apart, other_account, give_up);
                    self.work(outcomes, options, until).await;
                }
                Step::Report {
                    message,
                    recipient,
                    kind,
                    again,
                } => self.report(message, recipient, kind, again).await,
                Step::Cancel { message } => {
                    if let Some(id) = self.message(message).await {
                        let (order, audit) = (OperatorOrder::Cancel, entry("test.cancel"));
                        // Refused when it has ended.
                        let _ = self
                            .site
                            .store
                            .order(Scope::Instance, id, order, now, audit)
                            .await;
                    }
                }
                Step::Resolve { message, resend } => {
                    if let Some(id) = self.message(message).await {
                        resolve(&self.site, id, resend, now).await;
                    }
                }
                Step::Replay { message } => {
                    if let Some(id) = self.message(message).await {
                        replay(&self.site, id, now).await;
                    }
                }
                Step::Crash => {
                    self.clock += 1000;
                    let now = at(self.clock);
                    self.site.store.recover_expired(now, 100).await.unwrap();
                }
                Step::Read { limit } => self.read(limit).await,
            }
        }
        let mut all = self.taken.clone();
        all.extend(emitted(&self.site).await);
        assert_counted(&self.site, &all).await;
    }
}

/// Does nothing when the job is not held.
async fn resolve(site: &Site, message: MessageId, resend: bool, now: Timestamp) -> bool {
    let request = ResolveUnknown {
        scope: Scope::Instance,
        message,
        resolution: if resend {
            UnknownResolution::Resend(DuplicateRiskAcknowledged::confirmed_by_operator())
        } else {
            UnknownResolution::Accepted
        },
        now,
    };
    site.store
        .resolve(request, entry("test.resolve"))
        .await
        .is_ok()
}

async fn replay(site: &Site, message: MessageId, now: Timestamp) -> Replayed {
    let terms = ReplayTerms {
        now,
        send_at: None,
        expires_at: Some(now.plus(Duration::from_secs(3600))),
    };
    let order = ReplayOrder {
        ids: ReplayIds {
            submission: new_id!(SubmissionId),
            message: new_id!(MessageId),
            job: new_id!(JobId),
            recipients: (0..5).map(|_| new_id!(RecipientId)).collect(),
        },
        request: new_id!(RequestId),
    };
    let audit = entry("test.replay");
    let replayed = site.store.replay(INSTANCE, message, terms, order, audit);
    replayed.await.unwrap()
}

pub async fn events_equal_a_count_over_the_tables(backend: &Backend) {
    let site = site(backend).await;
    activate(&site.store).await;
    let listed = address("listed@recipient.example".to_owned());
    site.suppress(&listed).await;
    let other = add_account(&site.store, Some(site.tenant.workspace), None).await;
    let mut world = World {
        site,
        other,
        clock: 1,
        batch: 0,
        taken: Vec::new(),
    };
    world.play(&every_trigger_and_state()).await;
    let world = Arc::new(Mutex::new(world));
    let config = ProptestConfig {
        cases: if backend.is_sqlite() { 48 } else { 24 },
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let runtime = tokio::runtime::Handle::current();
    let mut runner = TestRunner::new(config);
    let result = runner.run(&prop::collection::vec(step(), 5..40), |steps| {
        let mut playing = world.lock().unwrap().clone();
        let played = tokio::task::block_in_place(|| {
            // A task, so that a failed assertion becomes an error that proptest can shrink.
            let task = async move {
                playing.play(&steps).await;
                playing
            };
            runtime.block_on(async { tokio::spawn(task).await })
        });
        match played {
            Ok(after) => {
                *world.lock().unwrap() = after;
                Ok(())
            }
            Err(error) => Err(TestCaseError::fail(error.to_string())),
        }
    });
    result.unwrap();

    // Otherwise the test proves less than it says.
    let world = world.lock().unwrap().clone();
    let mut all = world.taken.clone();
    all.extend(emitted(&world.site).await);
    let count = |kind: &str, field: &str, value: Value| {
        let hit = |event: &&Value| event["kind"] == kind && event[field] == value;
        all.iter().filter(hit).count()
    };
    assert!(count("message_accepted", "replay", json!(true)) > 0);
    for trigger in ["first", "batch", "retry", "fallback"] {
        assert!(
            count("attempt_finished", "trigger", json!(trigger)) > 0,
            "{trigger}"
        );
    }
    for state in State::ALL {
        let is_made = !matches!(state, State::Expired);
        let seen = count("recipients_changed", "state", json!(state)) > 0;
        assert_eq!(seen, is_made, "{state}");
    }
}

pub async fn metric_events_say_what_happened(backend: &Backend) {
    let site = site(backend).await;
    let listed = address("listed@recipient.example".to_owned());
    site.suppress(&listed).await;
    let other = add_account(&site.store, Some(site.tenant.workspace), None).await;
    let place = json!({
        "workspace": site.tenant.workspace, "project": site.tenant.project,
        "environment": "production", "class": "transactional", "ingress": "smtp",
    });
    let expect = |kind: &str, more: Value| {
        let mut event = place.clone();
        event["kind"] = json!(kind);
        let fields = more.as_object().unwrap().clone();
        event.as_object_mut().unwrap().extend(fields);
        event
    };
    let through = |account: AccountId, mut more: Value| {
        more["account"] = json!(account);
        more["provider"] = json!("smtp");
        more["reports_delivery"] = json!(true);
        more
    };
    // Every event since the last look, in any order.
    let seen = Mutex::new(0);
    let assert_new = async |mut expected: Vec<Value>| {
        let all = emitted(&site).await;
        let before = std::mem::replace(&mut *seen.lock().unwrap(), all.len());
        let mut new = all[before..].to_vec();
        new.sort_by_key(Value::to_string);
        expected.sort_by_key(Value::to_string);
        assert_eq!(new, expected);
    };
    let changed = |state: &str, recipients: u32, moment: Timestamp| {
        let more = json!({ "state": state, "recipients": recipients, "at": moment, "ready_at": at(10),
                           "occurred_at": null });
        expect("recipients_changed", more)
    };

    // Three recipients and one that is suppressed, to be sent 10 seconds later.
    let mut to: Vec<_> = site.parts(3).recipients.as_slice().to_vec();
    to.push(listed);
    let parts = SubmissionParts {
        recipients: to.try_into().unwrap(),
        send_at: Some(at(10)),
        ..site.parts(1)
    };
    site.accept(request(parts)).await;
    let accepted = json!({ "recipients": 4, "replay": false, "at": at(0) });
    assert_new(vec![
        expect("message_accepted", accepted),
        changed("suppressed", 1, at(0)),
    ])
    .await;

    let settle = async |job: &mailculvert_app::ports::ClaimedJob,
                        account,
                        recipients: &[RecipientId],
                        outcomes: &[Outcome],
                        now: i64| {
        let prepared = site.prepare(job.lease, account, recipients, at(now)).await;
        let Ok((attempt, Prepared::Ready { reserved })) = prepared else {
            panic!("{prepared:?}");
        };
        let marked = site.store.mark_committing(job.lease, attempt, at(now));
        marked.await.unwrap();
        let started = Started {
            lease: job.lease,
            attempt,
            recipients: recipients.to_vec(),
            reserved,
        };
        let settlement = started.settlement(outcomes, at(now + 1));
        site.store.settle_attempt(settlement).await.unwrap();
        attempt
    };
    let finished = |outcome: &str,
                    trigger: &str,
                    (recipients, accepted): (u32, u32),
                    due_at: Option<i64>,
                    now: i64| {
        json!({ "outcome": outcome, "trigger": trigger, "recipients": recipients, "accepted": accepted,
                "due_at": due_at.map(at), "ready_at": at(10), "started_at": at(now),
                "finished_at": at(now + 1) })
    };
    let job = site.claim(at(12), 1).await.remove(0);
    let ids = pending(&job);
    let (accept, later) = (Outcome::Accepted, Outcome::Throttled);
    let first = settle(&job, site.account, &ids[..2], &[accept, later], 13).await;
    let one = finished("partial", "first", (2, 1), Some(10), 13);
    assert_new(vec![
        changed("sending", 2, at(13)),
        expect("attempt_finished", through(site.account, one)),
        expect(
            "recipients_changed",
            through(
                site.account,
                json!({ "state": "provider_accepted", "recipients": 1, "at": at(14), "ready_at": at(10),
                        "occurred_at": null }),
            ),
        ),
        changed("deferred", 1, at(14)),
    ])
    .await;

    settle(&job, other, &ids[2..], &[later], 15).await;
    // The attempt just before was through another account, but not for this recipient.
    settle(&job, site.account, &ids[1..2], &[later], 15).await;
    let retry = finished("throttled", "retry", (1, 0), None, 15);
    settle(&job, site.account, &ids[1..], &[later, later], 17).await;
    let batch = finished("throttled", "batch", (1, 0), None, 15);
    let again = finished("throttled", "retry", (2, 0), None, 17);
    assert_new(vec![
        changed("sending", 1, at(15)),
        expect("attempt_finished", through(other, batch)),
        changed("deferred", 1, at(16)),
        changed("sending", 1, at(15)),
        expect("attempt_finished", through(site.account, retry)),
        changed("deferred", 1, at(16)),
        changed("sending", 2, at(17)),
        expect("attempt_finished", through(site.account, again)),
        changed("deferred", 2, at(18)),
    ])
    .await;
    let release = ReleaseJob {
        lease: job.lease,
        state: JobState::Deferred,
        reason: None,
        run_at: at(60),
        failed_attempts: 3,
        recipients: Vec::new(),
        now: at(18),
    };
    site.store.release(release).await.unwrap();
    assert_new(Vec::new()).await;

    let job = site.claim(at(61), 1).await.remove(0);
    settle(&job, other, &ids[1..], &[later, later], 62).await;
    let fallback = finished("throttled", "fallback", (2, 0), Some(60), 62);
    assert_new(vec![
        changed("sending", 2, at(62)),
        expect("attempt_finished", through(other, fallback)),
        changed("deferred", 2, at(63)),
    ])
    .await;
    let release = ReleaseJob {
        lease: job.lease,
        state: JobState::Expired,
        reason: Some("expired"),
        run_at: NEVER,
        failed_attempts: 4,
        recipients: ids[1..]
            .iter()
            .map(|id| (*id, State::Expired, "expired"))
            .collect(),
        now: at(64),
    };
    site.store.release(release).await.unwrap();
    assert_new(vec![changed("expired", 2, at(64))]).await;

    // Counted when the provider took it, with the time at which it says it delivered it.
    let event = WebhookEvent {
        id: "one".to_owned(),
        upstream_id: Some(upstream(first)),
        recipient: Some("person0@recipient.example".parse().unwrap()),
        kind: EventKind::Delivered,
        at: at(20),
    };
    let report = async |now| {
        let events = std::slice::from_ref(&event);
        site.store
            .record_events(site.account, events, now)
            .await
            .unwrap();
    };
    report(at(100)).await;
    let delivered = json!({ "state": "delivered", "recipients": 1, "at": at(14), "ready_at": at(10),
                            "occurred_at": at(20) });
    assert_new(vec![expect(
        "recipients_changed",
        through(site.account, delivered),
    )])
    .await;
    report(at(200)).await;
    assert_new(Vec::new()).await;

    let message = job.message_id;
    let replayed = replay(&site, message, at(300)).await;
    assert_eq!(replayed, Replayed::Created);
    // Only the two that expired. The suppressed one is left out by the rules for replays, or is suppressed again.
    let rows = "SELECT COUNT(*) AS n FROM recipients r JOIN messages m ON m.id = r.message_id
                WHERE m.parent_message_id IS NOT NULL";
    let recipients = site.rows(rows, &[]).await[0].int("n").unwrap();
    let accepted = json!({ "recipients": recipients, "replay": true, "at": at(300) });
    let mut expected = vec![expect("message_accepted", accepted)];
    if recipients > 2 {
        let mut suppressed = changed("suppressed", 1, at(300));
        suppressed["ready_at"] = json!(at(300));
        expected.push(suppressed);
    }
    assert_new(expected).await;
}

pub async fn an_operator_decision_counts_for_the_attempt_behind_it(backend: &Backend) {
    let site = site(backend).await;
    let message = site.submit(2).await;
    let job = site.claim(at(1), 1).await.remove(0);
    let started = site.start(&job, at(2)).await;
    let marked = site
        .store
        .mark_committing(job.lease, started.attempt, at(3));
    marked.await.unwrap();
    // The worker disappears.
    assert_eq!(site.store.recover_expired(at(100), 1).await.unwrap(), 1);
    // The provider knows the request again by its key, and the worker disappears once more.
    site.run("UPDATE jobs SET run_at = 0", &[]).await;
    let job = site.claim(at(200), 1).await.remove(0);
    let repeated = site.prepare(job.lease, site.account, &started.recipients, at(201));
    let (attempt, _) = repeated.await.unwrap();
    let marked = site.store.mark_committing(job.lease, attempt, at(202));
    marked.await.unwrap();
    assert_eq!(site.store.recover_expired(at(300), 1).await.unwrap(), 1);
    assert!(resolve(&site, message, false, at(500)).await);
    let all = emitted(&site).await;
    let last = all.last().unwrap();
    assert_eq!(last["state"], "provider_accepted");
    assert_eq!(last["recipients"], 2);
    assert_eq!(last["account"], json!(site.account));
    assert_eq!(last["at"], json!(at(300)), "when the last attempt ended");
    let sql = "SELECT id FROM recipients WHERE accepted_attempt_id = ?";
    assert_eq!(site.rows(sql, &args![attempt]).await.len(), 2);
}

pub async fn a_repeated_submission_emits_nothing(backend: &Backend) {
    let site = site(backend).await;
    let submit = async || {
        let parts = SubmissionParts {
            idempotency_key: Some("key".parse().unwrap()),
            ..site.parts(1)
        };
        site.accept(request(parts)).await
    };
    assert!(matches!(submit().await, Accepted::Created { .. }));
    let before = site.dump().await;
    assert!(matches!(submit().await, Accepted::Existing { .. }));
    assert_eq!(site.dump().await, before);
    let listed = address("person0@recipient.example".to_owned());
    site.suppress(&listed).await;
    let all = site.accept(request(site.parts(1))).await;
    assert!(matches!(all, Accepted::Suppressed));
    assert_eq!(emitted(&site).await.len(), 1);
}
