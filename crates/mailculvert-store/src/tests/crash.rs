//! Stops a process between any two steps and looks at what is left (architecture section 5).
//!
//! The child process runs one delivery on a SQLite file. At the chosen step it reports that it got there
//! and waits; the parent then kills it with SIGKILL.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use mailculvert_app::{
    admin::AdminStore as _,
    events::{EventKind, ProviderEventStore as _, WebhookEvent},
    metrics::{BacklogLimit, Outbox as _},
    ports::{Accepted, DispatchStore as _, ReleaseJob},
};
use mailculvert_crypto::{Keyring, NoEncryptedData, RequiredVersions};
use mailculvert_domain::{
    quota::{LimitOwner, Period, Unit},
    state::{AccountState, JobState, RecipientOutcome as Outcome, RecipientState as State},
};
use serde::{Deserialize, Serialize};

use super::{
    events::{HARD, event, sent},
    metrics::{assert_counted, emitted},
    support::{
        Directory, NOW, Site, add_limit, add_site, at, entry, new_account, new_credential, open,
        pending, request, state_change,
    },
};
use crate::{
    AuditCheck, Db, MigrateError, Store,
    migrate::{MIGRATIONS, Migration, migrate},
};

const STOP_AT: &str = "MAILCULVERT_TEST_STOP_AT";
const SITE: &str = "MAILCULVERT_TEST_SITE";
const SCENARIO: &str = "MAILCULVERT_TEST_SCENARIO";

/// Set only in the child process, once its scenario starts.
static STEPS_LEFT: AtomicU32 = AtomicU32::new(0);

/// Called before every write, before every commit and after every commit.
pub(crate) async fn boundary() {
    let left = STEPS_LEFT.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
    if left == Ok(1) {
        say("stopped");
        std::future::pending::<()>().await;
    }
}

/// In a child process: stops for good at the given step from now on.
pub(crate) fn stop_after(steps: u32) {
    STEPS_LEFT.store(steps, Ordering::SeqCst);
}

pub(crate) fn say(word: &str) {
    println!("\n@{word}");
    std::io::stdout().flush().unwrap();
}

#[derive(Serialize, Deserialize)]
struct SiteIds {
    tenant: mailculvert_domain::submission::TenantScope,
    credential: mailculvert_domain::id::CredentialId,
    account: mailculvert_domain::id::AccountId,
    policy: mailculvert_domain::id::PolicyId,
    pool: mailculvert_domain::id::PoolId,
}

/// Opens the keys next to the database, as at every start.
async fn open_with_keys(path: &Path) -> Store {
    let db = Db::sqlite(path).await.unwrap();
    let usage = db.key_usage().await.unwrap();
    let required = RequiredVersions {
        data: &usage.data,
        audit: &usage.audit,
    };
    let keys = Keyring::open(&path.with_file_name("keys"), required).unwrap();
    open(db, &Arc::new(keys)).await
}

async fn site_at(path: &Path, ids: &SiteIds) -> Site {
    Site {
        store: open_with_keys(path).await,
        tenant: ids.tenant,
        credential: ids.credential,
        account: ids.account,
        policy: ids.policy,
        pool: ids.pool,
    }
}

/// Claims and delivers once. The first recipient is accepted; the second one fails if `first_try`.
async fn deliver(site: &Site, now: i64, first_try: bool, report: impl Fn(&str)) {
    let jobs = site.claim(at(now), 1).await;
    let Some(job) = jobs.first() else { return };
    let started = site.start(job, at(now + 1)).await;
    site.store
        .mark_committing(job.lease, started.attempt, at(now + 2))
        .await
        .unwrap();
    // The provider may have the message from here on.
    report("sent");
    let failed = first_try && started.recipients.len() == 2;
    let outcomes = if failed {
        vec![Outcome::Accepted, Outcome::TransientRejection]
    } else {
        vec![Outcome::Accepted; started.recipients.len()]
    };
    site.store
        .settle_attempt(started.settlement(&outcomes, at(now + 3)))
        .await
        .unwrap();
    report("settled");
    let release = ReleaseJob {
        lease: job.lease,
        state: if failed {
            JobState::Deferred
        } else {
            JobState::Done
        },
        reason: None,
        run_at: at(now + 10),
        failed_attempts: u32::from(failed),
        recipients: Vec::new(),
        now: at(now + 4),
    };
    site.store.release(release).await.unwrap();
    report("released");
}

#[tokio::test]
#[ignore = "the child process of `killed_between_any_two_steps`"]
async fn child() {
    let Ok(stop_at) = std::env::var(STOP_AT) else {
        return;
    };
    let (path, ids) = {
        let value = std::env::var(SITE).unwrap();
        let (path, ids) = value.split_once('\n').unwrap();
        (path.to_owned(), serde_json::from_str(ids).unwrap())
    };
    let site = site_at(Path::new(&path), &ids).await;
    STEPS_LEFT.store(stop_at.parse().unwrap(), Ordering::SeqCst);
    let scenario = std::env::var(SCENARIO).unwrap();
    if scenario == "administer" {
        administer(&site).await;
    } else if scenario == "report" {
        report(&site).await;
    } else {
        let request = request(site.parts(2));
        assert!(matches!(
            site.accept(request).await,
            Accepted::Created { .. }
        ));
        say("accepted");
        deliver(&site, 0, true, say).await;
    }
    say("end");
}

/// Runs the child until it stops, kills it, and returns what it reported.
fn run_and_kill(scenario: &str, path: &Path, ids: &str, stop_at: u32) -> Vec<String> {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "tests::crash::child", "--ignored", "--nocapture"])
        .env(STOP_AT, stop_at.to_string())
        .env(SCENARIO, scenario)
        .env(SITE, format!("{}\n{ids}", path.display()));
    until_stopped(child)
}

/// The same for another ignored test, with one variable.
pub(crate) fn run_child(test: &str, variable: &str, value: &str) -> Vec<String> {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", test, "--ignored", "--nocapture"])
        .env(variable, value);
    until_stopped(child)
}

fn until_stopped(mut child: Command) -> Vec<String> {
    let mut child = child.stdout(Stdio::piped()).spawn().unwrap();
    let mut reports = Vec::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        if let Some(word) = line.unwrap().strip_prefix('@') {
            reports.push(word.to_owned());
            if matches!(word, "stopped" | "end") {
                break;
            }
        }
    }
    // SIGKILL on Unix.
    child.kill().unwrap();
    child.wait().unwrap();
    reports
}

/// A database with one site and its keys, in `directory`.
async fn template(directory: &Directory) -> (PathBuf, String) {
    let template = directory.path().join("template");
    let db = Db::sqlite(&template).await.unwrap();
    db.migrate(NOW).await.unwrap();
    let rows = db.key_usage().await.unwrap().rows;
    let keys = directory.path().join("keys");
    let keys = Keyring::create(&keys, NoEncryptedData::attest(rows).unwrap()).unwrap();
    let site = add_site(&open(db.clone(), &Arc::new(keys)).await).await;
    let owner = LimitOwner::Account(site.account);
    add_limit(&site.store, owner, Unit::Recipients, 100, Period::Hour).await;
    let ids = serde_json::to_string(&SiteIds {
        tenant: site.tenant,
        credential: site.credential,
        account: site.account,
        policy: site.policy,
        pool: site.pool,
    })
    .unwrap();
    db.close().await;
    (template, ids)
}

/// Every audited change either happened with its entry, or not at all.
async fn administer(site: &Site) {
    let account = new_account(Some(site.tenant.workspace));
    let id = account.id;
    let store = &site.store;
    let created = store.create_account(account, entry("test.account"));
    created.await.unwrap();
    let credential = store.create_credential(new_credential(site.tenant), entry("test.credential"));
    credential.await.unwrap();
    let change = state_change(id, 1, AccountState::Tested);
    let changed = store.change_account_state(change, entry("test.state"));
    changed.await.unwrap();
}

/// Three events, of which two come before the result of the attempt.
fn reported(attempt: mailculvert_domain::id::AttemptId) -> [WebhookEvent; 3] {
    [
        event("early-1", attempt, 0, EventKind::Delivered, at(2)),
        event("early-2", attempt, 1, HARD, at(2)),
        event("late", attempt, 2, EventKind::Complained, at(5)),
    ]
}

/// The provider reports before and after the result, and then the outbox is full.
async fn report(site: &Site) {
    let (job, started) = sent(site, 3).await;
    say("sent");
    let events = reported(started.attempt);
    let store = &site.store;
    store
        .record_events(site.account, &events[..2], at(2))
        .await
        .unwrap();
    say("early");
    let settlement = started.settlement(&[Outcome::Accepted; 3], at(3));
    store.settle_attempt(settlement).await.unwrap();
    say("settled");
    store
        .record_events(site.account, &events[2..], at(5))
        .await
        .unwrap();
    say("late");
    let release = ReleaseJob {
        lease: job.lease,
        state: JobState::Done,
        reason: None,
        run_at: at(5),
        failed_attempts: 0,
        recipients: Vec::new(),
        now: at(5),
    };
    store.release(release).await.unwrap();
    say("complete");
    let limit = BacklogLimit {
        max_events: 2,
        ..BacklogLimit::default()
    };
    store.trim(limit, at(6)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_while_a_provider_reports() {
    let directory = Directory::new();
    let (template, ids) = template(&directory).await;
    let mut trimmed = std::collections::BTreeSet::new();
    let mut totals = std::collections::BTreeSet::new();
    for stop_at in 1.. {
        let path = directory.path().join(format!("stop_{stop_at}"));
        std::fs::copy(&template, &path).unwrap();
        let reports = run_and_kill("report", &path, &ids, stop_at);
        let heard = |word: &str| reports.iter().any(|report| report == word);
        let site = site_at(&path, &serde_json::from_str(&ids).unwrap()).await;
        if heard("complete") {
            // Dropped events are counted, or still there.
            let gaps = "SELECT body FROM outbox WHERE topic = 'metrics.gap'";
            let gaps = site.rows(gaps, &[]).await;
            let lost = gaps.iter().map(|row| {
                let gap: serde_json::Value = row.json("body").unwrap();
                gap["events"].as_u64().unwrap()
            });
            totals.insert(lost.sum::<u64>() + site.store.backlog().await.unwrap().events);
            trimmed.insert(!gaps.is_empty());
        } else if heard("sent") {
            assert_counted(&site, &emitted(&site).await).await;
            site.store.recover_expired(at(1000), 10).await.unwrap();
            // Nobody told the provider that its calls succeeded, so it makes them again.
            let row = &site.rows("SELECT id, message_id FROM attempts", &[]).await[0];
            let attempt = row.parse("id").unwrap();
            let events = reported(attempt);
            site.store
                .record_events(site.account, &events, at(1001))
                .await
                .unwrap();
            let states = site
                .recipient_states(row.parse("message_id").unwrap())
                .await;
            let suppressed = site.count("suppressions").await;
            // Without the result of the attempt nobody knows what the provider calls the message.
            let settled = site.count("attempts WHERE upstream_id IS NOT NULL").await == 1;
            if settled {
                let expected = [State::Delivered, State::Bounced, State::Complained];
                assert_eq!(states, expected, "stop {stop_at}");
                assert_eq!(suppressed, 2, "stop {stop_at}");
            } else {
                assert!(!heard("settled"));
                assert_eq!(states, [State::Unknown; 3], "stop {stop_at}");
                assert_eq!(suppressed, 0, "stop {stop_at}");
            }
            assert_eq!(site.count("recipient_events").await, 3, "stop {stop_at}");
            assert_counted(&site, &emitted(&site).await).await;
        }
        site.store.db.close().await;
        if reports.last().unwrap() == "end" {
            break;
        }
    }
    assert_eq!(trimmed.len(), 2, "never stopped around the trimming");
    assert_eq!(totals.len(), 1, "{totals:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_while_administering() {
    let directory = Directory::new();
    let (template, ids) = template(&directory).await;
    let mut seen = std::collections::BTreeSet::new();
    for stop_at in 1.. {
        let path = directory.path().join(format!("stop_{stop_at}"));
        std::fs::copy(&template, &path).unwrap();
        let reports = run_and_kill("administer", &path, &ids, stop_at);
        let site = site_at(&path, &serde_json::from_str(&ids).unwrap()).await;
        let count = async |table: &str| site.count(table).await;
        let audited = count("audit_entries WHERE action LIKE 'test.%'").await;
        let changes = [
            count("accounts").await - 1,
            count("credentials").await - 1,
            count("accounts WHERE state = 'tested'").await,
        ];
        assert_eq!(changes.iter().sum::<i64>(), audited, "stop {stop_at}");
        let check = site.store.verify_audit().await.unwrap();
        assert!(matches!(check, AuditCheck::Intact { .. }), "stop {stop_at}");
        seen.insert(audited);
        site.store.db.close().await;
        if reports.last().unwrap() == "end" {
            break;
        }
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), [0, 1, 2, 3]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_between_any_two_steps() {
    let directory = Directory::new();
    let (template, ids) = template(&directory).await;
    let mut phases = std::collections::BTreeMap::<String, u32>::new();
    for stop_at in 1.. {
        let path = directory.path().join(format!("stop_{stop_at}"));
        std::fs::copy(&template, &path).unwrap();
        let reports = run_and_kill("deliver", &path, &ids, stop_at);
        let site = site_at(&path, &serde_json::from_str(&ids).unwrap()).await;
        let last = check(&site, &reports, stop_at).await;
        *phases.entry(last).or_default() += 1;
        site.store.db.close().await;
        if reports.last().unwrap() == "end" {
            break;
        }
    }
    println!("stops by outcome: {phases:?}");
    for phase in ["nothing stored", "queued", "held", "settled", "released"] {
        assert!(phases.contains_key(phase), "never stopped at: {phase}");
    }
}

async fn check(site: &Site, reports: &[String], stop_at: u32) -> String {
    let reported = |word: &str| reports.iter().any(|report| report == word);
    let intact = site.rows("PRAGMA integrity_check", &[]).await;
    assert_eq!(intact[0].text("integrity_check").unwrap(), "ok");
    assert!(site.rows("PRAGMA foreign_key_check", &[]).await.is_empty());

    let messages = site.rows("SELECT id FROM messages", &[]).await;
    let Some(message) = messages.first() else {
        assert!(!reported("accepted"), "stop {stop_at}: lost a message");
        for table in [
            "submissions",
            "payloads",
            "jobs",
            "recipients",
            "message_events",
        ] {
            assert_eq!(
                site.count(table).await,
                0,
                "stop {stop_at}: half of {table}"
            );
        }
        return "nothing stored".to_owned();
    };
    let message = message.parse("id").unwrap();
    assert_counted(site, &emitted(site).await).await;
    let before = site.recipient_states(message).await;
    let phase = site.rows("SELECT phase FROM attempts", &[]).await;
    let phase = phase
        .first()
        .map(|row| row.text("phase").unwrap().to_owned());
    let leased = site.job(message).await.0 == "leased";

    let recovered = site.store.recover_expired(at(1000), 10).await.unwrap();
    assert_eq!(recovered, u32::from(leased), "stop {stop_at}");
    let states = site.recipient_states(message).await;
    let (job, _, _) = site.job(message).await;
    site.assert_quota_sums().await;
    let consumed = site
        .rows("SELECT consumed, reserved FROM quota_buckets", &[])
        .await;
    let consumed: i64 = consumed
        .iter()
        .map(|row| {
            assert_eq!(
                row.int("reserved").unwrap(),
                0,
                "stop {stop_at}: leaked quota"
            );
            row.int("consumed").unwrap()
        })
        .sum();

    let outcome = match phase.as_deref() {
        // Nothing can have been sent.
        None | Some("prepared") => {
            assert!(!reported("sent"));
            assert_eq!((job.as_str(), consumed), ("queued", 0), "stop {stop_at}");
            assert_eq!(states, [State::Queued; 2], "stop {stop_at}");
            "queued"
        }
        // The provider may have it, so nobody may send it again.
        Some("committing") => {
            assert_eq!((job.as_str(), consumed), ("held", 2), "stop {stop_at}");
            assert_eq!(states, [State::Unknown; 2], "stop {stop_at}");
            "held"
        }
        Some("finished") => {
            let expected = [State::ProviderAccepted, State::Deferred];
            assert_eq!(before, expected, "stop {stop_at}");
            assert_eq!(
                states, expected,
                "stop {stop_at}: recovery changed a result"
            );
            assert_eq!(consumed, 1, "stop {stop_at}");
            assert!(matches!(job.as_str(), "queued" | "deferred"));
            if leased { "settled" } else { "released" }
        }
        other => panic!("stop {stop_at}: phase {other:?}"),
    };

    // What is left can be delivered, exactly the pending recipients and nobody twice.
    let pending_now: Vec<_> = site.claim(at(1100), 5).await;
    if outcome == "held" {
        assert!(
            pending_now.is_empty(),
            "stop {stop_at}: sent an unknown again"
        );
        assert_counted(site, &emitted(site).await).await;
        return outcome.to_owned();
    }
    assert_eq!(pending_now.len(), 1, "stop {stop_at}: the job is lost");
    let expected = states.iter().filter(|state| state.is_pending()).count();
    assert_eq!(pending(&pending_now[0]).len(), expected);
    site.store.recover_expired(at(2000), 10).await.unwrap();
    deliver(site, 2100, false, |_| ()).await;
    assert_eq!(site.job(message).await.0, "done", "stop {stop_at}");
    let states = site.recipient_states(message).await;
    assert_eq!(states, [State::ProviderAccepted; 2], "stop {stop_at}");
    assert_counted(site, &emitted(site).await).await;
    outcome.to_owned()
}

/// A newer version, started by mistake while the gateway runs.
#[tokio::test]
#[ignore = "the child process of `a_newer_version_cannot_migrate_under_a_running_one`"]
async fn newer_version() {
    let Ok(path) = std::env::var(SITE) else {
        return;
    };
    let db = Db::sqlite(Path::new(&path)).await.unwrap();
    let mut migrations = MIGRATIONS.to_vec();
    migrations.push(Migration {
        version: 2,
        source: "CREATE TABLE newer (x BIGINT NOT NULL); DROP TABLE outbox;",
    });
    match migrate(&db, &migrations, at(1)).await {
        Ok(()) => say("migrated"),
        Err(MigrateError::InUse) => say("refused"),
        Err(error) => panic!("{error}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_version_cannot_migrate_under_a_running_one() {
    let directory = Directory::new();
    let path = directory.path().join("live");
    let db = Db::sqlite(&path).await.unwrap();
    db.migrate(NOW).await.unwrap();
    let newer = || {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::crash::newer_version",
                "--ignored",
                "--nocapture",
            ])
            .env(SITE, &path)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let word = text.lines().find_map(|line| line.strip_prefix('@'));
        word.map(str::to_owned)
    };
    let schema = async || {
        let db = Db::sqlite(&path).await.unwrap();
        let mut tx = db.read().await.unwrap();
        let sql = "SELECT name || COALESCE(sql, '') AS text FROM sqlite_master
                   UNION ALL SELECT 'version ' || version FROM schema_migrations ORDER BY 1";
        let rows = tx.rows(sql, &[]).await.unwrap();
        let texts = rows.iter().map(|row| row.text("text").unwrap().to_owned());
        texts.collect::<Vec<_>>()
    };
    let before = schema().await;
    assert_eq!(newer().as_deref(), Some("refused"));
    assert_eq!(schema().await, before);
    db.check_schema().await.unwrap();

    // Once the older one has ended, the newer one may, and the older one then refuses in its turn.
    db.close().await;
    drop(db);
    assert_eq!(newer().as_deref(), Some("migrated"));
    assert_ne!(schema().await, before);
    let db = Db::sqlite(&path).await.unwrap();
    for refused in [db.check_schema().await, db.migrate(at(2)).await] {
        let newer = matches!(refused, Err(MigrateError::NewerDatabase { found: 2, .. }));
        assert!(newer, "{refused:?}");
    }
}
