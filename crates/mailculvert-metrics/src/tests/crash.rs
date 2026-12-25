//! Kills the consumer or a move with SIGKILL between any two steps, and looks at the numbers afterwards.
//!
//! The child process works on the files or servers of its parent. At the chosen step it reports that it
//! got there and waits; the parent then kills it.

use std::{
    io::{BufRead as _, BufReader, Write as _},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use mailculvert_domain::{id::OutboxId, time::Timestamp};

use super::support::{
    Backend, Directory, FixedClock, SqlOutbox, World, activate_first, at, consumer, contents,
    drain, open, seconds,
};
use crate::{Outbox as _, consumer::Progress};

const STOP_AT: &str = "MAILCULVERT_TEST_STOP_AT";
const WORK: &str = "MAILCULVERT_TEST_WORK";
const ZONE: &str = "Asia/Jakarta";
const EVENTS: i64 = 60;
const BATCH: u32 = 20;

/// Set only in the child process, once its work starts.
static STEPS_LEFT: AtomicU32 = AtomicU32::new(0);

/// Called before and after everything that lasts.
pub(crate) async fn boundary() {
    let left = STEPS_LEFT.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
    if left == Ok(1) {
        say("stopped");
        std::future::pending::<()>().await;
    }
}

fn say(word: &str) {
    println!("\n@{word}");
    std::io::stdout().flush().unwrap();
}

fn now() -> Timestamp {
    at("2026-05-04T10:00:00Z")
}

fn events() -> Vec<(OutboxId, Timestamp, String)> {
    let world = World::new(3);
    let rows = (0..EVENTS).map(|i| {
        let moment = seconds(now(), i * 25 - 3600);
        world.row(&world.event(moment), moment)
    });
    rows.collect()
}

/// The files and servers of one try: the outbox with all events, one database, and another one if there is
/// a move.
struct Site {
    critical: PathBuf,
    from: String,
    to: Option<String>,
}

impl Site {
    async fn create(critical: PathBuf, from: String, to: Option<String>) -> Self {
        let site = Self { critical, from, to };
        let outbox = site.outbox().await;
        outbox.write(&events()).await;
        let store = open(&site.from, ZONE, 1, now()).await;
        activate_first(&*outbox, &store).await;
        store.close().await;
        site
    }

    /// Only one process can have it open.
    async fn outbox(&self) -> Arc<SqlOutbox> {
        SqlOutbox::open(&self.critical, now()).await
    }

    /// One batch, the move if there is one, and the rest.
    async fn work(&self) {
        let (outbox, clock) = (self.outbox().await, FixedClock::new(now()));
        let from = open(&self.from, ZONE, 1, now()).await;
        let to = match &self.to {
            Some(to) => Some(open(to, ZONE, 2, now()).await),
            None => None,
        };
        let stop_at = std::env::var(STOP_AT).map_or(0, |steps| steps.parse().unwrap());
        STEPS_LEFT.store(stop_at, Ordering::SeqCst);
        let mut first = consumer(&from, &outbox, &clock);
        first.batch = BATCH;
        let added = first.step().await.unwrap();
        assert_eq!(added, Progress::Added(BATCH as usize));
        if let Some(to) = to {
            from.move_to(&to, &*outbox, &*clock).await.unwrap();
            first = consumer(&to, &outbox, &clock);
            first.batch = BATCH;
        }
        drain(&mut first).await;
        STEPS_LEFT.store(0, Ordering::SeqCst);
    }
}

#[tokio::test]
#[ignore = "the child process of the tests below"]
async fn child() {
    let Ok(work) = std::env::var(WORK) else {
        return;
    };
    let mut work = work.split('\n').map(str::to_owned);
    let site = Site {
        critical: work.next().unwrap().into(),
        from: work.next().unwrap(),
        to: work.next(),
    };
    site.work().await;
    say("finished");
}

/// Returns whether the child got to the end before it was stopped.
fn run_child(site: &Site, stop_at: u32) -> bool {
    let mut work = format!("{}\n{}", site.critical.display(), site.from);
    if let Some(to) = &site.to {
        work = format!("{work}\n{to}");
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tests::crash::child", "--ignored", "--nocapture"])
        .env(STOP_AT, stop_at.to_string())
        .env(WORK, work)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let word = lines
        .map(Result::unwrap)
        .find_map(|line| line.strip_prefix('@').map(str::to_owned));
    child.kill().unwrap();
    let output = child.wait_with_output().unwrap();
    match word.as_deref() {
        Some("finished") => true,
        Some("stopped") => false,
        _ => panic!("{}", String::from_utf8_lossy(&output.stderr)),
    }
}

/// What was left by a process that was killed at one step, or that got to the end before it.
struct Left {
    is_finished: bool,
    has_moved: bool,
}

/// Kills a process at one step, restarts, and compares with a run that nothing disturbed.
async fn kill_at(site: Site, stop_at: u32, undisturbed: &[String]) -> Left {
    let site = Arc::new(site);
    let is_finished = {
        let site = site.clone();
        let run = tokio::task::spawn_blocking(move || run_child(&site, stop_at));
        run.await.unwrap()
    };
    // A restart opens whatever is active and goes on. The hold of a move that died ends by itself.
    let clock = FixedClock::new(seconds(now(), 300));
    let outbox = site.outbox().await;
    let active = outbox.active().await.unwrap();
    let from = open(&site.from, ZONE, 1, now()).await;
    let to = match &site.to {
        Some(to) => Some(open(to, ZONE, 2, now()).await),
        None => None,
    };
    let has_moved = active != Some(from.id());
    let store = match &to {
        Some(to) if has_moved => to,
        _ => &from,
    };
    assert_eq!(active, Some(store.id()));
    drain(&mut consumer(store, &outbox, &clock)).await;
    assert_eq!(contents(store).await, undisturbed, "stopped at {stop_at}");
    assert_eq!(outbox.backlog().await.unwrap().events, 0);
    if let Some(to) = to.filter(|_| !has_moved) {
        // The old one was still active, so the move can simply be repeated.
        let moved = from.move_to(&to, &*outbox, &*clock).await.unwrap();
        assert_eq!(moved.to, to.id());
        assert_eq!(contents(&to).await, undisturbed, "moved after {stop_at}");
    }
    Left {
        is_finished,
        has_moved,
    }
}

async fn killed_at_every_step(source: &Backend, target: Option<&Backend>) -> usize {
    const AT_ONCE: u32 = 4;
    let directory = Directory::new();
    let create = async |name: String, target: Option<&Backend>| {
        let to = match target {
            Some(target) => Some(target.empty().await),
            None => None,
        };
        let critical = directory.path().join(name);
        Site::create(critical, source.empty().await, to).await
    };
    let calm = create("calm".to_owned(), None).await;
    calm.work().await;
    let undisturbed = contents(&open(&calm.from, ZONE, 1, now()).await).await;
    let mut all = Vec::new();
    while !all.iter().any(|left: &Left| left.is_finished) {
        let first = u32::try_from(all.len()).unwrap() + 1;
        let tries = (first..first + AT_ONCE).map(async |stop_at| {
            let site = create(format!("critical{stop_at}"), target).await;
            kill_at(site, stop_at, &undisturbed).await
        });
        all.extend(futures_util::future::join_all(tries).await);
    }
    let killed = all.iter().filter(|left| !left.is_finished);
    let moved = killed.clone().filter(|left| left.has_moved).count();
    let killed = killed.count();
    // Both before and after the switch.
    assert!(target.is_none() || (0 < moved && moved < killed));
    killed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consumer_killed_at_any_step_counts_every_event_once() {
    let steps = killed_at_every_step(&Backend::sqlite(), None).await;
    eprintln!("killed at each of {steps} steps");
    assert!(steps > 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_killed_at_any_step_keeps_every_total() {
    let backend = Backend::sqlite();
    let steps = killed_at_every_step(&backend, Some(&backend)).await;
    eprintln!("killed at each of {steps} steps");
    assert!(steps > 40);
}

/// One test for each way, so that none runs into the time limit.
#[cfg(feature = "containers")]
mod containers {
    use super::*;

    async fn killed_between(from: &Backend, to: &Backend) {
        let steps = killed_at_every_step(from, Some(to)).await;
        eprintln!("killed at each of {steps} steps");
        assert!(steps > 40);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_from_sqlite_to_postgres_keeps_every_total() {
        killed_between(&Backend::sqlite(), &Backend::postgres().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_from_postgres_to_mysql_keeps_every_total() {
        killed_between(&Backend::postgres().await, &Backend::mysql().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_move_from_mysql_to_sqlite_keeps_every_total() {
        killed_between(&Backend::mysql().await, &Backend::sqlite()).await;
    }
}
