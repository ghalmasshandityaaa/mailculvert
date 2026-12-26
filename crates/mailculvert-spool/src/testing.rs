//! Helpers for this crate's tests.

use std::{
    collections::HashSet,
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
};

use mailculvert_app::{ports::StoreError, settings::LiveSettings};
use mailculvert_crypto::{Keyring, NoEncryptedData, RequiredVersions};
use mailculvert_domain::{id::PayloadId, settings::Settings};

use crate::{FindReferenced, Placement, Spool, SpoolConfig};

/// A directory next to the test binary, because `/tmp` may be held in RAM.
pub struct TestDir(PathBuf);

impl TestDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().unwrap();
        let unique = format!(
            "{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = exe.parent().unwrap().join("test-data").join(unique);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The payload IDs that "the database" refers to.
pub type Referenced = Arc<Mutex<HashSet<PayloadId>>>;

pub fn finder(referenced: &Referenced) -> FindReferenced {
    let referenced = referenced.clone();
    Box::new(move |ids| {
        let known = referenced.lock().unwrap().clone();
        Box::pin(async move { Ok(ids.into_iter().filter(|id| known.contains(id)).collect()) })
    })
}

pub fn keyring(base: &Path) -> Arc<Keyring> {
    let keys = base.join("keys");
    Arc::new(if keys.exists() {
        Keyring::open(&keys, RequiredVersions::default()).unwrap()
    } else {
        Keyring::create(&keys, NoEncryptedData::attest(0).unwrap()).unwrap()
    })
}

/// Settings with this disk reserve.
pub fn reserve(megabytes: u32) -> LiveSettings {
    let mut settings = Settings::default();
    settings.delivery.disk_reserve_mb = megabytes;
    settings.into()
}

pub fn config(base: &Path, placement: Placement) -> SpoolConfig {
    SpoolConfig {
        directory: base.join("spool"),
        placement,
        settings: reserve(0),
    }
}

pub fn spool(base: &Path) -> Spool {
    open(base).unwrap()
}

pub fn open(base: &Path) -> Result<Spool, StoreError> {
    Spool::open(
        config(base, Placement::default()),
        keyring(base),
        finder(&Referenced::default()),
    )
}

/// Every file with a body in it, finished or not.
pub fn files(base: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(base.join("spool")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        }
    }
    files
}

const STOP_AT: &str = "MAILCULVERT_TEST_STOP_AT";
const DIRECTORY: &str = "MAILCULVERT_TEST_DIRECTORY";

/// Called by the file protocol after each step. In a child process it stops there for good.
pub fn reached(step: &str) {
    if std::env::var(STOP_AT).is_ok_and(|stop| stop == step) {
        println!("\nreached");
        loop {
            std::thread::park();
        }
    }
}

/// The directory to work in, when this process is the child.
pub fn child_directory() -> Option<PathBuf> {
    std::env::var_os(DIRECTORY).map(PathBuf::from)
}

fn this_test(launcher: &[&str], test: &str, directory: &Path) -> Command {
    let exe = std::env::current_exe().unwrap();
    let mut command = match launcher {
        [] => Command::new(exe),
        [program, args @ ..] => {
            let mut command = Command::new(program);
            command.args(args).arg(exe);
            command
        }
    };
    command
        .args(["--exact", test, "--nocapture"])
        .env(DIRECTORY, directory);
    command
}

/// Runs `test` again in a child process and kills it with SIGKILL when it reaches `step`.
/// Returns the lines it printed before.
pub fn kill_at(test: &str, step: &str, directory: &Path) -> Vec<String> {
    let mut child = this_test(&[], test, directory)
        .env(STOP_AT, step)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok);
    let printed: Vec<_> = lines
        .by_ref()
        .take_while(|line| line != "reached")
        .collect();
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(running, "the child never reached {step:?}: {printed:?}");
    printed
}

/// Runs `test` again in its own user and mount namespace, where it may mount file systems without privileges.
/// Does nothing when this system does not allow that, except in CI, where it fails.
pub fn run_in_namespace(test: &str, directory: &Path) {
    const LAUNCHER: [&str; 2] = ["unshare", "-Urm"];
    let allowed = Command::new(LAUNCHER[0])
        .args([LAUNCHER[1], "true"])
        .status();
    if !allowed.is_ok_and(|status| status.success()) {
        let reason = "no unprivileged mount namespaces here";
        assert!(std::env::var_os("CI").is_none(), "{reason}");
        eprintln!("SKIPPED: {reason}");
        return;
    }
    assert!(
        this_test(&LAUNCHER, test, directory)
            .status()
            .unwrap()
            .success()
    );
}
