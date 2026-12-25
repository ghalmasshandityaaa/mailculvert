//! Helpers for this crate's tests.

use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use mailculvert_domain::{
    id::{ProjectId, WorkspaceId},
    time::Timestamp,
};

use crate::{Keyring, NoEncryptedData, RequiredVersions};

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

    pub fn keys(&self) -> PathBuf {
        self.0.join("keys")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn keyring(dir: &TestDir) -> Keyring {
    Keyring::create(&dir.keys(), NoEncryptedData::attest(0).unwrap()).unwrap()
}

/// Key versions that encrypted data needs.
pub fn needs(data: &[u32]) -> RequiredVersions<'_> {
    RequiredVersions { data, audit: &[] }
}

pub fn workspace(n: u8) -> WorkspaceId {
    WorkspaceId::new(Timestamp::from_micros(0), [n; 10])
}

pub fn project(n: u8) -> ProjectId {
    ProjectId::new(Timestamp::from_micros(0), [n; 10])
}

pub fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

const STOP_AT: &str = "MAILCULVERT_TEST_STOP_AT";
const DIRECTORY: &str = "MAILCULVERT_TEST_DIRECTORY";

/// Called by the code under test after each durable step. In a child process it stops there for good.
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

/// Runs `test` again in a child process and kills it with SIGKILL when it reaches `step`.
pub fn kill_at(test: &str, step: &str, directory: &Path) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(STOP_AT, step)
        .env(DIRECTORY, directory)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = BufReader::new(child.stdout.take().unwrap());
    let stopped = output
        .lines()
        .map_while(Result::ok)
        .any(|line| line == "reached");
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(stopped, "the child never reached {step:?}");
}
