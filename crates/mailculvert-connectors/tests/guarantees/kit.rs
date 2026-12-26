//! What a source kind provides to run the scenarios, and the process that is killed.

use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use mailculvert_app::ports::BoxFuture;
use serde_json::{Value, json};

use crate::world::{Connection, Installation, Mood, assert_no_canary};

/// The other side of a source: the application that sends, and the server.
pub trait Harness: Sync {
    fn connection(&self) -> Connection;

    /// Empties the source. Nothing is connected to it.
    fn clear<'a>(&'a self, installation: &'a Installation) -> BoxFuture<'a, ()>;

    /// Sends messages, each with its own identity `<name>`. The body is sent as it is.
    fn publish<'a>(&'a self, messages: &'a [(String, String)]) -> BoxFuture<'a, ()>;

    /// Makes the source deliver a message once more that was settled before.
    fn deliver_again<'a>(&'a self, message: &'a (String, String)) -> BoxFuture<'a, ()>;

    /// Messages that are neither accepted nor refused, whoever holds them.
    fn left(&self) -> BoxFuture<'_, u64>;

    /// The codes with which messages were refused, in any order.
    fn refused(&self) -> BoxFuture<'_, Vec<String>>;

    /// Ends every connection of the gateway from the side of the server.
    fn disconnect(&self) -> BoxFuture<'_, ()>;

    /// An acknowledgement settles everything before it as well, so messages that were finished behind an
    /// unfinished one are delivered again.
    fn settles_in_order(&self) -> bool {
        false
    }

    /// Whether a count of failed deliveries outlives the gateway. MQTT has nowhere to keep one.
    fn counts_deliveries(&self) -> bool {
        true
    }
}

/// A valid message. The name also makes its recipient.
pub fn message(name: &str) -> (String, String) {
    (name.to_owned(), document(name).to_string())
}

pub fn document(name: &str) -> Value {
    json!({
        "version": "v1",
        "sender": "canary-shop@example.com",
        "recipients": [format!("{name}@canary.example.net")],
        "content": {
            "from": { "address": "canary-shop@example.com" },
            "subject": format!("canary subject {name}"),
            "text": "canary body",
        },
    })
}

pub fn messages(prefix: &str, count: usize) -> Vec<(String, String)> {
    (0..count)
        .map(|n| message(&format!("{prefix}{n}")))
        .collect()
}

// The process that is killed ------------------------------------------------------------------

const PATH: &str = "MAILCULVERT_TEST_PATH";
const MODE: &str = "MAILCULVERT_TEST_MODE";
const KIND: &str = "MAILCULVERT_TEST_KIND";
const SETTINGS: &str = "MAILCULVERT_TEST_SETTINGS";
const PASSWORD: &str = "MAILCULVERT_TEST_PASSWORD";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the child process of the scenarios with a crash"]
async fn child() {
    let Ok(path) = std::env::var(PATH) else {
        return;
    };
    let mood = match std::env::var(MODE).unwrap().as_str() {
        "before" => Mood::StopBefore,
        "after" => Mood::StopAfter,
        _ => Mood::Normal,
    };
    let kind = std::env::var(KIND).unwrap();
    let form = mailculvert_app::sources::SourceForm::find(&kind).unwrap();
    let connection = Connection {
        kind: form.kind,
        settings: serde_json::from_str(&std::env::var(SETTINGS).unwrap()).unwrap(),
        password: std::env::var(PASSWORD).ok(),
    };
    let installation = Installation::open(path.into()).await;
    let _world = installation.start(&connection, mood).await;
    std::future::pending::<()>().await;
}

/// A gateway in a process of its own.
pub struct Process {
    child: Child,
    words: mpsc::Receiver<String>,
}

impl Process {
    /// `mode` is `before`, `after` or `run`.
    pub fn start(installation: &Installation, connection: &Connection, mode: &str) -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "kit::child", "--ignored", "--nocapture"])
            .env(PATH, &installation.path)
            .env(MODE, mode)
            .env(KIND, connection.kind)
            .env(SETTINGS, connection.settings.to_string())
            .stdout(Stdio::piped());
        if let Some(password) = &connection.password {
            command.env(PASSWORD, password);
        }
        let mut child = command.spawn().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let (sender, words) = mpsc::channel();
        std::thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                let _ = sender.send(line);
            }
        });
        Self { child, words }
    }

    /// Waits until the process says the word.
    pub fn expect(&self, word: &str) {
        let word = format!("@{word}");
        loop {
            let line = self.words.recv_timeout(Duration::from_secs(60));
            let line = line.expect("the process never got there");
            assert_no_canary(&line);
            if line == word {
                return;
            }
        }
    }

    /// SIGKILL on Unix.
    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        for line in self.words.iter() {
            assert_no_canary(&line);
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
