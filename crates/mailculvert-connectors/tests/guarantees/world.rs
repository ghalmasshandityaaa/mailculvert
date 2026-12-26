//! A gateway with its real store and spool, in a directory that another process can open again.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use mailculvert_app::{
    admin::{Changing, Reading},
    dispatch::{self, Dispatcher},
    identity::AuditEntry,
    ports::{BoxFuture, Clock, Entropy, StoreError},
    sources::{
        InputSet, InputSetChange, Quarantined, SourceForm, SourceHealth, SourceJournal,
        SourceRecord, SourceState, SourceStore, StoredSecrets,
    },
    submit::{Envelope, SubmitError, Submitted, Submitter},
};
use mailculvert_connectors::{Config, Connectors, Content, Intake};
use mailculvert_crypto::{Keyring, NoEncryptedData, RequiredVersions, Secret};
use mailculvert_domain::{
    error::ErrorCode,
    id::{InstanceId, SourceId},
    settings::Settings,
    submission::{MessageClass, SourcePosition},
    time::Timestamp,
};
use mailculvert_providers::egress::Egress;
use mailculvert_spool::{Placement, Spool, SpoolConfig};
use mailculvert_store::{Db, Store};
use mailculvert_testkit::{ScriptedProviders, fixture};
use serde_json::Value;
use sqlx::{SqlitePool, sqlite::SqliteConnectOptions};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};

/// Stands in every address, subject, body and password of the tests, and may never be shown.
pub const CANARY: &str = "canary";

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        Timestamp::from_micros(i64::try_from(now.as_micros()).unwrap())
    }
}

pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn fill(&self, bytes: &mut [u8]) {
        aws_lc_rs::rand::fill(bytes).unwrap();
    }
}

fn random() -> [u8; 10] {
    let mut bytes = [0; 10];
    SystemEntropy.fill(&mut bytes);
    bytes
}

// Logs ----------------------------------------------------------------------------------------

static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;

impl Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(bytes);
        std::io::stdout().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stdout().flush()
    }
}

/// With the filter of the released binary at its most talkative level.
pub fn start_logs() {
    let filter = Targets::new()
        .with_default(LevelFilter::WARN)
        .with_target("mailculvert", LevelFilter::TRACE);
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(|| LogWriter);
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(layer)
        .try_init();
}

pub fn assert_no_canary(text: &str) {
    if let Some(line) = text.lines().find(|line| line.contains(CANARY)) {
        panic!("leaked: {line}");
    }
}

pub fn assert_clean_logs() {
    let logs = String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned();
    assert!(logs.contains("mailculvert"), "nothing was logged");
    assert_no_canary(&logs);
}

// The source under test -----------------------------------------------------------------------

/// What it takes to read from a source, also in another process.
#[derive(Clone)]
pub struct Connection {
    pub kind: &'static str,
    pub settings: Value,
    pub password: Option<String>,
}

pub fn source_id() -> SourceId {
    SourceId::new(fixture::START, [7; 10])
}

impl Connection {
    pub fn with(mut self, name: &str, value: Value) -> Self {
        if value.is_null() {
            self.settings.as_object_mut().unwrap().remove(name);
        } else {
            self.settings[name] = value;
        }
        self
    }

    /// Belongs to project 1 and may send only for example.com.
    pub fn record(&self) -> SourceRecord {
        SourceRecord {
            id: source_id(),
            tenant: fixture::tenant(1),
            kind: self.kind.to_owned(),
            name: "source".to_owned().try_into().unwrap(),
            settings: self.settings.as_object().unwrap().clone(),
            secrets_set: vec!["password".to_owned()],
            senders: vec!["@example.com".parse().unwrap()],
            null_sender: false,
            classes: [MessageClass::Transactional].into(),
            max_size: 64 * 1024,
            max_recipients: 5,
            concurrency: 8,
            prefetch: 50,
            rate_per_second: None,
            enabled: true,
            paused: false,
            version: 1,
        }
    }

    /// The password goes to the one secret field of the form.
    pub fn secrets(&self) -> StoredSecrets {
        let form = SourceForm::find(self.kind).unwrap();
        let field = form.fields.iter().find(|field| field.secret);
        let given = field.zip(self.password.as_ref());
        let secret = given.map(|(field, text)| (field.name.to_owned(), Secret::new(text.clone())));
        secret.into_iter().collect()
    }
}

/// The stored set of inputs.
pub struct Inputs {
    pub set: Mutex<InputSet>,
    pub connection: Connection,
}

impl SourceStore for Inputs {
    fn inputs(&self) -> Reading<'_, InputSet> {
        Box::pin(async { Ok(self.set.lock().unwrap().clone()) })
    }

    fn save_inputs(&self, _: InputSetChange, _: Vec<AuditEntry>) -> Changing<'_, ()> {
        unimplemented!("the connectors only read")
    }

    fn source_secrets(&self, _: SourceId, _: i64) -> Reading<'_, Option<StoredSecrets>> {
        Box::pin(async { Ok(Some(self.connection.secrets())) })
    }
}

// Gateway -------------------------------------------------------------------------------------

type Gateway = Arc<Dispatcher<Store, Spool, ScriptedProviders>>;

/// How the gateway behaves when a message is handed to it.
#[derive(Clone, Debug, Default)]
pub enum Mood {
    #[default]
    Normal,
    /// Says so on standard output and never returns: before the message is stored, or after.
    StopBefore,
    StopAfter,
    Fail(ErrorCode),
    /// Fails for messages to this person only.
    FailFor(String),
    Panic,
    Slow(Duration),
}

pub struct Valve {
    gateway: Gateway,
    pub mood: Mutex<Mood>,
}

pub fn say(word: &str) {
    println!("\n@{word}");
    std::io::stdout().flush().unwrap();
}

impl Intake for Valve {
    fn submit<'a>(
        &'a self,
        submitter: Submitter,
        envelope: Envelope,
        content: Content<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>> {
        Box::pin(async move {
            let mood = self.mood.lock().unwrap().clone();
            match &mood {
                Mood::StopBefore => {
                    say("before");
                    std::future::pending::<()>().await;
                }
                Mood::Fail(code) => return Err((*code).into()),
                Mood::FailFor(person)
                    if envelope.recipients.iter().any(|r| r.local_part() == person) =>
                {
                    return Err(ErrorCode::Internal.into());
                }
                Mood::Panic => panic!("canary"),
                Mood::Slow(time) => tokio::time::sleep(*time).await,
                _ => {}
            }
            let submitted = Intake::submit(&self.gateway, submitter, envelope, content).await;
            if matches!(mood, Mood::StopAfter) && matches!(submitted, Ok(Submitted::Created { .. }))
            {
                say("after");
                std::future::pending::<()>().await;
            }
            submitted
        })
    }
}

/// What the store has to offer to connectors, written against its real tables.
pub struct Journal {
    pub rows: SqlitePool,
    pub quarantined: Mutex<Vec<Quarantined>>,
}

fn unavailable(error: sqlx::Error) -> StoreError {
    StoreError::Unavailable(Box::new(error))
}

impl SourceJournal for Journal {
    fn is_accepted<'a>(
        &'a self,
        source: SourceId,
        position: &'a SourcePosition,
    ) -> Reading<'a, bool> {
        Box::pin(async move {
            let digest =
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, position.as_str().as_bytes());
            let hash: String = digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let sql = "SELECT COUNT(*) FROM source_receipts
                       WHERE source_id = ? AND position_sha256 = ? AND submission_id IS NOT NULL";
            let query = sqlx::query_scalar::<_, i64>(sql)
                .bind(source.to_string())
                .bind(hash);
            Ok(query.fetch_one(&self.rows).await.map_err(unavailable)? > 0)
        })
    }

    fn quarantine(&self, message: Quarantined) -> Reading<'_, ()> {
        Box::pin(async {
            self.quarantined.lock().unwrap().push(message);
            Ok(())
        })
    }
}

/// The directory of one installation. Removed at the end by the process that made it.
pub struct Installation {
    pub path: PathBuf,
    /// Reads the database next to whichever process works on it.
    pub rows: SqlitePool,
    is_mine: bool,
}

impl Drop for Installation {
    fn drop(&mut self) {
        if self.is_mine {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

async fn rows(path: &Path) -> SqlitePool {
    let options = SqliteConnectOptions::new()
        .filename(path.join("gateway.db"))
        .busy_timeout(Duration::from_secs(20));
    SqlitePool::connect_with(options).await.unwrap()
}

impl Installation {
    /// Two projects, in different workspaces.
    pub async fn create() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        start_logs();
        let name = format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("gateways")
            .join(name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("sources")).unwrap();
        let db = Db::sqlite(&path.join("gateway.db")).await.unwrap();
        db.migrate(SystemClock.now()).await.unwrap();
        let empty = NoEncryptedData::attest(db.key_usage().await.unwrap().rows).unwrap();
        Keyring::create(&path.join("keys"), empty).unwrap();
        db.close().await;
        let rows = rows(&path).await;
        for n in [1, 2] {
            let tenant = fixture::tenant(n);
            sqlx::query("INSERT INTO workspaces (id, name, created_at) VALUES (?, ?, 0)")
                .bind(tenant.workspace.to_string())
                .bind(format!("workspace {n}"))
                .execute(&rows)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO projects (id, workspace_id, name, created_at) VALUES (?, ?, 'p', 0)",
            )
            .bind(tenant.project.to_string())
            .bind(tenant.workspace.to_string())
            .execute(&rows)
            .await
            .unwrap();
        }
        Self {
            path,
            rows,
            is_mine: true,
        }
    }

    pub async fn open(path: PathBuf) -> Self {
        start_logs();
        Self {
            rows: rows(&path).await,
            path,
            is_mine: false,
        }
    }

    /// Everything that was accepted, in any project.
    pub async fn messages(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM messages").await
    }

    pub async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.rows).await.unwrap()
    }

    /// Everything stored is in project 1, and each message is there with all of its rows.
    pub async fn assert_consistent(&self, messages: i64) {
        assert_eq!(self.messages().await, messages);
        for sql in [
            "SELECT COUNT(*) FROM source_receipts",
            "SELECT COUNT(DISTINCT position_sha256) FROM source_receipts",
            "SELECT COUNT(*) FROM jobs",
            "SELECT COUNT(*) FROM payloads",
            "SELECT COUNT(*) FROM submissions WHERE ingress = 'connector'",
        ] {
            assert_eq!(self.count(sql).await, messages, "{sql}");
        }
        let ours =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM messages WHERE project_id = ?")
                .bind(fixture::tenant(1).project.to_string());
        assert_eq!(ours.fetch_one(&self.rows).await.unwrap(), messages);
    }

    /// Starts a gateway in this process.
    pub async fn start(&self, connection: &Connection, mood: Mood) -> World {
        self.start_with(connection, mood, connection.record(), 0)
            .await
    }

    pub async fn start_with(
        &self,
        connection: &Connection,
        mood: Mood,
        record: SourceRecord,
        reserve_mb: u32,
    ) -> World {
        let db = Db::sqlite(&self.path.join("gateway.db")).await.unwrap();
        let usage = db.key_usage().await.unwrap();
        let required = RequiredVersions {
            data: &usage.data,
            audit: &usage.audit,
        };
        let keyring = Arc::new(Keyring::open(&self.path.join("keys"), required).unwrap());
        let entropy: Arc<dyn Entropy> = Arc::new(SystemEntropy);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let store = Store::open(db.clone(), Arc::clone(&keyring), Arc::clone(&entropy));
        let store = store.await.unwrap();
        let referenced = store.clone();
        let spool = Spool::open(
            SpoolConfig {
                directory: self.path.join("spool"),
                placement: Placement::default(),
                settings: {
                    let mut settings = Settings::default();
                    settings.delivery.disk_reserve_mb = reserve_mb;
                    settings.into()
                },
            },
            keyring,
            Box::new(move |ids| {
                let store = referenced.clone();
                Box::pin(async move { store.referenced_payloads(ids).await })
            }),
        );
        let gateway = Dispatcher::new(
            Arc::new(store),
            spool.unwrap(),
            ScriptedProviders::new([]),
            Arc::clone(&clock),
            Arc::clone(&entropy),
            dispatch::Config {
                instance: InstanceId::new(clock.now(), random()),
                hostname: "mail.example.com".parse().unwrap(),
                lease: Duration::from_secs(60),
                settings: fixture::settings(1),
                poll: Duration::from_secs(1),
            },
        );
        let valve = Arc::new(Valve {
            gateway: gateway.unwrap(),
            mood: Mutex::new(mood),
        });
        let inputs = Arc::new(Inputs {
            set: Mutex::new(InputSet {
                version: 1,
                smtp: false,
                rest: false,
                sources: vec![record],
            }),
            connection: connection.clone(),
        });
        let journal = Arc::new(Journal {
            rows: self.rows.clone(),
            quarantined: Mutex::default(),
        });
        let mut world = World {
            valve,
            inputs,
            journal,
            source_directory: self.path.join("sources"),
            instances: Vec::new(),
            db,
        };
        world.add_instance();
        until("the source starts", async || {
            !world.instances[0].health().is_empty()
        })
        .await;
        world
    }
}

/// A running gateway.
pub struct World {
    pub valve: Arc<Valve>,
    pub inputs: Arc<Inputs>,
    pub journal: Arc<Journal>,
    source_directory: PathBuf,
    pub instances: Vec<Arc<Connectors>>,
    db: Db,
}

pub fn connectors(
    inputs: Arc<dyn SourceStore>,
    journal: Arc<dyn SourceJournal>,
    intake: Arc<dyn Intake>,
    source_directory: PathBuf,
) -> Connectors {
    Connectors::new(
        inputs,
        journal,
        intake,
        Egress::from_system().unwrap(),
        Arc::new(SystemClock),
        Arc::new(SystemEntropy),
        Config {
            hostname: "mail.example.com".parse().unwrap(),
            settings: {
                let mut settings = Settings::default();
                settings.delivery.max_message_bytes = 1024 * 1024;
                settings.into()
            },
            max_recipients: 100,
            source_directory: Some(source_directory),
            poll: Duration::from_millis(100),
            first_retry: Duration::from_millis(50),
            last_retry: Duration::from_millis(500),
        },
    )
}

impl World {
    /// Another set of connectors that competes for the same source.
    pub fn add_instance(&mut self) {
        let connectors = Arc::new(connectors(
            self.inputs.clone(),
            self.journal.clone(),
            self.valve.clone(),
            self.source_directory.clone(),
        ));
        let running = Arc::clone(&connectors);
        tokio::spawn(async move { running.run().await });
        self.instances.push(connectors);
    }

    pub fn set_mood(&self, mood: Mood) {
        *self.valve.mood.lock().unwrap() = mood;
    }

    pub fn change(&self, change: impl FnOnce(&mut SourceRecord)) {
        change(&mut self.inputs.set.lock().unwrap().sources[0]);
        for instance in &self.instances {
            instance.refresh();
        }
    }

    pub fn health(&self) -> SourceHealth {
        let health = self.instances[0].health();
        let health = health
            .into_iter()
            .next()
            .expect("the source is not running");
        assert_no_canary(&format!("{health:?}"));
        health
    }

    pub fn state(&self) -> Option<SourceState> {
        self.instances[0]
            .health()
            .first()
            .map(|health| health.state)
    }

    /// Stops in good order.
    pub async fn stop(self) {
        for instance in &self.instances {
            instance.shutdown(Duration::from_secs(20)).await;
        }
        self.db.close().await;
        assert_no_canary(&format!("{:?}", self.journal.quarantined.lock().unwrap()));
    }
}

/// Waits until the condition holds.
pub async fn until(what: &str, mut condition: impl AsyncFnMut() -> bool) {
    let started = tokio::time::Instant::now();
    while !condition().await {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "never happened: {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
