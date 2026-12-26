//! Log events go to standard output and to files through bounded queues, so a slow reader or disk costs
//! events and never mail. The latest ones stay in memory for the dashboard.

use std::{
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Write},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use mailculvert_app::{insight::LogBuffer, ports::Clock as _};
use serde_json::{Map, Value};
use tracing::{
    Event, Level, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
};
use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::{
    Layer, filter::Targets, layer::Context, layer::SubscriberExt, registry::LookupSpan,
    util::SubscriberInitExt,
};

use crate::{
    Fatal,
    config::{Config, LogFormat, LogLevel},
    system::SystemClock,
};

const QUEUE_LINES: usize = 8192;

/// Dropping it writes what is still queued.
pub struct Logging {
    logs: Logs,
    _writers: Vec<WorkerGuard>,
}

/// What the running gateway needs of the log.
#[derive(Clone)]
pub struct Logs {
    pub recent: Arc<LogBuffer>,
    pub dropped: Arc<dyn Fn() -> u64 + Send + Sync>,
    keep_days: Arc<AtomicU32>,
}

impl Logs {
    /// How long files stay. Until this is known none is removed for its age.
    pub fn keep(&self, days: u32) {
        self.keep_days.store(days, Ordering::Relaxed);
    }
}

impl From<LogLevel> for Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
            LogLevel::Trace => Self::TRACE,
        }
    }
}

/// Libraries never log below `warn`: their details can hold what they carry, such as addresses.
fn filter(level: LogLevel) -> Targets {
    let level = LevelFilter::from_level(level.into());
    Targets::new()
        .with_default(level.min(LevelFilter::WARN))
        .with_target("mailculvert", level)
}

fn json<S: Subscriber + for<'a> LookupSpan<'a>>(writer: NonBlocking) -> impl Layer<S> {
    let layer = tracing_subscriber::fmt::layer().with_writer(writer);
    layer.json().flatten_event(true)
}

fn queue(name: &str, to: impl Write + Send + 'static) -> (NonBlocking, WorkerGuard) {
    NonBlockingBuilder::default()
        .lossy(true)
        .buffered_lines_limit(QUEUE_LINES)
        .thread_name(name)
        .finish(to)
}

impl Logging {
    pub fn start(config: &Config) -> Result<Self, Fatal> {
        let (output, guard) = queue("log-writer", io::stdout());
        let mut writers = vec![guard];
        let mut counters = vec![output.error_counter()];
        let failed = Arc::new(AtomicU64::new(0));
        let directory = config.data_dir.join("logs");
        // Mail goes on without the files.
        let keep_days = Arc::new(AtomicU32::new(0));
        let limits = Limits {
            keep_days: Arc::clone(&keep_days),
            ..Limits::default()
        };
        let opened = LogFiles::open(directory, limits, Arc::clone(&failed));
        let (file, problem) = match opened {
            Ok(files) => {
                let (file, guard) = queue("log-files", files);
                writers.push(guard);
                counters.push(file.error_counter());
                (Some(file), None)
            }
            Err(error) => (None, Some(error)),
        };
        let dropped: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || {
            let lost = counters
                .iter()
                .map(|counter| counter.dropped_lines() as u64);
            lost.sum::<u64>() + failed.load(Ordering::Relaxed)
        });
        let count = Arc::clone(&dropped);
        let recent = Arc::new(LogBuffer::new(move || count()));

        let (level, format) = (config.log_level, config.log_format);
        let registry = tracing_subscriber::registry()
            .with(filter(level))
            .with(Recent(Arc::clone(&recent)))
            .with(file.map(json));
        let is_terminal = io::stdout().is_terminal();
        let started = if format == LogFormat::Json || (format == LogFormat::Auto && !is_terminal) {
            registry.with(json(output)).try_init()
        } else {
            let layer = tracing_subscriber::fmt::layer().with_writer(output);
            registry.with(layer.with_ansi(is_terminal)).try_init()
        };
        started.map_err(|error| Fatal::caused("logging cannot be started", error))?;
        std::panic::set_hook(Box::new(|panic| {
            // The message can quote the data that caused the panic.
            let place = panic.location().map(ToString::to_string);
            tracing::error!(event = "process.panicked", place);
        }));
        if let Some(error) = problem {
            tracing::warn!(event = "log.files_unavailable", %error);
        }
        Ok(Self {
            logs: Logs {
                recent,
                dropped,
                keep_days,
            },
            _writers: writers,
        })
    }

    pub fn logs(&self) -> Logs {
        self.logs.clone()
    }
}

// In memory ---------------------------------------------------------------------------------------

struct Recent(Arc<LogBuffer>);

#[derive(Default)]
struct Fields(Map<String, Value>);

impl Fields {
    fn put(&mut self, field: &Field, value: impl Into<Value>) {
        self.0.insert(field.name().to_owned(), value.into());
    }
}

impl Visit for Fields {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, value);
    }
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value);
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value);
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value);
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, value);
    }
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, format!("{value:?}"));
    }
}

impl<S: Subscriber> Layer<S> for Recent {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let name = match fields.0.remove("event") {
            Some(Value::String(name)) => name,
            _ => String::new(),
        };
        // Whoever watches the log reads it again after every event, and would so make the next one.
        let is_reader = fields
            .0
            .get("route")
            .is_some_and(|route| route == "/api/v1/logs");
        if name == "http.request" && is_reader {
            return;
        }
        let level = match *event.metadata().level() {
            Level::ERROR => 1,
            Level::WARN => 2,
            Level::INFO => 3,
            Level::DEBUG => 4,
            Level::TRACE => 5,
        };
        let target = event.metadata().target();
        self.0
            .push(SystemClock.now(), level, target, name, fields.0);
    }
}

// In files ----------------------------------------------------------------------------------------

struct Limits {
    bytes: u64,
    /// How long one file is written to.
    turn: Duration,
    /// Besides the current one.
    files: u32,
    /// Zero while the settings are not loaded.
    keep_days: Arc<AtomicU32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 10 * 1024 * 1024,
            turn: Duration::from_secs(86_400),
            // As many as the longest time has days, and some more for busy ones.
            files: 375,
            keep_days: Arc::default(),
        }
    }
}

/// `mailculvert.log`, and `mailculvert.log.1` and on for the older ones. Every write is one event.
struct LogFiles {
    path: PathBuf,
    limits: Limits,
    file: File,
    bytes: u64,
    since: SystemTime,
    /// By which old files were last looked for.
    kept_days: u32,
    /// Events that could not be written.
    failed: Arc<AtomicU64>,
}

fn open_log(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true).mode(0o600).open(path)
}

impl LogFiles {
    fn open(directory: PathBuf, limits: Limits, failed: Arc<AtomicU64>) -> io::Result<Self> {
        let mut private = fs::DirBuilder::new();
        private.recursive(true).mode(0o700).create(&directory)?;
        let path = directory.join("mailculvert.log");
        let file = open_log(&path)?;
        let metadata = file.metadata()?;
        Ok(Self {
            path,
            limits,
            file,
            bytes: metadata.len(),
            since: metadata.created().unwrap_or_else(|_| SystemTime::now()),
            kept_days: 0,
            failed,
        })
    }

    fn older(&self, number: u32) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(format!(".{number}"));
        name.into()
    }

    fn remove_old(&mut self) {
        self.kept_days = self.limits.keep_days.load(Ordering::Relaxed);
        if self.kept_days == 0 {
            return;
        }
        let keep = Duration::from_secs(u64::from(self.kept_days) * 86_400);
        for number in 1..=self.limits.files {
            let path = self.older(number);
            let modified = fs::metadata(&path).and_then(|file| file.modified());
            let age = modified.ok().and_then(|at| at.elapsed().ok());
            if age.is_some_and(|age| age > keep) {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn rotate(&mut self) -> io::Result<()> {
        // Renaming onto the last one removes it.
        for number in (1..self.limits.files).rev() {
            match fs::rename(self.older(number), self.older(number + 1)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        fs::rename(&self.path, self.older(1))?;
        self.file = open_log(&self.path)?;
        self.bytes = 0;
        self.since = SystemTime::now();
        self.remove_old();
        Ok(())
    }
}

impl Write for LogFiles {
    /// Never fails: an event that cannot be written is counted.
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let is_full = self.bytes > 0 && self.bytes + event.len() as u64 > self.limits.bytes;
        let age = self.since.elapsed().unwrap_or_default();
        let rotated = if is_full || (self.bytes > 0 && age > self.limits.turn) {
            self.rotate()
        } else {
            Ok(())
        };
        if self.kept_days != self.limits.keep_days.load(Ordering::Relaxed) {
            self.remove_old();
        }
        match rotated.and_then(|()| self.file.write_all(event)) {
            Ok(()) => self.bytes += event.len() as u64,
            Err(_) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libraries_stay_quiet_at_every_level() {
        let trace = filter(LogLevel::Trace);
        assert!(trace.would_enable("mailculvert_smtp::server", &Level::TRACE));
        assert!(trace.would_enable("sqlx::query", &Level::WARN));
        assert!(!trace.would_enable("hyper::proto", &Level::INFO));
        let error = filter(LogLevel::Error);
        assert!(!error.would_enable("sqlx::query", &Level::WARN));
        assert!(!error.would_enable("mailculvert", &Level::WARN));
    }

    #[test]
    fn files_turn_over_by_size_and_age_and_old_ones_go() {
        let directory = crate::testing::directory("log-files");
        let days = Arc::new(AtomicU32::new(0));
        let limits = || Limits {
            bytes: 10,
            turn: Duration::from_secs(60),
            files: 2,
            keep_days: Arc::clone(&days),
        };
        let failed = Arc::new(AtomicU64::new(0));
        let open = || LogFiles::open(directory.clone(), limits(), Arc::clone(&failed)).unwrap();
        let read = |name: &str| fs::read_to_string(directory.join(name)).unwrap_or_default();
        let mut files = open();
        for event in ["aaaaaa\n", "bbbbbb\n", "cccccc\n", "dddddd\n"] {
            files.write_all(event.as_bytes()).unwrap();
        }
        assert_eq!(read("mailculvert.log"), "dddddd\n");
        assert_eq!(read("mailculvert.log.1"), "cccccc\n");
        assert_eq!(read("mailculvert.log.2"), "bbbbbb\n");
        assert!(!directory.join("mailculvert.log.3").exists());

        // It goes on in the same file after a restart, until that is too old.
        let mut files = open();
        files.write_all(b"e\n").unwrap();
        assert_eq!(read("mailculvert.log"), "dddddd\ne\n");
        files.since -= Duration::from_secs(61);
        let old = File::options()
            .write(true)
            .open(directory.join("mailculvert.log.1"))
            .unwrap();
        old.set_modified(SystemTime::now() - Duration::from_secs(2 * 86_400))
            .unwrap();
        files.write_all(b"f\n").unwrap();
        assert_eq!(read("mailculvert.log"), "f\n");
        assert!(directory.join("mailculvert.log.2").exists(), "nobody knows");
        days.store(3, Ordering::Relaxed);
        files.write_all(b"g\n").unwrap();
        assert!(directory.join("mailculvert.log.2").exists(), "not old yet");
        days.store(1, Ordering::Relaxed);
        files.write_all(b"h\n").unwrap();
        assert!(!directory.join("mailculvert.log.2").exists(), "it was old");

        fs::remove_dir_all(&directory).unwrap();
        files.write_all(b"longer than ten\n").unwrap();
        assert_eq!(failed.load(Ordering::Relaxed), 1);
    }
}
