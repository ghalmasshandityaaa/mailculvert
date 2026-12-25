//! Log events go to standard output through a bounded queue, so a slow reader costs events and never mail.

use std::io::{self, IsTerminal};

use tracing::{Level, level_filters::LevelFilter};
use tracing_appender::non_blocking::{ErrorCounter, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::{filter::Targets, layer::SubscriberExt, util::SubscriberInitExt};

use crate::{
    Fatal,
    config::{LogFormat, LogLevel},
};

const QUEUE_LINES: usize = 8192;

/// Dropping it writes what is still queued.
pub struct Logging {
    dropped: ErrorCounter,
    _writer: WorkerGuard,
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

impl Logging {
    pub fn start(level: LogLevel, format: LogFormat) -> Result<Self, Fatal> {
        let (writer, guard) = NonBlockingBuilder::default()
            .lossy(true)
            .buffered_lines_limit(QUEUE_LINES)
            .thread_name("log-writer")
            .finish(io::stdout());
        let dropped = writer.error_counter();
        let is_terminal = io::stdout().is_terminal();
        let layer = tracing_subscriber::fmt::layer().with_writer(writer);
        let registry = tracing_subscriber::registry().with(filter(level));
        let started = if format == LogFormat::Json || (format == LogFormat::Auto && !is_terminal) {
            registry.with(layer.json().flatten_event(true)).try_init()
        } else {
            registry.with(layer.with_ansi(is_terminal)).try_init()
        };
        started.map_err(|error| Fatal::caused("logging cannot be started", error))?;
        std::panic::set_hook(Box::new(|panic| {
            // The message can quote the data that caused the panic.
            let place = panic.location().map(ToString::to_string);
            tracing::error!(event = "process.panicked", place);
        }));
        Ok(Self {
            dropped,
            _writer: guard,
        })
    }

    pub fn dropped(&self) -> ErrorCounter {
        self.dropped.clone()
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
}
