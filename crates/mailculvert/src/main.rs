//! The gateway as one program: commands, configuration, start and stop.

mod acme;
mod alerts;
mod config;
mod custody;
mod inputs;
mod insight;
mod logging;
mod serve;
mod settings;
mod smtp;
mod storage;
mod system;
mod tls;
mod web;

use std::{
    error::Error,
    fmt,
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::{Parser, Subcommand};

use crate::{config::Config, logging::Logging};

const HEALTH_TIMEOUT: Duration = Duration::from_secs(4);

/// Why the program cannot start or go on, in words for the operator.
#[derive(Debug)]
pub struct Fatal {
    message: String,
    cause: Option<Box<dyn Error + Send + Sync>>,
}

impl Fatal {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            cause: None,
        }
    }

    fn caused(message: impl Into<String>, cause: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
        Self {
            message: message.into(),
            cause: Some(cause.into()),
        }
    }
}

/// The message with every cause behind it.
impl fmt::Display for Fatal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        let mut cause = self.cause.as_deref().map(|cause| cause as &dyn Error);
        while let Some(error) = cause {
            write!(f, ": {error}")?;
            cause = error.source();
        }
        Ok(())
    }
}

/// Self-hosted transactional email gateway.
#[derive(Parser)]
#[command(version)]
struct Arguments {
    /// TOML file with settings. Works without one.
    #[arg(long, global = true, env = config::FILE_VARIABLE)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the gateway.
    #[command(after_help = config::HELP)]
    Serve,
    /// Print a single-use code that creates the first administrator. Works while the gateway runs.
    SetupCode,
    /// Print a single-use code that lets a super administrator back in, when the password or the second
    /// factor is lost. Works while the gateway runs, and ends all sessions of that administrator.
    RecoverAdmin {
        /// Address of the super administrator. When none is left, the code makes this one.
        email: String,
    },
    /// The database in use.
    #[command(subcommand)]
    Storage(custody::StorageCommand),
    /// Make and check backups.
    #[command(subcommand)]
    Backup(custody::BackupCommand),
    /// Restore a backup into an empty database, on a host where the gateway does not run.
    Restore(custody::RestoreArguments),
    /// Master keys: export, import and rotation.
    #[command(subcommand)]
    Keys(custody::KeysCommand),
    /// Ask the gateway on this machine whether it runs.
    Healthcheck,
    /// Print the version.
    Version,
}

fn main() -> ExitCode {
    match run(Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Nobody is left to tell if this fails.
            let _ = writeln!(io::stderr(), "mailculvert: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: Arguments) -> Result<(), Fatal> {
    let load = || Config::load(arguments.config.as_deref());
    match arguments.command {
        Command::Serve => {
            let config = load()?;
            let logging = Logging::start(&config)?;
            let runtime = runtime()?;
            let result = runtime.block_on(serve::run(&config, &logging.logs()));
            // Work that ignored the shutdown must not keep the process alive.
            runtime.shutdown_background();
            if let Err(error) = &result {
                tracing::error!(event = "process.failed", %error);
            }
            result
        }
        Command::SetupCode => {
            let config = load()?;
            let code = runtime()?.block_on(storage::setup_code(&config))?;
            print(code.expose())
        }
        Command::RecoverAdmin { email } => {
            let config = load()?;
            let recovery = runtime()?.block_on(storage::recover_admin(&config, &email))?;
            let what = if recovery.creates {
                "No super administrator is left. This code makes a new one."
            } else {
                "This code sets a new password and removes the second factor."
            };
            // Not on standard output, where a script may want only the code.
            let _ = writeln!(
                io::stderr(),
                "{what} It works once, for 15 minutes, at {}recovery",
                config.public_url
            );
            print(recovery.code.expose())
        }
        Command::Storage(command) => runtime()?.block_on(custody::storage(&load()?, command)),
        Command::Backup(command) => runtime()?.block_on(custody::backup(&load()?, command)),
        Command::Restore(arguments) => {
            runtime()?.block_on(custody::restore_backup(&load()?, arguments))
        }
        Command::Keys(command) => runtime()?.block_on(custody::keys(&load()?, command)),
        Command::Healthcheck => healthcheck(load()?.http_listen),
        Command::Version => print(env!("CARGO_PKG_VERSION")),
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Fatal> {
    tokio::runtime::Runtime::new().map_err(|error| Fatal::caused("threads cannot start", error))
}

fn print(line: &str) -> Result<(), Fatal> {
    writeln!(io::stdout(), "{line}").map_err(|error| Fatal::caused("the output is closed", error))
}

fn healthcheck(mut address: SocketAddr) -> Result<(), Fatal> {
    if address.ip().is_unspecified() {
        address.set_ip(match address {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    let status = || {
        let mut stream = TcpStream::connect_timeout(&address, HEALTH_TIMEOUT)?;
        stream.set_read_timeout(Some(HEALTH_TIMEOUT))?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut status = [0; 12];
        stream.read_exact(&mut status)?;
        io::Result::Ok(status)
    };
    match status() {
        Ok(status) if status == *b"HTTP/1.1 200" => Ok(()),
        Ok(_) => Err(Fatal::new("the gateway is not healthy")),
        Err(error) => Err(Fatal::caused("the gateway does not answer", error)),
    }
}

#[cfg(test)]
mod testing {
    use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

    /// An empty directory below `target`, one per name.
    pub fn directory(name: &str) -> PathBuf {
        let executable = std::env::current_exe().unwrap();
        let path = executable.with_file_name(format!("unit-{name}"));
        let _ = fs::remove_dir_all(&path);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }
}
