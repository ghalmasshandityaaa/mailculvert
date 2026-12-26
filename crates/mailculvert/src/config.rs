//! Settings that must be known before the database is open: defaults, then a TOML file, then
//! `MAILCULVERT_*` variables. Everything else is changed in the dashboard.

use std::{
    ffi::OsString,
    fs,
    net::SocketAddr,
    num::{NonZeroU16, NonZeroUsize},
    path::{Path, PathBuf},
    sync::Arc,
};

use config::{ConfigError, File, FileFormat};
use ipnet::IpNet;
use mailculvert_crypto::Secret;
use mailculvert_domain::submission::DomainName;
use serde::Deserialize;
use url::Url;

use crate::Fatal;

const PREFIX: &str = "MAILCULVERT_";
/// Names the file itself, so it is not a key.
pub const FILE_VARIABLE: &str = "MAILCULVERT_CONFIG";
const MAX_WORKERS: usize = 1024;

/// Mail servers introduce themselves with a full name, which `localhost` is not.
const LOCAL_NAME: &str = "mailculvert.localhost";

const DEFAULTS: &[(&str, &str)] = &[
    ("data_dir", "/data"),
    ("key_dir", "/keys"),
    ("http_listen", "0.0.0.0:8080"),
    ("smtp_listen", "0.0.0.0:2525"),
    ("smtps_listen", "0.0.0.0:4650"),
    ("public_host", LOCAL_NAME),
    ("public_url", "http://localhost:8080"),
    ("public_smtp_port", "2525"),
    ("public_smtps_port", "4650"),
    ("disk_reserve_mb", "512"),
    ("workers", "32"),
    ("log_level", "info"),
    ("log_format", "auto"),
];

/// Shown by `mailculvert serve --help`.
pub const HELP: &str = "\
Keys of the TOML file. Each can also be given as a variable, such as MAILCULVERT_DATA_DIR.
  data_dir            /data            database, large bodies, generated certificate
  key_dir             /keys            master keys; back them up separately
  http_listen         0.0.0.0:8080     dashboard and API
  smtp_listen         0.0.0.0:2525     SMTP with STARTTLS
  smtps_listen        0.0.0.0:4650     SMTP with TLS from the start
  public_host         localhost        full name of this gateway, also in its certificate
  public_url          http://localhost:8080
                                       address of the dashboard in the browser; passkeys and
                                       invitations belong to it, and need a name, not an IP address
  public_smtp_port    2525             ports that applications connect to
  public_smtps_port   4650
  tls_certificate     generated        PEM file, read again when it changes
  tls_private_key                      PEM file
  database_url        SQLite           postgres:// or mysql://. The certificate of the server must be
                                       valid for its name, except on this machine. For an authority of
                                       your own add sslrootcert=FILE (PostgreSQL) or ssl-ca=FILE (MySQL).
                                       To do without the check, write sslmode=require or
                                       ssl-mode=REQUIRED
  database_url_file                    file that holds the URL
  backup_dir          data_dir/backups where backups are written; use another disk if you can
  metrics_database_url                 the same for the metrics; leave it out for
                                       a file in data_dir. A move in the dashboard goes before it
  metrics_database_url_file            file that holds the URL
  accept_migration                     schema version that an upgrade may bring PostgreSQL or MySQL to,
                                       once you have a backup
  disk_reserve_mb     512              refuse mail below this free space; 0 turns it off
  workers             32               messages that are routed at the same time
  trusted_proxies     none             networks whose X-Forwarded-* headers are believed
  log_level           info             error, warn, info, debug, trace
  log_format          auto             json, text; auto is text on a terminal";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Auto,
    Json,
    Text,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    data_dir: PathBuf,
    key_dir: PathBuf,
    http_listen: SocketAddr,
    smtp_listen: SocketAddr,
    smtps_listen: SocketAddr,
    public_host: DomainName,
    public_url: String,
    public_smtp_port: NonZeroU16,
    public_smtps_port: NonZeroU16,
    tls_certificate: Option<PathBuf>,
    tls_private_key: Option<PathBuf>,
    database_url: Option<String>,
    database_url_file: Option<PathBuf>,
    metrics_database_url: Option<String>,
    metrics_database_url_file: Option<PathBuf>,
    backup_dir: Option<PathBuf>,
    accept_migration: Option<i64>,
    disk_reserve_mb: u32,
    workers: NonZeroUsize,
    #[serde(default)]
    trusted_proxies: Vec<IpNet>,
    log_level: LogLevel,
    log_format: LogFormat,
}

/// Deliberately without `Debug`.
pub enum Database {
    /// In the data directory.
    Sqlite,
    Postgres(Secret<String>),
    MySql(Secret<String>),
}

pub struct CertificateFiles {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
}

/// Checked. Deliberately without `Debug`.
pub struct Config {
    pub data_dir: PathBuf,
    pub key_dir: PathBuf,
    pub http_listen: SocketAddr,
    pub smtp_listen: SocketAddr,
    pub smtps_listen: SocketAddr,
    pub public_host: DomainName,
    /// Where people open the dashboard. Has no path.
    pub public_url: Url,
    pub public_smtp_port: u16,
    pub public_smtps_port: u16,
    /// `None` for a generated certificate.
    pub certificate: Option<CertificateFiles>,
    pub database: Database,
    /// Where metrics are, unless they are a file in the data directory.
    pub metrics_database: Option<Arc<Secret<String>>>,
    pub backup_dir: PathBuf,
    /// The schema version that a server database may be changed to.
    pub accept_migration: Option<i64>,
    pub disk_reserve_bytes: u64,
    pub workers: usize,
    pub trusted_proxies: Vec<IpNet>,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
}

impl Config {
    /// What applications connect to. Not every system resolves names below `localhost`.
    pub fn smtp_host(&self) -> &str {
        match self.public_host.as_str() {
            LOCAL_NAME => "localhost",
            name => name,
        }
    }

    /// `file` must exist when it is given.
    pub fn load(file: Option<&Path>) -> Result<Self, Fatal> {
        Self::read(file, std::env::vars_os())
    }

    fn read(
        file: Option<&Path>,
        variables: impl Iterator<Item = (OsString, OsString)>,
    ) -> Result<Self, Fatal> {
        let keys = merge(file, variables).map_err(|error| {
            let error = match error {
                // The parser quotes the line after the first one, and it can hold a password.
                ConfigError::FileParse { cause, .. } => {
                    cause.to_string().lines().next().unwrap_or_default().into()
                }
                other => other.to_string(),
            };
            Fatal::new(format!("the configuration is not valid: {error}"))
        })?;
        Self::check(keys)
    }

    fn check(keys: Keys) -> Result<Self, Fatal> {
        let certificate = match (keys.tls_certificate, keys.tls_private_key) {
            (Some(certificate), Some(private_key)) => Some(CertificateFiles {
                certificate,
                private_key,
            }),
            (None, None) => None,
            (Some(_), None) => return Err(invalid("tls_private_key", "is missing")),
            (None, Some(_)) => return Err(invalid("tls_certificate", "is missing")),
        };
        let url = secret_or_file(
            ("database_url", "database_url_file"),
            keys.database_url,
            keys.database_url_file,
        )?;
        let metrics = secret_or_file(
            ("metrics_database_url", "metrics_database_url_file"),
            keys.metrics_database_url,
            keys.metrics_database_url_file,
        )?;
        let is_server = |url: &String| {
            let schemes = ["postgres://", "postgresql://", "mysql://"];
            schemes.iter().any(|scheme| url.starts_with(scheme))
        };
        if metrics.as_ref().is_some_and(|url| !is_server(url)) {
            let problem = "must start with postgres:// or mysql://; leave it out for SQLite";
            return Err(invalid("metrics_database_url", problem));
        }
        let database = match url {
            None => Database::Sqlite,
            Some(url) if url.starts_with("postgres://") || url.starts_with("postgresql://") => {
                Database::Postgres(Secret::new(url))
            }
            Some(url) if url.starts_with("mysql://") => Database::MySql(Secret::new(url)),
            Some(_) => {
                let problem = "must start with postgres:// or mysql://; leave it out for SQLite";
                return Err(invalid("database_url", problem));
            }
        };
        if keys.workers.get() > MAX_WORKERS {
            return Err(invalid("workers", "must be from 1 to 1024"));
        }
        for (key, path) in [("data_dir", &keys.data_dir), ("key_dir", &keys.key_dir)] {
            if !path.is_absolute() {
                return Err(invalid(key, "must be an absolute path"));
            }
        }
        if keys.data_dir == keys.key_dir {
            return Err(invalid("key_dir", "must not be the data directory"));
        }
        let backup_dir = keys
            .backup_dir
            .unwrap_or_else(|| keys.data_dir.join("backups"));
        if !backup_dir.is_absolute() {
            return Err(invalid("backup_dir", "must be an absolute path"));
        }
        if backup_dir.starts_with(&keys.key_dir) {
            return Err(invalid("backup_dir", "must not be in the key directory"));
        }
        let public_url = Url::parse(&keys.public_url).ok().filter(|url| {
            let is_web = matches!(url.scheme(), "http" | "https") && url.has_host();
            // Anything but the origin would be lost: every link has a path of its own.
            is_web && url.as_str() == format!("{}/", url.origin().ascii_serialization())
        });
        let public_url = public_url.ok_or_else(|| {
            let problem = "must be an address without a path, such as https://mail.example.com";
            invalid("public_url", problem)
        })?;
        Ok(Self {
            data_dir: keys.data_dir,
            key_dir: keys.key_dir,
            http_listen: keys.http_listen,
            smtp_listen: keys.smtp_listen,
            smtps_listen: keys.smtps_listen,
            public_host: keys.public_host,
            public_url,
            public_smtp_port: keys.public_smtp_port.get(),
            public_smtps_port: keys.public_smtps_port.get(),
            certificate,
            database,
            metrics_database: metrics.map(|url| Arc::new(Secret::new(url))),
            backup_dir,
            accept_migration: keys.accept_migration,
            disk_reserve_bytes: u64::from(keys.disk_reserve_mb) * 1024 * 1024,
            workers: keys.workers.get(),
            trusted_proxies: keys.trusted_proxies,
            log_level: keys.log_level,
            log_format: keys.log_format,
        })
    }
}

fn invalid(key: &str, problem: &str) -> Fatal {
    Fatal::new(format!("the configuration is not valid: {key} {problem}"))
}

fn secret_or_file(
    (key, file_key): (&str, &str),
    value: Option<String>,
    file: Option<PathBuf>,
) -> Result<Option<String>, Fatal> {
    match (value, file) {
        (Some(_), Some(_)) => Err(invalid(file_key, &format!("cannot be used with {key}"))),
        (value, None) => Ok(value),
        (None, Some(path)) => read_secret(file_key, &path).map(Some),
    }
}

fn read_secret(key: &str, path: &Path) -> Result<String, Fatal> {
    let text = fs::read_to_string(path)
        .map_err(|error| Fatal::caused(format!("the file named by {key} cannot be read"), error))?;
    Ok(text.trim_end().to_owned())
}

fn merge(
    file: Option<&Path>,
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> Result<Keys, ConfigError> {
    let mut merged = config::Config::builder();
    for (key, value) in DEFAULTS {
        merged = merged.set_default(*key, *value)?;
    }
    if let Some(file) = file {
        merged = merged.add_source(File::from(file).format(FileFormat::Toml));
    }
    for (name, value) in variables {
        let Some(name) = name.to_str().filter(|name| *name != FILE_VARIABLE) else {
            continue;
        };
        let Some(key) = name.strip_prefix(PREFIX) else {
            continue;
        };
        let value = value
            .into_string()
            .map_err(|_| ConfigError::Message(format!("{name} is not text")))?;
        // Compose passes a variable without a value as an empty one.
        if value.is_empty() {
            continue;
        }
        let key = key.to_ascii_lowercase();
        merged = if key == "trusted_proxies" {
            let networks: Vec<_> = value.split(',').map(str::trim).collect();
            merged.set_override(key, networks)?
        } else {
            merged.set_override(key, value)?
        };
    }
    merged.build()?.try_deserialize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(file: Option<&Path>, variables: &[(&str, &str)]) -> Result<Config, String> {
        let variables = variables.iter().map(|(k, v)| ((*k).into(), (*v).into()));
        Config::read(file, variables).map_err(|error| error.to_string())
    }

    #[test]
    fn the_public_url_is_an_origin() {
        let read = |url| read(None, &[("MAILCULVERT_PUBLIC_URL", url)]);
        for good in ["https://mail.example.com", "http://localhost:8080/"] {
            assert!(read(good).is_ok(), "{good}");
        }
        for bad in [
            "mail.example.com",
            "ftp://mail.example.com",
            "https://mail.example.com/app",
            "https://mail.example.com/?a=b",
            "https://ann:pw@mail.example.com",
        ] {
            let error = read(bad).err().unwrap();
            assert!(error.contains("public_url"), "{bad}: {error}");
        }
    }

    #[test]
    fn works_without_a_file_or_variables() {
        let config = read(None, &[("PATH", "/bin")]).unwrap();
        assert_eq!(config.data_dir, Path::new("/data"));
        assert_eq!(config.http_listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(config.log_level, LogLevel::Info);
        assert!(matches!(config.database, Database::Sqlite));
    }

    #[test]
    fn variables_win_over_the_file_and_the_file_over_defaults() {
        let directory = crate::testing::directory("config-order");
        let file = directory.join("mailculvert.toml");
        let text =
            "workers = 4\npublic_host = 'file.example.com'\ntrusted_proxies = ['10.0.0.0/8']\n";
        fs::write(&file, text).unwrap();
        let variables = [
            ("MAILCULVERT_CONFIG", "ignored"),
            ("MAILCULVERT_WORKERS", "5"),
            ("MAILCULVERT_LOG_LEVEL", ""),
        ];
        let config = read(Some(&file), &variables).unwrap();
        assert_eq!(config.workers, 5);
        assert_eq!(config.public_host.as_str(), "file.example.com");
        assert_eq!(config.trusted_proxies, ["10.0.0.0/8".parse().unwrap()]);
        assert_eq!(config.log_level, LogLevel::Info);

        let networks = [("MAILCULVERT_TRUSTED_PROXIES", "10.0.0.0/8, fd00::/8")];
        assert_eq!(read(None, &networks).unwrap().trusted_proxies.len(), 2);
    }

    #[test]
    fn an_error_names_the_key() {
        for (name, value, key) in [
            ("MAILCULVERT_DATA_DRI", "/data", "data_dri"),
            ("MAILCULVERT_DATA_DIR", "data", "data_dir"),
            ("MAILCULVERT_KEY_DIR", "/data", "key_dir"),
            ("MAILCULVERT_HTTP_LISTEN", "8080", "http_listen"),
            ("MAILCULVERT_PUBLIC_HOST", "not a host", "public_host"),
            ("MAILCULVERT_PUBLIC_SMTP_PORT", "0", "public_smtp_port"),
            ("MAILCULVERT_WORKERS", "0", "workers"),
            ("MAILCULVERT_WORKERS", "5000", "workers"),
            (
                "MAILCULVERT_TRUSTED_PROXIES",
                "10.0.0.0/8,x",
                "trusted_proxies",
            ),
            ("MAILCULVERT_LOG_LEVEL", "loud", "log_level"),
            ("MAILCULVERT_DISK_RESERVE_MB", "-1", "disk_reserve_mb"),
            (
                "MAILCULVERT_TLS_CERTIFICATE",
                "/cert.pem",
                "tls_private_key",
            ),
            (
                "MAILCULVERT_DATABASE_URL",
                "oracle://u:hunter2@h",
                "database_url",
            ),
            (
                "MAILCULVERT_METRICS_DATABASE_URL",
                "sqlite:hunter2.db",
                "metrics_database_url",
            ),
            (
                "MAILCULVERT_DATABASE_URL_FILE",
                "/does/not/exist",
                "database_url_file",
            ),
        ] {
            let error = read(None, &[(name, value)]).err().unwrap();
            assert!(error.contains(key), "{name}: {error}");
            assert!(!error.contains("hunter2"));
        }
    }

    #[test]
    fn a_file_error_does_not_quote_the_file() {
        let directory = crate::testing::directory("config-quote");
        let file = directory.join("mailculvert.toml");
        fs::write(&file, "database_url = \"mysql://u:hunter2@h\n").unwrap();
        let error = read(Some(&file), &[]).err().unwrap();
        assert!(error.contains("line 1"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
        assert!(read(Some(&directory.join("absent.toml")), &[]).is_err());
    }
}
