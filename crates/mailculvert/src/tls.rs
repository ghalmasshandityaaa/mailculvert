//! The certificate of the TLS listeners: generated on first start, the operator's own files, or from an
//! authority (see [`crate::acme`]).
//!
//! The generated private key is a file with mode 0600 and not sealed with the keyring. Retiring a master
//! key counts the encrypted values in the database only, so a sealed file would become unreadable unnoticed,
//! and clients that trust the certificate would be cut off.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use mailculvert_app::certificate::{CertificateSource, Certified, ServedCertificate};
use mailculvert_domain::time::Timestamp;
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use x509_parser::{extensions::GeneralName, prelude::FromDer as _, prelude::X509Certificate};

use crate::{
    Fatal,
    config::{CertificateFiles, Config},
};

const CHECK_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
enum Unusable {
    #[error("{} cannot be read", .0.display())]
    Unreadable(PathBuf, #[source] rustls::pki_types::pem::Error),
    #[error("{} holds no certificate", .0.display())]
    Empty(PathBuf),
    #[error("certificate and private key do not fit together")]
    Rejected(#[source] rustls::Error),
}

/// Hands out the current certificate. A session keeps the one that it started with.
#[derive(Debug)]
pub struct Certificate {
    certificate: PathBuf,
    private_key: PathBuf,
    current: RwLock<Current>,
}

#[derive(Clone, Debug)]
struct Current {
    key: Arc<CertifiedKey>,
    source: CertificateSource,
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current().key)
    }
}

impl Certified for Certificate {
    fn served(&self) -> ServedCertificate {
        let Current { key, source } = self.current();
        let described = key.cert.first().map(|leaf| describe_der(leaf));
        ServedCertificate {
            source,
            ..described.unwrap_or_else(unknown)
        }
    }
}

const fn unknown() -> ServedCertificate {
    ServedCertificate {
        source: CertificateSource::Managed,
        names: Vec::new(),
        issued_at: None,
        expires_at: None,
    }
}

/// Without what cannot be read. The source is up to the caller.
fn describe_der(leaf: &[u8]) -> ServedCertificate {
    let Ok((_, parsed)) = X509Certificate::from_der(leaf) else {
        return unknown();
    };
    let names = parsed.subject_alternative_name().ok().flatten();
    let names = names.map(|extension| &extension.value.general_names);
    let names = names.into_iter().flatten().filter_map(|name| match name {
        GeneralName::DNSName(name) => Some((*name).to_owned()),
        _ => None,
    });
    let at = |seconds: i64| Some(Timestamp::from_micros(seconds.checked_mul(1_000_000)?));
    ServedCertificate {
        names: names.collect(),
        issued_at: at(parsed.validity().not_before.timestamp()),
        expires_at: at(parsed.validity().not_after.timestamp()),
        ..unknown()
    }
}

/// The first certificate of a PEM text.
pub fn leaf(pem: &[u8]) -> Option<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem).next()?.ok()
}

pub fn describe(pem: &[u8]) -> ServedCertificate {
    leaf(pem).map_or_else(unknown, |leaf| describe_der(&leaf))
}

/// Certificates and their private key in one text.
pub fn read_pem(pem: &[u8]) -> Result<Arc<CertifiedKey>, UnusablePem> {
    let chain = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(pem)?;
    Ok(Arc::new(CertifiedKey::from_der(
        chain,
        key,
        &default_provider(),
    )?))
}

#[derive(Debug, thiserror::Error)]
pub enum UnusablePem {
    #[error("it is not valid PEM")]
    Unreadable(#[from] rustls::pki_types::pem::Error),
    #[error("certificate and private key do not fit together")]
    Rejected(#[from] rustls::Error),
}

fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, Unusable> {
    let unreadable = |error| Unusable::Unreadable(path.to_owned(), error);
    let chain = CertificateDer::pem_file_iter(path).map_err(unreadable)?;
    let chain = chain.collect::<Result<Vec<_>, _>>().map_err(unreadable)?;
    if chain.is_empty() {
        return Err(Unusable::Empty(path.to_owned()));
    }
    Ok(chain)
}

fn read_key(
    chain: Vec<CertificateDer<'static>>,
    path: &Path,
) -> Result<Arc<CertifiedKey>, Unusable> {
    let key = PrivateKeyDer::from_pem_file(path)
        .map_err(|error| Unusable::Unreadable(path.to_owned(), error))?;
    let certified = CertifiedKey::from_der(chain, key, &default_provider());
    certified.map(Arc::new).map_err(Unusable::Rejected)
}

impl Certificate {
    /// Blocks; call it at startup.
    pub fn open(config: &Config) -> Result<Arc<Self>, Fatal> {
        let names = [config.public_host.as_str(), config.smtp_host()];
        Self::load(config.certificate.as_ref(), &config.data_dir, names)
    }

    fn load(
        files: Option<&CertificateFiles>,
        data_dir: &Path,
        names: [&str; 2],
    ) -> Result<Arc<Self>, Fatal> {
        let (certificate, private_key) = match files {
            Some(files) => (files.certificate.clone(), files.private_key.clone()),
            None => {
                let file = generated(data_dir, names).map_err(|error| {
                    Fatal::caused("the TLS certificate cannot be generated", error)
                })?;
                (file.clone(), file)
            }
        };
        let current = read_chain(&certificate).and_then(|chain| read_key(chain, &private_key));
        let current = current.map_err(|error| {
            let advice = if files.is_some() {
                "tls_certificate and tls_private_key cannot be used"
            } else {
                "the generated TLS certificate cannot be used; delete the file to get a new one"
            };
            Fatal::caused(advice, error)
        })?;
        let source = match files {
            Some(_) => CertificateSource::Files,
            None => CertificateSource::Generated,
        };
        Ok(Arc::new(Self {
            certificate,
            private_key,
            current: RwLock::new(Current {
                key: current,
                source,
            }),
        }))
    }

    /// Uses the certificate of an authority from now on. Sessions keep the one that they have.
    pub fn install(&self, pem: &str) -> Result<(), UnusablePem> {
        self.replace(Current {
            key: read_pem(pem.as_bytes())?,
            source: CertificateSource::Managed,
        });
        Ok(())
    }

    /// `protocols` are those that a client can choose from in the handshake (ALPN).
    pub fn server_config(
        self: &Arc<Self>,
        protocols: &[&[u8]],
    ) -> Result<Arc<ServerConfig>, Fatal> {
        let config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|error| Fatal::caused("TLS cannot be set up", error))?;
        let resolver = Arc::clone(self);
        let mut config = config.with_no_client_auth().with_cert_resolver(resolver);
        config.alpn_protocols = protocols.iter().map(|name| name.to_vec()).collect();
        Ok(Arc::new(config))
    }

    fn current(&self) -> Current {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.clone()
    }

    fn replace(&self, new: Current) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = new;
    }

    /// Whether there was a new certificate. While only one of the files is replaced this fails and keeps
    /// the old certificate.
    fn reload(&self) -> Result<bool, Unusable> {
        let chain = read_chain(&self.certificate)?;
        let current = self.current();
        if chain == current.key.cert {
            return Ok(false);
        }
        self.replace(Current {
            key: read_key(chain, &self.private_key)?,
            ..current
        });
        Ok(true)
    }

    /// Follows the files. Not for a gateway whose certificate comes from an authority.
    pub async fn watch(self: Arc<Self>) -> Result<(), Fatal> {
        loop {
            tokio::time::sleep(CHECK_INTERVAL).await;
            let this = Arc::clone(&self);
            match tokio::task::spawn_blocking(move || this.reload()).await {
                Ok(Ok(true)) => tracing::info!(event = "tls.certificate_reloaded"),
                Ok(Ok(false)) => {}
                Ok(Err(error)) => tracing::warn!(event = "tls.certificate_not_reloaded", %error),
                Err(error) => return Err(Fatal::caused("reading the certificate failed", error)),
            }
        }
    }
}

/// One file per public name holds certificate and key, so that neither can exist without the other.
fn generated(data_dir: &Path, [name, alias]: [&str; 2]) -> io::Result<PathBuf> {
    let directory = data_dir.join("tls");
    let path = directory.join(format!("{name}.pem"));
    if path.try_exists()? {
        return Ok(path);
    }
    match DirBuilder::new().mode(0o700).create(&directory) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    let mut names = vec![name.to_owned(), alias.to_owned()];
    names.dedup();
    let new = rcgen::generate_simple_self_signed(names).map_err(io::Error::other)?;
    let temporary = directory.join("tmp");
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let key = zeroize::Zeroizing::new(new.signing_key.serialize_pem());
    file.write_all(new.cert.pem().as_bytes())?;
    file.write_all(key.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, &path)?;
    File::open(&directory)?.sync_all()?;
    File::open(data_dir)?.sync_all()?;
    tracing::info!(event = "tls.certificate_generated", name);
    Ok(path)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_generated_certificate_is_private_and_kept() {
        let data = crate::testing::directory("tls-generated");
        let open = |name| {
            Certificate::load(None, &data, [name; 2])
                .unwrap()
                .current()
                .key
        };
        let first = open("mx.example.com");
        assert_eq!(open("mx.example.com").cert, first.cert);
        assert_ne!(open("other.example.com").cert, first.cert);
        let mode = |path: &str| fs::metadata(data.join(path)).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            (mode("tls"), mode("tls/mx.example.com.pem")),
            (0o700, 0o600)
        );
    }

    #[test]
    fn new_files_are_taken_only_as_a_pair() {
        let data = crate::testing::directory("tls-reload");
        let files = CertificateFiles {
            certificate: data.join("cert.pem"),
            private_key: data.join("key.pem"),
        };
        let issue = || rcgen::generate_simple_self_signed(["mx.example.com".to_owned()]).unwrap();
        let (old, new) = (issue(), issue());
        fs::write(&files.certificate, old.cert.pem()).unwrap();
        fs::write(&files.private_key, old.signing_key.serialize_pem()).unwrap();
        let used = Certificate::load(Some(&files), &data, ["mx.example.com"; 2]).unwrap();
        assert!(!used.reload().unwrap());

        fs::write(&files.certificate, new.cert.pem()).unwrap();
        assert!(matches!(used.reload(), Err(Unusable::Rejected(_))));
        assert_eq!(used.current().key.cert, [old.cert.der().clone()]);
        fs::write(&files.private_key, new.signing_key.serialize_pem()).unwrap();
        assert!(used.reload().unwrap());
        assert_eq!(used.current().key.cert, [new.cert.der().clone()]);
    }

    #[test]
    fn a_managed_certificate_replaces_the_generated_one_and_is_described() {
        let data = crate::testing::directory("tls-managed");
        let used = Certificate::load(None, &data, ["mx.example.com"; 2]).unwrap();
        let served = used.served();
        assert_eq!(served.source, CertificateSource::Generated);
        assert_eq!(served.names, ["mx.example.com"]);

        let names = ["mx.example.com", "smtp.example.com"].map(str::to_owned);
        let new = rcgen::generate_simple_self_signed(names.clone()).unwrap();
        assert!(used.install(&new.cert.pem()).is_err(), "it has no key");
        assert_eq!(used.served(), served);
        let pem = format!("{}{}", new.cert.pem(), new.signing_key.serialize_pem());
        used.install(&pem).unwrap();
        let served = used.served();
        assert_eq!(served.source, CertificateSource::Managed);
        assert_eq!(served.names, names);
        assert!(served.expires_at > served.issued_at);
    }
}
