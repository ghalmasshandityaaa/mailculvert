//! Typed access to the settings of a source, and the way to its server.

use mailculvert_app::{
    admin::ALLOW_INTERNAL,
    sources::{SourceForm, StoredSource},
};
use mailculvert_crypto::Secret;
use mailculvert_providers::egress::{Destination, Egress};

use crate::source::{Outcome, SourceError};

pub(crate) const TLS_FAILED: &str =
    "the TLS handshake failed; the certificate may not be trusted or not be for this host";

pub(crate) struct Settings<'a> {
    form: &'static SourceForm,
    source: &'a StoredSource,
}

impl<'a> Settings<'a> {
    pub fn new(source: &'a StoredSource) -> Outcome<Self> {
        let form = SourceForm::find(&source.record.kind);
        let form = form.ok_or(SourceError::Failed("this kind of source is not known"))?;
        Ok(Self { form, source })
    }

    pub fn optional(&self, name: &'static str) -> Outcome<Option<String>> {
        let settings = &self.source.record.settings;
        self.form
            .read(settings, name)
            .map_err(|problem| SourceError::Settings {
                field: name,
                problem,
            })
    }

    pub fn text(&self, name: &'static str) -> Outcome<String> {
        self.optional(name)?.ok_or(SourceError::Settings {
            field: name,
            problem: "This is required.",
        })
    }

    pub fn number<T: std::str::FromStr>(&self, name: &'static str) -> Outcome<T> {
        self.text(name)?.parse().map_err(|_| SourceError::Settings {
            field: name,
            problem: "This number is not in the allowed range.",
        })
    }

    pub fn secret(&self, name: &'static str) -> Outcome<Secret<String>> {
        let mut secrets = self.source.secrets.iter();
        let found = secrets.find(|(given, _)| given == name);
        let (_, secret) = found.ok_or(SourceError::Settings {
            field: name,
            problem: "This is required.",
        })?;
        Ok(Secret::new(secret.expose().clone()))
    }

    pub fn server(&self) -> Outcome<Server> {
        let allowed = self.source.record.settings.get(ALLOW_INTERNAL);
        Ok(Server {
            host: self.text("host")?,
            port: self.number("port")?,
            encrypted: self.text("tls")? != "none",
            allows_internal: allowed.is_some_and(|allowed| *allowed == true),
            authorities: self.optional("certificate_authorities")?,
        })
    }
}

pub(crate) struct Server {
    /// Also the name that the certificate must have.
    pub host: String,
    pub port: u16,
    pub encrypted: bool,
    pub allows_internal: bool,
    /// PEM, trusted besides the public ones.
    pub authorities: Option<String>,
}

impl Server {
    #[cfg(test)]
    pub fn for_test(host: &str, port: u16, encrypted: bool) -> Self {
        Self {
            host: host.to_owned(),
            port,
            encrypted,
            allows_internal: false,
            authorities: None,
        }
    }

    /// Trusts the public authorities and those of the settings, with the one crypto provider.
    #[cfg(any(feature = "nats", feature = "mqtt", feature = "redis"))]
    pub fn tls_config(&self) -> Outcome<std::sync::Arc<rustls::ClientConfig>> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};

        let invalid = || SourceError::Settings {
            field: "certificate_authorities",
            problem: "This is not a list of valid certificates.",
        };
        let pem = self.authorities.as_deref().unwrap_or_default();
        let authorities = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>();
        let authorities: Vec<_> = authorities.map_err(|_| invalid())?;
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls_platform_verifier::Verifier::new_with_extra_roots(
            authorities,
            std::sync::Arc::clone(&provider),
        );
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| SourceError::Failed("TLS cannot be set up"))?
            .dangerous()
            // Only "dangerous" to the builder: this verifier checks the chain and the name.
            .with_custom_certificate_verifier(std::sync::Arc::new(verifier.map_err(|_| invalid())?))
            .with_no_client_auth();
        Ok(std::sync::Arc::new(config))
    }

    /// Resolves the host and applies the egress policy. The clients open their own sockets, so they get only
    /// these addresses and never look the name up again. Call it before every connection.
    #[cfg(any(
        feature = "kafka",
        feature = "mqtt",
        feature = "nats",
        feature = "outbox",
        feature = "rabbitmq",
        feature = "sqs"
    ))]
    pub async fn check(&self, egress: &Egress) -> Outcome<Vec<std::net::SocketAddr>> {
        Ok(self.policy(egress)?.check(self.destination()).await?)
    }

    pub fn destination(&self) -> Destination<'_> {
        Destination {
            host: &self.host,
            port: self.port,
            internal_only: !self.encrypted,
        }
    }

    /// The policy, with this server allowed if an administrator has approved an internal one.
    pub fn policy(&self, egress: &Egress) -> Outcome<Egress> {
        Ok(if self.allows_internal {
            egress.allowing(&self.host, self.port)?
        } else {
            egress.clone()
        })
    }
}
