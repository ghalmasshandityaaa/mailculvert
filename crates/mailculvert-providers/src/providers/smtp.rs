//! Accounts that speak SMTP: any server, and Mailpit.

use std::sync::Arc;

use mailculvert_app::{admin::ALLOW_INTERNAL, ports::TransportKind, runtime::Manifest};
use mailculvert_domain::quota::{Charge, ChargeBasis, ChargingRule};
use mailculvert_smtp::client::{InvalidAccount, Login, Security, SmtpAccount, SmtpTransport};
use rustls::pki_types::{CertificateDer, pem::PemObject};

use super::{
    Connected, Context, Fields, InvalidSettings, Kind, REQUIRED, cautious, invalid,
    webhook::Webhook,
};
use crate::egress::{host_text, parse_host};

pub(super) const KIND: Kind = Kind {
    code: "smtp",
    // Nobody knows the vendor behind a generic server. It states its size limit in its greeting,
    // and the transport checks that.
    manifest: |transport| (transport == TransportKind::Smtp).then(cautious),
    connect: |_, fields, context| Settings::parse(fields)?.connect(context),
    webhook: Webhook::None,
};

pub(super) const MAILPIT: Kind = Kind {
    code: "mailpit",
    manifest: |transport| {
        (transport == TransportKind::Smtp).then(|| Manifest {
            max_size: Some(50 * 1024 * 1024),
            charging: ChargingRule {
                basis: ChargeBasis::PerMessage,
                rejected: Charge::Free,
                failed: Charge::Free,
            },
            capture_only: true,
            ..cautious()
        })
    },
    connect: |_, fields, context| Settings::parse_mailpit(fields)?.connect(context),
    webhook: Webhook::None,
};

struct Settings {
    host: String,
    port: u16,
    security: Security,
    authorities: Vec<CertificateDer<'static>>,
    login: Option<Login>,
    allows_internal: bool,
}

const AUTHORITIES: InvalidSettings = invalid(
    "settings.certificate_authorities",
    "this is not a list of valid certificates",
);

/// Never empty: the client would then trust the public authorities.
fn authorities(pem: &str) -> Result<Vec<CertificateDer<'static>>, InvalidSettings> {
    let list = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<Vec<_>, _>>();
    let list = list.ok().filter(|list| !list.is_empty());
    list.ok_or(AUTHORITIES)
}

impl Settings {
    fn parse(mut fields: Fields) -> Result<Self, InvalidSettings> {
        const TLS: &str = "settings.tls";
        let host = fields.required_text("host", "settings.host")?;
        let port = fields.port()?;
        let security = match fields.text("tls", TLS)?.as_deref() {
            Some("implicit") => Security::ImplicitTls,
            Some("starttls") => Security::StartTls,
            Some("none") => Security::InternalPlaintext,
            Some(_) => return Err(invalid(TLS, "this is not one of the options")),
            None => return Err(invalid(TLS, REQUIRED)),
        };
        let pem = fields.text("certificate_authorities", AUTHORITIES.field)?;
        let authorities = pem.as_deref().map(authorities).transpose()?;
        let username = fields.text("username", "settings.username")?;
        let login = match (username, fields.secret("password")) {
            (Some(username), Some(password)) => Some(Login::Password { username, password }),
            (None, None) => None,
            (Some(_), None) => return Err(invalid("secrets.password", REQUIRED)),
            (None, Some(_)) => return Err(invalid("settings.username", REQUIRED)),
        };
        let settings = Self {
            host,
            port: port.ok_or(invalid("settings.port", REQUIRED))?,
            security,
            authorities: authorities.unwrap_or_default(),
            login,
            allows_internal: fields.flag(ALLOW_INTERNAL, "settings.allow_internal_destination")?,
        };
        fields.finish()?;
        Ok(settings)
    }

    fn parse_mailpit(mut fields: Fields) -> Result<Self, InvalidSettings> {
        let host = fields.text("host", "settings.host")?;
        let settings = Self {
            host: host.unwrap_or_else(|| "mailpit".to_owned()),
            port: fields.port()?.unwrap_or(1025),
            security: Security::InternalPlaintext,
            authorities: Vec::new(),
            login: None,
            allows_internal: fields.flag(ALLOW_INTERNAL, "settings.allow_internal_destination")?,
        };
        // Stored by the administration, which does not let anyone choose it.
        if fields
            .text("tls", "settings.tls")?
            .is_some_and(|tls| tls != "none")
        {
            return Err(invalid(
                "settings.tls",
                "Mailpit is used without encryption",
            ));
        }
        fields.finish()?;
        Ok(settings)
    }

    /// The allowance covers the host and port of this account and is known to its transport only.
    fn connect(self, context: &Context) -> Connected {
        const HOST: InvalidSettings =
            invalid("settings.host", "this is not a valid name or address");
        // The certificate must be valid for the host that the policy checks, not for another
        // spelling of it.
        let host = host_text(&parse_host(&self.host).map_err(|_| HOST)?);
        let egress = if self.allows_internal {
            context
                .egress
                .allowing(&host, self.port)
                .map_err(|_| HOST)?
        } else {
            context.egress.clone()
        };
        let is_private = !self.authorities.is_empty();
        let account = SmtpAccount {
            host,
            port: self.port,
            security: self.security,
            authorities: self.authorities,
            login: self.login,
            hello: context.hello.clone(),
            max_connections: context.max_connections,
        };
        let transport = SmtpTransport::new(account, Arc::new(egress)).map_err(|e| match e {
            InvalidAccount::Host(_) => HOST,
            InvalidAccount::LoginWithoutTls => {
                invalid("settings.tls", "sign-in needs an encrypted connection")
            }
            InvalidAccount::Tls(_) if is_private => AUTHORITIES,
            InvalidAccount::Tls(_) => invalid(
                "settings.tls",
                "the system's certificate authorities cannot be read",
            ),
        })?;
        Ok(Arc::new(transport))
    }
}
