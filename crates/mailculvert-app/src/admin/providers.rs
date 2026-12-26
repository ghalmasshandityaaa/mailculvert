//! What the dashboard needs to know to configure an account of each provider.

mod brevo;
mod gmail;
mod mailersend;
mod mailgun;
mod mailjet;
mod mailpit;
mod microsoft365;
mod postmark;
mod resend;
mod sendgrid;
mod ses;
mod smtp;
mod smtp2go;

use mailculvert_crypto::Secret;
use mailculvert_domain::routing::AccountKind;
use serde_json::{Map, Value};
use x509_parser::pem::Pem;

use super::SecretSettings;
use crate::identity::FieldError;

/// Room for a list of ARNs.
const MAX_TEXT: usize = 1000;
const MAX_SECRET: usize = 4096;
const MAX_CERTIFICATES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    /// A TCP port, the only number any provider asks for so far.
    Port,
    /// Value and label.
    Select(&'static [(&'static str, &'static str)]),
    /// PEM, the only value with more than one line.
    Certificates,
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
    pub required: bool,
    pub secret: bool,
    /// The choice of [`TRANSPORT`] that the field exists for; `None` for every one.
    pub transport: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
pub struct UsageApi {
    /// What the credentials need for it beyond sending, in words. Then it is off until somebody turns it on.
    pub permission: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
pub struct ProviderManifest {
    pub kind: &'static str,
    pub name: &'static str,
    pub transports: &'static [&'static str],
    pub fields: &'static [Field],
    pub capture_only: bool,
    pub verification: &'static str,
    /// The HTTP connection can ask how much the provider counts as used.
    pub usage: Option<UsageApi>,
    /// Settings that the operator cannot choose.
    fixed: &'static [(&'static str, &'static str)],
}

// Building blocks for the forms.

const fn required(name: &'static str, label: &'static str, kind: FieldKind) -> Field {
    Field {
        name,
        label,
        kind,
        required: true,
        secret: false,
        transport: None,
    }
}

impl Field {
    const fn optional(self) -> Self {
        Self {
            required: false,
            ..self
        }
    }

    const fn secret(self) -> Self {
        Self {
            secret: true,
            ..self
        }
    }
}

const HOST: Field = required("host", "Host", FieldKind::Text);
const PORT: Field = required("port", "Port", FieldKind::Port);
/// For a provider that offers both.
const TRANSPORT: Field = required(
    "transport",
    "Connection",
    FieldKind::Select(&[("http", "HTTP API"), ("smtp", "SMTP")]),
);

/// One line per provider, in the order the dashboard shows them.
pub const PROVIDERS: &[ProviderManifest] = &[
    smtp::FORM,
    ses::FORM,
    resend::FORM,
    gmail::FORM,
    microsoft365::FORM,
    mailgun::FORM,
    sendgrid::FORM,
    brevo::FORM,
    postmark::FORM,
    mailjet::FORM,
    smtp2go::FORM,
    mailersend::FORM,
    mailpit::FORM,
];

impl ProviderManifest {
    pub fn find(kind: &str) -> Option<&'static Self> {
        PROVIDERS.iter().find(|manifest| manifest.kind == kind)
    }

    /// Whether the value of this setting is no choice.
    pub(crate) fn fixes(&self, setting: &str) -> bool {
        self.fixed.iter().any(|(name, _)| *name == setting)
    }

    pub const fn account_kind(&self) -> AccountKind {
        if self.capture_only {
            AccountKind::CaptureOnly
        } else {
            AccountKind::Live
        }
    }

    /// The fields that exist for the transport that these settings choose.
    pub(crate) fn fields_for(
        &self,
        settings: &Map<String, Value>,
    ) -> impl Iterator<Item = &'static Field> + use<> {
        let transport = settings.get(TRANSPORT.name).and_then(Value::as_str);
        let transport = transport.map(str::to_owned);
        let fields = self.fields.iter();
        fields.filter(move |field| {
            field.transport.is_none() || field.transport == transport.as_deref()
        })
    }

    /// Checks the settings and secrets of a request against the fields. The errors never repeat a
    /// value, because a secret may have been put into the wrong place.
    pub(crate) fn check(
        &self,
        settings: &Map<String, Value>,
        mut secrets: Vec<(String, Secret<String>)>,
        errors: &mut Vec<FieldError>,
    ) -> (Map<String, Value>, SecretSettings) {
        let mut checked = Map::new();
        let mut kept = SecretSettings::new();
        for field in self.fields_for(settings) {
            let group = if field.secret { "secrets" } else { "settings" };
            let path = format!("{group}.{}", field.name);
            if field.secret {
                match secrets.iter().position(|(name, _)| name == field.name) {
                    Some(at) => {
                        let secret = secrets.swap_remove(at).1;
                        let text = secret.expose();
                        if text.is_empty()
                            || text.len() > MAX_SECRET
                            || text.contains(char::is_control)
                        {
                            errors.push(FieldError::new(path, "invalid", "This is not valid."));
                        } else {
                            kept.push((field.name, secret));
                        }
                    }
                    None if field.required => errors.push(missing(path)),
                    None => {}
                }
                continue;
            }
            match settings.get(field.name) {
                Some(value) if field.accepts(value) => {
                    checked.insert(field.name.to_owned(), value.clone());
                }
                Some(_) => errors.push(FieldError::new(path, "invalid", field.expectation())),
                None if field.required => errors.push(missing(path)),
                None => {}
            }
        }
        let is_setting = |name: &String| {
            let mut fields = self.fields_for(settings);
            fields.any(|field| !field.secret && field.name == name.as_str())
        };
        if !settings.keys().all(is_setting) {
            errors.push(FieldError::new(
                "settings",
                "unknown_field",
                "There is a setting that this provider does not have. Secrets go into secrets.",
            ));
        }
        if !secrets.is_empty() {
            errors.push(FieldError::new(
                "secrets",
                "unknown_field",
                "There is a secret that this provider does not have.",
            ));
        }
        for (name, value) in self.fixed {
            checked.insert((*name).to_owned(), Value::from(*value));
        }
        (checked, kept)
    }
}

fn missing(path: String) -> FieldError {
    FieldError::new(path, "required", "This is required.")
}

/// At least one certificate, and nothing else in PEM form, such as a private key.
fn are_certificates(text: &str) -> bool {
    let mut blocks = Pem::iter_from_buffer(text.as_bytes()).peekable();
    blocks.peek().is_some()
        && blocks.all(|block| {
            block.is_ok_and(|block| block.label == "CERTIFICATE" && block.parse_x509().is_ok())
        })
}

impl Field {
    fn accepts(&self, value: &Value) -> bool {
        match self.kind {
            FieldKind::Port => value.as_u64().is_some_and(|n| (1..=65_535).contains(&n)),
            FieldKind::Select(options) => value
                .as_str()
                .is_some_and(|text| options.iter().any(|(option, _)| *option == text)),
            FieldKind::Text => value.as_str().is_some_and(|text| {
                (1..=MAX_TEXT).contains(&text.len()) && !text.contains(char::is_control)
            }),
            FieldKind::Certificates => value
                .as_str()
                .is_some_and(|text| text.len() <= MAX_CERTIFICATES && are_certificates(text)),
        }
    }

    const fn expectation(&self) -> &'static str {
        match self.kind {
            FieldKind::Port => "A port is a number from 1 to 65535.",
            FieldKind::Select(_) => "This is not one of the options.",
            FieldKind::Text => "This has 1 to 1000 characters, without control characters.",
            FieldKind::Certificates => {
                "This is a list of valid certificates in PEM form, without a private key."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn check(kind: &str, settings: &Value, secrets: &[(&str, &str)]) -> Result<Value, Vec<String>> {
        let secrets = secrets.iter();
        let secrets = secrets.map(|(n, v)| ((*n).to_owned(), Secret::new((*v).to_owned())));
        let mut errors = Vec::new();
        let manifest = ProviderManifest::find(kind).unwrap();
        let (settings, _) = manifest.check(
            settings.as_object().unwrap(),
            secrets.collect(),
            &mut errors,
        );
        if errors.is_empty() {
            Ok(Value::Object(settings))
        } else {
            Err(errors.into_iter().map(|e| e.path).collect())
        }
    }

    #[test]
    fn settings_follow_the_manifest() {
        let good = json!({ "host": "mx.example.com", "port": 465, "tls": "implicit" });
        assert_eq!(check("smtp", &good, &[("password", "x")]), Ok(good.clone()));
        for (settings, path) in [
            (json!({ "port": 465, "tls": "implicit" }), "settings.host"),
            (
                json!({ "host": "h", "port": 0, "tls": "implicit" }),
                "settings.port",
            ),
            (
                json!({ "host": "h", "port": "465", "tls": "implicit" }),
                "settings.port",
            ),
            (
                json!({ "host": "h", "port": 465, "tls": "maybe" }),
                "settings.tls",
            ),
            (
                json!({ "host": "h\r\n", "port": 465, "tls": "implicit" }),
                "settings.host",
            ),
            (
                json!({ "host": "h", "port": 465, "tls": "implicit", "password": "x" }),
                "settings",
            ),
        ] {
            assert_eq!(check("smtp", &settings, &[]), Err(vec![path.to_owned()]));
        }
        assert_eq!(
            check("smtp", &good, &[("token", "x")]),
            Err(vec!["secrets".to_owned()])
        );
    }

    /// Of nobody, and valid until 2126.
    const AUTHORITY: &str = "-----BEGIN CERTIFICATE-----
MIIBezCCASGgAwIBAgIUPvCLZPMx6XP4fo4o/WUJC9w6gIcwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHVGVzdCBDQTAgFw0yNjEyMjYwODQ1MjVaGA8yMTI2MTIwMjA4
NDUyNVowEjEQMA4GA1UEAwwHVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABKpjrbaDLv92nZAIxmPvVOwk/F1i9OdJLRTpS7mjjx1u9JH7Jg+g+/SfFk63
Lox7DqPl2ryJIKzs05KebmWF7WijUzBRMB0GA1UdDgQWBBRsYDosMCPCorqXwRhq
2+2ugx15uDAfBgNVHSMEGDAWgBRsYDosMCPCorqXwRhq2+2ugx15uDAPBgNVHRMB
Af8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIG2knPeSdJ3T/IYG08AR1Mm6BwLs
svfzAWPOT9paPM+eAiEAyyHdKBEC6LxOmTMaC+Cq5HHsgyggYSN/OJ1eTj/x7cI=
-----END CERTIFICATE-----
";

    #[test]
    fn certificate_authorities_are_whole_certificates_and_nothing_else() {
        let with = |pem: &str| {
            let settings = json!({ "host": "mx.example.com", "port": 465, "tls": "implicit",
                "certificate_authorities": pem });
            check("smtp", &settings, &[])
        };
        for good in [
            AUTHORITY.to_owned(),
            AUTHORITY.replace('\n', "\r\n"),
            format!("The office\n{AUTHORITY}{AUTHORITY}"),
        ] {
            assert!(with(&good).is_ok(), "{good}");
        }
        let block = |label: &str, body: &str| {
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        for bad in [
            String::new(),
            "canary".to_owned(),
            AUTHORITY.replace("MIIB", "M!IB"),
            AUTHORITY.replace("-----END CERTIFICATE-----", ""),
            block("CERTIFICATE", "Y2FuYXJ5"),
            format!("{AUTHORITY}{}", block("CERTIFICATE", "Y2FuYXJ5")),
            format!("{AUTHORITY}{}", block("PRIVATE KEY", "Y2FuYXJ5")),
            AUTHORITY.repeat(MAX_CERTIFICATES / AUTHORITY.len() + 1),
        ] {
            let paths = Err(vec!["settings.certificate_authorities".to_owned()]);
            assert_eq!(with(&bad), paths, "{bad}");
        }
    }

    #[test]
    fn a_field_of_one_transport_is_unknown_to_the_other() {
        const FORM: ProviderManifest = ProviderManifest {
            fields: &[
                TRANSPORT,
                Field {
                    transport: Some("smtp"),
                    ..PORT
                },
            ],
            ..resend::FORM
        };
        for (settings, wrong) in [
            (json!({ "transport": "http" }), None),
            (json!({ "transport": "smtp", "port": 587 }), None),
            (json!({ "transport": "smtp" }), Some("settings.port")),
            (
                json!({ "transport": "http", "port": 587 }),
                Some("settings"),
            ),
            (json!({}), Some("settings.transport")),
        ] {
            let mut errors = Vec::new();
            FORM.check(settings.as_object().unwrap(), Vec::new(), &mut errors);
            let paths: Vec<_> = errors.iter().map(|e| e.path.as_str()).collect();
            assert_eq!(paths, wrong.into_iter().collect::<Vec<_>>(), "{settings}");
        }
    }

    #[test]
    fn every_form_is_consistent() {
        for (index, form) in PROVIDERS.iter().enumerate() {
            let kind = form.kind;
            assert!(kind.parse::<mailculvert_domain::quota::Provider>().is_ok());
            assert!(PROVIDERS[..index].iter().all(|p| p.kind != kind), "{kind}");
            let chooses = form.fields.iter().any(|f| f.name == TRANSPORT.name);
            assert_eq!(chooses, form.transports.len() > 1, "{kind}");
            for (index, field) in form.fields.iter().enumerate() {
                let name = field.name;
                let before = &form.fields[..index];
                assert!(before.iter().all(|f| f.name != name), "{kind}.{name}");
                let known = |transport| form.transports.contains(&transport);
                assert!(field.transport.is_none_or(known), "{kind}.{name}");
            }
        }
    }

    #[test]
    fn mailpit_is_always_plain_text() {
        let settings = json!({ "host": "mailpit", "port": 1025 });
        assert_eq!(
            check("mailpit", &settings, &[]),
            Ok(json!({ "host": "mailpit", "port": 1025, "tls": "none" }))
        );
        assert_eq!(
            check("mailpit", &json!({}), &[]),
            Ok(json!({ "tls": "none" }))
        );
    }
}
