//! The fields of each kind of source, as the dashboard shows them.

use mailculvert_crypto::Secret;
use serde_json::{Map, Value};

use super::{jetstream, mqtt, nats, webhook};
use super::{kafka, outbox, rabbitmq, redis, sqs};
use crate::{admin::SecretSettings, identity::FieldError};

const MAX_TEXT: usize = 255;
const MAX_CERTIFICATES: usize = 64 * 1024;
const MAX_SECRET: usize = 4096;
/// PostgreSQL cuts longer names off, and two could then become one.
const MAX_SQL_NAME: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceFieldKind {
    Text,
    /// A table, with or without its schema.
    Table,
    Column,
    Port,
    Seconds {
        min: u64,
        max: u64,
    },
    /// Value and label.
    Select(&'static [(&'static str, &'static str)]),
    /// PEM, the only value with more than one line.
    Certificates,
}

#[derive(Clone, Copy, Debug)]
pub struct SourceField {
    pub name: &'static str,
    pub label: &'static str,
    pub kind: SourceFieldKind,
    pub required: bool,
    pub secret: bool,
    /// What applies when the field is left out.
    pub default: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
pub struct SourceForm {
    pub kind: &'static str,
    pub name: &'static str,
    pub fields: &'static [SourceField],
    /// The fields that say where the messages are. No two sources may agree in all of them.
    pub(super) place: &'static [&'static str],
    /// No two of these may have the same value.
    pub(super) distinct: &'static [&'static str],
    /// Shown next to the form.
    pub advice: &'static str,
    /// Needs the approval of an instance administrator, like an internal address.
    pub reads_local_file: bool,
}

/// One line per kind, in the order the dashboard shows them.
pub const SOURCES: &[SourceForm] = &[
    rabbitmq::FORM,
    nats::FORM,
    jetstream::FORM,
    mqtt::FORM,
    webhook::FORM,
    kafka::FORM,
    redis::FORM,
    sqs::FORM,
    outbox::POSTGRES,
    outbox::MYSQL,
    outbox::SQLITE,
];

pub(super) const fn required(
    name: &'static str,
    label: &'static str,
    kind: SourceFieldKind,
) -> SourceField {
    SourceField {
        name,
        label,
        kind,
        required: true,
        secret: false,
        default: None,
    }
}

impl SourceField {
    pub(super) const fn optional(self) -> Self {
        Self {
            required: false,
            ..self
        }
    }

    pub(super) const fn or(self, default: &'static str) -> Self {
        Self {
            required: false,
            default: Some(default),
            ..self
        }
    }

    pub(super) const fn secret(self) -> Self {
        Self {
            secret: true,
            ..self
        }
    }

    pub(super) fn accepts(&self, value: &Value) -> bool {
        let text = |max: usize, allowed: fn(&str) -> bool| {
            let text = value.as_str();
            text.is_some_and(|text| (1..=max).contains(&text.len()) && allowed(text))
        };
        match self.kind {
            SourceFieldKind::Text => text(MAX_TEXT, |text| !text.contains(char::is_control)),
            SourceFieldKind::Table => value.as_str().is_some_and(is_table_name),
            SourceFieldKind::Column => value.as_str().is_some_and(is_column_name),
            SourceFieldKind::Port => value.as_u64().is_some_and(|n| (1..=65_535).contains(&n)),
            SourceFieldKind::Seconds { min, max } => {
                value.as_u64().is_some_and(|n| (min..=max).contains(&n))
            }
            SourceFieldKind::Select(options) => value
                .as_str()
                .is_some_and(|text| options.iter().any(|(option, _)| *option == text)),
            SourceFieldKind::Certificates => text(MAX_CERTIFICATES, |text| {
                text.contains("-----BEGIN CERTIFICATE-----") && !text.contains("PRIVATE KEY")
            }),
        }
    }

    const fn expectation(&self) -> &'static str {
        match self.kind {
            SourceFieldKind::Text => "This has 1 to 255 characters, without control characters.",
            SourceFieldKind::Table | SourceFieldKind::Column => {
                "A name has up to 63 letters, digits and underscores and does not start with a digit. A \
                 table may have its schema in front, with a dot."
            }
            SourceFieldKind::Port => "A port is a number from 1 to 65535.",
            SourceFieldKind::Seconds { .. } => {
                "This number of seconds is not in the allowed range."
            }
            SourceFieldKind::Select(_) => "This is not one of the options.",
            SourceFieldKind::Certificates => {
                "This is a list of certificates in PEM form, without a private key."
            }
        }
    }
}

/// Such a name needs no escaping inside quotes, so it cannot end a statement and begin another.
pub fn is_column_name(text: &str) -> bool {
    let starts_well = text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    starts_well
        && text.len() <= MAX_SQL_NAME
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Like [`is_column_name`], with at most one schema in front.
pub fn is_table_name(text: &str) -> bool {
    match text.split_once('.') {
        Some((schema, table)) => is_column_name(schema) && is_column_name(table),
        None => is_column_name(text),
    }
}

impl SourceForm {
    pub fn find(kind: &str) -> Option<&'static Self> {
        SOURCES.iter().find(|form| form.kind == kind)
    }

    /// The value of a field, or its default. An error says what is wrong, without the value.
    pub fn read(
        &self,
        settings: &Map<String, Value>,
        name: &str,
    ) -> Result<Option<String>, &'static str> {
        let field = self.fields.iter().find(|field| field.name == name);
        let field = field.ok_or("This kind of source has no such field.")?;
        match settings.get(name) {
            Some(value) if !field.accepts(value) => Err(field.expectation()),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(value) => Ok(Some(value.to_string())),
            None => Ok(field.default.map(str::to_owned)),
        }
    }

    /// Says when a source with these settings loses messages. `None` if it keeps them.
    pub fn loss_warning(&self, settings: &Map<String, Value>) -> Option<&'static str> {
        match self.kind {
            "nats" => Some(nats::LOSS),
            "mqtt" if matches!(self.read(settings, "qos"), Ok(Some(qos)) if qos == "0") => {
                Some(mqtt::LOSS)
            }
            _ => None,
        }
    }

    pub(super) fn place(&self, settings: &Map<String, Value>) -> Vec<Option<String>> {
        let value = |name: &&str| self.read(settings, name).ok().flatten();
        self.place
            .iter()
            .map(|name| value(name).map(|text| text.to_ascii_lowercase()))
            .collect()
    }

    /// The errors never repeat a value or an unknown name, because a secret may have been put into the wrong place.
    pub(super) fn check(
        &self,
        settings: &Map<String, Value>,
        errors: &mut Vec<FieldError>,
    ) -> Map<String, Value> {
        let mut checked = Map::new();
        for field in self.fields.iter().filter(|field| !field.secret) {
            let path = format!("settings.{}", field.name);
            match settings.get(field.name) {
                Some(value) if field.accepts(value) => {
                    checked.insert(field.name.to_owned(), value.clone());
                }
                Some(_) => errors.push(FieldError::new(path, "invalid", field.expectation())),
                None if field.required => errors.push(missing(path)),
                None => {}
            }
        }
        let mut taken = Vec::with_capacity(self.distinct.len());
        for name in self.distinct {
            // The case matters to some databases and not to others.
            let value = self.read(settings, name).ok().flatten();
            let Some(value) = value.map(|text| text.to_ascii_lowercase()) else {
                continue;
            };
            if taken.contains(&value) {
                let path = format!("settings.{name}");
                errors.push(FieldError::new(
                    path,
                    "duplicate",
                    "Another field already has this value.",
                ));
            }
            taken.push(value);
        }
        let is_setting = |name: &String| {
            let mut fields = self.fields.iter();
            fields.any(|field| !field.secret && field.name == name.as_str())
        };
        if !settings.keys().all(is_setting) {
            errors.push(FieldError::new(
                "settings",
                "unknown_field",
                "There is a setting that this kind of source does not have. Secrets go into secrets.",
            ));
        }
        checked
    }

    /// Those that are valid, in the order of the form.
    pub(super) fn check_secrets(
        &self,
        mut secrets: Vec<(String, Secret<String>)>,
        errors: &mut Vec<FieldError>,
    ) -> SecretSettings {
        let mut valid = SecretSettings::new();
        for field in self.fields.iter().filter(|field| field.secret) {
            let Some(at) = secrets.iter().position(|(name, _)| name == field.name) else {
                continue;
            };
            let secret = secrets.swap_remove(at).1;
            let text = secret.expose();
            if text.is_empty() || text.len() > MAX_SECRET || text.contains(char::is_control) {
                let path = format!("secrets.{}", field.name);
                errors.push(FieldError::new(path, "invalid", "This is not valid."));
            } else {
                valid.push((field.name, secret));
            }
        }
        valid
    }

    /// The name as the form has it, if this is one of its secrets.
    pub(super) fn secret_name(&self, name: &str) -> Option<&'static str> {
        let mut fields = self.fields.iter();
        let field = fields.find(|field| field.secret && field.name == name);
        field.map(|field| field.name)
    }

    pub(super) fn require_secrets(&self, given: &[String], errors: &mut Vec<FieldError>) {
        let secrets = self
            .fields
            .iter()
            .filter(|field| field.secret && field.required);
        for field in secrets.filter(|field| !given.iter().any(|name| name == field.name)) {
            let path = format!("secrets.{}", field.name);
            if !errors.iter().any(|error| error.path == path) {
                errors.push(missing(path));
            }
        }
    }
}

fn missing(path: String) -> FieldError {
    FieldError::new(path, "required", "This is required.")
}

// Fields that several kinds share.

pub(super) const HOST: SourceField = required("host", "Host", SourceFieldKind::Text);
pub(super) const USERNAME: SourceField = required("username", "Username", SourceFieldKind::Text);
pub(super) const PASSWORD: SourceField =
    required("password", "Password", SourceFieldKind::Text).secret();
pub(super) const TLS: SourceField = required(
    "tls",
    "Encryption",
    SourceFieldKind::Select(&[
        ("verify", "TLS with a verified certificate"),
        ("none", "None, inside your own network only"),
    ]),
);
pub(super) const AUTHORITIES: SourceField = required(
    "certificate_authorities",
    "Certificate authorities to trust besides the public ones",
    SourceFieldKind::Certificates,
)
.optional();

pub(super) const fn port(default: &'static str) -> SourceField {
    required("port", "Port", SourceFieldKind::Port).or(default)
}
