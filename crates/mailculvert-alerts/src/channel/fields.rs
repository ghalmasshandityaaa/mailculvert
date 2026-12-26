//! Reads the fields of a form. An error names the field; an unknown name is not repeated, because a
//! secret may have been put there.

use mailculvert_app::{
    admin::{ALLOW_INTERNAL, Field, FieldKind},
    identity::FieldError,
};
use mailculvert_crypto::Secret;
use serde_json::{Map, Value};

use super::{ChannelForm, ChannelKind};

const MAX_TEXT: usize = 1000;
const MAX_SECRET: usize = 4096;

pub(super) struct Fields<'a> {
    form: Option<&'static ChannelForm>,
    settings: &'a Map<String, Value>,
    secrets: Vec<(String, Secret<String>)>,
    errors: Vec<FieldError>,
}

impl<'a> Fields<'a> {
    pub fn new(
        kind: ChannelKind,
        settings: &'a Map<String, Value>,
        secrets: Vec<(String, Secret<String>)>,
    ) -> Self {
        let form = ChannelForm::find(kind);
        let mut fields = Self {
            form,
            settings,
            secrets,
            errors: Vec::new(),
        };
        let known = form.map_or(&[][..], |form| form.fields);
        let has = |name: &str, secret: bool| {
            let mut known = known.iter();
            known.any(|f| f.secret == secret && f.name == name)
        };
        let may_be_internal = form.is_some_and(|form| form.may_be_internal);
        let is_setting =
            |name: &String| has(name, false) || (may_be_internal && name == ALLOW_INTERNAL);
        if !settings.keys().all(is_setting) {
            fields.error(
                "settings",
                "unknown_field",
                "There is a setting that this channel does not have. Secrets go into secrets.",
            );
        }
        if !fields.secrets.iter().all(|(name, _)| has(name, true)) {
            fields.error(
                "secrets",
                "unknown_field",
                "There is a secret that this channel does not have.",
            );
        }
        fields
    }

    pub fn error(&mut self, path: impl Into<String>, code: &'static str, message: &'static str) {
        self.errors.push(FieldError::new(path, code, message));
    }

    pub fn invalid(&mut self, name: &str, message: &'static str) {
        let is_secret = self.field(name).is_some_and(|field| field.secret);
        let group = if is_secret { "secrets" } else { "settings" };
        self.error(format!("{group}.{name}"), "invalid", message);
    }

    fn field(&self, name: &str) -> Option<&'static Field> {
        self.form?.fields.iter().find(|field| field.name == name)
    }

    fn missing(&mut self, name: &str) {
        if let Some(field) = self.field(name).filter(|field| field.required) {
            let group = if field.secret { "secrets" } else { "settings" };
            self.error(format!("{group}.{name}"), "required", "This is required.");
        }
    }

    pub fn text(&mut self, name: &str) -> Option<String> {
        let Some(value) = self.settings.get(name) else {
            self.missing(name);
            return None;
        };
        let options = match self.field(name)?.kind {
            FieldKind::Select(options) => Some(options),
            FieldKind::Text | FieldKind::Port | FieldKind::Certificates => None,
        };
        let text = value.as_str().filter(|text| match options {
            Some(options) => options.iter().any(|(option, _)| option == text),
            None => (1..=MAX_TEXT).contains(&text.len()) && !text.contains(char::is_control),
        });
        if text.is_none() {
            self.invalid(name, "This is not a valid value.");
        }
        text.map(str::to_owned)
    }

    /// A text that has a type of its own.
    pub fn parsed<T: std::str::FromStr>(&mut self, name: &str, message: &'static str) -> Option<T> {
        let parsed = self.text(name)?.parse().ok();
        if parsed.is_none() {
            self.invalid(name, message);
        }
        parsed
    }

    pub fn port(&mut self) -> Option<u16> {
        let Some(value) = self.settings.get("port") else {
            self.missing("port");
            return None;
        };
        let port = value.as_u64().and_then(|n| u16::try_from(n).ok());
        let port = port.filter(|port| *port > 0);
        if port.is_none() {
            self.invalid("port", "A port is a number from 1 to 65535.");
        }
        port
    }

    pub fn flag(&self, name: &str) -> bool {
        self.settings.get(name) == Some(&Value::Bool(true))
    }

    pub fn secret(&mut self, name: &str) -> Option<Secret<String>> {
        let Some(at) = self.secrets.iter().position(|(given, _)| given == name) else {
            self.missing(name);
            return None;
        };
        let secret = self.secrets.swap_remove(at).1;
        let text = secret.expose();
        if text.is_empty() || text.len() > MAX_SECRET || text.contains(char::is_control) {
            self.invalid(name, "This is not valid.");
            return None;
        }
        Some(secret)
    }

    /// Every field has been read, so nothing valid comes with an error.
    pub fn finish<T>(self, parsed: Option<T>) -> Result<T, Vec<FieldError>> {
        match parsed {
            Some(parsed) if self.errors.is_empty() => Ok(parsed),
            _ => Err(self.errors),
        }
    }
}
