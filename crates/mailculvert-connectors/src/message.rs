//! Version 1 of the message contract, the same for every source: docs/connector-message.schema.json.
//!
//! A source message is a JSON document. Where the source has headers or attributes, the document may stand in
//! the one named [`ENVELOPE_ATTRIBUTE`] instead, without content, and the body is raw MIME.

use mailculvert_app::{
    header::{HeaderFault, HeaderScanner, LineCheck},
    submit::{Body, Structured},
};
use mailculvert_domain::{
    error::ErrorCode,
    submission::{
        EmailAddress, EnvelopeSender, Header, HeaderMailbox, HeaderText, Headers, IdempotencyKey,
        MessageClass,
    },
    time::Timestamp,
};
use serde::{Deserialize, Deserializer, de::IgnoredAny};

use crate::source::{Payload, Refusal};

pub const ENVELOPE_ATTRIBUTE: &str = "mailculvert-envelope";
const VERSION: &str = "v1";
const MAX_HEADER_SIZE: usize = 128 * 1024;
/// RFC 5321 section 6.3.
const MAX_HOPS: usize = 100;

/// The largest source message worth reading for a message of `max_size` bytes: JSON escapes and base64 need
/// room, and so does a long list of recipients.
pub const fn max_source_size(max_size: u64) -> u64 {
    max_size.saturating_mul(2).saturating_add(1024 * 1024)
}

/// Deliberately without `Debug`.
pub struct Message {
    pub sender: EnvelopeSender,
    pub recipients: Vec<EmailAddress>,
    pub class: Option<MessageClass>,
    pub send_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub idempotency_key: Option<IdempotencyKey>,
    pub content: Content,
}

pub enum Content {
    Structured(Box<Parts>),
    Mime {
        body: Vec<u8>,
        message_id: Option<String>,
    },
}

pub struct Parts {
    from: HeaderMailbox,
    reply_to: Vec<HeaderMailbox>,
    to: Vec<HeaderMailbox>,
    cc: Vec<HeaderMailbox>,
    subject: HeaderText,
    headers: Headers,
    text: Text,
}

enum Text {
    Plain(String),
    Html(String),
    Both { text: String, html: String },
}

impl Parts {
    pub fn structured(&self) -> Structured<'_> {
        Structured {
            from: self.from.clone(),
            reply_to: self.reply_to.clone(),
            to: self.to.clone(),
            cc: self.cc.clone(),
            subject: self.subject.clone(),
            headers: self.headers.clone(),
            body: match &self.text {
                Text::Plain(text) => Body::Text(text),
                Text::Html(html) => Body::Html(html),
                Text::Both { text, html } => Body::TextAndHtml { text, html },
            },
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: String,
    sender: String,
    recipients: Vec<String>,
    class: Option<String>,
    send_at: Option<String>,
    expires_at: Option<String>,
    idempotency_key: Option<String>,
    content: Option<DocumentContent>,
    mime_base64: Option<String>,
    /// Known only to give a clear reason: the tenant comes from the configuration of the source.
    #[serde(
        default,
        deserialize_with = "is_present",
        alias = "workspace",
        alias = "workspace_id",
        alias = "project",
        alias = "project_id",
        alias = "environment",
        alias = "scope"
    )]
    tenant: bool,
}

fn is_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer).map(|_| true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentContent {
    from: DocumentMailbox,
    #[serde(default)]
    reply_to: Vec<DocumentMailbox>,
    #[serde(default)]
    to: Vec<DocumentMailbox>,
    #[serde(default)]
    cc: Vec<DocumentMailbox>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    #[serde(default)]
    headers: Vec<DocumentHeader>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentMailbox {
    name: Option<String>,
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentHeader {
    name: String,
    value: String,
}

const fn invalid(reason: &'static str) -> Refusal {
    Refusal::new(ErrorCode::ValidationFailed, reason)
}

fn address(text: String) -> Result<EmailAddress, Refusal> {
    let refusal = Refusal::new(ErrorCode::RecipientInvalid, "An address is not valid.");
    text.try_into().map_err(|_| refusal)
}

fn mailboxes(list: Vec<DocumentMailbox>) -> Result<Vec<HeaderMailbox>, Refusal> {
    list.into_iter().map(mailbox).collect()
}

fn mailbox(mailbox: DocumentMailbox) -> Result<HeaderMailbox, Refusal> {
    let name = mailbox.name.map(HeaderText::try_from).transpose();
    Ok(HeaderMailbox {
        name: name.map_err(|_| invalid("The name of a mailbox is not valid."))?,
        address: address(mailbox.address)?,
    })
}

fn time(text: Option<String>, refusal: Refusal) -> Result<Option<Timestamp>, Refusal> {
    let parse = |text: String| text.parse::<jiff::Timestamp>().ok();
    let time = text.map(|text| parse(text).ok_or(refusal)).transpose()?;
    Ok(time.map(|time| Timestamp::from_micros(time.as_microsecond())))
}

impl Message {
    pub fn parse(payload: Payload) -> Result<Self, Refusal> {
        let Payload { envelope, body } = payload;
        let document = envelope.as_deref().unwrap_or(&body);
        // The text of the error can quote the message.
        let document: Document = serde_json::from_slice(document)
            .map_err(|_| invalid("The message does not follow version v1 of the contract."))?;
        if document.tenant {
            return Err(Refusal::new(
                ErrorCode::PermissionDenied,
                "The message names a workspace, project or environment. Only the source decides that.",
            ));
        }
        if document.version != VERSION {
            return Err(invalid("The message has an unknown version."));
        }
        let content = match (envelope.is_some(), document.content, document.mime_base64) {
            (false, Some(content), None) => Content::Structured(Box::new(parts(content)?)),
            (false, None, Some(text)) => {
                let bytes = mailculvert_smtp::base64::decode(text.as_bytes());
                let mut bytes = bytes.ok_or(invalid("mime_base64 is not valid base64."))?;
                mime(std::mem::take(&mut *bytes))?
            }
            (true, None, None) => mime(body)?,
            _ => {
                return Err(invalid(
                    "The message needs either content or mime_base64, or its envelope in an attribute and \
                     raw MIME as the body.",
                ));
            }
        };
        let sender = EnvelopeSender::try_from(document.sender);
        let recipients = document.recipients.into_iter().map(address);
        let class = document.class.map(|class| class.parse()).transpose();
        let key = document.idempotency_key.map(IdempotencyKey::try_from);
        Ok(Self {
            sender: sender.map_err(|_| invalid("The envelope sender is not valid."))?,
            recipients: recipients.collect::<Result<_, _>>()?,
            class: class.map_err(|_| invalid("The class is not known."))?,
            send_at: time(
                document.send_at,
                invalid("send_at is not a time as in RFC 3339."),
            )?,
            expires_at: time(
                document.expires_at,
                invalid("expires_at is not a time as in RFC 3339."),
            )?,
            idempotency_key: key
                .transpose()
                .map_err(|_| invalid("The idempotency key is not valid."))?,
            content,
        })
    }
}

fn parts(content: DocumentContent) -> Result<Parts, Refusal> {
    let headers = content.headers.into_iter().map(|header| {
        let value = HeaderText::try_from(header.value).ok()?;
        Header::new(header.name, value).ok()
    });
    let headers = headers.collect::<Option<Vec<_>>>();
    let headers = headers.and_then(|headers| Headers::try_from(headers).ok());
    let subject = HeaderText::try_from(content.subject);
    Ok(Parts {
        from: mailbox(content.from)?,
        reply_to: mailboxes(content.reply_to)?,
        to: mailboxes(content.to)?,
        cc: mailboxes(content.cc)?,
        subject: subject.map_err(|_| invalid("The subject is not valid."))?,
        headers: headers.ok_or(invalid(
            "A header field is not valid, is repeated, or is one that the gateway sets itself.",
        ))?,
        text: match (content.text, content.html) {
            (Some(text), None) => Text::Plain(text),
            (None, Some(html)) => Text::Html(html),
            (Some(text), Some(html)) => Text::Both { text, html },
            (None, None) => return Err(invalid("The message has neither text nor html.")),
        },
    })
}

/// The same rules as for SMTP and REST.
fn mime(body: Vec<u8>) -> Result<Content, Refusal> {
    let check = || {
        let mut lines = LineCheck::default();
        lines.push(&body)?;
        lines.finish()?;
        let mut headers = HeaderScanner::new(MAX_HEADER_SIZE, MAX_HOPS);
        headers.push(&body)?;
        headers.finish()
    };
    let message_id = check().map_err(|fault| match fault {
        HeaderFault::Malformed(reason) => Refusal::new(ErrorCode::MessageMalformed, reason),
        HeaderFault::Forbidden => Refusal::new(
            ErrorCode::PolicyDenied,
            "The message has a header field that controls the provider.",
        ),
        HeaderFault::Loop => Refusal::new(
            ErrorCode::PolicyDenied,
            "The message has passed through too many servers.",
        ),
    })?;
    Ok(Content::Mime { body, message_id })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const SCHEMA: &str = include_str!("../../../docs/connector-message.schema.json");

    fn parse(document: &Value) -> Result<Message, Refusal> {
        Message::parse(Payload {
            envelope: None,
            body: document.to_string().into_bytes(),
        })
    }

    fn valid() -> Value {
        json!({
            "version": "v1",
            "sender": "shop@example.com",
            "recipients": ["ann@example.net"],
            "content": {
                "from": { "address": "shop@example.com" },
                "subject": "Your order",
                "text": "Thank you.",
            },
        })
    }

    fn keys(value: &Value) -> Vec<&str> {
        value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect()
    }

    #[test]
    fn the_published_examples_are_accepted_and_use_every_field() {
        let schema: Value = serde_json::from_str(SCHEMA).unwrap();
        let examples = schema["examples"].as_array().unwrap();
        let mut used = std::collections::BTreeSet::new();
        for example in examples {
            used.extend(keys(example).into_iter().map(str::to_owned));
            let whole = example.get("content").is_some() || example.get("mime_base64").is_some();
            let bytes = example.to_string().into_bytes();
            let mime = b"From: shop@example.com\r\nSubject: hi\r\n\r\nHello\r\n".to_vec();
            let payload = Payload {
                envelope: (!whole).then(|| bytes.clone()),
                body: if whole { bytes } else { mime },
            };
            assert!(Message::parse(payload).is_ok(), "{example}");
            if let Some(content) = example.get("content") {
                let fields = keys(content)
                    .into_iter()
                    .map(|key| format!("content.{key}"));
                used.extend(fields);
            }
        }
        let mut known: Vec<String> = keys(&schema["properties"])
            .into_iter()
            .map(str::to_owned)
            .collect();
        let content = keys(&schema["$defs"]["content"]["properties"]);
        known.extend(content.into_iter().map(|key| format!("content.{key}")));
        known.sort();
        assert_eq!(used.into_iter().collect::<Vec<_>>(), known);
        let classes = schema["properties"]["class"]["enum"].as_array().unwrap();
        let classes: Vec<_> = classes
            .iter()
            .map(|class| class.as_str().unwrap())
            .collect();
        assert_eq!(
            classes,
            MessageClass::ALL
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_message_that_names_a_tenant_is_refused_and_says_so() {
        for field in [
            "tenant",
            "workspace",
            "workspace_id",
            "project",
            "project_id",
            "environment",
            "scope",
        ] {
            for value in [json!("prj_1"), json!(null), json!({ "a": 1 })] {
                let mut document = valid();
                document[field] = value;
                let refusal = parse(&document).err().unwrap();
                assert_eq!(refusal.code, ErrorCode::PermissionDenied, "{field}");
            }
        }
        let mut inside = valid();
        inside["content"]["project"] = json!("prj_1");
        assert!(parse(&inside).is_err());
    }

    #[test]
    fn refuses_what_does_not_follow_the_contract() {
        assert!(parse(&valid()).is_ok());
        let change = |path: &str, value: Value| {
            let mut document = valid();
            match document.pointer_mut(path) {
                Some(found) => *found = value,
                None => {
                    let (parent, name) = path.rsplit_once('/').unwrap();
                    document.pointer_mut(parent).unwrap()[name] = value;
                }
            }
            document
        };
        for (document, code) in [
            (json!("text"), ErrorCode::ValidationFailed),
            (change("/version", json!("v2")), ErrorCode::ValidationFailed),
            (change("/version", json!(1)), ErrorCode::ValidationFailed),
            (change("/unknown", json!(1)), ErrorCode::ValidationFailed),
            (
                change("/sender", json!("canary")),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/recipients/0", json!("canary")),
                ErrorCode::RecipientInvalid,
            ),
            (
                change("/class", json!("canary")),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/send_at", json!("tomorrow")),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/expires_at", json!(12)),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/idempotency_key", json!("")),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/mime_base64", json!("AAAA")),
                ErrorCode::ValidationFailed,
            ),
            (change("/content", json!(null)), ErrorCode::ValidationFailed),
            (
                change("/content/text", json!(null)),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/content/subject", json!("a\nb")),
                ErrorCode::ValidationFailed,
            ),
            (
                change("/content/headers", json!([{ "name": "Bcc", "value": "x" }])),
                ErrorCode::ValidationFailed,
            ),
        ] {
            let refusal = parse(&document).err().unwrap();
            assert_eq!(refusal.code, code, "{document}");
            assert!(!refusal.reason.contains("canary"));
        }
    }

    #[test]
    fn raw_mime_follows_the_rules_of_smtp() {
        let envelope =
            json!({ "version": "v1", "sender": "<>", "recipients": ["ann@example.net"] });
        let parse = |body: &[u8]| {
            Message::parse(Payload {
                envelope: Some(envelope.to_string().into_bytes()),
                body: body.to_vec(),
            })
        };
        let good = parse(b"From: a@example.com\r\nMessage-ID: <1@example.com>\r\n\r\nx\r\n").ok();
        let Some(Content::Mime { message_id, .. }) = good.map(|message| message.content) else {
            panic!("not accepted");
        };
        assert_eq!(message_id.as_deref(), Some("<1@example.com>"));
        for (body, code) in [
            (
                &b"From: a@example.com\n\nx"[..],
                ErrorCode::MessageMalformed,
            ),
            (b"Subject: x\r\n\r\n", ErrorCode::MessageMalformed),
            (b"From: a\r\nX-SMTPAPI: {}\r\n\r\n", ErrorCode::PolicyDenied),
            (b"", ErrorCode::MessageMalformed),
        ] {
            assert_eq!(parse(body).err().map(|refusal| refusal.code), Some(code));
        }
    }
}
