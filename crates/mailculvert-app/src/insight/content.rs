//! What a message says, for people who may read it. Each look is written into the audit trail first.

use std::sync::Arc;

use bytes::Bytes;
use mail_parser::{MessageParser, PartKind};
use mailculvert_domain::{error::ErrorCode, id::MessageId, permission::Scope};
use tokio::sync::OwnedSemaphorePermit;

use super::{
    Insights,
    html::{MAX_HTML, harmless},
};
use crate::{
    dispatch::Dispatcher,
    identity::{AuditEntry, Proof, Refusal, right},
    operate::StoredMessage,
    ports::{
        BoxFuture, DispatchStore, PayloadReader, PayloadSource as _, PayloadStore, StoreError,
    },
    render::Rendering,
    runtime::Providers,
};
use mailculvert_domain::submission::Content;

/// Of the text that is shown.
const MAX_TEXT: usize = 1024 * 1024;
const MAX_HEADERS: usize = 200;
const MAX_ATTACHMENTS: usize = 200;

/// Opens stored bodies as the MIME messages that providers get.
pub trait MessageBodies: Send + Sync + 'static {
    fn open<'a>(
        &'a self,
        message: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<Box<dyn PayloadReader>, StoreError>>;
}

impl<S: DispatchStore, P: PayloadStore, A: Providers> MessageBodies for Dispatcher<S, P, A> {
    fn open<'a>(
        &'a self,
        message: &'a StoredMessage,
    ) -> BoxFuture<'a, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async move {
            let parts = message.submission.parts();
            let stored = self.payloads.source(message.payload.clone(), parts.tenant);
            let content = match &parts.content {
                Content::RawMime(_) => return stored.open().await,
                Content::Structured(content) => content,
            };
            let host = self.hostname();
            let rendering = Rendering::plan(message.id, parts, content, host, &stored).await?;
            rendering.source(&stored).open().await
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub name: Option<String>,
    pub content_type: Option<String>,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageContent {
    pub subject: Option<String>,
    /// As sent, with folded lines joined.
    pub headers: Vec<(String, String)>,
    pub text: Option<String>,
    /// A complete document without scripts, styles, forms, links and pictures.
    pub html: Option<String>,
    pub blocked_images: u32,
    pub attachments: Vec<Attachment>,
    /// Something was too long to be shown whole.
    pub truncated: bool,
}

/// The message as a file, read while it is sent.
pub struct Source {
    reader: Box<dyn PayloadReader>,
}

impl Source {
    /// `None` at the end. After an error the file is incomplete.
    pub async fn next(&mut self) -> Result<Option<Bytes>, StoreError> {
        self.reader.next_chunk().await
    }
}

fn cut<'a>(text: &'a str, most: usize, truncated: &mut bool) -> &'a str {
    if text.len() <= most {
        return text;
    }
    *truncated = true;
    let mut end = most;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn read(raw: &[u8]) -> MessageContent {
    let Some(message) = MessageParser::new().parse(raw) else {
        return MessageContent::default();
    };
    let mut content = MessageContent {
        subject: message.subject().map(str::to_owned),
        ..MessageContent::default()
    };
    let header = String::from_utf8_lossy(message.root_part().raw_headers()).replace("\r\n", "\n");
    // A line that begins with a space goes on with the one before.
    let header = header.replace("\n ", " ").replace("\n\t", " ");
    let fields = header.lines().filter_map(|line| line.split_once(':'));
    for (name, value) in fields.take(MAX_HEADERS) {
        let field = (name.to_owned(), value.trim().to_owned());
        content.headers.push(field);
    }
    let (mut texts, mut pages) = (String::new(), String::new());
    for part in message
        .text_body()
        .filter(|p| matches!(p.kind(), PartKind::Text))
    {
        texts.push_str(&part.text().unwrap_or_default());
    }
    for part in message
        .html_body()
        .filter(|p| matches!(p.kind(), PartKind::Html))
    {
        pages.push_str(&part.text().unwrap_or_default());
    }
    let truncated = &mut content.truncated;
    content.text = (!texts.is_empty()).then(|| cut(&texts, MAX_TEXT, truncated).to_owned());
    if !pages.is_empty() {
        let (html, images) = harmless(cut(&pages, MAX_HTML, truncated));
        content.html = Some(html);
        content.blocked_images = images;
    }
    content.truncated |= message.attachments().len() > MAX_ATTACHMENTS;
    for part in message.attachments().take(MAX_ATTACHMENTS) {
        let kind = part.content_type().map(|kind| match kind.subtype() {
            Some(subtype) => format!("{}/{subtype}", kind.ctype()),
            None => kind.ctype().to_owned(),
        });
        content.attachments.push(Attachment {
            name: part.attachment_name().map(str::to_owned),
            content_type: kind,
            size_bytes: part.decoded_len() as u64,
        });
    }
    content
}

impl Insights {
    /// Where the message lies, for the check that comes next.
    pub async fn locate_message(
        &self,
        caller: &crate::identity::Caller,
        id: MessageId,
    ) -> Result<Scope, Refusal> {
        let place = self.parts.operations.place(&caller.visible(), id).await?;
        let place = place.ok_or(ErrorCode::NotFound)?;
        Ok(Scope::Resource {
            tenant: place.tenant,
            resource: mailculvert_domain::permission::Resource::Message(id),
        })
    }

    async fn open_message(
        &self,
        proof: &Proof<'_, right::MessageReadSensitive>,
        id: MessageId,
        action: &'static str,
    ) -> Result<Box<dyn PayloadReader>, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        let stored = &self.parts.operations;
        let message = stored.stored_message(&[scope], id, caller.now()).await?;
        let message = message.ok_or(ErrorCode::NotFound)?;
        if message.payload_deleted {
            return Err(Refusal::Blocked(
                "The content of this message is not kept any more.",
            ));
        }
        let entropy = &*self.parts.entropy;
        let audit = AuditEntry::by(caller, entropy, scope, action, id.to_string(), (None, None));
        self.parts.accounts.record(vec![audit]).await?;
        match self.parts.bodies.open(&message).await {
            Err(StoreError::Corrupt(_)) => {
                Err(Refusal::Blocked("The content of this message is damaged."))
            }
            opened => Ok(opened?),
        }
    }

    pub async fn message_content(
        &self,
        proof: Proof<'_, right::MessageReadSensitive>,
        id: MessageId,
    ) -> Result<MessageContent, Refusal> {
        // Each one is in memory as a whole.
        let places = Arc::clone(&self.contents);
        let place: OwnedSemaphorePermit = places
            .acquire_owned()
            .await
            .map_err(|_| ErrorCode::Internal)?;
        let mut reader = self
            .open_message(&proof, id, "message.read_content")
            .await?;
        let mut raw = Vec::new();
        while let Some(chunk) = reader.next_chunk().await? {
            raw.extend_from_slice(&chunk);
        }
        let content = tokio::task::spawn_blocking(move || {
            let content = read(&raw);
            drop(place);
            content
        });
        Ok(content.await.map_err(|_| ErrorCode::Internal)?)
    }

    /// The whole message as it goes to a provider.
    pub async fn message_source(
        &self,
        proof: Proof<'_, right::MessageReadSensitive>,
        id: MessageId,
    ) -> Result<Source, Refusal> {
        let reader = self.open_message(&proof, id, "message.download").await?;
        Ok(Source { reader })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_taken_apart() {
        let raw = b"From: a@example.com\r\nSubject: =?utf-8?Q?B=C3=BCcher?=\r\nX-Long: one\r\n two\r\n\
            MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\n\
            Content-Type: multipart/alternative; boundary=a\r\n\r\n--a\r\nContent-Type: text/plain\r\n\r\nplain\r\n\
            --a\r\nContent-Type: text/html\r\n\r\n<b onclick=x>rich</b><script>x</script>\r\n--a--\r\n--m\r\n\
            Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\r\n12345\r\n--m--\r\n";
        let content = read(raw);
        assert_eq!(content.subject.as_deref(), Some("B\u{fc}cher"));
        assert!(
            content
                .headers
                .contains(&("X-Long".to_owned(), "one two".to_owned()))
        );
        assert_eq!(content.text.as_deref().map(str::trim), Some("plain"));
        let html = content.html.unwrap();
        assert!(
            html.contains("<b>rich</b>") && !html.contains("script"),
            "{html}"
        );
        let pdf = Attachment {
            name: Some("a.pdf".to_owned()),
            content_type: Some("application/pdf".to_owned()),
            size_bytes: 5,
        };
        assert_eq!(content.attachments, [pdf]);
        assert!(!content.truncated);
    }
}
