//! The stored message on its way to a provider.

use std::collections::BTreeSet;

use bytes::{Bytes, BytesMut};
use mail_parser::MessageParser;
use mailculvert_app::ports::{
    BoxFuture, OutboundMessage, PayloadReader, PayloadSource, StoreError,
};
use mailculvert_domain::submission::{
    BodyRef, Content, EmailAddress, HeaderMailbox, StructuredBody, StructuredContent,
};

/// More than any accepted header, which is limited at submission.
const MAX_HEAD: usize = 1024 * 1024;

/// A stored raw message without its `Bcc` field and with `prefix`, complete header lines, in front.
///
/// Most vendors do not say whether they remove that field, and it would show hidden recipients to
/// everybody.
pub struct WithoutBcc<'a> {
    pub source: &'a dyn PayloadSource,
    pub prefix: &'a str,
}

impl PayloadSource for WithoutBcc<'_> {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async move {
            let (head, rest) = split(self.source).await?;
            let mut first = BytesMut::from(self.prefix.as_bytes());
            for field in fields(&head).filter(|field| !is_bcc(field)) {
                first.extend_from_slice(field);
            }
            Ok(Box::new(Rejoined {
                first: Some(first.freeze()),
                rest,
            }) as Box<dyn PayloadReader>)
        })
    }

    /// An upper bound, which is all that the SMTP `SIZE` parameter needs.
    fn plain_size(&self) -> u64 {
        self.source.plain_size() + self.prefix.len() as u64
    }
}

struct Rejoined {
    first: Option<Bytes>,
    rest: Box<dyn PayloadReader>,
}

impl PayloadReader for Rejoined {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        match self.first.take() {
            Some(first) => Box::pin(async { Ok(Some(first)) }),
            None => self.rest.next_chunk(),
        }
    }
}

/// Reads until the header is complete. The first part can hold the beginning of the body.
async fn split(source: &dyn PayloadSource) -> Result<(Bytes, Box<dyn PayloadReader>), StoreError> {
    let mut reader = source.open().await?;
    let mut head = BytesMut::new();
    while head_end(&head) == head.len() {
        match reader.next_chunk().await? {
            Some(chunk) => head.extend_from_slice(&chunk),
            None => break,
        }
        if head.len() > MAX_HEAD && head_end(&head) == head.len() {
            return Err(StoreError::Corrupt("the message header has no end"));
        }
    }
    Ok((head.freeze(), reader))
}

/// Where the last header line ends: before the empty line, or at the end of the text.
fn head_end(text: &[u8]) -> usize {
    if text.starts_with(b"\r\n") {
        return 0;
    }
    let end = text.windows(4).position(|four| four == b"\r\n\r\n");
    end.map_or(text.len(), |at| at + 2)
}

/// Each field with its continuation lines, then everything from the empty line on.
fn fields(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let (mut head, mut body) = text.split_at(head_end(text));
    std::iter::from_fn(move || {
        if head.is_empty() {
            return Some(std::mem::take(&mut body)).filter(|body| !body.is_empty());
        }
        let ends = head
            .windows(2)
            .enumerate()
            .filter(|(_, two)| two == b"\r\n");
        let mut ends = ends.map(|(at, _)| at + 2);
        let end = ends.find(|end| !matches!(head.get(*end), Some(b' ' | b'\t')));
        let (field, rest) = head.split_at(end.unwrap_or(head.len()));
        head = rest;
        Some(field)
    })
}

fn is_bcc(field: &[u8]) -> bool {
    let name = field.split(|b| *b == b':').next().unwrap_or_default();
    // Not at the start: the part from the empty line on is the body.
    let name = name.trim_ascii_end();
    name.eq_ignore_ascii_case(b"bcc") || name.eq_ignore_ascii_case(b"resent-bcc")
}

/// Whether `To` and `Cc` name exactly these recipients.
///
/// For vendors that take the recipients from the header, or do not say what they do with the ones
/// that only the envelope has. They could otherwise skip a hidden recipient, or send again to
/// somebody who already has the message or is suppressed.
pub async fn header_names_all(message: &OutboundMessage<'_>) -> Result<bool, StoreError> {
    let (head, _) = split(message.body).await?;
    let parsed = MessageParser::default().parse_headers(&head[..]);
    let Some(parsed) = parsed else {
        return Ok(false);
    };
    let mut named = BTreeSet::new();
    for list in [parsed.to(), parsed.cc()].into_iter().flatten() {
        for mailbox in list.mailboxes() {
            let Some(address) = mailbox
                .address()
                .and_then(|a| a.parse::<EmailAddress>().ok())
            else {
                return Ok(false);
            };
            named.insert(address);
        }
    }
    Ok(named == message.recipients.iter().cloned().collect())
}

/// Text and HTML of a structured message. The payload holds the text and then the HTML.
#[derive(Default)]
pub struct Texts {
    pub text: Option<String>,
    pub html: Option<String>,
}

/// `None` when the message is not structured.
pub async fn read_structured<'a>(
    message: &OutboundMessage<'a>,
) -> Result<Option<(&'a StructuredContent, Texts)>, StoreError> {
    let Content::Structured(content) = message.content else {
        return Ok(None);
    };
    let (text, html) = match content.body {
        StructuredBody::TextAndHtml { text, html } => (Some(text), Some(html)),
        StructuredBody::Text { text } => (Some(text), None),
        StructuredBody::Html { html } => (None, Some(html)),
    };
    let mut reader = message.body.open().await?;
    let mut bytes = Vec::new();
    while let Some(chunk) = reader.next_chunk().await? {
        bytes.extend_from_slice(&chunk);
    }
    const DAMAGED: StoreError = StoreError::Corrupt("the parts of a structured message");
    let mut take = |part: Option<BodyRef>| {
        let Some(part) = part else { return Ok(None) };
        let size = usize::try_from(part.size)
            .ok()
            .filter(|size| *size <= bytes.len());
        let rest = bytes.split_off(size.ok_or(DAMAGED)?);
        let part = std::mem::replace(&mut bytes, rest);
        String::from_utf8(part).map(Some).map_err(|_| DAMAGED)
    };
    let texts = Texts {
        text: take(text)?,
        html: take(html)?,
    };
    if !bytes.is_empty() {
        return Err(DAMAGED);
    }
    Ok(Some((content, texts)))
}

/// The recipients of one attempt as the fields `to`, `cc` and `bcc` of a vendor.
pub struct Addressed<'a> {
    pub to: Vec<&'a HeaderMailbox>,
    pub cc: Vec<&'a HeaderMailbox>,
    /// Those that neither `To` nor `Cc` names.
    pub hidden: Vec<&'a EmailAddress>,
}

/// Only recipients of this attempt, because the others may have the message already.
pub fn address<'a>(message: &OutboundMessage<'a>, content: &'a StructuredContent) -> Addressed<'a> {
    let mut left: BTreeSet<&EmailAddress> = message.recipients.iter().collect();
    let mut keep = |list: &'a [HeaderMailbox]| -> Vec<&'a HeaderMailbox> {
        list.iter()
            .filter(|mailbox| left.remove(&mailbox.address))
            .collect()
    };
    Addressed {
        to: keep(&content.to),
        cc: keep(&content.cc),
        hidden: left.into_iter().collect(),
    }
}

/// `"Display \"Name\"" <address>`, for a vendor that takes the mailbox as one text.
pub fn mailbox_text(mailbox: &HeaderMailbox) -> String {
    let address = mailbox.address.as_str();
    let Some(name) = mailbox.name.as_ref().filter(|n| !n.as_str().is_empty()) else {
        return address.to_owned();
    };
    let name = name.as_str().replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{name}\" <{address}>")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Stored;

    async fn cleaned(text: &str, chunk: usize) -> String {
        let stored = Stored::in_chunks(text.as_bytes(), chunk);
        let source = WithoutBcc {
            source: &stored,
            prefix: "X-Set: a\r\n",
        };
        let mut reader = source.open().await.unwrap();
        let mut out = Vec::new();
        while let Some(chunk) = reader.next_chunk().await.unwrap() {
            out.extend_from_slice(&chunk);
        }
        assert!(out.len() as u64 <= source.plain_size());
        String::from_utf8(out).unwrap()
    }

    #[tokio::test]
    async fn only_the_bcc_field_goes_away() {
        for (stored, expected) in [
            (
                "From: a\r\nBcc: h@x\r\nTo: b\r\n\r\nBcc: body\r\n",
                "From: a\r\nTo: b\r\n\r\nBcc: body\r\n",
            ),
            (
                "bCC : h@x,\r\n i@x,\r\n\tj@x\r\nTo: b\r\n\r\n",
                "To: b\r\n\r\n",
            ),
            ("To: b\r\nResent-Bcc: h@x\r\n\r\nx", "To: b\r\n\r\nx"),
            ("To: b\r\nBcc: h@x\r\n", "To: b\r\n"),
            (
                "X-Bcc: kept\r\nSubject: Bcc:\r\n Bcc: folded\r\n\r\n",
                "X-Bcc: kept\r\nSubject: Bcc:\r\n Bcc: folded\r\n\r\n",
            ),
            ("\r\nBcc: body\r\n\r\nmore", "\r\nBcc: body\r\n\r\nmore"),
        ] {
            for chunk in [1, 3, 7, 1000] {
                let expected = format!("X-Set: a\r\n{expected}");
                assert_eq!(
                    cleaned(stored, chunk).await,
                    expected,
                    "{stored:?} by {chunk}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_header_must_name_exactly_the_recipients() {
        let head = "From: s@example.com\r\nTo: Ann <a@example.net>,\r\n \"b\"@example.net\r\n\
            Cc: C@example.net\r\nBcc: d@example.net\r\n\r\n";
        for (recipients, expected) in [
            (
                &["a@example.net", "b@example.net", "C@example.net"][..],
                true,
            ),
            (&["a@example.net", "b@example.net"], false),
            (
                &[
                    "a@example.net",
                    "b@example.net",
                    "C@example.net",
                    "d@example.net",
                ],
                false,
            ),
        ] {
            let stored = Stored::raw(head.as_bytes());
            let recipients = crate::testing::addresses(recipients);
            let message = stored.message(&recipients);
            assert_eq!(
                header_names_all(&message).await.unwrap(),
                expected,
                "{recipients:?}"
            );
        }
        let group = Stored::raw(b"To: undisclosed-recipients:;\r\n\r\n");
        let one = crate::testing::addresses(&["a@example.net"]);
        assert!(!header_names_all(&group.message(&one)).await.unwrap());
    }

    #[test]
    fn a_display_name_cannot_add_a_mailbox() {
        let mailbox = |name: &str| HeaderMailbox {
            name: Some(name.parse().unwrap()),
            address: "a@example.com".parse().unwrap(),
        };
        let text = mailbox_text(&mailbox("x\" <evil@example.net>, \"y\\"));
        assert_eq!(text, r#""x\" <evil@example.net>, \"y\\" <a@example.com>"#);
        assert_eq!(mailbox_text(&mailbox("")), "a@example.com");
    }
}
