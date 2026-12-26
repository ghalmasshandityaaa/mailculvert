//! The stored message on its way to a provider.

use std::collections::BTreeSet;

use bytes::{Bytes, BytesMut};
use mailculvert_app::{
    header::{head_end, named, split},
    ports::{BoxFuture, OutboundMessage, PayloadReader, PayloadSource, StoreError},
    render::{Stored as Bodies, bodies},
};
use mailculvert_domain::submission::{
    Attachment, Content, EmailAddress, HeaderMailbox, StructuredContent,
};
use mailculvert_smtp::base64;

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
/// somebody who already has the message or is suppressed. The route avoids such an account before it
/// comes to this; see [`HiddenRecipients::Refused`].
///
/// [`HiddenRecipients::Refused`]: mailculvert_domain::routing::HiddenRecipients::Refused
pub async fn header_names_all(message: &OutboundMessage<'_>) -> Result<bool, StoreError> {
    let named: BTreeSet<_> = named(message.body).await?.into_iter().collect();
    Ok(named == message.recipients.iter().cloned().collect())
}

/// Text and HTML of a structured message.
#[derive(Default)]
pub struct Texts {
    pub text: Option<String>,
    pub html: Option<String>,
}

/// `None` when the message is not structured. The reader has the files left.
pub async fn read_structured<'a>(
    message: &OutboundMessage<'a>,
) -> Result<Option<(&'a StructuredContent, Texts, Bodies)>, StoreError> {
    let Content::Structured(content) = message.content else {
        return Ok(None);
    };
    let mut stored = Bodies::open(message.body).await?;
    let mut texts = Texts::default();
    for (kind, body) in bodies(&content.body) {
        let mut text = Vec::with_capacity(usize::try_from(body.size).unwrap_or(0));
        let mut left = body.size;
        while left > 0 {
            text.extend_from_slice(&stored.take(&mut left).await?);
        }
        let text = String::from_utf8(text);
        let text = text.map_err(|_| StoreError::Corrupt("the text of a structured message"))?;
        let place = if kind == "text/html" {
            &mut texts.html
        } else {
            &mut texts.text
        };
        *place = Some(text);
    }
    Ok(Some((content, texts, stored)))
}

/// Stands in JSON where the content of a file belongs. Nobody could write it into a message: the attempt
/// began after that.
pub fn file_mark(message: &OutboundMessage<'_>, index: usize) -> String {
    format!("{}/{index}", message.attempt)
}

/// Puts the files into the JSON as Base64, with one copy of them in memory.
pub async fn fill_in(
    json: String,
    message: &OutboundMessage<'_>,
    files: &[Attachment],
    mut stored: Bodies,
) -> Result<Vec<u8>, StoreError> {
    const LOST: StoreError = StoreError::Corrupt("a file has no place in the request");
    if files.is_empty() {
        stored.end().await?;
        return Ok(json.into_bytes());
    }
    let mut marks = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        // With the quotes, or the first would be found in the tenth.
        let mark = format!("\"{}\"", file_mark(message, index));
        let at = json.find(&mark).ok_or(LOST)? + 1;
        let size = usize::try_from(file.body.size.div_ceil(3) * 4).map_err(|_| LOST)?;
        marks.push((at, mark.len() - 2, size, index));
    }
    // The vendor's order can be another one than that in which the files are stored.
    marks.sort_unstable();
    let grown: usize = marks.iter().map(|(_, _, size, _)| size).sum();
    let mut out = Vec::with_capacity(json.len() + grown);
    let mut starts = vec![0; files.len()];
    let mut done = 0;
    for (at, length, size, index) in marks {
        out.extend_from_slice(&json.as_bytes()[done..at]);
        starts[index] = out.len();
        out.resize(out.len() + size, 0);
        done = at + length;
    }
    out.extend_from_slice(&json.as_bytes()[done..]);
    for (file, mut at) in files.iter().zip(starts) {
        let mut push = |encoded: &str| {
            out[at..at + encoded.len()].copy_from_slice(encoded.as_bytes());
            at += encoded.len();
        };
        let mut encoder = Base64Stream::default();
        let mut left = file.body.size;
        while left > 0 {
            encoder.push(&stored.take(&mut left).await?, &mut push);
            tokio::task::consume_budget().await;
        }
        encoder.finish(&mut push);
    }
    stored.end().await?;
    Ok(out)
}

/// Encodes chunk by chunk; only whole groups of three bytes until the end.
#[derive(Default)]
pub struct Base64Stream {
    carried: Vec<u8>,
}

impl Base64Stream {
    pub fn push(&mut self, mut chunk: &[u8], out: &mut impl FnMut(&str)) {
        if !self.carried.is_empty() {
            let missing = (3 - self.carried.len()).min(chunk.len());
            let (start, rest) = chunk.split_at(missing);
            self.carried.extend_from_slice(start);
            chunk = rest;
            if self.carried.len() < 3 {
                return;
            }
            out(&base64::encode(&self.carried));
            self.carried.clear();
        }
        let (whole, rest) = chunk.split_at(chunk.len() - chunk.len() % 3);
        // In pieces, so that the encoded copy stays small.
        for piece in whole.chunks(48 * 1024) {
            out(&base64::encode(piece));
        }
        self.carried.extend_from_slice(rest);
    }

    pub fn finish(self, out: &mut impl FnMut(&str)) {
        if !self.carried.is_empty() {
            out(&base64::encode(&self.carried));
        }
    }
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
