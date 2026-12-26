//! Writes a structured message as MIME, for transports that send raw messages.
//!
//! The result depends only on what is stored and on the host name, so every attempt sends the same
//! bytes, also after a restart. Bodies are encoded while they stream past.

use std::sync::Arc;

use aws_lc_rs::digest;
use bytes::Bytes;
use mail_builder::headers::{
    Header as _, address::EmailAddress as Mailbox, content_type::ContentType, date::Date,
    text::Text,
};
use mailculvert_domain::{
    id::MessageId,
    submission::{
        BodyRef, Content, DomainName, EmailAddress, HeaderMailbox, Origin, RawContent,
        StructuredBody, StructuredContent, SubmissionParts,
    },
};

use crate::ports::{BoxFuture, PayloadReader, PayloadSource, StoreError};

/// Where lines should end, and where they must (RFC 5322 section 2.1.1).
const USUAL_LINE: usize = 78;
const LONGEST_LINE: usize = 998;
/// The longest field name that the domain allows, with colon and space.
const LONGEST_NAME: usize = 102;

/// The `Message-ID` of a structured message, without angle brackets. A transport that sends JSON
/// passes it on where its provider permits, so that a fallback does not change it.
pub fn message_id(message: MessageId, from: &EmailAddress) -> String {
    format!("{message}@{}", from.domain())
}

// Header ---------------------------------------------------------------------------

/// Everything up to `MIME-Version`. Never names an envelope recipient that the content does not.
pub(crate) fn header(
    message: MessageId,
    parts: &SubmissionParts,
    content: &StructuredContent,
    host: &DomainName,
) -> Vec<u8> {
    let date = Date::new(parts.received_at.as_micros().div_euclid(1_000_000)).to_rfc822();
    let with = match parts.origin {
        Origin::Rest { .. } | Origin::Test { .. } => "with HTTP ",
        Origin::Smtp { .. } | Origin::Connector { .. } | Origin::Alert { .. } => "",
    };
    let id = message_id(message, &content.from.address);
    let mut out = format!(
        "Received: by {}\r\n\t{with}id {message};\r\n\t{date}\r\nDate: {date}\r\nMessage-ID: <{id}>\r\n",
        host.as_str()
    )
    .into_bytes();
    mailboxes(&mut out, "From", std::slice::from_ref(&content.from));
    mailboxes(&mut out, "Reply-To", &content.reply_to);
    mailboxes(&mut out, "To", &content.to);
    mailboxes(&mut out, "Cc", &content.cc);
    unstructured(&mut out, "Subject", content.subject.as_str());
    for header in content.headers.as_slice() {
        unstructured(&mut out, header.name(), header.value().as_str());
    }
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out
}

fn start(out: &mut Vec<u8>, name: &str) -> usize {
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b": ");
    name.len() + 2
}

/// One mailbox per line.
fn mailboxes(out: &mut Vec<u8>, name: &str, list: &[HeaderMailbox]) {
    if list.is_empty() {
        return;
    }
    let mut column = start(out, name);
    for (i, mailbox) in list.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b",\r\n ");
            column = 1;
        }
        let name = mailbox.name.as_ref().map(|name| name.as_str());
        let name = name.filter(|name| !name.is_empty());
        let address = mailbox.address.as_str();
        match name {
            Some(name) if must_encode(name) => {
                encoded_words(out, name);
                out.extend_from_slice(format!("\r\n <{address}>").as_bytes());
            }
            name => {
                let name = name.map(Into::into);
                let email = address.into();
                Mailbox { name, email }.write_header(out, column);
                // It ends the field, and the field may go on.
                out.truncate(out.len() - 2);
            }
        }
    }
    out.extend_from_slice(b"\r\n");
}

/// Text that `mail-builder` writes as it is, although a reader would not get it back: outer spaces
/// are dropped, and text that looks like an encoded word is decoded.
fn must_encode(text: &str) -> bool {
    let looks_encoded = |(_, rest): (&str, &str)| rest.contains("?=");
    text.starts_with(' ') || text.ends_with(' ') || text.split_once("=?").is_some_and(looks_encoded)
}

fn unstructured(out: &mut Vec<u8>, name: &str, text: &str) {
    let column = start(out, name);
    let longest_word = text.split(' ').map(str::len).max().unwrap_or(0);
    // Some readers make one space of several where a line was folded.
    let loses_space = text.contains("  ") && column + text.len() > USUAL_LINE;
    if must_encode(text) || loses_space {
        encoded_words(out, text);
        out.extend_from_slice(b"\r\n");
    } else if text.is_ascii() && longest_word <= LONGEST_LINE - LONGEST_NAME {
        // `mail-builder` would encode a word of more than 78 characters. That destroys fields with
        // a syntax of their own, such as `List-Unsubscribe` with a long link.
        fold(out, column, text);
    } else {
        Text::new(text).write_header(out, column);
    }
}

/// Breaks lines in front of spaces, which stay where they are.
fn fold(out: &mut Vec<u8>, mut column: usize, text: &str) {
    let mut rest = text;
    while !rest.is_empty() {
        let word = rest.len() - rest.trim_start_matches(' ').len();
        let end = rest[word..].find(' ').map_or(rest.len(), |at| word + at);
        if word > 0 && column + end > USUAL_LINE {
            out.extend_from_slice(b"\r\n");
            column = 0;
        }
        out.extend_from_slice(&rest.as_bytes()[..end]);
        column += end;
        rest = &rest[end..];
    }
    out.extend_from_slice(b"\r\n");
}

/// RFC 2047, with the "Q" characters that are safe everywhere. No character is split.
fn encoded_words(out: &mut Vec<u8>, text: &str) {
    const OPEN: &[u8] = b"=?utf-8?Q?";
    const LONGEST_WORD: usize = 75;
    // The first word may follow a long field name; no line gets near the limit that must hold.
    let mut left = 0;
    for (i, c) in text.chars().enumerate() {
        let mut utf8 = [0; 4];
        let utf8 = c.encode_utf8(&mut utf8).as_bytes();
        let is_plain = c.is_ascii_alphanumeric() || c == ' ';
        let needed = if is_plain { 1 } else { utf8.len() * 3 };
        if needed > left {
            if i > 0 {
                out.extend_from_slice(b"?=\r\n ");
            }
            out.extend_from_slice(OPEN);
            left = LONGEST_WORD - OPEN.len() - 2;
        }
        left -= needed;
        match c {
            ' ' => out.push(b'_'),
            _ if is_plain => out.extend_from_slice(utf8),
            _ => utf8.iter().for_each(|byte| escape(out, *byte)),
        }
    }
    out.extend_from_slice(b"?=");
}

fn escape(out: &mut Vec<u8>, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.extend_from_slice(&[
        b'=',
        HEX[usize::from(byte >> 4)],
        HEX[usize::from(byte & 15)],
    ]);
}

// Bodies ---------------------------------------------------------------------------

/// Makes every line ending CRLF, which RFC 2045 requires before either encoding.
#[derive(Default)]
struct LineEnds {
    after_cr: bool,
}

impl LineEnds {
    fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        for piece in chunk.split_inclusive(|byte| matches!(byte, b'\r' | b'\n')) {
            let is_second_half = std::mem::take(&mut self.after_cr) && piece == b"\n";
            if is_second_half {
                continue;
            }
            match piece.split_last() {
                Some((end @ (b'\r' | b'\n'), line)) => {
                    self.after_cr = *end == b'\r';
                    out.extend_from_slice(line);
                    out.extend_from_slice(b"\r\n");
                }
                _ => out.extend_from_slice(piece),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    QuotedPrintable,
    Base64,
}

impl Encoding {
    const fn name(self) -> &'static str {
        match self {
            Self::QuotedPrintable => "quoted-printable",
            Self::Base64 => "base64",
        }
    }
}

/// RFC 2045 section 6.7. Expects CRLF line ends.
#[derive(Default)]
struct QuotedPrintable {
    column: usize,
    /// A space or tab, which must be escaped if the line ends after it.
    blank: Option<u8>,
}

impl QuotedPrintable {
    fn push(&mut self, text: &[u8], out: &mut Vec<u8>) {
        for byte in text {
            match byte {
                b'\r' => {}
                b'\n' => {
                    self.finish(out);
                    out.extend_from_slice(b"\r\n");
                    self.column = 0;
                }
                _ => {
                    if let Some(blank) = self.blank.take() {
                        self.make_room(1, out);
                        out.push(blank);
                    }
                    match byte {
                        b' ' | b'\t' => self.blank = Some(*byte),
                        b'!'..=b'<' | b'>'..=b'~' => {
                            self.make_room(1, out);
                            out.push(*byte);
                        }
                        _ => {
                            self.make_room(3, out);
                            escape(out, *byte);
                        }
                    }
                }
            }
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        if let Some(blank) = self.blank.take() {
            self.make_room(3, out);
            escape(out, blank);
        }
    }

    /// At most 76 characters, of which the last may be the `=` of a soft line break.
    fn make_room(&mut self, length: usize, out: &mut Vec<u8>) {
        if self.column + length > 75 {
            out.extend_from_slice(b"=\r\n");
            self.column = 0;
        }
        self.column += length;
    }
}

/// RFC 2045 section 6.8, in lines of 76 characters.
struct Base64 {
    line: [u8; Self::LINE],
    filled: usize,
}

impl Base64 {
    const LINE: usize = 57;

    const fn new() -> Self {
        Self {
            line: [0; Self::LINE],
            filled: 0,
        }
    }

    const fn encoded_len(length: u64) -> u64 {
        let line = Self::LINE as u64;
        let rest = length % line;
        let last = if rest == 0 {
            0
        } else {
            rest.div_ceil(3) * 4 + 2
        };
        length / line * 78 + last
    }

    fn push(&mut self, mut text: &[u8], out: &mut Vec<u8>) {
        while !text.is_empty() {
            let (now, later) = text.split_at(text.len().min(Self::LINE - self.filled));
            self.line[self.filled..][..now.len()].copy_from_slice(now);
            self.filled += now.len();
            text = later;
            if self.filled == Self::LINE {
                self.finish(out);
            }
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        if self.filled == 0 {
            return;
        }
        for group in self.line[..self.filled].chunks(3) {
            let at = |i: usize| u32::from(group.get(i).copied().unwrap_or(0));
            let bits = at(0) << 16 | at(1) << 8 | at(2);
            let digit = |i: usize| match i <= group.len() {
                true => ALPHABET[(bits >> (18 - 6 * i) & 63) as usize],
                false => b'=',
            };
            out.extend_from_slice(&[digit(0), digit(1), digit(2), digit(3)]);
        }
        out.extend_from_slice(b"\r\n");
        self.filled = 0;
    }
}

enum Encoder {
    QuotedPrintable(QuotedPrintable),
    Base64(Base64),
}

impl Encoder {
    fn new(encoding: Encoding) -> Self {
        match encoding {
            Encoding::QuotedPrintable => Self::QuotedPrintable(QuotedPrintable::default()),
            Encoding::Base64 => Self::Base64(Base64::new()),
        }
    }

    fn push(&mut self, text: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::QuotedPrintable(encoder) => encoder.push(text, out),
            Self::Base64(encoder) => encoder.push(text, out),
        }
    }

    fn finish(&mut self, out: &mut Vec<u8>) {
        match self {
            Self::QuotedPrintable(encoder) => encoder.finish(out),
            Self::Base64(encoder) => encoder.finish(out),
        }
    }
}

// Stored bodies ----------------------------------------------------------------------

/// The media types and stored bodies, in the order in which they are stored and sent.
fn bodies(body: &StructuredBody) -> impl Iterator<Item = (&'static str, BodyRef)> {
    let (text, html) = match *body {
        StructuredBody::TextAndHtml { text, html } => (Some(text), Some(html)),
        StructuredBody::Text { text } => (Some(text), None),
        StructuredBody::Html { html } => (None, Some(html)),
    };
    let text = text.map(|text| ("text/plain", text));
    text.into_iter().chain(html.map(|html| ("text/html", html)))
}

/// Cuts the stored bytes at the end of each body.
struct Stored {
    reader: Box<dyn PayloadReader>,
    chunk: Bytes,
}

impl Stored {
    const WRONG_SIZE: StoreError = StoreError::Corrupt("a stored body does not have its size");

    async fn open(source: &dyn PayloadSource) -> Result<Self, StoreError> {
        Ok(Self {
            reader: source.open().await?,
            chunk: Bytes::new(),
        })
    }

    /// The next bytes of a body of which `left` bytes are missing.
    async fn take(&mut self, left: &mut u64) -> Result<Bytes, StoreError> {
        while self.chunk.is_empty() {
            self.chunk = self.reader.next_chunk().await?.ok_or(Self::WRONG_SIZE)?;
        }
        let length = usize::try_from(*left).map_or(self.chunk.len(), |n| n.min(self.chunk.len()));
        *left -= length as u64;
        Ok(self.chunk.split_to(length))
    }

    /// Reads to the end, because only that proves that nothing was cut off.
    async fn end(&mut self) -> Result<(), StoreError> {
        while self.chunk.is_empty() {
            match self.reader.next_chunk().await? {
                Some(chunk) => self.chunk = chunk,
                None => return Ok(()),
            }
        }
        Err(Self::WRONG_SIZE)
    }
}

// Rendering --------------------------------------------------------------------------

struct Part {
    /// What comes before the body.
    intro: Bytes,
    stored: u64,
    encoding: Encoding,
}

struct Layout {
    parts: Vec<Part>,
    /// What comes after the last body.
    end: Bytes,
}

/// How one structured message becomes MIME. Cheap to keep: it holds no body.
#[derive(Clone)]
pub struct Rendering {
    layout: Arc<Layout>,
    size: u64,
    content: Content,
}

impl Rendering {
    /// Reads the stored bodies once, to choose their encoding and to know the exact size.
    pub async fn plan(
        message: MessageId,
        parts: &SubmissionParts,
        content: &StructuredContent,
        host: &DomainName,
        stored: &dyn PayloadSource,
    ) -> Result<Self, StoreError> {
        let mut stored = Stored::open(stored).await?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let (mut canonical, mut encoded) = (Vec::new(), Vec::new());
        let mut intro = header(message, parts, content, host);
        // Neither encoding can produce `=_`, so no body can contain the boundary.
        let boundary = format!("=_{message}");
        let is_multipart = matches!(content.body, StructuredBody::TextAndHtml { .. });
        if is_multipart {
            let kind = ContentType::new("multipart/alternative");
            let kind = kind.attribute("boundary", boundary.as_str());
            let column = start(&mut intro, "Content-Type");
            kind.write_header(&mut intro, column);
        }

        let mut rendered = Vec::with_capacity(2);
        let (mut size, mut stored_size) = (0, 0);
        let mut line_is_open = false;
        for (media_type, body) in bodies(&content.body) {
            let mut line_ends = LineEnds::default();
            let mut quoted = QuotedPrintable::default();
            let (mut canonical_len, mut quoted_len) = (0, 0);
            let mut left = body.size;
            while left > 0 {
                let chunk = stored.take(&mut left).await?;
                hash.update(&chunk);
                canonical.clear();
                line_ends.push(&chunk, &mut canonical);
                canonical_len += canonical.len() as u64;
                encoded.clear();
                quoted.push(&canonical, &mut encoded);
                quoted_len += encoded.len() as u64;
                // The bodies may all be in memory, and then nothing here ever waits.
                tokio::task::consume_budget().await;
            }
            encoded.clear();
            quoted.finish(&mut encoded);
            quoted_len += encoded.len() as u64;
            let base64_len = Base64::encoded_len(canonical_len);
            let (encoding, length) = if quoted_len <= base64_len {
                (Encoding::QuotedPrintable, quoted_len)
            } else {
                (Encoding::Base64, base64_len)
            };
            line_is_open = encoding == Encoding::QuotedPrintable && quoted.column > 0;

            if is_multipart {
                intro.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
            }
            let column = start(&mut intro, "Content-Type");
            let kind = ContentType::new(media_type).attribute("charset", "utf-8");
            kind.write_header(&mut intro, column);
            start(&mut intro, "Content-Transfer-Encoding");
            intro.extend_from_slice(encoding.name().as_bytes());
            intro.extend_from_slice(b"\r\n\r\n");
            size += intro.len() as u64 + length;
            stored_size += body.size;
            rendered.push(Part {
                intro: std::mem::take(&mut intro).into(),
                stored: body.size,
                encoding,
            });
        }
        stored.end().await?;
        let end = if is_multipart {
            format!("\r\n--{boundary}--\r\n")
        } else if line_is_open {
            // The message must end with a line end that is not part of the text.
            "=\r\n".to_owned()
        } else {
            String::new()
        };
        size += end.len() as u64;
        let mut sha256 = [0; 32];
        sha256.copy_from_slice(hash.finish().as_ref());
        Ok(Self {
            layout: Arc::new(Layout {
                parts: rendered,
                end: end.into(),
            }),
            size,
            content: Content::RawMime(RawContent {
                body: BodyRef {
                    sha256,
                    size: stored_size,
                },
                authors: content.from.address.clone().into(),
            }),
        })
    }

    /// Bytes of the whole MIME message.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// What a transport is told. As for every raw message, the digest and the size are those of
    /// what the client sent; `plain_size` of the source is what goes over the wire.
    pub const fn content(&self) -> &Content {
        &self.content
    }

    pub fn source<'a>(&'a self, stored: &'a dyn PayloadSource) -> impl PayloadSource + 'a {
        RenderedSource {
            rendering: self,
            stored,
        }
    }
}

struct RenderedSource<'a> {
    rendering: &'a Rendering,
    stored: &'a dyn PayloadSource,
}

impl PayloadSource for RenderedSource<'_> {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async {
            Ok(Box::new(RenderedReader {
                stored: Stored::open(self.stored).await?,
                layout: Arc::clone(&self.rendering.layout),
                next: 0,
                body: None,
                canonical: Vec::new(),
            }) as Box<dyn PayloadReader>)
        })
    }

    fn plain_size(&self) -> u64 {
        self.rendering.size
    }
}

struct RenderedReader {
    stored: Stored,
    layout: Arc<Layout>,
    /// The part whose intro comes next.
    next: usize,
    body: Option<Body>,
    canonical: Vec<u8>,
}

struct Body {
    left: u64,
    line_ends: LineEnds,
    encoder: Encoder,
}

impl RenderedReader {
    /// State changes only after the last wait, so a dropped call loses nothing.
    async fn next(&mut self) -> Result<Option<Bytes>, StoreError> {
        loop {
            let Some(body) = &mut self.body else {
                let Some(part) = self.layout.parts.get(self.next) else {
                    return Ok(None);
                };
                self.next += 1;
                self.body = Some(Body {
                    left: part.stored,
                    line_ends: LineEnds::default(),
                    encoder: Encoder::new(part.encoding),
                });
                return Ok(Some(part.intro.clone()));
            };
            let mut out = Vec::new();
            if body.left > 0 {
                let chunk = self.stored.take(&mut body.left).await?;
                self.canonical.clear();
                body.line_ends.push(&chunk, &mut self.canonical);
                out.reserve(self.canonical.len() + self.canonical.len() / 2);
                body.encoder.push(&self.canonical, &mut out);
            } else {
                let is_last = self.next == self.layout.parts.len();
                if is_last {
                    self.stored.end().await?;
                }
                body.encoder.finish(&mut out);
                if is_last {
                    out.extend_from_slice(&self.layout.end);
                }
                self.body = None;
            }
            if !out.is_empty() {
                return Ok(Some(out.into()));
            }
        }
    }
}

impl PayloadReader for RenderedReader {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(self.next())
    }
}
