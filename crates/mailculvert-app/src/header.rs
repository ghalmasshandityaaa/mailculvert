//! What every input checks about a raw message while it streams past.

pub(crate) mod author;

use bytes::{Bytes, BytesMut};
use mail_parser::MessageParser;
use mailculvert_domain::{
    submission::{Authors, EmailAddress, MessageClass},
    time::Timestamp,
};

use crate::ports::{PayloadReader, PayloadSource, StoreError};

/// RFC 5322 section 3.6: at most once. Two `From` fields let two readers see two senders.
const UNIQUE: &[&str] = &[
    "from",
    "date",
    "sender",
    "reply-to",
    "to",
    "cc",
    "bcc",
    "message-id",
    "in-reply-to",
    "references",
    "subject",
    CLASS,
    EXPIRES,
];

/// What an application says to this gateway, because SMTP has no place for it. [`WithoutOwn`] takes
/// these fields out.
const OWN_PREFIX: &[u8] = b"x-mailculvert-";
const CLASS: &str = "x-mailculvert-class";
const EXPIRES: &str = "x-mailculvert-expires";

/// Fields that control a provider (architecture section 12), or that this gateway reserves.
const FORBIDDEN_PREFIXES: &[&str] = &[
    "x-smtpapi",
    "x-ses-",
    "x-mailgun-",
    "x-pm-",
    "x-mj-",
    "x-mailjet-",
    "x-mailin-",
    "x-sib-",
    "x-mailersend-",
    "x-smtp2go-",
    "x-msys-",
    "x-mc-",
    "resend-",
    "x-mailculvert-",
];

/// Whether the field would change how a provider treats the message.
pub(crate) fn is_forbidden(name: &[u8]) -> bool {
    FORBIDDEN_PREFIXES.iter().any(|prefix| {
        name.get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
    })
}

/// The length of one line. Longer values are not worth keeping as a reference.
const MAX_MESSAGE_ID: usize = 998;

const NO_FROM: HeaderFault = HeaderFault::Malformed("The message has no From field.");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderFault {
    Malformed(&'static str),
    Forbidden,
    Loop,
}

/// Expects lines that end in CRLF, as [`LineCheck`] and the SMTP data decoder guarantee.
pub struct HeaderScanner {
    max_size: usize,
    max_hops: usize,
    size: usize,
    /// The current line, when it is split over chunks.
    line: Vec<u8>,
    /// One bit per entry of `UNIQUE`.
    seen: u16,
    hops: usize,
    any_field: bool,
    /// The field whose value is kept, while its lines go on.
    keeps: Option<Kept>,
    message_id: Vec<u8>,
    from: Vec<u8>,
    sender: Option<Vec<u8>>,
    class: Option<Vec<u8>>,
    expires: Option<Vec<u8>>,
    authors: Option<Authors>,
    done: bool,
}

#[derive(Clone, Copy)]
enum Kept {
    MessageId,
    From,
    Sender,
    Class,
    Expires,
}

/// What the header says. Only a scanner that found nothing wrong makes one, so nobody can submit a
/// message without the check of its author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    pub(crate) message_id: Option<String>,
    pub(crate) authors: Authors,
    /// From `X-Mailculvert-Class` and `X-Mailculvert-Expires`.
    pub(crate) class: Option<MessageClass>,
    pub(crate) expires_at: Option<Timestamp>,
}

impl Scan {
    /// With its angle brackets, if the message has a usable one.
    pub fn message_id(&self) -> Option<&str> {
        self.message_id.as_deref()
    }

    /// Every address that `From` and `Sender` show, in names and comments too.
    pub fn authors(&self) -> &Authors {
        &self.authors
    }
}

impl HeaderScanner {
    pub fn new(max_size: usize, max_hops: usize) -> Self {
        Self {
            max_size,
            max_hops,
            size: 0,
            line: Vec::new(),
            seen: 0,
            hops: 0,
            any_field: false,
            keeps: None,
            message_id: Vec::new(),
            from: Vec::new(),
            sender: None,
            class: None,
            expires: None,
            authors: None,
            done: false,
        }
    }

    pub fn push(&mut self, mut chunk: &[u8]) -> Result<(), HeaderFault> {
        while !self.done && !chunk.is_empty() {
            let end = chunk.iter().position(|b| *b == b'\n').map(|at| at + 1);
            let (part, rest) = chunk.split_at(end.unwrap_or(chunk.len()));
            self.size += part.len();
            if self.size > self.max_size {
                return Err(HeaderFault::Malformed("The message header is too large."));
            }
            if end.is_none() {
                self.line.extend_from_slice(part);
            } else if self.line.is_empty() {
                self.end_line(part)?;
            } else {
                let mut line = std::mem::take(&mut self.line);
                line.extend_from_slice(part);
                self.end_line(&line)?;
            }
            chunk = rest;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<Scan, HeaderFault> {
        if !self.done {
            let line = std::mem::take(&mut self.line);
            if !line.is_empty() {
                self.end_line(&line)?;
            }
            self.end_header()?;
        }
        let id = self.message_id.trim_ascii();
        let usable = id.len() <= MAX_MESSAGE_ID
            && id.starts_with(b"<")
            && id.ends_with(b">")
            && id.contains(&b'@')
            && id.iter().all(u8::is_ascii_graphic);
        let class = self.class.map(|value| read_class(&value)).transpose()?;
        let expires_at = self.expires.map(|value| read_time(&value)).transpose()?;
        Ok(Scan {
            message_id: usable.then(|| String::from_utf8_lossy(id).into_owned()),
            authors: self.authors.ok_or(NO_FROM)?,
            class,
            expires_at,
        })
    }

    fn end_header(&mut self) -> Result<(), HeaderFault> {
        self.done = true;
        if self.seen & 1 == 0 {
            return Err(NO_FROM);
        }
        let authors = author::authors(&self.from, self.sender.as_deref());
        let authors = authors.map_err(HeaderFault::Malformed)?;
        self.authors = Some(authors.try_into().map_err(|_| NO_FROM)?);
        Ok(())
    }

    fn end_line(&mut self, line: &[u8]) -> Result<(), HeaderFault> {
        let line = line.strip_suffix(b"\r\n").unwrap_or(line);
        if line.is_empty() {
            return self.end_header();
        }
        if !line.is_ascii() {
            return Err(HeaderFault::Malformed(
                "The message header must be ASCII; encode other text as in RFC 2047.",
            ));
        }
        if line.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
            return Err(HeaderFault::Malformed(
                "The message header contains a control character.",
            ));
        }
        if matches!(line[0], b' ' | b'\t') {
            // Some readers take a line of only spaces for the end of the header, others do not.
            if !self.any_field || line.trim_ascii().is_empty() {
                return Err(HeaderFault::Malformed("A header line is folded wrongly."));
            }
            self.keep(line);
            return Ok(());
        }
        let name = line.split(|b| *b == b':').next().unwrap_or_default();
        if name.is_empty() || name.len() == line.len() || !name.iter().all(u8::is_ascii_graphic) {
            return Err(HeaderFault::Malformed(
                "A header line has no valid field name.",
            ));
        }
        self.field(name, &line[name.len() + 1..])
    }

    fn keep(&mut self, value: &[u8]) {
        match self.keeps {
            Some(Kept::MessageId) if self.message_id.len() <= MAX_MESSAGE_ID => {
                self.message_id.extend_from_slice(value);
            }
            Some(Kept::From) => self.from.extend_from_slice(value),
            Some(Kept::Sender) => {
                let sender = self.sender.get_or_insert_default();
                sender.extend_from_slice(value);
            }
            Some(Kept::Class) => self.class.get_or_insert_default().extend_from_slice(value),
            Some(Kept::Expires) => {
                let expires = self.expires.get_or_insert_default();
                expires.extend_from_slice(value);
            }
            Some(Kept::MessageId) | None => {}
        }
    }

    fn field(&mut self, name: &[u8], value: &[u8]) -> Result<(), HeaderFault> {
        self.any_field = true;
        self.keeps = None;
        let unique = |unique: &&str| name.eq_ignore_ascii_case(unique.as_bytes());
        let unique = UNIQUE.iter().position(unique);
        if unique.is_none() && is_forbidden(name) {
            return Err(HeaderFault::Forbidden);
        }
        if name.eq_ignore_ascii_case(b"received") {
            self.hops += 1;
            if self.hops >= self.max_hops {
                return Err(HeaderFault::Loop);
            }
        }
        if let Some(index) = unique {
            if self.seen & (1 << index) != 0 {
                return Err(HeaderFault::Malformed(
                    "A header field that may appear once is repeated.",
                ));
            }
            self.seen |= 1 << index;
            self.keeps = match UNIQUE[index] {
                "from" => Some(Kept::From),
                "sender" => Some(Kept::Sender),
                "message-id" => Some(Kept::MessageId),
                CLASS => Some(Kept::Class),
                EXPIRES => Some(Kept::Expires),
                _ => None,
            };
            self.keep(value);
        }
        Ok(())
    }
}

fn read_class(value: &[u8]) -> Result<MessageClass, HeaderFault> {
    let text = std::str::from_utf8(value.trim_ascii()).unwrap_or_default();
    let class = text.to_ascii_lowercase().parse();
    class.map_err(|_| HeaderFault::Malformed("X-Mailculvert-Class does not name a class."))
}

fn read_time(value: &[u8]) -> Result<Timestamp, HeaderFault> {
    let text = std::str::from_utf8(value.trim_ascii()).unwrap_or_default();
    let time = text.parse::<jiff::Timestamp>();
    time.map(|time| Timestamp::from_micros(time.as_microsecond()))
        .map_err(|_| HeaderFault::Malformed("X-Mailculvert-Expires is no time as in RFC 3339."))
}

/// Takes the fields of this gateway out of a message while it is stored, so that nobody ever gets them.
/// Everything else stays byte for byte.
#[derive(Default)]
pub(crate) struct WithoutOwn {
    place: Place,
    /// The start of a line that does not say yet whose field it is.
    start: Vec<u8>,
    /// Whether the current field goes away, with all of its lines.
    drops: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Place {
    #[default]
    LineStart,
    Line,
    Body,
}

impl WithoutOwn {
    /// Adds to `out` what stays of the header, and returns the part of the chunk that belongs to the body.
    pub fn push<'a>(&mut self, mut chunk: &'a [u8], out: &mut Vec<u8>) -> &'a [u8] {
        while let Some((first, rest)) = chunk.split_first() {
            match self.place {
                Place::Body => return chunk,
                Place::Line => {
                    let end = chunk.iter().position(|b| *b == b'\n').map(|at| at + 1);
                    let (line, rest) = chunk.split_at(end.unwrap_or(chunk.len()));
                    if !self.drops {
                        out.extend_from_slice(line);
                    }
                    if end.is_some() {
                        self.place = Place::LineStart;
                    }
                    chunk = rest;
                }
                Place::LineStart => {
                    self.start.push(*first);
                    self.decide(out);
                    chunk = rest;
                }
            }
        }
        chunk
    }

    fn decide(&mut self, out: &mut Vec<u8>) {
        let start = &self.start[..];
        let same = OWN_PREFIX.get(..start.len());
        let same = same.is_some_and(|prefix| start.eq_ignore_ascii_case(prefix));
        if start == b"\r" || (same && start.len() < OWN_PREFIX.len()) {
            return;
        }
        self.place = match start {
            b"\r\n" => Place::Body,
            // It cannot be the end of a field name, so the scanner refuses the message.
            [.., b'\n'] => Place::LineStart,
            _ => Place::Line,
        };
        let is_continued = matches!(start[0], b' ' | b'\t');
        self.drops = self.place != Place::Body && (same || (is_continued && self.drops));
        if !self.drops {
            out.extend_from_slice(start);
        }
        self.start.clear();
    }

    /// What is left of a message without a body.
    pub fn finish(self) -> Vec<u8> {
        self.start
    }
}

// Stored messages ------------------------------------------------------------------------

/// More than any accepted header, which is limited at submission.
const MAX_HEAD: usize = 1024 * 1024;

/// Reads until the header is complete. The first part can hold the beginning of the body.
pub async fn split(
    source: &dyn PayloadSource,
) -> Result<(Bytes, Box<dyn PayloadReader>), StoreError> {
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
pub fn head_end(text: &[u8]) -> usize {
    if text.starts_with(b"\r\n") {
        return 0;
    }
    let end = text.windows(4).position(|four| four == b"\r\n\r\n");
    end.map_or(text.len(), |at| at + 2)
}

/// Whom `To` and `Cc` of a stored message name. Empty when a reader could not tell for sure.
pub async fn named(source: &dyn PayloadSource) -> Result<Vec<EmailAddress>, StoreError> {
    let (head, _) = split(source).await?;
    let parsed = MessageParser::default().parse_headers(&head[..]);
    let lists = parsed.iter().flat_map(|parsed| [parsed.to(), parsed.cc()]);
    let mailboxes = lists.flatten().flat_map(|list| list.mailboxes());
    let addresses = mailboxes.map(|mailbox| mailbox.address()?.parse().ok());
    Ok(addresses.collect::<Option<_>>().unwrap_or_default())
}

// Lines ----------------------------------------------------------------------------------

/// RFC 5322 section 2.1.1, without CRLF.
const MAX_LINE: usize = 998;

/// Only CRLF ends a line. For inputs whose protocol does not check that itself.
#[derive(Default)]
pub struct LineCheck {
    length: usize,
    after_cr: bool,
}

impl LineCheck {
    const BARE: HeaderFault =
        HeaderFault::Malformed("The message has a CR or LF on its own; lines must end with CR LF.");

    pub fn push(&mut self, chunk: &[u8]) -> Result<(), HeaderFault> {
        for piece in chunk.split_inclusive(|b| matches!(b, b'\r' | b'\n')) {
            if std::mem::take(&mut self.after_cr) {
                if piece != b"\n" {
                    return Err(Self::BARE);
                }
                self.length = 0;
                continue;
            }
            self.after_cr = piece.ends_with(b"\r");
            self.length += piece.len() - usize::from(self.after_cr);
            if piece.ends_with(b"\n") {
                return Err(Self::BARE);
            }
            if self.length > MAX_LINE {
                return Err(HeaderFault::Malformed("A line of the message is too long."));
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<(), HeaderFault> {
        if self.after_cr {
            Err(Self::BARE)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(message: &str) -> Result<Option<String>, HeaderFault> {
        scan_all(message).map(|scan| scan.message_id)
    }

    fn scan_all(message: &str) -> Result<Scan, HeaderFault> {
        let whole = {
            let mut scanner = HeaderScanner::new(1000, 5);
            scanner
                .push(message.as_bytes())
                .and_then(|()| scanner.finish())
        };
        for size in 1..5 {
            let mut scanner = HeaderScanner::new(1000, 5);
            let split = message
                .as_bytes()
                .chunks(size)
                .try_for_each(|chunk| scanner.push(chunk))
                .and_then(|()| scanner.finish());
            assert_eq!(split, whole, "chunks of {size}");
        }
        whole
    }

    #[test]
    fn finds_the_message_id_in_any_case_and_folding() {
        for (field, expected) in [
            ("Message-ID: <a@example.com>", Some("<a@example.com>")),
            ("MESSAGE-id:<a@example.com>  ", Some("<a@example.com>")),
            ("Message-ID:\r\n\t<a@example.com>", Some("<a@example.com>")),
            ("Message-ID: a@example.com", None),
            ("Message-ID: <a b@example.com>", None),
            ("Message-ID:", None),
            ("X-Message-ID: <a@example.com>", None),
        ] {
            let message = format!("From: a@example.com\r\n{field}\r\nTo: b\r\n\r\nbody\r\n");
            assert_eq!(scan(&message), Ok(expected.map(str::to_owned)), "{field}");
        }
    }

    #[test]
    fn the_authors_come_from_both_fields_and_every_fold() {
        let message = "Sender:\r\n y@a.example\r\nFROM: \"ceo@\r\n\tb.example\"\r\n <x@a.example>\r\n\
             To: z@c.example\r\n\r\nFrom: w@d.example\r\n";
        let scan = scan_all(message).unwrap();
        let mut authors: Vec<_> = scan
            .authors()
            .as_slice()
            .iter()
            .map(|a| a.as_str())
            .collect();
        authors.sort_unstable();
        assert_eq!(authors, ["ceo@b.example", "x@a.example", "y@a.example"]);
    }

    #[test]
    fn the_body_is_not_searched() {
        let message =
            "From: a@b.example\r\n\r\nMessage-ID: <a@example.com>\r\nX-SMTPAPI: {}\r\n\u{fc}\r\n";
        assert_eq!(scan(message), Ok(None));
        assert_eq!(
            scan("From: a@b.example\r\n"),
            Ok(None),
            "a message may have no body"
        );
    }

    #[test]
    fn refuses_malformed_headers() {
        for header in [
            "",
            "\r\n",
            "Subject: no sender\r\n",
            "From: a@b.example\r\nFrom: b\r\n",
            "From: a@b.example\r\nsubject: 1\r\nSubject: 2\r\n",
            " folded first\r\nFrom: a@b.example\r\n",
            "From: a@b.example\r\n \r\nTo: b\r\n",
            "From: a@b.example\r\nno colon here\r\n",
            "From: a@b.example\r\n: no name\r\n",
            "From : a@b.example\r\n",
            "From: a@b.example\r\nSub ject: a\r\n",
            "From: a@b.example\r\nSubject: b\u{fc}cher\r\n",
            "From: a@b.example\r\nSubject: \0\r\n",
        ] {
            let result = scan(&format!("{header}\r\nbody\r\n"));
            assert!(
                matches!(result, Err(HeaderFault::Malformed(_))),
                "{header:?} {result:?}"
            );
        }
    }

    #[test]
    fn refuses_fields_that_control_a_provider() {
        for name in [
            "X-SMTPAPI",
            "x-ses-configuration-set",
            "X-Mailgun-Tag",
            "X-PM-Message-Stream",
            "X-MJ-TemplateID",
            "Resend-Idempotency-Key",
            "X-Mailculvert-Anything",
            "X-Mailculvert-Classes",
        ] {
            let message = format!("From: a@b.example\r\n{name}: v\r\n\r\n");
            assert_eq!(scan(&message), Err(HeaderFault::Forbidden), "{name}");
        }
        assert_eq!(
            scan("From: a@b.example\r\nX-Session: v\r\nResent-To: b\r\n\r\n"),
            Ok(None)
        );
    }

    #[test]
    fn reads_class_and_expiry_or_refuses_the_message() {
        let read = |fields: &str| scan_all(&format!("From: a@b.example\r\n{fields}\r\n\r\n"));
        let both = "x-mailculvert-CLASS:  OTP \r\nX-Mailculvert-Expires:\r\n 2026-01-01T00:05:00Z";
        let scan = read(both).unwrap();
        assert_eq!(scan.class, Some(MessageClass::Otp));
        let five_past = Timestamp::from_micros(1_767_225_900_000_000);
        assert_eq!(scan.expires_at, Some(five_past));
        let scan = read("Subject: X-Mailculvert-Class: otp").unwrap();
        assert_eq!((scan.class, scan.expires_at), (None, None));
        for bad in [
            "X-Mailculvert-Class: urgent",
            "X-Mailculvert-Class:",
            "X-Mailculvert-Class: otp, reset",
            "X-Mailculvert-Class: otp\r\nX-Mailculvert-Class: otp",
            "X-Mailculvert-Expires: 300",
            "X-Mailculvert-Expires: 2026-01-01T00:05:00",
            "X-Mailculvert-Expires: 2026-01-01T00:05:00Z\r\nx-mailculvert-expires: 2026-01-01T00:05:00Z",
        ] {
            assert!(matches!(read(bad), Err(HeaderFault::Malformed(_))), "{bad}");
        }
    }

    #[test]
    fn only_the_fields_of_the_gateway_go_away() {
        for (message, expected) in [
            (
                "From: a\r\nX-Mailculvert-Class: otp\r\nTo: b\r\n\r\nX-Mailculvert-Class: body\r\n",
                "From: a\r\nTo: b\r\n\r\nX-Mailculvert-Class: body\r\n",
            ),
            (
                "x-mailculvert-expires:\r\n\tfolded\r\n twice\r\nTo: b,\r\n c\r\n\r\n",
                "To: b,\r\n c\r\n\r\n",
            ),
            (
                "X-MAILCULVERT-Class: a\r\nX-Mailculvert-Expires: b\r\n\r\nbody",
                "\r\nbody",
            ),
            (
                "X-Mailculver: kept\r\nX: y\r\n",
                "X-Mailculver: kept\r\nX: y\r\n",
            ),
            ("To: b\r\nX-Mailcul", "To: b\r\nX-Mailcul"),
            ("\r\nX-Mailculvert-Class: a", "\r\nX-Mailculvert-Class: a"),
            ("", ""),
        ] {
            for size in [1, 2, 3, 7, 20, 1000] {
                let (mut own, mut out) = (WithoutOwn::default(), Vec::new());
                for chunk in message.as_bytes().chunks(size) {
                    let body = own.push(chunk, &mut out);
                    out.extend_from_slice(body);
                }
                out.extend_from_slice(&own.finish());
                let out = String::from_utf8(out).unwrap();
                assert_eq!(out, expected, "{message:?} by {size}");
            }
        }
    }

    #[test]
    fn only_crlf_ends_a_line() {
        let long = "x".repeat(MAX_LINE);
        for (text, good) in [
            ("a\r\nb\r\n".to_owned(), true),
            ("\r\n\r\nno end".to_owned(), true),
            (format!("{long}\r\n{long}\r\n"), true),
            (format!("{long}x\r\n"), false),
            ("a\nb".to_owned(), false),
            ("a\rb".to_owned(), false),
            ("a\r\r\n".to_owned(), false),
            ("a\r\n\n".to_owned(), false),
            ("a\r".to_owned(), false),
        ] {
            for size in [1, 2, 3, 5000] {
                let mut check = LineCheck::default();
                let result = text
                    .as_bytes()
                    .chunks(size)
                    .try_for_each(|chunk| check.push(chunk))
                    .and_then(|()| check.finish());
                assert_eq!(result.is_ok(), good, "{text:?} in chunks of {size}");
            }
        }
    }

    #[test]
    fn counts_hops() {
        let message = |hops| {
            format!(
                "{}From: a@b.example\r\n\r\n",
                "Received: x\r\n".repeat(hops)
            )
        };
        assert_eq!(scan(&message(4)), Ok(None));
        assert_eq!(scan(&message(5)), Err(HeaderFault::Loop));
    }

    #[test]
    fn limits_the_size() {
        let message = |filler| format!("From: a@b.example\r\nX: {}\r\n\r\n", "x".repeat(filler));
        // 19 for From, 5 around the filler, 2 for the empty line.
        assert_eq!(scan(&message(1000 - 26)), Ok(None));
        assert!(matches!(
            scan(&message(1000 - 25)),
            Err(HeaderFault::Malformed(_))
        ));
    }
}
