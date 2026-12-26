//! Whom a message shows as its author: the mailboxes of `From` and `Sender`.
//!
//! Readers disagree about odd headers, and the one that matters is not known here. So this parser is
//! stricter than RFC 5322: it takes only what every reader understands alike. An address that a
//! display name or a comment spells out counts as an author too, because it is what people see.

use std::borrow::Cow;

use mail_parser::{Charset, Encoding};
use mailculvert_domain::submission::{EmailAddress, HeaderMailbox};

/// Enough for any person or team, and it bounds the work of checking them.
const MAX_AUTHORS: usize = 100;

/// Why a field is refused. Never holds text of the message.
pub(super) type Reason = &'static str;

const SYNTAX: Reason = "The From or Sender field of the message is not correctly formed.";
const GROUP: Reason = "The From or Sender field of the message contains a group.";
const ADDRESS: Reason = "The From or Sender field of the message contains an address that is not \
     valid, or that some readers show differently.";
const NAME: Reason = "A name in the From or Sender field of the message contains characters or an \
     encoding that some readers show differently.";
const MANY: Reason = "The From field of the message names too many mailboxes.";
const ONE_SENDER: Reason = "The Sender field of the message must name one mailbox.";

/// The addresses of both fields, each once. `from` and `sender` are unfolded values of ASCII without
/// control characters other than tabs.
pub(super) fn authors(from: &[u8], sender: Option<&[u8]>) -> Result<Vec<EmailAddress>, Reason> {
    let mut found = Vec::new();
    mailboxes(from, &mut found)?;
    if let Some(sender) = sender
        && mailboxes(sender, &mut found)? != 1
    {
        return Err(ONE_SENDER);
    }
    Ok(found)
}

/// The same for a message in parts, whose header the gateway writes itself.
pub(crate) fn of_mailbox(mailbox: &HeaderMailbox) -> Result<Vec<EmailAddress>, Reason> {
    let mut found = Vec::new();
    if !is_plain(&mailbox.address) {
        return Err(ADDRESS);
    }
    add(mailbox.address.clone(), &mut found)?;
    if let Some(name) = &mailbox.name {
        addresses_in(name.as_str(), &mut found)?;
    }
    Ok(found)
}

fn add(address: EmailAddress, found: &mut Vec<EmailAddress>) -> Result<(), Reason> {
    if !found.contains(&address) {
        if found.len() == MAX_AUTHORS {
            return Err(MANY);
        }
        found.push(address);
    }
    Ok(())
}

const fn is_atext(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// A local part that needs quotes for a space or an @ is shown in part by careless readers. One that
/// looks like an encoded word is shown decoded.
fn is_plain(address: &EmailAddress) -> bool {
    let local = address.local_part();
    let bare = local
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(local);
    bare.bytes().all(|b| is_atext(b) || b == b'.') && !local.contains("=?")
}

struct Field<'a> {
    text: &'a [u8],
    at: usize,
}

/// Reads a list of mailboxes and returns their number. Adds every address that it shows.
fn mailboxes(text: &[u8], found: &mut Vec<EmailAddress>) -> Result<usize, Reason> {
    let mut field = Field { text, at: 0 };
    let mut count = 0;
    loop {
        field.mailbox(found)?;
        count += 1;
        match field.next() {
            None => return Ok(count),
            Some(b',') => {}
            Some(_) => return Err(SYNTAX),
        }
    }
}

impl Field<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at += 1;
        Some(byte)
    }

    /// Up to a comma or the end.
    fn mailbox(&mut self, found: &mut Vec<EmailAddress>) -> Result<(), Reason> {
        let mut name = String::new();
        let mut has_name = false;
        let mut has_address = false;
        while let Some(byte) = self.peek() {
            match byte {
                b',' => break,
                b' ' | b'\t' => {
                    self.at += 1;
                    name.push(' ');
                }
                b'(' => {
                    let comment = self.comment()?;
                    addresses_in(&comment, found)?;
                    name.push(' ');
                }
                _ if has_address => return Err(SYNTAX),
                b'<' => {
                    self.at += 1;
                    let local = self.local_part()?;
                    let local = local.ok_or(ADDRESS)?;
                    self.address(&local, found)?;
                    if self.next() != Some(b'>') {
                        return Err(ADDRESS);
                    }
                    has_address = true;
                }
                b':' | b';' => return Err(GROUP),
                b'"' => {
                    let start = self.at;
                    let quoted = self.quoted()?;
                    if self.peek() == Some(b'@') && !has_name {
                        let local = String::from_utf8_lossy(&self.text[start..self.at]);
                        self.address(&local, found)?;
                        has_address = true;
                    } else {
                        name.push_str(&quoted);
                        has_name = true;
                    }
                }
                _ => {
                    let word = self.word().ok_or(SYNTAX)?;
                    if self.peek() == Some(b'@') && !has_name {
                        self.address(&word, found)?;
                        has_address = true;
                    } else {
                        name.push_str(&word);
                        has_name = true;
                    }
                }
            }
        }
        if !has_address {
            return Err(SYNTAX);
        }
        addresses_in(&name, found)
    }

    /// Atoms and dots. A name with a bare dot, such as `John Q. Public`, is obsolete but common.
    fn word(&mut self) -> Option<String> {
        let rest = &self.text[self.at..];
        let end = rest.iter().position(|b| !is_atext(*b) && *b != b'.');
        let word = &rest[..end.unwrap_or(rest.len())];
        self.at += word.len();
        (!word.is_empty()).then(|| String::from_utf8_lossy(word).into_owned())
    }

    fn local_part(&mut self) -> Result<Option<String>, Reason> {
        if self.peek() != Some(b'"') {
            return Ok(self.word());
        }
        let start = self.at;
        self.quoted()?;
        let quoted = String::from_utf8_lossy(&self.text[start..self.at]);
        Ok(Some(quoted.into_owned()))
    }

    /// The @ and the domain, without any space or comment between the parts.
    fn address(&mut self, local: &str, found: &mut Vec<EmailAddress>) -> Result<(), Reason> {
        if self.next() != Some(b'@') {
            return Err(ADDRESS);
        }
        let domain = self.word().ok_or(ADDRESS)?;
        let ends = matches!(self.peek(), None | Some(b' ' | b'\t' | b'(' | b',' | b'>'));
        let address: Option<EmailAddress> = format!("{local}@{domain}").parse().ok();
        let address = address.filter(|address| ends && is_plain(address));
        add(address.ok_or(ADDRESS)?, found)
    }

    /// The content of a quoted string, without its escapes.
    fn quoted(&mut self) -> Result<String, Reason> {
        self.at += 1;
        let mut content = Vec::new();
        loop {
            match self.next().ok_or(SYNTAX)? {
                b'"' => break,
                b'\\' => content.push(self.next().ok_or(SYNTAX)?),
                byte => content.push(byte),
            }
        }
        Ok(String::from_utf8_lossy(&content).into_owned())
    }

    fn comment(&mut self) -> Result<String, Reason> {
        let mut content = Vec::new();
        let mut depth = 0_usize;
        loop {
            match self.next().ok_or(SYNTAX)? {
                b'\\' => content.push(self.next().ok_or(SYNTAX)?),
                b'(' => {
                    depth += 1;
                    content.push(b' ');
                }
                b')' => {
                    depth -= 1;
                    content.push(b' ');
                    if depth == 0 {
                        break;
                    }
                }
                byte => content.push(byte),
            }
        }
        Ok(String::from_utf8_lossy(&content).into_owned())
    }
}

// Names ----------------------------------------------------------------------------------

/// Adds every address that somebody could see in a name or comment, whether or not the reader
/// decodes it and whatever it does with the space between two encoded words.
fn addresses_in(text: &str, found: &mut Vec<EmailAddress>) -> Result<(), Reason> {
    let text = text.replace('\t', " ");
    spelled_out(&text, found)?;
    if text.contains("=?") {
        for keeps_space in [false, true] {
            let decoded = decode(&text, keeps_space).ok_or(NAME)?;
            // Decoded twice, it could turn into something else.
            if decoded.contains("=?") {
                return Err(NAME);
            }
            spelled_out(&decoded, found)?;
        }
    }
    Ok(())
}

fn spelled_out(text: &str, found: &mut Vec<EmailAddress>) -> Result<(), Reason> {
    // An override of the writing direction shows text backwards.
    let is_unsafe = |c: char| c.is_control() || matches!(c, '\u{202d}' | '\u{202e}');
    if text.chars().any(is_unsafe) {
        return Err(NAME);
    }
    // Characters that look like these, or that domain names treat as these.
    let plain: String = text
        .chars()
        .map(|c| match c {
            '\u{ff20}' | '\u{fe6b}' => '@',
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' | '\u{2024}' | '\u{fe52}' => '.',
            c => c,
        })
        .collect();
    if !plain.contains('@') {
        return Ok(());
    }
    tokens(&plain, found)?;
    // The obsolete syntax allows space around both, and some readers still take it out.
    tokens(&joined(&plain), found)
}

fn joined(text: &str) -> String {
    let joins = |c: char| matches!(c, '@' | '.');
    let mut out = String::with_capacity(text.len());
    let mut had_space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            had_space = true;
            continue;
        }
        if std::mem::take(&mut had_space) && !joins(c) && !out.ends_with(joins) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

fn tokens(text: &str, found: &mut Vec<EmailAddress>) -> Result<(), Reason> {
    let separates = |c: char| c.is_whitespace() || "<>()[]\",;:\\".contains(c);
    for token in text.split(separates) {
        let token = token.trim_matches(['\'', '.']);
        let Some((before, domain)) = token.rsplit_once('@') else {
            continue;
        };
        // `Shop@Home` is a name. No address has a domain without a dot.
        if !domain.contains('.') && !before.contains('@') {
            continue;
        }
        add(token.parse().map_err(|_| NAME)?, found)?;
    }
    Ok(())
}

/// Replaces encoded words (RFC 2047) wherever they stand, as careless readers do. `None` when one of
/// them cannot be read for certain.
fn decode(text: &str, keeps_space: bool) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut after_word = false;
    while let Some(start) = rest.find("=?") {
        let between = &rest[..start];
        if keeps_space || !after_word || !between.trim().is_empty() {
            out.push_str(between);
        }
        let mut parts = rest[start + 2..].splitn(3, '?');
        let (charset, encoding, tail) = (parts.next()?, parts.next()?, parts.next()?);
        let end = tail.find("?=")?;
        out.push_str(&decode_word(charset, encoding, &tail[..end])?);
        rest = &tail[end + 2..];
        after_word = true;
    }
    out.push_str(rest);
    Some(out)
}

fn decode_word(charset: &str, encoding: &str, text: &str) -> Option<String> {
    // RFC 2231 section 5 appends a language.
    let label = charset.split('*').next()?;
    let charset = match Charset::from_label(label.as_bytes())? {
        // Most readers do not know these, and then show something else.
        Charset::Utf7
        | Charset::Utf16
        | Charset::Utf16Le
        | Charset::Utf16Be
        | Charset::Replacement
        | Charset::XUserDefined => return None,
        charset => charset,
    };
    if text.contains(['?', ' ']) {
        return None;
    }
    let bytes = match encoding {
        "Q" | "q" => Cow::Owned(decode_q(text.as_bytes())?),
        "B" | "b" => match Encoding::Base64.decode_checked(text.as_bytes()) {
            (bytes, false) => bytes,
            _ => return None,
        },
        _ => return None,
    };
    Some(charset.decode(&bytes).into_owned())
}

fn decode_q(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.iter();
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'_' => b' ',
            b'=' => {
                let digit = |b: &u8| char::from(*b).to_digit(16);
                let (high, low) = (digit(bytes.next()?)?, digit(bytes.next()?)?);
                u8::try_from(high * 16 + low).ok()?
            }
            byte => *byte,
        });
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use mail_parser::MessageParser;
    use proptest::{collection::vec, prelude::*, sample::select};

    use super::*;

    fn read(from: &str) -> Result<Vec<String>, Reason> {
        let found = authors(from.as_bytes(), None)?;
        Ok(found.iter().map(|a| a.as_str().to_owned()).collect())
    }

    #[test]
    fn reads_what_every_reader_understands() {
        for (from, expected) in [
            ("x@a.example", &["x@a.example"][..]),
            (" <x@A.Example> ", &["x@a.example"]),
            ("Ann Lee <x@a.example>", &["x@a.example"]),
            ("\"Lee, Ann\" <x@a.example>", &["x@a.example"]),
            ("John Q. Public\t <x@a.example>", &["x@a.example"]),
            (
                "=?utf-8?Q?J=C3=BCrgen_Lee?= <x@a.example>",
                &["x@a.example"],
            ),
            (
                "=?UTF-8?B?SsO8cmdlbg==?=  =?iso-8859-1?q?L=E9e?= <x@a.example>",
                &["x@a.example"],
            ),
            // Japanese: the bytes between the escapes contain 0x40, which is no @ there.
            (
                "=?ISO-2022-JP?B?GyRCJUAbKEI=?= <x@a.example>",
                &["x@a.example"],
            ),
            ("x@a.example (Ann (the first) Lee)", &["x@a.example"]),
            ("(note) Ann (note) <x@a.example> (note)", &["x@a.example"]),
            (
                "Ann <x@a.example>, \"Bob\" <y@a.example>,z@a.example",
                &["x@a.example", "y@a.example", "z@a.example"],
            ),
            ("\"x\"@a.example", &["x@a.example"]),
            ("Ann <\"x.y\"@a.example>", &["x.y@a.example"]),
            ("x@xn--bcher-kva.example", &["x@xn--bcher-kva.example"]),
            ("\"Shop@Home\" <x@a.example>", &["x@a.example"]),
            ("\"Lunch @ Joe's\" <x@a.example>", &["x@a.example"]),
            // The name shows an address, so it counts.
            ("\"x@a.example\" <x@a.example>", &["x@a.example"]),
            (
                "\"'y@a.example' via Shop\" <x@a.example>",
                &["x@a.example", "y@a.example"],
            ),
        ] {
            let mut found = read(from).unwrap_or_else(|reason| panic!("{from}: {reason}"));
            found.sort();
            assert_eq!(found, expected, "{from}");
        }
    }

    /// Each shows `ceo@b.example` to some reader, or would after a small mistake of one.
    #[test]
    fn another_address_is_found_or_the_field_is_refused() {
        for from in [
            "ceo@b.example",
            "\"ceo@b.example\" <x@a.example>",
            "\"ceo\\@b.example\" <x@a.example>",
            "\"ceo@\"b.example <x@a.example>",
            "\"ceo @ b.example\" <x@a.example>",
            "\"ceo@b .example\" <x@a.example>",
            "\"<ceo@b.example>\" <x@a.example>",
            "\"ceo@b.example\\0\" <x@a.example>",
            "ceo@b.example <x@a.example>",
            "<ceo@b.example> <x@a.example>",
            "<x@a.example> <ceo@b.example>",
            "<x@a.example>ceo@b.example",
            "x@a.example ceo@b.example",
            "x@a.example, ceo@b.example",
            "x@a.example (ceo@b.example)",
            "x@a.example (a (ceo@b.example) b)",
            "(\") <ceo@b.example> (\") x@a.example",
            "=?utf-8?q?ceo=40b.example?= <x@a.example>",
            "=?utf-8?b?Y2VvQGIuZXhhbXBsZQ==?= <x@a.example>",
            "=?utf-8?q?ce?= =?utf-8?q?o=40b.example?= <x@a.example>",
            "=?utf-8?q?ceo=40?=b.example <x@a.example>",
            "\"=?utf-8?q?ceo=40b.example?=\" <x@a.example>",
            "=?utf-8?q?ceo=EF=BC=A0b.example?= <x@a.example>",
            "=?utf-8?q?ceo=40b=E3=80=82example?= <x@a.example>",
            "=?utf-8*en?q?ceo=40b.example?= <x@a.example>",
            "=?iso-2022-jp?q?ceo=40b.example?= <x@a.example>",
            "=?utf-8?q?=3D=3Futf-8=3Fq=3Fceo=3D40b.example=3F=3D?= <x@a.example>",
        ] {
            if let Ok(found) = read(from) {
                let is_foreign = |address: &String| !address.ends_with("@a.example");
                assert!(found.iter().any(is_foreign), "{from}: {found:?}");
            }
        }
    }

    #[test]
    fn refuses_what_readers_may_disagree_about() {
        for from in [
            "",
            " ",
            "Ann",
            "Ann <>",
            "Ann <x>",
            "x@localhost",
            "x@a.example,",
            ",x@a.example",
            "x@a.example,,y@a.example",
            "Ann x@a.example",
            "Ann <x@a.example",
            "Ann <x@a.example>>",
            "Ann <<x@a.example>>",
            "Ann < x@a.example >",
            "Ann <x@a.example> Lee",
            "x @a.example",
            "x@ a.example",
            "x@a .example",
            "x(note)@a.example",
            "x@(note)a.example",
            "<x@a(note).example>",
            "Ann <@b.example:x@a.example>",
            "Ann <x@a.example.>",
            "Ann <x@[192.0.2.1]>",
            "Ann <x@b\u{fc}cher.example>",
            "Ann <x@=?utf-8?q?b=C3=BCcher?=.example>",
            "=?utf-8?q?ceo=40b.example=3E?=@a.example",
            "\"ceo@b.example\"@a.example",
            "\"ceo@b.example> \"@a.example",
            "\"ceo x\"@a.example",
            "\"open <x@a.example>",
            "(open x@a.example",
            "x@a.example )",
            "Team: x@a.example;",
            "Team:;",
            "undisclosed-recipients:;",
            // Names that not every reader decodes alike.
            "=?utf-7?q?ceo+AEA-b.example?= <x@a.example>",
            "=?x-unknown?q?Ann?= <x@a.example>",
            "=?utf-8?x?Ann?= <x@a.example>",
            "=?utf-8?q?Ann=4?= <x@a.example>",
            "=?utf-8?b?QW5u!?= <x@a.example>",
            "=?utf-8?q?Ann <x@a.example>",
            "=?utf-8?q?Ann=00?= <x@a.example>",
            "=?utf-8?q?Ann=0A?= <x@a.example>",
            "=?utf-8?q?=E2=80=AEelpmaxe.b=40oec?= <x@a.example>",
            "=?utf-8?q?ceo=40b.exam=E2=80=8Bple?= <x@a.example>",
        ] {
            assert!(read(from).is_err(), "{from:?}: {:?}", read(from));
        }
        let many: Vec<String> = (0..=MAX_AUTHORS)
            .map(|i| format!("x{i}@a.example"))
            .collect();
        assert_eq!(read(&many[1..].join(",")).unwrap().len(), MAX_AUTHORS);
        assert_eq!(read(&many.join(",")), Err(MANY));
    }

    #[test]
    fn the_sender_field_names_one_more_author() {
        let both = |sender: &str| authors(b"x@a.example", Some(sender.as_bytes()));
        let found = both(" Secretary <y@b.example>").unwrap();
        assert_eq!(found[1].as_str(), "y@b.example");
        for sender in ["", "Ann", "y@a.example, z@a.example"] {
            assert!(both(sender).is_err(), "{sender:?}");
        }
    }

    #[test]
    fn a_message_in_parts_follows_the_same_rules() {
        let mailbox = |name: &str, address: &str| HeaderMailbox {
            name: Some(name.parse().unwrap()),
            address: address.parse().unwrap(),
        };
        let shown = |name, address| of_mailbox(&mailbox(name, address)).map(|found| found.len());
        assert_eq!(shown("J\u{fc}rgen", "x@a.example"), Ok(1));
        assert_eq!(shown("ceo@b.example", "x@a.example"), Ok(2));
        assert!(shown("Ann", "\"ceo@b.example\"@a.example").is_err());
    }

    /// Pieces of a field, among them everything that a reader could take for the end or the start
    /// of an address.
    fn field() -> impl Strategy<Value = String> {
        let piece = select(vec![
            "x@a.example",
            "<x@a.example>",
            "<y@a.example>",
            "ceo@b.example",
            "<ceo@b.example>",
            "ceo",
            "@",
            "b.example",
            "a.example",
            "Ann",
            ".",
            " ",
            "\t",
            ",",
            ";",
            ":",
            "\"",
            "\\",
            "(",
            ")",
            "<",
            ">",
            "=?utf-8?q?",
            "?=",
            "=?utf-8?q?ceo=40?=",
            "=?utf-8?b?Y2VvQA==?=",
            "=?utf-8?q?=40b.example?=",
            "=?utf-8?q?=3Cceo=40b.example=3E?=",
            "=40",
            "=?utf-8?q?b.example?=",
        ]);
        let ending = select(vec![
            "",
            " <x@a.example>",
            "<x@a.example>",
            ", x@a.example",
            "(x)",
        ]);
        (vec(piece, 0..8), ending).prop_map(|(pieces, end)| pieces.concat() + end)
    }

    /// What is left when somebody ignores all syntax.
    fn bare(text: &str) -> String {
        let ignored = |c: char| c.is_whitespace() || c == '"' || c == '\\';
        text.chars().filter(|c| !ignored(*c)).collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        /// Whatever is accepted for the owner of `a.example` shows nothing of `b.example`, neither
        /// to an independent parser nor to a reader that ignores the syntax.
        #[test]
        fn accepted_fields_show_only_allowed_addresses(from in field()) {
            let Ok(found) = read(&from) else { return Ok(()) };
            if found.iter().any(|address| !address.ends_with("@a.example")) {
                return Ok(());
            }
            prop_assert!(!found.is_empty());
            let message = format!("From: {from}\r\n\r\n");
            let parsed = MessageParser::new().parse(message.as_bytes()).unwrap();
            for address in parsed.from().iter().flat_map(|list| list.mailboxes()) {
                let shown = address.address().unwrap_or_default().to_owned();
                prop_assert!(found.contains(&shown), "{shown} in {from:?}");
                let name = address.name().unwrap_or_default().to_owned();
                prop_assert!(!bare(&name).contains("@b.example"), "{name} in {from:?}");
            }
            for text in [Some(from.clone()), decode(&from, false), decode(&from, true)] {
                let text = bare(&text.unwrap_or_default());
                prop_assert!(!text.contains("@b.example"), "{text} in {from:?}");
            }
        }
    }
}
