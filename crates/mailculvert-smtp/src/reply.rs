//! Replies of other servers.
//!
//! Parsed here and not with `smtp-proto`, which stores each part of an enhanced code in a byte
//! (`5.7.509` becomes `5.7.255`) and accepts lines whose codes differ.

use mailculvert_app::ports::Reply;

/// Longer texts are cut: they are for a person to read.
const MAX_TEXT: usize = 500;

/// Splits a leading enhanced status code (RFC 3463) from the text after it.
pub(crate) fn split_enhanced(text: &str) -> Option<(&str, &str)> {
    let end = text.find(' ').unwrap_or(text.len());
    let (code, rest) = text.split_at(end);
    let mut parts = code.split('.');
    let class = parts.next()?;
    let is_number =
        |part: &str| (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    let valid = matches!(class, "2" | "4" | "5")
        && parts.next().is_some_and(is_number)
        && parts.next().is_some_and(is_number)
        && parts.next().is_none();
    valid.then(|| (code, rest.trim_start_matches(' ')))
}

/// A complete reply as received: one or more lines with CRLF and the same code.
#[derive(Debug, Default)]
pub(crate) struct RawReply {
    pub code: u16,
    pub bytes: Vec<u8>,
}

/// The server does not speak SMTP, or not as expected; nothing it said can be relied on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NotAReply;

impl RawReply {
    /// Adds one line. `true` when it was the last.
    pub fn push(&mut self, line: &[u8]) -> Result<bool, NotAReply> {
        let text = line.strip_suffix(b"\r\n").unwrap_or(line);
        let code = match text {
            [a @ b'2'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9', ..] => [a, b, c]
                .into_iter()
                .fold(0, |code, digit| code * 10 + u16::from(digit - b'0')),
            _ => return Err(NotAReply),
        };
        if !self.bytes.is_empty() && code != self.code {
            return Err(NotAReply);
        }
        self.code = code;
        self.bytes.extend_from_slice(line);
        match text.get(3) {
            None | Some(b' ') => Ok(true),
            Some(b'-') => Ok(false),
            Some(_) => Err(NotAReply),
        }
    }

    pub fn sanitized(&self, secrets: &Secrets<'_>) -> Reply {
        let class = char::from(b'0' + u8::try_from(self.code / 100).unwrap_or(0));
        let mut enhanced = None;
        let mut text = String::new();
        for line in self.bytes.split_inclusive(|b| *b == b'\n') {
            let line = String::from_utf8_lossy(line.get(4..).unwrap_or_default());
            let line = line.trim();
            let line = match split_enhanced(line) {
                Some((code, rest)) if code.starts_with(class) => {
                    enhanced.get_or_insert_with(|| code.to_owned());
                    rest
                }
                _ => line,
            };
            if !text.is_empty() && !line.is_empty() {
                text.push(' ');
            }
            text.push_str(line);
        }
        Reply {
            code: self.code,
            enhanced,
            text: secrets.remove(&text),
        }
    }
}

/// Text that must not be logged, stored or shown, besides everything that looks like an address.
#[derive(Clone, Copy, Default)]
pub struct Secrets<'a> {
    pub account: &'a [zeroize::Zeroizing<String>],
    pub message: &'a [&'a str],
}

impl Secrets<'_> {
    /// Also removes control characters and anything but ASCII, and limits the length.
    pub fn remove(&self, text: &str) -> String {
        let mut text: String = text
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        for secret in self.account {
            text = replace_ignoring_case(&text, secret, "[redacted]");
        }
        for address in self.message {
            text = replace_ignoring_case(&text, address, "[address]");
        }
        let ends_word = |c: char| c.is_whitespace() || "<>()[]{}\"',;:|".contains(c);
        let mut clean = String::with_capacity(text.len().min(MAX_TEXT));
        for part in text.split_inclusive(ends_word) {
            let word = part.trim_end_matches(ends_word);
            // Addresses also appear percent-encoded in links, and as in a VERP return path.
            let is_address = word.contains('@')
                || word
                    .as_bytes()
                    .windows(3)
                    .any(|three| three.eq_ignore_ascii_case(b"%40"));
            clean.push_str(if is_address { "[address]" } else { word });
            clean.push_str(&part[word.len()..]);
        }
        clean
            .chars()
            .map(|c| if c.is_ascii() { c } else { '?' })
            .take(MAX_TEXT)
            .collect()
    }
}

fn replace_ignoring_case(text: &str, secret: &str, with: &str) -> String {
    if secret.is_empty() {
        return text.to_owned();
    }
    let lower = text.to_ascii_lowercase();
    let secret = secret.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    // ASCII lowercasing keeps every byte position.
    for (at, _) in lower.match_indices(&secret) {
        out.push_str(&text[from..at]);
        out.push_str(with);
        from = at + secret.len();
    }
    out.push_str(&text[from..]);
    out
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;

    fn read(text: &str, secrets: &Secrets<'_>) -> Result<Reply, NotAReply> {
        let mut reply = RawReply::default();
        let mut lines = text.split_inclusive("\r\n");
        while !reply.push(lines.next().ok_or(NotAReply)?.as_bytes())? {}
        Ok(reply.sanitized(secrets))
    }

    fn text(text: &str) -> String {
        read(&format!("550 {text}\r\n"), &Secrets::default())
            .unwrap()
            .text
    }

    #[test]
    fn joins_lines_and_takes_the_enhanced_code_off_each() {
        let reply = read(
            "550-5.7.509 Access denied,\r\n550-5.7.509 see policy\r\n550 5.7.509\r\n",
            &Secrets::default(),
        )
        .unwrap();
        assert_eq!(reply.enhanced.as_deref(), Some("5.7.509"));
        assert_eq!(reply.text, "Access denied, see policy");
        assert_eq!(read("250\r\n", &Secrets::default()).unwrap().code, 250);
    }

    #[test]
    fn an_enhanced_code_of_another_class_is_text() {
        let reply = read("550 2.0.0 fine\r\n", &Secrets::default()).unwrap();
        assert_eq!((reply.enhanced, reply.text.as_str()), (None, "2.0.0 fine"));
        assert_eq!(text("5.1 short"), "5.1 short");
        assert_eq!(text("5.1.1234 long"), "5.1.1234 long");
    }

    #[test]
    fn refuses_what_is_not_a_reply() {
        for text in [
            "hello\r\n",
            "25\r\n",
            "199 low\r\n",
            "600 high\r\n",
            "250_no\r\n",
            "250-first\r\n550 second\r\n",
            "250-unfinished\r\n",
        ] {
            assert_eq!(read(text, &Secrets::default()), Err(NotAReply), "{text:?}");
        }
    }

    #[test]
    fn removes_addresses_in_every_form() {
        assert_eq!(
            text("<bob@example.com>: unknown, (Ann.Lee@x.test) mailto:c@d.test"),
            "<[address]>: unknown, ([address]) mailto:[address]"
        );
        assert_eq!(
            text("see https://x.test/why?to=bob%40example.com now"),
            "see https:[address] now"
        );
        let known = Secrets {
            message: &["\"odd name\"@example.com"],
            ..Secrets::default()
        };
        let reply = read("550 no \"Odd Name\"@example.com here\r\n", &known).unwrap();
        assert_eq!(reply.text, "no [address] here");
    }

    #[test]
    fn removes_credentials_and_unsafe_characters() {
        let account = [Zeroizing::new("hunter2".to_owned())];
        let secrets = Secrets {
            account: &account,
            ..Secrets::default()
        };
        let reply = read("535 bad HUNTER2\x1b[31m\0 caf\u{e9}\r\n", &secrets).unwrap();
        assert_eq!(reply.text, "bad [redacted] [31m  caf?");
        assert_eq!(text(&"x".repeat(2000)).len(), MAX_TEXT);
    }
}
