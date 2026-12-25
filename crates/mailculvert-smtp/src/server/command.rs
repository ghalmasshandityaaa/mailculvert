//! One command line into a command.
//!
//! `smtp-proto` parses everything except MAIL and RCPT. Its address parser drops the quotes of a
//! local part, reads `<postmaster>` as the null sender, and its parameter parser accepts repeated
//! parameters and wraps a very large SIZE, so those two commands are parsed here.

use mailculvert_domain::submission::{EmailAddress, EnvelopeSender};
use smtp_proto::{AUTH_LOGIN, AUTH_PLAIN, Error, Request};

use super::answer::Answer;

/// RFC 5321 section 4.5.3.1.3, with the angle brackets.
const MAX_PATH: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mechanism {
    Plain,
    Login,
    Unsupported,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    Ehlo(&'a str),
    Helo(&'a str),
    StartTls,
    Auth {
        mechanism: Mechanism,
        initial: Option<&'a str>,
    },
    Mail {
        sender: EnvelopeSender,
        size: Option<u64>,
    },
    Rcpt(EmailAddress),
    Data,
    Reset,
    Quit,
    Noop,
    Verify,
    Help,
    /// Known, but not offered.
    Unimplemented,
    /// BDAT: known, not offered, and followed by bytes that are not commands.
    Chunk,
}

const fn syntax(text: &'static str) -> Answer {
    Answer::fixed(501, "5.5.4", text)
}

/// `line` ends in CRLF and holds no other CR or LF.
pub(crate) fn parse(line: &[u8]) -> Result<Command<'_>, Answer> {
    let bytes = line.strip_suffix(b"\r\n").unwrap_or(line);
    let is_verb = |verb: &[u8]| {
        bytes
            .get(..4)
            .is_some_and(|start| start.eq_ignore_ascii_case(verb))
            && bytes.get(4).is_none_or(|b| *b == b' ')
    };
    if bytes.iter().any(u8::is_ascii_control) {
        return Err(Answer::fixed(
            500,
            "5.5.2",
            "The command contains a control character.",
        ));
    }
    let text = match str::from_utf8(bytes) {
        Ok(text) if text.is_ascii() => text.trim_end_matches(' '),
        // RFC 6531 section 3.5, for a server without SMTPUTF8.
        _ => {
            let code = if is_verb(b"RCPT") { 553 } else { 550 };
            return Err(if is_verb(b"MAIL") || is_verb(b"RCPT") {
                Answer::fixed(
                    code,
                    "5.6.7",
                    "Addresses must be ASCII; write domains as xn--.",
                )
            } else {
                Answer::fixed(500, "5.5.2", "Commands must be ASCII.")
            });
        }
    };
    if is_verb(b"MAIL") {
        return mail(text);
    }
    if is_verb(b"RCPT") {
        return rcpt(text);
    }
    let (_, argument) = text.split_once(' ').unwrap_or((text, ""));
    let argument = argument.trim_start_matches(' ');
    let host = argument.split(' ').next().unwrap_or_default();
    let alone = |command| {
        if argument.is_empty() {
            Ok(command)
        } else {
            Err(syntax("This command takes no arguments."))
        }
    };
    match Request::parse(&mut line.iter()) {
        Ok(Request::Ehlo { .. }) => Ok(Command::Ehlo(host)),
        Ok(Request::Helo { .. }) => Ok(Command::Helo(host)),
        Ok(Request::Auth { mechanism, .. }) => {
            let mut words = argument.split(' ').filter(|word| !word.is_empty()).skip(1);
            let initial = words.next();
            if words.next().is_some() {
                return Err(syntax("AUTH takes a mechanism and one initial response."));
            }
            Ok(Command::Auth {
                mechanism: match mechanism {
                    AUTH_PLAIN => Mechanism::Plain,
                    AUTH_LOGIN => Mechanism::Login,
                    _ => Mechanism::Unsupported,
                },
                initial,
            })
        }
        Ok(Request::StartTls) => alone(Command::StartTls),
        Ok(Request::Data) => alone(Command::Data),
        Ok(Request::Rset) => alone(Command::Reset),
        Ok(Request::Quit) => alone(Command::Quit),
        Ok(Request::Noop { .. }) => Ok(Command::Noop),
        Ok(Request::Vrfy { .. }) => Ok(Command::Verify),
        Ok(Request::Help { .. }) => Ok(Command::Help),
        Ok(Request::Bdat { .. }) => Ok(Command::Chunk),
        Ok(
            Request::Lhlo { .. }
            | Request::Expn { .. }
            | Request::Etrn { .. }
            | Request::Atrn { .. }
            | Request::Burl { .. }
            | Request::Mail { .. }
            | Request::Rcpt { .. },
        ) => Ok(Command::Unimplemented),
        Err(Error::SyntaxError { .. }) if text.len() >= 4 && is_verb(b"BDAT") => Ok(Command::Chunk),
        Err(Error::SyntaxError { .. }) => Err(syntax("The command arguments are not valid.")),
        Err(_) => Err(Answer::fixed(500, "5.5.1", "The command is not known.")),
    }
}

/// Splits `MAIL FROM:<path> parameters` after the keyword into path and parameters. A space after
/// the colon is not allowed by the RFC but common, and harmless.
fn path<'a>(text: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let rest = text.get(4..)?.trim_start_matches(' ');
    let start = rest.get(..keyword.len())?;
    if !start.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = rest[keyword.len()..]
        .trim_start_matches(' ')
        .strip_prefix('<')?;
    let mut quoted = false;
    let mut escaped = false;
    let end = rest.bytes().position(|b| {
        if std::mem::take(&mut escaped) {
            return false;
        }
        match b {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'>' => return !quoted,
            _ => {}
        }
        false
    })?;
    let (path, parameters) = (&rest[..end], &rest[end + 1..]);
    if path.len() + 2 > MAX_PATH || !(parameters.is_empty() || parameters.starts_with(' ')) {
        return None;
    }
    // A source route is accepted and ignored (RFC 5321 section 4.1.1.3).
    let mailbox = if path.starts_with('@') {
        path.split_once(':')?.1
    } else {
        path
    };
    Some((mailbox, parameters))
}

fn mail<'a>(text: &str) -> Result<Command<'a>, Answer> {
    let (path, parameters) =
        path(text, "FROM:").ok_or(syntax("Expected MAIL FROM:<address> [parameters]."))?;
    let sender = if path.is_empty() {
        EnvelopeSender::Null
    } else {
        EnvelopeSender::Mailbox(
            path.parse()
                .map_err(|_| Answer::fixed(501, "5.1.7", "The sender address is not valid."))?,
        )
    };
    let mut size = None;
    let mut body = false;
    let mut auth = false;
    for parameter in parameters.split(' ').filter(|p| !p.is_empty()) {
        let (key, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        let repeated = if key.eq_ignore_ascii_case("SIZE") {
            let digits =
                (1..=20).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit());
            if !digits {
                return Err(syntax("SIZE is not a number."));
            }
            // Twenty digits can exceed 64 bits; such a message is too large in any case.
            size.replace(value.parse().unwrap_or(u64::MAX)).is_some()
        } else if key.eq_ignore_ascii_case("BODY") {
            // The content itself decides whether it is 8-bit.
            if !value.eq_ignore_ascii_case("7BIT") && !value.eq_ignore_ascii_case("8BITMIME") {
                return Err(syntax("BODY must be 7BIT or 8BITMIME."));
            }
            std::mem::replace(&mut body, true)
        } else if key.eq_ignore_ascii_case("AUTH") {
            // RFC 4954 section 5: must be accepted; no client is trusted to vouch for another.
            if value.is_empty() {
                return Err(syntax("AUTH needs a value."));
            }
            std::mem::replace(&mut auth, true)
        } else {
            return Err(unknown_parameter());
        };
        if repeated {
            return Err(syntax("A parameter is repeated."));
        }
    }
    Ok(Command::Mail { sender, size })
}

fn rcpt<'a>(text: &str) -> Result<Command<'a>, Answer> {
    let (path, parameters) = path(text, "TO:").ok_or(syntax("Expected RCPT TO:<address>."))?;
    if !parameters.trim_matches(' ').is_empty() {
        return Err(unknown_parameter());
    }
    path.parse()
        .map(Command::Rcpt)
        .map_err(|_| Answer::fixed(501, "5.1.3", "The recipient address is not valid."))
}

const fn unknown_parameter() -> Answer {
    Answer::fixed(555, "5.5.4", "A parameter is not supported.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(line: &str) -> u16 {
        parse(format!("{line}\r\n").as_bytes()).unwrap_err().code()
    }

    fn sender(line: &str) -> String {
        match parse(format!("{line}\r\n").as_bytes()) {
            Ok(Command::Mail {
                sender: EnvelopeSender::Null,
                ..
            }) => "<>".into(),
            Ok(Command::Mail {
                sender: EnvelopeSender::Mailbox(a),
                ..
            }) => a.as_str().into(),
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn reads_senders_as_written() {
        for (line, expected) in [
            ("MAIL FROM:<>", "<>"),
            ("mail from:<Ann@Example.COM>", "Ann@example.com"),
            ("MAIL FROM: <a@example.com> ", "a@example.com"),
            (
                "MAIL FROM:<@one.example,@two.example:a@example.com>",
                "a@example.com",
            ),
            // smtp-proto reads these as `a b@`, `a>b@` and `ab@`.
            (r#"MAIL FROM:<"a b"@example.com>"#, r#""a b"@example.com"#),
            (
                r#"MAIL FROM:<"a>b"@example.com> SIZE=1"#,
                r#""a>b"@example.com"#,
            ),
            (r#"MAIL FROM:<"a\"b"@example.com>"#, r#""a\"b"@example.com"#),
        ] {
            assert_eq!(sender(line), expected, "{line}");
        }
    }

    #[test]
    fn postmaster_without_a_domain_is_not_the_null_sender() {
        assert_eq!(code("MAIL FROM:<postmaster>"), 501);
        assert_eq!(code("RCPT TO:<postmaster>"), 501);
        assert_eq!(code("RCPT TO:<>"), 501);
    }

    #[test]
    fn refuses_malformed_arguments() {
        for (line, expected) in [
            ("MAIL", 501),
            ("MAIL FROM", 501),
            ("MAIL FROM:a@example.com", 501),
            ("MAIL FROM:<a@example.com", 501),
            ("MAIL FROM:<a@example.com>SIZE=1", 501),
            ("MAIL TO:<a@example.com>", 501),
            (r#"MAIL FROM:<a"b"c@example.com>"#, 501),
            ("MAIL FROM:<a@localhost>", 501),
            ("MAIL FROM:<a@example.com> SIZE=", 501),
            ("MAIL FROM:<a@example.com> SIZE=-1", 501),
            ("MAIL FROM:<a@example.com> SIZE=1 SIZE=2", 501),
            // 21 digits: smtp-proto wraps this to a small number.
            ("MAIL FROM:<a@example.com> SIZE=184467440737095516159", 501),
            ("MAIL FROM:<a@example.com> BODY=BINARYMIME", 501),
            ("MAIL FROM:<a@example.com> SMTPUTF8", 555),
            ("MAIL FROM:<a@example.com> RET=FULL", 555),
            ("RCPT TO:<a@example.com> NOTIFY=NEVER", 555),
            ("RCPT TO:<a b@example.com>", 501),
            ("MAIL FROM:<\u{fc}@example.com>", 550),
            ("RCPT TO:<\u{fc}@example.com>", 553),
            ("EHLO", 501),
            ("DATA now", 501),
            ("RSET now", 501),
            ("QUIT now", 501),
            ("STARTTLS now", 501),
            ("AUTH", 501),
            ("AUTH PLAIN YQ== YQ==", 501),
            ("NO\0OP", 500),
            ("HELLO there", 500),
            ("", 500),
        ] {
            assert_eq!(code(line), expected, "{line:?}");
        }
    }

    #[test]
    fn reads_parameters() {
        let line = b"MAIL FROM:<> size=99999999999999999999 BODY=8bitmime AUTH=<>\r\n";
        assert_eq!(
            parse(line),
            Ok(Command::Mail {
                sender: EnvelopeSender::Null,
                size: Some(u64::MAX)
            })
        );
        assert_eq!(
            parse(b"auth plain =\r\n"),
            Ok(Command::Auth {
                mechanism: Mechanism::Plain,
                initial: Some("=")
            })
        );
        assert_eq!(
            parse(b"AUTH CRAM-MD5\r\n"),
            Ok(Command::Auth {
                mechanism: Mechanism::Unsupported,
                initial: None
            })
        );
        assert_eq!(parse(b"QUIT  \r\n"), Ok(Command::Quit));
        assert_eq!(parse(b"BDAT 5 LAST\r\n"), Ok(Command::Chunk));
        assert_eq!(parse(b"BDAT x\r\n"), Ok(Command::Chunk));
        assert_eq!(parse(b"EXPN list\r\n"), Ok(Command::Unimplemented));
    }
}
