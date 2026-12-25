//! The `Received` header of RFC 5321 section 4.4.

use std::{fmt::Write, net::IpAddr};

use jiff::tz::TimeZone;
use mailculvert_domain::{
    id::{CredentialId, SmtpSessionId},
    submission::DomainName,
    time::Timestamp,
};

pub(crate) struct Received<'a> {
    pub hello: &'a str,
    /// Only when the project shows it.
    pub client: Option<IpAddr>,
    /// Only when the project shows it.
    pub credential: Option<CredentialId>,
    pub by: &'a DomainName,
    /// IANA name.
    pub cipher: Option<&'a str>,
    pub session: SmtpSessionId,
    pub at: Timestamp,
}

/// The EHLO name is free text from the client: anything but a plain host name is left out, and so
/// is an address, which would reveal what `client` withholds.
fn safe_name(hello: &str) -> &str {
    let is_name = !hello.is_empty()
        && hello.len() <= 255
        && hello
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'));
    if is_name && hello.parse::<IpAddr>().is_err() {
        hello
    } else {
        "unknown"
    }
}

impl Received<'_> {
    pub fn render(&self) -> String {
        let mut text = format!("Received: from {}", safe_name(self.hello));
        // Writing to a String cannot fail.
        let _ = match self.client {
            Some(IpAddr::V4(ip)) => write!(text, " ([{ip}])"),
            Some(IpAddr::V6(ip)) => write!(text, " ([IPv6:{ip}])"),
            None => Ok(()),
        };
        let _ = write!(text, "\r\n\tby {}", self.by.as_str());
        if let Some(credential) = self.credential {
            let _ = write!(text, "\r\n\t(authenticated as {credential})");
        }
        let _ = write!(text, "\r\n\twith ESMTPSA id {}", self.session);
        if let Some(cipher) = self.cipher {
            let _ = write!(text, "\r\n\ttls {cipher}");
        }
        let at = jiff::Timestamp::from_microsecond(self.at.as_micros())
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(TimeZone::UTC);
        let _ = write!(
            text,
            ";\r\n\t{}\r\n",
            at.strftime("%a, %d %b %Y %H:%M:%S %z")
        );
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(hello: &str, shown: bool, ip: &str) -> String {
        let start = Timestamp::from_micros(0);
        Received {
            hello,
            client: shown.then(|| ip.parse().unwrap()),
            credential: shown.then(|| CredentialId::new(start, [1; 10])),
            by: &"mx.example.com".parse().unwrap(),
            cipher: Some("TLS_AES_128_GCM_SHA256"),
            session: SmtpSessionId::new(start, [2; 10]),
            at: Timestamp::from_micros(1_798_185_600_000_000),
        }
        .render()
    }

    #[test]
    fn leaves_out_client_and_user_by_default() {
        let session = SmtpSessionId::new(Timestamp::from_micros(0), [2; 10]);
        assert_eq!(
            render("app.example.com", false, "192.0.2.7"),
            format!(
                "Received: from app.example.com\r\n\tby mx.example.com\r\n\twith ESMTPSA id \
                 {session}\r\n\ttls TLS_AES_128_GCM_SHA256;\r\n\tFri, 25 Dec 2026 08:00:00 +0000\r\n"
            )
        );
    }

    #[test]
    fn shows_client_and_credential_when_asked() {
        let v4 = render("app", true, "192.0.2.7");
        assert!(
            v4.starts_with("Received: from app ([192.0.2.7])\r\n"),
            "{v4}"
        );
        assert!(v4.contains("(authenticated as key_"), "{v4}");
        assert!(render("app", true, "2001:db8::1").contains("([IPv6:2001:db8::1])"));
    }

    #[test]
    fn a_hostile_or_revealing_name_is_replaced() {
        for hello in [
            "[192.0.2.7]",
            "192.0.2.7",
            "[IPv6:2001:db8::1]",
            "a(b",
            "a;b",
            "a\tb",
            "b\u{fc}cher",
            "",
        ] {
            let text = render(hello, false, "192.0.2.7");
            assert!(text.starts_with("Received: from unknown\r\n"), "{text}");
        }
    }

    #[test]
    fn every_line_is_folded_to_the_recommended_length() {
        let text = render(
            "app.example.com",
            true,
            "2001:db8:1111:2222:3333:4444:5555:6666",
        );
        for (i, line) in text.split_terminator("\r\n").enumerate() {
            assert!(line.len() <= 78, "{line}");
            assert_eq!(line.starts_with('\t'), i > 0, "{line}");
        }
    }
}
