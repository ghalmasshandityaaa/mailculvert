//! Checks raw MIME while it streams past, and writes the gateway's trace header for it.

use jiff::tz::TimeZone;
use mailculvert_app::{
    header::{HeaderFault, HeaderScanner, LineCheck},
    submit::Envelope,
};
use mailculvert_domain::error::ErrorCode;

use crate::{App, problem::Failure};

const MAX_HEADER_SIZE: usize = 128 * 1024;
/// RFC 5321 section 6.3.
const MAX_HOPS: usize = 100;

/// The same rules as for SMTP.
pub struct MimeCheck {
    headers: HeaderScanner,
    lines: LineCheck,
}

impl MimeCheck {
    pub fn new() -> Self {
        Self {
            headers: HeaderScanner::new(MAX_HEADER_SIZE, MAX_HOPS),
            lines: LineCheck::default(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<(), Failure> {
        self.lines.push(chunk).map_err(refuse)?;
        self.headers.push(chunk).map_err(refuse)
    }

    /// The `Message-ID` of the message, if it has a usable one.
    pub fn finish(self) -> Result<Option<String>, Failure> {
        self.lines.finish().map_err(refuse)?;
        self.headers.finish().map_err(refuse)
    }
}

fn refuse(fault: HeaderFault) -> Failure {
    match fault {
        HeaderFault::Malformed(detail) => Failure::with_detail(ErrorCode::MessageMalformed, detail),
        HeaderFault::Forbidden => Failure::with_detail(
            ErrorCode::PolicyDenied,
            "The message has a header field that controls the provider.",
        ),
        HeaderFault::Loop => Failure::with_detail(
            ErrorCode::PolicyDenied,
            "The message has passed through too many servers.",
        ),
    }
}

/// The gateway's own header line. It goes in front of the body and is not part of what an idempotency
/// key covers. Leaves out who sent the message (architecture section 12).
pub fn trace(app: &App, envelope: &Envelope) -> String {
    let now = jiff::Timestamp::from_microsecond(app.clock.now().as_micros())
        .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(TimeZone::UTC);
    let date = now.strftime("%a, %d %b %Y %H:%M:%S %z");
    let host = app.config.hostname.as_str();
    let id = envelope.request_id;
    format!("Received: by {host}\r\n\twith HTTP id {id};\r\n\t{date}\r\n")
}
