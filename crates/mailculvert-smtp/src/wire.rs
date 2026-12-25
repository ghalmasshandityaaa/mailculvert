//! Bytes on the connection: line framing for commands and replies, and buffered input.

use std::{
    future::{Future, poll_fn},
    io,
    pin::pin,
    task::Poll,
};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// One TLS record.
const READ_SIZE: usize = 16 * 1024;

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

pub type BoxStream = Box<dyn Stream>;

pub(crate) struct Wire {
    pub stream: BoxStream,
    pub input: BytesMut,
}

impl Wire {
    pub fn new(stream: BoxStream) -> Self {
        Self {
            stream,
            input: BytesMut::new(),
        }
    }

    /// Appends at least one byte to `input`. The end of the stream is an error. Cancel-safe.
    pub async fn fill(&mut self) -> io::Result<()> {
        self.input.reserve(READ_SIZE);
        match self.stream.read_buf(&mut self.input).await? {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            _ => Ok(()),
        }
    }

    /// Whether the peer has sent nothing unasked and has not closed, as far as is known now.
    pub async fn is_quiet(&mut self) -> bool {
        if !self.input.is_empty() {
            return false;
        }
        let mut fill = pin!(self.fill());
        poll_fn(|cx| Poll::Ready(fill.as_mut().poll(cx).is_pending())).await
    }

    pub async fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await
    }

    /// Takes the stream out for a TLS handshake and forgets everything received in plaintext.
    pub fn take_stream(&mut self) -> BoxStream {
        self.input.clear();
        std::mem::replace(&mut self.stream, Box::new(tokio::io::empty()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineFault {
    /// CR or LF on its own. The sides may disagree on where lines end, so the connection must close.
    BareNewline,
    /// The line was skipped up to its CRLF; the next one can be read.
    TooLong,
}

/// Splits input into lines. Only CRLF ends a line. Holds no more than one line of allowed length.
#[derive(Default)]
pub(crate) struct LineReader {
    scanned: usize,
    skipping: bool,
}

impl LineReader {
    /// The next line with its CRLF, or `None` until more input arrives. `max` excludes the CRLF.
    pub fn next(
        &mut self,
        input: &mut BytesMut,
        max: usize,
    ) -> Option<Result<BytesMut, LineFault>> {
        let found = input[self.scanned..]
            .iter()
            .position(|b| matches!(b, b'\r' | b'\n'));
        let end = found.map_or(input.len(), |i| self.scanned + i);
        match (input.get(end), input.get(end + 1)) {
            (Some(b'\r'), Some(b'\n')) => {
                self.scanned = 0;
                let line = input.split_to(end + 2);
                let skipped = std::mem::take(&mut self.skipping);
                Some(if skipped || end > max {
                    Err(LineFault::TooLong)
                } else {
                    Ok(line)
                })
            }
            (None, _) | (Some(b'\r'), None) => {
                self.scanned = end;
                if end > max {
                    self.skipping = true;
                    input.advance(end);
                    self.scanned = 0;
                }
                None
            }
            _ => Some(Err(LineFault::BareNewline)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(pieces: &[&[u8]], max: usize) -> Vec<Result<Vec<u8>, LineFault>> {
        let mut reader = LineReader::default();
        let mut input = BytesMut::new();
        let mut lines = vec![];
        for piece in pieces {
            input.extend_from_slice(piece);
            while let Some(line) = reader.next(&mut input, max) {
                let stop = line == Err(LineFault::BareNewline);
                lines.push(line.map(|line| line.to_vec()));
                if stop {
                    return lines;
                }
            }
            assert!(input.len() <= max + 1, "more than one line is kept");
        }
        lines
    }

    #[test]
    fn splitting_the_input_does_not_change_the_lines() {
        let input = b"NOOP\r\n\r\nthis one is too long\r\nQUIT\r\n";
        let expected = vec![
            Ok(b"NOOP\r\n".to_vec()),
            Ok(b"\r\n".to_vec()),
            Err(LineFault::TooLong),
            Ok(b"QUIT\r\n".to_vec()),
        ];
        assert_eq!(feed(&[input], 8), expected);
        for at in 0..input.len() {
            assert_eq!(feed(&[&input[..at], &input[at..]], 8), expected, "{at}");
        }
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(feed(&bytes, 8), expected);
    }

    #[test]
    fn the_limit_counts_without_the_line_end() {
        assert_eq!(feed(&[b"12345678\r\n"], 8), [Ok(b"12345678\r\n".to_vec())]);
        assert_eq!(feed(&[b"123456789\r\n"], 8), [Err(LineFault::TooLong)]);
        assert_eq!(
            feed(&[b"12345678", b"\r", b"\n"], 8),
            [Ok(b"12345678\r\n".to_vec())]
        );
    }

    #[test]
    fn a_lone_cr_or_lf_is_a_fault() {
        for input in [
            &b"NOOP\nQUIT\r\n"[..],
            b"NOOP\rQUIT\r\n",
            b"NOOP\r\r\n",
            b"\n",
        ] {
            assert_eq!(feed(&[input], 80), [Err(LineFault::BareNewline)]);
            let bytes: Vec<&[u8]> = input.chunks(1).collect();
            assert_eq!(feed(&bytes, 80), [Err(LineFault::BareNewline)]);
        }
    }
}
