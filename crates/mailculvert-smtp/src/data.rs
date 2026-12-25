//! Message data on the wire: dot transparency (RFC 5321 section 4.5.2) in both directions.

use bytes::{Buf, BytesMut};

fn newline(bytes: &[u8]) -> Option<usize> {
    bytes.iter().position(|b| matches!(b, b'\r' | b'\n'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DataFault {
    BareNewline,
    LineTooLong,
}

pub(crate) enum Step {
    /// Message bytes with stuffed dots removed.
    Chunk(BytesMut),
    NeedInput,
    /// The final dot was consumed; what remains in the input belongs to the next command.
    End,
}

/// Finds the end of the data. Only `CRLF . CRLF` counts, also after a fault, so that whatever a
/// faulty message contains can never be taken for a command.
pub(crate) struct DataDecoder {
    max_line: usize,
    line_start: bool,
    line_len: usize,
    fault: Option<DataFault>,
}

impl DataDecoder {
    pub fn new(max_line: usize) -> Self {
        Self {
            max_line,
            line_start: true,
            line_len: 0,
            fault: None,
        }
    }

    /// The first rule the data broke. Check it before using a chunk.
    pub fn fault(&self) -> Option<DataFault> {
        self.fault
    }

    fn grow_line(&mut self, by: usize) {
        self.line_len += by;
        if self.line_len > self.max_line {
            self.fault.get_or_insert(DataFault::LineTooLong);
        }
    }

    pub fn step(&mut self, input: &mut BytesMut) -> Step {
        if self.line_start && input.first() == Some(&b'.') {
            match (input.get(1), input.get(2)) {
                (None, _) | (Some(b'\r'), None) => return Step::NeedInput,
                (Some(b'\r'), Some(b'\n')) => {
                    input.advance(3);
                    return Step::End;
                }
                _ => {
                    input.advance(1);
                    self.line_start = false;
                }
            }
        }
        let mut end = 0;
        while end < input.len() {
            let Some(found) = newline(&input[end..]) else {
                self.grow_line(input.len() - end);
                self.line_start = false;
                end = input.len();
                break;
            };
            self.grow_line(found);
            self.line_start = false;
            end += found;
            match (input[end], input.get(end + 1)) {
                (b'\r', Some(b'\n')) => {
                    end += 2;
                    self.line_len = 0;
                    self.line_start = true;
                    if input.get(end) == Some(&b'.') {
                        break;
                    }
                }
                // Undecided: the CR stays in the input until the next byte arrives.
                (b'\r', None) => break,
                _ => {
                    end += 1;
                    self.fault.get_or_insert(DataFault::BareNewline);
                }
            }
        }
        if end == 0 {
            Step::NeedInput
        } else {
            Step::Chunk(input.split_to(end))
        }
    }
}

/// The content cannot be sent: a CR or LF on its own could end the message early at the next hop.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BareNewline;

/// Doubles every dot that starts a line. Changes nothing else.
pub(crate) struct DotStuffer {
    line_start: bool,
    after_cr: bool,
}

impl DotStuffer {
    pub fn new() -> Self {
        Self {
            line_start: true,
            after_cr: false,
        }
    }

    pub fn push(&mut self, mut chunk: &[u8], out: &mut Vec<u8>) -> Result<(), BareNewline> {
        while let Some(first) = chunk.first() {
            if std::mem::take(&mut self.after_cr) {
                if *first != b'\n' {
                    return Err(BareNewline);
                }
                out.push(b'\n');
                chunk = &chunk[1..];
                self.line_start = true;
                continue;
            }
            if std::mem::take(&mut self.line_start) && *first == b'.' {
                out.push(b'.');
            }
            let end = match newline(chunk) {
                Some(at) if chunk[at] == b'\r' => {
                    self.after_cr = true;
                    at + 1
                }
                Some(_) => return Err(BareNewline),
                None => chunk.len(),
            };
            out.extend_from_slice(&chunk[..end]);
            chunk = &chunk[end..];
        }
        Ok(())
    }

    /// Ends the last line, which the final dot requires; content that ends in CRLF stays as it is.
    pub fn finish(self, out: &mut Vec<u8>) -> Result<(), BareNewline> {
        if self.after_cr {
            return Err(BareNewline);
        }
        if !self.line_start {
            out.extend_from_slice(b"\r\n");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::{collection::vec, prelude::*, sample::select};

    use super::*;

    struct Decoded {
        content: Vec<u8>,
        fault: Option<DataFault>,
        /// `None` when the end was not found.
        rest: Option<Vec<u8>>,
    }

    fn decode<'a>(pieces: impl IntoIterator<Item = &'a [u8]>, max_line: usize) -> Decoded {
        let mut decoder = DataDecoder::new(max_line);
        let mut input = BytesMut::new();
        let mut content = vec![];
        let mut ended = false;
        for piece in pieces {
            input.extend_from_slice(piece);
            while !ended {
                match decoder.step(&mut input) {
                    Step::Chunk(chunk) => content.extend_from_slice(&chunk),
                    Step::NeedInput => break,
                    Step::End => ended = true,
                }
            }
        }
        Decoded {
            content,
            fault: decoder.fault(),
            rest: ended.then(|| input.to_vec()),
        }
    }

    fn stuff(pieces: &[&[u8]]) -> Result<Vec<u8>, BareNewline> {
        let mut stuffer = DotStuffer::new();
        let mut out = vec![];
        for piece in pieces {
            stuffer.push(piece, &mut out)?;
        }
        stuffer.finish(&mut out)?;
        out.extend_from_slice(b".\r\n");
        Ok(out)
    }

    #[test]
    fn only_crlf_dot_crlf_ends_the_data() {
        for fake in [
            "\n.\n",
            "\n.\r\n",
            "\r\n.\n",
            "\r.\r",
            "\r.\r\n",
            "\r\n.\r",
            "\n.\r",
            "\r\r\n.\n",
            "\r\n.\r\r\n",
            "\r\n\n.\r\n",
            "\r\n\0.\r\n",
        ] {
            let sent = format!("a{fake}MAIL FROM:<x@example.com>\r\n.\r\nNOOP\r\n");
            for pieces in [vec![sent.as_bytes()], sent.as_bytes().chunks(1).collect()] {
                let decoded = decode(pieces, 998);
                assert_eq!(decoded.rest.as_deref(), Some(&b"NOOP\r\n"[..]), "{fake:?}");
                if !fake.contains('\0') {
                    assert_eq!(decoded.fault, Some(DataFault::BareNewline), "{fake:?}");
                }
            }
        }
    }

    #[test]
    fn an_empty_message_ends_at_once() {
        let decoded = decode([&b".\r\nQUIT\r\n"[..]], 998);
        assert_eq!(decoded.content, b"");
        assert_eq!(decoded.rest.as_deref(), Some(&b"QUIT\r\n"[..]));
    }

    #[test]
    fn a_stuffed_dot_does_not_count_towards_the_line_limit() {
        let sent = b"..234\r\n123456\r\n.\r\n";
        assert_eq!(decode([&sent[..7]], 5).fault, None);
        assert_eq!(decode([&sent[..]], 6).fault, None);
        for pieces in [vec![&sent[..]], sent.chunks(1).collect()] {
            let decoded = decode(pieces, 5);
            assert_eq!(decoded.fault, Some(DataFault::LineTooLong));
            assert!(decoded.rest.is_some());
        }
    }

    #[test]
    fn content_with_a_bare_newline_is_not_sent() {
        for content in [&b"a\nb"[..], b"a\rb", b"a\r", b"\n.\r\n", b"a\r\r\n"] {
            assert_eq!(stuff(&[content]), Err(BareNewline));
            let bytes: Vec<&[u8]> = content.chunks(1).collect();
            assert_eq!(stuff(&bytes), Err(BareNewline));
        }
    }

    /// Lines made mostly of the bytes that matter.
    fn content() -> impl Strategy<Value = Vec<u8>> {
        let byte = prop_oneof![
            4 => select(vec![b'.', b'a', 0, 0xFF]),
            1 => any::<u8>().prop_filter("not a newline", |b| !matches!(b, b'\r' | b'\n')),
        ];
        vec(vec(byte, 0..6), 0..20).prop_map(|lines| lines.join(&b"\r\n"[..]))
    }

    proptest! {
        #[test]
        fn stuffing_round_trips(content in content(), cut in 1_usize..9, other in 1_usize..9) {
            let pieces: Vec<&[u8]> = content.chunks(cut).collect();
            let sent = stuff(&pieces).unwrap();
            let decoded = decode(sent.chunks(other), 998);
            let mut expected = content;
            if !expected.is_empty() && !expected.ends_with(b"\r\n") {
                expected.extend_from_slice(b"\r\n");
            }
            prop_assert_eq!(decoded.content, expected);
            prop_assert_eq!(decoded.fault, None);
            prop_assert_eq!(decoded.rest, Some(vec![]));
        }

        /// Whatever is sent, the way it is split into packets changes nothing.
        #[test]
        fn packet_borders_do_not_matter(
            sent in vec(select(b"\r\n.a".to_vec()), 0..40),
            cut in 1_usize..9,
        ) {
            let whole = decode([&sent[..]], 6);
            let split = decode(sent.chunks(cut), 6);
            prop_assert_eq!(whole.rest.is_some(), split.rest.is_some());
            if whole.rest.is_some() {
                prop_assert_eq!(whole.rest, split.rest);
                prop_assert_eq!(whole.content, split.content);
                prop_assert_eq!(whole.fault, split.fault);
            }
        }
    }
}
