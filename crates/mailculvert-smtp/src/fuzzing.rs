//! Properties that hold for any input. `fuzz/` runs them under cargo-fuzz, the test below on a
//! bounded number of random inputs.

use bytes::BytesMut;
use mailculvert_app::header::HeaderScanner;

use crate::{
    data::{DataDecoder, Step},
    wire::{LineFault, LineReader},
};

fn pieces(data: &[u8]) -> Option<(usize, &[u8])> {
    let (size, rest) = data.split_first()?;
    Some((usize::from(*size) + 1, rest))
}

fn lines(input: &[u8], cut: usize, max: usize) -> Vec<Result<Vec<u8>, LineFault>> {
    let mut reader = LineReader::default();
    let mut buffer = BytesMut::new();
    let mut lines = Vec::new();
    for piece in input.chunks(cut) {
        buffer.extend_from_slice(piece);
        while let Some(line) = reader.next(&mut buffer, max) {
            let stop = line == Err(LineFault::BareNewline);
            lines.push(line.map(|line| line.to_vec()));
            if stop {
                return lines;
            }
        }
        assert!(buffer.len() <= max + 1, "kept more than one line");
    }
    lines
}

/// The first byte chooses the packet size, the rest is what a client sends.
pub fn line_reader(data: &[u8]) {
    let Some((cut, input)) = pieces(data) else {
        return;
    };
    let whole = lines(input, input.len().max(1), 64);
    assert_eq!(
        whole,
        lines(input, cut, 64),
        "packet borders changed the lines"
    );
    for line in whole.iter().flatten() {
        let content = line.strip_suffix(b"\r\n");
        assert!(content.is_some_and(|c| !c.contains(&b'\r') && !c.contains(&b'\n')));
        let _ = crate::server::parses(line);
    }
}

/// The first byte chooses the packet size, the rest is message data as sent after 354.
pub fn header_block(data: &[u8]) {
    let Some((cut, input)) = pieces(data) else {
        return;
    };
    let run = |cut: usize| {
        let mut decoder = DataDecoder::new(998);
        let mut buffer = BytesMut::new();
        let mut content = Vec::new();
        for piece in input.chunks(cut) {
            buffer.extend_from_slice(piece);
            loop {
                match decoder.step(&mut buffer) {
                    Step::Chunk(chunk) => content.extend_from_slice(&chunk),
                    Step::NeedInput => break,
                    Step::End => return (content, decoder.fault(), true),
                }
            }
        }
        (content, decoder.fault(), false)
    };
    let (content, fault, ended) = run(cut);
    if ended {
        assert_eq!((content.clone(), fault, true), run(input.len()));
    }
    let scan = |cut: usize| {
        let mut scanner = HeaderScanner::new(4096, 10);
        content
            .chunks(cut)
            .try_for_each(|chunk| scanner.push(chunk))
            .and_then(|()| scanner.finish())
    };
    let result = scan(cut);
    assert_eq!(result, scan(content.len().max(1)));
    if let Ok(scan) = &result
        && let Some(id) = scan.message_id()
    {
        assert!(
            id.starts_with('<') && id.ends_with('>') && id.bytes().all(|b| b.is_ascii_graphic())
        );
    }
}

#[cfg(test)]
mod tests {
    use proptest::{collection::vec, prelude::*, sample::select};

    /// Random bytes alone would hardly ever form a line.
    fn input() -> impl Strategy<Value = Vec<u8>> {
        let part = prop_oneof![
            4 => select(vec![
                &b"\r\n"[..], b"\n", b"\r", b".", b" ", b":", b"From: a@b.example", b"Message-ID: <a@b>",
                b"MAIL FROM:<", b"\"", b"\\", b">", b"SIZE=", b"AUTH PLAIN ", b"EHLO ", b"Received: x",
            ]).prop_map(<[u8]>::to_vec),
            1 => vec(any::<u8>(), 0..40),
        ];
        vec(part, 0..40).prop_map(|parts| parts.concat())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn line_reader(input in input()) {
            super::line_reader(&input);
        }

        #[test]
        fn header_block(input in input()) {
            super::header_block(&input);
        }
    }
}
