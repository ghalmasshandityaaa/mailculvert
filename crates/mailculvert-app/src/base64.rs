//! Base64 of RFC 4648. It is decoded in pieces, so that a file is never in memory twice.

/// Text that decodes without error.
#[derive(Clone, Copy)]
pub struct Base64Text<'a> {
    /// Whole groups of four characters, without the padding.
    digits: &'a [u8],
}

const NO_DIGIT: u8 = 0xFF;

const DIGITS: [u8; 256] = {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut digits = [NO_DIGIT; 256];
    let mut i = 0;
    while i < alphabet.len() {
        digits[alphabet[i] as usize] = i as u8;
        i += 1;
    }
    digits
};

/// Divisible by four. Decoding one piece takes far less time than a task may keep its thread.
const PIECE: usize = 64 * 1024;

impl<'a> Base64Text<'a> {
    /// `None` for everything that two decoders could read in two ways: line ends, missing padding, or
    /// bits that belong to no byte.
    pub async fn check(text: &'a str) -> Option<Self> {
        let text = text.as_bytes();
        if !text.len().is_multiple_of(4) {
            return None;
        }
        let digits = text.strip_suffix(b"=").unwrap_or(text);
        let digits = digits.strip_suffix(b"=").unwrap_or(digits);
        for piece in digits.chunks(PIECE) {
            // Without an early end, so that the compiler can check many bytes at once.
            let all = piece.iter().fold(0, |all, b| all | DIGITS[usize::from(*b)]);
            if all & 0xC0 != 0 {
                return None;
            }
            tokio::task::consume_budget().await;
        }
        let unused = match digits.len() % 4 {
            2 => 0b1111,
            3 => 0b11,
            _ => 0,
        };
        let last = digits.last().map_or(0, |b| DIGITS[usize::from(*b)]);
        (last & unused == 0).then_some(Self { digits })
    }

    /// Bytes once decoded.
    pub const fn size(&self) -> u64 {
        self.digits.len() as u64 * 3 / 4
    }

    /// The content in pieces, each decoded into `out`, which is cleared first.
    pub(crate) fn pieces(&self) -> impl Iterator<Item = impl FnOnce(&mut Vec<u8>)> {
        self.digits.chunks(PIECE).map(|piece| {
            |out: &mut Vec<u8>| {
                out.clear();
                let digit = |b: &u8| u32::from(DIGITS[usize::from(*b)]);
                for group in piece.chunks(4) {
                    let bits = group.iter().fold(0, |bits, b| bits << 6 | digit(b));
                    let bits = bits << (6 * (4 - group.len()));
                    let [_, bytes @ ..] = bits.to_be_bytes();
                    out.extend_from_slice(&bytes[..group.len() * 3 / 4]);
                }
            }
        })
    }
}

/// RFC 4648. `url_safe` is without padding.
pub(crate) fn encode(bytes: &[u8], url_safe: bool) -> String {
    const COMMON: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let last = if url_safe { b"-_" } else { b"+/" };
    let digit = |value: u32| {
        let value = value as usize & 63;
        char::from(
            COMMON
                .get(value)
                .copied()
                .unwrap_or_else(|| last[value - 62]),
        )
    };
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let byte = |index: usize| u32::from(chunk.get(index).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for index in 0..4 {
            if index <= chunk.len() {
                text.push(digit(bits >> (18 - 6 * index)));
            } else if !url_safe {
                text.push('=');
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest;

    use super::*;

    /// RFC 4648 section 10, and the example of RFC 7636 appendix B.
    #[test]
    fn base64_matches_the_published_vectors() {
        for (plain, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes(), false), text);
            assert_eq!(encode(plain.as_bytes(), true), text.trim_end_matches('='));
        }
        let verifier = b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let digest = digest::digest(&digest::SHA256, verifier);
        assert_eq!(
            encode(digest.as_ref(), true),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(encode(&[0xFB, 0xFF], false), "+/8=");
    }

    async fn decode(text: &str) -> Option<Vec<u8>> {
        let checked = Base64Text::check(text).await?;
        let (mut all, mut piece) = (Vec::new(), Vec::new());
        for decode in checked.pieces() {
            decode(&mut piece);
            all.extend_from_slice(&piece);
        }
        assert_eq!(all.len() as u64, checked.size());
        Some(all)
    }

    #[tokio::test]
    async fn reads_the_published_vectors_and_long_text() {
        for (text, plain) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE=", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(decode(text).await.unwrap(), plain.as_bytes());
        }
        assert_eq!(decode("+/8=").await.unwrap(), [0xFB, 0xFF]);
        let long = format!("{}Zg==", "Zm9v".repeat(PIECE));
        assert_eq!(
            decode(&long).await.unwrap(),
            format!("{}f", "foo".repeat(PIECE)).as_bytes()
        );
    }

    #[tokio::test]
    async fn refuses_what_decoders_read_differently() {
        for text in [
            "Zg",
            "Zg=",
            "Zg===",
            "Z===",
            "====",
            "Zh==",
            "Zm9=",
            "Zm9v\n",
            "Zm9v\r\nZm9v",
            "Zm-_",
            "Zg==Zg==",
            "Zm 9",
            "Zm9é",
        ] {
            assert!(decode(text).await.is_none(), "{text:?}");
        }
    }
}
