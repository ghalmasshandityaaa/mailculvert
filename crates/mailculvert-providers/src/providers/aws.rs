//! AWS Signature Version 4 in the `Authorization` header.

use std::fmt::Write;

use aws_lc_rs::{digest, hmac};
use hyper::header::{AUTHORIZATION, HOST, HeaderName, HeaderValue};
use jiff::tz::TimeZone;
use mailculvert_domain::time::Timestamp;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::http::{HttpRequest, InvalidHeaderValue};

const DATE: HeaderName = HeaderName::from_static("x-amz-date");

pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub region: String,
    /// The signing name, which can differ from the host: `ses` for `email.{region}.amazonaws.com`.
    pub service: &'static str,
}

/// Signs every header that the request has, the host, the date and the body.
///
/// shortcut: the path must consist of characters that need no encoding, encode it when a call has
/// a name or an address in its path.
pub fn sign(
    request: &mut HttpRequest,
    credentials: &Credentials,
    now: Timestamp,
) -> Result<(), InvalidHeaderValue> {
    let now = jiff::Timestamp::from_microsecond(now.as_micros()).unwrap_or_default();
    let time = now
        .to_zoned_datetime(TimeZone::UTC)
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let day = time.get(..8).unwrap_or_default();
    request.headers.insert(DATE, HeaderValue::from_str(&time)?);

    let host = request.host_header()?;
    let mut headers: Vec<(&str, &HeaderValue)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value))
        .collect();
    headers.push((HOST.as_str(), &host));
    headers.sort_by_key(|(name, _)| *name);
    let names: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    let names = names.join(";");

    let mut canonical = format!(
        "{}\n{}\n{}\n",
        request.method,
        request.url.path(),
        canonical_query(request.url.query().unwrap_or_default())
    );
    for (name, value) in headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        let words: Vec<&str> = value.split(' ').filter(|word| !word.is_empty()).collect();
        let _ = writeln!(canonical, "{name}:{}", words.join(" "));
    }
    let _ = write!(canonical, "\n{names}\n{}", sha256_hex(&request.body));

    let Credentials {
        region, service, ..
    } = credentials;
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let text = format!(
        "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let secret = Zeroizing::new(format!("AWS4{}", *credentials.secret_access_key));
    let mut key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    for part in [day, region, service, "aws4_request"] {
        key = hmac::Key::new(
            hmac::HMAC_SHA256,
            hmac::sign(&key, part.as_bytes()).as_ref(),
        );
    }
    let signature = hex(hmac::sign(&key, text.as_bytes()).as_ref());
    let value = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        credentials.access_key_id
    );
    let mut value = HeaderValue::from_str(&value)?;
    value.set_sensitive(true);
    request.headers.insert(AUTHORIZATION, value);
    Ok(())
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes())
        .map(|(name, value)| (encode(&name), encode(&value)))
        .collect();
    pairs.sort();
    let pairs: Vec<String> = pairs.into_iter().map(|(n, v)| format!("{n}={v}")).collect();
    pairs.join("&")
}

/// RFC 3986: everything but the unreserved characters.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::http::{HeaderMap, Method};

    /// The suite of AWS:
    /// <https://github.com/awslabs/aws-c-auth/tree/main/tests/aws-signing-test-suite/v4>,
    /// and the example of its older documentation (`iam`).
    #[test]
    fn matches_the_published_vectors() {
        let form = "application/x-www-form-urlencoded";
        let body_hash = "9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e";
        assert_eq!(sha256_hex(b"Param1=value1"), body_hash);
        for (method, url, headers, body, service, signature) in [
            (
                Method::GET,
                "https://example.amazonaws.com/",
                vec![],
                "",
                "service",
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                Method::POST,
                "https://example.amazonaws.com/",
                vec![],
                "",
                "service",
                "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
            ),
            (
                Method::GET,
                "https://example.amazonaws.com/?Param2=value2&Param1=value1",
                vec![],
                "",
                "service",
                "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
            ),
            (
                Method::POST,
                "https://example.amazonaws.com/",
                vec![
                    ("content-type", form),
                    ("content-length", "13"),
                    ("x-amz-content-sha256", body_hash),
                ],
                "Param1=value1",
                "service",
                "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b",
            ),
            (
                Method::GET,
                "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
                vec![(
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                )],
                "",
                "iam",
                "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
            ),
        ] {
            let headers = headers.into_iter();
            let mut request = HttpRequest {
                method,
                url: url.parse().unwrap(),
                headers: HeaderMap::from_iter(headers.map(|(name, value)| {
                    (
                        HeaderName::from_static(name),
                        HeaderValue::from_static(value),
                    )
                })),
                body: Bytes::from_static(body.as_bytes()),
            };
            let credentials = Credentials {
                access_key_id: "AKIDEXAMPLE".to_owned(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned().into(),
                region: "us-east-1".to_owned(),
                service,
            };
            let at: jiff::Timestamp = "2015-08-30T12:36:00Z".parse().unwrap();
            let at = Timestamp::from_micros(at.as_microsecond());
            sign(&mut request, &credentials, at).unwrap();
            let value = &request.headers[AUTHORIZATION];
            assert!(value.is_sensitive());
            let value = value.to_str().unwrap();
            assert!(
                value.ends_with(&format!("Signature={signature}")),
                "{url}: {value}"
            );
        }
    }
}
