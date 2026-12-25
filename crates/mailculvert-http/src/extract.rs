//! Reading requests. Every rejection becomes a [`Failure`] that never repeats what the client sent,
//! because that can be a secret in the wrong place.

use std::{str::FromStr, time::Duration};

use axum::{
    body::Body,
    extract::{FromRequest, FromRequestParts, Path, Request, rejection::QueryRejection},
    http::{HeaderMap, header, request::Parts},
};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use mailculvert_domain::{error::ErrorCode, time::Timestamp};
use serde::de::DeserializeOwned;

use crate::{App, problem::Failure};

/// Enough for every management request.
const MAX_JSON: usize = 256 * 1024;

/// The next piece of a request body. A client that stalls must not hold its place for ever.
pub async fn next_chunk(
    body: &mut axum::body::BodyDataStream,
    idle: Duration,
) -> Result<Option<Bytes>, Failure> {
    match tokio::time::timeout(idle, body.next()).await {
        Ok(None) => Ok(None),
        Ok(Some(Ok(chunk))) => Ok(Some(chunk)),
        Ok(Some(Err(_))) => Err(Failure::with_detail(
            ErrorCode::ValidationFailed,
            "The request body ended early.",
        )),
        Err(_) => Err(Failure::with_detail(
            ErrorCode::CapacityExhausted,
            "The request body stalled.",
        )),
    }
}

/// Whether the client announces more than `limit`. The size is counted again while it arrives.
pub fn announces_more_than(headers: &HeaderMap, limit: u64) -> bool {
    let length = headers.get(header::CONTENT_LENGTH);
    let length = length.and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    length.is_some_and(|length| length > limit)
}

pub async fn read_json<T: DeserializeOwned>(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
    idle: Duration,
) -> Result<T, Failure> {
    if !has_type(headers, "application/json") {
        return Err(Failure::with_detail(
            ErrorCode::ValidationFailed,
            "Send JSON, with the content type application/json.",
        ));
    }
    let too_large = || Failure::from(ErrorCode::MessageTooLarge);
    if announces_more_than(headers, limit as u64) {
        return Err(too_large());
    }
    let mut body = body.into_data_stream();
    let mut bytes = BytesMut::new();
    while let Some(chunk) = next_chunk(&mut body, idle).await? {
        if bytes.len() + chunk.len() > limit {
            return Err(too_large());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|error| malformed(&error))
}

pub fn has_type(headers: &HeaderMap, expected: &str) -> bool {
    let value = headers.get(header::CONTENT_TYPE);
    let value = value.and_then(|value| value.to_str().ok());
    let value = value.and_then(|value| value.split(';').next());
    value.is_some_and(|value| value.trim().eq_ignore_ascii_case(expected))
}

/// Names a field only if the name itself is harmless. Serde's own text can hold the wrong value.
fn malformed(error: &serde_json::Error) -> Failure {
    let text = error.to_string();
    let quoted = |start: &str| {
        let name = text.strip_prefix(start)?.split('`').next()?;
        let harmless = name.len() <= 40
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        harmless.then(|| name.to_owned())
    };
    if let Some(name) = quoted("missing field `") {
        return Failure::field(name, "required", "This is required.");
    }
    if text.starts_with("unknown field") {
        let name = quoted("unknown field `").unwrap_or_else(|| "$".to_owned());
        return Failure::field(name, "unknown_field", "There is no such field.");
    }
    Failure::with_detail(
        ErrorCode::ValidationFailed,
        format!(
            "The JSON is not valid, or a value has the wrong type (line {}, column {}).",
            error.line(),
            error.column()
        ),
    )
}

pub struct Json<T>(pub T);

impl<T: DeserializeOwned> FromRequest<App> for Json<T> {
    type Rejection = Failure;

    async fn from_request(request: Request, app: &App) -> Result<Self, Failure> {
        let (parts, body) = request.into_parts();
        let idle = app.config.body_idle_timeout;
        let value = read_json(&parts.headers, body, MAX_JSON, idle).await?;
        Ok(Self(value))
    }
}

pub struct Query<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for Query<T> {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Failure> {
        let query = axum::extract::Query::from_request_parts(parts, state).await;
        let query = query.map_err(|_: QueryRejection| {
            Failure::with_detail(
                ErrorCode::ValidationFailed,
                "A query parameter is unknown, repeated or has a wrong value.",
            )
        })?;
        Ok(Self(query.0))
    }
}

/// The identifier in the path. One that cannot exist is `not_found`, like one that does not.
pub struct Id<T>(pub T);

impl<T: FromStr, S: Send + Sync> FromRequestParts<S> for Id<T> {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Failure> {
        let text = Path::<String>::from_request_parts(parts, state).await;
        let id = text.ok().and_then(|Path(text)| text.parse().ok());
        id.map(Self).ok_or_else(|| ErrorCode::NotFound.into())
    }
}

/// For an identifier in a query or a body.
pub fn parse_id<T: FromStr>(path: &str, text: &str) -> Result<T, Failure> {
    text.parse()
        .map_err(|_| Failure::field(path, "invalid", "This is not a valid identifier."))
}

pub fn parse_time(path: &str, text: &str) -> Result<Timestamp, Failure> {
    let time = text.parse::<jiff::Timestamp>();
    time.map(|time| Timestamp::from_micros(time.as_microsecond()))
        .map_err(|_| Failure::field(path, "invalid", "Write the time as in RFC 3339."))
}

/// `<microseconds>/<id>`
pub fn parse_position<T: FromStr>(text: &str) -> Option<(Timestamp, T)> {
    let (at, id) = text.split_once('/')?;
    Some((Timestamp::from_micros(at.parse().ok()?), id.parse().ok()?))
}

/// The version from `If-Match: "3"`.
pub fn if_match(headers: &HeaderMap) -> Result<Option<i64>, Failure> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let version = value.to_str().ok();
    let version = version.and_then(|v| v.strip_prefix('"')?.strip_suffix('"')?.parse().ok());
    version.map(Some).ok_or_else(|| {
        let message = "Send the version in quotes, such as \"3\".";
        Failure::field("If-Match", "invalid", message)
    })
}

/// For a change that must name the version it is based on.
pub fn required_if_match(headers: &HeaderMap) -> Result<i64, Failure> {
    if_match(headers)?.ok_or_else(|| {
        let message = "Send the version that you changed, such as \"3\".";
        Failure::field("If-Match", "required", message)
    })
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        #[allow(dead_code, reason = "only parsed")]
        port: u16,
    }

    #[test]
    fn a_rejection_never_repeats_input() {
        for body in [
            r#"{"port":"canary"}"#,
            r#"{"port":1,"canary secret":2}"#,
            r#"{"port":1,"CANARY":2}"#,
            r#""canary""#,
            "canary",
        ] {
            let error = serde_json::from_str::<Sample>(body).unwrap_err();
            let failure = format!("{:?}", malformed(&error)).to_ascii_lowercase();
            assert!(!failure.contains("canary"), "{failure}");
        }
        let error = serde_json::from_str::<Sample>(r#"{"prot":1}"#).unwrap_err();
        let failure = format!("{:?}", malformed(&error));
        assert!(failure.contains("\"prot\"") && failure.contains("unknown_field"));
    }
}
