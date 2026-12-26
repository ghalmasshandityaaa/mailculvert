//! The dashboard, built from `web/` and embedded in release builds. Debug builds read it from disk.

use aws_lc_rs::digest::{SHA256, digest};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, Uri, header},
    response::{Html, IntoResponse, Response},
};
use mailculvert_domain::error::ErrorCode;
use tower::ServiceExt;

use crate::{App, problem::Failure};

/// Empty when the build has no dashboard. See `build.rs`.
const INSERTED_STYLE: &str = include_str!(concat!(env!("OUT_DIR"), "/inserted.css"));

const MISSING: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Mailculvert</title>\
    <h1>This build has no dashboard</h1>\
    <p>Mailculvert is running, and its API works. To get the dashboard, run <code>pnpm build</code> in \
    <code>web</code> and build Mailculvert again.</p></html>";

#[cfg(dashboard)]
pub fn assets() -> Option<Router> {
    use memory_serve::CacheControl;
    let assets = memory_serve::load!()
        .index_file(Some("/index.html"))
        .html_cache_control(CacheControl::NoCache)
        .cache_control(CacheControl::Long);
    Some(assets.into_router())
}

#[cfg(not(dashboard))]
pub fn assets() -> Option<Router> {
    None
}

/// Scripts and styles only from this origin, and the one style sheet that Sonner inserts, by its hash.
/// Sonner inserts the element before its text, so the hash of an empty one is needed too.
pub fn content_policy() -> Option<HeaderValue> {
    let style = if INSERTED_STYLE.is_empty() {
        String::new()
    } else {
        let allow = |text: &str| {
            let hash = digest(&SHA256, text.as_bytes());
            format!(" 'sha256-{}'", base64(hash.as_ref()))
        };
        allow(INSERTED_STYLE) + &allow("")
    };
    let policy = format!(
        "default-src 'none'; script-src 'self'; style-src 'self'{style}; img-src 'self' data:; \
         font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    HeaderValue::from_str(&policy).ok()
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = chunk
            .iter()
            .fold(0, |bits, byte| bits << 8 | u32::from(*byte));
        let bits = bits << (8 * (3 - chunk.len()));
        for place in 0..4 {
            text.push(if place <= chunk.len() {
                char::from(DIGITS[(bits >> (18 - 6 * place)) as usize & 63])
            } else {
                '='
            });
        }
    }
    text
}

/// A page of the dashboard, as opposed to a file or a part of the API.
fn is_client_route(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or_default();
    !file.contains('.')
}

fn is_reserved(path: &str) -> bool {
    let first = path.split('/').nth(1).unwrap_or_default();
    matches!(first, "api" | "v1" | "webhooks" | "healthz" | "readyz")
}

/// Everything that no route of the API matched.
pub async fn fallback(State(app): State<App>, mut request: Request) -> Response {
    let path = request.uri().path();
    let is_read = matches!(*request.method(), Method::GET | Method::HEAD);
    if !is_read || is_reserved(path) {
        return Failure::from(ErrorCode::NotFound).into_response();
    }
    let has_hash = path.starts_with("/assets/");
    let is_page = !has_hash && is_client_route(path);
    let Some(assets) = app.assets.clone() else {
        return if is_page {
            Html(MISSING).into_response()
        } else {
            Failure::from(ErrorCode::NotFound).into_response()
        };
    };
    if is_page {
        *request.uri_mut() = Uri::from_static("/");
    }
    let Ok(mut response) = assets.oneshot(request).await;
    if response.status() == StatusCode::NOT_FOUND {
        return Failure::from(ErrorCode::NotFound).into_response();
    }
    if !has_hash {
        let revalidate = HeaderValue::from_static("no-cache");
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, revalidate);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648 section 10.
    #[test]
    fn base64_matches_the_published_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
    }

    #[test]
    fn the_policy_allows_nothing_unsafe() {
        let policy = content_policy().unwrap();
        assert!(!policy.to_str().unwrap().contains("unsafe"));
    }
}
