//! Writes `web/openapi.json`, from which the dashboard's types are generated:
//!
//! ```sh
//! cargo run -p mailculvert-http --example openapi
//! ```
//!
//! A test fails while the file differs from the code.

fn main() -> std::io::Result<()> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/openapi.json");
    std::fs::write(path, mailculvert_http::openapi())
}
