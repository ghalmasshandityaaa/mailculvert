# Crate selection

Checked 2026-12-25 on rustc 1.100.0, x86_64 Linux (WSL2), 14 cores. Versions, release dates, licenses and MSRV come from the crates.io API; "last commit" is the default branch of the whole repository (monorepos share one date); advisories come from RustSec advisory-db commit [bc59f0e](https://github.com/RustSec/advisory-db/commit/bc59f0e1a3b483937cc168f612e1fee83e0216ec).
"Tested" means run in the scratch crate. "Source" means read in the published crate, not run. `UNVERIFIED` items are listed in section 12.

## 1. Decisions that affect the design

| # | Fact | Consequence |
|---|---|---|
| 1 | reqwest never passes an IP-literal host to the custom resolver (tested; [connector source](https://docs.rs/crate/hyper-util/0.1.22/source/src/client/legacy/connect/http.rs)) | A resolver alone is not an SSRF control. Check the URL host before each request, use `redirect::Policy::none()`, and follow redirects in our own loop |
| 2 | On MySQL, `FOR UPDATE SKIP LOCKED` without a matching index locked every scanned row: worker B got no job although two were free (tested, both isolation levels). With `KEY (owner, due_at)` it got the next job | The claim index is a correctness requirement on MySQL, not a tuning option |
| 3 | "BLOB" is not portable: PostgreSQL has `BYTEA`, and MySQL `BLOB` refused 100,000 bytes with error 1406 (tested) | The dialect module maps the type to `BLOB` / `BYTEA` / `LONGBLOB` |
| 4 | rdkafka gets TLS only through `openssl-sys` ([build features](https://docs.rs/crate/rdkafka-sys/4.11.1+2.16.0/source/README.md)) | krafka (pure Rust, pre-1.0, one main author) is the only candidate with consumer groups that fits the TLS rule. It has no connector hook, only a SOCKS5 proxy setting (section 8) |
| 5 | webauthn-rs no longer uses OpenSSL, but is MPL-2.0 | The permissive-license rule forces passkey-auth, which has 2 GitHub stars and states no audit. Allowing MPL-2.0 for this one crate would be the safer choice |
| 6 | No SMTP client library lets the caller act between the message body and the final dot | The SMTP client is hand-written; so is the server session |

## 2. Recommended crates

| Concern | Crate | Released | Last commit | License | MSRV | Open advisories |
|---|---|---|---|---|---|---|
| Async runtime | [tokio 1.55.0](https://crates.io/crates/tokio/1.55.0) | 2026-12-20 | [2026-12-24](https://github.com/tokio-rs/tokio/commit/1aa0232aa) | MIT | 1.85 | none |
| Task tracking, cancellation | [tokio-util 0.7.20](https://crates.io/crates/tokio-util/0.7.20) | 2026-10-09 | [2026-12-24](https://github.com/tokio-rs/tokio/commit/1aa0232aa) | MIT | 1.85 | none |
| HTTP server | [axum 0.8.9](https://crates.io/crates/axum/0.8.9) | 2026-04-14 | [2026-12-22](https://github.com/tokio-rs/axum/commit/6627d33b9) | MIT | 1.80 | none |
| Cookies | [axum-extra 0.12.7](https://crates.io/crates/axum-extra/0.12.7) | 2026-12-22 | [2026-12-22](https://github.com/tokio-rs/axum/commit/6627d33b9) | MIT | 1.80 | none |
| Middleware | [tower 0.5.3](https://crates.io/crates/tower/0.5.3) | 2026-01-12 | [2026-06-22](https://github.com/tower-rs/tower/commit/df06d70db) | MIT | 1.64.0 | none |
| Middleware | [tower-http 0.7.1](https://crates.io/crates/tower-http/0.7.1) | 2026-08-31 | [2026-12-14](https://github.com/tower-rs/tower-http/commit/470d1be44) | MIT | 1.65 | none |
| Connection limits, header timeout | [hyper-util 0.1.22](https://crates.io/crates/hyper-util/0.1.22) | 2026-12-09 | [2026-12-16](https://github.com/hyperium/hyper-util/commit/4285c53d8) | MIT | 1.85 | none |
| HTTP client (superseded: `mailculvert-providers` uses hyper directly, because reqwest can neither open a connection before the commit point nor tell whether a request on a dead pooled connection was written; ADR 0009) | [reqwest 0.13.5](https://crates.io/crates/reqwest/0.13.5) | 2026-09-08 | [2026-12-21](https://github.com/seanmonstar/reqwest/commit/963798d82) | MIT OR Apache-2.0 | 1.85.0 | none |
| DNS resolver | [hickory-resolver 0.26.4](https://crates.io/crates/hickory-resolver/0.26.4) | 2026-11-24 | [2026-12-24](https://github.com/hickory-dns/hickory-dns/commit/457bce046) | MIT OR Apache-2.0 | 1.88 | none |
| TLS | [rustls 0.23.49](https://crates.io/crates/rustls/0.23.49) | 2026-12-11 | [2026-12-23](https://github.com/rustls/rustls/commit/e3b09eeb8) | Apache-2.0 OR ISC OR MIT | 1.71 | none |
| TLS | [tokio-rustls 0.26.6](https://crates.io/crates/tokio-rustls/0.26.6) | 2026-09-28 | [2026-12-21](https://github.com/rustls/tokio-rustls/commit/b35bc1031) | MIT OR Apache-2.0 | 1.71 | none |
| Trust store | [rustls-platform-verifier 0.7.1](https://crates.io/crates/rustls-platform-verifier/0.7.1) | 2026-09-24 | [2026-12-17](https://github.com/rustls/rustls-platform-verifier/commit/3394da206) | MIT OR Apache-2.0 | 1.85 | none |
| Crypto provider, digest, HMAC, RNG | [aws-lc-rs 1.20.0](https://crates.io/crates/aws-lc-rs/1.20.0) | 2026-12-12 | [2026-12-23](https://github.com/aws/aws-lc-rs/commit/2cbefd1cc) | ISC AND (Apache-2.0 OR ISC) | 1.71.0 | none |
| Self-signed certificates | [rcgen 0.14.12](https://crates.io/crates/rcgen/0.14.12) | 2026-12-07 | [2026-12-25](https://github.com/rustls/rcgen/commit/2f234ffbb) | MIT OR Apache-2.0 | 1.88 | none |
| ACME | [instant-acme 0.8.6](https://crates.io/crates/instant-acme/0.8.6) | 2026-12-03 | [2026-12-21](https://github.com/djc/instant-acme/commit/31a938ae9) | Apache-2.0 | 1.70 | none |
| SQL | [sqlx 0.9.1](https://crates.io/crates/sqlx/0.9.1) | 2026-11-18 | [2026-12-20](https://github.com/transact-rs/sqlx/commit/b509740f5) | MIT OR Apache-2.0 | 1.94.0 | none |
| SMTP grammar | [smtp-proto 0.2.5](https://crates.io/crates/smtp-proto/0.2.5) | 2026-10-01 | [2026-10-01](https://github.com/stalwartlabs/smtp-proto/commit/f9c4edfbd) | Apache-2.0 OR MIT | not declared | none |
| MIME parse | [mail-parser 1.0.6](https://crates.io/crates/mail-parser/1.0.6) | 2026-12-15 | [2026-12-23](https://github.com/stalwartlabs/mail-parser/commit/23cbba4e5) | Apache-2.0 OR MIT | 1.98 | none |
| MIME build | [mail-builder 2.0.2](https://crates.io/crates/mail-builder/2.0.2) | 2026-12-16 | [2026-12-18](https://github.com/stalwartlabs/mail-builder/commit/424962050) | Apache-2.0 OR MIT | not declared | none |
| DKIM | [mail-auth 0.17.3](https://crates.io/crates/mail-auth/0.17.3) | 2026-12-20 | [2026-12-23](https://github.com/stalwartlabs/mail-auth/commit/a71e8be17) | Apache-2.0 OR MIT | not declared | none |
| Password hashing | [argon2 0.6.0](https://crates.io/crates/argon2/0.6.0) | 2026-08-27 | [2026-11-29](https://github.com/RustCrypto/password-hashes/commit/b26f94fc3) | MIT OR Apache-2.0 | 1.85 | none |
| AEAD | [chacha20poly1305 0.11.0](https://crates.io/crates/chacha20poly1305/0.11.0) | 2026-06-28 | [2026-12-11](https://github.com/RustCrypto/AEADs/commit/48829f545) | Apache-2.0 OR MIT | 1.85 | none |
| Chunked AEAD | [aead-stream 0.6.0](https://crates.io/crates/aead-stream/0.6.0) | 2026-06-28 | [2026-12-11](https://github.com/RustCrypto/AEADs/commit/48829f545) | Apache-2.0 OR MIT | 1.85 | none |
| Zeroization | [zeroize 1.9.2](https://crates.io/crates/zeroize/1.9.2) | 2026-11-17 | [2026-12-19](https://github.com/RustCrypto/utils/commit/16f23350e) | Apache-2.0 OR MIT | 1.85 | none |
| TOTP | [totp-rs 6.0.0](https://crates.io/crates/totp-rs/6.0.0) | 2026-08-06 | [2026-10-30](https://github.com/constantoine/totp-rs/commit/f1bccbb6c) | MIT | 1.88 | none |
| WebAuthn | [passkey-auth 0.3.2](https://crates.io/crates/passkey-auth/0.3.2) | 2026-11-29 | [2026-11-30](https://github.com/marirs/passkey-auth-rs/commit/bb9139b28) | MIT OR Apache-2.0 | 1.89 | none |
| OIDC token validation | [jsonwebtoken 12.0.0](https://crates.io/crates/jsonwebtoken/12.0.0) | 2026-11-13 | [2026-12-05](https://github.com/Keats/jsonwebtoken/commit/086698c51) | MIT | 1.88.0 | none |
| RabbitMQ | [lapin 4.13.1](https://crates.io/crates/lapin/4.13.1) | 2026-12-24 | [2026-12-24](https://github.com/amqp-rs/lapin/commit/b26ca4837) | MIT | 1.91.0 | none |
| Kafka | [krafka 0.41.0](https://crates.io/crates/krafka/0.41.0) | 2026-12-20 | [2026-12-20](https://github.com/hupe1980/krafka/commit/53390eea5) | MIT OR Apache-2.0 | 1.95 | none |
| NATS | [async-nats 0.53.0](https://crates.io/crates/async-nats/0.53.0) | 2026-11-17 | [2026-12-11](https://github.com/nats-io/nats.rs/commit/cb3287697) | Apache-2.0 | 1.89.0 | none |
| Redis Streams | [redis 1.8.5](https://crates.io/crates/redis/1.8.5) | 2026-12-12 | [2026-12-25](https://github.com/redis-rs/redis-rs/commit/11befb476) | BSD-3-Clause | 1.88 | none |
| SQS | [aws-sdk-sqs 1.127.0](https://crates.io/crates/aws-sdk-sqs/1.127.0) | 2026-12-23 | [2026-12-23](https://github.com/awslabs/aws-sdk-rust/commit/5f5164525) | Apache-2.0 | 1.94.1 | none |
| SQS | [aws-config 1.15.0](https://crates.io/crates/aws-config/1.15.0) | 2026-12-14 | [2026-12-23](https://github.com/smithy-lang/smithy-rs/commit/f788ba703) | Apache-2.0 | 1.94.1 | none |
| SQS | [aws-smithy-http-client 1.6.2](https://crates.io/crates/aws-smithy-http-client/1.6.2) | 2026-12-22 | [2026-12-23](https://github.com/smithy-lang/smithy-rs/commit/f788ba703) | Apache-2.0 | 1.94.1 | none |
| MQTT v5 | [rumqttc-v5-next 0.35.0](https://crates.io/crates/rumqttc-v5-next/0.35.0) | 2026-12-19 | [2026-12-22](https://github.com/thehouseisonfire/rumqtt/commit/7d10aaae3) | Apache-2.0 | 1.88 | none |
| MQTT v3.1.1 | [rumqttc-v4-next 0.35.0](https://crates.io/crates/rumqttc-v4-next/0.35.0) | 2026-12-19 | [2026-12-22](https://github.com/thehouseisonfire/rumqtt/commit/7d10aaae3) | Apache-2.0 | 1.88 | none |
| OpenAPI | [utoipa 6.0.0](https://crates.io/crates/utoipa/6.0.0) | 2026-09-22 | [2026-12-24](https://github.com/juhaku/utoipa/commit/c45924cb7) | MIT OR Apache-2.0 | 1.88 | none |
| OpenAPI | [utoipa-axum 0.3.0](https://crates.io/crates/utoipa-axum/0.3.0) | 2026-09-22 | [2026-12-24](https://github.com/juhaku/utoipa/commit/c45924cb7) | MIT OR Apache-2.0 | 1.88 | none |
| Static assets | [memory-serve 2.4.0](https://crates.io/crates/memory-serve/2.4.0) | 2026-09-17 | [2026-11-20](https://github.com/tweedegolf/memory-serve/commit/2d853e4e6) | Apache-2.0 OR MIT | not declared | none |
| CLI | [clap 4.6.10](https://crates.io/crates/clap/4.6.10) | 2026-11-24 | [2026-12-01](https://github.com/clap-rs/clap/commit/275db34ea) | MIT OR Apache-2.0 | 1.85 | none |
| Configuration | [config 0.15.27](https://crates.io/crates/config/0.15.27) | 2026-09-30 | [2026-12-01](https://github.com/rust-cli/config-rs/commit/6a2736b71) | MIT OR Apache-2.0 | 1.88.0 | none |
| Tracing | [tracing 0.1.45](https://crates.io/crates/tracing/0.1.45) | 2026-12-14 | [2026-12-23](https://github.com/tokio-rs/tracing/commit/17d0fa510) | MIT | 1.71.0 | none |
| Tracing | [tracing-subscriber 0.3.24](https://crates.io/crates/tracing-subscriber/0.3.24) | 2026-12-14 | [2026-12-23](https://github.com/tokio-rs/tracing/commit/17d0fa510) | MIT | 1.71.0 | none |
| Log files | [tracing-appender 0.2.6](https://crates.io/crates/tracing-appender/0.2.6) | 2026-12-15 | [2026-12-23](https://github.com/tokio-rs/tracing/commit/17d0fa510) | MIT | 1.63.0 | none |
| Time zones | [jiff 1.1.1](https://crates.io/crates/jiff/1.1.1) | 2026-12-09 | [2026-12-24](https://github.com/BurntSushi/jiff/commit/3655c2fe0) | Unlicense OR MIT | 1.85 | none |
| UUIDv7 | [uuid 1.30.0](https://crates.io/crates/uuid/1.30.0) | 2026-12-22 | [2026-12-22](https://github.com/uuid-rs/uuid/commit/168eb39ed) | Apache-2.0 OR MIT | 1.89.0 | none |
| Decimal | [rust_decimal 1.43.0](https://crates.io/crates/rust_decimal/1.43.0) | 2026-09-02 | [2026-12-13](https://github.com/paupino/rust-decimal/commit/e50f9eada) | MIT | 1.67.1 | none |
| Quantiles | [hdrhistogram 7.6.0](https://crates.io/crates/hdrhistogram/7.6.0) | 2026-07-18 | [2026-11-15](https://github.com/HdrHistogram/HdrHistogram_rust/commit/91a99b87d) | MIT/Apache-2.0 | 1.88 | none |
| Allocator | [mimalloc 3.7.3](https://crates.io/crates/mimalloc/3.7.3) | 2026-12-23 | [2026-12-23](https://github.com/microsoft/mimalloc/commit/2ee7ccfd8) | MIT | 1.65 | none |
| Host statistics | [sysinfo 0.40.5](https://crates.io/crates/sysinfo/0.40.5) | 2026-11-30 | [2026-12-20](https://github.com/GuillaumeGomez/sysinfo/commit/a33a0fdb7) | MIT | 1.95 | none |
| Property tests | [proptest 1.12.0](https://crates.io/crates/proptest/1.12.0) | 2026-10-10 | [2026-10-10](https://github.com/proptest-rs/proptest/commit/70cf37d46) | MIT OR Apache-2.0 | 1.88 | none |
| Fuzzing | [cargo-fuzz 0.13.2](https://crates.io/crates/cargo-fuzz/0.13.2) | 2026-06-09 | [2026-12-16](https://github.com/rust-fuzz/cargo-fuzz/commit/987039d06) | MIT OR Apache-2.0 | not declared | none |
| Fuzzing | [libfuzzer-sys 0.4.13](https://crates.io/crates/libfuzzer-sys/0.4.13) | 2026-06-04 | [2026-06-04](https://github.com/rust-fuzz/libfuzzer/commit/719e4efb9) | (MIT OR Apache-2.0) AND NCSA | not declared | none |
| Snapshots | [insta 1.49.0](https://crates.io/crates/insta/1.49.0) | 2026-10-03 | [2026-12-24](https://github.com/mitsuhiko/insta/commit/3b8de08af) | Apache-2.0 | 1.66.0 | none |
| Containers in tests | [testcontainers 0.29.2](https://crates.io/crates/testcontainers/0.29.2) | 2026-12-12 | [2026-12-15](https://github.com/testcontainers/testcontainers-rs/commit/c39ddb5e0) | MIT OR Apache-2.0 | 1.89 | none |
| Containers in tests | [testcontainers-modules 0.16.0](https://crates.io/crates/testcontainers-modules/0.16.0) | 2026-12-13 | [2026-12-14](https://github.com/testcontainers/testcontainers-rs-modules-community/commit/73e3b9b52) | MIT | 1.89 | none |
| Fault injection | [fail 0.5.1](https://crates.io/crates/fail/0.5.1) | 2022-10-08 | [2026-07-20](https://github.com/tikv/fail-rs/commit/2cb57636a) | Apache-2.0 | not declared | none |
| Allocation counting | [stats_alloc 0.1.10](https://crates.io/crates/stats_alloc/0.1.10) | 2022-03-30 | [2022-03-30](https://github.com/neoeinstein/stats_alloc/commit/be31f7496) | MIT | not declared | none |
| Support | [serde 1.0.230](https://crates.io/crates/serde/1.0.230) | 2026-12-08 | [2026-12-24](https://github.com/serde-rs/serde/commit/8efca9250) | MIT OR Apache-2.0 | 1.71 | none |
| Support | [serde_json 1.0.157](https://crates.io/crates/serde_json/1.0.157) | 2026-12-07 | [2026-12-07](https://github.com/serde-rs/json/commit/fb0e0849a) | MIT OR Apache-2.0 | 1.71 | none |
| Support | [thiserror 2.0.24](https://crates.io/crates/thiserror/2.0.24) | 2026-12-23 | [2026-12-23](https://github.com/dtolnay/thiserror/commit/6e9c31876) | MIT OR Apache-2.0 | 1.77 | none |
| Support | [bytes 1.12.2](https://crates.io/crates/bytes/1.12.2) | 2026-11-17 | [2026-11-17](https://github.com/tokio-rs/bytes/commit/67edc2b99) | MIT | 1.57 | none |
| Support | [futures-util 0.3.34](https://crates.io/crates/futures-util/0.3.34) | 2026-08-11 | [2026-12-01](https://github.com/rust-lang/futures-rs/commit/831a78e17) | MIT OR Apache-2.0 | 1.71 | none |
| Support | [url 2.5.9](https://crates.io/crates/url/2.5.9) | 2026-11-20 | [2026-12-24](https://github.com/servo/rust-url/commit/a714e477d) | MIT OR Apache-2.0 | 1.63 | none |
| Support | [ipnet 2.12.3](https://crates.io/crates/ipnet/2.12.3) | 2026-11-29 | [2026-11-29](https://github.com/krisprice/ipnet/commit/cbf2cda5d) | MIT OR Apache-2.0 | not declared | none |

`cargo-fuzz` is a command-line tool, not a dependency. `libfuzzer-sys` belongs in a separate `fuzz/` workspace. Full-text search needs no crate: SQLite FTS5 is in the bundled build.

## 3. Runners-up

| Crate | Released | Last commit | License | MSRV | Open advisories |
|---|---|---|---|---|---|
| [smol 2.0.2](https://crates.io/crates/smol/2.0.2) | 2024-09-07 | [2026-10-26](https://github.com/smol-rs/smol/commit/415793017) | Apache-2.0 OR MIT | 1.63 | none |
| [actix-web 4.25.0](https://crates.io/crates/actix-web/4.25.0) | 2026-12-24 | [2026-12-24](https://github.com/actix/actix-web/commit/f5e1c513b) | MIT OR Apache-2.0 | 1.89 | none |
| [openidconnect 4.1.0](https://crates.io/crates/openidconnect/4.1.0) | 2026-10-31 | [2026-12-06](https://github.com/ramosbugs/openidconnect-rs/commit/9edc936b3) | MIT | 1.88 | none |
| [oauth2 5.0.0](https://crates.io/crates/oauth2/5.0.0) | 2025-01-21 | [2026-02-22](https://github.com/ramosbugs/oauth2-rs/commit/72ce74401) | MIT OR Apache-2.0 | 1.65 | none |
| [rustls-acme 0.16.0](https://crates.io/crates/rustls-acme/0.16.0) | 2026-12-23 | [2026-12-23](https://github.com/FlorianUekermann/rustls-acme/commit/81941d263) | Apache-2.0 OR MIT | 1.88 | none |
| [ring 0.17.14](https://crates.io/crates/ring/0.17.14) | 2025-03-11 | [2026-12-24](https://github.com/briansmith/ring/commit/32eb7ae46) | Apache-2.0 AND ISC | 1.66.0 | none |
| [diesel 2.4.1](https://crates.io/crates/diesel/2.4.1) | 2026-12-04 | [2026-12-23](https://github.com/diesel-rs/diesel/commit/741825114) | MIT OR Apache-2.0 | 1.88.0 | none |
| [diesel-async 0.10.1](https://crates.io/crates/diesel-async/0.10.1) | 2026-12-04 | [2026-12-23](https://github.com/diesel-rs/diesel/commit/741825114) | MIT OR Apache-2.0 | 1.88.0 | none |
| [sea-query 1.0.2](https://crates.io/crates/sea-query/1.0.2) | 2026-08-12 | [2026-11-27](https://github.com/SeaQL/sea-query/commit/a66273028) | MIT OR Apache-2.0 | 1.88.0 | none |
| [sea-query-sqlx 0.9.1](https://crates.io/crates/sea-query-sqlx/0.9.1) | 2026-05-30 | [2026-11-27](https://github.com/SeaQL/sea-query/commit/a66273028) | MIT OR Apache-2.0 | 1.94.0 | none |
| [rusqlite 0.44.0](https://crates.io/crates/rusqlite/0.44.0) | 2026-12-10 | [2026-12-23](https://github.com/rusqlite/rusqlite/commit/6b558a67e) | MIT | 1.89.0 | none |
| [refinery 0.10.0](https://crates.io/crates/refinery/0.10.0) | 2026-10-02 | [2026-12-08](https://github.com/rust-db/refinery/commit/d0e34a38b) | MIT | 1.92 | none |
| [mailin-embedded 0.8.3](https://crates.io/crates/mailin-embedded/0.8.3) | 2024-08-31 | [2026-09-14](https://code.alienscience.org/alienscience/mailin/commit/19e9136249d18e3e2959d93caaf4608f11452c4b) | MIT OR Apache-2.0 | not declared | none |
| [samotop 0.13.2](https://crates.io/crates/samotop/0.13.2) | 2022-01-30 | [2023-12-07](https://gitlab.com/BrightOpen/Samotop/-/commit/8fcb883a28c7366faf047bb427521c8271439e25) | MIT OR Apache-2.0 | not declared | none |
| [smtp-server 0.1.0](https://crates.io/crates/smtp-server/0.1.0) | 2022-10-09 | [2022-10-09](https://github.com/Ekleog/kannader/commit/177b7b52a) | MIT OR Apache-2.0 | not declared | none |
| [smtpd 0.1.0](https://crates.io/crates/smtpd/0.1.0) | 2025-10-05 | [2025-10-14](https://github.com/uksarkar/smtpd_rs/commit/537eaa207) | MIT OR Apache-2.0 | not declared | none |
| [lettre 0.11.26](https://crates.io/crates/lettre/0.11.26) | 2026-12-09 | [2026-12-14](https://github.com/lettre/lettre/commit/3d0bf1aff) | MIT | 1.85 | none |
| [mail-send 0.7.0](https://crates.io/crates/mail-send/0.7.0) | 2026-11-01 | [2026-12-18](https://github.com/stalwartlabs/mail-send/commit/e3b1c5ae9) | Apache-2.0 OR MIT | not declared | none |
| [mailparse 0.19.0](https://crates.io/crates/mailparse/0.19.0) | 2026-11-21 | [2026-12-18](https://github.com/staktrace/mailparse/commit/6cc827c5d) | 0BSD | 1.85.0 | none |
| [cfdkim 0.3.0](https://crates.io/crates/cfdkim/0.3.0) | 2023-09-21 | [2024-10-08](https://github.com/cloudflare/dkim/commit/9540e84a5) | MIT | not declared | none |
| [aes-gcm 0.11.1](https://crates.io/crates/aes-gcm/0.11.1) | 2026-08-21 | [2026-12-11](https://github.com/RustCrypto/AEADs/commit/48829f545) | Apache-2.0 OR MIT | 1.85 | none |
| [secrecy 0.10.3](https://crates.io/crates/secrecy/0.10.3) | 2024-10-09 | [2026-12-22](https://github.com/iqlusioninc/crates/commit/c1eccf3a2) | Apache-2.0 OR MIT | 1.60 | none |
| [webauthn-rs 0.6.3](https://crates.io/crates/webauthn-rs/0.6.3) | 2026-12-10 | [2026-12-24](https://github.com/kanidm/webauthn-rs/commit/cbceffac3) | MPL-2.0 | 1.89 | none |
| [passkey 0.6.0](https://crates.io/crates/passkey/0.6.0) | 2026-10-01 | [2026-12-22](https://github.com/1Password/passkey-rs/commit/4c60d1a5a) | MIT OR Apache-2.0 | 1.87.0 | none |
| [amqprs 2.1.5](https://crates.io/crates/amqprs/2.1.5) | 2026-03-19 | [2026-11-18](https://github.com/gftea/amqprs/commit/5455d7c70) | MIT | 1.71 | none |
| [rdkafka 0.40.0](https://crates.io/crates/rdkafka/0.40.0) | 2026-11-21 | [2026-12-19](https://github.com/fede1024/rust-rdkafka/commit/911812548) | MIT | 1.74 | none |
| [rdkafka-sys 4.11.1+2.16.0](https://crates.io/crates/rdkafka-sys/4.11.1+2.16.0) | 2026-11-29 | [2026-12-19](https://github.com/fede1024/rust-rdkafka/commit/911812548) | MIT | 1.74 | none |
| [rskafka 0.6.0](https://crates.io/crates/rskafka/0.6.0) | 2025-03-20 | [2026-11-23](https://github.com/influxdata/rskafka/commit/05b54f742) | MIT OR Apache-2.0 | 1.85 | none |
| [kafka-protocol 0.19.0](https://crates.io/crates/kafka-protocol/0.19.0) | 2026-12-16 | [2026-12-16](https://github.com/kafka-protocol-rs/kafka-protocol-rs/commit/1313b160c) | MIT/Apache-2.0 | not declared | none |
| [fred 10.1.0](https://crates.io/crates/fred/10.1.0) | 2025-02-27 | [2025-02-27](https://github.com/aembke/fred.rs/commit/f222ad7bf) | MIT | 1.75 | none |
| [rumqttc 0.25.1](https://crates.io/crates/rumqttc/0.25.1) | 2025-11-21 | [2026-05-01](https://github.com/bytebeamio/rumqtt/commit/e886a7889) | Apache-2.0 | 1.64.0 | none |
| [ntex-mqtt 10.0.2](https://crates.io/crates/ntex-mqtt/10.0.2) | 2026-11-16 | [2026-11-16](https://github.com/ntex-rs/ntex-mqtt/commit/d414403e5) | MIT OR Apache-2.0 | 1.97 | none |
| [paho-mqtt 0.14.2](https://crates.io/crates/paho-mqtt/0.14.2) | 2026-12-21 | [2026-12-21](https://github.com/eclipse-paho/paho.mqtt.rust/commit/89cc0c1ee) | EPL-2.0 | 1.75.0 | none |
| [aws-sigv4 1.7.2](https://crates.io/crates/aws-sigv4/1.7.2) | 2026-12-23 | [2026-12-23](https://github.com/smithy-lang/smithy-rs/commit/f788ba703) | Apache-2.0 | 1.94.1 | none |
| [aide 0.15.1](https://crates.io/crates/aide/0.15.1) | 2025-08-19 | [2026-11-15](https://github.com/tamasfe/aide/commit/217138cd8) | MIT OR Apache-2.0 | not declared | none |
| [rust-embed 8.14.0](https://crates.io/crates/rust-embed/8.14.0) | 2026-11-11 | [2026-12-20](https://pyrossh.dev/repos/rust-embed/commits/fc9bd538d2cb481df56f7044ae38bcd8aaf1b93a/) | MIT | 1.80.0 | none |
| [include_dir 0.7.4](https://crates.io/crates/include_dir/0.7.4) | 2024-06-17 | [2024-06-17](https://github.com/Michael-F-Bryan/include_dir/commit/d742c6fff) | MIT | 1.64 | none |
| [bpaf 0.9.29](https://crates.io/crates/bpaf/0.9.29) | 2026-11-12 | [2026-11-12](https://github.com/pacak/bpaf/commit/9af940c2a) | MIT OR Apache-2.0 | 1.68 | none |
| [figment 0.10.19](https://crates.io/crates/figment/0.10.19) | 2024-05-17 | [2026-11-21](https://github.com/SergioBenitez/Figment/commit/02d975d15) | MIT OR Apache-2.0 | not declared | none |
| [confique 0.5.0](https://crates.io/crates/confique/0.5.0) | 2026-11-22 | [2026-11-22](https://github.com/LukasKalbertodt/confique/commit/391795718) | MIT OR Apache-2.0 | 1.88.0 | none |
| [slog 2.8.3](https://crates.io/crates/slog/2.8.3) | 2026-12-16 | [2026-12-16](https://github.com/slog-rs/slog/commit/a00c005de) | MPL-2.0 OR MIT OR Apache-2.0 | 1.61 | none |
| [chrono 0.4.46](https://crates.io/crates/chrono/0.4.46) | 2026-12-10 | [2026-12-14](https://github.com/chronotope/chrono/commit/e7742ad34) | MIT OR Apache-2.0 | 1.62.0 | [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543)  (unmaintained) |
| [chrono-tz 0.10.4](https://crates.io/crates/chrono-tz/0.10.4) | 2025-07-11 | [2025-10-10](https://github.com/chronotope/chrono-tz/commit/64c3e4daa) (archived) | MIT OR Apache-2.0 | 1.65 | [RUSTSEC-2026-0555](https://rustsec.org/advisories/RUSTSEC-2026-0555)  (unmaintained) |
| [ulid 3.0.0](https://crates.io/crates/ulid/3.0.0) | 2026-07-16 | [2026-07-16](https://github.com/dylanhart/ulid-rs/commit/6018cb8d1) | MIT | not declared | none |
| [bigdecimal 0.4.11](https://crates.io/crates/bigdecimal/0.4.11) | 2026-09-28 | [2026-09-28](https://github.com/akubera/bigdecimal-rs/commit/f0a1f920f) | MIT/Apache-2.0 | not declared | none |
| [sketches-ddsketch 0.4.2](https://crates.io/crates/sketches-ddsketch/0.4.2) | 2026-10-25 | [2026-10-25](https://github.com/mheffner/rust-sketches-ddsketch/commit/5456e9c38) | Apache-2.0 | not declared | none |
| [tantivy 0.27.0](https://crates.io/crates/tantivy/0.27.0) | 2026-10-17 | [2026-12-23](https://github.com/quickwit-oss/tantivy/commit/472077abd) | MIT | 1.88 | none |
| [tikv-jemallocator 0.8.0](https://crates.io/crates/tikv-jemallocator/0.8.0) | 2026-12-06 | [2026-12-06](https://github.com/tikv/jemallocator/commit/5340eba0e) | MIT/Apache-2.0 | not declared | none |
| [dhat 0.3.3](https://crates.io/crates/dhat/0.3.3) | 2024-02-04 | [2025-02-20](https://github.com/nnethercote/dhat-rs/commit/30e041bbf) | MIT OR Apache-2.0 | not declared | none |
| [quickcheck 1.1.0](https://crates.io/crates/quickcheck/1.1.0) | 2026-02-10 | [2026-04-03](https://github.com/BurntSushi/quickcheck/commit/eb00091c6) | Unlicense OR MIT | 1.85.0 | none |
| [afl 0.19.2](https://crates.io/crates/afl/0.19.2) | 2026-12-05 | [2026-12-05](https://github.com/rust-fuzz/afl.rs/commit/41853d421) | Apache-2.0 | not declared | none |
| [expect-test 1.5.1](https://crates.io/crates/expect-test/1.5.1) | 2024-12-21 | [2026-11-10](https://github.com/rust-analyzer/expect-test/commit/199655fd0) (archived) | MIT OR Apache-2.0 | 1.60.0 | none |
| [bollard 0.22.0](https://crates.io/crates/bollard/0.22.0) | 2026-11-30 | [2026-11-29](https://github.com/fussybeaver/bollard/commit/18aaad086) | Apache-2.0 | not declared | none |
| [turmoil 0.7.2](https://crates.io/crates/turmoil/0.7.2) | 2026-04-24 | [2026-12-07](https://github.com/tokio-rs/turmoil/commit/5388c6a00) | MIT | not declared | none |
| [procfs 0.18.0](https://crates.io/crates/procfs/0.18.0) | 2025-08-30 | [2026-06-26](https://github.com/eminence/procfs/commit/b9aa4d116) | MIT OR Apache-2.0 | 1.70 | none |

## 4. Per concern

Required feature flags are in the block in section 13. Native build needs are in section 6.

| Concern | Pick | Known limits | Runner-up and why it lost |
|---|---|---|---|
| Async runtime | tokio | None relevant | smol: axum, sqlx, reqwest and every connector here run on tokio |
| HTTP server, middleware | axum, tower, tower-http, hyper-util | `axum::serve` has [no header-read timeout or connection limit setting](https://docs.rs/crate/axum/0.8.9/source/src/serve/mod.rs). Serve through hyper-util's auto builder, which exposes `http1().header_read_timeout` | actix-web: own middleware model, does not use tower layers |
| Server-sent events | `axum::response::sse` | Sets event `id` and keep-alive. Replay after `Last-Event-ID` is our code ([source](https://docs.rs/crate/axum/0.8.9/source/src/response/sse.rs)) | WebSocket through axum's `ws` feature: two-way protocol for a one-way stream |
| HTTP client | reqwest | IP literals skip the resolver (section 1). Call `no_proxy()`, or environment proxies move the connection elsewhere. `Response::remote_addr()` reports the peer only after the request was sent | hyper-util client: full connector control, but pooling, body, JSON and timeouts become our code |
| DNS resolver | hickory-resolver | Reads `/etc/resolv.conf` through `system-config`; does not use NSS | `tokio::net::lookup_host`: no TTL, no TXT lookups for DKIM and SPF checks |
| TLS | rustls with aws-lc-rs | The platform verifier needs a CA bundle in the image. 0.24 is in pre-release (`0.24.0-dev.4`) | ring provider: jsonwebtoken and mail-auth have no ring option, so aws-lc-rs or RustCrypto would be linked as well |
| Certificate generation | rcgen | Private keys must be written with our own file permissions | openssl: breaks the TLS rule |
| ACME | instant-acme | Protocol only: serving HTTP-01 or TLS-ALPN-01, renewal and storage are ours. Accepts a custom HTTP client ([`builder_with_http`](https://docs.rs/crate/instant-acme/0.8.6/source/src/account.rs)), so the egress policy applies | rustls-acme: handles serving and renewal, but pulls async-io, blocking and unmaintained chrono |
| SQL | sqlx | Section 5 | sea-query + sqlx: supports `SKIP LOCKED`, but adds a builder over SQL we want to keep readable. diesel + diesel-async: typed schema per backend, so three backends mean three query types |
| Migrations | `sqlx::migrate::Migrator::with_migrations` | Works without the `macros` feature (tested). `migrate!` needs `macros` | refinery: second driver stack |
| SMTP server | hand-written on tokio, parsing with smtp-proto | smtp-proto's line limit is fixed at [4096 bytes](https://docs.rs/crate/smtp-proto/0.2.5/source/src/request/receiver.rs). `DataReceiver` ends only on CRLF.CRLF; bare LF passes into the body, so reject it ourselves | mailin-embedded: blocking thread pool, last release 2024-08. samotop: marked unmaintained by its author. smtp-server, smtpd: 18 and 129 downloads in 90 days |
| SMTP client | hand-written, reply parsing with smtp-proto | We own timeouts, pipelining, AUTH and STARTTLS buffer checks | Section 7 |
| MIME parse | mail-parser | Lenient by design: it accepts malformed mail, so strict header checks are ours. MSRV 1.98 | mailparse: mail-auth already depends on mail-parser, so it would be a second parser |
| MIME build | mail-builder | Generates its own Message-ID, Date and boundary unless set | lettre `builder`: pulls the transport crate |
| DKIM | mail-auth | `aws-lc-rs` feature always pulls hickory-resolver. Signing takes the whole message, or a precomputed body hash ([source](https://docs.rs/crate/mail-auth/0.17.3/source/src/dkim/sign.rs)) | cfdkim: last release 2023-09 |
| Argon2id | argon2 | CPU- and memory-heavy: run in `spawn_blocking` behind a semaphore. README states no audit | aws-lc-rs: no Argon2 in its source |
| Payload encryption | chacha20poly1305 + aead-stream (`EncryptorBE32<XChaCha20Poly1305>`) | 19-byte random prefix, 32-bit chunk counter. Per-chunk associated data, truncation and wrong-AAD rejection tested. The AEAD crate has [one NCC Group audit](https://docs.rs/crate/chacha20poly1305/0.11.0/source/README.md); aead-stream states none | aes-gcm: also audited, but its 96-bit nonce leaves only 7 random prefix bytes in STREAM |
| Digest, HMAC, signatures, random | aws-lc-rs | Not a RustCrypto trait implementation | sha2 + hmac: second implementation of primitives already linked |
| Secret zeroization | zeroize with our own newtype | Does not clear copies made by moves or reallocation | secrecy: no redacted `Display` or `Serialize`, which the architecture requires |
| TOTP | totp-rs | `check` returns the matched step ([source](https://docs.rs/crate/totp-rs/6.0.0/source/src/lib.rs)); store it to block reuse | Hand-written RFC 6238: small, but no gain |
| WebAuthn | passkey-auth | No attestation root validation, no cross-origin iframes, one origin per relying party. First commit 2026-05 | webauthn-rs: MPL-2.0. Has a [SUSE security audit](https://docs.rs/crate/webauthn-rs/0.6.3/source/README.md) and no OpenSSL since 0.6. passkey (1Password): client and authenticator only |
| OIDC | jsonwebtoken + reqwest | Discovery, PKCE, state, nonce and JWKS caching are ours. Set `aud` and `iss` explicitly | openidconnect: depends on rsa 0.9 ([RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071), fixed in 0.10) and unmaintained chrono |
| RabbitMQ | lapin | Pulls old RustCrypto versions through p12-keystore. `Connection::connector` accepts our own socket | amqprs: about 1/26 of lapin's 90-day downloads |
| Kafka | krafka | Section 8 | rdkafka: section 8 |
| NATS Core and JetStream | async-nats | `ack` does not wait for the server; `double_ack` does. No resolver hook. `nkeys` left out (section 9) | None: this is the official client |
| Redis Streams | redis | `XREADGROUP`, `XACK`, `XAUTOCLAIM` supported. 2.0 is at `rc.6`, so expect a breaking upgrade | fred: last commit 2025-02 |
| Amazon SQS | aws-sdk-sqs | 24 extra crates. Default credential lookup calls the link-local metadata address, which our egress policy denies | aws-sigv4 + reqwest: far smaller for three calls; reconsider if the SES adapter needs SigV4 anyway |
| MQTT | rumqttc-v5-next, rumqttc-v4-next | One crate per protocol version. Call `set_ack_mode` with `AckMode::Manual`, then `ack`. Community fork, 42 stars | rumqttc: rustls-webpki 0.102 has open advisories ([RUSTSEC-2026-0098](https://rustsec.org/advisories/RUSTSEC-2026-0098)), rustls-pemfile is unmaintained. ntex-mqtt: other runtime. paho-mqtt: EPL-2.0 and C |
| OpenAPI | utoipa + utoipa-axum | Macro-heavy: utoipa-gen was the 6th slowest unit | aide: last stable release 2025-08 |
| Static assets | memory-serve | Needs a `[build-dependencies]` entry and `build.rs`. Compresses with brotli at build time | rust-embed: relicensed on 2026-12-20 to a [license that excludes a named company](https://pyrossh.dev/repos/rust-embed/commits/fc9bd538d2cb481df56f7044ae38bcd8aaf1b93a/); 8.14.0 is still MIT but would be a dead end. include_dir: no ETag or compression |
| CLI | clap | None relevant | bpaf: smaller, less familiar |
| Configuration | config (TOML + environment) | Reading secrets from `*_FILE` paths is ours | figment: last release 2024-05, still on toml 0.8 |
| Tracing | tracing, tracing-subscriber, tracing-appender | Non-blocking writer drops at 128,000 lines by default and counts drops in `ErrorCounter`. Rotation is by time only, with no size limit ([source](https://docs.rs/crate/tracing-appender/0.2.6/source/src/rolling.rs)) | slog: the libraries here emit `tracing` |
| Time zones | jiff with bundled tzdb | 1.x renamed `Zoned` to `ZonedDateTime`; older examples do not compile. A 25-hour DST day was computed correctly (tested) | chrono + chrono-tz: both [unmaintained](https://rustsec.org/advisories/RUSTSEC-2026-0543) since 2026-09-14 |
| IDs | uuid (v7) | Crockford base32 encoding is ours | ulid: not a UUID, so no native UUID tooling |
| Money | rust_decimal | 96-bit mantissa, 28 decimal places. Store as integer micro-units or TEXT, never through sqlx's decimal types | bigdecimal: heap allocation per value |
| Quantiles | hdrhistogram | Fixed value range. Merges with `add`; V2 format is shared with the Java version, so stored blobs stay readable | sketches-ddsketch: no fixed range, but its stored form is only this crate's serde layout |
| Full-text search | SQLite FTS5 | Enabled in the bundled build; `trigram` tokenizer tested. PostgreSQL and MySQL need different SQL and index types, outside the portable column set | tantivy: second index to keep consistent and back up |
| Allocator | mimalloc | C, built with `cc` | tikv-jemallocator: runs `configure` and fixes the [page size at build time](https://docs.rs/crate/tikv-jemalloc-sys/0.8.0+5.4.0-1-g27ab18cd0c6e61b78bd38b900d106509f257fd72/source/README.md), a risk on arm64 hosts with larger pages |
| Allocation counting | stats_alloc, tests only | Last release 2022. Needed because the workspace forbids `unsafe` | dhat: gives call sites, but slows the program; use it by hand |
| Property tests | proptest | None relevant | quickcheck: no strategy-based shrinking ([its README](https://docs.rs/crate/quickcheck/1.1.0/source/README.md) points to proptest for it) |
| Fuzzing | cargo-fuzz + libfuzzer-sys | Needs nightly. libfuzzer-sys includes NCSA-licensed code, never shipped | afl: extra tool to install |
| Snapshots | insta | None relevant | expect-test: repository archived |
| Container tests | testcontainers + modules | Default features turn on ring; off in our block. Needs Docker | bollard directly: we would write readiness checks |
| Fault injection | fail | Last release 2022, commits in 2026. Points compile to nothing without `failpoints` | turmoil: simulates networks, not crashes between durable steps |
| Process and host statistics | sysinfo | `cgroup_limits()` reports container memory | procfs: Linux detail we would assemble ourselves |

## 5. Storage design check

Result: sqlx 0.9.1 supports the planned design. Tested against bundled SQLite 3.54.1, PostgreSQL 18.7 and MySQL 8.4.13 with one macro body over three typed pools.

| Question | Result |
|---|---|
| Runtime-built SQL | Since 0.9, `query()` takes `impl SqlSafeStr`: `&'static str`, or `AssertSqlSafe(String)` ([source](https://docs.rs/crate/sqlx-core/0.9.1/source/src/sql_str.rs)). Keep the one `AssertSqlSafe` call in the dialect module. Tested |
| `?` rewritten to `$n` | Works. The rewriter must skip quoted text. Tested |
| Enum over three pools | Works, but `Query<DB>` is generic, so each repository body needs a macro or a generic function. Tested with a macro |
| `BEGIN IMMEDIATE` | `pool.begin_with("BEGIN IMMEDIATE")`. A second writer waited; it did not fail. Tested |
| `FOR UPDATE SKIP LOCKED` | PostgreSQL: worker B got the next job. MySQL: only with the index from section 1. Tested |
| Fence check by affected rows | Current fence 1 row, stale fence 0 rows, unchanged value 1 row on all three. sqlx enables `CLIENT_FOUND_ROWS` on MySQL by default. Tested |
| Migrations | One list per dialect; a second run changes nothing. Tested on SQLite only |

Portability traps found:

| SQL | SQLite | PostgreSQL | MySQL | Rule |
|---|---|---|---|---|
| `SUM(bigint_col)` read as `i64` | ok | error, `NUMERIC` | error, `DECIMAL` | Cast: `AS BIGINT` on SQLite and PostgreSQL, `AS SIGNED` on MySQL. Affects quota sums |
| `SELECT 1` read as `i64` | ok | error, `INT4` | ok | Cast literals |
| Binary column | `BLOB` | `BYTEA` | `LONGBLOB` | Dialect module |
| `'job_a' = 'JOB_A'` | false [INFERENCE] | false [INFERENCE] | true (`utf8mb4_0900_ai_ci`, tested) | Use a binary collation for keys on MySQL |
| Large payloads | - | - | `max_allowed_packet` was 67108864 | Cap database payloads below it |

SQLite specifics:

| Topic | Fact |
|---|---|
| Bundled version | libsqlite3-sys 0.40.0 with SQLite 3.54.1. sqlx allows `>=0.30.1, <0.41.0`, so 0.41.0 (SQLite 3.55.0) is not usable yet ([manifest](https://docs.rs/crate/sqlx-sqlite/0.9.1/source/Cargo.toml)) |
| Security floor | [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459) needs libsqlite3-sys 0.39.0 or newer; keep `Cargo.lock` committed |
| Writers | WAL allows [one writer at a time](https://www.sqlite.org/wal.html). Use a one-connection writer pool plus a reader pool, so waiting happens in the pool and not in `busy_timeout` (sqlx default 5 s) |
| Durability | Set `journal_mode(Wal)` and `synchronous(Full)` explicitly; sqlx leaves both unset |
| rusqlite | Current rusqlite needs libsqlite3-sys 0.41, which conflicts with sqlx. Do not add it |

## 6. Native build requirements

The full block cross-built for `aarch64-unknown-linux-gnu` in `rust:1.100-slim-bookworm` with only `gcc-aarch64-linux-gnu`, `g++-aarch64-linux-gnu` and `libc6-dev-arm64-cross` added: no cmake, clang, make or nasm. The debug binary links only libc, libm and libgcc_s. (That build still had rust-embed and a direct hyper entry; memory-serve replaced the first, and the second was dropped.)

| Crate | Needs | cmake | System library |
|---|---|---|---|
| aws-lc-sys (rustls, aws-lc-rs) | C compiler | no ([Linux requirements](https://github.com/aws/aws-lc-rs/blob/main/book/src/requirements/linux.md)); yes, plus Go, only with `fips` | none |
| libsqlite3-sys (sqlx) | C compiler | no | none with `sqlite-bundled` |
| libmimalloc-sys | C compiler | no | none |
| psm, stacker (insta, tests only) | assembler from the C compiler | no | none |
| all others in the block | Rust only | no | none |
| rdkafka-sys (rejected) | C compiler, make or cmake | optional | zlib by default, OpenSSL for TLS |

Set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc` in the Dockerfile. The runtime image needs `ca-certificates`.

## 7. SMTP client

| Requirement | lettre 0.11.26 | mail-send 0.7.0 | Hand-written |
|---|---|---|---|
| Reply per recipient | Only by calling `command(Rcpt)` yourself; `send` logs partial rejections and drops them | Only by calling `cmd` yourself; `send` stops at the first rejection | yes |
| Hook between body and final dot | no: `message_iter` writes body, dot and reads the reply in one call ([source](https://docs.rs/crate/lettre/0.11.26/source/src/transport/smtp/client/async_connection.rs)) | no: `write_message` writes body and dot together ([source](https://docs.rs/crate/mail-send/0.7.0/source/src/smtp/message.rs)) | yes |
| Failure before or after the dot | Same `network` error for both | Same `Io` or `Timeout` error for both | yes |
| Connect to a checked IP | yes, `connect_with_transport` | yes, public `stream` field | yes |
| 2026 advisories | 12, all fixed by 0.11.26 | none | - |

The architecture writes `committing` immediately before the final dot, so neither library fits. Use lettre's 2026 advisories as a test list for ours: unbounded replies, STARTTLS response injection, CR/LF in arguments, dot-stuffing after bare LF.

## 8. Kafka

| Requirement | krafka 0.41.0 | rdkafka 0.40.0 | rskafka 0.6.0 |
|---|---|---|---|
| Consumer groups | classic and KIP-848 | yes | no |
| Contiguous manual commit | `OffsetTracker` ([source](https://docs.rs/crate/krafka/0.41.0/source/src/consumer/tracker.rs)) | our own tracker | no |
| TLS without OpenSSL | yes, aws-lc-rs | no | yes |
| Maturity | first commit 2026-02, 55 releases, 37 stars; README lists production use at scale as not proven | mature | no consumer groups |
| Egress check | no connector or resolver hook. `ProxyConfig` sends every broker connection through SOCKS5, and the proxy resolves the names ([source](https://docs.rs/crate/krafka/0.41.0/source/src/network/connection.rs)) | none in the safe API [INFERENCE] | not checked |

Keep krafka behind a feature, pin it exactly, and rely on our idempotency key, not on exact commits. To apply the egress policy to brokers named in metadata, run a small loopback SOCKS5 listener with credentials inside the process and let it resolve, check and dial. Without it, only the bootstrap address can be checked. This is a design proposal, not tested.

## 9. TLS and crypto providers

`cargo tree` shows no `openssl-sys`, no `native-tls`, and no compiled `ring`. `ring` and `chrono` appear in `Cargo.lock` only, through optional dependencies that are off.

| Crate | Would pull in | Prevented by |
|---|---|---|
| reqwest | aws-lc-rs by default; native-tls if asked | `default-features = false`, `rustls` |
| rustls, tokio-rustls | second provider with `ring` | `default-features = false`, `aws_lc_rs` |
| rcgen | ring (default) | `default-features = false`, `aws_lc_rs` |
| instant-acme | ring with `ring` | `default-features = false`, `aws-lc-rs` |
| sqlx | ring: `tls-rustls` means `tls-rustls-ring` | `tls-rustls-aws-lc-rs-native-roots` |
| async-nats | ring (default) | `default-features = false`, `aws-lc-rs` |
| krafka | ring (default) | `default-features = false`, `rustls-aws-lc-rs` |
| lapin | OpenSSL or native-tls with those features | `rustls--aws_lc_rs` |
| redis | native-tls with `tokio-native-tls-comp` | `tokio-rustls-comp` |
| aws-sdk-sqs, aws-config | old rustls 0.21 with `legacy-https-client` | `default-features = false` plus aws-smithy-http-client `rustls-aws-lc` |
| rumqttc-*-next | ring or native-tls with those features | `default-features = false`, `use-rustls-aws-lc` |
| jsonwebtoken | RustCrypto with `rust_crypto` | `default-features = false`, `aws_lc_rs` |
| mail-auth | RustCrypto with `rust-crypto` | `default-features = false`, `aws-lc-rs` |
| testcontainers, modules | ring (default) | `default-features = false` |
| lettre, rdkafka (rejected) | native-tls by default; OpenSSL for TLS | not used |

RustCrypto code still compiles for primitives outside TLS: argon2, chacha20poly1305, totp-rs, passkey-auth and sqlx's password handshakes. Call `rustls::crypto::aws_lc_rs::default_provider().install_default()` first in `main`.

NATS `.creds` and NKey logins need the `nkeys` feature. It adds curve25519-dalek 4.1.3 ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)); the advisory limits that version's exposure to nightly builds, so stable 1.100 is not affected.

Egress hooks per connector (source):

| Client | Hook |
|---|---|
| reqwest, aws-smithy-http-client | Custom resolver; check IP literals separately |
| lapin | `Connection::connector` with our own connect closure |
| rumqttc-*-next | `set_socket_connector` |
| redis | `Client::set_dns_resolver`; check IP literals separately |
| async-nats | None. Connect to the checked IP with `tls_server_name` and `ignore_discovered_servers` |
| sqlx PostgreSQL | `hostaddr` for the checked IP, `host` for TLS ([changelog 0.9.1](https://github.com/transact-rs/sqlx/blob/main/CHANGELOG.md)) |
| sqlx MySQL | IP as host plus `tls_sni_servername` (same changelog) |
| krafka | None; SOCKS5 proxy setting (section 8) |

## 10. Licenses outside MIT, Apache-2.0, BSD, ISC, Zlib

From `cargo tree` over the 526 packages that compile on Linux x86_64. None is copyleft.

| License | Crates |
|---|---|
| CDLA-Permissive-2.0 | webpki-roots, only through krafka |
| Unicode-3.0 | ICU crates; unicode-ident in combination |
| BSL-1.0 | xxhash-rust |
| Apache-2.0 WITH LLVM-exception | ar_archive_writer (build time) |
| NCSA (plus MIT or Apache-2.0) | libfuzzer-sys, fuzz targets only |
| Rejected: MPL-2.0 | webauthn-rs, crypto-glue, tracking-allocator |
| Rejected: EPL-2.0 | paho-mqtt |

Dual-licensed crates (Unlicense, CC0, 0BSD, BSL or slog's MPL with MIT or Apache-2.0) are used under the permissive option.

## 11. Build weight and resolution

Runs on a machine shared with other jobs, sccache disabled, crates already downloaded, target directory on disk (not in the RAM-backed `/tmp`).

| Run | Result |
|---|---|
| `cargo check`, final block, clean | pass, 1 min 03.6 s, 526 packages, 1.1 GB target, largest process 890 MB |
| Same, near-identical earlier block | pass, 1 min 48.7 s (other jobs running) |
| `cargo check`, default core only (no connectors, WebAuthn or test crates; SQLite only) | pass, 32.4 s, 295 packages, 578 MB target |
| `cargo tree -i openssl-sys` | ``error: package ID specification `openssl-sys` did not match any packages`` (expected) |
| `cargo tree -i ring` | `warning: nothing to print.` |
| `cargo audit` | 0 vulnerabilities, 1 warning: chrono unmaintained, lock file only |
| Failures | First functional probe did not compile: jiff 1.x has no `to_zoned`. Fixed by using `in_tz`. `nkeys` was dropped after `cargo audit` reported RUSTSEC-2026-0620 |

Slowest units (s): aws-lc-sys build 31.6, krafka 13.9, fearless_simd 13.2, SQLite build 12.9, syn 11.2, utoipa-gen 10.5.

Suggested Cargo features (packages added alone):

| Feature | Crates | Added packages | Default |
|---|---|---|---|
| `connector-rabbitmq` | lapin | 43 | off |
| `connector-kafka` | krafka | 21 | off |
| `connector-sqs` | aws-config, aws-sdk-sqs, aws-smithy-http-client | 24 | off |
| `connector-redis` | redis | 6 | off |
| `connector-mqtt` | rumqttc-v5-next, rumqttc-v4-next | 5 | off |
| `connector-nats` | async-nats | 3 | off |
| `webauthn` | passkey-auth | 27 | off |
| `postgres`, `mysql` | sqlx features of the same name | 10 together | on |
| dev-dependencies | testcontainers and modules | 49 | - |

The release image turns every feature on. `mailculvert-domain` needs only `serde` and `thiserror`, plus `jiff`, `rust_decimal` and `uuid` if it computes windows, cost or IDs. None of them performs HTTP, SMTP or SQL.

`cargo tree -d`, names and versions (full output was 1,184 lines):

```text
base64 v0.22.1 v0.23.1
block-buffer v0.10.4 v0.12.3
cipher v0.4.4 v0.5.3
const-oid v0.9.6 v0.10.3
cpufeatures v0.2.17 v0.3.2
crypto-common v0.1.7 v0.2.2
der v0.7.10 v0.8.3
der_derive v0.7.3 v0.8.0
digest v0.10.7 v0.11.3
either v1.19.0 v1.19.0
getrandom v0.2.17 v0.3.4 v0.4.4
hashbrown v0.16.1 v0.17.2
hmac v0.12.1 v0.13.0
inout v0.1.4 v0.2.6
io-lifetimes v2.0.4 v3.0.2
nom v7.1.3 v8.0.0
pbkdf2 v0.12.2 v0.13.0
pem-rfc7468 v0.7.0 v1.0.0
rand v0.8.8 v0.9.5 v0.10.5
rand_chacha v0.3.1 v0.9.0
rand_core v0.6.4 v0.9.5 v0.10.1
sha1 v0.10.7 v0.11.0
sha2 v0.10.9 v0.11.3
similar v2.7.0 v3.3.0
socket2 v0.5.10 v0.6.7
spki v0.7.3 v0.8.1
syn v2.0.119 v3.0.10
synstructure v0.13.2 v0.14.0
thiserror v1.0.69 v2.0.24
thiserror-impl v1.0.69 v2.0.24
tower-http v0.6.11 v0.7.1
untrusted v0.7.1 v0.9.0
x509-cert v0.2.5 v0.3.2
```

Sources of the main duplicates: lapin's p12-keystore (RustCrypto 0.10 generation, der 0.7, sha1 0.10), krafka (rand 0.9, socket2 0.5, thiserror 1), fail (rand 0.8), reqwest (tower-http 0.6), x509-parser (nom 7), memory-serve and lapin (sha2 0.10).

## 12. UNVERIFIED

| Item | What was tried |
|---|---|
| Independent audits of argon2, aead-stream, totp-rs, passkey-auth, mail-auth, smtp-proto | READMEs searched for argon2, aead-stream, totp-rs and passkey-auth: no audit statement. The other two were not checked. The "audited libraries only" rule is therefore confirmed only for chacha20poly1305 |
| Audit status of rustls and AWS-LC | The rustls README has no audit statement. AWS-LC documents [formal verification of parts](https://github.com/aws/aws-lc#formal-verification); no third-party audit was looked up |
| Which chacha20poly1305 version NCC Group audited | README names the audit, not the version |
| Connector behavior against real brokers (Kafka, RabbitMQ, NATS, Redis, SQS, MQTT) | Compiled and read in source only |
| Running on arm64 | Cross-built and linked; not executed |
| Release build time, memory with thin LTO, image size | Not measured |
| PostgreSQL and MySQL migrations through `with_migrations` | Tested on SQLite only |

## 13. `[workspace.dependencies]`

Add the existing `mailculvert-domain` path entry. `sqlx` gets `postgres` and `mysql` in `mailculvert-store`; `fail` gets `failpoints` in fault tests only; `memory-serve` also goes in `[build-dependencies]` of `mailculvert-http`.

```toml
[workspace.dependencies]
# runtime and HTTP
tokio = { version = "1.55.0", features = ["rt-multi-thread", "macros", "net", "io-util", "time", "sync", "signal", "fs"] }
tokio-util = { version = "0.7.20", features = ["rt", "io"] }
futures-util = { version = "0.3.34", default-features = false, features = ["std", "sink"] }
bytes = "1.12.2"
axum = { version = "0.8.9", default-features = false, features = ["http1", "http2", "json", "query", "form", "matched-path", "original-uri", "tokio", "tracing"] }
axum-extra = { version = "0.12.7", default-features = false, features = ["cookie"] }
tower = { version = "0.5.3", default-features = false, features = ["util", "limit", "load-shed", "timeout"] }
tower-http = { version = "0.7.1", default-features = false, features = ["catch-panic", "limit", "request-id", "sensitive-headers", "set-header", "timeout", "trace"] }
hyper-util = { version = "0.1.22", default-features = false, features = ["http1", "http2", "server-auto", "server-graceful", "service", "tokio"] }
reqwest = { version = "0.13.5", default-features = false, features = ["rustls", "http2", "json", "form", "stream"] }
hickory-resolver = { version = "0.26.4", default-features = false, features = ["system-config", "tokio"] }
url = "2.5.9"
ipnet = "2.12.3"

# TLS: rustls with the aws-lc-rs provider only
rustls = { version = "0.23.49", default-features = false, features = ["aws_lc_rs", "logging", "std", "tls12"] }
tokio-rustls = { version = "0.26.6", default-features = false, features = ["aws_lc_rs", "logging", "tls12"] }
rustls-platform-verifier = "0.7.1"
rcgen = { version = "0.14.12", default-features = false, features = ["aws_lc_rs", "pem"] }
instant-acme = { version = "0.8.6", default-features = false, features = ["aws-lc-rs", "hyper-rustls", "rcgen"] }

# storage
sqlx = { version = "0.9.1", default-features = false, features = ["migrate", "runtime-tokio", "sqlite-bundled", "tls-rustls-aws-lc-rs-native-roots"] }

# mail
smtp-proto = "0.2.5"
mail-parser = { version = "1.0.6", features = ["full_encoding"] }
mail-builder = { version = "2.0.2", default-features = false }
mail-auth = { version = "0.17.3", default-features = false, features = ["aws-lc-rs"] }

# cryptography and identity
aws-lc-rs = "1.20.0"
argon2 = { version = "0.6.0", features = ["zeroize"] }
chacha20poly1305 = { version = "0.11.0", features = ["zeroize"] }
aead-stream = { version = "0.6.0", features = ["alloc"] }
zeroize = { version = "1.9.2", features = ["derive"] }
totp-rs = { version = "6.0.0", default-features = false, features = ["otpauth", "zeroize"] }
passkey-auth = "0.3.2"
jsonwebtoken = { version = "12.0.0", default-features = false, features = ["aws_lc_rs"] }

# connectors
lapin = { version = "4.13.1", default-features = false, features = ["rustls--aws_lc_rs", "rustls-platform-verifier", "tokio"] }
krafka = { version = "=0.41.0", default-features = false, features = ["native-tls-roots", "rustls-aws-lc-rs"] }
async-nats = { version = "0.53.0", default-features = false, features = ["aws-lc-rs", "jetstream", "server_2_10", "server_2_11", "server_2_12"] }
redis = { version = "1.8.5", default-features = false, features = ["connection-manager", "streams", "tokio-rustls-comp"] }
aws-config = { version = "1.15.0", default-features = false, features = ["rt-tokio"] }
aws-sdk-sqs = { version = "1.127.0", default-features = false, features = ["rt-tokio"] }
aws-smithy-http-client = { version = "1.6.2", default-features = false, features = ["rustls-aws-lc"] }
rumqttc-v5-next = { version = "=0.35.0", default-features = false, features = ["use-rustls-aws-lc"] }
rumqttc-v4-next = { version = "=0.35.0", default-features = false, features = ["use-rustls-aws-lc"] }

# application
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
thiserror = "2.0.24"
utoipa = "6.0.0"
utoipa-axum = "0.3.0"
memory-serve = "2.4.0"
clap = { version = "4.6.10", features = ["derive", "env"] }
config = { version = "0.15.27", default-features = false, features = ["toml"] }
tracing = "0.1.45"
tracing-subscriber = { version = "0.3.24", default-features = false, features = ["env-filter", "fmt", "json", "std"] }
tracing-appender = "0.2.6"
jiff = { version = "1.1.1", default-features = false, features = ["std", "tz-fat", "tzdb-bundle-always"] }
uuid = { version = "1.30.0", features = ["v7"] }
rust_decimal = { version = "1.43.0", default-features = false, features = ["std", "serde-str"] }
hdrhistogram = { version = "7.6.0", default-features = false, features = ["serialization"] }
sysinfo = { version = "0.40.5", default-features = false, features = ["disk", "system"] }
mimalloc = "3.7.3"

# tests only
proptest = { version = "1.12.0", default-features = false, features = ["std"] }
insta = { version = "1.49.0", features = ["json", "redactions"] }
testcontainers = { version = "0.29.2", default-features = false }
testcontainers-modules = { version = "0.16.0", default-features = false, features = ["elasticmq", "kafka", "mosquitto", "mysql", "nats", "postgres", "rabbitmq", "redis"] }
fail = "0.5.1"
stats_alloc = "0.1.10"
```
