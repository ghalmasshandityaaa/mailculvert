# 0005: Allow MPL-2.0 for webauthn-rs, cssparser and dtoa-short

**Status:** accepted

**Decision.** Dependencies use permissive licenses, with two exceptions under MPL-2.0: `webauthn-rs` and its own crates, and `cssparser` with `dtoa-short`.

**Why.** The permissive alternative was seven months old, had two GitHub stars and no stated audit. `webauthn-rs` states a SUSE security audit. MPL-2.0 applies per file and allows use in an Apache-2.0 binary.

`ammonia` (MIT or Apache-2.0) cleans the HTML of messages for the preview. It parses HTML5 as browsers do, which a parser of our own would not. It always needs `cssparser`, and that needs `dtoa-short`.

**Cost.** Changes to source files of these crates would have to be published. We use all of them unmodified. The third-party notices of a release (`THIRD-PARTY-NOTICES.md`) must hold their license notices and say where their source is. `cargo deny` lists the exceptions by crate name, so no other MPL crate can enter unnoticed.
