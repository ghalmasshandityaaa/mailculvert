# 0005: Allow MPL-2.0 for webauthn-rs

**Status:** accepted

**Decision.** Dependencies use permissive licenses, with one exception: `webauthn-rs` and its own crates (MPL-2.0).

**Why.** The permissive alternative was seven months old, had two GitHub stars and no stated audit. `webauthn-rs` states a SUSE security audit. MPL-2.0 applies per file and allows use in an Apache-2.0 binary.

**Cost.** Changes to webauthn-rs source files would have to be published. We do not change them. `cargo deny` lists the exception by crate name, so no other MPL crate can enter unnoticed.
