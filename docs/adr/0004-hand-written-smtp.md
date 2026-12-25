# 0004: SMTP sessions are written here

**Status:** accepted

**Decision.** The SMTP server session and the client are our own code. Command and reply parsing comes from `smtp-proto`; TLS comes from rustls.

**Why.** The client must run a durable write between the end of the body and the final dot, and report each recipient separately. Neither `lettre` nor `mail-send` allows that. The server must reject bare CR and LF and discard bytes sent before the TLS handshake.

**Cost.** We own protocol correctness, so both sides need fuzzing and tests against the rules in `docs/research/protocols.md`.
