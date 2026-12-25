# SmartRelay parity

Checked: 2026-12-25

| Item | Value |
|---|---|
| Source | https://github.com/tsfoni/SmartRelay |
| Commit | `0a9531036895d7148ceba2cf3cb08da94fb3a16c` |
| Commit date | 2026-09-13T19:12:36+03:00 |
| License | MIT (`LICENSE`, `pyproject.toml:10`) |
| Files | `file:line` below is relative to the repo root at that commit; open as `https://github.com/tsfoni/SmartRelay/blob/0a9531036895d7148ceba2cf3cb08da94fb3a16c/<file>#L<line>` |
| Method | Source read of all files; upstream test suite run; behavior probes on a copy of the clone |
| Environment | Throwaway uv virtualenv under `/tmp`, Python 3.12.14, aiosmtpd 1.4.6, aiosmtplib 5.1.5, cryptography 51.0.1, pyyaml 6.0.5, pytest 9.2.0, pytest-asyncio 1.5.0. `requirements.txt` sets only lower bounds, so another install can resolve other versions |
| Probes | Real SmartRelay server in process (`main.py` as a subprocess for the signal and text-log probes) against a scripted local implicit-TLS upstream whose certificate was trusted via `SSL_CERT_FILE`. No real provider, no real email |

Test run (`pytest -v -p no:cacheprovider`), preceded by one `PytestDeprecationWarning` about unset `asyncio_default_fixture_loop_scope`:

```
collecting ... collected 11 items

tests/test_relay.py::test_config_parsing PASSED                          [  9%]
tests/test_relay.py::test_config_invalid_provider_reference PASSED       [ 18%]
tests/test_relay.py::test_tls_auto_generation PASSED                     [ 27%]
tests/test_relay.py::test_quota_tracker_persistence PASSED               [ 36%]
tests/test_relay.py::test_upstream_dispatcher_success PASSED             [ 45%]
tests/test_relay.py::test_upstream_dispatcher_failover PASSED            [ 54%]
tests/test_relay.py::test_shared_global_quota_across_multiple_users PASSED [ 63%]
tests/test_relay.py::test_upstream_dispatcher_all_exhausted PASSED       [ 72%]
tests/test_relay.py::test_end_to_end_smtp_flow PASSED                    [ 81%]
tests/test_relay.py::test_inbound_mail_before_auth_rejected PASSED       [ 90%]
tests/test_relay.py::test_inbound_quota_exhausted_returns_452 PASSED     [100%]

============================== 11 passed in 1.06s ==============================
```

No test runs the real upstream client (`_send_via_provider`, `upstream.py:38-71`); every dispatch test replaces it (`tests/test_relay.py:177, 225, 279, 396-400`) or never reaches it (quota exhausted).

## Library facts that SmartRelay behavior depends on

| Ref | Fact | Source |
|---|---|---|
| L1 | aiosmtpd defaults: max message `2**25` = 33554432 bytes; max DATA line 1001 octets; idle timeout 300 s; no per-command call limit | https://github.com/aio-libs/aiosmtpd/blob/v1.4.6/aiosmtpd/smtp.py#L86 , `#L299`, `#L325`, `#L446-L448` |
| L2 | aiosmtpd cancels the running command handler on `connection_lost` and `eof_received` | https://github.com/aio-libs/aiosmtpd/blob/v1.4.6/aiosmtpd/smtp.py#L528-L550 |
| L3 | aiosmtpd resets the idle timer before a command handler runs, not while it runs or while DATA lines arrive | https://github.com/aio-libs/aiosmtpd/blob/v1.4.6/aiosmtpd/smtp.py#L755-L756 , `#L1408-L1541` |
| L4 | aiosmtplib rewrites `\r\n`, bare `\n` and bare `\r` to `\r\n` and appends a final CRLF | https://github.com/cole/aiosmtplib/blob/v5.1.5/src/aiosmtplib/protocol.py#L33-L46 |
| L5 | aiosmtplib `sendmail` adds `size=N` to MAIL FROM when the server offers SIZE; sends no `BODY=` or `SMTPUTF8` unless passed; returns normally if at least one recipient is accepted | https://github.com/cole/aiosmtplib/blob/v5.1.5/src/aiosmtplib/smtp.py#L1462-L1525 |
| L6 | aiosmtplib `validate_certs` defaults to `True`; EHLO name defaults to `socket.getfqdn()`; login tries `cram-md5`, `plain`, `login` | https://github.com/cole/aiosmtplib/blob/v5.1.5/src/aiosmtplib/smtp.py#L98-L117 , `#L365-L368` |
| L7 | aiosmtplib swallows `SMTPServerDisconnected`, `SMTPResponseException`, `SMTPTimeoutError` from the closing QUIT | https://github.com/cole/aiosmtplib/blob/v5.1.5/src/aiosmtplib/smtp.py#L208-L223 |
| L8 | SQLite: in WAL mode with `synchronous=NORMAL`, a committed transaction "might roll back following a power loss or system crash"; durable across application crashes | https://www.sqlite.org/pragma.html#pragma_synchronous |
| L9 | Docker: "The default user within a container is root (uid = 0)" | https://docs.docker.com/engine/containers/run/#user |

## Feature matrix

Req numbers: 6 metrics, 8 load balancing, 9 failover, 11 multiple accounts, 12 quota windows, 13 unified gateway, 14 pools, 16 logging, 18 privacy, 19 protocol errors, 21 security, 24 credentials, 26 durable queue, 27 delivery modes, 28 retry classification, 30 deduplication, 31 circuit breakers, 33 atomic quotas, 37 SMTP and MIME correctness, 44 resilience, 45 deployment.

`R:` = README.md line, `C:` = CLAUDE.md line. Test names drop the `test_` prefix. `—` = no difference recommended.

| ID | behavior | evidence | documented | covered by its tests | docs/code/test agreement | Mailculvert requirement | Mailculvert implementation | Mailculvert test | intentional difference |
|---|---|---|---|---|---|---|---|---|---|
| SR-01 | One submission listener, default `0.0.0.0:587`, STARTTLS only (no implicit TLS 465, no REST) | `server.py:125-137`; `config.py:18-19` | R:35; C:17,30 | end_to_end_smtp_flow | agree | 13 | pending | pending | Add implicit TLS submission: avoids STARTTLS stripping on the client path |
| SR-02 | Before STARTTLS only NOOP, EHLO, STARTTLS, QUIT work; all else `530 Must issue a STARTTLS command first` | `server.py:130` | R:57; C:34 | end_to_end_smtp_flow (AUTH only) | agree | 21 | pending | pending | — |
| SR-03 | AUTH advertised only after TLS, mechanisms `LOGIN PLAIN` | `server.py:131-132` | R:57; C:18 | end_to_end_smtp_flow | agree | 21 | pending | pending | — |
| SR-04 | Local users with plaintext passwords in YAML, compared with `==`; failure `535 5.7.8 Authentication credentials invalid`; no attempt limit (200 failures on one connection, then success) | `server.py:38-60`; L1 | R:39; C:44 | end_to_end_smtp_flow (one bad, one good) | agree; limits undocumented, untested | 21, 24 | pending | pending | Store password hashes, constant-time verify, rate-limit and disconnect: config leak or brute force otherwise yields a sending account |
| SR-05 | MAIL without AUTH: `530 5.7.0 Authentication required`; handler re-checks at DATA | `server.py:78-80,131` | C:18 | inbound_mail_before_auth_rejected | agree | 21 | pending | pending | — |
| SR-06 | User with omitted or `""` password authenticates with empty password; YAML `null` becomes password `None` | `config.py:122`; `server.py:48-51` | none | none | undocumented | 21, 24 | pending | pending | Reject empty or null passwords at config load: otherwise an open account |
| SR-07 | No sender authorization: any authenticated user may use any MAIL FROM and From | `server.py:82-93` | none | none | undocumented | 21 | pending | pending | Optional per-user allowed sender domains: limits spoofing from one stolen credential |
| SR-08 | Each inbound user has own upstream username/password per provider; upstream AUTH skipped unless both are non-empty | `upstream.py:59-60`; `config.py:138-144` | R:60; C:45 | upstream_dispatcher_success (mock) | agree; skip undocumented | 11, 24 | pending | pending | Make unauthenticated upstream explicit and error on half-set credentials; encrypt stored secrets: a typo silently sends without AUTH |
| SR-09 | Routing is strict pool order: first provider with quota that does not fail. No weights, round-robin or balancing | `upstream.py:92-155` | R:25,62; C:50; "load balancer" R:7 | upstream_dispatcher_failover | partial: docs say load balancer, code is priority failover | 8, 9, 14 | pending | pending | Keep priority as one strategy, add weighted and least-used: parity plus real balancing |
| SR-10 | Pool isolation: a user routes only through providers listed in own `pool`; unknown provider or empty pool rejected at load | `config.py:129-147`; `upstream.py:84-99` | R:39; C:45 | config_invalid_provider_reference | agree (empty-pool rejection untested) | 14, 21 | pending | pending | — |
| SR-11 | Quota is per provider name, shared by all users regardless of the upstream credential used | `quota.py:32-37`; `upstream.py:102-104` | R:94; C:45 | shared_global_quota_across_multiple_users | agree | 11, 12, 33 | pending | pending | Allow per-account quotas in addition to per-provider: each user brings a different upstream account with its own limit; renaming a provider here resets its count |
| SR-12 | Quota unit is 1 per upstream transaction, whatever the recipient count (3 RCPT charged 1) | `upstream.py:130`; `quota.py:79-85` | "sent messages" R:24 | none | agree, untested | 12, 33 | pending | pending | Make unit configurable (message or recipient): a provider limit counted per recipient would be exceeded |
| SR-13 | Window = calendar date `YYYY-MM-DD` in one global `server.timezone`; unknown zone silently falls back to UTC; old rows never deleted | `quota.py:42-48,72-85` | R:24; C:49 | none (no reset test) | agree for valid zones; fallback undocumented | 12 | pending | pending | Fail startup on unknown zone; per-provider window kind and reset zone: silent UTC moves the reset |
| SR-14 | Counts persist in SQLite, `journal_mode=WAL`, `synchronous=NORMAL`, busy timeout 10 s | `quota.py:21-40` | R:61; C:48 | quota_tracker_persistence (new object, no crash) | agree; durability limit undocumented (L8) | 26, 33, 44 | pending | pending | `synchronous=FULL` for quota and queue commits: NORMAL can lose committed rows on power loss |
| SR-15 | Quota is check, send (await), increment; no reservation | `upstream.py:101-130`; `quota.py:65-94` | "Daily Quota Enforcement" R:24; C:20 | none | **conflict**: limit not enforced under concurrency (D-02) | 33 | pending | pending | Atomically reserve before send, commit or release after: enforces the limit |
| SR-16 | Charged only after upstream 250; crash between 250 and commit leaves the send uncounted and the client without a reply | `upstream.py:119-130` | C:53 (charge on 250) | none | agree; crash window undocumented | 26, 33, 44 | pending | pending | Persist the reservation and attempt state before DATA; recover as ambiguous: prevents undercount and blind resend |
| SR-17 | Quota read error: `451 4.3.0 Temporary delivery failure, please retry later`. Quota write error after upstream 250: treated as provider failure, resent to next provider | `upstream.py:102,130,144-155`; `server.py:97-99` | none | none | undocumented; contradicts C:53 (D-05) | 28, 30, 44 | pending | pending | Never fail over after upstream accepted: bookkeeping errors must not resend |
| SR-18 | Adds no header: no `Received`, `X-Forwarded-For`, tracking header; no Bcc stripping | `server.py:84-93`; `upstream.py:62-66` | R:26,56; C:40 | end_to_end_smtp_flow (mocked upstream: inbound side only) | agree | 37, 18 | pending | pending | — |
| SR-19 | No trace header and therefore no loop detection. RFC 5321 §4.4: a server receiving a message for further processing "MUST insert trace" (https://www.rfc-editor.org/rfc/rfc5321#section-4.4) | `server.py:85-93` | stated as a feature R:56; C:40 | end_to_end_smtp_flow asserts absence | agree with docs; conflicts with RFC 5321 | 37, 18 | pending | pending | Prepend one `Received` without client IP or user, with a configurable off switch: RFC compliance and loop detection while keeping privacy |
| SR-20 | Content: un-dot-stuffed bytes passed on; 8-bit and NUL preserved; bare LF and bare CR rewritten to CRLF (L4) | `server.py:84-85`; `upstream.py:62-66` | "byte-for-byte" R:26,56; C:41 | upstream_dispatcher_success and end_to_end (both stop before the real client) | **conflict** | 37 | pending | pending | Store and resend exact bytes; reject bare CR/LF at ingress with a 5xx instead of rewriting: rewriting changes signed bodies and hides smuggling input |
| SR-21 | Envelope is re-serialised, not relayed: source route `<@h1,@h2:a@x>` sent as `<a@x>`; quoted local part kept; lowercase `size=N` added; client `BODY=`, `SIZE=` dropped | `server.py:82-83`; `upstream.py:62-66`; L5 | "byte-for-byte" R:56; C:41 | end_to_end (addresses only, mocked) | **conflict** (parameters) | 37 | pending | pending | Keep parsed path plus ESMTP parameters in the envelope model and forward those the upstream supports |
| SR-22 | Null reverse-path `MAIL FROM:<>` accepted with `250 OK`, then always fails: `452` at end of DATA, nothing sent upstream | `server.py:82`; `upstream.py:62-66` | none | none | **conflict** with transparency (D-01) | 37, 19 | pending | pending | Model null sender as its own value and forward `<>`: DSNs and auto-replies need it |
| SR-23 | `SMTPUTF8` advertised; non-ASCII address accepted then fails with `452`; nothing sent upstream | `server.py:135`; `upstream.py:62-66` | none | none | undocumented, broken (D-11) | 37, 19 | pending | pending | Advertise only if a route can carry it, else send `SMTPUTF8` upstream or reject permanently |
| SR-24 | `8BITMIME` advertised; 8-bit content forwarded without `BODY=8BITMIME` and without checking the upstream offers it. RFC 6152 §3 forbids 8-bit to a server lacking it (https://www.rfc-editor.org/rfc/rfc6152#section-3) | `upstream.py:62-66`; L5 | none | none | undocumented | 37 | pending | pending | Send `BODY=8BITMIME`; treat a non-supporting upstream as ineligible |
| SR-25 | DSN parameters (`RET`, `ENVID`, `NOTIFY`) rejected: `555 MAIL FROM parameters not recognized or not implemented` / `555 RCPT TO parameters not recognized or not implemented` | `server.py:125-137` (DSN not implemented) | none | none | undocumented | 37 | pending | pending | — |
| SR-26 | Inbound banner and EHLO, and upstream EHLO, use the host's FQDN, not `server.hostname`; banner discloses `SmartRelay/<hostname> (Early Dev v0.1.0-alpha)` | `server.py:136`; `upstream.py:50-56`; L6 | `hostname` set R:83 | none | partial | 18, 37 | pending | pending | Use configured hostname for EHLO both sides; no version in banner: container or internal names leak to providers |
| SR-27 | Inbound TLS: minimum TLS 1.2, no client certificates, cert loaded once at start | `tls_util.py:105-110`; `main.py:36` | none for version | tls_auto_generation (context type only) | undocumented | 21 | pending | pending | Reload certificates without restart |
| SR-28 | Failed inbound handshake: one warning log; handler returns `454 4.7.0 TLS not available due to temporary reason` but the probe client received no bytes | `server.py:101-108`; `logger.py:81-93` | none | none | undocumented | 19, 16 | pending | pending | — |
| SR-29 | If cert or key file is missing and `auto_generate`: new RSA-2048, exponent 65537, SHA-256, subject `C=US, O=SmartRelay, CN=<hostname>`, SAN `DNS:<hostname>, DNS:localhost, IP:127.0.0.1, IP:::1`, `CA:TRUE`, valid now-1d to now+365d, key mode 0600, both files overwritten. No renewal | `tls_util.py:18-103` | R:59; C:36 | tls_auto_generation (files exist) | agree on generation; overwrite and expiry undocumented (D-13) | 21, 45 | pending | pending | Never overwrite an existing file; warn or renew near expiry; IP SAN for IP hostnames |
| SR-30 | Upstream `tls_mode`: `ssl`/`tls` = implicit TLS; `starttls` = mandatory STARTTLS; `auto` = implicit if port 465 else STARTTLS; any other value = STARTTLS. No plaintext mode | `upstream.py:24-36` | R:58,99; C:35 | none | agree; `tls` alias and unknown-value fallback undocumented | 21, 27 | pending | pending | Reject unknown mode at load |
| SR-31 | Upstream certificate and hostname verified against the system trust store; no custom CA, pin or disable option. Missing STARTTLS offer is an error, no downgrade | `upstream.py:50-56`; L6 | none | none | undocumented | 21 | pending | pending | Per-provider CA bundle option: private smarthosts need it |
| SR-32 | Connect, TLS or timeout error: log `FAILOVER`, try next provider, no charge | `upstream.py:144-155` | R:25; C:51 | upstream_dispatcher_failover (mocked exception) | agree for pre-DATA errors | 9, 44 | pending | pending | — |
| SR-33 | Upstream AUTH failure: same failover; provider not marked bad | `upstream.py:59-60,144-155` | C:51 | none | agree | 9, 28, 31 | pending | pending | Mark credential broken and alert instead of retrying per message: repeated bad AUTH can lock the account |
| SR-34 | Throttle replies (421, 450, 452) are not parsed; same failover; no cooldown, next message hits the same provider again | `upstream.py:144-155` | R:25; C:51 | none | agree on failover | 9, 28, 31 | pending | pending | Classify reply codes; circuit breaker with cooldown per provider and credential |
| SR-35 | Permanent upstream rejections (550 MAIL, 550 all RCPT, 554 DATA) also fail over, then client gets temporary `452 4.4.5 Daily quota exhausted` | `upstream.py:144-167`; `server.py:95-96` | "exhausted or fail" C:52 | none | agree with C:52; reply text false (D-09) | 19, 28 | pending | pending | Return a 5xx for recipient and message rejections; 4xx only for transient or provider-scoped errors |
| SR-36 | Any rejected recipient = failure, although upstream already accepted the message for the others | `upstream.py:62-69` | none | none | **conflict** with C:51,53 (D-03) | 28, 30, 37 | pending | pending | Track status per recipient; retry only unaccepted ones |
| SR-37 | Disconnect or timeout after upstream has the DATA body: treated as failure, resent via next provider | `upstream.py:62-66,144-155` | "drops connection" R:25 | none | agree with docs; duplicates (D-04) | 30, 28, 9 | pending | pending | Mark attempt ambiguous; no automatic cross-provider resend unless the operator opts in |
| SR-38 | Client disconnect during dispatch cancels it: upstream may have accepted, nothing charged or logged (L2) | `server.py:87-93`; `upstream.py:119-130,144` | none | none | undocumented (D-06) | 26, 30, 44 | pending | pending | Persist before `250`, then deliver independently of the client connection |
| SR-39 | No usable provider (quota or errors): `452 4.4.5 Daily quota exhausted`, sent after DATA; MAIL and RCPT were already accepted; no retry time | `server.py:95-96`; `upstream.py:158-167` | R:49,62; C:52 | upstream_dispatcher_all_exhausted; inbound_quota_exhausted_returns_452 | agree | 19, 12 | pending | pending | Queue instead of bouncing to the client; if rejecting, distinguish quota from outage. RFC 3463 X.4.5 means "Mail system congestion" (https://www.rfc-editor.org/rfc/rfc3463#section-3.5) |
| SR-40 | Success reply `250 2.0.0 OK: Message queued via <provider>`; upstream reply text is only logged | `upstream.py:130-142` | "250 OK" R:44 | end_to_end_smtp_flow (code only) | agree; nothing is queued | 19, 18 | pending | pending | Reply with own queue ID, no provider name |
| SR-41 | Synchronous relay: no queue, no stored message, no retry, no deduplication | `server.py:72-94`; `upstream.py:92-167` | "Client retries later" R:49 | none | agree | 26, 27, 30 | pending | pending | Durable encrypted queue; synchronous mode as an option |
| SR-42 | Non-quota exception in DATA: `451 4.3.0 ...`; other session exceptions: `500 Error: (<Type>) <message>` sent to client | `server.py:97-113` | none | none | undocumented | 19, 18 | pending | pending | Generic 4xx to client, details only in logs |
| SR-43 | Delivery log JSON on stdout: `level`, `authenticated_user`, `chosen_upstream`, `quota_used`, `quota_limit`, `delivery_status` (`SUCCESS`, `FAILOVER`, `QUOTA_EXHAUSTED`, `ALL_EXHAUSTED`), `detail`, `timestamp` (UTC ISO 8601). Other events: `level`, `message`, `timestamp` | `logger.py:23-77` | R:63; C:56 | none | agree, untested; `mail.log` library warnings are not JSON [inferred] | 16, 6 | pending | pending | Add message ID, attempt ID, duration, reply code |
| SR-44 | `LOG_FORMAT` other than `json` prints text that keeps only `detail`/`message`: user, upstream, quota and status are dropped | `logger.py:21,29-37,67-74` | none | none | undocumented, broken (D-15) | 16 | pending | pending | One field set for all formats |
| SR-45 | Logged data: attempted username and client IP on failed auth; recipient addresses and raw upstream reply text in `detail`; no passwords or bodies seen | `server.py:53-55`; `upstream.py:69,138,151` | none | none | undocumented | 18, 16 | pending | pending | Redact or hash addresses by default; bound and sanitise upstream text |
| SR-46 | No metrics, health endpoint, admin API or UI | `main.py:72-90` (only the SMTP controller); `Dockerfile:1-31` (no HEALTHCHECK) | none | none | agree | 6, 45 | pending | pending | Metrics and health endpoints |
| SR-47 | Size limits (library defaults, not configurable): EHLO `SIZE 33554432`; `SIZE=` too big `552 Error: message size exceeds fixed maximum message size`; oversized body `552 Error: Too much mail data`; long DATA line `500 Line too long (see RFC5321 4.5.3.1.6)`; whole message held in memory | `server.py:125-137`; L1 | none | none | undocumented | 19, 37, 44 | pending | pending | Configurable limit, spool to disk, respect each provider's SIZE when routing |
| SR-48 | No cap on recipients (2000 accepted) or connections | `server.py:125-137` | none | none | undocumented | 21, 44 | pending | pending | Caps on connections and recipients (at least 100 recipients, RFC 5321 §4.5.3.1.8, https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.8) |
| SR-49 | Timeouts: inbound 300 s idle, still running during dispatch; upstream 30 s per network operation; quota DB 10 s; no overall delivery deadline | `upstream.py:55`; `quota.py:22`; L1, L3 | none | none | undocumented (D-08) | 44, 31 | pending | pending | Per-attempt and total deadlines; never time out a session while its handler runs. RFC 5321 §4.5.3.2.6 gives the client 10 min for the final reply |
| SR-50 | Concurrency: one asyncio loop in one thread; SQLite calls are synchronous on it | `quota.py:50-94`; `upstream.py:102,130`; `main.py:72` | none | none | undocumented | 44, 33 | pending | pending | Database work off the async executor |
| SR-51 | SIGINT/SIGTERM stops the loop at once and cancels in-flight deliveries; exit 0, logs `SmartRelay stopped cleanly.` | `main.py:76-90` | none | none | undocumented; "cleanly" false in flight (D-07) | 44, 45, 26 | pending | pending | Stop accepting, drain with deadline, persist attempt state |
| SR-52 | YAML config via `-c`/`CONFIG_PATH`; load or TLS error exits 1; no reload | `main.py:19-39`; `config.py:70-156` | R:74-77,156 | config_parsing | agree | 45, 24 | pending | pending | Strict schema, reject unknown keys, secret references or encrypted secrets |
| SR-53 | Container runs as root: no `USER` (L9) | `Dockerfile:1-31` | none | none | undocumented | 45, 21 | pending | pending | Non-root UID; bind an unprivileged port inside the container |
| SR-54 | `EXPOSE 587`; compose publishes `587:587` on all host interfaces, `restart: unless-stopped`; volumes `./config` (ro), `./data`, `./certs` | `Dockerfile:28`; `docker-compose.yml:7-13` | C:30-31; R:134 | none | agree | 45 | pending | pending | — |
| SR-55 | Image: `python:3.12-slim`, unpinned dependency lower bounds, test packages installed in runtime image | `Dockerfile:1,18-19`; `requirements.txt:1-6` | C:29,68 | none | agree | 45 | pending | pending | Pinned, locked, reproducible build for amd64 and arm64 |

## Reply strings

| Reply | When | Source |
|---|---|---|
| `250 2.0.0 OK: Message queued via <provider>` | upstream accepted all recipients and the count committed | `upstream.py:142` |
| `452 4.4.5 Daily quota exhausted` | every pool entry skipped or failed | `server.py:96` |
| `451 4.3.0 Temporary delivery failure, please retry later` | other exception in DATA handler | `server.py:99` |
| `530 5.7.0 Authentication required` | MAIL (and DATA) without AUTH | `server.py:80`; aiosmtpd |
| `535 5.7.8 Authentication credentials invalid` | bad credentials or non-UTF-8 | `server.py:45,59` |
| `454 4.7.0 TLS not available due to temporary reason` | TLS setup exception | `server.py:108` |
| `500 Error: (<Type>) <message>` | other session exception | `server.py:113` |
| `220 <fqdn> SmartRelay/<server.hostname> (Early Dev v0.1.0-alpha)` | banner | `server.py:136` |
| `530 Must issue a STARTTLS command first` | command before STARTTLS | aiosmtpd (`server.py:130`) |
| `235 2.7.0 Authentication successful`; `503 Already authenticated` | AUTH | aiosmtpd |
| `250 OK` (MAIL, RCPT); `354 End data with <CR><LF>.<CR><LF>` | transaction | aiosmtpd |

aiosmtpd strings: https://github.com/aio-libs/aiosmtpd/blob/v1.4.6/aiosmtpd/smtp.py

## Config surface

| Key | Default | Source |
|---|---|---|
| `server.listen_host`, `listen_port`, `hostname`, `timezone` | `0.0.0.0`, 587, `relay.local`, `UTC` | `config.py:88-92` |
| `server.tls.cert_file`, `key_file`, `auto_generate` | `/app/certs/cert.pem`, `/app/certs/key.pem`, true | `config.py:81-85` |
| `database.path` | `/app/data/smartrelay.db` | `config.py:97-98` |
| `providers.<name>.host` (required), `port`, `tls_mode`, `daily_limit` | —, 587, `starttls`, 1000 (at least one provider required) | `config.py:103-116` |
| `users[].username` (required), `password`, `pool` (non-empty) | —, `""`, — | `config.py:120-149` |
| `users[].pool[].provider` (required, defined), `username`, `password` | —, `""`, `""` | `config.py:129-144` |
| env `CONFIG_PATH`, `LOG_FORMAT` | `config/config.yaml` (image: `/app/config/config.yaml`), `json` | `main.py:22`; `logger.py:21`; `Dockerfile:6` |

## Defects and risks observed

`Reproduced` = seen in a probe. `Inferred` = from reading only.

| ID | file:line | Triggering input or sequence | Consequence | Basis |
|---|---|---|---|---|
| D-01 | `server.py:82`; `upstream.py:62-66` | `MAIL FROM:<>` | aiosmtpd yields the string `<>`; aiosmtplib raises `ValueError: Address '<>' contains characters not permitted in an SMTP mailbox` for every provider; client gets `452`. No bounce or auto-reply can ever be relayed | Reproduced |
| D-02 | `upstream.py:102-130` | `daily_limit: 1`, 10 concurrent clients, upstream replies after 1 s | All 10 get `250`, upstream receives 10, stored count 10; log shows `quota_used: 10, quota_limit: 1` | Reproduced |
| D-03 | `upstream.py:68-69,144-155` | 2 providers; RCPT `good@`, `bad@` (upstream 550 for `bad@`) | Both providers deliver to `good@`; neither is charged; client gets `452`. Every client retry delivers again | Reproduced (retry: Inferred) |
| D-04 | `upstream.py:144-155` | Upstream A reads DATA then closes without reply; B healthy | A and B both hold the message; client gets `250 ... via p1`; only B charged | Reproduced. Same for a reply slower than 30 s: Inferred |
| D-05 | `upstream.py:130,144-155`; `quota.py:22` | Another connection holds the SQLite write lock (`BEGIN IMMEDIATE`) while a send completes (stands for disk full, read-only volume) | Every provider receives the message, each commit fails with `database is locked`, client gets `452` after 20.1 s with 2 providers, counts stay 0; each retry resends | Reproduced (lock only) |
| D-06 | `upstream.py:119-144`; L2 | Client closes the connection after the final dot while upstream is slow | Upstream receives and accepts; count stays 0; no log line (`CancelledError` is not caught by `except Exception`). Client retry duplicates | Reproduced (retry: Inferred) |
| D-07 | `main.py:76-90` | SIGTERM while a delivery awaits the upstream reply | Client connection dropped, upstream has the message, not charged, exit 0, `SmartRelay stopped cleanly.` | Reproduced |
| D-08 | `server.py:125-137` (300 s default); L3 | Dispatch (several slow providers, 30 s per operation each) plus upload exceeds 300 s from the DATA command | Server closes the client session and cancels dispatch; same outcome as D-06 | Reproduced with the timer forced to 1 s; 300 s case Inferred |
| D-09 | `upstream.py:144-167`; `server.py:95-96` | Upstream `550` (MAIL or all RCPT), `554` (DATA), `535` (AUTH) | Client gets `452 4.4.5 Daily quota exhausted`: permanent failures are retried indefinitely and the cause is misreported | Reproduced |
| D-10 | `upstream.py:92-155` | Upstream answers 421/450/550/535; send again | Each message reconnects to the failing provider; no backoff | Reproduced |
| D-11 | `server.py:135`; `upstream.py:62-66` | `MAIL FROM:<ü@x.test> SMTPUTF8` | Accepted inbound, `UnicodeEncodeError` upstream, `452` | Reproduced |
| D-12 | `upstream.py:62-66` | Body with bare `\n`, bare `\r`, or 8-bit bytes | Bare line endings rewritten (breaks byte fidelity); 8-bit sent without `BODY=8BITMIME` | Reproduced |
| D-13 | `tls_util.py:94-99` | Operator mounts `cert.pem`, key path missing or misnamed | Operator certificate silently overwritten by a self-signed one | Reproduced |
| D-14 | `tls_util.py:46-51,61,105-108` | Expired certificate on disk; or `server.hostname` set to an IP such as `10.0.0.5` | Expired cert loads with no warning. IP goes in a DNS SAN only, so verifying clients reject it (`IP address mismatch`) | Reproduced |
| D-15 | `logger.py:29-37` | `LOG_FORMAT=text` | A successful delivery logs only `[time] [INFO] detail=...`; no user, provider, quota or status | Reproduced |
| D-16 | `config.py:122,149` | `password:` omitted, `""` or `null`; two users with one name | Empty-password AUTH succeeds (`235`); `null` accepts password `None`; later duplicate silently wins | Reproduced |
| D-17 | `config.py:112`; `quota.py:68` | `daily_limit: -1` or `0` | Loads without error; provider is never used | Load Reproduced; effect Inferred |
| D-18 | `server.py:49`; L1 | Repeated AUTH guesses | No limit or delay (200 tried on one connection); `==` comparison is not constant-time | Limit Reproduced; timing Inferred |
| D-19 | `upstream.py:59` | Pool entry with username or password missing | Sends without upstream AUTH | Reproduced |
| D-20 | `quota.py:45-47` | `timezone: "Mars/Olympus"`; or `"../x"` | First silently uses UTC. Second raises `ValueError` on every quota read, so every message gets `451` | Date function Reproduced; `451` Inferred |
| D-21 | `upstream.py:102,130`; `quota.py:52-53,72-73` | Send starts before local midnight and finishes after | Checked against day N, charged to day N+1; day N can end one short and N+1 starts non-zero | Inferred |
| D-22 | `quota.py:22-24`; L8 | Crash between upstream 250 and commit, or power loss | Count lower than provider's, later sends exceed the real limit | Inferred |
| D-23 | `quota.py:50-94` | Database lock or slow disk (D-05 took 20 s) | Synchronous calls block the single event loop: every session stalls | Inferred |
| D-24 | `server.py:113` | Any session exception | Exception class and message disclosed to the client | Inferred |
| D-25 | `Dockerfile:1-31` | `docker compose up` | SMTP parser and secrets in a root process; generated key and database owned by root on the host volumes | Inferred |
| D-26 | `server.py:85-93` | A provider entry that routes back to this gateway | No hop count to stop a mail loop | Inferred |

## Claims not verified

| Claim or gap | Status | What was tried |
|---|---|---|
| "production-grade" (R:7, C:5) | UNVERIFIED | README also says experimental (R:5); D-01 to D-07 argue against it |
| Behavior with aiosmtplib 3.x/4.x or Python 3.9-3.11 (`pyproject.toml:11`, `requirements.txt:2` allow them) | UNVERIFIED | Only the newest resolved versions on Python 3.12.14 were run |
| Docker image builds, runs, and works on amd64 and arm64; file ownership on volumes | UNVERIFIED | Read `Dockerfile` and `docker-compose.yml`; image not built |
| Client interop named in docs (WordPress, Outlook, R:33, C:13) | UNVERIFIED | Only `smtplib` and raw SMTP commands were used |
| Upstream 30 s timeout paths (including port 465 configured with the default `starttls`) | UNVERIFIED | Not run; read `upstream.py:24-56` |
| Power-loss durability and disk-full behavior | UNVERIFIED | SQLite docs (L8) and a write-lock probe only |
| Correct reset across DST changes and midnight | UNVERIFIED | Read `quota.py:42-48`; no clock manipulation |
| Memory use under many concurrent 32 MiB messages | UNVERIFIED | Not measured |
| Whether real providers count quota per recipient, or use these throttle codes | UNVERIFIED | Out of scope for a source read; no provider contacted |
