# Mail protocol rules for Mailculvert

Date checked: 2026-12-25.

## 0. Reading this file

- **MUST / SHOULD / MAY** in capitals: the keyword used by the cited source. A lowercase "must/should/may" or "states" means the source states it without an RFC 2119 keyword. **(design)** means a Mailculvert choice that no standard prescribes.
- Citations link to the section. Statuses come from the [RFC index](https://www.rfc-editor.org/rfc-index.xml).
- RFC errata were not reviewed (see section 9).

## 1. Standards status

| Standard | Number | Title | Status on 2026-12-25 |
|---|---|---|---|
| SMTP | [RFC 5321](https://www.rfc-editor.org/info/rfc5321) | Simple Mail Transfer Protocol | Current (Draft Standard). Updated by [RFC 7504](https://www.rfc-editor.org/info/rfc7504) (521, 556). Not obsoleted. Successor [draft-ietf-emailcore-rfc5321bis-45](https://datatracker.ietf.org/doc/draft-ietf-emailcore-rfc5321bis/) is in the RFC Editor queue, no RFC number yet |
| Extra reply codes | [RFC 7504](https://www.rfc-editor.org/info/rfc7504) | SMTP 521 and 556 Reply Codes | Current (Proposed Standard) |
| Message format | [RFC 5322](https://www.rfc-editor.org/info/rfc5322) | Internet Message Format | Current (Draft Standard). Updated by [RFC 6854](https://www.rfc-editor.org/info/rfc6854) (group syntax in From/Sender). Not obsoleted. Successor [draft-ietf-emailcore-rfc5322bis](https://datatracker.ietf.org/doc/draft-ietf-emailcore-rfc5322bis/) is in the RFC Editor queue |
| Submission | [RFC 6409](https://www.rfc-editor.org/info/rfc6409) (STD 72) | Message Submission for Mail | Current (Internet Standard). Updated by RFC 8314. Not obsoleted |
| Implicit TLS | [RFC 8314](https://www.rfc-editor.org/info/rfc8314) | Cleartext Considered Obsolete: Use of TLS for Email Submission and Access | Current (Proposed Standard). Updated by [RFC 8997](https://www.rfc-editor.org/info/rfc8997) (TLS 1.2 minimum). Not obsoleted |
| TLS versions | [RFC 8996](https://www.rfc-editor.org/info/rfc8996) (BCP 195) | Deprecating TLS 1.0 and TLS 1.1 | Current |
| STARTTLS | [RFC 3207](https://www.rfc-editor.org/info/rfc3207) | SMTP Service Extension for Secure SMTP over TLS | Current (PS). Updated by RFC 7817 |
| AUTH | [RFC 4954](https://www.rfc-editor.org/info/rfc4954) | SMTP Service Extension for Authentication | Current (PS). Updated by RFC 5248 |
| SASL PLAIN | [RFC 4616](https://www.rfc-editor.org/info/rfc4616) | The PLAIN SASL Mechanism | Current (PS). Updated by RFC 8996 |
| SASL LOGIN | no RFC | [draft-murchison-sasl-login-00](https://www.ietf.org/archive/id/draft-murchison-sasl-login-00.txt) (expired 2004); vendor spec [MS-XLOGIN](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-xlogin/e410ec76-ab45-47fb-a49c-b557d99e671f) | Registered **OBSOLETE** in the [IANA SASL registry](https://www.iana.org/assignments/sasl-mechanisms/sasl-mechanisms.xhtml) |
| SIZE | [RFC 1870](https://www.rfc-editor.org/info/rfc1870) (STD 10) | SMTP Service Extension for Message Size Declaration | Current (IS) |
| PIPELINING | [RFC 2920](https://www.rfc-editor.org/info/rfc2920) (STD 60) | SMTP Service Extension for Command Pipelining | Current (IS) |
| 8BITMIME | [RFC 6152](https://www.rfc-editor.org/info/rfc6152) (STD 71) | SMTP Service Extension for 8-bit MIME Transport | Current (IS) |
| SMTPUTF8 | [RFC 6531](https://www.rfc-editor.org/info/rfc6531); framework [6530](https://www.rfc-editor.org/info/rfc6530); headers [6532](https://www.rfc-editor.org/info/rfc6532); DSN [6533](https://www.rfc-editor.org/info/rfc6533) | SMTP Extension for Internationalized Email | Current (PS) |
| CHUNKING / BINARYMIME | [RFC 3030](https://www.rfc-editor.org/info/rfc3030) | SMTP Service Extensions for Transmission of Large and Binary MIME Messages | Current (PS) |
| DSN SMTP extension | [RFC 3461](https://www.rfc-editor.org/info/rfc3461) | SMTP Service Extension for Delivery Status Notifications | Current (DS). Updated by 3798, 3885, 5337, 6533, 8098 |
| DSN format | [RFC 3464](https://www.rfc-editor.org/info/rfc3464) | An Extensible Message Format for Delivery Status Notifications | Current (DS). Updated by 4865, 5337, 6533 |
| Report container | [RFC 6522](https://www.rfc-editor.org/info/rfc6522) (STD 73) | The Multipart/Report Media Type | Current (IS). Obsoletes RFC 3462 |
| Auto responses | [RFC 3834](https://www.rfc-editor.org/info/rfc3834) | Recommendations for Automatic Responses to Electronic Mail | Current (PS). Updated by 5436 |
| Enhanced status codes (EHLO) | [RFC 2034](https://www.rfc-editor.org/info/rfc2034) | SMTP Service Extension for Returning Enhanced Error Codes | Current (PS) |
| Enhanced status codes | [RFC 3463](https://www.rfc-editor.org/info/rfc3463) | Enhanced Mail System Status Codes | Current (DS). Updated by 3886, 4468, 4865, 4954, 5248 |
| Status code registry | [RFC 5248](https://www.rfc-editor.org/info/rfc5248) (BCP 138) + [IANA registry](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml) | A Registry for SMTP Enhanced Mail System Status Codes | Current. Registry last updated 2024-12-06 |
| `with` transmission types | [RFC 3848](https://www.rfc-editor.org/info/rfc3848) + [IANA Mail Parameters](https://www.iana.org/assignments/mail-parameters/mail-parameters.xhtml) | ESMTP and LMTP Transmission Types Registration | Current (DS). UTF8* values added by RFC 6531 |
| MIME | [2045](https://www.rfc-editor.org/info/rfc2045), [2046](https://www.rfc-editor.org/info/rfc2046), [2047](https://www.rfc-editor.org/info/rfc2047), [2049](https://www.rfc-editor.org/info/rfc2049) | MIME Parts One, Two, Three, Five | Current (DS), each with updates (2231, 6532, 6657 and others). Part Four (2048) is obsoleted by 4288/4289; 4288 by 6838 |
| DKIM | [RFC 6376](https://www.rfc-editor.org/info/rfc6376) (STD 76) | DomainKeys Identified Mail Signatures | Current (IS). Updated by [8301](https://www.rfc-editor.org/info/rfc8301) (algorithms, key sizes), [8463](https://www.rfc-editor.org/info/rfc8463) (Ed25519), 8553, 8616 |
| SPF | [RFC 7208](https://www.rfc-editor.org/info/rfc7208) | Sender Policy Framework, Version 1 | Current (PS). Updated by 7372, 8553, 8616 |
| DMARC | [RFC 9989](https://www.rfc-editor.org/info/rfc9989) | DMARC | **Current (PS). Obsoletes RFC 7489 and RFC 9091** |
| DMARC aggregate reports | [RFC 9990](https://www.rfc-editor.org/info/rfc9990) | DMARC Aggregate Reporting | Current (PS). Obsoletes RFC 7489 |
| DMARC failure reports | [RFC 9991](https://www.rfc-editor.org/info/rfc9991) | DMARC Failure Reporting | Current (PS). Obsoletes RFC 7489 |
| (old DMARC) | [RFC 7489](https://www.rfc-editor.org/info/rfc7489) | DMARC | **Obsoleted** by 9989, 9990, 9991. Do not implement |
| List headers | [RFC 2369](https://www.rfc-editor.org/info/rfc2369) | URLs as Meta-Syntax for Core Mail List Commands | Current (PS) |
| One-click unsubscribe | [RFC 8058](https://www.rfc-editor.org/info/rfc8058) | Signaling One-Click Functionality for List Email Headers | Current (PS) |
| TLS server identity | [RFC 9525](https://www.rfc-editor.org/info/rfc9525) | Service Identity in TLS | Current (PS). Obsoletes RFC 6125 |
| Email TLS identity | [RFC 7817](https://www.rfc-editor.org/info/rfc7817) | Updated TLS Server Identity Check Procedure for Email-Related Protocols | Current (PS). Still normatively cites 6125 |
| MTA-STS / DANE | [RFC 8461](https://www.rfc-editor.org/info/rfc8461), [RFC 7672](https://www.rfc-editor.org/info/rfc7672) | SMTP MTA-STS; SMTP security via DANE TLS | Current (PS) |
| Null MX | [RFC 7505](https://www.rfc-editor.org/info/rfc7505) | A "Null MX" No Service Resource Record | Current (PS) |
| Problem details | [RFC 9457](https://www.rfc-editor.org/info/rfc9457) | Problem Details for HTTP APIs | Current (PS). Obsoletes RFC 7807 |
| HTTP semantics | [RFC 9110](https://www.rfc-editor.org/info/rfc9110) (STD 97), [RFC 6585](https://www.rfc-editor.org/info/rfc6585) | HTTP Semantics; Additional HTTP Status Codes | Current |
| Idempotency-Key | [draft-ietf-httpapi-idempotency-key-header-09](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/) (2026-11-21) | The Idempotency-Key HTTP Header Field | **Internet-Draft, not an RFC.** Active WG document |
| RateLimit headers | [draft-ietf-httpapi-ratelimit-headers-12](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/) (2026-11-20) | RateLimit header fields for HTTP | **Internet-Draft, not an RFC.** Active WG document |

**5321bis/5322bis** ([draft text](https://www.ietf.org/archive/id/draft-ietf-emailcore-rfc5321bis-45.txt), Appendix E): mostly editorial. Source-route appendix removed; SHOULD NOT send extra text after the EHLO/HELO argument becomes MUST NOT; bare CR/LF client prohibition gains "unless negotiated otherwise using an SMTP extension". The IANA Mail Parameters registry already cites the bis draft.

## 2. Server rules (submission server)

### 2.1 Ports, TLS, authentication

| Rule | Exact value / code | Source |
|---|---|---|
| Submission port with STARTTLS | 587 | [6409 §3.1](https://www.rfc-editor.org/rfc/rfc6409#section-3.1) |
| Implicit TLS submission: TLS handshake starts on connect | 465, service `submissions`. Clients and servers SHOULD implement both 587 and 465 | [8314 §3.3](https://www.rfc-editor.org/rfc/rfc8314#section-3.3) |
| Close TLS | SHOULD send TLS close alerts before TCP close | [8314 §3.4](https://www.rfc-editor.org/rfc/rfc8314#section-3.4) |
| Minimum TLS | Submission servers MUST support TLS 1.2 or later. TLS 1.0 and 1.1 MUST NOT be used or negotiated | [8314 §4](https://www.rfc-editor.org/rfc/rfc8314#section-4), [8997 §3](https://www.rfc-editor.org/rfc/rfc8997#section-3), [8996 §4](https://www.rfc-editor.org/rfc/rfc8996#section-4), [8996 §5](https://www.rfc-editor.org/rfc/rfc8996#section-5) |
| Do not advertise STARTTLS when it would fail (no certificate) | SHOULD NOT | [8314 §4](https://www.rfc-editor.org/rfc/rfc8314#section-4) |
| Require TLS before anything (allowed for a non-MX server) | MAY require; then SHOULD reply `530 Must issue a STARTTLS command first` (enhanced SHOULD be 5.7.0) to every command except NOOP, EHLO, STARTTLS, QUIT | [3207 §4](https://www.rfc-editor.org/rfc/rfc3207#section-4) |
| STARTTLS replies | `220` ready; `501` parameters given; `454` temporarily unavailable | [3207 §4](https://www.rfc-editor.org/rfc/rfc3207#section-4) |
| After TLS handshake | Reset to post-greeting state. MUST discard EHLO argument and everything else learned in cleartext. MUST NOT advertise STARTTLS again | [3207 §4.2](https://www.rfc-editor.org/rfc/rfc3207#section-4.2) |
| **Bytes buffered after `STARTTLS` CRLF** | Discard the whole plaintext read buffer before the handshake; never parse pre-TLS bytes as TLS-protected commands (CVE-2011-0411). RFC 3207 has no sentence about buffers; the source is [Postfix's write-up](https://www.postfix.org/CVE-2011-0411.html). A client's STARTTLS must also be last in a pipelined group | [3207 §4](https://www.rfc-editor.org/rfc/rfc3207#section-4) |
| AUTH only under TLS | Server MUST implement a configuration that permits no plaintext password mechanism without STARTTLS or equivalent; sites SHOULD NOT run without it. Mailculvert: advertise and accept AUTH only under TLS **(design)** | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| AUTH PLAIN | MUST be implemented over TLS | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Advertising AUTH | EHLO `AUTH PLAIN LOGIN` (mechanism list may differ after STARTTLS). Modern servers SHOULD NOT advertise mechanisms not permitted without encryption | [4954 §3](https://www.rfc-editor.org/rfc/rfc4954#section-3), [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6) |
| Authentication required by default | MSA MUST error MAIL if unauthenticated (unless otherwise authorized): `530 5.7.0` | [6409 §4.3](https://www.rfc-editor.org/rfc/rfc6409#section-4.3), [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6) |
| 530 scope | SHOULD be returned by any command other than AUTH, EHLO, HELO, NOOP, RSET, QUIT when auth is required | [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6) |
| Unsupported mechanism or one needing encryption | `504` (SHOULD 5.5.4) | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Server challenge | `334 ` + base64 and nothing else; empty challenge is `334 ` (with the space) | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Client cancels with `*` | MUST reply `501` | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Bad base64 (any non-alphabet char, or `=` not at end) | MUST reject, `501 5.5.2` | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Initial response for a server-first mechanism | MUST reject, `501` (SHOULD 5.7.0) | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Zero-length initial response | Sent as `=` | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Exchange line too long | `500` (SHOULD 5.5.6). 12288 octets is "considered to be a sufficient line length limit" | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Failed credentials | SHOULD `535` (5.7.8). Success `235 2.7.0`. Temporary backend failure `454 4.7.0` | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4), [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6) |
| Second AUTH after success; AUTH during a mail transaction | MUST `503` | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| SASL security layer negotiated | Reset to initial state (not for PLAIN/LOGIN, which have none) | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| AUTH with PIPELINING | Must be last in the group, except with a one-round-trip initial response such as PLAIN | [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| `MAIL FROM ... AUTH=<mailbox\|<>>` | Servers advertising AUTH **MUST accept this parameter** even from unauthenticated clients. Untrusted client: MUST behave as if `AUTH=<>` | [4954 §5](https://www.rfc-editor.org/rfc/rfc4954#section-5) |
| PLAIN wire form | `[authzid] NUL authcid NUL passwd`, UTF-8. MUST accept up to 255 octets for each. SASLprep RECOMMENDED | [4616 §2](https://www.rfc-editor.org/rfc/rfc4616#section-2) |
| LOGIN wire form | `AUTH LOGIN [b64 username]`, `334 VXNlcm5hbWU6` ("Username:"), `334 UGFzc3dvcmQ6` ("Password:"), `235`. Vendor spec, not IETF | [MS-XLOGIN §2.2.2](http://download.microsoft.com/download/5/d/d/5dd33fdf-91f5-496d-9884-0a0b0ee698bb/%5BMS-XLOGIN%5D.pdf). The IETF draft uses "User Name"/"Password" but notes a deployed client requires the colon forms ([draft §2.2](https://www.ietf.org/archive/id/draft-murchison-sasl-login-00.txt)) |
| LOGIN usage limits | MUST NOT be used without transport protection; MUST NOT be offered where PLAIN is prohibited | [draft §1](https://www.ietf.org/archive/id/draft-murchison-sasl-login-00.txt) |
| Sender authorization | MAY reject MAIL not permitted for the authenticated identity: `550 5.7.1` | [6409 §6.1](https://www.rfc-editor.org/rfc/rfc6409#section-6.1) |
| Recipient permission | MAY reject RCPT: `550 5.7.1` | [6409 §6.2](https://www.rfc-editor.org/rfc/rfc6409#section-6.2) |

### 2.2 Command order and state

| Rule | Exact value / code | Source |
|---|---|---|
| Greeting | `220 <fqdn> ...`, or `554` to refuse; after 554 MUST wait for QUIT and SHOULD answer other commands `503` | [5321 §3.1](https://www.rfc-editor.org/rfc/rfc5321#section-3.1), [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2) |
| Exactly one reply per command; replies in order | MUST | [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2), [2920 §3.2](https://www.rfc-editor.org/rfc/rfc2920#section-3.2) |
| Line terminator | MUST NOT recognize anything other than CRLF | [5321 §2.3.8](https://www.rfc-editor.org/rfc/rfc5321#section-2.3.8) |
| Verbs, keywords | Case-insensitive; local-part MUST be treated as case-sensitive | [5321 §2.4](https://www.rfc-editor.org/rfc/rfc5321#section-2.4) |
| Session start | A session with mail transactions MUST first send EHLO (HELO MUST be supported; no EHLO-style reply to HELO) | [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4), [5321 §4.1.1.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.1), [5321 §3.2](https://www.rfc-editor.org/rfc/rfc5321#section-3.2) |
| NOOP, HELP, EXPN, VRFY, RSET before EHLO | SHOULD NOT answer 503 | [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4) |
| EHLO/HELO domain fails verification against IP | MUST NOT refuse mail on that basis | [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4) |
| EHLO later in session | MUST reset state as RSET. Rejected EHLO (501/500/502/550) MUST leave state unchanged | [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4) |
| MAIL | Clears reverse-path, recipient and data buffers. No spaces around the colon | [5321 §4.1.1.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.2), [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3) |
| RCPT without MAIL | MUST `503` | [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3) |
| DATA without valid MAIL/RCPT | MAY `503` or `554`. With PIPELINING: SHOULD send 354 only if at least one valid RCPT | [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3), [2920 §3.2](https://www.rfc-editor.org/rfc/rfc2920#section-3.2) |
| Transaction command out of order | MUST `503`, state unchanged. Unacceptable MAIL argument: MUST `501`, state unchanged | [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4) |
| End of DATA | Consumes and clears all three buffers, success or failure | [5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4) |
| RSET | Discard everything; MUST `250`; MUST NOT close | [5321 §4.1.1.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.5) |
| QUIT | MUST `221`, then close. MUST NOT close intentionally before QUIT except 421 shutdown or timeout | [5321 §4.1.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.10), [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8) |
| Client disconnect mid-transaction | MUST cancel the pending transaction; MUST NOT undo completed ones | [5321 §4.1.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.10) |
| Unknown command | `500`, keep the connection | [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8), [5321 §4.2.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.4) |
| Recognized but unimplemented | SHOULD `502`; MUST NOT advertise in EHLO anything answered 502/500 | [5321 §4.2.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.4) |
| Unrecognized MAIL/RCPT parameter | `555`. Temporarily cannot honor one: `455` | [5321 §4.1.1.11](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.11) |
| Arguments on DATA/RSET/QUIT | SHOULD `501` | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| Source route `<@a,@b:u@d>` | MUST recognize, SHOULD strip and use `u@d` | [5321 §4.1.1.3](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.3) |
| Minimum command set | MUST support EHLO, HELO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, VRFY | [5321 §4.5.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.1) |
| VRFY disabled | MUST return `252` (never a code that looks like a verification result) | [5321 §7.3](https://www.rfc-editor.org/rfc/rfc5321#section-7.3) |
| Postmaster | Relaying/delivery SMTP servers MUST accept `<Postmaster>` and postmaster@each served domain (case-insensitive). MSA MAY relax auth for it | [5321 §4.5.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.1), [6409 §6.4](https://www.rfc-editor.org/rfc/rfc6409#section-6.4) |
| Attack defense (mostly invalid RCPTs) | Reasonable to close after enough 550 replies | [5321 §7.8](https://www.rfc-editor.org/rfc/rfc5321#section-7.8) |

### 2.3 Required replies per command

A server MUST NOT send codes outside 2xx-5xx without a negotiated extension ([5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2)); SHOULD stick to the table below ([5321 §4.3.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.1)). `421`, `500`, `501` can answer any command ([5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2)). Additions for extensions: AUTH codes above; `530`, `452`, `552`, `555`, `455`.

| Command | Success | Errors | Source |
|---|---|---|---|
| connect | 220 | 554 | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| EHLO/HELO | 250 | 504, 550, 502 | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| MAIL | 250 | 552, 451, 452, 550, 553, 503, 455, 555 | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| RCPT | 250, 251 | 550, 551, 552, 553, 450, 451, 452, 503, 455, 555 (556 for null MX) | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2), [7504 §4](https://www.rfc-editor.org/rfc/rfc7504#section-4) |
| DATA | 354, then 250 | after data: 552, 554, 451, 452, 450, 550; instead of 354: 503, 554 | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| RSET, NOOP | 250 | - | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| VRFY | 250, 251, 252 | 550, 551, 553, 502, 504 | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| HELP | 211, 214 | 502, 504 (SHOULD support bare HELP) | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2), [5321 §4.1.1.8](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.8) |
| QUIT | 221 | - | [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |

### 2.4 Extensions to advertise

| EHLO keyword | Submission status | Obligation once advertised | Source |
|---|---|---|---|
| AUTH | MUST | section 2.1 | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7) |
| PIPELINING | SHOULD | MUST reply in order; MUST NOT flush or lose TCP input; MUST send pending replies when input buffer empties; MUST NOT buffer replies to EHLO, DATA, VRFY, EXPN, TURN, QUIT, NOOP or unknown commands | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7), [2920 §3.2](https://www.rfc-editor.org/rfc/rfc2920#section-3.2) |
| ENHANCEDSTATUSCODES | SHOULD | Every 2xx/4xx/5xx line except greeting and EHLO/HELO replies starts with `c.s.d `; class MUST match reply class; same code on every line of a multiline reply; 3xx carry none | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7), [2034 §4](https://www.rfc-editor.org/rfc/rfc2034#section-4) |
| 8BITMIME | SHOULD | `BODY=7BIT\|8BITMIME`; MUST preserve all bits, and relay without loss (convert to 7-bit MIME or fail if next hop lacks it) | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7), [6152 §3](https://www.rfc-editor.org/rfc/rfc6152#section-3) |
| SIZE | MAY | section 2.6 | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7) |
| STARTTLS | MAY in 6409; SHOULD per 8314 | section 2.1 | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7), [8314 §3.3](https://www.rfc-editor.org/rfc/rfc8314#section-3.3) |
| DSN | SHOULD | Full RFC 3461 conforming-MTA behavior: propagate RET/ENVID/NOTIFY/ORCPT; emit `relayed` DSN for NOTIFY=SUCCESS when the next hop lacks DSN. MUST NOT refuse MAIL/RCPT because of valid DSN parameters. Advertise only if implemented | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7), [3461 §5.1](https://www.rfc-editor.org/rfc/rfc3461#section-5.1), [3461 §5.2.2](https://www.rfc-editor.org/rfc/rfc3461#section-5.2.2) |
| SMTPUTF8 | optional | MUST be fully compliant; MUST also advertise 8BITMIME; EHLO keyword has no parameters; with DSN, MUST implement RFC 6533 | [6531 §3.1](https://www.rfc-editor.org/rfc/rfc6531#section-3.1), [6531 §3.2](https://www.rfc-editor.org/rfc/rfc6531#section-3.2) |
| CHUNKING | MAY | `BDAT <len> [LAST]`; MUST keep DATA; MUST consume the chunk before replying with an error; 250 per chunk; BDAT after LAST, or DATA after BDAT, is `503`; RSET required after a failed BDAT. Skip it unless needed: Postfix advises disabling it as a smuggling workaround ([Postfix](https://www.postfix.org/smtp-smuggling.html)) | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7), [3030 §2](https://www.rfc-editor.org/rfc/rfc3030#section-2) |
| BINARYMIME | MAY | Requires CHUNKING; DATA after `BODY=BINARYMIME` MUST be `503` | [3030 §3](https://www.rfc-editor.org/rfc/rfc3030#section-3) |
| ETRN, ATRN | MUST NOT on submission | - | [6409 §7](https://www.rfc-editor.org/rfc/rfc6409#section-7) |

SMTPUTF8 reply rules: address needing UTF-8 where not permitted: MAIL `550 5.6.7`, RCPT `553 5.6.7`; after final dot `554 5.6.9` ([6531 §3.5](https://www.rfc-editor.org/rfc/rfc6531#section-3.5)). DSN limits: ENVID up to 100 chars, NOTIFY 28, ORCPT 500, RET 8 (MUST accept); duplicate RET/ENVID SHOULD get `501`; `NOTIFY=NEVER` must appear alone ([3461 §5.4](https://www.rfc-editor.org/rfc/rfc3461#section-5.4), [3461 §4.5](https://www.rfc-editor.org/rfc/rfc3461#section-4.5), [3461 §4.1](https://www.rfc-editor.org/rfc/rfc3461#section-4.1)).

### 2.5 Line limits, dot transparency, bare CR/LF, smuggling

| Object | Limit (octets) | Source |
|---|---|---|
| Local-part | 64 | [5321 §4.5.3.1.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.1) |
| Domain | 255 | [5321 §4.5.3.1.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.2) |
| Path incl. `<>` | 256 | [5321 §4.5.3.1.3](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.3) |
| Command line incl. CRLF | 512, plus extension increases below | [5321 §4.5.3.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.4) |
| + AUTH param on MAIL | +500 | [4954 §3](https://www.rfc-editor.org/rfc/rfc4954#section-3) |
| + SIZE | +26 | [1870 §3](https://www.rfc-editor.org/rfc/rfc1870#section-3) |
| + SMTPUTF8 | +10 | [6531 §3.1](https://www.rfc-editor.org/rfc/rfc6531#section-3.1) |
| + BINARYMIME | +16 | [3030 §3](https://www.rfc-editor.org/rfc/rfc3030#section-3) |
| With DSN | MUST accept lines of at least 1036, and any combination of supported parameters | [3461 §5.4](https://www.rfc-editor.org/rfc/rfc3461#section-5.4) |
| Reply line incl. CRLF | 512 | [5321 §4.5.3.1.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.5) |
| DATA text line incl. CRLF | 1000, not counting the stuffed dot | [5321 §4.5.3.1.6](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.6) |
| Message header/body line excl. CRLF | MUST be <= 998, SHOULD be <= 78 | [5322 §2.1.1](https://www.rfc-editor.org/rfc/rfc5322#section-2.1.1) |
| Message size | MUST accept at least 64K | [5321 §4.5.3.1.7](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.7) |
| Recipients per transaction | MUST buffer at least 100; refusing before 100 violates the spec | [5321 §4.5.3.1.8](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.8) |
| Over limit | e.g. `500 Line too long`, `501 Path too long`, `452` recipients, `552` data | [5321 §4.5.3.1.9](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.9) |

These are minimums a server must be able to receive; accept longer where cheap but bounded **(design)** ([5321 §4.5.3.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1)).

**Dot transparency** ([5321 §4.5.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.2)): a line that is exactly `.` ends data; a line starting with `.` with more characters has that first dot removed. The terminator is `<CRLF>.<CRLF>`; its first CRLF belongs to the last message line, so keep it and add no extra CRLF ([5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4)). Any storage transformation MUST be reversible.

**Bare CR / bare LF and SMTP smuggling**

| Rule | Level | Source |
|---|---|---|
| Server MUST NOT accept LF-only line endings; `<LF>.<LF>` MUST NOT end DATA | MUST NOT | [5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4) |
| No sequence other than CRLF is a line terminator | MUST NOT | [5321 §2.3.8](https://www.rfc-editor.org/rfc/rfc5321#section-2.3.8) |
| Clients MUST NOT send bare CR or LF | MUST NOT | [5321 §2.3.8](https://www.rfc-editor.org/rfc/rfc5321#section-2.3.8) |
| Message bodies: CR and LF only as CRLF | MUST | [5322 §2.3](https://www.rfc-editor.org/rfc/rfc5322#section-2.3) |
| Only `<CR><LF>.<CR><LF>` ends DATA; never treat `<LF>.<LF>`, `<LF>.<CR><LF>`, `<CR>.<CR>` as terminators | required by the two rows above; attack forms in [SEC Consult](https://sec-consult.com/blog/detail/smtp-smuggling-spoofing-e-mails-worldwide/) and [Postfix](https://www.postfix.org/smtp-smuggling.html) | - |
| On bare CR or LF in commands or DATA: reject (`554 5.6.0` after DATA; `500 5.5.2` for a command), never pass through unchanged to the next hop | **(design)**. Postfix offers `reject` or `normalize`; its default normalizes bare LF to CRLF | [Postfix](https://www.postfix.org/smtp-smuggling.html) |
| Reject unauthorized pipelining: input already buffered after DATA, AUTH (without initial response), EHLO or QUIT before the reply was sent | **(design)**, consistent with group-ending commands in [2920 §3.1](https://www.rfc-editor.org/rfc/rfc2920#section-3.1); Postfix `smtpd_forbid_unauth_pipelining` | [Postfix](https://www.postfix.org/smtp-smuggling.html) |

### 2.6 Size declaration

| Rule | Value | Source |
|---|---|---|
| EHLO | `SIZE <n>`; `0` = no fixed maximum; number optional | [1870 §3](https://www.rfc-editor.org/rfc/rfc1870#section-3), [1870 §4](https://www.rfc-editor.org/rfc/rfc1870#section-4) |
| MAIL parameter | `SIZE=<1*20DIGIT>`, at most one | [1870 §3](https://www.rfc-editor.org/rfc/rfc1870#section-3), [1870 §6](https://www.rfc-editor.org/rfc/rfc1870#section-6) |
| Size definition | Octets sent after 354 incl. CRLFs, excluding the terminating dot and stuffed dots | [1870 §5](https://www.rfc-editor.org/rfc/rfc1870#section-5) |
| Declared > fixed maximum | `552` at MAIL | [1870 §6.1](https://www.rfc-editor.org/rfc/rfc1870#section-6.1) |
| Insufficient storage for declared size now | `452` at MAIL | [1870 §6.1](https://www.rfc-editor.org/rfc/rfc1870#section-6.1) |
| Per-recipient | MAY answer RCPT `452` (retry) or `552` (do not retry) | [1870 §6.4](https://www.rfc-editor.org/rfc/rfc1870#section-6.4) |
| Declared size as end marker | MUST NOT use SIZE to find the end of DATA | [1870 §6](https://www.rfc-editor.org/rfc/rfc1870#section-6) |
| Actual > declared | May accept or reject (552 after DATA); "should not" return 552 after DATA unless actual exceeds declared | [1870 §6.3](https://www.rfc-editor.org/rfc/rfc1870#section-6.3) |
| Enforcement | Count actual octets while receiving; past the maximum, keep reading to the terminator without storing, then `552 5.3.4` **(design)** | [1870 §6.3](https://www.rfc-editor.org/rfc/rfc1870#section-6.3) |

### 2.7 Recipient limit

Over the implementation limit: MUST answer `452` ([5321 §4.5.3.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.10)), keeping already accepted recipients (MUST NOT silently discard) ([5321 §4.5.3.1.8](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.8)). A configured site policy limit MAY use a 5yz code ([5321 §4.5.3.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.10)). Clients SHOULD treat `552` here as temporary. SHOULD NOT/MUST NOT reject based on recipient counts in header fields ([5321 §4.5.3.1.8](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.8)).

### 2.8 Timeouts

| Rule | Value | Source |
|---|---|---|
| Wait for next command | SHOULD be at least 5 min | [5321 §4.5.3.2.7](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.7) |
| Submission server reply time | SHOULD answer any command, DATA included, in < 2 min | [6409 §5.3](https://www.rfc-editor.org/rfc/rfc6409#section-5.3) |
| Final-dot reply | MUST seek to minimize the delay (duplicates) | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1) |
| Shutdown | SHOULD try to send `421` before exiting | [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8) |

### 2.9 Message handling on submission

| Rule | Level / code | Source |
|---|---|---|
| Envelope domains fully qualified | MUST; reject with `554` | [6409 §4.2](https://www.rfc-editor.org/rfc/rfc6409#section-4.2) |
| Illegal envelope address syntax | SHOULD reject MAIL/RCPT, `501` | [6409 §5.1](https://www.rfc-editor.org/rfc/rfc6409#section-5.1) |
| Cannot determine a return path | SHOULD reject immediately, `550` to MAIL. `MAIL FROM:<>` MUST NOT by itself cause rejection | [6409 §3.2](https://www.rfc-editor.org/rfc/rfc6409#section-3.2) |
| Invalid message data | MAY reject: `554` syntax, `550 5.7.1` user-based, `550 5.7.0` site policy | [6409 §6.3](https://www.rfc-editor.org/rfc/rfc6409#section-6.3) |
| Add/replace `Sender` | MAY; any address placed MUST be valid | [6409 §8.1](https://www.rfc-editor.org/rfc/rfc6409#section-8.1) |
| Add or fix `Date` | MAY | [6409 §8.2](https://www.rfc-editor.org/rfc/rfc6409#section-8.2) |
| Add or replace invalid/missing `Message-ID` | SHOULD | [6409 §8.3](https://www.rfc-editor.org/rfc/rfc6409#section-8.3) |
| Apply transfer encoding | MAY, if not harmful | [6409 §8.4](https://www.rfc-editor.org/rfc/rfc6409#section-8.4) |
| Sign | MAY. Do all modifications first; modification breaks existing signatures | [6409 §8](https://www.rfc-editor.org/rfc/rfc6409#section-8), [6409 §8.5](https://www.rfc-editor.org/rfc/rfc6409#section-8.5) |
| If the MSA alters text beyond trace fields | MUST ensure header address domains are fully qualified | [6409 §4.2](https://www.rfc-editor.org/rfc/rfc6409#section-4.2) |
| Fixes (Message-ID, Date, FQDN) by an intermediate relay | MUST NOT | [5321 §6.4](https://www.rfc-editor.org/rfc/rfc5321#section-6.4) |
| Required header fields | `Date` and `From` exactly once; `Sender` required when From has multiple mailboxes; `Message-ID` SHOULD | [5322 §3.6](https://www.rfc-editor.org/rfc/rfc5322#section-3.6) |
| At most once | Date, From, Sender, Reply-To, To, Cc, Bcc, Message-ID, In-Reply-To, References, Subject | [5322 §3.6](https://www.rfc-editor.org/rfc/rfc5322#section-3.6) |
| Return-Path | Originating systems SHOULD NOT send one; a gateway into SMTP SHOULD delete it | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |

### 2.10 Received header

MUST prepend one; MUST NOT change, delete or reorder existing ones ([5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4)). A gateway from a non-SMTP environment (the REST and broker ingress) MUST prepend a `Received:` and SHOULD indicate environment in `via` ([5321 §3.7.2](https://www.rfc-editor.org/rfc/rfc5321#section-3.7.2)).

```abnf
Time-stamp-line = "Received:" FWS Stamp CRLF
Stamp           = From-domain By-domain Opt-info [CFWS] ";" FWS date-time   ; no obs- forms
From-domain     = "FROM" FWS Extended-Domain
By-domain       = CFWS "BY" FWS Extended-Domain
Extended-Domain = Domain / ( Domain FWS "(" TCP-info ")" ) / ( address-literal FWS "(" TCP-info ")" )
TCP-info        = address-literal / ( Domain FWS address-literal )          ; from the TCP connection
Opt-info        = [Via] [With] [ID] [For] [Additional-Registered-Clauses]
Via             = CFWS "VIA" FWS Link            ; registered: TCP, UUCP
With            = CFWS "WITH" FWS Protocol
ID              = CFWS "ID" FWS ( Atom / msg-id )
For             = CFWS "FOR" FWS ( Path / Mailbox )
```

| Rule | Level | Source |
|---|---|---|
| FROM clause | MUST in SMTP; SHOULD contain EHLO name and IP address literal | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |
| `FOR` | If present, exactly one path, even with many recipients | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |
| Date zone | SHOULD numeric offset (`+0000`), local time SHOULD over UT when feasible | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |
| Unregistered `with`, `via`, clause names | SHOULD NOT use | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |
| `with` values | `SMTP`, `ESMTP`, `ESMTPA` (auth), `ESMTPS` (TLS), `ESMTPSA` (both), `UTF8SMTP`, `UTF8SMTPA`, `UTF8SMTPS`, `UTF8SMTPSA` | [3848 §1](https://www.rfc-editor.org/rfc/rfc3848#section-1), [6531 §4.3](https://www.rfc-editor.org/rfc/rfc6531#section-4.3), [IANA](https://www.iana.org/assignments/mail-parameters/mail-parameters.xhtml) |
| After successful AUTH | SHOULD use ESMTPA / ESMTPSA | [4954 §7](https://www.rfc-editor.org/rfc/rfc4954#section-7) |
| TLS cipher clause | Submission server SHOULD add `tls <IANA suite name>` when received over TLS; MAY add `group <name>` | [8314 §4.3](https://www.rfc-editor.org/rfc/rfc8314#section-4.3) |
| REST/broker ingress | No HTTP value exists in the `with` registry (registration needs an RFC): omit `WITH` **(design)** | [IANA](https://www.iana.org/assignments/mail-parameters/mail-parameters.xhtml) |
| Privacy | Internal topology in trace fields is a disclosure consideration; do not put credentials or other recipients in it | [5321 §7.6](https://www.rfc-editor.org/rfc/rfc5321#section-7.6), [5321 §7.2](https://www.rfc-editor.org/rfc/rfc5321#section-7.2) |

What may be added to a submitted message: `Received`, `Message-ID`, `Date`, `Sender`, transfer encoding, signatures, address qualification/rewriting by configured policy ([6409 §8](https://www.rfc-editor.org/rfc/rfc6409#section-8), [6409 §8.8](https://www.rfc-editor.org/rfc/rfc6409#section-8.8)). SHOULD document server-made changes in trace fields or comments ([5321 §6.4](https://www.rfc-editor.org/rfc/rfc5321#section-6.4)).

### 2.11 Null reverse-path and loops

| Rule | Level | Source |
|---|---|---|
| Accept `MAIL FROM:<>` | MSA MUST NOT reject on that alone | [6409 §3.2](https://www.rfc-editor.org/rfc/rfc6409#section-3.2) |
| Never send a notification about a message with `<>` | MUST NOT | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1), [3461 §5.2](https://www.rfc-editor.org/rfc/rfc3461#section-5.2) |
| Do not reply to, or give a non-null path to, forwarded `<>` mail | SHOULD NOT | [5321 §4.5.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.5) |
| Loop detection | Servers MUST stop trivial loops. Counting `Received:` fields: SHOULD use a large threshold, normally at least 100 | [5321 §6.3](https://www.rfc-editor.org/rfc/rfc5321#section-6.3) |
| Reply for loop | `554 5.4.6` **(design; 5.4.6 = Routing loop detected)** | [registry](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml) |

## 3. Client rules (outbound SMTP)

### 3.1 Reply parsing

| Rule | Level | Source |
|---|---|---|
| Act on the reply code only, not the text (exceptions 251, 551, and if needed 220, 221, 421) | MUST | [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2) |
| Unknown code: classify by first digit | MUST | [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2), [5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2) |
| Code outside 2-5 | SHOULD treat as fatal, end transaction | [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2) |
| Multiline: `ddd-text` until `ddd SP text`; all lines same code | MUST (server side) | [5321 §4.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1) |
| Accept a bare `ddd` with no SP/text | SHOULD/MUST be prepared | [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2), [5321 §4.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1) |
| Multiline replies can answer any command | allowed | [5321 §4.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.2) |
| Reply line length | up to 512 incl. CRLF | [5321 §4.5.3.1.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.5) |
| EHLO keywords | MUST compare case-insensitively | [5321 §4.1.1.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.1) |
| Enhanced code | `class.subject.detail`, class 2/4/5 matching reply class, repeated per line | [2034 §4](https://www.rfc-editor.org/rfc/rfc2034#section-4) |
| EHLO rejected | SHOULD be able to fall back to HELO (not on a TLS/AUTH-required relay **(design)**) | [5321 §3.2](https://www.rfc-editor.org/rfc/rfc5321#section-3.2) |
| Send only MAIL/RCPT parameters the server offered in EHLO | MUST NOT send others | [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3), [5321 §4.1.1.3](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.3) |
| Out-bound lines | CRLF only; dot-stuff any line starting with `.`; if content lacks final CRLF add it (or reject as invalid) | [5321 §2.3.8](https://www.rfc-editor.org/rfc/rfc5321#section-2.3.8), [5321 §4.5.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.2), [5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4) |

### 3.2 Timeouts

Client MUST have per-command and per-data-buffer timeouts, not one timer for the whole transaction; SHOULD be configurable. Minimums SHOULD be ([5321 §4.5.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2)):

| Phase | Minimum | Source |
|---|---|---|
| Initial 220 | 5 min | [5321 §4.5.3.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.1) |
| MAIL | 5 min | [5321 §4.5.3.2.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.2) |
| RCPT | 5 min | [5321 §4.5.3.2.3](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.3) |
| DATA, waiting for 354 | 2 min | [5321 §4.5.3.2.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.4) |
| Each data block TCP send | 3 min | [5321 §4.5.3.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.5) |
| Reply to final dot | 10 min (a short timeout here causes duplicates) | [5321 §4.5.3.2.6](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.6) |

5321 gives no value for TCP connect, TLS handshake, EHLO, STARTTLS, AUTH, QUIT: configure them **(design)**. Submission servers SHOULD answer within 2 min ([6409 §5.3](https://www.rfc-editor.org/rfc/rfc6409#section-5.3)), but that does not lower the MTA minimums.

### 3.3 Results per recipient and the final dot

| Situation | Meaning / action | Source |
|---|---|---|
| MAIL 4yz/5yz | No transaction. 5yz replies to MAIL MUST NOT be cached | [5321 §4.5.4.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.4.1) |
| RCPT 250/251 | Accepted into the transaction only; delivery responsibility has not moved | [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3), [5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4) |
| RCPT 4yz | Requeue that recipient | [5321 §4.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1) |
| RCPT 5yz | Permanent failure for that recipient; SHOULD NOT repeat as-is | [5321 §4.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1) |
| RCPT 452 (or 552) "too many" | Temporary; send the rest in another transaction (SHOULD be prepared for 100-recipient chunks) | [5321 §4.5.3.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.10), [5321 §4.5.3.1.8](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.8) |
| DATA reply not 354 | MUST NOT send message data | [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3) |
| Pipelining | MUST check every reply, matched by count, never by text. If all RCPT failed but DATA got 354, send a lone `.`. MAIL, RCPT, RSET may be grouped; EHLO, DATA, VRFY, EXPN, TURN, QUIT, NOOP, AUTH (usually), STARTTLS only last | [2920 §3.1](https://www.rfc-editor.org/rfc/rfc2920#section-3.1), [3207 §4](https://www.rfc-editor.org/rfc/rfc3207#section-4), [4954 §4](https://www.rfc-editor.org/rfc/rfc4954#section-4) |
| Final dot 2yz | Server took **full responsibility** for all accepted recipients: it delivers, retries, or returns a notification | [5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4), [5321 §4.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5), [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1) |
| Final dot 4yz | Not accepted for anyone; server MUST NOT try to deliver it; client keeps it and MAY requeue | [5321 §4.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5) |
| Final dot 5yz | Not accepted for anyone; server MUST NOT deliver; client SHOULD NOT resend to the same server without intervention | [5321 §4.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5) |
| No per-recipient result at the final dot | SMTP has no partial failure here; a server that accepts and later fails some recipients MUST send a notification | [5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.4), [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |
| **Connection lost or timeout after the final dot, before the reply** | **Unknown** whether the server accepted: it may deliver. SHOULD treat like a `451` and retry, accepting possible duplicates. Record the attempt as `unknown`, distinct from `deferred` **(design)**; keep the same Message-ID on retry | [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8), [5321 §4.5.3.2.6](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.6), [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1) |
| Connection lost earlier (before the dot was fully sent) | Treat like 451; server MUST cancel the pending transaction | [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8), [5321 §4.1.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.10) |
| Server side mirror | If our 250 is lost the submitter will resend: duplicates are possible by design of SMTP | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1) |

### 3.4 STARTTLS, downgrade, server identity

| Rule | Level | Source |
|---|---|---|
| MUST be configurable to require successful TLS with a suitable cipher for selected hosts before transfer; SHOULD offer opportunistic mode | MUST | [3207 §6](https://www.rfc-editor.org/rfc/rfc3207#section-6) |
| Mailculvert provider relays: default to required TLS with certificate verification; missing STARTTLS, `454`, handshake or verification failure = temporary failure, never cleartext fallback **(design; defeats STARTTLS stripping, which 3207 §6 describes)** | design | [3207 §6](https://www.rfc-editor.org/rfc/rfc3207#section-6) |
| After 220, start the handshake before any other command; if it cannot start, SHOULD abort the connection | MUST / SHOULD | [3207 §4](https://www.rfc-editor.org/rfc/rfc3207#section-4) |
| After handshake discard everything learned in cleartext; SHOULD send EHLO first | MUST / SHOULD | [3207 §4.2](https://www.rfc-editor.org/rfc/rfc3207#section-4.2) |
| Discard any plaintext server bytes buffered after the 220 (same injection class on clients) | - | [Postfix](https://www.postfix.org/CVE-2011-0411.html) |
| Never STARTTLS twice | MUST NOT | [3207 §4.2](https://www.rfc-editor.org/rfc/rfc3207#section-4.2) |
| Do not send SASL PLAIN if there is no certificate or verification fails; reference name = the configured host, no CNAME canonicalization or insecure DNS derivation | MUST NOT | [4954 §14](https://www.rfc-editor.org/rfc/rfc4954#section-14) |
| Verify server identity after path validation: match DNS-ID (SAN dNSName); client MUST build reference identifiers independently of the certificate; mismatch SHOULD terminate, any override MUST NOT be on by default | MUST | [9525 §6.1.1](https://www.rfc-editor.org/rfc/rfc9525#section-6.1.1), [9525 §6.6](https://www.rfc-editor.org/rfc/rfc9525#section-6.6), [7817 §3](https://www.rfc-editor.org/rfc/rfc7817#section-3) |
| Wildcard | Only `*` as the complete left-most label; matches exactly one label | [9525 §6.3](https://www.rfc-editor.org/rfc/rfc9525#section-6.3) |
| IP reference identity | Exact match on SAN iPAddress | [9525 §6.4](https://www.rfc-editor.org/rfc/rfc9525#section-6.4) |
| CN fallback | 7817 MAY use CN-ID (via obsoleted 6125); 9525 matches SANs only. Use SANs only **(design)** | [7817 §3](https://www.rfc-editor.org/rfc/rfc7817#section-3), [9525 §6.3](https://www.rfc-editor.org/rfc/rfc9525#section-6.3) |
| Direct-to-MX delivery only (not provider smart hosts): MTA-STS `enforce` = MUST NOT deliver without matching MX + valid cert + STARTTLS, treat as transient | MUST NOT | [8461 §5](https://www.rfc-editor.org/rfc/rfc8461#section-5) |
| Direct-to-MX with usable DNSSEC-secure TLSA | MUST use authenticated TLS; lookup errors MUST defer | [7672 §2.2](https://www.rfc-editor.org/rfc/rfc7672#section-2.2) |

### 3.5 Connection reuse and retry

| Rule | Level | Source |
|---|---|---|
| A session holds zero or more transactions; new MAIL only after the previous one ended (DATA success), RSET or EHLO | MUST NOT send MAIL with a transaction open | [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4) |
| Abort and reuse: RSET (cheaper than EHLO) | may | [5321 §4.1.1.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.5) |
| Data of one message and `RSET`/`MAIL` of the next MAY be pipelined | may | [2920 §3.1](https://www.rfc-editor.org/rfc/rfc2920#section-3.1) |
| `421` can arrive on any command: connection is closing; open a new one later | - | [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8) |
| Probe an idle pooled connection with RSET/NOOP before MAIL; expect the server's 5 min idle timeout **(design)** | design | [5321 §4.5.3.2.7](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2.7) |
| No maximum transactions per connection or idle-reuse time is specified | - | searched [5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.4), [5321 §4.5.4.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.4.1) |
| End with QUIT and SHOULD wait for the reply | MUST / SHOULD | [5321 §4.1.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.10) |
| Same message, same server, many recipients: SHOULD use one transaction | SHOULD | [5321 §4.5.4.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.4.1) |
| Delay retries to a destination after a failure; interval SHOULD be >= 30 min; give up after at least 4-5 days; parameters MUST be configurable | MUST / SHOULD | [5321 §4.5.4.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.4.1) |
| Suggested schedule: two attempts in the first hour, then every 2-3 hours | experience | [5321 §4.5.4.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.4.1) |
| Never send error messages about error messages | MUST NOT | [5321 §4.5.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.4) |

### 3.6 MX resolution (direct delivery only)

MX first (follow CNAME); NXDOMAIN is an error; temporary DNS error MUST queue; no MX = implicit MX to the A/AAAA; with MX present MUST NOT fall back to the domain's address records; sort by preference, MUST randomize equal ones; SHOULD try at least two addresses ([5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321#section-5.1)). Null MX = `0 .`, only record ([7505 §3](https://www.rfc-editor.org/rfc/rfc7505#section-3)): reject recipient `556 5.1.10` ([7505 §4.1](https://www.rfc-editor.org/rfc/rfc7505#section-4.1), [7504 §4](https://www.rfc-editor.org/rfc/rfc7504#section-4)).

## 4. Error mapping

Source column: **P** = SMTP/enhanced code prescribed by the cited text; **D** = chosen for Mailculvert from allowed codes. **The HTTP column is entirely design**: no standard maps SMTP replies to HTTP. "Retry" = the client may resend the same request unchanged later (4yz yes, 5yz no: [5321 §4.2.1](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.1)).

Registry = [IANA SMTP Enhanced Status Codes](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml). "Assoc." is the registry's *associated basic status code* field.

| Condition | SMTP | Enhanced (registry text; assoc.; defined in) | HTTP | Retry | Src / note |
|---|---|---|---|---|---|
| Temporary capacity exhaustion | `451`; `421` if closing | 4.3.2 "System not accepting network messages", incl. excessive load (453, 521; 3463, 7504). Alternative 4.4.5 "Mail system congestion" (451; 3463) | 503 + Retry-After | yes | D. 4.3.2 assoc. list does not include 451/421 |
| Out of queue disk | `452` | 4.3.1 "Mail system full" (452; 3463) | 503 + Retry-After | yes | P for 452 ([1870 §6.1](https://www.rfc-editor.org/rfc/rfc1870#section-6.1)) |
| Quota exhausted, window resets | `450` at RCPT, `451` at MAIL | 4.7.0 "Other or undefined security status" (includes 450, 454; 3463) | 429 + Retry-After | yes | D. 450 is not in the MAIL reply list ([5321 §4.3.2](https://www.rfc-editor.org/rfc/rfc5321#section-4.3.2)). Do not use 4.2.2 (that is the recipient's mailbox) or 4.7.1 (7.1 "useful only as a permanent error") |
| Quota exhausted, no reset (hard cap) | `550` | 5.7.1 "Delivery not authorized, message refused" (451, 454, 502, 503, 533, 550, 551; 3463) | 403 | no | D |
| Invalid recipient syntax | `501` | 5.1.3 "Bad destination mailbox address syntax" (501; 3463) | 422 (400 if the JSON itself is bad) | no | P `501` ([6409 §5.1](https://www.rfc-editor.org/rfc/rfc6409#section-5.1)) |
| Invalid sender syntax | `501` | 5.1.7 "Bad sender's mailbox address syntax" (not given; 3463) | 422 | no | P `501` ([6409 §5.1](https://www.rfc-editor.org/rfc/rfc6409#section-5.1)) |
| Unknown recipient | `550` | 5.1.1 "Bad destination mailbox address" (451, 550; 3463) | 422 | no | P `550` ([5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3)) |
| Recipient domain has null MX | `556` | 5.1.10 "Recipient address has null MX" (registry; 7505) | 422 | no | P (SHOULD) [7505 §4.1](https://www.rfc-editor.org/rfc/rfc7505#section-4.1) |
| Recipient suppressed | `550` | 5.7.1 (per-recipient filtering) | 422, per-recipient problem | no | D |
| Authentication required | `530` | 5.7.0 "Other or undefined security status" (includes 530; 3463) | 401 + `WWW-Authenticate` | no (after auth) | P [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6), [6409 §4.3](https://www.rfc-editor.org/rfc/rfc6409#section-4.3); 401 MUST carry the header [9110 §15.5.2](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.2) |
| Authentication failed | `535` | 5.7.8 "Authentication credentials invalid" (535, 554; 4954) | 401 + `WWW-Authenticate` | no | P [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6) |
| Auth backend temporarily down | `454` | 4.7.0 (includes 454) | 503 | yes | P [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6) |
| Account disabled | `525` | 5.7.13 "User Account Disabled" (525; 5248) | 403 | no | P (registry) |
| Encryption required | `530 ... Must issue a STARTTLS command first` | 5.7.0 | 403; do not accept credentials over cleartext, do not redirect | no (after TLS) | P [3207 §4](https://www.rfc-editor.org/rfc/rfc3207#section-4). Registry also has 5.7.11 (524, 538; historical per [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6)) and 5.7.10 "Encryption Needed" (523) |
| Sender not authorized | `550` | 5.7.1 | 403 | no | P [6409 §6.1](https://www.rfc-editor.org/rfc/rfc6409#section-6.1) |
| Policy denial | `550` | 5.7.1 (user-based) or 5.7.0 (site policy) | 403; 422 if content-related | no | P [6409 §6.3](https://www.rfc-editor.org/rfc/rfc6409#section-6.3) |
| Malformed message | `554` | 5.6.0 "Other or undefined media error" (not given; 3463) | 422 | no | P `554` [6409 §6.3](https://www.rfc-editor.org/rfc/rfc6409#section-6.3); enhanced D |
| Unrecognized MAIL/RCPT parameter | `555` | 5.5.4 "Invalid command arguments" (includes 555; 3463) | 400 | no | P `555` [5321 §4.1.1.11](https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.11) |
| Message too large | `552` | 5.3.4 "Message too big for system" (552, 554; 3463). Per-recipient limit: 5.2.3 | 413 | no | P [1870 §6.1](https://www.rfc-editor.org/rfc/rfc1870#section-6.1) |
| Too many recipients (per transaction) | `452` | 4.5.3 "Too many recipients" (registry assoc. 451; 3463) | 422 (API request limit) | SMTP: yes for the excess in a new transaction. HTTP: no | P `452` [5321 §4.5.3.1.10](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.10) |
| Storage unavailable | `451` | 4.3.0 "Other or undefined mail system status" (includes 451; 3463) | 503 + Retry-After | yes | D. Never 250/202 before durable commit ([5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1)) |
| Server shutting down | `421` | 4.3.2 | 503 + Retry-After | yes | P `421` [5321 §3.8](https://www.rfc-editor.org/rfc/rfc5321#section-3.8) |
| Rate limited | `450`/`451` (RCPT/MAIL); `421` to drop the client | 4.7.0 | 429 + Retry-After | yes | D. 5.7.28 "Mail flood detected" is for abusive floods. 429: [6585 §4](https://www.rfc-editor.org/rfc/rfc6585#section-4) |
| No eligible route, temporary (all providers down) | `451` | 4.4.4 "Unable to route" (not given; 3463; "permanent and persistent transient") | 503 + Retry-After | yes | D. Prefer accepting and queueing |
| No eligible route, configuration | `550` | 5.4.4, or 5.3.5 "System incorrectly configured" | 422 | no | D |

Success codes: MAIL `250 2.1.0`, RCPT `250 2.1.5`, queued `250 2.0.0`, AUTH `235 2.7.0`, QUIT `221 2.0.0` ([2034 §6](https://www.rfc-editor.org/rfc/rfc2034#section-6), [4954 §6](https://www.rfc-editor.org/rfc/rfc4954#section-6)). HTTP: `202 Accepted` for durably queued **(design)** ([9110 §15.3.3](https://www.rfc-editor.org/rfc/rfc9110#section-15.3.3)).

## 5. Notifications and backscatter

| Rule | Level | Source |
|---|---|---|
| After 250 to DATA the server is responsible; MUST NOT lose mail for frivolous reasons (crash, predictable resource shortage) | MUST NOT | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1) |
| Delivery fails after acceptance: MUST send a notification to the envelope reverse-path (never From/Sender) | MUST | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1), [5321 §3.6.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.6.3), [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4), [5321 §3.7.4](https://www.rfc-editor.org/rfc/rfc5321#section-3.7.4) |
| Notification envelope | `MAIL FROM:<>` MUST | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1), [3461 §6.1](https://www.rfc-editor.org/rfc/rfc3461#section-6.1) |
| Original reverse-path is `<>` | MUST NOT notify; SHOULD tell local postmaster/log | [5321 §6.1](https://www.rfc-editor.org/rfc/rfc5321#section-6.1), [3461 §5.2](https://www.rfc-editor.org/rfc/rfc3461#section-5.2) |
| Some recipients fail, some succeed | 250 at DATA, then notify; one DSN listing all failures SHOULD be used | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4) |
| Temporary failure | Retry first; notify on permanent failure or retry expiry | [5321 §4.2.5](https://www.rfc-editor.org/rfc/rfc5321#section-4.2.5) |
| RFC 3461 NOTIFY absent | MUST send `failed` DSN on failure; `delayed` MAY | [3461 §5.2.5](https://www.rfc-editor.org/rfc/rfc3461#section-5.2.5), [3461 §5.2.6](https://www.rfc-editor.org/rfc/rfc3461#section-5.2.6) |
| NOTIFY without FAILURE, or NEVER | MUST NOT send failure DSN | [3461 §5.2.6](https://www.rfc-editor.org/rfc/rfc3461#section-5.2.6) |
| NOTIFY=SUCCESS, next hop lacks DSN | MUST issue `relayed` DSN | [3461 §5.2.2](https://www.rfc-editor.org/rfc/rfc3461#section-5.2.2) |
| Rejecting in-session is preferred for submission; accept-then-bounce is allowed (except when no return path) | MAY | [6409 §3.2](https://www.rfc-editor.org/rfc/rfc6409#section-3.2) |
| Content judged hostile | SHOULD NOT bounce unless confident it reaches a legitimate sender | [5321 §6.2](https://www.rfc-editor.org/rfc/rfc5321#section-6.2) |
| Dropping silently | permitted only with very high confidence of fraud | [5321 §6.2](https://www.rfc-editor.org/rfc/rfc5321#section-6.2) |
| Verify return path before notifying | MAY | [5321 §3.6.2](https://www.rfc-editor.org/rfc/rfc5321#section-3.6.2) |
| DMARC failures on inbound | Reject in-session rather than DSN | [9989 §7.2](https://www.rfc-editor.org/rfc/rfc9989#section-7.2) |

**DSN structure** ([6522 §3](https://www.rfc-editor.org/rfc/rfc6522#section-3), [3461 §6.2](https://www.rfc-editor.org/rfc/rfc3461#section-6.2), [3461 §6.3](https://www.rfc-editor.org/rfc/rfc3461#section-6.3)): `multipart/report; report-type=delivery-status`; part 1 human text (REQUIRED); part 2 `message/delivery-status` (REQUIRED); part 3 original or `text/rfc822-headers` (OPTIONAL; honor RET; MAY return headers only when large). Per-message `Reporting-MTA: dns; <fqdn>` MUST; per recipient `Final-Recipient: rfc822;<addr>`, `Action` (`failed`, `delayed`, `delivered`, `relayed`, `expanded`), `Status` MUST (`4.0.0`/`5.0.0` if nothing fits); `Original-Envelope-Id` only if ENVID given (MUST then); `Original-Recipient` only if ORCPT given (MUST then); relayed attempts MUST add `Remote-MTA` and `Diagnostic-Code: smtp; ...`. UTF-8 variants: [6533 §4](https://www.rfc-editor.org/rfc/rfc6533#section-4).

**Auto-Submitted** ([3834 §5](https://www.rfc-editor.org/rfc/rfc3834#section-5)): `auto-replied` MAY be used on DSNs; `auto-generated` MUST NOT label DSNs. Automatic responses SHOULD NOT answer messages whose Auto-Submitted is other than `no`, MUST NOT target a null path ([3834 §2](https://www.rfc-editor.org/rfc/rfc3834#section-2)); send with `<>` MAY, and `NOTIFY=NEVER` RECOMMENDED ([3834 §3.3](https://www.rfc-editor.org/rfc/rfc3834#section-3.3)).

**Backscatter prevention** (design, from the rules above): reject during SMTP/HTTP everything that can be checked then (auth, sender authorization, syntax, size, suppression); require authentication on all ingress so the reverse-path is one the account is authorized to use; never notify at `<>`; never derive the target from header fields; rate-limit DSNs per reverse-path; for REST/broker-submitted mail report failures through status API/webhooks and send an email DSN only if the account configured an owned return address.

## 6. MIME-preserving relay

| Rule | Level | Source |
|---|---|---|
| A relay transmits without modifying message data except adding trace fields; MUST NOT inspect/act on header or body except add `Received` and optionally detect loops (submission-side changes in 2.9 are the exception) | MUST NOT | [5321 §2.3.10](https://www.rfc-editor.org/rfc/rfc5321#section-2.3.10), [5321 §3.6.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.6.3) |
| SHOULD NOT reorder header fields; MUST NOT reorder trace and Resent blocks | SHOULD NOT / MUST NOT | [5322 §3.6](https://www.rfc-editor.org/rfc/rfc5322#section-3.6) |
| Prepend new `Received` and `DKIM-Signature` | MUST / SHOULD | [5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321#section-4.4), [6376 §3.5](https://www.rfc-editor.org/rfc/rfc6376#section-3.5) |
| Do not refold, re-case or re-space signed fields: `simple` canonicalization tolerates no change | states | [6376 §3.4.1](https://www.rfc-editor.org/rfc/rfc6376#section-3.4.1) |
| Do not re-serialize from a parsed MIME tree; store and forward the received octets **(design)** | design | [6376 §3.4](https://www.rfc-editor.org/rfc/rfc6376#section-3.4) |
| Unfolding = remove CRLF followed by WSP (for parsing only) | states | [5322 §2.2.3](https://www.rfc-editor.org/rfc/rfc5322#section-2.2.3) |
| SHOULD NOT reject for perceived header/MIME defects (relay); submission MAY (2.9) | SHOULD NOT | [5321 §3.3](https://www.rfc-editor.org/rfc/rfc5321#section-3.3) |
| 8-bit content to a next hop without 8BITMIME: must not send; convert to valid 7-bit MIME without loss or fail permanently | must not | [6152 §3](https://www.rfc-editor.org/rfc/rfc6152#section-3) |
| SMTPUTF8 message to a next hop without it: MUST NOT send; non-MSA SHOULD reject; MSA may transform | MUST NOT | [6531 §3.2](https://www.rfc-editor.org/rfc/rfc6531#section-3.2) |
| Composite types (`multipart`, `message`) only `7bit`/`8bit`/`binary` CTE; never wrap them in base64/QP | EXPRESSLY FORBIDDEN | [2045 §6.4](https://www.rfc-editor.org/rfc/rfc2045#section-6.4) |
| Boundary: `--` + value at line start; preceding CRLF belongs to the delimiter; <= 70 chars; must not occur inside parts; preamble and epilogue ignored by readers (keep bytes) | MUST | [2046 §5.1.1](https://www.rfc-editor.org/rfc/rfc2046#section-5.1.1) |
| Encoded lines: QP and base64 <= 76 chars | must | [2045 §6.7](https://www.rfc-editor.org/rfc/rfc2045#section-6.7), [2045 §6.8](https://www.rfc-editor.org/rfc/rfc2045#section-6.8) |
| Encoded-word <= 75 chars, line containing one <= 76; MUST NOT appear in addr-spec, quoted-string, Received, or MIME parameter | MUST NOT | [2047 §2](https://www.rfc-editor.org/rfc/rfc2047#section-2), [2047 §5](https://www.rfc-editor.org/rfc/rfc2047#section-5) |
| Top-level `MIME-Version: 1.0` on messages we compose | MUST | [2045 §4](https://www.rfc-editor.org/rfc/rfc2045#section-4) |

## 7. DNS diagnostics: SPF, DKIM, DMARC

Common: join multiple character-strings of one TXT record with no added space before parsing ([7208 §3.3](https://www.rfc-editor.org/rfc/rfc7208#section-3.3), [6376 §3.6.2.2](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.2.2), [9989 §4.5](https://www.rfc-editor.org/rfc/rfc9989#section-4.5)). Report DNS temporary errors separately from "no record".

### 7.1 SPF

| Item | Rule | Source |
|---|---|---|
| Location | TXT at the identity domain itself (envelope MAIL FROM domain and HELO name), not a subdomain label; the SPF RR type is not used | [7208 §3](https://www.rfc-editor.org/rfc/rfc7208#section-3), [7208 §3.1](https://www.rfc-editor.org/rfc/rfc7208#section-3.1) |
| Selection | Records starting `v=spf1` followed by SP or end; 0 = `none`, more than 1 = `permerror` | [7208 §4.5](https://www.rfc-editor.org/rfc/rfc7208#section-4.5) |
| Syntax | `v=spf1 *(SP (qualifier? mechanism / modifier))`; qualifiers `+ - ~ ?` (default `+`); mechanisms `all`, `include:d`, `a[:d][/c4][//c6]`, `mx[...]`, `ptr[:d]`, `ip4:n[/c]`, `ip6:n[/c]`, `exists:d`; modifiers `redirect=d`, `exp=d`, unknown `name=...` ignored. Any syntax error anywhere = `permerror` | [7208 §4.6](https://www.rfc-editor.org/rfc/rfc7208#section-4.6), [7208 §4.6.1](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.1), [7208 §12](https://www.rfc-editor.org/rfc/rfc7208#section-12) |
| DNS-querying terms | `include`, `a`, `mx`, `ptr`, `exists`, `redirect`: MUST limit to **10** total, across recursion; else `permerror` | [7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) |
| `mx` / `ptr` | MUST NOT query more than 10 address records per `mx` (else permerror); ignore PTRs beyond 10 | [7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) |
| Void lookups | SHOULD limit to **2**, then `permerror` | [7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) |
| Time | SHOULD allow at least 20 s, then `temperror` | [7208 §4.6.4](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4) |
| Size | SHOULD fit a 512-octet answer (name + TXT data under 450) | [7208 §3.4](https://www.rfc-editor.org/rfc/rfc7208#section-3.4) |
| `include` target with no record | `permerror` | [7208 §5.2](https://www.rfc-editor.org/rfc/rfc7208#section-5.2) |
| No match, no `all`/`redirect` | `neutral` | [7208 §4.7](https://www.rfc-editor.org/rfc/rfc7208#section-4.7) |

Diagnose: two `v=spf1` records; >10 lookup terms (count recursively); >2 void lookups; include/redirect target without SPF; loop; syntax error; `+all` or bare `all` **(design: authorizes everyone)**; `ptr` (SHOULD NOT be published, [7208 §5.5](https://www.rfc-editor.org/rfc/rfc7208#section-5.5)); terms after `all` (MUST be ignored) and `redirect` alongside `all` (MUST be ignored) ([7208 §5.1](https://www.rfc-editor.org/rfc/rfc7208#section-5.1), [7208 §6.1](https://www.rfc-editor.org/rfc/rfc7208#section-6.1)); duplicate `redirect`/`exp` = `permerror` ([7208 §6](https://www.rfc-editor.org/rfc/rfc7208#section-6)); the sending provider's include or egress IP not covered **(design)**; missing explicit `all`/`redirect` ([7208 §4.7](https://www.rfc-editor.org/rfc/rfc7208#section-4.7)); oversize record; wildcard records ([7208 §3.5](https://www.rfc-editor.org/rfc/rfc7208#section-3.5)); `-all` can reject mail before DMARC sees an aligned DKIM pass ([9989 §7.1](https://www.rfc-editor.org/rfc/rfc9989#section-7.1), warning only).

### 7.2 DKIM

| Item | Rule | Source |
|---|---|---|
| Location | TXT `<selector>._domainkey.<d>`; selector comes from the signer/provider, not discoverable from DNS | [6376 §3.6.2.1](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.2.1) |
| Records per selector | MUST be unique; multiple = undefined | [6376 §3.6.2.2](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.2.2) |
| `v=` | RECOMMENDED; if present MUST be first and exactly `DKIM1` | [6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1) |
| `p=` | REQUIRED base64; empty = revoked | [6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1) |
| `k=` | default `rsa`; `ed25519` (p= is 44 base64 chars) | [6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1), [8463 §4.2](https://www.rfc-editor.org/rfc/rfc8463#section-4.2) |
| `h=`, `s=`, `t=` | `h` hash list (default all); `s` = `*` or `email`; `t=y` testing (verifiers MUST NOT treat differently from unsigned), `t=s` `i=` domain must equal `d=` | [6376 §3.6.1](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1) |
| Algorithms | Signers MUST use `rsa-sha256`; `rsa-sha1` MUST NOT be used. `ed25519-sha256`: signers SHOULD implement, verifiers MUST | [8301 §3.1](https://www.rfc-editor.org/rfc/rfc8301#section-3.1), [8463 §5](https://www.rfc-editor.org/rfc/rfc8463#section-5) |
| RSA size | Signers MUST >= 1024, SHOULD >= 2048; verifiers MUST handle 1024-4096 and MUST NOT accept < 1024 | [8301 §3.2](https://www.rfc-editor.org/rfc/rfc8301#section-3.2) |

Diagnose: missing record; empty `p=`; bad base64 / unparsable key; key < 1024 (error) or < 2048 (warn); `h=sha1` only; `s=` excluding email; `t=y` left on; wrong `v=` or not first; more than one record; published key not matching the configured private key **(design)**; dual-sign with RSA because Ed25519 verifier support is newer **(design)**.

**Signing:** `From` MUST be in `h=` ([6376 §5.4](https://www.rfc-editor.org/rfc/rfc6376#section-5.4)); normalize to CRLF MUST, convert to 7-bit SHOULD, before signing ([6376 §5.3](https://www.rfc-editor.org/rfc/rfc6376#section-5.3)); `l=` enables appended-content attacks, do not emit **(design)** ([6376 §8.2](https://www.rfc-editor.org/rfc/rfc6376#section-8.2)); sign after the last modification.

### 7.3 DMARC (RFC 9989)

| Item | Rule | Source |
|---|---|---|
| Location | TXT `_dmarc.<author domain>` (RFC5322.From domain) | [9989 §4.5](https://www.rfc-editor.org/rfc/rfc9989#section-4.5) |
| Format | `tag=value` list separated by `;` (trailing `;` allowed, optional WSP around `;` and `=`). `v=DMARC1` MUST be first, case-sensitive value, else ignore whole record. Unknown tags MUST be ignored; other syntax errors fall back to defaults | [9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989#section-4.7), [9989 §4.8](https://www.rfc-editor.org/rfc/rfc9989#section-4.8) |
| Tags | `p`, `sp`, `np` = `none\|quarantine\|reject`; `adkim`, `aspf` = `r`(default)`\|s`; `rua`, `ruf` = comma-separated URIs (`,` and `!` inside a URI MUST be encoded); `fo` = `0`(default), `1`, `d`, `s`, colon-separated; `psd` = `y\|n\|u`(default); `t` = `y\|n`(default) | [9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989#section-4.7), [9989 §4.8](https://www.rfc-editor.org/rfc/rfc9989#section-4.8) |
| Removed tags | `pct`, `rf`, `ri` are registry status `historic`; `pct=0` is replaced by `t=y` | [9989 §9.3](https://www.rfc-editor.org/rfc/rfc9989#section-9.3), [9989 §A.6](https://www.rfc-editor.org/rfc/rfc9989#appendix-A.6) |
| `p` missing or `p`/`sp`/`np` invalid | No valid `p`, or invalid `sp`/`np`: with a valid `rua` act as `p=none`, without one apply no DMARC processing. Section 4.7 also says a record that merely omits `p` is treated as `p=none`; the two differ only for a record with no `p` and no `rua`, and neither one enforces | [9989 §4.10.1](https://www.rfc-editor.org/rfc/rfc9989#section-4.10.1), [9989 §4.7](https://www.rfc-editor.org/rfc/rfc9989#section-4.7) |
| Multiple records at one name | All discarded | [9989 §4.10](https://www.rfc-editor.org/rfc/rfc9989#section-4.10) |
| Discovery | Exact name, else DNS Tree Walk up the parents; at most **8** queries (names > 8 labels are cut to 7 after the first query); stop on `psd=n`/`psd=y`. **No Public Suffix List** | [9989 §4.10](https://www.rfc-editor.org/rfc/rfc9989#section-4.10) |
| Pass | At least one aligned pass from SPF (MAIL FROM domain) or DKIM (`d=`) | [9989 §5.3.5](https://www.rfc-editor.org/rfc/rfc9989#section-5.3.5) |
| External report address | If report URI's organizational domain differs, TXT `<policy domain>._report._dmarc.<dest host>` containing `v=DMARC1` MUST exist | [9990 §4](https://www.rfc-editor.org/rfc/rfc9990#section-4) |
| Receiver use | MUST NOT reject solely on `p=reject` | [9989 §7.4](https://www.rfc-editor.org/rfc/rfc9989#section-7.4), [9989 §8](https://www.rfc-editor.org/rfc/rfc9989#section-8) |

Diagnose: no record; two records; `v=DMARC1` not first/wrong case; invalid `p`; obsolete `pct`/`rf`/`ri`; `t=y` left on; `p=none` (monitoring only); no `rua`; `rua` without `mailto:` scheme; unauthorized external `rua`/`ruf`; `p=reject` while relying only on SPF (MUST NOT, [9989 §7.4](https://www.rfc-editor.org/rfc/rfc9989#section-7.4)); neither DKIM `d=` nor return-path domain aligned with From for the configured provider **(design)**; strict alignment with a provider using a subdomain return-path; `p=reject` on a domain whose users post to mailing lists (SHOULD NOT, [9989 §7.4](https://www.rfc-editor.org/rfc/rfc9989#section-7.4)).

### 7.4 One-click unsubscribe

| Rule | Level | Source |
|---|---|---|
| One `List-Unsubscribe` with exactly one HTTPS URI (MAY add `mailto:`), one `List-Unsubscribe-Post: List-Unsubscribe=One-Click` | MUST | [8058 §3.1](https://www.rfc-editor.org/rfc/rfc8058#section-3.1) |
| Valid DKIM signature with both fields in `h=` | MUST | [8058 §4](https://www.rfc-editor.org/rfc/rfc8058#section-4) |
| URI identifies recipient and list; include an opaque unforgeable token and verify it | MUST / SHOULD | [8058 §3.1](https://www.rfc-editor.org/rfc/rfc8058#section-3.1) |
| Endpoint: accept POST with no cookies/auth/context; body `multipart/form-data` or `application/x-www-form-urlencoded`, `List-Unsubscribe=One-Click` | MUST NOT require them; receiver SHOULD use multipart, MAY urlencoded | [8058 §3.1](https://www.rfc-editor.org/rfc/rfc8058#section-3.1), [8058 §3.2](https://www.rfc-editor.org/rfc/rfc8058#section-3.2) |
| MUST NOT answer with an HTTPS redirect | MUST NOT | [8058 §3.1](https://www.rfc-editor.org/rfc/rfc8058#section-3.1) |
| Angle-bracketed URLs, comma-separated, left-most preferred; MTAs MUST NOT insert whitespace inside brackets | MUST NOT | [2369 §2](https://www.rfc-editor.org/rfc/rfc2369#section-2) |

## 8. REST API HTTP conventions

### Problem details ([9457 §3](https://www.rfc-editor.org/rfc/rfc9457#section-3))

| Item | Rule | Source |
|---|---|---|
| Media type | `application/problem+json` | [9457 §3](https://www.rfc-editor.org/rfc/rfc9457#section-3) |
| `type` | URI; default `about:blank`; consumers MUST use it as the identifier; absolute RECOMMENDED; SHOULD resolve to documentation | [9457 §3.1.1](https://www.rfc-editor.org/rfc/rfc9457#section-3.1.1), [9457 §4](https://www.rfc-editor.org/rfc/rfc9457#section-4) |
| `status` | advisory number; MUST equal the real status | [9457 §3.1.2](https://www.rfc-editor.org/rfc/rfc9457#section-3.1.2) |
| `title` | SHOULD NOT change between occurrences | [9457 §3.1.3](https://www.rfc-editor.org/rfc/rfc9457#section-3.1.3) |
| `detail`, `instance` | human explanation (consumers SHOULD NOT parse it); URI of this occurrence | [9457 §3.1.4](https://www.rfc-editor.org/rfc/rfc9457#section-3.1.4), [9457 §3.1.5](https://www.rfc-editor.org/rfc/rfc9457#section-3.1.5) |
| Extensions | clients MUST ignore unknown; names SHOULD start with a letter, use ALPHA/DIGIT/`_`, >= 3 chars | [9457 §3.2](https://www.rfc-editor.org/rfc/rfc9457#section-3.2), [9457 §4](https://www.rfc-editor.org/rfc/rfc9457#section-4) |
| New type | MUST document type URI, title, HTTP status | [9457 §4](https://www.rfc-editor.org/rfc/rfc9457#section-4) |
| Several problems | RECOMMENDED to report the most relevant; validation errors as an `errors` array | [9457 §3](https://www.rfc-editor.org/rfc/rfc9457#section-3) |
| Put `smtp_code`, `enhanced_code`, `retryable` as extensions | **(design)** | - |

### Retry-After and 429

`Retry-After = HTTP-date / delay-seconds` (non-negative integer) ([9110 §10.2.3](https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3)). Use on 503 and 429; 429 SHOULD explain and MAY carry Retry-After ([6585 §4](https://www.rfc-editor.org/rfc/rfc6585#section-4)); a temporary-condition 413 SHOULD carry it ([9110 §15.5.14](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.14)). Prefer delay-seconds **(design)**. POST is not idempotent: clients SHOULD NOT auto-retry without idempotency knowledge ([9110 §9.2.2](https://www.rfc-editor.org/rfc/rfc9110#section-9.2.2)).

### Idempotency-Key ([draft-09](https://www.ietf.org/archive/id/draft-ietf-httpapi-idempotency-key-header-09.txt), Internet-Draft, may change; not in the [IANA field registry](https://www.iana.org/assignments/http-fields/http-fields.xhtml))

| Item | Draft text | Section |
|---|---|---|
| Syntax | RFC 9651 Item, value MUST be a String, i.e. quoted: `Idempotency-Key: "8e03978e-..."` (also accept an unquoted value **(design)**) | 2.1 |
| Uniqueness | MUST be unique, MUST NOT be reused with a different payload; UUID RECOMMENDED; exact match unless the resource says otherwise | 2.2 |
| Expiry | MAY expire; SHOULD publish the policy | 2.3 |
| Fingerprint | MAY; SHOULD be documented | 2.4 |
| Duplicate, completed | SHOULD return a response consistent with the completed request | 2.6 |
| Required but missing | SHOULD `400` | 2.7 |
| Same key, different payload | SHOULD `422` | 2.7 |
| Original still in progress | SHOULD `409` | 2.7 |

Scope keys per tenant and persist them in the same transaction as the enqueue **(design)**.

### RateLimit headers ([draft-12](https://www.ietf.org/archive/id/draft-ietf-httpapi-ratelimit-headers-12.txt), Internet-Draft, may change; not in the IANA field registry)

| Item | Draft text | Section |
|---|---|---|
| `RateLimit-Policy` | List; e.g. `"burst";q=100;w=60,"daily";q=1000;w=86400`. `q` REQUIRED; `qu` OPTIONAL String (`requests` default, `content-bytes`, `concurrent-requests`); `w` seconds > 0; `pk` Byte Sequence | 2 |
| `RateLimit` | List; e.g. `"default";a=50;w=30`. `a` REQUIRED remaining; `w` effective window seconds; `pk`; `c` cost. (This version defines no `RateLimit-Limit`, `-Remaining` or `-Reset` fields) | 3 |
| `RateLimit-Partition` | List naming partition dimensions | 4 |
| With Retry-After | Retry-After MUST take precedence; SHOULD NOT be earlier than the end of `w` | 5, 7 |
| Trailers | MUST NOT appear | 2, 3, 4 |
| Problem types | `https://iana.org/assignments/http-problem-types#quota-exceeded` (429), `#temporary-reduced-capacity` (503), `#abnormal-usage-detected` (429), member `violated-policies`. **Not yet in the [IANA problem-type registry](https://www.iana.org/assignments/http-problem-types/http-problem-types.xhtml)** | 8 |

Recommendation **(design)**: ship Retry-After now; treat RateLimit fields as experimental.

## 9. UNVERIFIED

| Item | What was tried |
|---|---|
| RFC numbers and publication date for 5321bis and 5322bis | Datatracker API: both in RFC Ed Queue, "In Progress"; no `rfc_number` assigned |
| RFC errata affecting the rules above | Errata pages not reviewed; only base RFC texts, the RFC index and the 5321bis errata appendix were read |
| Which `with` keyword is correct for implicit TLS (465) | RFC 3848 defines `ESMTPS`/`ESMTPSA` in terms of STARTTLS; no registered implicit-TLS value in the IANA registry. [8314 §4.3](https://www.rfc-editor.org/rfc/rfc8314#section-4.3) treats ESMTPS as "TLS was used", so `ESMTPSA` on 465 is the working choice |
| Behavior of real clients with AUTH LOGIN challenge variants and unquoted Idempotency-Key | Only the draft and MS-XLOGIN were read; no interoperability testing |
