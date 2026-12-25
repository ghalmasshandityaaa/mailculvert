# Provider research A (Mailculvert)

Date checked: 2026-12-25 (all URLs and EHLO probes).

Conventions:
- `UNVERIFIED`: not confirmed in a primary source; the note says what was tried.
- `not offered`: the cited API or document has no such thing.
- "EHLO probe": a live `EHLO` (plus STARTTLS where used) against the host on 2026-12-25; no AUTH, no mail. Port 25 was unreachable from the probe machine.
- Error class columns are this file's mapping of the cited codes, not the vendor's wording. Classes: `throttled`, `quota`, `auth`, `transient`, `perm-rcpt`, `sender`, `malformed`, `policy`.

---

## 1. Gmail API / Google Workspace (API, smtp.gmail.com, smtp-relay.gmail.com)

### HTTP send

| Item | Value | Source |
|---|---|---|
| Method, URL | `POST https://gmail.googleapis.com/gmail/v1/users/{userId}/messages/send` (`{userId}` = address or `me`). One global host; the reference lists no regional hosts. | https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send |
| Upload URL | `POST https://gmail.googleapis.com/upload/gmail/v1/users/{userId}/messages/send?uploadType=media\|multipart\|resumable` | https://developers.google.com/workspace/gmail/api/guides/uploads |
| Auth | `Authorization: Bearer <access_token>` | https://developers.google.com/workspace/gmail/api/guides/uploads |
| Content type | `application/json` (metadata URL) or `message/rfc822` (upload URL, simple). Multipart upload is `multipart/related`. | same |
| Minimal body | `{"raw":"<base64url of an RFC 2822 message>"}` | https://developers.google.com/workspace/gmail/api/guides/sending |
| Success | `200`, a `Message` resource | https://developers.google.com/workspace/gmail/api/guides/uploads |
| Message ID field | `id` (Gmail internal ID, **not** the RFC `Message-ID`); also `threadId`, `labelIds`. Reading the header back needs `messages.get` with a read scope (`gmail.metadata`, `gmail.readonly`, `gmail.modify` or `mail.google.com`). | https://gmail.googleapis.com/$discovery/rest?version=v1 |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| Endpoint, encoding | `raw` field base64url, or raw bytes as `message/rfc822` on the upload URL | https://developers.google.com/workspace/gmail/api/guides/uploads |
| Size limit | Upload `maxSize` = `36700160` bytes (35 MiB). Simple upload recommended for 5 MB or less, resumable otherwise. Limit for the JSON `raw` form: UNVERIFIED (not in reference or discovery doc). | https://gmail.googleapis.com/$discovery/rest?version=v1 |
| Separate envelope | not offered on the API. Recipients are taken from the `To`, `Cc`, `Bcc` headers; there is no sender or recipient parameter. | https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/send |
| Bcc privacy | UNVERIFIED (send reference and sending guide do not say the `Bcc` header is stripped) | https://developers.google.com/workspace/gmail/api/guides/sending |
| `From` rewrite | Custom `From` addresses must be send-as aliases with `verificationStatus: accepted`. What the API or smtp.gmail.com does with any other `From` (rewrite, reject or bounce): UNVERIFIED (read sendAs, alias and sending guides; the web-UI help only says an invalid alias produces a bounce). | https://developers.google.com/workspace/gmail/api/guides/alias_and_signature_settings , https://support.google.com/mail/answer/22370 |
| `Message-ID` / other header rewrite | UNVERIFIED (searched guides and Workspace help) | |

### SMTP

| Host | Ports / TLS | AUTH | Username | Source |
|---|---|---|---|---|
| `smtp.gmail.com` | 465 implicit TLS; 587 STARTTLS; a Workspace help page also lists 25 | EHLO probe: `LOGIN PLAIN XOAUTH2 PLAIN-CLIENTTOKEN OAUTHBEARER XOAUTH`, `SIZE 35882577`, `LIMITS MAILMAX=1000 RCPTMAX=100`, `PIPELINING`, `CHUNKING`, `SMTPUTF8` | Full address. Secret: OAuth token (XOAUTH2) or app password (needs 2-Step Verification). Plain account passwords are refused. | https://developers.google.com/workspace/gmail/imap/imap-smtp , https://support.google.com/a/answer/176600 , https://support.google.com/a/answer/14114704 , https://support.google.com/accounts/answer/185833 |
| `smtp-relay.gmail.com` | 25, 465, 587. TLS required for SMTP AUTH; without TLS only IP authentication | EHLO probe: same AUTH list, `SIZE 157286400`, `RCPTMAX=100`. AUTH is optional when the source IP is allow-listed. | Workspace user address + password (app password, per the less-secure-apps shutdown) | https://support.google.com/a/answer/2956491 |

- XOAUTH2 initial response: `base64("user=" USER "\x01auth=Bearer " TOKEN "\x01\x01")`. Failure returns a base64 JSON challenge; the client must answer with an empty line. https://developers.google.com/workspace/gmail/imap/xoauth2-protocol
- An OAuth-authenticated session lasts about the access token validity (~1 h); reconnect. https://developers.google.com/workspace/gmail/imap/imap-smtp
- Relay admin modes: "Only registered Apps users", "Only addresses in my domains", "Any addresses". In the last, a sender outside your domains has its **envelope** sender rewritten to `postmaster@your_domain`. https://support.google.com/a/answer/2956491
- Relay: a null sender (`MAIL FROM:<>`) allows only one `RCPT TO`. Reuse connections (`RSET`); a connection can stay open up to 10 minutes. https://support.google.com/a/answer/2956491 , https://support.google.com/a/answer/6140680

### OAuth

| Item | Value | Source |
|---|---|---|
| Authorize / token URL | `https://accounts.google.com/o/oauth2/v2/auth` / `https://oauth2.googleapis.com/token`; `access_type=offline` to get a refresh token | https://developers.google.com/identity/protocols/oauth2/web-server |
| Scopes | API send: `https://www.googleapis.com/auth/gmail.send` (sensitive; `gmail.compose`, `gmail.modify`, `mail.google.com` also work). SMTP: `https://mail.google.com/` (restricted; restricted data on servers triggers a security assessment). | https://developers.google.com/workspace/gmail/api/auth/scopes , https://developers.google.com/workspace/gmail/imap/xoauth2-protocol |
| Refresh | `grant_type=refresh_token` + client id/secret; returns `access_token`, `expires_in`, `scope`, `token_type` (no new refresh token in the normal flow) | https://developers.google.com/identity/protocols/oauth2/web-server |
| Refresh token dies when | revoked; unused 6 months; user changes password (tokens with Gmail scopes); over 100 live tokens per account per client ID (oldest silently invalidated); time-based access expired; admin restricts the service (`admin_policy_enforced`). Consent screen "External" + "Testing": expires in **7 days**. Failure is `invalid_grant`. | https://developers.google.com/identity/protocols/oauth2 |
| Service account | Workspace only, needs domain-wide delegation by a super admin. JWT `RS256`, claims `iss`, `sub` (user to impersonate), `scope`, `aud=https://oauth2.googleapis.com/token`, `iat`, `exp` (≤ 1 h). POST form `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`; `expires_in: 3600`. Missing delegation gives `unauthorized_client`. | https://developers.google.com/identity/protocols/oauth2/service-account |

### Limits

Per **user**, rolling 24 h, shared by web, API and SMTP (paid Workspace). Source for this table: https://support.google.com/a/answer/166852

| Limit | Value |
|---|---|
| Messages per day | 2,000 (mail merge 1,500; trial 500) |
| Total recipients per day (counted per recipient per send) | 10,000 |
| External recipients per day | 3,000 |
| Unique recipients per day | 3,000, of which 2,000 external (500 external on trial) |
| Recipients per message (To+Cc+Bcc) | 2,000, max 500 external |
| `RCPT TO` per message, SMTP (POP/IMAP users) | 100 |
| `RCPT TO` per message, Gmail API | 500 |
| Attachments (before encoding) | 25 MB (Enterprise Plus 50 MB, web only) |

Personal/trial accounts: 500 messages per day. https://developers.google.com/workspace/gmail/imap/imap-smtp

SMTP relay (independent counters) — https://support.google.com/a/answer/2956491

| Limit | Value |
|---|---|
| Recipients per organization | 4,600,000 per 24 h; 319,444 per 10 min |
| Per user (counted on envelope sender; not applied if it is not a Workspace user) | 10,000 messages and 10,000 unique recipients per 24 h |
| Recipients per SMTP transaction | 100 |

API quota units — https://developers.google.com/workspace/gmail/api/reference/quota

| Limit | Value |
|---|---|
| `messages.send` / `getProfile` cost | 100 / 1 units |
| Per minute per project | 1,200,000 units (12,000 sends) |
| Per minute per user per project | 6,000 units (60 sends) |
| Billing change | Usage tiers took effect 2026-11-24; from 2027-04-01 Scaled Tier projects are billed above a daily allowance (10,000,000 Medium-bucket requests for `send`), and unenrolled projects are held to Standard Tier limits. |

Quota readable by API: not offered by the Gmail API (no quota method in the discovery doc: https://gmail.googleapis.com/$discovery/rest?version=v1 ). Project rate quotas are viewed in Cloud console (quota page above).

The API may return `200` for a short while after the daily sending limit is exceeded; `200` does not mean sent. https://developers.google.com/workspace/gmail/api/guides/handle-errors

### Errors — API

Body: `{"error":{"code":N,"message":"…","errors":[{"domain":"…","reason":"…","message":"…"}]}}`. Source: https://developers.google.com/workspace/gmail/api/guides/handle-errors

| HTTP / `reason` or message | Class |
|---|---|
| 400 `badRequest` | malformed |
| 401 `authError` (also missing scope) | auth |
| 403 `rateLimitExceeded`, `userRateLimitExceeded` | throttled |
| 403 `dailyLimitExceeded` (project cap) | quota |
| 403 `domainPolicy` | policy |
| 429 "User-rate limit exceeded (Mail sending)", with a retry time; can persist hours | quota |
| 429 "Too many concurrent requests for user", bandwidth limit | throttled |
| 500/502/503/504 `backendError` | transient |
| perm-rcpt | Not reported synchronously for delivery failures; they arrive as bounce mail. |
| sender | UNVERIFIED (no documented error for an unverified `From`) |

`Retry-After` header: UNVERIFIED (guide says the error carries "a retry time", does not name a header). Idempotency key: not offered (`send` takes only `userId`: discovery doc).

### Errors — SMTP

Sources: https://support.google.com/a/answer/3726730 , https://support.google.com/a/answer/6140680

| Reply | Meaning | Class |
|---|---|---|
| 421 4.7.0 | try later / connection expired | transient |
| 421 4.7.28 | unusual rate | throttled |
| 450 4.2.1 | relay customer peak limit / recipient receiving too fast | throttled |
| 454 4.7.0 | too many sign-ins, or temporary sign-in problem | throttled |
| 451 4.3.0, 421 4.3.0 | temporary | transient |
| 535 (page lists 5.7.80) | bad username/password | auth |
| 534 (page lists 5.7.90, 5.7.14) | app password required / browser login required | auth |
| 530 5.7.0 | auth or STARTTLS required | auth |
| 550 5.4.5 | daily user sending (or relay) limit exceeded | quota |
| 550 5.5.3 | too many recipients | malformed |
| 550 5.7.0 | relay denied / account suspended for abuse | policy |
| 550 5.7.1 | unsolicited, policy, unregistered relay IP, bad `From` | policy |
| 550 5.1.1, 553 5.1.2 | no such user / bad domain | perm-rcpt |
| 552 5.3.4 | message, header or attachment count too large | malformed |
| 552 5.7.0 | blocked content | policy |

Match on the reply code first; treat enhanced codes as detail.

### Webhooks

Delivery, bounce, complaint, unsubscribe, deferral webhooks: **not offered**. `users.watch` (Cloud Pub/Sub) only announces mailbox changes: https://developers.google.com/workspace/gmail/api/guides/push . Bounces arrive as messages in the sending mailbox, which needs a restricted read scope to inspect. Signature, replay, retry: not applicable.

### Sender identity

| Call | Scope | Source |
|---|---|---|
| `GET /gmail/v1/users/{userId}/settings/sendAs` → `sendAsEmail`, `isPrimary`, `isDefault`, `verificationStatus` (`accepted`/`pending`; set only for custom aliases) | `gmail.settings.basic`, `gmail.readonly`, `gmail.modify` or `mail.google.com` (**not** `gmail.send`) | https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.settings.sendAs |
| Domains: `GET https://admin.googleapis.com/admin/directory/v1/customer/{customer}/domains` → `domainName`, `verified` | `admin.directory.domain.readonly` (admin) | https://admin.googleapis.com/$discovery/rest?version=directory_v1 |

### Connection test (no mail)

| Transport | Test | Source |
|---|---|---|
| API with only `gmail.send` | Exchange/refresh the token. No read method accepts `gmail.send`. | https://gmail.googleapis.com/$discovery/rest?version=v1 |
| API with a wider scope | `GET /gmail/v1/users/me/profile` (1 unit); scopes: `mail.google.com`, `gmail.compose`, `gmail.metadata`, `gmail.modify`, `gmail.readonly` | same |
| SMTP | connect, TLS, `AUTH`, `NOOP`, `QUIT` | https://developers.google.com/workspace/gmail/imap/xoauth2-protocol |

---

## 2. Microsoft 365 (Graph sendMail, SMTP AUTH)

### HTTP send

| Item | Value | Source |
|---|---|---|
| Method, URL | `POST https://graph.microsoft.com/v1.0/me/sendMail` or `/v1.0/users/{id\|userPrincipalName}/sendMail` | https://learn.microsoft.com/en-us/graph/api/user-sendmail |
| National clouds (Graph / login) | US Gov L4 `graph.microsoft.us` / `login.microsoftonline.us`; DoD `dod-graph.microsoft.us` / `login.microsoftonline.us`; China `microsoftgraph.chinacloudapi.cn` / `login.chinacloudapi.cn`. GCC uses worldwide. Tokens are not interchangeable. | https://learn.microsoft.com/en-us/graph/deployments |
| Auth | `Authorization: Bearer <token>`; permission `Mail.Send` (delegated or application) | https://learn.microsoft.com/en-us/graph/api/user-sendmail |
| Content type | `application/json`, or `text/plain` for MIME | same |
| Minimal body | `{"message":{"subject":"s","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"r@example.com"}}]}}` (`saveToSentItems` defaults to `true`) | same |
| Success | `202 Accepted`, **empty body**; does not mean processed | same |
| Message ID | none from `sendMail`. To get one: `POST /users/{id}/messages` (`201`, returns `id`, `internetMessageId`), then `POST /users/{id}/messages/{messageId}/send` (`202`). The draft step needs `Mail.ReadWrite`. `id` changes when the item moves unless `Prefer: IdType="ImmutableId"`. | https://learn.microsoft.com/en-us/graph/api/user-post-messages , https://learn.microsoft.com/en-us/graph/api/message-send , https://learn.microsoft.com/en-us/graph/api/resources/message |
| JSON custom headers | only names starting `x-`, only at creation | https://learn.microsoft.com/en-us/graph/api/resources/message |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| Endpoint, encoding | same `sendMail` (or draft) URL, `Content-Type: text/plain`, body = base64 of the whole MIME message. Bad input: `400` "Invalid base64 string for MIME content." | https://learn.microsoft.com/en-us/graph/outlook-send-mime-message |
| Size limit | Graph write requests are limited to **4 MB** (`413`), so base64 MIME tops out near 3 MB of MIME. The draft-create page states the 4 MB cap for S/MIME payloads. | https://learn.microsoft.com/en-us/graph/use-the-api , https://learn.microsoft.com/en-us/graph/api/user-post-messages |
| Larger messages | Not as MIME: create a JSON draft, add attachments by upload session (3 MB–150 MB, needs `Mail.ReadWrite`), then `send`. | https://learn.microsoft.com/en-us/graph/outlook-large-attachments |
| Envelope | not offered; recipients come from the message | https://learn.microsoft.com/en-us/graph/api/user-sendmail |
| Bcc privacy | UNVERIFIED (MIME and sendMail pages do not say the header is stripped; `BCC` headers are accepted) | https://learn.microsoft.com/en-us/graph/outlook-send-mime-message |
| Sender | `from` must be the mailbox, or a mailbox/group with Send As or Send on Behalf. App-only `Mail.Send` can send as **any** user in the tenant; restrict with Exchange RBAC for Applications. | https://learn.microsoft.com/en-us/graph/outlook-send-mail-from-other-user , https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac |
| Header rewrite (e.g. `Message-ID`) | UNVERIFIED (not stated on the MIME page) | |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host, ports, TLS | `smtp.office365.com`; 587 (recommended) or 25; STARTTLS, TLS 1.2 or 1.3. Port 465 is not supported. Sovereign-cloud SMTP hosts: UNVERIFIED. | https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365 |
| AUTH | EHLO probe: `AUTH LOGIN XOAUTH2` (no `PLAIN`), `SIZE 157286400`, `DSN`, `CHUNKING`, `SMTPUTF8`, `PIPELINING` | probe |
| Username | mailbox address. Other `From` needs Send As on that mailbox (else `5.7.60`). | how-to page above |
| Enablement | Tenant setting `SmtpClientAuthenticationDisabled` with per-mailbox override; off under security defaults | https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission |

### Basic auth retirement (SMTP AUTH), state on 2026-12-25

| Date | Event | Source |
|---|---|---|
| now | Basic auth for SMTP AUTH still behaves as before | https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835 |
| end of **January 2027** | Disabled by default for existing tenants; slow gradual rollout. (Was December 2026.) | https://techcommunity.microsoft.com/blog/exchange/reminder-smtp-auth-basic-authentication-will-be-disabled-by-default-soon/4583078 (2026-12-16) |
| until **2027-03-31** | Self-service exemption for up to 50 mailboxes (`https://aka.ms/SMTPBasicAuthDiag`). Tenant/mailbox SMTP AUTH settings do not exempt. | same |
| tenants created after January 2027 | Basic auth unavailable by default | 4489835 post |
| second half of 2027 | Final removal date to be announced (4489835). The 12-16 post only promises further updates before 2027-03-31. Whether admins can re-enable after default-off other than by the exemption is inconsistent between the two posts. | both |
| Rejection reply | `550 5.7.30 Basic authentication is not supported for Client Submission.` (from the original retirement post) | https://techcommunity.microsoft.com/blog/exchange/exchange-online-to-retire-basic-auth-for-client-submission-smtp-auth/4114750 |

Rollout completion date: UNVERIFIED (not in either Exchange Team post). Design consequence: implement XOAUTH2 only for M365 SMTP.

### OAuth

| Item | Value | Source |
|---|---|---|
| Token URL | `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` (authorize: `.../oauth2/v2.0/authorize`) | https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow |
| Delegated scopes | Graph: `https://graph.microsoft.com/Mail.Send offline_access`. SMTP: `https://outlook.office.com/SMTP.Send offline_access`. | https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth |
| Refresh | `grant_type=refresh_token`; a **new** refresh token is returned on use, persist it (old one is not revoked). Lifetime 90 days (24 h for SPA redirect URIs and email one-time-passcode users), not configurable. Revocable by password change (client-type dependent), admin or user revocation. | https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens |
| Client credentials, Graph | `grant_type=client_credentials&scope=https://graph.microsoft.com/.default` + `client_secret`, or `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` + `client_assertion` (certificate or federated). `expires_in` 3599; no refresh token; admin consent. | https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow |
| Client credentials, SMTP | Application permission `SMTP.SendAsApp` (Office 365 Exchange Online), scope `https://outlook.office365.com/.default`; an Exchange admin must run `New-ServicePrincipal -AppId … -ObjectId <Enterprise Application object id>` and `Add-MailboxPermission … -AccessRights FullAccess`. | how-to-authenticate page above |
| XOAUTH2 | same format as Google; success `235 2.7.0`, failure `535 5.7.3`. Shared mailbox: put its address in `user=`. | same |

### Limits

Source unless noted: https://learn.microsoft.com/en-us/office365/servicedescriptions/exchange-online-service-description/exchange-online-limits

| Limit | Value | Scope |
|---|---|---|
| Recipient rate | 10,000 recipients per rolling 24 h (org-list distribution group = 1) | mailbox |
| Message rate | 30 messages/min; excess carried over to later minutes | mailbox |
| Recipients per message | admin-configurable 1–1000. The Graph `message` resource says 500 max (https://learn.microsoft.com/en-us/graph/api/resources/message): cap at 500 for Graph. | mailbox |
| Message size | default 35 MB send / 36 MB receive, admin 1–150 MB | tenant/mailbox |
| Headers | 256 KB total, 32 KB each (`552 5.3.4`) | message |
| Tenant external recipients (TERRL) | per 24 h, scales with licences; trial 5,000. Group members counted individually. | tenant |
| `*.onmicrosoft.com` sender | 100 external recipients per 24 h (`550 5.7.236`) | tenant |
| SMTP concurrency | 3 concurrent sending connections (`432 4.3.2`) | mailbox | 
| Graph Outlook service | 10,000 requests / 10 min; 4 concurrent; 150 MB upload / 5 min | app + mailbox (https://learn.microsoft.com/en-us/graph/throttling-limits) |

SMTP concurrency source: https://learn.microsoft.com/en-us/exchange/troubleshoot/send-emails/smtp-submission-improvements

Counting is per recipient for daily quota, per message for the rate limit. Whether the 30/min limit applies to Graph sends: UNVERIFIED (limits page words it for SMTP client submission). Quota readable by API: not offered in Graph pages read; TERRL is shown in the EAC report (https://learn.microsoft.com/en-us/defender-office-365/outbound-spam-sending-limits-troubleshoot).

### Errors — Graph

| HTTP | Class | Source |
|---|---|---|
| 400 | malformed | https://learn.microsoft.com/en-us/graph/errors |
| 401 | auth | same |
| 403 (permission, licence, Conditional Access `insufficient_claims`) | auth (policy for Conditional Access) | same |
| 413 | malformed (too large) | https://learn.microsoft.com/en-us/graph/use-the-api |
| 429 `TooManyRequests`, `Retry-After: <seconds>` | throttled | https://learn.microsoft.com/en-us/graph/throttling |
| 503 (may carry `Retry-After`), 504, 500 | transient | https://learn.microsoft.com/en-us/graph/errors |
| 507 (storage quota) | quota | same |

Error body: `{"error":{"code","message","innerError":{…}}}`. String codes such as `ErrorSendAsDenied` (sender), `ErrorInvalidRecipients` (perm-rcpt/malformed), `ErrorMessageSizeExceeded` (malformed), `ErrorQuotaExceeded` / `ErrorSubmissionQuotaExceeded` (quota) are documented for Exchange Web Services (https://learn.microsoft.com/en-us/exchange/client-developer/web-service-reference/responsecode); which HTTP status Graph pairs them with is UNVERIFIED (Graph sendMail and errors pages list none). Idempotency key: not offered (sendMail takes only `Authorization`, `Content-Type`).

### Errors — SMTP

| Reply | Meaning | Class | Source |
|---|---|---|---|
| 432 4.3.2 | concurrent connections exceeded | throttled | smtp-submission-improvements |
| 554 5.2.0 `…SubmissionQuotaExceededException` | daily recipient limit | quota | same |
| 554 5.2.2 mailbox full `…QuotaExceededException` | **sender** mailbox full | quota | same |
| 550 5.2.251 / 252 / 253 / 254 / 255 | sender throttled after repeated errors: mailbox full / send-as denied / invalid licence / too many recipients / invalid recipients | policy | https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/continuous-error-throttling-smtp-auth-submissions |
| 535 5.7.3 | authentication unsuccessful | auth | OAuth how-to page |
| 535 5.7.139 | federation failure | auth | https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/fix-issues-with-printers-scanners-and-lob-applications-that-send-email-using-off |
| 5.7.57 | client not authenticated | auth | same |
| 550 5.7.30 | Basic auth not supported | auth | 4114750 post |
| 5.7.60 | no permission to send as this sender | sender | fix-issues page |
| 550 5.1.8 | bad outbound sender (blocked) | sender | same |
| 5.1.1, 5.1.10 | recipient not found | perm-rcpt | https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online |
| 5.1.90, 5.2.2 (NDR) | daily recipient / submission quota | quota | same |
| 5.7.232 / 5.7.233 | trial / tenant external recipient limit | quota | same |
| 4.7.500–699 | suspicious activity, try later | transient | same |
| 5.7.501, 5.7.705/708 | banned for spam | policy | same |

### Webhooks

Delivery, bounce, complaint, unsubscribe, deferral events: **not offered**. Graph change notifications cover mailbox resources only (https://learn.microsoft.com/en-us/graph/change-notifications-overview); NDRs arrive as mail. Signature, replay, retry: not applicable.

### Sender identity

| Question | Call | Source |
|---|---|---|
| Mailbox addresses | `GET /users/{id}?$select=mail,userPrincipalName,proxyAddresses` (`User.Read.All`) | https://learn.microsoft.com/en-us/graph/api/user-get |
| Verified domains | `GET /domains` → `id`, `isVerified`, `supportedServices` includes `Email` (`Domain.Read.All`) | https://learn.microsoft.com/en-us/graph/api/domain-list |
| Send As / Send on Behalf grants | not offered in Graph | https://learn.microsoft.com/en-us/graph/outlook-send-mail-from-other-user |

### Connection test (no mail)

| Transport | Test |
|---|---|
| Graph, app-only `Mail.Send` | Token request only; `Mail.Send` grants no read call (permission tables: https://learn.microsoft.com/en-us/graph/api/user-list-mailfolders needs `Mail.ReadBasic.All`; user-get needs `User.Read.All`). |
| Graph, with `User.Read.All` | `GET /users/{id}?$select=id,mail` |
| SMTP | connect, STARTTLS, `AUTH XOAUTH2`, `QUIT` (https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth) |

---

## 3. Amazon SES (API v2, SMTP)

### HTTP send

| Item | Value | Source |
|---|---|---|
| Method, URL | `POST https://email.{region}.amazonaws.com/v2/email/outbound-emails` | https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_SendEmail.html |
| API regions | us-east-1, us-east-2, us-west-1, us-west-2, af-south-1, ap-south-1, ap-south-2, ap-east-2, ap-southeast-1..7, ap-northeast-1..3, ca-central-1, ca-west-1, eu-central-1, eu-central-2, eu-west-1..3, eu-south-1, eu-south-2, eu-north-1, il-central-1, mx-central-1, me-south-1, sa-east-1, us-gov-east-1, us-gov-west-1 (FIPS hosts `email-fips.*` in some) | https://docs.aws.amazon.com/general/latest/gr/ses.html |
| Auth | SigV4: `Authorization: AWS4-HMAC-SHA256 Credential=<AKID>/<yyyymmdd>/<region>/ses/aws4_request, SignedHeaders=…, Signature=<hex>`, `x-amz-date`, plus `x-amz-security-token` for temporary credentials. **Signing name `ses`**, host prefix `email`. | https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-authentication-methods.html , https://raw.githubusercontent.com/boto/botocore/develop/botocore/data/sesv2/2019-09-27/service-2.json |
| Content type | `application/json` | API_SendEmail |
| Minimal body | `{"FromEmailAddress":"s@example.com","Destination":{"ToAddresses":["r@example.com"]},"Content":{"Simple":{"Subject":{"Data":"s"},"Body":{"Text":{"Data":"b"}}}}}` | API_SendEmail |
| Success | `200` `{"MessageId":"…"}`. SES may accept and not send (e.g. virus). | API_SendEmail |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| Endpoint, encoding | same URL; `"Content":{"Raw":{"Data":"<base64>"}}`. Lines ≤ 1,000 characters; non-7-bit content must be encoded; ≤ 500 MIME parts. | https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_RawMessage.html , https://docs.aws.amazon.com/ses/latest/dg/quotas.html |
| Size limit | 40 MB per message **after** base64 encoding (v2 and SMTP; v1 is 10 MB). Above 10 MB bandwidth is throttled (as low as 40 MB/s). | quotas |
| Rewrites | `Date` and `Message-ID` overwritten by SES. `Return-Path` in the delivered message replaced (a supplied one still receives bounces). `X-SES-*-ARN` headers removed. Many header fields may appear only once. Some attachment extensions are refused. | https://docs.aws.amazon.com/ses/latest/dg/header-fields.html , https://docs.aws.amazon.com/ses/latest/APIReference/API_SendRawEmail.html |
| Envelope | Separate: `Destination` (`ToAddresses`, `CcAddresses`, `BccAddresses`) = recipients; `FromEmailAddress` = source; `FeedbackForwardingEmailAddress` = bounce/complaint address. SMTP: `MAIL FROM` / `RCPT TO`. | https://docs.aws.amazon.com/ses/latest/dg/send-email-raw.html , API_SendEmail |
| Bcc privacy | Put Bcc only in `Destination.BccAddresses` / `RCPT TO` and omit the header. Whether SES strips a `Bcc:` header from raw content: UNVERIFIED (raw-send guide, header page and v1 SendRawEmail reference do not say). | |
| Non-ASCII | No SMTPUTF8: local part must be ASCII; IDN domains as punycode | https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_Destination.html |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `email-smtp.{region}.amazonaws.com` — IAM-credential SMTP exists in **fewer regions** than the API: us-east-1, us-east-2, us-west-1, us-west-2, ap-south-1, ap-northeast-1..3, ap-southeast-1, ap-southeast-2, ca-central-1, eu-central-1, eu-west-1..3, eu-north-1, sa-east-1, us-gov-east-1, us-gov-west-1. (A newer "Mail Manager SMTP" option exists, with its own credentials and charges.) | https://docs.aws.amazon.com/general/latest/gr/ses.html , https://docs.aws.amazon.com/ses/latest/dg/send-email-smtp.html |
| Ports / TLS | STARTTLS 25, 587, 2587; implicit TLS 465, 2465. TLS mandatory. | https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html |
| AUTH | `PLAIN LOGIN` (EHLO probe: also `8BITMIME`; no `SIZE`) | probe |
| Username / password | Per region. Username = 20-char access key ID. Password = `base64(0x04 ‖ H(H(H(H(H("AWS4"+secret,"11111111"),region),"ses"),"aws4_request"),"SendRawEmail"))`, `H` = HMAC-SHA256. Temporary credentials not supported. IAM action `ses:SendRawEmail`. | smtp-credentials |
| Message ID | reply to end of DATA: `250 Ok <message-id>` | https://docs.aws.amazon.com/ses/latest/dg/send-email-smtp-client-command-line.html |

OAuth: not offered (SigV4 / SMTP password only: pages above).

### Limits

| Limit | Value | Scope | Source |
|---|---|---|---|
| Recipients per message | 50 (To+Cc+Bcc) | message | https://docs.aws.amazon.com/ses/latest/dg/quotas.html |
| Sandbox | 200 per 24 h, 1 per second, recipients must be verified | account+region | quotas , https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_GetAccount.html |
| Production daily and per-second | account-specific; rolling 24 h; **counted per recipient** | account+region | https://docs.aws.amazon.com/ses/latest/dg/manage-sending-quotas.html |
| Other API actions | 1 request/s | account+region | quotas |
| In-flight depth | too many accepted-but-undelivered messages throttles | account | https://docs.aws.amazon.com/ses/latest/dg/manage-sending-quotas-errors.html |

Readable by API: `GET https://email.{region}.amazonaws.com/v2/email/account` → `SendQuota.{Max24HourSend,MaxSendRate,SentLast24Hours}`, `ProductionAccessEnabled`, `SendingEnabled`, `EnforcementStatus` (`HEALTHY`/`PROBATION`/`SHUTDOWN`). IAM `ses:GetAccount`. API_GetAccount.

One bad recipient rejects the whole request; AWS recommends one `SendEmail` per recipient. manage-sending-quotas.

### Errors — API

Error type: `X-Amzn-Errortype` header, or body `__type` / `code` (https://smithy.io/2.0/aws/protocols/aws-restjson1-protocol.html). Sources: API_SendEmail, https://docs.aws.amazon.com/ses/latest/APIReference-V2/CommonErrors.html , manage-sending-quotas-errors.

| HTTP / type | Class |
|---|---|
| 429 `TooManyRequestsException`; 400 `ThrottlingException` "Maximum sending rate exceeded" / "Maximum in-flight message depth exceeded" | throttled |
| same types with "Daily message quota exceeded" (wait, retry up to 10 min intervals) | quota |
| 400 `LimitExceededException` (too many resources) | quota |
| 400 `AccountSuspendedException`, `SendingPausedException` | policy |
| 400 `MailFromDomainNotVerifiedException` | sender |
| 400 `MessageRejected` ("Email address is not verified…" = sender; other content = policy) | sender / policy |
| 400 `BadRequestException`, `ValidationError`, `MalformedHttpRequestException`; 404 `NotFoundException`; 413 `RequestEntityTooLargeException` | malformed |
| 401 `NotAuthorized`; 403 `AccessDeniedException`, `UnrecognizedClientException`, `IncompleteSignature`, `ExpiredTokenException`, `OptInRequired` | auth |
| 408 `RequestTimeoutException`, 500 `InternalFailure`, 503 `ServiceUnavailable` | transient |
| perm-rcpt | asynchronous: `Bounce` events |

The developer guide names the throttle `ThrottlingException` while the v2 SendEmail reference lists `TooManyRequestsException`: handle both and split on the message text. `Retry-After`: UNVERIFIED (none mentioned). Idempotency key: not offered (no such member in `SendEmailRequest`: botocore model).

### Errors — SMTP

Source: https://docs.aws.amazon.com/ses/latest/dg/troubleshoot-smtp.html , manage-sending-quotas-errors. 4xx: retry with backoff.

| Reply | Class |
|---|---|
| 421 Too many concurrent SMTP connections | throttled |
| 451 Temporary service failure / Timeout waiting for data | transient |
| 454 Throttling failure: Maximum sending rate exceeded / in-flight depth | throttled |
| 454 Throttling failure: Daily message quota exceeded | quota |
| 454 Temporary authentication failure / Temporary service failure | transient |
| 530 Authentication required; 535 Invalid credentials; 535 Account not subscribed to SES | auth |
| 552 Message is too long | malformed |
| 553 Invalid email address (`MAIL FROM`) | sender |
| 553 address unknown (`RCPT TO` syntax) | perm-rcpt |
| 554 Access denied … not authorized to perform ses:SendRawEmail | auth |
| 554 Message rejected: Email address is not verified | sender |

### Webhooks (event publishing → SNS → HTTPS)

Events (configuration-set values `SEND REJECT BOUNCE COMPLAINT DELIVERY OPEN CLICK RENDERING_FAILURE DELIVERY_DELAY SUBSCRIPTION`; payload `eventType` is `Bounce`, `Complaint`, `Delivery`, `Send`, `Reject`, `Open`, `Click`, `Rendering Failure`, `DeliveryDelay`, `Subscription`). Legacy identity notifications use `notificationType` instead. Sources: https://docs.aws.amazon.com/ses/latest/dg/event-publishing-retrieving-sns-contents.html , botocore model.

| Meaning | Event | Recipient field(s) |
|---|---|---|
| delivered | `Delivery` | `delivery.recipients[]`; `delivery.smtpResponse` |
| hard bounce | `Bounce`, `bounce.bounceType=Permanent` (`General`, `NoEmail`, `Suppressed`, `OnAccountSuppressionList`, `OnTenantSuppressionList`, `EmailValidationSuppressed`) | `bounce.bouncedRecipients[].{emailAddress,action,status,diagnosticCode}` |
| soft bounce (SES stopped retrying) | `bounceType=Transient` (`General`, `MailboxFull`, `MessageTooLarge`, `ContentRejected`, `AttachmentRejected`, `AutoReply`, `CustomTimeoutExceeded`); also `Undetermined` | same |
| complaint | `Complaint` (`complaint.complaintFeedbackType`) | `complaint.complainedRecipients[].emailAddress` — may list **every** recipient at the complaining domain |
| deferral | `DeliveryDelay` (`deliveryDelay.delayType`, `expirationTime`) | `deliveryDelay.delayedRecipients[].{emailAddress,status,diagnosticCode}` |
| unsubscribe | `Subscription` (only with SES contact-list management) | `mail.destination[]` |
| rejected (virus) | `Reject` (`reject.reason`) | `mail.destination[]` |

Upstream ID: `mail.messageId` (equals the send response). `mail.headers` holds your original `Message-ID`; `mail.commonHeaders.messageId` holds the SES one. Also `mail.destination[]`, `mail.source`, `bounce.feedbackId`.

SNS delivery — sources: https://docs.aws.amazon.com/sns/latest/dg/SendMessageToHttp.prepare.html , https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message-verify-message-signature.html , https://docs.aws.amazon.com/sns/latest/dg/sns-verify-signature-of-message.html

| Item | Value |
|---|---|
| Request | `POST`, `Content-Type: text/plain; charset=UTF-8`; headers `x-amz-sns-message-type` (`Notification`, `SubscriptionConfirmation`, `UnsubscribeConfirmation`), `x-amz-sns-message-id`, `x-amz-sns-topic-arn`, `x-amz-sns-subscription-arn` |
| Body | `Type`, `MessageId`, `TopicArn`, `Subject` (optional), `Message` (the SES event as a JSON **string**), `Timestamp`, `SignatureVersion`, `Signature`, `SigningCertURL`, `UnsubscribeURL`; confirmations add `Token`, `SubscribeURL` |
| Raw message delivery | must stay **off**: it strips the SNS envelope and signature (https://docs.aws.amazon.com/sns/latest/dg/sns-large-payload-raw-message-delivery.html) |
| Signature | Base64 RSA: `SignatureVersion` `1` = SHA1 (topic **default**), `2` = SHA256 (set topic attribute `SignatureVersion=2`) |
| String to sign | For each field, `Name\nValue\n`, in byte order of names, trailing newline included. Notification: `Message, MessageId, Subject (if present), Timestamp, TopicArn, Type`. Confirmations: `Message, MessageId, SubscribeURL, Timestamp, Token, TopicArn, Type`. |
| Key | X.509 certificate from `SigningCertURL`, HTTPS only, AWS SNS domain (e.g. `https://sns.us-east-1.amazonaws.com/…`), valid chain; reject unexpected `TopicArn` |
| Confirm | after verifying, `GET SubscribeURL`, or call `ConfirmSubscription` with `Token` |
| Replay window | not offered (no window documented); dedupe on `MessageId` (stable across retries: https://docs.aws.amazon.com/sns/latest/dg/http-notification-json.html), bounding `Timestamp` is our choice |
| Response / timeout | 2xx within about 15 s |
| Retries | HTTP/S default: 3 retries, 20 s apart; only 5xx and 429 are retried, other statuses are permanent failures; custom policy up to 100 retries, total ≤ 3,600 s. https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html , https://docs.aws.amazon.com/sns/latest/dg/SendMessageToHttp.retry.html |

### Sender identity

| Call | Returns | Source |
|---|---|---|
| `POST /v2/email/list-identities` `{"PageSize":≤1000,"NextToken","Filter"}` | `EmailIdentities[].{IdentityName,IdentityType,SendingEnabled,VerificationStatus}` (includes unverified) | https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_ListEmailIdentities.html |
| `GET /v2/email/identities/{EmailIdentity}` | `VerifiedForSendingStatus`, `VerificationStatus` (`PENDING SUCCESS FAILED TEMPORARY_FAILURE NOT_STARTED`), `DkimAttributes`, `MailFromAttributes` | https://docs.aws.amazon.com/ses/latest/APIReference-V2/API_GetEmailIdentity.html |

Identities are per region. IAM `ses:ListEmailIdentities`, `ses:GetEmailIdentity` (https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonsimpleemailservicev2.html).

### Connection test (no mail)

`GET /v2/email/account` with `ses:GetAccount`. SMTP: TLS + `AUTH` + `QUIT`. To send, grant `ses:SendEmail`; whether v2 raw content additionally needs `ses:SendRawEmail` is UNVERIFIED (the authorization reference lists both actions): grant both.

---

## 4. Mailgun

### HTTP send

| Item | Value | Source |
|---|---|---|
| Method, URL | `POST {base}/v3/{domain_name}/messages` | https://documentation.mailgun.com/docs/mailgun/api-reference/send/mailgun.md (spec: https://documentation.mailgun.com/_bundle/docs/mailgun/api-reference/send/mailgun.yaml) |
| Bases | US `https://api.mailgun.net`, EU `https://api.eu.mailgun.net`, AU `https://api.au.mailgun.net` (contract only). The domain's region decides. | https://documentation.mailgun.com/docs/mailgun/api-reference/api-overview |
| Auth | HTTP Basic, user `api`, password = account API key or domain sending key | https://documentation.mailgun.com/docs/mailgun/api-reference/mg-auth |
| Content type | `multipart/form-data`. **JSON request body: not offered.** Gzip request bodies accepted. | spec , https://documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/send-http |
| Minimal fields | `from`, `to`, `subject`, plus `text` or `html` (or `template`) | spec |
| Success | `200` `{"id":"<message-id>","message":"Queued. Thank you."}` | spec , https://documentation.mailgun.com/docs/mailgun/quickstart |
| ID format | RFC 2392 message ID. Webhook `message.headers.message-id` has no angle brackets; the response appears to have them (quickstart renders it as an autolink). Exact form UNVERIFIED: strip `<>` before matching. | spec , webhook-payloads page |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| Endpoint | `POST {base}/v3/{domain_name}/messages.mime`, `multipart/form-data`: `to` (required, repeatable), `message` (file) | spec |
| Size limit | 25 MB, enforced on the uncompressed body. `o:`, `h:`, `v:`, `t:` options total ≤ 16 KB. | send-http , spec |
| Envelope | Recipients: the `to` field, independent of MIME headers. Envelope sender: not offered (no parameter). | spec |
| Bcc privacy | Put the Bcc address only in `to`, not in the MIME `To`/`Cc` | https://documentation.mailgun.com/docs/mailgun/faq/sending |
| Rewrites | Adds `X-Mailgun-*` headers (`X-Mailgun-Sid` etc.; `o:suppress-headers`). Whether a `Bcc:` header is stripped or `Message-ID` preserved: UNVERIFIED (spec and sending docs silent). | spec |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `smtp.mailgun.org`, `smtp.eu.mailgun.org`, `smtp.au.mailgun.org` | api-overview |
| Ports / TLS | 25, 587, 2525: plaintext + STARTTLS; 465: implicit TLS | https://documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/send-smtp |
| AUTH | `PLAIN LOGIN`; `SIZE 52428800`, `8BITMIME`, `SMTPUTF8`, `PIPELINING` | EHLO probe |
| Username | per-domain SMTP credential, full login (e.g. `postmaster@mydomain.com`); managed at `/v3/domains/{domain_name}/credentials` | send-smtp , https://documentation.mailgun.com/docs/mailgun/user-manual/smtp-protocol/smtp-relay , spec |
| Options | headers `X-Mailgun-Tag`, `X-Mailgun-Require-TLS`, `X-Mailgun-Recipient-Variables`, … | send-smtp |

OAuth: not offered (mg-auth).

### Limits

| Limit | Value | Source |
|---|---|---|
| Recipients per message | 1,000 (batch). Without `recipient-variables` every recipient sees all in `To`. | https://documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/batch-sending |
| Message size | 25 MB (SMTP EHLO advertises 50 MiB: enforce 25) | send-http |
| `/messages` rate | 80,000 calls / 10 s per account; other endpoints 300 rps | api-overview |
| Free plan | 100 messages/day, 1 custom domain | https://help.mailgun.com/hc/en-us/articles/203068914 |
| Unverified domain | 300 emails/day | https://documentation.mailgun.com/docs/mailgun/user-manual/domains/domains-verify |
| Sandbox domain | up to 5 authorized recipients | https://documentation.mailgun.com/docs/mailgun/user-manual/domains/domains-sandbox |
| Unvetted accounts | may get an hourly cap (e.g. 100/h) until business verification | https://help.mailgun.com/hc/en-us/articles/115001124753 |
| Custom account limit | reaching it **disables the account** until re-enabled; set per region | https://help.mailgun.com/hc/en-us/articles/4402611589915 |

Counted per message or per recipient: UNVERIFIED (tried free-plan article, help-center search, pricing page). Readable by API: `GET /v5/accounts/limit/custom/monthly` → `limit`, `current`, `period` (`404` "No threshold for account" if unset); subaccounts: `/v5/accounts/subaccounts/{id}/limit/custom/monthly`. Plan quota endpoint: not offered in the spec.

### Errors — HTTP

Sources: api-overview, spec.

| Status | Class |
|---|---|
| 400 `{"message":…}` | malformed (`'to' parameter is not a valid address` → perm-rcpt) |
| 401 (`Forbidden` text body) | auth |
| 403 | auth / policy (permission; disabled or unauthorized recipient) |
| 404 | malformed config (wrong domain/region; may be eventual consistency) |
| **420** recipient rate limit on `/messages` | throttled |
| 429, e.g. "…account-requests-per-sec limit exceeded, try again after 120 seconds" | throttled |
| 500 | transient |
| quota exhausted (daily/custom limit) | status and body UNVERIFIED (not in spec or articles) |

Rate headers: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (Unix **milliseconds**). `Retry-After`: UNVERIFIED (not documented). Idempotency key: not offered (spec).

SMTP reply-code table: UNVERIFIED (not in SMTP docs or help center). Fall back to reply class: 4xx transient, 535 auth, 5xx permanent.

### Webhooks

Subscribe per domain (`/v3/domains/{domain}/webhooks`, `/v4/domains/{domain}/webhooks`) or account (`/v1/webhooks`). Sources: https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhooks , https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhook-payloads

| Subscription name | `event-data.event` | Meaning |
|---|---|---|
| `accepted` | `accepted` | queued by Mailgun |
| `delivered` | `delivered` | recipient server accepted |
| `temporary_fail` | `failed`, `severity: temporary` | deferral; will retry (up to 8 h) |
| `permanent_fail` | `failed`, `severity: permanent` | hard bounce or suppressed; `reason` e.g. `bounce`; `delivery-status.bounce-type` e.g. `hard` |
| `complained` | `complained` | spam complaint |
| `unsubscribed` | `unsubscribed` | unsubscribe link |
| `opened`, `clicked` | same | tracking |

Events API also has `rejected` and `stored` (https://documentation.mailgun.com/docs/mailgun/user-manual/events/event-types).

Payload: JSON `{"signature":{…},"event-data":{…}}`. Upstream ID `event-data.message.headers.message-id`; recipient `event-data.recipient`; also `id` (event ID, unique within a day), `timestamp`, `envelope.{sender,targets}`, `delivery-status.{code,enhanced-code,message,attempt-no,retry-seconds}`. Optional PII redaction replaces `recipient` with `[REDACTED]`; `message-id` stays. Retry schedule for Mailgun's own delivery: https://help.mailgun.com/hc/en-us/articles/28956111811355

| Item | Value (https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/securing-webhooks) |
|---|---|
| Fields | `signature.{timestamp,token,signature}` (`token` 50 chars; `parent-signature` for subaccounts); no signature header |
| Signed string | `timestamp` + `token`, no separator. The event body is **not** covered. |
| Algorithm, encoding | HMAC-SHA256, lowercase hex |
| Key | account-wide "HTTP webhook signing key" (not the API key); `GET /v5/accounts/http_signing_key` (spec) |
| Extra | optional TLS client certificate, CN `webhooks.mgsend.net` |
| Replay window | none mandated; cache `token`, optionally bound `timestamp` |
| Retries (https://documentation.mailgun.com/docs/mailgun/user-manual/webhooks/webhook-retries) | `200` success; `406` no retry; otherwise 5, 10, 15 min, 1 h, 2 h, 4 h over 8 h. The page excepts "the delivery notification" from retries: treat `delivered` as possibly lost. |

### Sender identity

`GET /v4/domains` (`limit` ≤1000, `skip`, `state=active|unverified|disabled`) → `items[].{name,state,is_disabled,type}`; `GET /v4/domains/{name}` adds `sending_dns_records`; `PUT /v4/domains/{name}/verify` re-checks DNS. The HTTP sender domain is the path domain; `From` can be anything (https://documentation.mailgun.com/docs/mailgun/faq/sending). Source: spec.

### Connection test (no mail)

`GET {base}/v4/domains/{name}` with an account API key (or RBAC key able to read domains). Whether a domain **sending key** may call it: UNVERIFIED (mg-auth says POST messages only; https://documentation.mailgun.com/docs/mailgun/user-manual/api-key-mgmt/rbac-mgmt says sending keys can access various endpoints). SMTP alternative: `AUTH` + `QUIT`.

---

## 5. SendGrid

### HTTP send

| Item | Value | Source |
|---|---|---|
| Method, URL | `POST https://api.sendgrid.com/v3/mail/send`; EU regional subusers `https://api.eu.sendgrid.com` (Pro plan+, EU IP, EU subuser) | https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send |
| Auth | `Authorization: Bearer <API key>` (scope `mail.send`) | https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/authentication |
| Content type | `application/json` (gzip only if enabled by support) | https://www.twilio.com/docs/sendgrid/api-reference/mail-send |
| Minimal body | `{"personalizations":[{"to":[{"email":"r@example.com"}]}],"from":{"email":"s@example.com"},"subject":"s","content":[{"type":"text/plain","value":"b"}]}` | mail-send reference |
| Success | `202`, empty body (accepted, not sent) | mail-send reference , https://support.sendgrid.com/hc/en-us/articles/37945843123995 |
| Message ID | response header `X-Message-Id`. The webhook `sg_message_id` **starts with** it (documented query: `msg_id LIKE '<X-Message-ID>%'`). One `X-Message-Id` per request, shared by all recipients. | https://www.twilio.com/docs/sendgrid/glossary/x-message-id , https://support.sendgrid.com/hc/en-us/articles/35804743679259 |
| Dry run | `mail_settings.sandbox_mode.enable=true` → `200`, validates only, no credits, no events | https://www.twilio.com/docs/sendgrid/for-developers/sending-email/sandbox-mode |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| HTTP | **not offered**: only structured `content`, `attachments`, `headers` | mail-send reference |
| Reserved `headers` keys | `x-sg-id`, `x-sg-eid`, `received`, `dkim-signature`, `Content-Type`, `Content-Transfer-Encoding`, `To`, `From`, `Subject`, `Reply-To`, `CC`, `BCC` | https://www.twilio.com/docs/sendgrid/api-reference/mail-send/errors |
| Raw MIME path | SMTP only | https://www.twilio.com/docs/sendgrid/for-developers/sending-email/getting-started-smtp |
| Envelope | SMTP `RCPT TO` is the delivery list, separate from header `To`. `MAIL FROM` is **overridden** by default (SendGrid's Return-Path). | https://support.sendgrid.com/hc/en-us/articles/48583700672795 |
| Bcc privacy | HTTP: `personalizations[].bcc` is its own field. SMTP: list in `RCPT TO` only; whether a `Bcc:` header is stripped: UNVERIFIED. | |
| `Message-ID` | may be set via `headers` (`Message-ID`); batch sends otherwise share one SMTP ID. SMTP rewrite behaviour: UNVERIFIED. | https://support.sendgrid.com/hc/en-us/articles/4416182514587 |
| Size | 30 MB total (headers, body, attachments) | mail-send overview |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `smtp.sendgrid.net`; EU `smtp.eu.sendgrid.net` | https://www.twilio.com/docs/sendgrid/for-developers/sending-email/integrating-with-the-smtp-api , https://support.sendgrid.com/hc/en-us/articles/35912462688795 |
| Ports / TLS | 25, 587, 2525 (plain or STARTTLS); 465 implicit TLS | integrating page |
| AUTH | `PLAIN LOGIN`; username literal `apikey`, password = API key | integrating page |
| EHLO | `SIZE 31457280`, `8BITMIME`, `PIPELINING`, `SMTPUTF8` | probe |
| Connection limits | 5,000 messages per connection; 10,000 concurrent connections per server | integrating page |
| Reply | `250 Ok: queued as <id>` (relation of `<id>` to `sg_message_id`: UNVERIFIED) | getting-started-smtp |

OAuth: not offered for sending (authentication page).

### Limits

| Limit | Value | Source |
|---|---|---|
| Recipients per request | 1,000 across all personalizations (to+cc+bcc); ≤1,000 personalizations; an address once per personalization | https://www.twilio.com/docs/sendgrid/api-reference/mail-send/errors |
| Request rate | 10,000 requests/s to Mail Send | https://www.twilio.com/docs/sendgrid/for-developers/sending-email/v3-mail-send-faq |
| Rate headers | `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (epoch seconds) | https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/rate-limits |
| Credits | free trial 100/day; Essentials/Pro capped at 10× plan allotment since 2026-06-25 | https://support.sendgrid.com/hc/en-us/articles/35466138799899 , https://support.sendgrid.com/hc/en-us/articles/18322114821403 |

Credits counted per recipient or per message: UNVERIFIED (tried mail-send, personalizations, pricing, help-center search). Readable by API: `GET /v3/user/credits` → `remain,total,overage,used,last_reset,next_reset,reset_frequency` (scope `user.credits.read`; https://www.twilio.com/docs/sendgrid/api-reference/users-api/retrieve-your-credit-balance). Scope of limits: account/subuser.

### Errors — HTTP

Body `{"errors":[{"field","message","help"}]}`. Sources: https://www.twilio.com/docs/sendgrid/api-reference/how-to-use-the-sendgrid-v3-api/errors , …/responses , support 18322114821403.

| Status | Class |
|---|---|
| 400 (all documented validation errors) | malformed |
| 401 "authorization grant is invalid, expired, or revoked" | auth |
| 401 **"Maximum credits exceeded"** | quota (check the message before marking the key bad) |
| 403 `From` does not match a verified Sender Identity | sender |
| 403 temporary block after repeated bad requests | throttled |
| 406 missing `Accept: application/json` | malformed |
| 429 `too many requests` | throttled |
| 451 data-residency restriction | policy |
| 500 | transient |
| perm-rcpt | asynchronous (`bounce`, `dropped`) |

`Retry-After`: UNVERIFIED (only `X-RateLimit-*` documented). Idempotency key: not offered (operation takes `Authorization` and `on-behalf-of` only).

### Errors — SMTP

Source: https://www.twilio.com/docs/sendgrid/for-developers/sending-email/smtp-errors-and-troubleshooting (mixes replies from SendGrid and from recipient servers).

| Reply | Class |
|---|---|
| 250 Queued | success |
| 403 not authorized to send from that address | sender |
| 421, 450 temporarily deferred; 451 temporary local problem | transient |
| 451 Authentication failed: Maximum credits exceeded | quota |
| 452 Too many recipients received this hour | throttled |
| 535 Authentication failed (https://support.sendgrid.com/hc/en-us/articles/17894803361819) | auth |
| 550 Unauthenticated senders not allowed | auth |
| 550 temporarily blocked, repeated bad requests | throttled |
| 550 mailbox unavailable, 551, 553 | perm-rcpt |
| 552 too large or mailbox full | malformed / perm-rcpt |
| 554 mail refused | policy |

### Webhooks (Event Webhook)

Sources: https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/event , …/getting-started-event-webhook , …/twilio-sendgrid-event-webhook-overview

| `event` | Meaning |
|---|---|
| `processed` | accepted by SendGrid |
| `dropped` | not sent (suppressed, invalid, unsubscribed, …); `reason` |
| `delivered` | recipient server accepted; `response` |
| `deferred` | deferral; `attempt`, `response` |
| `bounce` with `type: "bounce"` | hard bounce; `reason`, `status`, `bounce_classification` |
| `bounce` with `type: "blocked"` | soft bounce / block |
| `spamreport` | complaint (the reference list also writes "spam report"; the JSON example is `spamreport`) |
| `unsubscribe`, `group_unsubscribe`, `group_resubscribe` | subscription changes |
| `open`, `click` | engagement |

Body: JSON **array**, batched about every 30 s or at 768 KB per server. Fields: `email`, `event`, `timestamp`, `sg_event_id` (dedupe; may exceed 100 chars), `sg_message_id` (prefix = `X-Message-Id`; **absent on delayed bounces**; the doc sample for `deferred` has a leading space, so trim), `smtp-id`.

| Item | Value (https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/getting-started-event-webhook-security-features) |
|---|---|
| Headers | `X-Twilio-Email-Event-Webhook-Signature`, `X-Twilio-Email-Event-Webhook-Timestamp` (signing is opt-in) |
| Signed bytes | timestamp header bytes ‖ **raw** request body |
| Algorithm, encoding | ECDSA over SHA-256; signature base64 of ASN.1 DER `(r,s)` |
| Public key | base64 DER SubjectPublicKeyInfo, P-256 (from the official helper and its test key: https://github.com/sendgrid/sendgrid-go/tree/main/helpers/eventwebhook); `GET /v3/user/webhooks/event/settings/signed/{id}` → `public_key` |
| Alternative | OAuth 2.0 client credentials: SendGrid fetches a token from your token URL and sends it in `Authorization` |
| Replay window | not offered (none documented) |
| Retries | non-2xx retried with increasing intervals for up to 24 h per event; redirects not followed |

### Sender identity

| Call | Returns | Source |
|---|---|---|
| `GET /v3/verified_senders` | `results[].{from_email,verified,…}` (includes unverified) | https://www.twilio.com/docs/sendgrid/api-reference/sender-verification/get-all-verified-senders |
| `GET /v3/whitelabel/domains?limit&offset` | `[{domain,subdomain,valid,…}]` | https://www.twilio.com/docs/sendgrid/api-reference/domain-authentication/list-all-authenticated-domains |

Sender identity is mandatory (single sender or authenticated domain); subdomains do not inherit: https://www.twilio.com/docs/sendgrid/for-developers/sending-email/sender-identity

### Connection test (no mail)

`GET https://api.sendgrid.com/v3/scopes` with the key → `{"scopes":[…]}`; require `mail.send`. https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions/retrieve-a-list-of-scopes-for-which-this-user-has-access

---

## 6. Mailpit (local capture target)

### Version and image

| Item | Value | Source |
|---|---|---|
| Latest release | `v1.35.1`, published 2026-12-13 | https://github.com/axllent/mailpit/releases/tag/v1.35.1 |
| Image | `axllent/mailpit:v1.35.1` | https://hub.docker.com/r/axllent/mailpit/tags |
| Index digest | `sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721` | registry-1.docker.io manifest HEAD |
| linux/amd64 | `sha256:c77114b22db59fa1ce39612a85f000fd078fc518d8f75283310b7b08a54ade77` | Docker Hub tags API |
| linux/arm64 | `sha256:355d64f177084899473ceab987c08ba954639612ebb88dd593438e933154d0f9` | same |
| Ports, user | 8025 HTTP, 1025 SMTP, 1110 POP3; the Dockerfile declares no `USER` | https://github.com/axllent/mailpit/blob/v1.35.1/Dockerfile |

### Health

`GET /livez` → `200`; `GET /readyz` → `200`, or `503` if not ready or the database ping fails. Neither goes through the auth middleware; both live under the webroot. Image `HEALTHCHECK CMD ["/mailpit","readyz"]` (interval 15 s). https://mailpit.axllent.org/docs/integration/healthcheck/ , https://github.com/axllent/mailpit/blob/v1.35.1/server/server.go , Dockerfile

### HTTP send

| Item | Value | Source |
|---|---|---|
| Method, URL | `POST http://host:8025/api/v1/send` | https://github.com/axllent/mailpit/blob/v1.35.1/server/ui/api/v1/openapi.json |
| Auth | none by default. Basic auth via `MP_UI_AUTH_FILE`/`MP_UI_AUTH`, or send-only `MP_SEND_API_AUTH_FILE`/`MP_SEND_API_AUTH`/`MP_SEND_API_AUTH_ACCEPT_ANY` | https://mailpit.axllent.org/docs/configuration/http/ |
| Content type, body | `application/json`: `{"From":{"Email":"s@example.com"},"To":[{"Email":"r@example.com"}],"Subject":"s","Text":"b"}` (`Bcc` is a string array) | openapi.json |
| Success | `200` `{"ID":"…"}` (Mailpit database ID, not `Message-ID`) | openapi.json |
| Errors | `400`, `413` (too large), `503` with `Retry-After` (busy); body `{"Error":"…"}` | openapi.json |
| Raw MIME over HTTP | not offered (use SMTP) | openapi.json |

### SMTP

| Item | Value | Source |
|---|---|---|
| Listen, TLS | `[::]:1025`, plaintext by default; STARTTLS with `--smtp-tls-cert/--smtp-tls-key`; `--smtp-require-starttls`, `--smtp-require-tls` (implicit) | https://github.com/axllent/mailpit/blob/v1.35.1/config/config.go , cmd/root.go |
| AUTH | off by default. `--smtp-auth-file` (required auth) or `--smtp-auth-accept-any`; `PLAIN LOGIN` offered only inside TLS unless `--smtp-auth-allow-insecure`; CRAM-MD5 disabled. Auth without a TLS cert needs that flag. | internal/smtpd/main.go, config.go |
| EHLO | `SIZE 52428800`, `ENHANCEDSTATUSCODES`, `8BITMIME`, `SMTPUTF8` (+ `STARTTLS`, `AUTH`) | internal/smtpd/smtpd.go |
| Limits | 50 MiB (`--max-message-size`, `MP_MAX_MESSAGE_SIZE`; `552 5.3.4`), 100 recipients (`--smtp-max-recipients`; `452 4.5.3`), memory pressure `452 4.3.1` / `451 4.3.2` | config.go, smtpd.go |
| Reply | `250 2.0.0 Ok: queued as <database id>` | smtpd.go, main.go |
| Stored changes | `Return-Path` set to envelope sender; `Message-ID` added if missing; envelope recipients absent from headers are **added to `Bcc`** (so Bcc is visible: useful to assert the envelope) | internal/smtpd/main.go |

Source paths are relative to https://github.com/axllent/mailpit/tree/v1.35.1

### API and search

Source: openapi.json; https://mailpit.axllent.org/docs/usage/search-filters/

| Call | Notes |
|---|---|
| `GET /api/v1/messages?start=&limit=` | newest first; default limit 50; `{messages,messages_count,messages_unread,start,tags,total,unread}` |
| `GET /api/v1/search?query=&start=&limit=&tz=` | same shape; filters `to: from: cc: bcc: reply-to: addressed: subject: message-id: tag: is:read is:unread has:attachment has:inline is:tagged larger: smaller: before: after:`; `!` or `-` negates |
| `GET /api/v1/message/{id}` (`latest` allowed on `/raw`), `/raw`, `/headers`, `/part/{partID}` | summary/message fields include `ID`, `MessageID`, `From`, `To`, `Cc`, `Bcc`, `Subject`, `Size`, `Username` |
| `DELETE /api/v1/messages`, `DELETE /api/v1/search?query=` | cleanup |
| `GET /api/v1/info` | `Version`, counts |
| `GET/PUT /api/v1/chaos` (needs `--enable-chaos`) | inject SMTP errors 400–599 with probability on `Sender`, `Recipient`, `Authentication` |

### Not applicable

| Field | Status | Source |
|---|---|---|
| OAuth | not offered | config / docs above |
| Quotas, rate headers, quota API, idempotency key | not offered (only the size/recipient limits above) | openapi.json |
| Delivery/bounce/complaint webhooks, signatures, retries | not offered. `--webhook-url` posts on **new message** only, unsigned (`--webhook-limit`). | cmd/root.go |
| Sender identity API | not offered | openapi.json |

### Connection test (no mail)

`GET /readyz` or `GET /api/v1/info` (auth if configured); SMTP `EHLO` + `QUIT`.

---

## Capability table

| Capability | Gmail / Workspace | Microsoft 365 | Amazon SES | Mailgun | SendGrid | Mailpit |
|---|---|---|---|---|---|---|
| HTTP send success | 200 | 202 | 200 | 200 | 202 | 200 |
| ID returned on HTTP send | internal `id` | none (draft+send for IDs) | `MessageId` | `id` (Message-ID) | `X-Message-Id` header | database `ID` |
| Raw MIME over HTTP | yes, 35 MiB | yes, ~3 MB effective | yes, 40 MB encoded | yes, 25 MB | no | no |
| Separate envelope over HTTP | no | no | recipients + source/feedback | recipients only | recipients (`personalizations`) | no |
| Mailculvert Bcc safety over HTTP raw | UNVERIFIED | UNVERIFIED | via `Destination`, omit header | via `to`, omit header | n/a | n/a |
| SMTP | 465/587 (relay +25) | 587/25 | 25/587/2587, 465/2465 | 25/587/2525, 465 | 25/587/2525, 465 | 1025 |
| SMTP auth for Mailculvert | XOAUTH2 / app password | XOAUTH2 (Basic ending) | derived password | domain credential | `apikey` + key | none / any |
| OAuth app-only option | service account + delegation | client credentials | n/a (SigV4) | no | no | no |
| Max recipients / message | API 500, SMTP 100 | 500 (Graph), ≤1000 configured | 50 | 1,000 | 1,000 | 100 |
| Idempotency key | no | no | no | no | no | no |
| Backoff signal | retry time in error (header UNVERIFIED) | `Retry-After` (Graph) | none documented | `X-RateLimit-Reset` ms | `X-RateLimit-Reset` s | `Retry-After` on 503 |
| Quota readable by API | no | no | yes (`GetAccount`) | custom limit only | yes (`/v3/user/credits`) | no |
| Quota unit | messages and recipients | recipients/day, messages/min | recipients | UNVERIFIED | UNVERIFIED | n/a |
| Delivery webhooks | no | no | yes (SNS) | yes | yes | no |
| Webhook auth | n/a | n/a | RSA (SHA1/SHA256) over fields | HMAC-SHA256 over timestamp+token | ECDSA P-256 over timestamp+body | n/a |
| Sender list API | send-as list | domains, addresses | identities | domains | senders, domains | no |
| No-send test | token refresh / getProfile (wider scope) | token only / SMTP AUTH | `GetAccount` | `GET /v4/domains/{name}` | `GET /v3/scopes` | `/readyz` |
| Regions | global | global + national clouds | per region | US / EU / AU | global / EU | local |
