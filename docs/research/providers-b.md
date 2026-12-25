# Providers B: Resend, Brevo, Postmark, Mailjet, SMTP2GO, MailerSend

Date checked: 2026-12-25.

Legend:
- `UNVERIFIED`: not confirmed in a primary source; what was tried is stated.
- `not offered`: absent from the cited primary source (API schema, field list or docs index), or stated as unsupported.
- `[INFERENCE]`: deduced from cited facts, not stated by the vendor.
- "EHLO probe": live `EHLO` / `STARTTLS` / `QUIT` against the vendor host on the date above. No AUTH, no mail.
- "Mailculvert class": `throttled`, `quota_exhausted`, `auth_failure`, `transient`, `permanent_recipient`, `sender_rejection`, `malformed`, `policy_denial`.

---

## 1. Resend

### HTTP send

| Item | Value | Source |
|---|---|---|
| Request | `POST https://api.resend.com/emails`. One base URL; sending region is a property of the domain (`us-east-1`, `eu-west-1`, `sa-east-1`, `ap-northeast-1`). | https://resend.com/docs/api-reference/introduction.md , https://resend.com/docs/dashboard/domains/regions.md |
| Auth | `Authorization: Bearer <API_KEY>` | https://resend.com/docs/api-reference/introduction.md |
| Required header | `User-Agent`. Without it: `403`, error code `1010`. | https://resend.com/docs/api-reference/introduction.md |
| Content type | `application/json` | https://resend.com/docs/api-reference/emails/send-email.md |
| Minimal body | `{"from":"a@example.com","to":["b@example.net"],"subject":"s","text":"t"}` | https://resend.com/docs/api-reference/emails/send-email.md |
| Success | `200`, `{"id":"49a3999c-0ce1-4ea6-ab68-afcd6dc2e794"}`. Message ID = `id`. | https://resend.com/docs/api-reference/emails/send-email.md |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| HTTP endpoint, encoding | not offered (JSON fields only; no raw endpoint in API index) | https://resend.com/docs/llms.txt |
| Path for MIME | SMTP only | https://resend.com/docs/send-with-smtp.md |
| Size limit | 40 MB per email after Base64; SMTP `SIZE 41943040` | https://resend.com/docs/dashboard/emails/attachments.md , EHLO probe smtp.resend.com |
| Rewrites / strips | UNVERIFIED (SMTP page and custom-headers page state none). `Resend-Idempotency-Key` header is interpreted. Blocked attachment extensions apply. | https://resend.com/docs/send-with-smtp.md , https://resend.com/docs/knowledge-base/what-attachment-types-are-not-supported.md |
| Envelope sender separate | UNVERIFIED whether `MAIL FROM` is preserved. Return-Path defaults to subdomain `send` of the verified domain, fixed at domain creation (`custom_return_path`). | https://resend.com/docs/dashboard/domains/custom-return-path.md |
| Recipient list separate | UNVERIFIED for SMTP `RCPT TO` vs headers. HTTP JSON has separate `to`/`cc`/`bcc` but no raw MIME. | https://resend.com/docs/send-with-smtp.md |
| Bcc private | JSON `bcc` field exists. SMTP behaviour with envelope-only recipients: UNVERIFIED. | https://resend.com/docs/api-reference/emails/send-email.md |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `smtp.resend.com` | https://resend.com/docs/send-with-smtp.md |
| Ports / TLS | implicit TLS: 465, 2465. STARTTLS: 25, 587, 2587. | https://resend.com/docs/send-with-smtp.md |
| Auth mechanisms | `PLAIN LOGIN` | EHLO probe 587, 465 |
| Username / password | `resend` / API key | https://resend.com/docs/send-with-smtp.md |
| EHLO extensions | `PIPELINING 8BITMIME SMTPUTF8 SIZE 41943040` | EHLO probe |

### Limits

| Item | Value | Source |
|---|---|---|
| Recipients per message | `to` max 50. Separate or combined limit for `cc`/`bcc`: UNVERIFIED (send page states only `to`). | https://resend.com/docs/api-reference/emails/send-email.md |
| Size | 40 MB | https://resend.com/docs/dashboard/emails/attachments.md |
| Rate | 10 req/s per **team**, shared by all keys, API and SMTP; per-second window, no burst; raisable on request | https://resend.com/docs/knowledge-base/account-quotas-and-limits.md , https://resend.com/docs/send-with-smtp.md |
| Free quota | 100/day and 3,000/month. Sent **and received** count. Day = UTC calendar day. | https://resend.com/docs/knowledge-base/account-quotas-and-limits.md |
| Paid quota | monthly only. Pay-as-you-go overage off by default; cap default 400% of quota (settable 100-1000%). | same |
| Counting unit | per recipient (each To/CC/BCC counts) | same |
| Scope | team | same |
| Readable by header | `x-resend-daily-quota` (**used**, free plan only), `x-resend-monthly-quota` (**used**) | https://resend.com/docs/api-reference/rate-limit.md |
| Rate headers | `ratelimit-limit`, `ratelimit-remaining`, `ratelimit-reset` (s), `retry-after` (s) | same |
| Readable by API | plan limit/remaining endpoint: UNVERIFIED (none in API index) | https://resend.com/docs/llms.txt |

### Errors

Source for all rows: https://resend.com/docs/api-reference/errors.md

| HTTP | `name` | Mailculvert class |
|---|---|---|
| 429 | `rate_limit_exceeded` | throttled |
| 429 | `daily_quota_exceeded`, `monthly_quota_exceeded` | quota_exhausted |
| 401 | `missing_api_key`; `validation_error` "API key is invalid" (send endpoints); `restricted_api_key` (send-only key on other endpoint) | auth_failure |
| 400 | `validation_error` "API key is invalid" (non-send endpoints) | auth_failure |
| 403 | `restricted_api_key` "not active"; `suspended_api_key`; `invalid_permission` | auth_failure |
| 403 | `validation_error` "domain is not verified" | sender_rejection |
| 403 | `validation_error` "only send testing emails to your own email address" | policy_denial |
| 403 | code `1010` (missing `User-Agent`) | malformed |
| 400, 422 | other `validation_error`, `invalid_idempotency_key`, `invalid_attachment`, `invalid_parameter`, `missing_required_field`, `missing_required_parameter` | malformed |
| 404, 405 | `not_found`, `method_not_allowed` | malformed |
| 409 | `concurrent_idempotent_requests` | transient (retry same key) |
| 409 | `invalid_idempotent_request` (same key, different body) | malformed |
| 500, 503 | `application_error`, `service_unavailable` | transient |
| (async) | `email.bounced` `Permanent`, `email.suppressed` | permanent_recipient |

| Item | Value | Source |
|---|---|---|
| Retry-After | yes, `retry-after` seconds | https://resend.com/docs/api-reference/rate-limit.md |
| Idempotency | header `Idempotency-Key` (SMTP: message header `Resend-Idempotency-Key`), 1-256 chars, retained 24 h. Endpoints: send, batch, inbox send/reply/forward. Replay returns the original response. | https://resend.com/docs/dashboard/emails/idempotency-keys.md |

### Webhooks

Events (source: https://resend.com/docs/webhooks/event-types.md):

| `type` | Meaning |
|---|---|
| `email.sent` | API accepted; delivery pending |
| `email.delivered` | recipient MTA accepted |
| `email.delivery_delayed` | deferral |
| `email.bounced` | permanent rejection (hard). `data.bounce.type` values `Permanent`, `Transient`, `Undetermined` (https://resend.com/docs/dashboard/emails/email-bounces.md); payload reference also gives `Temporary` as an example (https://resend.com/docs/webhooks/emails/bounced.md) |
| `email.complained` | delivered, then marked spam |
| `email.suppressed` | not sent: suppression list |
| `email.failed` | send failed (`data.failed.reason`, e.g. `reached_daily_quota`) |
| `email.scheduled`, `email.opened`, `email.clicked`, `email.received` | as named |
| unsubscribe | not offered as an email event (`contact.updated` / `suppression.added` exist) |

| Item | Value | Source |
|---|---|---|
| Upstream ID | `data.email_id` (= send response `id`). `data.message_id` is the RFC Message-ID; absent on scheduled/failed/suppressed. | https://resend.com/docs/webhooks/emails/bounced.md |
| Recipient | `data.to[]` | same |
| Other fields | `type`, `created_at`, `data.bounce.{type,subType,message,diagnosticCode[]}` | same |
| Signature headers | `svix-id`, `svix-timestamp` (Unix s), `svix-signature` = space-delimited list of `v1,<base64>` | https://docs.svix.com/receiving/verifying-payloads/how-manual , https://resend.com/docs/webhooks/verify-webhooks-requests.md |
| Signed string | `{svix-id}.{svix-timestamp}.{raw body}` | https://docs.svix.com/receiving/verifying-payloads/how-manual |
| Algorithm | HMAC-SHA256, base64 output, constant-time compare against any `v1` entry | same |
| Key | base64-decode of the signing secret after `whsec_`. Secret from dashboard or webhook create/get/list (`signing_secret`). | same , https://resend.com/docs/api-reference/webhooks/create-webhook.md |
| Test vector (recomputed, matches) | secret `whsec_plJ3nmyCDGBKInavdOK15jsl`, id `msg_loFOjxBNrRLzqYUf`, ts `1731705121`, body `{"event_type":"ping","data":{"success":true}}` → `v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=` | https://docs.svix.com/receiving/verifying-payloads/how-manual |
| Replay window | Resend states none. Svix/Standard Webhooks libraries use ±5 min. Dedupe on `svix-id` (stable across retries). | https://raw.githubusercontent.com/standard-webhooks/standard-webhooks/main/libraries/rust/src/lib.rs (`TOLERANCE_IN_SECONDS = 5*60`) |
| Retry | non-200: immediately, 5 s, 5 min, 30 min, 2 h, 5 h, 10 h, 10 h. Persistently failing endpoint is auto-disabled. Manual replay. | https://resend.com/docs/webhooks/retries-and-replays.md |
| Endpoint count | Free 1, Pro 5, Scale 10 | https://resend.com/pricing.md |

### Sender identity

| Item | Value | Source |
|---|---|---|
| List domains | `GET https://api.resend.com/domains?limit=100` (cursor `after`; needs full-access key) → `data[].{id,name,status,region,capabilities.sending}` | https://resend.com/docs/api-reference/domains/list-domains.md |
| Detail / verify | `GET /domains/{id}` (`records[].status`), `POST /domains/{id}/verify` | https://resend.com/docs/api-reference/domains/get-domain.md , https://resend.com/docs/api-reference/domains/verify-domain.md |
| Single-address senders | not offered (domain-based) | https://resend.com/docs/llms.txt |

### Connection test (no mail)

| Item | Value | Source |
|---|---|---|
| Full-access key | `GET /domains?limit=1` → 200 | https://resend.com/docs/api-reference/domains/list-domains.md |
| Sending-access key | same call returns `401 restricted_api_key`: key is recognised [INFERENCE]; bad key is `validation_error` "API key is invalid". Or SMTP `EHLO`, `AUTH`, `QUIT`. | https://resend.com/docs/dashboard/api-keys/permissions.md , https://resend.com/docs/api-reference/errors.md |

### Pricing (read 2026-12-25, USD, monthly billing only)

Source: https://resend.com/pricing.md

| Plan | Price/month | Included/month | Overage per 1,000 |
|---|---|---|---|
| Free | $0 | 3,000 (100/day) | none |
| Pro | $20 | 50,000 | $0.90 |
| Pro | $35 | 100,000 | $0.90 |
| Scale | $90 | 100,000 | $0.90 |
| Scale | $160 | 200,000 | $0.80 |
| Scale | $350 | 500,000 | $0.70 |
| Scale | $650 | 1,000,000 | $0.65 |
| Scale | $825 | 1,500,000 | $0.52 |
| Scale | $1,150 | 2,500,000 | $0.46 |
| Enterprise | custom | custom | custom |

Overage billed in blocks of 1,000.

---

## 2. Brevo

### HTTP send

| Item | Value | Source |
|---|---|---|
| Request | `POST https://api.brevo.com/v3/smtp/email` (no regional hosts listed) | https://developers.brevo.com/reference/send-transac-email.md |
| Auth | header `api-key: xkeysib-...` (or OAuth2 `Authorization: Bearer`) | same , https://developers.brevo.com/docs/authentication-schemes/llms.txt |
| Content type | `application/json` (else `406`) | https://developers.brevo.com/docs/how-it-works.md |
| Minimal body | `{"sender":{"email":"a@example.com"},"to":[{"email":"b@example.net"}],"subject":"s","textContent":"t"}` | https://developers.brevo.com/reference/send-transac-email.md |
| Success | `201` `{"messageId":"<201798300811.5787683@relay.domain.com>"}`; batch (`messageVersions`) → `messageIds[]`; scheduled → `202` | same |
| Dry run | body `headers: {"X-Sib-Sandbox":"drop"}` → `201`, nothing sent or logged | https://developers.brevo.com/docs/using-sandbox-mode.md |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| HTTP endpoint, encoding | not offered (request schema has no raw field) | https://developers.brevo.com/openapi/email-api.json |
| Path for MIME | SMTP only | https://developers.brevo.com/docs/smtp-integration.md |
| Size limit | 20 MB including content and attachments; SMTP `SIZE 20971520` | https://help.brevo.com/hc/en-us/articles/4402811730962 , EHLO probe |
| Rewrites / strips | JSON: standard headers not supported; custom header names are converted to Title-Case. SMTP rewrite behaviour: UNVERIFIED (SMTP page and help article state none). | https://developers.brevo.com/reference/send-transac-email.md |
| Envelope sender separate | UNVERIFIED (tried SMTP docs, help articles 7924908994450 and 360001005870) | https://developers.brevo.com/docs/smtp-integration.md |
| Recipient list separate / Bcc private | HTTP has `bcc[]` but no raw MIME. SMTP envelope-only recipient handling: UNVERIFIED. | https://developers.brevo.com/reference/send-transac-email.md |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `smtp-relay.brevo.com` | https://developers.brevo.com/reference/get-account.md , EHLO probe |
| Ports / TLS | 587 and 2525 plain with `STARTTLS` advertised; 465 implicit TLS | https://developers.brevo.com/docs/smtp-integration.md , EHLO probe 587, 465 |
| Auth mechanisms | `PLAIN LOGIN CRAM-MD5` | EHLO probe |
| Username / password | SMTP login (`relay.data.userName` in `GET /v3/account`) / **SMTP key**, not API key | https://developers.brevo.com/reference/get-account.md , https://developers.brevo.com/docs/smtp-integration.md |
| EHLO extensions | `PIPELINING 8BITMIME ENHANCEDSTATUSCODES CHUNKING SIZE 20971520` | EHLO probe |

### Limits

| Item | Value | Source |
|---|---|---|
| Recipients per message | 99 total across to+cc+bcc | https://developers.brevo.com/docs/other-common-questions.md |
| Batch | 1,000 versions and 2,000 recipients per request; 99 recipients per version | https://developers.brevo.com/docs/batch-send-transactional-emails.md |
| Size | 20 MB; attachment guidance "less than 4MB" | https://help.brevo.com/hc/en-us/articles/4402811730962 |
| Rate (`POST /v3/smtp/email`) | General 1,000 req/s; Professional/Enterprise advanced 2,000; Enterprise extended 6,000 | https://developers.brevo.com/docs/api-limits |
| Rate (`/v3/account`, `/v3/senders`) | "all other endpoints": 100 req/**hour** (General) | same |
| Free quota | 300/day. Past it, up to 1,000 more transactional emails are **held in a retry queue**; beyond that not delivered. API response for queued/dropped: UNVERIFIED. | https://help.brevo.com/hc/en-us/articles/208580669 |
| Paid ceilings | Starter ≤100,000/month, Standard ≤500,000, Professional ≤10 M | https://help.brevo.com/hc/en-us/articles/8292912279954 |
| Counting unit | per recipient ("one credit equals one email sent to one contact") | https://help.brevo.com/hc/en-us/articles/4409354969746 |
| Scope | account; per-API-key limits UNVERIFIED (rate page speaks only of account types) | https://developers.brevo.com/docs/api-limits |
| Readable by API | `GET /v3/account` → `plan[].{type: free\|subscription\|payAsYouGo\|sms, creditsType:"sendLimit", credits (remaining), startDate, endDate}` | https://developers.brevo.com/reference/get-account.md |
| Rate headers | `x-sib-ratelimit-limit`, `x-sib-ratelimit-remaining`, `x-sib-ratelimit-reset` (seconds) | https://developers.brevo.com/docs/limit-headers.md |
| Quota header | UNVERIFIED (none documented) | same |

### Errors

Error body: `{"code":"...","message":"..."}`. Sources: https://developers.brevo.com/docs/how-it-works.md , https://developers.brevo.com/reference/send-transac-email.md

| HTTP | `code` | Mailculvert class |
|---|---|---|
| 401 | `unauthorized` | auth_failure |
| 402 | `not_enough_credits` (account needs activation or credits) | quota_exhausted |
| 403 | `permission_denied` | policy_denial |
| UNVERIFIED | `account_under_validation` | policy_denial |
| 429 | (rate limit) | throttled |
| 400 | `invalid_parameter`, `missing_parameter`, `out_of_range`, `bad_request` | malformed |
| 404, 405, 406 | `document_not_found`, `method_not_allowed` | malformed |
| 400 | `duplicate_parameter` on reused `idempotencyKey` | already accepted: do not resend. The code is generic; match only when a key was sent. |
| — | `duplicate_request` ("identical request submitted too frequently") | throttled [INFERENCE] |
| 5xx | not in vendor table | transient [INFERENCE] |
| sender not verified | code UNVERIFIED (senders must be registered and verified: https://developers.brevo.com/docs/send-a-transactional-email/llms.txt) | sender_rejection |
| (async) | `hard_bounce`, `invalid_email`, `blocked` | permanent_recipient |
| SMTP reply codes | UNVERIFIED (none published in SMTP docs) | — |

| Item | Value | Source |
|---|---|---|
| Retry-After | UNVERIFIED (only `x-sib-ratelimit-reset` documented) | https://developers.brevo.com/docs/limit-headers.md |
| Idempotency | **body** field `headers.idempotencyKey` (UUID), TTL **30 minutes**; reuse → `duplicate_parameter`, not processed. Documented on the batch page; its example is a single send. Send schema example spells it `IdempotencyKey`; test which spelling is honoured. | https://developers.brevo.com/docs/heterogenous-versions-batch-emails.md , https://developers.brevo.com/reference/send-transac-email.md |

### Webhooks

| Payload `event` | Create-webhook name | Meaning |
|---|---|---|
| `request` | `sent` / `request` | sent |
| `delivered` | `delivered` | delivered |
| `soft_bounce` | `softBounce` | soft bounce |
| `hard_bounce` | `hardBounce` | hard bounce |
| `deferred` | `deferred` | deferral |
| `spam` | `spam` | complaint |
| `unsubscribed` | `unsubscribed` | unsubscribe |
| `blocked` | `blocked` | blocked |
| `invalid_email` | `invalid` | invalid address |
| `error` (page table says `error`; its JSON sample shows `invalid_email`) | — | error |
| `opened`, `unique_opened`, `click`, `proxy_open`, `unique_proxy_open` | `opened`, `uniqueOpened`, `click` | engagement |

Sources: https://developers.brevo.com/docs/transactional-webhooks.md , https://developers.brevo.com/reference/create-webhook.md

| Item | Value | Source |
|---|---|---|
| Upstream ID | `message-id`. Samples show it both with and without `<>`: normalise. `id` is the **webhook** ID. | https://developers.brevo.com/docs/transactional-webhooks.md , https://developers.brevo.com/docs/how-to-use-webhooks |
| Recipient | `email` | same |
| Other fields | `ts_event`, `ts_epoch` (UTC), `date` (CET/CEST), `reason`, `tags`, `X-Mailin-custom` | https://developers.brevo.com/docs/transactional-webhooks.md |
| Signature | payloads unsigned | https://developers.brevo.com/docs/secured-webhooks.md |
| Alternatives | basic auth in URL; `auth:{"type":"bearer","token":...}`; custom `headers:[{key,value}]`; IP allowlist `1.179.112.0/20`, `172.246.240.0/20` | same , https://help.brevo.com/hc/en-us/articles/15127404548498 |
| Replay protection | not offered | https://developers.brevo.com/docs/secured-webhooks.md |
| Retry | 4 retries after 10 min, 1 h, 2 h, 8 h. **Any 4xx except 429, and any 5xx, stops retries and discards the event.** Unresponsive server: paused 10 min, resumed. | https://developers.brevo.com/docs/retry-mechanism.md |
| Conflict | help article speaks of events discarded "after 24 hours of retries" | https://help.brevo.com/hc/en-us/articles/27824932835474 |
| Batching | `batched: true` on create | https://developers.brevo.com/reference/create-webhook.md |

### Sender identity

| Item | Value | Source |
|---|---|---|
| Senders | `GET https://api.brevo.com/v3/senders` → `senders[].{id,email,name,active,ips[]}` | https://developers.brevo.com/reference/get-senders.md |
| Domains | `GET /v3/senders/domains` → `domains[].{id,domain_name,verified,authenticated}` | https://developers.brevo.com/reference/get-domains.md |
| Domain detail | `GET /v3/senders/domains/{domainName}` → `verified`, `authenticated`, `dns_records` | https://developers.brevo.com/docs/domain-authentication-and-verification.md |

### Connection test (no mail)

| Item | Value | Source |
|---|---|---|
| Call | `GET https://api.brevo.com/v3/account` with `api-key` → 200 (also returns quota and SMTP login). 100 req/h budget. | https://developers.brevo.com/reference/get-account.md |
| Caveat | "Authorized IPs" security setting can reject a valid key from an unlisted IP | https://developers.brevo.com/docs/ip-security.md |

### Pricing (read 2026-12-25, USD)

| Plan | Price | Included/month | Overage | Source |
|---|---|---|---|---|
| Free | $0 | 300/day | none (retry queue) | https://help.brevo.com/hc/en-us/articles/208580669 |
| Starter | from $9/month ($97/year) | from 5,000 | UNVERIFIED | https://www.brevo.com/pricing/ |
| Standard | from $18/month ($194/year) | from 5,000 | UNVERIFIED | same |
| Professional | from $499/month ($5,389/year) | from 150,000 | UNVERIFIED | same |
| Enterprise | custom | custom | custom | https://help.brevo.com/hc/en-us/articles/208589409 |
| Prepaid credits | UNVERIFIED (price shown only in account / interactive slider); never expire; added on top of plan | 1 credit = 1 email | n/a | https://help.brevo.com/hc/en-us/articles/4409354969746 |

Prices for tiers above the entry volume: UNVERIFIED (pricing page slider not extractable).

---

## 3. Postmark

### HTTP send

| Item | Value | Source |
|---|---|---|
| Request | `POST https://api.postmarkapp.com/email` (one base URL); batch `/email/batch` (≤500) | https://postmarkapp.com/developer/api/email-api |
| Auth | `X-Postmark-Server-Token: <server token>` (account-level endpoints: `X-Postmark-Account-Token`) | https://postmarkapp.com/developer/api/overview |
| Content type | `Content-Type: application/json` and `Accept: application/json`, both required | https://postmarkapp.com/developer/api/email-api |
| Minimal body | `{"From":"a@example.com","To":"b@example.net","Subject":"s","TextBody":"t","MessageStream":"outbound"}` | same |
| Success | `200` `{"To":..,"SubmittedAt":..,"MessageID":"0a129aee-e1cd-480d-b08d-4f48548ff48d","ErrorCode":0,"Message":"OK"}`. ID = `MessageID`. Batch: `200` with per-item `ErrorCode`. | same , https://postmarkapp.com/developer/api/overview |
| Test token | `POSTMARK_API_TEST` as server token validates without delivering | https://postmarkapp.com/developer/api/overview |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| HTTP endpoint, encoding | not offered (field list has no raw input) | https://postmarkapp.com/developer/api/email-api |
| Path for MIME | SMTP | https://postmarkapp.com/developer/user-guide/send-email-with-smtp |
| Size limit | 10 MB total message incl. attachments; TextBody/HtmlBody 5 MB each; batch payload 50 MB. SMTP EHLO advertises `SIZE 20480000`; enforce 10 MB. | https://postmarkapp.com/support/article/1056-what-are-the-attachment-and-email-size-limits , EHLO probe |
| Rewrites | SMTP replaces `Message-ID` unless header `X-PM-KeepID: true`. Consumed control headers: `X-PM-Message-Stream`, `X-PM-Tag`, `X-PM-Metadata-*`, `X-PM-KeepID`. Other stripping: UNVERIFIED. | https://postmarkapp.com/developer/user-guide/send-email-with-smtp |
| SMTP validation | **Accept-then-validate**: SMTP returns success, rejection appears later as bounce type `SMTPApiError` | same |
| Envelope sender separate | UNVERIFIED for SMTP. Return-Path is a per-domain Postmark setting (`ReturnPathDomain`). | https://postmarkapp.com/developer/api/domains-api |
| Recipient list / Bcc | SMTP: recipients not submitted in one transaction become separate messages. Handling of `RCPT TO` absent from headers: UNVERIFIED. HTTP has a `Bcc` field. | https://postmarkapp.com/developer/user-guide/send-email-with-smtp |

### SMTP

| Item | Value | Source |
|---|---|---|
| Hosts | `smtp.postmarkapp.com` (transactional), `smtp-broadcasts.postmarkapp.com` (broadcast); routed to nearest AWS region | https://postmarkapp.com/developer/user-guide/send-email-with-smtp |
| Ports / TLS | 25, 2525, 587; STARTTLS (no implicit-TLS port documented) | same |
| Auth mechanisms | `PLAIN LOGIN CRAM-MD5 DIGEST-MD5` | same , EHLO probe |
| Username / password | Server API token as **both** (stream via header `X-PM-Message-Stream`), or SMTP Token Access Key / Secret Key (bound to one stream) | same |
| EHLO extensions | `PIPELINING SIZE 20480000 ENHANCEDSTATUSCODES 8BITMIME DSN` | EHLO probe |
| SMTP toggle | enabled/disabled per server | https://postmarkapp.com/developer/user-guide/send-email-with-smtp |

### Limits

| Item | Value | Source |
|---|---|---|
| Recipients per message | 50 combined To+Cc+Bcc; address ≤254 chars; subject ≤2,000 | https://postmarkapp.com/developer/api/email-api |
| Size | 10 MB | https://postmarkapp.com/support/article/1056-what-are-the-attachment-and-email-size-limits |
| Rate | `429` exists; figures UNVERIFIED (not published on overview or email API pages) | https://postmarkapp.com/developer/api/overview |
| Daily quota | none | https://postmarkapp.com/support/article/does-postmark-have-a-daily-send-limit |
| Monthly quota | by plan; Free 100/month, no overage | https://postmarkapp.com/support/article/1285-pricing-billing-faq |
| Counting unit | per recipient (each Cc/Bcc counts); inbound and sandbox messages count too | https://postmarkapp.com/support/article/1107-how-does-monthly-pricing-work |
| Scope | plan per account; tokens per server / stream | https://postmarkapp.com/support/article/1285-pricing-billing-faq , https://postmarkapp.com/developer/api/overview |
| Readable quota | remaining/limit: UNVERIFIED (Stats API gives sent counts only) | https://postmarkapp.com/developer/api/stats-api |
| Headers | `X-PM-ApiErrorCode` echoes `ErrorCode`; no quota or rate headers documented | https://postmarkapp.com/developer/api/overview |

### Errors

Body: `{"ErrorCode":n,"Message":"..."}`. Source: https://postmarkapp.com/developer/api/overview

| HTTP | ErrorCode | Mailculvert class |
|---|---|---|
| 401 | 10 | auth_failure |
| 429 | — | throttled |
| 503 | 100 (maintenance) | transient |
| 500 | 101 | transient (vendor: "in most cases the message is lost") |
| 422 | 406 inactive recipient | permanent_recipient |
| 422 | 300, 402, 403 | malformed |
| 422 | 411 attachment type not allowed; 410 batch >500 | malformed |
| 422 | 412 pending account: recipients must share From domain; 413 account not approved | policy_denial |
| 422 | 422 invalid server/account | auth_failure |
| 422 | 1235 stream missing, 1236 unsupported stream type | malformed (configuration) |
| 422 | 1480 IP not allowed | policy_denial |
| 413 | payload too large | malformed |
| 415 | missing request headers | malformed |
| sender signature missing/unconfirmed | code UNVERIFIED: current official table lists none (community libraries cite 400/401; 405 for no credits). Not in postmark.js error classes either. | sender_rejection / quota_exhausted |
| monthly limit reached on Free | API signal UNVERIFIED | quota_exhausted |

| Item | Value | Source |
|---|---|---|
| Retry-After | UNVERIFIED (not mentioned) | https://postmarkapp.com/developer/api/overview |
| Idempotency | not offered | https://postmarkapp.com/support/article/what-is-an-idempotency-key |

### Webhooks

| `RecordType` | Meaning | Recipient field |
|---|---|---|
| `Delivery` | delivered | `Recipient` |
| `Bounce` | `Type`: `HardBounce`(1), `Transient`(2, delayed/undeliverable), `SoftBounce`(4096), `DnsError`(256), `Blocked`(100006), `BadEmailAddress`(100000), `SMTPApiError`(100007), `DMARCPolicy`(100009), `Unsubscribe`(16), `AutoResponder`(64), others | `Email` |
| `SpamComplaint` | complaint | `Email` |
| `SubscriptionChange` | suppression added/removed: `SuppressSending`, `SuppressionReason` (e.g. `HardBounce`), `Origin` (e.g. `Recipient`) | `Recipient` |
| `Open`, `Click` | engagement | — |
| deferral | no dedicated event; `Bounce` `Transient` | `Email` |

Sources: https://postmarkapp.com/developer/webhooks/delivery-webhook , https://postmarkapp.com/developer/webhooks/bounce-webhook , https://postmarkapp.com/developer/webhooks/spam-complaint-webhook , https://postmarkapp.com/developer/webhooks/subscription-change-webhook , https://postmarkapp.com/developer/api/bounce-api

| Item | Value | Source |
|---|---|---|
| Upstream ID | `MessageID` | webhook pages above |
| SMTP API errors | enable per server: `PUT https://api.postmarkapp.com/servers/{id}` `{"EnableSmtpApiErrorHooks":true}` (account token) | https://postmarkapp.com/developer/webhooks/smtp-api-error |
| Signature | unsigned ("Postmark doesn't sign webhooks") | https://postmarkapp.com/developer/webhooks/webhooks-overview |
| Alternatives | HTTP Basic (URL userinfo or `HttpAuth`), `HttpHeaders[]`, IP allowlist `3.134.147.250`, `50.31.156.6`, `50.31.156.77`, `18.217.206.57` | https://postmarkapp.com/developer/api/webhooks-api , https://postmarkapp.com/support/article/800-ips-for-firewalls |
| Replay protection | not offered; dedupe on `X-PM-Webhook-Trace-Id` (stable across retries) / `MessageID` | https://postmarkapp.com/developer/webhooks/webhooks-overview |
| Retry | on 5xx, 408, 429, network/timeout: 1, 5, 10, 10, 10, 15 min. **Other 4xx: dropped.** Header `X-PM-Retries-Remaining`. Event type disabled after 48 h of total failure. Inbound webhooks differ. | same |
| Conflict | bounce page says "retries on any non-2xx" | https://postmarkapp.com/developer/webhooks/bounce-webhook |
| Registration | endpoint is test-POSTed per event type and must answer 200 (`?verify=false` to skip) | https://postmarkapp.com/developer/webhooks/webhooks-overview , https://postmarkapp.com/developer/api/overview (code 1364) |

### Sender identity

| Item | Value | Source |
|---|---|---|
| Signatures | `GET https://api.postmarkapp.com/senders?count=&offset=` (account token) → `SenderSignatures[].{ID,Domain,EmailAddress,Confirmed}` | https://postmarkapp.com/developer/api/signatures-api |
| Domains | `GET /domains?count=&offset=` (account token) → `Domains[].{ID,Name,DKIMVerified,ReturnPathDomainVerified}`; `PUT /domains/{id}/verifyDkim`, `/verifyReturnPath` | https://postmarkapp.com/developer/api/domains-api |

### Connection test (no mail)

| Item | Value | Source |
|---|---|---|
| Server token | `GET https://api.postmarkapp.com/server` → 200 (`SmtpApiActivated` tells whether SMTP is on; response also contains `ApiTokens`: do not log it) | https://postmarkapp.com/developer/api/server-api |
| Account token | `GET /senders?count=1&offset=0` | https://postmarkapp.com/developer/api/signatures-api |

### Pricing (read 2026-12-25, USD/month)

Source: https://postmarkapp.com/pricing

| Plan | Price | Included/month | Extra per 1,000 |
|---|---|---|---|
| Free | $0 | 100 | none |
| Basic | $15.00 | 10,000 | $1.80 |
| Pro | $16.50 | 10,000 | $1.30 |
| Platform | $18.00 | 10,000 | $1.20 |
| Higher volume tiers | UNVERIFIED (interactive slider) | | |
| Dedicated IP add-on | from $50 per IP, ≥300,000/month, Pro or higher | | |

---

## 4. Mailjet

### HTTP send

| Item | Value | Source |
|---|---|---|
| Request | `POST https://api.mailjet.com/v3.1/send` | https://dev.mailjet.com/_bundle/openapi/openapi-mailjet.yaml |
| US accounts | SDK READMEs: accounts on "US architecture" use `https://api.us.mailjet.com`. The name did **not resolve** on the check date: UNVERIFIED. Make the base URL configurable. | https://raw.githubusercontent.com/mailjet/mailjet-apiv3-go/master/README.md |
| Auth | HTTP Basic, user = API key, password = secret key | https://dev.mailjet.com/docs/email-api/email-api-overview/authentication.md |
| Content type | `application/json` | openapi |
| Minimal body | `{"Messages":[{"From":{"Email":"a@example.com"},"To":[{"Email":"b@example.net"}],"Subject":"s","TextPart":"t"}]}` | openapi |
| Success | `200` `{"Messages":[{"Status":"success","To":[{"Email":..,"MessageUUID":..,"MessageID":456,"MessageHref":..}],"Cc":[],"Bcc":[]}]}`. One `MessageID` (integer; use 64-bit) **per recipient**. | openapi , https://dev.mailjet.com/docs/email-api/send-api-v31/send-basic-email.md |
| Partial failure | a `400` can carry `Messages[]` with both `success` and `error` entries: parse every entry before retrying | openapi , https://dev.mailjet.com/docs/email-api/send-api-v31/send-api-errors.md |
| Dry run | top-level `"SandboxMode":true`: validates, no delivery, no IDs; does not guarantee sender authorization checks | openapi |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| HTTP endpoint, encoding | not offered (v3.1 message schema has no raw field) | https://dev.mailjet.com/_bundle/openapi/openapi-mailjet.yaml |
| Path for MIME | SMTP | https://dev.mailjet.com/docs/smtp-relay/smtp-overview.md |
| Size limit | 15 MB whole message, all plans; SMTP `SIZE 15728640` | https://documentation.mailjet.com/hc/en-us/articles/360043179773 , EHLO probe |
| Rewrites | SMTP control headers interpreted: `X-Mailjet-Campaign`, `X-Mailjet-DeduplicateCampaign`, `X-MJ-CustomID`, `X-MJ-EventPayload`, `X-Mailjet-TrackOpen/TrackClick`, `X-Mailjet-Prio`, `X-MJ-TemplateID`. JSON `Headers` forbids From, Sender, Subject, To, Cc, Bcc, Return-Path, Message-Id, Date, DKIM-Signature, Received, etc. SMTP stripping/rewriting: UNVERIFIED. | https://dev.mailjet.com/docs/smtp-relay/custom-headers.md , https://dev.mailjet.com/docs/email-api/send-api-v31/add-email-headers.md |
| Envelope sender / recipients / Bcc | HTTP: `From`, `Sender`, `To`, `Cc`, `Bcc` fields, no envelope object. SMTP `MAIL FROM` and envelope-only recipient handling: UNVERIFIED. | openapi , https://dev.mailjet.com/docs/smtp-relay/configuration.md |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `in-v3.mailjet.com` | https://dev.mailjet.com/docs/smtp-relay/configuration.md |
| Ports / TLS | 25, 80, 587, 588, 2525: TLS optional (STARTTLS). 465: implicit SSL. | same |
| Auth mechanisms | `PLAIN LOGIN DIGEST-MD5 CRAM-MD5` | EHLO probe |
| Username / password | API key / secret key | https://dev.mailjet.com/docs/smtp-relay/smtp-overview.md |
| EHLO extensions | `PIPELINING SIZE 15728640 ENHANCEDSTATUSCODES 8BITMIME SMTPUTF8 CHUNKING` | EHLO probe |

### Limits

| Item | Value | Source |
|---|---|---|
| Messages per call | 50 (v3.1) | openapi |
| Recipients per message | 50. v3.1 error `send-0015` speaks of the **total**; v3 says "To, Cc and Bcc can't exceed 50 Email addresses". Enforce 50 total. | https://dev.mailjet.com/docs/email-api/send-api-v31/send-api-errors.md , https://dev.mailjet.com/docs/email-api/send-api-v3/send-api-error.md |
| Other | Subject ≤255; `CustomID` ≤64; `Headers`/`Attachments` arrays ≤50 items | openapi , send-api-errors |
| Size | 15 MB | https://documentation.mailjet.com/hc/en-us/articles/360043179773 |
| Rate | `429`; figures not published | https://dev.mailjet.com/docs/email-api/email-api-overview/rate-limits.md |
| Free quota | 6,000/month and 200/calendar day. Over daily: **queued**, retained max 3 days, then permanently dropped. | https://documentation.mailjet.com/hc/en-us/articles/19154256993051 |
| Paid quota | no daily limit; monthly allowance; extra usage billed, cannot be disabled | https://documentation.mailjet.com/hc/en-us/articles/8625025643803 , https://documentation.mailjet.com/hc/en-us/articles/13710460449563 |
| Counting unit | "emails"; per-recipient UNVERIFIED (response issues one ID per recipient). Blocked and pre-blocked emails are billed. | https://documentation.mailjet.com/hc/en-us/articles/360046856653 |
| Scope | account; how sub-account keys share it: UNVERIFIED | https://documentation.mailjet.com/hc/en-us/articles/19154256993051 |
| Readable quota / headers | UNVERIFIED (searched OpenAPI for quota/credit: nothing; rate-limit page lists no headers) | openapi |

### Errors

Item shape: `{ErrorIdentifier, ErrorCode, StatusCode, ErrorMessage, ErrorRelatedTo[]}`. Source: https://dev.mailjet.com/docs/email-api/send-api-v31/send-api-errors.md , https://dev.mailjet.com/docs/email-api/email-api-overview/status-codes.md

| HTTP | ErrorCode | Mailculvert class |
|---|---|---|
| 401 | `mj-0015` bad credentials; `mj-0001` key suspended | auth_failure |
| 403 | `send-0006` no `Sender` permission, `send-0007` SenderID not validated, `send-0008` From not authorized | sender_rejection |
| 403 | other | auth_failure |
| 429 | — | throttled |
| 400 | `mj-0002`..`mj-0008`, `mj-0012`, `mj-0013` | malformed |
| 400 | `mj-0011` payload too large; `send-0015` too many recipients | malformed |
| 400 | `send-0003`, `-0004`, `-0010`, `-0011`, `-0012`, `-0016` | malformed |
| 500 | `ErrorIdentifier` only | transient |
| quota exhausted | no error code documented; free plan queues instead | quota_exhausted: UNVERIFIED |
| (async) | `bounce` with `hard_bounce:true`, `blocked` | permanent_recipient |
| (async) | `blocked` with `error_related_to` `spam`/`content` | policy_denial |
| SMTP reply codes | UNVERIFIED (none published) | — |

| Item | Value | Source |
|---|---|---|
| Retry-After | UNVERIFIED (vendor says exponential backoff + jitter) | https://dev.mailjet.com/docs/email-api/email-api-overview/rate-limits.md |
| Idempotency | not offered (no idempotency header or field in OpenAPI). `CustomID` only correlates. | openapi |

### Webhooks

| `event` | Meaning |
|---|---|
| `sent` | destination MTA accepted: this is "delivered" |
| `bounce` | `hard_bounce` true = permanent, false = soft; `blocked` true = recipient now blocked |
| `blocked` | not delivered; see `error_related_to`, `error` |
| `spam` | complaint (`source`) |
| `unsub` | unsubscribe (`mj_list_id`) |
| `open`, `click` | engagement |
| deferral | not offered |

Sources: https://dev.mailjet.com/docs/email-api/webhooks/event-types.md , https://dev.mailjet.com/docs/email-api/webhooks/values-for-errors.md

| Item | Value | Source |
|---|---|---|
| Upstream ID | `MessageID` (integer), `Message_GUID`; `CustomID`, `Payload` echo send values | event-types |
| Recipient | `email` | same |
| Other | `time` (Unix s), `comment`, `smtp_reply` (on `sent`), `mj_campaign_id`, `mj_contact_id` | same |
| Shape | single object; grouped events (`/eventcallbackurl` `"Version":2`) → JSON **array**. Accept both. | https://dev.mailjet.com/docs/email-api/webhooks/best-practices.md |
| Signature | none documented; vendor's only method is Basic auth in the URL. `User-Agent: Mailjet-EventAPI/1.0 (+https://dev.mailjet.com/docs/email-api/webhooks/webhooks-overview)` is not authentication. | https://dev.mailjet.com/docs/email-api/webhooks/webhooks-overview.md |
| Replay protection | not offered | same |
| Retry | any non-200 or timeout: every 30 s for up to 24 h. Backup URL via `IsBackup`; suspended URL reactivated by updating it. | same |

### Sender identity

| Item | Value | Source |
|---|---|---|
| Senders | `GET https://api.mailjet.com/v3/REST/sender` (`Status` e.g. `Active`/`Inactive`), `POST /v3/REST/sender/{id}/validate` | https://dev.mailjet.com/docs/email-api/senders-domains/sender-validation.md |
| Domains | `GET /v3/REST/dns` → `SPFStatus`, `DKIMStatus` (`Not checked`/`OK`/`Error`); `POST /v3/REST/dns/{id}/check` | https://dev.mailjet.com/docs/email-api/senders-domains/spf-dkim-validation.md |

### Connection test (no mail)

| Item | Value | Source |
|---|---|---|
| Call | `GET https://api.mailjet.com/v3/REST/sender` with Basic auth → 200 (or `/v3/REST/myprofile`) | openapi |
| Permission | any valid key pair [INFERENCE]; no per-endpoint scopes documented | https://dev.mailjet.com/docs/email-api/email-api-overview/authentication.md |

### Pricing (read 2026-12-25, USD, excl. VAT)

Sources: https://www.mailjet.com/pricing/ , https://documentation.mailjet.com/hc/en-us/articles/8625025643803

| Plan / volume | Monthly (annual billing, per month) | Extra per 1,000 |
|---|---|---|
| Free 6,000 (200/day) | $0 | none |
| Starter 8,000 | $9 ($8.10) | $2.58 |
| Essential 15,000 | $19 ($17.10) | $2.58 |
| Essential 50,000 | $40 ($36) | $1.52 |
| Premium 15,000 | $29 ($26.10) | $2.58 |
| Premium 50,000 | $59 ($53.10) | $1.52 |
| Premium 100,000 | $112 ($100.80) | $1.39 |
| Premium 250,000 | $265 ($238.50) | $1.25 |
| Premium 500,000 | $499 ($449.10) | $1.20 |

---

## 5. SMTP2GO

### HTTP send

| Item | Value | Source |
|---|---|---|
| Request | `POST {base}/email/send`; base: `https://api.smtp2go.com/v3` (geo-routed), `us-api`, `eu-api`, `eu2-api` (EEA only), `au-api` `.smtp2go.com/v3` | https://developers.smtp2go.com/reference/general-api-resources.md |
| Auth | `X-Smtp2go-Api-Key: api-...` (`api-` + 32 chars), or `Authorization: Bearer api-...`, or body `api_key` | https://developers.smtp2go.com/reference/send-standard-email.md , https://developers.smtp2go.com/docs/getting-started.md |
| Content type | `application/json` | https://developers.smtp2go.com/reference/send-standard-email.md |
| Minimal body | `{"sender":"a@example.com","to":["b@example.net"],"subject":"s","text_body":"t"}` | same |
| Success | `200` `{"request_id":..,"data":{"succeeded":1,"failed":0,"failures":[],"email_id":"1u0SwL-B9zBpi9ffUq-JAB2"}}`. ID = `data.email_id`. | same |
| Trap | **200 can contain errors**: check `data.failed` / `data.failures`. `fastaccept` (default false; "will soon become the default") omits these counts and reports later by webhook. | same |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| Endpoint | `POST {base}/email/mime` | https://developers.smtp2go.com/reference/send-mime-email.md |
| Encoding | JSON `{"mime_email":"<base64 of MIME>"}` (+ `fastaccept`, `schedule`) | same |
| Response | same shape as `/email/send` | same |
| Size limit | 50 MB (content, attachments, headers), API and SMTP | https://developers.smtp2go.com/docs/getting-started.md , https://support.smtp2go.com/hc/en-gb/articles/223087547 |
| Envelope sender / recipient list | not offered on `/email/mime` (no such fields); recipients come from MIME headers [INFERENCE]. SMTP envelope is reported in webhooks as `sender`; whether it survives delivery: UNVERIFIED (provider Return-Path is `rpath_selector` subdomain). | send-mime-email , https://developers.smtp2go.com/reference/view-sender-domains.md |
| Bcc private | HTTP MIME: whether a `Bcc:` header is stripped is UNVERIFIED. SMTP: UNVERIFIED. | https://developers.smtp2go.com/reference/send-mime-email.md |
| Rewrites | per key/SMTP user, if enabled: unsubscribe footer, open/click tracking, audit BCC, archiving; scheduled sends add `X-Smtp2go-Schedule-Id` | https://developers.smtp2go.com/docs/getting-started.md |

### SMTP

| Item | Value | Source |
|---|---|---|
| Hosts | `mail.smtp2go.com`; regional `mail-us`, `mail-eu`, `mail-eu2`, `mail-au` `.smtp2go.com` | https://developers.smtp2go.com/docs/smtp-relay.md |
| Ports / TLS | STARTTLS or plain: 25, 2525, 8025, 587, 80. Implicit TLS: 465, 8465, 443. | same |
| Auth mechanisms | `SCRAM-SHA-1 SCRAM-SHA-256 CRAM-MD5 PLAIN LOGIN` | EHLO probe 2525, 465 |
| Username / password | SMTP User (separate from API keys and account login); IP auth optional (paid) | https://developers.smtp2go.com/docs/smtp-relay.md |
| EHLO extensions | `SIZE 52428800`, `LIMITS MAILMAX=5000 RCPTMAX=400`, `8BITMIME DSN PIPELINING PIPECONNECT PRDR` | EHLO probe |

### Limits

| Item | Value | Source |
|---|---|---|
| Recipients per message | API: 100 each in `to`, `cc`, `bcc`. SMTP: 400 total (50-100 recommended). | https://developers.smtp2go.com/docs/getting-started.md , https://support.smtp2go.com/hc/en-gb/articles/223087587 |
| Size | 50 MB | https://support.smtp2go.com/hc/en-gb/articles/223087547 |
| Sending speed | 200,000/hour per account default | https://support.smtp2go.com/hc/en-gb/articles/223087647 |
| SMTP connections | 40 concurrent per IP; 5,000 emails per connection | https://developers.smtp2go.com/docs/smtp-relay.md |
| API rate | no published figure for send; excess requests **or error responses** time out the source IP ≥1 min with `429`. `/activity/search` 60/min; sent-email view 20/min. | https://developers.smtp2go.com/docs/rate-limiting.md , https://developers.smtp2go.com/reference/view-sent-emails.md |
| Per-credential rate | optional on each API key / SMTP user; default unlimited | https://developers.smtp2go.com/docs/getting-started.md , https://support.smtp2go.com/hc/en-gb/articles/13645646122777 |
| Free quota | 1,000/month, 200/day (25/hour with no verified sender domain). Over daily: queued. Over monthly: rejected, not queued. | https://support.smtp2go.com/hc/en-gb/articles/223087947 , https://developers.smtp2go.com/docs/rate-limiting.md |
| New accounts | 1,000/day during review; excess held in queue | https://support.smtp2go.com/hc/en-gb/articles/223087427 |
| Counting unit | per recipient against quota. (Response `succeeded`/`failed` count a multi-recipient email as 1.) Sandboxed mail counts. | https://developers.smtp2go.com/docs/getting-started.md , https://support.smtp2go.com/hc/en-gb/articles/29736421853337 |
| Scope | quota per account; rate optionally per credential | same |
| Readable by API | `POST {base}/stats/email_cycle` → `data.{cycle_start,cycle_end,cycle_used,cycle_remaining,cycle_max}` | https://developers.smtp2go.com/reference/email-cycle.md |
| Headers | not offered (none documented) | https://developers.smtp2go.com/docs/rate-limiting.md |

### Errors

HTTP error body: `{"request_id":..,"data":{"error":..,"error_code":"E_ApiResponseCodes.X"}}`.

| Signal | Mailculvert class | Source |
|---|---|---|
| HTTP 400 `NON_VALIDATING_IN_PAYLOAD` (`field_validation_errors`) | malformed | https://developers.smtp2go.com/docs/response-codes.md |
| HTTP 401 | auth_failure | same |
| HTTP 400/403 `ENDPOINT_PERMISSION_DENIED` | auth_failure | same , send-mime-email |
| HTTP 402 "request failed" | UNVERIFIED cause | response-codes |
| HTTP 404 | malformed | same |
| HTTP 429 | throttled | same |
| HTTP 5xx | transient | same |
| HTTP quota / unverified sender / suppressed recipient codes | UNVERIFIED (tried response-codes, send reference, common-errors article) | — |
| SMTP `535` incorrect authentication | auth_failure | https://support.smtp2go.com/hc/en-gb/articles/13990494697369 |
| SMTP `550` relay access denied / username or IP not allowed | auth_failure | same |
| SMTP `550` From header sender domain not verified; sender not on allowed list / on banned list | sender_rejection | same |
| SMTP `550` recipient not on allow list; IP not in allow list | policy_denial | same |
| SMTP `552` monthly allowance exhausted | quota_exhausted | same |
| SMTP **`550`** "exceeded the allowed sending rate" / "rate limit exceeded" | throttled (permanent code: match text) | same |
| SMTP `421` too many connections | throttled | same |
| SMTP `550` asked not to receive your email; unroutable domain | permanent_recipient | same |

| Item | Value | Source |
|---|---|---|
| Retry-After | UNVERIFIED (not mentioned) | https://developers.smtp2go.com/docs/rate-limiting.md |
| Idempotency | not offered (no parameter or header in send schemas) | send-standard-email, send-mime-email |

### Webhooks

| `event` | Meaning |
|---|---|
| `processed` | accepted; stays here while delivery attempts continue |
| `delivered` | recipient server answered 250 |
| `bounce` | `bounce` = `hard` or `soft` |
| `spam` | complaint; address suppressed |
| `unsubscribe` / `resubscribe` | unsubscribe footer / removal from suppressions |
| `reject` | not sent: suppressed, unverified sender, or sandboxed credential |
| `open`, `click` | engagement |
| deferral | not offered (remains `processed`) |

Source for this table and below unless noted: https://developers.smtp2go.com/docs/webhooks-overview.md

| Item | Value |
|---|---|
| Upstream ID | `email_id` (matches send response); `message-id` = sender's Message-ID; `id` = webhook ID |
| Recipient | `rcpt`; `recipients` lists all |
| Other | `time`, `sendtime` (UTC), `sender` (envelope from), `host`, `message`, `context`, `subject` |
| Format | **default is form-encoded**; set `output_format: "json"` on `POST {base}/webhook/add` (https://developers.smtp2go.com/reference/add-webhook.md) |
| Selection | per SMTP user / API key / authenticated IP (`usernames`) |
| Signature | unsigned |
| Alternatives | `auth_header_type` `bearer`\|`basic` + `auth_header_value` (add-webhook); URL userinfo or secret in path/query; source IPs = A records of `webhooks.smtp2go.com` |
| Replay protection | not offered |
| Retry | 10 s timeout. Text: "up to 48 hours, a maximum of 35 times": 5 in first 30 min, hourly for 24 h, every 6 h for 24 h, every 12 h for 24 h, one final after 24 h. The listed stages exceed 48 h (vendor inconsistency). |
| Count | free 1, paid 10 |

### Sender identity

| Item | Value | Source |
|---|---|---|
| Domains | `POST {base}/domain/view` → `data.domains[].domain.{fulldomain,dkim_verified,rpath_verified}`; `POST {base}/domain/verify` | https://developers.smtp2go.com/reference/view-sender-domains.md , https://developers.smtp2go.com/reference/verify-a-sender-domain.md |
| Single senders | `POST {base}/single_sender_emails/view` → `senders[].{email_address,verified}` | https://developers.smtp2go.com/reference/view-all-single-sender-emails.md |

### Connection test (no mail)

| Item | Value | Source |
|---|---|---|
| Call | `POST {base}/api_keys/permissions` → `data: ["/email/send", ...]`. Available to every key; also tells whether send/stats are permitted. | https://developers.smtp2go.com/reference/view-api-key-permissions.md |

### Pricing (read 2026-12-25, USD)

Source: https://www.smtp2go.com/pricing/ (embedded tier data)

| Included/month | Plan | Monthly | Annual | Extra per 1,000 |
|---|---|---|---|---|
| 1,000 | Free | $0 | $0 | none |
| 10,000 | Starter | $15 | $150 | $1.20 |
| 50,000 | Starter | $30 | $300 | $1.00 |
| 100,000 | Professional | $75 | $750 | $0.85 |
| 250,000 | Professional | $170 | $1,700 | $0.70 |
| 500,000 | Professional | $280 | $2,800 | $0.60 |
| 1,000,000 | Professional | $520 | $5,200 | $0.50 |
| 3,000,000 | Professional/Premier | $900 | $9,000 | $0.40 |
| 5,000,000 | Premier | $1,300 | $13,000 | $0.35 |

The same page's card text also shows a Starter card at "$10/mo ... Extra emails: $1 / thousand", conflicting with the $15 tier data and "from $15/mo" title.

---

## 6. MailerSend

### HTTP send

| Item | Value | Source |
|---|---|---|
| Request | `POST https://api.mailersend.com/v1/email` (no regional hosts); bulk `/v1/bulk-email` (≤500 objects) | https://developers.mailersend.com/api/v1/email |
| Auth | `Authorization: Bearer <token>`; tokens are per sending domain with scopes | https://developers.mailersend.com/general |
| Content type | `application/json` | https://developers.mailersend.com/api/v1/email |
| Minimal body | `{"from":{"email":"a@example.com"},"to":[{"email":"b@example.net"}],"subject":"s","text":"t"}` | same |
| Success | `202`, **empty body**, header `x-message-id: 5e42957d51f1d94a1070a733` | same |
| Variants of 202 | `x-send-paused: true` (created, sending paused). JSON `warnings[].type` `SOME_SUPPRESSED` (has `x-message-id`) or `ALL_SUPPRESSED` (**not sent, no `x-message-id`**). | same |

### Raw MIME

| Item | Value | Source |
|---|---|---|
| HTTP endpoint, encoding | not offered (parameter list has no raw input) | https://developers.mailersend.com/api/v1/email |
| Path for MIME | SMTP, re-parsed into API fields | https://developers.mailersend.com/api/v1/email/smtp-relay |
| Rewrites / strips | **All custom headers dropped** except documented ones (`X-MailerSend-Tags`); subject required; only the listed attachment types; HTML altered if tracking on; same validation as API | same |
| Size limit | attachments 25 MB total decoded (10 MB on trial domain); text and html 2 MB each. Whole-message SMTP limit UNVERIFIED (no `SIZE` advertised). | https://developers.mailersend.com/api/v1/email , EHLO probe |
| Envelope sender / recipients / Bcc | `from.email` must be on a verified domain. Separate envelope: not offered over HTTP; SMTP `MAIL FROM` and envelope-only recipient handling: UNVERIFIED. Return-Path uses domain setting `return_path_subdomain`. | https://developers.mailersend.com/api/v1/email/domains |

### SMTP

| Item | Value | Source |
|---|---|---|
| Host | `smtp.mailersend.net` | https://www.mailersend.com/help/smtp-relay |
| Ports / TLS | 587, STARTTLS, TLS 1.2/1.3 only. Port 2525 also answers with STARTTLS (EHLO probe), undocumented. | https://developers.mailersend.com/api/v1/email/smtp-relay |
| Auth mechanisms | `LOGIN PLAIN` | EHLO probe |
| Username / password | generated per domain SMTP user; cannot be chosen, resettable | https://www.mailersend.com/help/smtp-relay |
| Message ID | reply `250 Message queued as 61eec2dc16ae8b627a4b87e7` = webhook `data.message_id` | https://developers.mailersend.com/api/v1/email/smtp-relay |
| Connections | 5 concurrent (Sandbox, Free, Hobby, Starter), 50 (Professional); "single connection transaction limit set at 5" | https://www.mailersend.com/help/smtp-relay , https://developers.mailersend.com/api/v1/email/smtp-relay |
| SMTP users per domain | 1 (Sandbox/Free/Hobby), 5 (Starter); higher plans more | https://www.mailersend.com/help/smtp-relay |

### Limits

| Item | Value | Source |
|---|---|---|
| Recipients per message | approved: `to` 50, `cc` 10, `bcc` 10. Unapproved: 1 each. | https://developers.mailersend.com/general (MS42205) |
| Size | 25 MB attachments; 2 MB per body; subject ≤998 | https://developers.mailersend.com/api/v1/email |
| Rate | `/v1/email` 120 req/min; `/v1/bulk-email` 10; activity/emails 10 shared; others 60; SMTP 120 (also per IP) | https://developers.mailersend.com/general , https://developers.mailersend.com/api/v1/email/smtp-relay |
| Daily **request** quota | Sandbox 100, Pro trial 100, Free 100, Hobby 1,000, Starter 100,000, Professional/Enterprise 500,000. Reset 00:00 UTC. Each SMTP message counts. | https://developers.mailersend.com/general , https://www.mailersend.com/pricing.md |
| Monthly email quota | Free 500; paid by tier with overage; once approved, sent **and received** count | https://www.mailersend.com/pricing.md , https://developers.mailersend.com/api/v1/account/account |
| Counting unit | daily: per request. Monthly: per email; per-recipient UNVERIFIED (one `message_id` yields individual emails per recipient; help site returned 429). | https://developers.mailersend.com/api/v1/email |
| Scope | account | https://developers.mailersend.com/general |
| Headers | `x-ratelimit-limit`, `x-ratelimit-remaining`, `x-ratelimit-reset`, `retry-after`, `x-apiquota-remaining`, `x-apiquota-reset` | same |
| Readable by API | `GET /v1/api-quota` → `{"quota","remaining","reset"}` (does not count against quota) | https://developers.mailersend.com/guides/checking-api-quota |
| | `GET /v1/account` → `data.{status, plan_type, emails.{sent,received,limit (-1 = unlimited)}, rate_limits.{general,email,bulk_email,activity}}` | https://developers.mailersend.com/api/v1/account/account |

### Errors

422 body: `{"message":"The given data was invalid.","errors":{"from.email":["... #MS42207"]}}` (code is a suffix of the text). Source: https://developers.mailersend.com/general

| HTTP | Code | Mailculvert class |
|---|---|---|
| 429 | `MS42903` rate limit | throttled |
| 429 | `MS42901` daily API quota | quota_exhausted |
| 422 | `MS42204` usage limit, `MS42222` trial quota, `MS42242` overage limit | quota_exhausted (**422, not 429**) |
| 401 | — | auth_failure |
| 403 | `MS40301` token lacks permission | auth_failure |
| 403 | `MS40302` API/SMTP switched off, `MS40303`, `MS40304` suspended, `MS40305` IP not allowlisted, `MS40306` plan lacks bulk | policy_denial |
| 422 | `MS42207` from domain unverified, `MS42226` template domain unverified | sender_rejection |
| 422 | `MS42201`, `MS42202`, `MS42205`, `MS42206`, `MS42208`-`MS42211`, `MS42215`, `MS42227`, `MS42228` | malformed |
| 422 | `MS42216`, `MS42233`, `MS42235` plan feature; `MS42225` sandbox recipient limit | policy_denial |
| 421 | HTTP "maintenance" | transient |
| 500, 502, 503, 504 | — | transient |
| 202 | `ALL_SUPPRESSED` | permanent_recipient |
| SMTP `450` | **all** validation errors, including permanent ones (concatenated text): classify by text | malformed / sender_rejection / quota_exhausted (https://developers.mailersend.com/api/v1/email/smtp-relay) |
| SMTP `421` | too many connections / service unavailable | throttled (https://www.mailersend.com/help/smtp-relay) |

| Item | Value | Source |
|---|---|---|
| Retry-After | yes, `retry-after` seconds | https://developers.mailersend.com/general |
| Idempotency | not offered (no header or parameter) | https://developers.mailersend.com/api/v1/email |

### Webhooks

| `type` | Meaning |
|---|---|
| `activity.sent` | left sending servers, awaiting receiver |
| `activity.delivered` | delivered |
| `activity.deferred` | deferral (paid plans) |
| `activity.soft_bounced` / `activity.hard_bounced` | soft / hard bounce |
| `activity.spam_complaint` | complaint |
| `activity.unsubscribed` | unsubscribe |
| `activity.suppressed` | not sent, recipient suppressed (paid plans) |
| `activity.opened[_unique]`, `activity.clicked[_unique]` | engagement |

Source for this section unless noted: https://developers.mailersend.com/api/v1/account/webhooks

| Item | Value |
|---|---|
| Upstream ID | `data.message_id` (= `x-message-id` / SMTP queued ID). `data.email_id` is per recipient; `data.id` is the activity. |
| Recipient | `data.recipient` |
| Other | `api_version` (sample `2026-10`), `created_at`, `data.{domain_id,type,subject,tags,meta}`; bounce `meta.{bounce_reason,bounce_code (number),bounce_type: hard\|soft}`; `meta` is `[]` (array) for sent/delivered/deferred/complaint |
| Signature header | `Signature` |
| Signed string / algorithm | HMAC-SHA256 over the raw body; hex (sample uses PHP `hash_hmac`, hex by default); constant-time compare |
| Key source | per-webhook signing secret (`data.secret` from webhook API, or dashboard), used as-is |
| Registration | URL is test-POSTed (`{"type":"webhook.test",...}`) signed with fixed secret `test_Am3L1GuOIc4blLUuHqAPxxwkZaJyEk8G`; must return 2xx |
| Replay protection | not offered (no timestamp or ID header documented) |
| Retry | non-2xx or no response in **3 s**: exponential backoff up to ~3 days; 4xx (except 429) and DNS failures not retried; endpoint auto-paused after prolonged failure |
| Conflict | help article: retries after 10 s and 100 s (https://www.mailersend.com/help/webhooks) |
| Scope | webhooks are per domain (`domain_id` required) |

### Sender identity

| Item | Value | Source |
|---|---|---|
| Domains | `GET https://api.mailersend.com/v1/domains` → `is_verified`, `is_dns_active`, `dkim`, `spf`; `GET /v1/domains/{id}`, `/dns-records`, `/verify` | https://developers.mailersend.com/api/v1/email/domains |
| Identities | `GET /v1/identities` → `is_verified` (Starter and up) | https://developers.mailersend.com/api/v1/email/sender-identity , https://www.mailersend.com/pricing.md |

### Connection test (no mail)

| Item | Value | Source |
|---|---|---|
| Call | `GET https://api.mailersend.com/v1/api-quota` → 200; does not consume quota | https://developers.mailersend.com/guides/checking-api-quota |
| Required token scope | UNVERIFIED (guide names none). `403 MS40301` means the token is valid but lacks scope. | https://developers.mailersend.com/general |

### Pricing (read 2026-12-25, USD)

Source: https://www.mailersend.com/pricing.md (annual = ×0.9)

| Volume/month | Hobby | Starter | Professional |
|---|---|---|---|
| Free plan: 500 | $0 | | |
| entry (Hobby 5,000; Starter/Pro 50,000) | $7 | $35 | $110 |
| 100,000 | | $68 | $140 |
| 250,000 | | $162.50 | $275 |
| 500,000 | | $325 | $525 |
| 1,000,000 | | $600 | $1,000 |
| 1,500,000 / 2,000,000 | | | $1,350 / $1,600 |
| Extra per 1,000 | $1.50 | $1.30 | $1.30 |

Extra-email rates and Hobby's 5,000 are from https://www.mailersend.com/pricing . That HTML page also shows Hobby at "$5.60 /month, $67.20 billed yearly", conflicting with the ×0.9 rule ($6.30). Enterprise: custom.

---

## Capability table

Sources are the per-provider sections above.

| Mailculvert capability | Resend | Brevo | Postmark | Mailjet | SMTP2GO | MailerSend |
|---|---|---|---|---|---|---|
| HTTP raw MIME | no | no | no | no | yes (`/email/mime`) | no |
| SMTP | yes | yes | yes | yes | yes | yes (re-parsed, headers dropped) |
| Implicit-TLS port | 465, 2465 | 465 | none | 465 | 465, 8465, 443 | none |
| Max message | 40 MB | 20 MB | 10 MB | 15 MB | 50 MB | 25 MB attachments |
| Max recipients (HTTP) | 50 (`to`) | 99 total | 50 total | 50 | 100 per field | 50/10/10 |
| Success status | 200 | 201 | 200 | 200 | 200 (may hold failures) | 202 |
| ID location | `id` | `messageId` | `MessageID` | per recipient `MessageID` | `data.email_id` | header `x-message-id` |
| Idempotency | 24 h header | 30 min body key | no | no | no | no |
| Retry-After | yes | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | yes |
| Quota by API | no (headers, used only) | `GET /v3/account` | UNVERIFIED | UNVERIFIED | `/stats/email_cycle` | `/v1/api-quota`, `/v1/account` |
| Over free daily limit | 429 | queued (1,000) | n/a (no daily) | queued (3 days) | queued | 429 |
| Count per recipient | yes | yes | yes | UNVERIFIED | yes | UNVERIFIED |
| Webhook signature | HMAC-SHA256 (Svix) | none | none | none | none | HMAC-SHA256 |
| Replay protection | timestamp ±5 min (library default) | none | none | none | none | none |
| Delivered event | `email.delivered` | `delivered` | `Delivery` | `sent` | `delivered` | `activity.delivered` |
| Deferral event | yes | yes | `Bounce/Transient` | no | no | yes (paid) |
| Webhook 500 is retried | yes | **no** | yes | yes | yes | yes |
| No-mail test | `GET /domains` | `GET /v3/account` | `GET /server` | `GET /v3/REST/sender` | `/api_keys/permissions` | `GET /v1/api-quota` |
| Entry paid price | $20 / 50k | from $9 / 5k | $15 / 10k | $9 / 8k | $15 / 10k | $7 / 5k |
