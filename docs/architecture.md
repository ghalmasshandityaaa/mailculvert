# Mailculvert architecture contract

This is the shared contract for every module. Code that needs to differ changes this file in the same commit.

## 1. Crates and dependency direction

| Crate | Holds | May depend on |
|---|---|---|
| `mailculvert-domain` | IDs, value types, state machines, error taxonomy, quota window math, route evaluation, rule evaluation, retry classification, permissions. Pure and synchronous: no clock, no randomness, no I/O; both are passed in | nothing internal |
| `mailculvert-app` | Use cases (submit, dispatch, reconcile, replay, administer) and the port traits they need | domain, crypto |
| `mailculvert-crypto` | Envelope encryption, keyring, password hashing, token verifiers, redaction types | domain |
| `mailculvert-store` | SQL repositories for SQLite, PostgreSQL, MySQL; migrations; storage copy | domain, app, crypto |
| `mailculvert-spool` | `PayloadStore` on the file system: inline and spooled bodies, disk reserve, orphan cleanup | domain, app, crypto |
| `mailculvert-smtp` | SMTP server session and SMTP client | domain, app |
| `mailculvert-providers` | Outbound HTTP adapters, capability manifests, provider webhooks, egress policy | domain, app, smtp |
| `mailculvert-connectors` | Inbound brokers and database polling; one Cargo feature per heavy client | domain, app, crypto, smtp (base64 only), providers (egress policy only) |
| `mailculvert-alerts` | Alert rules, incidents, maintenance windows, alert channels and their emergency path (`docs/alerts.md`) | domain, app, crypto, providers (egress and HTTP client only), smtp (client only) |
| `mailculvert-http` | Management API, REST submission, event stream, embedded dashboard | domain, app, crypto |
| `mailculvert` | Binary: composition root, CLI, configuration loading, shutdown | all |
| `mailculvert-testkit` | Fakes, scripted SMTP and HTTP servers, injectable clock. Dev dependency only | domain, app |

Delivery ports are in `crates/mailculvert-app/src/ports.rs`. For raw MIME, the `Received` header is added while the body is stored, and a transport sends the stored bytes unchanged; the idempotency fingerprint covers the body as the client sent it. Structured messages are stored as fields. An account whose transport takes raw MIME gets them rendered, byte-identical at every attempt; one with a JSON-only API gets the fields.

The dashboard lives in `web/` and is embedded at build time.

## 2. Conventions

- IDs: a typed newtype per entity, `<prefix>_<26-character Crockford base32 of a UUIDv7>`, stored as text with the prefix. Prefixes: `wsp` workspace, `prj` project, `usr` user, `sva` service account, `key` API or SMTP credential, `src` ingress connector, `sub` submission, `msg` message, `rcp` recipient, `job` delivery job, `att` attempt, `acc` provider account, `qgr` quota group, `lim` quota limit, `rsv` reservation, `pol` pool, `rte` routing policy, `sup` suppression, `inc` incident, `aud` audit entry, `req` request, `pay` payload, `rol` custom role, `grn` role grant, `ses` session, `evt` timeline or provider event, `obx` outbox entry.
- Time: `i64` microseconds since the Unix epoch, UTC, in columns ending `_at`. Time zones appear only in quota, schedule and display code. The clock is a port.
- SQL: portable text with `?` placeholders. Column types are limited to BIGINT, VARCHAR/TEXT and BLOB. Dialect differences live in one module.
- External identifiers (client `Message-ID`, `X-Request-Id`, broker keys) are validated, length-limited, stored as `external_*`, and never used as primary keys.
- Secrets use a wrapper type whose `Debug`, `Display` and `Serialize` output is `[redacted]`.
- Every port method that touches tenant data takes a `Scope`. No repository method fetches a tenant row by ID alone.

## 3. States

Message states are derived from recipient states; they are not set independently.

| Entity | States |
|---|---|
| Submission | `received` -> `validated` -> `accepted`, or `rejected` |
| Message | derived: the shared recipient state, or `partial` / `failed` for mixed results |
| Job | `scheduled`, `queued`, `leased`, `deferred`, `held`, `paused`, `done`, `dead`, `cancelled`, `expired` |
| Recipient | `queued`, `sending`, `deferred`, `provider_accepted`, `delivered`, `bounced`, `complained`, `rejected`, `suppressed`, `unknown`, `expired`, `cancelled`, `dead` |
| Attempt phase | `prepared` -> `committing` -> `finished` |
| Attempt outcome | `accepted`, `partial`, `pre_submission_failure`, `transient_rejection`, `throttled`, `quota_exhausted`, `auth_failure`, `permanent_rejection`, `policy_denied`, `unknown` |
| Account | `draft`, `tested`, `enabled`, `draining`, `disabled`; health is separate: `healthy`, `degraded`, `unhealthy` |
| Breaker | `closed`, `open`, `half_open` |

Rules:

- `provider_accepted` is never shown as delivered. Only a verified provider event produces `delivered`.
- Webhook events are appended to `recipient_events` always. They change recipient state only when the new state ranks higher: `provider_accepted` < `delivered` < `bounced` < `complained`. Late or repeated events stay visible in history.
- A replay creates a new message with `parent_message_id` for the recipients that never got the original. A retry is another attempt under the same job.
- A message has at most one replay, by a unique index, so a repeated request creates nothing and names the replay that exists. When that one fails too, it is itself replayed.
- A replay uses the stored body of the original and checks again what acceptance checked: sender permission, suppression, class and the current policy. It is refused when the body is deleted. An expired message needs a new expiry; `otp`, `authentication` and `reset` never get one later than the original.
- One `unknown` recipient holds the whole job, because a message has exactly one job. Its other pending recipients wait for the resolution.
- `attempt_count` counts only attempts that left work to retry, so splitting a long recipient list does not use up retries.

## 4. Acceptance: the durable write protocol

A caller sees success (SMTP 250 after DATA, HTTP 202, broker acknowledgement) only after step 4.

1. Stream the body through size, line and header checks into chunked authenticated encryption with a fresh data key. Associated data binds workspace, project, payload ID and chunk position.
2. Payloads up to 32 KiB, and all payloads when `payload_backend = database`, stay in memory for step 4. Larger payloads go to `spool/tmp/<id>`: write, `fsync`, rename to `spool/<2 characters>/<id>`, `fsync` the directory.
3. Check disk reserve, scope, sender permission, suppression, class permission, size and recipient limits. Suppressed recipients are stored as `suppressed` and get nothing; when all of them are, the message is refused with `recipient_suppressed`.
4. One transaction writes the payload row (with ciphertext hash and wrapped data key), submission, message, recipients, job, idempotency record, source identity and the first timeline event. SQLite runs with `synchronous = FULL`.

Recovery:

- A spool file with no payload row and older than one hour is an orphan and is deleted.
- A payload row whose file is missing or fails authentication moves its job to `dead` with reason `payload_integrity` and raises an incident. It is never skipped silently.
- Retention never deletes a payload whose job is not terminal. It deletes a body 30 days after the last message that uses it has ended, and a replay uses the body of its original. The message and its history stay.

Idempotency scope is (project, credential kind, key). The fingerprint is SHA-256 over canonical envelope, options and body. Same key and fingerprint returns the original result. Same key and a different fingerprint returns `idempotency_conflict`. Default window: 24 hours.

## 5. Claims, leases and fencing

- Claim: one short transaction selects due jobs, sets `lease_owner`, `lease_expires_at` and increments `fence`. PostgreSQL and MySQL use `FOR UPDATE SKIP LOCKED`; SQLite uses its single writer.
- Every later write by the worker carries `WHERE id = ? AND fence = ?`. Zero rows changed means the lease was lost: the worker stops and records nothing further.
- Workers renew at one third of the lease duration, for as long as an attempt runs. The SMTP client waits at least 10 minutes for the reply to the final dot (RFC 5321 section 4.5.3.2.6), so renewal must not depend on the attempt making progress.
- A database-wide `store_epoch` is checked in the claim transaction, so an instance still attached to a retired database cannot claim work.

Operators control the queue in two ways:

- A paused part of the queue (a project environment, a class, or one class of one environment) is a row in `queue_pauses`. Jobs keep their state and claims pass over them. A worker that holds such a job gives it back before its next attempt. Claims are fair between project environments.
- An order for one message changes a waiting job at once. While a worker has the job, the order goes to `requested_order` and counts before the next attempt; the running one is never interrupted. A cancellation that was asked for is not undone by a later pause or resume.

Expired lease recovery depends on the attempt phase:

| Phase at crash | Meaning | Action |
|---|---|---|
| `prepared` | The upstream cannot have accepted the message | release quota, requeue at once; it counts as an attempt but not against the account |
| `committing` | The upstream may have accepted it | recipients `unknown`, job `held`, quota stays consumed |

`committing` is written durably immediately before the final dot of SMTP DATA, or before the first byte of an HTTP send request. HTTP adapters establish the connection first, so that a refused connection stays a `pre_submission_failure`. A connection failure after that point without a reply is `unknown`. The exception is a provider with documented idempotency keys: the same key may be sent again inside the documented window.

`held` leaves only through a provider event, a provider lookup, or an operator action (`mark accepted`, or `resend` with the duplicate risk acknowledged and audited).

## 6. Dispatch order

1. Claim. 2. Recheck expiry, cancellation, pause, sender permission and suppression. 3. Load the current policy version. 4. Evaluate the route (section 7). 5. Reserve quota and insert the attempt in one transaction; if the reservation fails, exclude that account and evaluate again. 6. Send. 7. Record per-recipient results, settle quota and set the next job state in one transaction. 8. Append metric events to the outbox in the transaction of step 7.

One attempt covers at most the account's recipient limit. Accepted recipients leave the job's pending set permanently, so no later attempt can include them.

## 7. Routing

```text
Policy  = version + ordered Rules + default target + limits (attempts, elapsed, cooldown)
Rule    = conditions + action (use Pool | deny | capture)
Pool    = strategy + members + fallback [(Pool, on: set of outcomes)]
Member  = Account | Pool, with weight, priority, cost
```

Pools nest, which gives separate strategies per provider and per account. Saving a policy rejects cycles, unreachable pools, missing accounts, zero total weight and a Mailpit account in any route that can carry `production` mail.

Every saved version of a policy is kept and is never changed. Saving creates the next version and makes it active; an older one can be made active again. `edit` counts every change of the policy, its name, active version and bindings, and is what `If-Match` compares. Each change validates the document again for every environment that the policy serves, in the same transaction.

Evaluation is one pure function used by dispatch and by the simulator:

`evaluate(policy, request, snapshot, cursors, seed) -> Decision`

- It filters first: account state, tenant access, sender identity, transport capability (raw MIME, size, recipients), policy, breaker, permits, quota. Each exclusion carries a stable reason code.
- It then scores the remaining accounts by strategy. Ties break by priority, then lowest recent use, then ID.
- `Decision` holds the selected account, ordered fallback path, exclusions, scores, policy version and the new cursor values. Dispatch stores the cursors; the simulator discards them, takes no permit and no probe of a breaker, and only reads the database.
- Metric-based strategies need a minimum sample (default 20 attempts in 15 minutes) and fresh data (default 2 minutes). Below that, the account takes the pool median and the decision says so.
- So that such accounts can be measured at all, 5 percent of decisions under those strategies pick an unmeasured, not unhealthy account. The classes `otp`, `authentication` and `reset` never explore, and use measured accounts first.
- A decision covers one batch: the recipients that matched the same rule, up to the selected account's recipient limit. The dispatcher evaluates again for the rest.

Other members of the same pool are tried before a fallback pool. An account skipped for quota counts as `quota_exhausted` when fallback conditions are checked. When nothing is eligible the job waits for the earliest known recovery time, and that wait does not count as an attempt.

A test message from the dashboard (`Origin::Test`) names its account. It is evaluated against a one-account pool with no fallback, and passes every other filter, quota and expiry check like any message.

Enabling an account creates a one-pool default policy, in the same transaction, for each project environment that the account may serve and that has none. A capture-only account does this for `development` and `staging` only.

Fallback applies only to `pre_submission_failure`, `transient_rejection`, `throttled`, `quota_exhausted` and `auth_failure`. It never applies to `permanent_rejection`, `policy_denied`, suppression, sender restriction or `unknown`.

## 8. Quotas

- A limit belongs to an account, provider, quota group, workspace, project or credential. Its unit is messages, recipients or bytes.
- Accounts that are aliases of one vendor account or organization share a quota group; adding credentials does not add capacity.
- Reservation, in one transaction and in ascending limit ID order: lock each limit row by incrementing its `lock_seq`, sum the buckets inside its window, compare with the cap, and add to the current bucket. Any failure rolls back all of them.
- Fixed and calendar windows use one bucket. Sliding windows are split into 60 buckets and sum the current one plus the 60 before it, so the partly expired bucket counts in full and they err toward sending less.
- A limit owned by a workspace, project or credential counts what the tenant submitted. A limit owned by an account, provider or quota group counts what the vendor charges.
- Settlement: `accepted` and `unknown` consume; `pre_submission_failure` releases; other outcomes follow the provider's charging rule in its capability manifest.
- A limit with the purpose `free_allowance` is counted and never enforced; `free_tier_first` reads it. It belongs to an account, provider or quota group and counts messages.
- A new limit starts to count when it is created. A lower cap takes effect at once and leaves nothing when more is used. With another period, use that the new window would not cover moves into its current bucket, so a change never gives capacity back. A deleted limit stops counting and stays in the database for its history.
- An adjustment adds to or takes from what is used, with a reason, and never takes more than was used.
- Whoever sees a limit only because it also counts their mail, such as that of a workspace for a member of one project, sees the cap, what is left and the next reset. Who used it, its history and its adjustments stay hidden.
- Readings from the vendor may lower the remaining quota immediately. Raising it takes an audited adjustment.

## 9. Identity and permissions

Scopes nest: instance > workspace > project > environment > resource. A grant is (principal, role, scope, optional expiry). A request is allowed only if a grant covering its scope holds the permission; anything else is denied. A resource outside the caller's scope returns 404, not 403.

| Permission group | Super Admin | Admin | Operator | Developer | Viewer |
|---|---|---|---|---|---|
| `message.read` (redacted metadata) | yes | yes | yes | yes | yes |
| `message.read_sensitive` (addresses, subject, body) | yes | grant | no | no | no |
| `message.submit`, `message.test` | yes | yes | no | yes | no |
| `message.replay`, `message.resolve_unknown`, `queue.control` | yes | yes | yes | no | no |
| `class.high_priority` | yes | yes | no | grant | no |
| `provider.read`, `quota.read`, `route.read`, `metrics.read` | yes | yes | yes | yes | yes |
| `provider.manage`, `route.manage`, `quota.manage`, `source.manage` | yes | yes | no | no | no |
| `credential.manage` (project API and SMTP keys) | yes | yes | no | yes | no |
| `member.manage`, `role.manage` | yes | yes, not above own role | no | no | no |
| `alert.manage`, `incident.acknowledge` | yes | yes | acknowledge | no | no |
| `audit.read`, `export.create` | yes | yes | no | no | no |
| `settings.manage`, `storage.manage`, `backup.manage`, `key.manage` | yes | no | no | no | no |

`grant` means the role does not include it, but someone who holds it can add it: nobody can assign a permission they lack. Custom roles are sets of these permissions. Suppressions have no permission of their own: `message.read` lists them, with masked addresses, and `queue.control` changes them. A pause of a class in every project needs `queue.control` on the instance. `class.high_priority` covers the classes `otp`, `authentication` and `reset`; a credential's allowed classes are checked against its creator's permission.

First run: `mailculvert setup-code`, run inside the container, creates a single-use code valid for 15 minutes and prints it to that terminal only. The code never appears in logs. Creating the first super administrator consumes it in the same transaction, so of two concurrent attempts one fails.

## 10. Errors

One domain enum carries: stable code, retryable flag, safe message, HTTP status, SMTP reply code and enhanced status code. Protocol crates render it and never invent their own codes. Codes: `authentication_required`, `authentication_failed`, `encryption_required`, `permission_denied`, `not_found`, `sender_not_authorized`, `recipient_invalid`, `recipient_suppressed`, `too_many_recipients`, `message_too_large`, `message_malformed`, `policy_denied`, `no_eligible_route`, `quota_exhausted`, `rate_limited`, `capacity_exhausted`, `storage_unavailable`, `shutting_down`, `idempotency_conflict`, `conflict`, `validation_failed`, `internal`. The numeric mapping follows `docs/research/protocols.md`.

## 11. Data stores

| Store | Default | Contents | Consistency |
|---|---|---|---|
| critical | `/data/mailculvert.db` | configuration, identity, quota, queue, messages, audit, outbox | one transaction boundary |
| metrics | `/data/metrics.db` | time buckets, quantile sketches | fed from the outbox, replaceable without touching critical |
| logs | rotated JSON files in `/data/logs` | operational logs | best effort, drops are counted |
| payloads | `/data/spool` or the critical store | encrypted bodies | section 4 |
| keys | `/keys` (separate volume) | master key versions | created only when the critical store holds no encrypted data |

Recipients, envelope senders, subjects, bodies and secrets are encrypted in the critical store. Three columns hold operator configuration and stay readable: `users.email`, `account_senders.pattern` and `credentials.allowed_senders`. Recipient and sender domains are also readable, because routing and reports group by them. Protect the data volume and its backups accordingly.

Retiring a key version keeps only its audit subkey (ADR 0008).

If encrypted data exists and its key is missing, the process refuses to start and names the missing key version. Audit entries form a hash chain with a keyed MAC per entry, written in the same transaction as the change they describe.

More than one instance requires PostgreSQL or MySQL and `payload_backend = database`. An instance that finds another live instance on SQLite refuses to start.

## 12. Network surface

| Listener | Container port | Compose default |
|---|---|---|
| Dashboard, management API (`/api/v1`), REST submission (`/v1`), health | 8080 | `127.0.0.1:8080` |
| SMTP submission with STARTTLS | 2525 | `127.0.0.1:2525` |
| SMTP submission with implicit TLS | 4650 | `127.0.0.1:4650` |

AUTH is offered only inside TLS. A self-signed certificate is generated on first start and can be replaced or managed through ACME.

The SMTP server advertises `SIZE`, `PIPELINING`, `8BITMIME`, `ENHANCEDSTATUSCODES`, `STARTTLS` and `AUTH PLAIN LOGIN`. It does not offer `DSN`, `CHUNKING` or `SMTPUTF8`: DSN requires all of RFC 3461, CHUNKING adds a second body framing to defend, and addresses are ASCII only (internationalized domains must arrive in `xn--` form). Only CRLF ends a line; bare CR or LF is rejected. Bytes buffered before the STARTTLS handshake are discarded. A message with 8-bit content goes only to accounts that support it and is never converted.

Header fields that control a provider's behavior (`X-SMTPAPI`, `X-SES-*`, `X-Mailgun-*`, `X-PM-*`, `X-MJ-*` and the like) are refused at submission. On a shared account they would let one tenant change another tenant's sending.

Every accepted message gets one `Received` header (RFC 5321 section 4.4). It leaves out the client address and the authenticated user unless the project turns them on. The null sender `<>` is accepted only from credentials that allow it.

All outbound connections, including connection tests, webhooks and database connectors, go through one egress policy. It resolves the name, checks every address, connects to the checked address, and repeats this for each redirect. One address that is not permitted refuses the whole name. Loopback and private ranges are denied unless an instance administrator allows that exact host and port. Metadata, link-local, shared (RFC 6598), multicast and reserved ranges are always denied. Connections without encryption, SMTP and HTTP alike, need such an allowance and an internal address, and never carry a sign-in for SMTP.

An outgoing HTTP request is `unknown` after a failure as soon as hyper began to write it. A request that a closed connection never began to write is sent once on a new connection. If that cannot be opened, the client reports a `pre_submission_failure`, which the dispatcher still records as `unknown` because the commit point has passed.

## 13. Delivery order

1. Foundation: domain, crypto, store on SQLite, spool.
2. Slice: setup, sessions, credentials, SMTP submission, dispatch to Mailpit, timeline in the dashboard, Compose.
3. Engine: quotas, routing, retry, dead letters, REST submission.
4. Edges: providers, webhooks, connectors, PostgreSQL and MySQL, storage copy, alerts.
5. Operations: metrics, analytics, audit, identity extensions, backup, full dashboard.
6. Proof: fault injection, security tests, measurements, release workflow, acceptance evidence.
