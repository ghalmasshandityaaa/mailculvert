# Mailculvert architecture contract

This is the shared contract for every module. Code that needs to differ changes this file in the same commit.

## 1. Crates and dependency direction

| Crate | Holds | May depend on |
|---|---|---|
| `mailculvert-domain` | IDs, value types, state machines, error taxonomy, quota window math, route evaluation, rule evaluation, retry classification, permissions. Pure and synchronous: no clock, no randomness, no I/O; both are passed in | nothing internal |
| `mailculvert-app` | Use cases (submit, dispatch, reconcile, replay, administer) and the port traits they need | domain, crypto |
| `mailculvert-crypto` | Envelope encryption, keyring, password hashing, token verifiers, redaction types | domain |
| `mailculvert-store` | SQL repositories for SQLite, PostgreSQL, MySQL; migrations; storage copy | domain, app, crypto, alerts (its store port and types) |
| `mailculvert-spool` | `PayloadStore` on the file system: inline and spooled bodies, disk reserve, orphan cleanup | domain, app, crypto |
| `mailculvert-smtp` | SMTP server session and SMTP client | domain, app |
| `mailculvert-providers` | Outbound HTTP adapters, capability manifests, provider webhooks, egress policy | domain, app, crypto (`Secret` only), smtp |
| `mailculvert-connectors` | Inbound brokers and database polling; one Cargo feature per heavy client | domain, app, crypto, smtp (base64 only), providers (egress policy only) |
| `mailculvert-alerts` | Alert rules, incidents, maintenance windows, alert channels and their emergency path (`docs/alerts.md`) | domain, app, crypto, providers (egress and HTTP client only), smtp (client only) |
| `mailculvert-metrics` | Metrics database, its consumer, queries, analytics, exports, runtime readings (`docs/metrics.md`) | domain, app, store (its SQL layer) |
| `mailculvert-http` | Management API, REST submission, event stream, embedded dashboard | domain, app, crypto, alerts, metrics |
| `mailculvert` | Binary: composition root, CLI, configuration loading, shutdown | all |
| `mailculvert-testkit` | Fakes, scripted SMTP and HTTP servers, injectable clock. Dev dependency only | domain, app |

Delivery ports are in `crates/mailculvert-app/src/ports.rs`. For raw MIME, the `Received` header is added while the body is stored, and a transport sends the stored bytes unchanged; the idempotency fingerprint covers the body as the client sent it. Structured messages are stored as fields. An account whose transport takes raw MIME gets them rendered, byte-identical at every attempt; one with a JSON-only API gets the fields.

The dashboard lives in `web/` and is embedded at build time.

## 2. Conventions

- IDs: a typed newtype per entity, `<prefix>_<26-character Crockford base32 of a UUIDv7>`, stored as text with the prefix. Prefixes: `wsp` workspace, `prj` project, `usr` user, `sva` service account, `key` API or SMTP credential, `src` ingress connector, `sub` submission, `msg` message, `rcp` recipient, `job` delivery job, `att` attempt, `acc` provider account, `qgr` quota group, `lim` quota limit, `rsv` reservation, `pol` pool, `rte` routing policy, `sup` suppression, `inc` incident, `alr` alert rule, `alc` alert channel, `mnt` maintenance window, `ntc` alert notice, `aud` audit entry, `flt` kept search, `req` request, `pay` payload, `rol` custom role, `grn` role grant, `inv` invitation, `pky` passkey, `idp` identity provider, `idn` link to an identity, `svt` service account token, `ses` session, `evt` timeline or provider event, `obx` outbox entry, `otg` outcome target, `inl` installation, `mov` storage move, `bak` backup.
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
- An event can arrive before the attempt it belongs to has settled. It is kept, encrypted, for up to a day and applied when the attempt settles. An event that answers an unknown outcome ends the hold.
- A hard bounce, a complaint or an unsubscribe suppresses the address for the project of the message. A soft bounce does not.
- After insertion, every change of a recipient goes through one function in the store, which also writes the timeline and the metric event.
- A message has at most one replay, by a unique index, so a repeated request creates nothing and names the replay that exists. When that one fails too, it is itself replayed.
- A replay uses the stored body of the original and checks again what acceptance checked: sender permission, suppression, class and the current policy. It is refused when the body is deleted. An expired message needs a new expiry; `otp`, `authentication` and `reset` never get one later than the original.
- One `unknown` recipient holds the whole job, because a message has exactly one job. Its other pending recipients wait for the resolution.
- `attempt_count` counts only attempts that left work to retry, so splitting a long recipient list does not use up retries.
- New settings of an account that is enabled or draining pass its test before they are stored, in the same request, and replace the old ones at once. A tested account becomes a draft. A new destination needs every stored secret again.

## 4. Acceptance: the durable write protocol

A caller sees success (SMTP 250 after DATA, HTTP 202, broker acknowledgement) only after step 4.

1. Stream the body through size, line and header checks into chunked authenticated encryption with a fresh data key. Associated data binds workspace, project, payload ID and chunk position.
2. Payloads up to 32 KiB, and all payloads when `payload_backend = database`, stay in memory for step 4. Larger payloads go to `spool/tmp/<id>`: write, `fsync`, rename to `spool/<2 characters>/<id>`, `fsync` the directory.
3. Check disk reserve, scope, sender permission, suppression, class permission, size and recipient limits. Suppressed recipients are stored as `suppressed` and get nothing; when all of them are, the message is refused with `recipient_suppressed`. Sender permission covers the envelope sender and every author that readers see (section 12).
4. One transaction writes the payload row (with ciphertext hash and wrapped data key), submission, message, recipients, job, idempotency record, source identity and the first timeline event. SQLite runs with `synchronous = FULL`.

A project takes no mail while it or its workspace is archived, or in an environment that it does not use. The transaction of step 4 checks this under a lock that archiving takes too. So archiving waits for what was let in, and then finds all of it when it cancels. The project keeps the order to cancel until nothing waits any more, so a crash in between loses none.

For SMTP and REST, the same transaction reads the credential again: an SMTP session can be open for hours after its sign-in. One that was revoked or has expired, or that no longer allows the client's network, the class, the sender or an author, gets `permission_denied`. A repeated idempotency key still gets the first result.

Recovery:

- The file of a message that is certainly not stored is deleted at once. When the answer to the commit was lost, it stays. A spool file with no payload row and older than one hour is an orphan and is deleted.
- A payload row whose file is missing or fails authentication moves its job to `dead` with reason `payload_integrity` and raises an incident. It is never skipped silently.
- Retention never deletes a payload whose job is not terminal. It deletes a body `body_days` after the last message that uses it has ended, and a replay uses the body of its original. The message with its recipients, attempts and events goes after `history_days` (section 14).

Idempotency scope is (project, credential kind, key). The fingerprint is SHA-256 over canonical envelope, options and body. Same key and fingerprint returns the original result. Same key and a different fingerprint returns `idempotency_conflict`. Default window: 24 hours.

## 5. Claims, leases and fencing

- Claim: one short transaction selects due jobs, sets `lease_owner`, `lease_expires_at` and increments `fence`. PostgreSQL and MySQL use `FOR UPDATE SKIP LOCKED`; SQLite uses its single writer.
- Every later write by the worker carries `WHERE id = ? AND fence = ?`. Zero rows changed means the lease was lost: the worker stops and records nothing further.
- Workers renew at one third of the lease duration, for as long as an attempt runs. The SMTP client waits at least 10 minutes for the reply to the final dot (RFC 5321 section 4.5.3.2.6), so renewal must not depend on the attempt making progress.
- Every transaction that writes first checks the epoch, role and gate in `storage_role`, under a shared lock. An instance that is still attached to a retired database can therefore not claim, accept or settle anything. While the gate is not open, nothing is accepted or claimed; while it is `frozen`, nothing is written at all.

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

- It filters first: account state, tenant access, sender identity (the envelope sender and every author), transport capability (raw MIME, size, recipients, hidden recipients, attachments), policy, breaker, permits, quota. Each exclusion carries a stable reason code.
- It then scores the remaining accounts by strategy. Ties break by priority, then lowest recent use, then ID.
- An account of a workspace serves that workspace. One of the instance serves everybody or the workspaces in `account_access`, and each of its senders only the workspaces it names. `may_send_as` in the domain crate alone decides about senders. The reason for another workspace's sender is that of a sender that does not exist.
- The transaction that begins an attempt compares the version of the account. Every change of access, senders or settings raises it, so a decision from before the change is not used.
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
- Accounts that are aliases of one vendor account or organization share a quota group; adding credentials does not add capacity. An account is in at most one group, and all accounts of a group are at one provider.
- Reservation, in one transaction and in ascending limit ID order: lock each limit row by incrementing its `lock_seq`, sum the buckets inside its window, compare with the cap, and add to the current bucket. Any failure rolls back all of them.
- Fixed and calendar windows use one bucket. Sliding windows are split into 60 buckets and sum the current one plus the 60 before it, so the partly expired bucket counts in full and they err toward sending less.
- A limit owned by a workspace, project or credential counts what the tenant submitted. A limit owned by an account, provider or quota group counts what the vendor charges.
- Settlement: `accepted` and `unknown` consume; `pre_submission_failure` releases; other outcomes follow the provider's charging rule in its capability manifest.
- A limit with the purpose `free_allowance` is counted and never enforced; `free_tier_first` reads it. It belongs to an account, provider or quota group and counts messages.
- A new limit starts to count when it is created. A lower cap takes effect at once and leaves nothing when more is used. With another period, use that the new window would not cover moves into its current bucket, so a change never gives capacity back. A deleted limit stops counting and stays in the database for its history.
- An adjustment adds to or takes from what is used, with a reason, and never takes more than was used.
- Whoever sees a limit only because it also counts their mail, such as that of a workspace for a member of one project, sees the cap, what is left and the next reset. Who used it, its history and its adjustments stay hidden.
- What others use at the vendor is counted apart from our own use, as `elsewhere` of a bucket. What is left is the cap minus our use, our reservations, and the larger of `elsewhere` and the part of the cap that is kept free for others. So a correction never touches our count or a reservation, and never more is free than either side says.
- A person who states the vendor's count, and an answer to a question the gateway asks, replace `elsewhere`, up or down. A person's statement is audited, and both are in the adjustments of the limit. What comes in the headers of an answer to a message only adds to it, because such answers overtake each other. A figure counts only for a limit whose period fits it.
- One gateway asks for one account about every 15 minutes, less often after failures, and once a day after a refusal; an edit of the account or the limit asks at once. A failed question changes no count. Where asking needs more permission than sending, somebody has to turn it on.
- A budget is a limit that counts money: the price of the account for each recipient or message, whichever the provider charges, in a calendar month. Every attempt reserves it like any quota, so it is exact without the metrics database. It stops only the message classes that are named in it, none by default, with the reason `budget_reached`. All other mail goes on and is counted. Stopped mail waits until there is money or it expires. Accounts without a price in its currency count nothing and are listed. After a restore, a budget does not know what was spent since the backup.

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
| `project.manage` (projects, name of a workspace) | yes | yes | no | no | no |
| `member.manage`, `role.manage` | yes | yes, not above own role | no | no | no |
| `alert.manage`, `incident.acknowledge` | yes | yes | acknowledge | no | no |
| `audit.read`, `export.create` | yes | yes | no | no | no |
| `personal_data.manage` (find, export and erase what is stored about one person) | yes | yes | no | no | no |
| `settings.manage`, `storage.manage`, `backup.manage`, `key.manage` | yes | no | no | no | no |

`grant` means the role does not include it, but someone who holds it can add it: nobody can assign a permission they lack. Custom roles are sets of these permissions. Suppressions have no permission of their own: `message.read` lists them, with masked addresses, and `queue.control` changes them. A pause of a class in every project needs `queue.control` on the instance. `class.high_priority` covers the classes `otp`, `authentication` and `reset`; a credential's allowed classes are checked against its creator's permission.

First run: `mailculvert setup-code`, run inside the container, creates a single-use code valid for 15 minutes and prints it to that terminal only. The code never appears in logs. Creating the first super administrator consumes it in the same transaction, so of two concurrent attempts one fails.

**Changes to rights.** Every change of members, grants, roles, invitations, service accounts, providers and ways to sign in runs in one transaction that holds the lock of the audit chain. It loads the actor's grants again inside, so of two administrators who remove each other at the same moment, one succeeds and the other is refused. A temporary grant lets nobody define a role or give something for longer than the grant lasts.

**The last super administrator.** A change is refused when it leaves no enabled user with a permanent, instance-wide `super_admin` grant that a person gave, and with a way to sign in: a password while password sign-in is on, a passkey, or a link to an enabled provider.

**Second factor.** TOTP or a passkey; ten recovery codes stand in for either. A TOTP step is accepted once. Instance and workspace can require a second factor: a member without one keeps the session and loses the rights there until one is set up. A passkey alone signs in, since it checks the person too. Passkeys belong to the name in `public_url`.

**Limits.** Failed attempts count in a window of 15 minutes. Whoever passed the first factor can get any number of sessions, so what can be guessed counts for the person and not only for the session. A browser counts as the owner's only after a complete sign-in. Passkeys are outside the limit for codes, so guessing locks nobody out. The setup code counts only attempts that name it.

**Challenges** (passkey, sign-in at a provider, TOTP on trial) are sealed with a derived key and carried by the client. Using one writes its ID into `used_challenges`, so it works once on every instance.

**Identity providers.** OpenID Connect with authorization code, PKCE, state and nonce, and only asymmetric signatures. Each provider has its own return address, and `iss` (RFC 9207) is compared when it is sent or announced, so an answer of one provider never reaches another. A link consists of issuer and subject; an address never links. Grants from group rules hold until the session ends, 12 hours by default and never more than 24, are replaced with every sign-in there, and can hold only what the administrator who saved the rules may give.

**Service accounts** sign in to the management API with a token that expires. With a builtin role they hold everything of that role except `member.manage`, `role.manage`, `settings.manage` and `personal_data.manage`; only a custom role that names them gives those. Nothing asks a service account for a verification, because it has nothing else to show.

**Recovery.** `mailculvert recover-admin <email>`, run on the host, prints a single-use code for 15 minutes to that terminal only. It names an existing super administrator, or creates one when none is left. It ends that user's sessions at once. Using it sets a new password, removes second factors and links, and turns password sign-in on. There is no request that creates such a code. Both steps are in the audit trail.

## 10. Errors

One domain enum carries: stable code, retryable flag, safe message, HTTP status, SMTP reply code and enhanced status code. Protocol crates render it and never invent their own codes. Codes: `authentication_required`, `authentication_failed`, `encryption_required`, `permission_denied`, `not_found`, `sender_not_authorized`, `from_not_authorized`, `recipient_invalid`, `recipient_suppressed`, `too_many_recipients`, `message_too_large`, `message_malformed`, `policy_denied`, `no_eligible_route`, `quota_exhausted`, `rate_limited`, `capacity_exhausted`, `storage_unavailable`, `shutting_down`, `idempotency_conflict`, `conflict`, `validation_failed`, `internal`. The management API adds `verification_required`, `last_account`, `last_project`, `account_test_failed` and `last_administrator` for refusals that no message can meet. The numeric mapping follows `docs/research/protocols.md`.

## 11. Data stores

| Store | Default | Contents | Consistency |
|---|---|---|---|
| critical | `/data/mailculvert.db` | configuration, identity, quota, queue, messages, audit, outbox | one transaction boundary |
| metrics | `/data/metrics.db` | time buckets, quantile sketches | fed from the outbox (topic `metrics`), replaceable without touching critical |
| logs | rotated JSON files in `/data/logs` | operational logs: a new file after 10 MiB or a day, kept for `log_days`, 375 files at most. The latest 5000 events are also in memory for the dashboard | best effort, drops are counted |
| payloads | `/data/spool` or the critical store | encrypted bodies | section 4 |
| keys | `/keys` (separate volume) | master key versions | created only when the critical store holds no encrypted data |

Recipients, envelope senders, subjects, bodies and secrets are encrypted in the critical store. Columns with the configuration of operators stay readable: `users.email`, `invitations.email`, `account_senders.pattern`, `credentials.allowed_senders` and `sources.senders`. Recipient and sender domains are also readable, because routing and reports group by them. Protect the data volume and its backups accordingly.

Retiring a key version keeps only its audit subkey (ADR 0008).

If encrypted data exists and its key is missing, the process refuses to start and names the missing key version. Audit entries form a hash chain with a keyed MAC per entry, written in the same transaction as the change they describe. Retention removes entries only from the beginning of the chain. `audit_start` names the last one that is gone, with its MAC, under a seal of its own, so the check goes on from there and says up to when entries were removed. Whoever removes entries by hand cannot make that seal.

More than one instance requires PostgreSQL or MySQL and `payload_backend = database`. An instance that finds another live instance on SQLite refuses to start.

The active database is recorded in the databases themselves (`docs/storage.md`). A move copies while mail flows, freezes the source, compares, and switches with one transaction in the source, which retires it and names its successor. The successor becomes active only after that, and any start from either side finishes what was interrupted. There is no list of changes that could be incomplete: each round compares pages of rows, so the pause grows with the size of the database. A move never leads back by changing a pointer. Both databases and every restored one carry the ID of their installation, and a restore makes a new one.

Tables to copy and to back up come from the migrations, not from a list. A backup is one encrypted, authenticated file without the master keys (`docs/backup.md`). Everything that was not finished is paused after a restore.

**Outcomes.** An application can be told what became of its mail (`docs/api-contract.md`, section Outcomes). The event is a row in the outbox, written in the transaction that changes the recipient, under the ID of the target as its topic. So none is lost and none is about a change that did not happen. Without a target nothing is written.

- There is no second queue. The outbox keeps the events, the target keeps the lease and the time of the next call, and mail goes through the queue like any message.
- One gateway serves a target at a time, with a lease of 60 seconds that every write repeats. A gateway that dies after a call and before the confirmation causes the same call again, with the same ID.
- No backscatter: the destination is only ever what a member of the project set up, and an address must be confirmed. Nothing goes to an envelope sender, and no DSN is made.
- Mail of the gateway itself (alerts, codes, reports) causes no events, so no report is about a report.
- The row holds identifiers and codes. The address is read when the event is sent, so an erasure reaches it, and it is shown in full only if whoever set the target up may read it at that moment.

## 12. Network surface

| Listener | Container port | Compose default |
|---|---|---|
| Dashboard, management API (`/api/v1`), REST submission (`/v1`), provider events (`/webhooks`), health, certificate checks | 8080 | `127.0.0.1:8080` |
| The same over HTTPS, when `https_listen` is set | such as 8443 | off |
| SMTP submission with STARTTLS | 2525 | `127.0.0.1:2525` |
| SMTP submission with implicit TLS | 4650 | `127.0.0.1:4650` |

The HTTP listener keeps places apart so that a stranger cannot take those of others. A client network is an IPv4 address or an IPv6 /64.

| What | At the same time | Of these, for one |
|---|---|---|
| Requests with a valid session, service token or API key | 288 | 256 for a user, service account or API key |
| Public requests, such as a sign-in | 128 | 32 for a client network |
| Calls to webhook sources and of providers | 128 | 32 for a source or provider account |
| Memory for the bodies of these calls | two of the largest | one of the largest for a source or account |
| Connections of each HTTP listener | 1024 | 640 for a client network |

A request takes one of the 288 only after its credential was checked, and that happens before its body is read. A webhook source and the secret path of a provider are looked up before the body too. A body that has to be read before its sender has proved anything must arrive within 10 seconds, plus one second for each MiB that has arrived.

When a share is full, a newcomer takes the place of the request whose body has been arriving longest, or of the connection that was last used longest ago. When a total is full, whoever has the most loses a place. A request whose body has arrived keeps its place, and so does a connection that works for somebody who has proved who they are. So clients that share one address do not lock each other out, not even when one of them takes every place. Memory is different: a source that has used its own share gets 503 until some is free. When others have used it all, one of them loses a body that is still arriving, so that two sources cannot keep a third out.

Callers with a valid credential are never pushed out by their own requests. One alone can have 256 places. When all are taken, a caller who has fewer than another one gets a place from whoever has the most: at once if a body there is still arriving, or else the next one that is given back. For that it waits up to 5 seconds, and those who have more cannot take the place first. So with two callers, each gets half. The shares are for one API key, not for a tenant: a tenant with many keys gets many shares. Give keys only to applications that need one, and limit a tenant by its quotas. A message that is being stored or delivered is never interrupted for this.

A connection ends after 60 seconds without a new request, also when it answers HTTP/2 pings, and after 10 seconds when the first request does not come. When no connection is left, 16 more are accepted for up to 5 seconds each. They answer only `/healthz` and `/readyz`.

A reverse proxy in front of the HTTP listener should be set up like this:

- List its address in `trusted_proxies`. Otherwise all its clients count as one network, for these limits and for the limit on failed sign-ins. A trusted proxy has no limit per network on connections, and closes idle ones itself.
- Let it append to `X-Forwarded-For` and set `X-Forwarded-Proto`.
- Let it read the whole request body before it passes the request on, and accept bodies as large as the largest message. Slow clients then hold no place in the gateway.
- Let it pass `/api/v1/events` on without buffering the response. The stream sends something every 15 seconds, so a read timeout of a minute is enough.

AUTH is offered only inside TLS. A self-signed certificate is generated on first start. The operator can replace it with files, or let an authority issue one over ACME (RFC 8555). All TLS listeners use the same certificate, and a new one is used from the next handshake on; sessions keep the one they began with.

**Managed certificates.** The names, the authority and the acceptance of its terms are start-up settings, because the certificate is needed before the listeners open. The authority checks a name with HTTP-01: it asks for `/.well-known/acme-challenge/<token>` on port 80 of the name, which must lead to the HTTP listener. There is no DNS-01, so no wildcard names, and no TLS-ALPN-01. Whoever needs those uses files.

- Everything shared is in the critical database, encrypted: the account at the authority, an order under way with its private key, the answers to its checks, and the certificate with its key. So any gateway can answer the authority, an interrupted order goes on after a restart, and all gateways use a new certificate within seconds.
- One gateway orders at a time. When it dies, another one continues within about a minute. With different settings, the gateway that started last decides.
- The renewal is due at two thirds of the lifetime, up to a thirtieth earlier by chance, or in the window that the authority suggests (RFC 9773). The old certificate stays in use until the new one is stored.
- After a failure the next attempt waits 5 minutes, then twice as long each time, up to 6 hours, and never less than the `Retry-After` of the authority. Changed settings are tried at once.
- Calls to the authority go through the egress policy. `acme_allow_internal` allows exactly the host and port of the directory.

With `https_redirect`, the plain HTTP listener sends page loads to `public_url` and refuses everything else, because a password or key that arrives there was sent in the clear. Health checks and the checks of the authority still work, and so do requests that a trusted proxy marks as HTTPS.

The SMTP server advertises `SIZE`, `PIPELINING`, `8BITMIME`, `ENHANCEDSTATUSCODES`, `STARTTLS` and `AUTH PLAIN LOGIN`. It does not offer `DSN`, `CHUNKING` or `SMTPUTF8`: DSN requires all of RFC 3461, CHUNKING adds a second body framing to defend, and addresses are ASCII only (internationalized domains must arrive in `xn--` form). Only CRLF ends a line; bare CR or LF is rejected. Bytes buffered before the STARTTLS handshake are discarded. A message with 8-bit content goes only to accounts that support it and is never converted.

**Hidden recipients.** A recipient whom neither `To` nor `Cc` names must stay unknown to all others. An account says in its manifest what it can do: take them as they are, take each one alone, or not at all. For the second kind, an attempt has either only named recipients and at most those hidden ones that go with them, or one hidden recipient alone. An account of the third kind is not eligible, with `needs_hidden_recipients`. The adapter checks it again before it sends.

**Attachments** of structured messages are stored as they came, each encrypted with the body, and become `multipart/mixed` and `multipart/related` only when they are sent. For providers with JSON fields, the files are written into the request as it is built, so one attempt holds them in memory once. What a provider refuses by name, extension or place in the text is in its manifest, so such an account is not eligible, with `needs_attachments`.

**Fields for the gateway.** `X-Mailculvert-Class` and `X-Mailculvert-Expires` are the only ones. `HeaderScanner` reads them, and they are cut out while the body streams into storage. The fingerprint of an idempotency key covers the message as the client sent it.

Header fields that control a provider's behavior (`X-SMTPAPI`, `X-SES-*`, `X-Mailgun-*`, `X-PM-*`, `X-MJ-*` and the like) are refused at submission. On a shared account they would let one tenant change another tenant's sending.

Every accepted message gets one `Received` header (RFC 5321 section 4.4). It always leaves out the client address and the authenticated user. The null sender `<>` is accepted only from credentials and sources that allow it, which none does by itself.

**Authors.** Readers see the `From` field, not the envelope sender. So every address in `From` and `Sender` must be an allowed sender of the credential or source, and a verified sender of the account, whatever the envelope sender is. The null sender is no exception. Otherwise the message is refused with `from_not_authorized` (550 5.7.1, 403). An address that is spelled out in a display name or a comment counts as an author too, because many mail programs show nothing else.

`HeaderScanner` reads these fields once for every input, and its result is the only way to submit raw MIME. The authors are kept in the encrypted envelope, so a replay, the account selection and the recheck before each attempt use the same list.

Mail programs disagree about unusual fields, and an address that only some of them see must not pass. What leaves a doubt is therefore refused with `message_malformed`: a second `From` or `Sender` field, an address without a domain, any group, comments or spaces inside an address, quoted local parts with special characters, encoded words that are nested or in an unknown character set, control characters, and characters that turn the direction of writing.

`Reply-To` and the `Resent-*` fields are not checked. They say where an answer goes or who passed a message on, and applications rightly name addresses there that they cannot send as. Mail programs do not show them as the author.

An SMTP client has 60 seconds from the connection to a successful sign-in, whatever it sends in between.

All outbound connections, including connection tests, webhooks and database connectors, go through one egress policy. It resolves the name, checks every address, connects to the checked address, and repeats this for each redirect. One address that is not permitted refuses the whole name. Loopback and private ranges are denied unless an instance administrator allows that exact host and port. Metadata, link-local, shared (RFC 6598), multicast and reserved ranges are always denied. Connections without encryption, SMTP and HTTP alike, need such an allowance and an internal address, and never carry a sign-in for SMTP.

An outgoing HTTP request is `unknown` after a failure as soon as hyper began to write it. A request that a closed connection never began to write is sent once on a new connection. If that cannot be opened, the client reports a `pre_submission_failure`, which the dispatcher still records as `unknown` because the commit point has passed.

## 13. Delivery order

1. Foundation: domain, crypto, store on SQLite, spool.
2. Slice: setup, sessions, credentials, SMTP submission, dispatch to Mailpit, timeline in the dashboard, Compose.
3. Engine: quotas, routing, retry, dead letters, REST submission.
4. Edges: providers, webhooks, connectors, PostgreSQL and MySQL, storage copy, alerts.
5. Operations: metrics, analytics, audit, identity extensions, backup, full dashboard.
6. Proof: fault injection, security tests, measurements, release workflow, acceptance evidence.

## 14. Settings, retention and personal data

**Settings.** What changes while the gateway runs is one document in the critical store, with a version for each change. Version 0 stands for the defaults. A change names single values, is checked as a whole together with everything else, and is based on a version. Going back copies an old version into a new one.

- Each gateway asks for the version every two seconds and gives the new values to those who use them. An SMTP session keeps the limits that it began with, and an attempt its timeouts.
- Whoever deletes by age reads the retention from the database in that moment, not from memory. So a gateway that has not noticed a change yet deletes nothing that is to be kept for longer now.
- What must be known before the database is open, and what belongs to one machine, stays in the configuration: addresses, ports, directories, database URLs, keys and the log level. The API shows it with its source, and what it takes to change it. It never shows a secret or a database URL.
- `workers` and `disk_reserve_mb` can be set in both places. The start-up key goes before the stored value for this gateway only, and the API says so. That gets a machine going again on which the stored value does not work.

**Retention.** Old messages go in transactions of at most 50 messages and 500 recipients, because SQLite has one writer and mail must not wait for it. A message is old when it has ended `history_days` ago. One that waits, is held or is paused has not ended. A message stays while an idempotency record names it, since a repeated request gets its answer from there, and its body stays while another message uses it. A removal and a replay lock the same body, so one of them sees what the other did. The preview of a change counts with the conditions that the removal uses.

**Erasure.** `personal_data.rs` in the store replaces the address by a placeholder at `erased.invalid`, encrypted like any other, so that whoever reads the history needs to know nothing about erasures. It works message by message and keeps no order: a stored one would have to name the person. Interrupted, it is asked for again. `message_authors` holds the hashes of sender and authors, because an envelope cannot be searched. SQLite runs with `secure_delete`, and the write-ahead log is emptied afterwards.

**The configuration as a file.** It holds settings, accounts without secrets, routing policies and limits, and a table that says what each identifier in them is called. An import finds workspaces, projects, credentials and accounts by name, and is one transaction. Its preview does the same and rolls back, so it finds what the import would find. An account that exists stays as it is; a new one is a draft until somebody gives it its secrets. Left out: sources, alerts, credentials, members, suppressions, budgets, quota groups, who may use a shared account, and bindings of policies to projects, which decide where mail goes and are made on purpose.
