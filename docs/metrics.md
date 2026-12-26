# Metrics

What the gateway counts, how it counts it, and how to read an answer. The code is `crates/mailculvert-metrics`; the names in `code style` are the names in the API.

A value that is not known is absent and carries a note. It is never shown as zero.

## Units

Three things are counted, and no number mixes them:

- **Messages**: one for each accepted submission.
- **Recipients**: one for each envelope recipient of a message.
- **Attempts**: one for each time a message is offered to a provider account, for one or more recipients.

## Counts

| Measure | Unit | Counts | Counted at |
|---|---|---|---|
| `accepted_messages` | messages | submissions that were stored | acceptance |
| `replayed_messages` | messages | the accepted messages that repeat an earlier one | acceptance |
| `accepted_recipients` | recipients | recipients of accepted messages, suppressed ones included | acceptance |
| `recipient_outcomes` | recipients | changes of a recipient into a state; group by `outcome`, because the sum over all states says nothing. Passing states (`sending`, `deferred`, `queued`) count each time | see below |
| `provider_accepted` | recipients | a provider took the message over. This is not delivery | the provider's acceptance |
| `delivered` | recipients | a provider event said so. Nothing else counts as delivered | the provider's acceptance |
| `bounces`, `complaints` | recipients | a provider event said so | the provider's acceptance |
| `unknown_recipients` | recipients | it is not known whether the provider has the message | the change |
| `attempts` | attempts | finished attempts; group by `outcome` for the outcome class | the end of the attempt |
| `throttles` | attempts | attempts with outcome `throttled` | the end of the attempt |
| `unknown_attempts` | attempts | attempts with outcome `unknown` | the end of the attempt |
| `retries` | attempts | attempts that try recipients of an earlier attempt again | the end of the attempt |
| `fallbacks` | attempts | the retries that went to another account | the end of the attempt |

Every count also exists as a mean per minute, for example `attempts_per_minute`. It is divided by the time for which there is data, not by the whole range.

**Late events.** `provider_accepted`, `delivered`, `bounces` and `complaints` belong to the moment the provider accepted the recipient, not to the moment the event arrived. A bounce that is reported on Tuesday for mail of Monday changes Monday. This is why a delivery rate can never pass 100 percent because of old mail, and why recent hours still rise.

**A recipient can count under several states.** One that was delivered and complained later counts once in each. The same event received twice counts once, because only a change of state is counted. `unknown` stays counted after somebody resolved it.

**Retries and replays.** A retry adds an attempt and no message or recipient. The next part of a long recipient list is an attempt but not a retry. A replay is a new message: it counts in `accepted_messages` and everything after it, and also in `replayed_messages`.

## Rates

A rate is always calculated from sums over the whole time it stands for, never from other rates. The default minimum sample is 20; below that the rate is absent with the note `too_few`.

| Measure | Numerator | Denominator | Unit of both |
|---|---|---|---|
| `delivery_rate` | `delivered` | `provider_accepted` | recipients, reporting accounts only |
| `bounce_rate` | `bounces` | `provider_accepted` | recipients, reporting accounts only |
| `complaint_rate` | `complaints` | `delivered` | recipients, reporting accounts only |
| `attempt_success_rate` | attempts `accepted` or `partial` | `attempts` | attempts |
| `throttle_rate` | `throttles` | `attempts` | attempts |
| `unknown_rate` | `unknown_attempts` | `attempts` | attempts |
| `retry_rate` | `retries` | `attempts` | attempts |
| `fallback_rate` | `fallbacks` | `attempts` | attempts |
| `availability` | attempts the provider answered | `attempts` | attempts |

**Reporting accounts.** Some accounts never say whether mail was delivered. The first three rates leave them out, and the answer has `reporting` beside the rate: how many accounts and recipients there are, and how many of them are silent. An account is a reporting one if it was set up to report deliveries when the attempt was made.

**Availability** is the share of attempts that did not end as `pre_submission_failure`, `auth_failure` or `unknown`. A refusal is an answer, so it does not lower availability. Group by `account` for availability per account. An account that nobody used has no availability.

## Durations

In milliseconds, as `p50`, `p90`, `p95` and `p99`, for example `attempt_latency_p95`.

| Measure | From | To | One sample for each |
|---|---|---|---|
| `queue_wait` | the job is due | the attempt starts | attempt, except one that follows another without a wait |
| `attempt_latency` | the attempt starts | it ends | attempt, whatever its outcome |
| `handover_time` | the message may be sent | the provider accepted it | accepted recipient |
| `delivery_time` | the message may be sent | the provider's own time of delivery | delivered recipient |

"May be sent" is the acceptance, or the requested send time if that is later. `handover_time` and `delivery_time` are the two end-to-end latencies: the second exists only for reporting accounts.

Quantiles come from HdrHistogram sketches that are merged for the time asked for. They are never averaged. A quantile is between the exact value and 1 percent above it, after rounding to whole milliseconds. Durations above 30 days count as 30 days. A quantile needs 2, 10, 20 or 100 samples (`p50` to `p99`), or the minimum sample of the query if that is higher.

## Quota

Remaining and consumed quota are read from the critical store at the time of the question, because that store authorizes every send by them (ADR 0006). The metrics database has no copy. The forecast is the one of the domain (`Limit::forecast`): it needs 20 attempts and 5 minutes. For a limit that other tenants use too, only the cap, what is left and the next reset are shown.

## Dimensions

`workspace`, `project`, `environment`, `class`, `ingress`, `provider`, `account`, `outcome`. None of them can hold an address, a message or request ID, or free text: identifiers and codes are parsed before they are counted.

`none` stands for a value that does not apply, such as the account of a recipient that was suppressed. At most 1000 workspaces, 5000 projects, 100 providers, 2000 accounts and 50,000 combinations are kept apart. What comes after that is counted under `other`, so totals stay right, and answers say `folded: true`. When half of the combinations are used, those without numbers are removed.

Messages have no provider, account or outcome yet when they are accepted, so their counts cannot be grouped or filtered by these. Rates cannot be grouped by `outcome`. Such a query is refused, not answered with zero.

## Reading an answer

| Field | Meaning |
|---|---|
| `range` | what was read: the range asked for, widened to whole steps |
| `complete_to` | the freshness: everything before this time is counted. It is at least 10 seconds behind, because an event gets its time before its transaction commits |
| `complete_from` | the first moment for which there are numbers |
| `gaps` | times in which events were lost, and how many at most. Only callers with instance scope see the number |
| `zone` | where days begin |
| `sample` | what a value is made of: the count, the denominator, or the number of durations |
| `total` | over the whole range and all series, also those left out |
| `omitted_series` | how many series did not fit |

Notes on a value: `partial` (data for a part of the time only, as in the current hour), `gap` (events of this time were lost), `missing` (no data) and `too_few`. A gap covers the time in which the lost events were written. A provider event that was lost may have belonged to an earlier time.

Limits: 1100 days, 1500 points in a series, 50 series, 3 grouping dimensions. A top list is a query with `top` and `order`. Top lists of quantiles rank the 50 groups with the most samples.

A comparison repeats the query for an earlier range, either the one right before or the same local time some days earlier. Whole local days stay whole when the clocks change. `change` is absent unless both totals are complete.

**Scopes.** The caller's scopes are a condition inside every statement. A tenant that uses a shared account sees its own traffic through it, and nothing that depends on the traffic of others. A grant on a single resource shows no numbers.

## From the event to the number

1. The critical store writes a metric event into its outbox, in the transaction of what it describes.
2. The consumer reads the oldest events and adds them up in memory.
3. One transaction in the metrics database adds the numbers and stores the position: the number of the batch and the IDs of its events.
4. The outbox deletes exactly these events.

If the process dies between 3 and 4, the next one finds the IDs and does step 4 first. So every event counts once. The position is a list of IDs and not "everything up to here", because a transaction can commit after one with a later ID.

If the metrics database is slow or away, mail goes on. The outbox keeps up to 500,000 events for up to 3 days. After that the oldest are dropped, and one gap event with their number and time takes their place. An event that cannot be read is skipped and counted as a gap of kind `unusable`. The number of a gap is an upper limit: if the connection broke during step 3, up to one batch of events can be both counted and later dropped.

## Storage

SQLite (`metrics.db`), PostgreSQL or MySQL. It must be a database of its own; the one of the critical store is refused. The SQL layer is that of `mailculvert-store` (`mailculvert_store::sql`); the store does not depend on the metrics, so there is no cycle.

Every batch adds to minutes, hours and days at once, so an hour is already complete before its minutes are deleted, and late events reach every level that is still kept.

| Level | Kept by default |
|---|---|
| minutes | 3 days |
| hours | 100 days |
| days | 800 days |

Stored days begin at midnight of one time zone, set when the database is created, and hours count from there. Questions in another zone are answered from hours or minutes, as far as these are kept. If a zone is not a whole number of hours away, only minutes fit.

Measured with `cargo nextest run --release -p mailculvert-metrics --run-ignored only --no-capture`, on SQLite, on a development machine (WSL2) that was doing other work: one million messages over 30 days, 6 tenants, 4 accounts, one recipient each, 3.75 million events, default retention.

| Figure | Value |
|---|---|
| Events per second, reading and confirming in a SQLite outbox included | 19,500 |
| Size of `metrics.db` | 73 MiB |
| Deliveries by day and account, 30 days | 4 ms |
| Attempts by hour and account, 30 days | 30 ms |
| p99 latency by day, 30 days | 7 ms |
| p99 latency by hour and account, 30 days | 178 ms |

The size follows the number of combinations that have mail in the same minute, not the number of messages. PostgreSQL and MySQL were not measured.

## Runtime readings

CPU, memory, open files, threads, disk, network, uptime, connection pools, SMTP sessions, workers and queue depth are read when asked and not stored. Each says whose value it is: `process`, `container` (the cgroup v2 of the process) or `host`. One that cannot be read is absent with a reason. CPU use in cores needs two readings. Network counts belong to the network namespace: they are marked `container` if the process sees a cgroup namespace of its own, which is wrong for a container that uses the network of the host.

## Unusual hours

The indicator compares one complete hour with the same local hour of the same weekday in the 8 weeks before. At least 4 of those must be complete and without a gap; otherwise it says `not_enough_history`.

- Usual value: the median of the earlier hours.
- Spread: the largest of 1.4826 times the median absolute deviation, the square root of the usual value, and 1.
- `high` or `low`: at least 4 spreads away from the usual value.

It knows nothing about holidays or campaigns.

## Cost

The estimate is the price of an account times the units its provider charges, by the same charging rule that settles its quota. Unknown outcomes count as charged. It leaves out free allowances and volume discounts, and uses today's price for the whole range. For a partly accepted attempt, refused recipients count as refused for good.

There is one sum for each currency; nothing is converted. Traffic without a price is listed and not in any sum. `confidence` is `low` with unpriced traffic or incomplete data, `medium` when a price is newer than the range or its age is unknown, when it comes from a price list, or when there are unknown outcomes, and otherwise `high`. The answer lists the reasons.

The saving against a reference account is what the same mail would have cost there, less what it did cost. Accounts without a price or with another currency are left out and named.

## Export

CSV or JSON, written while it is read, with every series and every point. In CSV, text that starts with `=`, `+`, `-`, `@`, a tab or a line break gets an apostrophe in front, so that no spreadsheet runs it. An export that fails ends with an error, and its JSON is then not valid.

## Moving to another database

The critical store holds the ID of the active metrics database and the last batch it confirmed. Only the active one may delete events from the outbox.

1. The new database must be empty, or hold an earlier failed copy from the same source, and have the same time zone.
2. History is copied while the consumer goes on, then once more for what changed meanwhile.
3. The consumer is asked to wait. The rest is copied, and row counts and sums of both are compared for every level and metric.
4. The critical store changes the active ID, on the condition that the old database confirmed nothing after the batch that was copied. Otherwise step 3 starts again, at most 5 times.

Until step 4 the old database is active and complete, so a failure or crash at any point needs no repair: repeat the move. A move that died stops holding the consumer after 2 minutes. No step touches quota, queue or messages. The settings of the new database must be stored before step 4.

If the active database is lost for good, `Metrics::start_over` makes an empty one active. Its numbers begin with the oldest event that is still in the outbox.

In the running gateway the database is `metrics.db` in the data directory, or the one that `metrics_database_url` names. A move in the dashboard goes before both: where the new database is gets stored, encrypted, before it becomes the active one. The old one is left as it is. A SQLite file that a move makes is called `metrics-<random>.db`.

A missing file is never made again by itself, because an empty database would look like no mail. The gateway notices within a few seconds that the file in use is gone, names the problem `metrics_lost`, and goes on sending. Events wait in the critical store up to the limit in the section on storage. Put the file back, or start over.
