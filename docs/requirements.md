# What was asked, and what exists

The 49 requirements of the order, each compared with the code of this tree on 2026-12-26. It says what is missing as plainly as what is there. The order of the numbers is that of the request and does not change.

## How to read it

| Word | Means |
|---|---|
| Implemented | the code is there and is used by the running program |
| Tested locally | a named test in this repository covers it. It ran on one development machine |
| Real service | tried against the service itself, such as a mail provider. A database or broker of the real maker in a container is named as such and is no cloud service |
| Missing or different | not there, only partly there, or decided otherwise |

- Paths with a directory other than `web/`, `docs/`, `deploy/`, `migrations/` or `.github/` are below `crates/`, without the prefix `mailculvert-`: `smtp/src/data.rs` is `crates/mailculvert-smtp/src/data.rs`, and `mailculvert/src/serve.rs` is `crates/mailculvert/src/serve.rs`.
- Most tests of the store are functions in `store/src/tests/` that run on SQLite as `sqlite::<name>`, and on PostgreSQL 18 and MySQL 8.4 inside of one test for each, `tests::containers::postgres` and `tests::containers::mysql`.
- `cargo nextest run -p mailculvert-store -E 'test(tests::sqlite::)'` runs all cases of the store on SQLite, `--all-features -E 'test(tests::containers::)'` on the two servers. One case runs by its name.
- Commands run in the root of the repository. Tests that use containers need Docker.

### The test runs behind this document

| Run | Result |
|---|---|
| `cargo nextest run --workspace --all-features --locked --no-fail-fast`, 26 December, 16:12 to 16:29 | 1188 tests ran: 1186 passed, 2 failed. Both tests looked too early: `what_is_particular_to_jetstream` read a gauge between two measurements, and `a_reading_corrects_both_ways_and_a_failed_one_nothing` saw a deferred job while it was looked at again. Both were corrected and pass. 23 more tests are ignored by default: 8 fault tests, 7 measurements, 8 helper processes |
| The 8 fault tests, `cargo nextest run -p mailculvert --test faults --run-ignored all --locked -j 1`, 26 December, 16:29 to 16:39 | all 8 passed |
| `pnpm --dir web e2e`, 26 December | 760 passed, 1 skipped: `web/e2e/stack.spec.ts`, which needs a real gateway. The 760 use invented answers. Those answers refuse every path and query parameter that `web/openapi.json` does not know |
| `pnpm --dir web e2e stack` against the release image, 26 December | passed. From an empty installation to the first message in Mailpit in 3.1 seconds |
| `deploy/check-image-install.sh mailculvert:local`, 26 December | passed, with a registry on the same machine. It ends with an error when one of its checks fails |
| `cargo fuzz run` for `header_block` and `line_reader`, 26 December, 5 minutes each | 3.3 and 3.0 million inputs, no crash |
| Trivy on the image, 26 December | nothing that has a fix. Without a fix: one high finding in `libc6` (CVE-2026-146838) and medium ones in libraries of the base image. The program does not load `libstdc++`, `libssl` or `libgomp` |
| Tests of `mailculvert`, `-app`, `-http` and `-spool` once more, after the last changes | 368 passed |
| `bench/load.py mailculvert:local --check`, 26 December | the figures are in section 2, and lie within the budgets of the script |
| Format, clippy with warnings as errors, cargo-deny, `pnpm audit`, gitleaks over the whole history, actionlint | all clean |
| CI on GitHub | never ran, and neither did the nightly and the release workflow |

The start of the arm64 image:

It was built on an amd64 machine in 4 minutes and started under qemu. It became ready, served the dashboard, made a setup code and wrote a backup. No arm64 machine was used.

The long run, `bench/load.py mailculvert:local --soak 30m` with 4 clients:

| Accepted | Arrived | Per second | Median | p95 | p99 | Longest | Peak memory | 30 seconds after |
|---|---|---|---|---|---|---|---|---|
| 93,988 | 93,988, none twice | 52 | 72 ms | 113 ms | 129 ms | 794 ms | 109 MiB | 109 MiB |

Other work ran on the machine during a part of it.

These runs found four errors in the gateway or its image. All are corrected:

| Found by | Error |
|---|---|
| `every_disk_fills_up_and_is_free_again` | the bodies of refused or repeated large messages stayed in the spool until the hourly clean-up |
| `web/e2e/stack.spec.ts` | the message list did not load once an environment was chosen |
| `bench/load.py`, first run | with a read-only file system SQLite could not make temporary files, and nothing was sent any more once there was a backlog. The image now sets `SQLITE_TMPDIR` |
| `bench/load.py` | the process kept much memory after large attachments. `MALLOC_MMAP_THRESHOLD_` in the image lowered the peak from 495 to 149 MiB |

[acceptance.md](acceptance.md) lists the scenarios of the order with the command for each.

## Overview

| No | Requirement | Implemented | Tested locally | Real service | Largest gap |
|---|---|---|---|---|---|
| 1 | Modular monolith in Rust | yes | partly | does not apply | nothing checks the layers but the manifests |
| 2 | Performance | partly | partly | does not apply | no budget for throughput, no figures with PostgreSQL or MySQL |
| 3 | Dashboard | yes | yes, with invented answers | does not apply | the model asked for was not used |
| 4 | Start with one command | yes | yes | does not apply | after a new container only the administrator and a backup are checked |
| 5 | Roles and scopes | partly | yes | does not apply | no grant for a single resource |
| 6 | Native metrics | yes | yes | does not apply | none |
| 7 | Switchable storage | yes | yes, real servers in containers | managed databases: no | none |
| 8 | Load balancing | yes | yes | no | none |
| 9 | Failover | yes | yes | no | none |
| 10 | No active provider needed | yes | yes | does not apply | none |
| 11 | Several accounts per provider | yes | yes | no | none |
| 12 | Quota windows | yes | yes | no | a limit for a credential or a provider only over the API |
| 13 | Unified gateway | yes | yes | does not apply | examples are not run |
| 14 | Hierarchical routing | yes | yes | no | a policy cannot be deleted |
| 15 | SmartRelay parity | yes | mostly | does not apply | one difference was planned and not built |
| 16 | Structured logging | partly | partly | does not apply | one stream for all categories |
| 17 | Correlation | yes | yes | does not apply | no distributed tracing |
| 18 | Privacy | yes | yes | does not apply | none |
| 19 | Shared errors | yes | yes | does not apply | none |
| 20 | Alerting | yes | yes | no | no channel was tried for real |
| 21 | Security | partly | partly | does not apply | no full ASVS level 2 review |
| 22 | Monitoring workflows | partly | partly | does not apply | load of the machine has no history |
| 23 | Design patterns | yes | does not apply | does not apply | none |
| 24 | Credential protection | partly | yes | no | no KMS |
| 25 | Configuration in the interface | yes | yes | does not apply | addresses and ports need a restart |
| 26 | Durable queue | yes | yes | does not apply | no machine was switched off |
| 27 | Delivery modes | yes | yes | no | set for each credential, not for a project |
| 28 | Retries | yes | yes | no | none |
| 29 | Dead letters and replay | yes | yes | does not apply | the filter by provider only over the API |
| 30 | No duplicates | yes | yes | no | none |
| 31 | Breakers and health | yes | yes | no | each gateway has its own |
| 32 | States and late events | yes | yes | no | no event of a real provider was seen |
| 33 | Atomic quota | yes | yes | does not apply | none |
| 34 | Priority classes | yes | yes | does not apply | none |
| 35 | Rule editor and simulator | partly | yes | does not apply | the form covers 5 of 14 conditions |
| 36 | Providers | yes | yes, against stand-ins | **no** | no provider was tried for real |
| 37 | SMTP and MIME | yes | yes | Let's Encrypt: no | certificates over HTTP-01 only |
| 38 | Deliverability | partly | yes | no | no unsubscribe handling of its own |
| 39 | Tenants and shared pools | yes | yes | does not apply | none |
| 40 | Identity | yes | yes | no | invitations are not mailed |
| 41 | Audit trail | yes | yes | does not apply | none |
| 42 | Analytics | partly | yes | does not apply | no custom widgets, no full-text search |
| 43 | Storage boundaries | partly | yes | does not apply | no choice of log destination |
| 44 | Resilience | yes | yes | does not apply | none |
| 45 | Deployment | yes | partly | no | backups go to a directory only. For arm64 see the top |
| 46 | Verification | partly | partly | no | no visual regression, short fuzz runs only |
| 47 | Release quality | partly | partly | no | workflows not run |
| 48 | Three ways to install | partly | yes | no | nothing is published |
| 49 | Email sources | yes | yes, real brokers in containers | AWS SQS: no | none |

## 1. Rust modular monolith

- **Implemented:** 13 crates in one workspace, `Cargo.toml`. The domain has no internal dependency and no HTTP, SMTP, SQL or vendor library: `domain/Cargo.toml`. Ports are traits in `app/src/ports.rs`. Typed identifiers: `domain/src/id.rs`. Errors: `domain/src/error.rs`. Toolchain and lock files: `rust-toolchain.toml`, `Cargo.lock`, `web/pnpm-lock.yaml`.
- **Tests:** `round_trips_and_sorts_by_time`, `rejects_foreign_prefix_overflow_and_noncanonical_text`, `every_code_round_trips_through_text_and_json`.
- **Run:** `cargo nextest run -p mailculvert-domain`
- **State:** implemented, tested locally.
- **Missing or different:** the direction between crates is kept by the manifests only, no test fails when somebody adds a wrong dependency. Whether tests were written first cannot be seen in the code.

## 2. Performance

- **Implemented:** bodies stream through SMTP, REST, encryption and rendering: `smtp/src/data.rs`, `spool/src/writer.rs`, `app/src/render.rs`. Password hashing and disk work leave the async threads: `crypto/src/password.rs`, `spool/src/files.rs`. Queues are bounded: `connectors/src/inbox.rs`, `mailculvert/src/logging.rs`.
- **Tests that run each time and fail above a limit:** `a_large_message_is_never_held_in_memory` (24 MiB over SMTP, below 1 MiB of heap), `a_large_body_passes_through_one_reused_buffer` (10 MiB, below 512 KiB allocated), `a_body_of_25_mib_is_not_buffered` (below 1 MiB), `twenty_five_megabytes_pass_through_without_being_collected` (REST, below 2 MiB).
- **Measurements that only print:** `throughput_of_small_messages_over_one_connection`, `throughput`, `removal_of_history` (with median and p99), `a_hundred_thousand_messages`, `a_backup_of_a_cold_file`, `a_million_messages_are_searched`, `a_month_with_a_million_messages`.
- **Load on the release image:** `bench/load.py` starts the image and a Mailpit, submits for 30 seconds in each of four shapes, and then compares what was accepted with what arrived. With `--check` it fails above a budget: 95 percent of the small submissions within 500 ms, 512 MiB of memory at the peak, 64 MiB of growth after the load.
- **Run:** `cargo nextest run -p mailculvert-spool -p mailculvert-smtp -E 'test(buffer) or test(memory)'`, `bench/load.py mailculvert:local --check`, and for the store alone `cargo nextest run --release -p mailculvert-store --run-ignored only --no-capture -E 'test(throughput)'`

Measured on 26 December with SQLite, on 14 cores under WSL2 with a virtual disk. The times are those of the answer to a submission. They are not the time until a provider has the message.

| Load | Accepted per second | Median | p95 | p99 |
|---|---|---|---|---|
| REST, small | 106 | 148 ms | 183 ms | 200 ms |
| SMTP, small | 129 | 122 ms | 151 ms | 167 ms |
| REST, 50 recipients | 56, which is 2,800 recipients | 144 ms | 177 ms | 189 ms |
| REST, 5 MiB attachment | 23 | 114 ms | 148 ms | 177 ms |

9,451 messages were accepted and 9,451 arrived, none twice. Memory was 89 MiB when idle, 166 MiB at the peak with attachments, and 138 MiB half a minute after the load.

- **State:** implemented in part, tested in part.
- **Missing or different:**
  - There is a budget for latency and for memory, and none for throughput. The script runs in the nightly workflow, which has never run on GitHub.
  - Not measured: the whole path with PostgreSQL or MySQL, the time of a one-time code from submission to hand-over under load, a real provider.
  - One development machine gave these figures. They say little about another one.
  - ADR 0003 calls the limit of 32 KiB for bodies in the database an estimate until load measurements confirm it. Nothing records that this happened.

## 3. Dashboard

- **Implemented:** React, TypeScript, Vite, Tailwind and shadcn in `web/`, embedded by `http/src/dashboard.rs`. Every page of the order exists: `web/src/app/router.tsx`. Virtual rows for messages: `web/src/pages/messages.tsx`. Charts with a table beside them: `web/src/components/chart.tsx`, `web/src/components/trend.tsx`. Light, dark, command palette: `web/src/app/shell.tsx`.
- **Tests:** `checkViews` in `web/e2e/views.ts` opens each listed view on phone, tablet and desktop in both themes, and checks for WCAG 2.2 AA with axe and for sideways scrolling. Keyboard only: `messages can be opened, filtered and searched with the keyboard alone`, `an incident is acknowledged with the keyboard alone`. States: `an unreachable gateway is explained and can be retried`, `losing the event stream is announced, and the notice goes away on reconnection`, `numbers from before a failed refresh stay, and say that they are old`. Served by the program: `the_dashboard_answers_its_own_routes_only`, `the_policy_allows_nothing_unsafe`.
- **Run:** `pnpm --dir web build && pnpm --dir web e2e`
- **State:** implemented, tested locally with invented answers of the API.
- **Missing or different:**
  - **The model asked for, `openai-codex/gpt-6.3-astra`, was not available.** The main agent and other subagents, all on Claude models, built the dashboard. No part of it comes from the subagent that was asked for.
  - The check in the release build is `a fresh installation sends its first message from the browser` in `web/e2e/stack.spec.ts`. It passed against the release image. It covers setup, one account, one credential, one message and the message list. The other pages were not tested in a release build.
  - Screenshots are taken and not compared with anything. Only Chromium is used. Axe finds a part of accessibility problems; nobody tested with a screen reader.
  - Two flows are tested with the keyboard alone, not all.
  - The palette finds pages and themes, not messages or accounts.

## 4. Start with one command

- **Implemented:** `compose.yaml` without an `.env` file, on `127.0.0.1` only. Database, keys and certificate are made at the first start: `mailculvert/src/storage.rs`, `mailculvert/src/tls.rs`. Setup code from the host, once, for 15 minutes: `app/src/identity/setup.rs`. Setup pages: `web/src/pages/setup.tsx`.
- **Tests:** `the_first_message_arrives_unchanged_and_survives_a_restart`, `setup_goes_from_a_code_to_the_dashboard`, `two_setups_with_one_code_make_one_administrator`, `five_wrong_attempts_invalidate_a_code`, `strangers_cannot_use_up_a_code`, `refuses_to_start_when_it_would_do_harm`. With Compose: `web/e2e/stack.spec.ts` for the clone, and `deploy/check-image-install.sh` for the image. The script makes the container again and signs in as the administrator from before.
- **Run:** `cargo nextest run -p mailculvert --test gateway`, `deploy/check-image-install.sh mailculvert:local`
- **State:** implemented, tested locally as a program and as a container.
- **Missing or different:** the check with a new container looks at the administrator and makes a backup. That accounts, credentials and messages survive is tested with a new process, not with a new container.

## 5. Roles and scopes

- **Implemented:** `domain/src/permission.rs`, `app/src/identity/access.rs`, `store/src/scope.rs`, one rule for each route in `http/src/routes.rs`. Custom roles, service accounts and a preview of permissions: `http/src/members.rs`, `http/src/service_accounts.rs`, `web/src/pages/members.tsx`.
- **Tests:** `every_route_follows_the_permission_table` fails for a route without a sample, and asks as members of two tenants. `lists_without_a_filter_show_only_the_callers_own`, `an_api_key_reaches_only_submission_in_its_own_environment`, `nothing_crosses_scopes`, `nobody_gives_a_permission_they_lack`, `the_preview_agrees_with_authorize`, `builtin_roles_match_the_contract_table`.
- **Run:** `cargo nextest run -p mailculvert-http --test access`
- **State:** implemented but for one scope, tested locally.
- **Missing or different:** the domain knows grants for a single resource, but `CreateGrant` in `http/src/members.rs` takes only workspace, project and environment. So nobody can be given one account or one source.

## 6. Native metrics

- **Implemented:** the crate `metrics`. Measures and denominators: `metrics/src/catalogue.rs`. Queries: `metrics/src/query.rs`. Limits on the number of values: `metrics/src/tally.rs`. Defined in `docs/metrics.md`.
- **Tests:** `totals_equal_a_direct_count`, `quantiles_of_merged_ranges_stay_within_one_percent`, `more_values_than_allowed_are_folded_and_counted`, `unknown_times_are_absent_and_not_zero`, `a_consumer_killed_at_any_step_counts_every_event_once`, `a_tenant_sees_only_its_own_traffic`, `days_follow_the_clock_changes`.
- **Run:** `cargo nextest run -p mailculvert-metrics --all-features`
- **State:** implemented, tested locally on SQLite, PostgreSQL and MySQL.
- **Missing or different:** there is no endpoint in the Prometheus format, which was not asked for.

## 7. Switchable storage

- **Implemented:** `store/src/moves.rs`, `store/src/copy.rs`, `store/src/role.rs`, `app/src/storage.rs`, `web/src/pages/data.tsx`. The way back is another move, or `mailculvert storage undo` for a switch that nobody used.
- **Tests:** `every_table_is_copied`, `a_move_under_load_loses_and_repeats_nothing`, `killed_at_every_step_of_a_move`, `a_lost_target_leaves_the_source_in_use`, `retired_database_gives_no_work`, the six directions `sqlite_to_postgres` to `mysql_to_postgres`. With the real program: `the_data_moves_through_all_databases_while_mail_flows`, `killed_while_the_data_moves_to_and_from_postgres`, `killed_while_the_data_moves_to_and_from_mysql`, `the_data_moves_over_verified_tls`, and at night `a_switch_to_a_database_that_fails_is_taken_back`.
- **Run:** `cargo nextest run -p mailculvert-store --all-features -E 'test(custody)'`, `cargo nextest run -p mailculvert --test custody`
- **State:** implemented, tested locally against real servers in containers.
- **Missing or different:** the first of the tests with the real program failed in 2 of 9 earlier runs. The cause was not found. It has passed in every later run that is recorded here, the one at the top included. The kill at every single step runs on SQLite; for the servers the program is killed once in each phase. Managed databases of a cloud were not tried.

## 8. Load balancing

- **Implemented:** 13 strategies in `Strategy` of `domain/src/routing.rs`: priority, round robin, weighted round robin, random, weighted random, least used, least active, most remaining quota, lowest latency, highest success rate, cost based, free tier first, adaptive. Filters come first, each with a reason.
- **Tests:** `every_filter_has_its_own_reason`, `weighted_round_robin_is_exact_over_a_cycle`, `random_strategies_stay_near_their_shares`, `simple_figures_decide_and_ties_break_by_priority_then_use_then_id`, `members_without_trustworthy_metrics_take_the_median`, `unmeasured_accounts_get_a_bounded_share_of_ordinary_mail`, `parallel_jobs_share_a_rotation_exactly_and_it_survives_a_restart`.
- **Run:** `cargo nextest run -p mailculvert-domain -E 'test(routing)'`
- **State:** implemented, tested locally.
- **Missing or different:** nothing known. `free_tier_first` needs a limit that is marked as a free allowance; the dashboard can create one for an account or a group (`web/src/pages/limits.tsx`).

## 9. Failover

- **Implemented:** `evaluate_fallback` in `domain/src/routing.rs`, conditions and cooldown in the policy, limits on attempts and time, cycles refused on saving.
- **Tests:** `fallback_is_refused_where_it_could_duplicate_or_bypass`, `no_fallback_gets_around_a_sender_restriction`, `fallback_stops_at_the_limits_and_recovers_after_the_cooldown`, `cycles_and_deep_nesting_are_rejected`, `falling_back_always_ends`, `another_account_takes_over_only_where_no_duplicate_or_bypass_is_possible`.
- **Run:** `cargo nextest run -p mailculvert-domain -p mailculvert-app -E 'test(fallback) or test(falling_back)'`
- **State:** implemented, tested locally.
- **Missing or different:** nothing known.

## 10. No active provider needed

- **Implemented:** states in `domain/src/state.rs`, health beside them, reasons in `blocked_reasons` of an account, the last account only after a confirmation: `app/src/admin/accounts.rs`, `web/src/components/account-manage.tsx`.
- **Tests:** `a_new_installation_is_ready_but_not_for_live_traffic`, `only_a_tested_account_can_be_enabled`, `the_last_account_stops_only_after_an_acknowledgement`, `two_accounts_stopped_at_once_leave_one`, `unavailable_says_when_to_come_back`; in the browser `disabling the last account needs a second, informed step`.
- **Run:** `cargo nextest run -p mailculvert-app --test admin`
- **State:** implemented, tested locally.
- **Missing or different:** `unhealthy` is a health value and not a state, so that an account can be enabled and unhealthy at once.

## 11. Several accounts per provider

- **Implemented:** `store/src/tenancy.rs`, `app/src/tenancy/accounts.rs`, shared limits of an organization as quota groups in `app/src/tenancy/groups.rs`. Secrets are never returned and are replaced by name.
- **Tests:** `three_accounts_of_a_group_share_the_last_unit`, `a_rotated_secret_replaces_only_its_field`, `an_edit_never_takes_a_password_elsewhere`, `a_stalled_account_does_not_slow_down_another`, `a_group_has_one_limit_and_an_archived_project_takes_nothing`.
- **Run:** `cargo nextest run -p mailculvert-store -E 'test(tests::sqlite::)'`, `cargo nextest run -p mailculvert --test tenancy`
- **State:** implemented, tested locally.
- **Missing or different:** "pause" of one account is called drain or disable. Its use over time is in the analytics, and the history of its limits on the page of the quotas.

## 12. Quota windows

- **Implemented:** second to month, custom, sliding and rolling 24 hours: `domain/src/quota.rs`. Reservation: `store/src/quota.rs`. Corrections, history, forecast: `store/src/limits.rs`. Reading the count of a provider, and what others use there: `store/src/usage.rs`, `app/src/usage.rs`. All of it but two kinds of limit is in the dashboard: `web/src/pages/limits.tsx`, `web/src/components/limit-history.tsx`.
- **Tests:** `a_skipped_reset_time_moves_past_the_gap`, `a_repeated_reset_time_resets_once_at_the_first`, `windows_cover_a_year_without_gaps_or_overlaps`, `sliding_window_counts_every_bucket_inside_it`, `a_forecast_needs_data_and_respects_the_reset`, `a_stated_count_corrects_both_ways_beside_reservations`, `a_reading_corrects_both_ways_and_a_failed_one_nothing`; in the browser `an edit of a limit keeps every part of its period`, `a free allowance with a period of its own is added for an account, and not for a project`, `a correction gives back with a reason, and shows in the history`.
- **Run:** `cargo nextest run -p mailculvert-domain -E 'test(quota)'`, `cargo nextest run -p mailculvert-store -E 'test(tests::sqlite::)'`
- **State:** implemented, tested locally. No count of a real provider was read. Five providers can be asked over HTTP: Amazon SES, Brevo, SMTP2GO, SendGrid, MailerSend.
- **Missing or different:** a limit for a single credential or for a whole provider can be created only over the API.

## 13. Unified gateway

- **Implemented:** SMTP in `smtp/src/server/`, REST under `/v1` in `http/src/submission.rs` with batch, idempotency, status, raw MIME and structured messages. OpenAPI 3.1: `web/openapi.json`. Examples and a form that sends: `web/src/pages/developers.tsx`. Hidden recipients: `providers/src/providers/content.rs`.
- **Tests:** `structured_and_raw_mail_is_stored_and_answered_with_its_ids`, `a_batch_reports_each_message`, `a_repeated_key_returns_the_first_ids_and_other_content_is_refused`, `raw_mail_follows_the_same_rules_as_smtp`, `the_committed_openapi_document_is_current`, `hidden_recipients_get_a_message_each_where_they_cannot_hide`.
- **Run:** `cargo nextest run -p mailculvert-http --test submission --test contract`
- **State:** implemented, tested locally.
- **Missing or different:** the form sends a real message. It is safe only with a key of an environment whose one account is Mailpit, and the page says so. The curl, Node and Python examples are run by no test.

## 14. Hierarchical routing

- **Implemented:** nested pools, each with a strategy, and versions of a policy: `domain/src/routing.rs`, `store/src/policies.rs`. Checked again before each attempt: `store/src/dispatch.rs`, `look_again`.
- **Tests:** `providers_by_priority_with_a_strategy_of_their_own` (the example of the order), `one_of_two_operators_saves_a_policy`, `a_policy_is_checked_for_every_environment_it_serves`, `recheck_sees_revocation_suppression_and_orders`, `changed_account_and_foreign_account_are_refused`; in the browser `a second project gets a new policy, and the choice says who else uses one`.
- **Run:** `cargo nextest run -p mailculvert-domain -E 'test(providers_by_priority)'`
- **State:** implemented, tested locally.
- **Missing or different:** the page `web/src/pages/routing.tsx` edits the policy that serves the chosen environment, goes back to older versions, creates policies and chooses one for each project and environment. A policy cannot be deleted, neither there nor over the API. It can be renamed only over the API.

## 15. SmartRelay parity

- **Implemented:** `docs/smartrelay-parity.md`: 55 behaviors at commit `0a9531036895d7148ceba2cf3cb08da94fb3a16c`, each with the place in this code, the test and the difference.
- **Tests:** named there for each row.
- **State:** implemented, tested locally.
- **Missing or different:** one improvement that the first version of that document recommended does not exist: a switch for the `Received` field (SR-19). SR-43 and SR-44 have no test of their own, SR-06, SR-26, SR-53, SR-54 and SR-55 only for a part.

## 16. Structured logging

- **Implemented:** `mailculvert/src/logging.rs`: JSON through `tracing` to standard output and to files that change after 10 MiB or a day. Bounded queues that drop and count. Every line that the gateway itself writes has a stable name in the field `event`; lines of libraries have none. The last 5000 events in the dashboard: `app/src/insight/logs.rs`. The audit trail is in the database, in the transaction of the change, and is never dropped: `store/src/audit.rs`.
- **Tests:** `files_turn_over_by_size_and_age_and_old_ones_go`, `libraries_stay_quiet_at_every_level`, `a_reader_that_stalls_costs_log_events_and_nothing_else`, `the_buffer_keeps_the_latest_and_filters_by_level_and_name`, `only_committed_changes_are_audited`.
- **Run:** `cargo nextest run -p mailculvert -E 'test(logging) or test(a_reader_that_stalls)'`
- **State:** implemented in part, tested in part.
- **Missing or different:**
  - Categories are the first part of the event name in one stream. There are no separate files or levels for them.
  - No test checks that every line has its name. That was read in the code.
  - With several gateways, the log page shows only the one that answers.

## 17. Correlation

- **Implemented:** identifiers for request, SMTP session, submission, message, job, attempt and upstream: `domain/src/id.rs`. Search: `store/src/read.rs`, `search_parts`. Timeline: `app/src/admin/timeline.rs`. A replay is a new message with a link, a retry another attempt.
- **Tests:** `message_list_pages_and_filters`, `searches_find_domains_sessions_and_hidden_addresses`, `a_fallback_reads_as_a_story_without_internal_states`, `the_timeline_names_the_source`, `twenty_requests_at_once_create_one_replay`.
- **Run:** `cargo nextest run -p mailculvert-store -E 'test(searches_find) or test(the_timeline_names) or test(one_replay)'`
- **State:** implemented, tested locally.
- **Missing or different:** there is no distributed tracing (OpenTelemetry). The search `q` takes the ID of a message, submission, request, SMTP session, job, attempt or upstream, always the complete one. So a log line with a job or an attempt leads to its message.

## 18. Privacy

- **Implemented:** masked addresses and audited reveal: `app/src/admin/messages.rs`. Retention: `store/src/history.rs`. Find, export and erase: `store/src/personal_data.rs`, `web/src/pages/personal-data.tsx`. Law 27 of 2022 (UU PDP) beside the GDPR: `docs/privacy.md`.
- **Tests:** `an_erased_person_is_nowhere`, `a_person_is_found_exported_and_erased`, `a_shorter_retention_deletes_what_its_preview_counted`, `addresses_are_masked_until_somebody_entitled_asks_and_that_is_audited`. Canaries: `no_secret_and_no_mail_address_is_readable_in_the_files`, `secrets_appear_once_and_never_in_the_log`, and `assert_no_secret_was_logged` in the tests of the program.
- **Run:** `cargo nextest run -p mailculvert-store -E 'test(an_erased_person) or test(shorter_retention) or test(canary)'`, `cargo nextest run -p mailculvert-http --test canary --test settings`
- **State:** implemented, tested locally.
- **Missing or different:** no lawyer has read `docs/privacy.md`, and it says that it is no legal advice. An address inside a body is not found by an erasure.

## 19. Shared errors

- **Implemented:** one enum with HTTP status, SMTP code, enhanced code and whether to retry: `domain/src/error.rs`. Rendered by `http/src/problem.rs` and `smtp/src/server/answer.rs`.
- **Tests:** `protocols_agree_on_whether_to_retry`, `messages_fit_on_one_smtp_line`, `only_retryable_errors_carry_a_delay`, `a_rejection_never_repeats_input`.
- **Run:** `cargo nextest run -p mailculvert-domain -E 'test(error)'`
- **State:** implemented, tested locally.
- **Missing or different:** replies about the SMTP protocol itself, such as a wrong order of commands, are fixed texts in the SMTP crate.

## 20. Alerting

- **Implemented:** the crate `alerts`: 17 rules from the start, 16 conditions in `alerts/src/rule.rs`, Telegram, Discord, Slack and webhook in `alerts/src/channel/http.rs`, email through an own server or the gateway in `alerts/src/channel/email.rs`, the dashboard, windows in `alerts/src/maintenance.rs`, escalation and reminders in `alerts/src/state.rs`.
- **Tests:** `a_flapping_value_gives_one_incident`, `acknowledging_stops_escalation_and_reminders`, `a_window_across_daylight_saving_records_and_tells_later`, `subjects_that_fail_one_by_one_meet_the_hourly_limit`, `without_a_database_a_critical_notice_still_goes_out`, `telegram_gets_the_documented_request`, `discord_gets_the_documented_request`, `slack_gets_the_documented_request`, `an_outage_is_one_incident_that_people_hear_of`.
- **Run:** `cargo nextest run -p mailculvert-alerts`
- **State:** implemented, tested locally against servers that answer as documented. Telegram, Discord and Slack were not tried for real.
- **Missing or different:** nothing in the gateway tells you that its host is down. `docs/alerts.md` says to watch `/readyz` from outside.

## 21. Security

- **Implemented:** `docs/threat-model.md` with threat, control, test and category of the OWASP Top 10 2025 and the API Security Top 10 2023.
- **Tests:** named there for each threat. Among them `every_command_out_of_order_is_refused_and_changes_nothing`, `smuggled_messages_stay_inside_the_refused_one`, `harmful_headers_are_refused_and_the_session_goes_on`, `a_change_needs_the_token_and_the_right_origin`, `nothing_active_or_remote_remains`, `a_name_that_carries_sql_never_becomes_a_statement`, `one_private_address_refuses_the_whole_name`.
- **Run:** the tests above by name, for example `cargo nextest run -p mailculvert-smtp -E 'test(smuggled)'`
- **State:** implemented in part, tested in part.
- **Missing or different:**
  - ASVS level 2 was asked for. The threat model names ASVS numbers only where the match is clear, and says that it claims no conformance. There is no list of all level 2 requirements.
  - Reviews were internal. No outside person tested the security.
  - The threat model has rows without a test: memory with many hostile brokers, the DNS check used to look around, the timing of a search, a storage move with a stolen session, the container settings, and everything about releases.

## 22. Monitoring workflows

- **Implemented:** `web/src/pages/overview.tsx` begins with trouble, `web/src/pages/analytics.tsx` compares periods and keeps its filters in the address, `web/src/pages/incidents.tsx` leads to the messages of an account. CPU, memory, disk, network, pools, sessions and workers, each marked process, container or host: `metrics/src/runtime.rs`. The list of messages as CSV or JSON, with its filters: `app/src/admin/messages.rs`, `export_messages`.
- **Tests:** `reads_the_control_group_and_says_why_a_value_is_missing`, `the_overview_counts_only_the_own_messages`, `an_export_has_the_filters_of_the_list_and_no_address`; in the browser `trouble with an account leads to its messages, and the period is in the address`, `an incident about an account leads to the mail of that account`, `a saved search is applied, and the address of the view can be shared`, `an export asks for what is on the screen`.
- **Run:** `pnpm --dir web e2e analytics operating sources`
- **State:** implemented in part, tested in part.
- **Missing or different:**
  - The readings of the machine show the present and are not stored. There is no chart of memory or CPU over a day, and no alert on them except for the disk.
  - Saved filters exist for messages only. Analytics has a shareable address instead.
  - Latencies cover queue, attempt, hand-over and delivery. Those of the database and of HTTP requests are not measures; a request's time is only in the log.
  - An export of messages holds at most 10,000, always with masked addresses. More are refused, and have to be taken in parts by time.

## 23. Design patterns

- **Implemented:** ports and adapters (`app/src/ports.rs`), strategy (`domain/src/routing.rs`), state machines (`domain/src/state.rs`), breaker (`domain/src/retry.rs`), transactional outbox (`store/src/outbox.rs`). Reasons are in `docs/adr`.
- **State:** implemented. There is nothing to test by itself.
- **Missing or different:** nothing known.

## 24. Credential protection

- **Implemented:** envelope encryption: `crypto/src/envelope.rs`, `crypto/src/body.rs`. Keys on their own volume: `crypto/src/keyring.rs`. Rotation and wrapping again: `store/src/rotate.rs`. Export with a passphrase: `crypto/src/keyring/export.rs`. Encrypted backups: `store/src/archive.rs`. Argon2id for passwords: `crypto/src/password.rs`.
- **Tests:** `opens_only_in_its_own_place`, `killed_at_every_step_of_a_rotation`, `a_rotation_leaves_nothing_under_the_old_key`, `a_master_key_is_replaced_while_the_gateway_runs`, `an_export_opens_only_with_its_passphrase_and_whole`, `argon2id_matches_the_published_vector`, `a_backup_is_restored_on_a_clean_host`.
- **Run:** `cargo nextest run -p mailculvert-crypto`, `cargo nextest run -p mailculvert --test custody -E 'test(restored) or test(master_key)'`
- **State:** implemented without KMS, tested locally. Gitleaks found no secret in the history of the repository.
- **Missing or different:** **there is no KMS**, and no other way to keep the master key outside of a file. The order called it optional. Whoever reads the key volume can read everything. API keys and SMTP passwords are random and kept as keyed hashes, not with Argon2id.

## 25. Configuration in the interface

- **Implemented:** versions, preview, differences and going back: `app/src/settings.rs`, `web/src/pages/gateway-settings.tsx`. Export and import: `app/src/configuration.rs`. Every start-up key with its source and what a change takes: `mailculvert/src/config.rs`. Commands to recover: `mailculvert/src/main.rs`.
- **Tests:** `one_of_two_administrators_changes_the_settings`, `a_shorter_retention_deletes_only_what_the_preview_named`, `going_back_is_a_new_version`, `an_import_with_one_wrong_entry_changes_nothing`, `a_configuration_moves_as_a_whole_or_not_at_all`, `every_key_is_shown_and_no_secret_is`, `settings_count_without_a_restart`.
- **Run:** `cargo nextest run -p mailculvert-http --test settings`, `cargo nextest run -p mailculvert -E 'test(settings_count_without_a_restart)'`
- **State:** implemented, tested locally.
- **Missing or different:**
  - Host name, ports, addresses, certificates, database URLs and the log level are shown and not changed in the dashboard. They need a file or variable and a restart, because they must be known before the database is open.
  - The export leaves out sources, alerts, credentials, members, suppressions, budgets and quota groups.

## 26. Durable queue

- **Implemented:** the order of writes in `docs/architecture.md`, section 4: `spool/src/writer.rs`, `store/src/accept.rs`, `store/src/recover.rs`. Orphans: `spool/src/lib.rs`. Reserve of disk space: `spool/src/writer.rs`.
- **Tests:** `a_kill_at_any_step_leaves_a_whole_body_or_something_that_cleanup_removes`, `killed_between_any_two_steps`, `killed_while_accepting_and_delivering`, `a_full_disk_is_reported_as_full_and_leaves_nothing`, `removes_only_old_files_without_a_row`, `only_a_stored_message_keeps_its_file`, `retention_keeps_a_body_that_a_replay_needs`. Fault tests: `postgres_is_killed_under_load`, `mysql_is_killed_under_load`, `answers_to_commits_of_postgres_are_lost`, `answers_to_commits_of_mysql_are_lost`, `every_disk_fills_up_and_is_free_again` (spool, logs, backups and database, one after the other), `mail_is_on_the_disk_before_it_is_confirmed` (with strace).
- **Run:** `cargo nextest run -p mailculvert-spool`, `cargo nextest run -p mailculvert --test crash`, `cargo nextest run -p mailculvert --test faults --run-ignored all -j 1`
- **State:** implemented, tested locally. Kills of the process and of the database server, full disks and the order of the syncs are covered.
- **Missing or different:** no machine was switched off. The strace test shows that the body and the row are synced before the client hears 250. Whether a disk keeps what it confirmed is not in the hands of the gateway. The strace test runs with SQLite only.

## 27. Delivery modes

- **Implemented:** durable by default, synchronous by credential: `app/src/submit.rs`, `mailculvert/src/smtp.rs`. Reports of failure to a signed webhook or a confirmed address, never to the sender of a message: `app/src/outcomes.rs`, `store/src/outcomes.rs`.
- **Tests:** `synchronous_delivery_reports_each_recipient`, `no_sendable_job_is_left_after_a_rejection`, `an_uncertain_outcome_is_reported_as_such_and_held`, `success_whenever_a_resend_could_duplicate`, `a_final_failure_is_told_to_the_application_and_to_nobody_else`, `an_address_is_confirmed_with_its_code`.
- **Run:** `cargo nextest run -p mailculvert-app --test submit`, `cargo nextest run -p mailculvert --test outcomes`
- **State:** implemented, tested locally.
- **Missing or different:** a project has no mode of its own; each credential has one.

## 28. Retries

- **Implemented:** `domain/src/retry.rs`, `app/src/job.rs`. An unknown outcome is held (ADR 0002). A person can send again after accepting the risk: `web/src/components/resolve-dialog.tsx`.
- **Tests:** `classifies_every_outcome`, `backoff_stays_within_bounds`, `follows_the_codes`, `sending_again_needs_the_acknowledgement_in_the_request`, `a_disconnect_or_silence_is_unknown_only_after_commit`; in the browser `sending an unknown outcome again needs the duplicate risk to be accepted`.
- **Run:** `cargo nextest run -p mailculvert-domain -E 'test(retry)'`
- **State:** implemented, tested locally. How real providers word their refusals was read in their documentation.
- **Missing or different:** nothing known.

## 29. Dead letters and replay

- **Implemented:** `store/src/operate.rs`, `app/src/operate/dead_letters.rs`, `domain/src/replay.rs`, `web/src/pages/queue.tsx`.
- **Tests:** `a_replay_holds_only_recipients_that_never_got_it`, `short_lived_messages_are_never_revived`, `a_replay_is_refused_with_its_reason`, `dead_letters_are_filtered_and_paged`, `a_replay_answers_for_each_message`; in the browser `a replay is checked first and says what it did`, `everything that a filter finds is replayed later, in parts, and only what was checked`, `a planned replay is cancelled`.
- **Run:** `cargo nextest run -p mailculvert-store -p mailculvert-domain -E 'test(replay) or test(dead_letters)'`
- **State:** implemented, tested locally.
- **Missing or different:** the dashboard filters by reason, class and time, replays what is ticked or everything that was found, now or at a chosen time, and cancels a planned replay. The filter by provider exists only in the API. The list of reasons in the dashboard has the usual ones and those on the page, not all.

## 30. No duplicates

- **Implemented:** idempotency in `store/src/accept.rs`, leases with a fence in `store/src/dispatch.rs`, a state for each recipient in `domain/src/state.rs`.
- **Tests:** `a_recipient_never_gets_two_copies_and_never_gets_lost`, `no_order_at_any_step_of_an_attempt_leads_to_a_second_copy`, `one_key_creates_one_message`, `claimers_never_share_a_job_and_miss_none`, `old_worker_changes_nothing`, `partial_delivery_leaves_only_the_failed_recipient`.
- **Run:** `cargo nextest run -p mailculvert-app --test never_twice`
- **State:** implemented, tested locally.
- **Missing or different:** a second copy is possible when a person accepts the risk, or when an application sends again without a key. Of the providers, only Resend and Brevo document idempotency keys. The gateway sends one to Resend over HTTP, and none to Brevo (`docs/providers.md`).

## 31. Breakers and health

- **Implemented:** breaker in `domain/src/retry.rs`, places for each account in `app/src/runtime.rs`. The gateway sends no mail to test an account: the connection test ends before `MAIL`.
- **Tests:** `opens_only_on_failures_inside_the_window`, `half_open_admits_a_bounded_number_of_probes`, `recipient_rejections_never_open_the_breaker`, `a_failing_account_is_rested_and_probed`, `the_test_sends_no_mail_and_reports_each_step`.
- **Run:** `cargo nextest run -p mailculvert-domain -E 'test(retry)'`
- **State:** implemented, tested locally.
- **Missing or different:** with several gateways each has its own breakers and response times. When a breaker opens (5 failures in 60 seconds) and how long it rests (30 seconds) is fixed in the code.

## 32. States and late events

- **Implemented:** `domain/src/state.rs`, `store/src/events.rs`, `app/src/insight/events.rs`.
- **Tests:** `event_order_and_repetition_do_not_matter`, `an_event_before_its_result_is_applied_with_it`, `a_repeated_call_changes_nothing`, `events_raise_a_recipient_and_never_lower_it`, `delivered_is_said_only_when_the_provider_reported_it`, `provider_events_change_messages_and_every_count_agrees`.
- **Run:** `cargo nextest run -p mailculvert-store -E 'test(event)'`, `cargo nextest run -p mailculvert --test insight`
- **State:** implemented, tested locally with calls built from the documentation.
- **Missing or different:** no webhook of a real provider has arrived. Gmail, Google Workspace, Microsoft 365 and generic SMTP report nothing, so their mail stays at `provider_accepted`.

## 33. Atomic quota

- **Implemented:** `reserve` in `store/src/quota.rs`, in the transaction that begins the attempt (ADR 0006).
- **Tests:** `last_unit_goes_to_one_of_a_thousand` (1,000 attempts, one unit, one winner), `three_accounts_of_a_group_share_the_last_unit` (the same with a shared parent), `exhausted_limit_reserves_nothing_anywhere`, `sums_match_reservations_after_any_sequence`.
- **Run:** `cargo nextest run -p mailculvert-store --all-features -E 'test(last_unit) or test(tests::containers::)'`
- **State:** implemented, tested locally on all three databases.
- **Missing or different:** nothing known.

## 34. Priority classes

- **Implemented:** six classes with their own expiry in `domain/src/submission.rs`, shares and reserved workers in `app/src/schedule.rs`, checked before each attempt in `app/src/job.rs`. The permission `class.high_priority` guards the urgent ones.
- **Tests:** `a_marketing_burst_cannot_take_the_last_worker`, `urgent_mail_starts_within_bounded_rounds_and_marketing_still_moves`, `every_class_and_project_progresses_under_overload`, `claims_take_turns_between_projects`, `an_expired_message_is_never_sent`, `nobody_hands_out_an_urgent_class_they_do_not_hold`.
- **Run:** `cargo nextest run -p mailculvert-app --test dispatch`
- **State:** implemented, tested locally.
- **Missing or different:** shares and expiry times of the classes are fixed in the code. A message can name its own expiry.

## 35. Rule editor and simulator

- **Implemented:** `web/src/components/policy-editor.tsx`, `web/src/components/simulator.tsx`, `app/src/operate/simulate.rs`. The simulator calls the evaluator of the dispatcher.
- **Tests:** `the_simulator_decides_like_the_dispatcher`, `a_simulation_changes_no_byte_of_the_database`, `a_draft_is_simulated_without_an_identity_of_its_own`; in the browser `a policy is edited, tried unsaved, and shows what the server refuses`.
- **Run:** `cargo nextest run -p mailculvert-app --test simulate`
- **State:** implemented in part, tested locally.
- **Missing or different:**
  - The form edits class, recipient domain, sender, size and number of recipients, joined with "and". Project, environment, credential, time of day, weekday, remaining quota, health, latency and cost, and "or" and "not", need the JSON view of the same page. So do a second fallback pool and the price of a member.
  - The simulator in the dashboard has no fields for hidden recipients, attachments, or a message that exists. The API has them.

## 36. Providers

- **Implemented:** `providers/src/providers/`, one file for each: SMTP, Mailpit, Gmail and Google Workspace, Resend, Brevo, Amazon SES, Mailgun, SendGrid, Postmark, Mailjet, SMTP2GO, Microsoft 365, MailerSend. What each can do: `docs/providers.md`.
- **Tests:** `the_api_conforms` and `smtp_conforms` in each file run every documented refusal through `providers/src/providers/conformance.rs`. `every_documented_event_is_normalized` and `events_become_our_own` for webhooks, `both_kinds_deliver_to_mailpit` with a real Mailpit.
- **Run:** `cargo nextest run -p mailculvert-providers`
- **State:** implemented, tested locally. **No provider was tried against its real service.** Mailpit is a test mailbox and the only one that ran as itself.
- **Missing or different:** `docs/providers.md` lists what the vendors do not document and what was chosen instead. The first real account of each kind can show that a choice was wrong. Batch endpoints for several messages are not used. Over Gmail and Microsoft 365 by HTTP, and over SMTP of most vendors, hidden recipients are refused.

## 37. SMTP and MIME

- **Implemented:** server with STARTTLS and TLS from the start in `smtp/src/server/`, client in `smtp/src/client/`, rendering in `app/src/render.rs`, `Received` in `smtp/src/server/received.rs`. Certificates: generated, own files, or ordered and renewed over ACME in `mailculvert/src/tls.rs` and `mailculvert/src/acme.rs`.
- **Tests:** `a_message_passes_through_both_sides_byte_for_byte`, `random_bodies_arrive_unchanged`, `only_crlf_dot_crlf_ends_the_data`, `each_recipient_gets_its_own_result`, `starttls_is_never_skipped`, `a_reader_gets_back_what_was_submitted`, `openssl_can_submit_a_message`, `a_credential_that_allows_less_by_now_is_refused` (also the null sender), `an_smtp_account_trusts_the_authorities_it_names`, `certificate_authorities_are_whole_certificates_and_nothing_else`, `a_certificate_is_ordered_and_renewed_for_smtp_and_https` (with Pebble, the test authority of Let's Encrypt).
- **Run:** `cargo nextest run -p mailculvert-smtp`, `cargo nextest run -p mailculvert --test certificates`
- **State:** implemented, tested locally. No certificate was ordered from Let's Encrypt itself.
- **Missing or different:**
  - The null sender `<>` is chosen when a credential is made, and a credential cannot be edited later. A structured message over REST cannot use it, only raw MIME.
  - An account that names its own certificate authorities trusts only these. Accounts of the other kinds always use the public ones.
  - `Received` always leaves out the client address and the user. There is no setting for it.
  - Not offered, by decision: `SMTPUTF8`, `DSN`, `CHUNKING`. Addresses with letters outside of ASCII before the `@` are refused.
  - ACME checks over HTTP on port 80 only. Wildcard names and authorities with an account of their own need files.

## 38. Deliverability

- **Implemented:** SPF, DKIM, DMARC and MX in `providers/src/dns.rs`, `docs/deliverability.md`. Suppression after bounce, complaint or unsubscribe: `store/src/events.rs`, `store/src/suppressions.rs`. Signed webhooks: `providers/src/providers/webhook.rs` and each provider. Capture with Mailpit. Preview without scripts or remote content: `app/src/insight/html.rs`.
- **Tests:** `every_finding_is_reached`, `records_to_publish_are_exact`, `hard_bounces_complaints_and_unsubscribes_suppress`, `suppressed_recipients_get_nothing_from_the_start`, `only_signed_calls_from_listed_topics_count`, `a_second_parser_finds_nothing_new`; in the browser `message content cannot run scripts or reach the dashboard`.
- **Run:** `cargo nextest run -p mailculvert-providers -E 'test(dns)'`, `cargo nextest run -p mailculvert-app -E 'test(html)'`
- **State:** implemented in part, tested locally with scripted DNS answers.
- **Missing or different:**
  - The gateway writes no `List-Unsubscribe` field and has no page for one click (RFC 8058). An application can set the field itself. Unsubscribes are learned only from providers that report them.
  - The gateway does not sign with DKIM. It leaves that to the provider, so mail through a plain SMTP server is signed only if that server does it.
  - Brevo, Postmark, Mailjet and SMTP2GO do not sign their webhooks; a secret address stands in for it.

## 39. Tenants and shared pools

- **Implemented:** `store/src/tenancy.rs`, `app/src/tenancy.rs`, `store/src/routing.rs`, `serves`. Members see what is left of a shared account and not who used it: `store/src/limits.rs`, `web/src/components/account-manage.tsx`.
- **Tests:** `an_account_serves_only_the_workspaces_it_is_shared_with`, `a_shared_sender_is_for_the_workspaces_it_was_given_to`, `a_shared_limit_shows_a_tenant_only_what_is_left`, `a_shared_account_serves_chosen_workspaces_as_their_own_senders`, `nobody_writes_as_a_sender_of_another_workspace`.
- **Run:** `cargo nextest run -p mailculvert --test tenancy`
- **State:** implemented, tested locally.
- **Missing or different:** the time that a search takes might tell a tenant that others write to a domain (`docs/threat-model.md`). It was not measured.

## 40. Identity

- **Implemented:** `app/src/identity/`: invitations, TOTP, passkeys, recovery codes, OpenID Connect, sign-in history, sessions, service accounts with tokens that end. Rotation with overlap and allowed networks: `app/src/admin/credentials.rs`. The last administrator: `store/src/directory.rs`.
- **Tests:** `an_invitation_works_once_for_its_address`, `a_totp_code_and_its_enrollment_work_once`, `a_passkey_signs_in_once_per_challenge_and_only_for_this_origin`, `recovery_codes_work_once_and_only_as_the_latest_set`, `tampered_answers_of_a_provider_are_refused`, `a_rotated_secret_overlaps_and_then_ends`, `an_expired_grant_ends_on_an_open_stream_at_once`, `the_last_super_administrator_survives_every_way_of_losing_it`.
- **Run:** `cargo nextest run -p mailculvert-store -E 'test(tests::sqlite::)'`, `cargo nextest run -p mailculvert-http --test identity`
- **State:** implemented, tested locally with a scripted identity provider and a software passkey (`testkit/src/oidc.rs`, `testkit/src/factor.rs`).
- **Missing or different:** no real identity provider, phone or security key was used. An invitation is a link that somebody has to pass on; the gateway does not mail it. Allowed networks exist for credentials and tokens, not for members.

## 41. Audit trail

- **Implemented:** a chain with a keyed code for each entry, sealed at both ends: `store/src/audit.rs`. Checked every six hours and on request: `web/src/pages/audit.tsx`.
- **Tests:** `every_changed_column_is_found`, `removed_moved_and_added_entries_are_found`, `concurrent_writers_extend_one_chain`, `the_audit_trail_holds_after_its_beginning_went`, `a_walk_during_the_removal_is_no_false_alarm`.
- **Run:** `cargo nextest run -p mailculvert-store -E 'test(audit) or test(changed_column) or test(removed_moved)'`
- **State:** implemented, tested locally.
- **Missing or different:** whoever has the key directory can forge entries, and an older copy of the whole database cannot be told from the real one. The gateway keeps no copy of the chain elsewhere. The trail can be exported as JSON by hand.

## 42. Analytics

- **Implemented:** series, comparison, minutes to days, export: `metrics/src/query.rs`, `metrics/src/export.rs`. Unusual hours and cost with savings: `metrics/src/analytics.rs`. Forecast: `domain/src/quota.rs`. Budgets with alerts: `app/src/operate/budgets.rs`. Live changes: `http/src/events.rs`.
- **Tests:** `an_unusual_hour_stands_out`, `costs_never_mix_currencies`, `a_budget_stops_marketing_and_lets_a_code_through`, `text_that_looks_like_a_formula_is_disarmed`, `exports_hold_every_point`, `kept_searches_belong_to_one_person`, `a_stream_shows_only_the_callers_scopes`.
- **Run:** `cargo nextest run -p mailculvert-metrics`
- **State:** implemented in part, tested locally.
- **Missing or different:**
  - **No custom widgets.** Nobody can put together a page of their own.
  - **No full-text search.** Subjects and bodies are encrypted and are not searched. Complete IDs, complete addresses and recipient domains are. `docs/research/crates.md` explains that a search index is different SQL on each database.
  - Saved queries exist for messages, not for analytics.
  - The indicator for unusual hours is shown for the measure on the screen. No alert rule uses it.
  - Forecasts exist for quotas and for the budget of a month, not for the amount of mail.

## 43. Storage boundaries

- **Implemented:** the metrics have a database of their own that can move or be lost: `metrics/src/relocate.rs`, `mailculvert/src/insight.rs`. Bodies can be files or rows: `spool/src/lib.rs`.
- **Tests:** `moves_while_events_arrive`, `a_move_killed_at_any_step_keeps_every_total`, `an_outage_leaves_a_gap_and_a_bounded_outbox`, `the_outbox_stays_within_its_limit_while_the_metrics_are_gone`, `dispatch_goes_on_while_nobody_reads`, `provider_events_change_messages_and_every_count_agrees` (loses the metrics, starts over and moves them in the running program); in the browser `the metrics are checked and moved without a word about mail stopping, and start over only when they are lost`.
- **Run:** `cargo nextest run -p mailculvert-metrics --all-features -E 'test(relocate) or test(crash) or test(move)'`
- **State:** implemented in part, tested locally.
- **Missing or different:** **the destination of the log cannot be chosen.** It goes to standard output and to `logs` in the data directory. There is no syslog, OTLP or HTTP target; collect standard output with a tool of your own.

## 44. Resilience

- **Implemented:** `mailculvert/src/serve.rs`, `http/src/health.rs`, places and memory in `http/src/places.rs`, disk reserve in `spool/src/writer.rs`, cleanup in `store/src/history.rs`.
- **Tests:** `a_termination_during_delivery_is_orderly`, `a_second_signal_ends_the_shutdown_at_once`, `overload_is_refused_at_once_but_health_still_answers`, `a_full_gateway_still_says_how_it_is`, `refuses_at_the_start_below_the_reserve`, `two_instances_work_on_one_postgres_database`.
- **Run:** `cargo nextest run -p mailculvert --test gateway --test crash`, `cargo nextest run -p mailculvert-http --test limits`
- **State:** implemented, tested locally.
- **Missing or different:** nothing known.

## 45. Deployment

- **Implemented:** one program with the dashboard inside: `http/build.rs`. Image without root for amd64 and arm64: `Dockerfile`. Backups on a schedule, encrypted: `store/src/keeper.rs`. Restore, keys and recovery as commands: `mailculvert/src/custody.rs`. A backup before a schema change, or a refusal: `mailculvert/src/custody.rs`, `migrate`. Several gateways, what can be lost, going back: `docs/operations.md`, `docs/backup.md`. One archive for a machine without internet: `deploy/offline.sh`.
- **Tests:** `a_backup_is_restored_on_a_clean_host`, `a_backup_is_restored_into_postgres`, `a_backup_is_restored_into_mysql`, `a_damaged_cut_or_foreign_backup_changes_nothing`, `an_administrator_comes_back_through_the_host_while_the_server_runs`, and the fault test `a_newer_version_changes_the_schema`: a backup before the change with SQLite, a refusal until somebody agrees with MySQL, and a change that is interrupted there.
- **Run:** `cargo nextest run -p mailculvert --test custody --test gateway`, `cargo nextest run -p mailculvert --test faults --run-ignored all -j 1 -E 'test(newer_version)'`
- **State:** implemented, tested in part. The image has 37 MB compressed and 135 MB unpacked, for amd64.
- **Missing or different:**
  - No test runs `deploy/offline.sh`. It was tried once by hand on amd64: packed, checked, unpacked and loaded, on the machine that packed it and not on one without internet. The release workflow does not make the archive.
  - The arm64 image builds on an amd64 machine in 4 minutes. Whether it starts under emulation is at the top. It was not run on a real arm64 machine.
  - The upgrade was tested with a next version that the test makes itself, on SQLite and MySQL, not on PostgreSQL. There is no released version to upgrade from.
  - Backups go to a directory. There is no copy to S3 or another host; `docs/backup.md` tells the operator to make one.

## 46. Verification

| Kind | Exists | Where, or what is missing |
|---|---|---|
| Unit, property | yes | 17 files with property tests |
| Integration, contract | yes | `http/tests/contract.rs`, `connectors/tests/guarantees/` |
| Whole program | yes | `mailculvert/tests/` with Mailpit, databases and brokers in containers |
| Browser | yes, invented answers | `web/e2e`. The answers refuse calls that `web/openapi.json` does not know. One test uses the real image |
| Accessibility | yes, automatic | axe in `web/e2e/views.ts` |
| Authorization | yes | `http/tests/access.rs` |
| SMTP rules | yes | `smtp/tests/server.rs`, `smtp/tests/client.rs` |
| Concurrency, crashes | yes | `store/src/tests/crash.rs`, `mailculvert/tests/crash.rs` |
| Faults of disks and servers | yes, not in the normal run | `mailculvert/tests/faults.rs`: all 8 passed |
| Installation from an image | yes, not in the normal run | `deploy/check-image-install.sh` |
| Migration, backup | yes | `store/src/tests/custody.rs`, `store/src/tests/backup.rs` |
| Fuzzing | **partly** | two targets in `smtp/fuzz/fuzz_targets/` for cargo-fuzz. A normal test runs their properties on 4,096 random inputs (`smtp/src/fuzzing.rs`). CI compiles the targets. Each ran for 5 minutes on 26 December. No target covers the MIME parser of the preview or the provider webhooks |
| Load | yes | `bench/load.py` for SMTP and REST with SQLite. 10,000 messages for each broker with crashes, such as `kafka_ten_thousand_with_crashes` |
| Visual regression | **no** | screenshots are taken and never compared |
| Soak | **partly** | `bench/load.py --soak`, half an hour. The result is at the top. No workflow runs it, and nothing ran for a day |
| Performance regression | **partly** | budgets for latency and memory in `bench/load.py --check`, none for throughput. See 2 |

- **Run:** `cargo nextest run --workspace --all-features --locked`, `pnpm --dir web test`, `pnpm --dir web e2e`
- **State:** implemented in part. No test needs a paid account or writes to a real recipient.

## 47. Release quality

- **Implemented:** `.github/workflows/ci.yml` with format, clippy, tests, browser tests, `cargo deny`, `pnpm audit`, gitleaks and Trivy. `.github/workflows/nightly.yml` for faults, the installation from an image, and load. SBOM, signature and provenance in `.github/workflows/release.yml`. License notices of all crates and packages in `THIRD-PARTY-NOTICES.md`, written by `deploy/notices.mjs`, in the image and in the release archives; CI checks that they are current. Documents: `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/versioning.md`, `docs/operations.md` with troubleshooting, nine decisions in `docs/adr`.
- **Tests of examples:** `the_published_examples_are_accepted_and_use_every_field` (messages for brokers), `the example accepts what the gateway signs, and nothing else` (webhook receiver), the tables of `docs/outbox/` in `connectors/tests/guarantees/outbox.rs`.
- **Run:** the commands in `CONTRIBUTING.md`
- **State:** implemented in part, tested in part.
- **Missing or different:**
  - 21 crates and one package of the dashboard come without the text of their license, among them the MPL crates of `webauthn-rs`. `THIRD-PARTY-NOTICES.md` names their license and source and marks them with "none".
  - The workflows never ran on GitHub. Actionlint finds nothing wrong with them. Most of their commands ran on one development machine. The Trivy scan, the SBOM, the signature and the provenance have no recorded run.
  - Restore drills: the tests restore on a clean host, and `docs/operations.md` tells the operator to practice. There is no drill on a schedule, no command for one, and no record of one by a person.
  - Not run by any test: the examples in curl, Node and Python in `web/src/pages/developers.tsx`, the Python receiver in `docs/alerts.md`, and the build commands for the way from source in `README.md`.
  - Base images and tools are fixed by digest, but nobody built twice and compared. The arm64 compiler from Debian has no fixed version.

## 48. Three ways to install

- **Implemented:** source build, clone with `compose.yaml`, and image with `docker run` or `deploy/compose.image.yaml`, all in `README.md`. Tags and channels: `docs/versioning.md`. Protected environment, tags after the scan, promotion to `stable`, optional copy to GHCR: `.github/workflows/release.yml`.
- **Tests:** `web/e2e/stack.spec.ts` for the clone. `deploy/check-image-install.sh` for the image: a registry on this machine, an empty directory and one Compose file; the setup code works once, a new container keeps the data, `docker run` starts with the options of the README, and the stop is clean. The tests of the program run what cargo built from source.
- **Run:** `deploy/check-image-install.sh mailculvert:local`; for the clone `docker compose --profile sandbox up -d --wait`, then `MAILCULVERT_URL=http://127.0.0.1:8080 MAILPIT_URL=http://127.0.0.1:8026 pnpm --dir web e2e stack`
- **State:** all three ways were tried on one machine. The image came from a local registry.
- **Missing or different:**
  - **Nothing is published**, because publishing needs an authorization that was not given. `README.md` says so. Until then nobody else can install from an image.
  - `README.md` still has `<repository-url>` and `<namespace>` in place of real names.

## 49. Email sources

- **Implemented:** `connectors/src/`: RabbitMQ, Kafka, NATS Core, JetStream, Redis Streams, SQS, MQTT, signed webhooks, outbox tables in PostgreSQL, MySQL and SQLite. SMTP and REST can be switched off like them. Forms: `app/src/sources/`. Page: `web/src/pages/inputs.tsx`. Quarantine: `store/src/sources.rs`.
- **Tests:** each source runs the same scenarios of `connectors/tests/guarantees/scenarios.rs`, among them `crash_between_commit_and_acknowledgement`, `poison`, `two_instances_compete`, and one with 10,000 messages and crashes. NATS Core, which promises less, has `what_nats_core_promises`. Rules of the set: `the_last_input_cannot_go`, `a_paused_source_is_still_an_input`, `two_administrators_cannot_disable_the_last_two_inputs`, `one_request_replaces_the_last_input`. Together: `inputs_change_while_mail_is_being_submitted` with SMTP, REST, RabbitMQ and a PostgreSQL outbox at once.
- **Run:** `cargo nextest run -p mailculvert-connectors --all-features`, `cargo nextest run -p mailculvert --test inputs`
- **State:** implemented, tested locally against real brokers in containers. SQS was tested against ElasticMQ and never against AWS.
- **Missing or different:**
  - Not all kinds were run at once, only the four above.
  - NATS Core can lose messages by its nature. The form warns, and the health counts what the gateway dropped.
  - An MQTT source runs on one gateway at a time.

## What is still open

What will be missed most comes first. The number is that of the section.

1. No provider was tried against its real service. The first real account of each kind can show that a choice was wrong (36). No event of a real provider has arrived (32).
2. Nothing is published, and no workflow ever ran on GitHub: no CI, no nightly run, no release with scan, signature and SBOM (47, 48).
3. Not tried for real either: a broker service in a cloud, AWS SQS, Telegram, Discord, Slack, an identity provider, an ACME authority such as Let's Encrypt, a managed database (7, 20, 37, 40, 49).
4. `the_data_moves_through_all_databases_while_mail_flows` failed in 2 of 9 earlier runs on a busy machine, and the cause was not found. It has passed every time since, 12 times in a row on 26 December (7).
5. No figures for the whole path with PostgreSQL or MySQL, and no budget for throughput (2).
6. Nobody from outside tested the security, and there is no full review against ASVS level 2 (21).
7. The dashboard was not made by the model that was asked for, which was not available. Claude agents made it (3).
8. Nobody can be given a single account or a single source (5).
9. There is no KMS. Whoever reads the key volume can read everything (24).
10. Backups go to a directory only, and copying them away is left to the operator (45).
11. The log has one stream, and its destination cannot be chosen. The log page shows one gateway (16, 43).
12. No custom widgets, no saved analytics, no full-text search (42).
13. Readings of memory and CPU are not stored, and no alert uses them (22).
14. The rule form covers 5 of 14 conditions. The rest needs the JSON view (35).
15. The fuzz runs were short, and no fuzz target covers the MIME parser of the preview or the webhooks of providers (46).
16. Screenshots are not compared. Only Chromium was used, and nobody tested with a screen reader (3).
17. No unsubscribe with one click, and no DKIM signature of its own (38).
18. ACME works over port 80 only, without wildcard names (37).
19. Invitations are not mailed, and members cannot be limited to networks (40).
20. Host name, ports, addresses, certificates and the log level need a restart. The export of the configuration leaves out sources, alerts, credentials, members, suppressions, budgets and quota groups (25).
21. Each gateway has its own breakers and response times (31).
22. No distributed tracing (17).
23. Only over the API: a limit for a credential or a provider, the filter of dead letters by provider, a new name for a policy. A policy cannot be deleted at all (12, 14, 29).
24. Credentials cannot be edited, a project has no delivery mode of its own, and `Received` cannot be left out (15, 27, 37).
25. No test runs `deploy/offline.sh`, the examples for applications, or the build commands of the README (13, 45, 47).
26. No machine was switched off, no arm64 machine was used, and nobody built the image twice to compare (26, 45, 47).
27. 21 crates and one package come without the text of their license (47).
28. `README.md` still has placeholders for the repository and the namespace (48).
