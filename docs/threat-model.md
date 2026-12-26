# Threat model

For operators and maintainers. It lists what Mailculvert protects, from whom, by which control, and which test covers that control. It comes from two internal reviews of the source code. It is not a certification, and it does not claim conformance with OWASP ASVS. ASVS numbers appear only where the match is clear.

Report a problem as [SECURITY.md](../SECURITY.md) says.

## Assets

- Provider credentials, signing secrets of webhooks, and passwords of sources and databases
- Master keys and audit keys
- Message bodies, addresses and subjects
- The right to send as a domain, and the reputation of that domain
- Delivery state: accepted mail is not lost and not sent twice
- Quota
- Sessions, tokens, setup and recovery codes, second factors
- Grants and roles
- The audit trail
- Availability of submission and of the dashboard
- The identity that signs releases

## Trust boundaries

1. Application to the SMTP listener
2. Browser, application, provider or webhook sender to the HTTP listener, with or without a proxy in front
3. Session that still waits for its second factor to full session
4. Workspace, project and environment to each other, and to the instance
5. Broker or database of a tenant to the gateway
6. Gateway to providers, identity providers, alert channels and DNS
7. Gateway to the critical database and to the metrics database
8. Process to the data, key and backup directories
9. Stored mail to the person who looks at it
10. Source repository to the published image

## Threats and controls

Paths are below `crates/`, without the prefix `mailculvert-`: `smtp/src/data.rs` is `crates/mailculvert-smtp/src/data.rs`. "None" means that there is no control or no test. A10, for example, is a category of the OWASP Top 10 2025, API4 one of the OWASP API Security Top 10 2023, and V a requirement of ASVS 5.

### Sending mail

| Threat | Control | Test | Standards |
|---|---|---|---|
| Open relay | Sign-in before `MAIL`: `smtp/src/server/session.rs`, `handle` | `every_command_out_of_order_is_refused_and_changes_nothing` | A01, A07 |
| Envelope sender that the credential does not allow | `smtp/src/server/session.rs`, `mail`; `app/src/submit.rs`, `check_sender` | `senders_must_belong_to_the_credential`, `refuses_what_the_credential_does_not_allow` | A01 |
| Another author in `From` or `Sender` | `app/src/header/author.rs`; `app/src/submit.rs`, `check_authors`; again before sending: `store/src/dispatch.rs`, `sender_allowed` | `the_visible_author_must_be_allowed_too`, `accepted_fields_show_only_allowed_addresses`, `recheck_and_replay_look_at_the_visible_author` | A01 |
| Sending as another workspace through a shared account | `domain/src/routing.rs`, `may_send_as` | `a_workspace_sends_only_as_its_own_senders`, `a_shared_sender_is_for_the_workspaces_it_was_given_to`, `nobody_writes_as_a_sender_of_another_workspace` | A01, API1 |
| Use of an account that is not shared with the workspace | `store/src/routing.rs`, `serves` | `an_account_serves_only_the_workspaces_it_is_shared_with` | A01, API1 |
| SMTP smuggling | `smtp/src/data.rs`, `DataDecoder` and `DotStuffer` | `only_crlf_dot_crlf_ends_the_data`, `smuggled_messages_stay_inside_the_refused_one` | A05 |
| Header fields that steer a provider | `app/src/header.rs`, `is_forbidden` | `harmful_headers_are_refused_and_the_session_goes_on`, `raw_mail_follows_the_same_rules_as_smtp` | A05 |
| Injection into `Received` | `smtp/src/server/received.rs`, `safe_name` | `a_hostile_or_revealing_name_is_replaced` | A05 |
| Urgent class without permission | `app/src/submit.rs`, `check`; the right is checked when a credential or source is saved | `nobody_hands_out_an_urgent_class_they_do_not_hold` | A01, API5 |
| Mail with a credential that was revoked or limited since sign-in | `store/src/accept.rs`, `credential_allows`; again before sending: `store/src/dispatch.rs`, `look_again` | `a_credential_that_allows_less_by_now_is_refused`, `recheck_sees_revocation_suppression_and_orders` | A01 |
| Mail to a suppressed address | `store/src/accept.rs`, `suppressed_now`; `store/src/dispatch.rs`, `suppressed_recipients` | `recheck_sees_revocation_suppression_and_orders`, `suppressed_recipients_get_nothing_from_the_start` | A06 |
| Mail after its expiry | Checked again before the attempt: `app/src/job.rs` | `an_expired_message_is_never_sent` | A06 |
| Mail into an archived project | `store/src/tenancy.rs`, `takes_mail`, inside the accepting transaction | `an_archived_project_takes_nothing_and_comes_back`, `nothing_slips_into_a_project_while_it_is_archived` | A01 |
| Idempotency key of one project used in another | Key per project, environment and input: `store/src/accept.rs` | `keys_are_separate_per_project_and_expire` | API1 |
| More mail than the quota allows, by a race | Limits are locked and reserved in one transaction: `store/src/quota.rs`, `reserve` | `last_unit_goes_to_one_of_a_thousand`, `three_accounts_of_a_group_share_the_last_unit` | A06 |
| Lost or repeated mail after a crash | Leases with a fence: `store/src/dispatch.rs`; `store/src/recover.rs`. Unknown outcomes are held | `a_recipient_never_gets_two_copies_and_never_gets_lost`, `old_worker_changes_nothing` | A10 |

### Connections from outside

| Threat | Control | Test | Standards |
|---|---|---|---|
| Password in plain text over SMTP | No sign-in without TLS: `smtp/src/server/session.rs`, `handle` | `plaintext_allows_nothing_but_the_way_to_tls` | A04, V12.3.1 |
| Commands injected before STARTTLS | `smtp/src/server/session.rs`, `start_tls` | `commands_injected_before_the_handshake_are_forgotten` | A05 |
| Password guessing over SMTP | `smtp/src/server/gate.rs`, `may_sign_in` | `failed_sign_ins_block_the_address_across_sessions` | A07, API2, V6.3.1 |
| Idle, slow or flooding SMTP clients | `smtp/src/server/session.rs`, `deadline`; `smtp/src/server/gate.rs`, `enter` | `a_session_must_sign_in_in_time`, `a_flood_of_commands_does_not_outlast_the_time_to_sign_in`, `limits_sessions_in_total_and_per_address` | API4 |
| Strangers who take every HTTP place | Separate places for strangers, calls and verified callers: `http/src/access.rs`, `guard`; `http/src/places.rs` | `stalled_uploads_of_strangers_stop_nobody`, `a_client_network_has_only_its_part_of_the_places` | API4, A06 |
| One application that takes every HTTP place | `http/src/places.rs`, `enter_fairly` | `one_api_key_leaves_places_for_others` | API4 |
| HTTP connections that are only held open | `http/src/server.rs`, `run` | `idle_connections_end_although_they_answer_pings`, `a_full_gateway_still_says_how_it_is` | API4 |
| Webhook bodies that fill the memory | Memory per source: `http/src/places.rs`, `charge` | `a_source_uses_only_its_own_memory`, `two_sources_cannot_keep_the_memory_from_a_third` | API4 |
| Forged proxy headers | Only from `trusted_proxies`: `http/src/edge.rs`, `origin` | `forwarding_headers_count_only_from_a_trusted_proxy` | V4.1.3 |
| Forged or repeated call to a webhook source | The signature covers ID, time and body: `connectors/src/webhook.rs`, `signed_id` | `accepts_the_published_example_and_nothing_that_was_changed`, `refusals_tell_nothing_and_store_nothing` | A08 |
| Forged provider event | Secret path and limits: `app/src/insight/events.rs`, `admit_call`; signatures: `providers/src/providers/` | `an_unsigned_call_needs_the_secret`, `only_signed_calls_from_listed_topics_count`, `refusals_of_one_source_stop_only_that_source_and_account` | A08, API10 |
| Provider event for mail of another tenant | `store/src/events.rs` | `events_stay_inside_their_account_and_project` | API1 |

### Sources

| Threat | Control | Test | Standards |
|---|---|---|---|
| Message that chooses its tenant | The tenant comes from the source: `connectors/src/message.rs`, `Message::parse` | `a_message_that_names_a_tenant_is_refused_and_says_so` | API1 |
| Message that fails for ever | Refused after 10 attempts: `connectors/src/runner.rs`, `decide` | `one_message_that_always_fails` | A10 |
| Large messages of one source | `connectors/src/memory.rs`; size checked before copying: `connectors/src/source.rs`, `check_size` | `a_queue_of_huge_messages_neither_fills_the_memory_nor_comes_back` | API4 |
| Many sources, or a hostile broker, with very large messages | Partly, see residual risks | none | API4 |
| SQL in the name of a table or column | `app/src/sources/form.rs`, `is_table_name`; `connectors/src/outbox/sql.rs`, `Names::check` | `a_sql_name_cannot_carry_sql`, `a_name_that_carries_sql_never_becomes_a_statement` | A05, V1.2.4 |
| Database file outside of the source directory | `connectors/src/outbox.rs`, `source_file`; needs the approval of an instance administrator | `a_source_file_cannot_leave_its_directory` | A01 |
| Learning what another workspace reads, or blocking it | Places are compared inside one workspace: `app/src/sources.rs`, `InputSet::apply` | `a_source_stays_in_its_project_and_alone_at_its_place` | A01 |

### Connections to others

| Threat | Control | Test | Standards |
|---|---|---|---|
| Requests to internal addresses, and names that change their address | `providers/src/egress.rs`, `check`. An internal host and port needs the approval of an instance administrator | `one_private_address_refuses_the_whole_name`, `a_second_answer_cannot_replace_the_checked_one`, `an_internal_destination_needs_the_instance_and_a_recent_verification` | A01, API7, V1.3.6 |
| Redirect to an internal address | `providers/src/http.rs`, `redirect` | `a_redirect_passes_the_policy_again` | API7 |
| Broker that names internal servers | `connectors/src/kafka/tunnel.rs` | `leads_only_where_the_policy_permits_and_only_with_the_password` | API7 |
| Use of the cloud role of the machine | Only the role of the container: `connectors/src/sqs/credentials.rs`, `Place::find` | `only_the_role_of_the_container_is_found`, `the_role_of_the_container_opens_two_addresses_and_nothing_else` | API7 |
| Provider with a false certificate, or without TLS | `providers/src/http.rs`; `smtp/src/client/connection.rs`, `start_tls` | `an_untrusted_certificate_gets_nothing`, `an_untrusted_or_wrong_certificate_ends_the_connection`, `starttls_is_never_skipped` | A04, V12.3.2 |
| Reuse of an SMTP connection in an unknown state | `smtp/src/client/pool.rs`, `put_back` and `take_idle` | `a_connection_is_reused_after_a_certain_result_only`, `an_abandoned_send_does_not_leave_a_connection_behind` | A10 |
| Stored password sent to a new server | `app/src/tenancy/accounts.rs`, `DESTINATION`; `app/src/sources.rs`, `SourceDraft::check` | `an_edit_never_takes_a_password_elsewhere`, `a_stored_password_never_follows_a_source_to_another_server` | A01 |
| Gateway used to look around in DNS | Own domains only, 10 checks in 10 minutes for each person, 2 at once: `app/src/insight/domains.rs`; 20 seconds and 100 questions each: `providers/src/dns.rs` | none | A01, API4 |
| Markup or mentions in an alert | `alerts/src/channel/http.rs`; `alerts/src/notice.rs`, `clean` | `a_name_cannot_be_anything_but_text` | A05 |
| Mail to strangers because of a failure (backscatter) | The destination is a setting and never comes from a message, and an address must be confirmed: `app/src/outcomes.rs`, `check`; `store/src/outcomes.rs`, `LISTENS` | `a_final_failure_is_told_to_the_application_and_to_nobody_else`, `an_address_is_confirmed_with_its_code` | A06 |
| Reports about reports without end | Mail of the gateway itself has no events: `store/src/journal.rs`, `recipients` | `nobody_hears_about_mail_of_the_gateway_itself` | API4 |
| Recipients shown to an application that may not see them | Masked, and the right is looked up for each call: `store/src/outcomes.rs`, `claim` | `an_address_is_shown_while_whoever_asked_may_read_it` | A01, API3 |
| Hidden recipient shown to another one | The manifest and the adapter: `providers/src/providers/content.rs`, `address` | `HttpKit::run` for every provider: `hides_what_the_manifest_says` | A01 |

### People and permissions

| Threat | Control | Test | Standards |
|---|---|---|---|
| Route without a permission check | Every route has an access rule: `http/src/routes.rs`, `http/src/access.rs` | `every_route_follows_the_permission_table` | A01, API5, V8.2.1 |
| Reading objects of another tenant | `app/src/identity/access.rs`, `authorize` and `reach`; `store/src/scope.rs`, `within` | `nothing_crosses_scopes`, `lists_without_a_filter_show_only_the_callers_own` | A01, API1, V8.2.2, V8.4.1 |
| Giving more rights than one has | `store/src/directory.rs`, `may_assign` and `may_define` | `nobody_gives_a_permission_they_lack` | A01, API5 |
| Losing the last administrator | `store/src/directory.rs`, `keep_a_super_administrator` | `the_last_super_administrator_survives_every_way_of_losing_it` | |
| Misuse of an invitation | `app/src/identity/invitations.rs`; checked again on acceptance: `store/src/directory/entry.rs` | `an_invitation_is_worth_what_its_author_may_still_give` | A01, A07 |
| Password guessing, and locking the owner out by it | `app/src/identity/throttle.rs` | `an_attacker_cannot_lock_the_owner_out`, `new_sessions_give_no_new_guesses_at_a_password` | A07, API2, V6.3.1 |
| Guessing the second factor | Counted for the person: `app/src/identity/throttle.rs`, `factor` | `guesses_after_a_provider_sign_in_are_counted_for_the_person` | A07, API2, V6.3.1 |
| Access before the second factor is shown | `app/src/identity/sessions.rs`, `is_complete` | `a_session_without_its_second_factor_opens_nothing` | A07 |
| Reuse of a code or a passkey answer | Used up in the same transaction: `store/src/identity.rs` | `a_totp_code_and_its_enrollment_work_once`, `a_passkey_signs_in_once_per_challenge_and_only_for_this_origin` | V6.5.1 |
| Strangers who use up the setup code | `app/src/identity/setup.rs` | `strangers_cannot_use_up_a_code`, `five_wrong_attempts_invalidate_a_code` | A07 |
| Forged answer of an identity provider | `app/src/identity/single_sign_on/token.rs`, `verify` | `tampered_answers_of_a_provider_are_refused` | A07, V10.5.1, V10.5.4 |
| Answer of one identity provider sent to another | Own return address for each, and `iss`: `app/src/identity/single_sign_on.rs`, `arrive` | `an_answer_of_one_provider_never_reaches_another` | V10.2.2 |
| Account taken over by an equal address | `app/src/identity/single_sign_on.rs`, `newcomer` | `the_same_address_does_not_take_a_member_over` | A07 |
| Load on an identity provider, caused by strangers | `app/src/identity/throttle.rs`, `exchange`; failures are remembered: `single_sign_on.rs`, `metadata` | `strangers_cannot_make_the_gateway_bother_a_provider` | API4 |
| Cross-site request | `http/src/access.rs`, `is_same_origin`, and a CSRF token; `SameSite=Strict`: `http/src/sessions.rs` | `a_change_needs_the_token_and_the_right_origin` | A01, V3.5.1 |
| Stolen session used for a sensitive change | Recent verification: `app/src/identity/access.rs`, `verified_within` | `sensitive_actions_ask_for_the_password_after_ten_minutes` | A07 |
| Right taken away while a stream is open | `http/src/events.rs`, `is_still_allowed` | `a_stream_ends_when_somebody_takes_the_session_or_a_right` | V7.4.1 |

### What people see

| Threat | Control | Test | Standards |
|---|---|---|---|
| Script or remote content in a message | `app/src/insight/html.rs`, `harmless`; a sandbox without rights: `web/src/components/message-actions.tsx` | `nothing_active_or_remote_remains` | A05, V1.3.1 |
| Script in the dashboard, or the dashboard in a frame | `http/src/dashboard.rs`, `content_policy`; `http/src/edge.rs`, `decorate` | `the_policy_allows_nothing_unsafe` | V3.4.3, V3.4.4, V3.4.6 |
| Formula in an exported file | `metrics/src/export.rs`, `cell`, also for the list of messages | `text_that_looks_like_a_formula_is_disarmed`, `an_export_has_the_filters_of_the_list_and_no_address` | A05, V1.2.10 |
| Numbers of another tenant in the metrics | The scope is part of every query: `metrics/src/query.rs`, `Rows::condition` | `a_tenant_sees_only_its_own_traffic` | A01, API1 |
| Metrics query that takes too much | Limits on range, points, series and distributions: `metrics/src/query.rs`, `metrics/src/export.rs` | `limits_are_enforced` | API4 |
| Addresses on the suppression list shown to everybody | Masked unless the caller may see them; showing them is audited | `suppressed_addresses_are_masked_unless_an_entitled_caller_asks` | A01, API3 |
| Search time that tells whether others write to a domain | none | none | A01 |

### Data and keys

| Threat | Control | Test | Standards |
|---|---|---|---|
| Database server that is not the right one | The certificate is verified unless the URL says otherwise: `store/src/db.rs`, `postgres_options` and `mysql_options` | `a_server_elsewhere_is_verified_unless_the_url_says_otherwise`, `a_server_elsewhere_is_not_trusted_unasked` | A02, A04, V12.3.1, V12.3.2 |
| Mail or secrets readable in the files | Field and body encryption: `crypto/src/envelope.rs`, `crypto/src/body.rs` | `no_secret_and_no_mail_address_is_readable_in_the_files` | A04 |
| Encrypted value moved to another row or tenant | The place is authenticated: `crypto/src/envelope.rs`, `open_field` | `opens_only_in_its_own_place`, `a_body_opens_only_for_its_own_payload_and_tenant` | A04, A08 |
| Key files that others can read, or that are links | `crypto/src/keyring.rs`, `check_private` | `refuses_unsafe_permissions_and_links` | A02 |
| Data left under an old key | `store/src/rotate.rs`. A value is replaced only if it is unchanged | `a_rotation_leaves_nothing_under_the_old_key`, `every_encrypted_column_is_counted`, `killed_at_every_step_of_a_rotation` | A04 |
| Audit entries changed, moved or removed | Chain with a sealed start and end: `store/src/audit.rs` | `every_changed_column_is_found`, `removed_moved_and_added_entries_are_found`, `the_audit_trail_holds_after_its_beginning_went` | A08, A09 |
| Personal data kept for longer than needed | Retention: `store/src/history.rs`, `purge_history`; erasure: `store/src/personal_data.rs` | `a_shorter_retention_deletes_what_its_preview_counted`, `an_erased_person_is_nowhere` | A06 |
| Data of a person shown to another workspace | `app/src/personal_data.rs`; the hash of an address differs in each workspace | `a_person_is_found_exported_and_erased` | A01, API1 |
| Retention shortened to destroy evidence | Recent verification, a version with the author, and at least 90 days of audit trail: `app/src/settings.rs`, `change` | `one_of_two_administrators_changes_the_settings` | A07, A09 |
| Secret or half a configuration in an import or export | `app/src/configuration.rs`; one transaction: `store/src/configuration.rs`, `import` | `a_configuration_moves_as_a_whole_or_not_at_all` | A02, A08 |
| Damaged, cut or foreign backup | `store/src/archive.rs`, `Reader`; a restore needs an empty database: `store/src/restore.rs`, `prepare` | `a_damaged_cut_or_foreign_backup_changes_nothing` | A08 |
| Old mail sent after a restore | All unfinished mail is paused: `store/src/restore.rs`, `settle_backup` | `a_backup_under_load_restores_everything_and_sends_nothing` | A06 |
| Two databases in use after a move | Role and epoch checked in every writing transaction: `store/src/db.rs`, `admit`; `store/src/moves.rs`, `switch` | `a_move_under_load_loses_and_repeats_nothing`, `killed_at_every_step_of_a_move`, `retired_database_gives_no_work` | A08, A10 |
| Copy that differs from its source | Each page is read again and compared: `store/src/copy.rs`, `check` | `every_table_is_copied` | A08 |
| Move that overwrites other data | The target must be empty or belong to the installation: `store/src/moves.rs`, `prepare` | `a_target_that_does_not_fit_is_refused` | A08 |
| Data moved to the database of an attacker | `storage.manage`: `app/src/storage.rs`, `begin` | `every_route_follows_the_permission_table` | A01, API5 |
| The same, with a stolen session | Recent verification: `app/src/storage.rs`, `begin` | none | A07 |
| Schema changed by another or an interrupted version | Checksums, a lock, and a refusal to start: `store/src/migrate.rs` | `refuses_newer_changed_and_interrupted_schemas`, `a_newer_version_cannot_migrate_under_a_running_one` | A08, A10 |
| Full disk | Reserve for bodies and backups: `spool/src/writer.rs`; `store/src/archive.rs`, `HasRoom` | `a_full_disk_is_reported_as_full_and_leaves_nothing`, `refuses_at_the_start_below_the_reserve` | A10, API4 |
| Secrets in answers, errors or logs | `crypto/src/secret.rs`; `http/src/extract.rs`, `malformed`; `mailculvert/src/logging.rs` | `never_shows_its_value`, `secrets_appear_once_and_never_in_the_log`, `a_file_error_does_not_quote_the_file` | A09 |
| Passphrase visible in the list of processes | From a file or standard input only: `mailculvert/src/custody.rs`, `passphrase` | none | A02 |
| Keys and mail in a core dump | Turned off for the container: `compose.yaml` | none | A02 |

### From source to image

| Threat | Control | Test | Standards |
|---|---|---|---|
| Vulnerable or unknown dependency | `deny.toml`, `pnpm audit` and Trivy in `.github/workflows/ci.yml`; Trivy again before a release gets its tag | runs in CI | A03 |
| Changed base image or action | Base images by digest: `Dockerfile`; actions by commit; lock files. Dependabot proposes updates | none | A03 |
| Secret in the repository | Gitleaks over the whole history: `ci.yml` | runs in CI | A02 |
| Build code that signs or publishes to GitHub | The `build` job has read access and no signing identity. `publish` builds nothing: `.github/workflows/release.yml` | none, the workflow has not run yet | A03, A08 |
| Release that nobody approved | Protected environment `release`; a published version is refused a second time | none | A08 |
| Image from somewhere else | Signature, SBOM and provenance. [SECURITY.md](../SECURITY.md) shows how to check the signature | none | A08 |
| Break-out from the container | No root, no capabilities, read-only file system, no new privileges: `Dockerfile`, `compose.yaml` | none | A02 |

## Residual risks

**What the design does not protect against**

- **Somebody with the key directory** can read stored mail and credentials, and forge audit entries.
- **Somebody who can write to the critical database** can give themselves a role and then read mail through the dashboard. The audit chain protects its own entries, not the grants.
- **An older copy of the whole database** cannot be told from the real one with the database alone.
- **An instance administrator** can do nearly everything. Their actions are recorded, not prevented.
- **Providers** see every message that goes through them.

**What operators should know**

- A database URL with `sslmode=require`, `sslmode=disable`, `ssl-mode=REQUIRED` or `ssl-mode=PREFERRED` turns the check of the server off. The same holds for an internal database without TLS that was approved in the dashboard. The log says `storage.server_not_verified` for a URL.
- After a restore, credentials, grants and tokens that were revoked since the backup work again. Revoke them once more.
- Columns with the configuration stay readable: `users.email`, `invitations.email`, `account_senders.pattern`, `credentials.allowed_senders` and `sources.senders`. So do IP addresses of sign-ins, answers of providers, and the domains of senders and recipients. The metrics database is not encrypted. It holds counts with the IDs of workspaces, projects and accounts, but no addresses.
- Deleting the old database after a move deletes its rows. Copies can stay in free pages, logs and backups of that database. Bodies and secrets in them are encrypted; the readable columns are not.
- An erasure does not reach backups, logs of the database server and providers. [privacy.md](privacy.md) lists what to do about them. After a restore, repeat the erasures that came after the backup.
- A core dump can hold keys and mail. The compose files turn dumps off; with `docker run` add `--ulimit core=0`, and without a container use `ulimit -c 0`. The compose files set no memory limit, because the right one depends on your largest messages.
- Limits on sign-in attempts and connections are counted by each gateway for itself, and start again with it. Behind address translation many SMTP clients share one address, and so its limits.
- Events of Brevo, Postmark, Mailjet and SMTP2GO are protected by the secret in their address only. For Mailgun, the memory of calls it has seen is lost on a restart and is not shared between gateways. Keep these addresses private and use HTTPS.
- With replies turned on, whoever sends a NATS request chooses the subject of the answer, except those that begin with `$`. Let the gateway's NATS user publish only where it must.

**What tenants can still do**

- A display name or a `Reply-To` can still mislead. Only addresses in `From` and `Sender` are checked, including those spelled out in a name.
- Somebody who may manage sources can make the gateway use much memory with many sources, or with a broker that sends very large messages. Give `source.manage` only to people you trust, and set a memory limit.
- Somebody who may manage accounts can state any sender domain and have its DNS records checked. If the gateway's resolver knows internal zones, the report shows records from them.
- The time of a search by recipient domain may show that another workspace writes to that domain. This was not measured.
- Two workspaces can read the same queue. After a crash, one message can then be accepted by both.
- A test message that waits is stopped when its author is disabled, but not when the author only loses a role.

**Releases**

- The Debian packages of the arm64 cross compiler are not pinned.
- The `build` job holds the token for Docker Hub. Someone who takes over an action in it could push an image, but not sign it. Check the signature before you use an image.
- No release has been published yet, so the release workflow has not run for real.

## Keeping this document true

When you change a control, change its row and check that the test still covers it. A new input, a new connection to the outside or a new permission needs a row. Write "none" where there is no control or no test.
