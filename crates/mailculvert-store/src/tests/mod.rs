//! Every case runs on SQLite, and with the `containers` feature on PostgreSQL 18 and MySQL 8.4 too.

mod accept;
mod admin;
mod alerts;
mod audit;
mod backup;
mod canary;
mod certificates;
pub(crate) mod crash;
mod custody;
mod directory;
mod dispatch;
mod events;
mod insight;
mod keys;
#[cfg(feature = "containers")]
mod measure;
mod metrics;
mod operations;
use operations::usage;
mod outbox;
mod outcomes;
mod port;
mod port_admin;
mod port_identity;
mod privacy;
mod quota;
mod rotation;
mod sources;
mod support;
mod tenancy;
mod throughput;

/// One test per case on SQLite. In containers, one test per database runs all cases one after the
/// other, each in its own database, because a container per case would need too much memory.
macro_rules! cases {
    ($($module:ident::$name:ident,)+) => {
        mod sqlite {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                super::$module::$name(&super::support::Backend::sqlite()).await;
            })+
        }

        #[cfg(feature = "containers")]
        mod containers {
            use futures_util::{StreamExt as _, future::LocalBoxFuture, stream};

            use crate::tests::support::Backend;

            async fn run_all(backend: Backend) {
                let backend = &backend;
                // On the heap: all cases in one future are more than a stack holds.
                let cases: Vec<LocalBoxFuture<'_, ()>> = vec![$(Box::pin(async move {
                    let started = std::time::Instant::now();
                    super::$module::$name(backend).await;
                    eprintln!("passed {} in {:.1?}", stringify!($name), started.elapsed());
                })),+];
                // Each has a database of its own, and mostly waits for the server to create it.
                stream::iter(cases).buffer_unordered(6).collect::<()>().await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn postgres() {
                run_all(Backend::postgres().await).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn mysql() {
                run_all(Backend::mysql().await).await;
            }
        }
    };
}

cases! {
    admin::a_query_dropped_halfway_costs_no_connection,
    admin::migrates_once_when_many_instances_start,
    admin::refuses_newer_changed_and_interrupted_schemas,
    admin::second_instance_is_refused_only_on_sqlite,
    admin::one_of_two_changes_to_a_version_wins,
    admin::two_accounts_stopped_at_once_leave_one,
    admin::default_policies_fill_only_empty_environments,
    admin::account_secrets_open_only_for_their_account_and_version,
    admin::a_rotated_secret_replaces_only_its_field,
    admin::nothing_crosses_scopes,
    admin::a_login_finds_every_credential_of_a_live_project,
    admin::message_list_pages_and_filters,
    admin::purge_takes_only_what_has_expired,
    admin::changes_come_in_order_from_every_tenant,
    audit::every_changed_column_is_found,
    audit::removed_moved_and_added_entries_are_found,
    audit::concurrent_writers_extend_one_chain,
    audit::only_committed_changes_are_audited,
    audit::long_chains_are_read_in_parts,
    certificates::one_gateway_orders_and_all_get_the_result,
    certificates::a_failure_keeps_the_certificate_and_waits,
    insight::the_overview_counts_only_the_own_messages,
    insight::searches_find_domains_sessions_and_hidden_addresses,
    insight::the_trail_shows_what_lies_in_scope,
    insight::the_last_check_of_the_chain_is_kept,
    insight::the_event_path_and_settings_change_alone,
    insight::kept_searches_belong_to_one_person,
    insight::reports_and_metrics_places_are_found_again,
    keys::key_usage_follows_a_rotation,
    rotation::a_rotation_leaves_nothing_under_the_old_key,
    keys::only_stored_payloads_are_referenced,
    port_identity::a_code_makes_exactly_one_administrator,
    port_identity::a_code_expires_and_a_new_one_replaces_it,
    port_identity::five_wrong_attempts_invalidate_a_code,
    port_identity::every_failed_sign_in_looks_the_same_and_does_the_same_work,
    port_identity::an_attacker_cannot_lock_the_owner_out,
    port_identity::guesses_at_the_same_time_do_not_get_past_the_limit,
    port_identity::a_session_ends_when_idle_old_revoked_or_replaced,
    port_identity::a_forged_or_foreign_cookie_is_refused,
    port_identity::a_verification_lasts_ten_minutes,
    port_identity::setups_that_race_on_the_store_make_one_administrator,
    port_identity::a_session_carries_every_grant,
    directory::the_last_super_administrator_survives_every_way_of_losing_it,
    directory::two_administrators_cannot_remove_each_other,
    directory::nobody_gives_a_permission_they_lack,
    directory::an_invitation_works_once_for_its_address,
    directory::an_invitation_is_worth_what_its_author_may_still_give,
    directory::somebody_who_is_known_joins_with_the_own_account,
    directory::a_stolen_password_alone_does_not_sign_in,
    directory::guesses_at_a_code_do_not_lock_the_owner_out,
    directory::guesses_after_a_provider_sign_in_are_counted_for_the_person,
    directory::new_sessions_give_no_new_guesses_at_a_password,
    directory::a_totp_code_and_its_enrollment_work_once,
    directory::recovery_codes_work_once_and_only_as_the_latest_set,
    directory::a_required_second_factor_leaves_a_way_to_set_one_up,
    directory::a_passkey_signs_in_once_per_challenge_and_only_for_this_origin,
    directory::a_passkey_is_a_second_factor_and_a_verification,
    directory::passwords_go_only_when_another_way_in_exists,
    directory::a_new_password_ends_the_other_sessions,
    directory::a_provider_lets_in_whom_an_invitation_or_domain_names,
    directory::the_same_address_does_not_take_a_member_over,
    directory::tampered_answers_of_a_provider_are_refused,
    directory::an_answer_of_one_provider_never_reaches_another,
    directory::strangers_cannot_make_the_gateway_bother_a_provider,
    directory::a_new_key_of_the_provider_is_fetched,
    directory::groups_give_and_take_roles_with_each_sign_in,
    directory::a_service_account_works_with_tokens_inside_its_limits,
    directory::a_rotated_secret_overlaps_and_then_ends,
    directory::the_console_lets_a_super_administrator_back_in,
    directory::what_opens_an_account_is_stored_nowhere_readable,
    port_admin::an_internal_destination_needs_the_instance_and_a_recent_verification,
    port_admin::plain_text_is_for_internal_destinations_without_sign_in,
    port_admin::enabling_an_account_routes_the_environments_that_have_no_policy,
    port_admin::the_last_account_stops_only_after_an_acknowledgement,
    port_admin::a_change_based_on_an_old_version_is_refused,
    port_admin::nobody_hands_out_an_urgent_class_they_do_not_hold,
    port_admin::a_credential_works_until_it_is_expired_revoked_or_elsewhere,
    port_admin::invalid_credentials_name_every_field,
    port_admin::a_test_message_never_reaches_a_capture_account_in_production,
    port_admin::everybody_sees_only_projects_with_a_grant,
    accept::one_key_creates_one_message,
    accept::keys_are_separate_per_project_and_expire,
    accept::a_credential_that_allows_less_by_now_is_refused,
    accept::connector_position_is_accepted_once,
    accept::accepted_message_is_complete_and_encrypted,
    accept::synchronous_job_is_born_leased,
    dispatch::claimers_never_share_a_job_and_miss_none,
    dispatch::claim_passes_over_locked_jobs,
    dispatch::claims_take_turns_between_projects,
    dispatch::only_due_jobs_are_claimed,
    dispatch::damaged_envelope_does_not_block_others,
    dispatch::retired_database_gives_no_work,
    dispatch::old_worker_changes_nothing,
    dispatch::partial_delivery_leaves_only_the_failed_recipient,
    dispatch::settling_twice_changes_nothing,
    dispatch::recovery_requeues_prepared_and_holds_committing,
    dispatch::replay_keeps_recipients_unknown_until_accepted,
    dispatch::recheck_sees_revocation_suppression_and_orders,
    dispatch::recheck_and_replay_look_at_the_visible_author,
    dispatch::recheck_looks_at_the_addresses_in_a_display_name,
    dispatch::test_message_needs_an_active_user,
    dispatch::changed_account_and_foreign_account_are_refused,
    usage::a_stated_count_corrects_both_ways_beside_reservations,
    usage::what_the_gateway_sent_is_not_counted_twice,
    usage::a_reading_corrects_both_ways_and_a_failed_one_nothing,
    usage::what_comes_with_an_answer_only_takes_room_away,
    usage::a_group_is_asked_through_one_account,
    usage::a_budget_stops_marketing_and_lets_a_code_through,
    usage::the_price_of_a_shared_account_stays_hidden,
    quota::last_unit_goes_to_one_of_a_thousand,
    quota::exhausted_limit_reserves_nothing_anywhere,
    quota::sliding_window_counts_every_bucket_inside_it,
    quota::sums_match_reservations_after_any_sequence,
    operations::an_order_changes_a_waiting_job_and_waits_for_a_busy_one,
    operations::a_paused_part_of_the_queue_is_passed_over,
    operations::an_unknown_outcome_is_marked_or_sent_again,
    operations::racing_operators_never_cause_a_second_copy,
    operations::twenty_requests_at_once_create_one_replay,
    operations::a_replay_holds_only_recipients_that_never_got_it,
    operations::a_replay_is_refused_with_its_reason,
    operations::retention_keeps_a_body_that_a_replay_needs,
    operations::dead_letters_are_filtered_and_paged,
    operations::one_of_two_operators_saves_a_policy,
    operations::a_policy_is_checked_for_every_environment_it_serves,
    operations::a_simulation_changes_no_byte_of_the_database,
    operations::a_lower_cap_blocks_and_never_goes_negative,
    operations::another_period_keeps_what_was_used,
    operations::a_free_allowance_is_counted_and_never_enforced,
    operations::a_shared_limit_shows_only_to_whom_it_applies,
    operations::suppressed_recipients_get_nothing_from_the_start,
    operations::only_an_account_with_a_webhook_reports_deliveries,
    metrics::events_equal_a_count_over_the_tables,
    metrics::metric_events_say_what_happened,
    metrics::an_operator_decision_counts_for_the_attempt_behind_it,
    metrics::a_repeated_submission_emits_nothing,
    outbox::an_event_that_commits_late_is_not_skipped,
    outbox::only_the_active_database_confirms,
    outbox::a_full_outbox_drops_the_oldest_and_counts_them,
    outbox::dispatch_goes_on_while_nobody_reads,
    outcomes::each_target_hears_what_it_asked_for,
    outcomes::nobody_hears_about_mail_of_the_gateway_itself,
    outcomes::a_target_is_served_by_one_gateway_until_it_is_done,
    outcomes::a_target_that_fails_waits_and_drops_what_is_too_old,
    outcomes::an_address_is_shown_while_whoever_asked_may_read_it,
    outcomes::a_changed_or_removed_target_forgets_what_it_must,
    outcomes::events_that_nobody_fetches_are_removed,
    outcomes::an_address_is_confirmed_with_its_code,
    events::events_raise_a_recipient_and_never_lower_it,
    events::a_repeated_call_changes_nothing,
    events::an_event_before_its_result_is_applied_with_it,
    events::an_event_is_kept_while_its_neighbor_is_settled,
    events::an_event_and_its_result_never_miss_each_other,
    events::an_event_ends_a_hold,
    events::a_worker_accepts_that_an_event_was_faster,
    events::events_stay_inside_their_account_and_project,
    events::hard_bounces_complaints_and_unsubscribes_suppress,
    events::an_event_that_nobody_claims_loses_its_address,
    events::a_delivered_message_is_no_dead_letter,
    sources::the_set_of_inputs_is_replaced_as_a_whole,
    sources::two_administrators_cannot_disable_the_last_two_inputs,
    sources::a_known_key_under_a_new_position_leaves_a_receipt,
    sources::a_quarantined_message_is_no_receipt,
    sources::receipts_live_as_long_as_their_source,
    sources::mail_of_a_source_needs_its_present_senders,
    sources::the_timeline_names_the_source,
    privacy::old_messages_go_unless_something_needs_them,
    privacy::two_gateways_remove_the_same_history,
    privacy::a_shorter_retention_deletes_what_its_preview_counted,
    privacy::one_of_two_changes_of_the_settings_wins,
    privacy::going_back_is_a_new_version,
    privacy::the_audit_trail_holds_after_its_beginning_went,
    privacy::a_walk_during_the_removal_is_no_false_alarm,
    privacy::an_erased_person_is_nowhere,
    privacy::a_configuration_moves_as_a_whole_or_not_at_all,
    tenancy::an_archived_project_takes_nothing_and_comes_back,
    tenancy::nothing_slips_into_a_project_while_it_is_archived,
    tenancy::an_archived_workspace_closes_its_projects,
    tenancy::sources_stop_with_their_project,
    tenancy::an_environment_in_use_cannot_be_left_out,
    tenancy::an_account_serves_only_the_workspaces_it_is_shared_with,
    tenancy::a_shared_sender_is_for_the_workspaces_it_was_given_to,
    tenancy::three_accounts_of_a_group_share_the_last_unit,
    tenancy::an_edit_never_takes_a_password_elsewhere,
    tenancy::only_an_account_that_never_sent_is_deleted,
    alerts::alert_configuration_is_encrypted_and_versioned,
    alerts::incidents_and_notices_are_like_those_in_memory,
    alerts::one_of_two_instances_acts_on_a_state,
    alerts::members_and_sending_servers_are_those_of_now,
    alerts::facts_come_from_the_tables,
    alerts::instances_see_what_the_others_saw,
}
