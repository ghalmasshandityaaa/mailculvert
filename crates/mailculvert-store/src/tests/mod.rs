//! Every case runs on SQLite, and with the `containers` feature on PostgreSQL 18 and MySQL 8.4 too.

mod accept;
mod admin;
mod audit;
mod canary;
pub(crate) mod crash;
mod dispatch;
mod keys;
mod operations;
mod port;
mod port_admin;
mod port_identity;
mod quota;
mod support;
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
            use crate::tests::support::Backend;

            async fn run_all(backend: Backend) {
                $(eprintln!("case {}", stringify!($name));
                super::$module::$name(&backend).await;)+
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
    keys::key_usage_follows_a_rotation,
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
    dispatch::test_message_needs_an_active_user,
    dispatch::changed_account_and_foreign_account_are_refused,
    quota::last_unit_goes_to_one_of_a_thousand,
    quota::accounts_of_one_group_share_the_last_unit,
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
}
