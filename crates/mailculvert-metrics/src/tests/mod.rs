//! Every case runs on SQLite, and with the `containers` feature on PostgreSQL 18 and MySQL 8.4 too. The
//! outbox is always a SQLite file.

mod analytics;
mod consumer;
pub(crate) mod crash;
mod measure;
mod query;
mod relocate;
pub(crate) mod support;

/// One test per case on SQLite. In containers, one test per database runs all cases one after the
/// other, each in its own database, because a container per case would need too much memory.
macro_rules! cases {
    ($($module:ident::$name:ident,)+) => {
        mod sqlite {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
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

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn postgres() {
                run_all(Backend::postgres().await).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
            async fn mysql() {
                run_all(Backend::mysql().await).await;
            }
        }
    };
}

cases! {
    consumer::totals_equal_a_direct_count,
    consumer::two_consumers_count_every_event_once,
    consumer::an_event_that_commits_late_is_not_lost,
    consumer::more_values_than_allowed_are_folded_and_counted,
    consumer::an_outage_leaves_a_gap_and_a_bounded_outbox,
    consumer::unusable_events_are_counted_and_do_not_block,
    query::quantiles_of_merged_ranges_stay_within_one_percent,
    query::a_tenant_sees_only_its_own_traffic,
    query::days_follow_the_clock_changes,
    query::unknown_times_are_absent_and_not_zero,
    query::delivery_rates_leave_silent_accounts_out,
    query::limits_are_enforced,
    query::exports_hold_every_point,
    analytics::an_unusual_hour_stands_out,
    analytics::costs_never_mix_currencies,
}
