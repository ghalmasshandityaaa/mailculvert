//! What an administrator changes while the gateways run: how long things are kept, and how mail is taken and
//! sent. One version covers all of it, so that values which depend on each other are checked together.

use std::{num::NonZeroU32, time::Duration};

use serde::{Deserialize, Serialize};

use crate::{quota::Zone, time::Timestamp};

const DAY: u64 = 86_400;

/// The names are those of the stored document. A field that an older version did not know gets its default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub retention: Retention,
    pub delivery: Delivery,
    pub smtp: SmtpSessions,
    pub dashboard: Dashboard,
}

/// In days, counted from the end of what is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retention {
    pub body_days: u32,
    /// Messages with their recipients, attempts and events.
    pub history_days: u32,
    pub quarantine_days: u32,
    pub sign_in_days: u32,
    pub log_days: u32,
    /// `None` keeps the audit trail for ever.
    pub audit_days: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Delivery {
    pub workers: u32,
    pub attempt_timeout_seconds: u32,
    pub connect_timeout_seconds: u32,
    /// These two are for routing policies that name none.
    pub default_max_attempts: NonZeroU32,
    pub default_max_elapsed_seconds: NonZeroU32,
    pub max_message_bytes: u64,
    /// Zero turns the check off.
    pub disk_reserve_mb: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SmtpSessions {
    pub max_sessions: u32,
    pub max_sessions_per_address: u32,
    pub sign_in_timeout_seconds: u32,
    pub command_timeout_seconds: u32,
    pub data_timeout_seconds: u32,
    pub message_timeout_seconds: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dashboard {
    pub session_idle_minutes: u32,
    pub session_hours: u32,
    /// For showing times. Nothing is computed with it.
    pub time_zone: Zone,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            body_days: 30,
            history_days: 90,
            quarantine_days: 30,
            sign_in_days: 90,
            log_days: 14,
            audit_days: Some(730),
        }
    }
}

impl Default for Delivery {
    fn default() -> Self {
        Self {
            workers: 32,
            attempt_timeout_seconds: 3600,
            connect_timeout_seconds: 15,
            default_max_attempts: NonZeroU32::MIN.saturating_add(11),
            // RFC 5321 section 4.5.4.1 asks a sender to try for at least four days.
            default_max_elapsed_seconds: NonZeroU32::MIN.saturating_add(4 * 86_400 - 1),
            max_message_bytes: 32 * 1024 * 1024,
            disk_reserve_mb: 512,
        }
    }
}

impl Default for SmtpSessions {
    fn default() -> Self {
        Self {
            max_sessions: 512,
            max_sessions_per_address: 64,
            sign_in_timeout_seconds: 60,
            command_timeout_seconds: 300,
            data_timeout_seconds: 180,
            message_timeout_seconds: 1800,
        }
    }
}

impl Default for Dashboard {
    fn default() -> Self {
        Self {
            session_idle_minutes: 60,
            session_hours: 12,
            time_zone: Zone::utc(),
        }
    }
}

impl Delivery {
    /// The largest `max_message_bytes` that anybody can choose.
    pub const LARGEST_MESSAGE: u64 = 100 * 1024 * 1024;

    /// Of the largest body that is stored: with room for the fields that the gateway puts in front.
    pub const fn largest_body(&self) -> u64 {
        self.max_message_bytes + 64 * 1024
    }
}

impl Dashboard {
    /// How long a session lasts without a request.
    pub const fn idle(&self) -> Duration {
        Duration::from_secs(self.session_idle_minutes as u64 * 60)
    }

    /// How long a session lasts at most.
    pub const fn session(&self) -> Duration {
        Duration::from_secs(self.session_hours as u64 * 3600)
    }
}

/// The time before which something that is kept for so many days goes.
pub fn cutoff(now: Timestamp, days: u32) -> Timestamp {
    let kept = i64::from(days) * 86_400_000_000;
    Timestamp::from_micros(now.as_micros().saturating_sub(kept))
}

impl Retention {
    pub const fn bodies(&self) -> Duration {
        Duration::from_secs(self.body_days as u64 * DAY)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingProblem {
    /// Such as `retention.body_days`.
    pub path: &'static str,
    pub code: &'static str,
    pub message: String,
}

impl Settings {
    /// Every value that is out of its range or does not go with another one.
    pub fn problems(&self) -> Vec<SettingProblem> {
        let Self {
            retention: r,
            delivery: d,
            smtp: s,
            dashboard: b,
        } = self;
        let day = 86_400;
        let ranges: [(&str, u64, u64, u64); 23] = [
            ("retention.body_days", r.body_days.into(), 1, 3650),
            // An idempotency key and an event that is early both last a day.
            ("retention.history_days", r.history_days.into(), 2, 3650),
            (
                "retention.quarantine_days",
                r.quarantine_days.into(),
                1,
                365,
            ),
            ("retention.sign_in_days", r.sign_in_days.into(), 1, 3650),
            ("retention.log_days", r.log_days.into(), 1, 365),
            (
                "retention.audit_days",
                r.audit_days.unwrap_or(3650).into(),
                90,
                3650,
            ),
            ("delivery.workers", d.workers.into(), 2, 1024),
            // A server may take ten minutes for its last reply (RFC 5321 section 4.5.3.2.6). Without that
            // time, mail that it took would end as unknown.
            (
                "delivery.attempt_timeout_seconds",
                d.attempt_timeout_seconds.into(),
                900,
                7200,
            ),
            // An account test may take 25 seconds, with 5 for the name.
            (
                "delivery.connect_timeout_seconds",
                d.connect_timeout_seconds.into(),
                3,
                18,
            ),
            (
                "delivery.default_max_attempts",
                d.default_max_attempts.get().into(),
                1,
                100,
            ),
            (
                "delivery.default_max_elapsed_seconds",
                d.default_max_elapsed_seconds.get().into(),
                60,
                30 * day,
            ),
            (
                "delivery.max_message_bytes",
                d.max_message_bytes,
                64 * 1024,
                Delivery::LARGEST_MESSAGE,
            ),
            (
                "delivery.disk_reserve_mb",
                d.disk_reserve_mb.into(),
                0,
                1024 * 1024,
            ),
            ("smtp.max_sessions", s.max_sessions.into(), 1, 10_000),
            (
                "smtp.max_sessions_per_address",
                s.max_sessions_per_address.into(),
                1,
                10_000,
            ),
            (
                "smtp.sign_in_timeout_seconds",
                s.sign_in_timeout_seconds.into(),
                10,
                300,
            ),
            (
                "smtp.command_timeout_seconds",
                s.command_timeout_seconds.into(),
                30,
                1800,
            ),
            (
                "smtp.data_timeout_seconds",
                s.data_timeout_seconds.into(),
                30,
                1800,
            ),
            (
                "smtp.message_timeout_seconds",
                s.message_timeout_seconds.into(),
                60,
                7200,
            ),
            (
                "dashboard.session_idle_minutes",
                b.session_idle_minutes.into(),
                5,
                1440,
            ),
            ("dashboard.session_hours", b.session_hours.into(), 1, 24),
            // Not ranges of their own, but one value that must not be above another.
            (
                "dashboard.session_idle_minutes",
                b.session_idle_minutes.into(),
                0,
                u64::from(b.session_hours) * 60,
            ),
            (
                "smtp.max_sessions_per_address",
                s.max_sessions_per_address.into(),
                0,
                s.max_sessions.into(),
            ),
        ];
        let out = ranges
            .into_iter()
            .filter(|(_, value, low, high)| !(low..=high).contains(&value));
        let mut problems: Vec<_> = out
            .map(|(path, _, low, high)| SettingProblem {
                path,
                code: "out_of_range",
                message: if low == 0 {
                    format!("This must be at most {high}.")
                } else {
                    format!("This must be from {low} to {high}.")
                },
            })
            .collect();
        if r.history_days < r.body_days {
            problems.push(SettingProblem {
                path: "retention.history_days",
                code: "below_bodies",
                message: "A body belongs to its message, so this must not be below body_days."
                    .to_owned(),
            });
        }
        problems.dedup_by(|a, b| a.path == b.path);
        problems
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_valid_and_every_range_is_checked() {
        assert_eq!(Settings::default().problems(), []);
        let paths = |change: fn(&mut Settings)| {
            let mut settings = Settings::default();
            change(&mut settings);
            let problems = settings.problems().into_iter();
            problems.map(|problem| problem.path).collect::<Vec<_>>()
        };
        assert_eq!(
            paths(|s| s.retention.body_days = 0),
            ["retention.body_days"]
        );
        assert_eq!(
            paths(|s| s.retention.body_days = 91),
            ["retention.history_days"]
        );
        assert_eq!(
            paths(|s| s.retention.audit_days = Some(1)),
            ["retention.audit_days"]
        );
        assert!(paths(|s| s.retention.audit_days = None).is_empty());
        assert!(paths(|s| s.delivery.disk_reserve_mb = 0).is_empty());
        assert_eq!(
            paths(|s| s.delivery.attempt_timeout_seconds = 600),
            ["delivery.attempt_timeout_seconds"]
        );
        assert_eq!(
            paths(|s| s.smtp.max_sessions = 10),
            ["smtp.max_sessions_per_address"]
        );
        assert_eq!(
            paths(|s| s.dashboard.session_hours = 0),
            ["dashboard.session_hours", "dashboard.session_idle_minutes"]
        );
        let all = paths(|s| {
            s.delivery.workers = 0;
            s.delivery.max_message_bytes = 1;
            s.smtp.data_timeout_seconds = 1;
        });
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn a_document_of_an_older_version_gets_defaults_and_unknown_fields_are_refused() {
        let old: Settings = serde_json::from_str(r#"{"retention":{"body_days":7}}"#).unwrap();
        assert_eq!(old.retention.body_days, 7);
        assert_eq!(old.retention.history_days, 90);
        assert_eq!(old.delivery, Delivery::default());
        assert!(serde_json::from_str::<Settings>(r#"{"retention":{"days":7}}"#).is_err());
        let zone = r#"{"dashboard":{"time_zone":"Asia/Nowhere"}}"#;
        assert!(serde_json::from_str::<Settings>(zone).is_err());
    }
}
