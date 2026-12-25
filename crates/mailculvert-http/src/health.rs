use axum::{extract::State, http::StatusCode};
use serde::Serialize;
use utoipa::ToSchema;

use crate::App;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Passed,
    /// Not a fault: something is not set up yet.
    Pending,
    Failed,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Readiness {
    /// The process can do its work.
    pub ready: bool,
    /// Mail that is accepted now can reach real recipients.
    pub live_traffic_ready: bool,
    pub checks: Vec<Check>,
}

/// Answers while the process runs.
#[utoipa::path(get, path = "/healthz", tag = "health", responses((status = 200)))]
pub async fn healthz() -> StatusCode {
    StatusCode::OK
}

/// An installation that is healthy but not configured is ready, only not for live traffic.
#[utoipa::path(get, path = "/readyz", tag = "health",
    responses((status = 200, body = Readiness), (status = 503, body = Readiness)))]
pub async fn readyz(State(app): State<App>) -> (StatusCode, axum::Json<Readiness>) {
    let check = |name, passed, otherwise, detail| Check {
        name,
        status: if passed {
            CheckStatus::Passed
        } else {
            otherwise
        },
        detail: if passed { "" } else { detail },
    };
    let running = !app.stopping.is_cancelled();
    let progress = app.admin.setup_progress(app.clock.now()).await;
    let ready = running && progress.is_ok();
    let mut checks = vec![
        check(
            "process",
            running,
            CheckStatus::Failed,
            "The process is shutting down.",
        ),
        check(
            "storage",
            progress.is_ok(),
            CheckStatus::Failed,
            "Storage is not available.",
        ),
    ];
    let mut live = false;
    if let Ok(progress) = progress {
        live = progress.has_live_account && progress.has_credential;
        checks.push(check(
            "sending_account",
            progress.has_live_account,
            CheckStatus::Pending,
            "No account that delivers mail is enabled.",
        ));
        checks.push(check(
            "credential",
            progress.has_credential,
            CheckStatus::Pending,
            "No credential for an application exists.",
        ));
    }
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let readiness = Readiness {
        ready,
        live_traffic_ready: ready && live,
        checks,
    };
    (status, axum::Json(readiness))
}
