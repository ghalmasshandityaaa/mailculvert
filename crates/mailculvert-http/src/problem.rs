//! Errors as `application/problem+json` (RFC 9457).
//!
//! A handler returns a [`Failure`]. The edge middleware turns it into the body, because only it knows
//! the request ID, so there is one place where errors are written.

use std::{borrow::Cow, sync::Arc, time::Duration};

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use mailculvert_app::{
    identity::{FieldError, Refusal},
    keys::KeyRefusal,
};
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::RequestId,
};
use serde::Serialize;
use utoipa::ToSchema;

/// An RFC 9457 problem.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    pub kind: String,
    pub title: &'static str,
    pub status: u16,
    /// Stable, for programs.
    pub code: &'static str,
    /// For people.
    pub detail: String,
    pub request_id: String,
    /// Whether the same request can succeed later.
    pub retryable: bool,
    pub errors: Vec<ProblemField>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProblemField {
    pub path: String,
    pub code: &'static str,
    pub message: Cow<'static, str>,
}

#[derive(Clone, Debug)]
pub struct Failure {
    status: StatusCode,
    code: &'static str,
    title: &'static str,
    detail: Cow<'static, str>,
    retryable: bool,
    retry_after: Option<Duration>,
    errors: Vec<FieldError>,
}

impl Failure {
    pub fn with_detail(code: ErrorCode, detail: impl Into<Cow<'static, str>>) -> Self {
        Self {
            detail: detail.into(),
            ..Self::from(code)
        }
    }

    pub fn field(path: impl Into<String>, code: &'static str, message: &'static str) -> Self {
        Self::fields(vec![FieldError::new(path, code, message)])
    }

    pub fn fields(errors: Vec<FieldError>) -> Self {
        Self {
            errors,
            ..Self::from(ErrorCode::ValidationFailed)
        }
    }

    /// The path exists, but not with this method. No domain code says that.
    pub fn method_not_allowed() -> Self {
        Self {
            status: StatusCode::METHOD_NOT_ALLOWED,
            ..Self::with_detail(
                ErrorCode::NotFound,
                "This path does not support the method.",
            )
        }
    }

    pub fn with_status(self, status: StatusCode) -> Self {
        Self { status, ..self }
    }

    /// Only this API knows that an input can be switched off.
    pub fn input_disabled() -> Self {
        Self {
            code: "input_disabled",
            title: "This input is switched off.",
            ..Self::with_detail(
                ErrorCode::PermissionDenied,
                "An administrator has switched off submission over REST. Nothing was accepted.",
            )
        }
    }

    pub const fn status(&self) -> StatusCode {
        self.status
    }

    pub fn problem(&self, request: RequestId) -> Problem {
        let errors = self.errors.iter().map(|error| ProblemField {
            path: error.path.clone(),
            code: error.code,
            message: error.message.clone(),
        });
        Problem {
            kind: format!("urn:mailculvert:problem:{}", self.code),
            title: self.title,
            status: self.status.as_u16(),
            code: self.code,
            detail: self.detail.clone().into_owned(),
            request_id: request.to_string(),
            retryable: self.retryable,
            errors: errors.collect(),
        }
    }

    pub fn render(&self, request: RequestId) -> Response {
        let body = serde_json::to_vec(&self.problem(request)).unwrap_or_default();
        let mut response = (self.status, body).into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(wait) = self.retry_after {
            // Rounded up, or the client would come back too early.
            let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            headers.insert(header::RETRY_AFTER, seconds.into());
        }
        response
    }
}

impl From<DomainError> for Failure {
    fn from(error: DomainError) -> Self {
        let code = error.code();
        Self {
            status: StatusCode::from_u16(code.http_status())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            code: code.as_str(),
            title: code.message(),
            detail: Cow::Borrowed(code.message()),
            retryable: code.is_retryable(),
            retry_after: error.retry_after(),
            errors: Vec::new(),
        }
    }
}

impl From<ErrorCode> for Failure {
    fn from(code: ErrorCode) -> Self {
        DomainError::from(code).into()
    }
}

/// The API contract names codes that the domain does not have, because only this API uses them:
/// `verification_required`, `last_account`, `last_project`, `last_input`, `channel_in_use`,
/// `last_administrator` and `account_test_failed`.
impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Error(error) => error.into(),
            Refusal::Invalid(errors) => Self::fields(errors),
            Refusal::Stale => Self {
                status: StatusCode::PRECONDITION_FAILED,
                ..Self::with_detail(
                    ErrorCode::Conflict,
                    "Somebody changed this since you loaded it. Load it again.",
                )
            },
            Refusal::NotPossible(error) => Self::with_detail(
                ErrorCode::Conflict,
                format!("This is not possible: {error}."),
            ),
            Refusal::VerificationRequired => Self {
                code: "verification_required",
                title: "A recent verification is required.",
                ..Self::with_detail(
                    ErrorCode::PermissionDenied,
                    "Confirm your password or second factor to continue, or sign in again.",
                )
            },
            Refusal::Blocked(reason) => Self::with_detail(ErrorCode::Conflict, reason),
            Refusal::LastAdministrator => Self {
                code: "last_administrator",
                title: "This is the last super administrator.",
                ..Self::with_detail(
                    ErrorCode::Conflict,
                    "Nobody could administer this instance any more. Give the role to somebody else first.",
                )
            },
            Refusal::ChannelInUse(rules) => Self {
                code: "channel_in_use",
                title: "Alert rules use this channel.",
                ..Self::with_detail(
                    ErrorCode::Conflict,
                    format!("Take it out of these rules first: {}.", rules.join(", ")),
                )
            },
            Refusal::LastInput => Self {
                code: "last_input",
                title: "This is the last enabled input.",
                ..Self::with_detail(
                    ErrorCode::Conflict,
                    "Nothing could submit mail any more. Enable another input in the same change.",
                )
            },
            Refusal::LastProject => Self {
                code: "last_project",
                title: "This is the last project in use.",
                ..Self::with_detail(
                    ErrorCode::Conflict,
                    "Nothing here could take mail any more: every credential would be refused and every source \
                     would stop, until a project is brought back or created.",
                )
            },
            Refusal::TestFailed(step) => Self {
                code: "account_test_failed",
                title: "The new settings did not pass the test.",
                ..Self::with_detail(
                    ErrorCode::ValidationFailed,
                    format!(
                        "Nothing was changed, and the account goes on with its old settings. {step}"
                    ),
                )
            },
            Refusal::LastAccount => Self {
                code: "last_account",
                title: "This is the last enabled account.",
                ..Self::with_detail(
                    ErrorCode::Conflict,
                    "No other account can send mail. Messages will wait until one is enabled.",
                )
            },
        }
    }
}

impl From<KeyRefusal> for Failure {
    fn from(refusal: KeyRefusal) -> Self {
        let code = refusal.code();
        let title = "The keys do not allow this now.";
        match refusal {
            KeyRefusal::Refused(refusal) => refusal.into(),
            KeyRefusal::Unknown => ErrorCode::NotFound.into(),
            other => Self {
                code,
                title,
                ..Self::with_detail(ErrorCode::Conflict, other.to_string())
            },
        }
    }
}

/// Only a marker: [`crate::edge`] replaces the response.
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = self.status.into_response();
        response.extensions_mut().insert(Arc::new(self));
        response
    }
}
