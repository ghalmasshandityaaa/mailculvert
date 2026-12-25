//! Errors as `application/problem+json` (RFC 9457).
//!
//! A handler returns a [`Failure`]. The edge middleware turns it into the body, because only it knows
//! the request ID, so there is one place where errors are written.

use std::{borrow::Cow, sync::Arc, time::Duration};

use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use mailculvert_app::identity::{FieldError, Refusal};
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
    pub message: &'static str,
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

    pub const fn status(&self) -> StatusCode {
        self.status
    }

    pub fn problem(&self, request: RequestId) -> Problem {
        let errors = self.errors.iter().map(|error| ProblemField {
            path: error.path.clone(),
            code: error.code,
            message: error.message,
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

/// The API contract names two codes that the domain does not have, because only this API uses them:
/// `verification_required` and `last_account`.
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
                    "Confirm your password to continue, or sign in again.",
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

/// Only a marker: [`crate::edge`] replaces the response.
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = self.status.into_response();
        response.extensions_mut().insert(Arc::new(self));
        response
    }
}
