use mailculvert_app::certificate as app;
use serde::Serialize;
use utoipa::ToSchema;

use super::time;

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateSource {
    /// Signed by itself, so clients have to be told to trust it.
    Generated,
    /// The files in `tls_certificate`.
    Files,
    /// From the authority in `managed`.
    Managed,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CertificateState {
    /// No certificate yet. The first attempt is at `next_attempt_at`.
    Waiting,
    Ordering,
    Active,
    /// The last attempt failed. A certificate from before stays in use.
    Failing,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TlsCertificate {
    pub source: CertificateSource,
    /// In the certificate that is in use.
    pub names: Vec<String>,
    #[schema(required)]
    pub expires_at: Option<String>,
    /// Null when the configuration asks no authority.
    #[schema(required)]
    pub managed: Option<ManagedCertificate>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ManagedCertificate {
    pub state: CertificateState,
    /// Address of the directory of the authority.
    pub authority: String,
    /// That the configuration asks for.
    pub names: Vec<String>,
    /// Why the last attempt failed, in the words of the authority if it gave any.
    #[schema(required)]
    pub last_error: Option<String>,
    #[schema(required)]
    pub failed_at: Option<String>,
    pub next_attempt_at: String,
}

impl From<app::ManagedCertificate> for ManagedCertificate {
    fn from(managed: app::ManagedCertificate) -> Self {
        use app::ManagedState as Is;
        Self {
            state: match managed.state() {
                Is::Waiting => CertificateState::Waiting,
                Is::Ordering => CertificateState::Ordering,
                Is::Active => CertificateState::Active,
                Is::Failing => CertificateState::Failing,
            },
            next_attempt_at: time(managed.next_attempt_at()),
            authority: managed.plan.directory,
            names: managed.plan.names,
            last_error: managed.problem,
            failed_at: managed.failed_at.map(time),
        }
    }
}

impl From<app::CertificateOverview> for TlsCertificate {
    fn from(overview: app::CertificateOverview) -> Self {
        use app::CertificateSource as Is;
        let app::CertificateOverview { served, managed } = overview;
        Self {
            source: match served.source {
                Is::Generated => CertificateSource::Generated,
                Is::Files => CertificateSource::Files,
                Is::Managed => CertificateSource::Managed,
            },
            names: served.names,
            expires_at: served.expires_at.map(time),
            managed: managed.map(Into::into),
        }
    }
}
