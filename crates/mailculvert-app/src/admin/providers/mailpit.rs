use super::{HOST, PORT, ProviderManifest};

/// Without host and port the transport connects to `mailpit` on port 1025, as in compose.yaml.
pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "mailpit",
    name: "Mailpit",
    transports: &["smtp"],
    fields: &[HOST.optional(), PORT.optional()],
    capture_only: true,
    verification: "Keeps mail for inspection and never delivers it. Not for production.",
    usage: None,
    fixed: &[("tls", "none")],
};
