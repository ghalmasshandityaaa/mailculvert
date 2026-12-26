use super::{Field, FieldKind, ProviderManifest, TRANSPORT, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "resend",
    name: "Resend",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, API_KEY, WEBHOOK_SECRET],
    capture_only: false,
    verification: "Verify the sending domain in the Resend dashboard first.",
    usage: None,
    fixed: &[],
};

const API_KEY: Field = required("api_key", "API key", FieldKind::Text).secret();
const WEBHOOK_SECRET: Field = required("webhook_secret", "Webhook signing secret", FieldKind::Text)
    .optional()
    .secret();
