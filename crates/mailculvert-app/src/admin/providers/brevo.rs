use super::{Field, FieldKind, ProviderManifest, TRANSPORT, UsageApi, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "brevo",
    name: "Brevo",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, API_KEY, SMTP_LOGIN, SMTP_KEY, WEBHOOK_SECRET],
    capture_only: false,
    verification: "Verify the sender or domain in Brevo first. Mail over the free daily \
        allowance is queued, not refused: set a quota for it here.",
    usage: Some(UsageApi { permission: None }),
    fixed: &[],
};

const API_KEY: Field = Field {
    transport: Some("http"),
    ..required("api_key", "API key", FieldKind::Text).secret()
};
const SMTP_LOGIN: Field = Field {
    transport: Some("smtp"),
    ..required("smtp_login", "SMTP login", FieldKind::Text)
};
const SMTP_KEY: Field = Field {
    transport: Some("smtp"),
    ..required("smtp_key", "SMTP key", FieldKind::Text).secret()
};
const WEBHOOK_SECRET: Field = required("webhook_secret", "Webhook secret", FieldKind::Text)
    .optional()
    .secret();
