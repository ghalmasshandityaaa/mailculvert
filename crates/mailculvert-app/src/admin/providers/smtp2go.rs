use super::{Field, FieldKind, ProviderManifest, TRANSPORT, UsageApi, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "smtp2go",
    name: "SMTP2GO",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, API_KEY, USERNAME, PASSWORD, WEBHOOK_SECRET],
    capture_only: false,
    verification: "Verify the sender domain or address in SMTP2GO first. Set webhooks to JSON.",
    usage: Some(UsageApi {
        permission: Some("a key that may call /stats/email_cycle"),
    }),
    fixed: &[],
};

const API_KEY: Field = Field {
    transport: Some("http"),
    ..required("api_key", "API key", FieldKind::Text).secret()
};
const USERNAME: Field = Field {
    transport: Some("smtp"),
    ..required("username", "SMTP username", FieldKind::Text)
};
const PASSWORD: Field = Field {
    transport: Some("smtp"),
    ..required("password", "SMTP password", FieldKind::Text).secret()
};
const WEBHOOK_SECRET: Field = required("webhook_secret", "Webhook password", FieldKind::Text)
    .optional()
    .secret();
