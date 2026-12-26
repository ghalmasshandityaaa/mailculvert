use super::{Field, FieldKind, ProviderManifest, TRANSPORT, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "mailjet",
    name: "Mailjet",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, API_KEY, SECRET_KEY, REGION, WEBHOOK_SECRET],
    capture_only: false,
    verification: "Validate the sender or domain in Mailjet first.",
    usage: None,
    fixed: &[],
};

const API_KEY: Field = required("api_key", "API key", FieldKind::Text).secret();
const SECRET_KEY: Field = required("secret_key", "Secret key", FieldKind::Text).secret();
const REGION: Field = Field {
    transport: Some("http"),
    ..required(
        "region",
        "Region",
        FieldKind::Select(&[
            ("global", "api.mailjet.com"),
            ("us", "api.us.mailjet.com (US accounts, unconfirmed)"),
        ]),
    )
    .optional()
};
const WEBHOOK_SECRET: Field = required("webhook_secret", "Webhook password", FieldKind::Text)
    .optional()
    .secret();
