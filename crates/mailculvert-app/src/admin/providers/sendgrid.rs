use super::{Field, FieldKind, ProviderManifest, TRANSPORT, UsageApi, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "sendgrid",
    name: "SendGrid",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, REGION, API_KEY, WEBHOOK_SECRET],
    capture_only: false,
    verification: "Authenticate the sending domain in SendGrid first. The API key needs the scope \
        mail.send.",
    usage: Some(UsageApi {
        permission: Some("a key with the scope user.credits.read"),
    }),
    fixed: &[],
};

const REGION: Field = required(
    "region",
    "Region",
    FieldKind::Select(&[
        ("global", "Global"),
        ("eu", "European Union (regional subuser)"),
    ]),
);
const API_KEY: Field = required("api_key", "API key", FieldKind::Text).secret();
const WEBHOOK_SECRET: Field = required(
    "webhook_secret",
    "Event webhook verification key",
    FieldKind::Text,
)
.optional()
.secret();
