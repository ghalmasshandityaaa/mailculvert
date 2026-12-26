use super::{Field, FieldKind, ProviderManifest, TRANSPORT, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "mailgun",
    name: "Mailgun",
    transports: &["http", "smtp"],
    fields: &[
        TRANSPORT,
        REGION,
        DOMAIN,
        API_KEY,
        USERNAME,
        PASSWORD,
        WEBHOOK_SECRET,
    ],
    capture_only: false,
    verification: "Verify the sending domain in Mailgun first; an unverified one is limited to 300 \
        messages a day.",
    usage: None,
    fixed: &[],
};

const REGION: Field = required(
    "region",
    "Region of the domain",
    FieldKind::Select(&[("us", "United States"), ("eu", "European Union")]),
);
const DOMAIN: Field = Field {
    transport: Some("http"),
    ..required("domain", "Sending domain", FieldKind::Text)
};
const API_KEY: Field = Field {
    transport: Some("http"),
    ..required("api_key", "API key", FieldKind::Text).secret()
};
const USERNAME: Field = Field {
    transport: Some("smtp"),
    ..required("username", "SMTP username of the domain", FieldKind::Text)
};
const PASSWORD: Field = Field {
    transport: Some("smtp"),
    ..required("password", "SMTP password", FieldKind::Text).secret()
};
const WEBHOOK_SECRET: Field = required(
    "webhook_secret",
    "HTTP webhook signing key",
    FieldKind::Text,
)
.optional()
.secret();
