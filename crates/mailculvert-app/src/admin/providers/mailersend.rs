use super::{Field, FieldKind, ProviderManifest, TRANSPORT, UsageApi, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "mailersend",
    name: "MailerSend",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, API_TOKEN, USERNAME, PASSWORD, WEBHOOK_SECRET],
    capture_only: false,
    verification: "Verify the sending domain in MailerSend first. To register a webhook, save any \
        signing secret here, then replace it with the one that MailerSend shows.",
    usage: Some(UsageApi {
        permission: Some(
            "a token that may read the API quota; MailerSend does not say which scope that is",
        ),
    }),
    fixed: &[],
};

const API_TOKEN: Field = Field {
    transport: Some("http"),
    ..required("api_token", "API token", FieldKind::Text).secret()
};
const USERNAME: Field = Field {
    transport: Some("smtp"),
    ..required("username", "SMTP username", FieldKind::Text)
};
const PASSWORD: Field = Field {
    transport: Some("smtp"),
    ..required("password", "SMTP password", FieldKind::Text).secret()
};
const WEBHOOK_SECRET: Field = required("webhook_secret", "Webhook signing secret", FieldKind::Text)
    .optional()
    .secret();
