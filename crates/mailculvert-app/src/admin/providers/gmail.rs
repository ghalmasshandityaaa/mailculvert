use super::{Field, FieldKind, ProviderManifest, TRANSPORT, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "gmail",
    name: "Gmail and Google Workspace",
    transports: &["http", "smtp"],
    fields: &[
        TRANSPORT,
        USERNAME,
        SIGN_IN,
        CLIENT_ID,
        CLIENT_SECRET,
        REFRESH_TOKEN,
        SERVICE_ACCOUNT_KEY,
        APP_PASSWORD,
        SERVER,
    ],
    capture_only: false,
    verification: "Sends as this user, or as one of its verified send-as addresses. Google allows \
        a Workspace user about 2,000 messages and 10,000 recipients in 24 hours, a personal or \
        trial account 500 messages: set limits on this account that fit your plan. Google reports \
        no delivery events. The HTTP API refuses a message with hidden (Bcc) recipients: choose \
        SMTP to send those.",
    usage: None,
    fixed: &[],
};

const USERNAME: Field = required("username", "Google address", FieldKind::Text);
/// Which of the optional fields below are needed depends on this.
const SIGN_IN: Field = required(
    "sign_in",
    "Sign-in",
    FieldKind::Select(&[
        ("oauth", "OAuth client and refresh token"),
        (
            "service_account",
            "Workspace service account with domain-wide delegation",
        ),
        ("app_password", "App password (SMTP only)"),
    ]),
);
const CLIENT_ID: Field =
    required("client_id", "OAuth client ID (OAuth)", FieldKind::Text).optional();
const CLIENT_SECRET: Field = required(
    "client_secret",
    "OAuth client secret (OAuth)",
    FieldKind::Text,
)
.optional()
.secret();
const REFRESH_TOKEN: Field = required("refresh_token", "Refresh token (OAuth)", FieldKind::Text)
    .optional()
    .secret();
const SERVICE_ACCOUNT_KEY: Field = required(
    "service_account_key",
    "Service account key, the JSON file on one line (service account)",
    FieldKind::Text,
)
.optional()
.secret();
const APP_PASSWORD: Field = Field {
    transport: Some("smtp"),
    ..required("app_password", "App password", FieldKind::Text)
        .optional()
        .secret()
};
const SERVER: Field = Field {
    transport: Some("smtp"),
    ..required(
        "server",
        "Server",
        FieldKind::Select(&[
            ("smtp.gmail.com", "smtp.gmail.com"),
            (
                "smtp-relay.gmail.com",
                "smtp-relay.gmail.com, the Workspace SMTP relay",
            ),
        ]),
    )
    .optional()
};
