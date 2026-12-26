use super::{Field, FieldKind, HOST, PORT, ProviderManifest, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "smtp",
    name: "SMTP server",
    transports: &["smtp"],
    fields: &[HOST, PORT, TLS, AUTHORITIES, USERNAME, PASSWORD],
    capture_only: false,
    verification: "Works with any provider that offers SMTP.",
    usage: None,
    fixed: &[],
};

const TLS: Field = required(
    "tls",
    "Encryption",
    FieldKind::Select(&[
        ("implicit", "TLS from the start"),
        ("starttls", "STARTTLS (required)"),
        ("none", "None, internal network only, no sign-in"),
    ]),
);
const AUTHORITIES: Field = required(
    "certificate_authorities",
    "Certificate authorities to trust instead of the public ones",
    FieldKind::Certificates,
)
.optional();
const USERNAME: Field = required("username", "Username", FieldKind::Text).optional();
const PASSWORD: Field = required("password", "Password", FieldKind::Text)
    .optional()
    .secret();
