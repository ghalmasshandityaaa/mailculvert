use super::{Field, FieldKind, ProviderManifest, TRANSPORT, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "microsoft365",
    name: "Microsoft 365",
    transports: &["http", "smtp"],
    fields: &[TRANSPORT, TENANT, CLIENT_ID, CLIENT_SECRET, USERNAME],
    capture_only: false,
    verification: "Register an app in Microsoft Entra: Mail.Send for the Graph API, SMTP.SendAsApp \
        and a mailbox permission for SMTP. A mailbox may reach 10,000 recipients in 24 hours and \
        30 messages a minute: set limits on this account that fit your tenant. Microsoft reports \
        no delivery events. The Graph API refuses a message with hidden (Bcc) recipients: choose \
        SMTP to send those.",
    usage: None,
    fixed: &[],
};

const TENANT: Field = required("tenant", "Directory (tenant) ID", FieldKind::Text);
const CLIENT_ID: Field = required("client_id", "Application (client) ID", FieldKind::Text);
const CLIENT_SECRET: Field = required("client_secret", "Client secret", FieldKind::Text).secret();
const USERNAME: Field = required("username", "Mailbox to send from", FieldKind::Text);
