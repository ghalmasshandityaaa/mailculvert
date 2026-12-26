use super::{Field, FieldKind, ProviderManifest, TRANSPORT, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "postmark",
    name: "Postmark",
    transports: &["http", "smtp"],
    fields: &[
        TRANSPORT,
        SERVER_TOKEN,
        MESSAGE_STREAM,
        STREAM_TYPE,
        WEBHOOK_SECRET,
    ],
    capture_only: false,
    verification: "Verify a sender signature or domain in Postmark first. Use an account of its \
        own, on a broadcast stream, for marketing mail.",
    usage: None,
    fixed: &[],
};

const SERVER_TOKEN: Field = required("server_token", "Server API token", FieldKind::Text).secret();
const MESSAGE_STREAM: Field =
    required("message_stream", "Message stream ID", FieldKind::Text).optional();
/// SMTP has one server for each type.
const STREAM_TYPE: Field = Field {
    transport: Some("smtp"),
    ..required(
        "stream_type",
        "Type of the stream",
        FieldKind::Select(&[
            ("transactional", "Transactional"),
            ("broadcast", "Broadcast (marketing)"),
        ]),
    )
    .optional()
};
const WEBHOOK_SECRET: Field = required("webhook_secret", "Webhook password", FieldKind::Text)
    .optional()
    .secret();
