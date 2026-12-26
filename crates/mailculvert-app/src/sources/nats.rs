use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

/// Shown with the health of the source as well.
pub(super) const LOSS: &str = "NATS Core keeps nothing: messages published while the gateway is down, \
                               disconnected, paused or busy are lost. Use NATS JetStream if none may be lost.";

pub(super) const FORM: SourceForm = SourceForm {
    kind: "nats",
    name: "NATS Core (messages can be lost)",
    fields: &[
        HOST,
        port("4222"),
        TLS,
        AUTHORITIES,
        USERNAME,
        PASSWORD,
        SUBJECT,
        QUEUE_GROUP,
        REPLY,
    ],
    place: &["host", "port", "subject", "queue_group"],
    distinct: &[],
    advice: "At most once: messages published while the gateway is down, disconnected, paused or busy are \
             lost, and most of them nobody can count. Use NATS JetStream if none may be lost. A repeated \
             message is recognized only by its idempotency_key. With replies on, the gateway answers a \
             request after it has stored the message; without an answer, publish it again with the same key.",
    reads_local_file: false,
};

const SUBJECT: SourceField = required("subject", "Subject", SourceFieldKind::Text);
const QUEUE_GROUP: SourceField =
    required("queue_group", "Queue group", SourceFieldKind::Text).or("mailculvert");
const REPLY: SourceField = required(
    "reply",
    "Requests",
    SourceFieldKind::Select(&[
        ("no", "Do not answer"),
        ("yes", "Answer after the message is stored"),
    ]),
)
.or("no");
