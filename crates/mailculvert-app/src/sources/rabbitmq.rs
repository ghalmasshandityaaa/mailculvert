use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

pub(super) const FORM: SourceForm = SourceForm {
    kind: "rabbitmq",
    name: "RabbitMQ",
    fields: &[
        HOST,
        port("5671"),
        TLS,
        AUTHORITIES,
        USERNAME,
        PASSWORD,
        VIRTUAL_HOST,
        QUEUE,
        DEAD_LETTER_QUEUE,
    ],
    place: &["host", "port", "virtual_host", "queue"],
    distinct: &["queue", "dead_letter_queue"],
    advice: "Use a quorum queue with x-delivery-limit set to -1: with its usual limit RabbitMQ itself \
             deletes a message that came back too often. Every message needs a message_id. Without a queue \
             for refused messages, only the reason of a refusal is kept and the message is deleted.",
    reads_local_file: false,
};

const VIRTUAL_HOST: SourceField =
    required("virtual_host", "Virtual host", SourceFieldKind::Text).or("/");
const QUEUE: SourceField = required("queue", "Queue", SourceFieldKind::Text);
const DEAD_LETTER_QUEUE: SourceField = required(
    "dead_letter_queue",
    "Queue for refused messages",
    SourceFieldKind::Text,
)
.optional();
