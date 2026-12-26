use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

pub(super) const FORM: SourceForm = SourceForm {
    kind: "jetstream",
    name: "NATS JetStream",
    fields: &[
        HOST,
        port("4222"),
        TLS,
        AUTHORITIES,
        USERNAME,
        PASSWORD,
        STREAM,
        CONSUMER,
        DEAD_LETTER_SUBJECT,
    ],
    place: &["host", "port", "stream", "consumer"],
    distinct: &[],
    advice: "Create the stream and a durable pull consumer with explicit acknowledgement and max_deliver -1: \
             with a limit, the server stops delivering a message that the gateway has not stored yet. The \
             gateway gives a message up after 10 failed deliveries. Another stream must store the subject for \
             refused messages; without one, only the reason of a refusal is kept.",
    reads_local_file: false,
};

const STREAM: SourceField = required("stream", "Stream", SourceFieldKind::Text);
const CONSUMER: SourceField = required("consumer", "Durable consumer", SourceFieldKind::Text);
const DEAD_LETTER_SUBJECT: SourceField = required(
    "dead_letter_subject",
    "Subject for refused messages",
    SourceFieldKind::Text,
)
.optional();
