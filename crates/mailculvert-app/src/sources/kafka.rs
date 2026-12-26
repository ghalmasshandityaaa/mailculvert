use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

pub(super) const FORM: SourceForm = SourceForm {
    kind: "kafka",
    name: "Apache Kafka",
    fields: &[
        HOST,
        port("9093"),
        TLS,
        AUTHORITIES,
        BROKERS,
        SASL,
        USERNAME.optional(),
        PASSWORD.optional(),
        TOPIC,
        GROUP,
        DEAD_LETTER_TOPIC,
    ],
    place: &["host", "port", "topic"],
    distinct: &["topic", "dead_letter_topic"],
    advice: "The group reads the topic from its start when it has no committed offset. Kafka deletes messages \
             after the retention time of the topic, read or not, so keep it longer than any outage. A message \
             that cannot be refused, because the topic for refused messages does not work, is never skipped, \
             and after a restart the messages behind it are delivered and recognized again. For no loss at \
             the brokers, producers need acks=all and the topic min.insync.replicas of 2 or more.",
    reads_local_file: false,
};

const BROKERS: SourceField = required(
    "brokers",
    "Other brokers in your own network, as host:port with commas between them",
    SourceFieldKind::Text,
)
.optional();
const SASL: SourceField = required(
    "sasl",
    "Sign-in",
    SourceFieldKind::Select(&[
        ("scram-sha-512", "SCRAM-SHA-512"),
        ("scram-sha-256", "SCRAM-SHA-256"),
        ("plain", "PLAIN"),
        ("none", "None"),
    ]),
)
.or("scram-sha-512");
const TOPIC: SourceField = required("topic", "Topic", SourceFieldKind::Text);
const GROUP: SourceField = required("group", "Consumer group", SourceFieldKind::Text);
const DEAD_LETTER_TOPIC: SourceField = required(
    "dead_letter_topic",
    "Topic for refused messages",
    SourceFieldKind::Text,
)
.optional();
