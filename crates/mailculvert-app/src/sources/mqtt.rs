use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

/// Shown with the health of a source with QoS 0 as well.
pub(super) const LOSS: &str = "With QoS 0, messages published while the gateway is down, disconnected, \
                               paused or busy are lost. Use QoS 1 or 2 if none may be lost.";

pub(super) const FORM: SourceForm = SourceForm {
    kind: "mqtt",
    name: "MQTT",
    fields: &[
        HOST,
        port("8883"),
        TLS,
        AUTHORITIES,
        USERNAME,
        PASSWORD,
        VERSION,
        CLIENT_ID,
        TOPIC,
        QOS,
        WITHOUT_KEY,
        DEAD_LETTER_TOPIC,
    ],
    // A broker has one session per client ID.
    place: &["host", "port", "client_id"],
    distinct: &["topic", "dead_letter_topic"],
    advice: "QoS 0 can lose messages, also a message published with QoS 0 to a source with a higher one. The \
             broker keeps messages only from the first connection on, and only as many as it is configured \
             to: Mosquitto drops those beyond max_queued_messages (1000), and forgets them at a restart \
             without persistence. The client ID must stay the same and be used by nothing else; change it \
             together with the topic. Every message needs a key: the user property \
             mailculvert-idempotency-key (MQTT 5) or idempotency_key in the message. A key names one \
             message for as long as receipts are kept.",
    reads_local_file: false,
};

const VERSION: SourceField = required(
    "version",
    "Protocol",
    SourceFieldKind::Select(&[("5", "MQTT 5"), ("3.1.1", "MQTT 3.1.1")]),
)
.or("5");
const CLIENT_ID: SourceField = required("client_id", "Client ID", SourceFieldKind::Text);
const TOPIC: SourceField = required("topic", "Topic filter", SourceFieldKind::Text);
const QOS: SourceField = required(
    "qos",
    "Quality of service",
    SourceFieldKind::Select(&[
        ("1", "1, at least once"),
        ("2", "2, exactly once on the wire"),
        ("0", "0, messages can be lost"),
    ]),
)
.or("1");
const WITHOUT_KEY: SourceField = required(
    "without_key",
    "Messages without a key (QoS 1 and 2)",
    SourceFieldKind::Select(&[
        ("refuse", "Refuse them"),
        (
            "accept",
            "Accept them, a redelivery can send the mail twice",
        ),
    ]),
)
.or("refuse");
const DEAD_LETTER_TOPIC: SourceField = required(
    "dead_letter_topic",
    "Topic for refused messages, kept as retained messages below it",
    SourceFieldKind::Text,
)
.optional();
