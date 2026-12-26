use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

pub(super) const FORM: SourceForm = SourceForm {
    kind: "redis_stream",
    name: "Redis Streams",
    fields: &[
        HOST,
        port("6379"),
        TLS,
        AUTHORITIES,
        USERNAME.optional(),
        PASSWORD.optional(),
        DATABASE,
        STREAM,
        GROUP,
        DEAD_LETTER_STREAM,
        CLAIM,
    ],
    place: &["host", "port", "database", "stream"],
    distinct: &["stream", "dead_letter_stream"],
    advice: "Redis 7 or later. The consumer group must exist: XGROUP CREATE stream group 0 MKSTREAM. Redis \
             keeps every message through a crash only with appendonly yes and appendfsync always; with \
             everysec it can lose the last second, and with snapshots alone everything since the last one. \
             A failover can lose what the replica had not received. MAXLEN and MINID delete messages that \
             nobody has read yet; the gateway counts them, but cannot bring them back. To have messages \
             delivered again, use XGROUP SETID: a group that was destroyed and created again counts as a new \
             stream, and its messages are sent again.",
    reads_local_file: false,
};

const DATABASE: SourceField =
    required("database", "Database number", SourceFieldKind::Text).or("0");
const STREAM: SourceField = required("stream", "Key of the stream", SourceFieldKind::Text);
const GROUP: SourceField = required("group", "Consumer group", SourceFieldKind::Text);
const DEAD_LETTER_STREAM: SourceField = required(
    "dead_letter_stream",
    "Key of the stream for refused messages",
    SourceFieldKind::Text,
)
.optional();
const CLAIM: SourceField = required(
    "claim_seconds",
    "Seconds after which a message is taken from a gateway that does not answer any more",
    SourceFieldKind::Seconds { min: 10, max: 3600 },
)
.or("60");
