use super::form::{
    AUTHORITIES, HOST, PASSWORD, SourceField, SourceFieldKind, SourceForm, TLS, USERNAME, port,
    required,
};

const ADVICE: &str = "The key must never be used twice, not even after its row was deleted: a second row with \
                      the same key counts as the same message. docs/connector-guide.md has the table and the \
                      smallest set of permissions.";

pub(super) const POSTGRES: SourceForm = SourceForm {
    kind: "postgres_outbox",
    name: "PostgreSQL outbox table",
    fields: &[
        HOST,
        port("5432"),
        TLS,
        AUTHORITIES,
        USERNAME,
        PASSWORD,
        DATABASE,
        TABLE,
        KEY,
        PAYLOAD,
        STATUS,
        ATTEMPTS,
        AVAILABLE_AT,
        REASON,
        POLL,
        CLAIM,
    ],
    place: &["host", "port", "database", "table"],
    distinct: COLUMNS,
    advice: ADVICE,
    reads_local_file: false,
};

pub(super) const MYSQL: SourceForm = SourceForm {
    kind: "mysql_outbox",
    name: "MySQL outbox table",
    fields: &[
        HOST,
        port("3306"),
        TLS,
        AUTHORITIES,
        USERNAME,
        PASSWORD,
        DATABASE,
        TABLE,
        KEY,
        PAYLOAD,
        STATUS,
        ATTEMPTS,
        AVAILABLE_AT,
        REASON,
        POLL,
        CLAIM,
    ],
    place: &["host", "port", "database", "table"],
    distinct: COLUMNS,
    advice: ADVICE,
    reads_local_file: false,
};

pub(super) const SQLITE: SourceForm = SourceForm {
    kind: "sqlite_outbox",
    name: "SQLite outbox table",
    fields: &[
        required(
            "file",
            "File name in the directory for source databases",
            SourceFieldKind::Text,
        ),
        TABLE,
        KEY,
        PAYLOAD,
        STATUS,
        ATTEMPTS,
        AVAILABLE_AT,
        REASON,
        POLL,
        CLAIM,
    ],
    place: &["file", "table"],
    distinct: COLUMNS,
    advice: ADVICE,
    reads_local_file: true,
};

const COLUMNS: &[&str] = &[
    "key_column",
    "payload_column",
    "status_column",
    "attempts_column",
    "available_at_column",
    "reason_column",
];
const DATABASE: SourceField = required("database", "Database", SourceFieldKind::Text);
const TABLE: SourceField = required("table", "Table", SourceFieldKind::Table);
const KEY: SourceField = column("key_column", "Column with the key", "id");
const PAYLOAD: SourceField = column("payload_column", "Column with the message", "payload");
const STATUS: SourceField = column("status_column", "Column with the status", "status");
const ATTEMPTS: SourceField = column("attempts_column", "Column with the attempts", "attempts");
const AVAILABLE_AT: SourceField = column(
    "available_at_column",
    "Column with the time from which a row may be taken",
    "available_at",
);
const REASON: SourceField = column(
    "reason_column",
    "Column with the reason of a refusal",
    "reason",
);
const POLL: SourceField = required(
    "poll_seconds",
    "Seconds between two looks at an empty table",
    SourceFieldKind::Seconds { min: 1, max: 3600 },
)
.or("1");
const CLAIM: SourceField = required(
    "claim_seconds",
    "Seconds after which a row that was taken and not finished is taken again",
    SourceFieldKind::Seconds { min: 10, max: 3600 },
)
.or("60");

const fn column(name: &'static str, label: &'static str, default: &'static str) -> SourceField {
    required(name, label, SourceFieldKind::Column).or(default)
}
