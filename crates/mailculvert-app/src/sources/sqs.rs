use super::form::{
    AUTHORITIES, HOST, SourceField, SourceFieldKind, SourceForm, TLS, port, required,
};

pub(super) const FORM: SourceForm = SourceForm {
    kind: "sqs",
    name: "Amazon SQS",
    fields: &[
        HOST,
        port("443"),
        TLS,
        AUTHORITIES,
        REGION,
        ACCOUNT,
        QUEUE,
        CREDENTIALS,
        ACCESS_KEY_ID,
        SECRET_ACCESS_KEY,
        VISIBILITY,
    ],
    place: &["host", "port", "account", "queue"],
    distinct: &[],
    advice: "The host is sqs.<region>.amazonaws.com or that of a VPC endpoint. The gateway needs \
             sqs:ReceiveMessage, sqs:DeleteMessage, sqs:ChangeMessageVisibility and sqs:GetQueueAttributes \
             on the queue, and sqs:SendMessage on its dead-letter queue. Give the queue a redrive policy with a \
             maxReceiveCount of 20 or more: SQS counts every delivery, also those before a restart, and \
             moves the message by itself after the last one. Without a redrive policy, only the reason of a \
             refusal is kept and the message is deleted. SQS deletes messages after the retention time, 14 \
             days at most, read or not. In a FIFO queue, a deduplication ID that is used again counts as the \
             same message, unless the queue makes the IDs from the content.",
    reads_local_file: false,
};

const REGION: SourceField = required("region", "Region", SourceFieldKind::Text);
const ACCOUNT: SourceField = required("account", "Account ID", SourceFieldKind::Text);
const QUEUE: SourceField = required("queue", "Name of the queue", SourceFieldKind::Text);
const CREDENTIALS: SourceField = required(
    "credentials",
    "Credentials",
    SourceFieldKind::Select(&[
        ("keys", "Access key"),
        ("role", "The role of the gateway's container, on ECS or EKS"),
    ]),
)
.or("keys");
const ACCESS_KEY_ID: SourceField =
    required("access_key_id", "Access key ID", SourceFieldKind::Text).optional();
const SECRET_ACCESS_KEY: SourceField = required(
    "secret_access_key",
    "Secret access key",
    SourceFieldKind::Text,
)
.optional()
.secret();
const VISIBILITY: SourceField = required(
    "visibility_seconds",
    "Seconds after which a message is taken from a gateway that does not answer any more",
    SourceFieldKind::Seconds {
        min: 10,
        max: 43_200,
    },
)
.or("60");
