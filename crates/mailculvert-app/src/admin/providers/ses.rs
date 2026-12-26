use super::{Field, FieldKind, ProviderManifest, TRANSPORT, UsageApi, required};

pub(super) const FORM: ProviderManifest = ProviderManifest {
    kind: "ses",
    name: "Amazon SES",
    transports: &["http", "smtp"],
    fields: &[
        TRANSPORT,
        REGION,
        ACCESS_KEY_ID,
        SECRET_ACCESS_KEY,
        SNS_TOPICS,
        CONFIGURATION_SET,
    ],
    capture_only: false,
    verification: "Verify the sending domain in the SES console first, in the same region.",
    usage: Some(UsageApi {
        permission: Some("the IAM action ses:GetAccount"),
    }),
    fixed: &[],
};

const REGION: Field = required(
    "region",
    "Region",
    // Of the API. SMTP exists in fewer: docs/research/providers-a.md section 3.
    FieldKind::Select(&[
        ("us-east-1", "US East (N. Virginia)"),
        ("us-east-2", "US East (Ohio)"),
        ("us-west-1", "US West (N. California)"),
        ("us-west-2", "US West (Oregon)"),
        ("af-south-1", "Africa (Cape Town)"),
        ("ap-south-1", "Asia Pacific (Mumbai)"),
        ("ap-south-2", "Asia Pacific (Hyderabad)"),
        ("ap-east-2", "Asia Pacific (Taipei)"),
        ("ap-southeast-1", "Asia Pacific (Singapore)"),
        ("ap-southeast-2", "Asia Pacific (Sydney)"),
        ("ap-southeast-3", "Asia Pacific (Jakarta)"),
        ("ap-southeast-4", "Asia Pacific (Melbourne)"),
        ("ap-southeast-5", "Asia Pacific (Malaysia)"),
        ("ap-southeast-6", "Asia Pacific (New Zealand)"),
        ("ap-southeast-7", "Asia Pacific (Thailand)"),
        ("ap-northeast-1", "Asia Pacific (Tokyo)"),
        ("ap-northeast-2", "Asia Pacific (Seoul)"),
        ("ap-northeast-3", "Asia Pacific (Osaka)"),
        ("ca-central-1", "Canada (Central)"),
        ("ca-west-1", "Canada West (Calgary)"),
        ("eu-central-1", "Europe (Frankfurt)"),
        ("eu-central-2", "Europe (Zurich)"),
        ("eu-west-1", "Europe (Ireland)"),
        ("eu-west-2", "Europe (London)"),
        ("eu-west-3", "Europe (Paris)"),
        ("eu-south-1", "Europe (Milan)"),
        ("eu-south-2", "Europe (Spain)"),
        ("eu-north-1", "Europe (Stockholm)"),
        ("il-central-1", "Israel (Tel Aviv)"),
        ("mx-central-1", "Mexico (Central)"),
        ("me-south-1", "Middle East (Bahrain)"),
        ("sa-east-1", "South America (São Paulo)"),
        ("us-gov-east-1", "AWS GovCloud (US-East)"),
        ("us-gov-west-1", "AWS GovCloud (US-West)"),
    ]),
);
const ACCESS_KEY_ID: Field = required(
    "access_key_id",
    "Access key ID or SMTP username",
    FieldKind::Text,
);
const SECRET_ACCESS_KEY: Field = required(
    "secret_access_key",
    "Secret access key or SMTP password",
    FieldKind::Text,
)
.secret();
const SNS_TOPICS: Field =
    required("sns_topics", "SNS topic ARNs for events", FieldKind::Text).optional();
const CONFIGURATION_SET: Field =
    required("configuration_set", "Configuration set", FieldKind::Text).optional();
