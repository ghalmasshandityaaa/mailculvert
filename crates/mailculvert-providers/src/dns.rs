//! Diagnostics of the DNS records of a sending domain: SPF (RFC 7208), DKIM (RFC 6376, 8301,
//! 8463), DMARC (RFC 9989 and 9990) and the MX of the bounce domain. It reads and changes
//! nothing. The rules are in `docs/research/protocols.md` section 7, the page for operators in
//! `docs/deliverability.md`.
//!
//! Everything in a report that came from DNS is text that somebody else wrote. It is kept as data:
//! whoever shows it escapes it.

use std::{
    collections::{BTreeSet, HashMap},
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use aws_lc_rs::rsa;
use mailculvert_domain::{quota::Provider, submission::DomainName};
use mailculvert_smtp::base64;
use tokio::time::{Instant, timeout_at};

use crate::egress::Egress;

/// For one question, so that a silent server leaves time for the others.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// For a whole report.
const TIME_LIMIT: Duration = Duration::from_secs(20);
const MAX_QUERIES: usize = 100;
/// RFC 7208 section 4.6.4.
const MAX_LOOKUPS: u32 = 10;
const MAX_VOID_LOOKUPS: u32 = 2;
const MAX_MX_RECORDS: usize = 10;
/// Addresses in `rua` and `ruf` whose authorization is checked.
const MAX_REPORT_ADDRESSES: usize = 5;
/// Of a record as it is put into a report.
const MAX_RECORD: usize = 500;

// The resolver seam -----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DnsKind {
    Txt,
    Mx,
    Cname,
    A,
    Aaaa,
}

/// Names are lower case and without a final dot; the root is empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnsRecord {
    /// The character strings of one record.
    Txt(Vec<Vec<u8>>),
    Mx(u16, String),
    Cname(String),
    Address,
}

/// The question has no answer either way: the server failed or took too long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsFailed;

// The report ------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Spf,
    Dkim,
    Dmarc,
    Mx,
    ReturnPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
    /// DNS did not say, or DNS alone cannot say.
    Unknown,
}

macro_rules! codes {
    ($($variant:ident = $text:literal, $check:ident, $status:ident;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Code {
            $($variant,)+
        }

        impl Code {
            #[cfg(test)]
            const ALL: &[Self] = &[$(Self::$variant,)+];

            /// Stays the same between versions.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }

            const fn kind(self) -> (Check, Status) {
                match self {
                    $(Self::$variant => (Check::$check, Status::$status),)+
                }
            }
        }
    };
}

codes! {
    SpfOk = "spf_ok", Spf, Pass;
    SpfMissing = "spf_missing", Spf, Fail;
    SpfMultiple = "spf_multiple", Spf, Fail;
    SpfSyntax = "spf_syntax", Spf, Fail;
    SpfTooManyLookups = "spf_too_many_lookups", Spf, Fail;
    SpfTooManyVoidLookups = "spf_too_many_void_lookups", Spf, Fail;
    SpfLoop = "spf_loop", Spf, Fail;
    SpfIncludeWithoutRecord = "spf_include_without_record", Spf, Fail;
    SpfTooManyMx = "spf_too_many_mx", Spf, Fail;
    SpfPassAll = "spf_pass_all", Spf, Fail;
    SpfProviderMissing = "spf_provider_missing", Spf, Fail;
    SpfNoAll = "spf_no_all", Spf, Warn;
    SpfPtr = "spf_ptr", Spf, Warn;
    SpfIgnoredTerms = "spf_ignored_terms", Spf, Warn;
    SpfLookupFailed = "spf_lookup_failed", Spf, Unknown;
    DkimOk = "dkim_ok", Dkim, Pass;
    DkimDelegated = "dkim_delegated", Dkim, Pass;
    DkimSelectorInvalid = "dkim_selector_invalid", Dkim, Fail;
    DkimMissing = "dkim_missing", Dkim, Fail;
    DkimCnameDangling = "dkim_cname_dangling", Dkim, Fail;
    DkimMultiple = "dkim_multiple", Dkim, Fail;
    DkimSyntax = "dkim_syntax", Dkim, Fail;
    DkimRevoked = "dkim_revoked", Dkim, Fail;
    DkimKeyInvalid = "dkim_key_invalid", Dkim, Fail;
    DkimKeyType = "dkim_key_type", Dkim, Fail;
    DkimKeyTooShort = "dkim_key_too_short", Dkim, Fail;
    DkimSha1Only = "dkim_sha1_only", Dkim, Fail;
    DkimService = "dkim_service", Dkim, Fail;
    DkimKeyWeak = "dkim_key_weak", Dkim, Warn;
    DkimTesting = "dkim_testing", Dkim, Warn;
    DkimNoSelectors = "dkim_no_selectors", Dkim, Unknown;
    DkimLookupFailed = "dkim_lookup_failed", Dkim, Unknown;
    DmarcOk = "dmarc_ok", Dmarc, Pass;
    DmarcMissing = "dmarc_missing", Dmarc, Fail;
    DmarcMultiple = "dmarc_multiple", Dmarc, Fail;
    DmarcSyntax = "dmarc_syntax", Dmarc, Fail;
    DmarcPolicyInvalid = "dmarc_policy_invalid", Dmarc, Fail;
    DmarcPolicyNone = "dmarc_policy_none", Dmarc, Warn;
    DmarcTesting = "dmarc_testing", Dmarc, Warn;
    DmarcRetiredTag = "dmarc_retired_tag", Dmarc, Warn;
    DmarcNoReports = "dmarc_no_reports", Dmarc, Warn;
    DmarcReportAddress = "dmarc_report_address", Dmarc, Warn;
    DmarcReportUnauthorized = "dmarc_report_unauthorized", Dmarc, Fail;
    DmarcAligned = "dmarc_aligned", Dmarc, Pass;
    DmarcNotAligned = "dmarc_not_aligned", Dmarc, Fail;
    DmarcRejectSpfOnly = "dmarc_reject_spf_only", Dmarc, Warn;
    DmarcStrictSpfSubdomain = "dmarc_strict_spf_subdomain", Dmarc, Warn;
    DmarcAlignmentUnknown = "dmarc_alignment_unknown", Dmarc, Unknown;
    DmarcLookupFailed = "dmarc_lookup_failed", Dmarc, Unknown;
    ReturnPathOk = "return_path_ok", ReturnPath, Pass;
    ReturnPathMissing = "return_path_missing", ReturnPath, Warn;
    ReturnPathLookupFailed = "return_path_lookup_failed", ReturnPath, Unknown;
    MxOk = "mx_ok", Mx, Pass;
    MxMissing = "mx_missing", Mx, Warn;
    MxNull = "mx_null", Mx, Warn;
    MxNullWithOthers = "mx_null_with_others", Mx, Fail;
    MxUnreachable = "mx_unreachable", Mx, Fail;
    MxLookupFailed = "mx_lookup_failed", Mx, Unknown;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    Txt,
    Cname,
    Mx,
}

/// A record to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publish {
    pub name: String,
    pub kind: RecordKind,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub check: Check,
    pub status: Status,
    pub code: Code,
    /// The DNS name that was looked at.
    pub name: String,
    /// As found, cut to a safe length. Not escaped.
    pub record: Option<String>,
    /// One sentence for the operator.
    pub message: String,
    /// Only when the exact record is known.
    pub publish: Option<Publish>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub domain: String,
    pub findings: Vec<Finding>,
    /// What the documentation of each provider in use asks for.
    pub setup: Vec<&'static ProviderSetup>,
}

impl Report {
    fn add(&mut self, code: Code, name: &str, message: impl Into<String>) -> &mut Finding {
        let (check, status) = code.kind();
        self.findings.push(Finding {
            check,
            status,
            code,
            name: name.to_owned(),
            record: None,
            message: message.into(),
            publish: None,
        });
        let last = self.findings.len() - 1;
        &mut self.findings[last]
    }
}

impl Finding {
    fn found(&mut self, record: &str) -> &mut Self {
        let mut end = record.len().min(MAX_RECORD);
        while !record.is_char_boundary(end) {
            end -= 1;
        }
        self.record = Some(record[..end].to_owned());
        self
    }

    fn publish(&mut self, name: &str, kind: RecordKind, value: impl Into<String>) {
        self.publish = Some(Publish {
            name: name.to_owned(),
            kind,
            value: value.into(),
        });
    }
}

// Providers -------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub struct SetupRecord {
    /// Below the sending domain; empty for the domain itself. What is in `<…>` is particular to
    /// the account.
    pub name: &'static str,
    pub kind: RecordKind,
    /// `None` when it is particular to the account.
    pub value: Option<&'static str>,
    /// Where the user finds what is missing here, or when the record is needed.
    pub note: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProviderSetup {
    pub provider: &'static str,
    pub records: &'static [SetupRecord],
    /// The vendor's documentation, read on 2026-12-25.
    pub sources: &'static [&'static str],
}

/// The return path at the host that a vendor proposes. Another name can be chosen there.
struct ReturnPath {
    host: &'static str,
    /// The alias that the vendor asks for.
    cname: Option<&'static str>,
    /// Or what its SPF record includes.
    include: Option<&'static str>,
}

/// What the diagnostics know about a provider beyond its guidance.
struct Profile {
    setup: ProviderSetup,
    /// What the SPF record of the sending domain has to include.
    include: Option<&'static str>,
    /// The envelope sender is in the sending domain itself, so SPF aligns with it.
    sends_as_domain: bool,
    return_path: Option<ReturnPath>,
    /// The return path can be a subdomain that DNS does not reveal.
    hidden_return_path: bool,
}

const fn txt(name: &'static str, value: Option<&'static str>, note: &'static str) -> SetupRecord {
    SetupRecord {
        name,
        kind: RecordKind::Txt,
        value,
        note,
    }
}

const fn cname(name: &'static str, value: Option<&'static str>, note: &'static str) -> SetupRecord {
    SetupRecord {
        name,
        kind: RecordKind::Cname,
        value,
        note,
    }
}

const fn profile(
    provider: &'static str,
    records: &'static [SetupRecord],
    sources: &'static [&'static str],
) -> Profile {
    Profile {
        setup: ProviderSetup {
            provider,
            records,
            sources,
        },
        include: None,
        sends_as_domain: false,
        return_path: None,
        hidden_return_path: false,
    }
}

static PROFILES: &[Profile] = &[
    Profile {
        hidden_return_path: true,
        ..profile(
            "ses",
            &[
                cname(
                    "<token>._domainkey",
                    None,
                    "Three records, shown for the identity in the SES console.",
                ),
                SetupRecord {
                    name: "<MAIL FROM subdomain>",
                    kind: RecordKind::Mx,
                    value: None,
                    note: "Only for a custom MAIL FROM domain: `10 feedback-smtp.<region>.amazonses.com`, \
                           with the region of the identity.",
                },
                txt(
                    "<MAIL FROM subdomain>",
                    Some("v=spf1 include:amazonses.com ~all"),
                    "Only for a custom MAIL FROM domain.",
                ),
            ],
            &[
                "https://docs.aws.amazon.com/ses/latest/dg/creating-identities.html",
                "https://docs.aws.amazon.com/ses/latest/dg/mail-from.html",
            ],
        )
    },
    Profile {
        return_path: Some(ReturnPath {
            host: "send",
            cname: None,
            include: Some("amazonses.com"),
        }),
        ..profile(
            "resend",
            &[
                txt(
                    "resend._domainkey",
                    None,
                    "Shown on the Domains page of Resend. Some domains get CNAME records instead.",
                ),
                SetupRecord {
                    name: "send",
                    kind: RecordKind::Mx,
                    value: None,
                    note: "`10 feedback-smtp.<region>.amazonses.com`, with the region that the \
                           Domains page shows.",
                },
                txt(
                    "send",
                    Some("v=spf1 include:amazonses.com ~all"),
                    "`send` unless another return path was chosen when the domain was added.",
                ),
            ],
            &[
                "https://resend.com/docs/api-reference/domains/create-domain",
                "https://resend.com/docs/dashboard/domains/custom-return-path",
            ],
        )
    },
    Profile {
        include: Some("_spf.google.com"),
        sends_as_domain: true,
        ..profile(
            "gmail",
            &[
                txt(
                    "",
                    Some("v=spf1 include:_spf.google.com ~all"),
                    "One SPF record.",
                ),
                txt(
                    "google._domainkey",
                    None,
                    "Generated in the Google Admin console under Gmail, Authenticate email; \
                     `google` is the default selector.",
                ),
            ],
            &[
                "https://knowledge.workspace.google.com/admin/security/set-up-spf",
                "https://knowledge.workspace.google.com/admin/security/set-up-dkim",
            ],
        )
    },
    Profile {
        include: Some("spf.protection.outlook.com"),
        sends_as_domain: true,
        ..profile(
            "microsoft365",
            &[
                txt(
                    "",
                    Some("v=spf1 include:spf.protection.outlook.com -all"),
                    "One SPF record, for the worldwide cloud.",
                ),
                cname(
                    "selector1._domainkey",
                    None,
                    "The target is shown in the Microsoft Defender portal under DKIM.",
                ),
                cname(
                    "selector2._domainkey",
                    None,
                    "The target is shown in the Microsoft Defender portal under DKIM.",
                ),
            ],
            &[
                "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-spf-configure",
                "https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure",
            ],
        )
    },
    Profile {
        include: Some("mailgun.org"),
        sends_as_domain: true,
        ..profile(
            "mailgun",
            &[
                txt(
                    "",
                    Some("v=spf1 include:mailgun.org ~all"),
                    "One SPF record.",
                ),
                txt(
                    "<selector>._domainkey",
                    None,
                    "Shown in the Mailgun control panel under Domain Verification & DNS.",
                ),
            ],
            &["https://documentation.mailgun.com/docs/mailgun/user-manual/domains/domains-verify"],
        )
    },
    Profile {
        hidden_return_path: true,
        ..profile(
            "sendgrid",
            &[
                cname(
                    "em<number>",
                    None,
                    "Shown under Sender Authentication in SendGrid. Without automated security it \
                     is an MX and an SPF record instead.",
                ),
                cname("s1._domainkey", None, "Shown under Sender Authentication."),
                cname("s2._domainkey", None, "Shown under Sender Authentication."),
            ],
            &[
                "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/how-to-set-up-domain-authentication",
            ],
        )
    },
    profile(
        "brevo",
        &[
            txt(
                "",
                None,
                "The Brevo code, shown on the Domains page of Brevo.",
            ),
            txt(
                "<name>._domainkey",
                None,
                "One TXT or two CNAME records, as the Domains page shows. No SPF record is needed.",
            ),
        ],
        &[
            "https://help.brevo.com/hc/en-us/articles/12163873383186",
            "https://developers.brevo.com/docs/domain-authentication-and-verification",
        ],
    ),
    Profile {
        return_path: Some(ReturnPath {
            host: "pm-bounces",
            cname: Some("pm.mtasv.net"),
            include: None,
        }),
        ..profile(
            "postmark",
            &[
                txt(
                    "<selector>._domainkey",
                    None,
                    "Shown under DNS Settings of the domain in Postmark.",
                ),
                cname(
                    "pm-bounces",
                    Some("pm.mtasv.net"),
                    "The custom return path, for SPF alignment; `pm-bounces` is the default name. \
                     No SPF include is needed.",
                ),
            ],
            &[
                "https://postmarkapp.com/support/article/1091-how-do-i-set-up-dkim-for-postmark",
                "https://postmarkapp.com/support/article/910-how-do-i-add-a-custom-return-path",
                "https://postmarkapp.com/support/article/1102-why-is-it-not-required-to-include-postmark-in-our-own-custom-spf-record",
            ],
        )
    },
    Profile {
        include: Some("spf.mailjet.com"),
        hidden_return_path: true,
        ..profile(
            "mailjet",
            &[
                txt(
                    "",
                    Some("v=spf1 include:spf.mailjet.com ?all"),
                    "One SPF record.",
                ),
                txt(
                    "mailjet._domainkey",
                    None,
                    "Shown in the domain settings of Mailjet.",
                ),
            ],
            &["https://dev.mailjet.com/docs/email-api/senders-domains/spf-dkim-validation"],
        )
    },
    Profile {
        hidden_return_path: true,
        ..profile(
            "smtp2go",
            &[
                cname(
                    "em<number>",
                    Some("return.smtp2go.net"),
                    "The exact name is shown under Sender domains in SMTP2GO. It covers SPF.",
                ),
                cname(
                    "s<number>._domainkey",
                    Some("dkim.smtp2go.net"),
                    "The exact name is shown under Sender domains.",
                ),
            ],
            &["https://support.smtp2go.com/hc/en-gb/articles/115004408567"],
        )
    },
    Profile {
        include: Some("_spf.mailersend.net"),
        return_path: Some(ReturnPath {
            host: "mta",
            cname: Some("mailersend.net"),
            include: None,
        }),
        ..profile(
            "mailersend",
            &[
                txt(
                    "",
                    Some("v=spf1 include:_spf.mailersend.net ~all"),
                    "One SPF record.",
                ),
                cname("ms1._domainkey", Some("ms1._domainkey.mailersend.net"), ""),
                cname("ms2._domainkey", Some("ms2._domainkey.mailersend.net"), ""),
                cname(
                    "mta",
                    Some("mailersend.net"),
                    "The return path; `mta` unless it was changed on the Domains page.",
                ),
            ],
            &[
                "https://developers.mailersend.com/api/v1/email/domains",
                "https://www.mailersend.com/help/how-to-verify-and-authenticate-a-sending-domain",
            ],
        )
    },
];

// The questions ---------------------------------------------------------------------------------

/// Asks each question once and counts them.
struct Dns<'a> {
    egress: &'a Egress,
    deadline: Instant,
    left: usize,
    asked: HashMap<(String, DnsKind), Result<Vec<DnsRecord>, DnsFailed>>,
}

impl Dns<'_> {
    async fn records(&mut self, name: &str, kind: DnsKind) -> Result<Vec<DnsRecord>, DnsFailed> {
        // No such name can exist.
        if !is_name(name) {
            return Ok(Vec::new());
        }
        let question = (name.to_ascii_lowercase(), kind);
        if let Some(answer) = self.asked.get(&question) {
            return answer.clone();
        }
        self.left = self.left.checked_sub(1).ok_or(DnsFailed)?;
        let deadline = self.deadline.min(Instant::now() + QUERY_TIMEOUT);
        if deadline <= Instant::now() {
            return Err(DnsFailed);
        }
        let answer = timeout_at(deadline, self.egress.records(&question.0, kind)).await;
        let answer = answer.unwrap_or(Err(DnsFailed));
        self.asked.insert(question, answer.clone());
        answer
    }

    /// Each record as one text: its strings are joined without anything between them (RFC 7208
    /// section 3.3).
    async fn txt(&mut self, name: &str) -> Result<Vec<String>, DnsFailed> {
        let records = self.records(name, DnsKind::Txt).await?;
        let text = |record| match record {
            DnsRecord::Txt(parts) => Some(String::from_utf8_lossy(&parts.concat()).into_owned()),
            _ => None,
        };
        Ok(records.into_iter().filter_map(text).collect())
    }

    async fn alias(&mut self, name: &str) -> Result<Option<String>, DnsFailed> {
        let records = self.records(name, DnsKind::Cname).await?;
        Ok(records.into_iter().find_map(|record| match record {
            DnsRecord::Cname(target) => Some(target),
            _ => None,
        }))
    }

    async fn has_address(&mut self, name: &str) -> Result<bool, DnsFailed> {
        Ok(!self.records(name, DnsKind::A).await?.is_empty()
            || !self.records(name, DnsKind::Aaaa).await?.is_empty())
    }
}

/// A name that DNS can hold, with underscores.
fn is_name(name: &str) -> bool {
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    };
    name.len() <= 253 && name.split('.').all(is_label)
}

/// Whether `name` is `domain` or below it.
fn is_within(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Checks the records of `domain`, the domain of the `From` addresses. `selectors` are the DKIM
/// selectors that its mail is signed with, and `providers` the kinds of the accounts that send it.
///
/// Takes at most 20 seconds and 100 questions; what could not be asked is `unknown`.
pub async fn diagnose(
    egress: &Egress,
    domain: &DomainName,
    selectors: &[String],
    providers: &[Provider],
) -> Report {
    let mut dns = Dns {
        egress,
        deadline: Instant::now() + TIME_LIMIT,
        left: MAX_QUERIES,
        asked: HashMap::new(),
    };
    let uses = |code: &str| providers.iter().any(|p| p.as_str() == code);
    let in_use: Vec<&Profile> = PROFILES
        .iter()
        .filter(|profile| uses(profile.setup.provider))
        .collect();
    let domain = domain.as_str();
    let mut report = Report {
        domain: domain.to_owned(),
        findings: Vec::new(),
        setup: in_use.iter().map(|profile| &profile.setup).collect(),
    };
    let spf = spf(&mut dns, &mut report, domain, &in_use).await;
    let dkim = dkim(&mut dns, &mut report, domain, selectors, &in_use).await;
    let return_path = return_paths(&mut dns, &mut report, domain, &in_use).await;
    let paths = Paths {
        // A server of the operator's own sends with the domain itself, if SPF lets it.
        spf_at_domain: spf.is_usable
            && (in_use
                .iter()
                .any(|p| p.sends_as_domain && p.include.is_some_and(|i| spf.includes(i)))
                || uses("smtp")),
        spf_below: return_path,
        dkim,
        is_open: spf.is_unknown
            || selectors.is_empty()
            || in_use.iter().any(|p| p.hidden_return_path),
    };
    dmarc(&mut dns, &mut report, domain, &paths).await;
    mx(&mut dns, &mut report, domain).await;
    report
}

// SPF -------------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum Term {
    All(char),
    Include(String),
    A(Option<String>),
    Mx(Option<String>),
    Ptr,
    Exists(String),
    Redirect(String),
    /// `ip4` and `ip6`.
    Network,
    /// `exp` and modifiers that nobody knows.
    Modifier,
}

struct Spf {
    /// There is one record and it can be evaluated.
    is_usable: bool,
    is_unknown: bool,
    included: BTreeSet<String>,
}

impl Spf {
    fn includes(&self, name: &str) -> bool {
        self.included.contains(name)
    }
}

fn is_spf(record: &str) -> bool {
    let start = record.get(..6);
    start.is_some_and(|start| start.eq_ignore_ascii_case("v=spf1"))
        && matches!(record.as_bytes().get(6), None | Some(b' '))
}

/// A domain of a record. With a macro it is only known for a message.
fn domain_spec(text: &str) -> Option<String> {
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.contains("%{") {
        return Some(text.to_owned());
    }
    (text.contains('.') && is_name(text)).then(|| text.to_ascii_lowercase())
}

/// `a` and `mx` can end in `/n`, `//n` or both.
fn without_cidr(text: &str) -> Option<&str> {
    let Some((rest, cidr)) = text.split_once('/') else {
        return Some(text);
    };
    let is_length = |n: &str, most: u8| n.parse::<u8>().is_ok_and(|n| n <= most);
    let valid = match cidr.split_once('/') {
        None => is_length(cidr, 32),
        Some(("", six)) => is_length(six, 128),
        Some((four, six)) => {
            is_length(four, 32) && six.strip_prefix('/').is_some_and(|n| is_length(n, 128))
        }
    };
    valid.then_some(rest)
}

fn is_network(text: &str, is_v4: bool) -> bool {
    let (address, length) = text
        .split_once('/')
        .map_or((text, None), |(a, n)| (a, Some(n)));
    let most = if is_v4 { 32 } else { 128 };
    let is_address = if is_v4 {
        address.parse::<Ipv4Addr>().is_ok()
    } else {
        address.parse::<Ipv6Addr>().is_ok()
    };
    is_address && length.is_none_or(|n| n.parse::<u8>().is_ok_and(|n| n <= most))
}

/// RFC 7208 section 4.6.1. The error is the term that is wrong.
fn parse_spf(record: &str) -> Result<Vec<Term>, String> {
    let mut terms = Vec::new();
    let mut modifiers = BTreeSet::new();
    for text in record.split(' ').skip(1).filter(|term| !term.is_empty()) {
        let wrong = || text.to_owned();
        let qualified = text.strip_prefix(['+', '-', '~', '?']);
        let qualifier = if qualified.is_some() {
            text.chars().next().unwrap_or('+')
        } else {
            '+'
        };
        let body = qualified.unwrap_or(text);
        let end = body.find([':', '/', '=']).unwrap_or(body.len());
        let (name, rest) = body.split_at(end);
        let name = name.to_ascii_lowercase();
        if let Some(value) = rest.strip_prefix('=') {
            let is_named = name.starts_with(|c: char| c.is_ascii_alphabetic())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
            if qualified.is_some() || !is_named {
                return Err(wrong());
            }
            let is_known = matches!(name.as_str(), "redirect" | "exp");
            if is_known && !modifiers.insert(name.clone()) {
                return Err(wrong());
            }
            terms.push(match name.as_str() {
                "redirect" => Term::Redirect(domain_spec(value).ok_or_else(wrong)?),
                _ => Term::Modifier,
            });
            continue;
        }
        let argument = rest.strip_prefix(':');
        let target = |text: Option<&str>| match text {
            None => Ok(None),
            Some(text) => domain_spec(text).map(Some).ok_or_else(wrong),
        };
        terms.push(match name.as_str() {
            "all" if rest.is_empty() => Term::All(qualifier),
            "include" => Term::Include(argument.and_then(domain_spec).ok_or_else(wrong)?),
            "exists" => Term::Exists(argument.and_then(domain_spec).ok_or_else(wrong)?),
            "ptr" if rest.is_empty() || argument.is_some() => {
                target(argument)?;
                Term::Ptr
            }
            "a" | "mx" => {
                let rest = without_cidr(rest).ok_or_else(wrong)?;
                if !rest.is_empty() && !rest.starts_with(':') {
                    return Err(wrong());
                }
                let target = target(rest.strip_prefix(':'))?;
                if name == "a" {
                    Term::A(target)
                } else {
                    Term::Mx(target)
                }
            }
            "ip4" | "ip6" if argument.is_some_and(|a| is_network(a, name == "ip4")) => {
                Term::Network
            }
            _ => return Err(wrong()),
        });
    }
    Ok(terms)
}

/// The record with the mechanisms in front of the term that ends it.
fn with_includes(record: &str, includes: &[&str]) -> String {
    let mut terms: Vec<String> = record
        .split(' ')
        .filter(|term| !term.is_empty())
        .map(str::to_owned)
        .collect();
    let end = terms.iter().position(|term| {
        let term = term.trim_start_matches(['+', '-', '~', '?']);
        term.eq_ignore_ascii_case("all") || term.to_ascii_lowercase().starts_with("redirect=")
    });
    let at = end.unwrap_or(terms.len());
    let added = includes.iter().map(|include| format!("include:{include}"));
    terms.splice(at..at, added);
    terms.join(" ")
}

async fn spf(dns: &mut Dns<'_>, report: &mut Report, domain: &str, in_use: &[&Profile]) -> Spf {
    let mut spf = Spf {
        is_usable: false,
        is_unknown: false,
        included: BTreeSet::new(),
    };
    let needed: Vec<&str> = in_use
        .iter()
        .filter_map(|profile| profile.include)
        .collect();
    let records = match dns.txt(domain).await {
        Ok(records) => records
            .into_iter()
            .filter(|r| is_spf(r))
            .collect::<Vec<_>>(),
        Err(DnsFailed) => {
            spf.is_unknown = true;
            let message = "DNS did not answer the question for the SPF record.";
            report.add(Code::SpfLookupFailed, domain, message);
            return spf;
        }
    };
    let record = match records.as_slice() {
        [] => {
            let finding = report.add(Code::SpfMissing, domain, "There is no SPF record.");
            if needed.is_empty() {
                // None of the providers in use asks for one here.
                finding.status = Status::Warn;
            } else {
                let value = format!("{} ~all", with_includes("v=spf1", &needed));
                finding.publish(domain, RecordKind::Txt, value);
            }
            return spf;
        }
        [record] => record,
        [first, ..] => {
            let message = "There is more than one SPF record, so receivers use none of them.";
            report.add(Code::SpfMultiple, domain, message).found(first);
            return spf;
        }
    };
    let terms = match parse_spf(record) {
        Ok(terms) => terms,
        Err(term) => {
            let message = format!("The term {term:?} is not valid SPF, so the record is ignored.");
            report.add(Code::SpfSyntax, domain, message).found(record);
            return spf;
        }
    };
    let before = report.findings.len();
    let is_complete = walk_spf(dns, report, &mut spf, domain, record, terms).await;
    let fatal = report.findings[before..]
        .iter()
        .any(|f| f.status == Status::Fail && f.code != Code::SpfPassAll);
    spf.is_usable = !fatal;
    let missing: Vec<&str> = needed
        .iter()
        .copied()
        .filter(|include| !spf.includes(include))
        .collect();
    if is_complete && !missing.is_empty() {
        let message = format!(
            "The record does not include {}, which a provider in use asks for.",
            missing.join(" and ")
        );
        report
            .add(Code::SpfProviderMissing, domain, message)
            .found(record)
            .publish(domain, RecordKind::Txt, with_includes(record, &missing));
    }
    if report.findings.len() == before {
        let message = "The SPF record is valid and names every provider that needs it.";
        report.add(Code::SpfOk, domain, message).found(record);
    }
    spf
}

/// Evaluates every term, as the worst message would. `false` when a part could not be looked at.
async fn walk_spf(
    dns: &mut Dns<'_>,
    report: &mut Report,
    spf: &mut Spf,
    domain: &str,
    record: &str,
    terms: Vec<Term>,
) -> bool {
    let (mut lookups, mut voids, mut is_complete) = (0, 0, true);
    let has_all = terms.iter().any(|term| matches!(term, Term::All(_)));
    let has_redirect = terms.iter().any(|term| matches!(term, Term::Redirect(_)));
    let after_all = terms
        .iter()
        .skip_while(|term| !matches!(term, Term::All(_)))
        .skip(1)
        .any(|term| !matches!(term, Term::Redirect(_) | Term::Modifier));
    if after_all || (has_all && has_redirect) {
        let message = "Terms after `all`, and `redirect` beside it, are ignored by receivers.";
        report
            .add(Code::SpfIgnoredTerms, domain, message)
            .found(record);
    }
    if !has_all && !has_redirect {
        let message = "Nothing says what happens to other senders; end the record with `~all`.";
        report
            .add(Code::SpfNoAll, domain, message)
            .found(record)
            .publish(
                domain,
                RecordKind::Txt,
                format!("{} ~all", record.trim_end()),
            );
    }
    // Each record to evaluate, with the domains that led to it.
    let mut todo = vec![(terms, vec![domain.to_owned()])];
    while let Some((terms, path)) = todo.pop() {
        let at = path.last().cloned().unwrap_or_default();
        let has_all = terms.iter().any(|term| matches!(term, Term::All(_)));
        for term in terms {
            let target = match &term {
                Term::All(qualifier) => {
                    if *qualifier == '+' {
                        let message = format!(
                            "The record of {at} ends in `+all`, which lets everybody send as you."
                        );
                        let finding = report.add(Code::SpfPassAll, &at, message);
                        if at == domain {
                            let fixed = record
                                .split(' ')
                                .map(|term| match term.to_ascii_lowercase().as_str() {
                                    "all" | "+all" => "~all",
                                    _ => term,
                                })
                                .collect::<Vec<_>>();
                            finding
                                .found(record)
                                .publish(domain, RecordKind::Txt, fixed.join(" "));
                        }
                    }
                    break;
                }
                Term::Network | Term::Modifier => continue,
                Term::Redirect(_) if has_all => continue,
                Term::Include(target) | Term::Exists(target) | Term::Redirect(target) => {
                    target.clone()
                }
                Term::A(target) | Term::Mx(target) => target.clone().unwrap_or_else(|| at.clone()),
                Term::Ptr => at.clone(),
            };
            lookups += 1;
            if lookups > MAX_LOOKUPS {
                let message = "Evaluating the record takes more than 10 DNS lookups, so receivers \
                    stop with an error.";
                report
                    .add(Code::SpfTooManyLookups, domain, message)
                    .found(record);
                return false;
            }
            let is_nested = matches!(term, Term::Include(_) | Term::Redirect(_));
            if is_nested {
                spf.included.insert(target.clone());
            }
            if matches!(term, Term::Ptr) && at == domain {
                let message = "`ptr` is slow and unreliable, and RFC 7208 says not to publish it.";
                report.add(Code::SpfPtr, domain, message).found(record);
            }
            // With a macro the name is only known for a message.
            if target.contains('%') || matches!(term, Term::Ptr) {
                continue;
            }
            let found = match term {
                Term::Include(_) | Term::Redirect(_) => {
                    if path.contains(&target) {
                        let message = format!("The record of {at} leads back to {target}.");
                        report.add(Code::SpfLoop, &at, message);
                        continue;
                    }
                    dns.txt(&target).await.map(|records| {
                        let is_void = records.is_empty();
                        let spf: Vec<String> = records.into_iter().filter(|r| is_spf(r)).collect();
                        match spf.as_slice() {
                            [one] => match parse_spf(one) {
                                Ok(terms) => {
                                    let mut path = path.clone();
                                    path.push(target.clone());
                                    todo.push((terms, path));
                                }
                                Err(term) => {
                                    let message =
                                        format!("The term {term:?} of {target} is not valid SPF.");
                                    report.add(Code::SpfSyntax, &target, message).found(one);
                                }
                            },
                            _ => {
                                let message = format!(
                                    "{target} is included and does not have exactly one SPF record."
                                );
                                report.add(Code::SpfIncludeWithoutRecord, &target, message);
                            }
                        }
                        is_void
                    })
                }
                Term::Mx(_) => dns.records(&target, DnsKind::Mx).await.map(|records| {
                    if records.len() > MAX_MX_RECORDS {
                        let message = format!("{target} has more than 10 MX records.");
                        report.add(Code::SpfTooManyMx, &target, message);
                    }
                    records.is_empty()
                }),
                Term::Exists(_) => dns.records(&target, DnsKind::A).await.map(|r| r.is_empty()),
                _ => dns.has_address(&target).await.map(|has| !has),
            };
            match found {
                Ok(is_void) => voids += u32::from(is_void),
                Err(DnsFailed) => {
                    is_complete = false;
                    if !spf.is_unknown {
                        spf.is_unknown = true;
                        let message = format!("DNS did not answer a question about {target}.");
                        report.add(Code::SpfLookupFailed, &target, message);
                    }
                }
            }
        }
    }
    if voids > MAX_VOID_LOOKUPS {
        let message = "More than 2 lookups of the record find nothing, so receivers stop with an \
            error.";
        report
            .add(Code::SpfTooManyVoidLookups, domain, message)
            .found(record);
    }
    is_complete
}

// Tags ------------------------------------------------------------------------------------------

/// `tag=value` pairs separated by `;`, as DKIM and DMARC have them. The flag says that there is
/// something else, or a tag twice.
fn tags(text: &str) -> (Vec<(&str, &str)>, bool) {
    let mut tags: Vec<(&str, &str)> = Vec::new();
    let mut is_broken = false;
    for part in text
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        match part.split_once('=') {
            Some((name, value)) => {
                let name = name.trim();
                if name.is_empty() || tags.iter().any(|(n, _)| *n == name) {
                    is_broken = true;
                } else {
                    tags.push((name, value.trim()));
                }
            }
            None => is_broken = true,
        }
    }
    (tags, is_broken)
}

fn tag<'a>(tags: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(n, _)| *n == name)
        .map(|(_, value)| *value)
}

// DKIM ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dkim {
    Usable,
    Unusable,
    Unknown,
}

/// The status of all selectors together.
async fn dkim(
    dns: &mut Dns<'_>,
    report: &mut Report,
    domain: &str,
    selectors: &[String],
    in_use: &[&Profile],
) -> Dkim {
    if selectors.is_empty() {
        let message = "No DKIM selector is known for this domain, so no key was checked.";
        report.add(Code::DkimNoSelectors, domain, message);
        return Dkim::Unknown;
    }
    let mut all = Dkim::Unusable;
    for selector in selectors {
        let one = dkim_selector(dns, report, domain, selector, in_use).await;
        if one == Dkim::Usable || (one == Dkim::Unknown && all != Dkim::Usable) {
            all = one;
        }
    }
    all
}

async fn dkim_selector(
    dns: &mut Dns<'_>,
    report: &mut Report,
    domain: &str,
    selector: &str,
    in_use: &[&Profile],
) -> Dkim {
    let name = format!("{selector}._domainkey.{domain}").to_ascii_lowercase();
    if !is_name(selector) || !is_name(&name) {
        let message = "This selector cannot be part of a DNS name.";
        report.add(Code::DkimSelectorInvalid, &name, message);
        return Dkim::Unusable;
    }
    let answers = match dns.alias(&name).await {
        Ok(alias) => dns.txt(&name).await.map(|records| (alias, records)),
        Err(failed) => Err(failed),
    };
    let Ok((alias, records)) = answers else {
        let message = "DNS did not answer the question for the DKIM key.";
        report.add(Code::DkimLookupFailed, &name, message);
        return Dkim::Unknown;
    };
    if let Some(target) = &alias
        && !records.is_empty()
    {
        let message = "The key is delegated with a CNAME record.";
        report
            .add(Code::DkimDelegated, &name, message)
            .found(target);
    }
    let record = match records.as_slice() {
        [record] => record,
        [] => {
            if let Some(target) = &alias {
                let message = "The CNAME record leads to a name without a key.";
                report
                    .add(Code::DkimCnameDangling, &name, message)
                    .found(target);
            } else {
                let message = "There is no key for this selector.";
                let finding = report.add(Code::DkimMissing, &name, message);
                // Only where the vendor documents the whole record.
                let relative = format!("{selector}._domainkey");
                let mut known = in_use.iter().flat_map(|p| p.setup.records);
                let known = known.find(|r| r.name == relative && r.kind == RecordKind::Cname);
                if let Some(value) = known.and_then(|r| r.value) {
                    finding.publish(&name, RecordKind::Cname, value);
                }
            }
            return Dkim::Unusable;
        }
        [first, ..] => {
            let message = "There is more than one TXT record, so which key counts is undefined.";
            report.add(Code::DkimMultiple, &name, message).found(first);
            return Dkim::Unusable;
        }
    };
    check_key(report, &name, record)
}

fn check_key(report: &mut Report, name: &str, record: &str) -> Dkim {
    let (tags, is_broken) = tags(record);
    let version = tag(&tags, "v");
    let is_first = tags.first().is_some_and(|(n, _)| *n == "v");
    let key = tag(&tags, "p");
    if is_broken || version.is_some_and(|v| v != "DKIM1" || !is_first) || key.is_none() {
        let message = "The record is not a valid DKIM key: it needs `p=`, and `v=DKIM1` comes \
            first where it is given.";
        report.add(Code::DkimSyntax, name, message).found(record);
        return Dkim::Unusable;
    }
    let key: String = key.unwrap_or_default().split_ascii_whitespace().collect();
    if key.is_empty() {
        let message = "The key is revoked: `p=` is empty.";
        report.add(Code::DkimRevoked, name, message).found(record);
        return Dkim::Unusable;
    }
    let listed = |tag_name: &str, wanted: &[&str]| {
        tag(&tags, tag_name)
            .is_none_or(|list| list.split(':').any(|item| wanted.contains(&item.trim())))
    };
    let kind = tag(&tags, "k").unwrap_or("rsa");
    let der = base64::decode(key.as_bytes());
    let found = match (kind, der) {
        ("rsa" | "ed25519", None) => None,
        ("rsa", Some(der)) => rsa::PublicKey::from_der(&der)
            .ok()
            .map(|key| key.modulus_len() * 8),
        ("ed25519", Some(der)) => (der.len() == 32).then_some(256),
        _ => {
            let message = "The key type is neither `rsa` nor `ed25519`.";
            report.add(Code::DkimKeyType, name, message).found(record);
            return Dkim::Unusable;
        }
    };
    let Some(bits) = found else {
        let message = "The key in `p=` cannot be read.";
        report
            .add(Code::DkimKeyInvalid, name, message)
            .found(record);
        return Dkim::Unusable;
    };
    let before = report.findings.len();
    if kind == "rsa" && bits < 1024 {
        let message = format!("The RSA key has {bits} bits; receivers must not accept under 1024.");
        report
            .add(Code::DkimKeyTooShort, name, message)
            .found(record);
    }
    if !listed("h", &["sha256"]) {
        let message = "`h=` allows no SHA-256, and SHA-1 must not be used.";
        report.add(Code::DkimSha1Only, name, message).found(record);
    }
    if !listed("s", &["*", "email"]) {
        let message = "`s=` does not allow the key for email.";
        report.add(Code::DkimService, name, message).found(record);
    }
    let is_usable = report.findings.len() == before;
    if kind == "rsa" && (1024..2048).contains(&bits) {
        let message = format!("The RSA key has {bits} bits; 2048 are recommended.");
        report.add(Code::DkimKeyWeak, name, message).found(record);
    }
    let is_testing =
        tag(&tags, "t").is_some_and(|flags| flags.split(':').any(|flag| flag.trim() == "y"));
    if is_testing {
        let message = "The key is marked as testing (`t=y`), so receivers treat its signatures \
            like none.";
        report.add(Code::DkimTesting, name, message).found(record);
    }
    if report.findings.len() == before {
        let message = format!("The record holds a {kind} key of {bits} bits.");
        report.add(Code::DkimOk, name, message).found(record);
    }
    if is_usable {
        Dkim::Usable
    } else {
        Dkim::Unusable
    }
}

// Return path -----------------------------------------------------------------------------------

/// Whether a return path below the domain was found.
async fn return_paths(
    dns: &mut Dns<'_>,
    report: &mut Report,
    domain: &str,
    in_use: &[&Profile],
) -> bool {
    let mut is_found = false;
    for profile in in_use {
        let Some(path) = &profile.return_path else {
            continue;
        };
        let provider = profile.setup.provider;
        let name = format!("{}.{domain}", path.host);
        let answer = match dns.alias(&name).await {
            Ok(None) if path.include.is_some() => {
                dns.txt(&name).await.map(|records| (None, records))
            }
            alias => alias.map(|alias| (alias, Vec::new())),
        };
        let Ok((alias, records)) = answer else {
            let message = "DNS did not answer the question for the return path.";
            report.add(Code::ReturnPathLookupFailed, &name, message);
            continue;
        };
        let includes = |record: &String| {
            let terms = is_spf(record).then(|| parse_spf(record).ok()).flatten();
            terms.is_some_and(|terms| {
                terms.iter().any(
                    |term| matches!(term, Term::Include(i) if Some(i.as_str()) == path.include),
                )
            })
        };
        // A vendor that asks for records may offer aliases to some accounts.
        let is_right = match path.cname {
            Some(target) => alias.as_deref() == Some(target),
            None => alias.is_some() || records.iter().any(includes),
        };
        if is_right {
            is_found = true;
            let message = format!("The return path of {provider} is set up.");
            report.add(Code::ReturnPathOk, &name, message);
            continue;
        }
        let message = format!(
            "The return path of {provider} is not set up at this name, so SPF cannot align there; \
             check the name that was chosen with the provider."
        );
        let finding = report.add(Code::ReturnPathMissing, &name, message);
        if let Some(found) = alias.as_deref().or(records.first().map(String::as_str)) {
            finding.found(found);
        }
        match (path.cname, path.include) {
            (Some(target), _) => finding.publish(&name, RecordKind::Cname, target),
            (None, Some(include)) => {
                let value = format!("v=spf1 include:{include} ~all");
                finding.publish(&name, RecordKind::Txt, value);
            }
            (None, None) => {}
        }
    }
    is_found
}

// DMARC -----------------------------------------------------------------------------------------

/// What SPF and DKIM can offer for alignment.
struct Paths {
    spf_at_domain: bool,
    spf_below: bool,
    dkim: Dkim,
    /// Something that could align was not or cannot be seen.
    is_open: bool,
}

struct Found {
    domain: String,
    record: String,
}

struct TreeWalk {
    /// Valid records, from the longest name to the shortest.
    found: Vec<Found>,
    /// Names with more than one record.
    multiple: Vec<String>,
    /// What is at the name of the domain itself and is no DMARC record.
    other: Option<String>,
}

fn is_dmarc(record: &str) -> bool {
    let (tags, _) = tags(record);
    tags.first() == Some(&("v", "DMARC1"))
}

/// The names of RFC 9989 section 4.10: the domain, then its parents, at most eight in all.
fn walk_names(domain: &str) -> Vec<&str> {
    let labels = domain.split('.').count();
    let skip = if labels >= 8 { labels - 7 } else { 1 };
    let parent = |name| str::split_once(name, '.').map_or("", |(_, rest)| rest);
    let mut rest = (0..skip).fold(domain, |name, _| parent(name));
    let mut names = vec![domain];
    while !rest.is_empty() {
        names.push(rest);
        rest = parent(rest);
    }
    names
}

async fn tree_walk(dns: &mut Dns<'_>, domain: &str) -> Result<TreeWalk, DnsFailed> {
    let mut walk = TreeWalk {
        found: Vec::new(),
        multiple: Vec::new(),
        other: None,
    };
    for name in walk_names(domain) {
        let records = dns.txt(&format!("_dmarc.{name}")).await?;
        let (mut dmarc, other): (Vec<String>, Vec<String>) =
            records.into_iter().partition(|r| is_dmarc(r));
        if name == domain {
            walk.other = other.into_iter().next();
        }
        if dmarc.len() > 1 {
            walk.multiple.push(name.to_owned());
            continue;
        }
        let Some(record) = dmarc.pop() else {
            continue;
        };
        let stops = matches!(tag(&tags(&record).0, "psd"), Some("y" | "n"));
        walk.found.push(Found {
            domain: name.to_owned(),
            record,
        });
        if stops {
            break;
        }
    }
    Ok(walk)
}

/// The organizational domain of `start` (RFC 9989 section 4.10.2).
fn organization(walk: &TreeWalk, start: &str) -> String {
    for found in &walk.found {
        match tag(&tags(&found.record).0, "psd") {
            Some("n") => return found.domain.clone(),
            Some("y") if found.domain != start => {
                // One label below.
                let labels = found.domain.split('.').count() + 1;
                let names: Vec<&str> = start.split('.').collect();
                return names[names.len().saturating_sub(labels)..].join(".");
            }
            _ => {}
        }
    }
    let shortest = walk.found.last().map(|found| found.domain.clone());
    shortest.unwrap_or_else(|| start.to_owned())
}

fn is_policy(value: &str) -> bool {
    ["none", "quarantine", "reject"]
        .iter()
        .any(|policy| value.eq_ignore_ascii_case(policy))
}

fn has_invalid_policy(tags: &[(&str, &str)]) -> bool {
    ["p", "sp", "np"]
        .iter()
        .any(|name| tag(tags, name).is_some_and(|value| !is_policy(value)))
}

/// What the record asks receivers to do with mail of the domain, or of one below it.
fn effective_policy(tags: &[(&str, &str)], is_below: bool) -> &'static str {
    let value = is_below
        .then(|| tag(tags, "sp"))
        .flatten()
        .or_else(|| tag(tags, "p"))
        .filter(|_| !has_invalid_policy(tags))
        .unwrap_or_default();
    ["quarantine", "reject"]
        .into_iter()
        .find(|policy| value.eq_ignore_ascii_case(policy))
        .unwrap_or("none")
}

/// The host of a `mailto:` URI, which can end in a size limit.
fn mailto_host(uri: &str) -> Option<String> {
    let scheme = uri.get(..7)?;
    if !scheme.eq_ignore_ascii_case("mailto:") {
        return None;
    }
    let address = uri[7..].split(['!', '?']).next()?;
    let (user, host) = address.rsplit_once('@')?;
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    (!user.is_empty() && host.contains('.') && is_name(&host)).then_some(host)
}

async fn dmarc(dns: &mut Dns<'_>, report: &mut Report, domain: &str, paths: &Paths) {
    let at = format!("_dmarc.{domain}");
    let Ok(walk) = tree_walk(dns, domain).await else {
        let message = "DNS did not answer a question for the DMARC policy.";
        report.add(Code::DmarcLookupFailed, &at, message);
        alignment(report, domain, paths, None);
        return;
    };
    for name in &walk.multiple {
        let message = "There is more than one DMARC record here, so receivers discard them all.";
        report.add(Code::DmarcMultiple, &format!("_dmarc.{name}"), message);
    }
    let own = walk.found.iter().find(|found| found.domain == domain);
    if own.is_none()
        && let Some(other) = &walk.other
    {
        let message = "The record does not begin with `v=DMARC1`, so receivers ignore it.";
        report.add(Code::DmarcSyntax, &at, message).found(other);
    }
    let organization = organization(&walk, domain);
    // The record of the domain, else of its organization, else of the public suffix above it.
    let policy = own
        .or_else(|| walk.found.iter().find(|f| f.domain == organization))
        .or_else(|| walk.found.last());
    let Some(policy) = policy else {
        let message = "There is no DMARC record, here or above.";
        report.add(Code::DmarcMissing, &at, message).publish(
            &at,
            RecordKind::Txt,
            "v=DMARC1; p=none",
        );
        alignment(report, domain, paths, None);
        return;
    };
    check_policy(dns, report, domain, &organization, policy).await;
    let record = (policy.record.as_str(), policy.domain != domain);
    alignment(report, domain, paths, Some(record));
}

async fn check_policy(
    dns: &mut Dns<'_>,
    report: &mut Report,
    domain: &str,
    organization: &str,
    found: &Found,
) {
    let at = format!("_dmarc.{}", found.domain);
    let record = found.record.as_str();
    let (tags, is_broken) = tags(record);
    let before = report.findings.len();
    if is_broken {
        let message = "Part of the record is not a `tag=value` pair, or a tag is there twice.";
        report.add(Code::DmarcSyntax, &at, message).found(record);
    }
    let retired: Vec<&str> = ["pct", "rf", "ri"]
        .into_iter()
        .filter(|name| tag(&tags, name).is_some())
        .collect();
    if !retired.is_empty() {
        let message = format!(
            "RFC 9989 retired {}; receivers ignore it.",
            retired.join(", ")
        );
        let mut kept: Vec<String> = tags
            .iter()
            .filter(|(name, _)| !retired.contains(name))
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        // `pct=0` asked not to apply the policy, which is `t=y` now.
        if tag(&tags, "pct") == Some("0") && tag(&tags, "t").is_none() {
            kept.push("t=y".to_owned());
        }
        report
            .add(Code::DmarcRetiredTag, &at, message)
            .found(record)
            .publish(&at, RecordKind::Txt, kept.join("; "));
    }
    let addresses: Vec<&str> = ["rua", "ruf"]
        .iter()
        .filter_map(|name| tag(&tags, name))
        .flat_map(|list| list.split(','))
        .map(str::trim)
        .filter(|uri| !uri.is_empty())
        .collect();
    let invalid = has_invalid_policy(&tags);
    let has_reports = tag(&tags, "rua")
        .is_some_and(|list| list.split(',').any(|uri| mailto_host(uri.trim()).is_some()));
    // RFC 9989 section 4.10.1: with a report address it counts as `p=none`, else not at all.
    let is_ignored = (invalid || tag(&tags, "p").is_none()) && !has_reports;
    if invalid || is_ignored {
        let message = "The record has no valid policy in `p`, `sp` or `np`.";
        report
            .add(Code::DmarcPolicyInvalid, &at, message)
            .found(record);
    }
    let effective = effective_policy(&tags, found.domain != domain);
    if effective == "none" && !is_ignored {
        let message =
            "The policy is `none`: receivers report failures and deliver the mail anyway.";
        report
            .add(Code::DmarcPolicyNone, &at, message)
            .found(record);
    }
    if tag(&tags, "t").is_some_and(|t| t.eq_ignore_ascii_case("y")) {
        let message = "`t=y` asks receivers not to apply the policy.";
        report.add(Code::DmarcTesting, &at, message).found(record);
    }
    if tag(&tags, "rua").is_none() {
        let message = "No `rua` address is given, so no receiver reports what fails.";
        report.add(Code::DmarcNoReports, &at, message).found(record);
    }
    let mut hosts = BTreeSet::new();
    for uri in addresses {
        match mailto_host(uri) {
            Some(host) => {
                hosts.insert(host);
            }
            None => {
                let message = "A report address is not a `mailto:` address, so reports may not \
                    reach it.";
                report
                    .add(Code::DmarcReportAddress, &at, message)
                    .found(uri);
            }
        }
    }
    for host in hosts.into_iter().take(MAX_REPORT_ADDRESSES) {
        check_report_host(dns, report, &found.domain, organization, &host).await;
    }
    if report.findings.len() == before {
        let message = format!("The policy is `{effective}`.");
        report.add(Code::DmarcOk, &at, message).found(record);
    }
}

/// RFC 9990 section 4: another organization has to agree to get the reports of this domain.
async fn check_report_host(
    dns: &mut Dns<'_>,
    report: &mut Report,
    policy_domain: &str,
    organization_of_domain: &str,
    host: &str,
) {
    if is_within(host, organization_of_domain) {
        return;
    }
    let name = format!("{policy_domain}._report._dmarc.{host}");
    let answer = match tree_walk(dns, host).await {
        Ok(walk) if organization(&walk, host) == organization_of_domain => return,
        Ok(_) => dns.txt(&name).await,
        Err(failed) => Err(failed),
    };
    match answer {
        Ok(records) if records.iter().any(|r| is_dmarc(r)) => {}
        Ok(_) => {
            let message = format!(
                "{host} has not agreed to receive reports for {policy_domain}, so receivers send \
                 none there."
            );
            report
                .add(Code::DmarcReportUnauthorized, &name, message)
                .publish(&name, RecordKind::Txt, "v=DMARC1");
        }
        Err(DnsFailed) => {
            let message = format!("DNS did not say whether {host} accepts the reports.");
            report.add(Code::DmarcLookupFailed, &name, message);
        }
    }
}

/// Whether mail of this domain can pass DMARC at all. `record` is the policy that applies, and
/// whether it is that of a domain above.
fn alignment(report: &mut Report, domain: &str, paths: &Paths, record: Option<(&str, bool)>) {
    let (record, is_below) = record.unwrap_or_default();
    let (tags, _) = tags(record);
    let is_strict = tag(&tags, "aspf").is_some_and(|mode| mode.eq_ignore_ascii_case("s"));
    let is_reject = effective_policy(&tags, is_below) == "reject";
    if is_strict && paths.spf_below && !paths.spf_at_domain {
        let message = "`aspf=s` asks for the same domain, and the return path is a subdomain, so \
            SPF cannot align.";
        report.add(Code::DmarcStrictSpfSubdomain, domain, message);
    }
    let has_spf = paths.spf_at_domain || (paths.spf_below && !is_strict);
    let has_dkim = paths.dkim == Dkim::Usable;
    if has_dkim || has_spf {
        let message = match (has_dkim, has_spf) {
            (true, true) => "Both DKIM and SPF can align with this domain.",
            (true, false) => "DKIM can align with this domain.",
            _ => "Only SPF can align with this domain.",
        };
        report.add(Code::DmarcAligned, domain, message);
        if !has_dkim && is_reject {
            let message = "`p=reject` while only SPF can align loses forwarded mail; set up DKIM \
                first.";
            report.add(Code::DmarcRejectSpfOnly, domain, message);
        }
    } else if paths.is_open || paths.dkim == Dkim::Unknown {
        let message = "DNS does not show whether SPF or DKIM can align with this domain.";
        report.add(Code::DmarcAlignmentUnknown, domain, message);
    } else {
        let message = "Neither SPF nor DKIM can align with this domain, so its mail fails DMARC.";
        report.add(Code::DmarcNotAligned, domain, message);
    }
}

// MX --------------------------------------------------------------------------------------------

/// Where bounces and replies to the domain go.
async fn mx(dns: &mut Dns<'_>, report: &mut Report, domain: &str) {
    const FAILED: &str = "DNS did not answer the question for the mail servers.";
    let Ok(records) = dns.records(domain, DnsKind::Mx).await else {
        report.add(Code::MxLookupFailed, domain, FAILED);
        return;
    };
    let hosts: Vec<(u16, &str)> = records
        .iter()
        .filter_map(|record| match record {
            DnsRecord::Mx(preference, host) => Some((*preference, host.as_str())),
            _ => None,
        })
        .collect();
    if hosts.is_empty() {
        match dns.has_address(domain).await {
            Ok(true) => {
                let message = "There is no MX record, so mail for the domain goes to its address.";
                report.add(Code::MxMissing, domain, message);
            }
            Ok(false) => {
                let message = "There is no MX record and no address, so bounces and replies \
                    cannot be delivered.";
                report.add(Code::MxUnreachable, domain, message);
            }
            Err(DnsFailed) => {
                report.add(Code::MxLookupFailed, domain, FAILED);
            }
        }
        return;
    }
    let listed: Vec<String> = hosts
        .iter()
        .map(|(preference, host)| format!("{preference} {host}."))
        .collect();
    let listed = listed.join(", ");
    let (code, message) = if !hosts.iter().any(|(_, host)| host.is_empty()) {
        (Code::MxOk, "The domain has mail servers.")
    } else if hosts.len() == 1 {
        let message = "A null MX says that the domain takes no mail, so bounces and replies to it \
            are refused.";
        (Code::MxNull, message)
    } else {
        let message = "A null MX must be the only MX record.";
        (Code::MxNullWithOthers, message)
    };
    report.add(code, domain, message).found(&listed);
}

#[cfg(test)]
mod tests;
