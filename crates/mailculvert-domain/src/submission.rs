//! The one contract that SMTP, REST and every connector normalize a message into.
//!
//! `Debug` output of these types never shows an address, a header value or other caller text.
//! `Serialize` does show them: the result belongs in encrypted storage.

use std::{collections::BTreeSet, fmt, str::FromStr, time::Duration};

use serde::{Deserialize, Serialize, Serializer};

use crate::{
    error::codes,
    id::{AccountId, CredentialId, NoticeId, ProjectId, SourceId, UserId, WorkspaceId},
    time::Timestamp,
};

codes! {
    ContractVersion {
        V1 = "1",
    }

    #[derive(PartialOrd, Ord)]
    Environment {
        Production = "production",
        Staging = "staging",
        Development = "development",
    }

    #[derive(PartialOrd, Ord)]
    MessageClass {
        Otp = "otp",
        Authentication = "authentication",
        Reset = "reset",
        Transactional = "transactional",
        Notification = "notification",
        Marketing = "marketing",
    }

    DeliveryMode {
        Durable = "durable",
        Synchronous = "synchronous",
    }
}

impl MessageClass {
    /// Codes and links that somebody is waiting for.
    pub const fn is_urgent(self) -> bool {
        matches!(self, Self::Otp | Self::Authentication | Self::Reset)
    }

    /// Codes and links are useless once they lapse. Other mail gets at least the four days that
    /// RFC 5321 section 4.5.4.1 asks of a sender, except notifications, which go stale in one.
    pub const fn default_ttl(self) -> Duration {
        const MINUTE: u64 = 60;
        const DAY: u64 = 24 * 60 * MINUTE;
        Duration::from_secs(match self {
            Self::Otp => 10 * MINUTE,
            Self::Authentication => 15 * MINUTE,
            Self::Reset => 60 * MINUTE,
            Self::Transactional | Self::Marketing => 4 * DAY,
            Self::Notification => DAY,
        })
    }
}

// Addresses ------------------------------------------------------------------

/// RFC 5321 section 4.5.3.1: 64 for the local part, and a path of 256 with its angle brackets.
/// The 255 allowed for a domain can therefore never be reached.
const MAX_LOCAL_PART: usize = 64;
const MAX_ADDRESS: usize = 254;
const MAX_LABEL: usize = 63;

/// Never contains the rejected text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAddress {
    #[error("the address contains a control character")]
    ControlCharacter,
    #[error("the address is too long")]
    TooLong,
    #[error("the address has no @ sign")]
    MissingAt,
    #[error("the part before the @ sign is not valid")]
    LocalPart,
    #[error("the part before the @ sign must be ASCII")]
    NonAsciiLocalPart,
    #[error("the domain is not a valid fully qualified domain name")]
    Domain,
    #[error("an internationalized domain must be given in its ASCII form (xn--)")]
    InternationalizedDomain,
    #[error("an IP address in place of a domain is not supported")]
    AddressLiteral,
}

/// A fully qualified domain name in lowercase ASCII.
///
/// Internationalized domains are accepted only as A-labels (`xn--...`). A Unicode domain is
/// refused, not converted: a wrong conversion would send mail to somebody else's domain.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Deserialize)]
#[serde(try_from = "String")]
pub struct DomainName(String);

impl DomainName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DomainName {
    type Error = InvalidAddress;

    fn try_from(mut text: String) -> Result<Self, InvalidAddress> {
        check_domain(&text)?;
        text.make_ascii_lowercase();
        Ok(Self(text))
    }
}

impl FromStr for DomainName {
    type Err = InvalidAddress;

    fn from_str(text: &str) -> Result<Self, InvalidAddress> {
        text.to_owned().try_into()
    }
}

impl Serialize for DomainName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

fn check_domain(domain: &str) -> Result<(), InvalidAddress> {
    if domain.chars().any(char::is_control) {
        return Err(InvalidAddress::ControlCharacter);
    }
    if !domain.is_ascii() {
        return Err(InvalidAddress::InternationalizedDomain);
    }
    if domain.starts_with('[') {
        return Err(InvalidAddress::AddressLiteral);
    }
    if domain.len() > MAX_ADDRESS {
        return Err(InvalidAddress::TooLong);
    }
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= MAX_LABEL
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // A last label of digits only is an IPv4 address without its brackets.
    let qualified = domain
        .rsplit_once('.')
        .is_some_and(|(_, last)| !last.bytes().all(|b| b.is_ascii_digit()));
    if qualified && domain.split('.').all(valid_label) {
        Ok(())
    } else {
        Err(InvalidAddress::Domain)
    }
}

/// A mailbox as in RFC 5321 section 4.1.2, without angle brackets or display name.
///
/// The local part keeps its case; quoting is reduced to the minimum, so `"ann"@example.com` and
/// `ann@example.com` are one address for suppression and deduplication.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct EmailAddress {
    text: String,
    at: usize,
}

impl EmailAddress {
    /// The full address. Never log it; use [`EmailAddress::masked`].
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn local_part(&self) -> &str {
        &self.text[..self.at]
    }

    pub fn domain(&self) -> &str {
        &self.text[self.at + 1..]
    }

    /// `j***@example.com`
    pub fn masked(&self) -> impl fmt::Display + '_ {
        let first = self.text.get(..1).unwrap_or_default();
        fmt::from_fn(move |f| write!(f, "{first}***@{}", self.domain()))
    }
}

impl fmt::Debug for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.masked())
    }
}

impl FromStr for EmailAddress {
    type Err = InvalidAddress;

    fn from_str(text: &str) -> Result<Self, InvalidAddress> {
        if text.chars().any(char::is_control) {
            return Err(InvalidAddress::ControlCharacter);
        }
        // The last @ separates: a quoted local part may contain one, a domain may not.
        let (local, domain) = text.rsplit_once('@').ok_or(InvalidAddress::MissingAt)?;
        if local.len() > MAX_LOCAL_PART || text.len() > MAX_ADDRESS {
            return Err(InvalidAddress::TooLong);
        }
        if !local.is_ascii() {
            return Err(InvalidAddress::NonAsciiLocalPart);
        }
        check_domain(domain)?;
        let mut text = if is_dot_string(local) {
            local.to_owned()
        } else {
            requote(local)?
        };
        let at = text.len();
        text.push('@');
        text.extend(domain.chars().map(|c| c.to_ascii_lowercase()));
        Ok(Self { text, at })
    }
}

impl TryFrom<String> for EmailAddress {
    type Error = InvalidAddress;

    fn try_from(text: String) -> Result<Self, InvalidAddress> {
        text.parse()
    }
}

impl Serialize for EmailAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

fn is_dot_string(local: &str) -> bool {
    let is_atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
    local
        .split('.')
        .all(|atom| !atom.is_empty() && atom.bytes().all(is_atext))
}

/// Parses a quoted local part of printable ASCII and writes it with as little quoting as possible.
fn requote(local: &str) -> Result<String, InvalidAddress> {
    let quoted = local
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or(InvalidAddress::LocalPart)?;
    let mut plain = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();
    while let Some(c) = chars.next() {
        plain.push(match c {
            '"' => return Err(InvalidAddress::LocalPart),
            '\\' => chars.next().ok_or(InvalidAddress::LocalPart)?,
            other => other,
        });
    }
    if is_dot_string(&plain) {
        return Ok(plain);
    }
    let mut text = String::with_capacity(local.len());
    text.push('"');
    for c in plain.chars() {
        if matches!(c, '"' | '\\') {
            text.push('\\');
        }
        text.push(c);
    }
    text.push('"');
    Ok(text)
}

/// The envelope reverse-path. Its text form for the null sender is `<>`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum EnvelopeSender {
    /// Bounces and automatic replies use it; nobody may be notified about such a message.
    Null,
    Mailbox(EmailAddress),
}

impl TryFrom<String> for EnvelopeSender {
    type Error = InvalidAddress;

    fn try_from(text: String) -> Result<Self, InvalidAddress> {
        if text == "<>" {
            Ok(Self::Null)
        } else {
            text.parse().map(Self::Mailbox)
        }
    }
}

impl Serialize for EnvelopeSender {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Null => "<>",
            Self::Mailbox(address) => address.as_str(),
        })
    }
}

/// At least one envelope recipient. A repeated address is kept once, or it would get two copies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<EmailAddress>")]
pub struct Recipients(Vec<EmailAddress>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a message needs at least one recipient")]
pub struct NoRecipients;

impl TryFrom<Vec<EmailAddress>> for Recipients {
    type Error = NoRecipients;

    fn try_from(mut addresses: Vec<EmailAddress>) -> Result<Self, NoRecipients> {
        if addresses.is_empty() {
            return Err(NoRecipients);
        }
        let mut seen = BTreeSet::new();
        let first_use: Vec<bool> = addresses.iter().map(|a| seen.insert(a)).collect();
        let mut first_use = first_use.into_iter();
        addresses.retain(|_| first_use.next().unwrap_or(true));
        Ok(Self(addresses))
    }
}

impl Recipients {
    pub fn as_slice(&self) -> &[EmailAddress] {
        &self.0
    }
}

// Caller text ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidText {
    #[error("the value is empty")]
    Empty,
    #[error("the value is too long")]
    TooLong,
    #[error("the value contains a character that is not allowed")]
    Character,
}

macro_rules! caller_text {
    ($($(#[$doc:meta])* $name:ident { $min:literal..=$max:literal bytes, $allowed:expr })+) => {$(
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidText;

            fn try_from(text: String) -> Result<Self, InvalidText> {
                let allowed: fn(char) -> bool = $allowed;
                if !($min..=$max).contains(&text.len()) {
                    Err(if text.is_empty() { InvalidText::Empty } else { InvalidText::TooLong })
                } else if text.chars().all(allowed) {
                    Ok(Self(text))
                } else {
                    Err(InvalidText::Character)
                }
            }
        }

        impl FromStr for $name {
            type Err = InvalidText;

            fn from_str(text: &str) -> Result<Self, InvalidText> {
                text.to_owned().try_into()
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "[{} bytes]", self.0.len())
            }
        }
    )+};
}

caller_text! {
    /// Text for one header field: a subject, a display name or a custom value. May be Unicode;
    /// whoever writes the message encodes and folds it. The limit is that of RFC 5322 section
    /// 2.1.1 for one line.
    HeaderText { 0..=998 bytes, |c| !c.is_control() }

    /// Printable ASCII, as in the Idempotency-Key draft.
    IdempotencyKey { 1..=255 bytes, |c| matches!(c, ' '..='~') }

    /// Where the item sits in its source (topic, partition and offset; table and row), in the
    /// source's own stable terms, so that a redelivery is recognized.
    SourcePosition { 1..=1024 bytes, |c| !c.is_control() }
}

// Headers --------------------------------------------------------------------

const MAX_HEADER_NAME: usize = 100;

/// Fields that have their own place in the contract, that the gateway writes, or that would
/// forge trace, authentication or signature data.
const OWNED_HEADERS: &[&str] = &[
    "authentication-results",
    "bcc",
    "cc",
    "date",
    "delivered-to",
    "dkim-signature",
    "domainkey-signature",
    "from",
    "message-id",
    "mime-version",
    "received",
    "received-spf",
    "reply-to",
    "return-path",
    "sender",
    "subject",
    "to",
];
const OWNED_HEADER_PREFIXES: &[&str] = &["arc-", "content-", "resent-", "x-mailculvert-"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidHeader {
    #[error("the header name is not valid")]
    Name,
    #[error("the gateway sets this header itself")]
    Owned,
    #[error("a header is given more than once")]
    Repeated,
}

/// A header field that the caller may set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UncheckedHeader")]
pub struct Header {
    name: String,
    value: HeaderText,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UncheckedHeader {
    name: String,
    value: HeaderText,
}

impl TryFrom<UncheckedHeader> for Header {
    type Error = InvalidHeader;

    fn try_from(header: UncheckedHeader) -> Result<Self, InvalidHeader> {
        Self::new(header.name, header.value)
    }
}

impl Header {
    pub fn new(name: String, value: HeaderText) -> Result<Self, InvalidHeader> {
        // RFC 5322 section 3.6.8: printable ASCII except the colon.
        let valid = (1..=MAX_HEADER_NAME).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_graphic() && b != b':');
        if !valid {
            return Err(InvalidHeader::Name);
        }
        let has_prefix = |prefix: &&str| {
            name.get(..prefix.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
        };
        if OWNED_HEADERS
            .iter()
            .any(|owned| name.eq_ignore_ascii_case(owned))
            || OWNED_HEADER_PREFIXES.iter().any(has_prefix)
        {
            return Err(InvalidHeader::Owned);
        }
        Ok(Self { name, value })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn value(&self) -> &HeaderText {
        &self.value
    }
}

/// Custom headers in the caller's order, each name at most once.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Header>")]
pub struct Headers(Vec<Header>);

impl TryFrom<Vec<Header>> for Headers {
    type Error = InvalidHeader;

    fn try_from(headers: Vec<Header>) -> Result<Self, InvalidHeader> {
        let mut seen = BTreeSet::new();
        if headers
            .iter()
            .all(|header| seen.insert(header.name.to_ascii_lowercase()))
        {
            Ok(Self(headers))
        } else {
            Err(InvalidHeader::Repeated)
        }
    }
}

impl Headers {
    pub fn as_slice(&self) -> &[Header] {
        &self.0
    }
}

// Content --------------------------------------------------------------------

/// Identifies body bytes that are kept elsewhere.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyRef {
    pub sha256: [u8; 32],
    pub size: u64,
}

impl fmt::Debug for BodyRef {
    /// Leaves out the digest: a short body such as a one-time code can be guessed from it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[body of {} bytes]", self.size)
    }
}

/// An address in a message header. It has no influence on where the message is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMailbox {
    pub name: Option<HeaderText>,
    pub address: EmailAddress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum StructuredBody {
    TextAndHtml { text: BodyRef, html: BodyRef },
    Text { text: BodyRef },
    Html { html: BodyRef },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAttachment {
    #[error(
        "the file name is empty, longer than 200 bytes, or has characters that a file cannot have everywhere"
    )]
    Name,
    #[error("the content type is not of the form type/subtype, or is one for whole messages")]
    MediaType,
    #[error("a content ID has 1 to 127 letters, digits or characters of .-_@+")]
    ContentId,
    #[error("a content ID is given more than once")]
    RepeatedContentId,
    #[error("a message has at most 50 attachments")]
    TooMany,
    #[error("an inline attachment needs an HTML body that shows it")]
    NothingShowsIt,
}

macro_rules! checked_text {
    ($($(#[$doc:meta])* $name:ident($error:ident): $check:expr;)+) => {$(
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidAttachment;

            fn try_from(text: String) -> Result<Self, InvalidAttachment> {
                let check: fn(&str) -> bool = $check;
                if check(&text) {
                    Ok(Self(text))
                } else {
                    Err(InvalidAttachment::$error)
                }
            }
        }

        impl FromStr for $name {
            type Err = InvalidAttachment;

            fn from_str(text: &str) -> Result<Self, InvalidAttachment> {
                text.to_owned().try_into()
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "[{} bytes]", self.0.len())
            }
        }
    )+};
}

checked_text! {
    /// The name that a reader saves the file under. Never a path, and shown as it is: no character
    /// changes the direction of writing, which could make a program look like a picture.
    FileName(Name): is_file_name;

    /// `type/subtype` without parameters. Not `multipart` or `message`: those may not be base64
    /// (RFC 2046 section 5.2.1), and a reader would open them as mail.
    MediaType(MediaType): is_media_type;

    /// What the HTML names as `cid:`, without angle brackets.
    ContentId(ContentId): is_content_id;
}

fn is_file_name(name: &str) -> bool {
    let is_bad = |c: char| {
        c.is_control()
            || r#"<>:"/\|?*"#.contains(c)
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    // Windows drops spaces and dots at the end, so the name would become another one.
    (1..=200).contains(&name.len())
        && !name.starts_with(char::is_whitespace)
        && !name.ends_with(|c: char| c.is_whitespace() || c == '.')
        && !name.chars().any(is_bad)
}

fn is_media_type(text: &str) -> bool {
    // RFC 6838 section 4.2.
    let is_name = |name: &str| {
        (1..=127).contains(&name.len())
            && name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
    };
    text.split_once('/').is_some_and(|(kind, subtype)| {
        let is_mail = ["multipart", "message"]
            .iter()
            .any(|mail| kind.eq_ignore_ascii_case(mail));
        is_name(kind) && is_name(subtype) && !is_mail
    })
}

fn is_content_id(text: &str) -> bool {
    (1..=127).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_@+".contains(&b))
}

/// A file that goes with a structured message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    pub name: FileName,
    pub media_type: MediaType,
    /// Set for a picture that the HTML shows.
    pub content_id: Option<ContentId>,
    pub body: BodyRef,
}

/// The files of a message in the order in which they are stored: first those that the HTML shows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Attachment>")]
pub struct Attachments(Vec<Attachment>);

impl TryFrom<Vec<Attachment>> for Attachments {
    type Error = InvalidAttachment;

    fn try_from(mut files: Vec<Attachment>) -> Result<Self, InvalidAttachment> {
        if files.len() > Self::MAX {
            return Err(InvalidAttachment::TooMany);
        }
        let mut seen = BTreeSet::new();
        let mut ids = files.iter().filter_map(|file| file.content_id.as_ref());
        if !ids.all(|id| seen.insert(id)) {
            return Err(InvalidAttachment::RepeatedContentId);
        }
        files.sort_by_key(|file| file.content_id.is_none());
        Ok(Self(files))
    }
}

impl Attachments {
    pub const MAX: usize = 50;

    pub fn as_slice(&self) -> &[Attachment] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuredContent {
    pub from: HeaderMailbox,
    /// Whom `from` shows: its address, and every other one that its name spells out.
    pub authors: Authors,
    #[serde(default)]
    pub reply_to: Vec<HeaderMailbox>,
    #[serde(default)]
    pub to: Vec<HeaderMailbox>,
    #[serde(default)]
    pub cc: Vec<HeaderMailbox>,
    pub subject: HeaderText,
    #[serde(default)]
    pub headers: Headers,
    pub body: StructuredBody,
    #[serde(default)]
    pub attachments: Attachments,
}

/// The addresses that a message shows as its author, in `From` and `Sender`. At least one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<EmailAddress>")]
pub struct Authors(Vec<EmailAddress>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a message needs an author")]
pub struct NoAuthor;

impl TryFrom<Vec<EmailAddress>> for Authors {
    type Error = NoAuthor;

    fn try_from(addresses: Vec<EmailAddress>) -> Result<Self, NoAuthor> {
        if addresses.is_empty() {
            Err(NoAuthor)
        } else {
            Ok(Self(addresses))
        }
    }
}

impl From<EmailAddress> for Authors {
    fn from(address: EmailAddress) -> Self {
        Self(vec![address])
    }
}

impl Authors {
    pub fn as_slice(&self) -> &[EmailAddress] {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawContent {
    pub body: BodyRef,
    /// Read from the header at acceptance, and checked again before every attempt.
    pub authors: Authors,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Content {
    /// A complete MIME message, forwarded byte for byte.
    RawMime(RawContent),
    Structured(Box<StructuredContent>),
}

// Submission -----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantScope {
    pub workspace: WorkspaceId,
    pub project: ProjectId,
    pub environment: Environment,
}

/// How the message came in and who vouches for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ingress", rename_all = "snake_case", deny_unknown_fields)]
pub enum Origin {
    Smtp {
        credential: CredentialId,
    },
    Rest {
        credential: CredentialId,
    },
    Connector {
        source: SourceId,
        position: SourcePosition,
    },
    /// A test message sent from the dashboard. Only this origin can choose its account.
    Test {
        user: UserId,
        account: AccountId,
    },
    /// Mail of the gateway itself about its own trouble. No request can have this origin.
    Alert {
        notice: NoticeId,
    },
}

/// Everything a caller asked for. Turn it into a [`Submission`] to check the parts together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionParts {
    pub version: ContractVersion,
    pub tenant: TenantScope,
    pub origin: Origin,
    pub sender: EnvelopeSender,
    pub recipients: Recipients,
    pub class: MessageClass,
    pub mode: DeliveryMode,
    pub received_at: Timestamp,
    pub send_at: Option<Timestamp>,
    /// Defaults to the class TTL, counted from the time the message may first be sent.
    pub expires_at: Option<Timestamp>,
    pub idempotency_key: Option<IdempotencyKey>,
    pub content: Content,
}

impl SubmissionParts {
    /// Whom readers see as the author. An account and a credential must allow every one of them,
    /// besides the envelope sender.
    pub fn authors(&self) -> &[EmailAddress] {
        match &self.content {
            Content::RawMime(raw) => raw.authors.as_slice(),
            Content::Structured(content) => content.authors.as_slice(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSubmission {
    #[error("a synchronous message cannot be scheduled")]
    ScheduledSynchronous,
    #[error("the message expires before it can be sent")]
    ExpiresTooEarly,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "SubmissionParts")]
pub struct Submission {
    parts: SubmissionParts,
    expires_at: Timestamp,
}

impl TryFrom<SubmissionParts> for Submission {
    type Error = InvalidSubmission;

    fn try_from(parts: SubmissionParts) -> Result<Self, InvalidSubmission> {
        if parts.mode == DeliveryMode::Synchronous && parts.send_at.is_some() {
            return Err(InvalidSubmission::ScheduledSynchronous);
        }
        let due_at = parts
            .send_at
            .unwrap_or(parts.received_at)
            .max(parts.received_at);
        let expires_at = parts
            .expires_at
            .unwrap_or_else(|| due_at.plus(parts.class.default_ttl()));
        if expires_at <= due_at {
            return Err(InvalidSubmission::ExpiresTooEarly);
        }
        Ok(Self { parts, expires_at })
    }
}

impl Serialize for Submission {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.parts.serialize(serializer)
    }
}

impl Submission {
    /// As given by the caller, so that defaults do not change an idempotency fingerprint.
    pub fn parts(&self) -> &SubmissionParts {
        &self.parts
    }

    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn address(text: &str) -> EmailAddress {
        text.parse().unwrap()
    }

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_micros(seconds * 1_000_000)
    }

    fn parts() -> SubmissionParts {
        let start = at(0);
        let body = BodyRef {
            sha256: [7; 32],
            size: 42,
        };
        SubmissionParts {
            version: ContractVersion::V1,
            tenant: TenantScope {
                workspace: WorkspaceId::new(start, [1; 10]),
                project: ProjectId::new(start, [2; 10]),
                environment: Environment::Production,
            },
            origin: Origin::Rest {
                credential: CredentialId::new(start, [3; 10]),
            },
            sender: EnvelopeSender::Mailbox(address("bounce@secret-sender.test")),
            recipients: vec![address("secret-person@example.com")]
                .try_into()
                .unwrap(),
            class: MessageClass::Otp,
            mode: DeliveryMode::Durable,
            received_at: at(100),
            send_at: None,
            expires_at: None,
            idempotency_key: Some("secret-key".parse().unwrap()),
            content: Content::Structured(Box::new(StructuredContent {
                from: HeaderMailbox {
                    name: Some("secret-name".parse().unwrap()),
                    address: address("secret-from@example.com"),
                },
                authors: address("secret-from@example.com").into(),
                reply_to: vec![],
                to: vec![],
                cc: vec![],
                subject: "secret-subject".parse().unwrap(),
                headers: vec![Header::new("X-Tag".into(), "secret-tag".parse().unwrap()).unwrap()]
                    .try_into()
                    .unwrap(),
                body: StructuredBody::Text { text: body },
                attachments: vec![file("secret-file.pdf", None)].try_into().unwrap(),
            })),
        }
    }

    fn file(name: &str, content_id: Option<&str>) -> Attachment {
        Attachment {
            name: name.parse().unwrap(),
            media_type: "application/pdf".parse().unwrap(),
            content_id: content_id.map(|id| id.parse().unwrap()),
            body: BodyRef {
                sha256: [0; 32],
                size: 1,
            },
        }
    }

    #[test]
    fn a_file_name_is_no_path_and_reads_as_it_is() {
        for good in [
            "a",
            "Rechnung März 2026.pdf",
            ".profile",
            "請求書.pdf",
            "a'b;c%d.txt",
        ] {
            assert!(good.parse::<FileName>().is_ok(), "{good}");
        }
        let long = "x".repeat(201);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "C:x",
            "a\"b",
            "a\r\nb",
            "a\0",
            " a",
            "a ",
            "a.exe.",
            "photo\u{202e}gpj.exe",
            "a\u{2066}b",
            "a\u{200f}b",
            "a\u{2028}b",
            &long,
        ] {
            assert!(bad.parse::<FileName>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_media_type_has_two_names_and_is_no_mail() {
        for good in [
            "application/pdf",
            "image/svg+xml",
            "application/vnd.ms-excel",
        ] {
            assert!(good.parse::<MediaType>().is_ok(), "{good}");
        }
        for bad in [
            "",
            "pdf",
            "a/",
            "/b",
            "a/b/c",
            "text/plain; charset=utf-8",
            "a/b\r\nX: y",
            "a /b",
            "message/rfc822",
            "Multipart/mixed",
            "text/\"x\"",
            "tëxt/plain",
        ] {
            assert!(bad.parse::<MediaType>().is_err(), "{bad:?}");
        }
        for bad in ["", "a b", "<a@b>", "a>\r\nX: y", "a\"b"] {
            assert!(bad.parse::<ContentId>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_the_html_shows_comes_first_and_has_its_own_id() {
        let files = [
            file("a", None),
            file("b", Some("b")),
            file("c", None),
            file("d", Some("d")),
        ];
        let sorted = Attachments::try_from(files.to_vec()).unwrap();
        let names = sorted.as_slice().iter().map(|file| file.name.as_str());
        assert_eq!(names.collect::<String>(), "bdac");
        let twice = vec![file("a", Some("x")), file("b", Some("x"))];
        let repeated = Err(InvalidAttachment::RepeatedContentId);
        assert_eq!(Attachments::try_from(twice), repeated);
        let many = |count| Attachments::try_from(vec![file("a", None); count]);
        assert!(many(50).is_ok());
        assert_eq!(many(51), Err(InvalidAttachment::TooMany));
    }

    #[test]
    fn keeps_local_case_and_normalizes_the_domain() {
        let parsed = address("John.Doe+Tag@EXAMPLE.Com");
        assert_eq!(parsed.as_str(), "John.Doe+Tag@example.com");
        assert_eq!(parsed.local_part(), "John.Doe+Tag");
        assert_eq!(parsed.domain(), "example.com");
        assert_ne!(parsed, address("john.doe+tag@example.com"));
        assert_eq!(
            address("a@XN--Bcher-Kva.example").domain(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn equivalent_quoting_gives_one_address() {
        assert_eq!(address(r#""ann"@example.com"#), address("ann@example.com"));
        assert_eq!(
            address(r#""\a\n\n"@example.com"#),
            address("ann@example.com")
        );
        let odd = address(r#""a@b \"\c\\"@example.com"#);
        assert_eq!(odd.as_str(), r#""a@b \"c\\"@example.com"#);
        assert_eq!(odd.domain(), "example.com");
        assert_eq!(address(odd.as_str()), odd);
    }

    #[test]
    fn rejects_malformed_addresses() {
        use InvalidAddress as E;
        let long_local = format!("{}@example.com", "a".repeat(65));
        let long_label = format!("a@{}.com", "b".repeat(64));
        let long_total = format!("a@{}com", "bcdefgh.".repeat(32));
        for (text, expected) in [
            ("", E::MissingAt),
            ("nobody", E::MissingAt),
            ("@example.com", E::LocalPart),
            (".a@example.com", E::LocalPart),
            ("a..b@example.com", E::LocalPart),
            ("a b@example.com", E::LocalPart),
            ("<a@example.com>", E::Domain),
            ("a@b@example.com", E::LocalPart),
            (r#""a"b"@example.com"#, E::LocalPart),
            (r#""a\"@example.com"#, E::LocalPart),
            (r#""@example.com"#, E::LocalPart),
            ("a@", E::Domain),
            ("a@localhost", E::Domain),
            ("a@example.com.", E::Domain),
            ("a@-example.com", E::Domain),
            ("a@exa_mple.com", E::Domain),
            ("a@example.com>", E::Domain),
            ("a@192.0.2.1", E::Domain),
            ("a@[192.0.2.1]", E::AddressLiteral),
            ("ü@example.com", E::NonAsciiLocalPart),
            ("a@bücher.example", E::InternationalizedDomain),
            (
                "a@example.com\r\nRCPT TO:<b@example.com>",
                E::ControlCharacter,
            ),
            ("\"a\0\"@example.com", E::ControlCharacter),
            (&long_local, E::TooLong),
            (&long_label, E::Domain),
            (&long_total, E::TooLong),
        ] {
            assert_eq!(text.parse::<EmailAddress>(), Err(expected), "{text}");
        }
    }

    #[test]
    fn masks_the_local_part() {
        assert_eq!(
            address("john@example.com").masked().to_string(),
            "j***@example.com"
        );
        assert_eq!(
            format!("{:?}", address("john@example.com")),
            "j***@example.com"
        );
    }

    #[test]
    fn debug_output_shows_no_caller_text() {
        let submission = Submission::try_from(parts()).unwrap();
        let debug = format!("{submission:?}");
        assert!(debug.contains("s***@example.com"), "{debug}");
        for secret in [
            "secret-person",
            "bounce",
            "secret-from",
            "secret-key",
            "secret-name",
            "secret-subject",
            "secret-tag",
            "7, 7",
        ] {
            assert!(!debug.contains(secret), "{secret} in {debug}");
        }
    }

    #[test]
    fn a_missing_sender_is_not_the_null_sender() {
        let mut json = serde_json::to_value(parts()).unwrap();
        json["sender"] = json!("<>");
        let submission: Submission = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(submission.parts().sender, EnvelopeSender::Null);
        for bad in [json!(null), json!("")] {
            json["sender"] = bad;
            assert!(serde_json::from_value::<Submission>(json.clone()).is_err());
        }
        json.as_object_mut().unwrap().remove("sender");
        assert!(serde_json::from_value::<Submission>(json).is_err());
    }

    #[test]
    fn a_repeated_recipient_gets_one_copy() {
        let list = [
            "b@example.com",
            "a@example.com",
            "b@EXAMPLE.com",
            "B@example.com",
        ];
        let recipients = Recipients::try_from(list.map(address).to_vec()).unwrap();
        assert_eq!(
            recipients.as_slice(),
            ["b@example.com", "a@example.com", "B@example.com"].map(address)
        );
        assert_eq!(Recipients::try_from(vec![]), Err(NoRecipients));
    }

    #[test]
    fn gateway_headers_cannot_be_set_or_smuggled() {
        let header = |name: &str| Header::new(name.into(), "v".parse().unwrap());
        for name in [
            "Bcc",
            "RECEIVED",
            "dkim-Signature",
            "Content-Type",
            "ARC-Seal",
            "Resent-To",
        ] {
            assert_eq!(header(name), Err(InvalidHeader::Owned), "{name}");
        }
        for name in ["", "X Tag", "Bcc:", "Bcc ", "X-Tag\r\nBcc", "X-Täg"] {
            assert_eq!(header(name), Err(InvalidHeader::Name), "{name}");
        }
        assert!(header("List-Unsubscribe").is_ok());
        assert!(header("Contents").is_ok());
        let twice = vec![header("X-Tag").unwrap(), header("x-tag").unwrap()];
        assert_eq!(Headers::try_from(twice), Err(InvalidHeader::Repeated));
    }

    #[test]
    fn deserialization_applies_the_same_checks() {
        let original = Submission::try_from(parts()).unwrap();
        let json = serde_json::to_value(&original).unwrap();
        assert_eq!(
            serde_json::from_value::<Submission>(json.clone()).unwrap(),
            original
        );

        let refused = |path: &str, value: serde_json::Value| {
            let mut changed = json.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(
                serde_json::from_value::<Submission>(changed).is_err(),
                "{path}"
            );
        };
        let body = &json["content"]["structured"]["body"]["text"];
        refused("/version", json!("2"));
        refused("/recipients", json!([]));
        refused("/expires_at", json!(100_000_000));
        refused(
            "/content/structured/subject",
            json!("Hi\r\nBcc: x@example.com"),
        );
        refused("/content/structured/headers/0/name", json!("Bcc"));
        refused("/content/structured/headers/0/value", json!("a\nb"));
        refused("/content/structured/body", json!({}));
        // Must fail and not fall back to a text-only message.
        refused(
            "/content/structured/body",
            json!({"text": body, "html": "x"}),
        );

        let mut unknown_option = json.clone();
        unknown_option["priority"] = json!("high");
        assert!(serde_json::from_value::<Submission>(unknown_option).is_err());
    }

    #[test]
    fn expiry_counts_from_the_first_possible_send() {
        let ttl = MessageClass::Otp.default_ttl();
        let expires = |send_at, expires_at| {
            Submission::try_from(SubmissionParts {
                send_at,
                expires_at,
                ..parts()
            })
            .map(|s| s.expires_at())
        };
        assert_eq!(expires(None, None), Ok(at(100).plus(ttl)));
        assert_eq!(expires(Some(at(500)), None), Ok(at(500).plus(ttl)));
        assert_eq!(expires(Some(at(1)), None), Ok(at(100).plus(ttl)));
        assert_eq!(expires(Some(at(500)), Some(at(501))), Ok(at(501)));
        let too_early = Err(InvalidSubmission::ExpiresTooEarly);
        assert_eq!(expires(Some(at(500)), Some(at(500))), too_early);
        assert_eq!(expires(None, Some(at(100))), too_early);
    }

    #[test]
    fn a_synchronous_message_cannot_wait() {
        let synchronous = SubmissionParts {
            mode: DeliveryMode::Synchronous,
            send_at: Some(at(500)),
            ..parts()
        };
        assert_eq!(
            Submission::try_from(synchronous),
            Err(InvalidSubmission::ScheduledSynchronous)
        );
    }

    /// Text that is often almost valid, so that the accepting paths are exercised too.
    fn hostile(valid: &'static str) -> impl Strategy<Value = String> {
        (
            valid,
            any::<prop::sample::Index>(),
            prop::option::of(any::<char>()),
        )
            .prop_map(|(mut text, index, inserted)| {
                if let Some(c) = inserted {
                    let at = index.index(text.len() + 1);
                    if text.is_char_boundary(at) {
                        text.insert(at, c);
                    }
                }
                text
            })
    }

    proptest! {
        #[test]
        fn no_accepted_address_contains_a_control_character(
            text in prop_oneof![
                hostile("[a-zA-Z.+]{1,8}@[a-zA-Z0-9-]{1,8}\\.[a-z]{2,4}"),
                hostile("\"([ -~]|\\\\[ -~]){0,12}\"@[a-z]{1,8}\\.[a-z]{2,4}"),
                any::<String>(),
            ],
        ) {
            if let Ok(parsed) = text.parse::<EmailAddress>() {
                prop_assert!(parsed.as_str().bytes().all(|b| (0x20..0x7F).contains(&b)));
                prop_assert!(parsed.as_str().len() <= text.len());
                prop_assert_eq!(parsed.domain(), parsed.domain().to_ascii_lowercase());
                prop_assert!(!parsed.domain().contains('@'));
                prop_assert_eq!(&address(parsed.as_str()), &parsed);
            }
        }

        #[test]
        fn no_accepted_header_contains_a_control_character(
            name in hostile("[A-Za-z-]{1,12}"),
            value in hostile("[ -~é]{0,20}"),
        ) {
            if let Ok(value) = value.parse::<HeaderText>() {
                prop_assert!(!value.as_str().contains(char::is_control));
                if let Ok(header) = Header::new(name, value) {
                    prop_assert!(header.name().bytes().all(|b| b.is_ascii_graphic() && b != b':'));
                }
            }
        }
    }
}
