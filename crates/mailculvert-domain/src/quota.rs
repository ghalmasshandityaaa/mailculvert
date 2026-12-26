//! Quota limits: windows, reservation amounts, settlement, vendor readings and forecasts
//! (architecture section 8).

use std::{num::NonZeroU16, ops::Range, str::FromStr};

use jiff::{
    civil::{Date, Time, date},
    tz::{TimeZone, TimeZoneDatabase},
};
use serde::{Deserialize, Serialize};

use crate::{
    error::codes,
    id::{AccountId, CredentialId, LimitId, ProjectId, QuotaGroupId, WorkspaceId},
    routing::{Cost, Currency},
    state::AttemptOutcome,
    submission::MessageClass,
    time::Timestamp,
};

const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;
const SLIDING_BUCKETS: i64 = 60;
const FORECAST_MIN_ATTEMPTS: u32 = 20;
const FORECAST_MIN_SECONDS: u64 = 300;
/// Less of a month says too little about the rest of it.
const PROJECTION_MIN_SECONDS: u64 = 86_400;
/// No vendor reports more, and sums of it stay far below what a database holds.
const MOST_REPORTED: u64 = 1 << 53;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum QuotaError {
    #[error("unknown IANA time zone")]
    UnknownTimeZone,
    #[error(
        "a provider code is 1 to 32 characters of a-z, 0-9, '-' and '_', starting with a letter"
    )]
    InvalidProvider,
    #[error("a quota owner needs a known kind and a matching identifier")]
    InvalidOwner,
    #[error("a cap must be between 1 and 9223372036854775807")]
    InvalidCap,
    #[error("a reset day must be between 1 and 31")]
    InvalidMonthDay,
    #[error("a sliding window must be between 1 second and 366 days")]
    InvalidSlidingLength,
    #[error("what is kept free must be less than the cap, and only a vendor's limit can keep it")]
    InvalidShare,
    #[error("only a budget counts money, and it belongs to an account, a project or a workspace")]
    InvalidBudget,
    #[error("the time is outside the range calendars support")]
    TimeOutOfRange,
}

/// An IANA time zone from the bundled database, so every host computes the same windows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Zone(TimeZone);

impl Zone {
    pub const fn utc() -> Self {
        Self(TimeZone::UTC)
    }

    pub fn as_str(&self) -> &str {
        self.0.iana_name().unwrap_or_default()
    }

    pub(crate) fn local(&self, at: Timestamp) -> Result<jiff::civil::DateTime, QuotaError> {
        Ok(self.0.to_datetime(instant(at)?))
    }
}

impl FromStr for Zone {
    type Err = QuotaError;

    fn from_str(name: &str) -> Result<Self, QuotaError> {
        TimeZoneDatabase::bundled()
            .get(name)
            .ok()
            .filter(|zone| !zone.is_unknown() && zone.iana_name().is_some())
            .map(Self)
            .ok_or(QuotaError::UnknownTimeZone)
    }
}

impl TryFrom<String> for Zone {
    type Error = QuotaError;

    fn try_from(name: String) -> Result<Self, QuotaError> {
        name.parse()
    }
}

impl From<Zone> for String {
    fn from(zone: Zone) -> Self {
        zone.as_str().to_owned()
    }
}

fn instant(at: Timestamp) -> Result<jiff::Timestamp, QuotaError> {
    jiff::Timestamp::from_microsecond(at.as_micros()).map_err(|_| QuotaError::TimeOutOfRange)
}

/// Provider code such as `resend`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Provider(String);

impl Provider {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Provider {
    type Error = QuotaError;

    fn try_from(code: String) -> Result<Self, QuotaError> {
        let valid = code.len() <= 32
            && code.starts_with(|c: char| c.is_ascii_lowercase())
            && code
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'));
        valid
            .then_some(Self(code))
            .ok_or(QuotaError::InvalidProvider)
    }
}

impl FromStr for Provider {
    type Err = QuotaError;

    fn from_str(code: &str) -> Result<Self, QuotaError> {
        code.to_owned().try_into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum LimitOwner {
    Account(AccountId),
    Provider(Provider),
    QuotaGroup(QuotaGroupId),
    Workspace(WorkspaceId),
    Project(ProjectId),
    Credential(CredentialId),
}

impl LimitOwner {
    pub fn from_parts(kind: &str, id: &str) -> Result<Self, QuotaError> {
        fn id_of<T: FromStr>(text: &str) -> Result<T, QuotaError> {
            text.parse().map_err(|_| QuotaError::InvalidOwner)
        }
        match kind {
            "account" => id_of(id).map(Self::Account),
            "provider" => id_of(id).map(Self::Provider),
            "quota_group" => id_of(id).map(Self::QuotaGroup),
            "workspace" => id_of(id).map(Self::Workspace),
            "project" => id_of(id).map(Self::Project),
            "credential" => id_of(id).map(Self::Credential),
            _ => Err(QuotaError::InvalidOwner),
        }
    }

    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Account(_) => "account",
            Self::Provider(_) => "provider",
            Self::QuotaGroup(_) => "quota_group",
            Self::Workspace(_) => "workspace",
            Self::Project(_) => "project",
            Self::Credential(_) => "credential",
        }
    }

    pub fn id(&self) -> String {
        match self {
            Self::Account(id) => id.to_string(),
            Self::Provider(code) => code.as_str().to_owned(),
            Self::QuotaGroup(id) => id.to_string(),
            Self::Workspace(id) => id.to_string(),
            Self::Project(id) => id.to_string(),
            Self::Credential(id) => id.to_string(),
        }
    }

    /// True when the limit mirrors one the vendor enforces, false for the operator's own limits.
    pub const fn is_vendor_side(&self) -> bool {
        matches!(
            self,
            Self::Account(_) | Self::Provider(_) | Self::QuotaGroup(_)
        )
    }
}

codes! {
    Unit {
        Messages = "messages",
        Recipients = "recipients",
        Bytes = "bytes",
        /// Millionths of a currency, by the prices of the accounts. Only for budgets.
        Cost = "cost",
    }

    #[derive(PartialOrd, Ord)]
    Weekday {
        Monday = "monday",
        Tuesday = "tuesday",
        Wednesday = "wednesday",
        Thursday = "thursday",
        Friday = "friday",
        Saturday = "saturday",
        Sunday = "sunday",
    }

    /// What a limit is for.
    Purpose {
        /// Nothing more is sent once it is used up.
        Cap = "cap",
        /// What the vendor does not charge for. Counted, never enforced; `free_tier_first` reads it.
        FreeAllowance = "free_allowance",
        /// Money for a month. Counted for every message, enforced only for the classes it names.
        Budget = "budget",
    }

    /// What the vendor counts as one message.
    ChargeBasis {
        PerMessage = "per_message",
        PerRecipient = "per_recipient",
    }

    Charge {
        Charged = "charged",
        Free = "free",
    }

    /// How the last question to a vendor about its count went.
    ReadingState {
        /// Not asked yet.
        Waiting = "waiting",
        Read = "read",
        /// The vendor answered, and counts for another time than any limit of the account.
        NoMatch = "no_match",
        /// The credentials may not ask.
        Forbidden = "forbidden",
        Unreachable = "unreachable",
        /// The answer is not what the vendor documents.
        Unreadable = "unreadable",
    }
}

impl From<jiff::civil::Weekday> for Weekday {
    fn from(day: jiff::civil::Weekday) -> Self {
        use jiff::civil::Weekday as Day;
        match day {
            Day::Monday => Self::Monday,
            Day::Tuesday => Self::Tuesday,
            Day::Wednesday => Self::Wednesday,
            Day::Thursday => Self::Thursday,
            Day::Friday => Self::Friday,
            Day::Saturday => Self::Saturday,
            Day::Sunday => Self::Sunday,
        }
    }
}

/// Day of the month from 1 to 31. In a shorter month the reset falls on its last day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8")]
pub struct MonthDay(u8);

impl MonthDay {
    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for MonthDay {
    type Error = QuotaError;

    fn try_from(day: u8) -> Result<Self, QuotaError> {
        (1..=31)
            .contains(&day)
            .then_some(Self(day))
            .ok_or(QuotaError::InvalidMonthDay)
    }
}

/// Length of a sliding window in seconds, from 1 second to 366 days.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32")]
pub struct SlidingLength(u32);

impl SlidingLength {
    pub const fn seconds(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for SlidingLength {
    type Error = QuotaError;

    fn try_from(seconds: u32) -> Result<Self, QuotaError> {
        (1..=366 * 86_400)
            .contains(&seconds)
            .then_some(Self(seconds))
            .ok_or(QuotaError::InvalidSlidingLength)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Every {
    Days(NonZeroU16),
    Months(NonZeroU16),
}

/// How often a limit starts over.
///
/// Seconds, minutes and hours follow UTC. Calendar periods reset at the local time `at`. A reset
/// time that daylight saving skips moves later by the length of the gap; one that occurs twice
/// means the first occurrence (RFC 5545 section 3.3.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Period {
    Second,
    Minute,
    Hour,
    Day {
        zone: Zone,
        at: Time,
    },
    Week {
        zone: Zone,
        starts_on: Weekday,
        at: Time,
    },
    Month {
        zone: Zone,
        day: MonthDay,
        at: Time,
    },
    /// Resets on `first` and every `every` after it; the same rhythm extends before `first`.
    /// Months count from `first`, so a start on the 31st returns to the 31st after February.
    Custom {
        zone: Zone,
        first: Date,
        at: Time,
        every: Every,
    },
    Sliding {
        length: SlidingLength,
    },
    #[serde(rename = "rolling_24_hours")]
    Rolling24Hours,
}

/// The buckets in force at one moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    start: Timestamp,
    bucket: Timestamp,
    next_reset: Timestamp,
}

impl Window {
    pub const fn start(self) -> Timestamp {
        self.start
    }

    /// The `bucket_at` that new use is added to.
    pub const fn bucket(self) -> Timestamp {
        self.bucket
    }

    /// When capacity next returns: the reset, or for sliding windows the moment the oldest bucket
    /// leaves.
    pub const fn next_reset(self) -> Timestamp {
        self.next_reset
    }

    /// The `bucket_at` values to sum, end excluded.
    pub const fn buckets(self) -> Range<Timestamp> {
        self.start..self.next_reset
    }

    /// Whether the use in `bucket` moves into the current bucket of `next` when a limit changes from
    /// this window to that one. What both count stays where it is. So a change never gives capacity
    /// back, and changing to and fro counts nothing twice.
    pub fn moves(self, bucket: Timestamp, next: Self) -> bool {
        self.buckets().contains(&bucket) && !next.buckets().contains(&bucket)
    }
}

impl Period {
    /// The window that contains `now`.
    pub fn window(&self, now: Timestamp) -> Result<Window, QuotaError> {
        instant(now)?;
        match self {
            Self::Second => Ok(fixed(now, 1)),
            Self::Minute => Ok(fixed(now, 60)),
            Self::Hour => Ok(fixed(now, 3600)),
            Self::Day { zone, at } => calendar(
                zone,
                date(1970, 1, 1),
                *at,
                Every::Days(NonZeroU16::MIN),
                now,
            ),
            Self::Week {
                zone,
                starts_on,
                at,
            } => {
                const WEEK: NonZeroU16 = NonZeroU16::MIN.saturating_add(6);
                // 5 January 1970 was a Monday.
                let first = date(1970, 1, 5 + *starts_on as i8);
                calendar(zone, first, *at, Every::Days(WEEK), now)
            }
            Self::Month { zone, day, at } => {
                let first = date(1970, 1, day.0 as i8);
                calendar(zone, first, *at, Every::Months(NonZeroU16::MIN), now)
            }
            Self::Custom {
                zone,
                first,
                at,
                every,
            } => calendar(zone, *first, *at, *every, now),
            Self::Sliding { .. } | Self::Rolling24Hours => {
                let width =
                    (self.sliding_seconds().unwrap_or(0) * MICROS_PER_SECOND + SLIDING_BUCKETS - 1)
                        / SLIDING_BUCKETS;
                let bucket = floor(now, width);
                // The bucket 60 back is still partly inside the window, so it counts in full.
                Ok(Window {
                    start: Timestamp::from_micros(bucket - SLIDING_BUCKETS * width),
                    bucket: Timestamp::from_micros(bucket),
                    next_reset: Timestamp::from_micros(bucket + width),
                })
            }
        }
    }

    pub const fn is_sliding(&self) -> bool {
        matches!(self, Self::Sliding { .. } | Self::Rolling24Hours)
    }

    fn sliding_seconds(&self) -> Option<i64> {
        match self {
            Self::Sliding { length } => Some(i64::from(length.0)),
            Self::Rolling24Hours => Some(SECONDS_PER_DAY),
            _ => None,
        }
    }
}

fn floor(at: Timestamp, width: i64) -> i64 {
    at.as_micros().div_euclid(width) * width
}

fn fixed(now: Timestamp, seconds: i64) -> Window {
    let width = seconds * MICROS_PER_SECOND;
    let start = Timestamp::from_micros(floor(now, width));
    Window {
        start,
        bucket: start,
        next_reset: Timestamp::from_micros(start.as_micros() + width),
    }
}

fn calendar(
    zone: &Zone,
    first: Date,
    at: Time,
    every: Every,
    now: Timestamp,
) -> Result<Window, QuotaError> {
    let reset = |index: i64| -> Result<Timestamp, QuotaError> {
        let day = nth_reset_day(first, every, index).ok_or(QuotaError::TimeOutOfRange)?;
        let instant = zone
            .0
            .to_ambiguous_timestamp(day.to_datetime(at))
            .compatible()
            .map_err(|_| QuotaError::TimeOutOfRange)?;
        Ok(Timestamp::from_micros(instant.as_microsecond()))
    };
    let today = zone.local(now)?.date();
    let mut index = match every {
        Every::Days(n) => {
            (first.duration_until(today).as_secs() / SECONDS_PER_DAY).div_euclid(i64::from(n.get()))
        }
        Every::Months(n) => {
            (month_number(today) - month_number(first)).div_euclid(i64::from(n.get()))
        }
    };
    // Taking the last reset at or before `now` also skips the empty window left by a local day
    // that never happened, such as 30 December 2011 in Samoa.
    while reset(index)? > now {
        index -= 1;
    }
    let mut next = reset(index + 1)?;
    while next <= now {
        index += 1;
        next = reset(index + 1)?;
    }
    let start = reset(index)?;
    Ok(Window {
        start,
        bucket: start,
        next_reset: next,
    })
}

fn month_number(day: Date) -> i64 {
    i64::from(day.year()) * 12 + i64::from(day.month()) - 1
}

fn nth_reset_day(first: Date, every: Every, index: i64) -> Option<Date> {
    match every {
        Every::Days(n) => {
            let days = jiff::Span::new()
                .try_days(index.checked_mul(i64::from(n.get()))?)
                .ok()?;
            first.checked_add(days).ok()
        }
        Every::Months(n) => {
            let month = month_number(first).checked_add(index.checked_mul(i64::from(n.get()))?)?;
            let year = i16::try_from(month.div_euclid(12)).ok()?;
            let start = Date::new(year, i8::try_from(month.rem_euclid(12)).ok()? + 1, 1).ok()?;
            let day = first.day().min(start.days_in_month());
            Date::new(year, start.month(), day).ok()
        }
    }
}

/// How the vendor charges, taken from the provider's capability manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChargingRule {
    pub basis: ChargeBasis,
    /// Recipients or messages the vendor refused for good.
    pub rejected: Charge,
    /// Attempts the vendor saw but turned away for now: transient, throttled, quota, credentials.
    pub failed: Charge,
}

/// What one attempt would send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    pub recipients: u32,
    pub bytes: u64,
    /// Of the account, for each message or recipient, whichever its vendor charges for.
    pub price: Option<Cost>,
}

/// Recipients that a partly accepted attempt did not deliver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    pub rejected: u32,
    pub failed: u32,
    /// All recipients of the attempt.
    pub of: u32,
}

/// Sums over [`Window::buckets`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub consumed: u64,
    pub reserved: u64,
    /// What the vendor counted beyond that, because others send through the same account.
    #[serde(default)]
    pub elsewhere: u64,
}

/// What happens to a reservation. The parts always add up to the reserved amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Commit {
        consumed: u64,
        released: u64,
    },
    Release {
        released: u64,
    },
    /// The vendor may have taken the message: count it as consumed and never give it back.
    Hold {
        consumed: u64,
    },
}

/// For which time a vendor counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Span {
    /// Until the moment of the reading.
    Rolling24Hours,
    /// A day or a month whose bounds the vendor does not tell.
    Day,
    Month,
    /// `None` for a bound that is not known.
    Between {
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counted {
    /// Each recipient, or each message.
    Emails,
    /// Calls of the API. One sends one message.
    Requests,
}

/// What a vendor says about its own count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Figure {
    pub span: Span,
    pub counted: Counted,
    pub used: Option<u64>,
    pub left: Option<u64>,
}

/// What makes a limit a budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub currency: Currency,
    /// Mail of these classes waits once the money is spent. All other mail goes on.
    pub stops: Vec<MessageClass>,
}

/// How a month ends if money is spent like so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Projection {
    pub spent: u64,
    /// `None` when the budget lasts.
    pub reached_at: Option<Timestamp>,
}

/// Consumption observed from `since` until now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecentUse {
    pub since: Timestamp,
    pub amount: u64,
    pub attempts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "at", rename_all = "snake_case")]
pub enum Forecast {
    ExhaustedAt(Timestamp),
    /// At the current pace the limit starts over, or old use expires, before it runs out.
    WithinCap,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LimitFields")]
pub struct Limit {
    id: LimitId,
    owner: LimitOwner,
    unit: Unit,
    cap: u64,
    period: Period,
    kept_free: u64,
    budget: Option<Budget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitFields {
    id: LimitId,
    owner: LimitOwner,
    unit: Unit,
    cap: u64,
    period: Period,
    #[serde(default)]
    kept_free: u64,
    #[serde(default)]
    budget: Option<Budget>,
}

impl TryFrom<LimitFields> for Limit {
    type Error = QuotaError;

    fn try_from(f: LimitFields) -> Result<Self, QuotaError> {
        match f.budget {
            Some(budget) => Self::budget(f.id, f.owner, f.cap, f.period, budget),
            None => Self::new(f.id, f.owner, f.unit, f.cap, f.period)?.keeping(f.kept_free),
        }
    }
}

impl Limit {
    pub fn new(
        id: LimitId,
        owner: LimitOwner,
        unit: Unit,
        cap: u64,
        period: Period,
    ) -> Result<Self, QuotaError> {
        // The cap is stored as BIGINT. Zero would silently disable an account; pausing does that.
        if cap == 0 || i64::try_from(cap).is_err() {
            return Err(QuotaError::InvalidCap);
        }
        if unit == Unit::Cost {
            return Err(QuotaError::InvalidBudget);
        }
        Ok(Self {
            id,
            owner,
            unit,
            cap,
            period,
            kept_free: 0,
            budget: None,
        })
    }

    /// `cap` is in millionths of the currency.
    pub fn budget(
        id: LimitId,
        owner: LimitOwner,
        cap: u64,
        period: Period,
        budget: Budget,
    ) -> Result<Self, QuotaError> {
        use LimitOwner::{Account, Project, Workspace};
        if !matches!(owner, Account(_) | Project(_) | Workspace(_)) {
            return Err(QuotaError::InvalidBudget);
        }
        Ok(Self {
            unit: Unit::Cost,
            budget: Some(budget),
            ..Self::new(id, owner, Unit::Messages, cap, period)?
        })
    }

    /// Leaves a part of the cap to others who send through the same vendor account.
    pub fn keeping(self, kept_free: u64) -> Result<Self, QuotaError> {
        let is_possible = kept_free == 0 || (self.follows_vendor() && kept_free < self.cap);
        if !is_possible {
            return Err(QuotaError::InvalidShare);
        }
        Ok(Self { kept_free, ..self })
    }

    pub const fn id(&self) -> LimitId {
        self.id
    }

    pub const fn owner(&self) -> &LimitOwner {
        &self.owner
    }

    pub const fn unit(&self) -> Unit {
        self.unit
    }

    pub const fn cap(&self) -> u64 {
        self.cap
    }

    pub const fn period(&self) -> &Period {
        &self.period
    }

    pub const fn kept_free(&self) -> u64 {
        self.kept_free
    }

    pub const fn terms(&self) -> Option<&Budget> {
        self.budget.as_ref()
    }

    /// Whether others can use it up without the gateway seeing it.
    pub const fn follows_vendor(&self) -> bool {
        self.owner.is_vendor_side() && !matches!(self.unit, Unit::Cost)
    }

    /// Whether a message of this class waits when nothing is left.
    pub fn stops(&self, class: MessageClass) -> bool {
        let budget = self.budget.as_ref();
        budget.is_none_or(|budget| budget.stops.contains(&class))
    }

    /// The amount one attempt reserves. Zero only when a budget does not count the account, because it has no
    /// price or one in another currency.
    pub fn demand(&self, load: Load, charging: ChargingRule) -> u64 {
        let count = if self.counts_recipients(charging) {
            u64::from(load.recipients).max(1)
        } else {
            1
        };
        match &self.budget {
            Some(budget) => {
                let price = load.price.filter(|price| price.currency == budget.currency);
                let amount = count.saturating_mul(price.map_or(0, |price| price.micros));
                amount.min(MOST_REPORTED)
            }
            None if self.unit == Unit::Bytes => load.bytes.max(1),
            None => count,
        }
    }

    /// The operator's own message limits count messages, whatever the vendor charges.
    fn counts_recipients(&self, charging: ChargingRule) -> bool {
        match self.unit {
            Unit::Recipients => true,
            Unit::Messages => {
                self.owner.is_vendor_side() && charging.basis == ChargeBasis::PerRecipient
            }
            Unit::Cost => charging.basis == ChargeBasis::PerRecipient,
            Unit::Bytes => false,
        }
    }

    pub fn remaining(&self, usage: Usage) -> u64 {
        let own = usage.consumed.saturating_add(usage.reserved);
        self.open_to_us(usage).saturating_sub(own)
    }

    /// What the others used is taken from the part that is kept for them, and then from ours.
    fn open_to_us(&self, usage: Usage) -> u64 {
        self.cap.saturating_sub(usage.elsewhere.max(self.kept_free))
    }

    pub fn fits(&self, amount: u64, usage: Usage) -> bool {
        amount <= self.remaining(usage)
    }

    /// `refused` matters only for a partly accepted attempt. Whatever it leaves out counts as
    /// accepted.
    pub fn settle(
        &self,
        reserved: u64,
        outcome: AttemptOutcome,
        refused: Refused,
        charging: ChargingRule,
    ) -> Settlement {
        let whole = |charge| match charge {
            Charge::Charged => Settlement::Commit {
                consumed: reserved,
                released: 0,
            },
            Charge::Free => Settlement::Release { released: reserved },
        };
        match outcome {
            AttemptOutcome::Accepted => whole(Charge::Charged),
            AttemptOutcome::Unknown => Settlement::Hold { consumed: reserved },
            AttemptOutcome::PreSubmissionFailure => whole(Charge::Free),
            AttemptOutcome::PermanentRejection | AttemptOutcome::PolicyDenied => {
                whole(charging.rejected)
            }
            AttemptOutcome::TransientRejection
            | AttemptOutcome::Throttled
            | AttemptOutcome::QuotaExhausted
            | AttemptOutcome::AuthFailure => whole(charging.failed),
            AttemptOutcome::Partial if self.counts_recipients(charging) => {
                let free = |count: u32, charge| match charge {
                    Charge::Free => u64::from(count),
                    Charge::Charged => 0,
                };
                let recipients = u64::from(refused.of).max(1);
                let released = (free(refused.rejected, charging.rejected)
                    + free(refused.failed, charging.failed))
                // Partial means at least one recipient was accepted.
                .min(recipients - 1)
                    * (reserved / recipients);
                Settlement::Commit {
                    consumed: reserved - released,
                    released,
                }
            }
            AttemptOutcome::Partial => whole(Charge::Charged),
        }
    }

    /// How much of the window at `now` is used at least, by the vendor's own count. `None` when the figure
    /// says nothing about it: it counts something else, or for a time that does not fit.
    ///
    /// What was used since a moment inside the window was used in the window. What is left until its end or
    /// later is all that is left of the window. Nothing else follows from a figure with bounds.
    pub fn reported(&self, figure: &Figure, now: Timestamp) -> Result<Option<u64>, QuotaError> {
        let is_counted = match self.unit {
            Unit::Messages => true,
            Unit::Recipients => figure.counted == Counted::Emails,
            Unit::Bytes | Unit::Cost => false,
        };
        // Of a provider as a whole, one account says too little.
        if !is_counted || matches!(self.owner, LimitOwner::Provider(_)) || !self.follows_vendor() {
            return Ok(None);
        }
        let window = self.period.window(now)?;
        let (used, left) = match (figure.span, &self.period) {
            (Span::Rolling24Hours, Period::Rolling24Hours)
            | (Span::Day, Period::Day { .. })
            | (
                Span::Month,
                Period::Month { .. }
                | Period::Custom {
                    every: Every::Months(NonZeroU16::MIN),
                    ..
                },
            ) => (true, true),
            (Span::Between { since, until }, period) => (
                since.is_some_and(|since| since >= window.start),
                period.sliding_seconds().is_none()
                    && until.is_some_and(|until| until >= window.next_reset),
            ),
            _ => (false, false),
        };
        let used = figure.used.filter(|_| used);
        let left = figure.left.filter(|_| left);
        let used = used.max(left.map(|left| self.cap.saturating_sub(left)));
        Ok(used.map(|used| used.min(MOST_REPORTED.max(self.cap))))
    }

    /// Spending until the end of the month at the pace since `since`. `None` in its first day.
    pub fn project(
        &self,
        spent: u64,
        since: Timestamp,
        now: Timestamp,
    ) -> Result<Option<Projection>, QuotaError> {
        let window = self.period.window(now)?;
        let elapsed = now.since(since.max(window.start));
        if elapsed.as_secs() < PROJECTION_MIN_SECONDS {
            return Ok(None);
        }
        let elapsed = elapsed.as_micros();
        let left = window.next_reset.since(now).as_micros();
        let more = u128::from(spent) * left / elapsed;
        let total = spent.saturating_add(u64::try_from(more).unwrap_or(u64::MAX));
        let reached_at = if spent >= self.cap {
            Some(now)
        } else if total < self.cap {
            None
        } else {
            let wait = u128::from(self.cap - spent) * elapsed / u128::from(spent.max(1));
            let wait = i64::try_from(wait).ok();
            wait.and_then(|wait| now.as_micros().checked_add(wait))
                .map(Timestamp::from_micros)
        };
        Ok(Some(Projection {
            spent: total,
            reached_at,
        }))
    }

    /// When the limit runs out if use continues at the recent pace. `None` when there are fewer
    /// than 20 attempts or less than 5 minutes to go by.
    ///
    /// For sliding windows this is the earliest moment, since use that expires on the way is
    /// ignored.
    pub fn forecast(
        &self,
        now: Timestamp,
        usage: Usage,
        recent: RecentUse,
    ) -> Result<Option<Forecast>, QuotaError> {
        let window = self.period.window(now)?;
        let remaining = self.remaining(usage);
        if remaining == 0 {
            return Ok(Some(Forecast::ExhaustedAt(now)));
        }
        let elapsed = now.since(recent.since);
        if recent.attempts < FORECAST_MIN_ATTEMPTS
            || elapsed.as_secs() < FORECAST_MIN_SECONDS
            || recent.amount == 0
        {
            return Ok(None);
        }
        let amount = u128::from(recent.amount);
        let micros = (u128::from(remaining) * elapsed.as_micros()).div_ceil(amount);
        let at = i64::try_from(micros)
            .ok()
            .and_then(|micros| now.as_micros().checked_add(micros))
            .map(Timestamp::from_micros);
        let sustained = match self.period.sliding_seconds() {
            Some(seconds) => {
                let length = u128::from(seconds.unsigned_abs()) * 1_000_000;
                amount.saturating_mul(length)
                    <= u128::from(self.open_to_us(usage)).saturating_mul(elapsed.as_micros())
            }
            None => at.is_some_and(|at| at >= window.next_reset),
        };
        Ok(Some(match at {
            Some(at) if !sustained => Forecast::ExhaustedAt(at),
            _ => Forecast::WithinCap,
        }))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const PER_MESSAGE: ChargingRule = ChargingRule {
        basis: ChargeBasis::PerMessage,
        rejected: Charge::Free,
        failed: Charge::Free,
    };
    const PER_RECIPIENT: ChargingRule = ChargingRule {
        basis: ChargeBasis::PerRecipient,
        ..PER_MESSAGE
    };

    fn at(text: &str) -> Timestamp {
        Timestamp::from_micros(text.parse::<jiff::Timestamp>().unwrap().as_microsecond())
    }

    fn period(json: &str) -> Period {
        serde_json::from_str(json).unwrap()
    }

    fn daily(zone: &str, time: &str) -> Period {
        Period::Day {
            zone: zone.parse().unwrap(),
            at: time.parse().unwrap(),
        }
    }

    fn monthly(zone: &str, day: u8, time: &str) -> Period {
        Period::Month {
            zone: zone.parse().unwrap(),
            day: day.try_into().unwrap(),
            at: time.parse().unwrap(),
        }
    }

    #[track_caller]
    fn assert_window(period: &Period, now: &str, start: &str, reset: &str) {
        let window = period.window(at(now)).unwrap();
        assert_eq!(
            (window.start(), window.next_reset()),
            (at(start), at(reset))
        );
        assert_eq!(window.bucket(), window.start());
    }

    fn limit(unit: Unit, cap: u64, period: Period) -> Limit {
        let account = AccountId::new(Timestamp::from_micros(0), [1; 10]);
        let id = LimitId::new(Timestamp::from_micros(0), [2; 10]);
        Limit::new(id, LimitOwner::Account(account), unit, cap, period).unwrap()
    }

    #[test]
    fn a_skipped_reset_time_moves_past_the_gap() {
        // New York jumped from 02:00 to 03:00 on 8 March 2026.
        let period = daily("America/New_York", "02:30");
        assert_window(
            &period,
            "2026-03-08T07:29:59Z",
            "2026-03-07T07:30:00Z",
            "2026-03-08T07:30:00Z",
        );
        assert_window(
            &period,
            "2026-03-08T07:30:00Z",
            "2026-03-08T07:30:00Z",
            "2026-03-09T06:30:00Z",
        );
    }

    #[test]
    fn a_repeated_reset_time_resets_once_at_the_first() {
        // New York repeated 01:00 to 02:00 on 1 November 2026.
        let period = daily("America/New_York", "01:30");
        assert_window(
            &period,
            "2026-11-01T05:30:00Z",
            "2026-11-01T05:30:00Z",
            "2026-11-02T06:30:00Z",
        );
        assert_window(
            &period,
            "2026-11-01T06:30:00Z",
            "2026-11-01T05:30:00Z",
            "2026-11-02T06:30:00Z",
        );
    }

    #[test]
    fn a_local_day_that_never_happened_leaves_no_empty_window() {
        let period = daily("Pacific/Apia", "00:00");
        assert_window(
            &period,
            "2011-12-30T09:59:59Z",
            "2011-12-29T10:00:00Z",
            "2011-12-30T10:00:00Z",
        );
        assert_window(
            &period,
            "2011-12-30T10:00:00Z",
            "2011-12-30T10:00:00Z",
            "2011-12-31T10:00:00Z",
        );
    }

    #[test]
    fn a_month_shorter_than_the_reset_day_resets_on_its_last_day() {
        let period = monthly("UTC", 31, "00:00");
        assert_window(
            &period,
            "2026-02-27T12:00:00Z",
            "2026-01-31T00:00:00Z",
            "2026-02-28T00:00:00Z",
        );
        assert_window(
            &period,
            "2026-03-01T00:00:00Z",
            "2026-02-28T00:00:00Z",
            "2026-03-31T00:00:00Z",
        );
        assert_window(
            &period,
            "2028-02-29T00:00:00Z",
            "2028-02-29T00:00:00Z",
            "2028-03-31T00:00:00Z",
        );
    }

    #[test]
    fn a_week_starts_on_the_configured_local_day() {
        let week = |starts_on| Period::Week {
            zone: "Asia/Jakarta".parse().unwrap(),
            starts_on,
            at: "00:00".parse().unwrap(),
        };
        // 2026-12-27T17:00Z is Monday 28 December 00:00 in Jakarta.
        assert_window(
            &week(Weekday::Monday),
            "2026-12-27T17:00:00Z",
            "2026-12-27T17:00:00Z",
            "2027-01-03T17:00:00Z",
        );
        assert_window(
            &week(Weekday::Sunday),
            "2026-12-27T17:00:00Z",
            "2026-12-26T17:00:00Z",
            "2027-01-02T17:00:00Z",
        );
    }

    #[test]
    fn custom_periods_keep_their_rhythm_on_both_sides_of_the_first_reset() {
        let fortnight = period(
            r#"{"kind":"custom","zone":"UTC","first":"2026-01-10","at":"06:00:00","every":{"days":14}}"#,
        );
        assert_window(
            &fortnight,
            "2026-01-24T05:59:59Z",
            "2026-01-10T06:00:00Z",
            "2026-01-24T06:00:00Z",
        );
        assert_window(
            &fortnight,
            "2026-01-01T00:00:00Z",
            "2025-12-27T06:00:00Z",
            "2026-01-10T06:00:00Z",
        );
        let quarter = period(
            r#"{"kind":"custom","zone":"UTC","first":"2025-11-30","at":"00:00:00","every":{"months":3}}"#,
        );
        assert_window(
            &quarter,
            "2026-02-28T00:00:00Z",
            "2026-02-28T00:00:00Z",
            "2026-05-30T00:00:00Z",
        );
    }

    /// Walks a full year of windows and returns how many there were.
    fn walk_year(period: &Period, from: &str) -> usize {
        let mut now = at(from);
        let end = now.plus(std::time::Duration::from_secs(366 * 86_400));
        let mut count = 0;
        while now < end {
            let window = period.window(now).unwrap();
            assert!(window.start() <= now && now < window.next_reset());
            let last = Timestamp::from_micros(window.next_reset().as_micros() - 1);
            assert_eq!(period.window(last).unwrap(), window, "{period:?}");
            let next = period.window(window.next_reset()).unwrap();
            assert_eq!(next.start(), window.next_reset(), "{period:?}");
            now = window.next_reset();
            count += 1;
        }
        count
    }

    #[test]
    fn windows_cover_a_year_without_gaps_or_overlaps() {
        for zone in [
            "America/New_York",
            "Asia/Jakarta",
            "Australia/Lord_Howe",
            "UTC",
        ] {
            for time in ["00:00", "01:45", "02:00", "02:15", "02:30", "23:59:59"] {
                let days = walk_year(&daily(zone, time), "2026-01-01T12:00:00Z");
                assert!((366..=367).contains(&days), "{zone} {time}: {days}");
                for day in [1, 29, 30, 31] {
                    let months = walk_year(&monthly(zone, day, time), "2026-01-15T12:00:00Z");
                    assert!((12..=13).contains(&months), "{zone} {day}: {months}");
                }
                for starts_on in Weekday::ALL {
                    let week = Period::Week {
                        zone: zone.parse().unwrap(),
                        starts_on: *starts_on,
                        at: time.parse().unwrap(),
                    };
                    let weeks = walk_year(&week, "2026-01-01T12:00:00Z");
                    assert!((53..=54).contains(&weeks));
                }
            }
        }
        assert_eq!(walk_year(&Period::Hour, "2026-01-01T00:00:00Z"), 366 * 24);
    }

    fn any_zone() -> impl Strategy<Value = Zone> {
        prop::sample::select(vec![
            "America/New_York",
            "Asia/Jakarta",
            "Australia/Lord_Howe",
            "Pacific/Apia",
            "Africa/Casablanca",
        ])
        .prop_map(|name| name.parse().unwrap())
    }

    fn any_period() -> impl Strategy<Value = Period> {
        let time = (0_i8..24, 0_i8..60).prop_map(|(h, m)| Time::new(h, m, 0, 0).unwrap());
        let count = (1_u16..400).prop_map(|n| NonZeroU16::new(n).unwrap());
        prop_oneof![
            Just(Period::Second),
            Just(Period::Minute),
            (any_zone(), time.clone()).prop_map(|(zone, at)| Period::Day { zone, at }),
            (any_zone(), 1_u8..=31, time.clone()).prop_map(|(zone, day, at)| Period::Month {
                zone,
                day: day.try_into().unwrap(),
                at
            }),
            (any_zone(), 0_i32..20_000, time, count, any::<bool>()).prop_map(
                |(zone, offset, at, n, months)| Period::Custom {
                    zone,
                    first: date(1990, 1, 31)
                        .checked_add(jiff::Span::new().days(offset))
                        .unwrap(),
                    at,
                    every: if months {
                        Every::Months(n)
                    } else {
                        Every::Days(n)
                    },
                }
            ),
        ]
    }

    proptest! {
        #[test]
        fn every_moment_is_in_exactly_one_window(period in any_period(), micros in 0_i64..4_000_000_000_000_000) {
            let now = Timestamp::from_micros(micros);
            let window = period.window(now).unwrap();
            prop_assert!(window.start() <= now && now < window.next_reset());
            prop_assert_eq!(period.window(window.start()).unwrap(), window);
            prop_assert_eq!(period.window(window.next_reset()).unwrap().start(), window.next_reset());
        }

        #[test]
        fn sliding_sums_include_all_use_inside_the_window(
            seconds in 1_u32..=366 * 86_400,
            micros in 0_i64..4_000_000_000_000_000,
            back in 0.0_f64..1.0,
        ) {
            let period = Period::Sliding { length: seconds.try_into().unwrap() };
            let now = Timestamp::from_micros(micros);
            let used = Timestamp::from_micros(micros - (back * f64::from(seconds) * 1e6) as i64);
            let bucket = period.window(used).unwrap().bucket();
            let window = period.window(now).unwrap();
            prop_assert!(window.buckets().contains(&bucket));
            prop_assert!(window.bucket() <= now && now < window.next_reset());
        }

        #[test]
        fn reservations_never_exceed_the_cap(cap in 1_u64..1000, amounts in prop::collection::vec(1_u64..200, 0..50)) {
            let limit = limit(Unit::Messages, cap, Period::Hour);
            let mut usage = Usage::default();
            for amount in amounts {
                if limit.fits(amount, usage) {
                    usage.reserved += amount;
                }
            }
            prop_assert!(usage.reserved <= cap);
        }

        #[test]
        fn no_more_is_free_than_either_side_says(
            cap in 2_u64..1000, consumed in 0_u64..1500, reserved in 0_u64..100, figure in 0_u64..2000, used in any::<bool>(),
            kept in 0_u64..1000,
        ) {
            let limit = limit(Unit::Messages, cap, Period::Hour).keeping(kept % cap).unwrap();
            let ours = Usage { consumed, reserved, elsewhere: 0 };
            let window = Period::Hour.window(Timestamp::from_micros(0)).unwrap();
            let figure = Figure {
                span: Span::Between { since: Some(window.start()), until: Some(window.next_reset()) },
                counted: Counted::Emails,
                used: used.then_some(figure),
                left: (!used).then_some(figure),
            };
            let reported = limit.reported(&figure, Timestamp::from_micros(0)).unwrap().unwrap();
            let after = Usage { elsewhere: reported.saturating_sub(consumed), ..ours };
            prop_assert!(limit.remaining(after) <= limit.remaining(ours));
            let vendor_left = figure.left.unwrap_or(cap.saturating_sub(figure.used.unwrap_or(0)));
            prop_assert!(limit.remaining(after) <= vendor_left);
        }

        #[test]
        fn settlement_accounts_for_the_whole_reservation(
            reserved in 1_u64..100, rejected in 0_u32..150, failed in 0_u32..150,
            outcome in prop::sample::select(AttemptOutcome::ALL),
            rejected_charge in prop::sample::select(Charge::ALL),
            failed_charge in prop::sample::select(Charge::ALL),
            basis in prop::sample::select(ChargeBasis::ALL),
            unit in prop::sample::select(&Unit::ALL[..3]),
        ) {
            let charging = ChargingRule { basis, rejected: rejected_charge, failed: failed_charge };
            let (consumed, released) = match limit(unit, 1000, Period::Hour)
                .settle(reserved, outcome, Refused { rejected, failed, of: reserved as u32 }, charging)
            {
                Settlement::Commit { consumed, released } => (consumed, released),
                Settlement::Release { released } => (0, released),
                Settlement::Hold { consumed } => (consumed, 0),
            };
            prop_assert_eq!(consumed + released, reserved);
            if matches!(outcome, AttemptOutcome::Accepted | AttemptOutcome::Unknown) {
                prop_assert_eq!(released, 0);
            }
            if outcome == AttemptOutcome::PreSubmissionFailure {
                prop_assert_eq!(consumed, 0);
            }
        }
    }

    #[test]
    fn a_partial_result_releases_only_what_the_vendor_does_not_charge() {
        let refused = Refused {
            rejected: 2,
            failed: 3,
            of: 10,
        };
        let settle = |unit, charging| {
            limit(unit, 100, Period::Hour).settle(10, AttemptOutcome::Partial, refused, charging)
        };
        assert_eq!(
            settle(Unit::Recipients, PER_MESSAGE),
            Settlement::Commit {
                consumed: 5,
                released: 5
            }
        );
        let rejected_costs = ChargingRule {
            rejected: Charge::Charged,
            ..PER_RECIPIENT
        };
        assert_eq!(
            settle(Unit::Messages, rejected_costs),
            Settlement::Commit {
                consumed: 7,
                released: 3
            }
        );
        assert_eq!(
            settle(Unit::Bytes, PER_RECIPIENT),
            Settlement::Commit {
                consumed: 10,
                released: 0
            }
        );
    }

    #[test]
    fn unknown_is_held_and_refusals_follow_the_vendor() {
        let limit = limit(Unit::Messages, 100, Period::Hour);
        let settle = |outcome, charging| limit.settle(1, outcome, Refused::default(), charging);
        assert_eq!(
            settle(AttemptOutcome::Unknown, PER_MESSAGE),
            Settlement::Hold { consumed: 1 }
        );
        let failures_cost = ChargingRule {
            failed: Charge::Charged,
            ..PER_MESSAGE
        };
        assert_eq!(
            settle(AttemptOutcome::Throttled, failures_cost),
            Settlement::Commit {
                consumed: 1,
                released: 0
            }
        );
        assert_eq!(
            settle(AttemptOutcome::PermanentRejection, failures_cost),
            Settlement::Release { released: 1 }
        );
    }

    #[test]
    fn a_message_costs_what_the_owner_of_the_limit_counts() {
        let load = Load {
            recipients: 7,
            bytes: 2048,
            price: None,
        };
        let vendor = limit(Unit::Messages, 100, Period::Hour);
        assert_eq!(vendor.demand(load, PER_RECIPIENT), 7);
        assert_eq!(vendor.demand(load, PER_MESSAGE), 1);
        assert_eq!(
            limit(Unit::Bytes, 9999, Period::Hour).demand(load, PER_RECIPIENT),
            2048
        );
        let workspace = WorkspaceId::new(Timestamp::from_micros(0), [1; 10]);
        let own = Limit::new(
            vendor.id(),
            LimitOwner::Workspace(workspace),
            Unit::Messages,
            100,
            Period::Hour,
        )
        .unwrap();
        assert_eq!(own.demand(load, PER_RECIPIENT), 1);
    }

    fn budget(cap: u64) -> Limit {
        let id = LimitId::new(Timestamp::from_micros(0), [2; 10]);
        let owner = LimitOwner::Workspace(WorkspaceId::new(Timestamp::from_micros(0), [1; 10]));
        let budget = Budget {
            currency: "USD".parse().unwrap(),
            stops: vec![MessageClass::Marketing],
        };
        Limit::budget(id, owner, cap, monthly("UTC", 1, "00:00"), budget).unwrap()
    }

    #[test]
    fn a_budget_counts_the_price_of_what_is_charged() {
        let budget = budget(1_000_000);
        let load = |currency: &str| Load {
            recipients: 10,
            bytes: 2048,
            price: Some(Cost {
                micros: 400,
                currency: currency.parse().unwrap(),
            }),
        };
        assert_eq!(budget.demand(load("USD"), PER_RECIPIENT), 4000);
        assert_eq!(budget.demand(load("USD"), PER_MESSAGE), 400);
        assert_eq!(budget.demand(load("EUR"), PER_RECIPIENT), 0);
        let refused = Refused {
            rejected: 1,
            failed: 2,
            of: 10,
        };
        assert_eq!(
            budget.settle(4000, AttemptOutcome::Partial, refused, PER_RECIPIENT),
            Settlement::Commit {
                consumed: 2800,
                released: 1200
            }
        );
        assert!(budget.stops(MessageClass::Marketing) && !budget.stops(MessageClass::Otp));
    }

    #[test]
    fn a_month_is_projected_from_what_was_spent_in_it() {
        let budget = budget(3000);
        let project = |spent, since: &str, now: &str| {
            let projection = budget.project(spent, at(since), at(now)).unwrap();
            projection.map(|p| (p.spent, p.reached_at))
        };
        let june = "2026-06-01T00:00:00Z";
        assert_eq!(project(100, june, "2026-06-01T23:59:59Z"), None);
        assert_eq!(
            project(500, june, "2026-06-11T00:00:00Z"),
            Some((1500, None))
        );
        let reached = Some(at("2026-06-16T00:00:00Z"));
        assert_eq!(
            project(2000, june, "2026-06-11T00:00:00Z"),
            Some((6000, reached))
        );
        // It was made on the sixth. The days before say nothing.
        let late = project(500, "2026-06-06T00:00:00Z", "2026-06-11T00:00:00Z");
        assert_eq!(late, Some((2500, None)));
        let now = at("2026-06-11T00:00:00Z");
        assert_eq!(
            project(3000, june, "2026-06-11T00:00:00Z").unwrap().1,
            Some(now)
        );
    }

    #[test]
    fn a_figure_counts_only_for_a_window_that_it_covers() {
        let day = limit(Unit::Messages, 100, daily("Europe/Berlin", "00:00"));
        let rolling = limit(Unit::Messages, 100, Period::Rolling24Hours);
        let now = at("2026-06-01T12:00:00Z");
        let figure = |span| Figure {
            span,
            counted: Counted::Requests,
            used: Some(70),
            left: Some(10),
        };
        let reported = |limit: &Limit, span| limit.reported(&figure(span), now).unwrap();
        let utc_day = Span::Between {
            since: Some(at("2026-06-01T00:00:00Z")),
            until: Some(at("2026-06-02T00:00:00Z")),
        };
        // The day of Berlin began two hours earlier, and ends earlier.
        assert_eq!(reported(&day, utc_day), Some(90));
        assert_eq!(reported(&rolling, utc_day), Some(70));
        assert_eq!(reported(&rolling, Span::Rolling24Hours), Some(90));
        assert_eq!(reported(&day, Span::Rolling24Hours), None);
        // Yesterday's count, and a minute that is over long before the day.
        let old = Span::Between {
            since: Some(at("2026-05-31T00:00:00Z")),
            until: Some(at("2026-06-01T12:01:00Z")),
        };
        assert_eq!(reported(&day, old), None);
        // Requests are not recipients.
        let recipients = limit(Unit::Recipients, 100, Period::Rolling24Hours);
        assert_eq!(reported(&recipients, Span::Rolling24Hours), None);
    }

    #[test]
    fn a_forecast_needs_data_and_respects_the_reset() {
        let limit = limit(Unit::Messages, 1000, daily("UTC", "00:00"));
        let now = at("2026-06-01T12:00:00Z");
        let recent = |attempts, amount| RecentUse {
            since: at("2026-06-01T11:00:00Z"),
            amount,
            attempts,
        };
        let usage = Usage {
            consumed: 600,
            reserved: 100,
            elsewhere: 0,
        };
        let forecast = |usage, recent| limit.forecast(now, usage, recent).unwrap();
        assert_eq!(forecast(usage, recent(19, 100)), None);
        assert_eq!(
            forecast(
                usage,
                RecentUse {
                    since: at("2026-06-01T11:59:00Z"),
                    ..recent(50, 50)
                }
            ),
            None
        );
        assert_eq!(
            forecast(usage, recent(100, 100)),
            Some(Forecast::ExhaustedAt(at("2026-06-01T15:00:00Z")))
        );
        assert_eq!(forecast(usage, recent(20, 20)), Some(Forecast::WithinCap));
        let full = Usage {
            consumed: 1000,
            ..Usage::default()
        };
        assert_eq!(
            forecast(full, recent(0, 0)),
            Some(Forecast::ExhaustedAt(now))
        );
    }

    #[test]
    fn a_sliding_forecast_compares_the_pace_with_the_cap() {
        let limit = limit(Unit::Messages, 2400, Period::Rolling24Hours);
        let now = at("2026-06-01T12:00:00Z");
        let recent = |amount| RecentUse {
            since: at("2026-06-01T11:00:00Z"),
            amount,
            attempts: 100,
        };
        let usage = Usage {
            consumed: 2200,
            ..Usage::default()
        };
        assert_eq!(
            limit.forecast(now, usage, recent(100)).unwrap(),
            Some(Forecast::WithinCap)
        );
        assert_eq!(
            limit.forecast(now, usage, recent(200)).unwrap(),
            Some(Forecast::ExhaustedAt(at("2026-06-01T13:00:00Z")))
        );
    }

    #[test]
    fn stored_forms_are_validated_and_round_trip() {
        for bad in [
            r#"{"kind":"day","zone":"Mars/Olympus","at":"00:00:00"}"#,
            r#"{"kind":"day","zone":"Etc/Unknown","at":"00:00:00"}"#,
            r#"{"kind":"day","zone":"+07:00","at":"00:00:00"}"#,
            r#"{"kind":"day","zone":"UTC","at":"25:00:00"}"#,
            r#"{"kind":"month","zone":"UTC","day":0,"at":"00:00:00"}"#,
            r#"{"kind":"month","zone":"UTC","day":32,"at":"00:00:00"}"#,
            r#"{"kind":"custom","zone":"UTC","first":"2026-01-01","at":"00:00:00","every":{"days":0}}"#,
            r#"{"kind":"sliding","length":0}"#,
            r#"{"kind":"day","zone":"UTC","at":"00:00:00","surprise":1}"#,
        ] {
            assert!(serde_json::from_str::<Period>(bad).is_err(), "{bad}");
        }
        for good in [
            r#"{"kind":"month","zone":"America/New_York","day":31,"at":"02:30:00"}"#,
            r#"{"kind":"week","zone":"Asia/Jakarta","starts_on":"sunday","at":"00:00:00"}"#,
            r#"{"kind":"rolling_24_hours"}"#,
            r#"{"kind":"sliding","length":600}"#,
        ] {
            assert_eq!(serde_json::to_string(&period(good)).unwrap(), good);
        }
        let mut stored = serde_json::to_value(limit(Unit::Messages, 5, Period::Hour)).unwrap();
        assert!(serde_json::from_value::<Limit>(stored.clone()).is_ok());
        stored["cap"] = 0.into();
        assert!(serde_json::from_value::<Limit>(stored).is_err());
    }

    #[test]
    fn owner_columns_agree_with_the_json_form() {
        let now = Timestamp::from_micros(0);
        for owner in [
            LimitOwner::Account(AccountId::new(now, [1; 10])),
            LimitOwner::Provider("resend".parse().unwrap()),
            LimitOwner::QuotaGroup(QuotaGroupId::new(now, [1; 10])),
            LimitOwner::Workspace(WorkspaceId::new(now, [1; 10])),
            LimitOwner::Project(ProjectId::new(now, [1; 10])),
            LimitOwner::Credential(CredentialId::new(now, [1; 10])),
        ] {
            assert_eq!(
                LimitOwner::from_parts(owner.kind(), &owner.id()).as_ref(),
                Ok(&owner)
            );
            let json = serde_json::json!({"kind": owner.kind(), "id": owner.id()});
            assert_eq!(serde_json::to_value(&owner).unwrap(), json);
        }
        let account = AccountId::new(now, [1; 10]).to_string();
        assert!(LimitOwner::from_parts("workspace", &account).is_err());
        assert!("Resend".parse::<Provider>().is_err());
        assert!("".parse::<Provider>().is_err());
    }

    #[test]
    fn times_beyond_the_calendar_are_an_error() {
        for micros in [i64::MIN, i64::MAX] {
            for period in [
                Period::Second,
                Period::Rolling24Hours,
                daily("UTC", "00:00"),
            ] {
                let window = period.window(Timestamp::from_micros(micros));
                assert_eq!(window, Err(QuotaError::TimeOutOfRange));
            }
        }
    }

    proptest! {
        #[test]
        fn another_window_never_gives_capacity_back_and_counts_nothing_twice(
            periods in prop::collection::vec(any_period(), 2..6),
            uses in prop::collection::vec((0..100_000_i64, 1..50_u64), 0..20),
        ) {
            let now = at("2026-03-08T07:30:00Z");
            let mut buckets = std::collections::BTreeMap::<Timestamp, u64>::new();
            for (seconds_ago, amount) in uses {
                let then = Timestamp::from_micros(now.as_micros() - seconds_ago * MICROS_PER_SECOND);
                *buckets.entry(periods[0].window(then).unwrap().bucket()).or_default() += amount;
            }
            let total: u64 = buckets.values().sum();
            let used = |buckets: &std::collections::BTreeMap<Timestamp, u64>, window: Window| {
                buckets.range(window.buckets()).map(|(_, amount)| amount).sum::<u64>()
            };
            for pair in periods.windows(2) {
                let (old, new) = (pair[0].window(now).unwrap(), pair[1].window(now).unwrap());
                let before = used(&buckets, old);
                let moving: Vec<_> = buckets.keys().copied().filter(|b| old.moves(*b, new)).collect();
                for bucket in moving {
                    let amount = buckets.remove(&bucket).unwrap();
                    *buckets.entry(new.bucket()).or_default() += amount;
                }
                prop_assert!(used(&buckets, new) >= before);
                prop_assert_eq!(buckets.values().sum::<u64>(), total);
            }
        }
    }
}
