//! What is measured. `docs/metrics.md` defines every entry in words.

/// An enum whose variants have a stable code.
macro_rules! codes {
    ($($(#[$meta:meta])* $name:ident { $($(#[$variant_meta:meta])* $variant:ident = $code:literal,)+ })+) => {$(
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name { $($(#[$variant_meta])* $variant,)+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code,)+ }
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::catalogue::UnknownCode;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                let mut all = Self::ALL.iter().copied();
                all.find(|one| one.as_str() == text).ok_or($crate::catalogue::UnknownCode)
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }
    )+};
}
pub(crate) use codes;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown code")]
pub struct UnknownCode;

codes! {
    /// What numbers can be filtered and grouped by. Every one has a limited number of values.
    Dimension {
        Workspace = "workspace",
        Project = "project",
        Environment = "environment",
        Class = "class",
        Ingress = "ingress",
        Provider = "provider",
        Account = "account",
        /// Of an attempt, or the state a recipient reached.
        Outcome = "outcome",
    }

    Unit {
        Messages = "messages",
        Recipients = "recipients",
        Attempts = "attempts",
        MessagesPerMinute = "messages_per_minute",
        RecipientsPerMinute = "recipients_per_minute",
        AttemptsPerMinute = "attempts_per_minute",
        /// From 0 to 1.
        Ratio = "ratio",
        Milliseconds = "milliseconds",
    }

    /// How messages came in.
    Ingress {
        Smtp = "smtp",
        Rest = "rest",
        Connector = "connector",
        Test = "test",
        /// Mail of the gateway about its own trouble.
        Alert = "alert",
    }

    Count {
        AcceptedMessages = "accepted_messages",
        /// The accepted messages that repeat an earlier one.
        ReplayedMessages = "replayed_messages",
        AcceptedRecipients = "accepted_recipients",
        /// Every state a recipient reached; group by outcome.
        RecipientOutcomes = "recipient_outcomes",
        ProviderAccepted = "provider_accepted",
        Delivered = "delivered",
        Bounces = "bounces",
        Complaints = "complaints",
        UnknownRecipients = "unknown_recipients",
        Attempts = "attempts",
        Throttles = "throttles",
        UnknownAttempts = "unknown_attempts",
        Retries = "retries",
        /// The retries that went to another account.
        Fallbacks = "fallbacks",
    }

    Ratio {
        DeliveryRate = "delivery_rate",
        BounceRate = "bounce_rate",
        ComplaintRate = "complaint_rate",
        AttemptSuccessRate = "attempt_success_rate",
        ThrottleRate = "throttle_rate",
        UnknownRate = "unknown_rate",
        RetryRate = "retry_rate",
        FallbackRate = "fallback_rate",
        Availability = "availability",
    }

    Timing {
        /// From the moment a message is due until its attempt starts. Per attempt.
        QueueWait = "queue_wait",
        /// From the start to the end of an attempt. Per attempt.
        AttemptLatency = "attempt_latency",
        /// From the moment a message may be sent until a provider accepted it. Per recipient.
        HandoverTime = "handover_time",
        /// From the moment a message may be sent until the provider says it delivered it. Per recipient.
        DeliveryTime = "delivery_time",
    }

    Quantile {
        P50 = "p50",
        P90 = "p90",
        P95 = "p95",
        P99 = "p99",
    }
}

impl Dimension {
    pub(crate) const COUNT: usize = Self::ALL.len();
}

impl Timing {
    /// As stored. Never reuse a number.
    pub(crate) const fn number(self) -> i64 {
        match self {
            Self::QueueWait => 1,
            Self::AttemptLatency => 2,
            Self::HandoverTime => 3,
            Self::DeliveryTime => 4,
        }
    }
}

impl Quantile {
    pub(crate) const fn fraction(self) -> f64 {
        match self {
            Self::P50 => 0.5,
            Self::P90 => 0.9,
            Self::P95 => 0.95,
            Self::P99 => 0.99,
        }
    }

    /// With fewer samples the quantile is just the largest one.
    const fn min_sample(self) -> u64 {
        match self {
            Self::P50 => 2,
            Self::P90 => 10,
            Self::P95 => 20,
            Self::P99 => 100,
        }
    }
}

/// What is stored, by the number it has there. Never reuse a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Counter {
    Messages = 1,
    ReplayedMessages = 2,
    Submitted = 3,
    /// Recipients that reached the state in `outcome`.
    Reached = 4,
    Attempts = 5,
    /// Recipients that attempts tried to send to.
    Tried = 6,
    /// Recipients that attempts got accepted.
    HandedOver = 7,
    Retries = 8,
    Fallbacks = 9,
    /// Events with a dimension value beyond the limit.
    Folded = 10,
}

/// A stored counter, narrowed to some outcomes. No outcomes stand for all.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Selector {
    pub counter: Counter,
    pub outcomes: &'static [&'static str],
    /// Only through accounts that report deliveries.
    pub reporting: bool,
}

const fn all(counter: Counter) -> Selector {
    some(counter, &[])
}

const fn some(counter: Counter, outcomes: &'static [&'static str]) -> Selector {
    Selector {
        counter,
        outcomes,
        reporting: false,
    }
}

const fn reported(outcomes: &'static [&'static str]) -> Selector {
    Selector {
        counter: Counter::Reached,
        outcomes,
        reporting: true,
    }
}

/// The provider answered and took the sign-in. What it answered is another question.
const ANSWERED: &[&str] = &[
    "accepted",
    "partial",
    "transient_rejection",
    "throttled",
    "quota_exhausted",
    "permanent_rejection",
    "policy_denied",
];

impl Count {
    pub(crate) const fn selector(self) -> Selector {
        match self {
            Self::AcceptedMessages => all(Counter::Messages),
            Self::ReplayedMessages => all(Counter::ReplayedMessages),
            Self::AcceptedRecipients => all(Counter::Submitted),
            Self::RecipientOutcomes => all(Counter::Reached),
            Self::ProviderAccepted => some(Counter::Reached, &["provider_accepted"]),
            Self::Delivered => some(Counter::Reached, &["delivered"]),
            Self::Bounces => some(Counter::Reached, &["bounced"]),
            Self::Complaints => some(Counter::Reached, &["complained"]),
            Self::UnknownRecipients => some(Counter::Reached, &["unknown"]),
            Self::Attempts => all(Counter::Attempts),
            Self::Throttles => some(Counter::Attempts, &["throttled"]),
            Self::UnknownAttempts => some(Counter::Attempts, &["unknown"]),
            Self::Retries => all(Counter::Retries),
            Self::Fallbacks => all(Counter::Fallbacks),
        }
    }
}

impl Ratio {
    /// Numerator and denominator, always in the same unit.
    pub(crate) const fn selectors(self) -> (Selector, Selector) {
        let attempts = all(Counter::Attempts);
        match self {
            Self::DeliveryRate => (reported(&["delivered"]), reported(&["provider_accepted"])),
            Self::BounceRate => (reported(&["bounced"]), reported(&["provider_accepted"])),
            Self::ComplaintRate => (reported(&["complained"]), reported(&["delivered"])),
            Self::AttemptSuccessRate => {
                (some(Counter::Attempts, &["accepted", "partial"]), attempts)
            }
            Self::ThrottleRate => (some(Counter::Attempts, &["throttled"]), attempts),
            Self::UnknownRate => (some(Counter::Attempts, &["unknown"]), attempts),
            Self::RetryRate => (all(Counter::Retries), attempts),
            Self::FallbackRate => (all(Counter::Fallbacks), attempts),
            Self::Availability => (some(Counter::Attempts, ANSWERED), attempts),
        }
    }
}

/// What a query asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Measure {
    Count(Count),
    /// The mean over the part of the time for which there is data.
    PerMinute(Count),
    Ratio(Ratio),
    Quantile(Timing, Quantile),
}

impl Measure {
    pub fn all() -> impl Iterator<Item = Self> {
        let counts = Count::ALL.iter().copied();
        let timings = Timing::ALL.iter().copied();
        (counts.clone().map(Self::Count))
            .chain(counts.map(Self::PerMinute))
            .chain(Ratio::ALL.iter().copied().map(Self::Ratio))
            .chain(timings.flat_map(|timing| {
                let quantiles = Quantile::ALL.iter();
                quantiles.map(move |quantile| Self::Quantile(timing, *quantile))
            }))
    }

    pub fn code(self) -> String {
        match self {
            Self::Count(count) => count.as_str().to_owned(),
            Self::PerMinute(count) => format!("{}_per_minute", count.as_str()),
            Self::Ratio(ratio) => ratio.as_str().to_owned(),
            Self::Quantile(timing, quantile) => {
                format!("{}_{}", timing.as_str(), quantile.as_str())
            }
        }
    }

    pub const fn unit(self) -> Unit {
        match self {
            Self::Count(count) => match count.selector().counter {
                Counter::Messages | Counter::ReplayedMessages => Unit::Messages,
                Counter::Submitted | Counter::Reached | Counter::Tried | Counter::HandedOver => {
                    Unit::Recipients
                }
                Counter::Attempts | Counter::Retries | Counter::Fallbacks | Counter::Folded => {
                    Unit::Attempts
                }
            },
            Self::PerMinute(count) => match Self::Count(count).unit() {
                Unit::Messages => Unit::MessagesPerMinute,
                Unit::Recipients => Unit::RecipientsPerMinute,
                _ => Unit::AttemptsPerMinute,
            },
            Self::Ratio(_) => Unit::Ratio,
            Self::Quantile(..) => Unit::Milliseconds,
        }
    }

    /// The least sample that a value is given for, whatever the query asks.
    pub(crate) const fn min_sample(self) -> u64 {
        match self {
            Self::Count(_) | Self::PerMinute(_) => 0,
            Self::Ratio(_) => 1,
            Self::Quantile(_, quantile) => quantile.min_sample(),
        }
    }

    /// Whether the numbers can be told apart by this dimension. A message has no account yet when it is
    /// accepted, and a share of the outcomes that has itself only one outcome says nothing.
    pub(crate) const fn has(self, dimension: Dimension) -> bool {
        match (self, dimension) {
            (Self::Ratio(_), Dimension::Outcome) => false,
            (
                Self::Count(count) | Self::PerMinute(count),
                Dimension::Provider | Dimension::Account | Dimension::Outcome,
            ) => !matches!(
                count.selector().counter,
                Counter::Messages | Counter::ReplayedMessages | Counter::Submitted
            ),
            _ => true,
        }
    }
}

impl std::str::FromStr for Measure {
    type Err = UnknownCode;

    fn from_str(text: &str) -> Result<Self, UnknownCode> {
        let mut all = Self::all();
        all.find(|measure| measure.code() == text)
            .ok_or(UnknownCode)
    }
}

impl serde::Serialize for Measure {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.code())
    }
}
