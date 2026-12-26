//! Schemas of the domain's policy document and quota period, which know nothing about OpenAPI. The
//! contract test compares them with documents that the domain wrote.
#![allow(dead_code, reason = "they only describe")]

use utoipa::ToSchema;

use super::{Money, code};

/// `default` applies when no rule matches.
#[derive(ToSchema)]
pub struct PolicyDocument {
    rules: Vec<PolicyRule>,
    #[schema(inline)]
    default: RuleAction,
    pools: Vec<PolicyPool>,
    limits: PolicyLimits,
    sampling: Option<PolicySampling>,
}

#[derive(ToSchema)]
pub struct PolicyRule {
    name: String,
    when: RuleCondition,
    #[schema(inline)]
    action: RuleAction,
}

#[derive(ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum RuleAction {
    /// The identifier of a pool in this document.
    UsePool(String),
    Deny,
    Capture,
}

/// `target` is the identifier of an account or a pool.
#[derive(ToSchema)]
#[schema(rename_all = "snake_case", no_recursion)]
pub enum RuleCondition {
    Always,
    All(Vec<RuleCondition>),
    Any(Vec<RuleCondition>),
    Not(Box<RuleCondition>),
    /// An address, or a domain written as `@example.com`.
    Sender(String),
    RecipientDomain(String),
    Project(String),
    Environment(code::Environment),
    Credential(String),
    Class(code::MessageClass),
    SizeAbove(u64),
    RecipientsAbove(u32),
    /// Local times such as `22:00:00`.
    TimeOfDay {
        zone: String,
        from: String,
        until: String,
    },
    Weekday {
        zone: String,
        #[schema(value_type = Vec<code::Weekday>)]
        days: Vec<String>,
    },
    RemainingQuotaBelow {
        target: String,
        percent: u8,
    },
    Health {
        target: String,
        #[schema(value_type = code::AccountHealth)]
        is: String,
    },
    LatencyAbove {
        target: String,
        millis: u32,
    },
    CostAbove {
        target: String,
        cost: Money,
    },
}

#[derive(ToSchema)]
pub struct PolicyPool {
    /// `pol_` and 26 characters, made by the client.
    id: String,
    name: String,
    #[schema(value_type = code::Strategy)]
    strategy: String,
    members: Vec<PoolMember>,
    fallback: Option<Vec<PoolFallback>>,
}

#[derive(ToSchema)]
pub struct PoolMember {
    /// An account, or another pool of this document.
    target: String,
    /// 1 when left out.
    weight: Option<u16>,
    /// Lower comes first. 0 when left out.
    priority: Option<u16>,
    /// Replaces the price of the account.
    cost: Option<Money>,
}

#[derive(ToSchema)]
pub struct PoolFallback {
    pool: String,
    #[schema(value_type = Vec<code::AttemptOutcome>)]
    on: Vec<String>,
}

#[derive(ToSchema)]
pub struct PolicyLimits {
    /// Null for the default of the settings. So is the next one.
    max_attempts: Option<u32>,
    max_elapsed_seconds: Option<u32>,
    cooldown_seconds: u32,
}

#[derive(ToSchema)]
pub struct PolicySampling {
    min_attempts: Option<u32>,
    window_seconds: Option<u32>,
    max_age_seconds: Option<u32>,
}

/// Calendar periods reset at the local time `at`.
#[derive(ToSchema)]
#[schema(rename_all = "snake_case")]
#[serde(tag = "kind")]
pub enum Period {
    Second,
    Minute,
    Hour,
    Day {
        zone: String,
        at: String,
    },
    Week {
        zone: String,
        #[schema(value_type = code::Weekday)]
        starts_on: String,
        at: String,
    },
    Month {
        zone: String,
        day: u8,
        at: String,
    },
    Custom {
        zone: String,
        /// A date such as `2026-01-31`.
        first: String,
        at: String,
        #[schema(inline)]
        every: Every,
    },
    Sliding {
        /// Seconds.
        length: u32,
    },
    #[schema(rename = "rolling_24_hours")]
    Rolling24Hours,
}

#[derive(ToSchema)]
#[schema(rename_all = "snake_case")]
pub enum Every {
    Days(u16),
    Months(u16),
}
