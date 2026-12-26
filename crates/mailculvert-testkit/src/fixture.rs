//! Valid values with as little text as possible. The same number gives the same identifier.

use std::{error::Error, num::NonZeroU32};

use mailculvert_app::{
    header::{HeaderScanner, Scan},
    ports::{AccountRecord, TransportKind},
    settings::LiveSettings,
    submit::{Envelope, Submitter},
};
use mailculvert_domain::{
    id::{AccountId, CredentialId, LimitId, PolicyId, PoolId, ProjectId, RequestId, WorkspaceId},
    quota::{Limit, LimitOwner, Period, Provider, Unit},
    routing::{
        AccountIdentity, AccountKind, AttemptLimits, Fallback, Member, Policy, PolicyDraft, Pool,
        Sampling, Strategy, Target,
    },
    rules::{Action, Name},
    settings::Settings,
    state::{AccountState, AttemptOutcome},
    submission::{EmailAddress, EnvelopeSender, Environment, MessageClass, Origin, TenantScope},
    time::Timestamp,
};

/// 1 January 2026.
pub const START: Timestamp = Timestamp::from_micros(1_767_225_600_000_000);
pub const PROVIDER: &str = "scripted";
/// Its accounts take no MIME.
pub const JSON_PROVIDER: &str = "scripted_json";

type Fallible<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub fn tenant(n: u8) -> TenantScope {
    TenantScope {
        workspace: WorkspaceId::new(START, [n; 10]),
        project: ProjectId::new(START, [n; 10]),
        environment: Environment::Production,
    }
}

/// The default ones, with so many workers.
pub fn settings(workers: u32) -> LiveSettings {
    let mut settings = Settings::default();
    settings.delivery.workers = workers;
    settings.into()
}

pub fn account_id(n: u8) -> AccountId {
    AccountId::new(START, [n; 10])
}

pub fn pool_id(n: u8) -> PoolId {
    PoolId::new(START, [n; 10])
}

/// `example.com`, for everybody who may use the account.
pub fn identity() -> Fallible<AccountIdentity> {
    Ok(AccountIdentity {
        pattern: "@example.com".parse()?,
        workspaces: None,
    })
}

/// An enabled account for everybody, sending for `example.com`.
pub fn account(n: u8, max_concurrency: u32) -> Fallible<AccountRecord> {
    Ok(AccountRecord {
        id: account_id(n),
        kind: AccountKind::Live,
        provider: PROVIDER.parse::<Provider>()?,
        transport: TransportKind::Smtp,
        state: AccountState::Enabled,
        version: 1,
        workspaces: None,
        senders: vec![identity()?],
        max_concurrency,
        takes_events: false,
        limits: Vec::new(),
        cost: None,
        free_allowance: 0,
    })
}

pub fn limit(n: u8, owner: LimitOwner, unit: Unit, cap: u64) -> Fallible<Limit> {
    let id = LimitId::new(START, [n; 10]);
    Ok(Limit::new(id, owner, unit, cap, Period::Hour)?)
}

/// Priority in list order.
pub fn pool(n: u8, accounts: &[u8]) -> Fallible<Pool> {
    let members = accounts.iter().zip(0..).map(|(account, priority)| Member {
        target: Target::Account(account_id(*account)),
        weight: 1,
        priority,
        cost: None,
    });
    Ok(Pool {
        id: pool_id(n),
        name: Name::try_from(format!("pool {n}"))?,
        strategy: Strategy::Priority,
        members: members.collect(),
        fallback: Vec::new(),
    })
}

/// `to` opens after any of `on`.
pub fn fallback(to: u8, on: &[AttemptOutcome]) -> Fallback {
    Fallback {
        pool: pool_id(to),
        on: on.iter().copied().collect(),
    }
}

/// Sends everything through the first pool. Five attempts within a day, one minute of cooldown.
pub fn draft(n: u8, pools: Vec<Pool>) -> PolicyDraft {
    PolicyDraft {
        id: PolicyId::new(START, [n; 10]),
        version: NonZeroU32::MIN,
        rules: Vec::new(),
        default: pools
            .first()
            .map_or(Action::Deny, |pool| Action::UsePool(pool.id)),
        pools,
        limits: AttemptLimits {
            max_attempts: Some(NonZeroU32::MIN.saturating_add(4)),
            max_elapsed_seconds: Some(NonZeroU32::MIN.saturating_add(86_399)),
            cooldown_seconds: 60,
        },
        sampling: Sampling::default(),
    }
}

pub fn policy(n: u8, pools: Vec<Pool>) -> Fallible<Policy> {
    Ok(Policy::try_from(draft(n, pools))?)
}

/// May send any class from `example.com`, 1 MiB to 100 recipients.
pub fn submitter(tenant: TenantScope) -> Fallible<Submitter> {
    Ok(Submitter {
        tenant,
        origin: Origin::Smtp {
            credential: CredentialId::new(START, [1; 10]),
        },
        senders: vec!["@example.com".parse()?],
        null_sender: false,
        classes: MessageClass::ALL.iter().copied().collect(),
        max_size: 1024 * 1024,
        max_recipients: 100,
    })
}

/// The header of a message from this address. The bodies of most tests are no complete messages.
pub fn scan(from: &str) -> Fallible<Scan> {
    let mut header = HeaderScanner::new(1000, 1);
    let scanned = header.push(format!("From: {from}\r\n\r\n").as_bytes());
    let scanned = scanned.and_then(|()| header.finish());
    Ok(scanned.map_err(|fault| format!("{fault:?}"))?)
}

pub fn envelope(class: MessageClass, recipients: &[&str]) -> Fallible<Envelope> {
    let recipients: Result<Vec<EmailAddress>, _> = recipients.iter().map(|r| r.parse()).collect();
    Ok(Envelope {
        request_id: RequestId::new(START, [1; 10]),
        external_request_id: None,
        smtp_session_id: None,
        client: None,
        sender: EnvelopeSender::Mailbox("app@example.com".parse()?),
        recipients: recipients?,
        class: Some(class),
        usual_class: MessageClass::Transactional,
        send_at: None,
        expires_at: None,
        idempotency_key: None,
        synchronous: None,
    })
}
