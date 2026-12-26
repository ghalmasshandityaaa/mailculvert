//! Tells an application what became of its mail after it was accepted: a signed call to its webhook, and mail
//! to one address of the project that somebody has confirmed.
//!
//! The events come from the transaction that changes a recipient and wait in the outbox of the store. Neither
//! place is ever taken from a message, so nobody can make the gateway write to a stranger. Mail of the gateway
//! itself has no events, so no notice is about a notice.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    sync::Arc,
    time::Duration,
};

use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{MessageId, NoticeId, OutboxId, OutcomeTargetId, RecipientId},
    outcome::OutcomeEvent,
    permission::{Principal, Scope},
    state::RecipientState,
    submission::{EmailAddress, MessageClass, TenantScope},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    task::JoinSet,
    time::{Instant, sleep},
};
use url::Url;

use crate::{
    admin::{Changing, Reading},
    base64::{self, Base64Text},
    identity::{AuditEntry, FieldError, Proof, RECENT, Reach, Refusal, random, right},
    ports::{BoxFuture, Clock, Entropy, StoreError},
};

const SECRET_PREFIX: &str = "whsec_";
const MAX_URL: usize = 2000;

/// Between two looks for events, which also groups those of a burst.
const PASS: Duration = Duration::from_secs(2);
/// Longer than any call takes. If a gateway dies, another one goes on after it.
const LEASE: Duration = Duration::from_secs(60);
const AT_ONCE: usize = 16;
const FIRST_RETRY: Duration = Duration::from_secs(30);
const LAST_RETRY: Duration = Duration::from_secs(3600);
/// Older events are of no use to an application, and must not fill the storage.
pub const KEPT: Duration = Duration::from_secs(24 * 3600);
const EVENTS_IN_CALL: u32 = 100;
const EVENTS_IN_MAIL: u32 = 2000;
const LINES_IN_MAIL: usize = 50;
/// Failures rarely come alone.
pub const MAIL_WAITS: Duration = Duration::from_secs(60);
const MAIL_PAUSE: Duration = Duration::from_secs(15 * 60);

const CODE_LASTS: Duration = Duration::from_secs(30 * 60);
pub const CODE_PAUSE: Duration = Duration::from_secs(60);
pub const CODE_TRIES: u32 = 5;

// Targets --------------------------------------------------------------------------------

/// Stored encrypted. Deliberately without `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Destination {
    Webhook {
        url: String,
        /// `whsec_` and Base64, as Standard Webhooks writes it.
        secret: String,
        allow_internal: bool,
    },
    Mail {
        from: EmailAddress,
        to: EmailAddress,
    },
}

impl Destination {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Webhook { .. } => "webhook",
            Self::Mail { .. } => "mail",
        }
    }
}

/// At most one of each kind for a project environment. Without one, nothing is told and nothing is kept.
#[derive(Clone)]
pub struct OutcomeTarget {
    pub id: OutcomeTargetId,
    pub tenant: TenantScope,
    pub destination: Destination,
    pub events: BTreeSet<OutcomeEvent>,
    pub enabled: bool,
    /// Complete addresses of recipients, as long as `set_up_by` may read them.
    pub shows_addresses: bool,
    pub set_up_by: Principal,
    /// For mail: when somebody proved to read it. Until then it gets nothing.
    pub verified_at: Option<Timestamp>,
    pub version: i64,
    pub health: TargetHealth,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetHealth {
    /// Events that are not delivered yet.
    pub waiting: u64,
    /// In a row.
    pub failures: u32,
    pub problem: Option<String>,
    pub last_sent_at: Option<Timestamp>,
    /// Events that were dropped because they could not be delivered in time.
    pub lost: u64,
}

impl OutcomeTarget {
    /// For the audit trail, without address, URL and secret.
    fn audited(&self) -> Value {
        let allows_internal = matches!(
            self.destination,
            Destination::Webhook {
                allow_internal: true,
                ..
            }
        );
        json!({
            "kind": self.destination.kind(),
            "events": self.events,
            "enabled": self.enabled,
            "shows_addresses": self.shows_addresses,
            "allow_internal_destination": allows_internal,
            "version": self.version,
        })
    }
}

/// As the client sent it.
pub struct TargetDraft {
    pub destination: DestinationDraft,
    pub events: BTreeSet<OutcomeEvent>,
    pub enabled: bool,
    pub shows_addresses: bool,
}

pub enum DestinationDraft {
    Webhook {
        url: String,
        /// Without it the stored one stays while the URL does, and otherwise the gateway makes one.
        secret: Option<String>,
        allow_internal: bool,
    },
    Mail {
        from: String,
        to: String,
    },
}

// Port -----------------------------------------------------------------------------------

/// One event about one recipient.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// Also when it is told again.
    pub id: OutboxId,
    pub event: OutcomeEvent,
    pub state: RecipientState,
    /// A code of the gateway, never text of a provider.
    pub reason: Option<String>,
    pub at: Timestamp,
    pub message: MessageId,
    pub replay_of: Option<MessageId>,
    /// The `Message-ID` that the application gave.
    pub external_id: Option<String>,
    pub class: MessageClass,
    pub recipient: RecipientId,
    /// `None` once the message is deleted.
    pub address: Option<EmailAddress>,
    pub smtp_code: Option<i64>,
    pub enhanced_code: Option<String>,
}

/// A target that nobody else serves until `lease`, which every write about it repeats.
#[derive(Clone)]
pub struct Claimed {
    pub id: OutcomeTargetId,
    pub lease: Timestamp,
    pub tenant: TenantScope,
    pub project: String,
    pub destination: Destination,
    /// Asked for, and still allowed to whoever asked.
    pub shows_addresses: bool,
    pub failures: u32,
}

pub struct Settled<'a> {
    pub id: OutcomeTargetId,
    pub lease: Timestamp,
    /// Delivered, so they go.
    pub delivered: &'a [OutboxId],
    pub problem: Option<&'a str>,
    pub now: Timestamp,
    /// Not before this time again.
    pub next: Timestamp,
    /// `None` gives the target back.
    pub until: Option<Timestamp>,
}

/// As in [`crate::admin::AdminStore`], a row outside of the scopes looks like one that does not exist, and each
/// change is one transaction with its audit entry.
pub trait OutcomeStore: Send + Sync + 'static {
    fn targets<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<OutcomeTargetId>,
        limit: u32,
    ) -> Reading<'a, Vec<OutcomeTarget>>;
    fn target<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: OutcomeTargetId,
    ) -> Reading<'a, Option<OutcomeTarget>>;
    /// `Duplicate` when the environment has one of the kind already.
    fn create_target(
        &self,
        new: OutcomeTarget,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// `new` has the version that the caller saw. A target that is switched off forgets what waits.
    fn change_target(&self, new: OutcomeTarget, audit: AuditEntry) -> Changing<'_, ()>;
    fn remove_target(
        &self,
        scope: Scope,
        id: OutcomeTargetId,
        version: i64,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
    /// Replaces the code for the address. `Conflict` within [`CODE_PAUSE`] of the last one.
    fn keep_code<'a>(
        &'a self,
        id: OutcomeTargetId,
        code: &'a str,
        now: Timestamp,
        expires_at: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, ()>;
    /// Whether it was the right code, in time and within [`CODE_TRIES`]. Counts a wrong one.
    fn confirm_address<'a>(
        &'a self,
        id: OutcomeTargetId,
        code: &'a str,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, bool>;
    fn record_test(&self, audit: AuditEntry) -> Reading<'_, ()>;

    /// Targets for which something waits and whose time has come. For mail, the oldest event has waited for
    /// [`MAIL_WAITS`].
    fn claim_targets(
        &self,
        now: Timestamp,
        until: Timestamp,
        limit: usize,
    ) -> Reading<'_, Vec<Claimed>>;
    /// The oldest first.
    fn outcomes(&self, id: OutcomeTargetId, limit: u32) -> Reading<'_, Vec<Outcome>>;
    /// After a failure, events older than [`KEPT`] go too. `false` when the lease is over or the target has
    /// changed.
    fn settle_target<'a>(&'a self, settled: Settled<'a>) -> Reading<'a, bool>;
}

/// Not delivered. The text is ours: an answer could repeat a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undelivered {
    pub text: String,
    /// What the other side asked for.
    pub wait: Option<Duration>,
}

/// Signed as in Standard Webhooks, like the calls that a webhook source takes.
pub struct Call<'a> {
    pub url: &'a str,
    pub secret: &'a str,
    /// Lets the host of the URL be an address in the internal network.
    pub allow_internal: bool,
    pub id: String,
    pub at: Timestamp,
    pub body: Vec<u8>,
}

/// Goes through the queue as mail of the gateway itself.
pub struct OutcomeMail<'a> {
    pub key: NoticeId,
    pub tenant: TenantScope,
    pub from: &'a EmailAddress,
    pub to: &'a EmailAddress,
    pub at: Timestamp,
    pub subject: String,
    pub text: String,
}

pub trait OutcomeSender: Send + Sync + 'static {
    fn call<'a>(&'a self, call: Call<'a>) -> BoxFuture<'a, Result<(), Undelivered>>;
    /// Success means accepted. A sender that no account of the project may use is refused.
    fn mail<'a>(&'a self, mail: OutcomeMail<'a>) -> BoxFuture<'a, Result<(), DomainError>>;
}

// Use cases ------------------------------------------------------------------------------

pub struct Outcomes {
    store: Arc<dyn OutcomeStore>,
    sender: Arc<dyn OutcomeSender>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
}

impl Outcomes {
    pub fn new(
        store: Arc<dyn OutcomeStore>,
        sender: Arc<dyn OutcomeSender>,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            store,
            sender,
            clock,
            entropy,
        }
    }

    pub async fn targets(
        &self,
        reach: &Reach<'_, right::CredentialManage>,
        after: Option<OutcomeTargetId>,
        limit: u32,
    ) -> Result<Vec<OutcomeTarget>, Refusal> {
        Ok(self.store.targets(reach.scopes(), after, limit).await?)
    }

    /// Where the target belongs, if the caller sees anything there.
    pub async fn locate(
        &self,
        caller: &crate::identity::Caller,
        id: OutcomeTargetId,
    ) -> Result<Scope, Refusal> {
        let found = self.store.target(&caller.visible(), id).await?;
        Ok(Scope::Environment(found.ok_or(ErrorCode::NotFound)?.tenant))
    }

    async fn target(&self, scope: Scope, id: OutcomeTargetId) -> Result<OutcomeTarget, Refusal> {
        let found = self.store.target(&[scope], id).await?;
        Ok(found.ok_or(ErrorCode::NotFound)?)
    }

    fn audit(
        &self,
        proof: &Proof<'_, right::CredentialManage>,
        action: &'static str,
        id: OutcomeTargetId,
        change: (Option<Value>, Option<Value>),
    ) -> AuditEntry {
        let (caller, scope) = (proof.caller(), proof.scope());
        AuditEntry::by(
            caller,
            &*self.entropy,
            scope,
            action,
            id.to_string(),
            change,
        )
    }

    /// With the signing secret when the gateway made it. It is not shown again.
    pub async fn create(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        draft: TargetDraft,
    ) -> Result<(OutcomeTarget, Option<String>), Refusal> {
        let Scope::Environment(tenant) = proof.scope() else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        let (new, secret) = self.check(&proof, tenant, draft, None).await?;
        let change = (None, Some(new.audited()));
        let audit = self.audit(&proof, "outcome_target.create", new.id, change);
        let id = new.id;
        self.store
            .create_target(new, proof.caller().now(), audit)
            .await?;
        tracing::info!(event = "outcome_target.created", target_id = %id);
        Ok((self.target(proof.scope(), id).await?, secret))
    }

    pub async fn change(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: OutcomeTargetId,
        version: i64,
        draft: TargetDraft,
    ) -> Result<(OutcomeTarget, Option<String>), Refusal> {
        let old = self.target(proof.scope(), id).await?;
        let (mut new, secret) = self.check(&proof, old.tenant, draft, Some(&old)).await?;
        new.version = version;
        let change = (Some(old.audited()), Some(new.audited()));
        let audit = self.audit(&proof, "outcome_target.change", id, change);
        self.store.change_target(new, audit).await?;
        tracing::info!(event = "outcome_target.changed", target_id = %id);
        Ok((self.target(proof.scope(), id).await?, secret))
    }

    pub async fn remove(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: OutcomeTargetId,
        version: i64,
    ) -> Result<(), Refusal> {
        let old = self.target(proof.scope(), id).await?;
        let change = (Some(old.audited()), None);
        let audit = self.audit(&proof, "outcome_target.remove", id, change);
        self.store
            .remove_target(proof.scope(), id, version, audit)
            .await?;
        tracing::info!(event = "outcome_target.removed", target_id = %id);
        Ok(())
    }

    /// Calls the webhook once, without an event. The problem is for whoever asked.
    pub async fn test(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: OutcomeTargetId,
    ) -> Result<Result<(), String>, Refusal> {
        let target = self.target(proof.scope(), id).await?;
        let Destination::Webhook {
            url,
            secret,
            allow_internal,
        } = &target.destination
        else {
            return Err(Refusal::Blocked(
                "An address is tested with the code that it gets.",
            ));
        };
        let audit = self.audit(&proof, "outcome_target.test", id, (None, None));
        self.store.record_test(audit).await?;
        let at = proof.caller().now();
        let body = json!({ "version": 1, "type": "test", "project_id": target.tenant.project,
            "environment": target.tenant.environment, "events": [] });
        let called = self.sender.call(Call {
            url,
            secret,
            allow_internal: *allow_internal,
            id: OutboxId::new(at, random(&*self.entropy)).to_string(),
            at,
            body: body.to_string().into_bytes(),
        });
        Ok(called.await.map_err(|problem| problem.text))
    }

    /// Sends a code to the address, which proves that somebody there wants the mail.
    pub async fn send_code(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: OutcomeTargetId,
    ) -> Result<(), Refusal> {
        let target = self.target(proof.scope(), id).await?;
        let Destination::Mail { from, to } = &target.destination else {
            return Err(Refusal::Blocked("Only an address needs a code."));
        };
        let now = proof.caller().now();
        // The remainder favours some codes by less than one in 10^11.
        let code = u64::from_ne_bytes(random(&*self.entropy)) % 100_000_000;
        let code = format!("{code:08}");
        let expires_at = now.plus(CODE_LASTS);
        let audit = self.audit(&proof, "outcome_target.code", id, (None, None));
        self.store
            .keep_code(id, &code, now, expires_at, audit)
            .await?;
        let mail = OutcomeMail {
            key: NoticeId::new(now, random(&*self.entropy)),
            tenant: target.tenant,
            from,
            to,
            at: now,
            subject: "Confirm this address".to_owned(),
            text: format!(
                "Somebody wants Mailculvert to write to this address when mail of a project was not \
                 delivered.\r\n\r\nCode: {code}\r\n\r\nIt is valid for 30 minutes. If you did not \
                 expect this, ignore it: without the code, nothing more is sent.\r\n"
            ),
        };
        match self.sender.mail(mail).await {
            Err(error) if error.code() == ErrorCode::SenderNotAuthorized => {
                let text = "No account of this project may send as this address.";
                Err(Refusal::Invalid(vec![FieldError::new(
                    "destination.from",
                    "invalid",
                    text,
                )]))
            }
            sent => Ok(sent?),
        }
    }

    pub async fn confirm(
        &self,
        proof: Proof<'_, right::CredentialManage>,
        id: OutcomeTargetId,
        code: &str,
    ) -> Result<OutcomeTarget, Refusal> {
        let target = self.target(proof.scope(), id).await?;
        let audit = self.audit(&proof, "outcome_target.confirm", target.id, (None, None));
        let now = proof.caller().now();
        if !self
            .store
            .confirm_address(id, code.trim(), now, audit)
            .await?
        {
            let text = "The code is wrong or too old. After five wrong ones, ask for a new one.";
            return Err(Refusal::Invalid(vec![FieldError::new(
                "code", "invalid", text,
            )]));
        }
        self.target(proof.scope(), id).await
    }

    async fn check(
        &self,
        proof: &Proof<'_, right::CredentialManage>,
        tenant: TenantScope,
        draft: TargetDraft,
        old: Option<&OutcomeTarget>,
    ) -> Result<(OutcomeTarget, Option<String>), Refusal> {
        let caller = proof.caller();
        let is_mail = matches!(draft.destination, DestinationDraft::Mail { .. });
        if draft.shows_addresses {
            caller.authorize(right::MessageReadSensitive, proof.scope())?;
        }
        let mut errors = Vec::new();
        let mut made = None;
        let destination = match draft.destination {
            DestinationDraft::Webhook {
                url,
                secret,
                allow_internal,
            } => {
                if allow_internal {
                    caller.authorize(right::SettingsManage, Scope::Instance)?;
                    caller.verified_within(RECENT)?;
                }
                if !is_url(&url, allow_internal) {
                    let text = "This is an https URL without a user name. Without encryption, only an \
                                approved address in your own network can be used.";
                    errors.push(FieldError::new("destination.url", "invalid", text));
                }
                let stored = match old.map(|old| &old.destination) {
                    Some(Destination::Webhook {
                        url: known, secret, ..
                    }) if *known == url => Some(secret.clone()),
                    _ => None,
                };
                let secret = match (secret, stored) {
                    (Some(secret), _) => {
                        if !is_secret(&secret).await {
                            let text = "This is whsec_ and 24 to 64 random bytes in Base64.";
                            errors.push(FieldError::new("destination.secret", "invalid", text));
                        }
                        secret
                    }
                    (None, Some(stored)) => stored,
                    (None, None) => {
                        let bytes: [u8; 32] = random(&*self.entropy);
                        let secret = format!("{SECRET_PREFIX}{}", base64::encode(&bytes, false));
                        made.insert(secret).clone()
                    }
                };
                Some(Destination::Webhook {
                    url,
                    secret,
                    allow_internal,
                })
            }
            DestinationDraft::Mail { from, to } => {
                let mut address = |path, text: &str| {
                    let address = text.trim().parse::<EmailAddress>().ok();
                    if address.is_none() {
                        let text = "This is not a valid email address.";
                        errors.push(FieldError::new(path, "invalid", text));
                    }
                    address
                };
                match (
                    address("destination.from", &from),
                    address("destination.to", &to),
                ) {
                    (Some(from), Some(to)) => Some(Destination::Mail { from, to }),
                    _ => None,
                }
            }
        };
        if draft.events.is_empty() || (is_mail && !draft.events.iter().all(|e| e.is_trouble())) {
            let text = "Choose at least one event; for mail only failed, bounced and complained.";
            errors.push(FieldError::new("events", "invalid", text));
        }
        let kind = destination.as_ref().map(Destination::kind);
        if old.is_some_and(|old| Some(old.destination.kind()) != kind) && kind.is_some() {
            let text = "The kind cannot change. Create another target.";
            errors.push(FieldError::new("destination.kind", "invalid", text));
        }
        let (Some(destination), true) = (destination, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        let reads = |target: &OutcomeTarget| match &target.destination {
            Destination::Mail { to, .. } => Some(to.clone()),
            Destination::Webhook { .. } => None,
        };
        let new = OutcomeTarget {
            id: old.map_or_else(
                || OutcomeTargetId::new(caller.now(), random(&*self.entropy)),
                |old| old.id,
            ),
            tenant,
            destination,
            events: draft.events,
            enabled: draft.enabled,
            shows_addresses: draft.shows_addresses,
            set_up_by: caller.principal(),
            verified_at: None,
            version: 1,
            health: TargetHealth::default(),
        };
        // Another address has to be confirmed too.
        let verified_at = old
            .filter(|old| reads(old) == reads(&new))
            .and_then(|old| old.verified_at);
        Ok((OutcomeTarget { verified_at, ..new }, made))
    }
}

fn is_url(text: &str, allow_internal: bool) -> bool {
    let Ok(url) = Url::parse(text) else {
        return false;
    };
    let is_encrypted = url.scheme() == "https" || (url.scheme() == "http" && allow_internal);
    text.len() <= MAX_URL
        && is_encrypted
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
}

async fn is_secret(text: &str) -> bool {
    let Some(bytes) = text.strip_prefix(SECRET_PREFIX) else {
        return false;
    };
    let bytes = Base64Text::check(bytes).await;
    bytes.is_some_and(|bytes| (24..=64).contains(&bytes.size()))
}

// Delivery -------------------------------------------------------------------------------

impl Outcomes {
    /// Until it is dropped. What was sent then without being recorded is sent again.
    pub async fn run(self: Arc<Self>) {
        let mut running = JoinSet::new();
        loop {
            while running.try_join_next().is_some() {}
            let now = self.clock.now();
            let room = AT_ONCE - running.len().min(AT_ONCE);
            match self.store.claim_targets(now, now.plus(LEASE), room).await {
                Ok(claimed) => {
                    for target in claimed {
                        let this = Arc::clone(&self);
                        running.spawn(async move { this.serve(target).await });
                    }
                }
                Err(StoreError::Paused | StoreError::Retired) => {}
                Err(error) => tracing::warn!(event = "outcomes.claim_failed", %error),
            }
            sleep(PASS).await;
        }
    }

    async fn serve(&self, mut target: Claimed) {
        let id = target.id;
        if let Err(error) = self.deliver(&mut target).await {
            // The lease ends by itself.
            tracing::warn!(event = "outcomes.not_recorded", target_id = %id, %error);
        }
    }

    /// Batch after batch while there is more than one call holds.
    async fn deliver(&self, target: &mut Claimed) -> Result<(), StoreError> {
        let started = Instant::now();
        let is_mail = matches!(target.destination, Destination::Mail { .. });
        let limit = if is_mail {
            EVENTS_IN_MAIL
        } else {
            EVENTS_IN_CALL
        };
        loop {
            let batch = self.store.outcomes(target.id, limit).await?;
            let now = self.clock.now();
            let sent = match &target.destination {
                _ if batch.is_empty() => Ok(()),
                Destination::Webhook {
                    url,
                    secret,
                    allow_internal,
                } => {
                    let call = Call {
                        url,
                        secret,
                        allow_internal: *allow_internal,
                        id: batch_id(&batch),
                        at: now,
                        body: body(target, &batch),
                    };
                    self.sender.call(call).await
                }
                Destination::Mail { from, to } => {
                    let mail = OutcomeMail {
                        key: NoticeId::new(now, random(&*self.entropy)),
                        tenant: target.tenant,
                        from,
                        to,
                        at: now,
                        subject: subject(target, batch.len()),
                        text: report(target, &batch),
                    };
                    let sent = self.sender.mail(mail).await;
                    sent.map_err(|error| Undelivered {
                        text: format!("The gateway did not take the mail: {}.", error.code()),
                        wait: error.retry_after(),
                    })
                }
            };
            let now = self.clock.now();
            let goes_on = sent.is_ok()
                && !is_mail
                && batch.len() >= limit as usize
                && started.elapsed() < LEASE / 2;
            let (next, problem) = match &sent {
                Ok(()) if is_mail => (now.plus(MAIL_PAUSE), None),
                Ok(()) => (now, None),
                Err(problem) => {
                    let wait = problem.wait.unwrap_or_default().min(LAST_RETRY);
                    (
                        now.plus(backoff(target.failures).max(wait)),
                        Some(&problem.text),
                    )
                }
            };
            let delivered: Vec<OutboxId> = batch.iter().map(|outcome| outcome.id).collect();
            let until = goes_on.then(|| now.plus(LEASE));
            let is_ours = self.store.settle_target(Settled {
                id: target.id,
                lease: target.lease,
                delivered: if sent.is_ok() { &delivered } else { &[] },
                problem: problem.map(String::as_str),
                now,
                next,
                until,
            });
            let is_ours = is_ours.await?;
            tracing::info!(
                event = "outcomes.sent",
                target_id = %target.id,
                kind = target.destination.kind(),
                count = batch.len(),
                is_ok = sent.is_ok(),
            );
            match until {
                Some(until) if is_ours => target.lease = until,
                _ => return Ok(()),
            }
        }
    }
}

/// `failures` so far.
fn backoff(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(1 << failures.min(10))
        .min(LAST_RETRY)
}

/// The same for the same events, because a batch is always the beginning of what waits.
fn batch_id(batch: &[Outcome]) -> String {
    let last = batch.last().map(|outcome| outcome.id.to_string());
    format!("{}-{}", last.unwrap_or_default(), batch.len())
}

fn time(at: Timestamp) -> String {
    let at = jiff::Timestamp::from_microsecond(at.as_micros()).unwrap_or_default();
    at.strftime("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

fn shown(target: &Claimed, outcome: &Outcome) -> Option<String> {
    let address = outcome.address.as_ref()?;
    Some(if target.shows_addresses {
        address.as_str().to_owned()
    } else {
        address.masked().to_string()
    })
}

fn body(target: &Claimed, batch: &[Outcome]) -> Vec<u8> {
    let events = batch.iter().map(|outcome| {
        json!({
            "id": outcome.id,
            "event": outcome.event,
            "state": outcome.state,
            "reason": outcome.reason,
            "at": time(outcome.at),
            "message_id": outcome.message,
            "replay_of": outcome.replay_of,
            "external_message_id": outcome.external_id,
            "class": outcome.class,
            "recipient_id": outcome.recipient,
            "recipient": shown(target, outcome),
            "smtp_code": outcome.smtp_code,
            "enhanced_code": outcome.enhanced_code,
        })
    });
    let events: Vec<Value> = events.collect();
    let body = json!({ "version": 1, "type": "outcomes", "project_id": target.tenant.project,
        "environment": target.tenant.environment, "events": events });
    body.to_string().into_bytes()
}

fn subject(target: &Claimed, count: usize) -> String {
    let what = if count == 1 {
        "1 message was not delivered".to_owned()
    } else {
        format!("{count} messages were not delivered")
    };
    // A project has a name of up to 100 characters, so this fits into a field.
    format!("{what}: {}, {}", target.project, target.tenant.environment)
}

/// Codes, times and identifiers, and nothing of a message.
fn report(target: &Claimed, batch: &[Outcome]) -> String {
    let mut text = format!(
        "Mailculvert reports about mail of {}, {}:\r\n\r\n",
        target.project, target.tenant.environment
    );
    for outcome in batch.iter().take(LINES_IN_MAIL) {
        let reason = outcome
            .reason
            .as_deref()
            .filter(|r| *r != outcome.state.as_str());
        let reason = reason.map(|reason| format!(" ({reason})"));
        let code = outcome
            .enhanced_code
            .as_ref()
            .map(|code| format!(" {code}"));
        // Writing to a String cannot fail.
        let _ = write!(
            text,
            "{}  {}  {}{}{}\r\n    {}\r\n",
            time(outcome.at),
            shown(target, outcome).as_deref().unwrap_or("(deleted)"),
            outcome.state,
            reason.unwrap_or_default(),
            code.unwrap_or_default(),
            outcome.message,
        );
    }
    let mut others: BTreeMap<&str, usize> = BTreeMap::new();
    for outcome in batch.iter().skip(LINES_IN_MAIL) {
        *others.entry(outcome.state.as_str()).or_default() += 1;
    }
    if !others.is_empty() {
        let others = others
            .iter()
            .map(|(state, count)| format!("{count} {state}"));
        let others: Vec<String> = others.collect();
        let _ = write!(text, "\r\nand {}\r\n", others.join(", "));
    }
    text.push_str(
        "\r\nThe message IDs lead to the history in the dashboard. A project administrator can switch \
         these reports off there.\r\n",
    );
    text
}
