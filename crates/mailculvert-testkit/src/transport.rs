use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use mailculvert_app::{
    ports::{
        BoxFuture, CommitPoint, OutboundMessage, Reply, SendReport, TestStep, Transport,
        TransportKind, Unread,
    },
    runtime::{Manifest, Providers, Trial},
};
use mailculvert_domain::{
    error::DomainError,
    id::{AccountId, MessageId},
    quota::{Charge, ChargeBasis, ChargingRule, Figure, Provider},
    retry::RejectionLevel,
    routing::{Feature, FileRules, HiddenRecipients},
    state::RecipientOutcome,
    submission::{Content, EmailAddress},
};
use tokio::time::Instant;

use crate::lock;

/// Where in an attempt something goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Point {
    Connect,
    Body,
    /// The commit point has been passed, and the provider does not have the message.
    Committed,
    /// The provider has the message, but its answer does not arrive.
    Accepted,
}

#[derive(Clone, Debug)]
pub enum Trouble {
    Disconnect,
    Stall,
    /// The provider answers for the message as a whole.
    Refuse(RecipientOutcome),
}

/// What the provider does with one attempt.
#[derive(Clone, Debug)]
pub enum Turn {
    Accept,
    AcceptAfter(Duration),
    Fail(Point, Trouble),
    /// One outcome per recipient; recipients beyond the list are accepted.
    PerRecipient(Vec<RecipientOutcome>),
    /// Breaks the transport contract: delivers without calling `commit`.
    AcceptWithoutCommit,
}

/// A message the provider took. Each entry reaches the recipients once.
#[derive(Clone, Debug)]
pub struct Delivered {
    pub account: AccountId,
    pub message: MessageId,
    pub recipients: Vec<EmailAddress>,
    /// As the transport got it, which for a structured message depends on the account.
    pub content: Content,
    pub body: Bytes,
    pub at: Instant,
}

#[derive(Default)]
struct Upstream {
    script: BTreeMap<AccountId, VecDeque<Turn>>,
    usual: BTreeMap<AccountId, Turn>,
    started: Vec<(AccountId, MessageId)>,
    delivered: Vec<Delivered>,
    seen_keys: BTreeSet<(AccountId, String)>,
    connects: Vec<(AccountId, i64)>,
    refuse_connect: BTreeSet<AccountId>,
    counts: BTreeMap<AccountId, Result<Vec<Figure>, Unread>>,
    mentions: BTreeMap<AccountId, Vec<Figure>>,
}

/// Provider accounts that follow a script and remember what they accepted.
#[derive(Clone)]
pub struct ScriptedProviders {
    manifests: Arc<BTreeMap<Provider, Manifest>>,
    upstream: Arc<Mutex<Upstream>>,
}

impl ScriptedProviders {
    pub fn new(manifests: impl IntoIterator<Item = (Provider, Manifest)>) -> Self {
        Self {
            manifests: Arc::new(manifests.into_iter().collect()),
            upstream: Arc::default(),
        }
    }

    /// Raw MIME with every feature, charged per message, nothing charged for refusals.
    pub fn manifest() -> Manifest {
        Manifest {
            features: Feature::ALL.iter().copied().collect(),
            hidden: HiddenRecipients::Taken,
            files: FileRules::ANY,
            max_size: None,
            max_recipients: NonZeroU32::new(50),
            charging: ChargingRule {
                basis: ChargeBasis::PerMessage,
                rejected: Charge::Free,
                failed: Charge::Free,
            },
            idempotency: None,
            reports_delivery: true,
            capture_only: false,
        }
    }

    /// Adds to what the account does next. After the script it does as [`Self::usually`] says.
    pub fn script(&self, account: AccountId, turns: impl IntoIterator<Item = Turn>) {
        let mut upstream = lock(&self.upstream);
        upstream.script.entry(account).or_default().extend(turns);
    }

    /// Without this, an account accepts.
    pub fn usually(&self, account: AccountId, turn: Turn) {
        lock(&self.upstream).usual.insert(account, turn);
    }

    /// The settings of this account cannot be loaded.
    pub fn refuse_connect(&self, account: AccountId) {
        lock(&self.upstream).refuse_connect.insert(account);
    }

    /// What the account answers when it is asked for its own count.
    pub fn counts(&self, account: AccountId, answer: Result<Vec<Figure>, Unread>) {
        lock(&self.upstream).counts.insert(account, answer);
    }

    /// What the account says about its own count with every answer to a message.
    pub fn mentions(&self, account: AccountId, figures: Vec<Figure>) {
        lock(&self.upstream).mentions.insert(account, figures);
    }

    pub fn delivered(&self) -> Vec<Delivered> {
        lock(&self.upstream).delivered.clone()
    }

    /// Every attempt that reached a transport, in order.
    pub fn started(&self) -> Vec<(AccountId, MessageId)> {
        lock(&self.upstream).started.clone()
    }

    /// Every transport built, with its account version.
    pub fn connects(&self) -> Vec<(AccountId, i64)> {
        lock(&self.upstream).connects.clone()
    }
}

impl Providers for ScriptedProviders {
    fn manifest(&self, provider: &Provider, _: TransportKind) -> Option<&Manifest> {
        self.manifests.get(provider)
    }

    fn connect(
        &self,
        account: AccountId,
        version: i64,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        Box::pin(async move {
            let mut upstream = lock(&self.upstream);
            upstream.connects.push((account, version));
            if upstream.refuse_connect.contains(&account) {
                return Err(mailculvert_domain::error::ErrorCode::Internal.into());
            }
            Ok(Arc::new(ScriptedTransport {
                account,
                upstream: Arc::clone(&self.upstream),
            }) as Arc<dyn Transport>)
        })
    }

    fn trial(
        &self,
        account: AccountId,
        version: i64,
        _: Trial,
    ) -> BoxFuture<'_, Result<Arc<dyn Transport>, DomainError>> {
        self.connect(account, version)
    }
}

struct ScriptedTransport {
    account: AccountId,
    upstream: Arc<Mutex<Upstream>>,
}

fn report(outcomes: Vec<RecipientOutcome>, level: RejectionLevel) -> SendReport {
    let accepted = outcomes.contains(&RecipientOutcome::Accepted);
    let reply = |outcome: RecipientOutcome| {
        let code = match outcome {
            RecipientOutcome::Accepted => 250,
            RecipientOutcome::PreSubmissionFailure | RecipientOutcome::Unknown => return None,
            outcome if outcome.is_retryable() => 451,
            _ => 550,
        };
        Some(Reply {
            code,
            enhanced: None,
            text: "scripted".to_owned(),
        })
    };
    SendReport {
        recipients: outcomes.into_iter().map(|o| (o, reply(o))).collect(),
        level,
        upstream_id: accepted.then(|| "upstream".to_owned()),
        reply: None,
        retry_after: None,
        figures: Vec::new(),
    }
}

impl ScriptedTransport {
    fn deliver(&self, message: &OutboundMessage<'_>, recipients: Vec<EmailAddress>, body: &Bytes) {
        let mut upstream = lock(&self.upstream);
        if let Some(key) = message.idempotency_key
            && !upstream.seen_keys.insert((self.account, key.to_owned()))
        {
            return;
        }
        upstream.delivered.push(Delivered {
            account: self.account,
            message: message.message,
            recipients,
            content: message.content.clone(),
            body: body.clone(),
            at: Instant::now(),
        });
    }

    async fn run(&self, message: OutboundMessage<'_>, commit: &mut dyn CommitPoint) -> SendReport {
        let count = message.recipients.len();
        let whole = |outcome| report(vec![outcome; count], RejectionLevel::Account);
        let turn = {
            let mut upstream = lock(&self.upstream);
            upstream.started.push((self.account, message.message));
            let usual = upstream.usual.get(&self.account).cloned();
            let next = upstream
                .script
                .get_mut(&self.account)
                .and_then(VecDeque::pop_front);
            next.or(usual).unwrap_or(Turn::Accept)
        };
        let trouble = async |at: Point, lost: RecipientOutcome| match &turn {
            Turn::Fail(point, trouble) if *point == at => match trouble {
                Trouble::Disconnect => Some(whole(lost)),
                Trouble::Stall => std::future::pending().await,
                Trouble::Refuse(outcome) => Some(whole(*outcome)),
            },
            _ => None,
        };
        tokio::task::yield_now().await;
        if let Some(report) = trouble(Point::Connect, RecipientOutcome::PreSubmissionFailure).await
        {
            return report;
        }
        let mut body = BytesMut::new();
        let Ok(mut reader) = message.body.open().await else {
            return whole(RecipientOutcome::PreSubmissionFailure);
        };
        loop {
            match reader.next_chunk().await {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(_) => return whole(RecipientOutcome::PreSubmissionFailure),
            }
        }
        let body = body.freeze();
        if let Some(report) = trouble(Point::Body, RecipientOutcome::PreSubmissionFailure).await {
            return report;
        }
        if let Turn::AcceptAfter(delay) = turn {
            tokio::time::sleep(delay).await;
        }
        if matches!(turn, Turn::AcceptWithoutCommit) {
            self.deliver(&message, message.recipients.to_vec(), &body);
            return whole(RecipientOutcome::Accepted);
        }
        let outcomes = match &turn {
            Turn::PerRecipient(outcomes) => {
                let rest = std::iter::repeat(RecipientOutcome::Accepted);
                outcomes.iter().copied().chain(rest).take(count).collect()
            }
            _ => vec![RecipientOutcome::Accepted; count],
        };
        let accepted = message.recipients.iter().zip(&outcomes);
        let accepted: Vec<EmailAddress> = accepted
            .filter(|(_, outcome)| **outcome == RecipientOutcome::Accepted)
            .map(|(recipient, _)| recipient.clone())
            .collect();
        if accepted.is_empty() {
            return report(outcomes, RejectionLevel::Recipient);
        }
        if commit.commit().await.is_err() {
            return whole(RecipientOutcome::PreSubmissionFailure);
        }
        if let Some(report) = trouble(Point::Committed, RecipientOutcome::Unknown).await {
            return report;
        }
        self.deliver(&message, accepted, &body);
        if let Some(report) = trouble(Point::Accepted, RecipientOutcome::Unknown).await {
            return report;
        }
        report(outcomes, RejectionLevel::Recipient)
    }
}

impl Transport for ScriptedTransport {
    fn send<'a>(
        &'a self,
        message: OutboundMessage<'a>,
        commit: &'a mut dyn CommitPoint,
    ) -> BoxFuture<'a, SendReport> {
        Box::pin(async {
            let mut report = self.run(message, commit).await;
            let mentioned = lock(&self.upstream).mentions.get(&self.account).cloned();
            report.figures = mentioned.unwrap_or_default();
            report
        })
    }

    fn usage(&self) -> BoxFuture<'_, Result<Vec<Figure>, Unread>> {
        let answer = lock(&self.upstream).counts.get(&self.account).cloned();
        Box::pin(async { answer.unwrap_or(Err(Unread::NotOffered)) })
    }

    fn test(&self) -> BoxFuture<'_, Vec<TestStep>> {
        Box::pin(async { Vec::new() })
    }
}
