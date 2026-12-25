//! Runs the alerting of one process: [`Alerts::evaluate`] with every new snapshot, and
//! [`Alerts::deliver`] beside it, so that a slow service never delays the next look.
//!
//! The store is the truth while it answers. While it does not, the state in memory goes on, critical
//! notices still leave, and everything is written once the store is back.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use futures_util::future::join_all;
use mailculvert_app::{
    admin::ChangeError,
    ports::{Clock, Entropy, StoreError},
};
use mailculvert_domain::{
    id::{AlertChannelId, NoticeId},
    time::Timestamp,
};
use tokio::{
    sync::Mutex,
    time::{Instant, timeout},
};

use crate::{
    channel::{Outbound, Ready, Settings, Trouble, TroubleKind},
    config::{Channel, Configuration, Member, Target},
    facts::Snapshot,
    rule::Severity,
    state::{State, Step, Watches},
    store::{AlertStore, Change, Delivery, DeliveryState},
};

/// A database that hangs must not hold a critical notice back.
const STORE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than one round can take, so that nobody else sends the same notice meanwhile.
const CLAIM: Duration = Duration::from_secs(180);
/// No new attempt after this time in one round. One attempt takes at most 30 seconds.
const ROUND: Duration = Duration::from_secs(60);
const FIRST_RETRY: Duration = Duration::from_secs(30);
const LAST_RETRY: Duration = Duration::from_secs(300);
/// Later the news is old, and the dashboard has it.
const GIVE_UP: Duration = Duration::from_secs(4 * 3600);
/// How often to begin again when somebody else changed the state.
const TRIES: usize = 3;

type Connected = Result<Arc<Ready>, Trouble>;

#[derive(Default)]
pub(crate) struct Inner {
    pub configuration: Option<Configuration>,
    channels: HashMap<AlertChannelId, Connected>,
    pub members: Vec<Member>,
    pub state: State,
    pub watches: Watches,
    /// At most two: the first may have reached the store although its reply was lost, so it stays as it is.
    unsaved: VecDeque<Change>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Saved {
    Yes,
    /// The store does not answer. The change waits in memory.
    Offline,
    /// Somebody else was faster. The state is theirs now.
    Stale,
}

pub struct Alerts {
    pub(crate) store: Arc<dyn AlertStore>,
    pub(crate) outbound: Outbound,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) entropy: Arc<dyn Entropy>,
    inner: Mutex<Inner>,
}

/// Runs a call to the store, but not for ever.
pub(crate) async fn within<T, E: From<StoreError>>(
    call: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let result = timeout(STORE_TIMEOUT, call).await;
    result.unwrap_or_else(|_| Err(StoreError::Unavailable("it took too long".into()).into()))
}

impl Alerts {
    pub fn new(
        store: Arc<dyn AlertStore>,
        outbound: Outbound,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {
            store,
            outbound,
            clock,
            entropy,
            inner: Mutex::default(),
        }
    }

    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, Inner> {
        self.inner.lock().await
    }

    /// Opens and resolves incidents and plans their notices. Call it every few seconds: times in rules are
    /// as exact as these calls. Never waits for a channel.
    pub async fn evaluate(&self, facts: &Snapshot) {
        let mut inner = self.lock().await;
        self.refresh(&mut inner).await;
        for _ in 0..TRIES {
            let Inner {
                configuration: Some(configuration),
                members,
                state,
                watches,
                ..
            } = &mut *inner
            else {
                return;
            };
            let now = self.clock.now();
            let mut step = Step::new(state, configuration, members, &*self.entropy, now);
            step.observe(watches, facts);
            let change = step.finish();
            if change.is_empty() {
                return;
            }
            let (incidents, notices) = (change.incidents.len(), change.deliveries.len());
            tracing::info!(event = "alerts.changed", incidents, notices);
            if self.commit(&mut inner, change).await != Saved::Stale {
                return;
            }
        }
    }

    // Storage ---------------------------------------------------------------------------

    /// Takes over what others changed. Returns whether the store answers. When it does not, everything
    /// stays as last loaded.
    pub(crate) async fn refresh(&self, inner: &mut Inner) -> bool {
        let loaded = async {
            if self.flush(inner).await == Saved::Offline {
                return Err(None);
            }
            self.load(inner).await.map_err(Some)
        };
        match loaded.await {
            Ok(()) => true,
            Err(error) => {
                if let Some(error) = error {
                    tracing::warn!(event = "alerts.store_unavailable", %error);
                }
                false
            }
        }
    }

    async fn load(&self, inner: &mut Inner) -> Result<(), StoreError> {
        let configuration = within(self.store.configuration()).await?;
        let version = configuration.version;
        let known = inner.configuration.as_ref().map(|c| c.version);
        // Without the secrets of this version the old channels stay until the next call.
        if known != Some(version)
            && let Some(secrets) = within(self.store.channel_secrets(version)).await?
        {
            let mut secrets: HashMap<_, _> = secrets.into_iter().collect();
            let channels = configuration.channels.iter().map(|channel| {
                let secrets = secrets.remove(&channel.id).unwrap_or_default();
                let settings = Settings::parse(channel.kind, &channel.settings, secrets);
                (channel.id, settings)
            });
            let settings: Vec<_> = channels.collect();
            let outbound = self.outbound.clone();
            let connect = move || {
                let connected = settings.into_iter().map(|(id, settings)| {
                    let settings = settings.map_err(|_| invalid());
                    let ready = settings.and_then(|s| Ready::connect(s, &outbound));
                    (id, ready.map(Arc::new))
                });
                connected.collect()
            };
            // It reads certificates from disk.
            if let Ok(channels) = tokio::task::spawn_blocking(connect).await {
                inner.channels = channels;
                inner.configuration = Some(configuration);
            }
        }
        let asks_members = inner
            .configuration
            .iter()
            .flat_map(|c| &c.rules)
            .any(|rule| {
                let mut targets = rule.notify.iter().chain(&rule.escalate_to);
                targets.any(|target| matches!(target, Target::Members { .. }))
            });
        if asks_members {
            inner.members = within(self.store.members()).await?;
        }
        if let Some(active) = within(self.store.active(inner.state.revision)).await? {
            inner.state = active.into();
        }
        Ok(())
    }

    async fn commit(&self, inner: &mut Inner, mut change: Change) -> Saved {
        match inner.unsaved.len() {
            0 => change.replaces = inner.state.revision,
            1 => change.replaces = inner.unsaved.back().map(|last| last.becomes),
            _ => {
                if let Some(last) = inner.unsaved.back_mut() {
                    last.append(change);
                }
                return self.flush(inner).await;
            }
        }
        inner.unsaved.push_back(change);
        self.flush(inner).await
    }

    async fn flush(&self, inner: &mut Inner) -> Saved {
        while let Some(change) = inner.unsaved.front().cloned() {
            let becomes = change.becomes;
            match within(self.store.save(change, None)).await {
                Ok(()) => {
                    inner.state.revision = Some(becomes);
                    inner.unsaved.pop_front();
                }
                Err(ChangeError::Stale) => {
                    inner.unsaved.clear();
                    inner.state.revision = None;
                    return match within(self.store.active(None)).await {
                        Ok(active) => {
                            inner.state = active.unwrap_or_default().into();
                            Saved::Stale
                        }
                        Err(_) => Saved::Offline,
                    };
                }
                Err(error) => {
                    tracing::warn!(event = "alerts.store_unavailable", %error);
                    return Saved::Offline;
                }
            }
        }
        Saved::Yes
    }

    // Delivery --------------------------------------------------------------------------

    /// Sends what is due, each channel at its own pace. Safe to call while another call or another instance
    /// does the same.
    pub async fn deliver(&self) {
        // A channel in trouble gets one attempt per call.
        let mut resting = HashSet::new();
        let started = Instant::now();
        while started.elapsed() < ROUND {
            let claimed = self.claim(&resting).await;
            if claimed.is_empty() {
                return;
            }
            let mut by_channel: HashMap<AlertChannelId, Vec<Job>> = HashMap::new();
            for job in claimed {
                let jobs = by_channel.entry(job.delivery.to.channel).or_default();
                jobs.push(job);
            }
            let sending = by_channel.into_values().map(|jobs| self.send(jobs));
            let results: Vec<_> = join_all(sending).await.into_iter().flatten().collect();
            for (delivery, result) in &results {
                if !matches!(result, Attempt::Sent | Attempt::Denied) {
                    resting.insert(delivery.to.channel);
                }
            }
            self.record(&results).await;
        }
    }

    /// The oldest due notice of each destination, so that they arrive in order.
    async fn claim(&self, resting: &HashSet<AlertChannelId>) -> Vec<Job> {
        let mut inner = self.lock().await;
        let mut is_online = self.refresh(&mut inner).await;
        let now = self.clock.now();
        let is_critical = |delivery: &Delivery| delivery.notice.severity == Severity::Critical;
        for _ in 0..TRIES {
            let mut seen = HashSet::new();
            let mut change = Change::new(now, &*self.entropy);
            for delivery in &mut inner.state.deliveries {
                let can_go = is_online || is_critical(delivery);
                if !can_go || !seen.insert(delivery.to.clone()) {
                    continue;
                }
                let is_free = delivery.claimed_until.is_none_or(|until| until <= now);
                let is_resting = resting.contains(&delivery.to.channel);
                if is_free && !is_resting && delivery.next_at <= now {
                    delivery.claimed_until = Some(now.plus(CLAIM));
                    change.deliveries.push(delivery.clone());
                }
            }
            if change.deliveries.is_empty() {
                return Vec::new();
            }
            let mut claimed = change.deliveries.clone();
            match self.commit(&mut inner, change).await {
                Saved::Stale => {
                    is_online = true;
                    continue;
                }
                Saved::Yes => {}
                Saved::Offline => {
                    claimed.retain(is_critical);
                    for delivery in &mut inner.state.deliveries {
                        if !is_critical(delivery) {
                            delivery.claimed_until = None;
                        }
                    }
                }
            }
            let jobs = claimed.into_iter().map(|delivery| {
                let channel = inner.channels.get(&delivery.to.channel);
                let channel = channel.cloned();
                let channel =
                    channel.unwrap_or_else(|| Err(Trouble::give_up("The channel was removed.")));
                // Access may have ended since the notice was planned.
                let is_allowed = delivery.reader.as_ref().is_none_or(|reader| {
                    let member = inner.members.iter().find(|m| m.user == reader.user);
                    member.is_some_and(|member| {
                        let mut needs = reader.needs.iter();
                        needs.all(|(scope, permission)| member.holds(*permission, *scope, now))
                    })
                });
                Job {
                    delivery,
                    channel,
                    is_allowed,
                }
            });
            return jobs.collect();
        }
        Vec::new()
    }

    /// One after the other. The first trouble with the service ends the round for this channel.
    async fn send(&self, jobs: Vec<Job>) -> Vec<(Delivery, Attempt)> {
        let started = Instant::now();
        let mut stopped: Option<TroubleKind> = None;
        let mut results = Vec::with_capacity(jobs.len());
        for job in jobs {
            let to = job.delivery.to.address.as_ref();
            let attempt = if !job.is_allowed {
                Attempt::Denied
            } else if let Some(kind) = stopped {
                Attempt::Postponed(kind)
            } else if started.elapsed() >= ROUND {
                Attempt::Postponed(TroubleKind::Retry)
            } else {
                let sent = match &job.channel {
                    Ok(ready) => ready.send(&job.delivery.notice, to, self.clock.now()).await,
                    Err(trouble) => Err(trouble.clone()),
                };
                match sent {
                    Ok(()) => Attempt::Sent,
                    Err(trouble) => {
                        tracing::warn!(
                            event = "alerts.notice_failed",
                            notice = %job.delivery.id,
                            channel = %job.delivery.to.channel,
                            reason = %trouble,
                        );
                        if trouble.kind != TroubleKind::GiveUp {
                            stopped = Some(trouble.kind);
                        }
                        Attempt::Failed(trouble)
                    }
                }
            };
            results.push((job.delivery, attempt));
        }
        results
    }

    async fn record(&self, results: &[(Delivery, Attempt)]) {
        let mut inner = self.lock().await;
        let now = self.clock.now();
        let results: HashMap<NoticeId, &Attempt> =
            results.iter().map(|(d, attempt)| (d.id, attempt)).collect();
        for _ in 0..TRIES {
            let mut change = Change::new(now, &*self.entropy);
            for delivery in &mut inner.state.deliveries {
                if let Some(attempt) = results.get(&delivery.id) {
                    delivery.apply(attempt, now);
                    change.deliveries.push(delivery.clone());
                }
            }
            inner
                .state
                .deliveries
                .retain(|delivery| delivery.state == DeliveryState::Pending);
            if change.is_empty() || self.commit(&mut inner, change).await != Saved::Stale {
                return;
            }
        }
    }

    /// Connects a channel that is not in use, for a test.
    pub(crate) async fn connect(
        &self,
        channel: &Channel,
        secrets: mailculvert_app::sources::StoredSecrets,
    ) -> Result<Ready, Trouble> {
        let settings = Settings::parse(channel.kind, &channel.settings, secrets);
        let settings = settings.map_err(|_| invalid())?;
        let outbound = self.outbound.clone();
        let connect = move || Ready::connect(settings, &outbound);
        let connected = tokio::task::spawn_blocking(connect).await;
        connected.unwrap_or_else(|_| Err(invalid()))
    }
}

fn invalid() -> Trouble {
    Trouble::give_up("The settings of the channel are not valid.")
}

struct Job {
    delivery: Delivery,
    channel: Connected,
    is_allowed: bool,
}

enum Attempt {
    Sent,
    /// The reader may not see it any more.
    Denied,
    Failed(Trouble),
    /// Not tried, because the service was in trouble with another notice.
    Postponed(TroubleKind),
}

impl Delivery {
    fn apply(&mut self, attempt: &Attempt, now: Timestamp) {
        self.claimed_until = None;
        let (kind, is_attempt) = match attempt {
            Attempt::Sent => {
                self.attempts += 1;
                self.state = DeliveryState::Sent;
                self.trouble = None;
                return;
            }
            Attempt::Denied => {
                self.state = DeliveryState::Failed;
                self.trouble = Some("The member has no access any more.".to_owned());
                return;
            }
            Attempt::Failed(trouble) => {
                self.attempts += 1;
                self.trouble = Some(trouble.text.clone());
                (trouble.kind, true)
            }
            Attempt::Postponed(kind) => (*kind, false),
        };
        let pause = if is_attempt {
            let doubled = FIRST_RETRY * 2_u32.saturating_pow((self.attempts - 1).min(8));
            doubled.min(LAST_RETRY)
        } else {
            FIRST_RETRY
        };
        let pause = match kind {
            TroubleKind::Wait(seconds) => pause.max(Duration::from_secs(seconds)),
            TroubleKind::Retry | TroubleKind::GiveUp => pause,
        };
        self.next_at = now.plus(pause);
        let is_over = self.next_at > self.created_at.plus(GIVE_UP);
        if kind == TroubleKind::GiveUp || is_over {
            self.state = DeliveryState::Failed;
        }
    }
}
