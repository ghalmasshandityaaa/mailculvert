//! What the process sees of itself, for the alert rules, and the way of alert mail through its own queue.

use std::{
    collections::{BTreeMap, HashMap},
    ops::Range,
    sync::Arc,
    time::{Duration, Instant},
};

use mailculvert_alerts::{
    About, Alerts, BackupFact, ConnectorFact, CredentialFact, DiskFact, FailureFact, GatewayMail,
    GatewayMessage, RouteFact, Snapshot, Subject as AlertSubject,
};
use mailculvert_app::{
    admin::{Changes, Subject},
    backup::BackupStore as _,
    certificate::{CertificateSource, Certified as _},
    header::HeaderScanner,
    insight::InsightStore as _,
    ports::{BoxFuture, Clock, DispatchStore as _, Entropy, StoreError},
    settings::LiveSettings,
    sources::{SourceState, SourceStore as _},
    submit::{Envelope, SubmitError, Submitted, Submitter},
};
use mailculvert_connectors::Connectors;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{AccountId, EventId, InstanceId, RequestId, SourceId},
    permission::Scope,
    routing::Target,
    state::{AccountState, BreakerState},
    submission::{EnvelopeSender, MessageClass, Origin, TenantScope},
    time::Timestamp,
};
use mailculvert_metrics::{Dimension, Measure, Metrics, Query, Ratio, Step};
use mailculvert_spool::FreeSpace;
use mailculvert_store::{Keeper, Store};
use serde::{Deserialize, Serialize};

use crate::{Fatal, insight, smtp::Dispatch, tls::Certificate};

const EVALUATE: Duration = Duration::from_secs(5);
/// On a large installation the facts take longer to collect; then they are collected less often.
const MAX_LOAD: u32 = 10;
const DELIVER: Duration = Duration::from_secs(2);
const STORE_TIMEOUT: Duration = Duration::from_secs(5);
/// For what changes slowly or costs more to find out.
const SLOW: Duration = Duration::from_secs(60);
/// Bounces and complaints of the last day.
const FAILURE_WINDOW: Duration = Duration::from_secs(86_400);
/// What another instance saw counts for so long.
const SHARED: Duration = Duration::from_secs(60);

/// Renewed at two thirds of this, a certificate still has the 14 days of the default alert rule.
const SHORT_LIFETIME: Duration = Duration::from_secs(42 * 86_400);

const FEED: Duration = Duration::from_secs(1);
const FEED_PAGE: u32 = 500;
/// An event gets its time before its transaction commits.
const FEED_OVERLAP: Duration = Duration::from_secs(5);

fn earlier(at: Timestamp, by: Duration) -> Timestamp {
    let by = i64::try_from(by.as_micros()).unwrap_or(i64::MAX);
    Timestamp::from_micros(at.as_micros().saturating_sub(by))
}

async fn within<T>(call: impl Future<Output = Result<T, StoreError>>) -> Result<T, StoreError> {
    let result = tokio::time::timeout(STORE_TIMEOUT, call).await;
    result.unwrap_or_else(|_| Err(StoreError::Unavailable("it took too long".into())))
}

/// What one instance alone can see. Without the others' part, an instance that sees no trouble would
/// resolve the incident of the one that does.
#[derive(Default, Serialize, Deserialize)]
struct Observation {
    breakers: Vec<(AccountId, BreakerState)>,
    /// Whether it is down, and its lag.
    connectors: Vec<(SourceId, bool, Option<u64>)>,
    /// Accounts and sources whose credentials are refused. An older version does not say.
    #[serde(default)]
    refused: Vec<AlertSubject>,
    /// Bytes that are free, and the reserve.
    disk: Option<(u64, u64)>,
    metrics_until: Option<Timestamp>,
    /// When the certificate ends that this instance shows to clients. An older version does not say.
    #[serde(default)]
    certificate_until: Option<Timestamp>,
}

impl Observation {
    /// The worse of both, except for metrics, which are complete when one instance has them.
    fn join(&mut self, other: Self) {
        self.breakers.extend(other.breakers);
        self.connectors.extend(other.connectors);
        self.refused.extend(other.refused);
        let margin = |disk: &(u64, u64)| disk.0.saturating_sub(disk.1);
        self.disk = self.disk.into_iter().chain(other.disk).min_by_key(margin);
        self.metrics_until = self.metrics_until.max(other.metrics_until);
        let ends = self.certificate_until.into_iter();
        self.certificate_until = ends.chain(other.certificate_until).min();
    }
}

#[derive(Default)]
struct SlowFacts {
    read_at: Option<Instant>,
    failures: Option<Vec<FailureFact>>,
    metrics_until: Option<Timestamp>,
    audit_chain_intact: Option<bool>,
    backup: Option<BackupFact>,
}

pub struct Watcher {
    pub store: Store,
    pub instance: InstanceId,
    pub dispatcher: Arc<Dispatch>,
    pub connectors: Arc<Connectors>,
    pub keeper: Keeper,
    pub metrics: Arc<Metrics>,
    pub space: Arc<FreeSpace>,
    pub certificate: Arc<Certificate>,
    pub clock: Arc<dyn Clock>,
}

impl Watcher {
    pub async fn run(self, alerts: Arc<Alerts>) -> Result<(), Fatal> {
        let mut slow = SlowFacts {
            // Before the first complete interval, a gap is counted from here.
            metrics_until: Some(self.clock.now()),
            ..SlowFacts::default()
        };
        loop {
            let started = Instant::now();
            let snapshot = self.look(&mut slow).await;
            let took = started.elapsed();
            alerts.evaluate(&snapshot).await;
            tokio::time::sleep(EVALUATE.max(took * MAX_LOAD)).await;
        }
    }

    async fn look(&self, slow: &mut SlowFacts) -> Snapshot {
        let now = self.clock.now();
        let space = Arc::clone(&self.space);
        let health = self.connectors.health();
        let accounts = self.dispatcher.refused_accounts().into_iter();
        let sources = health.iter().filter(|health| health.credentials_refused);
        let refused = accounts
            .map(AlertSubject::Account)
            .chain(sources.map(|health| AlertSubject::Source(health.source)));
        let mut seen = Observation {
            refused: refused.collect(),
            breakers: self.dispatcher.troubled_accounts(),
            connectors: health
                .into_iter()
                .map(|health| {
                    let is_down =
                        matches!(health.state, SourceState::Failing | SourceState::Stopped);
                    (health.source, is_down, health.lag)
                })
                .collect(),
            disk: tokio::task::spawn_blocking(move || space.read())
                .await
                .unwrap_or_default(),
            metrics_until: slow.metrics_until,
            certificate_until: self.certificate.served().expires_at,
        };
        let shared = self
            .store
            .share_observations(self.instance, &seen, earlier(now, SHARED), now);
        for other in within(shared).await.unwrap_or_default() {
            seen.join(other);
        }
        let stored = match within(self.stored(now, &seen, slow)).await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                tracing::warn!(event = "alerts.facts_not_read", %error);
                Snapshot::default()
            }
        };
        Snapshot {
            disk: seen.disk.map(|(free_bytes, reserve_bytes)| DiskFact {
                free_bytes,
                reserve_bytes,
            }),
            metrics_until: seen.metrics_until,
            ..stored
        }
    }

    async fn stored(
        &self,
        now: Timestamp,
        seen: &Observation,
        slow: &mut SlowFacts,
    ) -> Result<Snapshot, StoreError> {
        let facts = self.store.alert_facts(now).await?;
        let mut snapshot = facts.snapshot;
        let troubled: HashMap<_, _> = seen.breakers.iter().copied().collect();
        for account in snapshot.accounts.iter_mut().flatten() {
            if let AlertSubject::Account(id) = account.about.subject
                && troubled.contains_key(&id)
            {
                // Also while it waits for its probe: only a success ends the trouble.
                account.breaker = BreakerState::Open;
            }
        }
        let mut routes = Vec::with_capacity(facts.sending.len());
        for (tenant, about) in &facts.sending {
            if let Some(eligible_accounts) = self.eligible(*tenant, &troubled, now).await? {
                routes.push(RouteFact {
                    about: about.clone(),
                    eligible_accounts,
                });
            }
        }
        snapshot.routes = Some(routes);
        snapshot.connectors = Some(self.sources(seen).await?);
        if let Some(expires_at) = seen.certificate_until
            && !self.is_short_lived_and_renewed().await?
        {
            let certificate = CredentialFact {
                about: About {
                    subject: AlertSubject::Certificate,
                    scope: Scope::Instance,
                    shared_with: Vec::new(),
                    name: "TLS certificate".to_owned(),
                },
                expires_at: Some(expires_at),
                refused: false,
            };
            snapshot
                .credentials
                .get_or_insert_default()
                .push(certificate);
        }
        let accounts = snapshot.accounts.iter().flatten().map(|a| &a.about);
        let sources = snapshot.connectors.iter().flatten().map(|c| &c.about);
        let refused = accounts
            .chain(sources)
            .filter(|about| seen.refused.contains(&about.subject));
        let refused: Vec<_> = refused
            .map(|about| CredentialFact {
                about: about.clone(),
                expires_at: None,
                refused: true,
            })
            .collect();
        snapshot.credentials.get_or_insert_default().extend(refused);
        if slow.read_at.is_none_or(|at| at.elapsed() >= SLOW) {
            let accounts = snapshot.accounts.iter().flatten().map(|a| &a.about);
            let environments = facts.sending.iter().map(|(_, about)| about);
            let known: Vec<&About> = accounts.chain(environments).collect();
            self.read_slow(slow, &known, now).await?;
        }
        snapshot.failures.clone_from(&slow.failures);
        snapshot.audit_chain_intact = slow.audit_chain_intact;
        snapshot.backup = slow.backup;
        Ok(snapshot)
    }

    /// Some authorities issue for days only. Such a certificate always ends soon, and that is trouble only
    /// when its renewal fails.
    async fn is_short_lived_and_renewed(&self) -> Result<bool, StoreError> {
        let served = self.certificate.served();
        let lifetime = served.expires_at.zip(served.issued_at);
        let is_short = lifetime.is_some_and(|(end, start)| end.since(start) < SHORT_LIFETIME);
        if served.source != CertificateSource::Managed || !is_short {
            return Ok(false);
        }
        let managed = self.store.managed_certificate().await?;
        Ok(managed.is_some_and(|managed| managed.failures == 0))
    }

    /// Accounts that the policy names and that could take mail now. `None` when no pool is meant to: such a
    /// policy denies or captures everything.
    async fn eligible(
        &self,
        tenant: TenantScope,
        troubled: &HashMap<AccountId, BreakerState>,
        now: Timestamp,
    ) -> Result<Option<u32>, StoreError> {
        let inputs = self.store.routing_inputs(tenant, now).await?;
        let Some(policy) = inputs.policy else {
            return Ok(Some(0));
        };
        if policy.pools().is_empty() {
            return Ok(None);
        }
        let members = || policy.pools().iter().flat_map(|pool| &pool.members);
        let usable = inputs.accounts.iter().filter(|account| {
            account.state == AccountState::Enabled
                && !troubled.contains_key(&account.id)
                && account
                    .limits
                    .iter()
                    .all(|l| l.limit.remaining(l.usage) > 0)
                && members().any(|member| member.target == Target::Account(account.id))
        });
        Ok(Some(u32::try_from(usable.count()).unwrap_or(u32::MAX)))
    }

    /// Of all enabled sources. A paused one is neither down nor behind.
    async fn sources(&self, seen: &Observation) -> Result<Vec<ConnectorFact>, StoreError> {
        let set = self.store.inputs().await?;
        let enabled = set.sources.into_iter().filter(|s| s.enabled && !s.paused);
        let facts = enabled.map(|source| {
            let reports = || seen.connectors.iter().filter(|(id, ..)| *id == source.id);
            ConnectorFact {
                is_down: reports().any(|(_, is_down, _)| *is_down),
                lag: reports().filter_map(|(.., lag)| *lag).max(),
                about: About {
                    subject: AlertSubject::Source(source.id),
                    scope: Scope::Environment(source.tenant),
                    shared_with: Vec::new(),
                    name: source.name.as_str().to_owned(),
                },
            }
        });
        Ok(facts.collect())
    }

    async fn read_slow(
        &self,
        slow: &mut SlowFacts,
        known: &[&About],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        slow.read_at = Some(Instant::now());
        let checked = self.store.chain_check().await?;
        slow.audit_chain_intact = checked.map(|check| check.result.is_ok());
        let backup = self.keeper.overview(now).await?.health;
        slow.backup = Some(BackupFact {
            failed: backup.failed.is_some(),
            overdue: backup.overdue,
        });
        match self.failures(known, now).await {
            Some((failures, until)) => {
                slow.failures = Some(failures);
                slow.metrics_until = slow.metrics_until.max(until);
            }
            // The gap grows from the last complete interval.
            None => slow.failures = None,
        }
        Ok(())
    }

    /// From the metrics, which can be away. Also returns up to when they are complete.
    async fn failures(
        &self,
        known: &[&About],
        now: Timestamp,
    ) -> Option<(Vec<FailureFact>, Option<Timestamp>)> {
        const BY_ENVIRONMENT: &[Dimension] = &[
            Dimension::Workspace,
            Dimension::Project,
            Dimension::Environment,
        ];
        const BY_ACCOUNT: &[Dimension] = &[Dimension::Account];
        let store = self.metrics.store()?;
        let range = Range {
            start: earlier(now, FAILURE_WINDOW),
            end: now,
        };
        // Sent, bounced and complained.
        let mut counts: BTreeMap<Vec<String>, (u64, u64, u64)> = BTreeMap::new();
        let mut until = None;
        for group in [BY_ENVIRONMENT, BY_ACCOUNT] {
            for ratio in [Ratio::BounceRate, Ratio::ComplaintRate] {
                let zone = insight::utc();
                let mut query = Query::new(Measure::Ratio(ratio), range.clone(), Step::Whole, zone);
                query.group_by = group.to_vec();
                query.min_sample = 1;
                let answer = store.query(&[Scope::Instance], &query);
                let answer = tokio::time::timeout(STORE_TIMEOUT, answer).await.ok()?;
                let answer = match answer {
                    Ok(answer) => answer,
                    Err(error) => {
                        tracing::warn!(event = "alerts.metrics_not_read", %error);
                        return None;
                    }
                };
                until = until.max(answer.complete_to);
                for line in answer.series {
                    let Some(rate) = line.total.value else {
                        continue;
                    };
                    let count = failed(rate, line.total.sample);
                    let entry = counts.entry(line.key).or_default();
                    entry.0 = entry.0.max(line.total.sample);
                    match ratio {
                        Ratio::BounceRate => entry.1 = count,
                        _ => entry.2 = count,
                    }
                }
            }
        }
        let facts = known.iter().filter_map(|about| {
            let key = match about.subject {
                AlertSubject::Account(id) => vec![id.to_string()],
                AlertSubject::Environment(tenant) => vec![
                    tenant.workspace.to_string(),
                    tenant.project.to_string(),
                    tenant.environment.to_string(),
                ],
                _ => return None,
            };
            let &(sent, bounced, complained) = counts.get(&key)?;
            Some(FailureFact {
                about: (*about).clone(),
                sent,
                bounced,
                complained,
            })
        });
        Some((facts.collect(), until))
    }
}

/// The metrics give a rate and what it was made of.
#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a rate is between 0 and 1, and the count of a day is far below 2^52"
)]
fn failed(rate: f64, sample: u64) -> u64 {
    (rate * sample as f64).round() as u64
}

/// Sends notices, each channel at its own pace.
pub async fn deliver(alerts: Arc<Alerts>) -> Result<(), Fatal> {
    loop {
        alerts.deliver().await;
        tokio::time::sleep(DELIVER).await;
    }
}

/// Tells open dashboards of every step of an incident, whichever instance or person took it.
pub async fn feed(store: Store, changes: Changes, clock: Arc<dyn Clock>) -> Result<(), Fatal> {
    let mut since = clock.now();
    let mut seen: HashMap<EventId, Timestamp> = HashMap::new();
    loop {
        tokio::time::sleep(FEED).await;
        let next = earlier(clock.now(), FEED_OVERLAP);
        match store.incident_changes(since, FEED_PAGE).await {
            Ok(events) => {
                let is_full = events.len() >= FEED_PAGE as usize;
                let last = events.last().map(|(_, at, ..)| *at);
                for (id, at, incident, about) in events {
                    if seen.insert(id, at).is_some() {
                        continue;
                    }
                    let subject = |is_shared| Subject::Incident {
                        id: incident,
                        permission: about.subject.permission(),
                        is_shared,
                    };
                    changes.publish(about.scope, subject(false));
                    for workspace in &about.shared_with {
                        let scope = Scope::Workspace {
                            workspace: *workspace,
                        };
                        changes.publish(scope, subject(true));
                    }
                }
                since = match last {
                    // More events at one time than a page holds would otherwise be read for ever.
                    Some(at) if is_full => at.max(since.plus(Duration::from_micros(1))),
                    _ => since.max(next),
                };
                seen.retain(|_, at| *at >= since);
            }
            Err(error) => tracing::warn!(event = "incidents.feed_failed", %error),
        }
    }
}

/// Alert mail through the queue of the gateway, as class `notification`: it takes no permit that is kept for
/// urgent mail, and waits behind it.
pub struct AlertMail {
    pub dispatcher: Arc<Dispatch>,
    pub store: Store,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub settings: LiveSettings,
}

impl GatewayMail for AlertMail {
    fn submit<'a>(&'a self, message: GatewayMessage<'a>) -> BoxFuture<'a, Result<(), DomainError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let inputs = self.store.routing_inputs(message.tenant, now).await?;
            // No policy also means that the project is not one of this workspace.
            if inputs.policy.is_none() {
                return Err(ErrorCode::SenderNotAuthorized.into());
            }
            let senders = inputs.accounts.into_iter().flat_map(|a| a.senders);
            let senders = senders.filter(|own| own.serves(message.tenant.workspace));
            let senders = senders.map(|own| own.pattern);
            let submitter = Submitter {
                tenant: message.tenant,
                origin: Origin::Alert {
                    notice: message.key,
                },
                senders: senders.collect(),
                null_sender: false,
                classes: [MessageClass::Notification].into(),
                max_size: self.settings.get().delivery.max_message_bytes,
                max_recipients: 1,
            };
            let mut random = [0; 10];
            self.entropy.fill(&mut random);
            let key = message.key.to_string();
            let envelope = Envelope {
                request_id: RequestId::new(now, random),
                external_request_id: None,
                smtp_session_id: None,
                client: None,
                sender: EnvelopeSender::Mailbox(message.from.clone()),
                recipients: vec![message.to.clone()],
                class: Some(MessageClass::Notification),
                usual_class: MessageClass::Notification,
                send_at: None,
                expires_at: None,
                idempotency_key: Some(key.parse().map_err(|_| ErrorCode::Internal)?),
                synchronous: None,
            };
            let draft = self.dispatcher.submit(submitter, envelope, b"");
            let mut draft = draft.await.map_err(SubmitError::error)?;
            draft.write(&message.mime).await?;
            let mut header = HeaderScanner::new(message.mime.len(), 1);
            let scan = header.push(&message.mime).and_then(|()| header.finish());
            // The gateway wrote it itself.
            let scan = scan.map_err(|_| ErrorCode::Internal)?;
            match draft.finish(scan).await.map_err(SubmitError::error)? {
                Submitted::Created { .. } | Submitted::Existing { .. } => Ok(()),
                Submitted::Conflict => Err(ErrorCode::IdempotencyConflict.into()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worse_view_of_two_instances_counts() {
        let at = Timestamp::from_micros;
        let mut own = Observation {
            disk: Some((900, 100)),
            metrics_until: Some(at(5)),
            ..Observation::default()
        };
        own.join(Observation {
            disk: Some((300, 200)),
            metrics_until: Some(at(9)),
            ..Observation::default()
        });
        assert_eq!(own.disk, Some((300, 200)));
        assert_eq!(own.metrics_until, Some(at(9)));
        own.join(Observation::default());
        assert_eq!(own.disk, Some((300, 200)));
        assert_eq!(own.metrics_until, Some(at(9)));
        assert_eq!(failed(0.052, 1000), 52);
    }
}
