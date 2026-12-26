//! Runs one source: connects, receives, has messages accepted, and tells the source what became of them.

use std::{
    collections::HashMap,
    future::Future,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use futures_util::FutureExt;
use mailculvert_app::{
    ports::StoreError,
    sources::{
        Quarantined, SourceForm, SourceHealth, SourceLoss, SourceRecord, SourceState, StoredSource,
    },
    submit::{Envelope, SubmitError, Submitted},
};
use mailculvert_domain::{
    error::ErrorCode,
    id::RequestId,
    submission::{MessageClass, SourcePosition},
    time::Timestamp,
};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    connectors::{Shared, client},
    intake,
    message::{Content, Message},
    source::{Arrival, Outcome, Payload, Receipt, Refusal, Session, SourceError, check_size},
};

/// After this many deliveries, a message that this gateway fails on for no known reason is refused.
const MAX_ATTEMPTS: u32 = 10;
/// Failures are counted here as well, for sources that do not count deliveries.
const MAX_STRIKES: usize = 10_000;
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const LAG_TIMEOUT: Duration = Duration::from_secs(10);
const LAG_INTERVAL: Duration = Duration::from_secs(15);
/// For a source that reports a loss although its settings did not promise one.
const LOSS: &str = "messages were lost at the source before the gateway could take them";
/// A rate limit lets through at once what it held back for no longer than this.
const BURST: Duration = Duration::from_millis(50);

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the dashboard sees of one source.
pub(crate) struct Gauge(Mutex<SourceHealth>);

impl Gauge {
    pub fn new(record: &SourceRecord, now: Timestamp) -> Self {
        Self(Mutex::new(SourceHealth {
            source: record.id,
            version: record.version,
            state: SourceState::Connecting,
            since: now,
            problem: None,
            credentials_refused: false,
            lag: None,
            in_flight: 0,
            accepted: 0,
            duplicates: 0,
            refused: 0,
            retried: 0,
            last_accepted_at: None,
            loss: None,
        }))
    }

    pub fn read(&self) -> SourceHealth {
        lock(&self.0).clone()
    }

    pub fn change(&self, change: impl FnOnce(&mut SourceHealth)) {
        change(&mut lock(&self.0));
    }

    pub fn enter(&self, state: SourceState, problem: Option<String>, now: Timestamp) {
        self.change(|health| {
            if health.state != state {
                health.since = now;
            }
            health.state = state;
            health.problem = problem;
            health.credentials_refused = false;
        });
    }
}

/// One configuration of one source.
pub(crate) struct Runner {
    shared: Arc<Shared>,
    record: SourceRecord,
    gauge: Arc<Gauge>,
    working: Semaphore,
    /// The earliest time for the next message under the rate limit.
    next_start: Mutex<Instant>,
    /// Messages that wait for the gateway. While there is one, no more are received.
    waiting: watch::Sender<usize>,
    /// By position.
    strikes: Mutex<HashMap<String, u32>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wish {
    Run,
    Pause,
    End,
}

/// What to tell the source.
enum Decision {
    Accept {
        is_new: bool,
    },
    Refuse(Refusal),
    Retry,
    /// This process stops working on the message.
    Release,
}

/// Why a message was not accepted.
enum Trouble {
    Refused(Refusal),
    /// The gateway failed, and it is not known why. It may be this message.
    Unexpected,
    Stopped,
}

/// Waits while the gateway cannot store anything. The message stays at the source meanwhile.
struct Patience<'a> {
    runner: &'a Runner,
    stop: &'a CancellationToken,
    tries: u32,
}

impl<'a> Patience<'a> {
    const fn new(runner: &'a Runner, stop: &'a CancellationToken) -> Self {
        Self {
            runner,
            stop,
            tries: 0,
        }
    }

    async fn wait(&mut self) -> Result<(), Trouble> {
        if self.tries == 0 {
            self.runner.waiting.send_modify(|count| *count += 1);
            self.runner.enter(SourceState::Waiting, None);
        }
        self.tries += 1;
        let delay = self.runner.shared.backoff(self.tries);
        tokio::select! {
            () = self.stop.cancelled() => Err(Trouble::Stopped),
            () = tokio::time::sleep(delay) => Ok(()),
        }
    }
}

impl Drop for Patience<'_> {
    fn drop(&mut self) {
        if self.tries == 0 {
            return;
        }
        self.runner.waiting.send_modify(|count| *count -= 1);
        if *self.runner.waiting.borrow() == 0 {
            self.runner.enter(SourceState::Running, None);
        }
    }
}

async fn next<T>(future: &mut Option<impl Future<Output = T> + Unpin>) -> T {
    match future {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

impl Runner {
    pub fn new(shared: Arc<Shared>, record: SourceRecord, gauge: Arc<Gauge>) -> Self {
        let form = SourceForm::find(&record.kind);
        let warning = form.and_then(|form| form.loss_warning(&record.settings));
        gauge.change(|health| {
            health.version = record.version;
            let counted = health.loss.map_or(0, |loss| loss.counted);
            if warning.is_some() || counted == 0 {
                health.loss = warning.map(|warning| SourceLoss { warning, counted });
            }
        });
        Self {
            shared,
            working: Semaphore::new(record.concurrency as usize),
            next_start: Mutex::new(Instant::now()),
            waiting: watch::Sender::new(0),
            strikes: Mutex::default(),
            record,
            gauge,
        }
    }

    fn enter(&self, state: SourceState, problem: Option<String>) {
        self.gauge.enter(state, problem, self.shared.clock.now());
    }

    fn count_lost(&self, session: &dyn Session, last: bool) {
        let lost = session.lost(last);
        if lost == 0 {
            return;
        }
        tracing::warn!(event = "source.messages_lost", source = %self.record.id, lost);
        self.gauge.change(|health| {
            let none = SourceLoss {
                warning: LOSS,
                counted: 0,
            };
            health.loss.get_or_insert(none).counted += lost;
        });
    }

    fn wish(&self, desired: Option<&SourceRecord>) -> Wish {
        match desired {
            _ if self.shared.stopping.is_cancelled() => Wish::End,
            Some(record) if record.version != self.record.version => Wish::End,
            Some(record) if record.paused => Wish::Pause,
            Some(_) => Wish::Run,
            None => Wish::End,
        }
    }

    async fn until_not(&self, wish: Wish, desired: &mut watch::Receiver<Option<SourceRecord>>) {
        tokio::select! {
            () = self.shared.stopping.cancelled() => {}
            _ = desired.wait_for(|next| self.wish(next.as_ref()) != wish) => {}
        }
    }

    /// Returns when there is another version, when the source is gone, or when the process stops.
    pub async fn run(self: Arc<Self>, desired: &mut watch::Receiver<Option<SourceRecord>>) {
        let mut failures = 0;
        loop {
            let wish = self.wish(desired.borrow().as_ref());
            match wish {
                Wish::End => return,
                Wish::Pause => {
                    self.enter(SourceState::Paused, None);
                    self.until_not(Wish::Pause, desired).await;
                    continue;
                }
                // The last problem stays visible until a connection works.
                Wish::Run if failures > 0 => {}
                Wish::Run => self.enter(SourceState::Connecting, None),
            }
            let started = Instant::now();
            let Err(error) = self.connect_and_work(desired).await else {
                failures = 0;
                continue;
            };
            if started.elapsed() > self.shared.config.last_retry {
                failures = 0;
            }
            failures += 1;
            tracing::warn!(event = "source.failed", source = %self.record.id, %error);
            self.enter(SourceState::Failing, Some(error.to_string()));
            let is_refused = matches!(error, SourceError::SignIn(_));
            self.gauge
                .change(|health| health.credentials_refused = is_refused);
            if matches!(error, SourceError::Final(_)) {
                self.until_not(Wish::Run, desired).await;
                failures = 0;
                continue;
            }
            tokio::select! {
                () = tokio::time::sleep(self.shared.backoff(failures)) => {}
                () = self.until_not(Wish::Run, desired) => {}
            }
        }
    }

    async fn connect_and_work(
        self: &Arc<Self>,
        desired: &mut watch::Receiver<Option<SourceRecord>>,
    ) -> Outcome {
        let stop = CancellationToken::new();
        let work = async {
            let session = tokio::select! {
                () = stop.cancelled() => return Ok(()),
                opened = tokio::time::timeout(OPEN_TIMEOUT, self.open()) => opened,
            };
            let session =
                session.map_err(|_| SourceError::Failed("the source did not answer in time"))??;
            self.enter(SourceState::Running, None);
            let result = self.receive(&*session, &stop).await;
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, session.close()).await;
            result
        };
        let mut work = std::pin::pin!(work);
        tokio::select! {
            result = &mut work => result,
            () = self.until_not(Wish::Run, desired) => {
                stop.cancel();
                work.await
            }
        }
    }

    async fn open(&self) -> Outcome<Box<dyn Session>> {
        let secrets = self
            .shared
            .store
            .source_secrets(self.record.id, self.record.version);
        let secrets = secrets.await.map_err(|error| {
            tracing::error!(event = "store.failed", %error);
            SourceError::Failed("the gateway cannot read its own storage")
        })?;
        let source = StoredSource {
            record: self.record.clone(),
            secrets: secrets.ok_or(SourceError::Failed("the configuration has changed"))?,
        };
        client(&source, &self.shared)?.open().await
    }

    /// Works on one connection until `stop` or an error. Every message is settled or given back then.
    async fn receive(self: &Arc<Self>, session: &dyn Session, stop: &CancellationToken) -> Outcome {
        let prefetch = self.record.prefetch as usize;
        let mut handlers = JoinSet::new();
        let mut waiting = self.waiting.subscribe();
        let memory = &self.shared.memory;
        let mut held = memory.watch();
        let mut lag = tokio::time::interval(LAG_INTERVAL);
        let mut receiving = None;
        // Runs next to the receiving, which may hold the connection that this needs.
        let mut measuring = None;
        let result = loop {
            let free = prefetch.saturating_sub(handlers.len());
            let is_waiting = *waiting.borrow_and_update() > 0;
            // A source that holds nothing may always take a message, so that no other one can stop it.
            let has_room = handlers.is_empty()
                || memory.has_room(*held.borrow_and_update(), self.shared.limit(&self.record));
            if receiving.is_none() && free > 0 && !is_waiting && has_room {
                let count = free.min(self.shared.at_once(&self.record));
                receiving = Some(session.receive(count, stop));
            }
            let in_flight = u32::try_from(handlers.len()).unwrap_or(u32::MAX);
            self.gauge.change(|health| health.in_flight = in_flight);
            tokio::select! {
                biased;
                () = stop.cancelled() => break Ok(()),
                Some(done) = handlers.join_next() => {
                    let failed = SourceError::Failed("a message could not be settled");
                    if let Err(error) = done.unwrap_or(Err(failed)) {
                        break Err(error);
                    }
                }
                received = next(&mut receiving) => {
                    receiving = None;
                    match received {
                        Ok(arrivals) => for arrival in arrivals {
                            let held = memory.hold(arrival.size);
                            let handled = Arc::clone(self).handle(arrival, stop.clone());
                            handlers.spawn(async move {
                                let _held = held;
                                handled.await
                            });
                        },
                        Err(error) => break Err(error),
                    }
                    self.count_lost(session, false);
                }
                _ = waiting.changed() => {}
                _ = held.changed(), if !has_room => {}
                _ = lag.tick(), if measuring.is_none() => {
                    self.count_lost(session, false);
                    measuring = Some(Box::pin(tokio::time::timeout(LAG_TIMEOUT, session.lag())));
                }
                known = next(&mut measuring) => {
                    measuring = None;
                    let known = known.ok().and_then(Result::ok).flatten();
                    self.gauge.change(|health| health.lag = known);
                }
            }
        };
        stop.cancel();
        drop(measuring);
        if let Some(receiving) = receiving
            && let Ok(arrivals) = receiving.await
        {
            for mut arrival in arrivals {
                // The source gives it out again by itself when this fails.
                let _ = arrival.receipt.release().await;
            }
        }
        while handlers.join_next().await.is_some() {}
        self.count_lost(session, true);
        self.gauge.change(|health| health.in_flight = 0);
        result
    }

    async fn handle(self: Arc<Self>, arrival: Arrival, stop: CancellationToken) -> Outcome {
        let Arrival {
            position,
            message,
            size,
            attempt,
            mut receipt,
        } = arrival;
        let keeps_refused = receipt.keeps_refused();
        let lease = receipt.lease();
        let decision = {
            let decide = self.decide(&position, message, size, attempt, keeps_refused, &stop);
            let mut decide = std::pin::pin!(decide);
            loop {
                let renewal = async {
                    match lease {
                        Some(lease) => tokio::time::sleep(lease / 3).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    biased;
                    decision = &mut decide => break decision,
                    () = renewal => {}
                }
                if !receipt.renew().await? {
                    return Ok(());
                }
            }
        };
        let source = self.record.id;
        if let (Decision::Accept { .. } | Decision::Refuse(_), Ok(position)) =
            (&decision, &position)
        {
            lock(&self.strikes).remove(position.as_str());
        }
        match decision {
            Decision::Accept { is_new } => {
                let now = self.shared.clock.now();
                self.gauge.change(|health| {
                    if is_new {
                        health.accepted += 1;
                        health.last_accepted_at = Some(now);
                    } else {
                        health.duplicates += 1;
                    }
                });
                receipt.accept().await
            }
            Decision::Refuse(refusal) => {
                let taken = if keeps_refused {
                    receipt.refuse(refusal).await?
                } else {
                    receipt.refusing(refusal);
                    receipt.accept().await?;
                    true
                };
                if taken {
                    let Refusal { code, reason } = refusal;
                    tracing::warn!(event = "source.message_refused", %source, %code, reason);
                    self.gauge.change(|health| {
                        health.refused += 1;
                        // The place for refused messages works, whatever was wrong with it before.
                        health.problem = None;
                    });
                    return Ok(());
                }
                tracing::error!(event = "source.refused_message_not_taken", %source);
                let problem = "the place for refused messages does not take them";
                self.gauge
                    .change(|health| health.problem = Some(problem.to_owned()));
                self.retry(&mut *receipt, attempt, &stop).await
            }
            Decision::Retry => {
                tracing::warn!(event = "source.message_retried", %source, attempt);
                self.gauge.change(|health| health.retried += 1);
                self.retry(&mut *receipt, attempt, &stop).await
            }
            Decision::Release => receipt.release().await,
        }
    }

    async fn retry(
        &self,
        receipt: &mut dyn Receipt,
        attempt: u32,
        stop: &CancellationToken,
    ) -> Outcome {
        let after = self.shared.backoff(attempt);
        tokio::select! {
            biased;
            result = receipt.retry(after) => result,
            () = stop.cancelled() => Ok(()),
        }
    }

    async fn decide(
        &self,
        position: &Result<SourcePosition, Refusal>,
        message: Result<Payload, Refusal>,
        size: u64,
        attempt: u32,
        keeps_refused: bool,
        stop: &CancellationToken,
    ) -> Decision {
        let turn = async {
            let permit = self.working.acquire().await;
            self.keep_rate().await;
            permit
        };
        let _permit = tokio::select! {
            biased;
            () = stop.cancelled() => return Decision::Release,
            permit = turn => permit,
        };
        let submitted = AssertUnwindSafe(self.submit(position, message, stop)).catch_unwind();
        let trouble = match submitted.await.unwrap_or(Err(Trouble::Unexpected)) {
            Ok(is_new) => return Decision::Accept { is_new },
            Err(trouble) => trouble,
        };
        let refusal = match trouble {
            Trouble::Stopped => return Decision::Release,
            Trouble::Refused(refusal) => refusal,
            Trouble::Unexpected if self.strike(position).max(attempt) < MAX_ATTEMPTS => {
                return Decision::Retry;
            }
            Trouble::Unexpected => Refusal::new(
                ErrorCode::Internal,
                "The gateway failed on this message too often.",
            ),
        };
        match self
            .confirm(position, refusal, size, keeps_refused, stop)
            .await
        {
            Ok(decision) => decision,
            Err(_) => Decision::Release,
        }
    }

    /// Counts a failure, and returns how many there were.
    fn strike(&self, position: &Result<SourcePosition, Refusal>) -> u32 {
        let Ok(position) = position else { return 1 };
        let mut strikes = lock(&self.strikes);
        if strikes.len() >= MAX_STRIKES {
            strikes.clear();
        }
        let count = strikes.entry(position.as_str().to_owned()).or_default();
        *count += 1;
        *count
    }

    async fn keep_rate(&self) {
        let Some(rate) = self.record.rate_per_second else {
            return;
        };
        let start = {
            let mut next = lock(&self.next_start);
            let now = Instant::now();
            let start = (*next).max(now.checked_sub(BURST).unwrap_or(now));
            *next = start + Duration::from_secs(1) / rate.get();
            start
        };
        tokio::time::sleep_until(start).await;
    }

    /// Whether the message is new. `false` when its position was accepted before.
    async fn submit(
        &self,
        position: &Result<SourcePosition, Refusal>,
        message: Result<Payload, Refusal>,
        stop: &CancellationToken,
    ) -> Result<bool, Trouble> {
        // First, because a connector does not look for an identity in a message that is too large.
        let message = message.map_err(Trouble::Refused)?;
        let size = message.body.len() + message.envelope.as_ref().map_or(0, Vec::len);
        check_size(size, self.shared.limit(&self.record)).map_err(Trouble::Refused)?;
        let position = position
            .as_ref()
            .map_err(|refusal| Trouble::Refused(*refusal))?;
        let message = Message::parse(message).map_err(Trouble::Refused)?;
        let envelope = self.envelope(&message);
        let trace = self.trace(&envelope);
        let config = &self.shared.config;
        let mut patience = Patience::new(self, stop);
        loop {
            let mut submitter = self.record.submitter(position.clone());
            submitter.max_size = submitter.max_size.min(self.shared.max_size());
            submitter.max_recipients = submitter.max_recipients.min(config.max_recipients);
            let content = match &message.content {
                Content::Structured(parts) => intake::Content::Structured(parts.structured()),
                Content::Mime { body, scan } => intake::Content::Mime {
                    trace: &trace,
                    body,
                    scan: scan.clone(),
                },
            };
            let submitted = self
                .shared
                .intake
                .submit(submitter, envelope.clone(), content);
            // An unconfirmed message may exist. The next try finds it by its position.
            let error = match submitted.await.map_err(SubmitError::error) {
                Ok(Submitted::Created { .. }) => return Ok(true),
                Ok(Submitted::Existing { .. }) => return Ok(false),
                Ok(Submitted::Conflict) => ErrorCode::IdempotencyConflict.into(),
                Err(error) => error,
            };
            match error.code() {
                ErrorCode::Internal => return Err(Trouble::Unexpected),
                code if code.is_retryable() => patience.wait().await?,
                code => return Err(Trouble::Refused(code.into())),
            }
        }
    }

    /// Before a refusal becomes final: a message that was accepted, but not acknowledged, may look wrong now,
    /// for example because it has expired since.
    async fn confirm(
        &self,
        position: &Result<SourcePosition, Refusal>,
        refusal: Refusal,
        size: u64,
        keeps_refused: bool,
        stop: &CancellationToken,
    ) -> Result<Decision, Trouble> {
        let journal = &self.shared.journal;
        let mut patience = Patience::new(self, stop);
        if let Ok(position) = position {
            loop {
                match journal.is_accepted(self.record.id, position).await {
                    Ok(true) => return Ok(Decision::Accept { is_new: false }),
                    Ok(false) => break,
                    Err(error) => {
                        report(&error);
                        patience.wait().await?;
                    }
                }
            }
        }
        if !keeps_refused {
            let entry = Quarantined {
                source: self.record.id,
                tenant: self.record.tenant,
                position: position.as_ref().ok().cloned(),
                code: refusal.code,
                reason: refusal.reason,
                size,
                at: self.shared.clock.now(),
            };
            while let Err(error) = journal.quarantine(entry.clone()).await {
                report(&error);
                patience.wait().await?;
            }
        }
        Ok(Decision::Refuse(refusal))
    }

    fn envelope(&self, message: &Message) -> Envelope {
        let mut allowed = self.record.classes.iter();
        let usual = match (allowed.next(), allowed.next()) {
            (Some(only), None) => *only,
            _ => MessageClass::Transactional,
        };
        Envelope {
            request_id: RequestId::new(self.shared.clock.now(), self.shared.random()),
            external_request_id: None,
            smtp_session_id: None,
            client: None,
            sender: message.sender.clone(),
            recipients: message.recipients.clone(),
            class: message.class,
            usual_class: usual,
            send_at: message.send_at,
            expires_at: message.expires_at,
            idempotency_key: message.idempotency_key.clone(),
            synchronous: None,
        }
    }

    /// The gateway's own header line for raw MIME. It does not say who sent the message.
    fn trace(&self, envelope: &Envelope) -> String {
        let now = jiff::Timestamp::from_microsecond(self.shared.clock.now().as_micros())
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(jiff::tz::TimeZone::UTC);
        let date = now.strftime("%a, %d %b %Y %H:%M:%S %z");
        let host = self.shared.config.hostname.as_str();
        let id = envelope.request_id;
        format!("Received: by {host}\r\n\tid {id};\r\n\t{date}\r\n")
    }
}

fn report(error: &StoreError) {
    tracing::error!(event = "store.failed", %error);
}
