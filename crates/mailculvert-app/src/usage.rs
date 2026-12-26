//! Asks providers regularly how much they count as used, because others may send through the same account.
//!
//! One gateway asks for one account at a time. Whatever the answer, mail goes on: a provider that does not answer
//! leaves the last figure in place until its window is over.

use std::{sync::Arc, time::Duration};

use mailculvert_domain::{
    id::AccountId,
    permission::Scope,
    quota::{Figure, ReadingState},
    time::Timestamp,
};
use tokio::time::{sleep, timeout};

use crate::{
    admin::{Changes, Reading, Subject},
    operate::{Engine, LimitStore},
    ports::{Clock, Entropy, StoreError, Unread},
    runtime::Providers,
};

/// Between two looks for an account whose time has come.
const PASS: Duration = Duration::from_secs(20);
const ANSWER: Duration = Duration::from_secs(30);
/// If a gateway dies, another one asks after it.
const LEASE: Duration = Duration::from_secs(120);
/// Far below the 100 calls in an hour that Brevo allows, which is the least of all.
const INTERVAL: Duration = Duration::from_secs(15 * 60);
const LONGEST: Duration = Duration::from_secs(6 * 3600);
/// Nothing changes before somebody changes a permission. Editing the account or the limit asks at once.
const FORBIDDEN: Duration = Duration::from_secs(24 * 3600);

/// An account that nobody else asks for until `lease`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DueReading {
    pub account: AccountId,
    pub version: i64,
    /// In a row.
    pub failures: u32,
    pub lease: Timestamp,
}

#[derive(Clone, Debug)]
pub struct FinishedReading {
    pub due: DueReading,
    /// `NoMatch` is for the store to find out.
    pub state: ReadingState,
    pub detail: Option<String>,
    pub figures: Vec<Figure>,
    /// From before the question.
    pub read_at: Timestamp,
    pub now: Timestamp,
    pub next_at: Timestamp,
}

pub trait UsageStore: LimitStore {
    /// The one that has waited longest among accounts that send and have a limit that follows the provider. Of a
    /// group, one account answers for all.
    fn claim_reading(&self, now: Timestamp, lease: Timestamp) -> Reading<'_, Option<DueReading>>;
    /// Corrects the limits that follow, up or down, and returns where they lie if there is more room now.
    fn finish_reading(&self, finished: FinishedReading) -> Reading<'_, Option<Scope>>;
}

pub struct UsageReader {
    pub store: Arc<dyn UsageStore>,
    pub providers: Arc<dyn Providers>,
    pub engine: Arc<dyn Engine>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub changes: Changes,
}

impl UsageReader {
    pub async fn run(self) {
        loop {
            match self.pass().await {
                Ok(true) => {}
                Ok(false) | Err(StoreError::Paused | StoreError::Retired) => sleep(PASS).await,
                Err(error) => {
                    tracing::warn!(event = "usage.not_read", %error);
                    sleep(PASS).await;
                }
            }
        }
    }

    /// Asks for one account. `false` when none is due.
    pub async fn pass(&self) -> Result<bool, StoreError> {
        let read_at = self.clock.now();
        let due = self
            .store
            .claim_reading(read_at, read_at.plus(LEASE))
            .await?;
        let Some(due) = due else {
            return Ok(false);
        };
        let answer = timeout(ANSWER, self.ask(due)).await;
        let answer =
            answer.unwrap_or_else(|_| Err(Unread::Unreachable("It took too long.".into())));
        let (state, detail, figures) = match answer {
            Ok(figures) => (ReadingState::Read, None, figures),
            Err(Unread::Forbidden(text)) => (ReadingState::Forbidden, Some(text), Vec::new()),
            Err(Unread::Unreachable(text)) => (ReadingState::Unreachable, Some(text), Vec::new()),
            Err(Unread::NotOffered | Unread::Unreadable) => {
                (ReadingState::Unreadable, None, Vec::new())
            }
        };
        let wait = match state {
            ReadingState::Read => INTERVAL,
            ReadingState::Forbidden => FORBIDDEN,
            _ => INTERVAL
                .saturating_mul(1 << due.failures.min(8))
                .min(LONGEST),
        };
        let now = self.clock.now();
        tracing::info!(event = "usage.read", account = %due.account, %state);
        let finished = FinishedReading {
            due,
            state,
            detail,
            figures,
            read_at,
            now,
            next_at: now.plus(self.spread(wait)),
        };
        if let Some(scope) = self.store.finish_reading(finished).await? {
            self.store.hasten(scope, now).await?;
            self.engine.announce(None);
        }
        self.changes
            .publish(Scope::Instance, Subject::Account(due.account));
        Ok(true)
    }

    async fn ask(&self, due: DueReading) -> Result<Vec<Figure>, Unread> {
        // Not the transport that sends, whose connections are for mail.
        let transport = self.providers.connect(due.account, due.version).await;
        let transport = transport.map_err(|error| Unread::Unreachable(error.code().to_string()))?;
        transport.usage().await
    }

    /// Up to a fifth less or more, so that many gateways and accounts do not ask at the same moment.
    fn spread(&self, wait: Duration) -> Duration {
        let mut random = [0; 1];
        self.entropy.fill(&mut random);
        wait * 4 / 5 + wait * 2 / 5 * u32::from(random[0]) / 255
    }
}
