//! The first page of the dashboard: what happened to the mail of a period, and what stands in its way.

use std::collections::BTreeMap;

use mailculvert_domain::{
    id::AccountId,
    permission::Scope,
    quota::Purpose,
    routing::ExclusionReason,
    state::{AccountState, AttemptOutcome, JobState, MessageState},
    submission::MessageClass,
    time::Timestamp,
};

use super::Insights;
use crate::{
    admin::Account,
    identity::{Reach, Refusal, right},
    operate::{LimitUse, QueueDepth},
};

const PAGE: u32 = 200;
const MAX_TROUBLES: u32 = 50;
/// A limit is nearly used up when no more than this share is left.
const LOW_PERCENT: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverviewPeriod {
    pub from: Timestamp,
    pub to: Timestamp,
}

impl OverviewPeriod {
    /// The one of the same length right before.
    pub fn previous(self) -> Self {
        Self {
            from: super::before(self.from, self.to.since(self.from)),
            to: self.from,
        }
    }
}

/// Messages that were accepted in a period. Each counts once, by the state it is in now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageCounts {
    pub accepted: u64,
    pub delivered: u64,
    pub provider_accepted: u64,
    /// Some recipients were accepted upstream and some failed.
    pub partial: u64,
    pub failed: u64,
    pub unknown: u64,
    pub waiting: u64,
    pub states: BTreeMap<&'static str, u64>,
}

impl MessageCounts {
    fn of(counts: Vec<(MessageState, u64)>) -> Self {
        use MessageState as S;
        let mut all = Self::default();
        for (state, count) in counts {
            let group = match state {
                S::Queued | S::Sending | S::Deferred => &mut all.waiting,
                S::ProviderAccepted => &mut all.provider_accepted,
                // Whoever complains has the message.
                S::Delivered | S::Complained => &mut all.delivered,
                S::Unknown => &mut all.unknown,
                S::Partial => &mut all.partial,
                S::Bounced
                | S::Rejected
                | S::Suppressed
                | S::Expired
                | S::Cancelled
                | S::Dead
                | S::Failed => &mut all.failed,
            };
            *group += count;
            all.accepted += count;
            *all.states.entry(state.as_str()).or_default() += count;
        }
        all
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitingClass {
    pub class: MessageClass,
    pub jobs: u64,
    /// When the oldest of them was accepted.
    pub oldest_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct BlockedAccount {
    pub id: AccountId,
    pub name: String,
    pub provider: String,
    pub state: AccountState,
    pub reasons: Vec<ExclusionReason>,
}

/// One way in which attempts through an account did not work. The message list takes account and outcome as
/// filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountTrouble {
    pub account: AccountId,
    pub account_name: String,
    pub outcome: AttemptOutcome,
    pub attempts: u64,
    pub messages: u64,
    pub last_at: Timestamp,
}

/// `None` stands for a part that the caller may not see.
#[derive(Clone, Debug)]
pub struct Overview {
    pub period: OverviewPeriod,
    pub current: MessageCounts,
    pub before: MessageCounts,
    pub waiting: Vec<WaitingClass>,
    pub blocked_accounts: Option<Vec<BlockedAccount>>,
    /// With whether others use the limit too.
    pub low_limits: Option<Vec<(LimitUse, bool)>>,
    pub troubles: Vec<AccountTrouble>,
}

fn waiting(depths: Vec<QueueDepth>) -> Vec<WaitingClass> {
    let mut classes = BTreeMap::<MessageClass, WaitingClass>::new();
    // An unknown outcome waits for a person and not for its turn; it is counted by itself.
    let depths = depths.into_iter().filter(|d| d.state != JobState::Held);
    for depth in depths {
        let class = classes.entry(depth.class).or_insert(WaitingClass {
            class: depth.class,
            jobs: 0,
            oldest_at: depth.oldest_at,
        });
        class.jobs += depth.jobs;
        class.oldest_at = class.oldest_at.min(depth.oldest_at);
    }
    classes.into_values().collect()
}

fn blocked(account: Account) -> Option<BlockedAccount> {
    let reasons = account.blocked_reasons();
    (!reasons.is_empty()).then(|| BlockedAccount {
        id: account.id,
        provider: account.provider.as_str().to_owned(),
        state: account.state,
        name: account.name,
        reasons,
    })
}

fn is_low(limit: &LimitUse) -> bool {
    let cap = limit.record.limit.cap();
    let left = limit.record.limit.remaining(limit.usage);
    limit.record.purpose == Purpose::Cap
        && u128::from(left) * 100 <= u128::from(cap) * u128::from(LOW_PERCENT)
}

impl Insights {
    /// `within` is the scope that `reach` was made for.
    pub async fn overview(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        within: Scope,
        period: OverviewPeriod,
    ) -> Result<Overview, Refusal> {
        let (store, scopes) = (&self.parts.store, reach.scopes());
        let (current, before, depths, troubles) = tokio::try_join!(
            store.count_messages(scopes, period),
            store.count_messages(scopes, period.previous()),
            self.parts.operations.depths(scopes),
            store.account_troubles(scopes, period, MAX_TROUBLES),
        )?;
        let caller = reach.caller();
        let blocked_accounts = match caller.reach(right::ProviderRead, within) {
            Err(_) => None,
            Ok(reach) => Some(self.all_accounts(reach.scopes()).await?)
                .map(|accounts| accounts.into_iter().filter_map(blocked).collect()),
        };
        let low_limits = match caller.reach(right::QuotaRead, within) {
            Err(_) => None,
            Ok(reach) => {
                let mut low = Vec::new();
                let mut after = None;
                loop {
                    let limits = &self.parts.operations;
                    let page = limits.limits(reach.scopes(), after, PAGE, caller.now());
                    let page = page.await?;
                    after = page.last().map(|limit| limit.record.limit.id());
                    let is_last = page.len() < PAGE as usize;
                    let page = page.into_iter().filter(is_low);
                    low.extend(page.map(|limit| {
                        let is_shared = limit.is_shared(&reach);
                        (limit, is_shared)
                    }));
                    if is_last {
                        break;
                    }
                }
                Some(low)
            }
        };
        Ok(Overview {
            period,
            current: MessageCounts::of(current),
            before: MessageCounts::of(before),
            waiting: waiting(depths),
            blocked_accounts,
            low_limits,
            troubles,
        })
    }

    pub(super) async fn all_accounts(&self, scopes: &[Scope]) -> Result<Vec<Account>, Refusal> {
        let mut all = Vec::new();
        loop {
            let after = all.last().map(|account: &Account| account.id);
            let page = self.parts.accounts.accounts(scopes, after, PAGE).await?;
            let is_last = page.len() < PAGE as usize;
            all.extend(page);
            if is_last {
                return Ok(all);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_state_counts_once() {
        let counts = MessageState::ALL.iter().map(|state| (*state, 1)).collect();
        let all = MessageCounts::of(counts);
        let parts = all.delivered + all.provider_accepted + all.partial + all.failed;
        assert_eq!(parts + all.unknown + all.waiting, all.accepted);
        assert_eq!(all.accepted, MessageState::ALL.len() as u64);
        assert_eq!((all.provider_accepted, all.delivered), (1, 2));
    }
}
