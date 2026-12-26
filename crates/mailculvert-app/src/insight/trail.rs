//! The audit trail: reading it, checking its chain, and taking it away as a file.

use std::{sync::Arc, time::Duration};

use mailculvert_domain::{permission::Scope, time::Timestamp};
use serde_json::{Value, json};

use super::{InsightStore, Insights};
use crate::{
    admin::Reading,
    identity::{AuditEntry, FieldError, Proof, Reach, Refusal, right},
    ports::StoreError,
};

/// How old the last check may be before the chain is walked again.
const CHECK_AFTER: Duration = Duration::from_secs(6 * 3600);
const LOOK_EVERY: Duration = Duration::from_secs(300);
/// Entries read at once for a file.
const EXPORT_PAGE: u32 = 500;
const MAX_TEXT: usize = 190;

/// Every condition that is set must hold.
#[derive(Clone, Debug, Default)]
pub struct TrailFilter {
    pub from: Option<Timestamp>,
    /// Before this time.
    pub to: Option<Timestamp>,
    /// A complete identifier, or `console`.
    pub actor: Option<String>,
    /// Such as `account.create`, or `account` for all of that kind.
    pub action: Option<String>,
    /// A complete identifier.
    pub resource: Option<String>,
}

impl TrailFilter {
    pub fn check(&self) -> Result<(), Refusal> {
        let is_code = |text: &String| {
            let mut bytes = text.bytes();
            bytes.all(|b| b.is_ascii_lowercase() || b"._".contains(&b)) && !text.is_empty()
        };
        let mut errors = Vec::new();
        if self.action.as_ref().is_some_and(|action| !is_code(action)) {
            let message = "This is not the name of an action.";
            errors.push(FieldError::new("action", "invalid", message));
        }
        for (name, text) in [("actor", &self.actor), ("resource", &self.resource)] {
            if text.as_ref().is_some_and(|text| text.len() > MAX_TEXT) {
                errors.push(FieldError::new(name, "too_long", "This is too long."));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Refusal::Invalid(errors))
        }
    }

    fn describe(&self) -> Value {
        json!({
            "from": self.from.map(Timestamp::as_micros), "to": self.to.map(Timestamp::as_micros),
            "actor": self.actor, "action": self.action, "resource": self.resource,
        })
    }
}

/// One entry as stored.
#[derive(Clone, Debug)]
pub struct TrailEntry {
    pub seq: i64,
    pub id: String,
    pub at: Timestamp,
    pub actor_kind: String,
    pub actor_id: String,
    pub workspace_id: Option<String>,
    pub project_id: Option<String>,
    pub action: String,
    pub resource: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
    pub source: Option<String>,
    pub request_id: Option<String>,
}

/// What a walk over the whole chain found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainCheck {
    pub checked_at: Timestamp,
    pub duration: Duration,
    /// The number of entries, or the first place at which the chain does not hold.
    pub result: Result<u64, i64>,
    /// Retention has removed the entries up to this time.
    pub removed_until: Option<Timestamp>,
}

impl Insights {
    pub async fn trail(
        &self,
        reach: &Reach<'_, right::AuditRead>,
        filter: &TrailFilter,
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<TrailEntry>, Refusal> {
        filter.check()?;
        let found = self
            .parts
            .store
            .trail(reach.scopes(), filter, before, limit);
        Ok(found.await?)
    }

    /// `None` before the first check. The chain is one for the whole instance.
    pub async fn chain_check(
        &self,
        _: Proof<'_, right::AuditRead>,
    ) -> Result<Option<ChainCheck>, Refusal> {
        Ok(self.parts.store.chain_check().await?)
    }

    pub async fn check_chain(
        &self,
        proof: Proof<'_, right::AuditRead>,
    ) -> Result<ChainCheck, Refusal> {
        Ok(check(&*self.parts.store, proof.caller().now()).await?)
    }

    /// Writes down who takes which entries, and returns what reads them. The entry about the export is the
    /// first one that is not in it.
    pub async fn export_trail(
        &self,
        reach: Reach<'_, right::AuditRead>,
        export: &Reach<'_, right::ExportCreate>,
        filter: TrailFilter,
        within: Scope,
    ) -> Result<TrailExport, Refusal> {
        filter.check()?;
        let store = &self.parts.store;
        let scopes = reach.also(export)?;
        let last = store.trail(&scopes, &filter, None, 1).await?;
        let caller = reach.caller();
        let audit = AuditEntry::by(
            caller,
            &*self.parts.entropy,
            within,
            "audit.export",
            "audit".to_owned(),
            (None, Some(filter.describe())),
        );
        self.parts.accounts.record(vec![audit]).await?;
        Ok(TrailExport {
            store: Arc::clone(store),
            scopes,
            filter,
            before: last.first().map(|last| last.seq.saturating_add(1)),
        })
    }
}

/// Reads the entries in parts, newest first.
pub struct TrailExport {
    store: Arc<dyn InsightStore>,
    scopes: Vec<Scope>,
    filter: TrailFilter,
    /// `None` when nothing is left.
    before: Option<i64>,
}

impl TrailExport {
    /// Empty at the end.
    pub fn next_page(&mut self) -> Reading<'_, Vec<TrailEntry>> {
        Box::pin(async {
            let Some(before) = self.before else {
                return Ok(Vec::new());
            };
            let page = self
                .store
                .trail(&self.scopes, &self.filter, Some(before), EXPORT_PAGE)
                .await?;
            let is_full = page.len() == EXPORT_PAGE as usize;
            self.before = page.last().filter(|_| is_full).map(|last| last.seq);
            Ok(page)
        })
    }
}

async fn check(store: &dyn InsightStore, now: Timestamp) -> Result<ChainCheck, StoreError> {
    let check = store.check_chain(now).await?;
    match check.result {
        Ok(entries) => tracing::info!(event = "audit.chain_intact", entries),
        Err(seq) => tracing::error!(event = "audit.chain_broken", seq),
    }
    Ok(check)
}

/// Walks the chain again whenever the last result is old. Works until it is dropped.
pub async fn watch_chain(store: Arc<dyn InsightStore>, clock: Arc<dyn crate::ports::Clock>) {
    loop {
        let now = clock.now();
        let is_due = |last: Option<ChainCheck>| {
            last.is_none_or(|last| now.since(last.checked_at) >= CHECK_AFTER)
        };
        let checked = match store.chain_check().await {
            Ok(last) if is_due(last) => check(&*store, now).await.map(|_| ()),
            other => other.map(|_| ()),
        };
        if let Err(error) = checked {
            tracing::warn!(event = "audit.check_failed", %error);
        }
        tokio::time::sleep(LOOK_EVERY).await;
    }
}
