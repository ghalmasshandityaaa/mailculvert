//! Reading messages, and the test message of the dashboard.

use std::collections::BTreeSet;

use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, EventId, MessageId},
    permission::{Principal, Scope},
    routing::{AccountKind, may_send_as},
    state::AccountState,
    submission::{EmailAddress, EnvelopeSender, Environment, MessageClass, Origin},
    time::Timestamp,
};
use serde_json::json;

use super::{
    Administration, AttemptRecord, MessageCursor, MessageDetail, MessageFilter, MessageSummary,
    TimelineEntry, timeline,
};
use crate::{
    identity::{AuditEntry, Caller, FieldError, Proof, Reach, Refusal, right},
    submit::{Envelope, Submitter},
};

const MAX_TEST_SIZE: u64 = 16 * 1024;
/// All of them are in memory at once.
const MAX_EXPORT: usize = 10_000;
/// Read in parts, so that no thread is kept for long.
const EXPORT_PAGE: u32 = 500;

pub struct TestDraft {
    pub account: AccountId,
    pub from: String,
    pub to: String,
}

/// Whether this caller may see the addresses of a message that lies in `scope`.
pub fn may_reveal(caller: &Caller, scope: Scope) -> bool {
    caller.authorize(right::MessageReadSensitive, scope).is_ok()
}

impl Administration {
    /// Newest first.
    pub async fn messages(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        filter: &MessageFilter,
        after: Option<MessageCursor>,
        limit: u32,
    ) -> Result<Vec<MessageSummary>, Refusal> {
        let messages = self.store.messages(reach.scopes(), filter, after, limit);
        Ok(messages.await?)
    }

    /// Every message that fits, newest first, and an entry about it in the trail. An export leaves nothing out,
    /// so it refuses what it could not hold.
    pub async fn export_messages(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        export: &Reach<'_, right::ExportCreate>,
        filter: &MessageFilter,
        within: Scope,
    ) -> Result<Vec<MessageSummary>, Refusal> {
        let scopes = reach.also(export)?;
        let mut found = Vec::new();
        loop {
            let after = found.last().map(|last: &MessageSummary| MessageCursor {
                created_at: last.created_at,
                id: last.id,
            });
            let page = self.store.messages(&scopes, filter, after, EXPORT_PAGE);
            let page = page.await?;
            let is_last = page.len() < EXPORT_PAGE as usize;
            found.extend(page);
            if found.len() > MAX_EXPORT {
                return Err(Refusal::Invalid(vec![FieldError::new(
                    "filter",
                    "too_many",
                    "An export holds at most 10,000 messages. Choose a shorter time or another filter.",
                )]));
            }
            if is_last {
                break;
            }
        }
        // The trail must not hold an address, and the other texts are free enough to be one.
        let what = json!({
            "messages": found.len(), "state": filter.state, "class": filter.class, "account": filter.account,
            "outcome": filter.outcome, "from": filter.from.map(Timestamp::as_micros),
            "to": filter.to.map(Timestamp::as_micros), "by_domain": filter.domain.is_some(),
            "by_recipient": filter.recipient.is_some(), "by_identifier": filter.query.is_some(),
        });
        let audit = AuditEntry::by(
            reach.caller(),
            &*self.entropy,
            within,
            "message.export",
            "messages".to_owned(),
            (None, Some(what)),
        );
        self.store.record(vec![audit]).await?;
        Ok(found)
    }

    pub async fn message(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        id: MessageId,
    ) -> Result<MessageDetail, Refusal> {
        let message = self.store.message(reach.scopes(), id).await?;
        message.ok_or(ErrorCode::NotFound.into())
    }

    /// Oldest first. Without `bookkeeping`, only events that are news to an operator.
    pub async fn timeline(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        id: MessageId,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
        bookkeeping: bool,
    ) -> Result<Vec<TimelineEntry>, Refusal> {
        let (store, scopes) = (&*self.store, reach.scopes());
        let timeline = timeline::read(store, scopes, id, after, limit, bookkeeping);
        timeline.await?.ok_or(ErrorCode::NotFound.into())
    }

    pub async fn attempts(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        id: MessageId,
    ) -> Result<Vec<AttemptRecord>, Refusal> {
        let attempts = self.store.attempts(reach.scopes(), id).await?;
        attempts.ok_or(ErrorCode::NotFound.into())
    }

    /// Call it before showing the addresses of these resources.
    pub async fn record_reveal(
        &self,
        caller: &Caller,
        action: &'static str,
        revealed: impl IntoIterator<Item = (impl ToString, Scope)>,
    ) -> Result<(), Refusal> {
        let entries = revealed.into_iter().map(|(id, scope)| {
            AuditEntry::by(
                caller,
                &*self.entropy,
                scope,
                action,
                id.to_string(),
                (None, None),
            )
        });
        let entries: Vec<_> = entries.collect();
        if entries.is_empty() {
            return Ok(());
        }
        Ok(self.store.record(entries).await?)
    }

    /// Checks a test message and records who asked for it. The caller then submits a short text
    /// with the result; the origin pins it to the account.
    pub async fn prepare_test(
        &self,
        proof: Proof<'_, right::MessageTest>,
        draft: TestDraft,
    ) -> Result<(Submitter, Envelope), Refusal> {
        let caller = proof.caller();
        let Principal::User(user) = caller.principal() else {
            return Err(Refusal::Blocked("Only a member can send a test message."));
        };
        let Scope::Environment(tenant) = proof.scope() else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        let account = self
            .store
            .usable_account(tenant.workspace, draft.account)
            .await?
            .ok_or(ErrorCode::NotFound)?;
        let mut errors = Vec::new();
        if account.state != AccountState::Enabled {
            errors.push(FieldError::new(
                "account_id",
                "not_enabled",
                "Enable the account first.",
            ));
        }
        if account.kind == AccountKind::CaptureOnly && tenant.environment == Environment::Production
        {
            errors.push(FieldError::new(
                "environment",
                "capture_only",
                "This account only captures mail and cannot be used in production.",
            ));
        }
        let invalid = |path| FieldError::new(path, "invalid", "This is not a valid email address.");
        let from = draft.from.trim().parse::<EmailAddress>();
        let to = draft.to.trim().parse::<EmailAddress>();
        if to.is_err() {
            errors.push(invalid("to"));
        }
        let senders = account.senders.iter();
        let senders = senders.filter(|(_, verified)| verified.is_some());
        let mut senders: Vec<_> = senders.map(|(own, _)| own.clone()).collect();
        senders.retain(|own| own.serves(tenant.workspace));
        let sender = from.map(EnvelopeSender::Mailbox);
        match &sender {
            Err(_) => errors.push(invalid("from")),
            Ok(sender) if !may_send_as(&senders, tenant.workspace, sender, &[]) => {
                errors.push(FieldError::new(
                    "from",
                    "sender_not_authorized",
                    "The account may not send from this address.",
                ));
            }
            Ok(_) => {}
        }
        let (Ok(sender), Ok(to), true) = (sender, to, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };

        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            proof.scope(),
            "message.test",
            account.id.to_string(),
            (None, Some(json!({ "environment": tenant.environment }))),
        );
        self.store.record(vec![audit]).await?;
        let submitter = Submitter {
            tenant,
            origin: Origin::Test {
                user,
                account: account.id,
            },
            senders: senders.into_iter().map(|own| own.pattern).collect(),
            null_sender: false,
            classes: BTreeSet::from([MessageClass::Transactional]),
            max_size: MAX_TEST_SIZE,
            max_recipients: 1,
        };
        let envelope = Envelope {
            request_id: caller.request(),
            external_request_id: None,
            smtp_session_id: None,
            client: None,
            sender,
            recipients: vec![to],
            class: Some(MessageClass::Transactional),
            usual_class: MessageClass::Transactional,
            send_at: None,
            expires_at: None,
            idempotency_key: None,
            synchronous: None,
        };
        Ok((submitter, envelope))
    }
}
