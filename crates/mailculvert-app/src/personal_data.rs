//! What the gateway holds about one person, by address and for one workspace: find it, hand it out, erase it.
//! `docs/privacy.md` is for operators.
//!
//! The address is only ever in the request. It is in no log, no audit entry and no stored order, so an erasure
//! that was interrupted is repeated by whoever asked for it.

use std::{sync::Arc, time::Duration};

use mailculvert_domain::{
    error::ErrorCode,
    id::{AuditId, MessageId, ProjectId, WorkspaceId},
    permission::Scope,
    state::{MessageState, OperatorOrder, RecipientState},
    submission::{EmailAddress, Environment, MessageClass},
    time::Timestamp,
};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, FieldError, Proof, RECENT, Refusal, random, right},
    operate::{MessageControl, Reason},
    ports::Entropy,
};

/// How long one request erases. What is left then takes another one.
const WORK_TIME: Duration = Duration::from_secs(20);
const MESSAGES_AT_ONCE: u32 = 20;
const EXPORT_PAGE: u32 = 200;
/// Waiting messages that one request cancels.
const CANCEL_PAGE: u32 = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoundKind {
    MessagesReceived,
    /// As the envelope sender or as an author that readers see.
    MessagesSent,
    /// Bodies that are still stored, of either of them.
    MessageContents,
    /// Reports of providers about the recipient.
    ProviderEvents,
    Suppressions,
    SavedSearches,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Found {
    pub kind: FoundKind,
    pub count: u64,
    pub first_at: Option<Timestamp>,
    pub last_at: Option<Timestamp>,
}

/// Where the address is as well, and stays: an erasure of mail does not touch how the gateway is set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elsewhere {
    /// Somebody signs in with it.
    Member,
    /// An account, a credential or a source names exactly this address as a sender.
    Sender,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitingMail {
    pub messages: u64,
    /// Of these, sent to others too. A cancellation takes the message from all of them.
    pub with_others: u64,
}

/// Copies that an erasure does not reach.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OlderCopies {
    /// Backup files that this installation has made and still knows of.
    pub backups: u64,
    /// When the last of them is removed. `None` with backups means that nobody removes them by itself.
    pub backups_until: Option<Timestamp>,
    /// The database that the installation moved away from is still kept.
    pub previous_database: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Findings {
    /// Without what was not found.
    pub found: Vec<Found>,
    pub waiting: WaitingMail,
    pub elsewhere: Vec<Elsewhere>,
    pub copies: OlderCopies,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErasureOptions {
    pub cancel_waiting: bool,
    /// Keeps a hash of the address that only refuses mail to it.
    pub do_not_mail: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Erasure {
    pub messages: u64,
    pub suppressions: u64,
    pub saved_searches: u64,
    pub cancelled: u64,
    /// All that have ended are erased. Otherwise there was no time for the rest: ask again.
    pub complete: bool,
    /// They are not touched until they have ended.
    pub waiting: u64,
    pub copies: OlderCopies,
}

/// One message as the export shows it: nothing of its other recipients.
#[derive(Clone, Debug)]
pub struct PersonalMessage {
    pub id: MessageId,
    pub project: ProjectId,
    pub environment: Environment,
    pub class: MessageClass,
    pub state: MessageState,
    pub created_at: Timestamp,
    pub finished_at: Option<Timestamp>,
    pub size: u64,
    pub is_author: bool,
    /// `None` when the person only sent it.
    pub received: Option<PersonalReceipt>,
    /// The domain of the sender, which is another person unless `is_author`.
    pub sender_domain: String,
    pub content_stored: bool,
}

#[derive(Clone, Debug)]
pub struct PersonalReceipt {
    pub state: RecipientState,
    pub reason: Option<String>,
    pub smtp_code: Option<u16>,
    pub enhanced_code: Option<String>,
    pub updated_at: Timestamp,
    /// What the provider reported.
    pub events: Vec<(Timestamp, String)>,
}

#[derive(Clone, Debug)]
pub struct PersonalSuppression {
    pub project: Option<ProjectId>,
    pub reason: String,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

pub trait PersonalDataStore: MessageControl {
    fn find_person<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        now: Timestamp,
    ) -> Reading<'a, Findings>;
    /// In the order of their identifiers.
    fn personal_messages<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        after: Option<MessageId>,
        limit: u32,
    ) -> Reading<'a, Vec<PersonalMessage>>;
    fn personal_suppressions<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
    ) -> Reading<'a, Vec<PersonalSuppression>>;
    /// Messages that have not ended and keep some of the person's from being erased, with their scopes.
    fn waiting_for<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        after: Option<MessageId>,
        limit: u32,
    ) -> Reading<'a, Vec<(MessageId, Scope)>>;
    /// Erases the address in suppressions and saved searches, and returns how many of each. With
    /// `do_not_mail` there is a suppression for the workspace afterwards that has only the hash.
    fn erase_records<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        do_not_mail: bool,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'a, (u64, u64)>;
    /// Erases address and content in up to `limit` messages that have ended. Returns how many.
    fn erase_messages<'a>(
        &'a self,
        workspace: WorkspaceId,
        address: &'a EmailAddress,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, u64>;
    /// Makes sure that the database files hold nothing of what was erased, as far as the gateway can.
    fn forget_deleted(&self) -> Reading<'_, ()>;
    /// An entry about something that changed nothing by itself.
    fn note(&self, audit: AuditEntry) -> Reading<'_, ()>;
}

pub struct PersonalData {
    store: Arc<dyn PersonalDataStore>,
    entropy: Arc<dyn Entropy>,
}

type Allowed<'a> = Proof<'a, right::PersonalDataManage>;

fn workspace(proof: &Allowed<'_>) -> Result<WorkspaceId, Refusal> {
    match proof.scope() {
        Scope::Workspace { workspace } => Ok(workspace),
        _ => Err(ErrorCode::ValidationFailed.into()),
    }
}

fn parse(address: &str) -> Result<EmailAddress, Refusal> {
    address.trim().parse().map_err(|_| {
        let message = "This is not a complete email address.";
        Refusal::Invalid(vec![FieldError::new("address", "invalid", message)])
    })
}

impl PersonalData {
    pub fn new(store: Arc<dyn PersonalDataStore>, entropy: Arc<dyn Entropy>) -> Self {
        Self { store, entropy }
    }

    fn audit(&self, proof: &Allowed<'_>, action: &'static str, after: Value) -> AuditEntry {
        let caller = proof.caller();
        // Which request it was can be found through the identifier, and whom it was about nowhere.
        let id = AuditId::new(caller.now(), random(&*self.entropy));
        let resource = format!("request/{id}");
        let change = (None, Some(after));
        AuditEntry::by(
            caller,
            &*self.entropy,
            proof.scope(),
            action,
            resource,
            change,
        )
    }

    /// Counts only. Finding out whether somebody is known here is written down too.
    pub async fn find(&self, proof: &Allowed<'_>, address: &str) -> Result<Findings, Refusal> {
        let caller = proof.caller();
        caller.verified_within(RECENT)?;
        let (workspace, address) = (workspace(proof)?, parse(address)?);
        self.store
            .note(self.audit(proof, "personal_data.find", json!({})))
            .await?;
        let found = self.store.find_person(workspace, &address, caller.now());
        Ok(found.await?)
    }

    /// Writes down that somebody takes it, and returns what reads it.
    pub async fn export(
        &self,
        proof: &Allowed<'_>,
        address: &str,
    ) -> Result<PersonalExport, Refusal> {
        proof.caller().verified_within(RECENT)?;
        let (workspace, address) = (workspace(proof)?, parse(address)?);
        self.store
            .note(self.audit(proof, "personal_data.export", json!({})))
            .await?;
        let suppressions = self.store.personal_suppressions(workspace, &address);
        Ok(PersonalExport {
            suppressions: suppressions.await?,
            store: Arc::clone(&self.store),
            workspace,
            address,
            after: None,
            is_over: false,
        })
    }

    pub async fn erase(
        &self,
        proof: &Allowed<'_>,
        address: &str,
        options: ErasureOptions,
        reason: Reason,
    ) -> Result<Erasure, Refusal> {
        let caller = proof.caller();
        caller.verified_within(RECENT)?;
        if options.cancel_waiting {
            caller.authorize(right::QueueControl, proof.scope())?;
        }
        let (workspace, address, now) = (workspace(proof)?, parse(address)?, caller.now());
        let until = Instant::now() + WORK_TIME;
        let after = json!({ "cancel_waiting": options.cancel_waiting,
            "do_not_mail": options.do_not_mail, "reason": reason });
        let audit = self.audit(proof, "personal_data.erase", after);
        let store = &self.store;
        // First, so that nothing new is sent while the rest goes.
        let records = store.erase_records(workspace, &address, options.do_not_mail, now, audit);
        let (suppressions, saved_searches) = records.await?;
        let mut done = Erasure {
            suppressions,
            saved_searches,
            ..Erasure::default()
        };
        if options.cancel_waiting {
            done.cancelled = self.cancel(proof, workspace, &address, &reason).await?;
        }
        while Instant::now() < until {
            let erased = store.erase_messages(workspace, &address, MESSAGES_AT_ONCE, now);
            match erased.await? {
                0 => {
                    done.complete = true;
                    break;
                }
                erased => done.messages += erased,
            }
        }
        store.forget_deleted().await?;
        let left = store.find_person(workspace, &address, now).await?;
        done.waiting = left.waiting.messages;
        done.copies = left.copies;
        let after = json!({ "messages": done.messages, "suppressions": suppressions,
            "saved_searches": saved_searches, "cancelled": done.cancelled,
            "complete": done.complete, "waiting": done.waiting });
        store
            .note(self.audit(proof, "personal_data.erased", after))
            .await?;
        tracing::info!(event = "personal_data.erased", messages = done.messages);
        Ok(done)
    }

    /// Those that a worker has are cancelled before their next attempt, and a held one waits for its decision.
    async fn cancel(
        &self,
        proof: &Allowed<'_>,
        workspace: WorkspaceId,
        address: &EmailAddress,
        reason: &Reason,
    ) -> Result<u64, Refusal> {
        let now = proof.caller().now();
        let (mut cancelled, mut after) = (0, None);
        loop {
            let waiting = self
                .store
                .waiting_for(workspace, address, after, CANCEL_PAGE);
            let waiting = waiting.await?;
            for (message, scope) in &waiting {
                let audit = AuditEntry::by(
                    proof.caller(),
                    &*self.entropy,
                    *scope,
                    "message.cancel",
                    message.to_string(),
                    (None, Some(json!({ "reason": reason }))),
                );
                let order = OperatorOrder::Cancel;
                match self.store.order(*scope, *message, order, now, audit).await {
                    Ok(outcome) => cancelled += u64::from(outcome.in_effect),
                    // It has ended, or waits for a decision about its outcome.
                    Err(crate::admin::ChangeError::Refused(_)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            match waiting.last() {
                Some((last, _)) if waiting.len() >= CANCEL_PAGE as usize => after = Some(*last),
                _ => return Ok(cancelled),
            }
        }
    }
}

/// Reads the messages in parts.
pub struct PersonalExport {
    pub suppressions: Vec<PersonalSuppression>,
    store: Arc<dyn PersonalDataStore>,
    workspace: WorkspaceId,
    address: EmailAddress,
    after: Option<MessageId>,
    is_over: bool,
}

impl PersonalExport {
    pub const fn address(&self) -> &EmailAddress {
        &self.address
    }

    /// Empty at the end.
    pub fn next_page(&mut self) -> Reading<'_, Vec<PersonalMessage>> {
        Box::pin(async {
            if self.is_over {
                return Ok(Vec::new());
            }
            let page = self.store.personal_messages(
                self.workspace,
                &self.address,
                self.after,
                EXPORT_PAGE,
            );
            let page = page.await?;
            self.is_over = page.len() < EXPORT_PAGE as usize;
            self.after = page.last().map(|last| last.id);
            Ok(page)
        })
    }
}
