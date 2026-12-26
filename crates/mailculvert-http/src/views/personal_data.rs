//! What the gateway holds about one person.

use mailculvert_app::personal_data::{
    Elsewhere, Erasure, Findings, FoundKind, OlderCopies, PersonalMessage, PersonalSuppression,
};
use mailculvert_domain::{
    state::{MessageState, RecipientState},
    submission::{Environment, MessageClass},
};
use serde::Serialize;
use utoipa::ToSchema;

use super::{code, time};

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FoundName {
    MessagesReceived,
    /// As the envelope sender or as an author that readers see.
    MessagesSent,
    /// Bodies that are still stored.
    MessageContents,
    ProviderEvents,
    Suppressions,
    SavedSearches,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct FoundData {
    pub kind: FoundName,
    pub count: u64,
    #[schema(required)]
    pub first_at: Option<String>,
    #[schema(required)]
    pub last_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ElsewhereName {
    /// Somebody signs in with the address.
    Member,
    /// An account, credential or source names it as a sender.
    Sender,
}

/// Copies that no erasure reaches.
#[derive(Debug, Serialize, ToSchema)]
pub struct EarlierCopies {
    /// Backup files that this installation knows of. All of them can hold the data.
    pub backups: u64,
    /// By when they are gone at the present schedule. Null with backups: somebody has to delete them.
    #[schema(required)]
    pub backups_until: Option<String>,
    /// The database that the installation moved away from still exists.
    pub previous_database: bool,
}

impl From<OlderCopies> for EarlierCopies {
    fn from(copies: OlderCopies) -> Self {
        Self {
            backups: copies.backups,
            backups_until: copies.backups_until.map(time),
            previous_database: copies.previous_database,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct WaitingMessages {
    /// Not sent yet, or on hold. An erasure leaves them alone unless it cancels them first.
    pub messages: u64,
    /// Of these, with other recipients too. A cancellation takes the message from all of them.
    pub with_others: u64,
}

/// Counts and times, and nothing of the content.
#[derive(Debug, Serialize, ToSchema)]
pub struct PersonalFindings {
    pub found: Vec<FoundData>,
    pub waiting: WaitingMessages,
    /// Parts of the configuration that an erasure does not change.
    pub elsewhere: Vec<ElsewhereName>,
    pub earlier_copies: EarlierCopies,
}

impl From<Findings> for PersonalFindings {
    fn from(findings: Findings) -> Self {
        let found = findings.found.into_iter().map(|found| FoundData {
            kind: match found.kind {
                FoundKind::MessagesReceived => FoundName::MessagesReceived,
                FoundKind::MessagesSent => FoundName::MessagesSent,
                FoundKind::MessageContents => FoundName::MessageContents,
                FoundKind::ProviderEvents => FoundName::ProviderEvents,
                FoundKind::Suppressions => FoundName::Suppressions,
                FoundKind::SavedSearches => FoundName::SavedSearches,
            },
            count: found.count,
            first_at: found.first_at.map(time),
            last_at: found.last_at.map(time),
        });
        let elsewhere = findings.elsewhere.into_iter().map(|place| match place {
            Elsewhere::Member => ElsewhereName::Member,
            Elsewhere::Sender => ElsewhereName::Sender,
        });
        Self {
            found: found.collect(),
            waiting: WaitingMessages {
                messages: findings.waiting.messages,
                with_others: findings.waiting.with_others,
            },
            elsewhere: elsewhere.collect(),
            earlier_copies: findings.copies.into(),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErasedData {
    pub messages: u64,
    /// Entries that were removed, or that have only a hash now.
    pub suppressions: u64,
    pub saved_searches: u64,
    pub cancelled: u64,
    /// False when there was no time for all of it. Send the same request again.
    pub complete: bool,
    /// Messages that have not ended, and so were not touched.
    pub waiting: u64,
    pub earlier_copies: EarlierCopies,
}

impl From<Erasure> for ErasedData {
    fn from(erasure: Erasure) -> Self {
        Self {
            messages: erasure.messages,
            suppressions: erasure.suppressions,
            saved_searches: erasure.saved_searches,
            cancelled: erasure.cancelled,
            complete: erasure.complete,
            waiting: erasure.waiting,
            earlier_copies: erasure.copies.into(),
        }
    }
}

// The file --------------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportedEvent {
    pub at: String,
    pub kind: String,
}

/// The person as a recipient.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedReceipt {
    #[schema(value_type = code::RecipientState)]
    pub state: RecipientState,
    #[schema(required)]
    pub reason: Option<String>,
    #[schema(required)]
    pub smtp_code: Option<u16>,
    #[schema(required)]
    pub enhanced_code: Option<String>,
    pub updated_at: String,
    /// What the provider reported.
    pub events: Vec<ReportedEvent>,
}

/// Says nothing about other people, only the domain of the sender.
#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedMessage {
    pub id: String,
    pub project_id: String,
    #[schema(value_type = code::Environment)]
    pub environment: Environment,
    #[schema(value_type = code::MessageClass)]
    pub class: MessageClass,
    #[schema(value_type = code::MessageState)]
    pub state: MessageState,
    pub created_at: String,
    #[schema(required)]
    pub finished_at: Option<String>,
    pub size_bytes: u64,
    pub sender_domain: String,
    /// The person is the sender or an author.
    pub is_author: bool,
    /// Null when the person only sent it.
    #[schema(required)]
    pub received: Option<ExportedReceipt>,
    /// The body can be read with `GET /api/v1/messages/{id}/source`. It can name other people.
    pub content_stored: bool,
}

impl From<PersonalMessage> for ExportedMessage {
    fn from(message: PersonalMessage) -> Self {
        Self {
            id: message.id.to_string(),
            project_id: message.project.to_string(),
            environment: message.environment,
            class: message.class,
            state: message.state,
            created_at: time(message.created_at),
            finished_at: message.finished_at.map(time),
            size_bytes: message.size,
            sender_domain: message.sender_domain,
            is_author: message.is_author,
            received: message.received.map(|receipt| ExportedReceipt {
                state: receipt.state,
                reason: receipt.reason,
                smtp_code: receipt.smtp_code,
                enhanced_code: receipt.enhanced_code,
                updated_at: time(receipt.updated_at),
                events: receipt
                    .events
                    .into_iter()
                    .map(|(at, kind)| ReportedEvent { at: time(at), kind })
                    .collect(),
            }),
            content_stored: message.content_stored,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ExportedSuppression {
    /// Null for the whole workspace.
    #[schema(required)]
    pub project_id: Option<String>,
    pub reason: String,
    pub created_at: String,
    #[schema(required)]
    pub expires_at: Option<String>,
}

impl From<&PersonalSuppression> for ExportedSuppression {
    fn from(entry: &PersonalSuppression) -> Self {
        Self {
            project_id: entry.project.map(|id| id.to_string()),
            reason: entry.reason.clone(),
            created_at: time(entry.created_at),
            expires_at: entry.expires_at.map(time),
        }
    }
}

/// Only describes the file, which is written piece by piece.
#[derive(ToSchema)]
#[allow(dead_code, reason = "for the OpenAPI document")]
pub struct PersonalDataFile {
    pub workspace_id: String,
    pub address: String,
    pub exported_at: String,
    pub suppressions: Vec<ExportedSuppression>,
    pub messages: Vec<ExportedMessage>,
}
