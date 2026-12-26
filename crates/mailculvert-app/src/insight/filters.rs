//! Searches that somebody keeps. They belong to one person, and are stored encrypted because they can
//! name a recipient.

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{SavedFilterId, UserId},
    permission::Scope,
    time::Timestamp,
};

use super::Insights;
use crate::{
    admin::parse_name,
    identity::{AuditEntry, Refusal, Session, random},
};

/// Deliberately without a readable `Debug`: the filter is a secret.
#[derive(Debug)]
pub struct SavedFilter {
    pub id: SavedFilterId,
    pub name: String,
    /// The parameters of the message list, as JSON.
    pub filter: Secret<String>,
    pub created_at: Timestamp,
}

impl Insights {
    pub async fn saved_filters(&self, session: &Session) -> Result<Vec<SavedFilter>, Refusal> {
        session.is_complete()?;
        Ok(self.parts.store.saved_filters(session.user.id).await?)
    }

    /// `filter` is one that the message list takes.
    pub async fn save_filter(
        &self,
        session: &Session,
        name: String,
        filter: Secret<String>,
    ) -> Result<SavedFilterId, Refusal> {
        session.is_complete()?;
        let mut errors = Vec::new();
        let Some(name) = parse_name(name, &mut errors) else {
            return Err(Refusal::Invalid(errors));
        };
        let now = session.caller.now();
        let new = SavedFilter {
            id: SavedFilterId::new(now, random(&*self.parts.entropy)),
            name: name.as_str().to_owned(),
            filter,
            created_at: now,
        };
        let id = new.id;
        let audit = self.filter_audit(session, "filter.save", id);
        let saved = self.parts.store.save_filter(session.user.id, new, audit);
        saved.await?;
        Ok(id)
    }

    pub async fn delete_filter(&self, session: &Session, id: SavedFilterId) -> Result<(), Refusal> {
        session.is_complete()?;
        let audit = self.filter_audit(session, "filter.delete", id);
        let user: UserId = session.user.id;
        Ok(self.parts.store.delete_filter(user, id, audit).await?)
    }

    fn filter_audit(
        &self,
        session: &Session,
        action: &'static str,
        id: SavedFilterId,
    ) -> AuditEntry {
        AuditEntry::by(
            &session.caller,
            &*self.parts.entropy,
            Scope::Instance,
            action,
            id.to_string(),
            (None, None),
        )
    }
}
