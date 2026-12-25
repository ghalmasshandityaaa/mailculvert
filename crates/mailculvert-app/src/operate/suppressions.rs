//! Addresses that get no mail. Checked at acceptance and before every attempt.

use mailculvert_domain::{
    error::ErrorCode,
    id::{ProjectId, SuppressionId, WorkspaceId},
    permission::Scope,
    submission::EmailAddress,
    time::Timestamp,
};
use serde_json::json;

use super::{Operations, Reason};
use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, Caller, FieldError, Proof, Reach, Refusal, random, right},
};

/// Addresses per request.
pub const MAX_IMPORT: usize = 1000;

#[derive(Clone, Debug)]
pub struct Suppression {
    pub id: SuppressionId,
    pub workspace: WorkspaceId,
    /// `None` for the whole workspace.
    pub project: Option<ProjectId>,
    /// Complete. Whoever shows it decides with `may_reveal`.
    pub address: EmailAddress,
    pub reason: String,
    pub created_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

impl Suppression {
    pub fn scope(&self) -> Scope {
        scope(self.workspace, self.project)
    }
}

fn scope(workspace: WorkspaceId, project: Option<ProjectId>) -> Scope {
    project.map_or(Scope::Workspace { workspace }, |project| Scope::Project {
        workspace,
        project,
    })
}

#[derive(Clone, Debug, Default)]
pub struct SuppressionFilter {
    pub address: Option<EmailAddress>,
}

/// As the client sent it.
#[derive(Clone, Debug)]
pub struct SuppressionDraft {
    pub addresses: Vec<String>,
    pub reason: Reason,
    pub expires_at: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct NewSuppressions {
    pub workspace: WorkspaceId,
    pub project: Option<ProjectId>,
    /// No address twice.
    pub addresses: Vec<(SuppressionId, EmailAddress)>,
    pub reason: Reason,
    pub expires_at: Option<Timestamp>,
    pub now: Timestamp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub added: Vec<SuppressionId>,
    /// On the list already. They stay as they are.
    pub already_present: u32,
    /// Positions of texts that are no address.
    pub invalid: Vec<u32>,
}

pub trait SuppressionStore: Send + Sync + 'static {
    /// In ascending ID order. Those that have expired are left out.
    fn suppressions<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a SuppressionFilter,
        after: Option<SuppressionId>,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, Vec<Suppression>>;
    fn suppression<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: SuppressionId,
    ) -> Reading<'a, Option<Suppression>>;
    /// One transaction. Returns which were added; an entry that has expired is replaced.
    fn add_suppressions(
        &self,
        new: NewSuppressions,
        audit: AuditEntry,
    ) -> Changing<'_, Vec<SuppressionId>>;
    fn remove_suppression(
        &self,
        scope: Scope,
        id: SuppressionId,
        audit: AuditEntry,
    ) -> Changing<'_, ()>;
}

impl Operations {
    pub async fn suppressions(
        &self,
        reach: &Reach<'_, right::MessageRead>,
        filter: &SuppressionFilter,
        after: Option<SuppressionId>,
        limit: u32,
    ) -> Result<Vec<Suppression>, Refusal> {
        let now = reach.caller().now();
        let found = self
            .store
            .suppressions(reach.scopes(), filter, after, limit, now);
        Ok(found.await?)
    }

    pub async fn locate_suppression(
        &self,
        caller: &Caller,
        id: SuppressionId,
    ) -> Result<Scope, Refusal> {
        let found = self.store.suppression(&caller.visible(), id).await?;
        Ok(found.ok_or(ErrorCode::NotFound)?.scope())
    }

    /// For the workspace or the project that the proof covers. Texts that are no address are reported
    /// and the others are added.
    pub async fn import_suppressions(
        &self,
        proof: Proof<'_, right::QueueControl>,
        draft: SuppressionDraft,
    ) -> Result<Imported, Refusal> {
        let (workspace, project) = match proof.scope() {
            Scope::Workspace { workspace } => (workspace, None),
            Scope::Project { workspace, project } => (workspace, Some(project)),
            _ => return Err(ErrorCode::ValidationFailed.into()),
        };
        let now = proof.caller().now();
        let refuse = |path, message| {
            let error = FieldError::new(path, "invalid", message);
            Err(Refusal::Invalid(vec![error]))
        };
        if draft.addresses.is_empty() || draft.addresses.len() > MAX_IMPORT {
            return refuse("addresses", "Give 1 to 1000 addresses.");
        }
        if draft.expires_at.is_some_and(|end| end <= now) {
            return refuse("expires_at", "This time has passed.");
        }
        let mut imported = Imported::default();
        // Like the stored hash, which ignores the case of the local part.
        let mut seen = std::collections::BTreeSet::new();
        let mut addresses = Vec::with_capacity(draft.addresses.len());
        for (position, text) in (0_u32..).zip(&draft.addresses) {
            match text.trim().parse::<EmailAddress>() {
                Ok(address) if seen.insert(address.as_str().to_ascii_lowercase()) => {
                    let id = SuppressionId::new(now, random(&*self.entropy));
                    addresses.push((id, address));
                }
                Ok(_) => imported.already_present += 1,
                Err(_) => imported.invalid.push(position),
            }
        }
        if addresses.is_empty() {
            return Ok(imported);
        }
        let given = u32::try_from(addresses.len()).unwrap_or(u32::MAX);
        let after = json!({
            "addresses": given, "reason": draft.reason, "expires_at": draft.expires_at,
        });
        let resource = project.map_or_else(|| workspace.to_string(), |project| project.to_string());
        let audit = self.audit(&proof, "suppression.add", resource, (None, Some(after)));
        let new = NewSuppressions {
            workspace,
            project,
            addresses,
            reason: draft.reason,
            expires_at: draft.expires_at,
            now,
        };
        imported.added = self.store.add_suppressions(new, audit).await?;
        let added = u32::try_from(imported.added.len()).unwrap_or(u32::MAX);
        imported.already_present += given.saturating_sub(added);
        tracing::info!(event = "suppression.added", added);
        Ok(imported)
    }

    /// One address, with the entry that now stands for it.
    pub async fn add_suppression(
        &self,
        proof: Proof<'_, right::QueueControl>,
        draft: SuppressionDraft,
    ) -> Result<Suppression, Refusal> {
        let scope = proof.scope();
        let imported = self.import_suppressions(proof, draft).await?;
        if !imported.invalid.is_empty() {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "address",
                "invalid",
                "This is not a valid email address.",
            )]));
        }
        let id = imported.added.first().ok_or(ErrorCode::Conflict)?;
        let added = self.store.suppression(&[scope], *id).await?;
        added.ok_or(ErrorCode::NotFound.into())
    }

    pub async fn remove_suppression(
        &self,
        proof: Proof<'_, right::QueueControl>,
        id: SuppressionId,
        reason: Reason,
    ) -> Result<(), Refusal> {
        let change = (None, Some(json!({ "reason": reason })));
        let audit = self.audit(&proof, "suppression.remove", id.to_string(), change);
        let removed = self.store.remove_suppression(proof.scope(), id, audit);
        removed.await?;
        tracing::info!(event = "suppression.removed", suppression = %id);
        Ok(())
    }
}
