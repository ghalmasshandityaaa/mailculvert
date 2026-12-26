//! Accounts that share the limits of one organization at their provider.

use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, QuotaGroupId},
};
use serde_json::{Value, json};

use super::{QuotaGroup, Tenancy};
use crate::{
    admin::{ProviderManifest, parse_name},
    identity::{FieldError, Proof, Refusal, random, right},
};

/// As the client sent it.
#[derive(Clone, Debug)]
pub struct GroupDraft {
    pub name: String,
    pub accounts: Vec<AccountId>,
}

impl GroupDraft {
    fn check(self, id: QuotaGroupId, provider: &str, version: i64) -> Result<QuotaGroup, Refusal> {
        let mut errors = Vec::new();
        let name = parse_name(self.name, &mut errors);
        let manifest = ProviderManifest::find(provider);
        let provider = manifest.and_then(|manifest| manifest.kind.parse().ok());
        if provider.is_none() {
            let message = "This provider is not supported.";
            errors.push(FieldError::new("provider", "unknown", message));
        }
        let mut accounts = self.accounts;
        accounts.sort_unstable();
        accounts.dedup();
        match (name, provider) {
            (Some(name), Some(provider)) => Ok(QuotaGroup {
                id,
                provider,
                name: name.as_str().to_owned(),
                accounts,
                version,
            }),
            _ => Err(Refusal::Invalid(errors)),
        }
    }
}

fn described(group: &QuotaGroup) -> Value {
    json!({ "provider": group.provider, "name": group.name, "accounts": group.accounts })
}

/// Every proof is for the instance: a group can have accounts of several workspaces.
impl Tenancy {
    pub async fn groups(
        &self,
        _: Proof<'_, right::QuotaRead>,
        after: Option<QuotaGroupId>,
        limit: u32,
    ) -> Result<Vec<QuotaGroup>, Refusal> {
        Ok(self.store.groups(after, limit).await?)
    }

    async fn group(&self, id: QuotaGroupId) -> Result<QuotaGroup, Refusal> {
        Ok(self.store.group(id).await?.ok_or(ErrorCode::NotFound)?)
    }

    /// What its accounts sent before does not count in the limits of the group.
    pub async fn create_group(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        provider: &str,
        draft: GroupDraft,
    ) -> Result<QuotaGroup, Refusal> {
        let id = QuotaGroupId::new(proof.caller().now(), random(&*self.entropy));
        let new = draft.check(id, provider, 1)?;
        let change = (None, Some(described(&new)));
        let audit = self.audit(&proof, "quota_group.create", &id, change);
        self.store.create_group(new, audit).await?;
        tracing::info!(event = "quota_group.created", group = %id);
        self.group(id).await
    }

    pub async fn change_group(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: QuotaGroupId,
        version: i64,
        draft: GroupDraft,
    ) -> Result<QuotaGroup, Refusal> {
        let old = self.group(id).await?;
        let new = draft.check(id, old.provider.as_str(), version)?;
        let change = (Some(described(&old)), Some(described(&new)));
        let audit = self.audit(&proof, "quota_group.change", &id, change);
        self.store.change_group(new, audit).await?;
        tracing::info!(event = "quota_group.changed", group = %id);
        self.group(id).await
    }

    pub async fn delete_group(
        &self,
        proof: Proof<'_, right::QuotaManage>,
        id: QuotaGroupId,
        version: i64,
    ) -> Result<(), Refusal> {
        let change = (Some(described(&self.group(id).await?)), None);
        let audit = self.audit(&proof, "quota_group.delete", &id, change);
        let now = proof.caller().now();
        self.store.delete_group(id, version, now, audit).await?;
        tracing::info!(event = "quota_group.deleted", group = %id);
        Ok(())
    }
}
