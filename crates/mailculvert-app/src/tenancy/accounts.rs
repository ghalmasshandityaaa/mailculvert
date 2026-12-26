//! Editing and removing accounts, and who may use one that the instance shares.
//!
//! An account that sends gets new settings only after they passed its test, in the same request. Until then,
//! and when they fail, it goes on with the old ones. So mail never stops because of an edit, and no mail goes
//! through settings that nobody tried.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, PoisonError},
};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::{AccountId, WorkspaceId},
    permission::Scope,
    routing::AccountKind,
    rules::SenderPattern,
    state::AccountState,
    submission::{EmailAddress, Environment},
};
use serde_json::{Map, Value, json};

use super::{AccessChange, AccountAccess, AccountEdit, Removal, SenderAccess, Tenancy};
use crate::{
    admin::{
        Account, AccountDraft, AccountSender, ProviderManifest, Subject, default_policy,
        try_account,
    },
    identity::{Caller, FieldError, Proof, RECENT, Refusal, right},
    ports::TestStatus,
    runtime::Trial,
};

const MAX_WORKSPACES: usize = 1000;
/// Settings that decide which server gets the secrets.
const DESTINATION: &[&str] = &[
    "transport",
    "host",
    "port",
    "server",
    "region",
    "endpoint",
    "tenant",
];
/// Checks what the provider sends to the gateway, and is never sent anywhere.
const WEBHOOK_SECRET: &str = "webhook_secret";

/// The audit trail is kept in plain text and must not hold an address.
fn without_address(text: &str) -> String {
    let address = text.parse::<EmailAddress>();
    address.map_or_else(|_| text.to_owned(), |address| address.masked().to_string())
}

fn users(senders: &[SenderAccess]) -> Value {
    let entries = senders.iter().map(|sender| {
        let pattern = without_address(&String::from(sender.pattern.clone()));
        json!({ "pattern": pattern, "workspaces": sender.workspaces })
    });
    entries.collect()
}

fn described<'a>(
    name: &str,
    settings: &Map<String, Value>,
    senders: impl Iterator<Item = &'a SenderPattern>,
    max_concurrency: u32,
    secrets: &BTreeSet<String>,
) -> Value {
    let settings = settings.iter().map(|(name, value)| {
        let value = value.as_str().map(without_address).map(Value::from);
        (
            name.clone(),
            value.unwrap_or_else(|| settings[name].clone()),
        )
    });
    let senders = senders.map(|sender| without_address(&String::from(sender.clone())));
    json!({
        "name": name,
        "settings": settings.collect::<Map<_, _>>(),
        "senders": senders.collect::<Vec<_>>(),
        "max_concurrency": max_concurrency,
        "secrets_set": secrets,
    })
}

impl Tenancy {
    /// Where the account lies, for the check that comes next. `not_found` outside of the caller's scopes.
    pub async fn locate_account(&self, caller: &Caller, id: AccountId) -> Result<Scope, Refusal> {
        let account = self.store.account(&caller.visible(), id).await?;
        Ok(account.ok_or(ErrorCode::NotFound)?.scope())
    }

    async fn account_in(
        &self,
        scope: Scope,
        id: AccountId,
        version: Option<i64>,
    ) -> Result<Account, Refusal> {
        let account = self.store.account(&[scope], id).await?;
        let account = account.ok_or(ErrorCode::NotFound)?;
        if version.is_some_and(|version| version != account.version) {
            return Err(Refusal::Stale);
        }
        Ok(account)
    }

    /// Replaces everything but the provider, so that of the draft does not count. Secrets that the draft
    /// leaves out stay, and an empty one is removed. With another destination none stays: otherwise
    /// whoever may edit accounts could have a stored password sent to a server of their own.
    pub async fn edit_account(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
        version: i64,
        mut draft: AccountDraft,
        sender_access: Vec<SenderAccess>,
    ) -> Result<Account, Refusal> {
        let (caller, scope) = (proof.caller(), proof.scope());
        let account = self.account_in(scope, id, Some(version)).await?;
        let manifest = ProviderManifest::find(account.provider.as_str());
        let manifest = manifest.ok_or(ErrorCode::Internal)?;
        let stored = self.store.account_secrets(id, version).await?;
        let stored = stored.ok_or(Refusal::Stale)?;
        let old = account.settings.as_object().ok_or(ErrorCode::Internal)?;

        let is_moved = DESTINATION
            .iter()
            .any(|name| old.get(*name) != draft.settings.get(*name));
        if draft.allow_internal_destination && (is_moved || !account.allows_internal()) {
            caller.authorize(right::SettingsManage, Scope::Instance)?;
            caller.verified_within(RECENT)?;
        }
        let named: BTreeSet<String> = draft.secrets.iter().map(|(n, _)| n.clone()).collect();
        draft
            .secrets
            .retain(|(_, value)| !value.expose().is_empty());
        let fresh: BTreeSet<String> = draft.secrets.iter().map(|(n, _)| n.clone()).collect();
        let mut keep = Vec::new();
        let mut errors = Vec::new();
        for (name, value) in &stored {
            let mut fields = manifest.fields_for(&draft.settings);
            let exists = fields.any(|field| field.secret && field.name == name.as_str());
            if !exists || named.contains(name) {
                continue;
            }
            if is_moved && name != WEBHOOK_SECRET {
                errors.push(FieldError::new(
                    format!("secrets.{name}"),
                    "required",
                    "The destination changes, so enter this again.",
                ));
            }
            keep.push(name.clone());
            draft
                .secrets
                .push((name.clone(), Secret::new(value.expose().clone())));
        }
        if !errors.is_empty() {
            return Err(Refusal::Invalid(errors));
        }
        let max_concurrency = draft.max_concurrency;
        let mut fields = draft.check(manifest)?;

        let connection_changed =
            fields.settings != *old || !fresh.is_empty() || keep.len() != stored.len();
        let sends = matches!(
            account.state,
            AccountState::Enabled | AccountState::Draining
        );
        let mut tested_at = None;
        if connection_changed && sends {
            let copy = |(name, value): &(&'static str, Secret<String>)| {
                ((*name).to_owned(), Secret::new(value.expose().clone()))
            };
            let replaced = Arc::default();
            let trial = Trial {
                provider: account.provider.clone(),
                settings: fields.settings.clone(),
                secrets: fields.secrets.iter().map(copy).collect(),
                fresh: fresh.clone(),
                max_concurrency,
                replaced: Arc::clone(&replaced),
            };
            let report = try_account(self.providers.trial(id, version, trial)).await;
            if !report.ok {
                let failed = |step: &&crate::ports::TestStep| step.status == TestStatus::Failed;
                let failed = report.steps.iter().find(failed);
                return Err(Refusal::TestFailed(failed.map_or_else(
                    || "nothing could be checked".to_owned(),
                    |step| format!("{}: {}", step.name, step.detail),
                )));
            }
            tested_at = Some(caller.now());
            let mut replaced = replaced.lock().unwrap_or_else(PoisonError::into_inner);
            for (name, value) in &mut fields.secrets {
                if let Some(newer) = replaced.remove(*name) {
                    *value = newer;
                }
            }
        }

        let known: BTreeMap<_, _> = account
            .senders
            .iter()
            .map(|(own, at)| (String::from(own.pattern.clone()), *at))
            .collect();
        let senders: Vec<_> = fields
            .senders
            .into_iter()
            .map(|pattern| {
                let known = known.get(&String::from(pattern.clone())).copied().flatten();
                AccountSender {
                    verified_at: Some(known.unwrap_or(caller.now())),
                    pattern,
                    method: "declared",
                }
            })
            .collect();
        let mut after = described(
            fields.name.as_str(),
            &fields.settings,
            senders.iter().map(|sender| &sender.pattern),
            max_concurrency,
            &fields
                .secrets
                .iter()
                .map(|(n, _)| (*n).to_owned())
                .collect(),
        );
        after["secrets_replaced"] = json!(fresh);
        after["sender_access"] = users(&sender_access);
        after["tested"] = json!(tested_at.is_some());
        let before = described(
            &account.name,
            old,
            account.senders.iter().map(|(own, _)| &own.pattern),
            account.max_concurrency,
            &account.secrets_set.iter().cloned().collect(),
        );
        let audit = self.audit(&proof, "account.edit", &id, (Some(before), Some(after)));
        fields.secrets.retain(|(name, _)| fresh.contains(*name));
        let edit = AccountEdit {
            scope,
            id,
            version,
            name: fields.name,
            settings: Value::Object(fields.settings),
            secrets: fields.secrets,
            keep,
            senders,
            sender_access,
            max_concurrency,
            connection_changed,
            tested_at,
        };
        let edited = self.store.edit_account(edit, audit).await?;
        tracing::info!(event = "account.edited", account = %id, connection_changed);
        self.changes.publish(scope, Subject::Account(id));
        Ok(edited)
    }

    /// Deletes an account that never sent, and archives one that did.
    pub async fn remove_account(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
        version: i64,
    ) -> Result<Removal, Refusal> {
        let scope = proof.scope();
        let account = self.account_in(scope, id, Some(version)).await?;
        let before =
            json!({ "name": account.name, "provider": account.provider, "state": account.state });
        let audit = self.audit(&proof, "account.remove", &id, (Some(before), None));
        let removal = self.store.remove_account(scope, id, version, audit).await?;
        tracing::info!(event = "account.removed", account = %id, ?removal);
        self.changes.publish(scope, Subject::Account(id));
        Ok(removal)
    }

    async fn access_of(&self, id: AccountId) -> Result<AccountAccess, Refusal> {
        let access = self.store.account_access(id).await?;
        access.ok_or(Refusal::Blocked(
            "This account belongs to one workspace. Only accounts of the instance can be shared.",
        ))
    }

    /// Names the workspaces, so the proof is for managing the account, and not only for seeing it.
    pub async fn account_access(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
    ) -> Result<AccountAccess, Refusal> {
        self.account_in(proof.scope(), id, None).await?;
        self.access_of(id).await
    }

    /// A workspace that loses the account keeps policies that name it. They pass over it from then on.
    pub async fn change_access(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
        mut access: AccountAccess,
        acknowledge_last: bool,
    ) -> Result<AccountAccess, Refusal> {
        let caller = proof.caller();
        let version = Some(access.version);
        let account = self.account_in(proof.scope(), id, version).await?;
        let old = self.access_of(id).await?;
        access.workspaces.sort_unstable();
        access.workspaces.dedup();
        if access.workspaces.len() > MAX_WORKSPACES
            || access.everybody && !access.workspaces.is_empty()
        {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "workspace_ids",
                "invalid",
                "Give at most 1000 workspaces, and none for an account that everybody may use.",
            )]));
        }
        let policies = if account.state == AccountState::Enabled {
            let chosen = (!access.everybody).then_some(&access.workspaces[..]);
            let unrouted = self.store.unrouted(chosen).await?.into_iter();
            let fits = |environment| {
                account.kind != AccountKind::CaptureOnly || environment != Environment::Production
            };
            unrouted
                .filter(|tenant| fits(tenant.environment))
                .map(|tenant| default_policy((id, account.kind), tenant, caller, &*self.entropy))
                .collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        let described = |access: &AccountAccess| {
            json!({
                "everybody": access.everybody,
                "workspaces": access.workspaces,
                "senders": users(&access.senders),
            })
        };
        let change = (Some(described(&old)), Some(described(&access)));
        let audit = self.audit(&proof, "account.access", &id, change);
        let concerned: BTreeSet<WorkspaceId> = old
            .workspaces
            .iter()
            .chain(&access.workspaces)
            .copied()
            .collect();
        let change = AccessChange {
            id,
            access,
            acknowledge_last,
            policies,
            now: caller.now(),
        };
        self.store.change_access(change, audit).await?;
        tracing::info!(event = "account.access_changed", account = %id);
        self.changes.publish(proof.scope(), Subject::Account(id));
        for workspace in concerned {
            self.changes
                .publish(Scope::Workspace { workspace }, Subject::Account(id));
        }
        self.access_of(id).await
    }
}
