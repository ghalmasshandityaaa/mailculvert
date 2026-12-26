//! Sending accounts: created as a draft, tested, enabled, drained, disabled.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};

use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{AccountId, PolicyId, PoolId, WorkspaceId},
    permission::{Permission, Scope, ScopeColumns},
    routing::{
        AccountIdentity, AccountKind, AttemptLimits, Catalog, Cost, ExclusionReason, Member,
        Policy, PolicyDraft, Pool, Sampling, Strategy, Target,
    },
    rules::{Action, Name, SenderPattern},
    state::{AccountState, BreakerState},
    submission::{Environment, TenantScope},
};
use serde_json::{Map, Value, json};

use super::{
    Account, AccountSender, AccountStateChange, Administration, DefaultPolicy, NewAccount,
    ProviderManifest, SecretSettings, Subject,
};
use crate::{
    identity::{AuditEntry, Caller, FieldError, Proof, RECENT, Reach, Refusal, random, right},
    ports::{Entropy, TestStatus, TestStep, Transport},
};

/// The setting that lets the account's own host and port be a private or loopback address. The
/// egress policy reads it; only [`AccountDraft::check`] writes it.
pub const ALLOW_INTERNAL: &str = "allow_internal_destination";

const MAX_CONCURRENCY: u32 = 500;
const MAX_SENDERS: usize = 100;
const TEST_TIMEOUT: Duration = Duration::from_secs(25);

const DEFAULT_LIMITS: AttemptLimits = AttemptLimits {
    max_attempts: NonZeroU32::MIN.saturating_add(11),
    // RFC 5321 section 4.5.4.1 asks a sender to try for at least four days.
    max_elapsed_seconds: NonZeroU32::MIN.saturating_add(4 * 86_400 - 1),
    cooldown_seconds: 60,
};

/// As the client sent it, not checked yet. Deliberately without `Debug`.
pub struct AccountDraft {
    pub provider: String,
    pub name: String,
    pub settings: Map<String, Value>,
    pub secrets: Vec<(String, Secret<String>)>,
    pub senders: Vec<String>,
    pub max_concurrency: u32,
    pub allow_internal_destination: bool,
}

/// The checked parts of an [`AccountDraft`].
pub(crate) struct AccountFields {
    pub name: Name,
    pub settings: Map<String, Value>,
    pub secrets: SecretSettings,
    pub senders: Vec<SenderPattern>,
}

#[derive(Clone, Debug)]
pub struct TestReport {
    pub ok: bool,
    pub steps: Vec<TestStep>,
}

/// Connects and checks destination, encryption and sign-in. Never fails: what goes wrong is a step.
pub(crate) async fn try_account(
    connect: impl Future<Output = Result<Arc<dyn Transport>, DomainError>>,
) -> TestReport {
    let started = tokio::time::Instant::now();
    let run = async { Ok::<_, DomainError>(connect.await?.test().await) };
    let failed = |detail: String| {
        vec![TestStep {
            name: "connection",
            status: TestStatus::Failed,
            detail,
            duration: started.elapsed(),
        }]
    };
    let steps = match tokio::time::timeout(TEST_TIMEOUT, run).await {
        Ok(Ok(steps)) => steps,
        Ok(Err(error)) => failed(error.to_string()),
        Err(_) => failed("The server did not answer in time.".to_owned()),
    };
    let ok = steps.iter().any(|step| step.status == TestStatus::Passed)
        && steps.iter().all(|step| step.status != TestStatus::Failed);
    TestReport { ok, steps }
}

impl Account {
    /// Why no message would be routed to this account now, as far as the stored state tells.
    pub fn blocked_reasons(&self) -> Vec<ExclusionReason> {
        let mut reasons = Vec::new();
        if !self.state.takes_new_mail() {
            reasons.push(ExclusionReason::AccountNotEnabled);
        }
        if self.breaker == BreakerState::Open {
            reasons.push(ExclusionReason::BreakerOpen);
        }
        let nobody =
            |own: &AccountIdentity| own.workspaces.as_ref().is_some_and(BTreeSet::is_empty);
        let mut senders = self.senders.iter();
        if senders.all(|(own, verified)| verified.is_none() || nobody(own)) {
            reasons.push(ExclusionReason::SenderNotVerified);
        }
        reasons
    }

    /// Whether an administrator accepted a private address as the destination.
    pub fn allows_internal(&self) -> bool {
        self.settings.get(ALLOW_INTERNAL) == Some(&Value::Bool(true))
    }

    fn after(&self) -> Option<Value> {
        Some(json!({ "state": self.state, "version": self.version }))
    }
}

pub(super) fn parse_senders(
    field: &str,
    texts: &[String],
    errors: &mut Vec<FieldError>,
) -> Vec<SenderPattern> {
    if texts.is_empty() || texts.len() > MAX_SENDERS {
        errors.push(FieldError::new(field, "invalid", "Give 1 to 100 senders."));
        return Vec::new();
    }
    let mut senders = Vec::with_capacity(texts.len());
    for (index, text) in texts.iter().enumerate() {
        match text.parse() {
            Ok(pattern) if !senders.contains(&pattern) => senders.push(pattern),
            Ok(_) => {}
            Err(_) => errors.push(FieldError::new(
                format!("{field}[{index}]"),
                "invalid",
                "A sender is an address, or a domain written as @example.com.",
            )),
        }
    }
    senders
}

pub(crate) fn parse_name(text: String, errors: &mut Vec<FieldError>) -> Option<Name> {
    let name = Name::try_from(text).ok();
    if name.is_none() {
        errors.push(FieldError::new(
            "name",
            "invalid",
            "A name has 1 to 100 characters, without control characters.",
        ));
    }
    name
}

impl AccountDraft {
    pub(crate) fn check(self, manifest: &ProviderManifest) -> Result<AccountFields, Refusal> {
        let mut errors = Vec::new();
        let name = parse_name(self.name, &mut errors);
        let (mut settings, secrets) = manifest.check(&self.settings, self.secrets, &mut errors);
        let senders = parse_senders("senders", &self.senders, &mut errors);
        if !(1..=MAX_CONCURRENCY).contains(&self.max_concurrency) {
            errors.push(FieldError::new(
                "max_concurrency",
                "invalid",
                "This is a number from 1 to 500.",
            ));
        }
        let signs_in = settings.contains_key("username");
        // Other providers have a key, which stands alone.
        if manifest.kind == "smtp" && signs_in == secrets.is_empty() {
            let field = if signs_in {
                "secrets.password"
            } else {
                "settings.username"
            };
            errors.push(FieldError::new(
                field,
                "required",
                "Username and password belong together.",
            ));
        }
        if settings.get("tls") == Some(&Value::from("none")) {
            if signs_in {
                errors.push(FieldError::new(
                    "settings.tls",
                    "encryption_required",
                    "Sign-in needs an encrypted connection.",
                ));
            }
            if !self.allow_internal_destination {
                errors.push(FieldError::new(
                    ALLOW_INTERNAL,
                    "required",
                    "Mail without encryption can go only to an address in your own network.",
                ));
            }
        }
        let (Some(name), true) = (name, errors.is_empty()) else {
            return Err(Refusal::Invalid(errors));
        };
        if self.allow_internal_destination {
            settings.insert(ALLOW_INTERNAL.to_owned(), Value::Bool(true));
        }
        Ok(AccountFields {
            name,
            settings,
            secrets,
            senders,
        })
    }
}

impl Administration {
    /// Each with whether the caller only uses it, because the instance shares it with a workspace. Of such
    /// an account nothing may be shown that tells how it is set up or who else sends through it. Its senders are
    /// already only those that these workspaces may use.
    pub async fn accounts(
        &self,
        reach: &Reach<'_, right::ProviderRead>,
        after: Option<AccountId>,
        limit: u32,
    ) -> Result<Vec<(Account, bool)>, Refusal> {
        let found = self.store.available_accounts(reach.scopes(), after, limit);
        let caller = reach.caller();
        let workspaces = reach.scopes().iter();
        let workspaces: Vec<_> = workspaces
            .filter_map(|scope| ScopeColumns::from(*scope).workspace)
            .collect();
        let with_use = found.await?.into_iter().map(|mut account| {
            let only_uses = !caller.may(Permission::ProviderRead, account.scope());
            if only_uses {
                let senders = &mut account.senders;
                senders.retain(|(own, _)| workspaces.iter().any(|id| own.serves(*id)));
            }
            (account, only_uses)
        });
        Ok(with_use.collect())
    }

    /// Where the account lies, for the check that comes next. `not_found` outside the caller's scopes.
    pub async fn locate_account(&self, caller: &Caller, id: AccountId) -> Result<Scope, Refusal> {
        let account = self.store.account(&caller.visible(), id).await?;
        Ok(account.ok_or(ErrorCode::NotFound)?.scope())
    }

    async fn account_in(&self, scope: Scope, id: AccountId) -> Result<Account, Refusal> {
        let account = self.store.account(&[scope], id).await?;
        account.ok_or(ErrorCode::NotFound.into())
    }

    /// The new account is a draft in the scope of the proof: a workspace, or the whole instance.
    pub async fn create_account(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        draft: AccountDraft,
    ) -> Result<Account, Refusal> {
        let caller = proof.caller();
        let workspace = match proof.scope() {
            Scope::Instance => None,
            Scope::Workspace { workspace } => Some(workspace),
            _ => return Err(ErrorCode::ValidationFailed.into()),
        };
        if draft.allow_internal_destination {
            caller.authorize(right::SettingsManage, Scope::Instance)?;
            caller.verified_within(RECENT)?;
        }
        let (new, manifest) = self.check_account(workspace, draft, caller)?;
        let (id, scope) = (new.id, proof.scope());
        let created = json!({
            "provider": new.provider,
            "name": new.name,
            "secrets_set": new.secrets.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            ALLOW_INTERNAL: new.settings.get(ALLOW_INTERNAL).is_some(),
        });
        let change = (None, Some(created));
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            scope,
            "account.create",
            id.to_string(),
            change,
        );
        self.store.create_account(new, audit).await?;
        tracing::info!(event = "account.created", account = %id, provider = manifest.kind);
        self.changes.publish(scope, Subject::Account(id));
        self.account_in(scope, id).await
    }

    fn check_account(
        &self,
        workspace: Option<WorkspaceId>,
        draft: AccountDraft,
        caller: &Caller,
    ) -> Result<(NewAccount, &'static ProviderManifest), Refusal> {
        let Some(manifest) = ProviderManifest::find(&draft.provider) else {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "provider",
                "unknown",
                "This provider is not supported.",
            )]));
        };
        let max_concurrency = draft.max_concurrency;
        let fields = draft.check(manifest)?;
        let now = caller.now();
        // Whoever may add an account states that it may send for these; the provider checks it too.
        let senders = fields.senders.into_iter().map(|pattern| AccountSender {
            pattern,
            method: "declared",
            verified_at: Some(now),
        });
        let provider = manifest.kind.parse().map_err(|_| ErrorCode::Internal)?;
        let new = NewAccount {
            id: AccountId::new(now, random(&*self.entropy)),
            workspace,
            provider,
            kind: manifest.account_kind(),
            name: fields.name,
            settings: Value::Object(fields.settings),
            secrets: fields.secrets,
            senders: senders.collect(),
            max_concurrency,
            created_at: now,
        };
        Ok((new, manifest))
    }

    /// Checks destination, encryption and sign-in without sending mail. A draft or disabled account
    /// that passes becomes `tested`.
    pub async fn test_account(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
    ) -> Result<TestReport, Refusal> {
        let account = self.account_in(proof.scope(), id).await?;
        let report = try_account(self.providers.connect(id, account.version)).await;
        let is_waiting = matches!(
            account.state,
            AccountState::Draft | AccountState::Tested | AccountState::Disabled
        );
        if report.ok && is_waiting {
            self.apply_state(&proof, &account, AccountState::Tested, false, Vec::new())
                .await?;
        }
        Ok(report)
    }

    /// `seen_version` is what the caller based the decision on, if it said so.
    pub async fn change_account_state(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
        state: AccountState,
        acknowledge_last: bool,
        seen_version: Option<i64>,
    ) -> Result<Account, Refusal> {
        if matches!(state, AccountState::Draft | AccountState::Tested) {
            return Err(Refusal::Invalid(vec![FieldError::new(
                "state",
                "invalid",
                "An account can be enabled, draining or disabled.",
            )]));
        }
        let account = self.account_in(proof.scope(), id).await?;
        if seen_version.is_some_and(|version| version != account.version) {
            return Err(Refusal::Stale);
        }
        let policies = if state == AccountState::Enabled {
            self.default_policies(&account, proof.caller()).await?
        } else {
            Vec::new()
        };
        self.apply_state(&proof, &account, state, acknowledge_last, policies)
            .await
    }

    async fn apply_state(
        &self,
        proof: &Proof<'_, right::ProviderManage>,
        account: &Account,
        state: AccountState,
        acknowledge_last: bool,
        policies: Vec<DefaultPolicy>,
    ) -> Result<Account, Refusal> {
        let caller = proof.caller();
        let after = json!({
            "state": state,
            "version": account.version + 1,
            "acknowledged_last_account": acknowledge_last,
            "default_policies": policies.iter().map(|p| p.policy.id()).collect::<Vec<_>>(),
        });
        let audit = AuditEntry::by(
            caller,
            &*self.entropy,
            account.scope(),
            "account.state",
            account.id.to_string(),
            (account.after(), Some(after)),
        );
        let change = AccountStateChange {
            scope: proof.scope(),
            id: account.id,
            version: account.version,
            state,
            acknowledge_last,
            policies,
            now: caller.now(),
        };
        let changed = self.store.change_account_state(change, audit).await?;
        tracing::info!(event = "account.state_changed", account = %account.id, state = %state);
        self.changes
            .publish(account.scope(), Subject::Account(account.id));
        Ok(changed)
    }

    /// What a message or a recipient costs through this account, for routing by price.
    pub async fn set_account_cost(
        &self,
        proof: Proof<'_, right::ProviderManage>,
        id: AccountId,
        cost: Option<Cost>,
        version: i64,
    ) -> Result<Account, Refusal> {
        let scope = proof.scope();
        let account = self.account_in(scope, id).await?;
        let change = (
            Some(json!({ "cost": account.cost })),
            Some(json!({ "cost": cost })),
        );
        let audit = AuditEntry::by(
            proof.caller(),
            &*self.entropy,
            account.scope(),
            "account.cost",
            id.to_string(),
            change,
        );
        let changed = self.store.set_account_cost(scope, id, version, cost, audit);
        let changed = changed.await?;
        self.changes
            .publish(account.scope(), Subject::Account(account.id));
        Ok(changed)
    }

    /// Without a policy, accepted mail would wait for ever. A capture-only account must never get
    /// production mail.
    async fn default_policies(
        &self,
        account: &Account,
        caller: &Caller,
    ) -> Result<Vec<DefaultPolicy>, Refusal> {
        let unrouted = self.store.unrouted_environments(account.id).await?;
        unrouted
            .into_iter()
            .filter(|tenant| {
                account.kind != AccountKind::CaptureOnly
                    || tenant.environment != Environment::Production
            })
            .map(|tenant| {
                default_policy((account.id, account.kind), tenant, caller, &*self.entropy)
            })
            .collect()
    }
}

/// Sends everything through one account.
pub(crate) fn default_policy(
    account: (AccountId, AccountKind),
    tenant: TenantScope,
    caller: &Caller,
    entropy: &dyn Entropy,
) -> Result<DefaultPolicy, Refusal> {
    let name = Name::try_from("Default".to_owned()).map_err(|_| ErrorCode::Internal)?;
    let pool = PoolId::new(caller.now(), random(entropy));
    let draft = PolicyDraft {
        id: PolicyId::new(caller.now(), random(entropy)),
        version: NonZeroU32::MIN,
        rules: Vec::new(),
        default: Action::UsePool(pool),
        pools: vec![Pool {
            id: pool,
            name: name.clone(),
            strategy: Strategy::Priority,
            members: vec![Member {
                target: Target::Account(account.0),
                weight: 1,
                priority: 0,
                cost: None,
            }],
            fallback: Vec::new(),
        }],
        limits: DEFAULT_LIMITS,
        sampling: Sampling::default(),
    };
    let catalog = Catalog {
        accounts: &BTreeMap::from([account]),
        environments: &[tenant.environment],
    };
    let policy = Policy::validate(draft, catalog).map_err(|problems| {
        tracing::error!(event = "account.default_policy_invalid", %problems);
        ErrorCode::Internal
    })?;
    Ok(DefaultPolicy {
        tenant,
        name,
        policy,
    })
}
