//! In-memory `IdentityStore` and `AdminStore`, and a password hasher that costs nothing. Also used by
//! the tests of mailculvert-http.
#![allow(dead_code, reason = "each test file uses a part of it")]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
};

use mailculvert_app::{
    admin::*,
    identity::*,
    ports::{BoxFuture, StoreError},
};
use mailculvert_crypto::{Keyring, NoEncryptedData, PasswordError, Secret, Verdict};
use mailculvert_domain::{
    id::*,
    permission::{BuiltinRole, Grant, Principal, Role, Scope},
    routing::{AccountIdentity, AccountKind, Cost},
    state::{AccountLifecycle, AccountState, BreakerState},
    submission::{Environment, TenantScope},
    time::Timestamp,
};

/// A keyring in a directory of its own below `target`, because `/tmp` may be held in RAM.
pub fn keyring() -> Arc<Keyring> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!(
        "keys-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&directory);
    let ring = Keyring::create(&directory, NoEncryptedData::attest(0).unwrap()).unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    Arc::new(ring)
}

/// Compares plain text, and counts how often it is asked: that is the work an attacker can time.
#[derive(Default)]
pub struct PlainPasswords(AtomicUsize);

impl PlainPasswords {
    pub fn calls(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl Passwords for PlainPasswords {
    fn hash(&self, password: Secret<String>) -> BoxFuture<'_, Result<String, PasswordError>> {
        Box::pin(async move { Ok(format!("plain:{}", password.expose())) })
    }

    fn verify(
        &self,
        password: Secret<String>,
        stored: Option<String>,
    ) -> BoxFuture<'_, Result<Verdict, PasswordError>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            Ok(match stored {
                Some(stored) if stored == format!("plain:{}", password.expose()) => {
                    Verdict::Accepted { rehash_due: false }
                }
                _ => Verdict::Rejected,
            })
        })
    }
}

struct SessionRow {
    new: NewSession,
    last_seen_at: Timestamp,
    verified_at: Timestamp,
    revoked_at: Option<Timestamp>,
}

#[derive(Default)]
pub struct Rows {
    pub audit: Vec<AuditEntry>,
    pub users: Vec<UserRecord>,
    pub grants: Vec<Grant>,
    pub logins: Vec<LoginEvent>,
    pub projects: BTreeMap<ProjectId, Project>,
    pub accounts: BTreeMap<AccountId, Account>,
    pub credentials: BTreeMap<CredentialId, (Credential, Vec<u8>)>,
    pub policies: Vec<DefaultPolicy>,
    pub messages: BTreeMap<MessageId, MessageDetail>,
    pub timeline: BTreeMap<MessageId, Vec<TimelineEvent>>,
    pub attempts: BTreeMap<MessageId, Vec<AttemptRecord>>,
    code: Option<(NewSetupCode, u32, bool)>,
    sessions: BTreeMap<SessionId, SessionRow>,
}

#[derive(Clone, Default)]
pub struct MemoryAdmin(Arc<Mutex<Rows>>);

const ENVIRONMENTS: [Environment; 3] = [
    Environment::Development,
    Environment::Staging,
    Environment::Production,
];

fn inside(scopes: &[Scope], row: Scope) -> bool {
    scopes.iter().any(|scope| scope.contains(row))
}

fn project_scope(project: &Project) -> Scope {
    Scope::Project {
        workspace: project.workspace,
        project: project.id,
    }
}

/// One transaction: other tasks may run before it, none during it.
macro_rules! transaction {
    ($self:ident, |$rows:ident| $body:expr) => {
        Box::pin(async move {
            tokio::task::yield_now().await;
            #[allow(unused_mut)]
            let mut $rows = $self.rows();
            $body
        })
    };
}

impl MemoryAdmin {
    pub fn rows(&self) -> MutexGuard<'_, Rows> {
        self.0.lock().unwrap()
    }

    pub fn actions(&self) -> Vec<&'static str> {
        self.rows().audit.iter().map(|entry| entry.action).collect()
    }

    /// A user whose password is `password`, with one grant.
    pub fn add_user(
        &self,
        id: UserId,
        email: &str,
        password: &str,
        role: BuiltinRole,
        scope: Scope,
        expires_at: Option<Timestamp>,
    ) {
        let mut rows = self.rows();
        rows.users.push(UserRecord {
            id,
            email: email.to_owned(),
            display_name: email.to_owned(),
            password_hash: Some(format!("plain:{password}")),
            disabled: false,
            second_factor: false,
        });
        let principal = Principal::User(id);
        let grant = Grant::new(principal, Role::Builtin(role), scope, expires_at);
        rows.grants.push(grant.unwrap());
    }

    pub fn add_project(&self, tenant: TenantScope, name: &str) {
        let project = Project {
            id: tenant.project,
            workspace: tenant.workspace,
            name: name.to_owned(),
            environments: Environment::ALL.to_vec(),
            archived_at: None,
            version: 1,
        };
        self.rows().projects.insert(tenant.project, project);
    }
}

impl Rows {
    fn add_session(&mut self, new: NewSession) {
        let row = SessionRow {
            last_seen_at: new.created_at,
            verified_at: new.created_at,
            revoked_at: None,
            new,
        };
        self.sessions.insert(row.new.id, row);
    }

    fn serves(account: &Account, workspace: WorkspaceId) -> bool {
        account.workspace.is_none_or(|own| own == workspace)
    }

    fn is_last(&self, account: &Account) -> bool {
        let served = self.projects.values().map(|project| project.workspace);
        served
            .filter(|workspace| Self::serves(account, *workspace))
            .any(|workspace| {
                !self.accounts.values().any(|other| {
                    other.id != account.id
                        && other.state == AccountState::Enabled
                        && Self::serves(other, workspace)
                })
            })
    }
}

impl IdentityStore for MemoryAdmin {
    fn has_administrator(&self) -> BoxFuture<'_, Result<bool, StoreError>> {
        transaction!(self, |rows| Ok(!rows.users.is_empty()))
    }

    fn replace_setup_code(
        &self,
        code: NewSetupCode,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        transaction!(self, |rows| {
            rows.code = Some((code, 0, false));
            rows.audit.push(audit);
            Ok(())
        })
    }

    fn attempt_setup_code<'a>(
        &'a self,
        id: &'a str,
        now: Timestamp,
        max_attempts: u32,
    ) -> BoxFuture<'a, Result<Option<SetupCode>, StoreError>> {
        transaction!(self, |rows| {
            Ok(match &mut rows.code {
                Some((code, attempts, false))
                    if code.id == id && now < code.expires_at && *attempts < max_attempts =>
                {
                    *attempts += 1;
                    Some(SetupCode {
                        id: code.id.clone(),
                        verifier: code.verifier.to_vec(),
                    })
                }
                _ => None,
            })
        })
    }

    fn create_first_administrator(
        &self,
        new: FirstAdministratorRows,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        transaction!(self, |rows| {
            let usable = matches!(&rows.code, Some((code, _, false)) if code.id == new.code);
            if !usable || !rows.users.is_empty() {
                return Ok(false);
            }
            if let Some((_, _, consumed)) = &mut rows.code {
                *consumed = true;
            }
            let principal = Principal::User(new.user.id);
            let role = Role::Builtin(BuiltinRole::SuperAdmin);
            let grant = Grant::new(principal, role, Scope::Instance, None);
            rows.grants.push(grant.unwrap());
            rows.users.push(UserRecord {
                id: new.user.id,
                email: new.user.email,
                display_name: new.user.display_name.as_str().to_owned(),
                password_hash: new.user.password_hash,
                disabled: false,
                second_factor: false,
            });
            let project = Project {
                id: new.project.0,
                workspace: new.workspace.0,
                name: new.project.1.as_str().to_owned(),
                environments: Environment::ALL.to_vec(),
                archived_at: None,
                version: 1,
            };
            rows.projects.insert(project.id, project);
            rows.add_session(new.session);
            rows.logins.push(new.login);
            rows.audit.push(new.audit);
            Ok(true)
        })
    }

    fn user_by_email<'a>(
        &'a self,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Option<LoginRecord>, StoreError>> {
        transaction!(self, |rows| {
            let user = rows.users.iter().find(|user| user.email == email).cloned();
            Ok(user.map(|user| LoginRecord {
                user,
                totp: None,
                password_sign_in: true,
            }))
        })
    }

    /// Nobody has a second factor here. The tests of mailculvert-store cover them.
    fn passkey<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Result<Option<(LoginRecord, StoredPasskey)>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn create_session(
        &self,
        session: NewSession,
        replaces: Option<SessionId>,
        rehashed: Option<String>,
        _: Option<FactorUse>,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        transaction!(self, |rows| {
            let now = session.created_at;
            if let Some(old) = replaces.and_then(|id| rows.sessions.get_mut(&id)) {
                old.revoked_at.get_or_insert(now);
            }
            if let Some(hash) = rehashed {
                let user = rows.users.iter_mut().find(|user| user.id == session.user);
                user.unwrap().password_hash = Some(hash);
            }
            rows.add_session(session);
            rows.logins.push(login);
            rows.audit.push(audit);
            Ok(true)
        })
    }

    fn record_login(&self, login: LoginEvent) -> BoxFuture<'_, Result<(), StoreError>> {
        transaction!(self, |rows| {
            rows.logins.push(login);
            Ok(())
        })
    }

    fn session(&self, id: SessionId) -> BoxFuture<'_, Result<Option<SessionRecord>, StoreError>> {
        transaction!(self, |rows| {
            Ok(rows.sessions.get(&id).map(|row| {
                let user = rows.users.iter().find(|user| user.id == row.new.user);
                let principal = Principal::User(row.new.user);
                let grants = rows.grants.iter().filter(|g| g.principal() == principal);
                SessionRecord {
                    id,
                    user: user.unwrap().clone(),
                    verifier: row.new.verifier.to_vec(),
                    csrf_verifier: row.new.csrf_verifier.to_vec(),
                    last_seen_at: row.last_seen_at,
                    verified_at: row.verified_at,
                    expires_at: row.new.expires_at,
                    revoked_at: row.revoked_at,
                    second_factor: row.new.second_factor,
                    required: SecondFactorRule::default(),
                    grants: grants.cloned().collect(),
                }
            }))
        })
    }

    fn touch_session(
        &self,
        id: SessionId,
        now: Timestamp,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        transaction!(self, |rows| {
            rows.sessions.get_mut(&id).unwrap().last_seen_at = now;
            Ok(())
        })
    }

    fn mark_verified(
        &self,
        id: SessionId,
        _: Option<FactorUse>,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        transaction!(self, |rows| {
            rows.sessions.get_mut(&id).unwrap().verified_at = login.at;
            rows.logins.push(login);
            rows.audit.push(audit);
            Ok(true)
        })
    }

    fn revoke_session(
        &self,
        id: SessionId,
        audit: AuditEntry,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        transaction!(self, |rows| {
            let session = rows.sessions.get_mut(&id).unwrap();
            session.revoked_at.get_or_insert(audit.at);
            rows.audit.push(audit);
            Ok(())
        })
    }
}

impl AdminStore for MemoryAdmin {
    fn setup_progress(&self, now: Timestamp) -> Reading<'_, SetupProgress> {
        transaction!(self, |rows| {
            let mut enabled = rows
                .accounts
                .values()
                .filter(|account| account.state == AccountState::Enabled);
            Ok(SetupProgress {
                has_enabled_account: enabled.clone().next().is_some(),
                has_live_account: enabled.any(|account| account.kind == AccountKind::Live),
                has_credential: rows.credentials.values().any(|(credential, _)| {
                    credential.revoked_at.is_none()
                        && credential.expires_at.is_none_or(|end| now < end)
                }),
                has_message: !rows.messages.is_empty(),
            })
        })
    }

    fn projects<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<ProjectId>,
        limit: u32,
    ) -> Reading<'a, Vec<Project>> {
        transaction!(self, |rows| {
            let visible = rows.projects.values().filter(|project| {
                after.is_none_or(|after| project.id > after)
                    && inside(scopes, project_scope(project))
            });
            Ok(visible.take(limit as usize).cloned().collect())
        })
    }

    fn project<'a>(&'a self, scopes: &'a [Scope], id: ProjectId) -> Reading<'a, Option<Project>> {
        transaction!(self, |rows| {
            let project = rows.projects.get(&id).cloned();
            Ok(project.filter(|project| inside(scopes, project_scope(project))))
        })
    }

    fn accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<AccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<Account>> {
        transaction!(self, |rows| {
            let visible = rows.accounts.values().filter(|account| {
                after.is_none_or(|after| account.id > after) && inside(scopes, account.scope())
            });
            Ok(visible.take(limit as usize).cloned().collect())
        })
    }

    fn available_accounts<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<AccountId>,
        limit: u32,
    ) -> Reading<'a, Vec<Account>> {
        transaction!(self, |rows| {
            let is_shared = |account: &Account| {
                account.workspace.is_none() && scopes.iter().any(|s| *s != Scope::Instance)
            };
            let visible = rows.accounts.values().filter(|account| {
                after.is_none_or(|after| account.id > after)
                    && (inside(scopes, account.scope()) || is_shared(account))
            });
            Ok(visible.take(limit as usize).cloned().collect())
        })
    }

    fn account<'a>(&'a self, scopes: &'a [Scope], id: AccountId) -> Reading<'a, Option<Account>> {
        transaction!(self, |rows| {
            let account = rows.accounts.get(&id).cloned();
            Ok(account.filter(|account| inside(scopes, account.scope())))
        })
    }

    fn usable_account(
        &self,
        workspace: WorkspaceId,
        id: AccountId,
    ) -> Reading<'_, Option<Account>> {
        transaction!(self, |rows| {
            let account = rows.accounts.get(&id).cloned();
            Ok(account.filter(|account| Rows::serves(account, workspace)))
        })
    }

    fn create_account(&self, new: NewAccount, audit: AuditEntry) -> Changing<'_, ()> {
        transaction!(self, |rows| {
            let known = |id| {
                rows.projects
                    .values()
                    .any(|project| project.workspace == id)
            };
            if new.workspace.is_some_and(|workspace| !known(workspace)) {
                return Err(ChangeError::NotFound);
            }
            let secrets_set = new.secrets.iter().map(|(name, _)| (*name).to_owned());
            // Like the store: a sender belongs to the only workspace, or to nobody yet.
            let ids: BTreeSet<_> = rows.projects.values().map(|p| p.workspace).collect();
            let ids = if ids.len() == 1 { ids } else { BTreeSet::new() };
            let users = new.workspace.is_none().then_some(ids);
            let senders = new.senders.into_iter().map(|sender| {
                let own = AccountIdentity {
                    pattern: sender.pattern,
                    workspaces: users.clone(),
                };
                (own, sender.verified_at)
            });
            let account = Account {
                id: new.id,
                workspace: new.workspace,
                provider: new.provider,
                kind: new.kind,
                name: new.name.as_str().to_owned(),
                state: AccountLifecycle::draft().state(),
                breaker: BreakerState::Closed,
                settings: new.settings,
                secrets_set: secrets_set.collect(),
                senders: senders.collect(),
                max_concurrency: new.max_concurrency,
                cost: None,
                version: 1,
                last_event_at: None,
            };
            rows.accounts.insert(new.id, account);
            rows.audit.push(audit);
            Ok(())
        })
    }

    fn unrouted_environments(&self, account: AccountId) -> Reading<'_, Vec<TenantScope>> {
        transaction!(self, |rows| {
            let account = &rows.accounts[&account];
            let served = rows
                .projects
                .values()
                .filter(|project| Rows::serves(account, project.workspace));
            let all = served.flat_map(|project| {
                ENVIRONMENTS.map(|environment| TenantScope {
                    workspace: project.workspace,
                    project: project.id,
                    environment,
                })
            });
            let has_policy =
                |tenant: &TenantScope| rows.policies.iter().any(|p| p.tenant == *tenant);
            Ok(all.filter(|tenant| !has_policy(tenant)).collect())
        })
    }

    fn change_account_state(
        &self,
        change: AccountStateChange,
        audit: AuditEntry,
    ) -> Changing<'_, Account> {
        transaction!(self, |rows| {
            let account = rows.accounts.get(&change.id).cloned();
            let mut account = account
                .filter(|account| change.scope.contains(account.scope()))
                .ok_or(ChangeError::NotFound)?;
            if account.version != change.version {
                return Err(ChangeError::Stale);
            }
            let lifecycle = AccountLifecycle::from_storage(account.state);
            let next = match change.state {
                AccountState::Tested => lifecycle.pass_test()?,
                AccountState::Enabled => lifecycle.enable()?,
                AccountState::Draining => lifecycle.drain()?,
                AccountState::Disabled => lifecycle.disable()?,
                AccountState::Draft => return Err(ChangeError::NotFound),
            };
            let stops = account.state == AccountState::Enabled;
            if stops && !change.acknowledge_last && rows.is_last(&account) {
                return Err(ChangeError::LastAccount);
            }
            account.state = next.state();
            account.version += 1;
            rows.accounts.insert(account.id, account.clone());
            for policy in change.policies {
                if rows.policies.iter().all(|p| p.tenant != policy.tenant) {
                    rows.policies.push(policy);
                }
            }
            rows.audit.push(audit);
            Ok(account)
        })
    }

    fn set_account_cost(
        &self,
        scope: Scope,
        id: AccountId,
        version: i64,
        cost: Option<Cost>,
        audit: AuditEntry,
    ) -> Changing<'_, Account> {
        transaction!(self, |rows| {
            let account = rows.accounts.get_mut(&id);
            let account = account.filter(|account| scope.contains(account.scope()));
            let account = account.ok_or(ChangeError::NotFound)?;
            if account.version != version {
                return Err(ChangeError::Stale);
            }
            account.cost = cost;
            account.version += 1;
            let changed = account.clone();
            rows.audit.push(audit);
            Ok(changed)
        })
    }

    fn credentials<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<CredentialId>,
        limit: u32,
    ) -> Reading<'a, Vec<Credential>> {
        transaction!(self, |rows| {
            let all = rows.credentials.values().map(|(credential, _)| credential);
            let visible = all.filter(|credential| {
                after.is_none_or(|after| credential.id > after)
                    && inside(scopes, credential.scope())
            });
            Ok(visible.take(limit as usize).cloned().collect())
        })
    }

    fn credential<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: CredentialId,
    ) -> Reading<'a, Option<Credential>> {
        transaction!(self, |rows| {
            let credential = rows.credentials.get(&id).map(|(c, _)| c.clone());
            Ok(credential.filter(|credential| inside(scopes, credential.scope())))
        })
    }

    fn create_credential(&self, new: NewCredential, audit: AuditEntry) -> Changing<'_, ()> {
        transaction!(self, |rows| {
            let row = (new.record, new.verifier.to_vec());
            rows.credentials.insert(row.0.id, row);
            rows.audit.push(audit);
            Ok(())
        })
    }

    fn revoke_credential(
        &self,
        scope: Scope,
        id: CredentialId,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        transaction!(self, |rows| {
            match rows.credentials.get_mut(&id) {
                Some((credential, _)) if scope.contains(credential.scope()) => {
                    credential.revoked_at.get_or_insert(now);
                }
                _ => return Err(ChangeError::NotFound),
            }
            rows.audit.push(audit);
            Ok(())
        })
    }

    fn rotate_credential(
        &self,
        scope: Scope,
        id: CredentialId,
        secret: NewSecret,
        audit: AuditEntry,
    ) -> Changing<'_, Credential> {
        transaction!(self, |rows| {
            let found = rows.credentials.get_mut(&id);
            let found = found.filter(|(credential, _)| scope.contains(credential.scope()));
            let (credential, verifier) = found.ok_or(ChangeError::NotFound)?;
            credential.lookup = secret.lookup;
            credential.previous_expires_at = Some(secret.previous_expires_at);
            *verifier = secret.verifier.to_vec();
            let changed = credential.clone();
            rows.audit.push(audit);
            Ok(changed)
        })
    }

    fn login<'a>(&'a self, lookup: &'a str) -> Reading<'a, Option<(Credential, Vec<u8>)>> {
        transaction!(self, |rows| {
            let mut all = rows.credentials.values();
            Ok(all.find(|(c, _)| c.lookup == lookup).cloned())
        })
    }

    fn messages<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a MessageFilter,
        after: Option<MessageCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<MessageSummary>> {
        transaction!(self, |rows| {
            let mut found: Vec<_> = rows
                .messages
                .values()
                .map(|message| &message.summary)
                .filter(|m| inside(scopes, m.scope()))
                .filter(|m| filter.state.is_none_or(|state| m.state == state))
                .filter(|m| filter.class.is_none_or(|class| m.class == class))
                .filter(|m| filter.query.as_ref().is_none_or(|q| *q == m.id.to_string()))
                .filter(|m| {
                    after.is_none_or(|after| (m.created_at, m.id) < (after.created_at, after.id))
                })
                .cloned()
                .collect();
            found.sort_by_key(|m| std::cmp::Reverse((m.created_at, m.id)));
            found.truncate(limit as usize);
            Ok(found)
        })
    }

    fn message<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<MessageDetail>> {
        transaction!(self, |rows| {
            let message = rows.messages.get(&id).cloned();
            Ok(message.filter(|message| inside(scopes, message.summary.scope())))
        })
    }

    fn timeline<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<TimelineEvent>>> {
        transaction!(self, |rows| {
            let message = rows.messages.get(&id);
            Ok(message
                .filter(|message| inside(scopes, message.summary.scope()))
                .map(|_| {
                    let events = rows.timeline.get(&id).into_iter().flatten();
                    events
                        .filter(|event| after.is_none_or(|after| (event.at, event.id) > after))
                        .take(limit as usize)
                        .cloned()
                        .collect()
                }))
        })
    }

    fn attempts<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: MessageId,
    ) -> Reading<'a, Option<Vec<AttemptRecord>>> {
        transaction!(self, |rows| {
            let message = rows.messages.get(&id);
            Ok(message
                .filter(|message| inside(scopes, message.summary.scope()))
                .map(|_| rows.attempts.get(&id).cloned().unwrap_or_default()))
        })
    }

    fn record(&self, entries: Vec<AuditEntry>) -> Reading<'_, ()> {
        transaction!(self, |rows| {
            rows.audit.extend(entries);
            Ok(())
        })
    }
}
