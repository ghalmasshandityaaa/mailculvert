#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]
mod memory;

use std::{sync::Arc, time::Duration};

use mailculvert_app::{
    admin::{
        Account, AccountDraft, Administration, Changes, CredentialAccess, CredentialDraft,
        CredentialKind, Issued, TestDraft,
    },
    identity::{Identity, Refusal, Session, Visit, right},
};
use mailculvert_crypto::{Keyring, Secret};
use mailculvert_domain::{
    error::ErrorCode,
    id::{RequestId, UserId},
    permission::{BuiltinRole, Scope},
    state::AccountState,
    submission::{DeliveryMode, Environment, MessageClass, TenantScope},
    time::Timestamp,
};
use mailculvert_testkit::{ScriptedProviders, SeededEntropy, TestClock, fixture};
use memory::{MemoryAdmin, PlainPasswords, keyring};
use serde_json::{Value, json};

struct World {
    clock: Arc<TestClock>,
    keyring: Arc<Keyring>,
    store: MemoryAdmin,
    admin: Administration,
    identity: Identity,
}

fn world() -> World {
    let clock = Arc::new(TestClock::new(fixture::START));
    let store = MemoryAdmin::default();
    store.add_project(fixture::tenant(1), "One");
    store.add_project(fixture::tenant(2), "Two");
    let keyring = keyring();
    let admin = Administration::new(
        Arc::new(store.clone()),
        keyring.clone(),
        Arc::new(ScriptedProviders::new([])),
        Arc::new(SeededEntropy::new(1)),
        Changes::default(),
    );
    let identity = Identity::new(
        Arc::new(store.clone()),
        keyring.clone(),
        Arc::new(PlainPasswords::default()),
        clock.clone(),
        Arc::new(SeededEntropy::new(2)),
    );
    World {
        clock,
        keyring,
        store,
        admin,
        identity,
    }
}

fn workspace(n: u8) -> Scope {
    Scope::Workspace {
        workspace: fixture::tenant(n).workspace,
    }
}

fn internal(provider: &str, settings: &Value) -> AccountDraft {
    AccountDraft {
        provider: provider.to_owned(),
        name: "Account".to_owned(),
        settings: settings.as_object().unwrap().clone(),
        secrets: Vec::new(),
        senders: vec!["@example.com".to_owned()],
        max_concurrency: 5,
        allow_internal_destination: true,
    }
}

fn mailpit() -> AccountDraft {
    internal("mailpit", &json!({ "host": "mailpit", "port": 1025 }))
}

fn smtp() -> AccountDraft {
    internal(
        "smtp",
        &json!({ "host": "relay", "port": 25, "tls": "none" }),
    )
}

fn credential(classes: &[MessageClass]) -> CredentialDraft {
    CredentialDraft {
        kind: CredentialKind::Api,
        name: "app".to_owned(),
        allowed_senders: vec!["@example.com".to_owned()],
        null_sender: false,
        allowed_classes: classes.to_vec(),
        allowed_networks: Vec::new(),
        delivery_mode: DeliveryMode::Durable,
        expires_at: None,
    }
}

impl World {
    async fn session(&self, n: u8, role: BuiltinRole, scope: Scope) -> Session {
        let email = format!("user{n}@example.com");
        let id = UserId::new(fixture::START, [n; 10]);
        self.store.add_user(id, &email, "pw", role, scope, None);
        let visit = Visit {
            request: RequestId::new(fixture::START, [n; 10]),
            source: [192, 0, 2, n].into(),
            user_agent: String::new(),
        };
        let password = Secret::new("pw".to_owned());
        let signed_in = self.identity.sign_in(&email, password, None, &visit).await;
        signed_in.unwrap().session
    }

    /// Creates an account and makes it ready to be enabled.
    async fn tested(&self, by: &Session, scope: Scope, draft: AccountDraft) -> Account {
        let proof = by.caller.authorize(right::ProviderManage, scope).unwrap();
        let account = self.admin.create_account(proof, draft).await.unwrap();
        let mut rows = self.store.rows();
        let row = rows.accounts.get_mut(&account.id).unwrap();
        row.state = AccountState::Tested;
        row.clone()
    }

    async fn set(
        &self,
        by: &Session,
        account: &Account,
        state: AccountState,
        acknowledge: bool,
    ) -> Result<Account, Refusal> {
        let scope = account.scope();
        let proof = by.caller.authorize(right::ProviderManage, scope).unwrap();
        self.admin
            .change_account_state(proof, account.id, state, acknowledge, None)
            .await
    }

    async fn issue(&self, by: &Session, draft: CredentialDraft) -> Result<Issued, Refusal> {
        let scope = Scope::Environment(fixture::tenant(1));
        let proof = by.caller.authorize(right::CredentialManage, scope)?;
        self.admin.issue_credential(proof, draft).await
    }
}

fn paths(refusal: Refusal) -> Vec<String> {
    match refusal {
        Refusal::Invalid(errors) => errors.into_iter().map(|e| e.path).collect(),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn an_internal_destination_needs_the_instance_and_a_recent_verification() {
    let world = world();
    let admin = world.session(1, BuiltinRole::Admin, workspace(1)).await;
    let proof = admin.caller.authorize(right::ProviderManage, workspace(1));
    let refused = world.admin.create_account(proof.unwrap(), smtp()).await;
    assert_eq!(refused.unwrap_err(), ErrorCode::PermissionDenied.into());

    let owner = world
        .session(2, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let late = owner
        .caller
        .at(fixture::START.plus(Duration::from_secs(600)));
    let proof = late.authorize(right::ProviderManage, Scope::Instance);
    let refused = world.admin.create_account(proof.unwrap(), smtp()).await;
    assert_eq!(refused.unwrap_err(), Refusal::VerificationRequired);

    let proof = owner.caller.authorize(right::ProviderManage, workspace(1));
    let account = world.admin.create_account(proof.unwrap(), smtp()).await;
    let account = account.unwrap();
    assert!(account.allows_internal());
    assert_eq!(account.state, AccountState::Draft);
    let audit = world.store.rows().audit.last().unwrap().clone();
    assert_eq!(audit.action, "account.create");
    assert_eq!(audit.after.unwrap()["allow_internal_destination"], true);
}

#[tokio::test(start_paused = true)]
async fn plain_text_is_for_internal_destinations_without_sign_in() {
    let world = world();
    let owner = world
        .session(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let create = async |draft| {
        let proof = owner.caller.authorize(right::ProviderManage, workspace(1));
        world.admin.create_account(proof.unwrap(), draft).await
    };
    let mut open = smtp();
    open.allow_internal_destination = false;
    let refused = create(open).await.unwrap_err();
    assert_eq!(paths(refused), ["allow_internal_destination"]);

    let mut signs_in = smtp();
    let username = Value::from("app");
    signs_in.settings.insert("username".to_owned(), username);
    let password = ("password".to_owned(), Secret::new("pw".to_owned()));
    signs_in.secrets.push(password);
    let refused = create(signs_in).await.unwrap_err();
    assert_eq!(paths(refused), ["settings.tls"]);

    let mut sneaky = smtp();
    let key = "allow_internal_destination".to_owned();
    sneaky.settings.insert(key, Value::Bool(true));
    sneaky.allow_internal_destination = false;
    let refused = create(sneaky).await.unwrap_err();
    assert_eq!(paths(refused), ["settings", "allow_internal_destination"]);
}

#[tokio::test(start_paused = true)]
async fn enabling_an_account_routes_the_environments_that_have_no_policy() {
    let world = world();
    let owner = world
        .session(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let routed = |world: &World| {
        let rows = world.store.rows();
        let tenants = rows.policies.iter().map(|policy| policy.tenant);
        tenants.collect::<Vec<TenantScope>>()
    };

    let capture = world.tested(&owner, workspace(1), mailpit()).await;
    world
        .set(&owner, &capture, AccountState::Enabled, false)
        .await
        .unwrap();
    let first = routed(&world);
    assert_eq!(first.len(), 2);
    assert!(first.iter().all(|tenant| {
        tenant.workspace == fixture::tenant(1).workspace
            && tenant.environment != Environment::Production
    }));

    let shared = world.tested(&owner, Scope::Instance, smtp()).await;
    world
        .set(&owner, &shared, AccountState::Enabled, false)
        .await
        .unwrap();
    let all = routed(&world);
    assert_eq!(all[..2], first, "existing policies stay");
    assert_eq!(
        all.len(),
        6,
        "production here, and all of the other project"
    );
}

#[tokio::test(start_paused = true)]
async fn the_last_account_stops_only_after_an_acknowledgement() {
    let world = world();
    let owner = world
        .session(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let enable = async |scope| {
        let account = world.tested(&owner, scope, smtp()).await;
        let enabled = world.set(&owner, &account, AccountState::Enabled, false);
        enabled.await.unwrap()
    };
    let shared = enable(Scope::Instance).await;
    let own = enable(workspace(1)).await;
    let stop = |account, state, acknowledge| world.set(&owner, account, state, acknowledge);

    stop(&own, AccountState::Draining, false).await.unwrap();
    let audits = world.store.rows().audit.len();
    let refused = stop(&shared, AccountState::Disabled, false).await;
    assert_eq!(refused.unwrap_err(), Refusal::LastAccount);
    assert_eq!(world.store.rows().audit.len(), audits, "nothing changed");
    let stopped = stop(&shared, AccountState::Disabled, true).await.unwrap();
    assert_eq!(stopped.state, AccountState::Disabled);
    let again = stop(&shared, AccountState::Enabled, true).await;
    assert!(matches!(again.unwrap_err(), Refusal::NotPossible(_)));
}

#[tokio::test(start_paused = true)]
async fn a_change_based_on_an_old_version_is_refused() {
    let world = world();
    let owner = world
        .session(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let account = world.tested(&owner, workspace(1), smtp()).await;
    let proof = owner.caller.authorize(right::ProviderManage, workspace(1));
    let stale = world.admin.change_account_state(
        proof.unwrap(),
        account.id,
        AccountState::Enabled,
        false,
        Some(account.version - 1),
    );
    assert_eq!(stale.await.unwrap_err(), Refusal::Stale);
    // A proof for one workspace does not open the account of another.
    let proof = owner.caller.authorize(right::ProviderManage, workspace(2));
    let foreign = world.admin.test_account(proof.unwrap(), account.id).await;
    assert_eq!(foreign.unwrap_err(), ErrorCode::NotFound.into());
}

#[tokio::test(start_paused = true)]
async fn nobody_hands_out_an_urgent_class_they_do_not_hold() {
    let world = world();
    let urgent = [
        MessageClass::Otp,
        MessageClass::Authentication,
        MessageClass::Reset,
    ];
    let developer = world.session(1, BuiltinRole::Developer, workspace(1)).await;
    let admin = world.session(2, BuiltinRole::Admin, workspace(1)).await;
    for class in urgent {
        let draft = credential(&[MessageClass::Transactional, class]);
        let refused = world.issue(&developer, draft.clone()).await;
        assert_eq!(refused.unwrap_err(), ErrorCode::PermissionDenied.into());
        assert!(world.issue(&admin, draft).await.is_ok());
    }
    let plain = credential(&[MessageClass::Transactional]);
    assert!(world.issue(&developer, plain).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn a_credential_works_until_it_is_expired_revoked_or_elsewhere() {
    let world = world();
    let admin = world.session(1, BuiltinRole::Admin, workspace(1)).await;
    let access = CredentialAccess::new(
        Arc::new(world.store.clone()),
        world.keyring.clone(),
        world.clock.clone(),
    );
    let minute = Duration::from_secs(60);
    let mut draft = credential(&[MessageClass::Transactional]);
    draft.allowed_networks = vec!["192.0.2.0/28".to_owned(), "2001:db8::1".to_owned()];
    draft.expires_at = Some(fixture::START.plus(minute));
    let issued = world.issue(&admin, draft).await.unwrap();
    let secret = issued.secret.expose().as_str();
    let check = async |kind, name: Option<&str>, secret: &str, source: &str| {
        let result = access.check(kind, name, secret, source.parse().unwrap());
        result.await.map(|credential| credential.id)
    };
    let refused = Err(ErrorCode::AuthenticationFailed.into());
    let good = Ok(issued.credential.id);
    let name = issued.credential.lookup.as_str();
    let (api, smtp) = (CredentialKind::Api, CredentialKind::Smtp);

    assert_eq!(check(api, None, secret, "192.0.2.15").await, good);
    assert_eq!(check(api, None, secret, "::ffff:192.0.2.1").await, good);
    assert_eq!(check(api, Some(name), secret, "2001:db8::1").await, good);
    assert_eq!(check(api, None, secret, "192.0.2.16").await, refused);
    assert_eq!(check(api, Some("x"), secret, "192.0.2.1").await, refused);
    assert_eq!(check(smtp, Some(name), secret, "192.0.2.1").await, refused);
    let forged = secret.replace("mc_api", "mc_smtp");
    assert_eq!(check(smtp, Some(name), &forged, "192.0.2.1").await, refused);
    tokio::time::advance(minute).await;
    assert_eq!(check(api, None, secret, "192.0.2.1").await, refused);

    let plain = credential(&[MessageClass::Transactional]);
    let issued = world.issue(&admin, plain).await.unwrap();
    let secret = issued.secret.expose().as_str();
    assert!(check(api, None, secret, "203.0.113.1").await.is_ok());
    let scope = world
        .admin
        .locate_credential(&admin.caller, issued.credential.id)
        .await
        .unwrap();
    let proof = admin.caller.authorize(right::CredentialManage, scope);
    world
        .admin
        .revoke_credential(proof.unwrap(), issued.credential.id)
        .await
        .unwrap();
    assert_eq!(check(api, None, secret, "203.0.113.1").await, refused);
}

#[tokio::test(start_paused = true)]
async fn invalid_credentials_name_every_field() {
    let world = world();
    let admin = world.session(1, BuiltinRole::Admin, workspace(1)).await;
    let draft = CredentialDraft {
        name: " ".to_owned(),
        allowed_senders: vec!["@example.com".to_owned(), "nonsense".to_owned()],
        allowed_classes: Vec::new(),
        allowed_networks: vec!["10.0.0.0/99".to_owned()],
        expires_at: Some(Timestamp::from_micros(1)),
        ..credential(&[])
    };
    let refused = world.issue(&admin, draft).await.unwrap_err();
    assert_eq!(
        paths(refused),
        [
            "name",
            "allowed_senders[1]",
            "allowed_classes",
            "allowed_networks[0]",
            "expires_at"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_test_message_never_reaches_a_capture_account_in_production() {
    let world = world();
    let owner = world
        .session(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let account = world.tested(&owner, Scope::Instance, mailpit()).await;
    // Both workspaces may use the account, and the first one its sender.
    {
        let mut rows = world.store.rows();
        let sender = &mut rows.accounts.get_mut(&account.id).unwrap().senders[0].0;
        sender.workspaces = Some([fixture::tenant(1).workspace].into());
    }
    let send = async |n, environment, from: &str| {
        let tenant = TenantScope {
            environment,
            ..fixture::tenant(n)
        };
        let scope = Scope::Environment(tenant);
        let proof = owner.caller.authorize(right::MessageTest, scope).unwrap();
        let draft = TestDraft {
            account: account.id,
            from: from.to_owned(),
            to: "ann@example.net".to_owned(),
        };
        world.admin.prepare_test(proof, draft).await.map(|_| ())
    };
    let good = "test@example.com";
    let refused = send(1, Environment::Development, good).await;
    assert_eq!(paths(refused.unwrap_err()), ["account_id"]);
    world
        .set(&owner, &account, AccountState::Enabled, false)
        .await
        .unwrap();
    assert!(send(1, Environment::Development, good).await.is_ok());
    let refused = send(1, Environment::Production, good).await;
    assert_eq!(paths(refused.unwrap_err()), ["environment"]);
    let unknown = send(1, Environment::Staging, "test@example.org").await;
    assert_eq!(send(2, Environment::Staging, good).await, unknown);
    assert_eq!(paths(unknown.unwrap_err()), ["from"]);
}

#[tokio::test(start_paused = true)]
async fn everybody_sees_only_projects_with_a_grant() {
    let world = world();
    let narrow = Scope::Environment(fixture::tenant(2));
    for (n, scope, expected) in [
        (1, Scope::Instance, vec![(1, 3), (2, 3)]),
        (2, workspace(1), vec![(1, 3)]),
        (3, narrow, vec![(2, 1)]),
    ] {
        let user = world.session(n, BuiltinRole::Viewer, scope).await;
        let projects = world.admin.projects(&user.caller, None, 10).await.unwrap();
        let seen = projects.iter().map(|(p, e)| (p.id, e.len()));
        let expected = expected.iter();
        let expected = expected.map(|(n, count)| (fixture::tenant(*n).project, *count));
        assert!(seen.eq(expected), "{projects:?}");
    }
}
