use std::time::Duration;

use mailculvert_app::identity::{
    FirstAdministrator, IdentityStore as _, NewSetupCode, Refusal, SignedIn, Visit,
};
use mailculvert_app::ports::Clock as _;
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{GrantId, RequestId, RoleId, UserId},
    permission::{BuiltinRole, Permission, Scope},
};
use mailculvert_testkit::fixture;

use super::support::{Backend, exec};
use crate::dialect::args;

const MINUTE: Duration = Duration::from_secs(60);
const PASSWORD: &str = "correct horse battery";

use super::port::{Base as World, base as world};

fn visit(source: u8) -> Visit {
    Visit {
        request: RequestId::new(fixture::START, [1; 10]),
        source: [192, 0, 2, source].into(),
        user_agent: "test".to_owned(),
    }
}

fn secret(text: &str) -> Secret<String> {
    Secret::new(text.to_owned())
}

impl World {
    async fn code(&self) -> String {
        let code = self.identity.issue_setup_code().await.unwrap();
        code.expose().clone()
    }

    async fn setup(&self, code: &str) -> Result<SignedIn, Refusal> {
        let request = FirstAdministrator {
            code: secret(code),
            email: "Ada@Example.com".to_owned(),
            display_name: "Ada".to_owned(),
            password: secret(PASSWORD),
        };
        self.identity
            .create_first_administrator(request, &visit(1))
            .await
    }

    async fn add(&self, email: &str) {
        let id = UserId::new(fixture::START, [u8::try_from(email.len()).unwrap(); 10]);
        self.add_user(id, email, PASSWORD, BuiltinRole::Viewer, Scope::Instance)
            .await;
    }

    async fn sign_in(
        &self,
        email: &str,
        password: &str,
        cookie: Option<&str>,
        source: u8,
    ) -> Result<SignedIn, DomainError> {
        let visit = visit(source);
        self.identity
            .sign_in(email, secret(password), cookie, &visit)
            .await
    }
}

fn assert_bad_code(result: Result<SignedIn, Refusal>) {
    match result.unwrap_err() {
        Refusal::Invalid(errors) => assert_eq!(errors[0].path, "code"),
        other => panic!("{other:?}"),
    }
}

pub async fn a_code_makes_exactly_one_administrator(backend: &Backend) {
    let world = world(backend).await;
    let code = world.code().await;
    let (first, second) = tokio::join!(world.setup(&code), world.setup(&code));
    let (winner, loser) = match (first, second) {
        (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
        other => panic!("{other:?}"),
    };
    // The loser may come so late that the code is used up already.
    let late = matches!(&loser, Refusal::Invalid(errors) if errors[0].path == "code");
    assert!(late || loser == ErrorCode::Conflict.into(), "{loser:?}");
    assert!(winner.session.caller.holds(Permission::SettingsManage));
    let emails = world.texts("SELECT email AS value FROM users").await;
    assert_eq!(emails, ["ada@example.com"]);
    assert_eq!(world.count("projects").await, 1);
    assert_eq!(
        world.actions().await,
        ["setup_code.create", "setup.complete"]
    );
    let again = world.identity.issue_setup_code().await.unwrap_err();
    assert_eq!(again.code(), ErrorCode::Conflict);
}

pub async fn a_code_expires_and_a_new_one_replaces_it(backend: &Backend) {
    let world = world(backend).await;
    assert_bad_code(world.setup("mc_setup_none").await);
    let old = world.code().await;
    let new = world.code().await;
    assert_bad_code(world.setup(&old).await);
    world.clock.advance(15 * MINUTE);
    assert_bad_code(world.setup(&new).await);
    let fresh = world.code().await;
    assert!(world.setup(&fresh).await.is_ok());
}

/// Wrong in its last character.
fn near_miss(code: &str) -> String {
    let last = if code.ends_with('0') { "1" } else { "0" };
    code[..code.len() - 1].to_owned() + last
}

pub async fn five_wrong_attempts_invalidate_a_code(backend: &Backend) {
    let world = world(backend).await;
    let code = world.code().await;
    for _ in 0..4 {
        assert_bad_code(world.setup(&near_miss(&code)).await);
    }
    let four = world.setup(&code).await;
    assert!(four.is_ok(), "four wrong attempts leave the fifth");

    let world = self::world(backend).await;
    let code = world.code().await;
    for _ in 0..5 {
        assert_bad_code(world.setup(&near_miss(&code)).await);
    }
    assert_bad_code(world.setup(&code).await);
}

pub async fn every_failed_sign_in_looks_the_same_and_does_the_same_work(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    world.add("disabled@example.com").await;
    let disable = "UPDATE users SET disabled_at = 1 WHERE email = 'disabled@example.com'";
    exec(&world.store, disable, &[]).await;
    let cases = [
        ("ann@example.com", "wrong"),
        ("nobody@example.com", PASSWORD),
        ("disabled@example.com", PASSWORD),
        ("not an address", PASSWORD),
    ];
    for (n, (email, password)) in cases.into_iter().enumerate() {
        let refused = world.sign_in(email, password, None, 1).await.unwrap_err();
        assert_eq!(refused, ErrorCode::AuthenticationFailed.into(), "{email}");
        assert_eq!(world.passwords.calls(), n + 1, "one hash each");
        let rows = world.count("login_events").await;
        assert_eq!(rows, n as i64 + 1, "one row each");
    }
    assert_eq!(world.count("login_events WHERE succeeded = 1").await, 0);
    assert!(
        world
            .sign_in("ANN@example.com", PASSWORD, None, 1)
            .await
            .is_ok()
    );
}

pub async fn an_attacker_cannot_lock_the_owner_out(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    let own = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let own = own.unwrap();
    // The attacker shares the address, as behind one proxy, and never stops.
    for _ in 0..200 {
        let _ = world.sign_in("ann@example.com", "guess", None, 1).await;
    }
    assert!(world.passwords.calls() <= 11, "guesses are bounded");
    let limited = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let limited = limited.unwrap_err();
    assert_eq!(limited.code(), ErrorCode::RateLimited);
    assert!(limited.retry_after().is_some());

    // Signing out does not take the browser's advantage away.
    let session = own.session;
    world.identity.sign_out(&session, &visit(1)).await.unwrap();
    let cookie = Some(own.cookie.expose().as_str());
    assert!(
        world
            .sign_in("ann@example.com", PASSWORD, cookie, 1)
            .await
            .is_ok()
    );
    // The cookie of one account does not help against another.
    world.add("bob.the.other@example.com").await;
    let other = world.sign_in("bob.the.other@example.com", "guess", cookie, 1);
    assert_eq!(other.await.unwrap_err().code(), ErrorCode::RateLimited);
}

pub async fn guesses_at_the_same_time_do_not_get_past_the_limit(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    let guesses = (0..40).map(|_| world.sign_in("ann@example.com", "guess", None, 1));
    let results = futures_util::future::join_all(guesses).await;
    let limited = |r: &Result<SignedIn, DomainError>| {
        r.as_ref().unwrap_err().code() == ErrorCode::RateLimited
    };
    assert_eq!(results.iter().filter(|r| limited(r)).count(), 30);
    assert_eq!(world.passwords.calls(), 10);
}

pub async fn a_session_ends_when_idle_old_revoked_or_replaced(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    let sign_in = |cookie| world.sign_in("ann@example.com", PASSWORD, cookie, 1);
    let check = async |signed_in: &SignedIn| {
        let visit = visit(1);
        let cookie = signed_in.cookie.expose();
        let result = world.identity.authenticate(cookie, &visit).await;
        result.map(|_| ()).map_err(|error| error.code())
    };
    let ended = Err(ErrorCode::AuthenticationRequired);

    let idle = sign_in(None).await.unwrap();
    world.clock.advance(59 * MINUTE);
    assert_eq!(check(&idle).await, Ok(()));
    world.clock.advance(59 * MINUTE);
    let here = visit(1);
    let recheck = world.identity.recheck(idle.cookie.expose(), &here);
    assert!(recheck.await.is_ok());
    world.clock.advance(MINUTE);
    assert_eq!(check(&idle).await, ended, "a recheck is no activity");

    let old = sign_in(None).await.unwrap();
    for _ in 0..23 {
        world.clock.advance(30 * MINUTE);
        assert_eq!(check(&old).await, Ok(()));
    }
    world.clock.advance(30 * MINUTE);
    assert_eq!(check(&old).await, ended, "twelve hours");

    let replaced = sign_in(None).await.unwrap();
    let next = sign_in(Some(replaced.cookie.expose())).await.unwrap();
    assert_ne!(replaced.cookie.expose(), next.cookie.expose());
    assert_eq!(check(&replaced).await, ended);
    world
        .identity
        .sign_out(&next.session, &visit(1))
        .await
        .unwrap();
    assert_eq!(check(&next).await, ended);
}

pub async fn a_forged_or_foreign_cookie_is_refused(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    let one = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let two = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let (one, two) = (one.unwrap(), two.unwrap());
    let (id, _) = one.cookie.expose().split_once('.').unwrap();
    let (_, token) = two.cookie.expose().split_once('.').unwrap();
    for cookie in ["", "x", id, &format!("{id}."), &format!("{id}.{token}")] {
        assert!(world.identity.recheck(cookie, &visit(1)).await.is_err());
    }
    assert!(one.session.accepts_csrf_token(one.session.csrf_token()));
    assert!(!one.session.accepts_csrf_token(two.session.csrf_token()));
    assert!(!one.session.accepts_csrf_token(""));
}

pub async fn a_verification_lasts_ten_minutes(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    let signed_in = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let signed_in = signed_in.unwrap();
    let recent = async || {
        let cookie = signed_in.cookie.expose();
        let session = world.identity.recheck(cookie, &visit(1)).await.unwrap();
        session.caller.verified_within(10 * MINUTE)
    };
    assert_eq!(recent().await, Ok(()));
    world.clock.advance(10 * MINUTE);
    assert_eq!(recent().await, Err(Refusal::VerificationRequired));
    let verify = |password: &str| {
        let password = secret(password);
        let identity = &world.identity;
        let session = &signed_in.session;
        async move {
            identity
                .verify(session, Some(password), None, &visit(1))
                .await
        }
    };
    assert!(verify("wrong").await.is_err());
    assert_eq!(recent().await, Err(Refusal::VerificationRequired));
    verify(PASSWORD).await.unwrap();
    assert_eq!(recent().await, Ok(()));
    let actions = world.actions().await;
    assert_eq!(actions, ["session.create", "session.verify"]);
    assert_eq!(world.clock.now(), fixture::START.plus(10 * MINUTE));
}

/// Both have a correct code at the same time, so only the transaction decides.
pub async fn setups_that_race_on_the_store_make_one_administrator(backend: &Backend) {
    use super::support::{entry, new_first_administrator};
    let world = world(backend).await;
    let code = NewSetupCode {
        id: "lookup".to_owned(),
        verifier: [1; 32],
        created_at: fixture::START,
        expires_at: fixture::START.plus(MINUTE),
    };
    let store = &world.store;
    let replaced = store.replace_setup_code(code, entry("setup_code.create"));
    replaced.await.unwrap();
    for _ in 0..8 {
        let junk = store.attempt_setup_code("another", fixture::START, 5);
        assert!(junk.await.unwrap().is_none());
    }
    let attempts = (0..8).map(|_| store.attempt_setup_code("lookup", fixture::START, 5));
    let attempts = futures_util::future::join_all(attempts).await;
    let allowed = attempts.iter().filter(|a| a.as_ref().unwrap().is_some());
    assert_eq!(
        allowed.count(),
        5,
        "guesses at the same time are bounded too"
    );

    let mut replaced = new_first_administrator(8);
    replaced.code = "older".to_owned();
    let created = store.create_first_administrator(replaced).await;
    assert!(!created.unwrap(), "another code took its place");

    let setups = (0..8_u8).map(|n| store.create_first_administrator(new_first_administrator(n)));
    let created = futures_util::future::join_all(setups).await;
    let created = created.iter().filter(|created| *created.as_ref().unwrap());
    assert_eq!(created.count(), 1);
    for table in [
        "users",
        "role_grants",
        "workspaces",
        "projects",
        "sessions",
        "login_events",
    ] {
        assert_eq!(world.count(table).await, 1, "{table}");
    }
    assert_eq!(
        world.actions().await,
        ["setup_code.create", "setup.complete"]
    );
    // Not even with a fresh code.
    let fresh = NewSetupCode {
        id: "lookup".to_owned(),
        verifier: [1; 32],
        created_at: fixture::START,
        expires_at: fixture::START.plus(MINUTE),
    };
    let replaced = store.replace_setup_code(fresh, entry("setup_code.create"));
    replaced.await.unwrap();
    let again = store.create_first_administrator(new_first_administrator(9));
    assert!(!again.await.unwrap());
}

/// A role that the installation defined itself, and one narrowed to a resource.
pub async fn a_session_carries_every_grant(backend: &Backend) {
    let world = world(backend).await;
    world.add("ann@example.com").await;
    let tenant = fixture::tenant(1);
    world.add_project(tenant, "One").await;
    let role = RoleId::new(fixture::START, [1; 10]);
    let grant = GrantId::new(fixture::START, [16; 10]);
    exec(
        &world.store,
        "INSERT INTO custom_roles (id, workspace_id, name, permissions, version)
         VALUES (?, ?, 'reader', '[\"message.read_sensitive\"]', 1)",
        &args![role, tenant.workspace],
    )
    .await;
    let user = UserId::new(fixture::START, [15; 10]);
    exec(
        &world.store,
        "INSERT INTO role_grants (id, principal_kind, principal_id, role, workspace_id, granted_by, created_at,
           expires_at) VALUES (?, 'user', ?, ?, ?, 'console', 0, ?)",
        &args![
            grant,
            user,
            role,
            tenant.workspace,
            fixture::START.plus(MINUTE)
        ],
    )
    .await;
    let signed_in = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let caller = signed_in.unwrap().session.caller;
    assert!(caller.holds(Permission::MessageRead));
    assert!(caller.holds(Permission::MessageReadSensitive));
    let later = caller.at(fixture::START.plus(MINUTE));
    assert!(!later.holds(Permission::MessageReadSensitive));
}
