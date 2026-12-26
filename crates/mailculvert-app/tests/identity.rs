#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]
mod memory;

use std::{sync::Arc, time::Duration};

use mailculvert_app::{
    identity::{FirstAdministrator, Identity, Refusal, SignedIn, Visit},
    ports::Clock,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{RequestId, UserId},
    permission::{BuiltinRole, Permission, Scope},
};
use mailculvert_testkit::{SeededEntropy, TestClock, fixture};
use memory::{MemoryAdmin, PlainPasswords, keyring};

const MINUTE: Duration = Duration::from_secs(60);
const PASSWORD: &str = "correct horse battery";

struct World {
    clock: Arc<TestClock>,
    store: MemoryAdmin,
    passwords: Arc<PlainPasswords>,
    identity: Identity,
}

fn world() -> World {
    let clock = Arc::new(TestClock::new(fixture::START));
    let store = MemoryAdmin::default();
    let passwords = Arc::new(PlainPasswords::default());
    let identity = Identity::new(
        Arc::new(store.clone()),
        keyring(),
        passwords.clone(),
        clock.clone(),
        Arc::new(SeededEntropy::new(1)),
    );
    World {
        clock,
        store,
        passwords,
        identity,
    }
}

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

    fn add_user(&self, email: &str) {
        let id = UserId::new(fixture::START, [u8::try_from(email.len()).unwrap(); 10]);
        let role = BuiltinRole::Viewer;
        self.store
            .add_user(id, email, PASSWORD, role, Scope::Instance, None);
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

#[tokio::test(start_paused = true)]
async fn a_code_makes_exactly_one_administrator() {
    let world = world();
    let code = world.code().await;
    let (first, second) = tokio::join!(world.setup(&code), world.setup(&code));
    let (winner, loser) = match (first, second) {
        (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
        other => panic!("{other:?}"),
    };
    assert_eq!(loser, ErrorCode::Conflict.into());
    assert!(winner.session.caller.holds(Permission::SettingsManage));
    assert_eq!(world.store.rows().users.len(), 1);
    assert_eq!(world.store.rows().users[0].email, "ada@example.com");
    assert_eq!(world.store.rows().projects.len(), 1);
    assert_eq!(
        world.store.actions(),
        ["setup_code.create", "setup.complete"]
    );
    let again = world.identity.issue_setup_code().await.unwrap_err();
    assert_eq!(again.code(), ErrorCode::Conflict);
}

#[tokio::test(start_paused = true)]
async fn a_code_expires_and_a_new_one_replaces_it() {
    let world = world();
    assert_bad_code(world.setup("mc_setup_none").await);
    let old = world.code().await;
    let new = world.code().await;
    assert_bad_code(world.setup(&old).await);
    tokio::time::advance(15 * MINUTE).await;
    assert_bad_code(world.setup(&new).await);
    let fresh = world.code().await;
    assert!(world.setup(&fresh).await.is_ok());
}

/// Wrong in its last character.
fn near_miss(code: &str) -> String {
    let last = if code.ends_with('0') { "1" } else { "0" };
    code[..code.len() - 1].to_owned() + last
}

#[tokio::test(start_paused = true)]
async fn five_wrong_attempts_invalidate_a_code() {
    let world = world();
    let code = world.code().await;
    for _ in 0..4 {
        assert_bad_code(world.setup(&near_miss(&code)).await);
    }
    let four = world.setup(&code).await;
    assert!(four.is_ok(), "four wrong attempts leave the fifth");

    let world = self::world();
    let code = world.code().await;
    for _ in 0..5 {
        assert_bad_code(world.setup(&near_miss(&code)).await);
    }
    assert_bad_code(world.setup(&code).await);
}

/// Only somebody who saw a part of the code can come near it.
#[tokio::test(start_paused = true)]
async fn strangers_cannot_use_up_a_code() {
    let world = world();
    let other = self::world().code().await;
    let old = world.code().await;
    let code = world.code().await;
    for _ in 0..10 {
        for junk in ["", "guess", "mc_setup_none", &other, &old] {
            assert_bad_code(world.setup(junk).await);
        }
    }
    assert!(world.setup(&code).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn every_failed_sign_in_looks_the_same_and_does_the_same_work() {
    let world = world();
    world.add_user("ann@example.com");
    world.add_user("disabled@example.com");
    world.store.rows().users[1].disabled = true;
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
        assert_eq!(world.store.rows().logins.len(), n + 1, "one row each");
    }
    assert!(world.store.rows().logins.iter().all(|l| !l.succeeded));
    assert!(
        world
            .sign_in("ANN@example.com", PASSWORD, None, 1)
            .await
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn an_attacker_cannot_lock_the_owner_out() {
    let world = world();
    world.add_user("ann@example.com");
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
    world.add_user("bob.the.other@example.com");
    let other = world.sign_in("bob.the.other@example.com", "guess", cookie, 1);
    assert_eq!(other.await.unwrap_err().code(), ErrorCode::RateLimited);
}

#[tokio::test(start_paused = true)]
async fn guesses_at_the_same_time_do_not_get_past_the_limit() {
    let world = world();
    world.add_user("ann@example.com");
    let guesses = (0..40).map(|_| world.sign_in("ann@example.com", "guess", None, 1));
    let results = futures_util::future::join_all(guesses).await;
    let limited = |r: &Result<SignedIn, DomainError>| {
        r.as_ref().unwrap_err().code() == ErrorCode::RateLimited
    };
    assert_eq!(results.iter().filter(|r| limited(r)).count(), 30);
    assert_eq!(world.passwords.calls(), 10);
}

#[tokio::test(start_paused = true)]
async fn a_session_ends_when_idle_old_revoked_or_replaced() {
    let world = world();
    world.add_user("ann@example.com");
    let sign_in = |cookie| world.sign_in("ann@example.com", PASSWORD, cookie, 1);
    let check = async |signed_in: &SignedIn| {
        let visit = visit(1);
        let cookie = signed_in.cookie.expose();
        let result = world.identity.authenticate(cookie, &visit).await;
        result.map(|_| ()).map_err(|error| error.code())
    };
    let ended = Err(ErrorCode::AuthenticationRequired);

    let idle = sign_in(None).await.unwrap();
    tokio::time::advance(59 * MINUTE).await;
    assert_eq!(check(&idle).await, Ok(()));
    tokio::time::advance(59 * MINUTE).await;
    let here = visit(1);
    let recheck = world.identity.recheck(idle.cookie.expose(), &here);
    assert!(recheck.await.is_ok());
    tokio::time::advance(MINUTE).await;
    assert_eq!(check(&idle).await, ended, "a recheck is no activity");

    let old = sign_in(None).await.unwrap();
    for _ in 0..23 {
        tokio::time::advance(30 * MINUTE).await;
        assert_eq!(check(&old).await, Ok(()));
    }
    tokio::time::advance(30 * MINUTE).await;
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

#[tokio::test(start_paused = true)]
async fn a_forged_or_foreign_cookie_is_refused() {
    let world = world();
    world.add_user("ann@example.com");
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

#[tokio::test(start_paused = true)]
async fn a_verification_lasts_ten_minutes() {
    let world = world();
    world.add_user("ann@example.com");
    let signed_in = world.sign_in("ann@example.com", PASSWORD, None, 1).await;
    let signed_in = signed_in.unwrap();
    let recent = async || {
        let cookie = signed_in.cookie.expose();
        let session = world.identity.recheck(cookie, &visit(1)).await.unwrap();
        session.caller.verified_within(10 * MINUTE)
    };
    assert_eq!(recent().await, Ok(()));
    tokio::time::advance(10 * MINUTE).await;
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
    assert_eq!(world.store.actions(), ["session.create", "session.verify"]);
    assert_eq!(world.clock.now(), fixture::START.plus(10 * MINUTE));
}
