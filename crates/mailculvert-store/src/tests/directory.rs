//! The promises of identity management: nobody gets in or gets a right that they were not given, and the
//! last super administrator can always come back.

use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};

use futures_util::future::join_all;
use mailculvert_app::{
    admin::{Administration, Changes, CredentialAccess, CredentialKind},
    identity::{
        Factor, GrantRecord, IdentityProvider, InvitationDraft, PasskeyAnswer, ProviderDraft,
        ProviderRule, Refusal, Return, RoleDraft, RoleRef, SecondFactorNeed, SecuritySettings,
        ServiceTokenDraft, Session, SignedIn, Visit, right,
    },
    ports::Clock as _,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{RequestId, UserId},
    permission::{BuiltinRole, Permission, Principal, Scope},
    submission::{DeliveryMode, MessageClass},
};
use mailculvert_testkit::{
    ScriptedProviders,
    factor::{SoftPasskey, totp_code},
    fixture,
    oidc::{Answer, CLIENT, CLIENT_SECRET, Forgery},
};
use serde_json::{Value, json};
use url::Url;

use super::{
    port::{Base as World, ISSUER, ORIGIN, base as world},
    support::{Backend, SystemEntropy, exec},
};
use crate::dialect::args;

const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "a better horse battery";
const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(86_400);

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

fn user(n: u8) -> UserId {
    UserId::new(fixture::START, [n; 10])
}

fn email(n: u8) -> String {
    format!("user{n}@example.com")
}

fn workspace(n: u8) -> Scope {
    let workspace = fixture::tenant(n).workspace;
    Scope::Workspace { workspace }
}

fn builtin(role: BuiltinRole) -> RoleRef {
    RoleRef::Builtin(role)
}

fn denied<T: std::fmt::Debug>(result: Result<T, Refusal>) {
    let refusal = result.unwrap_err();
    assert_eq!(refusal, ErrorCode::PermissionDenied.into());
}

fn refused<T: std::fmt::Debug>(result: Result<T, DomainError>) {
    let error = result.unwrap_err();
    assert_eq!(error, ErrorCode::AuthenticationFailed.into());
}

fn invalid<T: std::fmt::Debug>(result: Result<T, Refusal>, path: &str) {
    match result.unwrap_err() {
        Refusal::Invalid(errors) => assert_eq!(errors[0].path, path),
        other => panic!("{other:?}"),
    }
}

fn blocked<T: std::fmt::Debug>(result: Result<T, Refusal>) {
    let refusal = result.unwrap_err();
    assert!(matches!(refusal, Refusal::Blocked(_)), "{refusal:?}");
}

/// The browser comes back with the answer of a provider.
fn returning(cookie: Secret<String>, answer: Answer) -> Return {
    Return {
        provider: answer.provider.parse().unwrap(),
        cookie,
        issuer: answer.issuer,
        state: answer.state,
        code: secret(&answer.code),
    }
}

/// The token in a link.
fn token_of(link: &Secret<String>) -> Secret<String> {
    let link = Url::parse(link.expose()).unwrap();
    assert!(
        link.as_str()
            .starts_with("http://localhost:8080/invitation#")
    );
    secret(link.fragment().unwrap())
}

/// An authenticator app and the recovery codes that came with it.
struct App {
    secret: String,
    codes: Vec<String>,
}

impl App {
    fn code(&self, world: &World) -> String {
        totp_code(&self.secret, world.clock.now())
    }
}

impl World {
    async fn member(&self, n: u8, role: BuiltinRole, scope: Scope) -> SignedIn {
        self.add_user(user(n), &email(n), PASSWORD, role, scope)
            .await;
        self.enter(n, None).await.unwrap()
    }

    async fn enter(&self, n: u8, code: Option<&str>) -> Result<SignedIn, DomainError> {
        let factor = code.map(|code| Factor::Code(secret(code)));
        let (email, visit) = (email(n), visit(n));
        self.identity
            .sign_in_with_factor(&email, secret(PASSWORD), factor, None, &visit)
            .await
    }

    /// The session as the next request sees it.
    async fn now(&self, signed_in: &SignedIn) -> Session {
        let visit = visit(1);
        let current = self.identity.recheck(signed_in.cookie.expose(), &visit);
        current.await.unwrap()
    }

    async fn has_ended(&self, signed_in: &SignedIn) -> bool {
        let visit = visit(1);
        let current = self.identity.recheck(signed_in.cookie.expose(), &visit);
        current.await.is_err()
    }

    async fn grants(&self, viewer: &SignedIn, n: u8) -> Vec<GrantRecord> {
        let caller = self.now(viewer).await.caller;
        let reach = caller.reach(right::MemberManage, Scope::Instance).unwrap();
        self.directory.member(&reach, user(n)).await.unwrap().grants
    }

    async fn enroll(&self, signed_in: &SignedIn) -> App {
        let session = self.now(signed_in).await;
        let enrollment = self.directory.enroll_totp(&session).unwrap();
        let app = enrollment.secret.expose().clone();
        let code = secret(&totp_code(&app, self.clock.now()));
        let confirmed = self
            .directory
            .confirm_totp(&session, &enrollment.challenge, code);
        let codes = confirmed.await.unwrap().unwrap_or_default();
        // The code that proved the secret is used up.
        self.clock.advance(MINUTE);
        App {
            secret: app,
            codes: codes.iter().map(|code| code.expose().clone()).collect(),
        }
    }

    async fn add_passkey(&self, signed_in: &SignedIn) -> SoftPasskey {
        let session = self.now(signed_in).await;
        let mut passkey = SoftPasskey::new(ORIGIN);
        let challenge = self.directory.enroll_passkey(&session).await.unwrap();
        let answer = PasskeyAnswer {
            credential: passkey.create(&challenge.options),
            challenge: challenge.challenge,
        };
        let added = self
            .directory
            .confirm_passkey(&session, "Laptop".to_owned(), answer);
        added.await.unwrap();
        passkey
    }

    fn passkey_answer(&self, passkey: &mut SoftPasskey) -> PasskeyAnswer {
        let challenge = self.identity.passkey_challenge().unwrap();
        PasskeyAnswer {
            credential: passkey.get(&challenge.options),
            challenge: challenge.challenge,
        }
    }

    /// Each time from another place, so that only the answer decides.
    async fn enter_with(&self, answer: PasskeyAnswer) -> Result<SignedIn, DomainError> {
        static PLACES: AtomicU8 = AtomicU8::new(0);
        let visit = visit(PLACES.fetch_add(1, Ordering::Relaxed));
        self.identity
            .sign_in_with_passkey(answer, None, &visit)
            .await
    }

    async fn passwords_off(&self, by: &SignedIn) -> Result<SecuritySettings, Refusal> {
        let caller = self.now(by).await.caller;
        let proof = |right| caller.authorize(right, Scope::Instance).unwrap();
        let current = self
            .directory
            .security(proof(right::SettingsManage))
            .await?;
        let settings = SecuritySettings {
            password_sign_in: false,
            ..current
        };
        self.directory
            .change_security(proof(right::SettingsManage), settings)
            .await
    }

    async fn provider(
        &self,
        by: &SignedIn,
        change: impl FnOnce(&mut ProviderDraft),
    ) -> Result<IdentityProvider, Refusal> {
        let mut draft = draft();
        change(&mut draft);
        let caller = self.now(by).await.caller;
        let proof = caller.authorize(right::SettingsManage, Scope::Instance)?;
        self.directory
            .save_identity_provider(proof, None, draft)
            .await
    }

    /// Goes to the provider and comes back as the person whom the claims describe.
    async fn travel(
        &self,
        provider: &IdentityProvider,
        invitation: Option<String>,
        claims: Value,
    ) -> Return {
        let departure = self
            .directory
            .begin_provider_sign_in(provider.id, invitation)
            .await
            .unwrap();
        let answer = self.idp.sign_in(&departure.url, claims);
        returning(departure.cookie, answer)
    }

    async fn arrive(&self, back: Return) -> Result<SignedIn, Refusal> {
        let visit = visit(88);
        self.directory
            .complete_provider_sign_in(back, None, &visit)
            .await
    }

    async fn link(&self, signed_in: &SignedIn, provider: &IdentityProvider, claims: Value) {
        let session = self.now(signed_in).await;
        let departure = self.directory.begin_link(&session, provider.id).await;
        let departure = departure.unwrap();
        let answer = self.idp.sign_in(&departure.url, claims);
        let back = returning(departure.cookie, answer);
        self.directory.complete_link(&session, back).await.unwrap();
    }

    async fn invite(
        &self,
        by: &SignedIn,
        to: &str,
        role: BuiltinRole,
        scope: Scope,
    ) -> Result<Secret<String>, Refusal> {
        let caller = self.now(by).await.caller;
        let proof = caller.authorize(right::MemberManage, scope)?;
        let draft = InvitationDraft {
            email: to.to_owned(),
            role: builtin(role),
            grant_expires_at: None,
        };
        let invited = self.directory.invite(proof, draft).await?;
        Ok(token_of(&invited.link))
    }

    async fn accept(&self, token: &Secret<String>) -> Result<SignedIn, Refusal> {
        let (name, password) = ("New".to_owned(), secret(PASSWORD));
        self.directory
            .accept_invitation(token, name, password, &visit(66))
            .await
    }
}

fn draft() -> ProviderDraft {
    ProviderDraft {
        name: "Company".to_owned(),
        issuer: ISSUER.to_owned(),
        client_id: CLIENT.to_owned(),
        client_secret: Some(secret(CLIENT_SECRET)),
        groups_claim: "groups".to_owned(),
        domains: Vec::new(),
        rules: Vec::new(),
        satisfies_second_factor: false,
        allow_internal: false,
        enabled: true,
    }
}

fn person(subject: &str, email: &str) -> Value {
    json!({ "sub": subject, "email": email, "email_verified": true, "name": "Ada" })
}

pub async fn the_last_super_administrator_survives_every_way_of_losing_it(backend: &Backend) {
    use BuiltinRole::SuperAdmin;
    let world = world(backend).await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let caller = &owner.session.caller;
    let proof = || {
        caller
            .authorize(right::MemberManage, Scope::Instance)
            .unwrap()
    };
    let directory = &world.directory;
    let grant = world.grants(&owner, 1).await.remove(0).id;
    let in_a_day = Some(world.clock.now().plus(DAY));
    let last = Refusal::LastAdministrator;

    // Neither of these can take over: one ends, one belongs to a workspace.
    world.add_project(fixture::tenant(1), "One").await;
    world.member(2, SuperAdmin, workspace(1)).await;
    world.member(3, BuiltinRole::Viewer, Scope::Instance).await;
    let temporary = directory.add_grant(
        proof(),
        Principal::User(user(3)),
        builtin(SuperAdmin),
        in_a_day,
    );
    temporary.await.unwrap();
    let every_way = async || {
        let disabled = directory.set_member_disabled(proof(), user(1), true).await;
        assert_eq!(disabled, Err(Refusal::LastAdministrator));
        let removed = directory.remove_member(proof(), user(1)).await;
        assert_eq!(removed, Err(Refusal::LastAdministrator));
        let demoted = directory.remove_grant(proof(), grant).await;
        assert_eq!(demoted, Err(Refusal::LastAdministrator));
        let ending = directory.set_grant_expiry(proof(), grant, in_a_day).await;
        assert_eq!(ending.unwrap_err(), Refusal::LastAdministrator);
    };
    every_way().await;
    assert_eq!(world.passwords_off(&owner).await.unwrap_err(), last);

    // With a passkey as the only way in, that must stay too.
    let mut passkey = world.add_passkey(&owner).await;
    world.passwords_off(&owner).await.unwrap();
    every_way().await;
    let session = world.now(&owner).await;
    let id = directory.factors(&session).await.unwrap().passkeys[0].id;
    blocked(directory.remove_passkey(&session, id).await);
    let answer = world.passkey_answer(&mut passkey);
    let back = world.enter_with(answer).await.unwrap();
    assert!(back.session.caller.holds(Permission::KeyManage));

    // The same with an identity provider.
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    world
        .link(&owner, &provider, person("owner", &email(1)))
        .await;
    let session = world.now(&owner).await;
    directory.remove_passkey(&session, id).await.unwrap();
    every_way().await;
    let settings = || {
        caller
            .authorize(right::SettingsManage, Scope::Instance)
            .unwrap()
    };
    let removed = directory.remove_identity_provider(settings(), provider.id);
    assert_eq!(removed.await, Err(Refusal::LastAdministrator));
    let mut off = draft();
    off.enabled = false;
    let version = Some((provider.id, provider.version));
    let off = directory.save_identity_provider(settings(), version, off);
    assert_eq!(off.await.unwrap_err(), Refusal::LastAdministrator);
    let link = directory.links(&session).await.unwrap()[0].id;
    blocked(directory.unlink(&session, link).await);

    // A second one makes every one of these possible.
    let second = directory.add_grant(proof(), Principal::User(user(3)), builtin(SuperAdmin), None);
    second.await.unwrap();
    let demoted = directory.remove_grant(proof(), grant).await;
    assert_eq!(
        demoted,
        Err(last),
        "user 3 has only a password, which is off"
    );
}

pub async fn two_administrators_cannot_remove_each_other(backend: &Backend) {
    use BuiltinRole::SuperAdmin;
    for round in 0..3 {
        let world = world(backend).await;
        let one = world.member(1, SuperAdmin, Scope::Instance).await;
        let two = world.member(2, SuperAdmin, Scope::Instance).await;
        let grants = [
            world.grants(&one, 1).await[0].id,
            world.grants(&one, 2).await[0].id,
        ];
        let in_a_day = Some(world.clock.now().plus(DAY));
        let attempts = (0..20).map(|n: usize| {
            let (world, grants) = (&world, &grants);
            let actor = [&one, &two][n % 2].session.caller.clone();
            async move {
                let proof = actor.authorize(right::MemberManage, Scope::Instance);
                let (proof, directory) = (proof.unwrap(), &world.directory);
                let (victim, grant) = (user(2 - (n % 2) as u8), grants[1 - n % 2]);
                match (n / 2 + round) % 4 {
                    0 => directory.remove_member(proof, victim).await,
                    1 => directory.remove_grant(proof, grant).await,
                    2 => directory.set_member_disabled(proof, victim, true).await,
                    _ => directory
                        .set_grant_expiry(proof, grant, in_a_day)
                        .await
                        .map(|_| ()),
                }
            }
        });
        let done = join_all(attempts).await;
        assert!(done.iter().any(Result::is_ok), "{done:?}");
        for refusal in done.into_iter().filter_map(Result::err) {
            let expected = [
                ErrorCode::PermissionDenied.into(),
                ErrorCode::NotFound.into(),
                Refusal::LastAdministrator,
            ];
            assert!(expected.contains(&refusal), "{refusal:?}");
        }
        let left = world
            .count(
                "users u JOIN role_grants g ON g.principal_id = u.id
                 WHERE u.disabled_at IS NULL AND g.role = 'super_admin' AND g.expires_at IS NULL",
            )
            .await;
        assert_eq!(left, 1);
        let entered = [world.enter(1, None).await, world.enter(2, None).await];
        let entered = entered.into_iter().flatten();
        let mut entered = entered.filter(|s| s.session.caller.holds(Permission::KeyManage));
        assert!(entered.next().is_some());
    }
}

pub async fn nobody_gives_a_permission_they_lack(backend: &Backend) {
    use BuiltinRole::{Admin, SuperAdmin, Viewer};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    world.add_project(fixture::tenant(2), "Two").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let admin = world.member(2, Admin, workspace(1)).await;
    world.member(3, Viewer, workspace(1)).await;
    let directory = &world.directory;
    let caller = &admin.session.caller;
    let members = || caller.authorize(right::MemberManage, workspace(1)).unwrap();
    let roles = || caller.authorize(right::RoleManage, workspace(1)).unwrap();
    let to = Principal::User(user(3));

    // Grants, for others and for themselves.
    for target in [user(3), user(2)] {
        let above = Principal::User(target);
        let above = directory.add_grant(members(), above, builtin(SuperAdmin), None);
        denied(above.await);
    }
    let elsewhere = caller.authorize(right::MemberManage, workspace(2));
    assert_eq!(elsewhere.unwrap_err().code(), ErrorCode::NotFound);
    let fine = directory.add_grant(members(), to, builtin(Admin), None);
    let fine = fine.await.unwrap();

    // Custom roles: new, changed, and one that somebody else defined.
    let role = |permissions: &[Permission]| RoleDraft {
        name: "Support".to_owned(),
        permissions: permissions.to_vec(),
    };
    let above = [Permission::MessageRead, Permission::MessageReadSensitive];
    denied(directory.create_role(roles(), role(&above)).await);
    let own = directory.create_role(roles(), role(&above[..1])).await;
    let own = own.unwrap();
    let widened = directory.change_role(roles(), own.id, own.version, role(&above));
    denied(widened.await);
    let owners = owner
        .session
        .caller
        .authorize(right::RoleManage, workspace(1));
    let high = directory.create_role(owners.unwrap(), role(&above)).await;
    let high = high.unwrap();
    let given = directory.add_grant(members(), to, RoleRef::Custom(high.id), None);
    denied(given.await);
    // A role of one workspace does not exist in another.
    let place = owner
        .session
        .caller
        .authorize(right::MemberManage, workspace(2));
    let foreign = directory.add_grant(place.unwrap(), to, RoleRef::Custom(own.id), None);
    assert_eq!(foreign.await.unwrap_err(), ErrorCode::NotFound.into());

    // Invitations.
    let above = world.invite(&admin, "x@example.com", SuperAdmin, workspace(1));
    denied(above.await);

    // Service accounts: neither by a grant, nor by a token for one that holds more.
    let account = directory.create_service_account(members(), "Robot".to_owned());
    let account = account.await.unwrap();
    let robot = Principal::ServiceAccount(account.id);
    let above = directory.add_grant(members(), robot, RoleRef::Custom(high.id), None);
    denied(above.await);
    let place = owner
        .session
        .caller
        .authorize(right::MemberManage, workspace(1));
    let by_owner = directory.add_grant(place.unwrap(), robot, RoleRef::Custom(high.id), None);
    by_owner.await.unwrap();
    let token = ServiceTokenDraft {
        name: "token".to_owned(),
        allowed_networks: Vec::new(),
        expires_at: world.clock.now().plus(DAY),
    };
    denied(
        directory
            .issue_service_token(members(), account.id, token)
            .await,
    );

    // Nor do they touch those above them.
    let place = owner
        .session
        .caller
        .authorize(right::MemberManage, workspace(1));
    let above = directory.add_grant(place.unwrap(), to, builtin(SuperAdmin), None);
    let above = above.await.unwrap();
    denied(directory.remove_grant(members(), above.id).await);
    denied(directory.remove_member(members(), user(3)).await);

    // Groups of a provider: whoever may change settings gives no more than they have.
    let settings = RoleDraft {
        name: "Settings".to_owned(),
        permissions: vec![Permission::SettingsManage, Permission::MemberManage],
    };
    let instance = Scope::Instance;
    let proof = owner.session.caller.authorize(right::RoleManage, instance);
    let settings = directory.create_role(proof.unwrap(), settings).await;
    let settings = RoleRef::Custom(settings.unwrap().id);
    let proof = owner
        .session
        .caller
        .authorize(right::MemberManage, instance);
    let given = directory.add_grant(proof.unwrap(), to, settings, None);
    given.await.unwrap();
    let third = world.enter(3, None).await.unwrap();
    let rule = |role| ProviderRule {
        group: Some("staff".to_owned()),
        role,
        scope: instance,
    };
    let above = |draft: &mut ProviderDraft| draft.rules = vec![rule(builtin(SuperAdmin))];
    denied(world.provider(&third, above).await);
    let own = |draft: &mut ProviderDraft| draft.rules = vec![rule(settings)];
    world.provider(&third, own).await.unwrap();

    // A right that was taken away does not work once more, though the session was loaded before.
    let place = owner
        .session
        .caller
        .authorize(right::MemberManage, workspace(1));
    let removed = directory.remove_member(place.unwrap(), user(2));
    removed.await.unwrap();
    let late = directory.remove_grant(members(), fine.id).await;
    assert_eq!(late.unwrap_err(), ErrorCode::NotFound.into());
}

pub async fn an_invitation_works_once_for_its_address(backend: &Backend) {
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let role = BuiltinRole::Developer;
    let invite = || world.invite(&owner, "New@Example.com", role, workspace(1));

    let token = invite().await.unwrap();
    let accepted = join_all((0..5).map(|_| world.accept(&token))).await;
    let mut accepted: Vec<_> = accepted.into_iter().flatten().collect();
    assert_eq!(accepted.len(), 1);
    let session = accepted.remove(0).session;
    assert_eq!(session.user.email, "new@example.com");
    let grants: Vec<_> = session.caller.grants().cloned().collect();
    assert_eq!((grants.len(), grants[0].scope()), (1, workspace(1)));
    let known = "users WHERE email = 'new@example.com'";
    assert_eq!(world.count(known).await, 1);
    invalid(world.accept(&token).await, "token");
    invalid(world.accept(&secret("mc_invite_nonsense")).await, "token");

    let late = world.invite(&owner, "late@example.com", role, workspace(1));
    let late = late.await.unwrap();
    let revoked = world.invite(&owner, "revoked@example.com", role, workspace(1));
    let revoked = revoked.await.unwrap();
    let caller = world.now(&owner).await.caller;
    let reach = caller.reach(right::MemberManage, Scope::Instance).unwrap();
    let open = world.directory.invitations(&reach, None, 10).await.unwrap();
    assert_eq!(open.len(), 2);
    let id = open
        .iter()
        .find(|i| i.email.starts_with("revoked"))
        .unwrap()
        .id;
    let gone = world.directory.revoke_invitation(&reach, id).await;
    gone.unwrap();
    invalid(world.accept(&revoked).await, "token");
    world.clock.advance(7 * DAY);
    invalid(world.accept(&late).await, "token");
}

pub async fn an_invitation_is_worth_what_its_author_may_still_give(backend: &Backend) {
    use BuiltinRole::{Admin, SuperAdmin, Viewer};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let admin = world.member(2, Admin, workspace(1)).await;
    let token = world.invite(&admin, "new@example.com", Viewer, workspace(1));
    let token = token.await.unwrap();
    let proof = owner
        .session
        .caller
        .authorize(right::MemberManage, Scope::Instance);
    let removed = world.directory.remove_member(proof.unwrap(), user(2));
    removed.await.unwrap();
    invalid(world.accept(&token).await, "token");
    assert_eq!(
        world.count("users").await,
        1,
        "nothing is left of the attempt"
    );
}

pub async fn somebody_who_is_known_joins_with_the_own_account(backend: &Backend) {
    use BuiltinRole::{Developer, SuperAdmin, Viewer};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    world.add_project(fixture::tenant(2), "Two").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let member = world.member(2, Viewer, workspace(1)).await;
    let other = world.member(3, Viewer, workspace(1)).await;
    let token = world
        .invite(&owner, &email(2), Developer, workspace(2))
        .await
        .unwrap();
    // Whoever finds the link cannot set a password for an account that exists.
    blocked(world.accept(&token).await);
    invalid(world.directory.join(&other.session, &token).await, "token");
    let joined = world.directory.join(&member.session, &token).await;
    joined.unwrap();
    invalid(world.directory.join(&member.session, &token).await, "token");
    let caller = world.now(&member).await.caller;
    assert!(
        caller
            .authorize(right::CredentialManage, workspace(2))
            .is_ok()
    );
}

pub async fn a_stolen_password_alone_does_not_sign_in(backend: &Backend) {
    let world = world(backend).await;
    let member = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let app = world.enroll(&member).await;
    let attempt = async |password: &str, code: Option<String>| {
        let factor = code.map(|code| Factor::Code(secret(&code)));
        let (email, visit) = (email(1), visit(9));
        let identity = &world.identity;
        let entered = identity.sign_in_with_factor(&email, secret(password), factor, None, &visit);
        entered.await
    };
    let good = || Some(app.code(&world));
    let answers = [
        attempt(PASSWORD, None).await,
        attempt(PASSWORD, Some("000000".to_owned())).await,
        attempt(PASSWORD, Some("nonsense".to_owned())).await,
        attempt("wrong", good()).await,
        attempt("wrong", None).await,
    ];
    // One answer, one hash and one entry for each, so nobody learns that the password was right.
    let hashes = world.passwords.calls();
    assert_eq!(hashes, 1 + answers.len());
    let failures = "login_events WHERE succeeded = 0 AND method = 'password'";
    assert_eq!(world.count(failures).await, answers.len() as i64);
    for answer in answers {
        refused(answer);
    }
    let entered = attempt(PASSWORD, good()).await.unwrap();
    assert!(entered.session.caller.holds(Permission::KeyManage));

    // A session from before is not worth more than the password it began with.
    let world = self::world(backend).await;
    let old = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let other = world.enter(1, None).await.unwrap();
    let app = world.enroll(&old).await;
    let limited = world.now(&other).await;
    assert_eq!(limited.second_factor, Some(SecondFactorNeed::Verify));
    assert!(!limited.caller.holds(Permission::MessageRead));
    let verify = async |password: Option<&str>, code: Option<String>| {
        let factor = code.map(|code| Factor::Code(secret(&code)));
        let (password, visit) = (password.map(secret), visit(1));
        let identity = &world.identity;
        identity.verify(&limited, password, factor, &visit).await
    };
    refused(verify(Some(PASSWORD), None).await);
    refused(verify(Some("wrong"), Some(app.code(&world))).await);
    refused(verify(None, None).await);
    verify(None, Some(app.code(&world))).await.unwrap();
    assert!(world.now(&other).await.caller.holds(Permission::KeyManage));
}

pub async fn guesses_at_a_code_do_not_lock_the_owner_out(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let app = world.enroll(&owner).await;
    let enter = async |code: &str, cookie: Option<&str>, source: u8| {
        let factor = Some(Factor::Code(secret(code)));
        let (email, visit) = (email(1), visit(source));
        let identity = &world.identity;
        let entered =
            identity.sign_in_with_factor(&email, secret(PASSWORD), factor, cookie, &visit);
        entered.await
    };
    // The password is known, and every guess comes from somewhere else.
    for n in 0..10 {
        refused(enter("000000", None, 100 + n).await);
    }
    refused(enter(&app.code(&world), None, 150).await);
    let own = owner.cookie.expose().as_str();
    let owner = enter(&app.code(&world), Some(own), 151).await.unwrap();
    // A passkey cannot be guessed, so it still opens the account from a new browser.
    let mut passkey = world.add_passkey(&owner).await;
    let factor = Some(Factor::Passkey(world.passkey_answer(&mut passkey)));
    let (email, visit) = (email(1), visit(152));
    let entered =
        world
            .identity
            .sign_in_with_factor(&email, secret(PASSWORD), factor, None, &visit);
    entered.await.unwrap();
}

/// Whoever has the account at the provider can come back in any number of sessions.
pub async fn guesses_after_a_provider_sign_in_are_counted_for_the_person(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    let real = || person("owner", &email(1));
    world.link(&owner, &provider, real()).await;
    let app = world.enroll(&owner).await;
    let mut passkey = world.add_passkey(&owner).await;
    let come_in = async || {
        let back = world.travel(&provider, None, real()).await;
        world.arrive(back).await.unwrap()
    };
    let verify = async |entered: &SignedIn, factor: Factor| {
        let session = world.now(entered).await;
        let visit = visit(9);
        world
            .identity
            .verify(&session, None, Some(factor), &visit)
            .await
    };
    let code = |text: &str| Factor::Code(secret(text));
    for _ in 0..10 {
        refused(verify(&come_in().await, code("000000")).await);
    }
    let last = come_in().await;
    let limited = verify(&last, code(&app.code(&world))).await.unwrap_err();
    assert_eq!(limited.code(), ErrorCode::RateLimited);
    // Such a session does not make the browser one of the owner's either.
    let enter = async |cookie: &SignedIn| {
        let factor = Some(code(&app.code(&world)));
        let (email, visit) = (email(1), visit(10));
        let cookie = Some(cookie.cookie.expose().as_str());
        let identity = &world.identity;
        let entered =
            identity.sign_in_with_factor(&email, secret(PASSWORD), factor, cookie, &visit);
        entered.await
    };
    refused(enter(&last).await);

    // The owner has two ways left: the browser from before, and a passkey anywhere.
    enter(&owner).await.unwrap();
    let answer = Factor::Passkey(world.passkey_answer(&mut passkey));
    verify(&last, answer).await.unwrap();
    assert!(world.now(&last).await.caller.holds(Permission::MessageRead));
}

/// The same for the password of somebody without a second factor.
pub async fn new_sessions_give_no_new_guesses_at_a_password(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    let real = || person("owner", &email(1));
    world.link(&owner, &provider, real()).await;
    let mut guesses = 0;
    let limited = loop {
        let back = world.travel(&provider, None, real()).await;
        let entered = world.arrive(back).await.unwrap().session;
        let password = Some(secret("guess"));
        let visit = visit(9);
        let refused = world.identity.verify(&entered, password, None, &visit);
        let refused = refused.await.unwrap_err();
        if refused.code() != ErrorCode::AuthenticationFailed {
            break refused;
        }
        guesses += 1;
        assert!(guesses <= 50, "guesses are bounded");
    };
    assert_eq!(limited.code(), ErrorCode::RateLimited);
}

pub async fn a_totp_code_and_its_enrollment_work_once(backend: &Backend) {
    let world = world(backend).await;
    let member = world.member(1, BuiltinRole::Viewer, Scope::Instance).await;
    let other = world.member(2, BuiltinRole::Viewer, Scope::Instance).await;
    let directory = &world.directory;
    let session = world.now(&member).await;
    let enrollment = directory.enroll_totp(&session).unwrap();
    let code = || secret(&totp_code(enrollment.secret.expose(), world.clock.now()));
    let confirm = |session, code| directory.confirm_totp(session, &enrollment.challenge, code);
    invalid(confirm(&session, secret("000000")).await, "code");
    assert!(!directory.factors(&session).await.unwrap().totp);
    invalid(confirm(&other.session, code()).await, "code");
    let (one, two) = tokio::join!(confirm(&session, code()), confirm(&session, code()));
    assert_eq!(usize::from(one.is_ok()) + usize::from(two.is_ok()), 1);
    let codes = one.or(two).unwrap().unwrap();
    assert_eq!(codes.len(), 10);

    // The code that confirmed it does not sign in as well.
    let enter = || async {
        let code = code();
        world.enter(1, Some(code.expose())).await
    };
    refused(enter().await);
    world.clock.advance(MINUTE);
    let entered = join_all((0..5).map(|_| enter())).await;
    assert_eq!(entered.iter().filter(|e| e.is_ok()).count(), 1);
    // Nor does the one before, which would still be in time.
    let earlier = world.clock.now().as_micros() - 30_000_000;
    let earlier = mailculvert_domain::time::Timestamp::from_micros(earlier);
    let earlier = totp_code(enrollment.secret.expose(), earlier);
    refused(world.enter(1, Some(&earlier)).await);
}

pub async fn recovery_codes_work_once_and_only_as_the_latest_set(backend: &Backend) {
    let world = world(backend).await;
    let member = world.member(1, BuiltinRole::Viewer, Scope::Instance).await;
    blocked(world.directory.renew_recovery_codes(&member.session).await);
    let app = world.enroll(&member).await;
    let code = &app.codes[0];
    let entered = join_all((0..5).map(|_| world.enter(1, Some(code)))).await;
    assert_eq!(entered.iter().filter(|e| e.is_ok()).count(), 1);
    let session = world.now(&member).await;
    let left = world.directory.factors(&session).await.unwrap();
    assert_eq!(left.recovery_codes_left, 9);
    let renewed = world.directory.renew_recovery_codes(&session).await;
    let renewed = renewed.unwrap();
    assert_eq!(renewed.len(), 10);
    refused(world.enter(1, Some(&app.codes[1])).await);
    let typed = renewed[3].expose().to_uppercase().replace('-', " ");
    world.enter(1, Some(&typed)).await.unwrap();

    // Without a second factor there is nothing left to stand in for.
    let session = world.now(&member).await;
    world.directory.remove_totp(&session).await.unwrap();
    assert_eq!(world.count("recovery_codes").await, 0);
    world.enter(1, None).await.unwrap();
}

pub async fn a_required_second_factor_leaves_a_way_to_set_one_up(backend: &Backend) {
    use BuiltinRole::{SuperAdmin, Viewer};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    world.add_project(fixture::tenant(2), "Two").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let member = world.member(2, Viewer, workspace(1)).await;
    let elsewhere = world.member(3, Viewer, workspace(2)).await;
    world.enroll(&owner).await;
    let caller = world.now(&owner).await.caller;
    let proof = caller.authorize(right::MemberManage, workspace(1)).unwrap();
    let strict = world.directory.set_workspace_second_factor(proof, true);
    strict.await.unwrap();
    let free = world.now(&elsewhere).await;
    assert!(free.second_factor.is_none() && free.caller.holds(Permission::MessageRead));
    let limited = world.now(&member).await;
    assert_eq!(limited.second_factor, Some(SecondFactorNeed::Enroll));
    assert_eq!(limited.caller.grants().count(), 0);

    let proof = || {
        caller
            .authorize(right::SettingsManage, Scope::Instance)
            .unwrap()
    };
    let settings = world.directory.security(proof()).await.unwrap();
    let strict = SecuritySettings {
        require_second_factor: true,
        ..settings
    };
    let changed = world.directory.change_security(proof(), strict).await;
    changed.unwrap();
    let stale = world.directory.change_security(proof(), strict).await;
    assert_eq!(stale.unwrap_err(), Refusal::Stale);
    assert!(
        !world
            .now(&elsewhere)
            .await
            .caller
            .holds(Permission::MessageRead)
    );

    // The defined path: sign in with the password, set one up, and go on in the same session.
    let entered = world.enter(2, None).await.unwrap();
    world.enroll(&entered).await;
    let complete = world.now(&entered).await;
    assert!(complete.second_factor.is_none());
    assert!(complete.caller.holds(Permission::MessageRead));
}

pub async fn a_passkey_signs_in_once_per_challenge_and_only_for_this_origin(backend: &Backend) {
    let world = world(backend).await;
    let member = world.member(1, BuiltinRole::Viewer, Scope::Instance).await;
    let mut passkey = world.add_passkey(&member).await;
    let answer = world.passkey_answer(&mut passkey);
    let entered = join_all((0..5).map(|_| world.enter_with(answer.clone()))).await;
    assert_eq!(entered.iter().filter(|e| e.is_ok()).count(), 1);
    refused(world.enter_with(answer).await);

    // Another site, also one that only looks similar, gets nothing that works here.
    for origin in [
        "https://evil.example",
        "http://localhost:9090",
        "https://localhost:8080",
        "http://sub.localhost:8080",
    ] {
        passkey.origin = origin.to_owned();
        let answer = world.passkey_answer(&mut passkey);
        refused(world.enter_with(answer).await);
        let session = world.now(&member).await;
        let challenge = world.directory.enroll_passkey(&session).await.unwrap();
        let answer = PasskeyAnswer {
            credential: SoftPasskey::new(origin).create(&challenge.options),
            challenge: challenge.challenge,
        };
        let added = world
            .directory
            .confirm_passkey(&session, "Phone".to_owned(), answer);
        invalid(added.await, "credential");
    }
    passkey.origin = ORIGIN.to_owned();

    // An answer to another challenge, an old challenge, a copied key, and one that nobody knows.
    let mut mixed = world.passkey_answer(&mut passkey);
    mixed.challenge = world.identity.passkey_challenge().unwrap().challenge;
    refused(world.enter_with(mixed).await);
    let old = world.passkey_answer(&mut passkey);
    world.clock.advance(10 * MINUTE);
    refused(world.enter_with(old).await);
    let good = world.passkey_answer(&mut passkey);
    world.enter_with(good).await.unwrap();
    passkey.counter = 1;
    let copied = world.passkey_answer(&mut passkey);
    refused(world.enter_with(copied).await);
    let mut unknown = SoftPasskey::new(ORIGIN);
    let unknown = world.passkey_answer(&mut unknown);
    refused(world.enter_with(unknown).await);
    passkey.counter = 1000;
    let disabled = world.passkey_answer(&mut passkey);
    let disable = "UPDATE users SET disabled_at = 1 WHERE id = ?";
    exec(&world.store, disable, &args![user(1)]).await;
    refused(world.enter_with(disabled).await);
}

pub async fn a_passkey_is_a_second_factor_and_a_verification(backend: &Backend) {
    let world = world(backend).await;
    let member = world.member(1, BuiltinRole::Viewer, Scope::Instance).await;
    let other = world.member(2, BuiltinRole::Viewer, Scope::Instance).await;
    let mut own = world.add_passkey(&member).await;
    let mut foreign = world.add_passkey(&other).await;
    refused(world.enter(1, None).await);
    let enter = async |answer: PasskeyAnswer| {
        let (email, visit) = (email(1), visit(5));
        let (identity, factor) = (&world.identity, Some(Factor::Passkey(answer)));
        let entered = identity.sign_in_with_factor(&email, secret(PASSWORD), factor, None, &visit);
        entered.await
    };
    refused(enter(world.passkey_answer(&mut foreign)).await);
    let entered = enter(world.passkey_answer(&mut own)).await.unwrap();

    world.clock.advance(10 * MINUTE);
    let recent = async || {
        world
            .now(&entered)
            .await
            .caller
            .verified_within(10 * MINUTE)
    };
    assert_eq!(recent().await, Err(Refusal::VerificationRequired));
    let verify = async |password, factor| {
        let (session, visit) = (&entered.session, visit(1));
        world
            .identity
            .verify(session, password, factor, &visit)
            .await
    };
    refused(verify(Some(secret(PASSWORD)), None).await);
    let foreign = Factor::Passkey(world.passkey_answer(&mut foreign));
    refused(verify(Some(secret(PASSWORD)), Some(foreign)).await);
    let answer = Factor::Passkey(world.passkey_answer(&mut own));
    verify(None, Some(answer)).await.unwrap();
    assert_eq!(recent().await, Ok(()));
}

pub async fn passwords_go_only_when_another_way_in_exists(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let last = Err(Refusal::LastAdministrator);
    assert_eq!(world.passwords_off(&owner).await, last);
    // An authenticator app is no way in without a password.
    let app = world.enroll(&owner).await;
    assert_eq!(world.passwords_off(&owner).await, last);
    world.add_passkey(&owner).await;
    let token = world.invite(
        &owner,
        "x@example.com",
        BuiltinRole::Viewer,
        Scope::Instance,
    );
    let token = token.await.unwrap();
    world.passwords_off(&owner).await.unwrap();
    refused(world.enter(1, Some(&app.code(&world))).await);
    assert!(!world.directory.sign_in_options().await.unwrap().password);
    blocked(world.accept(&token).await);
}

pub async fn a_new_password_ends_the_other_sessions(backend: &Backend) {
    let world = world(backend).await;
    let one = world.member(1, BuiltinRole::Viewer, Scope::Instance).await;
    let two = world.enter(1, None).await.unwrap();
    let three = world.enter(1, None).await.unwrap();
    let directory = &world.directory;
    let open = directory.sessions(&one.session).await.unwrap();
    assert_eq!(open.len(), 3);
    let foreign = world.member(2, BuiltinRole::Viewer, Scope::Instance).await;
    let id = Some(two.session.id);
    let theirs = directory.revoke_sessions(&foreign.session, id).await;
    assert_eq!(theirs, Err(ErrorCode::NotFound.into()));
    directory.revoke_sessions(&one.session, id).await.unwrap();
    assert!(world.has_ended(&two).await && !world.has_ended(&three).await);

    let change = |current: &str, new: &str| {
        let (current, new) = (Some(secret(current)), secret(new));
        directory.change_password(&one.session, current, new)
    };
    let wrong = change("wrong", NEW_PASSWORD).await;
    assert_eq!(wrong, Err(ErrorCode::AuthenticationFailed.into()));
    invalid(change(PASSWORD, "short").await, "new_password");
    change(PASSWORD, NEW_PASSWORD).await.unwrap();
    assert!(world.has_ended(&three).await && !world.has_ended(&one).await);
    world.clock.advance(MINUTE);
    refused(world.enter(1, None).await);

    let logins = directory.history(&one.session, None, 2).await.unwrap();
    assert_eq!((logins.len(), logins[0].succeeded), (2, false));
    let next = Some((logins[1].at, logins[1].id));
    let rest = directory.history(&one.session, next, 10).await.unwrap();
    assert_eq!(rest.len(), 2);
}

pub async fn a_provider_lets_in_whom_an_invitation_or_domain_names(backend: &Backend) {
    use BuiltinRole::{Developer, SuperAdmin};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    let failed = || Err(Refusal::from(ErrorCode::AuthenticationFailed));
    let enter = async |invitation: Option<&Secret<String>>, claims: Value| {
        let invitation = invitation.map(|token| token.expose().clone());
        let back = world.travel(&provider, invitation, claims).await;
        world.arrive(back).await.map(|entered| entered.session)
    };
    let outcome = |result: Result<Session, Refusal>| result.map(|_| ());

    let stranger = person("s1", "new@example.com");
    assert_eq!(outcome(enter(None, stranger.clone()).await), failed());
    let token = world.invite(&owner, "new@example.com", Developer, workspace(1));
    let token = token.await.unwrap();
    let mut unverified = stranger.clone();
    unverified["email_verified"] = json!(false);
    assert_eq!(outcome(enter(Some(&token), unverified).await), failed());
    let other = person("s2", "other@example.com");
    assert_eq!(outcome(enter(Some(&token), other).await), failed());
    assert_eq!(world.count("users").await, 1);
    let entered = enter(Some(&token), stranger.clone()).await.unwrap();
    assert!(
        entered
            .caller
            .authorize(right::CredentialManage, workspace(1))
            .is_ok()
    );
    // From now on the subject decides, whatever the address is.
    let renamed = person("s1", "renamed@example.com");
    let again = enter(None, renamed).await.unwrap();
    assert_eq!(again.user.id, entered.user.id);
    assert_eq!(
        outcome(enter(Some(&token), person("s3", "new@example.com")).await),
        failed()
    );

    let caller = world.now(&owner).await.caller;
    let proof = caller.authorize(right::SettingsManage, Scope::Instance);
    let mut open = draft();
    open.domains = vec!["corp.example".to_owned()];
    let version = Some((provider.id, provider.version));
    let saved = world
        .directory
        .save_identity_provider(proof.unwrap(), version, open);
    saved.await.unwrap();
    for (subject, address, is_in) in [
        ("d1", "ann@CORP.example", true),
        ("d2", "ann@sub.corp.example", false),
        ("d3", "ann@evilcorp.example", false),
    ] {
        let entered = enter(None, person(subject, address)).await;
        assert_eq!(entered.is_ok(), is_in, "{address}");
    }
}

pub async fn the_same_address_does_not_take_a_member_over(backend: &Backend) {
    use BuiltinRole::SuperAdmin;
    let world = world(backend).await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let domain = |draft: &mut ProviderDraft| draft.domains = vec!["example.com".to_owned()];
    let provider = world.provider(&owner, domain).await.unwrap();
    let failed = Refusal::from(ErrorCode::AuthenticationFailed);
    let same = person("attacker", "USER1@example.com");
    let back = world.travel(&provider, None, same.clone()).await;
    assert_eq!(world.arrive(back).await.unwrap_err(), failed);
    let token = world
        .invite(&owner, &email(1), SuperAdmin, Scope::Instance)
        .await
        .unwrap();
    let token = token.expose().clone();
    let back = world.travel(&provider, Some(token), same).await;
    assert_eq!(world.arrive(back).await.unwrap_err(), failed);
    assert_eq!(world.count("identity_links").await, 0);
    assert_eq!(world.count("users").await, 1);

    // The member links the account while signed in. The addresses need not be equal.
    let real = person("owner", "private@elsewhere.example");
    world.link(&owner, &provider, real.clone()).await;
    let back = world.travel(&provider, None, real.clone()).await;
    let entered = world.arrive(back).await.unwrap();
    assert_eq!(entered.session.user.id, user(1));
    // It then opens nobody else's, and an answer meant for a sign-in links nothing.
    let other = world.member(2, BuiltinRole::Viewer, Scope::Instance).await;
    let departure = world
        .directory
        .begin_link(&other.session, provider.id)
        .await;
    let departure = departure.unwrap();
    let answer = world.idp.sign_in(&departure.url, real);
    let back = returning(departure.cookie, answer);
    blocked(world.directory.complete_link(&other.session, back).await);
    let back = world
        .travel(&provider, None, person("x", "x@y.example"))
        .await;
    let crossed = world.directory.complete_link(&other.session, back).await;
    assert_eq!(crossed.unwrap_err(), failed);
    // Whoever has a second factor shows it here too, unless the provider is trusted with that.
    world.enroll(&owner).await;
    let back = world
        .travel(&provider, None, person("owner", "x@y.example"))
        .await;
    let entered = world.arrive(back).await.unwrap().session;
    assert_eq!(entered.second_factor, Some(SecondFactorNeed::Verify));
    assert!(!entered.caller.holds(Permission::MessageRead));
}

pub async fn tampered_answers_of_a_provider_are_refused(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    let real = || person("owner", &email(1));
    world.link(&owner, &provider, real()).await;
    let failed = Refusal::from(ErrorCode::AuthenticationFailed);
    let now = world.clock.now().as_micros() / 1_000_000;
    let forgeries = [
        Forgery::Claim("iss", json!("https://evil.example")),
        Forgery::Claim("iss", json!(format!("{ISSUER}/"))),
        Forgery::Claim("iss", Value::Null),
        Forgery::Claim("aud", json!("another-client")),
        Forgery::Claim("aud", json!([CLIENT, "another-client"])),
        Forgery::Claim("azp", json!("another-client")),
        Forgery::Claim("nonce", json!("another")),
        Forgery::Claim("nonce", Value::Null),
        Forgery::Claim("exp", json!(now - 61)),
        Forgery::Claim("iat", json!(now + 3600)),
        Forgery::Claim("sub", json!("")),
        Forgery::OtherKey,
        Forgery::Unsigned,
        Forgery::PublicKeyAsSecret,
        Forgery::ClientSecret,
    ];
    for forgery in forgeries {
        world.idp.forge(Some(forgery.clone()));
        let back = world.travel(&provider, None, real()).await;
        let result = world.arrive(back).await;
        assert_eq!(result.unwrap_err(), failed, "{forgery:?}");
    }
    world.idp.forge(None);

    // The state belongs to one browser and one sign-in, for ten minutes, once.
    let (one, two) = (
        world.travel(&provider, None, real()).await,
        world.travel(&provider, None, real()).await,
    );
    let swapped = Return {
        state: two.state.clone(),
        ..one
    };
    assert_eq!(world.arrive(swapped).await.unwrap_err(), failed);
    let forged = Return {
        cookie: secret("00ff"),
        ..two
    };
    assert_eq!(world.arrive(forged).await.unwrap_err(), failed);
    let late = world.travel(&provider, None, real()).await;
    world.clock.advance(10 * MINUTE);
    assert_eq!(world.arrive(late).await.unwrap_err(), failed);
    // The provider would accept every one of these codes, so only the state stands in the way.
    let departure = world.directory.begin_provider_sign_in(provider.id, None);
    let departure = departure.await.unwrap();
    let returns = (0..5).map(|_| {
        let answer = world.idp.sign_in(&departure.url, real());
        world.arrive(returning(secret(departure.cookie.expose()), answer))
    });
    let entered = join_all(returns).await;
    assert_eq!(entered.iter().filter(|e| e.is_ok()).count(), 1);
}

/// Two providers are configured, and one of them is dishonest: it sends people on to the other one, to get
/// the code that they come back with.
pub async fn an_answer_of_one_provider_never_reaches_another(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let evil = world.provider(&owner, |_| {}).await.unwrap();
    let honest = |draft: &mut ProviderDraft| draft.issuer = "https://honest.example".to_owned();
    let honest = world.provider(&owner, honest).await.unwrap();
    let failed = Refusal::from(ErrorCode::AuthenticationFailed);
    let claims = || person("s1", "ann@corp.example");
    let tokens = || {
        let requests = world.idp.requests();
        requests.iter().filter(|path| *path == "/token").count()
    };
    let begin = world.directory.begin_provider_sign_in(evil.id, None);
    let link = begin.await.unwrap().url;
    let back = link.query_pairs().find(|(name, _)| name == "redirect_uri");
    let expected = format!("{ORIGIN}/sign-in/oidc/{}", evil.id);
    assert_eq!(back.unwrap().1, expected.as_str());

    // The honest provider knows only its own return address, so that is where people arrive.
    let mixed = Return {
        provider: honest.id,
        ..world.travel(&evil, None, claims()).await
    };
    assert_eq!(world.arrive(mixed).await.unwrap_err(), failed);
    // Where both have been given one address, the name in the answer tells them apart.
    let named = Return {
        issuer: Some(honest.issuer.clone()),
        ..world.travel(&evil, None, claims()).await
    };
    assert_eq!(world.arrive(named).await.unwrap_err(), failed);
    assert_eq!(tokens(), 0, "nobody else saw a code");

    // A provider that says it names itself must do so.
    world.idp.name_itself();
    world.clock.advance(60 * MINUTE);
    let owner = world.enter(1, None).await.unwrap();
    let nameless = Return {
        issuer: None,
        ..world.travel(&evil, None, claims()).await
    };
    assert_eq!(world.arrive(nameless).await.unwrap_err(), failed);
    assert_eq!(tokens(), 0);
    world.link(&owner, &evil, claims()).await;
    let good = world.travel(&evil, None, claims()).await;
    assert!(good.issuer.is_some());
    world.arrive(good).await.unwrap();
}

pub async fn strangers_cannot_make_the_gateway_bother_a_provider(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    let begin = || world.directory.begin_provider_sign_in(provider.id, None);
    world.idp.set_down(true);
    for started in join_all((0..20).map(|_| begin())).await {
        blocked(started);
    }
    blocked(begin().await);
    assert_eq!(world.idp.requests().len(), 1);
    world.idp.set_down(false);
    world.clock.advance(MINUTE / 2);
    for started in join_all((0..20).map(|_| begin())).await {
        started.unwrap();
    }
    assert_eq!(world.idp.requests().len(), 3, "description and keys, once");

    // Codes that somebody made up. Each needs an answer from the provider.
    let make_up = async |source: u8| {
        let departure = begin().await.unwrap();
        let answer = world
            .idp
            .sign_in(&departure.url, person("x", "x@y.example"));
        let back = Return {
            code: secret("made up"),
            ..returning(departure.cookie, answer)
        };
        let visit = visit(source);
        let refused = world
            .directory
            .complete_provider_sign_in(back, None, &visit);
        refused.await.unwrap_err()
    };
    for _ in 0..30 {
        assert!(matches!(make_up(5).await, Refusal::Blocked(_)));
    }
    let asked = world.idp.requests().len();
    let limited = make_up(5).await;
    assert!(
        matches!(&limited, Refusal::Error(error) if error.code() == ErrorCode::RateLimited),
        "{limited:?}"
    );
    assert_eq!(world.idp.requests().len(), asked);
    // Others are not affected, and neither is a password from the same place.
    assert!(matches!(make_up(6).await, Refusal::Blocked(_)));
    let (email, visit) = (email(1), visit(5));
    let entered = world
        .identity
        .sign_in(&email, secret(PASSWORD), None, &visit);
    entered.await.unwrap();
}

pub async fn a_new_key_of_the_provider_is_fetched(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    let real = || person("owner", &email(1));
    world.link(&owner, &provider, real()).await;
    let keys = || {
        world
            .idp
            .requests()
            .iter()
            .filter(|p| *p == "/keys")
            .count()
    };
    let enter = async || {
        let back = world.travel(&provider, None, real()).await;
        world.arrive(back).await.unwrap();
    };
    enter().await;
    assert_eq!(keys(), 1, "they are kept");
    world.idp.rotate_key();
    enter().await;
    enter().await;
    assert_eq!(keys(), 2);
}

pub async fn groups_give_and_take_roles_with_each_sign_in(backend: &Backend) {
    use BuiltinRole::{Operator, SuperAdmin, Viewer};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let rule = |group: Option<&str>, role| ProviderRule {
        group: group.map(str::to_owned),
        role: builtin(role),
        scope: workspace(1),
    };
    let change = |draft: &mut ProviderDraft| {
        draft.domains = vec!["corp.example".to_owned()];
        draft.rules = vec![rule(None, Viewer), rule(Some("ops"), Operator)];
    };
    let provider = world.provider(&owner, change).await.unwrap();
    let enter = async |groups: Value| {
        let mut claims = person("s1", "ann@corp.example");
        claims["groups"] = groups;
        let back = world.travel(&provider, None, claims).await;
        world.arrive(back).await.unwrap()
    };
    let may_control = async |entered: &SignedIn| {
        let caller = world.now(entered).await.caller;
        assert!(caller.holds(Permission::MessageRead));
        caller.holds(Permission::QueueControl)
    };
    let first = enter(json!(["staff", "ops"])).await;
    assert!(may_control(&first).await);
    let id = first.session.user.id;
    let caller = world.now(&owner).await.caller;
    let reach = caller.reach(right::MemberManage, Scope::Instance).unwrap();
    let grants = world.directory.member(&reach, id).await.unwrap().grants;
    let place = caller.authorize(right::MemberManage, workspace(1)).unwrap();
    blocked(
        world
            .directory
            .set_grant_expiry(place, grants[0].id, None)
            .await,
    );
    let second = enter(json!(["staff"])).await;
    assert!(!may_control(&second).await);
    assert!(
        !may_control(&first).await,
        "also in the session from before"
    );
    assert_eq!(
        world
            .count("role_grants WHERE provider_id IS NOT NULL")
            .await,
        1
    );
    // The next sign-in asks again; until then nothing lasts longer than the session.
    let end = world.now(&second).await.caller.next_expiry().unwrap();
    assert!(end <= world.clock.now().plus(12 * 60 * MINUTE));
    let proof = caller
        .authorize(right::SettingsManage, Scope::Instance)
        .unwrap();
    let removed = world.directory.remove_identity_provider(proof, provider.id);
    removed.await.unwrap();
    assert_eq!(
        world
            .count("role_grants WHERE provider_id IS NOT NULL")
            .await,
        0
    );
}

pub async fn a_service_account_works_with_tokens_inside_its_limits(backend: &Backend) {
    use BuiltinRole::{Admin, SuperAdmin};
    let world = world(backend).await;
    world.add_project(fixture::tenant(1), "One").await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    let directory = &world.directory;
    let caller = &owner.session.caller;
    let proof = || caller.authorize(right::MemberManage, workspace(1)).unwrap();
    let account = directory.create_service_account(proof(), "Robot".to_owned());
    let account = account.await.unwrap();
    let issue = async |networks: &[&str], days: u32| {
        let draft = ServiceTokenDraft {
            name: "deploy".to_owned(),
            allowed_networks: networks.iter().map(|n| (*n).to_owned()).collect(),
            expires_at: world.clock.now().plus(DAY * days),
        };
        directory
            .issue_service_token(proof(), account.id, draft)
            .await
    };
    let call = async |token: &Secret<String>, source: u8| {
        let visit = visit(source);
        let (token, request) = (token.expose(), visit.request);
        directory
            .authenticate_service(token, request, visit.source)
            .await
    };
    let first = issue(&["192.0.2.7"], 1).await.unwrap();
    invalid(issue(&[], 400).await, "expires_at");
    invalid(issue(&["nonsense"], 1).await, "allowed_networks[0]");

    // Nothing without a grant. The role of an administrator gives no say about people.
    assert_eq!(call(&first.secret, 7).await.unwrap().grants().count(), 0);
    let robot = Principal::ServiceAccount(account.id);
    let grant = directory.add_grant(proof(), robot, builtin(Admin), None);
    grant.await.unwrap();
    let robot_caller = call(&first.secret, 7).await.unwrap();
    assert!(
        robot_caller
            .authorize(right::RouteManage, workspace(1))
            .is_ok()
    );
    for permission in [
        Permission::MemberManage,
        Permission::RoleManage,
        Permission::SettingsManage,
    ] {
        assert!(!robot_caller.holds(permission), "{permission}");
    }
    refused(call(&first.secret, 8).await);

    // Two tokens at once, and the last use of each.
    let second = issue(&[], 2).await.unwrap();
    assert!(call(&second.secret, 9).await.is_ok());
    let seen = directory.locate_service_account(caller, account.id).await;
    let seen = seen.unwrap();
    assert!(seen.tokens.iter().all(|token| token.last_used_at.is_some()));
    let revoked = directory.revoke_service_token(proof(), account.id, second.token.id);
    revoked.await.unwrap();
    refused(call(&second.secret, 9).await);
    assert!(call(&first.secret, 7).await.is_ok());

    // Another kind of token, and one that was made up.
    let made_up = first.secret.expose().replace("mc_service_", "mc_api_");
    refused(call(&secret(&made_up), 7).await);
    let disabled = directory.set_service_account_disabled(proof(), account.id, true);
    disabled.await.unwrap();
    refused(call(&first.secret, 7).await);
    let enabled = directory.set_service_account_disabled(proof(), account.id, false);
    enabled.await.unwrap();
    let ending = directory.expiring(caller, 30 * DAY, 10).await.unwrap();
    assert_eq!(
        (ending.len(), ending[0].kind.as_str()),
        (1, "service_account_token")
    );
    world.clock.advance(DAY);
    refused(call(&first.secret, 7).await);
    let owner = world.enter(1, None).await.unwrap();
    let proof = owner
        .session
        .caller
        .authorize(right::MemberManage, workspace(1));
    let removed = directory.remove_service_account(proof.unwrap(), account.id);
    removed.await.unwrap();
    let left = "role_grants WHERE principal_kind = 'service_account'";
    assert_eq!(world.count(left).await, 0);
}

pub async fn a_rotated_secret_overlaps_and_then_ends(backend: &Backend) {
    let world = world(backend).await;
    let tenant = fixture::tenant(1);
    world.add_project(tenant, "One").await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let store = || std::sync::Arc::new(world.store.clone());
    let admin = Administration::new(
        store(),
        world.keyring.clone(),
        std::sync::Arc::new(ScriptedProviders::new([])),
        std::sync::Arc::new(SystemEntropy),
        Changes::default(),
    );
    let access = CredentialAccess::new(store(), world.keyring.clone(), world.clock.clone());
    let environment = Scope::Environment(tenant);
    let caller = &owner.session.caller;
    let proof = || {
        caller
            .authorize(right::CredentialManage, environment)
            .unwrap()
    };
    let draft = mailculvert_app::admin::CredentialDraft {
        kind: CredentialKind::Smtp,
        name: "app".to_owned(),
        allowed_senders: vec!["@example.com".to_owned()],
        null_sender: false,
        allowed_classes: vec![MessageClass::Transactional],
        allowed_networks: vec!["192.0.2.0/24".to_owned()],
        delivery_mode: DeliveryMode::Durable,
        expires_at: Some(world.clock.now().plus(20 * DAY)),
    };
    let first = admin.issue_credential(proof(), draft).await.unwrap();
    let id = first.credential.id;
    let works = async |issued: &mailculvert_app::admin::Issued| {
        let (name, visit) = (&issued.credential.lookup, visit(1));
        let checked = access.check(
            CredentialKind::Smtp,
            Some(name),
            issued.secret.expose(),
            visit.source,
        );
        checked.await.is_ok_and(|credential| credential.id == id)
    };
    invalid(
        admin.rotate_credential(proof(), id, 31 * DAY).await,
        "overlap_seconds",
    );
    let second = admin.rotate_credential(proof(), id, 5 * MINUTE).await;
    let second = second.unwrap();
    assert_eq!(
        second.credential.id, id,
        "limits and rules go on to count for it"
    );
    assert_eq!(
        second.credential.allowed_networks,
        first.credential.allowed_networks
    );
    assert!(works(&first).await && works(&second).await);
    let ending = world
        .directory
        .expiring(caller, 30 * DAY, 10)
        .await
        .unwrap();
    let kinds: Vec<_> = ending.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["previous_secret", "smtp"]);
    world.clock.advance(5 * MINUTE);
    assert!(!works(&first).await && works(&second).await);
    let third = admin.rotate_credential(proof(), id, Duration::ZERO).await;
    let third = third.unwrap();
    assert!(!works(&second).await && works(&third).await);
    let revoked = admin.revoke_credential(proof(), id).await;
    revoked.unwrap();
    assert!(!works(&third).await);
    blocked(admin.rotate_credential(proof(), id, MINUTE).await);
}

pub async fn the_console_lets_a_super_administrator_back_in(backend: &Backend) {
    use BuiltinRole::{SuperAdmin, Viewer};
    let world = world(backend).await;
    let owner = world.member(1, SuperAdmin, Scope::Instance).await;
    world.member(2, Viewer, Scope::Instance).await;
    let mut passkey = world.add_passkey(&owner).await;
    let app = world.enroll(&owner).await;
    world.passwords_off(&owner).await.unwrap();
    let directory = &world.directory;
    blocked(directory.issue_admin_recovery(&email(2)).await);
    blocked(directory.issue_admin_recovery("nobody@example.com").await);
    let recover = |code: &Secret<String>, password: &str| {
        let (code, password) = (secret(code.expose()), secret(password));
        async move {
            let visit = visit(3);
            directory
                .recover_administrator(&code, None, password, &visit)
                .await
        }
    };

    let old = directory.issue_admin_recovery(&email(1)).await.unwrap();
    assert!(
        world.has_ended(&owner).await,
        "at once, not when the code is used"
    );
    let late = directory.issue_admin_recovery("USER1@example.com").await;
    let late = late.unwrap();
    invalid(recover(&old.code, NEW_PASSWORD).await, "code");
    invalid(recover(&late.code, "short").await, "password");
    world.clock.advance(15 * MINUTE);
    invalid(recover(&late.code, NEW_PASSWORD).await, "code");
    let code = directory.issue_admin_recovery(&email(1)).await.unwrap();
    assert!(!code.creates);
    let entered = join_all((0..5).map(|_| recover(&code.code, NEW_PASSWORD))).await;
    let mut entered: Vec<_> = entered.into_iter().flatten().collect();
    assert_eq!(entered.len(), 1);
    let entered = entered.remove(0);
    assert_eq!(entered.session.user.id, user(1));
    assert!(entered.session.caller.holds(Permission::KeyManage));

    // Nothing that opened the account before still does, and a new second factor can be set up at once.
    let factors = directory.factors(&entered.session).await.unwrap();
    assert!(!factors.totp && factors.passkeys.is_empty() && factors.recovery_codes_left == 0);
    let answer = world.passkey_answer(&mut passkey);
    refused(world.enter_with(answer).await);
    refused(world.enter(1, Some(&app.code(&world))).await);
    world.enroll(&entered).await;
    let actions = world.actions().await;
    for action in ["admin_recovery.create", "admin_recovery.complete"] {
        assert!(actions.iter().any(|known| known == action), "{action}");
    }
    let console = "audit_entries WHERE action = 'admin_recovery.create' AND actor_kind = 'console'";
    assert_eq!(world.count(console).await, 3);

    // Somebody damaged the database: nobody is left, and only then may a code make one.
    exec(&world.store, "DELETE FROM role_grants", &[]).await;
    let code = directory.issue_admin_recovery("fresh@example.com").await;
    let code = code.unwrap();
    assert!(code.creates);
    let entered = recover(&code.code, NEW_PASSWORD).await.unwrap();
    assert!(entered.session.caller.holds(Permission::KeyManage));
    blocked(directory.issue_admin_recovery("another@example.com").await);
}

pub async fn what_opens_an_account_is_stored_nowhere_readable(backend: &Backend) {
    let world = world(backend).await;
    let owner = world
        .member(1, BuiltinRole::SuperAdmin, Scope::Instance)
        .await;
    let app = world.enroll(&owner).await;
    let provider = world.provider(&owner, |_| {}).await.unwrap();
    world
        .link(
            &owner,
            &provider,
            person("canary-subject", "canary@example.com"),
        )
        .await;
    let invitation = world.invite(
        &owner,
        "canary@example.com",
        BuiltinRole::Viewer,
        Scope::Instance,
    );
    let invitation = invitation.await.unwrap();
    let caller = world.now(&owner).await.caller;
    let proof = || {
        caller
            .authorize(right::MemberManage, Scope::Instance)
            .unwrap()
    };
    let account = world
        .directory
        .create_service_account(proof(), "Robot".to_owned());
    let account = account.await.unwrap();
    let token = ServiceTokenDraft {
        name: "token".to_owned(),
        allowed_networks: Vec::new(),
        expires_at: world.clock.now().plus(DAY),
    };
    let token = world
        .directory
        .issue_service_token(proof(), account.id, token);
    let token = token.await.unwrap();
    let recovery = world
        .directory
        .issue_admin_recovery(&email(1))
        .await
        .unwrap();

    let secret_part =
        |token: &Secret<String>| token.expose().rsplit_once('_').unwrap().1.to_owned();
    let mut hidden = vec![
        app.secret.clone(),
        CLIENT_SECRET.to_owned(),
        secret_part(&invitation),
        secret_part(&token.secret),
        secret_part(&recovery.code),
    ];
    hidden.extend(app.codes.iter().cloned());
    hidden.extend(app.codes.iter().map(|code| code.replace('-', "")));
    // Every text column that these flows write.
    let texts = [
        "SELECT CONCAT(action, resource, COALESCE(before_value, ''), COALESCE(after_value, '')) AS value
         FROM audit_entries",
        "SELECT CONCAT(lookup, email, role) AS value FROM invitations",
        "SELECT CONCAT(name, lookup, allowed_networks) AS value FROM service_account_tokens",
        "SELECT CONCAT(id, email) AS value FROM admin_recoveries",
        "SELECT verifier AS value FROM recovery_codes",
        "SELECT CONCAT(name, issuer, client_id, rules) AS value FROM identity_providers",
        "SELECT CONCAT(email, display_name) AS value FROM users",
    ];
    let mut all = String::new();
    for sql in texts {
        let found = world.texts(sql).await;
        assert!(!found.is_empty(), "{sql}");
        all.push_str(&found.join("\n"));
    }
    for text in &hidden {
        assert!(!all.contains(text.as_str()), "{text}");
    }
    let audited = world.texts("SELECT COALESCE(after_value, '') AS value FROM audit_entries");
    let audited = audited.await.join("\n");
    assert!(
        !audited.contains("canary"),
        "neither an address nor a subject"
    );
    let mut tx = world.store.db.read().await.unwrap();
    let rows = tx
        .rows(
            "SELECT totp_secret_enc AS sealed FROM users WHERE totp_secret_enc IS NOT NULL
               UNION ALL SELECT client_secret_enc FROM identity_providers",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let sealed = row.bytes("sealed").unwrap();
        let plain = CLIENT_SECRET.as_bytes();
        assert!(!sealed.windows(plain.len()).any(|part| part == plain));
    }
}
