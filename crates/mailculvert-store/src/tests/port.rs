//! Gateway's tests of the use cases in mailculvert-app (`tests/identity.rs` and `tests/admin.rs`), against
//! the real store. They are repeated and not shared because those run on tokio's paused time, in which
//! every wait for a database looks like a timeout.

use std::{
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    admin::{AdminStore as _, Changes},
    identity::{Directory, Identity, Passwords},
    ports::{BoxFuture, Clock},
};
use mailculvert_crypto::{Keyring, PasswordError, Secret, Verdict};
use mailculvert_domain::{
    id::{GrantId, UserId},
    permission::{BuiltinRole, Scope, ScopeColumns},
    submission::TenantScope,
    time::Timestamp,
};
use mailculvert_testkit::{fixture, oidc::ScriptedIdp};
use url::Url;

use super::support::{Backend, SystemEntropy, exec, keyring, new_id, open};
use crate::{Store, dialect::args};

pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn advance(&self, by: Duration) {
        self.0.fetch_add(by.as_micros() as i64, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_micros(self.0.load(Ordering::SeqCst))
    }
}

/// Compares plain text, and counts how often it is asked.
#[derive(Default)]
pub struct PlainPasswords(AtomicUsize);

impl PlainPasswords {
    pub fn calls(&self) -> usize {
        self.0.load(Ordering::SeqCst)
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
        self.0.fetch_add(1, Ordering::SeqCst);
        let same = stored.is_some_and(|stored| stored == format!("plain:{}", password.expose()));
        Box::pin(async move {
            Ok(if same {
                Verdict::Accepted { rehash_due: false }
            } else {
                Verdict::Rejected
            })
        })
    }
}

/// An empty installation and the use cases of sign-in.
pub struct Base {
    pub clock: Arc<ManualClock>,
    pub keyring: Arc<Keyring>,
    pub store: Store,
    pub passwords: Arc<PlainPasswords>,
    pub identity: Arc<Identity>,
    pub directory: Directory,
    /// The only provider that the directory can reach.
    pub idp: Arc<ScriptedIdp>,
}

/// Where the dashboard of the tests is.
pub const ORIGIN: &str = "http://localhost:8080";
pub const ISSUER: &str = "https://id.example.com";

pub async fn base(backend: &Backend) -> Base {
    let db = backend.empty().await.connect().await;
    db.migrate(fixture::START).await.unwrap();
    let keyring = keyring();
    let store = open(db, &keyring).await;
    let clock = Arc::new(ManualClock(AtomicI64::new(fixture::START.as_micros())));
    let passwords = Arc::new(PlainPasswords::default());
    let identity = Identity::new(
        Arc::new(store.clone()),
        keyring.clone(),
        passwords.clone(),
        clock.clone(),
        Arc::new(SystemEntropy),
    );
    let origin = Url::parse(ORIGIN).unwrap();
    let identity = Arc::new(identity.with_passkeys(&origin));
    let idp = ScriptedIdp::new(ISSUER, clock.clone());
    let directory = Directory::new(
        Arc::new(store.clone()),
        identity.clone(),
        idp.clone(),
        Changes::default(),
        origin,
    );
    Base {
        clock,
        keyring,
        store,
        passwords,
        identity,
        directory,
        idp,
    }
}

impl Base {
    /// A user with one grant.
    pub async fn add_user(
        &self,
        id: UserId,
        email: &str,
        password: &str,
        role: BuiltinRole,
        scope: Scope,
    ) {
        // Users without any audit entry would mean that the entries were removed.
        let recorded = self.store.record(vec![super::support::entry("fixture")]);
        recorded.await.unwrap();
        let hash = format!("plain:{password}");
        exec(
            &self.store,
            "INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, 'user', ?, 0)",
            &args![id, email, hash],
        )
        .await;
        let place = ScopeColumns::from(scope);
        exec(
            &self.store,
            "INSERT INTO role_grants (id, principal_kind, principal_id, role, workspace_id, project_id,
               environment, granted_by, created_at)
             VALUES (?, 'user', ?, ?, ?, ?, ?, 'console', 0)",
            &args![
                new_id!(GrantId).to_string(),
                id,
                role.as_str(),
                place.workspace,
                place.project,
                place.environment.map(|environment| environment.as_str()),
            ],
        )
        .await;
    }

    pub async fn add_project(&self, tenant: TenantScope, name: &str) {
        super::support::add_workspace(&self.store, tenant.workspace).await;
        let sql = "INSERT INTO projects (id, workspace_id, name, created_at) VALUES (?, ?, ?, 0)";
        exec(
            &self.store,
            sql,
            &args![tenant.project, tenant.workspace, name],
        )
        .await;
    }

    pub async fn texts(&self, sql: &'static str) -> Vec<String> {
        let mut tx = self.store.db.read().await.unwrap();
        let rows = tx.rows(sql, &[]).await.unwrap();
        rows.iter()
            .map(|row| row.text("value").unwrap().to_owned())
            .collect()
    }

    pub async fn count(&self, table: &'static str) -> i64 {
        let mut tx = self.store.db.read().await.unwrap();
        let sql = format!("SELECT COUNT(*) AS n FROM {table}");
        tx.rows(sql, &[]).await.unwrap()[0].int("n").unwrap()
    }

    pub async fn actions(&self) -> Vec<String> {
        self.texts(
            "SELECT action AS value FROM audit_entries WHERE action <> 'fixture' ORDER BY seq",
        )
        .await
    }
}
