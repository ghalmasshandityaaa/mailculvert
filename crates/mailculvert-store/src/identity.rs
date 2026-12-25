//! Users, sessions and the first run.

use mailculvert_app::{
    identity::{
        AuditEntry, FirstAdministratorRows, IdentityStore, LoginEvent, NewSession, NewSetupCode,
        SessionRecord, SetupCode, UserRecord,
    },
    ports::{BoxFuture, StoreError},
};
use mailculvert_domain::{
    id::SessionId,
    permission::{BuiltinRole, CustomRole, Grant, Principal, Role, Scope, ScopeColumns},
    time::Timestamp,
};

use crate::{
    Store,
    audit::audited,
    db::{End, transact},
    dialect::{Row, Tx, args},
    error::Fault,
};

type Answer<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

fn user(row: &Row) -> Result<UserRecord, Fault> {
    Ok(UserRecord {
        id: row.parse("user_id")?,
        email: row.text("email")?.to_owned(),
        display_name: row.text("display_name")?.to_owned(),
        password_hash: row.opt_text("password_hash")?.map(str::to_owned),
        disabled: row.opt_int("disabled_at")?.is_some(),
    })
}

fn grant(row: &Row, principal: Principal) -> Result<Grant, Fault> {
    let damaged = Fault::corrupt("role_grants");
    let role = match row.text("role")?.parse::<BuiltinRole>() {
        Ok(role) => Role::Builtin(role),
        Err(_) => {
            let role = CustomRole::new(
                row.opt_parse("role_workspace_id")?,
                row.text("role_name")?.to_owned(),
                row.json("permissions")?,
            );
            Role::Custom(role.map_err(|_| Fault::corrupt("custom_roles"))?)
        }
    };
    let scope = Scope::try_from(ScopeColumns {
        workspace: row.opt_parse("workspace_id")?,
        project: row.opt_parse("project_id")?,
        environment: row.opt_parse("environment")?,
        resource: row.opt_parse("resource_id")?,
    });
    let Ok(scope) = scope else {
        return Err(damaged);
    };
    Grant::new(principal, role, scope, row.opt_time("expires_at")?).map_err(|_| damaged)
}

async fn insert_session(tx: &mut Tx, session: &NewSession) -> Result<(), Fault> {
    let now = session.created_at;
    tx.execute(
        "INSERT INTO sessions (id, user_id, verifier, csrf_verifier, created_at, last_seen_at, verified_at,
           expires_at, source_ip, user_agent)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &args![
            session.id,
            session.user,
            &session.verifier[..],
            &session.csrf_verifier[..],
            now,
            now,
            now,
            session.expires_at,
            session.source.to_string(),
            &session.user_agent,
        ],
    )
    .await?;
    Ok(())
}

async fn insert_login(tx: &mut Tx, login: &LoginEvent) -> Result<(), Fault> {
    tx.execute(
        "INSERT INTO login_events (id, user_id, at, method, succeeded, source_ip) VALUES (?, ?, ?, ?, ?, ?)",
        &args![
            login.id,
            login.user,
            login.at,
            login.method,
            login.succeeded,
            login.source.to_string()
        ],
    )
    .await?;
    Ok(())
}

/// Changes one existing session.
async fn update_session(
    tx: &mut Tx,
    sql: &'static str,
    now: Timestamp,
    id: SessionId,
) -> Result<(), Fault> {
    match tx.execute(sql, &args![now, id]).await? {
        0 => Err(Fault::NotFound),
        _ => Ok(()),
    }
}
const REVOKE: &str = "UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?";

impl Store {
    async fn load_session(&self, id: SessionId) -> Result<Option<SessionRecord>, Fault> {
        let mut tx = self.db.read().await?;
        let row = tx
            .row(
                "SELECT s.user_id, u.email, u.display_name, u.password_hash, u.disabled_at, s.verifier,
                   s.csrf_verifier, s.last_seen_at, s.verified_at, s.expires_at, s.revoked_at
                 FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?",
                &args![id],
            )
            .await?;
        let Some(row) = row else { return Ok(None) };
        let user = user(&row)?;
        let principal = Principal::User(user.id);
        let grants = tx
            .rows(
                "SELECT g.role, g.workspace_id, g.project_id, g.environment, g.resource_id, g.expires_at,
                   c.workspace_id AS role_workspace_id, c.name AS role_name, c.permissions
                 FROM role_grants g LEFT JOIN custom_roles c ON c.id = g.role
                 WHERE g.principal_kind = 'user' AND g.principal_id = ? ORDER BY g.id",
                &args![user.id],
            )
            .await?;
        Ok(Some(SessionRecord {
            id,
            user,
            verifier: row.bytes("verifier")?.to_vec(),
            csrf_verifier: row.bytes("csrf_verifier")?.to_vec(),
            last_seen_at: row.time("last_seen_at")?,
            verified_at: row.time("verified_at")?,
            expires_at: row.time("expires_at")?,
            revoked_at: row.opt_time("revoked_at")?,
            grants: grants
                .iter()
                .map(|row| grant(row, principal))
                .collect::<Result<_, _>>()?,
        }))
    }

    async fn add_first_administrator(
        tx: &mut Tx,
        new: &FirstAdministratorRows,
    ) -> Result<End<bool>, Fault> {
        let now = new.session.created_at;
        if tx.row("SELECT id FROM users LIMIT 1", &[]).await?.is_some() {
            return Ok(End::Rollback(false));
        }
        let consumed = tx
            .execute(
                "UPDATE setup_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                &args![now, &new.code],
            )
            .await?;
        if consumed == 0 {
            return Ok(End::Rollback(false));
        }
        let (workspace, workspace_name) = &new.workspace;
        let (project, project_name) = &new.project;
        tx.execute(
            "INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            &args![
                new.user.id,
                &new.user.email,
                new.user.display_name.as_str(),
                &new.user.password_hash,
                now
            ],
        )
        .await?;
        tx.execute(
            "INSERT INTO role_grants (id, principal_kind, principal_id, role, granted_by, created_at)
             VALUES (?, 'user', ?, ?, ?, ?)",
            &args![
                new.grant.to_string(),
                new.user.id,
                BuiltinRole::SuperAdmin.as_str(),
                new.user.id,
                now
            ],
        )
        .await?;
        tx.execute(
            "INSERT INTO workspaces (id, name, created_at) VALUES (?, ?, ?)",
            &args![*workspace, workspace_name.as_str(), now],
        )
        .await?;
        tx.execute(
            "INSERT INTO projects (id, workspace_id, name, created_at) VALUES (?, ?, ?, ?)",
            &args![*project, *workspace, project_name.as_str(), now],
        )
        .await?;
        insert_session(tx, &new.session).await?;
        insert_login(tx, &new.login).await?;
        Ok(End::Commit(true))
    }
}

impl IdentityStore for Store {
    fn has_administrator(&self) -> Answer<'_, bool> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let user = tx.row("SELECT id FROM users LIMIT 1", &[]).await?;
            Ok(user.is_some())
        })
    }

    fn replace_setup_code(&self, code: NewSetupCode, audit: AuditEntry) -> Answer<'_, ()> {
        Box::pin(async move {
            let replaced = audited!(self, std::slice::from_ref(&audit), |tx| {
                tx.execute("DELETE FROM setup_codes", &[]).await?;
                tx.execute(
                    "INSERT INTO setup_codes (id, verifier, created_at, expires_at, failed_attempts)
                     VALUES (?, ?, ?, ?, 0)",
                    &args![&code.id, &code.verifier[..], code.created_at, code.expires_at],
                )
                .await?;
                End::Commit(())
            });
            Ok(replaced?)
        })
    }

    fn attempt_setup_code(
        &self,
        now: Timestamp,
        max_attempts: u32,
    ) -> Answer<'_, Option<SetupCode>> {
        Box::pin(async move {
            let attempted = transact!(self.db, |tx| {
                let counted = tx
                    .execute(
                        "UPDATE setup_codes SET failed_attempts = failed_attempts + 1
                         WHERE consumed_at IS NULL AND expires_at > ? AND failed_attempts < ?",
                        &args![now, i64::from(max_attempts)],
                    )
                    .await?;
                if counted == 0 {
                    return Ok(End::Rollback(None));
                }
                let row = tx
                    .row("SELECT id, verifier FROM setup_codes", &[])
                    .await?
                    .ok_or(Fault::NotFound)?;
                Ok(End::Commit(Some(SetupCode {
                    id: row.text("id")?.to_owned(),
                    verifier: row.bytes("verifier")?.to_vec(),
                })))
            });
            Ok(attempted?)
        })
    }

    fn create_first_administrator(&self, rows: FirstAdministratorRows) -> Answer<'_, bool> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&rows.audit), |tx| {
                Self::add_first_administrator(tx, &rows).await?
            });
            Ok(created?)
        })
    }

    fn user_by_email<'a>(&'a self, email: &'a str) -> Answer<'a, Option<UserRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let row = tx
                .row(
                    "SELECT id AS user_id, email, display_name, password_hash, disabled_at FROM users
                     WHERE email = ?",
                    &args![email],
                )
                .await?;
            Ok(row.as_ref().map(user).transpose()?)
        })
    }

    fn create_session(
        &self,
        session: NewSession,
        replaces: Option<SessionId>,
        rehashed: Option<String>,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> Answer<'_, ()> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&audit), |tx| {
                if let Some(old) = replaces {
                    tx.execute(REVOKE, &args![session.created_at, old]).await?;
                }
                if let Some(hash) = &rehashed {
                    tx.execute(
                        "UPDATE users SET password_hash = ? WHERE id = ?",
                        &args![hash, session.user],
                    )
                    .await?;
                }
                insert_session(tx, &session).await?;
                insert_login(tx, &login).await?;
                End::Commit(())
            });
            Ok(created?)
        })
    }

    fn record_login(&self, login: LoginEvent) -> Answer<'_, ()> {
        Box::pin(async move {
            let recorded = transact!(self.db, |tx| {
                insert_login(tx, &login).await?;
                Ok(End::Commit(()))
            });
            Ok(recorded?)
        })
    }

    fn session(&self, id: SessionId) -> Answer<'_, Option<SessionRecord>> {
        Box::pin(async move { Ok(self.load_session(id).await?) })
    }

    fn touch_session(&self, id: SessionId, now: Timestamp) -> Answer<'_, ()> {
        Box::pin(async move {
            let touched = transact!(self.db, |tx| {
                let touch = "UPDATE sessions SET last_seen_at = ? WHERE id = ?";
                update_session(tx, touch, now, id).await?;
                Ok(End::Commit(()))
            });
            Ok(touched?)
        })
    }

    fn mark_verified(&self, id: SessionId, login: LoginEvent, audit: AuditEntry) -> Answer<'_, ()> {
        Box::pin(async move {
            let marked = audited!(self, std::slice::from_ref(&audit), |tx| {
                let mark = "UPDATE sessions SET verified_at = ? WHERE id = ?";
                update_session(tx, mark, login.at, id).await?;
                insert_login(tx, &login).await?;
                End::Commit(())
            });
            Ok(marked?)
        })
    }

    fn revoke_session(&self, id: SessionId, audit: AuditEntry) -> Answer<'_, ()> {
        Box::pin(async move {
            let revoked = audited!(self, std::slice::from_ref(&audit), |tx| {
                update_session(tx, REVOKE, audit.at, id).await?;
                End::Commit(())
            });
            Ok(revoked?)
        })
    }
}
