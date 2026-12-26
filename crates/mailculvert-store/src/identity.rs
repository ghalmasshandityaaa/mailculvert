//! Users, sessions and the first run.

use mailculvert_app::{
    identity::{
        AuditEntry, FactorUse, FirstAdministratorRows, IdentityStore, LoginEvent, LoginRecord,
        NewSession, NewSetupCode, NewUser, SecondFactorRule, SessionRecord, SetupCode,
        StoredPasskey, UsedChallenge, UserRecord,
    },
    ports::{BoxFuture, StoreError},
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{SessionId, UserId},
    permission::{BuiltinRole, Principal},
    time::Timestamp,
};

use crate::{
    Store,
    audit::audited,
    db::{End, transact},
    dialect::{Row, Tx, args},
    directory::grants_of,
    error::Fault,
    hex,
};

type Answer<'a, T> = BoxFuture<'a, Result<T, StoreError>>;

fn user(row: &Row) -> Result<UserRecord, Fault> {
    Ok(UserRecord {
        id: row.parse("user_id")?,
        email: row.text("email")?.to_owned(),
        display_name: row.text("display_name")?.to_owned(),
        password_hash: row.opt_text("password_hash")?.map(str::to_owned),
        disabled: row.opt_int("disabled_at")?.is_some(),
        second_factor: row.flag("second_factor")?,
    })
}

/// The columns that [`login`] reads, but for the settings.
pub(crate) const USER: &str = "u.id AS user_id, u.email, u.display_name, u.password_hash, u.disabled_at,
   CAST(CASE WHEN u.totp_secret_enc IS NOT NULL OR EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = u.id)
     THEN 1 ELSE 0 END AS {INT}) AS second_factor";

/// Who has no rights without a second factor.
pub(crate) async fn second_factor_rule(tx: &mut Tx) -> Result<SecondFactorRule, Fault> {
    let rule = tx
        .row("SELECT require_second_factor FROM identity_settings", &[])
        .await?;
    let rule = rule.ok_or(Fault::corrupt("identity_settings"))?;
    let strict = "SELECT id FROM workspaces WHERE require_second_factor = 1";
    let strict = tx.rows(strict, &[]).await?;
    Ok(SecondFactorRule {
        instance: rule.flag("require_second_factor")?,
        workspaces: strict
            .iter()
            .map(|row| row.parse("id"))
            .collect::<Result<_, _>>()?,
    })
}

pub(crate) const fn totp_place<'a>(user: &'a UserId) -> FieldContext<'a> {
    FieldContext {
        table: "users",
        column: "totp_secret_enc",
        row: user,
        tenant: Tenant::Instance,
    }
}

/// Records that a challenge was answered. False when it was before. The transaction holds the lock of
/// the audit chain, so nobody else answers it meanwhile.
pub(crate) async fn use_challenge(tx: &mut Tx, used: &UsedChallenge) -> Result<bool, Fault> {
    let known = "SELECT id FROM used_challenges WHERE id = ?";
    if tx.row(known, &args![&used.id]).await?.is_some() {
        return Ok(false);
    }
    let record = "INSERT INTO used_challenges (id, expires_at) VALUES (?, ?)";
    tx.execute(record, &args![&used.id, used.expires_at])
        .await?;
    Ok(true)
}

/// False when the factor was used before, or is no factor of this user.
async fn use_factor(
    tx: &mut Tx,
    user: UserId,
    factor: &FactorUse,
    now: Timestamp,
) -> Result<bool, Fault> {
    let changed = match factor {
        FactorUse::Totp { step } => {
            tx.execute(
                "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_secret_enc IS NOT NULL
                   AND (totp_last_step IS NULL OR totp_last_step < ?)",
                &args![*step, user, *step],
            )
            .await?
        }
        FactorUse::RecoveryCode { verifier } => {
            tx.execute(
                "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND verifier = ? AND used_at IS NULL",
                &args![now, user, hex(verifier)],
            )
            .await?
        }
        FactorUse::Passkey {
            challenge,
            id,
            document,
        } => {
            if !use_challenge(tx, challenge).await? {
                return Ok(false);
            }
            tx.execute(
                "UPDATE passkeys SET document = ?, last_used_at = ? WHERE id = ? AND user_id = ?",
                &args![document, now, *id, user],
            )
            .await?
        }
    };
    Ok(changed == 1)
}

pub(crate) async fn insert_session(tx: &mut Tx, session: &NewSession) -> Result<(), Fault> {
    let now = session.created_at;
    tx.execute(
        "INSERT INTO sessions (id, user_id, verifier, csrf_verifier, created_at, last_seen_at, verified_at,
           expires_at, second_factor, source_ip, user_agent)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &args![
            session.id,
            session.user,
            &session.verifier[..],
            &session.csrf_verifier[..],
            now,
            now,
            now,
            session.expires_at,
            session.second_factor,
            session.source.to_string(),
            &session.user_agent,
        ],
    )
    .await?;
    Ok(())
}

pub(crate) async fn insert_login(tx: &mut Tx, login: &LoginEvent) -> Result<(), Fault> {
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

pub(crate) async fn insert_user(tx: &mut Tx, user: &NewUser, now: Timestamp) -> Result<(), Fault> {
    tx.execute(
        "INSERT INTO users (id, email, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
        &args![
            user.id,
            &user.email,
            user.display_name.as_str(),
            user.password_hash.as_deref(),
            now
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
pub(crate) const REVOKE: &str =
    "UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?";

impl Store {
    /// Needs [`USER`], `totp_secret_enc` and `password_sign_in`.
    fn login_record(&self, row: &Row) -> Result<LoginRecord, Fault> {
        let user = user(row)?;
        let totp = row.opt_bytes("totp_secret_enc")?;
        let totp = totp.map(|sealed| self.keyring.open_field(&totp_place(&user.id), sealed));
        Ok(LoginRecord {
            totp: totp.transpose()?,
            password_sign_in: row.flag("password_sign_in")?,
            user,
        })
    }

    async fn load_session(&self, id: SessionId) -> Result<Option<SessionRecord>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = format!(
            "SELECT {USER}, s.verifier, s.csrf_verifier, s.last_seen_at, s.verified_at, s.expires_at,
               s.revoked_at, s.second_factor AS shown_factor
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?"
        );
        let Some(row) = tx.row(sql, &args![id]).await? else {
            return Ok(None);
        };
        let user = user(&row)?;
        // Whoever has a second factor fulfils every rule.
        let required = match user.second_factor {
            true => SecondFactorRule::default(),
            false => second_factor_rule(&mut tx).await?,
        };
        let grants = grants_of(&mut tx, Principal::User(user.id)).await?;
        Ok(Some(SessionRecord {
            id,
            user,
            verifier: row.bytes("verifier")?.to_vec(),
            csrf_verifier: row.bytes("csrf_verifier")?.to_vec(),
            last_seen_at: row.time("last_seen_at")?,
            verified_at: row.time("verified_at")?,
            expires_at: row.time("expires_at")?,
            revoked_at: row.opt_time("revoked_at")?,
            second_factor: row.flag("shown_factor")?,
            required,
            grants: grants.into_iter().map(|record| record.grant).collect(),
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
        insert_user(tx, &new.user, now).await?;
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

    fn attempt_setup_code<'a>(
        &'a self,
        id: &'a str,
        now: Timestamp,
        max_attempts: u32,
    ) -> Answer<'a, Option<SetupCode>> {
        Box::pin(async move {
            let attempted = transact!(self.db, |tx| {
                let counted = tx
                    .execute(
                        "UPDATE setup_codes SET failed_attempts = failed_attempts + 1
                         WHERE id = ? AND consumed_at IS NULL AND expires_at > ? AND failed_attempts < ?",
                        &args![id, now, i64::from(max_attempts)],
                    )
                    .await?;
                if counted == 0 {
                    return Ok(End::Rollback(None));
                }
                let row = tx
                    .row(
                        "SELECT id, verifier FROM setup_codes WHERE id = ?",
                        &args![id],
                    )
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

    fn user_by_email<'a>(&'a self, email: &'a str) -> Answer<'a, Option<LoginRecord>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql = format!(
                "SELECT {USER}, u.totp_secret_enc, i.password_sign_in
                 FROM users u CROSS JOIN identity_settings i WHERE u.email = ?"
            );
            let row = tx.row(sql, &args![email]).await?;
            Ok(row.map(|row| self.login_record(&row)).transpose()?)
        })
    }

    fn passkey<'a>(
        &'a self,
        credential_hash: &'a str,
    ) -> Answer<'a, Option<(LoginRecord, StoredPasskey)>> {
        Box::pin(async move {
            let mut tx = self.db.read().await?;
            let sql = format!(
                "SELECT {USER}, u.totp_secret_enc, i.password_sign_in, p.id AS passkey_id, p.document
                 FROM passkeys p JOIN users u ON u.id = p.user_id CROSS JOIN identity_settings i
                 WHERE p.credential_sha256 = ?"
            );
            let Some(row) = tx.row(sql, &args![credential_hash]).await? else {
                return Ok(None);
            };
            let passkey = StoredPasskey {
                id: row.parse("passkey_id")?,
                document: row.text("document")?.to_owned(),
            };
            Ok(Some((self.login_record(&row)?, passkey)))
        })
    }

    fn create_session(
        &self,
        session: NewSession,
        replaces: Option<SessionId>,
        rehashed: Option<String>,
        factor: Option<FactorUse>,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> Answer<'_, bool> {
        Box::pin(async move {
            let created = audited!(self, std::slice::from_ref(&audit), |tx| {
                if let Some(factor) = &factor
                    && !use_factor(tx, session.user, factor, login.at).await?
                {
                    return Ok(End::Rollback(false));
                }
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
                End::Commit(true)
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

    fn mark_verified(
        &self,
        id: SessionId,
        factor: Option<FactorUse>,
        login: LoginEvent,
        audit: AuditEntry,
    ) -> Answer<'_, bool> {
        Box::pin(async move {
            let marked = audited!(self, std::slice::from_ref(&audit), |tx| {
                if let Some(factor) = &factor {
                    let user = login.user.ok_or(Fault::NotFound)?;
                    if !use_factor(tx, user, factor, login.at).await? {
                        return Ok(End::Rollback(false));
                    }
                    let shown = "UPDATE sessions SET second_factor = 1 WHERE id = ?";
                    tx.execute(shown, &args![id]).await?;
                }
                let mark = "UPDATE sessions SET verified_at = ? WHERE id = ?";
                update_session(tx, mark, login.at, id).await?;
                insert_login(tx, &login).await?;
                End::Commit(true)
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
