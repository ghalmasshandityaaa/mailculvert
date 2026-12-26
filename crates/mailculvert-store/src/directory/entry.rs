//! Ways to sign in: second factors, passwords, sessions, identity providers, and the way back in.

use mailculvert_app::identity::{
    Admission, Admitted, AuditEntry, Factors, IdentityLink, IdentityProvider, LinkedUser,
    NewPasskey, NewRecovery, OpenSession, PasskeyRecord, PastLogin, Recoverable, Recovery,
    RecoveryRows, StoredPasskey, UsedChallenge,
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::{EventId, IdentityLinkId, IdentityProviderId, PasskeyId, SessionId, UserId},
    permission::{BuiltinRole, Grant, Permission, Principal, Scope},
    rules::Name,
    submission::DomainName,
    time::Timestamp,
};

use super::{
    Authority, INVITATIONS, insert_grant, invitation, keep_a_super_administrator, keep_a_way_in,
    promised, recoverable, resolve,
};
use crate::{
    Store,
    admin::json,
    audit::audited,
    cipher::DAMAGED,
    db::End,
    dialect::{Row, Tx, args},
    error::Fault,
    hex,
    identity::{REVOKE, insert_login, insert_session, insert_user, totp_place, use_challenge},
};

const PROVIDERS: &str =
    "SELECT id, name, issuer, client_id, CAST(CASE WHEN client_secret_enc IS NULL THEN 0 ELSE 1 END AS {INT})
       AS has_secret, groups_claim, domains, rules, satisfies_second_factor, allow_internal, enabled, version
     FROM identity_providers";

const fn secret_place(provider: &IdentityProviderId) -> FieldContext<'_> {
    FieldContext {
        table: "identity_providers",
        column: "client_secret_enc",
        row: provider,
        tenant: Tenant::Instance,
    }
}

fn provider(row: &Row) -> Result<IdentityProvider, Fault> {
    let name = Name::try_from(row.text("name")?.to_owned());
    Ok(IdentityProvider {
        id: row.parse("id")?,
        name: name.map_err(|_| Fault::corrupt("identity_providers"))?,
        issuer: row.text("issuer")?.to_owned(),
        client_id: row.text("client_id")?.to_owned(),
        has_secret: row.flag("has_secret")?,
        groups_claim: row.text("groups_claim")?.to_owned(),
        domains: row.json("domains")?,
        rules: row.json("rules")?,
        satisfies_second_factor: row.flag("satisfies_second_factor")?,
        allow_internal: row.flag("allow_internal")?,
        enabled: row.flag("enabled")?,
        version: row.int("version")?,
    })
}

async fn store_codes(tx: &mut Tx, user: UserId, verifiers: &[[u8; 32]]) -> Result<(), Fault> {
    tx.execute("DELETE FROM recovery_codes WHERE user_id = ?", &args![user])
        .await?;
    let rows: Vec<_> = verifiers
        .iter()
        .map(|code| args![user, hex(code)])
        .collect();
    tx.insert("recovery_codes (user_id, verifier)", &rows).await
}

/// Recovery codes stand in for a second factor, so they go with the last one.
async fn drop_unneeded_codes(tx: &mut Tx, user: UserId) -> Result<(), Fault> {
    tx.execute(
        "DELETE FROM recovery_codes WHERE user_id = ?
           AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = ? AND u.totp_secret_enc IS NOT NULL)
           AND NOT EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = ?)",
        &args![user, user, user],
    )
    .await?;
    Ok(())
}

async fn show_factor(tx: &mut Tx, session: SessionId) -> Result<(), Fault> {
    let sql = "UPDATE sessions SET second_factor = 1 WHERE id = ?";
    tx.execute(sql, &args![session]).await?;
    Ok(())
}

async fn end_all_sessions(tx: &mut Tx, user: UserId, now: Timestamp) -> Result<(), Fault> {
    let sql = "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL";
    tx.execute(sql, &args![now, user]).await?;
    Ok(())
}

impl Store {
    /// False at the first thing that does not hold any more.
    pub(super) async fn let_in(&self, new: &Admission) -> Result<bool, Fault> {
        let user = new.user.id();
        audited!(self, &new.audit, |tx| {
            let now = new.audit.first().ok_or(Fault::NotFound)?.at;
            let email = match &new.user {
                Admitted::New(user) => {
                    let known = "SELECT id FROM users WHERE email = ?";
                    if tx.row(known, &args![&user.email]).await?.is_some() {
                        return Ok(End::Rollback(false));
                    }
                    insert_user(tx, user, now).await?;
                    user.email.clone()
                }
                Admitted::Known(id) => {
                    let active = "SELECT email FROM users WHERE id = ? AND disabled_at IS NULL";
                    match tx.row(active, &args![*id]).await? {
                        Some(row) => row.text("email")?.to_owned(),
                        None => return Ok(End::Rollback(false)),
                    }
                }
            };
            if let Some(challenge) = &new.challenge
                && !use_challenge(tx, challenge).await?
            {
                return Ok(End::Rollback(false));
            }
            if let Some((id, grant)) = new.invitation {
                let open =
                    format!("{INVITATIONS} AND i.id = ? AND i.expires_at > ? AND i.email = ?");
                let Some(row) = tx.row(open, &args![id, now, email]).await? else {
                    return Ok(End::Rollback(false));
                };
                let invitation = invitation(&row)?;
                let grant = promised(&invitation, grant, Principal::User(user));
                // An invitation is worth no more than what its author could give now.
                let allowed = async {
                    let author = Authority::load(tx, invitation.invited_by, now).await?;
                    let resolved = resolve(tx, &grant).await?;
                    author.may_assign(&resolved)
                };
                match allowed.await {
                    Ok(()) => {}
                    Err(Fault::Denied(_) | Fault::NotFound) => return Ok(End::Rollback(false)),
                    Err(fault) => return Err(fault),
                }
                let used = "UPDATE invitations SET accepted_at = ? WHERE id = ?";
                tx.execute(used, &args![now, id]).await?;
                let author = invitation.invited_by.to_string();
                insert_grant(tx, &grant, None, author, now).await?;
            }
            if let Some(link) = &new.link {
                let enabled =
                    "SELECT id FROM identity_providers WHERE id = ? AND issuer = ? AND enabled = 1";
                let enabled = tx.row(enabled, &args![link.provider, &link.issuer]).await?;
                let known = "SELECT user_id FROM identity_links WHERE issuer = ? AND subject = ?";
                let known = tx.row(known, &args![&link.issuer, &link.subject]).await?;
                let owner = known
                    .map(|row| row.parse::<UserId>("user_id"))
                    .transpose()?;
                if enabled.is_none() || owner.is_some_and(|owner| owner != user) {
                    return Ok(End::Rollback(false));
                }
                if owner.is_some() {
                    let used = "UPDATE identity_links SET last_used_at = ?, provider_id = ?
                                WHERE issuer = ? AND subject = ?";
                    let arguments = args![now, link.provider, &link.issuer, &link.subject];
                    tx.execute(used, &arguments).await?;
                } else {
                    tx.execute(
                        "INSERT INTO identity_links (id, provider_id, issuer, subject, user_id, created_at)
                         VALUES (?, ?, ?, ?, ?, ?)",
                        &args![link.id, link.provider, &link.issuer, &link.subject, user, now],
                    )
                    .await?;
                }
            }
            if let Some((provider, grants)) = &new.derived {
                tx.execute(
                    "DELETE FROM role_grants WHERE principal_id = ? AND provider_id = ?",
                    &args![user, *provider],
                )
                .await?;
                for grant in grants {
                    match resolve(tx, grant).await {
                        Ok(_) => {
                            let by = provider.to_string();
                            insert_grant(tx, grant, Some(*provider), by, now).await?;
                        }
                        // The place of the rule is gone.
                        Err(Fault::NotFound) => {}
                        Err(fault) => return Err(fault),
                    }
                }
            }
            if let Some(old) = new.replaces {
                tx.execute(REVOKE, &args![now, old]).await?;
            }
            if let Some((session, login)) = &new.session {
                insert_session(tx, session).await?;
                insert_login(tx, login).await?;
            }
            End::Commit(true)
        })
    }

    pub(super) async fn load_factors(&self, user: UserId) -> Result<Factors, Fault> {
        let mut tx = self.db.read().await?;
        let row = tx
            .row(
                "SELECT password_hash, totp_last_step,
                   (SELECT COUNT(*) FROM recovery_codes r WHERE r.user_id = u.id AND r.used_at IS NULL) AS codes,
                   CAST(CASE WHEN totp_secret_enc IS NULL THEN 0 ELSE 1 END AS {INT}) AS totp
                 FROM users u WHERE id = ?",
                &args![user],
            )
            .await?;
        let row = row.ok_or(Fault::NotFound)?;
        let passkeys = tx
            .rows(
                "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY id",
                &args![user],
            )
            .await?;
        let passkeys = passkeys.iter().map(|row| {
            Ok(PasskeyRecord {
                id: row.parse("id")?,
                name: row.text("name")?.to_owned(),
                created_at: row.time("created_at")?,
                last_used_at: row.opt_time("last_used_at")?,
            })
        });
        Ok(Factors {
            password: row.opt_text("password_hash")?.is_some(),
            totp: row.flag("totp")?,
            passkeys: passkeys.collect::<Result<_, Fault>>()?,
            recovery_codes_left: row.number("codes")?,
        })
    }

    pub(super) async fn load_passkeys(&self, user: UserId) -> Result<Vec<StoredPasskey>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = "SELECT id, document FROM passkeys WHERE user_id = ? ORDER BY id";
        let rows = tx.rows(sql, &args![user]).await?;
        let rows = rows.iter().map(|row| {
            Ok(StoredPasskey {
                id: row.parse("id")?,
                document: row.text("document")?.to_owned(),
            })
        });
        rows.collect()
    }

    pub(super) async fn store_totp(
        &self,
        (user, session): (UserId, SessionId),
        (secret, step): &(Secret<Vec<u8>>, i64),
        challenge: &UsedChallenge,
        codes: Option<&[[u8; 32]]>,
        audit: &AuditEntry,
    ) -> Result<bool, Fault> {
        let sealed = self
            .keyring
            .seal_field(&totp_place(&user), secret.expose())?;
        audited!(self, std::slice::from_ref(audit), |tx| {
            if !use_challenge(tx, challenge).await? {
                return Ok(End::Rollback(false));
            }
            let sql = "UPDATE users SET totp_secret_enc = ?, totp_last_step = ? WHERE id = ?";
            tx.execute(sql, &args![&sealed, *step, user]).await?;
            if let Some(codes) = codes {
                store_codes(tx, user, codes).await?;
            }
            show_factor(tx, session).await?;
            End::Commit(true)
        })
    }

    pub(super) async fn drop_totp(&self, user: UserId, audit: &AuditEntry) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let sql = "UPDATE users SET totp_secret_enc = NULL, totp_last_step = NULL
                       WHERE id = ? AND totp_secret_enc IS NOT NULL";
            if tx.execute(sql, &args![user]).await? == 0 {
                return Err(Fault::NotFound);
            }
            drop_unneeded_codes(tx, user).await?;
            End::Commit(())
        })
    }

    pub(super) async fn store_passkey(
        &self,
        new: &NewPasskey,
        session: SessionId,
        challenge: &UsedChallenge,
        codes: Option<&[[u8; 32]]>,
        audit: &AuditEntry,
    ) -> Result<bool, Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            if !use_challenge(tx, challenge).await? {
                return Ok(End::Rollback(false));
            }
            tx.execute(
                "INSERT INTO passkeys (id, user_id, name, credential_sha256, document, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
                &args![
                    new.id,
                    new.user,
                    new.name.as_str(),
                    &new.credential_hash,
                    &new.document,
                    new.created_at
                ],
            )
            .await?;
            if let Some(codes) = codes {
                store_codes(tx, new.user, codes).await?;
            }
            show_factor(tx, session).await?;
            End::Commit(true)
        })
    }

    pub(super) async fn drop_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let sql = "DELETE FROM passkeys WHERE id = ? AND user_id = ?";
            if tx.execute(sql, &args![id, user]).await? == 0 {
                return Err(Fault::NotFound);
            }
            keep_a_way_in(tx, user).await?;
            keep_a_super_administrator(tx).await?;
            drop_unneeded_codes(tx, user).await?;
            End::Commit(())
        })
    }

    pub(super) async fn renew_codes(
        &self,
        user: UserId,
        verifiers: &[[u8; 32]],
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            store_codes(tx, user, verifiers).await?;
            End::Commit(())
        })
    }

    pub(super) async fn store_password(
        &self,
        user: UserId,
        hash: &str,
        keep: SessionId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let sql = "UPDATE users SET password_hash = ? WHERE id = ?";
            tx.execute(sql, &args![hash, user]).await?;
            let sql = "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id <> ? AND revoked_at IS NULL";
            tx.execute(sql, &args![audit.at, user, keep]).await?;
            End::Commit(())
        })
    }

    pub(super) async fn open_sessions(
        &self,
        user: UserId,
        now: Timestamp,
        seen_after: Timestamp,
    ) -> Result<Vec<OpenSession>, Fault> {
        let mut tx = self.db.read().await?;
        let rows = tx
            .rows(
                "SELECT id, created_at, last_seen_at, expires_at, source_ip, user_agent FROM sessions
                 WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? AND last_seen_at > ?
                 ORDER BY created_at DESC, id DESC",
                &args![user, now, seen_after],
            )
            .await?;
        let rows = rows.iter().map(|row| {
            Ok(OpenSession {
                id: row.parse("id")?,
                created_at: row.time("created_at")?,
                last_seen_at: row.time("last_seen_at")?,
                expires_at: row.time("expires_at")?,
                source: row.text("source_ip")?.to_owned(),
                user_agent: row.text("user_agent")?.to_owned(),
            })
        });
        rows.collect()
    }

    pub(super) async fn end_sessions(
        &self,
        user: UserId,
        which: Option<SessionId>,
        current: SessionId,
        audit: &AuditEntry,
    ) -> Result<Vec<SessionId>, Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let (condition, id) = match which {
                Some(id) => ("=", id),
                None => ("<>", current),
            };
            let sql = format!(
                "SELECT id FROM sessions WHERE user_id = ? AND id {condition} ? AND revoked_at IS NULL"
            );
            let rows = tx.rows(sql, &args![user, id]).await?;
            if rows.is_empty() && which.is_some() {
                return Err(Fault::NotFound);
            }
            let mut ended = Vec::with_capacity(rows.len());
            for row in &rows {
                let id: SessionId = row.parse("id")?;
                tx.execute(REVOKE, &args![audit.at, id]).await?;
                ended.push(id);
            }
            End::Commit(ended)
        })
    }

    pub(super) async fn past_logins(
        &self,
        user: UserId,
        before: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Result<Vec<PastLogin>, Fault> {
        let mut tx = self.db.read().await?;
        let at = before.map_or(Timestamp::from_micros(i64::MAX), |(at, _)| at);
        let id = before.map(|(_, id)| id.to_string()).unwrap_or_default();
        let rows = tx
            .rows(
                "SELECT id, at, method, succeeded, source_ip FROM login_events
                 WHERE user_id = ? AND (at < ? OR (at = ? AND id < ?)) ORDER BY at DESC, id DESC LIMIT ?",
                &args![user, at, at, id, i64::from(limit)],
            )
            .await?;
        let rows = rows.iter().map(|row| {
            Ok(PastLogin {
                id: row.parse("id")?,
                at: row.time("at")?,
                method: row.text("method")?.to_owned(),
                succeeded: row.flag("succeeded")?,
                source: row.text("source_ip")?.to_owned(),
            })
        });
        rows.collect()
    }

    pub(super) async fn load_providers(
        &self,
        id: Option<IdentityProviderId>,
    ) -> Result<Vec<IdentityProvider>, Fault> {
        let mut tx = self.db.read().await?;
        let rows = match id {
            Some(id) => {
                tx.rows(format!("{PROVIDERS} WHERE id = ?"), &args![id])
                    .await?
            }
            None => tx.rows(format!("{PROVIDERS} ORDER BY id"), &[]).await?,
        };
        rows.iter().map(provider).collect()
    }

    pub(super) async fn load_client_secret(
        &self,
        id: IdentityProviderId,
    ) -> Result<Option<Secret<String>>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = "SELECT client_secret_enc FROM identity_providers WHERE id = ?";
        let Some(row) = tx.row(sql, &args![id]).await? else {
            return Ok(None);
        };
        let Some(sealed) = row.opt_bytes("client_secret_enc")? else {
            return Ok(None);
        };
        let secret = self.keyring.open_field(&secret_place(&id), sealed)?;
        let text = String::from_utf8(secret.expose().clone()).map_err(|_| DAMAGED)?;
        Ok(Some(Secret::new(text)))
    }

    pub(super) async fn store_provider(
        &self,
        new: &IdentityProvider,
        secret: Option<&Secret<String>>,
        audit: &AuditEntry,
    ) -> Result<IdentityProvider, Fault> {
        let sealed = secret.map(|secret| {
            let place = secret_place(&new.id);
            self.keyring.seal_field(&place, secret.expose().as_bytes())
        });
        let sealed = sealed.transpose()?;
        let domains: Vec<_> = new.domains.iter().map(DomainName::as_str).collect();
        let (domains, rules) = (json(&domains)?, json(&new.rules)?);
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::SettingsManage, Scope::Instance)?;
            for rule in &new.rules {
                let grant = mailculvert_app::identity::NewGrant {
                    id: mailculvert_domain::id::GrantId::new(audit.at, [0; 10]),
                    principal: Principal::User(UserId::new(audit.at, [0; 10])),
                    role: rule.role,
                    scope: rule.scope,
                    // The rule gives it again and again.
                    expires_at: None,
                };
                let grant: Grant = resolve(tx, &grant).await?;
                actor.may_assign(&grant)?;
            }
            if new.version == 0 {
                tx.execute(
                    "INSERT INTO identity_providers (id, name, issuer, client_id, client_secret_enc, groups_claim,
                       domains, rules, satisfies_second_factor, allow_internal, enabled, version, created_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    &args![
                        new.id,
                        new.name.as_str(),
                        &new.issuer,
                        &new.client_id,
                        sealed.as_ref(),
                        &new.groups_claim,
                        &domains,
                        &rules,
                        new.satisfies_second_factor,
                        new.allow_internal,
                        new.enabled,
                        audit.at
                    ],
                )
                .await?;
            } else {
                let sql = format!("{PROVIDERS} WHERE id = ?");
                let row = tx.row(sql, &args![new.id]).await?;
                let old = provider(&row.ok_or(Fault::NotFound)?)?;
                // Otherwise somebody could have it sent to a server of their own.
                if old.has_secret && sealed.is_none() && old.issuer != new.issuer {
                    return Err(Fault::Conflict(
                        "Give the client secret again when the issuer changes.",
                    ));
                }
                let changed = tx
                    .execute(
                        "UPDATE identity_providers SET name = ?, issuer = ?, client_id = ?,
                           client_secret_enc = COALESCE(?, client_secret_enc), groups_claim = ?, domains = ?,
                           rules = ?, satisfies_second_factor = ?, allow_internal = ?, enabled = ?,
                           version = version + 1
                         WHERE id = ? AND version = ?",
                        &args![
                            new.name.as_str(),
                            &new.issuer,
                            &new.client_id,
                            sealed.as_ref(),
                            &new.groups_claim,
                            &domains,
                            &rules,
                            new.satisfies_second_factor,
                            new.allow_internal,
                            new.enabled,
                            new.id,
                            new.version
                        ],
                    )
                    .await?;
                if changed == 0 {
                    return Err(Fault::Stale);
                }
                // The next sign-in gives what the new rules say.
                let sql = "DELETE FROM role_grants WHERE provider_id = ?";
                tx.execute(sql, &args![new.id]).await?;
                keep_a_super_administrator(tx).await?;
            }
            let row = tx
                .row(format!("{PROVIDERS} WHERE id = ?"), &args![new.id])
                .await?;
            End::Commit(provider(&row.ok_or(Fault::NotFound)?)?)
        })
    }

    pub(super) async fn drop_provider(
        &self,
        id: IdentityProviderId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::SettingsManage, Scope::Instance)?;
            tx.execute("DELETE FROM role_grants WHERE provider_id = ?", &args![id])
                .await?;
            let sql = "DELETE FROM identity_links WHERE provider_id = ?";
            tx.execute(sql, &args![id]).await?;
            let sql = "DELETE FROM identity_providers WHERE id = ?";
            if tx.execute(sql, &args![id]).await? == 0 {
                return Err(Fault::NotFound);
            }
            keep_a_super_administrator(tx).await?;
            End::Commit(())
        })
    }

    pub(super) async fn find_linked_user(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<LinkedUser>, Fault> {
        let mut tx = self.db.read().await?;
        let sql =
            "SELECT u.id, u.disabled_at FROM identity_links l JOIN users u ON u.id = l.user_id
                   WHERE l.issuer = ? AND l.subject = ?";
        let Some(row) = tx.row(sql, &args![issuer, subject]).await? else {
            return Ok(None);
        };
        Ok(Some(LinkedUser {
            id: row.parse("id")?,
            disabled: row.opt_int("disabled_at")?.is_some(),
        }))
    }

    pub(super) async fn load_links(&self, user: UserId) -> Result<Vec<IdentityLink>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = "SELECT l.id, l.provider_id, p.name, l.created_at, l.last_used_at
                   FROM identity_links l JOIN identity_providers p ON p.id = l.provider_id
                   WHERE l.user_id = ? ORDER BY l.id";
        let rows = tx.rows(sql, &args![user]).await?;
        let rows = rows.iter().map(|row| {
            Ok(IdentityLink {
                id: row.parse("id")?,
                provider: row.parse("provider_id")?,
                provider_name: row.text("name")?.to_owned(),
                created_at: row.time("created_at")?,
                last_used_at: row.opt_time("last_used_at")?,
            })
        });
        rows.collect()
    }

    pub(super) async fn drop_link(
        &self,
        user: UserId,
        id: IdentityLinkId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let sql = "SELECT provider_id FROM identity_links WHERE id = ? AND user_id = ?";
            let row = tx
                .row(sql, &args![id, user])
                .await?
                .ok_or(Fault::NotFound)?;
            let provider = row.text("provider_id")?;
            let sql = "DELETE FROM role_grants WHERE principal_id = ? AND provider_id = ?";
            tx.execute(sql, &args![user, provider]).await?;
            tx.execute("DELETE FROM identity_links WHERE id = ?", &args![id])
                .await?;
            keep_a_way_in(tx, user).await?;
            keep_a_super_administrator(tx).await?;
            End::Commit(())
        })
    }

    pub(super) async fn insert_recovery(
        &self,
        new: &NewRecovery,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            let sql = "DELETE FROM admin_recoveries WHERE email = ?";
            tx.execute(sql, &args![&new.email]).await?;
            tx.execute(
                "INSERT INTO admin_recoveries (id, verifier, email, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                &args![
                    &new.lookup,
                    &new.verifier[..],
                    &new.email,
                    new.created_at,
                    new.expires_at
                ],
            )
            .await?;
            let sql = "SELECT id FROM users WHERE email = ?";
            if let Some(row) = tx.row(sql, &args![&new.email]).await? {
                end_all_sessions(tx, row.parse("id")?, audit.at).await?;
            }
            End::Commit(())
        })
    }

    pub(super) async fn load_recovery(&self, lookup: &str) -> Result<Option<Recovery>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = "SELECT r.verifier, r.email, r.expires_at, u.id AS user_id
                   FROM admin_recoveries r LEFT JOIN users u ON u.email = r.email
                   WHERE r.id = ? AND r.consumed_at IS NULL";
        let Some(row) = tx.row(sql, &args![lookup]).await? else {
            return Ok(None);
        };
        Ok(Some(Recovery {
            verifier: row.bytes("verifier")?.to_vec(),
            email: row.text("email")?.to_owned(),
            expires_at: row.time("expires_at")?,
            user: row.opt_parse("user_id")?,
        }))
    }

    pub(super) async fn let_back_in(&self, rows: &RecoveryRows) -> Result<bool, Fault> {
        let (user, now) = (&rows.user, rows.session.created_at);
        audited!(self, std::slice::from_ref(&rows.audit), |tx| {
            let sql = "UPDATE admin_recoveries SET consumed_at = ?
                       WHERE id = ? AND email = ? AND consumed_at IS NULL AND expires_at > ?";
            let arguments = args![now, &rows.lookup, &user.email, now];
            if tx.execute(sql, &arguments).await? == 0 {
                return Ok(End::Rollback(false));
            }
            // Somebody else may have become super administrator since the code was made.
            let is_new = match recoverable(tx, &user.email).await? {
                Recoverable::SuperAdministrator(id) if id == user.id => false,
                Recoverable::NoneLeft => true,
                _ => return Ok(End::Rollback(false)),
            };
            let sql = "SELECT id FROM users WHERE email = ?";
            let known = tx.row(sql, &args![&user.email]).await?;
            match known.map(|row| row.parse::<UserId>("id")).transpose()? {
                None => insert_user(tx, user, now).await?,
                Some(id) if id == user.id => {
                    tx.execute(
                        "UPDATE users SET password_hash = ?, totp_secret_enc = NULL, totp_last_step = NULL,
                           disabled_at = NULL WHERE id = ?",
                        &args![user.password_hash.as_deref(), id],
                    )
                    .await?;
                    for sql in [
                        "DELETE FROM passkeys WHERE user_id = ?",
                        "DELETE FROM recovery_codes WHERE user_id = ?",
                        "DELETE FROM identity_links WHERE user_id = ?",
                    ] {
                        tx.execute(sql, &args![id]).await?;
                    }
                    end_all_sessions(tx, id, now).await?;
                }
                Some(_) => return Ok(End::Rollback(false)),
            }
            if is_new {
                let grant = mailculvert_app::identity::NewGrant {
                    id: rows.grant,
                    principal: Principal::User(user.id),
                    role: mailculvert_app::identity::RoleRef::Builtin(BuiltinRole::SuperAdmin),
                    scope: Scope::Instance,
                    expires_at: None,
                };
                insert_grant(tx, &grant, None, "console".to_owned(), now).await?;
            }
            let sql = "UPDATE identity_settings SET password_sign_in = 1, version = version + 1
                       WHERE password_sign_in = 0";
            tx.execute(sql, &[]).await?;
            insert_session(tx, &rows.session).await?;
            insert_login(tx, &rows.login).await?;
            End::Commit(true)
        })
    }
}
