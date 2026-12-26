//! Service accounts and their tokens, and what ends by itself.

use std::collections::HashMap;

use mailculvert_app::identity::{
    AuditEntry, Expiring, NewServiceToken, ServiceAccount, ServiceLogin, ServiceToken,
};
use mailculvert_domain::{
    id::{ServiceAccountId, ServiceTokenId},
    permission::{Permission, Principal, Scope},
    time::Timestamp,
};

use super::{Authority, check_place, grants_of, grants_within};
use crate::{
    Store,
    admin::{CREDENTIAL, json},
    audit::audited,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args, marks},
    dispatch::tenant,
    error::Fault,
    scope::Place,
};

const ACCOUNT: Place = Place {
    workspace: "a.workspace_id",
    project: "NULL",
    environment: "NULL",
    resource: |_| None,
};
const TOKENS: &str =
    "SELECT t.id, t.service_account_id, t.name, t.allowed_networks, t.created_at, t.expires_at,
       t.revoked_at, t.last_used_at, t.verifier";

fn token(row: &Row) -> Result<ServiceToken, Fault> {
    let networks: Vec<String> = row.json("allowed_networks")?;
    let networks = networks.iter().map(|network| network.parse());
    Ok(ServiceToken {
        id: row.parse("id")?,
        name: row.text("name")?.to_owned(),
        allowed_networks: networks
            .collect::<Result<_, _>>()
            .map_err(|_| Fault::corrupt("allowed_networks"))?,
        created_at: row.time("created_at")?,
        expires_at: row.time("expires_at")?,
        revoked_at: row.opt_time("revoked_at")?,
        last_used_at: row.opt_time("last_used_at")?,
    })
}

/// Checks that the actor manages the account and holds everything that it holds. Returns its scope.
async fn above(tx: &mut Tx, id: ServiceAccountId, audit: &AuditEntry) -> Result<(), Fault> {
    let actor = Authority::of(tx, audit).await?;
    let sql = "SELECT workspace_id FROM service_accounts WHERE id = ?";
    let row = tx.row(sql, &args![id]).await?.ok_or(Fault::NotFound)?;
    let workspace = row.opt_parse("workspace_id")?;
    let scope = workspace.map_or(Scope::Instance, |workspace| Scope::Workspace { workspace });
    actor.holds(Permission::MemberManage, scope)?;
    actor.is_above(&grants_of(tx, Principal::ServiceAccount(id)).await?)
}

impl Store {
    pub(super) async fn load_programs(
        &self,
        scopes: &[Scope],
        (condition, position): (&'static str, String),
        limit: u32,
    ) -> Result<Vec<ServiceAccount>, Fault> {
        let mut tx = self.db.read().await?;
        let mut arguments = args![position].to_vec();
        let within = ACCOUNT.within(scopes, &mut arguments);
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT a.id, a.workspace_id, a.name, a.created_at, a.disabled_at FROM service_accounts a
             WHERE a.id {condition} ? AND {within} ORDER BY a.id LIMIT ?"
        );
        let rows = tx.rows(sql, &arguments).await?;
        let ids = rows.iter().map(|row| Ok(row.text("id")?.to_owned()));
        let ids = ids.collect::<Result<Vec<_>, Fault>>()?;
        let mut tokens: HashMap<String, Vec<ServiceToken>> = HashMap::new();
        for chunk in ids.chunks(500) {
            let list = marks(chunk.len());
            let sql = format!(
                "{TOKENS} FROM service_account_tokens t WHERE t.service_account_id IN ({list}) ORDER BY t.id"
            );
            let chunk: Vec<_> = chunk.iter().map(Arg::from).collect();
            for row in tx.rows(sql, &chunk).await? {
                let account = row.text("service_account_id")?.to_owned();
                tokens.entry(account).or_default().push(token(&row)?);
            }
        }
        // An account lies in one workspace, and so do its grants: whoever sees it sees them all.
        let all = [Scope::Instance];
        let mut grants = grants_within(&mut tx, "service_account", ids, &all).await?;
        let accounts = rows.iter().map(|row| {
            let id = row.text("id")?;
            Ok(ServiceAccount {
                id: row.parse("id")?,
                workspace: row.opt_parse("workspace_id")?,
                name: row.text("name")?.to_owned(),
                disabled: row.opt_int("disabled_at")?.is_some(),
                created_at: row.time("created_at")?,
                grants: grants.remove(id).unwrap_or_default(),
                tokens: tokens.remove(id).unwrap_or_default(),
            })
        });
        accounts.collect()
    }

    pub(super) async fn insert_program(
        &self,
        new: &ServiceAccount,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            check_place(tx, new.scope()).await?;
            let actor = Authority::of(tx, audit).await?;
            actor.holds(Permission::MemberManage, new.scope())?;
            tx.execute(
                "INSERT INTO service_accounts (id, workspace_id, name, created_at) VALUES (?, ?, ?, ?)",
                &args![new.id, new.workspace, &new.name, new.created_at],
            )
            .await?;
            End::Commit(())
        })
    }

    pub(super) async fn disable_program(
        &self,
        id: ServiceAccountId,
        disabled: bool,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            above(tx, id, audit).await?;
            let sql = "UPDATE service_accounts SET disabled_at = ? WHERE id = ?";
            tx.execute(sql, &args![disabled.then_some(audit.at), id])
                .await?;
            End::Commit(())
        })
    }

    pub(super) async fn delete_program(
        &self,
        id: ServiceAccountId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            above(tx, id, audit).await?;
            for sql in [
                "DELETE FROM role_grants WHERE principal_id = ?",
                "DELETE FROM service_account_tokens WHERE service_account_id = ?",
                "DELETE FROM service_accounts WHERE id = ?",
            ] {
                tx.execute(sql, &args![id]).await?;
            }
            End::Commit(())
        })
    }

    pub(super) async fn insert_token(
        &self,
        new: &NewServiceToken,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        let token = &new.token;
        let networks = token.allowed_networks.iter().map(ToString::to_string);
        let networks = json(&networks.collect::<Vec<_>>())?;
        audited!(self, std::slice::from_ref(audit), |tx| {
            above(tx, new.account, audit).await?;
            tx.execute(
                "INSERT INTO service_account_tokens (id, service_account_id, name, lookup, verifier,
                   allowed_networks, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                &args![
                    token.id,
                    new.account,
                    &token.name,
                    &new.lookup,
                    &new.verifier[..],
                    &networks,
                    token.created_at,
                    token.expires_at
                ],
            )
            .await?;
            End::Commit(())
        })
    }

    pub(super) async fn revoke_token(
        &self,
        account: ServiceAccountId,
        id: ServiceTokenId,
        audit: &AuditEntry,
    ) -> Result<(), Fault> {
        audited!(self, std::slice::from_ref(audit), |tx| {
            above(tx, account, audit).await?;
            let sql = "UPDATE service_account_tokens SET revoked_at = COALESCE(revoked_at, ?)
                       WHERE id = ? AND service_account_id = ?";
            match tx.execute(sql, &args![audit.at, id, account]).await? {
                0 => return Err(Fault::NotFound),
                _ => End::Commit(()),
            }
        })
    }

    pub(super) async fn load_service_login(
        &self,
        lookup: &str,
    ) -> Result<Option<ServiceLogin>, Fault> {
        let mut tx = self.db.read().await?;
        let sql = format!(
            "{TOKENS}, a.disabled_at FROM service_account_tokens t
             JOIN service_accounts a ON a.id = t.service_account_id
             LEFT JOIN workspaces w ON w.id = a.workspace_id
             WHERE t.lookup = ? AND w.archived_at IS NULL"
        );
        let Some(row) = tx.row(sql, &args![lookup]).await? else {
            return Ok(None);
        };
        let account = row.parse("service_account_id")?;
        let grants = grants_of(&mut tx, Principal::ServiceAccount(account)).await?;
        Ok(Some(ServiceLogin {
            account,
            disabled: row.opt_int("disabled_at")?.is_some(),
            token: token(&row)?,
            verifier: row.bytes("verifier")?.to_vec(),
            grants: grants.into_iter().map(|record| record.grant).collect(),
        }))
    }

    pub(super) async fn touch_token(
        &self,
        id: ServiceTokenId,
        now: Timestamp,
    ) -> Result<(), Fault> {
        transact!(self.db, |tx| {
            let sql = "UPDATE service_account_tokens SET last_used_at = ? WHERE id = ?";
            tx.execute(sql, &args![now, id]).await?;
            Ok(End::Commit(()))
        })
    }

    pub(super) async fn load_expiring(
        &self,
        (credentials, tokens): (&[Scope], &[Scope]),
        (now, until): (Timestamp, Timestamp),
        limit: u32,
    ) -> Result<Vec<Expiring>, Fault> {
        let mut tx = self.db.read().await?;
        let mut found = Vec::new();
        for (end, kind) in [
            ("expires_at", None),
            ("previous_expires_at", Some("previous_secret")),
        ] {
            let mut arguments = args![now, now, until].to_vec();
            let within = CREDENTIAL.within(credentials, &mut arguments);
            arguments.push(i64::from(limit).into());
            let sql = format!(
                "SELECT c.id, c.kind, c.name, c.workspace_id, c.project_id, c.environment, c.{end} AS end_at
                 FROM credentials c WHERE c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at > ?)
                   AND c.{end} > ? AND c.{end} <= ? AND {within} ORDER BY c.{end}, c.id LIMIT ?"
            );
            for row in tx.rows(sql, &arguments).await? {
                found.push(Expiring {
                    kind: kind.unwrap_or(row.text("kind")?).to_owned(),
                    id: row.text("id")?.to_owned(),
                    name: row.text("name")?.to_owned(),
                    scope: Scope::Environment(tenant(&row)?),
                    expires_at: row.time("end_at")?,
                });
            }
        }
        let mut arguments = args![now, until].to_vec();
        let within = ACCOUNT.within(tokens, &mut arguments);
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "SELECT t.id, t.name, a.workspace_id, t.expires_at FROM service_account_tokens t
             JOIN service_accounts a ON a.id = t.service_account_id
             WHERE a.disabled_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > ? AND t.expires_at <= ?
               AND {within} ORDER BY t.expires_at, t.id LIMIT ?"
        );
        for row in tx.rows(sql, &arguments).await? {
            let workspace = row.opt_parse("workspace_id")?;
            found.push(Expiring {
                kind: "service_account_token".to_owned(),
                id: row.text("id")?.to_owned(),
                name: row.text("name")?.to_owned(),
                scope: workspace
                    .map_or(Scope::Instance, |workspace| Scope::Workspace { workspace }),
                expires_at: row.time("expires_at")?,
            });
        }
        found.sort_by(|a, b| (a.expires_at, &a.id).cmp(&(b.expires_at, &b.id)));
        found.truncate(limit as usize);
        Ok(found)
    }
}
