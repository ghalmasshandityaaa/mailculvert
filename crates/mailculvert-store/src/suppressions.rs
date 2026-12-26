//! The suppression list. Who may not get mail now is decided in [`crate::accept`] and
//! [`crate::dispatch`].

use mailculvert_app::{
    admin::{Changing, Reading},
    identity::AuditEntry,
    operate::{NewSuppressions, Suppression, SuppressionFilter, SuppressionStore},
};
use mailculvert_crypto::{FieldContext, Tenant};
use mailculvert_domain::{
    id::{SuppressionId, WorkspaceId},
    permission::Scope,
    submission::{EmailAddress, TenantScope},
    time::Timestamp,
};

use crate::{
    Store,
    audit::audited,
    cipher::{DAMAGED, address_mac},
    db::End,
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    scope::Place,
};

/// An empty `project_key` is the whole workspace, which no project scope covers.
const SUPPRESSION: Place = Place {
    workspace: "s.workspace_id",
    project: "s.project_key",
    environment: "NULL",
    resource: |_| None,
};
const SUPPRESSIONS: &str =
    "SELECT s.id, s.workspace_id, s.project_key, s.address_enc, s.reason, s.created_at, s.expires_at
     FROM suppressions s";

pub(crate) const fn context(id: &SuppressionId, workspace: WorkspaceId) -> FieldContext<'_> {
    FieldContext {
        table: "suppressions",
        column: "address_enc",
        row: id,
        tenant: Tenant::Workspace(workspace),
    }
}

impl Store {
    fn suppression_of(&self, row: &Row) -> Result<Suppression, Fault> {
        let (id, workspace) = (row.parse("id")?, row.parse("workspace_id")?);
        let sealed = row.bytes("address_enc")?;
        let plain = self.keyring.open_field(&context(&id, workspace), sealed)?;
        let address = std::str::from_utf8(plain.expose()).map_err(|_| DAMAGED)?;
        Ok(Suppression {
            id,
            workspace,
            project: match row.text("project_key")? {
                "" => None,
                project => Some(project.parse().map_err(|_| Fault::corrupt("project_key"))?),
            },
            address: address.parse().map_err(|_| DAMAGED)?,
            reason: row.text("reason")?.to_owned(),
            created_at: row.time("created_at")?,
            expires_at: row.opt_time("expires_at")?,
        })
    }

    async fn list_suppressions(
        &self,
        scopes: &[Scope],
        filter: &SuppressionFilter,
        after: Option<SuppressionId>,
        limit: u32,
        now: Timestamp,
    ) -> Result<Vec<Suppression>, Fault> {
        let mut tx = self.db.read().await?;
        let after = after.map(|id| id.to_string()).unwrap_or_default();
        let mut arguments = args![after, now].to_vec();
        let mut conditions = vec![SUPPRESSION.within(scopes, &mut arguments)];
        if let Some(address) = &filter.address {
            let macs = self.recipient_macs(&mut tx, scopes, address).await?;
            if macs.is_empty() {
                return Ok(Vec::new());
            }
            conditions.push(format!("s.address_mac IN ({})", marks(macs.len())));
            arguments.extend(macs.into_iter().map(Arg::from));
        }
        arguments.push(i64::from(limit).into());
        let sql = format!(
            "{SUPPRESSIONS} WHERE s.id > ? AND (s.expires_at IS NULL OR s.expires_at > ?) AND {}
             ORDER BY s.id LIMIT ?",
            conditions.join(" AND ")
        );
        let rows = tx.rows(sql, &arguments).await?;
        rows.iter().map(|row| self.suppression_of(row)).collect()
    }

    /// Before a transaction that adds many of them, because on SQLite it blocks every other writer.
    fn seal_suppression(
        &self,
        workspace: WorkspaceId,
        id: SuppressionId,
        address: &EmailAddress,
    ) -> Result<(SuppressionId, String, Vec<u8>), Fault> {
        let mac = address_mac(&self.keyring, workspace, address);
        let plain = address.as_str().as_bytes();
        let sealed = self.keyring.seal_field(&context(&id, workspace), plain)?;
        Ok((id, mac, sealed))
    }

    /// The recipient gets no more mail from the project. An entry that would end lasts from now on.
    pub(crate) async fn suppress(
        &self,
        tx: &mut Tx,
        tenant: TenantScope,
        (id, address): (SuppressionId, &EmailAddress),
        reason: &'static str,
        now: Timestamp,
    ) -> Result<(), Fault> {
        let sealed = self.seal_suppression(tenant.workspace, id, address)?;
        let place = (tenant.workspace, tenant.project.to_string());
        let until = (now, None);
        let added = insert(tx, &place, reason, until, std::slice::from_ref(&sealed)).await;
        let added = added.map_err(|fault| match fault {
            // Somebody else added it first; the next run finds it.
            Fault::Duplicate(source) => Fault::Contention(source),
            other => other,
        })?;
        if added.is_empty() {
            let lasting = "UPDATE suppressions SET reason = ?, expires_at = NULL
                           WHERE workspace_id = ? AND project_key = ? AND address_mac = ?
                             AND expires_at IS NOT NULL";
            tx.execute(lasting, &args![reason, place.0, &place.1, &sealed.1])
                .await?;
        }
        Ok(())
    }

    async fn insert_suppressions(
        &self,
        tx: &mut Tx,
        new: &NewSuppressions,
        sealed: &[(SuppressionId, String, Vec<u8>)],
    ) -> Result<Vec<SuppressionId>, Fault> {
        let project = new.project.map(|id| id.to_string()).unwrap_or_default();
        let known = if new.project.is_some() {
            "SELECT id FROM projects WHERE id = ? AND workspace_id = ?"
        } else {
            "SELECT id FROM workspaces WHERE ? = '' AND id = ?"
        };
        let known = tx.row(known, &args![&project, new.workspace]).await?;
        known.ok_or(Fault::NotFound)?;
        let (place, until) = ((new.workspace, project), (new.now, new.expires_at));
        insert(tx, &place, new.reason.as_str(), until, sealed).await
    }
}

/// Adds the addresses that are not on the list yet and returns their entries.
async fn insert(
    tx: &mut Tx,
    (workspace, project): &(WorkspaceId, String),
    reason: &str,
    (now, expires_at): (Timestamp, Option<Timestamp>),
    sealed: &[(SuppressionId, String, Vec<u8>)],
) -> Result<Vec<SuppressionId>, Fault> {
    let mut added = Vec::with_capacity(sealed.len());
    for chunk in sealed.chunks(500) {
        let mut place = args![*workspace, project].to_vec();
        place.extend(chunk.iter().map(|(_, mac, _)| Arg::from(mac)));
        let macs = marks(chunk.len());
        let expired = format!(
                "DELETE FROM suppressions WHERE workspace_id = ? AND project_key = ? AND address_mac IN ({macs})
                 AND expires_at <= ?"
            );
        let mut until = place.clone();
        until.push(now.into());
        tx.execute(expired, &until).await?;
        let present = format!(
            "SELECT address_mac FROM suppressions WHERE workspace_id = ? AND project_key = ?
                 AND address_mac IN ({macs})"
        );
        let rows = tx.rows(present, &place).await?;
        let present = rows.iter().map(|row| row.text("address_mac"));
        let present: Vec<&str> = present.collect::<Result<_, _>>()?;
        let fresh = chunk
            .iter()
            .filter(|(_, mac, _)| !present.contains(&mac.as_str()));
        let rows: Vec<_> = fresh
            .map(|(id, mac, address)| {
                added.push(*id);
                args![
                    *id, *workspace, project, mac, address, reason, now, expires_at
                ]
            })
            .collect();
        tx.insert(
                "suppressions (id, workspace_id, project_key, address_mac, address_enc, reason, created_at, expires_at)",
                &rows,
            )
            .await?;
    }
    Ok(added)
}

impl SuppressionStore for Store {
    fn suppressions<'a>(
        &'a self,
        scopes: &'a [Scope],
        filter: &'a SuppressionFilter,
        after: Option<SuppressionId>,
        limit: u32,
        now: Timestamp,
    ) -> Reading<'a, Vec<Suppression>> {
        Box::pin(async move {
            let listed = self.list_suppressions(scopes, filter, after, limit, now);
            Ok(listed.await?)
        })
    }

    fn suppression<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: SuppressionId,
    ) -> Reading<'a, Option<Suppression>> {
        Box::pin(async move {
            let mut arguments = args![id].to_vec();
            let within = SUPPRESSION.within(scopes, &mut arguments);
            let sql = format!("{SUPPRESSIONS} WHERE s.id = ? AND {within}");
            let row = self.db.read().await?.row(sql, &arguments).await?;
            Ok(row.map(|row| self.suppression_of(&row)).transpose()?)
        })
    }

    fn add_suppressions(
        &self,
        new: NewSuppressions,
        audit: AuditEntry,
    ) -> Changing<'_, Vec<SuppressionId>> {
        Box::pin(async move {
            let addresses = new.addresses.iter();
            let sealed =
                addresses.map(|(id, address)| self.seal_suppression(new.workspace, *id, address));
            let sealed: Vec<_> = sealed.collect::<Result<_, Fault>>()?;
            let added = audited!(self, std::slice::from_ref(&audit), |tx| {
                End::Commit(self.insert_suppressions(tx, &new, &sealed).await?)
            });
            Ok(added?)
        })
    }

    fn remove_suppression(
        &self,
        scope: Scope,
        id: SuppressionId,
        audit: AuditEntry,
    ) -> Changing<'_, ()> {
        Box::pin(async move {
            let removed = audited!(self, std::slice::from_ref(&audit), |tx| {
                let mut arguments = args![id].to_vec();
                let within = SUPPRESSION.within(&[scope], &mut arguments);
                let sql = format!("SELECT s.id FROM suppressions s WHERE s.id = ? AND {within}");
                tx.row(sql, &arguments).await?.ok_or(Fault::NotFound)?;
                let delete = "DELETE FROM suppressions WHERE id = ?";
                tx.execute(delete, &args![id]).await?;
                End::Commit(())
            });
            Ok(removed?)
        })
    }
}
