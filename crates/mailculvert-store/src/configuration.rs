//! The configuration as one piece, read and written in one transaction.

use std::sync::atomic::{AtomicUsize, Ordering};

use mailculvert_app::{
    admin::{Changing, Reading},
    configuration::{
        ConfigurationStore, Import, LimitImport, Named, NamedKind, Names, PolicyImport,
        RejectedPolicy, StoredConfiguration,
    },
};
use mailculvert_domain::routing::PolicyDocument;

use crate::{
    Store,
    admin::{ACCOUNTS, with_senders},
    audit::audited,
    db::End,
    dialect::Tx,
    error::Fault,
    limits::{self, record},
    policies::{self, POLICIES},
    quota::LIMIT_COLUMNS,
    settings,
};

/// Without what is archived or revoked. The oldest first.
const NAMES: [(NamedKind, &str); 4] = [
    (
        NamedKind::Workspace,
        "SELECT id, name, NULL AS inside FROM workspaces WHERE archived_at IS NULL ORDER BY id",
    ),
    (
        NamedKind::Project,
        "SELECT id, name, workspace_id AS inside FROM projects WHERE archived_at IS NULL ORDER BY id",
    ),
    (
        NamedKind::Credential,
        "SELECT id, name, project_id AS inside FROM credentials WHERE revoked_at IS NULL ORDER BY id",
    ),
    (
        NamedKind::Account,
        "SELECT id, name, workspace_id AS inside FROM accounts WHERE archived_at IS NULL ORDER BY id",
    ),
];

async fn load(tx: &mut Tx) -> Result<StoredConfiguration, Fault> {
    let mut names = Names::new();
    for (kind, sql) in NAMES {
        for row in tx.rows(sql, &[]).await? {
            let named = Named {
                kind,
                name: row.text("name")?.to_owned(),
                inside: row.opt_text("inside")?.map(str::to_owned),
            };
            names.insert(row.text("id")?.to_owned(), named);
        }
    }
    let rows = tx.rows(format!("{ACCOUNTS} ORDER BY a.id"), &[]).await?;
    let accounts = with_senders(tx, &rows).await?;
    let rows = tx.rows(format!("{POLICIES} ORDER BY p.id"), &[]).await?;
    let mut policies = Vec::with_capacity(rows.len());
    for row in &rows {
        let policy = policies::record(row)?;
        let active = policies::document(tx, policy.id, policy.active_version).await?;
        let active = active.ok_or(Fault::corrupt("policy version"))?;
        policies.push((policy, PolicyDocument::from(active)));
    }
    let sql = format!(
        "SELECT {LIMIT_COLUMNS}, l.workspace_id, l.project_id, l.environment, l.version FROM quota_limits l
         WHERE l.deleted_at IS NULL AND l.purpose <> 'budget' ORDER BY l.id"
    );
    let rows = tx.rows(sql, &[]).await?;
    Ok(StoredConfiguration {
        settings: settings::current(tx).await?,
        names,
        accounts,
        policies,
        limits: rows.iter().map(record).collect::<Result<_, _>>()?,
    })
}

impl Store {
    /// `at` says which policy it was that failed.
    async fn write(&self, tx: &mut Tx, import: &Import, at: &AtomicUsize) -> Result<(), Fault> {
        if let Some(new) = &import.settings {
            settings::save(tx, new).await?;
        }
        for new in &import.accounts {
            self.add_account(tx, new).await?;
        }
        for (index, policy) in &import.policies {
            at.store(*index, Ordering::Relaxed);
            match policy {
                PolicyImport::New(new) => self.insert_policy(tx, new).await?,
                PolicyImport::Version(new) => self.insert_version(tx, new).await?,
            };
        }
        for limit in &import.limits {
            match limit {
                LimitImport::New(new) => limits::insert(tx, new).await?,
                LimitImport::Change(change) => self.change(tx, change).await?,
            }
        }
        Ok(())
    }
}

impl ConfigurationStore for Store {
    fn configuration(&self) -> Reading<'_, StoredConfiguration> {
        Box::pin(async {
            let load = async { load(&mut self.db.snapshot().await?).await };
            Ok(load.await?)
        })
    }

    fn import(&self, import: Import, apply: bool) -> Changing<'_, Result<(), RejectedPolicy>> {
        Box::pin(async move {
            let at = AtomicUsize::new(0);
            let done: Result<(), Fault> = audited!(self, &import.audit, |tx| {
                self.write(tx, &import, &at).await?;
                if apply {
                    End::Commit(())
                } else {
                    End::Rollback(())
                }
            });
            match done {
                Err(Fault::Policy(problems)) => Ok(Err(RejectedPolicy {
                    index: at.into_inner(),
                    problems,
                })),
                other => Ok(Ok(other?)),
            }
        })
    }
}
