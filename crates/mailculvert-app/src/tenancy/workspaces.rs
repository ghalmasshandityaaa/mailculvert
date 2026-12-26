//! Creating, renaming and archiving workspaces and projects.

use mailculvert_domain::{
    error::ErrorCode,
    id::{ProjectId, WorkspaceId},
    permission::{Scope, ScopeColumns},
    routing::AccountKind,
    submission::{Environment, TenantScope},
};
use serde_json::{Value, json};

use super::{Archival, NewProject, Tenancy, WaitingMail, Workspace};
use crate::{
    admin::{DefaultPolicy, Project, Subject, default_policy, parse_name, projects_around},
    identity::{Caller, FieldError, Proof, Refusal, random, right},
};

/// Messages in one step of a cancellation.
const CANCEL_BATCH: u32 = 200;

fn check(name: String, environments: Option<&[Environment]>) -> Result<super::Name, Refusal> {
    let mut errors = Vec::new();
    let name = parse_name(name, &mut errors);
    if environments.is_some_and(<[_]>::is_empty) {
        errors.push(FieldError::new(
            "environments",
            "required",
            "A project uses at least one environment.",
        ));
    }
    match name {
        Some(name) if errors.is_empty() => Ok(name),
        _ => Err(Refusal::Invalid(errors)),
    }
}

/// Each once, in the usual order.
fn in_order(environments: &[Environment]) -> Vec<Environment> {
    let all = Environment::ALL.iter().copied();
    all.filter(|one| environments.contains(one)).collect()
}

fn described(project: &Project) -> Value {
    json!({ "name": project.name, "environments": project.environments })
}

impl Tenancy {
    /// The workspaces in which the caller has any grant. Like the list of projects, it needs no permission.
    pub async fn workspaces(
        &self,
        caller: &Caller,
        after: Option<WorkspaceId>,
        limit: u32,
    ) -> Result<Vec<Workspace>, Refusal> {
        let around = caller.visible().into_iter().map(|scope| {
            let workspace = ScopeColumns::from(scope).workspace;
            workspace.map_or(Scope::Instance, |workspace| Scope::Workspace { workspace })
        });
        let around: Vec<_> = around.collect();
        Ok(self.store.workspaces(&around, after, limit).await?)
    }

    async fn workspace(&self, id: WorkspaceId) -> Result<Workspace, Refusal> {
        let workspace = self.store.workspace(id).await?;
        workspace.ok_or(ErrorCode::NotFound.into())
    }

    /// The proof is for the instance.
    pub async fn create_workspace(
        &self,
        proof: Proof<'_, right::SettingsManage>,
        name: String,
    ) -> Result<Workspace, Refusal> {
        let name = check(name, None)?;
        let now = proof.caller().now();
        let id = WorkspaceId::new(now, random(&*self.entropy));
        let change = (None, Some(json!({ "name": name })));
        let audit = self.audit(&proof, "workspace.create", &id, change);
        self.store.create_workspace(id, name, now, audit).await?;
        tracing::info!(event = "workspace.created", workspace = %id);
        self.workspace(id).await
    }

    /// The proof is for the workspace.
    pub async fn rename_workspace(
        &self,
        proof: Proof<'_, right::ProjectManage>,
        id: WorkspaceId,
        version: i64,
        name: String,
    ) -> Result<Workspace, Refusal> {
        let name = check(name, None)?;
        let old = self.workspace(id).await?;
        let change = (
            Some(json!({ "name": old.name })),
            Some(json!({ "name": name })),
        );
        let audit = self.audit(&proof, "workspace.rename", &id, change);
        let renamed = self.store.rename_workspace(id, version, name, audit);
        renamed.await?;
        self.workspace(id).await
    }

    /// The proof is for the instance, because only its administrators create workspaces.
    pub async fn archive_workspace(
        &self,
        proof: Proof<'_, right::SettingsManage>,
        workspace: WorkspaceId,
        waiting: WaitingMail,
        acknowledge_last: bool,
    ) -> Result<Workspace, Refusal> {
        let before = self.workspace(workspace).await?.archived_at;
        let scope = Scope::Workspace { workspace };
        let order = (waiting, acknowledge_last);
        self.archive(&proof, scope, &workspace, before.is_some(), order)
            .await?;
        self.workspace(workspace).await
    }

    pub async fn unarchive_workspace(
        &self,
        proof: Proof<'_, right::SettingsManage>,
        workspace: WorkspaceId,
    ) -> Result<Workspace, Refusal> {
        self.workspace(workspace).await?;
        self.unarchive(&proof, Scope::Workspace { workspace }, &workspace)
            .await?;
        self.workspace(workspace).await
    }

    /// Where the project lies, for the check that comes next. `not_found` outside of the caller's scopes.
    pub async fn locate_project(&self, caller: &Caller, id: ProjectId) -> Result<Scope, Refusal> {
        let project = self.store.project(&projects_around(caller), id).await?;
        let project = project.ok_or(ErrorCode::NotFound)?;
        Ok(Scope::Project {
            workspace: project.workspace,
            project: id,
        })
    }

    async fn project_in(&self, scope: Scope, id: ProjectId) -> Result<Project, Refusal> {
        let project = self.store.project(&[scope], id).await?;
        project.ok_or(ErrorCode::NotFound.into())
    }

    /// The proof is for the workspace.
    pub async fn create_project(
        &self,
        proof: Proof<'_, right::ProjectManage>,
        workspace: WorkspaceId,
        name: String,
        environments: &[Environment],
    ) -> Result<Project, Refusal> {
        let name = check(name, Some(environments))?;
        let caller = proof.caller();
        let id = ProjectId::new(caller.now(), random(&*self.entropy));
        let new = NewProject {
            id,
            workspace,
            name,
            environments: in_order(environments),
            policies: self.first_policies(caller, workspace, id).await?,
            now: caller.now(),
        };
        let created = json!({ "name": new.name, "environments": new.environments });
        let audit = self.audit(&proof, "project.create", &id, (None, Some(created)));
        self.store.create_project(new, audit).await?;
        tracing::info!(event = "project.created", project = %id);
        self.project_in(proof.scope(), id).await
    }

    /// For all environments, also those that are not in use yet. A capture-only account never gets
    /// production mail.
    async fn first_policies(
        &self,
        caller: &Caller,
        workspace: WorkspaceId,
        project: ProjectId,
    ) -> Result<Vec<DefaultPolicy>, Refusal> {
        let accounts = self.store.sending_accounts(workspace).await?;
        let all = Environment::ALL.iter().filter_map(|environment| {
            let fits =
                |kind| kind != AccountKind::CaptureOnly || *environment != Environment::Production;
            let account = accounts.iter().find(|(_, kind)| fits(*kind))?;
            let tenant = TenantScope {
                workspace,
                project,
                environment: *environment,
            };
            Some(default_policy(*account, tenant, caller, &*self.entropy))
        });
        all.collect()
    }

    /// The proof is for the project.
    pub async fn change_project(
        &self,
        proof: Proof<'_, right::ProjectManage>,
        id: ProjectId,
        version: i64,
        name: String,
        environments: &[Environment],
    ) -> Result<Project, Refusal> {
        let name = check(name, Some(environments))?;
        let environments = in_order(environments);
        let old = self.project_in(proof.scope(), id).await?;
        let after = json!({ "name": name, "environments": environments });
        let change = (Some(described(&old)), Some(after));
        let audit = self.audit(&proof, "project.change", &id, change);
        let changed = self
            .store
            .change_project(id, version, name, environments, audit);
        changed.await?;
        tracing::info!(event = "project.changed", project = %id);
        self.project_in(proof.scope(), id).await
    }

    pub async fn archive_project(
        &self,
        proof: Proof<'_, right::ProjectManage>,
        id: ProjectId,
        waiting: WaitingMail,
        acknowledge_last: bool,
    ) -> Result<Project, Refusal> {
        let scope = proof.scope();
        let before = self.project_in(scope, id).await?.archived_at;
        let order = (waiting, acknowledge_last);
        self.archive(&proof, scope, &id, before.is_some(), order)
            .await?;
        self.project_in(scope, id).await
    }

    pub async fn unarchive_project(
        &self,
        proof: Proof<'_, right::ProjectManage>,
        id: ProjectId,
    ) -> Result<Project, Refusal> {
        self.unarchive(&proof, proof.scope(), &id).await?;
        self.project_in(proof.scope(), id).await
    }

    async fn archive<R>(
        &self,
        proof: &Proof<'_, R>,
        scope: Scope,
        resource: &(dyn ToString + Sync),
        was_archived: bool,
        (waiting, acknowledge_last): (WaitingMail, bool),
    ) -> Result<(), Refusal>
    where
        R: Sync,
    {
        let now = proof.caller().now();
        let waiting_mail = match waiting {
            WaitingMail::Send => "send",
            WaitingMail::Cancel => "cancel",
        };
        let after = json!({
            "archived": true,
            "waiting_mail": waiting_mail,
            "acknowledged_last_project": acknowledge_last,
        });
        let action = match scope {
            Scope::Workspace { .. } => "workspace.archive",
            _ => "project.archive",
        };
        let before = json!({ "archived": was_archived });
        let audit = self.audit(proof, action, resource, (Some(before), Some(after)));
        let archival = Archival {
            scope,
            waiting,
            acknowledge_last,
            now,
        };
        self.store.archive(archival, audit).await?;
        tracing::info!(event = "tenancy.archived", ?scope, waiting_mail);
        if waiting == WaitingMail::Cancel {
            // The upkeep goes on with the rest when this request ends early.
            loop {
                match self.store.cancel_archived(now, CANCEL_BATCH).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) => {
                        tracing::warn!(event = "tenancy.cancellation_postponed", %error);
                        break;
                    }
                }
            }
        }
        self.changes.publish(scope, Subject::Queue);
        self.changes.publish(scope, Subject::Inputs);
        Ok(())
    }

    async fn unarchive<R>(
        &self,
        proof: &Proof<'_, R>,
        scope: Scope,
        resource: &(dyn ToString + Sync),
    ) -> Result<(), Refusal>
    where
        R: Sync,
    {
        let action = match scope {
            Scope::Workspace { .. } => "workspace.unarchive",
            _ => "project.unarchive",
        };
        let change = (
            Some(json!({ "archived": true })),
            Some(json!({ "archived": false })),
        );
        let audit = self.audit(proof, action, resource, change);
        self.store.unarchive(scope, audit).await?;
        tracing::info!(event = "tenancy.unarchived", ?scope);
        self.changes.publish(scope, Subject::Queue);
        self.changes.publish(scope, Subject::Inputs);
        Ok(())
    }
}
