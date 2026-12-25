use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::{ProjectId, WorkspaceId},
    permission::Scope,
    submission::{Environment, TenantScope},
    time::Timestamp,
};

use super::{Administration, Project, SetupProgress};
use crate::identity::{Caller, FieldError, Refusal, storage};

/// The next step of the first installation, once an administrator exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupState {
    NeedsAccount,
    NeedsCredential,
    NeedsTest,
    Complete,
}

impl From<SetupProgress> for SetupState {
    fn from(progress: SetupProgress) -> Self {
        if !progress.has_enabled_account {
            Self::NeedsAccount
        } else if !progress.has_credential {
            Self::NeedsCredential
        } else if !progress.has_message {
            Self::NeedsTest
        } else {
            Self::Complete
        }
    }
}

/// Everybody with a grant somewhere inside a project may know that project.
fn projects_around(caller: &Caller) -> Vec<Scope> {
    let widen = |scope| match scope {
        Scope::Environment(tenant) | Scope::Resource { tenant, .. } => Scope::Project {
            workspace: tenant.workspace,
            project: tenant.project,
        },
        wide => wide,
    };
    caller.visible().into_iter().map(widen).collect()
}

impl Administration {
    pub async fn setup_progress(&self, now: Timestamp) -> Result<SetupProgress, DomainError> {
        self.store.setup_progress(now).await.map_err(storage)
    }

    /// The projects in which the caller has any grant, each with the environments it reaches. Needs
    /// no permission of its own, because it shows only where the caller's grants are.
    pub async fn projects(
        &self,
        caller: &Caller,
        after: Option<ProjectId>,
        limit: u32,
    ) -> Result<Vec<(Project, Vec<Environment>)>, Refusal> {
        let scopes = projects_around(caller);
        let projects = self.store.projects(&scopes, after, limit).await?;
        let grants = caller.visible();
        let with_environments = projects.into_iter().map(|project| {
            let environments = [
                Environment::Development,
                Environment::Staging,
                Environment::Production,
            ];
            let reachable = environments.into_iter().filter(|environment| {
                let inner = Scope::Environment(TenantScope {
                    workspace: project.workspace,
                    project: project.id,
                    environment: *environment,
                });
                let touches = |scope: &Scope| scope.contains(inner) || inner.contains(*scope);
                grants.iter().any(touches)
            });
            let reachable = reachable.collect();
            (project, reachable)
        });
        Ok(with_environments.collect())
    }

    /// Adds the workspace to a project named in a request. A project outside the caller's scopes is
    /// `not_found`.
    pub async fn tenant(
        &self,
        caller: &Caller,
        project: ProjectId,
        environment: Environment,
    ) -> Result<TenantScope, Refusal> {
        let project = self.find_project(caller, project).await?;
        Ok(TenantScope {
            workspace: project.workspace,
            project: project.id,
            environment,
        })
    }

    async fn find_project(&self, caller: &Caller, id: ProjectId) -> Result<Project, Refusal> {
        let scopes = projects_around(caller);
        let project = self.store.project(&scopes, id).await?;
        project.ok_or(ErrorCode::NotFound.into())
    }

    /// The scope that a list is limited to.
    pub async fn filter_scope(
        &self,
        caller: &Caller,
        workspace: Option<WorkspaceId>,
        project: Option<ProjectId>,
        environment: Option<Environment>,
    ) -> Result<Scope, Refusal> {
        let Some(project) = project else {
            if environment.is_some() {
                return Err(Refusal::Invalid(vec![FieldError::new(
                    "environment",
                    "needs_project",
                    "An environment can be chosen only together with project_id.",
                )]));
            }
            return Ok(
                workspace.map_or(Scope::Instance, |workspace| Scope::Workspace { workspace })
            );
        };
        let project = self.find_project(caller, project).await?;
        if workspace.is_some_and(|workspace| workspace != project.workspace) {
            return Err(ErrorCode::NotFound.into());
        }
        Ok(match environment {
            None => Scope::Project {
                workspace: project.workspace,
                project: project.id,
            },
            Some(environment) => Scope::Environment(TenantScope {
                workspace: project.workspace,
                project: project.id,
                environment,
            }),
        })
    }
}
