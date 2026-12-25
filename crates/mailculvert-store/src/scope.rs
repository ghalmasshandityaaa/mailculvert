//! The caller's scopes as a condition inside the SQL.

use mailculvert_domain::permission::{Resource, Scope};

use crate::dialect::{Arg, args};

/// The columns that say where a row belongs, as SQL expressions. `NULL` stands for a column the table
/// does not have; a scope that names it then matches no row, because a narrow scope does not cover a
/// wide row.
pub(crate) struct Place {
    pub workspace: &'static str,
    pub project: &'static str,
    pub environment: &'static str,
    /// The condition for a grant on one resource, with one argument.
    pub resource: fn(Resource) -> Option<&'static str>,
}

impl Place {
    /// True for rows inside at least one scope. No scopes match no rows.
    pub fn within(&self, scopes: &[Scope], arguments: &mut Vec<Arg<'_>>) -> String {
        let Self {
            workspace,
            project,
            environment,
            ..
        } = self;
        if scopes.contains(&Scope::Instance) {
            return "1 = 1".to_owned();
        }
        let mut any = Vec::with_capacity(scopes.len());
        for scope in scopes {
            let tenant = match *scope {
                Scope::Instance => continue,
                Scope::Workspace { workspace: id } => {
                    arguments.extend(args![id]);
                    any.push(format!("({workspace} = ?)"));
                    continue;
                }
                Scope::Project {
                    workspace: id,
                    project: project_id,
                } => {
                    arguments.extend(args![id, project_id]);
                    any.push(format!("({workspace} = ? AND {project} = ?)"));
                    continue;
                }
                Scope::Environment(tenant) | Scope::Resource { tenant, .. } => tenant,
            };
            let mut condition = format!("{workspace} = ? AND {project} = ? AND {environment} = ?");
            if let Scope::Resource { resource, .. } = scope {
                let Some(matches) = (self.resource)(*resource) else {
                    continue;
                };
                condition = format!("{condition} AND {matches}");
            }
            arguments.extend(args![
                tenant.workspace,
                tenant.project,
                tenant.environment.as_str()
            ]);
            if let Scope::Resource { resource, .. } = scope {
                arguments.extend(args![resource.to_string()]);
            }
            any.push(format!("({condition})"));
        }
        if any.is_empty() {
            "1 = 0".to_owned()
        } else {
            format!("({})", any.join(" OR "))
        }
    }
}
