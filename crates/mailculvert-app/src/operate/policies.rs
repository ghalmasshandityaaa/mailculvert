//! Routing policies: versions, activation, binding to project environments, and what differs between two
//! versions.

use mailculvert_domain::{
    error::ErrorCode,
    id::{PolicyId, WorkspaceId},
    permission::Scope,
    routing::{Policy, PolicyDocument, PolicyDraft},
    rules::{Issue, Name, Problems},
    submission::{Environment, TenantScope},
    time::Timestamp,
};
use serde_json::{Map, Value, json};

use super::Operations;
use crate::{
    admin::{Changing, Reading},
    identity::{AuditEntry, Caller, FieldError, Proof, Reach, Refusal, random, right},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRecord {
    pub id: PolicyId,
    pub workspace: WorkspaceId,
    pub name: String,
    /// Raised by every change, an activation included. Not a version of the document.
    pub edit: i64,
    pub active_version: u32,
    pub latest_version: u32,
    pub bindings: Vec<TenantScope>,
}

impl PolicyRecord {
    pub const fn scope(&self) -> Scope {
        Scope::Workspace {
            workspace: self.workspace,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyVersion {
    pub version: u32,
    pub created_by: String,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug)]
pub struct NewPolicy {
    pub id: PolicyId,
    pub workspace: WorkspaceId,
    pub name: Name,
    pub document: PolicyDocument,
    pub created_by: String,
    pub now: Timestamp,
}

/// The next version. It is active at once.
#[derive(Clone, Debug)]
pub struct NewVersion {
    /// The policy must lie in it.
    pub scope: Scope,
    pub id: PolicyId,
    /// What the change is based on.
    pub edit: i64,
    pub name: Option<Name>,
    pub document: PolicyDocument,
    pub created_by: String,
    pub now: Timestamp,
}

#[derive(Clone, Copy, Debug)]
pub struct Activation {
    pub scope: Scope,
    pub id: PolicyId,
    pub edit: i64,
    pub version: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct Binding {
    pub scope: Scope,
    pub id: PolicyId,
    pub tenant: TenantScope,
}

/// A change is checked with `Policy::validate` in its own transaction, against the accounts that the
/// workspace may use then and every environment that the policy is bound to then. What is wrong with it
/// comes back as `ChangeError::Policy`.
pub trait PolicyStore: Send + Sync + 'static {
    /// Policies of the scopes, and those bound to an environment inside of them.
    fn policies<'a>(
        &'a self,
        scopes: &'a [Scope],
        after: Option<PolicyId>,
        limit: u32,
    ) -> Reading<'a, Vec<PolicyRecord>>;
    fn policy<'a>(&'a self, scopes: &'a [Scope], id: PolicyId)
    -> Reading<'a, Option<PolicyRecord>>;
    /// Newest first. `None` when the policy is not visible.
    fn policy_versions<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: PolicyId,
        before: Option<u32>,
        limit: u32,
    ) -> Reading<'a, Option<Vec<PolicyVersion>>>;
    /// The active one when no version is named.
    fn policy_version<'a>(
        &'a self,
        scopes: &'a [Scope],
        id: PolicyId,
        version: Option<u32>,
    ) -> Reading<'a, Option<Policy>>;
    /// The check without a change.
    fn check_policy(
        &self,
        workspace: WorkspaceId,
        draft: PolicyDraft,
        environments: Vec<Environment>,
    ) -> Reading<'_, Result<Policy, Problems>>;
    fn create_policy(&self, new: NewPolicy, audit: AuditEntry) -> Changing<'_, PolicyRecord>;
    /// `Stale` when somebody else changed the policy since `edit`.
    fn save_policy(&self, new: NewVersion, audit: AuditEntry) -> Changing<'_, PolicyRecord>;
    fn activate_policy(
        &self,
        activation: Activation,
        audit: AuditEntry,
    ) -> Changing<'_, PolicyRecord>;
    /// Replaces the binding of that environment.
    fn bind_policy(&self, binding: Binding, audit: AuditEntry) -> Changing<'_, PolicyRecord>;
}

impl Operations {
    pub async fn policies(
        &self,
        reach: &Reach<'_, right::RouteRead>,
        after: Option<PolicyId>,
        limit: u32,
    ) -> Result<Vec<PolicyRecord>, Refusal> {
        Ok(self.store.policies(reach.scopes(), after, limit).await?)
    }

    pub async fn policy(
        &self,
        reach: &Reach<'_, right::RouteRead>,
        id: PolicyId,
    ) -> Result<PolicyRecord, Refusal> {
        let policy = self.store.policy(reach.scopes(), id).await?;
        policy.ok_or(ErrorCode::NotFound.into())
    }

    pub async fn policy_versions(
        &self,
        reach: &Reach<'_, right::RouteRead>,
        id: PolicyId,
        before: Option<u32>,
        limit: u32,
    ) -> Result<Vec<PolicyVersion>, Refusal> {
        let versions = self
            .store
            .policy_versions(reach.scopes(), id, before, limit);
        versions.await?.ok_or(ErrorCode::NotFound.into())
    }

    pub async fn policy_document(
        &self,
        reach: &Reach<'_, right::RouteRead>,
        id: PolicyId,
        version: Option<u32>,
    ) -> Result<Policy, Refusal> {
        let policy = self.store.policy_version(reach.scopes(), id, version);
        policy.await?.ok_or(ErrorCode::NotFound.into())
    }

    /// What changes from version `from` to version `to`.
    pub async fn compare_policies(
        &self,
        reach: &Reach<'_, right::RouteRead>,
        id: PolicyId,
        from: u32,
        to: u32,
    ) -> Result<Vec<Difference>, Refusal> {
        let document = async |version| {
            let policy = self.policy_document(reach, id, Some(version)).await?;
            let document = serde_json::to_value(PolicyDocument::from(policy));
            document.map_err(|_| Refusal::from(ErrorCode::Internal))
        };
        Ok(difference(&document(from).await?, &document(to).await?))
    }

    /// Where the policy lies, for the check that comes next.
    pub async fn locate_policy(&self, caller: &Caller, id: PolicyId) -> Result<Scope, Refusal> {
        let policy = self.store.policy(&caller.visible(), id).await?;
        Ok(policy.ok_or(ErrorCode::NotFound)?.scope())
    }

    pub async fn create_policy(
        &self,
        proof: Proof<'_, right::RouteManage>,
        name: String,
        document: PolicyDocument,
    ) -> Result<PolicyRecord, Refusal> {
        let Scope::Workspace { workspace } = proof.scope() else {
            return Err(ErrorCode::ValidationFailed.into());
        };
        let caller = proof.caller();
        let new = NewPolicy {
            id: PolicyId::new(caller.now(), random(&*self.entropy)),
            workspace,
            name: parse_name(name)?,
            document,
            created_by: caller.principal().to_string(),
            now: caller.now(),
        };
        let after = json!({ "name": new.name, "version": 1 });
        let audit = self.audit(
            &proof,
            "policy.create",
            new.id.to_string(),
            (None, Some(after)),
        );
        let created = self.store.create_policy(new, audit).await?;
        tracing::info!(event = "policy.created", policy = %created.id);
        Ok(created)
    }

    pub async fn save_policy(
        &self,
        proof: Proof<'_, right::RouteManage>,
        id: PolicyId,
        edit: i64,
        name: Option<String>,
        document: PolicyDocument,
    ) -> Result<PolicyRecord, Refusal> {
        let caller = proof.caller();
        let name = name.map(parse_name).transpose()?;
        let (before, latest) = self.seen(&proof, id, edit).await?;
        let after = json!({ "name": name, "active_version": latest + 1 });
        let audit = self.audit(
            &proof,
            "policy.save",
            id.to_string(),
            (Some(before), Some(after)),
        );
        let new = NewVersion {
            scope: proof.scope(),
            id,
            edit,
            name,
            document,
            created_by: caller.principal().to_string(),
            now: caller.now(),
        };
        let saved = self.store.save_policy(new, audit).await?;
        tracing::info!(event = "policy.saved", policy = %id, version = saved.active_version);
        self.engine.announce(None);
        Ok(saved)
    }

    pub async fn activate_policy(
        &self,
        proof: Proof<'_, right::RouteManage>,
        id: PolicyId,
        edit: i64,
        version: u32,
    ) -> Result<PolicyRecord, Refusal> {
        let (before, _) = self.seen(&proof, id, edit).await?;
        let after = json!({ "active_version": version });
        let audit = self.audit(
            &proof,
            "policy.activate",
            id.to_string(),
            (Some(before), Some(after)),
        );
        let activation = Activation {
            scope: proof.scope(),
            id,
            edit,
            version,
        };
        let policy = self.store.activate_policy(activation, audit).await?;
        tracing::info!(event = "policy.activated", policy = %id, version);
        self.engine.announce(None);
        Ok(policy)
    }

    /// `tenant` must lie in the workspace of the policy.
    pub async fn bind_policy(
        &self,
        proof: Proof<'_, right::RouteManage>,
        id: PolicyId,
        tenant: TenantScope,
    ) -> Result<PolicyRecord, Refusal> {
        if !proof.scope().contains(Scope::Environment(tenant)) {
            return Err(ErrorCode::NotFound.into());
        }
        let after = json!({ "project": tenant.project, "environment": tenant.environment });
        let audit = AuditEntry::by(
            proof.caller(),
            &*self.entropy,
            Scope::Environment(tenant),
            "policy.bind",
            id.to_string(),
            (None, Some(after)),
        );
        let binding = Binding {
            scope: proof.scope(),
            id,
            tenant,
        };
        let policy = self.store.bind_policy(binding, audit).await?;
        tracing::info!(event = "policy.bound", policy = %id, project = %tenant.project);
        self.engine.announce(None);
        Ok(policy)
    }

    /// For the audit entry: the state before, and the latest version. The store compares `edit` again.
    async fn seen(
        &self,
        proof: &Proof<'_, right::RouteManage>,
        id: PolicyId,
        edit: i64,
    ) -> Result<(Value, u32), Refusal> {
        let policy = self.store.policy(&[proof.scope()], id).await?;
        let policy = policy.ok_or(ErrorCode::NotFound)?;
        if policy.edit != edit {
            return Err(Refusal::Stale);
        }
        let before = json!({ "name": policy.name, "active_version": policy.active_version });
        Ok((before, policy.latest_version))
    }
}

fn parse_name(text: String) -> Result<Name, Refusal> {
    let mut errors = Vec::new();
    crate::admin::parse_name(text, &mut errors).ok_or(Refusal::Invalid(errors))
}

/// Every finding with its place in the document.
pub(crate) fn invalid_policy(problems: Problems) -> Refusal {
    let errors = problems.0.into_iter().map(|problem| {
        let (code, message) = (problem.issue.as_str(), explain(problem.issue));
        FieldError::new(problem.at, code, message)
    });
    Refusal::Invalid(errors.collect())
}

const fn explain(issue: Issue) -> &'static str {
    match issue {
        Issue::TooManyRules => "A policy has at most 200 rules.",
        Issue::TooDeep => "Conditions are nested too deep.",
        Issue::TooManyConditions => "A rule has at most 100 conditions.",
        Issue::EmptyGroup => "This group has no conditions.",
        Issue::PercentOutOfRange => "This is a number from 1 to 100.",
        Issue::EmptyTimeRange => "Start and end are the same.",
        Issue::NoWeekdays => "Name at least one day.",
        Issue::NeverMatches => "This condition can never hold.",
        Issue::ShadowedRule => "An earlier rule without a condition always wins.",
        Issue::UnknownPool => "There is no such pool in this policy.",
        Issue::UnknownAccount => "The workspace may not use this account, or it does not exist.",
        Issue::TooManyPools => "A policy has at most 100 pools.",
        Issue::TooManyMembers => "A pool has at most 200 members.",
        Issue::DuplicatePool => "Another pool has the same identifier.",
        Issue::EmptyPool => "The pool has no members.",
        Issue::DuplicateMember => "This is already a member of the pool.",
        Issue::ZeroTotalWeight => "At least one member needs a weight above 0.",
        Issue::MixedCurrencies => "This strategy needs all prices in one currency.",
        Issue::DuplicateFallback => "This fallback is already listed.",
        Issue::FallbackWithoutOutcome => "Name the outcomes that open this fallback.",
        Issue::OutcomeForbidsFallback => {
            "A fallback after this outcome could send a message twice or get around a refusal."
        }
        Issue::Cycle => "The pools refer to each other in a circle.",
        Issue::NestedTooDeep => "Pools are nested too deep.",
        Issue::UnreachablePool => "No rule leads to this pool.",
        Issue::CaptureOnlyInProduction => {
            "This account only captures mail and cannot be used in production."
        }
    }
}

// Differences -----------------------------------------------------------------------

/// One place where two documents differ. A side is `None` where the document has nothing there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    /// Such as `pools[pol_1].members[acc_2].weight`.
    pub path: String,
    pub before: Option<Value>,
    pub after: Option<Value>,
}

/// Pools, members and fallbacks are compared by what they name, so that moving one does not make all
/// others look changed. The order of rules decides, so rules are compared by position.
pub fn difference(before: &Value, after: &Value) -> Vec<Difference> {
    let mut found = Vec::new();
    compare("", Some(before), Some(after), &mut found);
    found
}

fn compare(path: &str, before: Option<&Value>, after: Option<&Value>, found: &mut Vec<Difference>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(Value::Object(old)), Some(Value::Object(new))) => {
            let names = old
                .keys()
                .chain(new.keys().filter(|k| !old.contains_key(*k)));
            for name in names {
                let dot = if path.is_empty() { "" } else { "." };
                compare(
                    &format!("{path}{dot}{name}"),
                    old.get(name),
                    new.get(name),
                    found,
                );
            }
        }
        (Some(Value::Array(old)), Some(Value::Array(new))) => {
            let (Some(old_names), Some(new_names)) = (names(old), names(new)) else {
                for i in 0..old.len().max(new.len()) {
                    compare(&format!("{path}[{i}]"), old.get(i), new.get(i), found);
                }
                return;
            };
            let added = new_names.iter().filter(|name| !old_names.contains(name));
            for name in old_names.iter().chain(added) {
                let find = |names: &[&str], items: &[Value]| {
                    let position = names.iter().position(|other| other == name)?;
                    items.get(position).cloned()
                };
                let (old, new) = (find(&old_names, old), find(&new_names, new));
                compare(
                    &format!("{path}[{name}]"),
                    old.as_ref(),
                    new.as_ref(),
                    found,
                );
            }
        }
        _ => found.push(Difference {
            path: path.to_owned(),
            before: before.cloned(),
            after: after.cloned(),
        }),
    }
}

/// What each item is called, if all have a name and no two the same.
fn names(items: &[Value]) -> Option<Vec<&str>> {
    let name = |item: &Map<String, Value>| {
        ["id", "target", "pool"]
            .iter()
            .find(|k| item.contains_key(**k))
            .copied()
    };
    let names: Option<Vec<&str>> = items
        .iter()
        .map(|item| item.get(name(item.as_object()?)?)?.as_str())
        .collect();
    names.filter(|names| {
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.windows(2).all(|pair| pair[0] != pair[1])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_difference_names_the_smallest_place_that_changed() {
        let old = json!({
            "rules": [{ "name": "a", "action": "deny" }],
            "pools": [
                { "id": "pol_1", "members": [{ "target": "acc_1", "weight": 1 }, { "target": "acc_2", "weight": 1 }] },
                { "id": "pol_2", "members": [] },
            ],
            "limits": { "max_attempts": 5 },
        });
        let mut new = old.clone();
        assert_eq!(difference(&old, &new), []);
        // The order of members changes too, which the strategy may care about, but their numbers say it.
        new["pools"] = json!([
            { "id": "pol_3", "members": [] },
            { "id": "pol_1", "members": [{ "target": "acc_2", "weight": 3 }, { "target": "acc_1", "weight": 1 }] },
        ]);
        new["rules"][0]["action"] = json!("capture");
        let found = difference(&old, &new);
        let paths: Vec<_> = found.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "pools[pol_1].members[acc_2].weight",
                "pools[pol_2]",
                "pools[pol_3]",
                "rules[0].action"
            ]
        );
        assert_eq!(
            (&found[0].before, &found[0].after),
            (&Some(json!(1)), &Some(json!(3)))
        );
        assert!(found[1].after.is_none() && found[2].before.is_none());
    }
}
