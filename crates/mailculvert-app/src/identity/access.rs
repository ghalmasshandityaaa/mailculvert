//! The one path to a permission. Use cases take a [`Proof`] or a [`Reach`], and only [`Caller`]
//! makes them, so a use case cannot be called without the check.

use std::{marker::PhantomData, net::IpAddr, sync::Arc, time::Duration};

use mailculvert_domain::{
    error::{DomainError, ErrorCode},
    id::RequestId,
    permission::{Denied, Grant, Permission, Principal, Scope, authorize},
    time::Timestamp,
};

use super::Refusal;

/// A permission as a type.
pub trait Right {
    const PERMISSION: Permission;
}

macro_rules! rights {
    ($($name:ident)+) => {
        pub mod right {
            use super::{Permission, Right};
            $(
                #[derive(Clone, Copy, Debug)]
                pub struct $name;
                impl Right for $name {
                    const PERMISSION: Permission = Permission::$name;
                }
            )+
        }
    };
}

rights! {
    MessageRead
    MessageReadSensitive
    MessageSubmit
    MessageTest
    ClassHighPriority
    ProviderRead
    ProviderManage
    CredentialManage
    SettingsManage
    MessageReplay
    MessageResolveUnknown
    QueueControl
    RouteRead
    RouteManage
    QuotaRead
    QuotaManage
}

/// One authenticated request: who asks, what they were granted, from where and when.
#[derive(Clone, Debug)]
pub struct Caller {
    pub(super) principal: Principal,
    pub(super) grants: Arc<[Grant]>,
    pub(super) request: RequestId,
    pub(super) source: IpAddr,
    pub(super) verified_at: Option<Timestamp>,
    pub(super) now: Timestamp,
}

/// The caller holds `R` on all of [`Proof::scope`].
#[derive(Debug)]
pub struct Proof<'a, R> {
    caller: &'a Caller,
    scope: Scope,
    right: PhantomData<R>,
}

/// The caller holds `R` on each of [`Reach::scopes`], of which there is at least one.
#[derive(Debug)]
pub struct Reach<'a, R> {
    caller: &'a Caller,
    scopes: Vec<Scope>,
    right: PhantomData<R>,
}

impl Caller {
    pub(crate) fn new(
        principal: Principal,
        grants: Arc<[Grant]>,
        request: RequestId,
        source: IpAddr,
        now: Timestamp,
    ) -> Self {
        Self {
            principal,
            grants,
            request,
            source,
            verified_at: None,
            now,
        }
    }

    pub const fn principal(&self) -> Principal {
        self.principal
    }

    pub const fn request(&self) -> RequestId {
        self.request
    }

    pub const fn source(&self) -> IpAddr {
        self.source
    }

    pub const fn now(&self) -> Timestamp {
        self.now
    }

    /// The same caller at a later time, for a response that stays open.
    pub fn at(&self, now: Timestamp) -> Self {
        Self {
            now,
            ..self.clone()
        }
    }

    /// Grants that are in force.
    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants
            .iter()
            .filter(|g| g.principal() == self.principal)
            .filter(|g| g.expires_at().is_none_or(|end| self.now < end))
    }

    /// Everywhere the caller has any permission. For finding a resource, before the check whether
    /// the caller may act on it: outside of these it does not exist, inside it may be refused.
    pub(crate) fn visible(&self) -> Vec<Scope> {
        self.grants().map(Grant::scope).collect()
    }

    /// Whether there is any scope where the caller holds the permission.
    pub fn holds(&self, permission: Permission) -> bool {
        self.visible()
            .into_iter()
            .any(|scope| self.check(permission, scope).is_ok())
    }

    fn check(&self, permission: Permission, scope: Scope) -> Result<(), Denied> {
        authorize(self.principal, &self.grants, permission, scope, self.now).map(|_| ())
    }

    /// Outside the caller's scopes a resource does not exist. The instance is no such secret.
    fn refusal(denied: Denied, scope: Scope) -> DomainError {
        match scope {
            Scope::Instance => ErrorCode::PermissionDenied.into(),
            _ => ErrorCode::from(denied).into(),
        }
    }

    /// For one resource or one scope to act in. Take the scope from the stored row.
    pub fn authorize<R: Right>(&self, _: R, scope: Scope) -> Result<Proof<'_, R>, DomainError> {
        self.check(R::PERMISSION, scope)
            .map_err(|denied| Self::refusal(denied, scope))?;
        Ok(Proof {
            caller: self,
            scope,
            right: PhantomData,
        })
    }

    /// For a list: the parts of `within` where the caller holds the right.
    pub fn reach<R: Right>(&self, _: R, within: Scope) -> Result<Reach<'_, R>, DomainError> {
        let mut refused = match self.check(R::PERMISSION, within) {
            Ok(()) => {
                return Ok(Reach {
                    caller: self,
                    scopes: vec![within],
                    right: PhantomData,
                });
            }
            Err(denied) => denied,
        };
        let mut scopes = Vec::new();
        for scope in self.visible() {
            if !within.contains(scope) {
                continue;
            }
            match self.check(R::PERMISSION, scope) {
                Ok(()) => scopes.push(scope),
                Err(denied) => refused = denied,
            }
        }
        if scopes.is_empty() {
            return Err(Self::refusal(refused, within));
        }
        Ok(Reach {
            caller: self,
            scopes,
            right: PhantomData,
        })
    }

    /// For actions that a stolen session alone must not allow.
    pub fn verified_within(&self, period: Duration) -> Result<(), Refusal> {
        match self.verified_at {
            Some(at) if self.now.since(at) < period => Ok(()),
            _ => Err(Refusal::VerificationRequired),
        }
    }
}

impl<'a, R> Proof<'a, R> {
    pub const fn caller(&self) -> &'a Caller {
        self.caller
    }

    pub const fn scope(&self) -> Scope {
        self.scope
    }
}

impl<'a, R> Reach<'a, R> {
    pub const fn caller(&self) -> &'a Caller {
        self.caller
    }

    pub fn scopes(&self) -> &[Scope] {
        &self.scopes
    }
}

#[cfg(test)]
mod tests {
    use mailculvert_domain::{
        id::{ProjectId, UserId, WorkspaceId},
        permission::{BuiltinRole, Role},
    };

    use super::*;

    const NOW: Timestamp = Timestamp::from_micros(1_000);

    fn workspace(n: u8) -> Scope {
        Scope::Workspace {
            workspace: WorkspaceId::new(NOW, [n; 10]),
        }
    }

    fn project(n: u8) -> Scope {
        Scope::Project {
            workspace: WorkspaceId::new(NOW, [n; 10]),
            project: ProjectId::new(NOW, [n; 10]),
        }
    }

    fn caller(grants: &[(BuiltinRole, Scope, Option<i64>)]) -> Caller {
        let principal = Principal::User(UserId::new(NOW, [1; 10]));
        let grants = grants.iter().map(|(role, scope, end)| {
            let end = end.map(Timestamp::from_micros);
            Grant::new(principal, Role::Builtin(*role), *scope, end).unwrap()
        });
        Caller::new(
            principal,
            grants.collect(),
            RequestId::new(NOW, [1; 10]),
            [127, 0, 0, 1].into(),
            NOW,
        )
    }

    #[test]
    fn a_proof_exists_only_inside_a_granting_scope() {
        let caller = caller(&[(BuiltinRole::Viewer, workspace(1), None)]);
        assert!(caller.authorize(right::MessageRead, project(1)).is_ok());
        let code = |result: Result<Proof<'_, right::CredentialManage>, DomainError>| {
            result.unwrap_err().code()
        };
        assert_eq!(
            code(caller.authorize(right::CredentialManage, project(1))),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            code(caller.authorize(right::CredentialManage, project(2))),
            ErrorCode::NotFound
        );
    }

    #[test]
    fn a_list_covers_only_scopes_with_the_right() {
        let caller = caller(&[
            (BuiltinRole::Developer, project(1), None),
            (BuiltinRole::Viewer, workspace(2), None),
            (BuiltinRole::Developer, project(3), Some(1_000)),
        ]);
        let all = caller
            .reach(right::CredentialManage, Scope::Instance)
            .unwrap();
        assert_eq!(all.scopes(), [project(1)]);
        let inside = caller.reach(right::MessageRead, workspace(1)).unwrap();
        assert_eq!(inside.scopes(), [project(1)]);
        let narrow = caller.reach(right::MessageRead, project(2)).unwrap();
        assert_eq!(narrow.scopes(), [project(2)]);
        for (within, code) in [
            (workspace(2), ErrorCode::PermissionDenied),
            (workspace(4), ErrorCode::NotFound),
            (project(3), ErrorCode::NotFound),
        ] {
            let refused = caller.reach(right::CredentialManage, within).unwrap_err();
            assert_eq!(refused.code(), code);
        }
    }

    #[test]
    fn an_expired_grant_ends_at_once() {
        let caller = caller(&[(BuiltinRole::Viewer, workspace(1), Some(2_000))]);
        assert!(caller.holds(Permission::MessageRead));
        let later = caller.at(Timestamp::from_micros(2_000));
        assert!(!later.holds(Permission::MessageRead));
        assert!(later.authorize(right::MessageRead, project(1)).is_err());
    }
}
