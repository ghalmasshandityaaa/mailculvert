//! What operators configure: rules, channels and maintenance windows.

use std::collections::HashMap;

use mailculvert_app::admin::ALLOW_INTERNAL;
use mailculvert_domain::{
    id::{AlertChannelId, AlertRuleId, UserId, WorkspaceId},
    permission::{BuiltinRole, Grant, Permission, Principal, Role, Scope},
    rules::Name,
    submission::{DomainName, EmailAddress},
    time::Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    channel::ChannelKind,
    facts::Viewer,
    maintenance::Maintenance,
    rule::{Rule, default_rules},
};

/// A role by name, because grants carry no role ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleChoice {
    Builtin(BuiltinRole),
    Custom {
        workspace: Option<WorkspaceId>,
        name: String,
    },
}

impl RoleChoice {
    fn matches(&self, role: &Role) -> bool {
        match (self, role) {
            (Self::Builtin(wanted), Role::Builtin(role)) => wanted == role,
            (Self::Custom { workspace, name }, Role::Custom(role)) => {
                let home =
                    workspace.map_or(Scope::Instance, |workspace| Scope::Workspace { workspace });
                role.name() == name && role.scope() == home
            }
            _ => false,
        }
    }
}

/// Who hears of an incident.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// Everybody who may see the incident, in the dashboard.
    InApp,
    /// The one place that the channel leads to.
    Channel { channel: AlertChannelId },
    /// One address, through an email channel.
    Contact {
        channel: AlertChannelId,
        address: EmailAddress,
    },
    /// Whoever holds the role where the subject lies, through an email channel.
    Members {
        channel: AlertChannelId,
        role: RoleChoice,
    },
}

impl Target {
    pub const fn channel(&self) -> Option<AlertChannelId> {
        match self {
            Self::InApp => None,
            Self::Channel { channel }
            | Self::Contact { channel, .. }
            | Self::Members { channel, .. } => Some(*channel),
        }
    }
}

/// Holds no secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Channel {
    pub id: AlertChannelId,
    /// Rules of exactly this scope can use it.
    pub scope: Scope,
    pub kind: ChannelKind,
    pub name: Name,
    pub settings: Map<String, Value>,
    /// Names only.
    pub secrets_set: Vec<String>,
}

impl Channel {
    /// For the audit trail: names of settings, not their values.
    pub(crate) fn audited(&self) -> Value {
        json!({
            "kind": self.kind,
            "name": self.name,
            "settings": self.settings.keys().collect::<Vec<_>>(),
            "secrets_set": self.secrets_set,
            ALLOW_INTERNAL: self.settings.contains_key(ALLOW_INTERNAL),
        })
    }
}

/// Everything at once, for the whole installation. Contacts are addresses, so its serialized form belongs in
/// encrypted storage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Configuration {
    /// Rises with every change.
    pub version: i64,
    pub rules: Vec<Rule>,
    pub channels: Vec<Channel>,
    pub windows: Vec<Maintenance>,
}

/// A new installation.
impl Default for Configuration {
    fn default() -> Self {
        Self {
            version: 0,
            rules: default_rules(),
            channels: Vec::new(),
            windows: Vec::new(),
        }
    }
}

/// How a sending account of the gateway signs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendingServer {
    pub host: String,
    pub username: Option<String>,
}

/// A configuration that may stay silent when it matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Concern {
    /// The rule is about delivery, and outside of the dashboard only the gateway's own mail tells of it.
    /// Without `in_app` nothing else does, and such a rule cannot be saved.
    OnlyThroughGateway { rule: AlertRuleId, in_app: bool },
    /// The channel uses the server of a sending account, or the gateway itself.
    SharesDelivery { channel: AlertChannelId },
}

impl Configuration {
    pub(crate) fn channel(&self, id: AlertChannelId) -> Option<&Channel> {
        self.channels.iter().find(|channel| channel.id == id)
    }

    /// `hello` is the public host name of the gateway.
    pub(crate) fn concerns(&self, servers: &[SendingServer], hello: &DomainName) -> Vec<Concern> {
        let kinds: HashMap<_, _> = self.channels.iter().map(|c| (c.id, c.kind)).collect();
        let is_gateway = |target: &Target| {
            target.channel().and_then(|id| kinds.get(&id)) == Some(&ChannelKind::Gateway)
        };
        let rules = self.rules.iter().filter_map(|rule| {
            if !rule.enabled || !rule.condition.kind().affects_delivery() {
                return None;
            }
            // An independent escalation comes late, so the first notice counts alone.
            let mut outside = rule
                .notify
                .iter()
                .filter(|t| t.channel().is_some())
                .peekable();
            outside.peek()?;
            outside
                .all(is_gateway)
                .then(|| Concern::OnlyThroughGateway {
                    rule: rule.id,
                    in_app: rule.notify.contains(&Target::InApp),
                })
        });
        let shared = self.channels.iter().filter_map(|channel| {
            if channel.kind != ChannelKind::Smtp {
                return None;
            }
            let text = |name| channel.settings.get(name).and_then(Value::as_str);
            let host = text("host")?.trim_end_matches('.');
            let is_ours = host.eq_ignore_ascii_case(hello.as_str());
            let is_account = servers.iter().any(|server| {
                host.eq_ignore_ascii_case(server.host.trim_end_matches('.'))
                    && server.username.as_deref() == text("username")
            });
            (is_ours || is_account).then_some(Concern::SharesDelivery {
                channel: channel.id,
            })
        });
        rules.chain(shared).collect()
    }
}

/// A user who can sign in, with the grants that count without a second factor if there is none, also expired
/// ones.
#[derive(Clone, Debug)]
pub struct Member {
    pub user: UserId,
    pub address: EmailAddress,
    pub grants: Vec<Grant>,
}

impl Member {
    /// What the member sees through grants in force: all of them, or those with one role.
    pub(crate) fn viewer(&self, role: Option<&RoleChoice>, now: Timestamp) -> Viewer {
        let own = Principal::User(self.user);
        let in_force = self.grants.iter().filter(|grant| {
            grant.principal() == own
                && grant.expires_at().is_none_or(|end| now < end)
                && role.is_none_or(|role| role.matches(grant.role()))
        });
        Viewer::of(in_force)
    }

    pub(crate) fn holds(&self, permission: Permission, scope: Scope, now: Timestamp) -> bool {
        let held = self.viewer(None, now).0;
        held.iter()
            .any(|(outer, held)| held.contains(permission) && outer.contains(scope))
    }
}
