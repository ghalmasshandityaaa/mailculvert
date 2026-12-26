//! What the management API does with alerts. As elsewhere, every use case checks the caller, and what
//! lies outside the caller's scopes does not exist.

use mailculvert_app::{
    admin::{ALLOW_INTERNAL, ChangeError, SecretChanges, SecretSettings, sort_secrets},
    identity::{Actor, AuditEntry, Caller, FieldError, RECENT, Refusal, Right, right},
    operate::Reason,
    sources::StoredSecrets,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::{AlertChannelId, AlertRuleId, AuditId, EventId, IncidentId, MaintenanceId, NoticeId},
    permission::{Permission, Scope},
    rules::Name,
    submission::EmailAddress,
    time::Timestamp,
};
use serde_json::{Map, Value, json};

use crate::{
    alerts::{Alerts, within},
    channel::{ChannelForm, ChannelKind, Settings, Trouble},
    config::{Channel, Concern, Configuration, Target},
    facts::{Subject, View, Viewer},
    incident::{EventKind, Incident, IncidentEvent, IncidentState},
    maintenance::Maintenance,
    notice::{Notice, NoticeKind, unnamed},
    rule::{ConditionKind, Rule, Severity},
    state::{Step, random},
    store::{ConfigurationChange, Delivery, IncidentCursor, IncidentFilter},
};

const MAX_TARGETS: usize = 20;
const WEEK: u32 = 7 * 86_400;
const SHORTEST_ESCALATION: u32 = 60;
const SHORTEST_REMINDER: u32 = 300;
const TRIES: usize = 3;

/// `alert.manage` as a type.
#[derive(Clone, Copy, Debug)]
pub struct AlertManage;

impl Right for AlertManage {
    const PERMISSION: Permission = Permission::AlertManage;
}

/// `incident.acknowledge` as a type.
#[derive(Clone, Copy, Debug)]
pub struct IncidentAcknowledge;

impl Right for IncidentAcknowledge {
    const PERMISSION: Permission = Permission::IncidentAcknowledge;
}

/// As the client sent it, not checked yet. Deliberately without `Debug`.
pub struct ChannelDraft {
    pub kind: ChannelKind,
    pub name: String,
    pub settings: Map<String, Value>,
    /// A stored one that is not named stays while the settings do.
    pub secrets: SecretChanges,
    pub allow_internal_destination: bool,
}

/// One part of a change. `Put` adds, or replaces what has the same ID.
pub enum AlertChange {
    PutRule(Box<Rule>),
    RemoveRule(AlertRuleId),
    PutChannel {
        id: AlertChannelId,
        /// Cannot change later.
        scope: Scope,
        draft: ChannelDraft,
    },
    /// Refused while a rule uses it.
    RemoveChannel(AlertChannelId),
    PutWindow(Box<Maintenance>),
    RemoveWindow(MaintenanceId),
}

/// The parts that the caller may manage.
#[derive(Clone, Debug)]
pub struct Overview {
    pub configuration: Configuration,
    pub concerns: Vec<Concern>,
}

/// An incident with what the caller may see of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentView {
    pub id: IncidentId,
    pub condition: ConditionKind,
    pub severity: Severity,
    pub state: IncidentState,
    /// Fixed words for something shared whose name the caller may not see. Then the three fields after it
    /// are `None`.
    pub name: String,
    pub subject: Option<Subject>,
    pub detail: Option<String>,
    pub rule: Option<String>,
    pub opened_at: Timestamp,
    pub acknowledged_at: Option<Timestamp>,
    pub escalated_at: Option<Timestamp>,
    pub resolved_at: Option<Timestamp>,
}

impl IncidentView {
    fn of(incident: &Incident, viewer: &Viewer) -> Option<Self> {
        let is_named = viewer.view(&incident.about)? == View::Named;
        let about = &incident.about;
        Some(Self {
            id: incident.id,
            condition: incident.condition,
            severity: incident.severity,
            state: incident.state,
            name: if is_named {
                about.name.clone()
            } else {
                unnamed(about).to_owned()
            },
            subject: is_named.then_some(about.subject),
            detail: is_named.then(|| incident.detail.clone()),
            rule: is_named.then(|| incident.rule_name.clone()),
            opened_at: incident.opened_at,
            acknowledged_at: incident.acknowledged_at,
            escalated_at: incident.escalated_at,
            resolved_at: incident.resolved_at,
        })
    }
}

#[derive(Clone, Debug)]
pub struct IncidentDetail {
    pub incident: IncidentView,
    /// Empty when the caller may not see the name.
    pub history: Vec<IncidentEvent>,
    /// What became of its notices. Only for those who manage alerts in the scope of the rule.
    pub deliveries: Vec<Delivery>,
}

#[derive(Clone, Debug)]
pub struct InAppView {
    /// For the next page, with `at`.
    pub group: EventId,
    pub at: Timestamp,
    pub kind: EventKind,
    /// Incidents that the caller may see.
    pub count: u64,
    /// One of them.
    pub example: IncidentView,
}

fn invalid(path: impl Into<String>, code: &'static str, message: &'static str) -> Refusal {
    Refusal::Invalid(vec![FieldError::new(path, code, message)])
}

/// Puts the position in the request in front of each path.
fn at(index: usize, errors: Vec<FieldError>) -> Refusal {
    let errors = errors.into_iter().map(|error| FieldError {
        path: format!("changes[{index}].{}", error.path),
        ..error
    });
    Refusal::Invalid(errors.collect())
}

fn put<T>(list: &mut Vec<T>, new: T, is_same: impl Fn(&T) -> bool) {
    match list.iter_mut().find(|item| is_same(item)) {
        Some(old) => *old = new,
        None => list.push(new),
    }
}

/// One audited part of a change.
struct Audited {
    scope: Scope,
    action: &'static str,
    resource: String,
    before: Option<Value>,
    after: Option<Value>,
}

impl Audited {
    fn put<T>(
        kind: (&'static str, &'static str),
        scope: Scope,
        id: impl ToString,
        (before, after): (Option<&T>, Option<&T>),
        describe: impl Fn(&T) -> Value,
    ) -> Self {
        Self {
            scope,
            action: if after.is_some() { kind.0 } else { kind.1 },
            resource: id.to_string(),
            before: before.map(&describe),
            after: after.map(&describe),
        }
    }
}

/// Contacts are addresses, which the audit trail must not hold.
fn describe_rule(rule: &Rule) -> Value {
    let target = |target: &Target| match target {
        Target::Contact { channel, .. } => json!({ "kind": "contact", "channel": channel }),
        other => json!(other),
    };
    json!({
        "name": rule.name, "enabled": rule.enabled, "severity": rule.severity,
        "condition": rule.condition, "hold_seconds": rule.hold_seconds,
        "clear_seconds": rule.clear_seconds,
        "notify": rule.notify.iter().map(target).collect::<Vec<_>>(),
        "escalate_after_seconds": rule.escalate_after_seconds,
        "escalate_to": rule.escalate_to.iter().map(target).collect::<Vec<_>>(),
        "remind_every_seconds": rule.remind_every_seconds,
    })
}

/// What is wrong with the rule itself.
fn check_rule(rule: &Rule) -> Vec<FieldError> {
    let mut errors = Vec::new();
    let mut invalid = |path: &str, message| errors.push(FieldError::new(path, "invalid", message));
    if !rule.condition.is_valid() {
        invalid("condition", "A threshold is zero or out of range.");
    }
    if rule.hold_seconds > WEEK {
        invalid("hold_seconds", "This is at most one week.");
    }
    if rule.clear_seconds > WEEK {
        invalid("clear_seconds", "This is at most one week.");
    }
    if rule.notify.is_empty() || rule.notify.len() > MAX_TARGETS {
        invalid("notify", "Name 1 to 20 targets.");
    }
    if rule.escalate_to.len() > MAX_TARGETS {
        invalid("escalate_to", "Name at most 20 targets.");
    }
    if rule.escalate_after_seconds.is_some() == rule.escalate_to.is_empty() {
        invalid(
            "escalate_after_seconds",
            "The time and the targets of an escalation belong together.",
        );
    }
    let is_in = |value: Option<u32>, shortest| value.is_none_or(|v| (shortest..=WEEK).contains(&v));
    if !is_in(rule.escalate_after_seconds, SHORTEST_ESCALATION) {
        invalid(
            "escalate_after_seconds",
            "This is between one minute and one week.",
        );
    }
    if !is_in(rule.remind_every_seconds, SHORTEST_REMINDER) {
        invalid(
            "remind_every_seconds",
            "This is between five minutes and one week.",
        );
    }
    errors
}

/// Whether every target of the rule fits its channel.
fn check_targets(rule: &Rule, configuration: &Configuration) -> bool {
    let mut targets = rule.notify.iter().chain(&rule.escalate_to);
    targets.all(|target| {
        let Some(id) = target.channel() else {
            return true;
        };
        let needs_email = !matches!(target, Target::Channel { .. });
        // A wider channel would let a tenant write into a room of others, a narrower one would show
        // them what they may not see.
        configuration
            .channel(id)
            .is_some_and(|c| c.scope == rule.scope && c.kind.is_email() == needs_email)
    })
}

impl Alerts {
    pub fn new_rule_id(&self, caller: &Caller) -> AlertRuleId {
        AlertRuleId::new(caller.now(), random(&*self.entropy))
    }

    pub fn new_channel_id(&self, caller: &Caller) -> AlertChannelId {
        AlertChannelId::new(caller.now(), random(&*self.entropy))
    }

    pub fn new_window_id(&self, caller: &Caller) -> MaintenanceId {
        MaintenanceId::new(caller.now(), random(&*self.entropy))
    }

    fn audit(&self, caller: &Caller, change: Audited) -> AuditEntry {
        AuditEntry {
            id: AuditId::new(caller.now(), random(&*self.entropy)),
            at: caller.now(),
            actor: Actor::Principal(caller.principal()),
            scope: change.scope,
            action: change.action,
            resource: change.resource,
            before: change.before,
            after: change.after,
            source: Some(caller.source()),
            request: Some(caller.request()),
        }
    }

    // Configuration ---------------------------------------------------------------------

    pub async fn overview(&self, caller: &Caller) -> Result<Overview, Refusal> {
        caller.reach(AlertManage, Scope::Instance)?;
        let configuration = within(self.store.configuration()).await?;
        let servers = within(self.store.sending_servers()).await?;
        let mut concerns = configuration.concerns(&servers, self.outbound.hello());
        let configuration = visible(configuration, caller);
        concerns.retain(|concern| match concern {
            Concern::OnlyThroughGateway { rule, .. } => {
                configuration.rules.iter().any(|r| r.id == *rule)
            }
            Concern::SharesDelivery { channel } => configuration.channel(*channel).is_some(),
        });
        Ok(Overview {
            configuration,
            concerns,
        })
    }

    /// Makes all changes or none. `version` is that of the configuration on which the caller decided.
    ///
    /// A change is refused when it leaves a rule about delivery with nothing but the gateway's own mail to
    /// tell of it, or an independent mail channel on the server of a sending account.
    pub async fn change(
        &self,
        caller: &Caller,
        version: i64,
        changes: Vec<AlertChange>,
    ) -> Result<Overview, Refusal> {
        let old = within(self.store.configuration()).await?;
        if old.version != version {
            return Err(Refusal::Stale);
        }
        let mut next = old.clone();
        let mut secrets = Vec::new();
        let mut removed = Vec::new();
        let mut audited = Vec::with_capacity(changes.len());
        for (index, change) in changes.into_iter().enumerate() {
            // Whoever changes something must be allowed to where it is and where it goes.
            let manage = |scope| caller.authorize(AlertManage, scope).map(|_| ());
            audited.push(match change {
                AlertChange::PutRule(rule) => {
                    manage(rule.scope)?;
                    let before = next.rules.iter().find(|r| r.id == rule.id).cloned();
                    before.as_ref().map_or(Ok(()), |old| manage(old.scope))?;
                    let errors = check_rule(&rule);
                    if !errors.is_empty() {
                        return Err(at(index, errors));
                    }
                    let entry = Audited::put(
                        ("alert.rule.save", "alert.rule.remove"),
                        rule.scope,
                        rule.id,
                        (before.as_ref(), Some(&rule)),
                        describe_rule,
                    );
                    let id = rule.id;
                    put(&mut next.rules, *rule, |other| other.id == id);
                    entry
                }
                AlertChange::RemoveRule(id) => {
                    let at = next.rules.iter().position(|rule| rule.id == id);
                    let at = at.ok_or(ErrorCode::NotFound)?;
                    manage(next.rules[at].scope)?;
                    let old = next.rules.remove(at);
                    Audited::put(
                        ("alert.rule.save", "alert.rule.remove"),
                        old.scope,
                        id,
                        (Some(&old), None),
                        describe_rule,
                    )
                }
                AlertChange::PutChannel { id, scope, draft } => {
                    manage(scope)?;
                    let before = next.channel(id).cloned();
                    before.as_ref().map_or(Ok(()), |old| manage(old.scope))?;
                    // They are stored and checked together, so a new one needs those that stay.
                    let mut stored = Vec::new();
                    if before.is_some() && !draft.secrets.is_empty() {
                        let all = within(self.store.channel_secrets(version)).await?;
                        let mut all = all.ok_or(Refusal::Stale)?.into_iter();
                        let own = all.find(|(other, _)| *other == id);
                        stored = own.map_or(stored, |(_, own)| own);
                    }
                    let before_and_secrets = before.as_ref().map(|old| (old, stored));
                    let (channel, new) =
                        check_channel(id, scope, draft, caller, before_and_secrets).map_err(
                            |refusal| match refusal {
                                Refusal::Invalid(errors) => at(index, errors),
                                other => other,
                            },
                        )?;
                    if let Some(new) = new {
                        secrets.push((id, new));
                    }
                    let entry = Audited::put(
                        ("alert.channel.save", "alert.channel.remove"),
                        scope,
                        id,
                        (before.as_ref(), Some(&channel)),
                        Channel::audited,
                    );
                    put(&mut next.channels, channel, |other| other.id == id);
                    entry
                }
                AlertChange::RemoveChannel(id) => {
                    let old = next.channel(id).cloned().ok_or(ErrorCode::NotFound)?;
                    manage(old.scope)?;
                    next.channels.retain(|channel| channel.id != id);
                    secrets.retain(|(other, _)| *other != id);
                    removed.push(id);
                    Audited::put(
                        ("alert.channel.save", "alert.channel.remove"),
                        old.scope,
                        id,
                        (Some(&old), None),
                        Channel::audited,
                    )
                }
                AlertChange::PutWindow(window) => {
                    manage(window.scope)?;
                    let before = next.windows.iter().find(|w| w.id == window.id).cloned();
                    before.as_ref().map_or(Ok(()), |old| manage(old.scope))?;
                    if !window.is_valid() {
                        let error = FieldError::new(
                            "schedule",
                            "invalid",
                            "The window ends before it starts, or has no day.",
                        );
                        return Err(at(index, vec![error]));
                    }
                    let entry = Audited::put(
                        ("alert.window.save", "alert.window.remove"),
                        window.scope,
                        window.id,
                        (before.as_ref(), Some(&*window)),
                        |window| json!(window),
                    );
                    let id = window.id;
                    put(&mut next.windows, *window, |other| other.id == id);
                    entry
                }
                AlertChange::RemoveWindow(id) => {
                    let at = next.windows.iter().position(|window| window.id == id);
                    let at = at.ok_or(ErrorCode::NotFound)?;
                    manage(next.windows[at].scope)?;
                    let old = next.windows.remove(at);
                    Audited::put(
                        ("alert.window.save", "alert.window.remove"),
                        old.scope,
                        id,
                        (Some(&old), None),
                        |window| json!(window),
                    )
                }
            });
        }
        // Those of the same scope, which the caller manages.
        let uses_removed = |rule: &&Rule| {
            let mut targets = rule.notify.iter().chain(&rule.escalate_to);
            targets.any(|target| {
                let used = target.channel();
                used.is_some_and(|id| removed.contains(&id) && next.channel(id).is_none())
            })
        };
        let users = next.rules.iter().filter(uses_removed);
        let users: Vec<_> = users.map(|rule| rule.name.as_str().to_owned()).collect();
        if !users.is_empty() {
            return Err(Refusal::ChannelInUse(users));
        }
        let is_wrong = |rule: &&Rule| !check_targets(rule, &next);
        if next.rules.iter().any(|rule| is_wrong(&rule)) {
            return Err(invalid(
                "changes",
                "wrong_target",
                "A rule needs channels of its own scope that exist. Email channels need a contact or a \
                 role, and the others need neither.",
            ));
        }
        let servers = within(self.store.sending_servers()).await?;
        let known = old.concerns(&servers, self.outbound.hello());
        let mut concerns = next.concerns(&servers, self.outbound.hello()).into_iter();
        // Something that was already so must not block other changes.
        match concerns.find(|concern| {
            !known.contains(concern)
                && !matches!(concern, Concern::OnlyThroughGateway { in_app: true, .. })
        }) {
            Some(Concern::OnlyThroughGateway { .. }) => {
                return Err(invalid(
                    "changes",
                    "only_through_gateway",
                    "A rule about delivery would be told only through the gateway's own mail, which may be \
                     what is broken. Add a channel that does not use the gateway.",
                ));
            }
            Some(Concern::SharesDelivery { .. }) => {
                return Err(invalid(
                    "changes",
                    "shares_delivery",
                    "This mail server and sign-in belong to a sending account, or to the gateway itself. \
                     Use one that is independent of them.",
                ));
            }
            None => {}
        }
        next.version = version + 1;
        let audit = audited.into_iter().map(|change| self.audit(caller, change));
        let change = ConfigurationChange {
            replaces: version,
            configuration: next,
            secrets,
        };
        let audit = audit.collect();
        within(self.store.save_configuration(change, audit)).await?;
        tracing::info!(event = "alerts.configured", version = version + 1);
        self.overview(caller).await
    }

    /// Sends one test notice at once, past the hourly limit. `address` is needed for an email channel.
    /// `Ok(Some)` says why it did not arrive.
    pub async fn test_channel(
        &self,
        caller: &Caller,
        id: AlertChannelId,
        address: Option<EmailAddress>,
    ) -> Result<Option<Trouble>, Refusal> {
        let configuration = within(self.store.configuration()).await?;
        let channel = configuration.channel(id).ok_or(ErrorCode::NotFound)?;
        caller.authorize(AlertManage, channel.scope)?;
        if channel.kind.is_email() != address.is_some() {
            return Err(invalid(
                "address",
                "invalid",
                "An email channel needs an address, and the others take none.",
            ));
        }
        let secrets = within(self.store.channel_secrets(configuration.version)).await?;
        let mut secrets = secrets.ok_or(Refusal::Stale)?.into_iter();
        let secrets = secrets.find(|(other, _)| *other == id);
        let secrets = secrets.map_or_else(Vec::new, |(_, secrets)| secrets);
        let now = self.clock.now();
        let notice = Notice::plain(
            NoticeId::new(now, random(&*self.entropy)),
            NoticeKind::Test,
            Severity::Warning,
            now,
            0,
        );
        let sent = match self.connect(channel, secrets).await {
            Ok(ready) => ready.send(&notice, address.as_ref(), now).await,
            Err(trouble) => Err(trouble),
        };
        let audited = Audited {
            scope: channel.scope,
            action: "alert.channel.test",
            resource: id.to_string(),
            before: None,
            after: Some(json!({ "arrived": sent.is_ok() })),
        };
        within(self.store.record(self.audit(caller, audited))).await?;
        Ok(sent.err())
    }

    // Incidents -------------------------------------------------------------------------

    /// Newest first.
    pub async fn incidents(
        &self,
        caller: &Caller,
        filter: IncidentFilter,
        after: Option<IncidentCursor>,
        limit: u32,
    ) -> Result<Vec<IncidentView>, Refusal> {
        let viewer = Viewer::of(caller.grants());
        let found = within(self.store.incidents(&viewer, filter, after, limit)).await?;
        let views = found.iter().filter_map(|i| IncidentView::of(i, &viewer));
        Ok(views.collect())
    }

    pub async fn incident(
        &self,
        caller: &Caller,
        id: IncidentId,
    ) -> Result<IncidentDetail, Refusal> {
        let viewer = Viewer::of(caller.grants());
        let found = within(self.store.incident(&viewer, id)).await?;
        let found = found.ok_or(ErrorCode::NotFound)?;
        let incident = IncidentView::of(&found, &viewer).ok_or(ErrorCode::NotFound)?;
        let mut history = Vec::new();
        let mut deliveries = Vec::new();
        if incident.subject.is_some() {
            history = within(self.store.history(id)).await?;
            if let Ok(reach) = caller.reach(AlertManage, Scope::Instance) {
                let groups: Vec<_> = history.iter().filter_map(|event| event.group).collect();
                deliveries = within(self.store.deliveries(reach.scopes(), &groups)).await?;
            }
        }
        Ok(IncidentDetail {
            incident,
            history,
            deliveries,
        })
    }

    /// The notices of the dashboard, newest first.
    pub async fn in_app(
        &self,
        caller: &Caller,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Result<Vec<InAppView>, Refusal> {
        let viewer = Viewer::of(caller.grants());
        let found = within(self.store.in_app(&viewer, after, limit)).await?;
        let views = found.into_iter().filter_map(|notice| {
            Some(InAppView {
                group: notice.group,
                at: notice.at,
                kind: notice.kind,
                count: notice.count,
                example: IncidentView::of(&notice.example, &viewer)?,
            })
        });
        Ok(views.collect())
    }

    /// Stops reminders and escalation.
    pub async fn acknowledge(
        &self,
        caller: &Caller,
        id: IncidentId,
        note: Option<Reason>,
    ) -> Result<(), Refusal> {
        self.operate(caller, id, note, false).await
    }

    /// Resolves the incident now. If the condition still holds, another one opens after the usual time.
    pub async fn close(
        &self,
        caller: &Caller,
        id: IncidentId,
        note: Option<Reason>,
    ) -> Result<(), Refusal> {
        self.operate(caller, id, note, true).await
    }

    async fn operate(
        &self,
        caller: &Caller,
        id: IncidentId,
        note: Option<Reason>,
        closes: bool,
    ) -> Result<(), Refusal> {
        let viewer = Viewer::of(caller.grants());
        let note = note.map(|note| note.as_str().to_owned());
        let mut guard = self.lock().await;
        for _ in 0..TRIES {
            if !self.refresh(&mut guard).await {
                return Err(ErrorCode::StorageUnavailable.into());
            }
            let inner = &mut *guard;
            let configuration = inner.configuration.as_ref().ok_or(ErrorCode::Internal)?;
            let mut active = inner.state.incidents.iter();
            let found = active.find(|(_, i)| i.id == id && viewer.view(&i.about).is_some());
            let Some((key, incident)) = found.map(|(key, i)| (*key, i.clone())) else {
                let ended = within(self.store.incident(&viewer, id)).await?;
                let code = ended.map_or(ErrorCode::NotFound, |_| ErrorCode::Conflict);
                return Err(code.into());
            };
            caller.authorize(IncidentAcknowledge, incident.about.scope)?;
            let before = inner.state.clone();
            let actor = Actor::Principal(caller.principal());
            let mut step = Step::new(
                &mut inner.state,
                configuration,
                &inner.members,
                &*self.entropy,
                self.clock.now(),
            );
            let done = if closes {
                step.close(&key, actor, note.clone(), &mut inner.watches)
            } else {
                step.acknowledge(&key, actor, note.clone())
            };
            let mut change = step.finish();
            if done.is_err() {
                inner.state = before;
                return Err(ErrorCode::Conflict.into());
            }
            change.replaces = before.revision;
            let becomes = change.becomes;
            let audited = Audited {
                scope: incident.about.scope,
                action: if closes {
                    "incident.close"
                } else {
                    "incident.acknowledge"
                },
                resource: id.to_string(),
                before: Some(json!({ "state": incident.state })),
                after: Some(json!({ "note": note })),
            };
            let audit = self.audit(caller, audited);
            match within(self.store.save(change, Some(audit))).await {
                Ok(()) => {
                    inner.state.revision = Some(becomes);
                    return Ok(());
                }
                Err(ChangeError::Stale) => inner.state = before,
                Err(error) => {
                    inner.state = before;
                    return Err(error.into());
                }
            }
        }
        Err(ErrorCode::Conflict.into())
    }
}

fn visible(mut configuration: Configuration, caller: &Caller) -> Configuration {
    let sees = |scope| caller.authorize(AlertManage, scope).is_ok();
    configuration.rules.retain(|rule| sees(rule.scope));
    configuration.channels.retain(|channel| sees(channel.scope));
    configuration.windows.retain(|window| sees(window.scope));
    configuration
}

/// The checked channel, and its new secrets unless it keeps the ones it has. `old` comes with its secrets, as far
/// as the draft changes one.
fn check_channel(
    id: AlertChannelId,
    scope: Scope,
    draft: ChannelDraft,
    caller: &Caller,
    old: Option<(&Channel, StoredSecrets)>,
) -> Result<(Channel, Option<SecretSettings>), Refusal> {
    let (old, stored) = old.map_or((None, Vec::new()), |(old, stored)| (Some(old), stored));
    if draft.allow_internal_destination {
        caller.authorize(right::SettingsManage, Scope::Instance)?;
        caller.verified_within(RECENT)?;
    }
    if old.is_some_and(|old| old.scope != scope || old.kind != draft.kind) {
        return Err(invalid(
            "kind",
            "invalid",
            "Kind and scope of a channel cannot change. Create another one.",
        ));
    }
    let name = Name::try_from(draft.name).map_err(|_| {
        invalid(
            "name",
            "invalid",
            "A name has 1 to 100 characters, without control characters.",
        )
    })?;
    let mut settings = draft.settings;
    if settings.contains_key(ALLOW_INTERNAL) {
        return Err(invalid(
            "settings",
            "unknown_field",
            "This is not a setting.",
        ));
    }
    if draft.allow_internal_destination {
        settings.insert(ALLOW_INTERNAL.to_owned(), Value::Bool(true));
    }
    let channel = |settings, secrets_set| Channel {
        id,
        scope,
        kind: draft.kind,
        name,
        settings,
        secrets_set,
    };
    let is_same = old.is_some_and(|old| old.settings == settings);
    if let Some(old) = old.filter(|_| is_same && draft.secrets.is_empty()) {
        return Ok((channel(settings, old.secrets_set.clone()), None));
    }
    let fields = ChannelForm::find(draft.kind).map_or(&[][..], |form| form.fields);
    let known = |name: &str| fields.iter().find(|f| f.secret && f.name == name);
    let names = old.map_or(&[][..], |old| &old.secrets_set);
    let is_known = |name: &str| known(name).is_some();
    let sorted = sort_secrets(draft.secrets, names, is_same, is_known);
    let mut given = sorted.new;
    let stays = |(name, _): &(String, _)| sorted.kept.contains(name);
    given.extend(stored.into_iter().filter(stays));
    let kept: SecretSettings = given
        .iter()
        .filter_map(|(name, secret)| {
            Some((known(name)?.name, Secret::new(secret.expose().clone())))
        })
        .collect();
    let mut errors = sorted.errors;
    let parsed = match Settings::parse(draft.kind, &settings, given) {
        Ok(parsed) if errors.is_empty() => parsed,
        wrong => {
            // One answer for each field, and the one about a stored secret says more.
            for error in wrong.err().unwrap_or_default() {
                if !errors.iter().any(|known| known.path == error.path) {
                    errors.push(error);
                }
            }
            return Err(Refusal::Invalid(errors));
        }
    };
    let is_outside = |tenant| !scope.contains(Scope::Environment(tenant));
    if parsed.tenant().is_some_and(is_outside) {
        return Err(invalid(
            "settings.project_id",
            "invalid",
            "The project lies outside the scope of the channel.",
        ));
    }
    let names = kept.iter().map(|(name, _)| (*name).to_owned()).collect();
    Ok((channel(settings, names), Some(kept)))
}
