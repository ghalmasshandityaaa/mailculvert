//! Turns observations and manual steps into incidents, history and notices. Pure: it gets time and
//! randomness from outside, and what it changed goes to the store as one [`Change`].

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use mailculvert_app::{identity::Actor, ports::Entropy};
use mailculvert_domain::{
    id::{AlertRuleId, EventId, IncidentId, MaintenanceId, NoticeId, UserId},
    permission::Scope,
    time::Timestamp,
};

use crate::{
    config::{Configuration, Member, Target},
    facts::{About, Snapshot, Subject, View, Viewer},
    incident::{Due, EventKind, Incident, IncidentEvent, IncidentState, NotNow, Watch},
    notice::{Line, MAX_LINES, Notice, NoticeKind, clean},
    rule::{Rule, Severity},
    store::{ActiveState, Change, Delivery, DeliveryState, Destination, Hour, Reader, Revision},
};

const HOUR: Duration = Duration::from_secs(3600);
/// Notices to one destination in one hour, the summary included.
pub(crate) const PER_HOUR: u32 = 20;
/// Of these, kept for critical ones.
pub(crate) const FOR_CRITICAL: u32 = 5;

/// What makes two incidents the same.
pub(crate) type Key = (AlertRuleId, Subject);
pub(crate) type Watches = HashMap<Key, Watch>;

pub(crate) fn random(entropy: &dyn Entropy) -> [u8; 10] {
    let mut bytes = [0; 10];
    entropy.fill(&mut bytes);
    bytes
}

/// Everything that is not over, as in [`ActiveState`].
#[derive(Clone, Default)]
pub(crate) struct State {
    pub revision: Option<Revision>,
    pub incidents: HashMap<Key, Incident>,
    /// Pending, oldest first.
    pub deliveries: Vec<Delivery>,
    hours: HashMap<Destination, Hour>,
}

impl From<ActiveState> for State {
    fn from(active: ActiveState) -> Self {
        let incidents = active.incidents.into_iter();
        let hours = active.hours.into_iter();
        Self {
            revision: active.revision,
            incidents: incidents.map(|i| ((i.rule, i.about.subject), i)).collect(),
            deliveries: active.deliveries,
            hours: hours.map(|hour| (hour.to.clone(), hour)).collect(),
        }
    }
}

impl Change {
    pub(crate) fn new(now: Timestamp, entropy: &dyn Entropy) -> Self {
        Self {
            replaces: None,
            becomes: EventId::new(now, random(entropy)),
            incidents: Vec::new(),
            events: Vec::new(),
            deliveries: Vec::new(),
            hours: Vec::new(),
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.incidents.is_empty()
            && self.events.is_empty()
            && self.deliveries.is_empty()
            && self.hours.is_empty()
    }

    /// Adds a later change. Each row stays once, in its last form.
    pub(crate) fn append(&mut self, later: Self) {
        let ids: HashSet<_> = later.incidents.iter().map(|i| i.id).collect();
        self.incidents.retain(|i| !ids.contains(&i.id));
        let ids: HashSet<_> = later.deliveries.iter().map(|d| d.id).collect();
        self.deliveries.retain(|d| !ids.contains(&d.id));
        self.hours
            .retain(|hour| later.hours.iter().all(|other| other.to != hour.to));
        self.becomes = later.becomes;
        self.incidents.extend(later.incidents);
        self.events.extend(later.events);
        self.deliveries.extend(later.deliveries);
        self.hours.extend(later.hours);
    }
}

/// On whose behalf a destination gets a notice.
enum Audience {
    /// Whoever configured the rule chose this place, so it sees what the scope of the rule covers.
    Place(Scope),
    Person(UserId, Viewer),
}

impl Audience {
    fn view(&self, about: &About) -> Option<View> {
        match self {
            Self::Place(scope) => about.view_from(*scope),
            Self::Person(_, viewer) => viewer.view(about),
        }
    }
}

/// Incidents that go into the same notices.
struct Group {
    kind: NoticeKind,
    /// The second group was told of them before, or is told now.
    escalated: bool,
    incidents: Vec<Key>,
}

fn collect(groups: &mut Vec<Group>, kind: NoticeKind, escalated: bool, key: Key) {
    let found = groups
        .iter_mut()
        .find(|group| group.kind == kind && group.escalated == escalated);
    match found {
        Some(group) => group.incidents.push(key),
        None => groups.push(Group {
            kind,
            escalated,
            incidents: vec![key],
        }),
    }
}

/// One step from one state to the next.
pub(crate) struct Step<'a> {
    pub state: &'a mut State,
    configuration: &'a Configuration,
    members: &'a [Member],
    entropy: &'a dyn Entropy,
    now: Timestamp,
    /// Active now.
    windows: Vec<(Scope, MaintenanceId)>,
    change: Change,
    touched: HashSet<Key>,
}

impl<'a> Step<'a> {
    pub fn new(
        state: &'a mut State,
        configuration: &'a Configuration,
        members: &'a [Member],
        entropy: &'a dyn Entropy,
        now: Timestamp,
    ) -> Self {
        let windows = configuration.windows.iter();
        let windows = windows.filter(|window| window.is_active(now));
        Self {
            state,
            configuration,
            members,
            entropy,
            now,
            windows: windows.map(|window| (window.scope, window.id)).collect(),
            change: Change::new(now, entropy),
            touched: HashSet::new(),
        }
    }

    /// What to store. Resolved incidents leave the active state.
    pub fn finish(mut self) -> Change {
        for key in self.touched {
            if let Some(incident) = self.state.incidents.get(&key) {
                self.change.incidents.push(incident.clone());
                if incident.state == IncidentState::Resolved {
                    self.state.incidents.remove(&key);
                }
            }
        }
        self.change.incidents.sort_by_key(|incident| incident.id);
        self.change
    }

    fn window_over(&self, about: &About) -> Option<MaintenanceId> {
        let mut windows = self.windows.iter();
        let found = windows.find(|(scope, _)| scope.contains(about.scope));
        found.map(|(_, id)| *id)
    }

    fn event(
        &mut self,
        key: &Key,
        kind: EventKind,
        by: Option<(Actor, Option<String>)>,
        told: Option<(EventId, bool)>,
    ) {
        let Some(incident) = self.state.incidents.get(key) else {
            return;
        };
        let (actor, note) = by.unzip();
        self.change.events.push(IncidentEvent {
            id: EventId::new(self.now, random(self.entropy)),
            incident: incident.id,
            at: self.now,
            kind,
            actor,
            note: note.flatten(),
            group: told.map(|(group, _)| group),
            in_app: told.is_some_and(|(_, in_app)| in_app),
        });
        self.touched.insert(*key);
    }

    // Observations ----------------------------------------------------------------------

    pub fn observe(&mut self, watches: &mut Watches, facts: &Snapshot) {
        self.end_hours();
        let rules: Vec<&Rule> = self
            .configuration
            .rules
            .iter()
            .filter(|r| r.enabled)
            .collect();
        let live: HashSet<AlertRuleId> = rules.iter().map(|rule| rule.id).collect();
        for key in self.keys(|key, _| !live.contains(&key.0)) {
            self.resolve(&key);
            self.event(&key, EventKind::RuleEnded, None, None);
        }
        watches.retain(|(rule, _), _| live.contains(rule));
        for rule in rules {
            self.observe_rule(rule, watches, facts);
        }
    }

    /// Oldest first.
    fn keys(&self, wanted: impl Fn(&Key, &Incident) -> bool) -> Vec<Key> {
        let found = self.state.incidents.iter().filter(|(k, i)| wanted(k, i));
        let mut keys: Vec<_> = found.map(|(key, incident)| (incident.id, *key)).collect();
        keys.sort_by_key(|(id, _)| *id);
        keys.into_iter().map(|(_, key)| key).collect()
    }

    fn resolve(&mut self, key: &Key) {
        if let Some(incident) = self.state.incidents.get_mut(key) {
            // It is active, so it can be resolved.
            let _ = incident.resolve(self.now);
        }
    }

    fn observe_rule(&mut self, rule: &Rule, watches: &mut Watches, facts: &Snapshot) {
        let mut groups = Vec::new();
        let mut new = HashSet::new();
        match rule.condition.findings(facts, self.now) {
            None => {
                let own = watches.iter_mut().filter(|((id, _), _)| *id == rule.id);
                own.for_each(|(_, watch)| watch.is_unknown());
            }
            Some(findings) => {
                let mut failing = HashSet::new();
                for finding in findings {
                    let key = (rule.id, finding.about.subject);
                    if finding.about.view_from(rule.scope).is_none() || !failing.insert(key) {
                        continue;
                    }
                    let holds = watches
                        .entry(key)
                        .or_default()
                        .fails(rule.hold_seconds, self.now);
                    match self.state.incidents.get_mut(&key) {
                        // Stored with the next change of the incident.
                        Some(incident) => {
                            incident.detail = finding.detail;
                            incident.about = finding.about;
                        }
                        None if holds => {
                            let id = IncidentId::new(self.now, random(self.entropy));
                            let (about, detail) = (finding.about, finding.detail);
                            let incident = Incident::open(id, rule, about, detail, self.now);
                            self.state.incidents.insert(key, incident);
                            new.insert(key);
                        }
                        None => {}
                    }
                }
                let quiet = self.keys(|key, _| key.0 == rule.id && !failing.contains(key));
                for key in quiet {
                    let watch = watches.entry(key).or_default();
                    if watch.is_clear(rule.clear_seconds, self.now) {
                        self.recover(&key, &mut groups);
                    }
                }
                let incidents = &self.state.incidents;
                let is_active = |key: &Key| {
                    let incident = incidents.get(key);
                    incident.is_some_and(|i| i.state != IncidentState::Resolved)
                };
                watches
                    .retain(|key, _| key.0 != rule.id || failing.contains(key) || is_active(key));
            }
        }
        for key in self.keys(|key, _| key.0 == rule.id) {
            self.tell_if_due(rule, &key, new.contains(&key), &mut groups);
        }
        for group in groups {
            let told = self.announce(rule, &group);
            for key in &group.incidents {
                let kind = match group.kind {
                    NoticeKind::Opened if new.contains(key) => EventKind::Opened,
                    NoticeKind::Opened => EventKind::Announced,
                    NoticeKind::Escalated => EventKind::Escalated,
                    NoticeKind::Recovered => EventKind::Resolved,
                    _ => EventKind::Reminded,
                };
                self.event(key, kind, None, Some(told));
            }
        }
    }

    fn recover(&mut self, key: &Key, groups: &mut Vec<Group>) {
        self.resolve(key);
        let Some(incident) = self.state.incidents.get(key) else {
            return;
        };
        let escalated = incident.escalated_at.is_some();
        // Whoever never heard of the trouble need not hear of its end.
        let is_known = incident.announced_at.is_some();
        match self.window_over(&incident.about) {
            None if is_known => collect(groups, NoticeKind::Recovered, escalated, *key),
            window => {
                self.event(key, EventKind::Resolved, None, None);
                if let Some(window) = window.filter(|_| is_known) {
                    self.event(key, EventKind::Suppressed(window), None, None);
                }
            }
        }
    }

    fn tell_if_due(&mut self, rule: &Rule, key: &Key, is_new: bool, groups: &mut Vec<Group>) {
        let Some(incident) = self.state.incidents.get(key) else {
            return;
        };
        let window = self.window_over(&incident.about);
        let due = incident.due(rule, self.now);
        let was_muted = incident.muted;
        if let Some(incident) = self.state.incidents.get_mut(key) {
            incident.muted = window.is_some() && (was_muted || due.is_some());
            if let (None, Some(due)) = (window, due) {
                incident.told(due, self.now);
                let (kind, escalated) = match due {
                    Due::Announce => (NoticeKind::Opened, false),
                    Due::Escalate => (NoticeKind::Escalated, true),
                    Due::Remind => (NoticeKind::Reminder, incident.escalated_at.is_some()),
                };
                collect(groups, kind, escalated, *key);
            }
        }
        if let (Some(window), Some(_)) = (window, due) {
            if is_new {
                self.event(key, EventKind::Opened, None, None);
            }
            if !was_muted {
                self.event(key, EventKind::Suppressed(window), None, None);
            }
        }
    }

    // Manual steps ----------------------------------------------------------------------

    pub fn acknowledge(
        &mut self,
        key: &Key,
        actor: Actor,
        note: Option<String>,
    ) -> Result<(), NotNow> {
        let incident = self.state.incidents.get_mut(key).ok_or(NotNow)?;
        incident.acknowledge(self.now)?;
        self.event(key, EventKind::Acknowledged, Some((actor, note)), None);
        Ok(())
    }

    /// When the condition still holds, it opens another incident after the usual time.
    pub fn close(
        &mut self,
        key: &Key,
        actor: Actor,
        note: Option<String>,
        watches: &mut Watches,
    ) -> Result<(), NotNow> {
        let incident = self.state.incidents.get_mut(key).ok_or(NotNow)?;
        incident.resolve(self.now)?;
        let is_told = incident.announced_at.is_some();
        let escalated = incident.escalated_at.is_some();
        let about = incident.about.clone();
        if let Some(watch) = watches.get_mut(key) {
            watch.restart(self.now);
        }
        let rule = self.configuration.rules.iter().find(|r| r.id == key.0);
        let told = match (rule, self.window_over(&about)) {
            (Some(rule), None) if is_told => {
                let group = Group {
                    kind: NoticeKind::Closed,
                    escalated,
                    incidents: vec![*key],
                };
                Some(self.announce(rule, &group))
            }
            _ => None,
        };
        self.event(key, EventKind::Closed, Some((actor, note)), told);
        Ok(())
    }

    // Notices ---------------------------------------------------------------------------

    /// Plans one notice per destination. Returns the ID of the group and whether the dashboard shows it.
    fn announce(&mut self, rule: &Rule, group: &Group) -> (EventId, bool) {
        let id = EventId::new(self.now, random(self.entropy));
        let first = (group.kind != NoticeKind::Escalated).then_some(&rule.notify);
        let second = group.escalated.then_some(&rule.escalate_to);
        let targets: Vec<&Target> = first.into_iter().chain(second).flatten().collect();
        let in_app = targets.contains(&&Target::InApp);
        for (to, audiences) in self.audiences(rule, &targets) {
            let Some((notice, reader)) = self.compose(rule, group, &audiences) else {
                continue;
            };
            let delivery = Delivery {
                id: notice.id,
                group: Some(id),
                scope: rule.scope,
                to,
                reader,
                notice,
                state: DeliveryState::Pending,
                created_at: self.now,
                attempts: 0,
                next_at: self.now,
                claimed_until: None,
                trouble: None,
            };
            self.queue(delivery);
        }
        (id, in_app)
    }

    /// Each destination once, however many targets lead there.
    fn audiences(&self, rule: &Rule, targets: &[&Target]) -> Vec<(Destination, Vec<Audience>)> {
        let mut found: Vec<(Destination, Vec<Audience>)> = Vec::new();
        let mut places: HashMap<Destination, usize> = HashMap::new();
        let mut add = |channel, address, audience| {
            let to = Destination { channel, address };
            let next = found.len();
            let place = *places.entry(to.clone()).or_insert(next);
            if place == next {
                found.push((to, Vec::new()));
            }
            found[place].1.push(audience);
        };
        for target in targets {
            match target {
                Target::InApp => {}
                Target::Channel { channel } => add(*channel, None, Audience::Place(rule.scope)),
                Target::Contact { channel, address } => {
                    add(*channel, Some(address.clone()), Audience::Place(rule.scope))
                }
                Target::Members { channel, role } => {
                    for member in self.members {
                        let viewer = member.viewer(Some(role), self.now);
                        let audience = Audience::Person(member.user, viewer);
                        add(*channel, Some(member.address.clone()), audience);
                    }
                }
            }
        }
        found
    }

    /// `None` when the audience may see none of the incidents.
    fn compose(
        &self,
        rule: &Rule,
        group: &Group,
        audiences: &[Audience],
    ) -> Option<(Notice, Option<Reader>)> {
        let id = NoticeId::new(self.now, random(self.entropy));
        let mut notice = Notice::plain(id, group.kind, rule.severity, self.now, 0);
        notice.condition = Some(rule.condition.kind());
        let mut needs = Vec::new();
        for key in &group.incidents {
            let Some(incident) = self.state.incidents.get(key) else {
                continue;
            };
            let about = &incident.about;
            let views = audiences.iter().filter_map(|audience| audience.view(about));
            match views.max() {
                None => {}
                Some(View::Unnamed) => notice.unnamed += 1,
                Some(View::Named) if notice.subjects.len() == MAX_LINES => notice.more += 1,
                Some(View::Named) => {
                    let need = (about.scope, about.subject.permission());
                    if !needs.contains(&need) {
                        needs.push(need);
                    }
                    notice.subjects.push(Line {
                        subject: about.subject,
                        name: clean(&about.name),
                        detail: incident.detail.clone(),
                    });
                }
            }
        }
        if notice.subjects.is_empty() && notice.unnamed == 0 {
            return None;
        }
        // The name of a rule belongs to its scope, which a member may not see.
        let sees_rule = |audience: &Audience| match audience {
            Audience::Place(_) => true,
            Audience::Person(_, viewer) => {
                viewer.0.iter().any(|(scope, _)| scope.contains(rule.scope))
            }
        };
        if audiences.iter().any(sees_rule) {
            notice.rule = Some(rule.name.as_str().to_owned());
        }
        let reader = match audiences {
            [Audience::Person(user, _)] => Some(Reader { user: *user, needs }),
            _ => None,
        };
        Some((notice, reader))
    }

    /// Within the hourly limit; what is over it is only recorded.
    fn queue(&mut self, mut delivery: Delivery) {
        let to = delivery.to.clone();
        let hour = self.state.hours.entry(to.clone()).or_insert(Hour {
            to,
            started_at: self.now,
            sent: 0,
            withheld: 0,
        });
        let limit = match delivery.notice.severity {
            Severity::Critical => PER_HOUR,
            Severity::Warning => PER_HOUR - FOR_CRITICAL,
        };
        if hour.sent < limit {
            hour.sent += 1;
            self.state.deliveries.push(delivery.clone());
        } else {
            hour.withheld += 1;
            delivery.state = DeliveryState::Withheld;
        }
        let hour = hour.clone();
        self.change.hours.retain(|other| other.to != hour.to);
        self.change.hours.push(hour);
        self.change.deliveries.push(delivery);
    }

    /// One summary for each destination that did not get everything.
    fn end_hours(&mut self) {
        let is_over = |hour: &&Hour| self.now.since(hour.started_at) >= HOUR;
        let over: Vec<Hour> = self.state.hours.values().filter(is_over).cloned().collect();
        for hour in over {
            self.state.hours.remove(&hour.to);
            let channel = self.configuration.channel(hour.to.channel);
            let Some(channel) = channel.filter(|_| hour.withheld > 0) else {
                let sent = 0;
                self.change.hours.push(Hour { sent, ..hour });
                continue;
            };
            let id = NoticeId::new(self.now, random(self.entropy));
            let kind = NoticeKind::Summary;
            self.queue(Delivery {
                id,
                group: None,
                scope: channel.scope,
                to: hour.to,
                reader: None,
                notice: Notice::plain(id, kind, Severity::Warning, self.now, hour.withheld),
                state: DeliveryState::Pending,
                created_at: self.now,
                attempts: 0,
                next_at: self.now,
                claimed_until: None,
                trouble: None,
            });
        }
    }
}
