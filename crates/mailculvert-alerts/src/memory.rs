//! The store port in memory, for tests of this crate and of those that use it.

use std::{
    collections::BTreeMap,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use mailculvert_app::{
    admin::{ChangeError, Changing, Reading},
    identity::AuditEntry,
    ports::StoreError,
    sources::StoredSecrets,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::{AlertChannelId, EventId, IncidentId, NoticeId},
    permission::Scope,
    time::Timestamp,
};

use crate::{
    config::{Configuration, Member, SendingServer},
    facts::Viewer,
    incident::{Incident, IncidentEvent, IncidentState},
    store::{
        ActiveState, AlertStore, Change, ConfigurationChange, Delivery, DeliveryState, Hour,
        InAppNotice, IncidentCursor, IncidentFilter, Revision,
    },
};

#[derive(Default)]
struct Rows {
    configuration: Configuration,
    secrets: Vec<(AlertChannelId, StoredSecrets)>,
    members: Vec<Member>,
    servers: Vec<SendingServer>,
    revision: Option<Revision>,
    incidents: BTreeMap<IncidentId, Incident>,
    events: Vec<IncidentEvent>,
    deliveries: BTreeMap<NoticeId, Delivery>,
    hours: Vec<Hour>,
    audit: Vec<AuditEntry>,
}

#[derive(Default)]
pub struct MemoryAlertStore {
    rows: Mutex<Rows>,
    is_down: AtomicBool,
    loses_replies: AtomicBool,
}

type Locked<'a> = MutexGuard<'a, Rows>;

impl MemoryAlertStore {
    /// While it is down, every method fails and nothing changes.
    pub fn set_down(&self, is_down: bool) {
        self.is_down.store(is_down, Ordering::SeqCst);
    }

    /// Changes are made, but look as if they had failed.
    pub fn lose_replies(&self, loses: bool) {
        self.loses_replies.store(loses, Ordering::SeqCst);
    }

    pub fn set_members(&self, members: Vec<Member>) {
        self.lock().members = members;
    }

    pub fn set_sending_servers(&self, servers: Vec<SendingServer>) {
        self.lock().servers = servers;
    }

    pub fn all_incidents(&self) -> Vec<Incident> {
        self.lock().incidents.values().cloned().collect()
    }

    /// In every state.
    pub fn all_deliveries(&self) -> Vec<Delivery> {
        self.lock().deliveries.values().cloned().collect()
    }

    pub fn audit(&self) -> Vec<AuditEntry> {
        self.lock().audit.clone()
    }

    fn lock(&self) -> Locked<'_> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rows(&self) -> Result<Locked<'_>, StoreError> {
        if self.is_down.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable("the test turned it off".into()));
        }
        Ok(self.lock())
    }

    fn read<'a, T: Send + 'a>(&'a self, read: impl FnOnce(&mut Rows) -> T) -> Reading<'a, T> {
        let result = self.rows().map(|mut rows| read(&mut rows));
        Box::pin(async { result })
    }

    fn change(
        &self,
        change: impl FnOnce(&mut Rows) -> Result<(), ChangeError>,
    ) -> Changing<'_, ()> {
        let result = self
            .rows()
            .map_err(ChangeError::from)
            .and_then(|mut rows| change(&mut rows));
        let result = result.and_then(|()| match self.loses_replies.load(Ordering::SeqCst) {
            true => Err(StoreError::Unavailable("the reply was lost".into()).into()),
            false => Ok(()),
        });
        Box::pin(async { result })
    }
}

fn copy(secrets: &StoredSecrets) -> StoredSecrets {
    let copy = |(name, secret): &(String, Secret<String>)| {
        (name.clone(), Secret::new(secret.expose().clone()))
    };
    secrets.iter().map(copy).collect()
}

fn limited<T>(rows: impl Iterator<Item = T>, limit: u32) -> Vec<T> {
    rows.take(usize::try_from(limit).unwrap_or(usize::MAX))
        .collect()
}

impl AlertStore for MemoryAlertStore {
    fn configuration(&self) -> Reading<'_, Configuration> {
        self.read(|rows| rows.configuration.clone())
    }

    fn channel_secrets(
        &self,
        version: i64,
    ) -> Reading<'_, Option<Vec<(AlertChannelId, StoredSecrets)>>> {
        self.read(|rows| {
            let secrets = rows
                .secrets
                .iter()
                .map(|(id, secrets)| (*id, copy(secrets)));
            (rows.configuration.version == version).then(|| secrets.collect())
        })
    }

    fn save_configuration(
        &self,
        change: ConfigurationChange,
        audit: Vec<AuditEntry>,
    ) -> Changing<'_, ()> {
        self.change(|rows| {
            if rows.configuration.version != change.replaces {
                return Err(ChangeError::Stale);
            }
            for (id, secrets) in change.secrets {
                rows.secrets.retain(|(other, _)| *other != id);
                let secrets = secrets.into_iter().map(|(name, s)| (name.to_owned(), s));
                rows.secrets.push((id, secrets.collect()));
            }
            rows.configuration = change.configuration;
            let configuration = &rows.configuration;
            rows.secrets
                .retain(|(id, _)| configuration.channel(*id).is_some());
            rows.audit.extend(audit);
            Ok(())
        })
    }

    fn members(&self) -> Reading<'_, Vec<Member>> {
        self.read(|rows| rows.members.clone())
    }

    fn sending_servers(&self) -> Reading<'_, Vec<SendingServer>> {
        self.read(|rows| rows.servers.clone())
    }

    fn active(&self, known: Option<Revision>) -> Reading<'_, Option<ActiveState>> {
        self.read(|rows| {
            if known.is_some() && known == rows.revision {
                return None;
            }
            let incidents = rows.incidents.values();
            let pending = rows.deliveries.values();
            let mut deliveries: Vec<_> = pending
                .filter(|d| d.state == DeliveryState::Pending)
                .cloned()
                .collect();
            deliveries.sort_by_key(|d| (d.created_at, d.id));
            Some(ActiveState {
                revision: rows.revision,
                incidents: incidents
                    .filter(|i| i.state != IncidentState::Resolved)
                    .cloned()
                    .collect(),
                deliveries,
                hours: rows.hours.clone(),
            })
        })
    }

    fn save(&self, change: Change, audit: Option<AuditEntry>) -> Changing<'_, ()> {
        self.change(|rows| {
            if rows.revision == Some(change.becomes) {
                return Ok(());
            }
            if rows.revision != change.replaces {
                return Err(ChangeError::Stale);
            }
            rows.revision = Some(change.becomes);
            rows.incidents
                .extend(change.incidents.into_iter().map(|i| (i.id, i)));
            rows.events.extend(change.events);
            rows.deliveries
                .extend(change.deliveries.into_iter().map(|d| (d.id, d)));
            for hour in change.hours {
                rows.hours.retain(|other| other.to != hour.to);
                if hour.sent > 0 {
                    rows.hours.push(hour);
                }
            }
            rows.audit.extend(audit);
            Ok(())
        })
    }

    fn incidents<'a>(
        &'a self,
        viewer: &'a Viewer,
        filter: IncidentFilter,
        after: Option<IncidentCursor>,
        limit: u32,
    ) -> Reading<'a, Vec<Incident>> {
        self.read(|rows| {
            let mut found: Vec<_> = rows.incidents.values().collect();
            found.sort_by_key(|i| std::cmp::Reverse((i.opened_at, i.id)));
            let found = found
                .into_iter()
                .filter(|i| filter.state.is_none_or(|state| state == i.state))
                .filter(|i| {
                    filter
                        .severity
                        .is_none_or(|severity| severity == i.severity)
                })
                .filter(|i| after.is_none_or(|a| (i.opened_at, i.id) < (a.opened_at, a.id)))
                .filter(|i| viewer.view(&i.about).is_some());
            limited(found.cloned(), limit)
        })
    }

    fn incident<'a>(&'a self, viewer: &'a Viewer, id: IncidentId) -> Reading<'a, Option<Incident>> {
        self.read(|rows| {
            let found = rows.incidents.get(&id);
            found.filter(|i| viewer.view(&i.about).is_some()).cloned()
        })
    }

    fn history(&self, id: IncidentId) -> Reading<'_, Vec<IncidentEvent>> {
        self.read(|rows| {
            let events = rows.events.iter().filter(|event| event.incident == id);
            events.cloned().collect()
        })
    }

    fn deliveries<'a>(
        &'a self,
        scopes: &'a [Scope],
        groups: &'a [EventId],
    ) -> Reading<'a, Vec<Delivery>> {
        self.read(|rows| {
            let found = rows.deliveries.values().filter(|delivery| {
                delivery.group.is_some_and(|group| groups.contains(&group))
                    && scopes.iter().any(|scope| scope.contains(delivery.scope))
            });
            found.cloned().collect()
        })
    }

    fn in_app<'a>(
        &'a self,
        viewer: &'a Viewer,
        after: Option<(Timestamp, EventId)>,
        limit: u32,
    ) -> Reading<'a, Vec<InAppNotice>> {
        self.read(|rows| {
            let mut notices: BTreeMap<(Timestamp, EventId), InAppNotice> = BTreeMap::new();
            for event in rows.events.iter().filter(|event| event.in_app) {
                let Some(incident) = rows.incidents.get(&event.incident) else {
                    continue;
                };
                let (Some(group), Some(_)) = (event.group, viewer.view(&incident.about)) else {
                    continue;
                };
                let notice = notices.entry((event.at, group));
                notice
                    .and_modify(|notice| notice.count += 1)
                    .or_insert_with(|| InAppNotice {
                        group,
                        at: event.at,
                        kind: event.kind,
                        rule: incident.rule,
                        count: 1,
                        example: incident.clone(),
                    });
            }
            let newest = notices.into_iter().rev();
            let found = newest.filter(|(key, _)| after.is_none_or(|after| *key < after));
            limited(found.map(|(_, notice)| notice), limit)
        })
    }

    fn record(&self, audit: AuditEntry) -> Reading<'_, ()> {
        self.read(|rows| rows.audit.push(audit))
    }
}
