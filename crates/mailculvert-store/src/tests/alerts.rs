//! The alert store, compared with the one in memory, which is the reference for what each method means.

use mailculvert_alerts::{
    About, AlertStore, Change, Channel, ChannelKind, ConditionKind, Configuration,
    ConfigurationChange, Delivery, DeliveryState, Destination, EventKind, Hour, Incident,
    IncidentCursor, IncidentEvent, IncidentFilter, IncidentState, MemoryAlertStore, Notice,
    NoticeKind, Reader, Severity, Subject, Target, Viewer,
};
use mailculvert_app::{admin::ChangeError, identity::Actor, sources::SourceStore as _};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::*,
    permission::{BuiltinRole, Permission, Principal, Scope},
    quota::{LimitOwner, Period, Unit},
    submission::{MessageClass, SubmissionParts, TenantScope},
};
use serde_json::json;

use super::{
    sources::{add, source},
    support::{Backend, NOW, Site, add_limit, add_site, at, entry, exec, new_id, request, site},
};
use crate::{audit::AuditCheck, dialect::args};

const CONTACT: &str = "canary-contact@example.com";

fn viewer(role: BuiltinRole, scope: Scope) -> Viewer {
    Viewer(vec![(scope, role.permissions())])
}

fn workspace(site: &Site) -> Scope {
    Scope::Workspace {
        workspace: site.tenant.workspace,
    }
}

fn incident(about: About, seconds: i64) -> Incident {
    Incident {
        id: IncidentId::new(at(seconds), super::support::random_bytes()),
        rule: new_id!(AlertRuleId),
        rule_name: "rule".to_owned(),
        condition: ConditionKind::AccountUnhealthy,
        severity: Severity::Warning,
        about,
        detail: "unhealthy".to_owned(),
        state: IncidentState::Open,
        opened_at: at(seconds),
        announced_at: Some(at(seconds)),
        reminded_at: None,
        escalated_at: None,
        acknowledged_at: None,
        resolved_at: None,
        muted: false,
    }
}

fn event(incident: &Incident, group: EventId, kind: EventKind) -> IncidentEvent {
    IncidentEvent {
        id: new_id!(EventId),
        incident: incident.id,
        at: incident.opened_at,
        kind,
        actor: None,
        note: None,
        group: Some(group),
        in_app: true,
    }
}

fn delivery(group: EventId, scope: Scope, address: Option<&str>, seconds: i64) -> Delivery {
    let id = NoticeId::new(at(seconds), super::support::random_bytes());
    Delivery {
        id,
        group: Some(group),
        scope,
        to: Destination {
            channel: new_id!(AlertChannelId),
            address: address.map(|address| address.parse().unwrap()),
        },
        reader: address.map(|_| Reader {
            user: new_id!(UserId),
            needs: vec![(scope, Permission::ProviderRead)],
        }),
        notice: Notice {
            id,
            kind: NoticeKind::Opened,
            severity: Severity::Warning,
            condition: Some(ConditionKind::AccountUnhealthy),
            rule: Some("rule".to_owned()),
            at: at(seconds),
            subjects: Vec::new(),
            more: 1,
            unnamed: 0,
            withheld: 0,
        },
        state: DeliveryState::Pending,
        created_at: at(seconds),
        attempts: 0,
        next_at: at(seconds),
        claimed_until: None,
        trouble: None,
    }
}

fn change(replaces: Option<EventId>) -> Change {
    Change {
        replaces,
        becomes: new_id!(EventId),
        incidents: Vec::new(),
        events: Vec::new(),
        deliveries: Vec::new(),
        hours: Vec::new(),
    }
}

pub async fn alert_configuration_is_encrypted_and_versioned(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let first = store.configuration().await.unwrap();
    assert_eq!(first, Configuration::default());
    let channel = Channel {
        id: new_id!(AlertChannelId),
        scope: Scope::Instance,
        kind: ChannelKind::Smtp,
        name: "mail".to_owned().try_into().unwrap(),
        settings: json!({ "host": "canary-host" })
            .as_object()
            .unwrap()
            .clone(),
        secrets_set: vec!["password".to_owned()],
    };
    let mut next = Configuration {
        version: 1,
        channels: vec![channel.clone()],
        ..first
    };
    next.rules[0].notify = vec![Target::Contact {
        channel: channel.id,
        address: CONTACT.parse().unwrap(),
    }];
    let save = |replaces, configuration: &Configuration, secret: Option<&str>| {
        let secrets = secret.map(|text| {
            let secret = ("password", Secret::new(text.to_owned()));
            (channel.id, vec![secret])
        });
        let change = ConfigurationChange {
            replaces,
            configuration: configuration.clone(),
            secrets: secrets.into_iter().collect(),
        };
        store.save_configuration(change, vec![entry("alert.rule.save")])
    };
    save(0, &next, Some("canary-secret")).await.unwrap();
    let stale = save(0, &next, None).await.unwrap_err();
    assert!(matches!(stale, ChangeError::Stale));
    assert_eq!(store.configuration().await.unwrap(), next);
    assert!(store.channel_secrets(0).await.unwrap().is_none());
    let secrets = store.channel_secrets(1).await.unwrap().unwrap();
    assert_eq!(secrets[0].0, channel.id);
    assert_eq!(secrets[0].1[0].1.expose(), "canary-secret");

    next.version = 2;
    save(1, &next, None).await.unwrap();
    assert_eq!(store.channel_secrets(2).await.unwrap().unwrap().len(), 1);
    next.version = 3;
    next.channels.clear();
    save(2, &next, None).await.unwrap();
    assert!(store.channel_secrets(3).await.unwrap().unwrap().is_empty());
    assert_eq!(site.count("alert_channel_secrets").await, 0);
    let sealed = site
        .rows("SELECT document_enc FROM alert_settings", &[])
        .await;
    let sealed = sealed[0].bytes("document_enc").unwrap();
    assert!(!sealed.windows(6).any(|part| part == b"canary"));
    let audited = store.verify_audit().await.unwrap();
    assert!(matches!(audited, AuditCheck::Intact { .. }));
}

pub async fn incidents_and_notices_are_like_those_in_memory(backend: &Backend) {
    let site = site(backend).await;
    let other = add_site(&site.store).await;
    let memory = MemoryAlertStore::default();
    let stores: [&dyn AlertStore; 2] = [&site.store, &memory];
    let account = |scope, shared_with, name: &str| About {
        subject: Subject::Account(new_id!(AccountId)),
        scope,
        shared_with,
        name: name.to_owned(),
    };
    let queue = About {
        subject: Subject::Queue {
            tenant: site.tenant,
            class: MessageClass::Otp,
        },
        scope: Scope::Environment(site.tenant),
        shared_with: Vec::new(),
        name: "queue".to_owned(),
    };
    let incidents = vec![
        incident(account(workspace(&site), Vec::new(), "own"), 1),
        incident(account(workspace(&other), Vec::new(), "foreign"), 1),
        incident(
            account(Scope::Instance, vec![site.tenant.workspace], "shared"),
            2,
        ),
        incident(queue, 3),
        incident(account(Scope::Instance, Vec::new(), "nobody"), 4),
    ];
    let groups = [new_id!(EventId), new_id!(EventId)];
    let events: Vec<_> = incidents
        .iter()
        .map(|one| {
            event(
                one,
                groups[usize::from(one.opened_at > at(1))],
                EventKind::Opened,
            )
        })
        .collect();
    let contact = delivery(groups[0], workspace(&site), Some(CONTACT), 5);
    let place = delivery(groups[0], Scope::Instance, None, 6);
    let hour = |sent| Hour {
        to: contact.to.clone(),
        started_at: at(5),
        sent,
        withheld: 2,
    };
    let first = Change {
        incidents: incidents.clone(),
        events: events.clone(),
        deliveries: vec![contact.clone(), place.clone()],
        hours: vec![hour(1)],
        ..change(None)
    };
    for store in stores {
        store.save(first.clone(), None).await.unwrap();
        // The reply was lost, and the caller tries again.
        store.save(first.clone(), None).await.unwrap();
        let late = store.save(change(None), None).await.unwrap_err();
        assert!(matches!(late, ChangeError::Stale));
        let known = store.active(Some(first.becomes)).await.unwrap();
        assert!(known.is_none());
        let active = store.active(None).await.unwrap().unwrap();
        assert_eq!(active.revision, Some(first.becomes));
        assert_eq!(active.incidents.len(), 5);
        assert_eq!(active.deliveries, [contact.clone(), place.clone()]);
        assert_eq!(active.hours, [hour(1)]);
    }

    let viewers = [
        viewer(BuiltinRole::SuperAdmin, Scope::Instance),
        viewer(BuiltinRole::Viewer, workspace(&site)),
        viewer(BuiltinRole::Viewer, workspace(&other)),
        viewer(BuiltinRole::Viewer, Scope::Environment(site.tenant)),
        Viewer(vec![(
            Scope::Instance,
            mailculvert_domain::permission::PermissionSet::of(&[Permission::MessageRead]),
        )]),
        Viewer(Vec::new()),
    ];
    let mut counts = Vec::new();
    for viewer in &viewers {
        let mut seen = Vec::new();
        for store in stores {
            let filter = IncidentFilter::default();
            let all = store.incidents(viewer, filter, None, 10).await.unwrap();
            let mut paged = Vec::new();
            let mut after = None;
            while let Some(one) = store
                .incidents(viewer, filter, after, 1)
                .await
                .unwrap()
                .pop()
            {
                after = Some(IncidentCursor {
                    opened_at: one.opened_at,
                    id: one.id,
                });
                paged.push(one);
            }
            assert_eq!(paged, all);
            for one in &incidents {
                let found = store.incident(viewer, one.id).await.unwrap();
                assert_eq!(found.is_some(), all.contains(one));
            }
            let mut told = Vec::new();
            let mut after = None;
            while let Some(notice) = store.in_app(viewer, after, 1).await.unwrap().pop() {
                after = Some((notice.at, notice.group));
                assert!(viewer.view(&notice.example.about).is_some());
                told.push((notice.group, notice.at, notice.count));
            }
            seen.push((all, told));
        }
        assert_eq!(seen[0], seen[1]);
        counts.push(seen[0].0.len());
    }
    assert_eq!(counts, [5, 3, 1, 2, 1, 0]);

    // The next step: one is resolved, one notice is sent, and the hour ends.
    let mut resolved = incidents[0].clone();
    resolved.state = IncidentState::Resolved;
    resolved.resolved_at = Some(at(9));
    let user = Actor::Principal(Principal::User(new_id!(UserId)));
    let closed = IncidentEvent {
        actor: Some(user),
        note: Some("done".to_owned()),
        group: None,
        in_app: false,
        at: at(9),
        ..event(&resolved, groups[0], EventKind::Closed)
    };
    let sent = Delivery {
        state: DeliveryState::Sent,
        attempts: 1,
        ..contact.clone()
    };
    let second = Change {
        incidents: vec![resolved.clone()],
        events: vec![closed.clone()],
        deliveries: vec![sent.clone()],
        hours: vec![hour(0)],
        ..change(Some(first.becomes))
    };
    let everybody = viewer(BuiltinRole::SuperAdmin, Scope::Instance);
    for store in stores {
        let audit = Some(entry("incident.close"));
        store.save(second.clone(), audit).await.unwrap();
        let active = store.active(Some(first.becomes)).await.unwrap().unwrap();
        assert_eq!(active.incidents.len(), 4);
        assert_eq!(active.deliveries, std::slice::from_ref(&place));
        assert!(active.hours.is_empty());
        let filter = IncidentFilter {
            state: Some(IncidentState::Resolved),
            severity: Some(Severity::Warning),
        };
        let found = store.incidents(&everybody, filter, None, 10).await.unwrap();
        assert_eq!(found, [resolved.clone()]);
        let critical = IncidentFilter {
            state: None,
            severity: Some(Severity::Critical),
        };
        let found = store.incidents(&everybody, critical, None, 10).await;
        assert!(found.unwrap().is_empty());
        let history = store.history(resolved.id).await.unwrap();
        assert_eq!(history, [events[0].clone(), closed.clone()]);
        let deliveries = async |scope| store.deliveries(&[scope], &groups).await.unwrap();
        assert_eq!(
            deliveries(Scope::Instance).await,
            [sent.clone(), place.clone()]
        );
        assert_eq!(
            deliveries(workspace(&site)).await,
            std::slice::from_ref(&sent)
        );
        assert!(deliveries(workspace(&other)).await.is_empty());
    }
    let changes = site.store.incident_changes(at(2), 10).await.unwrap();
    let changed: Vec<_> = changes.iter().map(|(_, _, id, _)| *id).collect();
    assert_eq!(
        changed,
        [2, 3, 4, 0].map(|n: usize| incidents[n].id),
        "from the given time on"
    );
}

pub async fn one_of_two_instances_acts_on_a_state(backend: &Backend) {
    let site = site(backend).await;
    let about = || About {
        subject: Subject::Disk,
        scope: Scope::Instance,
        shared_with: Vec::new(),
        name: "Data volume".to_owned(),
    };
    let open = || Change {
        incidents: vec![incident(about(), 1)],
        ..change(None)
    };
    let (one, two) = tokio::join!(site.store.save(open(), None), site.store.save(open(), None));
    assert_ne!(one.is_ok(), two.is_ok(), "{one:?} {two:?}");
    assert_eq!(site.count("alert_incidents").await, 1);
}

pub async fn members_and_sending_servers_are_those_of_now(backend: &Backend) {
    let site = site(backend).await;
    let users: [(&str, Option<i64>, bool); 3] = [
        ("ann@example.com", None, true),
        ("bob@example.com", Some(5), true),
        ("eve@example.com", None, false),
    ];
    let mut ids = Vec::new();
    for (email, disabled_at, has_grant) in users {
        let id = new_id!(UserId);
        let new = "INSERT INTO users (id, email, display_name, created_at, disabled_at) VALUES (?, ?, 'User', 0, ?)";
        exec(&site.store, new, &args![id, email, disabled_at]).await;
        if has_grant {
            let grant = "INSERT INTO role_grants (id, principal_kind, principal_id, role, workspace_id, granted_by, created_at)
                         VALUES (?, 'user', ?, 'viewer', ?, 'console', 0)";
            let values = args![new_id!(GrantId), id, site.tenant.workspace];
            exec(&site.store, grant, &values).await;
        }
        ids.push(id);
    }
    let members = site.store.members().await.unwrap();
    let [ann] = &members[..] else {
        panic!("{members:?}");
    };
    assert_eq!(
        (ann.user, ann.address.as_str()),
        (ids[0], "ann@example.com")
    );
    assert_eq!(ann.grants[0].scope(), workspace(&site));
    // Rights that a session would withhold bring no notices either.
    let count = async || site.store.members().await.unwrap().len();
    let rule = async |sql, required: bool| {
        exec(&site.store, sql, &args![required]).await;
    };
    let of_workspace = "UPDATE workspaces SET require_second_factor = ?";
    let of_instance = "UPDATE identity_settings SET require_second_factor = ?";
    for sql in [of_workspace, of_instance] {
        rule(sql, true).await;
        assert_eq!(count().await, 0, "{sql}");
        rule(sql, false).await;
        assert_eq!(count().await, 1, "{sql}");
    }
    rule(of_instance, true).await;
    let passkey =
        "INSERT INTO passkeys (id, user_id, name, credential_sha256, document, created_at)
                   VALUES ('pk1', ?, 'key', 'digest', '{}', 0)";
    exec(&site.store, passkey, &args![ids[0]]).await;
    assert_eq!(count().await, 1);
    let servers = site.store.sending_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].host, "smtp.example");
}

pub async fn facts_come_from_the_tables(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Project(site.tenant.project);
    let limit = add_limit(&site.store, owner, Unit::Messages, 10, Period::Hour).await;
    let one = source(&site);
    let staging = TenantScope {
        environment: mailculvert_domain::submission::Environment::Staging,
        ..site.tenant
    };
    let mut elsewhere = one.clone();
    elsewhere.tenant = staging;
    add(&site, elsewhere).await;
    assert_eq!(site.store.inputs().await.unwrap().sources.len(), 1);
    site.submit(1).await;
    // Planned for later, so nobody waits for it.
    let planned = SubmissionParts {
        send_at: Some(at(1000)),
        ..site.parts(1)
    };
    site.accept(request(planned)).await;

    let facts = site.store.alert_facts(at(60)).await.unwrap();
    let snapshot = facts.snapshot;
    let queues = snapshot.queues.unwrap();
    assert_eq!(queues.len(), 1);
    assert_eq!((queues[0].messages, queues[0].oldest_at), (1, NOW));
    let quotas = snapshot.quotas.unwrap();
    assert_eq!(quotas[0].about.subject, Subject::Limit(limit));
    assert_eq!((quotas[0].remaining, quotas[0].cap), (10, 10));
    let accounts = snapshot.accounts.unwrap();
    assert_eq!(accounts[0].about.subject, Subject::Account(site.account));
    let credentials = snapshot.credentials.unwrap();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].expires_at, Some(at(1_000_000)));
    let account = "INSERT INTO service_accounts (id, workspace_id, name, created_at)
                   VALUES ('sva1', ?, 'Deploy', 0)";
    exec(&site.store, account, &args![site.tenant.workspace]).await;
    let mut tokens = Vec::new();
    for (name, revoked_at) in [("ended", None), ("revoked", Some(at(5)))] {
        let token = new_id!(ServiceTokenId);
        let new = "INSERT INTO service_account_tokens
                     (id, service_account_id, name, lookup, verifier, allowed_networks, created_at, expires_at, revoked_at)
                   VALUES (?, 'sva1', ?, ?, ?, '[]', 0, ?, ?)";
        let values = args![token, name, name, &[0_u8][..], at(10), revoked_at];
        exec(&site.store, new, &values).await;
        tokens.push(token);
    }
    let facts = site.store.alert_facts(at(60)).await.unwrap();
    let credentials = facts.snapshot.credentials.unwrap();
    assert_eq!(credentials.len(), 2, "not the one that was revoked");
    assert_eq!(
        credentials[1].about.subject,
        Subject::ServiceToken(tokens[0])
    );
    assert_eq!(credentials[1].about.scope, workspace(&site));
    assert_eq!(credentials[1].about.name, "Deploy, ended");
    assert_eq!(credentials[1].expires_at, Some(at(10)));
    assert!(snapshot.unknown_outcomes.unwrap().is_empty());
    assert!(snapshot.dead_letters.unwrap().is_empty());
    let mut sending: Vec<_> = facts.sending.iter().map(|(tenant, _)| *tenant).collect();
    sending.sort_by_key(|tenant| tenant.environment);
    assert_eq!(sending, [site.tenant, staging]);
    // Unknown to this store: it must open and resolve nothing.
    assert!(snapshot.connectors.is_none() && snapshot.routes.is_none());

    let hold = "UPDATE jobs SET state = 'held', run_at = 9223372036854775807 WHERE ready_at <= ?";
    exec(&site.store, hold, &args![NOW]).await;
    let dead = "UPDATE messages SET dead_at = ?, dead_reason = 'test'";
    exec(&site.store, dead, &args![at(50)]).await;
    let snapshot = site.store.alert_facts(at(60)).await.unwrap().snapshot;
    assert_eq!(snapshot.unknown_outcomes.unwrap()[0].waiting, 1);
    assert_eq!(snapshot.dead_letters.unwrap()[0].added_in_last_hour, 2);
    let snapshot = site.store.alert_facts(at(7200)).await.unwrap().snapshot;
    assert!(snapshot.dead_letters.unwrap().is_empty());
}

pub async fn instances_see_what_the_others_saw(backend: &Backend) {
    let site = site(backend).await;
    let (one, two) = (new_id!(InstanceId), new_id!(InstanceId));
    let share = async |instance, own: &str, now| {
        let own = own.to_owned();
        let shared = site
            .store
            .share_observations(instance, &own, at(now - 30), at(now));
        shared.await.unwrap()
    };
    assert!(share(one, "a", 0).await.is_empty());
    let seen = share(two, "b", 10).await;
    if backend.is_sqlite() {
        assert!(seen.is_empty());
        return;
    }
    assert_eq!(seen, ["a"]);
    assert_eq!(share(one, "c", 20).await, ["b"]);
    assert_eq!(share(two, "d", 25).await, ["c"]);
    // The first one is gone.
    assert!(share(two, "e", 60).await.is_empty());
}
