use std::collections::BTreeSet;

use mailculvert_app::{
    admin::{AdminStore as _, ChangeError, DefaultPolicy, MessageCursor, MessageFilter},
    ports::{DispatchStore as _, Reply},
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    id::*,
    permission::{Resource, Scope},
    routing::Policy,
    state::{AccountState, MessageState, RecipientOutcome},
    submission::{Environment, MessageClass, SubmissionParts, TenantScope},
};
use tokio::task::JoinSet;

use super::support::{
    Backend, INSTANCE, NOW, Site, add_account, add_credential, add_project, add_site, at, entry,
    keyring, new_account, new_credential, new_id, open, request, site, state_change,
};
use crate::{MigrateError, dialect::args};

/// Timeouts and the shutdown drop queries at any point. Each must give its connection back in the end.
pub async fn a_query_dropped_halfway_costs_no_connection(backend: &Backend) {
    let database = backend.empty().await;
    let db = database.connect().await;
    let patience = std::time::Duration::from_secs(30);
    let answers = async || {
        let query = async { db.read().await?.rows("SELECT 1 AS n", &[]).await };
        let answer = tokio::time::timeout(patience, query).await;
        answer.expect("a connection is free").unwrap();
    };
    // Many more drops than there are connections, at each of the first points where a query waits.
    for (n, waits) in (0..160).zip((0..8).cycle()) {
        // Otherwise only the opening of a connection would be interrupted.
        answers().await;
        // A statement that no connection has prepared yet.
        let sql = format!("SELECT {n} AS n");
        let mut query = std::pin::pin!(async { db.read().await?.rows(sql, &[]).await });
        let mut left = waits;
        std::future::poll_fn(|context| {
            if query.as_mut().poll(context).is_ready() || left == 0 {
                return std::task::Poll::Ready(());
            }
            left -= 1;
            std::task::Poll::Pending
        })
        .await;
    }
    answers().await;
    let closed = tokio::time::timeout(patience, db.close()).await;
    closed.expect("the pool closes");
}

pub async fn migrates_once_when_many_instances_start(backend: &Backend) {
    let database = backend.empty().await;
    let mut starts = JoinSet::new();
    for _ in 0..6 {
        let db = database.connect().await;
        starts.spawn(async move { db.migrate(NOW).await });
    }
    let results = starts.join_all().await;
    let db = database.connect().await;
    if backend.is_sqlite() {
        // One at a time: whoever comes while another one is there goes away.
        assert!(results.iter().any(Result::is_ok));
        let refused = results.iter().filter_map(|result| result.as_ref().err());
        for error in refused {
            assert!(matches!(error, MigrateError::InUse), "{error}");
        }
    } else {
        assert!(results.iter().all(Result::is_ok), "{results:?}");
    }
    db.migrate(at(5)).await.unwrap();
    db.check_schema().await.unwrap();
    let site = add_site(&open(db, &keyring()).await).await;
    assert_eq!(site.count("schema_migrations").await, 1);
    assert_eq!(site.count("storage_role").await, 1);
}

pub async fn refuses_newer_changed_and_interrupted_schemas(backend: &Backend) {
    let empty = backend.empty().await.connect().await;
    assert!(matches!(
        empty.check_schema().await,
        Err(MigrateError::OlderDatabase {
            found: 0,
            supported: 1
        })
    ));
    let site = site(backend).await;
    let db = &site.store.db;
    site.run("UPDATE schema_migrations SET finished_at = NULL", &[])
        .await;
    assert!(matches!(
        db.migrate(NOW).await,
        Err(MigrateError::Interrupted { version: 1 })
    ));
    assert!(matches!(
        db.check_schema().await,
        Err(MigrateError::Interrupted { version: 1 })
    ));
    site.run(
        "UPDATE schema_migrations SET finished_at = 1, checksum = 'other'",
        &[],
    )
    .await;
    assert!(matches!(
        db.migrate(NOW).await,
        Err(MigrateError::ChecksumMismatch { version: 1 })
    ));
    assert!(matches!(
        db.check_schema().await,
        Err(MigrateError::ChecksumMismatch { version: 1 })
    ));
    site.run("UPDATE schema_migrations SET version = 99", &[])
        .await;
    for result in [db.migrate(NOW).await, db.check_schema().await] {
        assert!(matches!(
            result,
            Err(MigrateError::NewerDatabase {
                found: 99,
                supported: 1
            })
        ));
    }
}

pub async fn second_instance_is_refused_only_on_sqlite(backend: &Backend) {
    let database = backend.empty().await;
    let db = database.connect().await;
    db.migrate(NOW).await.unwrap();
    let keyring = keyring();
    let first = open(db, &keyring).await;
    let running = first.register(new_id!(InstanceId), NOW).await.unwrap();
    let site = add_site(&first).await;
    // Leased until the 60th second.
    let message = site.submit_leased(1).await.message_id;

    let db = database.connect().await;
    let second = open(db.clone(), &keyring).await;
    db.check_schema().await.unwrap();
    if !backend.is_sqlite() {
        db.migrate(at(1)).await.unwrap();
        let other = second.register(new_id!(InstanceId), at(1)).await;
        other.unwrap().leave().await.unwrap();
        running.heartbeat(at(9)).await.unwrap();
        let alive = second.instances(at(9)).await.unwrap();
        assert_eq!(alive, [(running.id(), at(9))]);
        assert_eq!(second.recover_expired(at(9), 10).await.unwrap(), 0);
        return;
    }
    assert!(matches!(db.migrate(at(1)).await, Err(MigrateError::InUse)));
    let refused = second.register(new_id!(InstanceId), at(1)).await;
    assert!(refused.is_err(), "nobody may get around the lock");
    assert_eq!(second.recover_expired(at(1), 10).await.unwrap(), 0);
    // A crash leaves the row and the lease behind, but not the lock.
    drop((running, first, site));
    db.migrate(at(2)).await.unwrap();
    let next = second.register(new_id!(InstanceId), at(2)).await.unwrap();
    let alive = second.instances(NOW).await.unwrap();
    assert_eq!(alive, [(next.id(), at(2))]);
    assert_eq!(second.recover_expired(at(2), 10).await.unwrap(), 1);
    let job = "SELECT id FROM jobs WHERE state = 'queued' AND message_id = ?";
    let mut tx = db.read().await.unwrap();
    assert!(tx.row(job, &args![message]).await.unwrap().is_some());
}

pub async fn one_of_two_changes_to_a_version_wins(backend: &Backend) {
    let site = site(backend).await;
    let audited = site.count("audit_entries").await;
    let change = |state| {
        let mut change = state_change(site.account, 3, state);
        change.acknowledge_last = true;
        site.store
            .change_account_state(change, entry("account.state"))
    };
    let results = tokio::join!(
        change(AccountState::Draining),
        change(AccountState::Disabled)
    );
    let (winner, loser) = match results {
        (Ok(winner), Err(loser)) | (Err(loser), Ok(winner)) => (winner, loser),
        other => panic!("{other:?}"),
    };
    assert!(matches!(loser, ChangeError::Stale));
    assert_eq!(winner.version, 4);
    let stored = site.store.account(INSTANCE, site.account).await.unwrap();
    assert_eq!(stored.unwrap(), winner);
    assert_eq!(site.count("audit_entries").await, audited + 1);
}

/// Each of them sees the other one enabled, unless they take turns.
pub async fn two_accounts_stopped_at_once_leave_one(backend: &Backend) {
    let site = site(backend).await;
    let other = add_account(&site.store, None, None).await;
    let stop = |id| {
        let change = state_change(id, 3, AccountState::Disabled);
        site.store
            .change_account_state(change, entry("account.state"))
    };
    let (first, second) = tokio::join!(stop(site.account), stop(other));
    let refused = [&first, &second].map(|r| matches!(r, Err(ChangeError::LastAccount)));
    assert_eq!(refused.iter().filter(|refused| **refused).count(), 1);
    assert_eq!(site.count("accounts WHERE state = 'enabled'").await, 1);
}

pub async fn default_policies_fill_only_empty_environments(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let id = add_account(store, None, None).await;
    let unrouted = store.unrouted_environments(id).await.unwrap();
    let environments: BTreeSet<_> = unrouted.iter().map(|tenant| tenant.environment).collect();
    let expected = BTreeSet::from([Environment::Development, Environment::Staging]);
    assert_eq!(environments, expected, "production has a policy");

    let policies = |site: &Site| -> Vec<DefaultPolicy> {
        let all = Environment::ALL.iter().map(|environment| {
            let own = Site {
                policy: new_id!(PolicyId),
                ..site.clone()
            };
            DefaultPolicy {
                tenant: TenantScope {
                    environment: *environment,
                    ..site.tenant
                },
                name: "Default".to_owned().try_into().unwrap(),
                policy: Policy::try_from(own.draft()).unwrap(),
            }
        });
        all.collect()
    };
    let mut change = state_change(id, 2, AccountState::Draining);
    change.policies = policies(&site);
    let stale = store.change_account_state(change.clone(), entry("account.state"));
    assert!(matches!(stale.await, Err(ChangeError::Stale)));
    assert_eq!(site.count("routing_policies").await, 1);

    change.version = 3;
    let changed = store.change_account_state(change, entry("account.state"));
    changed.await.unwrap();
    assert_eq!(site.count("routing_policies").await, 3);
    assert_eq!(site.count("policy_bindings").await, 3);
    let routed = store.routing_inputs(site.tenant, NOW).await.unwrap();
    assert_eq!(
        routed.policy.unwrap().id(),
        site.policy,
        "it was there first"
    );
    let staging = TenantScope {
        environment: Environment::Staging,
        ..site.tenant
    };
    let routed = store.routing_inputs(staging, NOW).await.unwrap();
    assert_ne!(routed.policy.unwrap().id(), site.policy);
    assert!(store.unrouted_environments(id).await.unwrap().is_empty());
}

pub async fn account_secrets_open_only_for_their_account_and_version(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let connection = store.account_connection(site.account, 3).await.unwrap();
    let connection = connection.unwrap();
    let [(name, secret)] = &connection.secrets[..] else {
        panic!("one secret expected");
    };
    assert_eq!(
        (name.as_str(), secret.expose().as_str()),
        ("password", "correct horse")
    );
    assert_eq!(connection.max_concurrency, 4);
    assert!(!format!("{connection:?}").contains("horse"));
    let old = store.account_connection(site.account, 2).await.unwrap();
    assert!(old.is_none());

    let shown = store
        .account(INSTANCE, site.account)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(shown.secrets_set, ["password"]);
    // The ciphertext of another account does not open.
    let other = add_account(store, Some(site.tenant.workspace), None).await;
    let rows = site
        .rows(
            "SELECT secret_enc FROM accounts WHERE id = ?",
            &args![other],
        )
        .await;
    let copy = "UPDATE accounts SET secret_enc = ? WHERE id = ?";
    let sealed = rows[0].bytes("secret_enc").unwrap();
    site.run(copy, &args![sealed, site.account]).await;
    assert!(store.account_connection(site.account, 3).await.is_err());

    let mut lost = new_account(Some(new_id!(WorkspaceId)));
    lost.secrets.clear();
    let created = store.create_account(lost, entry("account.create"));
    assert!(matches!(created.await, Err(ChangeError::NotFound)));
}

pub async fn a_rotated_secret_replaces_only_its_field(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let id = site.account;
    let secrets = async |id, version| {
        let connection = store.account_connection(id, version).await.unwrap();
        let secrets = connection.unwrap().secrets.into_iter();
        let secrets = secrets.map(|(name, value)| format!("{name}={}", value.expose()));
        secrets.collect::<Vec<_>>()
    };
    let save = |version, field, value: &str| {
        let value = Secret::new(value.to_owned());
        store.save_account_secret(id, version, field, value)
    };
    // At the same time, each field by its own rotation.
    let saved = tokio::join!(
        save(3, "access", "one"),
        save(3, "password", "two"),
        save(3, "refresh", "three"),
    );
    assert!(saved.0.is_ok() && saved.1.is_ok() && saved.2.is_ok());
    let expected = ["access=one", "password=two", "refresh=three"];
    assert_eq!(secrets(id, 3).await, expected);
    // Based on an older or a missing account it changes nothing, and is no error.
    save(2, "password", "late").await.unwrap();
    assert_eq!(secrets(id, 3).await, expected);
    let shown = store.account(INSTANCE, id).await.unwrap().unwrap();
    assert_eq!(shown.secrets_set, ["access", "password", "refresh"]);
}

/// Delivers one message, so that every read has something to find.
pub async fn delivered(site: &Site) -> MessageId {
    let job = site.submit_leased(2).await;
    let started = site.start(&job, at(1)).await;
    site.store
        .mark_committing(job.lease, started.attempt, at(2))
        .await
        .unwrap();
    let outcomes = [RecipientOutcome::Accepted, RecipientOutcome::Throttled];
    let mut settlement = started.settlement(&outcomes, at(3));
    settlement.reply = Some(Reply {
        code: 451,
        enhanced: None,
        text: "try later".to_owned(),
    });
    site.store.settle_attempt(settlement).await.unwrap();
    job.message_id
}

/// Which reads find something of this site with these scopes.
async fn visible(site: &Site, scopes: &[Scope], message: MessageId) -> Vec<&'static str> {
    let store = &site.store;
    let everything = MessageFilter::default();
    let messages = store.messages(scopes, &everything, None, 50).await.unwrap();
    let projects = store.projects(scopes, None, 50).await.unwrap();
    let accounts = store.accounts(scopes, None, 50).await.unwrap();
    let credentials = store.credentials(scopes, None, 50).await.unwrap();
    let project = store.project(scopes, site.tenant.project).await.unwrap();
    let account = store.account(scopes, site.account).await.unwrap();
    let credential = store.credential(scopes, site.credential).await.unwrap();
    let detail = store.message(scopes, message).await.unwrap();
    let timeline = store.timeline(scopes, message, None, 50).await.unwrap();
    let attempts = store.attempts(scopes, message).await.unwrap();
    let found = [
        ("messages", messages.iter().any(|m| m.id == message)),
        ("message", detail.is_some()),
        ("timeline", timeline.is_some()),
        ("attempts", attempts.is_some()),
        (
            "projects",
            projects.iter().any(|p| p.id == site.tenant.project),
        ),
        ("project", project.is_some()),
        ("accounts", accounts.iter().any(|a| a.id == site.account)),
        ("account", account.is_some()),
        (
            "credentials",
            credentials.iter().any(|c| c.id == site.credential),
        ),
        ("credential", credential.is_some()),
    ];
    found
        .iter()
        .filter(|(_, seen)| *seen)
        .map(|(read, _)| *read)
        .collect()
}

pub async fn nothing_crosses_scopes(backend: &Backend) {
    const OF_MESSAGE: [&str; 4] = ["messages", "message", "timeline", "attempts"];
    let site = site(backend).await;
    let message = delivered(&site).await;
    let TenantScope {
        workspace, project, ..
    } = site.tenant;
    let own = visible(&site, &[Scope::Workspace { workspace }], message).await;
    assert_eq!(own.len(), 10, "{own:?}");
    let of_project = visible(&site, &[Scope::Project { workspace, project }], message).await;
    let expected = [
        &OF_MESSAGE[..],
        &["projects", "project", "credentials", "credential"],
    ];
    assert_eq!(of_project, expected.concat());

    // Another project of the same workspace, another environment, a message of its own, another tenant
    // and mixtures of real identifiers from both.
    let sibling = TenantScope {
        project: new_id!(ProjectId),
        ..site.tenant
    };
    add_project(&site.store, sibling).await;
    let stranger = add_site(&site.store).await;
    let resource = |tenant, resource| Scope::Resource { tenant, resource };
    let foreign = [
        Scope::Project {
            workspace,
            project: sibling.project,
        },
        Scope::Environment(sibling),
        Scope::Environment(TenantScope {
            environment: Environment::Staging,
            ..site.tenant
        }),
        Scope::Workspace {
            workspace: stranger.tenant.workspace,
        },
        Scope::Project {
            workspace: stranger.tenant.workspace,
            project,
        },
        resource(site.tenant, Resource::Message(new_id!(MessageId))),
        resource(sibling, Resource::Message(message)),
        resource(stranger.tenant, Resource::Credential(site.credential)),
    ];
    let audited = site.count("audit_entries").await;
    for scope in foreign {
        let seen = visible(&site, &[scope], message).await;
        assert!(seen.is_empty(), "{seen:?} with {scope:?}");
        let mut change = state_change(site.account, 3, AccountState::Draining);
        change.scope = scope;
        change.acknowledge_last = true;
        let changed = site
            .store
            .change_account_state(change, entry("account.state"));
        assert!(matches!(changed.await, Err(ChangeError::NotFound)));
        let audit = entry("credential.revoke");
        let revoked = site
            .store
            .revoke_credential(scope, site.credential, NOW, audit);
        assert!(matches!(revoked.await, Err(ChangeError::NotFound)));
    }
    assert!(visible(&site, &[], message).await.is_empty());
    let usable = async |workspace, id| {
        let account = site.store.usable_account(workspace, id).await;
        account.unwrap().is_some()
    };
    assert!(usable(workspace, site.account).await);
    assert!(!usable(stranger.tenant.workspace, site.account).await);
    let unrouted = site
        .store
        .unrouted_environments(site.account)
        .await
        .unwrap();
    assert!(unrouted.iter().all(|tenant| tenant.workspace == workspace));
    let mut misplaced = new_credential(site.tenant);
    misplaced.record.tenant.workspace = stranger.tenant.workspace;
    let created = site
        .store
        .create_credential(misplaced, entry("credential.create"));
    assert!(matches!(created.await, Err(ChangeError::NotFound)));
    assert_eq!(
        site.count("audit_entries").await,
        audited,
        "nothing changed"
    );

    let only = resource(site.tenant, Resource::Message(message));
    delivered(&site).await;
    assert_eq!(visible(&site, &[only], message).await, OF_MESSAGE);
    let everything = MessageFilter::default();
    let list = site.store.messages(&[only], &everything, None, 50).await;
    assert_eq!(list.unwrap().len(), 1);
    // A narrow scope in front of the instance scope must not spoil the arguments.
    let mixed = [only, Scope::Instance];
    let list = site.store.messages(&mixed, &everything, None, 50).await;
    assert_eq!(list.unwrap().len(), 2);
}

pub async fn a_login_finds_every_credential_of_a_live_project(backend: &Backend) {
    let site = site(backend).await;
    let id = add_credential(&site.store, site.tenant).await;
    let lookup = format!("lookup-{id}");
    let login = async || site.store.login(&lookup).await.unwrap();
    let (credential, verifier) = login().await.unwrap();
    assert_eq!((credential.id, verifier), (id, vec![7; 32]));
    let stored = site.store.credential(INSTANCE, id).await.unwrap().unwrap();
    assert_eq!(credential, stored);
    assert_eq!(stored.allowed_networks, ["192.0.2.0/24".parse().unwrap()]);

    let tenant = Scope::Environment(site.tenant);
    for now in [at(5), at(9)] {
        let audit = entry("credential.revoke");
        let revoked = site.store.revoke_credential(tenant, id, now, audit);
        revoked.await.unwrap();
    }
    assert_eq!(login().await.unwrap().0.revoked_at, Some(at(5)));
    let archive = "UPDATE projects SET archived_at = 1 WHERE id = ?";
    site.run(archive, &args![site.tenant.project]).await;
    assert!(login().await.is_none());
}

pub async fn message_list_pages_and_filters(backend: &Backend) {
    let site = site(backend).await;
    let mut expected = Vec::new();
    for i in 0..7 {
        // Pairs share a time, so only the ID keeps the pages apart.
        let parts = SubmissionParts {
            received_at: at(i / 2),
            class: if i == 6 {
                MessageClass::Otp
            } else {
                MessageClass::Transactional
            },
            ..site.parts(1)
        };
        let request = request(parts);
        expected.push((at(i / 2), request.message_id));
        site.accept(request).await;
    }
    expected.sort_unstable_by(|a, b| b.cmp(a));
    let expected: Vec<MessageId> = expected.into_iter().map(|(_, id)| id).collect();
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let everything = MessageFilter::default();
        let page = site.store.messages(INSTANCE, &everything, cursor, 3);
        let page = page.await.unwrap();
        assert!(page.len() <= 3);
        seen.extend(page.iter().map(|message| message.id));
        let Some(last) = page.last() else { break };
        cursor = Some(MessageCursor {
            created_at: last.created_at,
            id: last.id,
        });
    }
    assert_eq!(seen, expected);

    let sent = delivered(&site).await;
    let detail = site.store.message(INSTANCE, sent).await.unwrap().unwrap();
    let attempts = site.store.attempts(INSTANCE, sent).await.unwrap().unwrap();
    let find = async |filter: MessageFilter| -> BTreeSet<MessageId> {
        let found = site.store.messages(INSTANCE, &filter, None, 50);
        found
            .await
            .unwrap()
            .into_iter()
            .map(|message| message.id)
            .collect()
    };
    let only = BTreeSet::from([sent]);
    let all = MessageFilter::default;
    assert_eq!(detail.summary.state, MessageState::Deferred);
    let by_state = MessageFilter {
        state: Some(MessageState::Deferred),
        ..all()
    };
    assert_eq!(find(by_state).await, only);
    let by_account = MessageFilter {
        account: Some(site.account),
        ..all()
    };
    assert_eq!(find(by_account).await, only);
    let by_recipient = MessageFilter {
        recipient: Some("Person1@recipient.example".parse().unwrap()),
        ..all()
    };
    assert_eq!(find(by_recipient).await, only);
    let jobs = "SELECT id FROM jobs WHERE message_id = ?";
    let jobs = site.rows(jobs, &args![sent]).await;
    for query in [
        jobs[0].text("id").unwrap().to_owned(),
        attempts[0].id.to_string(),
        sent.to_string(),
        detail.summary.submission_id.to_string(),
        detail.request_id.to_string(),
        attempts[0].upstream_id.clone().unwrap(),
    ] {
        let by_query = MessageFilter {
            query: Some(query),
            ..all()
        };
        assert_eq!(find(by_query).await, only);
    }
    let by_class = MessageFilter {
        class: Some(MessageClass::Otp),
        ..all()
    };
    assert_eq!(find(by_class).await.len(), 1);
    let by_time = MessageFilter {
        from: Some(at(1)),
        to: Some(at(2)),
        ..all()
    };
    assert_eq!(find(by_time).await.len(), 2);

    let timeline = site.store.timeline(INSTANCE, sent, None, 50).await;
    let timeline = timeline.unwrap().unwrap();
    let kinds: Vec<&str> = timeline.iter().map(|event| event.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "accepted",
            "attempt_prepared",
            "attempt_committing",
            "attempt_finished",
            "recipient_state",
            "recipient_state"
        ]
    );
    for event in &timeline {
        assert!(!event.detail.to_string().contains("example"));
        assert!(!event.detail.to_string().contains("try later"));
    }
    let rest = site
        .store
        .timeline(INSTANCE, sent, Some((timeline[3].at, timeline[3].id)), 50)
        .await;
    assert_eq!(rest.unwrap().unwrap().len(), 2);
}

/// Expired rows go, all others stay.
pub async fn purge_takes_only_what_has_expired(backend: &Backend) {
    use mailculvert_app::identity::{IdentityStore as _, NewSetupCode};
    let site = site(backend).await;
    for (key, received) in [("old", 0), ("new", 100)] {
        let parts = SubmissionParts {
            idempotency_key: Some(key.parse().unwrap()),
            received_at: at(received),
            ..site.parts(1)
        };
        let mut request = request(parts);
        request.idempotency_expires_at = at(received + 50);
        site.accept(request).await;
    }
    let code = NewSetupCode {
        id: "code".to_owned(),
        verifier: [1; 32],
        created_at: NOW,
        expires_at: at(50),
    };
    let replaced = site
        .store
        .replace_setup_code(code, entry("setup_code.create"));
    replaced.await.unwrap();
    assert_eq!(site.store.purge_expired(at(49), 10).await.unwrap(), 0);
    assert_eq!(site.store.purge_expired(at(50), 10).await.unwrap(), 2);
    assert_eq!(site.store.purge_expired(at(50), 10).await.unwrap(), 0);
    assert_eq!(site.count("idempotency_records").await, 1);
    assert_eq!(site.count("setup_codes").await, 0);
    assert_eq!(site.count("messages").await, 2);
}

pub async fn changes_come_in_order_from_every_tenant(backend: &Backend) {
    let site = site(backend).await;
    let other = add_site(&site.store).await;
    let messages = [delivered(&site).await, delivered(&other).await];
    let all = site.store.changes(NOW, 100).await.unwrap();
    assert!(all.is_sorted_by_key(|(id, at, ..)| (*at, *id)));
    for (message, tenant) in messages.iter().zip([site.tenant, other.tenant]) {
        let own: Vec<_> = all.iter().filter(|(.., id)| id == message).collect();
        assert_eq!(own.len(), 6);
        assert!(own.iter().all(|(_, _, at, _)| *at == tenant));
    }
    let later = site.store.changes(at(3), 100).await.unwrap();
    assert_eq!(
        later,
        all.iter()
            .filter(|e| e.1 >= at(3))
            .copied()
            .collect::<Vec<_>>()
    );
    assert_eq!(site.store.changes(NOW, 2).await.unwrap(), all[..2]);
}
