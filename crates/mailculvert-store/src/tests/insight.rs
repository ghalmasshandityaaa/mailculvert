//! The overview, the audit trail, provider event paths, searches, and what else people look at.

use std::collections::BTreeSet;

use mailculvert_app::{
    admin::{AdminStore as _, ChangeError, MessageFilter},
    identity::AuditEntry,
    insight::{
        DomainCheck, EventSettings, InsightStore as _, OverviewPeriod, SavedFilter, StoredReport,
        TrailFilter,
    },
    metrics::{DatabaseId, MetricsPlaces as _},
    storage::Address,
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{
    id::*,
    permission::Scope,
    state::{AttemptOutcome, MessageState},
    submission::SubmissionParts,
};

use super::{
    admin::delivered,
    support::{
        ACCOUNT_VERSION, Backend, INSTANCE, Site, SystemEntropy, add_site, at, entry, new_id,
        request, site,
    },
};
use crate::dialect::args;

const DAY: OverviewPeriod = OverviewPeriod {
    from: at(0),
    to: at(86_400),
};

fn project(site: &Site) -> [Scope; 1] {
    let tenant = site.tenant;
    [Scope::Project {
        workspace: tenant.workspace,
        project: tenant.project,
    }]
}

pub async fn the_overview_counts_only_the_own_messages(backend: &Backend) {
    let one = site(backend).await;
    let two = add_site(&one.store).await;
    delivered(&one).await;
    one.accept(request(one.parts(1))).await;
    let old = SubmissionParts {
        received_at: at(-10),
        ..two.parts(1)
    };
    two.accept(request(old)).await;
    two.accept(request(two.parts(1))).await;
    let count = async |scopes: &[Scope], period| {
        let mut counts = one.store.count_messages(scopes, period).await.unwrap();
        counts.sort_unstable_by_key(|(state, _)| state.as_str());
        counts
    };
    let (deferred, queued) = (MessageState::Deferred, MessageState::Queued);
    assert_eq!(
        count(&project(&one), DAY).await,
        [(deferred, 1), (queued, 1)]
    );
    assert_eq!(count(&project(&two), DAY).await, [(queued, 1)]);
    assert_eq!(count(&project(&two), DAY.previous()).await, [(queued, 1)]);
    assert_eq!(count(INSTANCE, DAY).await, [(deferred, 1), (queued, 2)]);
    assert!(count(&[], DAY).await.is_empty());

    let troubles = async |scopes: &[Scope], period| {
        let found = one.store.account_troubles(scopes, period, 10);
        found.await.unwrap()
    };
    let found = troubles(&project(&one), DAY).await;
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].account, found[0].messages), (one.account, 1));
    assert_eq!(found[0].outcome, AttemptOutcome::Partial);
    assert!(troubles(&project(&two), DAY).await.is_empty());
    assert!(troubles(INSTANCE, DAY.previous()).await.is_empty());

    // The way from the trouble to its messages.
    let filter = MessageFilter {
        account: Some(one.account),
        outcome: Some(found[0].outcome),
        ..MessageFilter::default()
    };
    let messages = one.store.messages(INSTANCE, &filter, None, 10).await;
    assert_eq!(messages.unwrap().len(), 1);
    let filter = MessageFilter {
        outcome: Some(AttemptOutcome::Unknown),
        ..filter
    };
    let messages = one.store.messages(INSTANCE, &filter, None, 10).await;
    assert!(messages.unwrap().is_empty());

    // The number and the list are about the same attempts. This one began at second 1.
    for (from, to, count) in [(0, 1, 0), (1, 2, 1), (2, 9, 0), (0, 86_400, 1)] {
        let period = OverviewPeriod {
            from: at(from),
            to: at(to),
        };
        let counted: u64 = troubles(INSTANCE, period)
            .await
            .iter()
            .map(|t| t.messages)
            .sum();
        assert_eq!(counted, count, "{from} to {to}");
        let (account, outcome) = (Some(one.account), Some(AttemptOutcome::Partial));
        for (account, outcome) in [(account, outcome), (None, outcome), (account, None)] {
            let filter = MessageFilter {
                account,
                outcome,
                attempt_from: Some(period.from),
                attempt_to: Some(period.to),
                ..MessageFilter::default()
            };
            let listed = one.store.messages(INSTANCE, &filter, None, 10).await;
            assert_eq!(listed.unwrap().len() as u64, count, "{from} to {to}");
        }
    }
}

pub async fn searches_find_domains_sessions_and_hidden_addresses(backend: &Backend) {
    let site = site(backend).await;
    let mut wanted = request(site.parts(2));
    wanted.smtp_session_id = Some(new_id!(SmtpSessionId));
    let (id, session) = (wanted.message_id, wanted.smtp_session_id.unwrap());
    site.accept(wanted).await;
    let mut other = site.parts(1);
    other.recipients = vec!["ann@elsewhere.example".parse().unwrap()]
        .try_into()
        .unwrap();
    let other = request(other);
    let other_id = other.message_id;
    site.accept(other).await;
    let find = async |filter: MessageFilter| -> BTreeSet<MessageId> {
        let found = site.store.messages(INSTANCE, &filter, None, 50);
        found.await.unwrap().iter().map(|m| m.id).collect()
    };
    let all = MessageFilter::default;
    let filter = MessageFilter {
        query: Some(session.to_string()),
        ..all()
    };
    assert_eq!(find(filter).await, BTreeSet::from([id]));
    for (domain, found) in [
        ("Elsewhere.example", BTreeSet::from([other_id])),
        ("recipient.example", BTreeSet::from([id])),
        ("other.example", BTreeSet::new()),
    ] {
        let filter = MessageFilter {
            domain: Some(domain.parse().unwrap()),
            ..all()
        };
        assert_eq!(find(filter).await, found, "{domain}");
    }
    let filter = MessageFilter {
        recipient: Some("ann@Elsewhere.example".parse().unwrap()),
        domain: Some("elsewhere.example".parse().unwrap()),
        ..all()
    };
    assert_eq!(find(filter).await, BTreeSet::from([other_id]));
}

pub async fn the_trail_shows_what_lies_in_scope(backend: &Backend) {
    let one = site(backend).await;
    let two = add_site(&one.store).await;
    let workspace = |site: &Site| Scope::Workspace {
        workspace: site.tenant.workspace,
    };
    let in_scope = |scope, action, resource: &str, seconds| AuditEntry {
        scope,
        resource: resource.to_owned(),
        at: at(seconds),
        ..entry(action)
    };
    let entries = [
        in_scope(workspace(&one), "test.first", "a", 1),
        in_scope(project(&one)[0], "test.second", "b", 2),
        in_scope(workspace(&two), "test.first", "c", 3),
    ];
    for entry in entries {
        one.store.record(vec![entry]).await.unwrap();
    }
    let find = async |scopes: &[Scope], filter: TrailFilter| -> Vec<String> {
        let found = one.store.trail(scopes, &filter, None, 50).await.unwrap();
        found.into_iter().map(|entry| entry.resource).collect()
    };
    let test = || TrailFilter {
        action: Some("test".to_owned()),
        ..TrailFilter::default()
    };
    assert_eq!(find(INSTANCE, test()).await, ["c", "b", "a"]);
    assert_eq!(find(&[workspace(&one)], test()).await, ["b", "a"]);
    assert_eq!(find(&project(&one), test()).await, ["b"]);
    assert!(find(&[], test()).await.is_empty());
    let first = TrailFilter {
        action: Some("test.first".to_owned()),
        to: Some(at(3)),
        ..TrailFilter::default()
    };
    assert_eq!(find(INSTANCE, first).await, ["a"]);
    let by_resource = TrailFilter {
        resource: Some("b".to_owned()),
        actor: Some("console".to_owned()),
        from: Some(at(2)),
        ..TrailFilter::default()
    };
    let found = one.store.trail(INSTANCE, &by_resource, None, 5).await;
    let found = found.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].project_id, Some(one.tenant.project.to_string()));
    let filter = test();
    let older = one.store.trail(INSTANCE, &filter, Some(found[0].seq), 5);
    assert_eq!(older.await.unwrap()[0].resource, "a");
}

pub async fn the_last_check_of_the_chain_is_kept(backend: &Backend) {
    let site = site(backend).await;
    assert!(site.store.chain_check().await.unwrap().is_none());
    let checked = site.store.check_chain(at(5)).await.unwrap();
    let entries = checked.result.unwrap();
    assert!(entries > 0);
    let kept = site.store.chain_check().await.unwrap().unwrap();
    assert_eq!((kept.checked_at, kept.result), (at(5), Ok(entries)));
    let forged = "UPDATE audit_entries SET action = 'forged' WHERE seq = 2";
    site.run(forged, &[]).await;
    site.store.check_chain(at(6)).await.unwrap();
    let kept = site.store.chain_check().await.unwrap().unwrap();
    assert_eq!((kept.checked_at, kept.result), (at(6), Err(2)));
}

pub async fn the_event_path_and_settings_change_alone(backend: &Backend) {
    let site = site(backend).await;
    let (store, id) = (&site.store, site.account);
    let own = Scope::Workspace {
        workspace: site.tenant.workspace,
    };
    let foreign = Scope::Workspace {
        workspace: new_id!(WorkspaceId),
    };
    let path = async || {
        let path = store.event_path(id).await.unwrap().unwrap();
        path.secret.expose().clone()
    };
    let first = path().await;
    assert_eq!(first.len(), 40);
    assert!(
        store
            .event_path(new_id!(AccountId))
            .await
            .unwrap()
            .is_none()
    );
    let renew = |scope| {
        let new = Secret::new("new-path".to_owned());
        store.renew_event_path(scope, id, new, entry("test.renew"))
    };
    assert!(matches!(renew(foreign).await, Err(ChangeError::NotFound)));
    assert_eq!(path().await, first);
    renew(own).await.unwrap();
    assert_eq!(path().await, "new-path");

    let change = |scope, version, secret: &str, topics: Option<&str>| {
        let settings = EventSettings {
            secret: Some(Secret::new(secret.to_owned())),
            topics: topics.map(str::to_owned),
        };
        store.change_event_settings(scope, id, version, settings, entry("test.change"))
    };
    let version = ACCOUNT_VERSION;
    let refused = change(foreign, version, "x", None).await;
    assert!(matches!(refused, Err(ChangeError::NotFound)));
    change(own, version, " whsec_1 ", Some("arn:1"))
        .await
        .unwrap();
    let stale = change(own, version, "x", None).await;
    assert!(stale.is_err());
    let connection = async |version| {
        let found = store
            .account_connection(id, version)
            .await
            .unwrap()
            .unwrap();
        let secrets = found.secrets.into_iter();
        let secrets = secrets.map(|(name, secret)| format!("{name}={}", secret.expose()));
        (found.settings, secrets.collect::<Vec<_>>())
    };
    let (settings, secrets) = connection(version + 1).await;
    assert_eq!(settings["sns_topics"], "arn:1");
    assert_eq!(settings["host"], "smtp.example");
    assert_eq!(
        secrets,
        ["password=correct horse", "webhook_secret=whsec_1"]
    );
    change(own, version + 1, "", None).await.unwrap();
    let (settings, secrets) = connection(version + 2).await;
    assert_eq!(settings["sns_topics"], "arn:1");
    assert_eq!(secrets, ["password=correct horse"]);

    for (now, noted) in [(100, 100), (105, 100), (111, 111)] {
        store.note_event(id, at(now)).await.unwrap();
        let account = store.account(INSTANCE, id).await.unwrap().unwrap();
        assert_eq!(account.last_event_at, Some(at(noted)));
    }
}

pub async fn kept_searches_belong_to_one_person(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let (ann, bob) = (new_id!(UserId), new_id!(UserId));
    for (user, email) in [(ann, "ann@example.com"), (bob, "bob@example.com")] {
        let sql = "INSERT INTO users (id, email, display_name, created_at) VALUES (?, ?, 'U', 0)";
        site.run(sql, &args![user, email]).await;
    }
    let new = |name: &str| SavedFilter {
        id: new_id!(SavedFilterId),
        name: name.to_owned(),
        filter: Secret::new(r#"{"recipient":"canary@example.net"}"#.to_owned()),
        created_at: at(0),
    };
    let first = new("bounces");
    let id = first.id;
    store
        .save_filter(ann, first, entry("test.save"))
        .await
        .unwrap();
    let again = store.save_filter(ann, new("bounces"), entry("test.save"));
    assert!(matches!(again.await, Err(ChangeError::Duplicate)));
    let other = store.save_filter(bob, new("bounces"), entry("test.save"));
    other.await.unwrap();
    let kept = store.saved_filters(ann).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert!(kept[0].filter.expose().contains("canary@example.net"));
    let rows = site.rows("SELECT filter_enc FROM saved_filters", &[]).await;
    for row in rows {
        let sealed = row.bytes("filter_enc").unwrap();
        assert!(!sealed.windows(6).any(|part| part == b"canary"));
    }
    let foreign = store.delete_filter(bob, id, entry("test.delete")).await;
    assert!(matches!(foreign, Err(ChangeError::NotFound)));
    store
        .delete_filter(ann, id, entry("test.delete"))
        .await
        .unwrap();
    assert!(store.saved_filters(ann).await.unwrap().is_empty());
    for n in 0..50 {
        let new = new(&n.to_string());
        store
            .save_filter(ann, new, entry("test.save"))
            .await
            .unwrap();
    }
    let too_many = store.save_filter(ann, new("more"), entry("test.save"));
    assert!(matches!(too_many.await, Err(ChangeError::Conflict(_))));
}

pub async fn reports_and_metrics_places_are_found_again(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let workspace = Some(site.tenant.workspace);
    let report = |workspace, seconds| StoredReport {
        workspace,
        domain: "example.com".parse().unwrap(),
        selectors: vec!["s1".to_owned()],
        check: DomainCheck::default(),
        checked_at: at(seconds),
    };
    for new in [report(workspace, 1), report(None, 2), report(workspace, 3)] {
        store.keep_domain_report(new).await.unwrap();
    }
    let found = store.domain_reports(&[workspace]).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].workspace, found[0].checked_at),
        (workspace, at(3))
    );
    assert_eq!(
        store.domain_reports(&[None]).await.unwrap()[0].checked_at,
        at(2)
    );

    let id = DatabaseId::new(&SystemEntropy);
    assert!(store.metrics_place(id).await.unwrap().is_none());
    let url = "postgres://user:canary-password@db.example/metrics";
    let address = Address::Url(Secret::new(url.to_owned()));
    let kept = store.keep_metrics_place(id, &address, at(0), entry("test.place"));
    kept.await.unwrap();
    let Some(Address::Url(found)) = store.metrics_place(id).await.unwrap() else {
        panic!("no address");
    };
    assert_eq!(found.expose(), url);
    let rows = site.rows("SELECT label FROM metrics_databases", &[]).await;
    assert_eq!(
        rows[0].text("label").unwrap(),
        "PostgreSQL at db.example/metrics"
    );
}

/// Copies one delivered message a million times, over 30 days, and asks what people ask. A measurement: run
/// with `--release --run-ignored only a_million`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn a_million_messages_are_searched() {
    const MESSAGES: i64 = 1_000_000;
    let backend = Backend::sqlite();
    let site = site(&backend).await;
    let template = delivered(&site).await;
    let session = new_id!(SmtpSessionId);
    let id = |column: &str| format!("substr({column}, 1, 14) || printf('%016d', n)");
    let same = |table: &str| format!("(SELECT {} FROM {table} LIMIT 1)", id("id"));
    // Attempts are found by the time in their identifiers, so theirs must be that of their messages.
    let millis = at(0).as_micros() / 1000;
    let digits = (0..10).map(|i| {
        let shift = 45 - 5 * i;
        format!(
            "substr('0123456789abcdefghjkmnpqrstvwxyz', ((({millis} + n * 2592) >> {shift}) & 31) + 1, 1)"
        )
    });
    let digits = digits.collect::<Vec<_>>().join(" || ");
    let attempt = format!("'att_' || {digits} || substr(t.id, 15, 4) || printf('%012d', n)");
    let started = std::time::Instant::now();
    for (table, changes) in [
        (
            "submissions",
            vec![
                ("id", id("t.id")),
                ("request_id", id("t.request_id")),
                ("smtp_session_id", id(&format!("'{session}'"))),
            ],
        ),
        (
            "messages",
            vec![
                ("id", id("t.id")),
                ("submission_id", same("submissions")),
                ("created_at", "t.created_at + n * 2592000".to_owned()),
                (
                    "state",
                    "CASE n % 100 WHEN 1 THEN 'bounced' WHEN 2 THEN 'deferred' ELSE 'delivered' END".to_owned(),
                ),
            ],
        ),
        (
            "recipients",
            vec![
                // The template has two.
                ("id", "substr(t.id, 1, 14) || printf('%016d', n * 2 + t.position)".to_owned()),
                ("message_id", same("messages")),
                (
                    "address_mac",
                    "CASE WHEN n % 5000 = 0 THEN t.address_mac ELSE printf('%064x', n % 300000) END".to_owned(),
                ),
                (
                    "domain",
                    "CASE WHEN n % 2 = 0 THEN 'big.example' ELSE 'd' || (n % 5000) || '.example' END".to_owned(),
                ),
            ],
        ),
        ("jobs", vec![("id", id("t.id")), ("message_id", same("messages"))]),
        (
            "attempts",
            vec![
                ("id", attempt),
                ("job_id", same("jobs")),
                ("message_id", same("messages")),
                ("upstream_id", "'up-' || n".to_owned()),
                ("outcome", "CASE WHEN n % 50 = 0 THEN 'throttled' ELSE 'accepted' END".to_owned()),
            ],
        ),
    ] {
        let sql = format!("SELECT name FROM pragma_table_info('{table}')");
        let columns = site.rows(sql, &[]).await;
        let columns: Vec<&str> = columns.iter().map(|row| row.text("name").unwrap()).collect();
        let values = columns.iter().map(|column| {
            let change = changes.iter().find(|(name, _)| name == column);
            change.map_or_else(|| format!("t.{column}"), |(_, value)| value.clone())
        });
        let values = values.collect::<Vec<_>>().join(", ");
        let sql = format!(
            "WITH RECURSIVE numbers (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM numbers WHERE n < {MESSAGES})
             INSERT INTO {table} ({}) SELECT {values} FROM numbers CROSS JOIN {table} t",
            columns.join(", ")
        );
        let mut tx = site.store.db.begin().await.unwrap();
        tx.execute(sql, &[]).await.unwrap();
        tx.commit().await.unwrap();
    }
    // What is encrypted opens only in its own row.
    let tenant = Tenant::Project(site.tenant.workspace, site.tenant.project);
    let keyring = &site.store.keyring;
    for (table, column, set) in [
        (
            "messages",
            "envelope_enc",
            "UPDATE messages SET envelope_enc = ? WHERE id = ?",
        ),
        (
            "recipients",
            "address_enc",
            "UPDATE recipients SET address_enc = ? WHERE id = ?",
        ),
    ] {
        fn place<'a>(
            row: &'a &'a str,
            (table, column): (&'static str, &'static str),
            tenant: Tenant,
        ) -> FieldContext<'a> {
            FieldContext {
                table,
                column,
                row,
                tenant,
            }
        }
        let field = (table, column);
        let sql = format!("SELECT id, {column} AS sealed FROM {table} ORDER BY id");
        let mut plain = None;
        let rows = site.rows(sql, &[]).await;
        let mut tx = site.store.db.begin().await.unwrap();
        for row in rows {
            let id = row.text("id").unwrap();
            let opened =
                keyring.open_field(&place(&id, field, tenant), row.bytes("sealed").unwrap());
            if let Ok(opened) = opened {
                plain = Some(opened);
            }
        }
        let plain = plain.unwrap();
        for row in site.rows(format!("SELECT id FROM {table}"), &[]).await {
            let id = row.text("id").unwrap();
            let sealed = keyring
                .seal_field(&place(&id, field, tenant), plain.expose())
                .unwrap();
            tx.execute(set, &args![&sealed, id]).await.unwrap();
        }
        tx.commit().await.unwrap();
    }
    site.rows("PRAGMA wal_checkpoint(TRUNCATE)", &[]).await;
    println!("filled in {:?}", started.elapsed());

    let all = MessageFilter::default;
    let some = "00000000000500000";
    let copy = |id: String| format!("{}{}", &id[..14], &some[1..]);
    let own = project(&site);
    let query = |query: String| MessageFilter {
        query: Some(query),
        ..all()
    };
    let recipient = Some("person1@recipient.example".parse().unwrap());
    let domain = |text: &str| Some(text.parse().unwrap());
    for (name, filter) in [
        ("everything", all()),
        ("message", query(copy(template.to_string()))),
        ("SMTP session", query(copy(session.to_string()))),
        ("upstream", query("up-777777".to_owned())),
        ("nothing", query("no-such-thing".to_owned())),
        (
            "address",
            MessageFilter {
                recipient: recipient.clone(),
                ..all()
            },
        ),
        (
            "address and state",
            MessageFilter {
                recipient,
                state: Some(MessageState::Bounced),
                ..all()
            },
        ),
        (
            "small domain",
            MessageFilter {
                domain: domain("d77.example"),
                ..all()
            },
        ),
        (
            "large domain",
            MessageFilter {
                domain: domain("big.example"),
                ..all()
            },
        ),
        (
            "account and outcome",
            MessageFilter {
                account: Some(site.account),
                outcome: Some(AttemptOutcome::Throttled),
                ..all()
            },
        ),
        (
            "account, outcome and period",
            MessageFilter {
                account: Some(site.account),
                outcome: Some(AttemptOutcome::Throttled),
                attempt_from: Some(at(0)),
                attempt_to: Some(at(86_400)),
                ..all()
            },
        ),
        (
            "account and period",
            MessageFilter {
                account: Some(site.account),
                attempt_from: Some(at(86_400)),
                attempt_to: Some(at(2 * 86_400)),
                ..all()
            },
        ),
        (
            "unknown outcome",
            MessageFilter {
                outcome: Some(AttemptOutcome::Unknown),
                ..all()
            },
        ),
        (
            "large domain, bounced, a week",
            MessageFilter {
                domain: domain("d1.example"),
                state: Some(MessageState::Bounced),
                from: Some(at(86_400 * 7)),
                to: Some(at(86_400 * 14)),
                ..all()
            },
        ),
    ] {
        for (who, scopes) in [("instance", INSTANCE), ("project", &own[..])] {
            let mut took = Vec::new();
            let mut found = 0;
            for _ in 0..5 {
                let started = std::time::Instant::now();
                let page = site.store.messages(scopes, &filter, None, 51).await;
                took.push(started.elapsed());
                found = page.unwrap().len();
            }
            took.sort_unstable();
            println!(
                "{name}, {who}: {found} in {:?}, at most {:?}",
                took[2], took[4]
            );
        }
    }
    let month = OverviewPeriod {
        from: at(0),
        to: at(86_400 * 31),
    };
    for (name, period) in [("day", DAY), ("month", month)].repeat(2) {
        let started = std::time::Instant::now();
        let counts = site.store.count_messages(&own, period).await.unwrap();
        println!("counts of a {name}: {counts:?} in {:?}", started.elapsed());
        let started = std::time::Instant::now();
        let troubles = site.store.account_troubles(&own, period, 20).await.unwrap();
        let messages: Vec<_> = troubles.iter().map(|t| (t.outcome, t.messages)).collect();
        println!(
            "troubles of a {name}: {messages:?} in {:?}",
            started.elapsed()
        );
    }
}
