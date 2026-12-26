//! Every stored value goes to a new master key, and none is lost on the way.

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use mailculvert_app::{
    admin::AdminStore as _,
    insight::{InsightStore as _, SavedFilter},
    keys::KeyStore as _,
    metrics::{DatabaseId, MetricsPlaces as _},
    operate::SuppressionStore as _,
    storage::Address,
};
use mailculvert_crypto::{
    BodyContext, FieldContext, KeyUnused, Keyring, KeyringError, NoEncryptedData, RequiredVersions,
    Secret, Tenant,
};
use mailculvert_domain::id::*;

use super::{
    custody::{RealClock, genuine, installation, new_move, no_files},
    support::{Backend, Directory, INSTANCE, Site, add_account, entry, new_id, open},
};
use crate::{AuditCheck, Db, Rotation, dialect::args};

fn open_keys(path: &Path, usage: &crate::KeyUsage) -> Arc<Keyring> {
    let required = RequiredVersions {
        data: &usage.data,
        audit: &usage.audit,
    };
    Arc::new(Keyring::open(path, required).unwrap())
}

fn rotation(site: &Site) -> Rotation {
    let clock = Arc::new(RealClock);
    Rotation::new(site.store.clone(), new_id!(InstanceId), true, clock)
}

/// A value in every encrypted column that something writes.
async fn furnish(site: &Site, keyring: &Keyring) {
    for _ in 0..3 {
        site.accept(genuine(site, keyring, b"a body")).await;
    }
    site.suppress(&"gone@recipient.example".parse().unwrap())
        .await;
    // One that belongs to the instance.
    add_account(&site.store, None, None).await;
    let mover = super::custody::mover(
        &site.store,
        "sqlite:///a",
        super::custody::connect(),
        no_files(),
    );
    let directory = Directory::new();
    let target = format!("sqlite://{}", directory.path().join("other").display());
    use mailculvert_app::storage::StorageMoves as _;
    mover
        .begin(new_move(&target), entry("test.move"))
        .await
        .unwrap();
    let user = new_id!(UserId);
    let place = FieldContext {
        table: "users",
        column: "totp_secret_enc",
        row: &user,
        tenant: Tenant::Instance,
    };
    let secret = keyring.seal_field(&place, b"totp secret").unwrap();
    let sql = "INSERT INTO users (id, email, display_name, totp_secret_enc, created_at) VALUES (?, 'a@b.example', 'A', ?, 0)";
    site.run(sql, &args![user, &secret]).await;
    let event = new_id!(EventId);
    let place = FieldContext {
        table: "recipient_events",
        column: "address_enc",
        row: &event,
        tenant: Tenant::Instance,
    };
    let address = keyring.seal_field(&place, b"ann@example.com").unwrap();
    let sql = "INSERT INTO recipient_events (id, account_id, provider_event_id, address_enc, kind, occurred_at,
                 received_at) VALUES (?, ?, 'e', ?, 'delivered', 0, 0)";
    site.run(sql, &args![event, site.account, &address]).await;
    furnish_insight(site).await;
}

/// What only [`InsightStore`] and [`MetricsPlaces`] write.
async fn furnish_insight(site: &Site) {
    let sql = "SELECT id FROM users";
    let user = site.rows(sql, &[]).await[0].parse("id").unwrap();
    let new = SavedFilter {
        id: new_id!(SavedFilterId),
        name: "kept".to_owned(),
        filter: Secret::new("a filter".to_owned()),
        created_at: super::support::NOW,
    };
    let saved = site.store.save_filter(user, new, entry("test.save"));
    saved.await.unwrap();
    let id = DatabaseId::new(&super::support::SystemEntropy);
    super::certificates::furnish(site).await;
    super::outcomes::furnish(site).await;
    let place = Address::Sqlite;
    let kept = site
        .store
        .keep_metrics_place(id, &place, super::support::NOW, entry("test.place"));
    kept.await.unwrap();
}

async fn insight_opens(site: &Site) {
    let store = &site.store;
    let user = site.rows("SELECT id FROM users", &[]).await[0]
        .parse("id")
        .unwrap();
    let filters = store.saved_filters(user).await.unwrap();
    assert_eq!(filters[0].filter.expose(), "a filter");
    assert!(store.event_path(site.account).await.unwrap().is_some());
    let row = &site.rows("SELECT id FROM metrics_databases", &[]).await[0];
    let place = store.metrics_place(row.parse("id").unwrap()).await.unwrap();
    assert!(matches!(place, Some(Address::Sqlite)));
    super::certificates::opens(site).await;
    super::outcomes::opens(site).await;
}

/// Reads everything through the ports, as the gateway does.
async fn everything_opens(site: &Site, keyring: &Keyring) {
    let store = &site.store;
    let secrets = store.account_connection(site.account, 3).await;
    assert_eq!(
        secrets.unwrap().unwrap().secrets[0].1.expose(),
        "correct horse"
    );
    let all = store
        .messages(INSTANCE, &Default::default(), None, 100)
        .await;
    let all = all.unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].recipients_preview.len(), 2);
    let detail = store.message(INSTANCE, all[0].id).await.unwrap().unwrap();
    assert_eq!(
        detail.recipients[1].address.as_str(),
        "person1@recipient.example"
    );
    let filter = Default::default();
    let suppressed = store
        .suppressions(INSTANCE, &filter, None, 10, super::support::NOW)
        .await
        .unwrap();
    assert_eq!(suppressed[0].address.as_str(), "gone@recipient.example");
    let sql = "SELECT id, workspace_id, project_id, data_key_enc, key_version, body_enc, plain_size FROM payloads";
    for row in site.rows(sql, &[]).await {
        let context = BodyContext {
            payload: row.parse("id").unwrap(),
            workspace: row.parse("workspace_id").unwrap(),
            project: row.parse("project_id").unwrap(),
        };
        let key = row.bytes("data_key_enc").unwrap();
        let (version, size) = (
            row.number("key_version").unwrap(),
            row.number("plain_size").unwrap(),
        );
        let mut opener = keyring.body_opener(&context, key, version, size).unwrap();
        let mut body = row.bytes("body_enc").unwrap().to_vec();
        let plain = opener.open_chunk(&mut body).unwrap();
        assert_eq!(&body[plain], b"a body");
    }
    for (table, column) in [
        ("users", "totp_secret_enc"),
        ("recipient_events", "address_enc"),
    ] {
        let sql = format!("SELECT id, {column} AS sealed FROM {table} WHERE {column} IS NOT NULL");
        let row = &site.rows(sql, &[]).await[0];
        let id = row.text("id").unwrap();
        let place = FieldContext {
            table,
            column,
            row: &id,
            tenant: Tenant::Instance,
        };
        keyring
            .open_field(&place, row.bytes("sealed").unwrap())
            .unwrap();
    }
    insight_opens(site).await;
    let chain = store.verify_audit().await.unwrap();
    assert!(matches!(chain, AuditCheck::Intact { .. }));
}

pub async fn a_rotation_leaves_nothing_under_the_old_key(backend: &Backend) {
    let directory = Directory::new();
    let keys = directory.path().join("keys");
    let ring = Keyring::create(&keys, NoEncryptedData::attest(0).unwrap()).unwrap();
    let ring = Arc::new(ring);
    let database = backend.empty().await;
    let site = installation(&database, &ring).await;
    furnish(&site, &ring).await;
    let before = site.store.db.key_references(1).await.unwrap();
    assert!(before > 12, "{before}");

    ring.add_version().unwrap();
    ring.activate(2).unwrap();
    let rotation = rotation(&site);
    // A value that no key opens is counted, and does not keep the others from moving on.
    let sql = "SELECT id, address_enc FROM suppressions";
    let row = &site.rows(sql, &[]).await[0];
    let (id, good) = (row.text("id").unwrap(), row.bytes("address_enc").unwrap());
    let mut bad = good.to_vec();
    *bad.last_mut().unwrap() ^= 1;
    let set = "UPDATE suppressions SET address_enc = ? WHERE id = ?";
    site.run(set, &args![&bad, id]).await;
    rotation.wrap_all().await.unwrap();
    let count = rotation.counted();
    assert_eq!((count.of(1), count.unreadable), (1, 1), "{count:?}");
    site.run(set, &args![good, id]).await;
    rotation.wrap_all().await.unwrap();
    assert_eq!(rotation.references(1).await.unwrap(), 0);
    assert!(rotation.counted().of(2) >= before);
    everything_opens(&site, &ring).await;

    // This process sealed data under version 1, so only the next one may retire it.
    let refused = ring.retire(KeyUnused::attest(1, 0).unwrap());
    assert!(matches!(
        refused,
        Err(KeyringError::KeyRecentlyUsed { version: 1 })
    ));
    let usage = site.store.db.key_usage().await.unwrap();
    assert_eq!((&usage.data[..], &usage.audit[..]), (&[2][..], &[1][..]));
    drop((rotation, ring));
    let db = database.connect().await;
    let ring = open_keys(&keys, &usage);
    let site = Site {
        store: open(db, &ring).await,
        ..site.clone()
    };
    // The first process still has the directory open, through its store.
    let refused = ring.retire(KeyUnused::attest(1, 0).unwrap());
    assert!(matches!(refused, Err(KeyringError::OpenElsewhere)));
    everything_opens(&site, &ring).await;
}

const ROTATE: &str = "MAILCULVERT_TEST_ROTATE";

async fn site_in(directory: &Path) -> (Site, Arc<Keyring>) {
    let db = Db::sqlite(&directory.join("db")).await.unwrap();
    let usage = db.key_usage().await.unwrap();
    let ring = open_keys(&directory.join("keys"), &usage);
    let mut tx = db.read().await.unwrap();
    let mut only = async |sql: &'static str| {
        let rows = tx.rows(sql, &[]).await.unwrap();
        rows[0].text("id").unwrap().to_owned()
    };
    let site = Site {
        tenant: mailculvert_domain::submission::TenantScope {
            workspace: only("SELECT id FROM workspaces").await.parse().unwrap(),
            project: only("SELECT id FROM projects").await.parse().unwrap(),
            environment: mailculvert_domain::submission::Environment::Production,
        },
        credential: only("SELECT id FROM credentials").await.parse().unwrap(),
        account: only("SELECT id FROM accounts WHERE workspace_id IS NOT NULL")
            .await
            .parse()
            .unwrap(),
        policy: only("SELECT id FROM routing_policies")
            .await
            .parse()
            .unwrap(),
        pool: new_id!(PoolId),
        store: open(db.clone(), &ring).await,
    };
    (site, ring)
}

/// Goes on with a rotation wherever it stands, as an operator and the gateway together would.
async fn rotate(site: &Site, ring: &Keyring) {
    if ring.versions() == [1] {
        ring.add_version().unwrap();
        super::crash::boundary().await;
    }
    if ring.active_version() == 1 {
        ring.activate(2).unwrap();
        super::crash::boundary().await;
    }
    rotation(site).wrap_all().await.unwrap();
}

#[tokio::test]
#[ignore = "the child process of `killed_at_every_step_of_a_rotation`"]
async fn rotating_child() {
    let Ok(place) = std::env::var(ROTATE) else {
        return;
    };
    let (directory, stop_at) = place.split_once('\n').unwrap();
    let (site, ring) = site_in(Path::new(directory)).await;
    super::crash::stop_after(stop_at.parse().unwrap());
    rotate(&site, &ring).await;
    super::crash::say("end");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_at_every_step_of_a_rotation() {
    let root = Directory::new();
    let template = root.path().join("template");
    std::fs::create_dir(&template).unwrap();
    {
        let proof = NoEncryptedData::attest(0).unwrap();
        let ring = Arc::new(Keyring::create(&template.join("keys"), proof).unwrap());
        let db = Db::sqlite(&template.join("db")).await.unwrap();
        db.migrate(super::support::NOW).await.unwrap();
        db.found(new_id!(InstallationId)).await.unwrap();
        let site = super::support::add_site(&open(db.clone(), &ring).await).await;
        furnish(&site, &ring).await;
        db.close().await;
    }
    let (next, last) = (AtomicU32::new(1), AtomicU32::new(u32::MAX));
    let work = async || {
        loop {
            let stop_at = next.fetch_add(1, Ordering::Relaxed);
            if stop_at > last.load(Ordering::Relaxed) {
                return;
            }
            let directory = root.path().join(format!("stop_{stop_at}"));
            let keys = directory.join("keys");
            std::fs::create_dir_all(&keys).unwrap();
            super::custody::private(&keys);
            for file in ["db", "keys/key-1", "keys/active"] {
                std::fs::copy(template.join(file), directory.join(file)).unwrap();
            }
            let argument = format!("{}\n{stop_at}", directory.display());
            let reports = tokio::task::spawn_blocking(move || {
                super::crash::run_child("tests::rotation::rotating_child", ROTATE, &argument)
            });
            if reports
                .await
                .unwrap()
                .last()
                .is_some_and(|report| report == "end")
            {
                last.fetch_min(stop_at, Ordering::Relaxed);
            }
            {
                let (site, ring) = site_in(&directory).await;
                everything_opens(&site, &ring).await;
                rotate(&site, &ring).await;
                site.store.db.close().await;
            }
            let (site, ring) = site_in(&directory).await;
            let left = site.store.db.key_references(1).await.unwrap();
            ring.retire(KeyUnused::attest(1, left).unwrap()).unwrap();
            everything_opens(&site, &ring).await;
            site.store.db.close().await;
            std::fs::remove_dir_all(&directory).unwrap();
        }
    };
    tokio::join!(work(), work(), work(), work());
    println!("{} stops", last.load(Ordering::Relaxed));
    assert!(last.into_inner() > 10);
}
