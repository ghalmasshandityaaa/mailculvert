use mailculvert_app::{
    admin::{AdminStore as _, ChangeError},
    ports::StoreError,
};
use mailculvert_domain::permission::Scope;
use tokio::task::JoinSet;

use super::support::{Backend, Site, entry, new_credential, site};
use crate::{AuditCheck, dialect::Arg, dialect::args};

const TEXTS: [&str; 12] = [
    "id",
    "actor_kind",
    "actor_id",
    "workspace_id",
    "project_id",
    "action",
    "resource",
    "before_value",
    "after_value",
    "result",
    "source_ip",
    "request_id",
];

async fn check(site: &Site) -> AuditCheck {
    site.store.verify_audit().await.unwrap()
}

fn broken(seq: i64) -> AuditCheck {
    AuditCheck::Broken { seq }
}

/// Runs SQL with an identifier in it.
async fn alter(site: &Site, sql: String, args: &[Arg<'_>]) {
    let mut tx = site.store.db.begin().await.unwrap();
    tx.execute(sql, args).await.unwrap();
    tx.commit().await.unwrap();
}

/// Six entries: four of the site and two of its own.
async fn chain(backend: &Backend) -> Site {
    let site = site(backend).await;
    let mut tenant = entry("message.reveal");
    tenant.scope = Scope::Environment(site.tenant);
    let entries = vec![entry("one"), tenant];
    site.store.record(entries).await.unwrap();
    assert_eq!(check(&site).await, AuditCheck::Intact { entries: 6 });
    site
}

pub async fn every_changed_column_is_found(backend: &Backend) {
    let site = chain(backend).await;
    for seq in [1, 4, 6] {
        let sql = "SELECT * FROM audit_entries WHERE seq = ?";
        let row = &site.rows(sql, &args![seq]).await[0];
        for column in TEXTS {
            let set = format!("UPDATE audit_entries SET {column} = ? WHERE seq = ?");
            let old = row.opt_text(column).unwrap();
            // Absent and empty are not the same either.
            let new = if old.is_some() { "forged" } else { "" };
            alter(&site, set.clone(), &args![new, seq]).await;
            assert_eq!(check(&site).await, broken(seq), "{column} of {seq}");
            alter(&site, set, &args![old, seq]).await;
        }
        for column in ["at", "key_version"] {
            let set = |sign| {
                format!("UPDATE audit_entries SET {column} = {column} {sign} 1 WHERE seq = ?")
            };
            alter(&site, set("+"), &args![seq]).await;
            assert_eq!(check(&site).await, broken(seq), "{column} of {seq}");
            alter(&site, set("-"), &args![seq]).await;
        }
        let set = "UPDATE audit_entries SET mac = ? WHERE seq = ?";
        site.run(set, &args![&[0_u8; 32][..], seq]).await;
        assert_eq!(check(&site).await, broken(seq), "mac of {seq}");
        site.run(set, &args![row.bytes("mac").unwrap(), seq]).await;
    }
    assert_eq!(check(&site).await, AuditCheck::Intact { entries: 6 });
}

pub async fn removed_moved_and_added_entries_are_found(backend: &Backend) {
    let move_to = "UPDATE audit_entries SET seq = ? WHERE seq = ?";
    let remove = "DELETE FROM audit_entries WHERE seq = ?";
    let site = chain(backend).await;
    for (one, other) in [(1, 2), (2, 5), (5, 6)] {
        for expected in [broken(one), AuditCheck::Intact { entries: 6 }] {
            site.run(move_to, &args![99_i64, one]).await;
            site.run(move_to, &args![one, other]).await;
            site.run(move_to, &args![other, 99_i64]).await;
            // The second time puts them back.
            assert_eq!(check(&site).await, expected);
        }
    }
    for seq in 1..=6_i64 {
        // Moved out of the way and removed look the same, and this can be undone.
        site.run(move_to, &args![1000 + seq, seq]).await;
        assert_eq!(check(&site).await, broken(seq));
        site.run(move_to, &args![seq, 1000 + seq]).await;
    }
    for wrong in [0_i64, 7] {
        site.run(move_to, &args![wrong, 1_i64]).await;
        assert_eq!(check(&site).await, broken(wrong.min(1)));
        site.run(move_to, &args![1_i64, wrong]).await;
    }
    assert_eq!(check(&site).await, AuditCheck::Intact { entries: 6 });

    // An entry after the end, although it is a copy of a genuine one.
    let copy = "INSERT INTO audit_entries (seq, id, at, actor_kind, actor_id, action, resource, after_value,
                  result, source_ip, key_version, mac)
                SELECT 7, 'copy', at, actor_kind, actor_id, action, resource, after_value, result, source_ip,
                  key_version, mac FROM audit_entries WHERE seq = 5";
    site.run(copy, &[]).await;
    assert_eq!(check(&site).await, broken(7));
    site.run(remove, &args![7_i64]).await;

    // Removed for good from the end, first alone and then with a head that points to the new end.
    site.run(remove, &args![6_i64]).await;
    assert_eq!(check(&site).await, broken(6));
    let rows = site
        .rows("SELECT mac FROM audit_entries WHERE seq = 5", &[])
        .await;
    let mac = rows[0].bytes("mac").unwrap();
    let rewind = "UPDATE audit_head SET seq = 5, mac = ?";
    site.run(rewind, &args![mac]).await;
    assert_eq!(check(&site).await, broken(6));
    // A new entry must not seal the gap.
    let next = site.store.record(vec![entry("next")]).await;
    assert!(matches!(next, Err(StoreError::Corrupt("audit chain"))));
    assert_eq!(check(&site).await, broken(6));

    // Everything gone, as in a new installation. Only the users tell the difference.
    let user = "INSERT INTO users (id, email, display_name, created_at) VALUES ('u', 'u', 'u', 0)";
    site.run(user, &[]).await;
    site.run("DELETE FROM audit_entries", &[]).await;
    let reset = "UPDATE audit_head SET seq = 0, mac = NULL, key_version = NULL, seal = NULL";
    site.run(reset, &[]).await;
    assert_eq!(check(&site).await, broken(1));
    assert!(site.store.record(vec![entry("next")]).await.is_err());
    site.run("DELETE FROM audit_head", &[]).await;
    assert_eq!(check(&site).await, broken(1));
}

pub async fn concurrent_writers_extend_one_chain(backend: &Backend) {
    let site = chain(backend).await;
    let mut writers = JoinSet::new();
    for i in 0..60 {
        let site = site.clone();
        writers.spawn(async move {
            if i % 3 == 0 {
                let entries = vec![entry("two"), entry("entries")];
                site.store.record(entries).await.unwrap();
                return 2;
            }
            let created = site
                .store
                .create_credential(new_credential(site.tenant), entry("credential.create"));
            created.await.unwrap();
            1
        });
    }
    // Reading in between must never see half a chain.
    for _ in 0..5 {
        assert!(matches!(check(&site).await, AuditCheck::Intact { .. }));
    }
    let written: u64 = writers.join_all().await.into_iter().sum();
    let entries = 6 + written;
    assert_eq!(check(&site).await, AuditCheck::Intact { entries });
}

pub async fn only_committed_changes_are_audited(backend: &Backend) {
    let site = chain(backend).await;
    let new = new_credential(site.tenant);
    let create = |new| {
        site.store
            .create_credential(new, entry("credential.create"))
    };
    create(new.clone()).await.unwrap();
    let mut twin = new_credential(site.tenant);
    twin.record.lookup = new.record.lookup;
    assert!(matches!(create(twin).await, Err(ChangeError::Duplicate)));
    // The entry itself fails: the change must go with it.
    let mut again = entry("credential.create");
    let used = site
        .rows("SELECT id FROM audit_entries WHERE seq = 1", &[])
        .await;
    again.id = used[0].parse("id").unwrap();
    let count = site.count("credentials").await;
    let refused = site
        .store
        .create_credential(new_credential(site.tenant), again);
    assert!(refused.await.is_err());
    assert_eq!(site.count("credentials").await, count);
    assert_eq!(check(&site).await, AuditCheck::Intact { entries: 7 });
}

pub async fn long_chains_are_read_in_parts(backend: &Backend) {
    let site = chain(backend).await;
    let entries = (0..1100).map(|_| entry("bulk")).collect();
    site.store.record(entries).await.unwrap();
    assert_eq!(check(&site).await, AuditCheck::Intact { entries: 1106 });
    let forge = "UPDATE audit_entries SET resource = 'x' WHERE seq = 1003";
    site.run(forge, &[]).await;
    assert_eq!(check(&site).await, broken(1003));
}
