use std::{collections::HashSet, sync::Arc};

use mailculvert_app::admin::AdminStore as _;
use mailculvert_crypto::{KeyUnused, Keyring, NoEncryptedData, RequiredVersions};
use mailculvert_domain::id::PayloadId;

use super::support::{
    Backend, Directory, INSTANCE, NOW, add_site, at, entry, new_id, open, request, site,
};
use crate::{KeyUsage, keys::SEALED};

pub async fn key_usage_follows_a_rotation(backend: &Backend) {
    let database = backend.empty().await;
    let db = database.connect().await;
    db.migrate(NOW).await.unwrap();
    let usage = db.key_usage().await.unwrap();
    assert_eq!(usage, KeyUsage::default(), "nothing to lose yet");
    let directory = Directory::new();
    let keys = directory.path().join("keys");
    let ring = Keyring::create(&keys, NoEncryptedData::attest(usage.rows).unwrap()).unwrap();
    let ring = Arc::new(ring);
    let store = open(db.clone(), &ring).await;
    let site = add_site(&store).await;
    let message = site.submit(2).await;
    let usage = db.key_usage().await.unwrap();
    assert_eq!((&usage.data[..], &usage.audit[..]), (&[1][..], &[1][..]));
    // Account and its event path, message, two recipients, payload; credential; four audit entries.
    assert_eq!(usage.rows, 11);
    assert_eq!(db.key_references(1).await.unwrap(), 6);
    assert_eq!(db.key_references(2).await.unwrap(), 0);

    ring.add_version().unwrap();
    ring.activate(2).unwrap();
    let mut second = request(site.parts(1));
    // Sealed by another instance that is a version ahead.
    second.payload.key_version = 3;
    site.accept(second).await;
    store.record(vec![entry("after")]).await.unwrap();
    let usage = db.key_usage().await.unwrap();
    assert_eq!(
        (&usage.data[..], &usage.audit[..]),
        (&[1, 2, 3][..], &[1, 2][..])
    );
    assert_eq!(db.key_references(2).await.unwrap(), 2);
    assert_eq!(db.key_references(3).await.unwrap(), 1);
    let references = db.key_references(1).await.unwrap();
    assert!(KeyUnused::attest(1, references).is_err());

    // The next start names a missing key instead of losing what it opens.
    drop((store, site, ring));
    std::fs::remove_file(keys.join("key-1")).unwrap();
    let required = RequiredVersions {
        data: &usage.data,
        audit: &usage.audit,
    };
    let missing = Keyring::open(&keys, required).err().unwrap();
    assert!(missing.to_string().contains("version 1 is missing"));
    let _ = message;
}

/// A column that is missing in the list would let a key be retired that still is needed.
#[test]
fn every_encrypted_column_is_counted() {
    let schema = include_str!("../../../../migrations/critical/0001_core.sql");
    let mut table = "";
    let mut found = Vec::new();
    for line in schema.lines() {
        if let Some(rest) = line.strip_prefix("CREATE TABLE ") {
            table = rest.trim_end_matches(" (");
        }
        let column = line.split_whitespace().next().unwrap_or_default();
        if line.starts_with("  ") && column.ends_with("_enc") && table != "payloads" {
            found.push((table, column));
        }
    }
    found.sort_unstable();
    let mut counted = SEALED.map(|(table, column, _)| (table, column)).to_vec();
    counted.sort_unstable();
    assert_eq!(found, counted);
}

pub async fn only_stored_payloads_are_referenced(backend: &Backend) {
    let site = site(backend).await;
    let mut known = HashSet::new();
    for _ in 0..3 {
        let mut request = request(site.parts(1));
        // In a file.
        request.payload.inline = None;
        known.insert(request.payload.id);
        site.accept(request).await;
    }
    let mut asked: Vec<PayloadId> = known.iter().copied().collect();
    asked.extend((0..600).map(|_| new_id!(PayloadId)));
    let found = site.store.referenced_payloads(asked).await.unwrap();
    assert_eq!(found, known);
    let none = site.store.referenced_payloads(Vec::new()).await;
    assert!(none.unwrap().is_empty());
    let recipient = "PERSON0@recipient.example".parse().unwrap();
    let filter = mailculvert_app::admin::MessageFilter {
        recipient: Some(recipient),
        to: Some(at(1)),
        ..Default::default()
    };
    let list = site.store.messages(INSTANCE, &filter, None, 10).await;
    assert_eq!(list.unwrap().len(), 3, "whatever the capitals");
}
