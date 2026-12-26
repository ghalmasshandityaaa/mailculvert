//! The set of inputs, receipts and quarantine.

use mailculvert_app::{
    admin::ChangeError,
    operate::MessageControl as _,
    ports::{Accepted, DispatchStore as _},
    sources::{
        InputSet, InputSetChange, QuarantineStore as _, Quarantined, SourceJournal as _,
        SourceRecord, SourceStore as _,
    },
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{
    error::ErrorCode,
    id::SourceId,
    permission::Scope,
    submission::{MessageClass, Origin, SourcePosition, SubmissionParts},
};
use serde_json::json;

use super::support::{Backend, INSTANCE, NOW, Site, add_site, at, entry, new_id, request, site};

const DAY: i64 = 86_400;
const PASSWORD: &str = "canary-broker-password";

pub fn source(site: &Site) -> SourceRecord {
    SourceRecord {
        id: new_id!(SourceId),
        tenant: site.tenant,
        kind: "rabbitmq".to_owned(),
        name: "orders".to_owned().try_into().unwrap(),
        settings: json!({ "host": "mq.example.com", "queue": "mail", "tls": "verify" })
            .as_object()
            .unwrap()
            .clone(),
        secrets_set: vec!["password".to_owned()],
        senders: vec!["@sender.example".parse().unwrap()],
        null_sender: false,
        classes: [MessageClass::Transactional, MessageClass::Otp].into(),
        max_size: 1024,
        max_recipients: 10,
        concurrency: 4,
        prefetch: 8,
        rate_per_second: std::num::NonZeroU32::new(5),
        enabled: true,
        paused: false,
        version: 1,
    }
}

async fn save(site: &Site, set: InputSet, secrets: &[SourceId]) -> Result<(), ChangeError> {
    let secret = || vec![("password", Secret::new(PASSWORD.to_owned()))];
    let change = InputSetChange {
        replaces: set.version - 1,
        secrets: secrets.iter().map(|id| (*id, secret())).collect(),
        set,
    };
    site.store.save_inputs(change, vec![entry("inputs")]).await
}

/// Adds one source to the set and returns the set.
pub async fn add(site: &Site, source: SourceRecord) -> InputSet {
    let mut set = site.store.inputs().await.unwrap();
    set.version += 1;
    let id = source.id;
    set.sources.push(source);
    set.sources.sort_by_key(|source| source.id);
    save(site, set.clone(), &[id]).await.unwrap();
    set
}

fn position(text: &str) -> SourcePosition {
    text.parse().unwrap()
}

pub fn from(site: &Site, source: SourceId, at: &str, key: Option<&str>) -> SubmissionParts {
    SubmissionParts {
        origin: Origin::Connector {
            source,
            position: position(at),
        },
        idempotency_key: key.map(|key| key.parse().unwrap()),
        ..site.parts(1)
    }
}

pub async fn the_set_of_inputs_is_replaced_as_a_whole(backend: &Backend) {
    let site = site(backend).await;
    let first = site.store.inputs().await.unwrap();
    assert!(first.smtp && first.rest && first.sources.is_empty());

    let one = source(&site);
    let mut set = add(&site, one.clone()).await;
    assert_eq!(site.store.inputs().await.unwrap(), set);
    let secrets = site.store.source_secrets(one.id, 1).await.unwrap().unwrap();
    assert_eq!(secrets[0].0, "password");
    assert_eq!(secrets[0].1.expose(), PASSWORD);
    let stored = site.rows("SELECT secret_enc FROM sources", &[]).await;
    let sealed = stored[0].bytes("secret_enc").unwrap();
    assert!(!sealed.windows(6).any(|part| part == b"canary"));

    // An edit without new secrets keeps them, for the new version only.
    set.version += 1;
    set.smtp = false;
    set.sources[0].version = 2;
    set.sources[0].paused = true;
    set.sources[0].rate_per_second = None;
    save(&site, set.clone(), &[]).await.unwrap();
    assert_eq!(site.store.inputs().await.unwrap(), set);
    let old = site.store.source_secrets(one.id, 1).await.unwrap();
    assert!(old.is_none());
    let kept = site.store.source_secrets(one.id, 2).await.unwrap().unwrap();
    assert_eq!(kept[0].1.expose(), PASSWORD);

    set.version += 1;
    set.rest = true;
    set.sources.clear();
    save(&site, set.clone(), &[]).await.unwrap();
    assert_eq!(site.store.inputs().await.unwrap(), set);
    assert!(
        site.store
            .source_secrets(one.id, 2)
            .await
            .unwrap()
            .is_none()
    );
    let left = site.rows("SELECT id FROM sources WHERE secret_enc IS NOT NULL", &[]);
    assert!(left.await.is_empty());
}

/// Each of them turns off what the other one left on.
pub async fn two_administrators_cannot_disable_the_last_two_inputs(backend: &Backend) {
    let site = site(backend).await;
    let before = site.store.inputs().await.unwrap();
    let without = |smtp, rest| InputSet {
        version: before.version + 1,
        smtp,
        rest,
        sources: Vec::new(),
    };
    let (one, two) = tokio::join!(
        save(&site, without(false, true), &[]),
        save(&site, without(true, false), &[]),
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let refused = one.err().or(two.err()).unwrap();
    assert!(matches!(refused, ChangeError::Stale), "{refused:?}");
    let after = site.store.inputs().await.unwrap();
    assert!(after.has_enabled());
    assert_eq!(after.version, before.version + 1);
}

pub async fn a_known_key_under_a_new_position_leaves_a_receipt(backend: &Backend) {
    let site = site(backend).await;
    let one = source(&site);
    add(&site, one.clone()).await;
    let original = request(from(&site, one.id, "1", Some("order")));
    let id = original.message_id;
    assert!(matches!(
        site.accept(original).await,
        Accepted::Created { .. }
    ));
    let again = request(from(&site, one.id, "2", Some("order")));
    let again = site.accept(again).await;
    assert!(matches!(again, Accepted::Existing { message_id, .. } if message_id == id));
    for at in ["1", "2"] {
        let known = site.store.is_accepted(one.id, &position(at)).await;
        assert!(known.unwrap(), "{at}");
    }
    assert!(
        !site
            .store
            .is_accepted(one.id, &position("3"))
            .await
            .unwrap()
    );
    // Long after the key was forgotten.
    let mut late = from(&site, one.id, "2", Some("order"));
    late.received_at = at(400 * DAY);
    let late = site.accept(request(late)).await;
    assert!(matches!(late, Accepted::Existing { message_id, .. } if message_id == id));
    assert_eq!(site.count("messages").await, 1);
}

pub async fn a_quarantined_message_is_no_receipt(backend: &Backend) {
    let site = site(backend).await;
    let other = add_site(&site.store).await;
    let one = source(&site);
    add(&site, one.clone()).await;
    let refused = |at_position: Option<&str>, seconds| Quarantined {
        source: one.id,
        tenant: site.tenant,
        position: at_position.map(position),
        code: ErrorCode::ValidationFailed,
        reason: "The subject is not valid.",
        size: 12,
        at: at(seconds),
    };
    for message in [
        refused(Some("canary-name"), 1),
        refused(Some("canary-name"), 2),
        refused(None, 3),
        refused(None, 4),
    ] {
        site.store.quarantine(message).await.unwrap();
    }
    assert_eq!(site.count("source_receipts").await, 0);
    let refused_position = position("canary-name");
    let known = site.store.is_accepted(one.id, &refused_position).await;
    assert!(!known.unwrap());

    let all = site.store.quarantined(INSTANCE, None, None, 10).await;
    let all = all.unwrap();
    let times: Vec<_> = all.iter().map(|message| message.at).collect();
    assert_eq!(times, [at(4), at(3), at(1)], "the same position once");
    assert_eq!(all[0].source_name, "orders");
    assert_eq!(all[0].reason, "The subject is not valid.");
    assert!(!format!("{all:?}").contains("canary"));
    let rest = site
        .store
        .quarantined(INSTANCE, Some(one.id), Some(all[0].id), 1);
    assert_eq!(rest.await.unwrap()[0].id, all[1].id);
    let foreign = [Scope::Environment(other.tenant)];
    let foreign = site.store.quarantined(&foreign, None, None, 10).await;
    assert!(foreign.unwrap().is_empty());

    while site.store.purge_expired(at(29 * DAY), 10).await.unwrap() > 0 {}
    assert_eq!(site.count("source_quarantine").await, 3);
    while site.store.purge_expired(at(31 * DAY), 1).await.unwrap() > 0 {}
    assert_eq!(site.count("source_quarantine").await, 0);
}

pub async fn receipts_live_as_long_as_their_source(backend: &Backend) {
    let site = site(backend).await;
    let one = source(&site);
    let mut set = add(&site, one.clone()).await;
    for at in ["1", "2", "3"] {
        site.accept(request(from(&site, one.id, at, None))).await;
    }
    // A source that was paused for years still knows what it delivered.
    while site.store.purge_expired(at(2000 * DAY), 2).await.unwrap() > 0 {}
    assert_eq!(site.count("source_receipts").await, 3);

    set.version += 1;
    set.sources.clear();
    save(&site, set, &[]).await.unwrap();
    // `entry` says that it was removed at NOW.
    while site.store.purge_expired(at(3600), 2).await.unwrap() > 0 {}
    assert_eq!(site.count("source_receipts").await, 3);
    while site.store.purge_expired(at(2 * DAY), 2).await.unwrap() > 0 {}
    assert_eq!(site.count("source_receipts").await, 0);
}

pub async fn mail_of_a_source_needs_its_present_senders(backend: &Backend) {
    let site = site(backend).await;
    let one = source(&site);
    let mut set = add(&site, one.clone()).await;
    let accepted = request(from(&site, one.id, "1", None));
    let message = accepted.message_id;
    site.accept(accepted).await;
    let job = site.claim(at(1), 1).await.remove(0);
    let allowed = async || {
        let recheck = site.store.recheck(job.lease, at(1)).await.unwrap();
        let stored = site.store.stored_message(INSTANCE, message, at(1)).await;
        let replay = stored.unwrap().unwrap().sender_allowed;
        assert_eq!(recheck.sender_allowed, replay);
        replay
    };
    assert!(allowed().await);

    // A disabled source takes nothing new. What it took is still sent.
    set.version += 1;
    set.sources[0].enabled = false;
    save(&site, set.clone(), &[]).await.unwrap();
    assert!(allowed().await);

    set.version += 1;
    set.sources[0].senders = vec!["@elsewhere.example".parse().unwrap()];
    set.sources[0].version += 1;
    save(&site, set.clone(), &[]).await.unwrap();
    assert!(!allowed().await);

    set.version += 1;
    set.sources[0].senders = one.senders;
    set.sources[0].version += 1;
    save(&site, set.clone(), &[]).await.unwrap();
    assert!(allowed().await);
    set.version += 1;
    set.sources.clear();
    save(&site, set, &[]).await.unwrap();
    assert!(!allowed().await);
}

pub async fn the_timeline_names_the_source(backend: &Backend) {
    use mailculvert_app::admin::AdminStore as _;
    let site = site(backend).await;
    let one = source(&site);
    add(&site, one.clone()).await;
    let accepted = request(from(&site, one.id, "1", None));
    let message = accepted.message_id;
    site.accept(accepted).await;
    let events = site.store.timeline(INSTANCE, message, None, 10).await;
    let detail = &events.unwrap().unwrap()[0].detail;
    assert_eq!(detail["ingress"], "connector");
    assert_eq!(detail["source"], one.id.to_string());
    assert_eq!(detail["source_name"], "orders");
    assert_eq!(detail.get("position"), None, "{NOW:?}");
}
