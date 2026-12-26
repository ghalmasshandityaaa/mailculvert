//! The managed certificate, as several gateways use it.

use mailculvert_app::{
    certificate::{CertificatePlan, CertificateStore as _, ManagedState},
    ports::LeaseError,
};
use mailculvert_crypto::Secret;
use mailculvert_domain::{id::InstanceId, time::Timestamp};

use super::support::{Backend, Site, at, entry, site};
use crate::{CertificateAttempt, dialect::args};

fn plan(name: &str) -> CertificatePlan {
    CertificatePlan {
        directory: "https://ca.example.com/dir".to_owned(),
        names: vec![name.to_owned()],
    }
}

fn secret(text: &str) -> Secret<String> {
    Secret::new(text.to_owned())
}

fn issued(expires: i64) -> CertificateAttempt {
    CertificateAttempt::Issued {
        certificate: secret("canary-key"),
        issued_at: at(0),
        expires_at: at(expires),
        attempt_at: at(expires / 3 * 2),
    }
}

fn failed(keeps_order: bool, attempt: i64, blocked: i64) -> CertificateAttempt {
    CertificateAttempt::Failed {
        problem: "The name was not found.".to_owned(),
        attempt_at: at(attempt),
        blocked_until: at(blocked),
        keeps_order,
    }
}

/// A row of a gateway that was alive then.
async fn instance(site: &Site, n: u8, heartbeat: Timestamp) -> InstanceId {
    let id = InstanceId::new(at(0), [n; 10]);
    let sql =
        "INSERT INTO instances (id, store_epoch, started_at, heartbeat_at) VALUES (?, 1, 0, ?)";
    site.run(sql, &args![id, heartbeat]).await;
    id
}

/// A value in every encrypted column.
pub async fn furnish(site: &Site) {
    let (store, plan) = (&site.store, plan("mx.example.com"));
    let own = instance(site, 9, at(0)).await;
    store.adopt_certificate_plan(&plan, at(0)).await.unwrap();
    let take = async |now| store.take_certificate_order(own, &plan, now).await.unwrap();
    take(at(0)).await.unwrap();
    let finished = store.finish_certificate_order(own, issued(900), at(0));
    finished.await.unwrap();
    take(at(600)).await.unwrap();
    let account = secret("canary-account");
    store.keep_acme_account(own, Some(&account)).await.unwrap();
    store
        .keep_acme_order(own, &secret("canary-order"))
        .await
        .unwrap();
    let answer = secret("canary-answer");
    let kept = store.keep_challenge_answer("Token", &answer, at(600));
    kept.await.unwrap();
}

pub async fn opens(site: &Site) {
    let store = &site.store;
    let account = store.acme_account().await.unwrap().unwrap();
    assert_eq!(account.expose(), "canary-account");
    let (_, certificate) = store.issued_certificate().await.unwrap().unwrap();
    assert_eq!(certificate.expose(), "canary-key");
    let own = InstanceId::new(at(0), [9; 10]);
    let plan = plan("mx.example.com");
    let taken = store.take_certificate_order(own, &plan, at(600));
    let order = taken.await.unwrap().unwrap().order.unwrap();
    assert_eq!(order.expose(), "canary-order");
    let answer = store.challenge_answer("Token", at(601)).await.unwrap();
    assert_eq!(answer.unwrap().expose(), "canary-answer");
}

pub async fn one_gateway_orders_and_all_get_the_result(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    assert!(store.managed_certificate().await.unwrap().is_none());
    assert!(store.issued_certificate().await.unwrap().is_none());
    let (first, second) = (
        instance(&site, 1, at(0)).await,
        instance(&site, 2, at(0)).await,
    );
    let plan = plan("mx.example.com");
    store.adopt_certificate_plan(&plan, at(0)).await.unwrap();
    let managed = store.managed_certificate().await.unwrap().unwrap();
    assert_eq!(managed.state(), ManagedState::Waiting);

    let take = async |who, now| store.take_certificate_order(who, &plan, now).await.unwrap();
    assert!(take(first, at(1)).await.is_some());
    assert!(take(second, at(1)).await.is_none(), "somebody is at it");
    let managed = store.managed_certificate().await.unwrap().unwrap();
    assert_eq!(managed.state(), ManagedState::Ordering);
    store
        .keep_acme_account(first, Some(&secret("canary-account")))
        .await
        .unwrap();
    store
        .keep_acme_order(first, &secret("canary-order"))
        .await
        .unwrap();
    store
        .keep_challenge_answer("Token-1", &secret("canary-answer"), at(1))
        .await
        .unwrap();
    let answer = async |token, now| store.challenge_answer(token, now).await.unwrap();
    assert_eq!(
        answer("Token-1", at(2)).await.unwrap().expose(),
        "canary-answer"
    );
    assert!(answer("token-1", at(2)).await.is_none(), "case counts");
    assert!(answer("Token-1", at(3601)).await.is_none(), "it is old");

    // The first one dies, and the second one goes on where it stopped.
    let found = take(second, at(61)).await.unwrap();
    assert_eq!(found.account.unwrap().expose(), "canary-account");
    assert_eq!(found.order.unwrap().expose(), "canary-order");
    let late = store
        .finish_certificate_order(first, issued(900), at(62))
        .await;
    assert!(matches!(late, Err(LeaseError::Lost)), "{late:?}");
    let order = secret("late");
    assert!(store.keep_acme_order(first, &order).await.is_err());
    store
        .finish_certificate_order(second, issued(900), at(62))
        .await
        .unwrap();

    let (version, certificate) = store.issued_certificate().await.unwrap().unwrap();
    assert_eq!((version, certificate.expose().as_str()), (1, "canary-key"));
    let managed = store.managed_certificate().await.unwrap().unwrap();
    assert_eq!(managed.state(), ManagedState::Active);
    assert_eq!(managed.next_attempt_at(), at(600));
    assert!(take(first, at(599)).await.is_none());
    let renewed = take(first, at(600)).await.unwrap();
    assert!(renewed.order.is_none(), "that order is done");
    assert_eq!(renewed.certificate.unwrap().expose(), "canary-key");

    for column in ["account_enc", "order_enc", "certificate_enc"] {
        let rows = site.rows("SELECT * FROM managed_certificate", &[]).await;
        let sealed = rows[0].opt_bytes(column).unwrap().unwrap_or_default();
        assert!(!sealed.windows(6).any(|part| part == b"canary"), "{column}");
    }
}

pub async fn a_failure_keeps_the_certificate_and_waits(backend: &Backend) {
    let site = site(backend).await;
    let store = &site.store;
    let own = instance(&site, 1, at(0)).await;
    let old = plan("old.example.com");
    store.adopt_certificate_plan(&old, at(0)).await.unwrap();
    let take = async |plan, now| store.take_certificate_order(own, plan, now).await.unwrap();
    take(&old, at(0)).await.unwrap();
    store
        .finish_certificate_order(own, issued(900), at(1))
        .await
        .unwrap();

    take(&old, at(600)).await.unwrap();
    store.keep_acme_order(own, &secret("order")).await.unwrap();
    let ended = failed(true, 700, 800);
    store
        .finish_certificate_order(own, ended, at(601))
        .await
        .unwrap();
    let managed = store.managed_certificate().await.unwrap().unwrap();
    assert_eq!(
        (managed.state(), managed.failures),
        (ManagedState::Failing, 1)
    );
    assert_eq!(managed.problem.as_deref(), Some("The name was not found."));
    assert_eq!(managed.next_attempt_at(), at(800));
    assert!(store.issued_certificate().await.unwrap().is_some());
    // What the authority says about renewals does not shorten the wait.
    store.plan_renewal(1, at(602), at(602)).await.unwrap();
    // Nor does somebody who asks for it, as far as the authority has set the time.
    store
        .renew_now(at(650), entry("certificate.renew"))
        .await
        .unwrap();
    assert!(take(&old, at(799)).await.is_none());
    let again = take(&old, at(800)).await.unwrap();
    assert_eq!(again.order.unwrap().expose(), "order");
    let ended = failed(false, 900, 0);
    store
        .finish_certificate_order(own, ended, at(801))
        .await
        .unwrap();
    assert!(take(&old, at(900)).await.unwrap().order.is_none());

    // Another plan is due at once, and the gateway with the old one leaves it alone.
    let new = plan("new.example.com");
    store.adopt_certificate_plan(&new, at(901)).await.unwrap();
    store.adopt_certificate_plan(&new, at(950)).await.unwrap();
    assert!(take(&old, at(902)).await.is_none());
    let managed = store.managed_certificate().await.unwrap().unwrap();
    assert_eq!((managed.failures, managed.version), (0, 1));
    assert!(take(&new, at(902)).await.is_some());

    // One gateway asks for all.
    assert!(store.claim_renewal_info(at(901), at(5000)).await.unwrap());
    assert!(!store.claim_renewal_info(at(901), at(5000)).await.unwrap());
}
