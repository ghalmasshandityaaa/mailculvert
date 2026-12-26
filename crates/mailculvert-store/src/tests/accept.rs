use std::collections::BTreeSet;

use mailculvert_app::{admin::AdminStore as _, ports::Accepted};
use mailculvert_domain::{
    id::{ProjectId, SourceId, UserId},
    permission::Scope,
    submission::{
        Content, DeliveryMode, EmailAddress, EnvelopeSender, Origin, SubmissionParts, TenantScope,
    },
};
use tokio::task::JoinSet;

use super::support::{
    Backend, Site, add_credential, add_project, at, entry, new_credential, new_id, request, site,
};

fn with_key(site: &Site, key: &str) -> SubmissionParts {
    SubmissionParts {
        idempotency_key: Some(key.parse().unwrap()),
        ..site.parts(2)
    }
}

pub async fn one_key_creates_one_message(backend: &Backend) {
    let site = site(backend).await;
    let mut calls = JoinSet::new();
    for _ in 0..50 {
        let site = site.clone();
        let request = request(with_key(&site, "order-1"));
        calls.spawn(async move {
            let own = request.message_id;
            match site.accept(request).await {
                Accepted::Created { .. } => (true, own),
                Accepted::Existing { message_id, .. } => (false, message_id),
                other => panic!("the content is the same: {other:?}"),
            }
        });
    }
    let results = calls.join_all().await;
    assert_eq!(results.iter().filter(|(created, _)| *created).count(), 1);
    let messages: BTreeSet<_> = results.iter().map(|(_, id)| *id).collect();
    assert_eq!(messages.len(), 1, "everybody gets the original message");
    for table in ["messages", "submissions", "jobs", "payloads"] {
        assert_eq!(site.count(table).await, 1, "{table}");
    }

    let mut other = request(with_key(&site, "order-1"));
    other.fingerprint = [9; 32];
    assert!(matches!(site.accept(other).await, Accepted::Conflict));
    assert_eq!(site.count("messages").await, 1);
}

pub async fn keys_are_separate_per_project_and_expire(backend: &Backend) {
    let first = site(backend).await;
    let tenant = TenantScope {
        project: new_id!(ProjectId),
        ..first.tenant
    };
    add_project(&first.store, tenant).await;
    let second = Site {
        tenant,
        credential: add_credential(&first.store, tenant).await,
        ..first.clone()
    };
    let created = |accepted| matches!(accepted, Accepted::Created { .. });
    assert!(created(first.accept(request(with_key(&first, "k"))).await));
    let mut foreign = request(with_key(&second, "k"));
    foreign.fingerprint = [9; 32];
    assert!(created(second.accept(foreign).await));

    // Exactly at its end the window is over, and other content may use the key.
    let mut late = with_key(&first, "k");
    late.received_at = at(86_400);
    let mut late = request(late);
    late.fingerprint = [9; 32];
    assert!(created(first.accept(late).await));
}

/// A session can be open for hours after its sign-in.
pub async fn a_credential_that_allows_less_by_now_is_refused(backend: &Backend) {
    let site = site(backend).await;
    let submit = async || site.accept(request(site.parts(1))).await;
    for (change, back) in [
        (
            "UPDATE credentials SET revoked_at = 1",
            "UPDATE credentials SET revoked_at = NULL",
        ),
        (
            "UPDATE credentials SET expires_at = 1",
            "UPDATE credentials SET expires_at = NULL",
        ),
        (
            r#"UPDATE credentials SET allowed_networks = '["198.51.100.0/24"]'"#,
            r#"UPDATE credentials SET allowed_networks = '["192.0.2.0/24"]'"#,
        ),
        (
            r#"UPDATE credentials SET allowed_classes = '["otp"]'"#,
            r#"UPDATE credentials SET allowed_classes = '["transactional"]'"#,
        ),
        (
            r#"UPDATE credentials SET allowed_senders = '["x@sender.example"]'"#,
            r#"UPDATE credentials SET allowed_senders = '["@sender.example"]'"#,
        ),
    ] {
        let before = site.count("messages").await;
        site.run(change, &[]).await;
        assert!(matches!(submit().await, Accepted::NotAllowed), "{change}");
        for table in ["messages", "submissions", "jobs", "payloads"] {
            assert_eq!(site.count(table).await, before, "{change}: {table}");
        }
        site.run(back, &[]).await;
        assert!(matches!(submit().await, Accepted::Created { .. }), "{back}");
    }

    // The null sender needs its own permission, and its author still has to be allowed.
    let mut bouncing = new_credential(site.tenant);
    bouncing.record.null_sender = true;
    let credential = bouncing.record.id;
    let created = site
        .store
        .create_credential(bouncing, entry("credential.create"));
    created.await.unwrap();
    let stored = site.store.credential(&[Scope::Instance], credential).await;
    assert!(stored.unwrap().unwrap().null_sender);
    let bounce = async |credential, author: &str| {
        let mut parts = site.parts(1);
        parts.origin = Origin::Smtp { credential };
        parts.sender = EnvelopeSender::Null;
        let Content::RawMime(raw) = &mut parts.content else {
            panic!("not raw");
        };
        raw.authors = author.parse::<EmailAddress>().unwrap().into();
        site.accept(request(parts)).await
    };
    let (own, foreign) = ("app@sender.example", "app@other.example");
    for (credential, author, is_accepted) in [
        (credential, own, true),
        (credential, foreign, false),
        (site.credential, own, false),
    ] {
        let accepted = bounce(credential, author).await;
        assert_eq!(
            matches!(accepted, Accepted::Created { .. }),
            is_accepted,
            "{author}: {accepted:?}"
        );
    }
    let restrict = "UPDATE credentials SET allow_null_sender = 0";
    site.run(restrict, &[]).await;
    let refused = bounce(credential, own).await;
    assert!(matches!(refused, Accepted::NotAllowed));

    // The first answer was lost, and the credential is gone by now: the message exists all the same.
    let first = request(with_key(&site, "order-1"));
    let id = first.message_id;
    site.accept(first).await;
    site.run("UPDATE credentials SET revoked_at = 1", &[]).await;
    let again = site.accept(request(with_key(&site, "order-1"))).await;
    assert!(matches!(again, Accepted::Existing { message_id, .. } if message_id == id));
}

pub async fn connector_position_is_accepted_once(backend: &Backend) {
    let site = site(backend).await;
    let source = new_id!(SourceId);
    let from = |position: &str| {
        let position = position.parse().unwrap();
        request(SubmissionParts {
            origin: Origin::Connector { source, position },
            ..site.parts(1)
        })
    };
    let original = from("orders/0/41");
    let id = original.message_id;
    assert!(matches!(
        site.accept(original).await,
        Accepted::Created { .. }
    ));
    match site.accept(from("orders/0/41")).await {
        Accepted::Existing { message_id, .. } => assert_eq!(message_id, id),
        other => panic!("accepted a redelivery: {other:?}"),
    }
    assert!(matches!(
        site.accept(from("orders/0/42")).await,
        Accepted::Created { .. }
    ));
    assert_eq!(site.count("messages").await, 2);
}

pub async fn accepted_message_is_complete_and_encrypted(backend: &Backend) {
    let site = site(backend).await;
    let user = new_id!(UserId);
    let request = request(SubmissionParts {
        origin: Origin::Test {
            user,
            account: site.account,
        },
        ..site.parts(3)
    });
    let (message, payload) = (request.message_id, request.payload.clone());
    let submission = request.submission.clone();
    site.accept(request).await;

    let origin = site.rows("SELECT ingress, user_id, account_id FROM submissions", &[]);
    let origin = &origin.await[0];
    assert_eq!(origin.text("ingress").unwrap(), "test");
    assert_eq!(origin.text("user_id").unwrap(), user.to_string());
    assert_eq!(origin.text("account_id").unwrap(), site.account.to_string());

    let rows = site.rows("SELECT address_enc FROM recipients", &[]).await;
    let envelope = site.rows("SELECT envelope_enc FROM messages", &[]).await;
    let stored = rows.iter().map(|row| row.bytes("address_enc").unwrap());
    for bytes in stored.chain([envelope[0].bytes("envelope_enc").unwrap()]) {
        assert!(!bytes.windows(9).any(|part| part == b"recipient"));
    }

    let claimed = site.claim(at(0), 5).await;
    let [job] = &claimed[..] else {
        panic!("one job expected");
    };
    assert_eq!(job.message_id, message);
    assert_eq!(job.submission, submission);
    assert_eq!(job.payload.id, payload.id);
    assert_eq!(job.payload.inline, payload.inline);
    assert_eq!(job.payload.wrapped_key, payload.wrapped_key);
    assert_eq!(job.payload.ciphertext_sha256, payload.ciphertext_sha256);
    let addresses: Vec<_> = job.recipients.iter().map(|r| r.address.clone()).collect();
    assert_eq!(addresses, submission.parts().recipients.as_slice());
}

pub async fn synchronous_job_is_born_leased(backend: &Backend) {
    let site = site(backend).await;
    let job = site.submit_leased(2).await;
    assert_eq!(job.lease.fence, 1);
    assert!(
        site.claim(at(0), 5).await.is_empty(),
        "nobody else may take it"
    );
    site.start(&job, at(1)).await;

    let parts = SubmissionParts {
        mode: DeliveryMode::Synchronous,
        origin: Origin::Rest {
            credential: site.credential,
        },
        ..site.parts(1)
    };
    // The client is gone before the first attempt: recovery hands the job to the queue.
    let mut abandoned = request(parts);
    abandoned.lease = Some(super::support::lease_until(5));
    let message = abandoned.message_id;
    site.accept(abandoned).await;
    use mailculvert_app::ports::DispatchStore as _;
    assert_eq!(site.store.recover_expired(at(5), 10).await.unwrap(), 1);
    assert_eq!(site.claim(at(6), 5).await[0].message_id, message);
}
