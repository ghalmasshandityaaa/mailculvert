use std::{collections::BTreeSet, time::Duration};

use mailculvert_app::ports::{
    AcceptRequest, Accepted, ClaimRequest, ClaimedJob, DispatchStore as _, JobOrder, Lease,
    LeaseError, Prepared, ReleaseJob, StoreError, TransportKind,
};
use mailculvert_app::{admin::AdminStore as _, operate::MessageControl as _};
use mailculvert_domain::{
    id::{MessageId, ProjectId, SuppressionId, UserId, WorkspaceId},
    permission::Scope,
    quota::{LimitOwner, Period, Unit},
    replay::Replay,
    state::{AttemptOutcome, JobState, RecipientOutcome as Outcome, RecipientState as State},
    submission::{
        Attachments, BodyRef, Content, EmailAddress, HeaderMailbox, Headers, MessageClass, Origin,
        StructuredBody, StructuredContent, SubmissionParts, TenantScope,
    },
    time::Timestamp,
};
use tokio::task::JoinSet;

use crate::{cipher::address_mac, db::transact, dialect::args, dispatch::NEVER, error::Fault};

use super::support::{
    Backend, INSTANCE, Site, add_account, add_credential, add_limit, add_project, at, lease_until,
    new_id, pending, request, site,
};

pub fn release(lease: Lease, state: JobState, run_at: Timestamp, now: Timestamp) -> ReleaseJob {
    ReleaseJob {
        lease,
        state,
        reason: None,
        run_at,
        failed_attempts: 1,
        recipients: Vec::new(),
        now,
    }
}

async fn claim_one(site: &Site, now: Timestamp) -> ClaimedJob {
    let mut jobs = site.claim(now, 1).await;
    assert_eq!(jobs.len(), 1);
    jobs.remove(0)
}

pub async fn claimers_never_share_a_job_and_miss_none(backend: &Backend) {
    let site = site(backend).await;
    let mut expected = BTreeSet::new();
    for _ in 0..150 {
        expected.insert(site.submit(1).await);
    }
    let mut workers = JoinSet::new();
    for _ in 0..10 {
        let site = site.clone();
        workers.spawn(async move {
            let mut mine = Vec::new();
            loop {
                let jobs = site.claim(at(0), 4).await;
                if jobs.is_empty() {
                    return mine;
                }
                mine.extend(jobs.iter().map(|job| job.message_id));
            }
        });
    }
    let claimed: Vec<MessageId> = workers.join_all().await.into_iter().flatten().collect();
    assert_eq!(claimed.len(), 150, "a job was claimed twice or not at all");
    assert_eq!(claimed.into_iter().collect::<BTreeSet<_>>(), expected);
}

/// Without the right index MySQL locks every row it scans, and a second worker finds nothing.
pub async fn claim_passes_over_locked_jobs(backend: &Backend) {
    if backend.is_sqlite() {
        // A second writer waits there, so no claim ever meets a locked row.
        return;
    }
    let site = site(backend).await;
    for _ in 0..6 {
        site.submit(1).await;
    }
    let request = ClaimRequest {
        lease: lease_until(60),
        now: at(0),
        quota: vec![(MessageClass::Transactional, 2)],
    };
    let mut open = site.store.db.begin().await.unwrap();
    let first = site.store.claim_jobs(&mut open, &request).await;
    assert!(first.is_ok());
    let others = tokio::time::timeout(Duration::from_secs(20), site.claim(at(0), 10));
    assert_eq!(others.await.expect("the claim waited for a lock").len(), 4);
    open.rollback().await.unwrap();
    assert_eq!(site.claim(at(0), 10).await.len(), 2);
}

pub async fn claims_take_turns_between_projects(backend: &Backend) {
    let large = site(backend).await;
    let tenant = TenantScope {
        // Sorts last, so that only taking turns gets it served.
        project: ProjectId::new(at(1), super::support::random_bytes()),
        ..large.tenant
    };
    add_project(&large.store, tenant).await;
    let small = Site {
        tenant,
        credential: add_credential(&large.store, tenant).await,
        ..large.clone()
    };
    // One transaction, because thousands of them take long.
    let backlog: Vec<_> = (0..2000).map(|_| request(large.parts(1))).collect();
    let store = &large.store;
    let filled: Result<(), Fault> = transact!(store.db, |tx| {
        for request in &backlog {
            let sealed = store.seal(request)?;
            store.insert(tx, request, &sealed).await?;
        }
        Ok(crate::db::End::Commit(()))
    });
    filled.unwrap();
    for _ in 0..5 {
        // Later than the whole backlog of the other project.
        let parts = SubmissionParts {
            received_at: at(1),
            ..small.parts(1)
        };
        small.accept(request(parts)).await;
    }
    let mut first_ten = Vec::new();
    for _ in 0..10 {
        let job = claim_one(&large, at(2)).await;
        first_ten.push(job.submission.parts().tenant.project);
    }
    let served = first_ten.iter().filter(|id| **id == tenant.project);
    assert_eq!(served.count(), 5);
    assert_eq!(large.claim(at(2), 100).await.len(), 100);

    // A project with a single message is served by the very next claim.
    let alone = SubmissionParts {
        received_at: at(1),
        ..small.parts(1)
    };
    small.accept(request(alone)).await;
    let next = [
        claim_one(&large, at(2)).await,
        claim_one(&large, at(2)).await,
    ];
    let projects = next.map(|job| job.submission.parts().tenant.project);
    assert!(projects.contains(&tenant.project));
}

pub async fn only_due_jobs_are_claimed(backend: &Backend) {
    let site = site(backend).await;
    let scheduled = SubmissionParts {
        send_at: Some(at(100)),
        ..site.parts(1)
    };
    site.accept(request(scheduled)).await;
    let other_class = SubmissionParts {
        class: MessageClass::Otp,
        ..site.parts(1)
    };
    site.accept(request(other_class)).await;
    assert!(site.claim(at(99), 5).await.is_empty());
    assert_eq!(site.claim(at(100), 5).await.len(), 1);

    let wanted = ClaimRequest {
        lease: lease_until(200),
        now: at(100),
        quota: vec![(MessageClass::Otp, 0), (MessageClass::Reset, 3)],
    };
    assert!(site.store.claim(wanted).await.unwrap().is_empty());
}

pub async fn damaged_envelope_does_not_block_others(backend: &Backend) {
    let site = site(backend).await;
    let damaged = site.submit(1).await;
    let healthy = site.submit(1).await;
    // Ciphertext copied from another row must not open either.
    let rows = site
        .rows(
            "SELECT envelope_enc FROM messages WHERE id = ?",
            &args![healthy],
        )
        .await;
    let foreign = rows[0].bytes("envelope_enc").unwrap();
    site.run(
        "UPDATE messages SET envelope_enc = ? WHERE id = ?",
        &args![foreign, damaged],
    )
    .await;
    let claimed = site.claim(at(0), 5).await;
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].message_id, healthy);
    assert_eq!(site.job(damaged).await.0, "dead");
    assert_eq!(site.recipient_states(damaged).await, [State::Dead]);
}

pub async fn retired_database_gives_no_work(backend: &Backend) {
    let site = site(backend).await;
    site.submit(1).await;
    site.run("UPDATE storage_role SET epoch = 2", &[]).await;
    let request = ClaimRequest {
        lease: lease_until(60),
        now: at(0),
        quota: vec![(MessageClass::Transactional, 1)],
    };
    assert!(matches!(
        site.store.claim(request).await,
        Err(StoreError::Retired)
    ));
    let request: AcceptRequest = request_for(&site);
    use mailculvert_app::ports::SubmissionStore as _;
    assert!(matches!(
        site.store.accept(request).await,
        Err(StoreError::Retired)
    ));
    assert_eq!(site.count("messages").await, 1);
}

fn request_for(site: &Site) -> AcceptRequest {
    request(site.parts(1))
}

/// Every write of a worker that lost its lease, at each point it may have reached.
pub async fn old_worker_changes_nothing(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Account(site.account);
    add_limit(&site.store, owner, Unit::Recipients, 100, Period::Hour).await;
    for reached in ["claimed", "prepared", "committing"] {
        let message = site.submit(2).await;
        let old = claim_one(&site, at(0)).await;
        let mut attempt = None;
        if reached != "claimed" {
            attempt = Some(site.start(&old, at(1)).await);
        }
        if let ("committing", Some(started)) = (reached, &attempt) {
            let marked = site
                .store
                .mark_committing(old.lease, started.attempt, at(2));
            marked.await.unwrap();
        }
        // Exactly at its end the lease is over.
        assert_eq!(site.store.recover_expired(at(60), 10).await.unwrap(), 1);

        let mut leases = vec![old.lease];
        let new = if reached == "committing" {
            assert_eq!(site.job(message).await.0, "held");
            None
        } else {
            // A guess at the next fence is not enough while the attempt belongs to the old worker.
            let new = claim_one(&site, at(61)).await;
            assert_eq!(new.lease.fence, old.lease.fence + 1);
            leases.push(Lease {
                job: old.lease.job,
                fence: new.lease.fence + 1,
            });
            Some(new)
        };
        let before = site.dump().await;
        for lease in leases {
            let started = super::support::Started {
                lease,
                attempt: attempt
                    .as_ref()
                    .map_or_else(|| new_id!(mailculvert_domain::id::AttemptId), |a| a.attempt),
                recipients: old.recipients.iter().map(|r| r.id).collect(),
                reserved: Vec::new(),
            };
            let settlement = started.settlement(&[Outcome::Accepted; 2], at(62));
            let writes = [
                site.store.renew(lease, at(500)).await,
                site.store.recheck(lease, at(62)).await.map(|_| ()),
                site.prepare(lease, site.account, &started.recipients, at(62))
                    .await
                    .map(|_| ()),
                site.store
                    .mark_committing(lease, started.attempt, at(62))
                    .await,
                site.store.settle_attempt(settlement).await,
                site.store
                    .release(release(lease, JobState::Queued, at(62), at(62)))
                    .await,
            ];
            for (i, result) in writes.into_iter().enumerate() {
                assert!(
                    matches!(result, Err(LeaseError::Lost)),
                    "{reached}: write {i} gave {result:?}"
                );
            }
        }
        assert_eq!(site.dump().await, before, "{reached}");

        if let Some(new) = new {
            let started = site.start(&new, at(63)).await;
            site.store
                .mark_committing(new.lease, started.attempt, at(64))
                .await
                .unwrap();
            let settlement = started.settlement(&[Outcome::Accepted; 2], at(65));
            site.store.settle_attempt(settlement).await.unwrap();
            site.store
                .release(release(new.lease, JobState::Done, NEVER, at(66)))
                .await
                .unwrap();
        }
    }
    site.assert_quota_sums().await;
}

pub async fn partial_delivery_leaves_only_the_failed_recipient(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Workspace(site.tenant.workspace);
    add_limit(&site.store, owner, Unit::Recipients, 100, Period::Hour).await;
    let message = site.submit(3).await;
    let job = claim_one(&site, at(0)).await;
    let started = site.start(&job, at(1)).await;
    assert_eq!(site.recipient_states(message).await, [State::Sending; 3]);
    site.store
        .mark_committing(job.lease, started.attempt, at(2))
        .await
        .unwrap();
    let outcomes = [
        Outcome::Accepted,
        Outcome::TransientRejection,
        Outcome::PermanentRejection,
    ];
    let settlement = started.settlement(&outcomes, at(3));
    site.store.settle_attempt(settlement).await.unwrap();
    let states = [State::ProviderAccepted, State::Deferred, State::Rejected];
    assert_eq!(site.recipient_states(message).await, states);
    site.assert_quota_sums().await;
    let bucket = site.rows("SELECT consumed, reserved FROM quota_buckets", &[]);
    let bucket = &bucket.await[0];
    assert_eq!(bucket.int("consumed").unwrap(), 1);
    assert_eq!(bucket.int("reserved").unwrap(), 0);

    // A result that would finish the job while a recipient still waits is refused.
    let wrong = site
        .store
        .release(release(job.lease, JobState::Done, NEVER, at(4)));
    assert!(matches!(wrong.await, Err(LeaseError::Store(_))));
    site.store
        .release(release(job.lease, JobState::Deferred, at(100), at(4)))
        .await
        .unwrap();
    assert!(site.claim(at(99), 1).await.is_empty());

    let job = claim_one(&site, at(100)).await;
    assert_eq!(job.failed_attempts, 1);
    assert_eq!(job.attempts.len(), 1);
    assert_eq!(job.first_attempt_at, Some(at(1)));
    assert_eq!(pending(&job), [job.recipients[1].id]);
    // An accepted recipient cannot enter another attempt, not even by mistake.
    let all: Vec<_> = job.recipients.iter().map(|r| r.id).collect();
    let again = site.prepare(job.lease, site.account, &all, at(101)).await;
    assert!(again.is_err());
    assert_eq!(site.recipient_states(message).await, states);

    let mut give_up = release(job.lease, JobState::Dead, NEVER, at(102));
    give_up.recipients = vec![(job.recipients[1].id, State::Dead, "max_attempts")];
    site.store.release(give_up).await.unwrap();
    let rows = site.rows("SELECT state, finished_at FROM messages", &[]);
    let rows = rows.await;
    assert_eq!(rows[0].text("state").unwrap(), "partial");
    assert_eq!(rows[0].opt_time("finished_at").unwrap(), Some(at(102)));
}

pub async fn settling_twice_changes_nothing(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Account(site.account);
    add_limit(&site.store, owner, Unit::Messages, 100, Period::Hour).await;
    site.submit(2).await;
    let job = claim_one(&site, at(0)).await;
    let started = site.start(&job, at(1)).await;
    site.store
        .mark_committing(job.lease, started.attempt, at(2))
        .await
        .unwrap();
    let settlement = started.settlement(&[Outcome::Accepted, Outcome::Throttled], at(3));
    site.store.settle_attempt(settlement.clone()).await.unwrap();
    let before = site.dump().await;
    let mut repeated = settlement;
    repeated.now = at(9);
    site.store.settle_attempt(repeated).await.unwrap();
    assert_eq!(site.dump().await, before);
}

pub async fn recovery_requeues_prepared_and_holds_committing(backend: &Backend) {
    let site = site(backend).await;
    let owner = LimitOwner::Account(site.account);
    let limit = add_limit(&site.store, owner, Unit::Recipients, 100, Period::Hour).await;
    let usage = async || site.usage(limit).await;

    let message = site.submit(2).await;
    let job = claim_one(&site, at(0)).await;
    site.start(&job, at(1)).await;
    assert_eq!(usage().await, (0, 2));
    site.store.renew(job.lease, at(80)).await.unwrap();
    assert_eq!(site.store.recover_expired(at(79), 10).await.unwrap(), 0);
    assert_eq!(site.store.recover_expired(at(80), 10).await.unwrap(), 1);
    assert_eq!(usage().await, (0, 0));
    assert_eq!(site.job(message).await.0, "queued");
    assert_eq!(site.recipient_states(message).await, [State::Queued; 2]);

    let job = claim_one(&site, at(81)).await;
    assert!(job.attempts.is_empty(), "the crash was not the account's");
    assert_eq!(job.failed_attempts, 1, "but it counts");
    let started = site.start(&job, at(82)).await;
    let shown = site.store.attempts(INSTANCE, message).await.unwrap();
    let shown: Vec<_> = shown.unwrap().into_iter().collect();
    assert_eq!(shown.iter().map(|a| a.ordinal).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(shown[0].error.as_deref(), Some("lease_expired"));
    site.store
        .mark_committing(job.lease, started.attempt, at(83))
        .await
        .unwrap();
    assert_eq!(site.store.recover_expired(at(500), 10).await.unwrap(), 1);
    assert_eq!(usage().await, (2, 0));
    assert_eq!(site.recipient_states(message).await, [State::Unknown; 2]);
    let (state, run_at, _) = site.job(message).await;
    assert_eq!((state.as_str(), run_at), ("held", i64::MAX));
    assert!(site.claim(at(1_000_000), 5).await.is_empty());
    assert_eq!(site.store.recover_expired(at(900), 10).await.unwrap(), 0);
    site.assert_quota_sums().await;

    // A real failure before the submission, and an unknown outcome, stay in the history.
    let message = site.submit(1).await;
    let job = claim_one(&site, at(1000)).await;
    let started = site.start(&job, at(1001)).await;
    let settlement = started.settlement(&[Outcome::PreSubmissionFailure], at(1002));
    site.store.settle_attempt(settlement).await.unwrap();
    let again = release(job.lease, JobState::Queued, at(1003), at(1003));
    site.store.release(again).await.unwrap();
    let job = claim_one(&site, at(1004)).await;
    assert_eq!((job.message_id, job.attempts.len()), (message, 1));
    let started = site.start(&job, at(1005)).await;
    site.store
        .mark_committing(job.lease, started.attempt, at(1006))
        .await
        .unwrap();
    assert_eq!(site.store.recover_expired(at(2000), 10).await.unwrap(), 1);
    let due = "UPDATE jobs SET run_at = 0 WHERE message_id = ?";
    site.run(due, &args![message]).await;
    let outcomes = claim_one(&site, at(2001)).await.attempts;
    let outcomes: Vec<_> = outcomes.iter().map(|attempt| attempt.outcome).collect();
    let expected = [
        AttemptOutcome::PreSubmissionFailure,
        AttemptOutcome::Unknown,
    ];
    assert_eq!(outcomes, expected);
}

pub async fn replay_keeps_recipients_unknown_until_accepted(backend: &Backend) {
    let site = site(backend).await;
    let other = add_account(&site.store, Some(site.tenant.workspace), None).await;
    let message = site.submit(2).await;
    let job = claim_one(&site, at(0)).await;
    let started = site.start(&job, at(1)).await;
    site.store
        .mark_committing(job.lease, started.attempt, at(2))
        .await
        .unwrap();
    let settlement = started.settlement(&[Outcome::Unknown; 2], at(3));
    site.store.settle_attempt(settlement).await.unwrap();
    site.store
        .release(release(job.lease, JobState::Held, at(30), at(4)))
        .await
        .unwrap();
    assert!(site.claim(at(29), 1).await.is_empty());

    let replay = claim_one(&site, at(30)).await;
    let unknown: Vec<_> = replay.recipients.iter().map(|r| r.id).collect();
    assert!(replay.recipients.iter().all(|r| r.state == State::Unknown));
    let elsewhere = site.prepare(replay.lease, other, &unknown, at(31)).await;
    assert!(
        elsewhere.is_err(),
        "another account knows nothing of the key"
    );
    let fewer = site
        .prepare(replay.lease, site.account, &unknown[..1], at(31))
        .await;
    assert!(fewer.is_err(), "another request under the same key");

    let (attempt, prepared) = site
        .prepare(replay.lease, site.account, &unknown, at(31))
        .await
        .unwrap();
    let Prepared::Ready { reserved } = prepared else {
        panic!("not ready");
    };
    assert_eq!(site.recipient_states(message).await, [State::Unknown; 2]);
    let started = super::support::Started {
        lease: replay.lease,
        attempt,
        recipients: unknown,
        reserved,
    };
    site.store
        .mark_committing(replay.lease, attempt, at(32))
        .await
        .unwrap();
    let settlement = started.settlement(&[Outcome::Accepted; 2], at(33));
    site.store.settle_attempt(settlement).await.unwrap();
    assert_eq!(
        site.recipient_states(message).await,
        [State::ProviderAccepted; 2]
    );
}

pub async fn recheck_sees_revocation_suppression_and_orders(backend: &Backend) {
    let site = site(backend).await;
    let message = site.submit(2).await;
    let job = claim_one(&site, at(0)).await;
    let look = async || site.store.recheck(job.lease, at(10)).await.unwrap();
    let fresh = look().await;
    assert_eq!(fresh.order, JobOrder::Proceed);
    assert!(fresh.sender_allowed);
    assert!(fresh.suppressed.is_empty());

    // Written with other capitals than the envelope, and only for this project.
    let address = "PERSON1@recipient.example".parse().unwrap();
    let workspace = site.tenant.workspace;
    let hash = address_mac(&site.store.keyring, workspace, &address);
    let suppress = async |workspace: WorkspaceId, project: String| {
        site.run(
            "INSERT INTO suppressions (id, workspace_id, project_key, address_mac, address_enc, reason, created_at)
             VALUES (?, ?, ?, ?, ?, 'manual', 0)",
            &args![new_id!(SuppressionId).to_string(), workspace, project, &hash, &b"x"[..]],
        )
        .await;
    };
    suppress(site.tenant.workspace, new_id!(ProjectId).to_string()).await;
    assert!(look().await.suppressed.is_empty(), "of another project");
    suppress(site.tenant.workspace, site.tenant.project.to_string()).await;
    assert_eq!(look().await.suppressed, [job.recipients[1].id]);

    site.run("UPDATE credentials SET allowed_senders = '[]'", &[])
        .await;
    assert!(!look().await.sender_allowed);
    site.run(
        "UPDATE credentials SET allowed_senders = '[\"app@sender.example\"]'",
        &[],
    )
    .await;
    assert!(look().await.sender_allowed);
    let revoke = "UPDATE credentials SET revoked_at = 1 WHERE id = ?";
    site.run(revoke, &args![site.credential]).await;
    assert!(!look().await.sender_allowed);

    site.run(
        "UPDATE jobs SET requested_order = 'pause' WHERE id = ?",
        &args![job.lease.job],
    )
    .await;
    assert_eq!(look().await.order, JobOrder::Pause);
    site.store
        .release(release(job.lease, JobState::Paused, at(10), at(11)))
        .await
        .unwrap();
    assert_eq!(site.job(message).await.0, "paused");
    let orders = "SELECT id FROM jobs WHERE requested_order IS NOT NULL";
    assert!(site.rows(orders, &[]).await.is_empty());
}

/// The envelope sender stays allowed throughout.
pub async fn recheck_and_replay_look_at_the_visible_author(backend: &Backend) {
    let site = site(backend).await;
    let allow = async |senders: &str| {
        let sql = "UPDATE credentials SET allowed_senders = ?";
        site.run(sql, &args![senders]).await;
    };
    let both = r#"["app@sender.example","news@sender.example"]"#;
    allow(both).await;
    let mut parts = site.parts(1);
    let Content::RawMime(raw) = &mut parts.content else {
        panic!("not raw");
    };
    raw.authors = "news@sender.example"
        .parse::<EmailAddress>()
        .unwrap()
        .into();
    let request = request(parts);
    let message = request.message_id;
    assert!(matches!(
        site.accept(request).await,
        Accepted::Created { .. }
    ));
    let job = claim_one(&site, at(0)).await;
    assert_eq!(job.submission.parts().authors()[0].local_part(), "news");
    let look = async || site.store.recheck(job.lease, at(1)).await.unwrap();
    assert!(look().await.sender_allowed);
    allow(r#"["app@sender.example"]"#).await;
    assert!(!look().await.sender_allowed);

    // What a replay is judged by, and what it carries on.
    let stored = async || {
        let scopes = [Scope::Instance];
        let found = site.store.stored_message(&scopes, message, at(2)).await;
        found.unwrap().unwrap()
    };
    let refused = stored().await;
    assert!(!refused.sender_allowed);
    allow(both).await;
    let allowed = stored().await;
    assert!(allowed.sender_allowed);
    let replay = Replay {
        recipients: vec![0],
        send_at: None,
        expires_at: at(1000),
    };
    let again = allowed.replayed_submission(&replay, at(2)).unwrap();
    assert_eq!(again.parts().authors(), job.submission.parts().authors());
}

/// `"ceo@sender.example" <news@sender.example>` shows two addresses, and both have to be allowed until the end.
pub async fn recheck_looks_at_the_addresses_in_a_display_name(backend: &Backend) {
    let site = site(backend).await;
    let allow = async |senders: &str| {
        let sql = "UPDATE credentials SET allowed_senders = ?";
        site.run(sql, &args![senders]).await;
    };
    allow(r#"["app@sender.example","news@sender.example","ceo@sender.example"]"#).await;
    let address = |text: &str| text.parse::<EmailAddress>().unwrap();
    let authors = vec![
        address("news@sender.example"),
        address("ceo@sender.example"),
    ];
    let content = StructuredContent {
        from: HeaderMailbox {
            name: Some("ceo@sender.example".parse().unwrap()),
            address: address("news@sender.example"),
        },
        authors: authors.try_into().unwrap(),
        reply_to: Vec::new(),
        to: Vec::new(),
        cc: Vec::new(),
        subject: "Hello".parse().unwrap(),
        headers: Headers::default(),
        body: StructuredBody::Text {
            text: BodyRef {
                sha256: [0; 32],
                size: 1,
            },
        },
        attachments: Attachments::default(),
    };
    site.accept(request(SubmissionParts {
        content: Content::Structured(Box::new(content)),
        ..site.parts(1)
    }))
    .await;
    let job = claim_one(&site, at(0)).await;
    let look = async || site.store.recheck(job.lease, at(1)).await.unwrap();
    assert!(look().await.sender_allowed);
    allow(r#"["app@sender.example","news@sender.example"]"#).await;
    assert!(!look().await.sender_allowed);
}

pub async fn test_message_needs_an_active_user(backend: &Backend) {
    let site = site(backend).await;
    let user = new_id!(UserId);
    site.run(
        "INSERT INTO users (id, email, display_name, created_at) VALUES (?, 'admin', 'admin', 0)",
        &args![user],
    )
    .await;
    let parts = SubmissionParts {
        origin: Origin::Test {
            user,
            account: site.account,
        },
        ..site.parts(1)
    };
    site.accept(request(parts)).await;
    let job = claim_one(&site, at(0)).await;
    let look = async || site.store.recheck(job.lease, at(1)).await.unwrap();
    assert!(look().await.sender_allowed);
    site.run("UPDATE users SET disabled_at = 1", &[]).await;
    assert!(!look().await.sender_allowed);
}

pub async fn changed_account_and_foreign_account_are_refused(backend: &Backend) {
    let site = site(backend).await;
    let foreign = super::support::add_site(&site.store).await.account;
    let message = site.submit(1).await;
    let job = claim_one(&site, at(0)).await;
    let recipients = pending(&job);
    let changed = |prepared| matches!(prepared, Ok((_, Prepared::AccountChanged)));
    assert!(changed(
        site.prepare(job.lease, foreign, &recipients, at(1)).await
    ));
    let edit = "UPDATE accounts SET version = version + 1 WHERE id = ?";
    site.run(edit, &args![site.account]).await;
    assert!(changed(
        site.prepare(job.lease, site.account, &recipients, at(2))
            .await
    ));
    assert_eq!(site.recipient_states(message).await, [State::Queued]);
    assert_eq!(site.count("attempts").await, 0);

    let inputs = site.store.routing_inputs(site.tenant, at(2)).await.unwrap();
    let accounts: Vec<_> = inputs.accounts.iter().map(|a| (a.id, a.version)).collect();
    assert_eq!(accounts, [(site.account, 4)]);
    assert_eq!(inputs.policy.unwrap().id(), site.policy);
    assert_eq!(inputs.accounts[0].transport, TransportKind::Smtp);
    let choose = "UPDATE accounts SET settings = ?";
    site.run(choose, &args![r#"{"transport":"http"}"#]).await;
    let inputs = site.store.routing_inputs(site.tenant, at(2)).await.unwrap();
    assert_eq!(inputs.accounts[0].transport, TransportKind::Http);
    site.run(choose, &args![r#"{"transport":"pigeon"}"#]).await;
    let inputs = site.store.routing_inputs(site.tenant, at(2)).await;
    assert!(matches!(inputs, Err(StoreError::Corrupt(_))));
}
