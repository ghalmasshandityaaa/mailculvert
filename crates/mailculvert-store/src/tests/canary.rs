//! Searches the raw files of a SQLite database for what must never be readable in them.

use std::{path::Path, sync::Arc};

use mailculvert_app::{
    admin::{AccountDraft, Administration, Changes, CredentialDraft, CredentialKind},
    identity::{FirstAdministrator, Identity, Visit, right},
    ports::SealedPayload,
};
use mailculvert_crypto::{BodyContext, PasswordHasher, Secret};
use mailculvert_domain::{id::*, permission::Scope, state::RecipientOutcome, submission::*};
use mailculvert_testkit::ScriptedProviders;
use serde_json::json;

use super::{
    port::base,
    support::{Backend, Site, SystemEntropy, at, new_id, request},
};

/// How often each text occurs in the files of the database.
pub fn search(directory: &Path, texts: &[&str]) -> Vec<usize> {
    let mut counts = vec![0; texts.len()];
    for file in std::fs::read_dir(directory).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        for (count, text) in counts.iter_mut().zip(texts) {
            let found = bytes
                .windows(text.len())
                .filter(|part| *part == text.as_bytes());
            *count += found.count();
        }
    }
    counts
}

fn secret(text: &str) -> Secret<String> {
    Secret::new(text.to_owned())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_secret_and_no_mail_address_is_readable_in_the_files() {
    let backend = Backend::sqlite();
    #[allow(
        irrefutable_let_patterns,
        reason = "there are others with the feature `containers`"
    )]
    let Backend::Sqlite(directory) = &backend else {
        return;
    };
    let base = base(&backend).await;
    let identity = Identity::new(
        Arc::new(base.store.clone()),
        base.keyring.clone(),
        Arc::new(PasswordHasher::new(1)),
        base.clock.clone(),
        Arc::new(SystemEntropy),
    );
    let visit = Visit {
        request: new_id!(RequestId),
        source: [192, 0, 2, 1].into(),
        user_agent: "browser".to_owned(),
    };
    let code = identity.issue_setup_code().await.unwrap().expose().clone();
    let first = FirstAdministrator {
        code: secret(&code),
        email: "canary-admin@example.com".to_owned(),
        display_name: "Ada".to_owned(),
        password: secret("canary-password"),
    };
    let created = identity.create_first_administrator(first, &visit).await;
    let created = created.unwrap();
    let wrong = identity.sign_in(
        "canary-admin@example.com",
        secret("canary-guess"),
        None,
        &visit,
    );
    assert!(wrong.await.is_err());

    let admin = Administration::new(
        Arc::new(base.store.clone()),
        base.keyring.clone(),
        Arc::new(ScriptedProviders::new([])),
        Arc::new(SystemEntropy),
        Changes::default(),
    );
    let caller = &created.session.caller;
    let project = admin.projects(caller, None, 1).await.unwrap().remove(0).0;
    let tenant = TenantScope {
        workspace: project.workspace,
        project: project.id,
        environment: Environment::Production,
    };
    let workspace = Scope::Workspace {
        workspace: tenant.workspace,
    };
    let settings =
        json!({ "host": "smtp.example", "port": 587, "tls": "starttls", "username": "app" });
    let account = AccountDraft {
        provider: "smtp".to_owned(),
        name: "Relay".to_owned(),
        settings: settings.as_object().unwrap().clone(),
        secrets: vec![("password".to_owned(), secret("canary-relay-secret"))],
        senders: vec!["@sender.example".to_owned()],
        max_concurrency: 1,
        allow_internal_destination: false,
    };
    let proof = caller.authorize(right::ProviderManage, workspace).unwrap();
    let account = admin.create_account(proof, account).await.unwrap().id;
    let credential = CredentialDraft {
        kind: CredentialKind::Smtp,
        name: "app".to_owned(),
        allowed_senders: vec!["@sender.example".to_owned()],
        null_sender: false,
        allowed_classes: vec![MessageClass::Transactional],
        allowed_networks: Vec::new(),
        delivery_mode: DeliveryMode::Durable,
        expires_at: None,
    };
    let environment = Scope::Environment(tenant);
    let proof = caller.authorize(right::CredentialManage, environment);
    let issued = admin.issue_credential(proof.unwrap(), credential).await;
    let issued = issued.unwrap();

    let site = Site {
        store: base.store.clone(),
        tenant,
        credential: issued.credential.id,
        account,
        policy: new_id!(PolicyId),
        pool: new_id!(PoolId),
    };
    let body = b"canary-body: your code is 123456";
    let address = |text: &str| text.parse::<EmailAddress>().unwrap();
    let mailbox = |text: &str| HeaderMailbox {
        name: Some("canary-display-name".parse().unwrap()),
        address: address(text),
    };
    let text = BodyRef {
        sha256: [9; 32],
        size: body.len() as u64,
    };
    let content = StructuredContent {
        from: mailbox("canary-from@sender.example"),
        authors: address("canary-from@sender.example").into(),
        reply_to: Vec::new(),
        to: vec![mailbox("canary-to@recipient.example")],
        cc: Vec::new(),
        subject: "canary-subject".parse().unwrap(),
        headers: Headers::default(),
        body: StructuredBody::Text { text },
        attachments: Attachments::default(),
    };
    let recipients = vec![
        address("canary-one@recipient.example"),
        address("canary-two@recipient.example"),
    ];
    let mut request = request(SubmissionParts {
        sender: "canary-sender@sender.example"
            .to_owned()
            .try_into()
            .unwrap(),
        recipients: recipients.try_into().unwrap(),
        idempotency_key: Some("canary-key".parse().unwrap()),
        content: Content::Structured(Box::new(content)),
        ..site.parts(1)
    });
    let context = BodyContext {
        payload: request.payload.id,
        workspace: tenant.workspace,
        project: tenant.project,
    };
    let mut sealer = base.keyring.body_sealer(&context).unwrap();
    assert_eq!(sealer.push(body), body.len());
    let (ciphertext, sealed) = sealer.finish().unwrap();
    request.payload = SealedPayload {
        id: context.payload,
        inline: Some(ciphertext.into()),
        wrapped_key: sealed.wrapped_key.into(),
        key_version: sealed.key_version,
        ciphertext_sha256: sealed.ciphertext_sha256,
        plain_size: sealed.plain_size,
    };
    site.accept(request).await;
    site.run("UPDATE accounts SET state = 'enabled', version = 3", &[])
        .await;
    let job = site.claim(at(1), 1).await.remove(0);
    let started = site.start(&job, at(2)).await;
    use mailculvert_app::ports::DispatchStore as _;
    let committing = site
        .store
        .mark_committing(job.lease, started.attempt, at(3));
    committing.await.unwrap();
    // One event finds its attempt when that settles, and the other one never does.
    use mailculvert_app::events::{EventKind, ProviderEventStore as _, WebhookEvent};
    let events = [
        ("canary-one@recipient.example", started.attempt.to_string()),
        ("canary-stranger@recipient.example", "other".to_owned()),
    ];
    let events = events.map(|(recipient, upstream)| WebhookEvent {
        id: upstream.clone(),
        upstream_id: Some(format!("upstream-{upstream}")),
        recipient: Some(address(recipient)),
        kind: EventKind::Complained,
        at: at(3),
    });
    site.store
        .record_events(account, &events, at(3))
        .await
        .unwrap();
    let outcomes = [
        RecipientOutcome::Accepted,
        RecipientOutcome::PermanentRejection,
    ];
    let settled = site
        .store
        .settle_attempt(started.settlement(&outcomes, at(4)));
    settled.await.unwrap();

    // The user's own address may stand in the row of the user, but not in the audit trail.
    let audited = "audit_entries WHERE after_value LIKE '%canary%' OR before_value LIKE '%canary%'
                     OR resource LIKE '%canary%'";
    assert_eq!(site.count(audited).await, 0);

    let secret_part = |token: &str| token.rsplit_once('_').unwrap().1.to_owned();
    let tokens = [
        secret_part(&code),
        secret_part(created.cookie.expose()),
        secret_part(issued.secret.expose()),
        created.session.csrf_token().to_owned(),
    ];
    let mut hidden = vec![
        "canary-password",
        "canary-guess",
        "canary-relay-secret",
        "canary-from",
        "canary-to@",
        "canary-display-name",
        "canary-subject",
        "canary-one",
        "canary-two",
        "canary-stranger",
        "canary-sender",
        "canary-key",
        "canary-body",
        "123456",
    ];
    hidden.extend(tokens.iter().map(String::as_str));
    // These prove that the search can find something.
    let readable = [
        "canary-admin@example.com",
        "recipient.example",
        "smtp.example",
    ];
    for when in ["with a WAL", "after a checkpoint"] {
        let names = std::fs::read_dir(directory.path()).unwrap();
        let has_wal = names.into_iter().any(|file| {
            let file = file.unwrap();
            file.file_name().to_string_lossy().ends_with("-wal")
        });
        assert_eq!(has_wal, when == "with a WAL");
        for (text, count) in readable.iter().zip(search(directory.path(), &readable)) {
            assert!(count > 0, "{text} not found {when}");
        }
        for (text, count) in hidden.iter().zip(search(directory.path(), &hidden)) {
            assert_eq!(count, 0, "{text} {when}");
        }
        base.store.db.close().await;
    }
}
