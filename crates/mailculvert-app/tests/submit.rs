//! Acceptance and synchronous delivery (architecture section 4).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod common;

use std::{sync::Arc, time::Duration};

use common::{BODY, LEASE, World, structured};
use mailculvert_app::{
    base64::Base64Text,
    dispatch::{Delivery, Verdict},
    submit::{Body, Envelope, File, Structured, SubmitError, Submitted},
};
use mailculvert_domain::{
    error::ErrorCode,
    id::MessageId,
    state::{JobState, RecipientOutcome as O, RecipientState as R},
    submission::{EnvelopeSender, Header, HeaderMailbox, Headers, MessageClass},
};
use mailculvert_testkit::{INLINE_LIMIT, Operation, Point, StoreFault, Trouble, Turn, fixture};

const ANN: &str = "ann@example.net";
const BOB: &str = "bob@example.net";
const TRACE: &[u8] = b"Received: by gateway\r\n";

fn envelope() -> Envelope {
    fixture::envelope(MessageClass::Transactional, &[ANN]).unwrap()
}

async fn submit(world: &World, envelope: Envelope, body: &[u8]) -> Result<Submitted, SubmitError> {
    let submitter = fixture::submitter(fixture::tenant(1)).unwrap();
    let mut draft = world.front.submit(submitter, envelope, TRACE).await?;
    for chunk in body.chunks(1000) {
        draft.write(chunk).await?;
    }
    draft
        .finish(fixture::scan("app@example.com").unwrap())
        .await
}

fn code(result: Result<Submitted, SubmitError>) -> ErrorCode {
    match result {
        Err(SubmitError::NotAccepted(error)) => error.code(),
        other => panic!("accepted: {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn stores_the_trace_in_front_of_the_unchanged_body() {
    for size in [10, INLINE_LIMIT * 3] {
        let world = World::new(&[1]);
        world.start();
        let body: Vec<u8> = (0..size).map(|i| b'a' + (i % 26) as u8).collect();
        submit(&world, envelope(), &body).await.unwrap();
        world
            .until("delivery", |world| world.deliveries(ANN) == 1)
            .await;
        let sent = &world.providers.delivered()[0].body;
        assert_eq!(sent[..], [TRACE, &body].concat());
    }
}

#[tokio::test(start_paused = true)]
async fn one_key_gives_one_message() {
    let world = World::new(&[1]);
    let keyed = |to: &[&str]| Envelope {
        idempotency_key: Some("key".parse().unwrap()),
        ..fixture::envelope(MessageClass::Transactional, to).unwrap()
    };
    let first = submit(&world, keyed(&[ANN, BOB]), BODY).await.unwrap();
    let Submitted::Created { message, .. } = first else {
        panic!("not created: {first:?}");
    };
    // Another time, another trace header and another order of recipients are the same request.
    world.clock.jump(Duration::from_secs(60));
    let submitter = fixture::submitter(fixture::tenant(1)).unwrap();
    let again = keyed(&[BOB, ANN]);
    let draft = world.front.submit(submitter, again, b"Received: later\r\n");
    let mut draft = draft.await.unwrap();
    draft.write(BODY).await.unwrap();
    let again = draft
        .finish(fixture::scan("app@example.com").unwrap())
        .await
        .unwrap();
    assert!(matches!(again, Submitted::Existing { message: m, .. } if m == message));

    let other_body = submit(&world, keyed(&[ANN, BOB]), b"other\r\n").await;
    assert!(matches!(other_body, Ok(Submitted::Conflict)));
    let other_recipient = submit(&world, keyed(&[ANN]), BODY).await;
    assert!(matches!(other_recipient, Ok(Submitted::Conflict)));
    let mut other_class = keyed(&[ANN, BOB]);
    other_class.class = Some(MessageClass::Marketing);
    let other_class = submit(&world, other_class, BODY).await;
    assert!(matches!(other_class, Ok(Submitted::Conflict)));
    assert_eq!(world.store.jobs().len(), 1);

    world.clock.jump(Duration::from_secs(24 * 3600));
    let late = submit(&world, keyed(&[ANN, BOB]), b"other\r\n").await;
    assert!(matches!(late, Ok(Submitted::Created { .. })));
}

#[tokio::test(start_paused = true)]
async fn only_a_stored_message_keeps_its_file() {
    let world = World::new(&[1]);
    let keyed = || Envelope {
        idempotency_key: Some("key".parse().unwrap()),
        ..envelope()
    };
    let large = vec![b'a'; INLINE_LIMIT * 3];
    let first = submit(&world, keyed(), &large).await;
    assert!(matches!(first, Ok(Submitted::Created { .. })));
    let again = submit(&world, keyed(), &large).await;
    assert!(matches!(again, Ok(Submitted::Existing { .. })));
    let other = submit(&world, keyed(), &vec![b'b'; INLINE_LIMIT * 3]).await;
    assert!(matches!(other, Ok(Submitted::Conflict)));
    assert_eq!(world.payloads.leftovers(), (0, 1));
}

#[tokio::test(start_paused = true)]
async fn refuses_what_the_credential_does_not_allow() {
    let world = World::new(&[1]);
    let with = |change: fn(&mut Envelope)| {
        let mut envelope = envelope();
        change(&mut envelope);
        envelope
    };
    let cases = [
        (
            with(|e| e.sender = EnvelopeSender::Mailbox("app@example.org".parse().unwrap())),
            ErrorCode::SenderNotAuthorized,
        ),
        (
            with(|e| e.sender = EnvelopeSender::Null),
            ErrorCode::SenderNotAuthorized,
        ),
        (
            with(|e| e.recipients = vec![ANN.parse().unwrap(); 101]),
            ErrorCode::TooManyRecipients,
        ),
        (with(|e| e.recipients.clear()), ErrorCode::ValidationFailed),
        (
            with(|e| e.expires_at = Some(fixture::START)),
            ErrorCode::ValidationFailed,
        ),
        (
            with(|e| e.external_request_id = Some("a\r\nb".to_owned())),
            ErrorCode::ValidationFailed,
        ),
    ];
    for (envelope, expected) in cases {
        assert_eq!(code(submit(&world, envelope, BODY).await), expected);
    }
    let mut submitter = fixture::submitter(fixture::tenant(1)).unwrap();
    submitter.classes.remove(&MessageClass::Transactional);
    let refused = world.front.submit(submitter, envelope(), b"").await;
    assert_eq!(
        refused.err().unwrap().error().code(),
        ErrorCode::PermissionDenied
    );

    // The limit counts what the client sends, not the trace header.
    let largest = vec![b'a'; 1024 * 1024];
    assert!(submit(&world, envelope(), &largest).await.is_ok());
    let too_large = vec![b'a'; 1024 * 1024 + 1];
    let refused = submit(&world, envelope(), &too_large).await;
    assert_eq!(code(refused), ErrorCode::MessageTooLarge);
    assert_eq!(
        code(submit(&world, envelope(), b"").await),
        ErrorCode::MessageMalformed
    );
    assert_eq!(world.store.jobs().len(), 1);
    assert_eq!(world.payloads.leftovers(), (0, 1));
}

/// The envelope is right in every case. Only readers would see somebody else.
#[tokio::test(start_paused = true)]
async fn the_visible_author_must_be_allowed_too() {
    let world = World::new(&[1]);
    let send = async |sender: EnvelopeSender, from: &str| {
        let mut submitter = fixture::submitter(fixture::tenant(1)).unwrap();
        submitter.null_sender = true;
        let envelope = Envelope {
            sender,
            ..envelope()
        };
        let mut draft = world.front.submit(submitter, envelope, TRACE).await?;
        draft.write(BODY).await?;
        draft.finish(fixture::scan(from).unwrap()).await
    };
    let own = || envelope().sender;
    for from in [
        "ceo@b.example",
        "app@example.com, ceo@b.example",
        "\"ceo@b.example\" <app@example.com>",
        "app@sub.example.com",
    ] {
        for sender in [own(), EnvelopeSender::Null] {
            let refused = code(send(sender, from).await);
            assert_eq!(refused, ErrorCode::FromNotAuthorized, "{from}");
        }
    }
    assert!(world.store.jobs().is_empty());
    assert_eq!(world.payloads.leftovers(), (0, 0));
    for sender in [own(), EnvelopeSender::Null] {
        let sent = send(sender, "\"App@Home\" <Other@EXAMPLE.com>").await;
        assert!(matches!(sent, Ok(Submitted::Created { .. })));
    }

    // The name of a message in parts is shown just the same.
    for (name, expected) in [
        ("ceo@b.example", ErrorCode::FromNotAuthorized),
        ("=?utf-8?q?ceo=40b.example?=", ErrorCode::FromNotAuthorized),
        ("=?x-unknown?q?ceo?=", ErrorCode::ValidationFailed),
    ] {
        let mut message = structured(&[ANN]);
        message.from.name = Some(name.parse().unwrap());
        let refused = world.submit_structured(envelope(), message).await;
        assert_eq!(code(refused), expected, "{name}");
    }
}

/// SMTP has no other place for it. The field is for the gateway alone.
#[tokio::test(start_paused = true)]
async fn a_raw_message_names_its_own_class_and_expiry() {
    use MessageClass::{Otp, Reset, Transactional};
    let world = World::new(&[1]);
    world.start();
    let own = |class: &str| format!("X-Mailculvert-Class: {class}\r\n");
    let send = async |asked: Option<MessageClass>, allowed: &[MessageClass], field: &str| {
        let mut submitter = fixture::submitter(fixture::tenant(1)).unwrap();
        submitter.classes = allowed.iter().copied().collect();
        let envelope = Envelope {
            class: asked,
            ..envelope()
        };
        let mut draft = world.front.submit(submitter, envelope, TRACE).await?;
        // Cut in the middle of the name.
        let body = format!("Subject: a\r\n{field}To: b\r\n\r\nHello\r\n");
        for chunk in body.as_bytes().chunks(17) {
            draft.write(chunk).await?;
        }
        let from = format!("app@example.com\r\n{field}");
        let scan = fixture::scan(from.trim_end());
        draft.finish(scan.unwrap()).await
    };
    let both = format!(
        "{}X-Mailculvert-Expires: 2026-01-01T00:05:00Z\r\n",
        own("otp")
    );
    for (asked, allowed, field, expected) in [
        (None, &[Transactional, Otp][..], &own("otp")[..], Otp),
        (None, &[Transactional, Otp], &both, Otp),
        (None, &[Transactional, Otp], "", Transactional),
        // The usual class is not one of these, but the message does not use it.
        (None, &[Otp, Reset], &own("reset"), Reset),
        // What the request says outside of the message counts more.
        (
            Some(Transactional),
            &[Transactional, Otp],
            &own("otp"),
            Transactional,
        ),
    ] {
        let Ok(Submitted::Created { message, .. }) = send(asked, allowed, field).await else {
            panic!("not accepted: {field}");
        };
        world.settled(message).await;
        let sent = world.providers.delivered();
        let sent = sent.iter().find(|sent| sent.message == message).unwrap();
        let body = String::from_utf8(sent.body.to_vec()).unwrap();
        assert_eq!(
            body,
            "Received: by gateway\r\nSubject: a\r\nTo: b\r\n\r\nHello\r\n"
        );
        let job = world.job(message);
        assert_eq!(job.class, expected, "{field}");
        if field == both {
            assert_eq!(
                job.expires_at,
                fixture::START.plus(Duration::from_secs(300))
            );
        }
    }
    for (allowed, field) in [(&[Transactional][..], own("otp")), (&[Otp], String::new())] {
        let refused = code(send(None, allowed, &field).await);
        assert_eq!(refused, ErrorCode::PermissionDenied, "{field}");
    }
    let late = "X-Mailculvert-Expires: 2020-01-01T00:00:00Z\r\n";
    let refused = code(send(None, &[Transactional], late).await);
    assert_eq!(refused, ErrorCode::ValidationFailed);
}

async fn file<'a>(name: &str, id: Option<&str>, content: &'a str) -> File<'a> {
    File {
        name: name.parse().unwrap(),
        media_type: "application/pdf".parse().unwrap(),
        content_id: id.map(|id| id.parse().unwrap()),
        content: Base64Text::check(content).await.unwrap(),
    }
}

/// The limit is that of the message on the wire, whatever way it came in.
#[tokio::test(start_paused = true)]
async fn files_are_stored_as_they_are_and_count_as_they_are_sent() {
    let world = World::new(&[1]);
    world.start();
    let mut message = structured(&[ANN]);
    message.attachments = vec![
        file("a.pdf", None, "AAEC").await,
        file("logo.png", Some("logo"), "/w==").await,
    ];
    let sent = world.submit_structured(envelope(), message.clone()).await;
    let Ok(Submitted::Created { message: id, .. }) = sent else {
        panic!("not accepted");
    };
    world.settled(id).await;
    let mime = String::from_utf8(world.providers.delivered()[0].body.to_vec()).unwrap();
    let first = mime.find("Content-ID: <logo>\r\n\r\n/w==\r\n").unwrap();
    let second = mime.find("filename=\"a.pdf\"\r\n\r\nAAEC\r\n").unwrap();
    assert!(first < second, "{mime}");

    let keyed = || Envelope {
        idempotency_key: Some("key".parse().unwrap()),
        ..envelope()
    };
    let first = world.submit_structured(keyed(), message.clone()).await;
    assert!(matches!(first, Ok(Submitted::Created { .. })));
    let mut other = message.clone();
    other.attachments[0].content = Base64Text::check("AAED").await.unwrap();
    let other = world.submit_structured(keyed(), other).await;
    assert!(matches!(other, Ok(Submitted::Conflict)));

    // 1 MiB may be sent. Base64 with its line ends makes 78 bytes of 57.
    let texts = "Hello\n<p>Hello</p>".len();
    for (lines, fits) in [
        ((1024 * 1024 - texts) / 78, true),
        (1024 * 1024 / 78 + 1, false),
    ] {
        let content = "A".repeat(lines * 76);
        let mut large = structured(&[ANN]);
        large.attachments = vec![file("a.pdf", None, &content).await];
        let result = world.submit_structured(envelope(), large).await;
        match result {
            Ok(Submitted::Created { .. }) => assert!(fits),
            result => assert_eq!((code(result), fits), (ErrorCode::MessageTooLarge, false)),
        }
    }

    let mut unseen = message.clone();
    unseen.body = Body::Text("Hello");
    let unseen = world.submit_structured(envelope(), unseen).await;
    assert_eq!(code(unseen), ErrorCode::ValidationFailed);
}

#[tokio::test(start_paused = true)]
async fn a_caller_that_goes_away_leaves_no_message_and_no_payload() {
    let world = World::new(&[1]);
    // The third one is in the spool.
    let bodies = [BODY.to_vec(), vec![b'a'; 100], vec![b'a'; INLINE_LIMIT * 2]];
    for body in &bodies {
        // While the body arrives.
        let submitter = fixture::submitter(fixture::tenant(1)).unwrap();
        let draft = world.front.submit(submitter, envelope(), TRACE).await;
        let mut draft = draft.ok().unwrap();
        draft.write(body).await.unwrap();
        assert_eq!(world.payloads.leftovers().0, 1);
        drop(draft);

        // While the acceptance waits for storage, before its commit.
        world.store.fail(Operation::Accept, [StoreFault::Hang]);
        let submission = submit(&world, envelope(), body);
        let gone = tokio::time::timeout(Duration::from_secs(1), submission).await;
        assert!(gone.is_err());
        assert_eq!(world.payloads.leftovers().0, 0);
    }
    assert!(world.store.jobs().is_empty());
    // One finished body reached the spool. The regular cleanup takes it after an hour, and keeps
    // the body of an accepted message.
    assert_eq!(world.payloads.leftovers(), (0, 1));
    submit(&world, envelope(), &bodies[2]).await.unwrap();
    world.clock.jump(Duration::from_secs(3601));
    world.start();
    world
        .until("the cleanup", |world| world.payloads.leftovers() == (0, 1))
        .await;
    world
        .until("delivery", |world| world.deliveries(ANN) == 1)
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_storage_failure_says_whether_the_message_may_exist() {
    let world = World::new(&[1]);
    world
        .store
        .fail(Operation::Accept, [StoreFault::FailAfterCommit]);
    let result = submit(&world, envelope(), BODY).await;
    let Err(SubmitError::Unconfirmed(error)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(error.code(), ErrorCode::StorageUnavailable);
    assert_eq!(world.store.jobs().len(), 1);

    world.front.shutdown(Duration::ZERO).await;
    let refused = submit(&world, envelope(), BODY).await;
    assert_eq!(code(refused), ErrorCode::ShuttingDown);
}

// Structured messages ------------------------------------------------------------

fn mailbox(name: Option<&str>, address: &str) -> HeaderMailbox {
    HeaderMailbox {
        name: name.map(|name| name.parse().unwrap()),
        address: address.parse().unwrap(),
    }
}

fn headers(name: &str, value: &str) -> Headers {
    let header = Header::new(name.to_owned(), value.parse().unwrap()).unwrap();
    vec![header].try_into().unwrap()
}

#[tokio::test(start_paused = true)]
async fn the_key_of_a_structured_message_covers_every_field() {
    let world = World::new(&[1]);
    let keyed = || Envelope {
        idempotency_key: Some("key".parse().unwrap()),
        ..envelope()
    };
    let first = world.submit_structured(keyed(), structured(&[ANN])).await;
    assert!(matches!(first, Ok(Submitted::Created { .. })));
    world.clock.jump(Duration::from_secs(60));
    let again = world.submit_structured(keyed(), structured(&[ANN])).await;
    assert!(matches!(again, Ok(Submitted::Existing { .. })));

    let html = "<p>Hello</p>";
    let changes: [fn(&mut Structured<'_>); 10] = [
        |m| m.from.name = Some("App".parse().unwrap()),
        |m| m.reply_to = vec![mailbox(None, BOB)],
        |m| m.to[0].name = Some("Ann".parse().unwrap()),
        |m| m.to.clear(),
        |m| m.cc = vec![mailbox(None, BOB)],
        |m| m.subject = "Other".parse().unwrap(),
        |m| m.headers = headers("X-Tag", "a"),
        |m| m.body = Body::Html("Hello\n<p>Hello</p>"),
        // The same stored bytes, cut at another place.
        |m| {
            m.body = Body::TextAndHtml {
                text: "Hello\n<p>",
                html: "Hello</p>",
            }
        },
        |m| m.body = Body::Text("Hello\n"),
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut other = structured(&[ANN]);
        change(&mut other);
        let result = world.submit_structured(keyed(), other).await;
        assert!(matches!(result, Ok(Submitted::Conflict)), "change {i}");
    }
    // The same content as finished MIME is another request too.
    let raw = submit(&world, keyed(), html.as_bytes()).await;
    assert!(matches!(raw, Ok(Submitted::Conflict)));
    assert_eq!(world.store.jobs().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn refuses_structured_messages_that_break_a_rule() {
    let world = World::new(&[1]);
    let half = "ü".repeat(256 * 1024);
    let more = format!("{half}.");
    let many: Vec<HeaderMailbox> = (0..5000)
        .map(|i| mailbox(None, &format!("somebody-{i}@example.net")))
        .collect();
    let both = |html| Body::TextAndHtml { text: &half, html };
    let base = || structured(&[ANN]);
    let largest = Structured {
        body: both(&half),
        ..base()
    };
    let accepted = world.submit_structured(envelope(), largest).await;
    assert!(matches!(accepted, Ok(Submitted::Created { .. })));
    let cases = [
        (
            Structured {
                body: both(&more),
                ..base()
            },
            ErrorCode::MessageTooLarge,
        ),
        (
            Structured { to: many, ..base() },
            ErrorCode::MessageTooLarge,
        ),
        // Allowed for the credential, but not what the envelope says.
        (
            Structured {
                from: mailbox(None, "ceo@example.com"),
                ..base()
            },
            ErrorCode::SenderNotAuthorized,
        ),
        // Valid, but a careless reader would show "@example.net" as a name.
        (
            Structured {
                cc: vec![mailbox(None, "\"ceo@example.com>\"@example.net")],
                ..base()
            },
            ErrorCode::ValidationFailed,
        ),
        (
            Structured {
                headers: headers("x-SES-Configuration-Set", "a"),
                ..base()
            },
            ErrorCode::PolicyDenied,
        ),
    ];
    for (message, expected) in cases {
        assert_eq!(
            code(world.submit_structured(envelope(), message).await),
            expected
        );
    }
    let null_sender = Envelope {
        sender: EnvelopeSender::Null,
        ..envelope()
    };
    let refused = world.submit_structured(null_sender, base()).await;
    assert_eq!(code(refused), ErrorCode::SenderNotAuthorized);
    assert_eq!(world.store.jobs().len(), 1);
    assert_eq!(world.payloads.leftovers(), (0, 1));

    world.store.fail(Operation::Accept, [StoreFault::Hang]);
    let submission = world.submit_structured(envelope(), base());
    let gone = tokio::time::timeout(Duration::from_secs(1), submission).await;
    assert!(gone.is_err());
    assert_eq!(world.payloads.leftovers(), (0, 1));
}

// Synchronous mode ---------------------------------------------------------------

const WITHIN: Duration = Duration::from_secs(20);

async fn deliver(world: &World, to: &[&str]) -> (MessageId, Delivery) {
    deliver_within(world, to, WITHIN).await
}

async fn deliver_within(world: &World, to: &[&str], within: Duration) -> (MessageId, Delivery) {
    let mut envelope = fixture::envelope(MessageClass::Otp, to).unwrap();
    envelope.synchronous = Some(within);
    match submit(world, envelope, BODY).await.unwrap() {
        Submitted::Created {
            message,
            delivery: Some(delivery),
            ..
        } => (message, delivery),
        other => panic!("no delivery: {other:?}"),
    }
}

/// Gives every other worker ample time to send what is left.
async fn deliveries_later(world: &World) -> usize {
    world
        .providers
        .usually(fixture::account_id(1), Turn::Accept);
    world
        .providers
        .usually(fixture::account_id(2), Turn::Accept);
    let other = world.instance(2, 8);
    tokio::spawn(Arc::clone(&other).run());
    tokio::time::sleep(LEASE * 20).await;
    other.shutdown(Duration::ZERO).await;
    world.providers.delivered().len()
}

#[tokio::test(start_paused = true)]
async fn synchronous_delivery_reports_each_recipient() {
    let world = World::new(&[1]);
    let (message, delivery) = deliver(&world, &[ANN]).await;
    assert_eq!(delivery.verdict, Verdict::Sent);
    assert_eq!(delivery.recipients[0].state, R::ProviderAccepted);
    assert_eq!(delivery.recipients[0].reply.as_ref().unwrap().code, 250);
    assert_eq!(world.job(message).state, JobState::Done);

    let mixed = Turn::PerRecipient(vec![O::PermanentRejection, O::Accepted]);
    world.providers.script(fixture::account_id(1), [mixed]);
    let (message, delivery) = deliver(&world, &[ANN, BOB]).await;
    assert_eq!(delivery.verdict, Verdict::Partial);
    let states: Vec<R> = delivery.recipients.iter().map(|r| r.state).collect();
    assert_eq!(states, [R::Rejected, R::ProviderAccepted]);
    assert_eq!(world.job(message).state, JobState::Done);
}

#[tokio::test(start_paused = true)]
async fn no_sendable_job_is_left_after_a_rejection() {
    let fail = |point, trouble| Turn::Fail(point, trouble);
    let cases = [
        (
            fail(Point::Connect, Trouble::Refuse(O::TransientRejection)),
            ErrorCode::NoEligibleRoute,
        ),
        (
            fail(Point::Connect, Trouble::Refuse(O::Throttled)),
            ErrorCode::RateLimited,
        ),
        (
            fail(Point::Connect, Trouble::Refuse(O::QuotaExhausted)),
            ErrorCode::QuotaExhausted,
        ),
        (
            fail(Point::Connect, Trouble::Refuse(O::PermanentRejection)),
            ErrorCode::PolicyDenied,
        ),
        (
            fail(Point::Connect, Trouble::Disconnect),
            ErrorCode::NoEligibleRoute,
        ),
        // Silent until the deadline, but not committed.
        (
            fail(Point::Body, Trouble::Stall),
            ErrorCode::NoEligibleRoute,
        ),
    ];
    for (turn, expected) in cases {
        let world = World::new(&[1, 2]);
        world
            .providers
            .usually(fixture::account_id(1), turn.clone());
        world
            .providers
            .usually(fixture::account_id(2), turn.clone());
        let (message, delivery) = deliver(&world, &[ANN]).await;
        assert_eq!(
            delivery.verdict,
            Verdict::Rejected(expected.into()),
            "{turn:?}"
        );
        assert!(
            world.elapsed() <= WITHIN + Duration::from_secs(2),
            "{turn:?}"
        );
        assert!(world.job(message).state.is_terminal(), "{turn:?}");
        assert_eq!(deliveries_later(&world).await, 0, "{turn:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_rejection_is_not_claimed_when_it_could_not_be_recorded() {
    for fault in [StoreFault::Hang, StoreFault::HangAfterCommit] {
        let world = World::new(&[1]);
        let refuse = Trouble::Refuse(O::TransientRejection);
        let turn = Turn::Fail(Point::Connect, refuse);
        world.providers.usually(fixture::account_id(1), turn);
        world.store.fail(Operation::Release, [fault]);
        let (_, delivery) = deliver(&world, &[ANN]).await;
        assert_eq!(delivery.verdict, Verdict::Uncertain, "{fault:?}");
        assert!(world.elapsed() <= WITHIN + Duration::from_secs(3));
    }
}

#[tokio::test(start_paused = true)]
async fn an_uncertain_outcome_is_reported_as_such_and_held() {
    let stall = |point| Turn::Fail(point, Trouble::Stall);
    let lost = |point| Turn::Fail(point, Trouble::Disconnect);
    for (turn, delivered) in [
        (stall(Point::Committed), 0),
        (stall(Point::Accepted), 1),
        (lost(Point::Committed), 0),
        (lost(Point::Accepted), 1),
    ] {
        let world = World::with(&[1, 2], |manifest| {
            // Not even a replay: the caller was told that the message is held.
            manifest.idempotency = Some(LEASE * 100);
        });
        world
            .providers
            .usually(fixture::account_id(1), turn.clone());
        let (message, delivery) = deliver(&world, &[ANN]).await;
        assert_eq!(delivery.verdict, Verdict::Uncertain, "{turn:?}");
        assert_eq!(delivery.recipients[0].state, R::Unknown, "{turn:?}");
        assert!(world.elapsed() <= WITHIN + Duration::from_secs(2));
        assert_eq!(world.job(message).state, JobState::Held, "{turn:?}");
        assert_eq!(deliveries_later(&world).await, delivered, "{turn:?}");
        assert_eq!(world.job(message).state, JobState::Held, "{turn:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_synchronous_caller_that_goes_away_does_not_interrupt_the_attempt() {
    let world = World::new(&[1]);
    let slow = Turn::AcceptAfter(Duration::from_secs(5));
    world.providers.usually(fixture::account_id(1), slow);
    let gone = tokio::time::timeout(Duration::from_secs(1), deliver(&world, &[ANN])).await;
    assert!(gone.is_err());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let jobs = world.store.jobs();
    assert_eq!(jobs[0].state, JobState::Done);
    assert_eq!(deliveries_later(&world).await, 1);
}

#[tokio::test(start_paused = true)]
async fn an_impatient_caller_cannot_take_an_account_away_from_others() {
    for (within, blocked) in [(1, false), (20, true)] {
        let world = World::new(&[1, 2]);
        let stall = Turn::Fail(Point::Body, Trouble::Stall);
        world.providers.usually(fixture::account_id(1), stall);
        let within = Duration::from_secs(within);
        let one = || deliver_within(&world, &[ANN], within);
        tokio::join!(one(), one(), one(), one(), one(), one());
        world
            .providers
            .usually(fixture::account_id(1), Turn::Accept);
        deliver(&world, &[BOB]).await;
        let used = world.providers.delivered()[0].account;
        let expected = fixture::account_id(if blocked { 2 } else { 1 });
        assert_eq!(used, expected, "{within:?}");
    }
}
