//! The server as a client sees it.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::{sync::atomic::Ordering, time::Duration};

use mailculvert_app::ports::Reply;
use mailculvert_domain::{error::ErrorCode, id::MessageId, state::RecipientState};
use mailculvert_smtp::server::{Completion, TlsMode};
use support::*;
use tokio::{net::TcpStream, time::Instant};

// Order of commands -----------------------------------------------------------------------

#[tokio::test]
async fn plaintext_allows_nothing_but_the_way_to_tls() {
    let fixture = fixture();
    let mut client = fixture.plain().await;
    for command in [
        "HELO app",
        AUTH,
        "AUTH LOGIN",
        "MAIL FROM:<a@example.com>",
        "RCPT TO:<b@example.net>",
        "DATA",
        "RSET",
        "VRFY a",
        "HELP",
    ] {
        client.ask(command, 530).await;
    }
    client.ask("STARTTLS", 503).await;
    client.ask("NOOP", 250).await;
    let hello = client.ask("EHLO app", 250).await;
    assert!(
        hello.contains("STARTTLS") && !hello.contains("AUTH"),
        "{hello}"
    );
    client.ask("STARTTLS now", 501).await;
    client.ask("QUIT", 221).await;
    client.expect_closed().await;
    assert_eq!(fixture.auth_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn every_command_out_of_order_is_refused_and_changes_nothing() {
    let fixture = fixture();
    let mut client = fixture.tls().await;
    client.ask(AUTH, 503).await;
    let hello = client.ask("EHLO app", 250).await;
    for wanted in [
        "SIZE 33554432",
        "PIPELINING",
        "8BITMIME",
        "ENHANCEDSTATUSCODES",
        "AUTH PLAIN LOGIN",
    ] {
        assert!(hello.contains(wanted), "{hello}");
    }
    for never in ["STARTTLS", "DSN", "CHUNKING", "SMTPUTF8"] {
        assert!(!hello.contains(never), "{hello}");
    }
    client.ask("STARTTLS", 503).await;
    for command in [
        "MAIL FROM:<a@example.com>",
        "RCPT TO:<b@example.net>",
        "DATA",
        "VRFY a",
    ] {
        client.ask(command, 530).await;
    }
    client.ask(AUTH, 235).await;
    client.ask(AUTH, 503).await;
    client.ask("RCPT TO:<b@example.net>", 503).await;
    client.ask("DATA", 503).await;
    client.ask("MAIL FROM:<a@example.com>", 250).await;
    client.ask("DATA", 554).await;
    client.ask("MAIL FROM:<c@example.com>", 503).await;
    client.ask(AUTH, 503).await;
    client.ask("VRFY a", 252).await;
    client.ask("NOOP", 250).await;
    client.ask("RCPT TO:<b@example.net>", 250).await;
    client.data(MAIL, 250).await;
    client.ask("DATA", 503).await;
    client.ask("QUIT", 221).await;
    client.expect_closed().await;
    let accepted = fixture.accepted();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].sender, "a@example.com");
}

#[tokio::test]
async fn rset_and_ehlo_discard_the_open_message() {
    let fixture = fixture();
    let mut client = fixture.with_recipient().await;
    client.ask("RSET", 250).await;
    assert_eq!(fixture.discarded(), 1);
    client.ask("RCPT TO:<b@example.net>", 503).await;
    client.ask("MAIL FROM:<a@example.com>", 250).await;
    client.ask("EHLO", 501).await;
    assert_eq!(fixture.discarded(), 1, "a refused EHLO changes nothing");
    client.ask("EHLO again", 250).await;
    assert_eq!(fixture.discarded(), 2);
    client.ask("MAIL FROM:<a@example.com>", 250).await;
}

#[tokio::test]
async fn the_session_ends_after_too_many_errors_but_success_forgives() {
    let fixture = fixture_with(|config, _| config.max_errors = 3);
    let mut client = fixture.with_recipient().await;
    client.ask("WHAT", 500).await;
    client.ask("WHAT", 500).await;
    client.data(MAIL, 250).await;
    client.ask("WHAT", 500).await;
    client.ask("WHAT", 500).await;
    client.ask("WHAT", 421).await;
    client.expect_closed().await;
}

// TLS and sign-in ----------------------------------------------------------------------------

#[tokio::test]
async fn commands_injected_before_the_handshake_are_forgotten() {
    let fixture = fixture();
    let mut client = fixture.plain().await;
    client.ask("EHLO evil", 250).await;
    client
        .send(format!(
            "STARTTLS\r\nEHLO evil\r\n{AUTH}\r\nMAIL FROM:<x@example.com>\r\n"
        ))
        .await;
    client.expect(220).await;
    assert!(client.input.is_empty());
    let session = client.session.take();
    let mut client = Client::new(fixture.handshake(client.stream).await, session);
    // Even the EHLO name is gone.
    client.ask(AUTH, 503).await;
    client.ask("EHLO app", 250).await;
    client.ask("MAIL FROM:<x@example.com>", 530).await;
    assert_eq!(fixture.begun(), 0);
    assert_eq!(fixture.auth_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn login_and_plain_work_with_and_without_an_initial_response() {
    let fixture = fixture();
    let mut client = fixture.tls().await;
    client.ask("EHLO app", 250).await;
    assert_eq!(client.ask("AUTH LOGIN", 334).await, "334 VXNlcm5hbWU6\r\n");
    assert_eq!(client.ask("YXBw", 334).await, "334 UGFzc3dvcmQ6\r\n");
    client.ask("c2VjcmV0", 235).await;

    let mut client = fixture.tls().await;
    client.ask("EHLO app", 250).await;
    client.ask("AUTH LOGIN YXBw", 334).await;
    client.ask("*", 501).await;
    assert_eq!(client.ask("AUTH PLAIN", 334).await, "334 \r\n");
    client.ask("AGFwc AB", 501).await;
    client.ask("AUTH PLAIN AGFwcABzZWNyZXQ", 501).await;
    client.ask("AUTH CRAM-MD5", 504).await;
    client.ask("AUTH PLAIN", 334).await;
    client.ask("AGFwcABzZWNyZXQ=", 235).await;
    assert_eq!(fixture.auth_calls.load(Ordering::Relaxed), 2);
}

/// `\0user\0password`, encoded with the crate's own alphabet by hand would hide mistakes, so
/// these come from `base64(1)`.
const WRONG: &str = "AUTH PLAIN AGFwcAB3cm9uZw==";
const GHOST: &str = "AUTH PLAIN AGdob3N0AHNlY3JldA==";
const DOWN: &str = "AUTH PLAIN AGRvd24Ac2VjcmV0";
const EMPTY: &str = "AUTH PLAIN AGFwcAA=";

#[tokio::test(start_paused = true)]
async fn failed_sign_ins_are_slow_alike_and_limited_per_session() {
    let fixture = fixture();
    let mut client = fixture.tls().await;
    client.ask("EHLO app", 250).await;
    let started = Instant::now();
    let wrong = client.ask(WRONG, 535).await;
    assert!(started.elapsed() >= Duration::from_secs(2));
    assert_eq!(
        client.ask(GHOST, 535).await,
        wrong,
        "unknown names look the same"
    );
    client.ask(DOWN, 454).await;
    client.ask(EMPTY, 421).await;
    client.expect_closed().await;
}

#[tokio::test(start_paused = true)]
async fn failed_sign_ins_block_the_address_across_sessions() {
    let fixture = fixture_with(|config, _| {
        config.max_auth_failures_per_address = 2;
        config.max_auth_failures = 100;
    });
    for _ in 0..2 {
        let mut client = fixture.tls().await;
        client.ask("EHLO app", 250).await;
        client.ask(WRONG, 535).await;
    }
    let mut client = fixture.tls().await;
    client.ask("EHLO app", 250).await;
    client.ask(AUTH, 421).await;
    assert_eq!(
        fixture.auth_calls.load(Ordering::Relaxed),
        2,
        "no password was checked"
    );
    tokio::time::advance(Duration::from_secs(600)).await;
    fixture.signed_in().await;
}

#[tokio::test(start_paused = true)]
async fn a_credential_works_only_from_its_networks() {
    for (network, code) in [("192.0.2.0/24", 235), ("198.51.100.0/24", 535)] {
        let fixture = fixture_with(|_, identity| {
            identity.networks = Some(vec![network.parse().unwrap()]);
        });
        let mut client = fixture.tls().await;
        client.ask("EHLO app", 250).await;
        client.ask(AUTH, code).await;
    }
}

#[tokio::test]
async fn senders_must_belong_to_the_credential() {
    let strict = fixture();
    let mut client = strict.signed_in().await;
    client.ask("MAIL FROM:<a@other.example>", 550).await;
    client.ask("MAIL FROM:<>", 550).await;
    assert_eq!(strict.begun(), 0, "the sink never sees them");
    client.ask("MAIL FROM:<quota@example.com>", 451).await;

    let lenient = fixture_with(|_, identity| identity.allows_null_sender = true);
    let mut client = lenient.signed_in().await;
    client.ask("MAIL FROM:<>", 250).await;
    client.ask("RCPT TO:<b@example.net>", 250).await;
    client.data(MAIL, 250).await;
    assert_eq!(lenient.accepted()[0].sender, "<>");
}

// Message data --------------------------------------------------------------------------------

#[tokio::test]
async fn smuggled_messages_stay_inside_the_refused_one() {
    for fake in [
        "\n.\n",
        "\n.\r\n",
        "\r\n.\n",
        "\r.\r",
        "\r.\r\n",
        "\r\n.\r",
        "\n.\r",
        "\r\n\n.\r\n",
        "\r\n.\r\r\n",
    ] {
        let fixture = fixture();
        let mut client = fixture.with_recipient().await;
        let evil = format!(
            "{MAIL}x{fake}MAIL FROM:<evil@example.com>\r\nRCPT TO:<v@example.net>\r\nDATA\r\n{MAIL}"
        );
        client.data(evil, 554).await;
        client.ask("NOOP", 250).await;
        assert!(client.input.is_empty(), "{fake:?} got more than one reply");
        assert_eq!(
            (fixture.begun(), fixture.accepted().len()),
            (1, 0),
            "{fake:?}"
        );
    }
}

#[tokio::test]
async fn a_bare_newline_in_a_command_ends_the_session() {
    let fixture = fixture();
    for line in ["NOOP\nMAIL FROM:<a@example.com>\r\n", "NOOP\rNOOP\r\n"] {
        let mut client = fixture.signed_in().await;
        client.send(line).await;
        client.expect(500).await;
        client.expect_closed().await;
    }
}

#[tokio::test]
async fn unauthorized_pipelining_ends_the_session() {
    let fixture = fixture();
    let mut client = fixture.with_recipient().await;
    client.send(format!("DATA\r\n{MAIL}.\r\n")).await;
    client.expect(554).await;
    client.expect_closed().await;
    assert_eq!((fixture.accepted().len(), fixture.discarded()), (0, 1));
    let mut client = fixture.signed_in().await;
    client.send("BDAT 5 LAST\r\nQUIT\r\n").await;
    client.expect(502).await;
    client.expect_closed().await;
}

#[tokio::test]
async fn size_is_limited_as_declared_and_as_sent() {
    let fixture = fixture_with(|_, identity| identity.max_message_size = Some(100));
    let mut client = fixture.signed_in().await;
    assert!(client.ask("EHLO app", 250).await.contains("SIZE 100\r\n"));
    client.ask("MAIL FROM:<a@example.com> SIZE=101", 552).await;
    let exact = format!("From: a@example.com\r\n\r\n{}\r\n", "x".repeat(100 - 25));
    for (content, code) in [(exact.clone(), 250), (format!("{exact}\r\n"), 552)] {
        // A false declaration does not help.
        client.ask("MAIL FROM:<a@example.com> SIZE=100", 250).await;
        client.ask("RCPT TO:<b@example.net>", 250).await;
        client.data(content, code).await;
    }
    client.ask("NOOP", 250).await;
    let accepted = fixture.accepted();
    assert_eq!((accepted.len(), fixture.discarded()), (1, 1));
    assert_eq!(accepted[0].declared, Some(100));
    assert_eq!(accepted[0].summary.as_ref().unwrap().size, 100);
}

#[tokio::test]
async fn excess_recipients_are_refused_and_the_earlier_ones_kept() {
    let fixture = fixture_with(|_, identity| identity.max_recipients = Some(2));
    let mut client = fixture.signed_in().await;
    client.ask("MAIL FROM:<a@example.com>", 250).await;
    client.ask("RCPT TO:<one@example.net>", 250).await;
    client.ask("RCPT TO:<suppressed@example.net>", 550).await;
    client.ask("RCPT TO:<two@example.net>", 250).await;
    let refused = client.ask("RCPT TO:<three@example.net>", 452).await;
    assert!(refused.starts_with("452 4.5.3 "), "{refused}");
    client.data(MAIL, 250).await;
    assert_eq!(
        fixture.accepted()[0].recipients,
        ["one@example.net", "two@example.net"]
    );
}

#[tokio::test]
async fn many_refused_recipients_do_not_end_the_session() {
    let fixture = fixture_with(|config, _| {
        config.max_errors = 3;
        config.max_recipients = 5;
    });
    let mut client = fixture.with_recipient().await;
    for _ in 0..5 {
        client.ask("RCPT TO:<suppressed@example.net>", 550).await;
    }
    client.data(MAIL, 250).await;
    // Someone who goes on is not a mail client.
    client.ask("MAIL FROM:<a@example.com>", 250).await;
    for _ in 0..7 {
        client.ask("RCPT TO:<suppressed@example.net>", 550).await;
    }
    client.ask("RCPT TO:<suppressed@example.net>", 421).await;
}

#[tokio::test]
async fn the_body_arrives_unchanged_behind_one_received_header() {
    let fixture = fixture();
    let mut client = fixture.with_recipient().await;
    let sent = b"Message-ID: <id@example.com>\r\nFrom:   a@example.com\r\nX-Odd:a\r\n\tb \r\n\r\n\
        ..one dot\r\n...\r\n \t \r\n\0\xff\xfe\r\n\r\n\r\n";
    let expected =
        b"Message-ID: <id@example.com>\r\nFrom:   a@example.com\r\nX-Odd:a\r\n\tb \r\n\r\n\
        .one dot\r\n..\r\n \t \r\n\0\xff\xfe\r\n\r\n\r\n";
    client.data(sent, 250).await;
    let message = &fixture.accepted()[0];
    assert_eq!(message.body, expected);
    let summary = message.summary.as_ref().unwrap();
    assert_eq!(summary.size, expected.len() as u64);
    assert_eq!(summary.scan.message_id(), Some("<id@example.com>"));
    assert!(summary.has_eight_bit);
    assert!(
        message
            .received
            .starts_with("Received: from app.example.com\r\n\tby mx.example.com")
    );
    assert!(message.received.ends_with(" +0000\r\n"));
    assert!(
        message.received.contains("\ttls TLS_"),
        "{}",
        message.received
    );
    assert!(!message.received.contains(CLIENT));
}

#[tokio::test]
async fn harmful_headers_are_refused_and_the_session_goes_on() {
    let fixture = fixture();
    let mut client = fixture.signed_in().await;
    for (header, expected) in [
        ("X-SMTPAPI: {}\r\n".to_owned(), "550 5.7.1"),
        ("From: b\r\n".to_owned(), "554 5.6.0"),
        ("Received: x\r\n".repeat(100), "554 5.4.6"),
        (format!("X: {}\r\n", "x".repeat(996)), "554 5.6.0"),
    ] {
        client.ask("MAIL FROM:<a@example.com>", 250).await;
        client.ask("RCPT TO:<b@example.net>", 250).await;
        let reply = client
            .data(format!("{header}{MAIL}"), expected[..3].parse().unwrap())
            .await;
        assert!(reply.starts_with(expected), "{reply}");
    }
    assert_eq!((fixture.accepted().len(), fixture.discarded()), (0, 4));
}

#[tokio::test]
async fn a_pipelined_batch_means_the_same_wherever_it_is_split() {
    let envelope = "MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.net>\r\n\
        RCPT TO:<suppressed@example.net>\r\nRCPT TO:<c@example.net>\r\nDATA\r\n";
    // The next message follows the final dot at once.
    let rest = format!("{MAIL}..\r\n.\r\nMAIL FROM:<c@example.com>\r\nRSET\r\nNOOP\r\n");
    let fixture = fixture();
    let mut client = fixture.signed_in().await;
    async fn send_split(client: &mut Client, text: &str, at: usize) {
        client.send(&text[..at]).await;
        // Lets the server read the first part alone.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        client.send(&text[at..]).await;
    }
    for at in 0..=envelope.len().max(rest.len()) {
        send_split(&mut client, envelope, at.min(envelope.len())).await;
        for code in [250, 250, 550, 250, 354] {
            client.expect(code).await;
        }
        send_split(&mut client, &rest, at.min(rest.len())).await;
        for code in [250, 250, 250, 250] {
            client.expect(code).await;
        }
        let message = fixture.sink.log.lock().unwrap().accepted.pop().unwrap();
        assert_eq!(
            message.recipients,
            ["b@example.net", "c@example.net"],
            "{at}"
        );
        assert_eq!(message.body, format!("{MAIL}.\r\n").as_bytes(), "{at}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_reply_waits_for_the_sink() {
    let fixture = fixture();
    fixture.sink.finish.forget_permits(1_000_000);
    let mut client = fixture.with_recipient().await;
    client.ask("DATA", 354).await;
    client.send(format!("{MAIL}.\r\n")).await;
    // Paused time only moves when nothing else can happen.
    let early = tokio::time::timeout(Duration::from_secs(3600), client.reply()).await;
    assert!(
        early.is_err(),
        "answered before the message was durable: {early:?}"
    );
    fixture.sink.finish.add_permits(1);
    client.expect(250).await;
}

#[tokio::test]
async fn a_failed_commit_is_a_temporary_error() {
    let fixture = fixture();
    *fixture.sink.completion.lock().unwrap() = Some(Err(ErrorCode::StorageUnavailable));
    let mut client = fixture.with_recipient().await;
    client.data(MAIL, 451).await;
    assert_eq!((fixture.accepted().len(), fixture.discarded()), (0, 1));
}

#[tokio::test]
async fn synchronous_results_become_one_reply() {
    let fixture = fixture();
    let refused = Reply {
        code: 550,
        enhanced: Some("5.1.1".into()),
        text: "no such user".into(),
    };
    for (states, expected) in [
        (
            vec![
                (RecipientState::ProviderAccepted, None),
                (RecipientState::Rejected, Some(refused.clone())),
            ],
            "250 2.0.0",
        ),
        (vec![(RecipientState::Rejected, Some(refused))], "554 5.1.1"),
    ] {
        *fixture.sink.completion.lock().unwrap() = Some(Ok(Completion::Attempted {
            id: MessageId::new(NOW, [7; 10]),
            recipients: states,
        }));
        let mut client = fixture.with_recipient().await;
        let reply = client.data(MAIL, expected[..3].parse().unwrap()).await;
        assert!(reply.starts_with(expected), "{reply}");
        assert_eq!(
            reply.contains("1 of 2 recipients failed"),
            expected.starts_with("250")
        );
    }
}

// Disconnects -------------------------------------------------------------------------------------

#[tokio::test]
async fn a_disconnect_before_the_final_dot_discards_the_message() {
    let steps = [
        "MAIL FROM:<a@example.com>\r\n",
        "RCPT TO:<b@example.net>\r\n",
        "DATA\r\n",
        "From: a\r\n",
        "\r\nbody\r\n",
        ".",
        "\r",
    ];
    for last in 0..steps.len() {
        let fixture = fixture();
        let mut client = fixture.signed_in().await;
        for (i, step) in steps[..=last].iter().enumerate() {
            client.send(step).await;
            if i < 3 {
                client.reply().await.unwrap();
            }
        }
        client.vanish().await;
        assert_eq!(fixture.accepted().len(), 0, "after {:?}", steps[last]);
        assert_eq!(fixture.discarded(), 1, "after {:?}", steps[last]);
    }
}

#[tokio::test]
async fn a_disconnect_after_the_final_dot_undoes_nothing() {
    let fixture = fixture();
    fixture.sink.finish.forget_permits(1_000_000);
    let mut client = fixture.with_recipient().await;
    client.ask("DATA", 354).await;
    client.send(format!("{MAIL}.\r\n")).await;
    fixture.sink.finishing.acquire().await.unwrap().forget();
    let session = client.session.take().unwrap();
    drop(client);
    fixture.sink.finish.add_permits(1);
    session.await.unwrap();
    assert_eq!((fixture.accepted().len(), fixture.discarded()), (1, 0));
}

// Timeouts ------------------------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn an_idle_or_trickling_client_is_cut_off() {
    let fixture = fixture();
    let mut client = fixture.with_recipient().await;
    let started = Instant::now();
    client.expect(421).await;
    assert_eq!(started.elapsed().as_secs(), 300);
    client.expect_closed().await;
    assert_eq!(fixture.discarded(), 1);

    // One byte a minute never completes a command, and does not extend the time.
    let mut client = fixture.signed_in().await;
    let started = Instant::now();
    for byte in "NOOP".chars() {
        client.send(byte.to_string()).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    client.expect(421).await;
    assert_eq!(started.elapsed().as_secs(), 300);
}

/// Neither harmless commands nor a restart of the session buy more time.
#[tokio::test(start_paused = true)]
async fn a_session_must_sign_in_in_time() {
    let fixture = fixture_with(|config, _| config.sign_in_timeout = Duration::from_secs(20));
    let started = Instant::now();
    let mut client = fixture.plain().await;
    client.ask("EHLO app", 250).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        client.ask("NOOP", 250).await;
    }
    client.ask("STARTTLS", 220).await;
    let session = client.session.take();
    let mut client = Client::new(fixture.handshake(client.stream).await, session);
    loop {
        client.send("EHLO app\r\n").await;
        let reply = client.reply().await.unwrap();
        if reply.starts_with("421") {
            break;
        }
        assert!(started.elapsed() <= Duration::from_secs(20), "{reply}");
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    client.expect_closed().await;
    assert!(
        started.elapsed() < Duration::from_secs(23),
        "{:?}",
        started.elapsed()
    );

    // In the middle of a sign-in, and without a single byte.
    let started = Instant::now();
    let mut client = fixture.tls().await;
    client.ask("EHLO app", 250).await;
    client.ask("AUTH LOGIN", 334).await;
    client.expect(421).await;
    assert_eq!(started.elapsed().as_secs(), 20);

    // Who has signed in keeps the usual time.
    let mut client = fixture.signed_in().await;
    tokio::time::sleep(Duration::from_secs(100)).await;
    client.ask("NOOP", 250).await;
}

/// A client that never stops sending is never waited for, so waiting must not be what ends it.
#[tokio::test]
async fn a_flood_of_commands_does_not_outlast_the_time_to_sign_in() {
    let fixture = fixture_with(|config, _| config.sign_in_timeout = Duration::from_millis(300));
    let mut client = fixture.plain().await;
    let session = client.session.take().unwrap();
    let (mut read, mut write) = tokio::io::split(client.stream);
    let batch = "NOOP\r\n".repeat(1000);
    let flood = tokio::spawn(async move {
        while tokio::io::AsyncWriteExt::write_all(&mut write, batch.as_bytes())
            .await
            .is_ok()
        {}
    });
    let drain = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut read, &mut tokio::io::sink()).await;
    });
    tokio::time::timeout(Duration::from_secs(10), session)
        .await
        .unwrap()
        .unwrap();
    drain.await.unwrap();
    flood.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn message_data_has_a_limit_per_block_and_in_total() {
    let fixture = fixture();
    let mut client = fixture.with_recipient().await;
    client.ask("DATA", 354).await;
    client.send("From: a\r\n").await;
    let started = Instant::now();
    client.expect(421).await;
    assert_eq!(started.elapsed().as_secs(), 180);
    client.expect_closed().await;

    let mut client = fixture.with_recipient().await;
    client.ask("DATA", 354).await;
    let started = Instant::now();
    let mut sent = 0;
    while started.elapsed() < Duration::from_secs(1790) {
        client.send("X: y\r\n").await;
        sent += 1;
        tokio::time::sleep(Duration::from_secs(100)).await;
    }
    assert!(sent > 10);
    client.expect(421).await;
    assert_eq!(started.elapsed().as_secs(), 1800);
    client.expect_closed().await;
    assert_eq!((fixture.accepted().len(), fixture.discarded()), (0, 2));
}

#[tokio::test(start_paused = true)]
async fn a_client_that_ends_lines_with_lf_learns_why_it_waits() {
    let fixture = fixture();
    let mut client = fixture.with_recipient().await;
    client.ask("DATA", 354).await;
    client.send("From: a\n\nHello\n.\n").await;
    client.expect(554).await;
    client.expect_closed().await;
}

#[tokio::test(start_paused = true)]
async fn a_stalled_handshake_ends() {
    let fixture = fixture();
    let started = Instant::now();
    let (stream, session) = fixture.open(TlsMode::Implicit);
    session.await.unwrap();
    assert_eq!(started.elapsed().as_secs(), 30);
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_takes_no_replies_is_cut_off() {
    let fixture = fixture();
    let mut client = fixture.signed_in().await;
    let session = client.session.take().unwrap();
    let mut stream = client.stream;
    let flood = tokio::spawn(async move {
        let batch = "NOOP\r\n".repeat(1000);
        while tokio::io::AsyncWriteExt::write_all(&mut stream, batch.as_bytes())
            .await
            .is_ok()
        {}
    });
    session.await.unwrap();
    flood.await.unwrap();
}

// Listener ---------------------------------------------------------------------------------------------

struct Listening {
    address: std::net::SocketAddr,
    served: tokio::task::JoinHandle<()>,
}

async fn listen(fixture: &Fixture, mode: TlsMode) -> Listening {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::sync::Arc::clone(&fixture.server);
    let served = tokio::spawn(server.serve(listener, mode, fixture.shutdown.clone()));
    Listening { address, served }
}

#[tokio::test]
async fn connections_are_limited_per_address() {
    let fixture = fixture_with(|config, _| config.max_sessions_per_address = 1);
    let listening = listen(&fixture, TlsMode::StartTls).await;
    let connect = async || {
        let stream = TcpStream::connect(listening.address).await.unwrap();
        Client::new(Box::new(stream), None)
    };
    let mut first = connect().await;
    first.expect(220).await;
    let mut second = connect().await;
    second.expect(421).await;
    second.expect_closed().await;
    first.ask("QUIT", 221).await;
    first.expect_closed().await;
    // The place is free once the server has seen the close.
    loop {
        if connect().await.reply().await.unwrap().starts_with("220") {
            break;
        }
    }
}

#[tokio::test]
async fn shutdown_ends_idle_sessions_and_lets_a_message_finish() {
    let fixture = fixture();
    fixture.sink.finish.forget_permits(1_000_000);
    let listening = listen(&fixture, TlsMode::Implicit).await;
    let connect = async || {
        let stream = TcpStream::connect(listening.address).await.unwrap();
        let mut client = Client::new(fixture.handshake(Box::new(stream)).await, None);
        client.expect(220).await;
        client.ask("EHLO app", 250).await;
        client.ask(AUTH, 235).await;
        client
    };
    let mut idle = connect().await;
    let mut busy = connect().await;
    busy.ask("MAIL FROM:<a@example.com>", 250).await;
    busy.ask("RCPT TO:<b@example.net>", 250).await;
    busy.ask("DATA", 354).await;
    busy.send(format!("{MAIL}.\r\n")).await;
    fixture.sink.finishing.acquire().await.unwrap().forget();
    fixture.shutdown.cancel();
    idle.expect(421).await;
    idle.expect_closed().await;
    fixture.sink.finish.add_permits(1);
    busy.expect(250).await;
    busy.expect(421).await;
    busy.expect_closed().await;
    listening.served.await.unwrap();
    assert_eq!(fixture.accepted().len(), 1);
}

/// Another TLS implementation, over both kinds of listener.
#[tokio::test]
async fn openssl_can_submit_a_message() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = fixture();
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let authority = directory.join(format!("openssl-{}.pem", std::process::id()));
    std::fs::write(&authority, &fixture.certificate.pem).unwrap();
    for mode in [TlsMode::Implicit, TlsMode::StartTls] {
        let listening = listen(&fixture, mode).await;
        let mut command = tokio::process::Command::new("openssl");
        command
            .args([
                "s_client",
                "-quiet",
                "-verify_return_error",
                "-servername",
                "localhost",
            ])
            .args([
                "-verify_hostname",
                "localhost",
                "-connect",
                &listening.address.to_string(),
            ])
            .arg("-CAfile")
            .arg(&authority);
        if mode == TlsMode::StartTls {
            command.args(["-starttls", "smtp"]);
        }
        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut seen = String::new();
        for (line, wanted) in [
            ("", "220 "),
            ("EHLO openssl", "250 AUTH"),
            (AUTH, "235 "),
            ("MAIL FROM:<a@example.com>", "250 2.1.0"),
            ("RCPT TO:<b@example.net>", "250 2.1.5"),
            ("DATA", "354 "),
            ("From: a@example.com\r\n\r\nHello\r\n.", "250 2.0.0"),
            ("QUIT", "221 "),
        ] {
            if line.is_empty() && mode == TlsMode::StartTls {
                // openssl read the greeting itself, and there is only one.
                continue;
            }
            if !line.is_empty() {
                input
                    .write_all(format!("{line}\r\n").as_bytes())
                    .await
                    .unwrap();
                input.flush().await.unwrap();
            }
            while !seen.contains(wanted) {
                let mut buffer = [0; 1024];
                let n = output.read(&mut buffer).await.unwrap();
                assert_ne!(n, 0, "closed before {wanted:?}: {seen}");
                seen.push_str(&String::from_utf8_lossy(&buffer[..n]));
            }
            seen.clear();
        }
    }
    std::fs::remove_file(&authority).unwrap();
    let accepted = fixture.accepted();
    assert_eq!(accepted.len(), 2);
    assert!(
        accepted
            .iter()
            .all(|m| m.body == b"From: a@example.com\r\n\r\nHello\r\n")
    );
}
