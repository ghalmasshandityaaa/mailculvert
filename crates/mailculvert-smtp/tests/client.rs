//! The client against a scripted server.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;
#[path = "support/upstream.rs"]
mod upstream;

use std::{sync::Arc, time::Duration};

use mailculvert_app::ports::{SendReport, TestStatus, Transport};
use mailculvert_domain::{
    retry::RejectionLevel,
    state::RecipientOutcome::{self as O},
};
use mailculvert_smtp::client::{InvalidAccount, Login, Security, SmtpTransport};
use support::*;
use tokio::time::Instant;
use upstream::*;

const ONE: &[&str] = &["b@example.net"];

fn outcomes(report: &SendReport) -> Vec<O> {
    report
        .recipients
        .iter()
        .map(|(outcome, _)| *outcome)
        .collect()
}

fn body() -> Body {
    MAIL.as_bytes().into()
}

/// One message to one recipient, over a new transport.
async fn once(upstream: &Arc<Upstream>, on: OnCommit) -> (O, usize) {
    let (report, commits) = send(upstream, &upstream.transport(), ONE, &body(), on).await;
    (outcomes(&report)[0], commits)
}

#[tokio::test]
async fn sends_the_envelope_and_the_body_and_commits_before_the_dot() {
    let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
    let transport = upstream.transport();
    let content = b"From: a\r\n\r\n.dot\r\n..\r\nend\r\n";
    let (report, commits) = send(
        &upstream,
        &transport,
        ONE,
        &content[..].into(),
        OnCommit::Succeed,
    )
    .await;
    assert_eq!((outcomes(&report), commits), (vec![O::Accepted], 1));
    let reply = report.reply.unwrap();
    assert_eq!(
        (reply.code, reply.enhanced.as_deref()),
        (250, Some("2.0.0"))
    );
    assert_eq!(reply.text, "Ok: queued as 42");
    assert_eq!(
        upstream.log(),
        [
            "EHLO gateway.example.com",
            &format!(
                "MAIL FROM:<a@example.com> SIZE={} BODY=8BITMIME",
                content.len()
            ),
            "RCPT TO:<b@example.net>",
            "DATA",
            "COMMIT",
            "DOT",
        ]
    );
    assert_eq!(
        upstream.bodies.lock().unwrap()[0],
        b"From: a\r\n\r\n..dot\r\n...\r\nend\r\n"
    );
    assert_eq!(
        *upstream.destinations.lock().unwrap(),
        [("smtp.example.net".to_owned(), 465, false)]
    );
}

#[tokio::test]
async fn only_offered_extensions_are_used() {
    let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
    upstream.extensions.lock().unwrap().clear();
    assert_eq!(once(&upstream, OnCommit::Succeed).await, (O::Accepted, 1));
    assert_eq!(upstream.log()[1], "MAIL FROM:<a@example.com>");
}

// Disconnects: the promise that decides between a retry and a duplicate --------------------------

#[tokio::test(start_paused = true)]
async fn a_disconnect_or_silence_is_unknown_only_after_commit() {
    for pipelining in [true, false] {
        for step in ["GREETING", "EHLO", "MAIL", "RCPT", "DATA", "DOT"] {
            for silent in [false, true] {
                let upstream = Upstream::new(Security::ImplicitTls, move |now, _| {
                    now.starts_with(step)
                        .then_some(if silent { Do::Hang } else { Do::Close })
                });
                if !pipelining {
                    upstream.extensions.lock().unwrap().remove(0);
                }
                let expected = if step == "DOT" {
                    (O::Unknown, 1)
                } else {
                    (O::PreSubmissionFailure, 0)
                };
                let result = once(&upstream, OnCommit::Succeed).await;
                assert_eq!(result, expected, "{step}, silent: {silent}");
                assert_eq!(upstream.connections(), 1, "{step}: no retry of its own");
            }
        }
    }
}

#[tokio::test]
async fn a_disconnect_during_the_body_is_not_unknown() {
    let close = |now: &str, _| (now == "BODY").then_some(Do::Close);
    // More than the connection can buffer, so that the server sees a part of it first.
    let mut large = body();
    large
        .chunks
        .extend((0..20).map(|_| "x\r\n".repeat(5_000).into()));
    let upstream = Upstream::new(Security::ImplicitTls, close);
    large.pause = Some(Arc::clone(&upstream));
    let transport = upstream.transport();
    let (report, commits) = send(&upstream, &transport, ONE, &large, OnCommit::Succeed).await;
    assert_eq!(
        (outcomes(&report), commits),
        (vec![O::PreSubmissionFailure], 0)
    );
}

#[tokio::test]
async fn a_refusal_in_the_middle_of_the_body_is_heard() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, _| {
        (now == "BODY").then(|| Do::SayAndClose("552 5.3.4 too big\r\n".into()))
    });
    let mut large = body();
    large
        .chunks
        .extend((0..20).map(|_| "x\r\n".repeat(5_000).into()));
    large.pause = Some(Arc::clone(&upstream));
    let transport = upstream.transport();
    let (report, commits) = send(&upstream, &transport, ONE, &large, OnCommit::Succeed).await;
    assert_eq!(
        (outcomes(&report), commits),
        (vec![O::PermanentRejection], 0)
    );
}

#[tokio::test]
async fn a_disconnect_between_commit_and_dot_is_unknown() {
    let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
    let result = once(&upstream, OnCommit::UpstreamDies).await;
    assert_eq!(result, (O::Unknown, 1));
}

#[tokio::test]
async fn a_refused_commit_sends_no_dot_and_drops_the_connection() {
    let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
    let transport = upstream.transport();
    let (report, _) = send(&upstream, &transport, ONE, &body(), OnCommit::Fail).await;
    assert_eq!(outcomes(&report), [O::PreSubmissionFailure]);
    upstream.closed.acquire().await.unwrap().forget();
    assert_eq!(upstream.count("DOT"), 0);
    assert_eq!(upstream.log().last().unwrap(), "CLOSED");
}

#[tokio::test]
async fn damaged_or_dangerous_content_never_gets_a_dot() {
    for (body, expected) in [
        (
            Body {
                damaged: true,
                ..body()
            },
            O::PreSubmissionFailure,
        ),
        (
            b"From: a\r\n\r\nx\n.\r\nMAIL FROM:<x@example.com>\r\n"[..].into(),
            O::PermanentRejection,
        ),
    ] {
        let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
        let transport = upstream.transport();
        let (report, commits) = send(&upstream, &transport, ONE, &body, OnCommit::Succeed).await;
        assert_eq!((outcomes(&report), commits), (vec![expected], 0));
        upstream.closed.acquire().await.unwrap().forget();
        assert_eq!(upstream.count("DOT"), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn waits_ten_minutes_for_the_final_reply() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, _| {
        (now == "DOT").then_some(Do::Hang)
    });
    let started = Instant::now();
    assert_eq!(once(&upstream, OnCommit::Succeed).await.0, O::Unknown);
    assert!(started.elapsed() >= Duration::from_secs(600));
}

#[tokio::test]
async fn a_final_reply_that_makes_no_sense_is_unknown() {
    for reply in ["354 go on", "hello", "250-first\r\n550 second", "999 what"] {
        let upstream = Upstream::new(Security::ImplicitTls, move |now, _| {
            (now == "DOT").then(|| say(reply))
        });
        assert_eq!(
            once(&upstream, OnCommit::Succeed).await,
            (O::Unknown, 1),
            "{reply}"
        );
    }
}

// Results --------------------------------------------------------------------------------------------

#[tokio::test]
async fn each_recipient_gets_its_own_result() {
    for pipelining in [true, false] {
        for (end, rest) in [
            ("250 2.0.0 ok", O::Accepted),
            ("451 4.3.0 later", O::TransientRejection),
        ] {
            let upstream = Upstream::new(Security::ImplicitTls, move |now, _| match now {
                "RCPT TO:<bad@example.net>" => Some(say("550 5.1.1 <bad@example.net> unknown")),
                "RCPT TO:<slow@example.net>" => Some(say("450 4.2.1 later")),
                "DOT" => Some(say(end)),
                _ => None,
            });
            if !pipelining {
                upstream.extensions.lock().unwrap().remove(0);
            }
            let transport = upstream.transport();
            let to = [
                "one@example.net",
                "bad@example.net",
                "slow@example.net",
                "two@example.net",
            ];
            let (report, _) = send(&upstream, &transport, &to, &body(), OnCommit::Succeed).await;
            assert_eq!(
                outcomes(&report),
                [rest, O::PermanentRejection, O::TransientRejection, rest]
            );
            let reply = report.recipients[1].1.as_ref().unwrap();
            assert_eq!(reply.enhanced.as_deref(), Some("5.1.1"));
            assert_eq!(reply.text, "<[address]> unknown");
        }
    }
}

#[tokio::test]
async fn an_unknown_end_keeps_the_certain_results() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, _| match now {
        "RCPT TO:<bad@example.net>" => Some(say("550 no")),
        "DOT" => Some(Do::Close),
        _ => None,
    });
    let transport = upstream.transport();
    let to = ["bad@example.net", "b@example.net"];
    let (report, _) = send(&upstream, &transport, &to, &body(), OnCommit::Succeed).await;
    assert_eq!(outcomes(&report), [O::PermanentRejection, O::Unknown]);
}

#[tokio::test]
async fn when_every_recipient_is_refused_no_data_is_sent() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, _| {
        now.starts_with("RCPT").then(|| say("550 5.1.1 no"))
    });
    let transport = upstream.transport();
    let (report, commits) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
    assert_eq!(
        (outcomes(&report), commits),
        (vec![O::PermanentRejection], 0)
    );
    assert_eq!(report.level, RejectionLevel::Recipient);
    assert_eq!((upstream.count("DATA"), upstream.count("RSET")), (0, 1));
}

#[tokio::test]
async fn refusals_are_classified_by_stage() {
    for (step, reply, expected) in [
        ("GREETING", "554 5.7.1 go away", O::PreSubmissionFailure),
        ("GREETING", "421 4.3.2 busy", O::Throttled),
        ("EHLO", "550 no", O::PreSubmissionFailure),
        ("MAIL", "530 5.7.0 sign in", O::AuthFailure),
        ("MAIL", "451 4.3.0 later", O::TransientRejection),
        ("MAIL", "550 5.7.1 not you", O::PermanentRejection),
        ("MAIL", "421 4.7.28 slow down", O::Throttled),
        ("DATA", "554 5.7.1 no", O::PermanentRejection),
        ("DATA", "250 what", O::PreSubmissionFailure),
        ("DOT", "550 5.4.5 daily limit", O::QuotaExhausted),
        ("DOT", "554 5.6.0 spam", O::PermanentRejection),
        ("DOT", "421 4.3.0 closing", O::TransientRejection),
    ] {
        let upstream = Upstream::new(Security::ImplicitTls, move |now, _| {
            now.starts_with(step).then(|| say(reply))
        });
        let (outcome, commits) = once(&upstream, OnCommit::Succeed).await;
        assert_eq!(outcome, expected, "{step} {reply}");
        assert_eq!(commits, usize::from(step == "DOT"));
    }
}

#[tokio::test]
async fn content_the_server_cannot_take_is_left_to_another_account() {
    let eight_bit: Body = "From: a\r\n\r\nb\u{fc}cher\r\n".as_bytes().into();
    for (extensions, body, expected) in [
        (vec!["SIZE 10"], body(), O::TransientRejection),
        (vec!["SIZE 0"], body(), O::Accepted),
        (vec![], eight_bit.clone(), O::TransientRejection),
        (vec!["8BITMIME"], eight_bit, O::Accepted),
        (vec![], body(), O::Accepted),
    ] {
        let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
        *upstream.extensions.lock().unwrap() = extensions.clone();
        let transport = upstream.transport();
        let (report, _) = send(&upstream, &transport, ONE, &body, OnCommit::Succeed).await;
        assert_eq!(outcomes(&report), [expected], "{extensions:?}");
        if expected != O::Accepted {
            assert_eq!(upstream.count("MAIL"), 0);
            assert_eq!(
                report.level,
                RejectionLevel::Recipient,
                "the account is healthy"
            );
        }
    }
}

// TLS and sign-in ----------------------------------------------------------------------------------------

#[tokio::test]
async fn starttls_is_never_skipped() {
    let upstream = Upstream::new(Security::StartTls, |_, _| None);
    assert_eq!(once(&upstream, OnCommit::Succeed).await.0, O::Accepted);
    assert_eq!(
        upstream.log()[..3],
        [
            "EHLO gateway.example.com",
            "STARTTLS",
            "EHLO gateway.example.com"
        ]
    );

    for (step, reply) in [
        ("STARTTLS", "454 4.7.0 not now"),
        ("EHLO", "250 smtp.example.net"),
    ] {
        let upstream = Upstream::new(Security::StartTls, move |now, _| {
            now.starts_with(step).then(|| say(reply))
        });
        let (report, _) = send(
            &upstream,
            &upstream.transport_with(|account| account.login = password()),
            ONE,
            &body(),
            OnCommit::Succeed,
        )
        .await;
        assert!(outcomes(&report)[0].is_retryable(), "{step}");
        assert_eq!(upstream.count("AUTH") + upstream.count("MAIL"), 0, "{step}");
    }
}

#[tokio::test]
async fn plaintext_injected_after_starttls_ends_the_connection() {
    let upstream = Upstream::new(Security::StartTls, |_, _| None);
    *upstream.injected.lock().unwrap() = "250 injected\r\n";
    assert_eq!(
        once(&upstream, OnCommit::Succeed).await,
        (O::PreSubmissionFailure, 0)
    );
    assert_eq!(upstream.count("MAIL"), 0);
}

#[tokio::test]
async fn an_untrusted_or_wrong_certificate_ends_the_connection() {
    let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
    let other = certificate(&["smtp.example.net"]);
    let untrusted = upstream.transport_with(|account| account.authorities = vec![other.der]);
    let wrong_name = upstream.transport_with(|account| account.host = "other.example.net".into());
    let system = upstream.transport_with(|account| account.authorities.clear());
    for transport in [untrusted, wrong_name, system] {
        let (report, _) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
        assert_eq!(outcomes(&report), [O::PreSubmissionFailure]);
        let steps = transport.test().await;
        assert_eq!(
            (steps[1].name, steps[1].status),
            ("tls", TestStatus::Failed)
        );
        assert!(
            steps[1].detail.contains("certificate"),
            "{}",
            steps[1].detail
        );
    }
    assert_eq!(upstream.count("EHLO"), 0);
}

#[tokio::test]
async fn plaintext_must_be_configured_and_never_carries_a_password() {
    let upstream = Upstream::new(Security::InternalPlaintext, |_, _| None);
    assert_eq!(once(&upstream, OnCommit::Succeed).await.0, O::Accepted);
    assert!(
        upstream.destinations.lock().unwrap()[0].2,
        "the connector is told"
    );
    let mut account = upstream.account();
    account.login = password();
    let refused = SmtpTransport::new(account, Arc::new(To(Arc::clone(&upstream))));
    assert!(matches!(refused, Err(InvalidAccount::LoginWithoutTls)));
}

#[tokio::test]
async fn signs_in_with_each_method() {
    let oauth = Some(Login::OAuth2 {
        username: "user@example.com".into(),
        token: "tok".to_owned().into(),
    });
    // The expected values come from base64(1).
    for (offered, login, expected) in [
        (
            "AUTH LOGIN PLAIN",
            password(),
            vec!["AUTH PLAIN AHVzZXIAaHVudGVyMjI="],
        ),
        (
            "AUTH LOGIN",
            password(),
            vec!["AUTH LOGIN", "dXNlcg==", "aHVudGVyMjI="],
        ),
        (
            "AUTH XOAUTH2",
            oauth,
            vec!["AUTH XOAUTH2 dXNlcj11c2VyQGV4YW1wbGUuY29tAWF1dGg9QmVhcmVyIHRvawEB"],
        ),
    ] {
        let upstream = Upstream::new(Security::ImplicitTls, |now, _| match now {
            "AUTH LOGIN" => Some(say("334 VXNlcm5hbWU6")),
            "dXNlcg==" => Some(say("334 UGFzc3dvcmQ6")),
            "aHVudGVyMjI=" => Some(say("235 ok")),
            _ => None,
        });
        *upstream.extensions.lock().unwrap() = vec![offered];
        let transport = upstream.transport_with(|account| account.login = login);
        let (report, _) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
        assert_eq!(outcomes(&report), [O::Accepted], "{offered}");
        assert_eq!(upstream.log()[1..=expected.len()], expected);
    }
}

#[tokio::test]
async fn a_failed_sign_in_is_reported_without_the_secret() {
    for (reply, offered) in [
        (
            "535 5.7.8 user hunter22 AHVzZXIAaHVudGVyMjI= aHVudGVyMjI= refused",
            "AUTH PLAIN",
        ),
        ("", "AUTH GSSAPI"),
        ("", "SIZE"),
    ] {
        let upstream = Upstream::new(Security::ImplicitTls, move |now, _| {
            now.starts_with("AUTH").then(|| say(reply))
        });
        *upstream.extensions.lock().unwrap() = vec![offered];
        let transport = upstream.transport_with(|account| account.login = password());
        let (report, _) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
        assert_eq!(outcomes(&report), [O::AuthFailure]);
        assert_eq!(report.level, RejectionLevel::Account);
        assert_eq!(upstream.count("MAIL"), 0);
        let steps = transport.test().await;
        assert_eq!(
            (steps[3].name, steps[3].status),
            ("sign_in", TestStatus::Failed)
        );
        let shown = format!("{report:?} {steps:?}");
        for secret in ["hunter22", "aHVudGVyMjI", "AHVzZXIAaHVudGVyMjI"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}

#[tokio::test]
async fn an_oauth_error_challenge_gets_an_empty_response() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, _| match now {
        "" => Some(say("535 5.7.8 expired")),
        _ if now.starts_with("AUTH") => Some(say("334 eyJzdGF0dXMiOiI0MDEifQ==")),
        _ => None,
    });
    let transport = upstream.transport_with(|account| {
        account.login = Some(Login::OAuth2 {
            username: "user@example.com".into(),
            token: "tok".to_owned().into(),
        });
    });
    let (report, _) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
    assert_eq!(outcomes(&report), [O::AuthFailure]);
    assert_eq!(report.reply.unwrap().text, "expired");
}

#[tokio::test]
async fn the_test_sends_no_mail_and_reports_each_step() {
    let upstream = Upstream::new(Security::StartTls, |_, _| None);
    let transport = upstream.transport_with(|account| account.login = password());
    let steps = transport.test().await;
    assert_eq!(steps.len(), 4);
    assert!(
        steps.iter().all(|step| step.status == TestStatus::Passed),
        "{steps:?}"
    );
    assert_eq!((upstream.count("MAIL"), upstream.count("QUIT")), (0, 1));

    let upstream = Upstream::new(Security::ImplicitTls, |now, _| {
        (now == "GREETING").then(|| say("554 5.7.1 blocked, ask help@example.net"))
    });
    let steps = upstream.transport().test().await;
    let status = |name| steps.iter().find(|s| s.name == name).unwrap().status;
    assert_eq!(status("tls"), TestStatus::Passed);
    assert_eq!(status("greeting"), TestStatus::Failed);
    assert_eq!(status("sign_in"), TestStatus::Skipped);
    assert_eq!(
        steps[2].detail,
        "connection_refused: 554 blocked, ask [address]"
    );
}

// Connection reuse --------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_connection_is_reused_after_a_certain_result_only() {
    for (step, reply, connections) in [
        ("none", "", 1),
        ("MAIL", "451 later", 1),
        ("RCPT", "550 no", 1),
        ("DATA", "451 later", 1),
        ("DOT", "554 no", 1),
        ("DOT", "421 closing", 2),
        ("DOT", "354 what", 2),
        ("DOT", "250 ok\r\n250 twice", 2),
        ("RCPT", "421 closing", 2),
    ] {
        let upstream = Upstream::new(Security::ImplicitTls, move |now, _| {
            now.starts_with(step).then(|| say(reply))
        });
        let transport = upstream.transport();
        for _ in 0..2 {
            send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
        }
        assert_eq!(upstream.connections(), connections, "{step} {reply}");
    }
}

#[tokio::test]
async fn a_dead_idle_connection_is_replaced_without_a_failure() {
    // The first connection takes one message; then the server closes on the next MAIL, either
    // before the client looks or when it is already sending.
    let mails = std::sync::atomic::AtomicUsize::new(0);
    let upstream = Upstream::new(Security::ImplicitTls, move |now, connection| {
        if connection == 0 && now.starts_with("MAIL") {
            let earlier = mails.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return (earlier == 1).then_some(Do::Close);
        }
        None
    });
    let transport = upstream.transport();
    for _ in 0..2 {
        let (report, commits) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
        assert_eq!((outcomes(&report), commits), (vec![O::Accepted], 1));
    }
    assert_eq!((upstream.connections(), upstream.count("DOT")), (2, 2));
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_is_closed_politely() {
    let upstream = Upstream::new(Security::ImplicitTls, |_, _| None);
    let transport = upstream.transport();
    let started = Instant::now();
    send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
    upstream.closed.acquire().await.unwrap().forget();
    assert_eq!(started.elapsed().as_secs(), 60);
    assert_eq!(upstream.count("QUIT"), 1);
}

#[tokio::test(start_paused = true)]
async fn an_abandoned_send_does_not_leave_a_connection_behind() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, connection| {
        (now == "DOT" && connection == 0).then_some(Do::Hang)
    });
    let transport = upstream.transport();
    let message = body();
    let abandoned = tokio::time::timeout(
        Duration::from_secs(5),
        send(&upstream, &transport, ONE, &message, OnCommit::Succeed),
    );
    assert!(abandoned.await.is_err());
    let (report, _) = send(&upstream, &transport, ONE, &body(), OnCommit::Succeed).await;
    assert_eq!(
        (outcomes(&report), upstream.connections()),
        (vec![O::Accepted], 2)
    );
}

#[tokio::test(start_paused = true)]
async fn an_account_never_uses_more_connections_than_allowed() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, connection| {
        // Two connections stay busy until their final reply times out.
        (now == "DOT" && connection < 2).then_some(Do::Hang)
    });
    let transport = upstream.transport();
    let message = body();
    let send = || send(&upstream, &transport, ONE, &message, OnCommit::Succeed);
    let started = Instant::now();
    let (first, second, third) = tokio::join!(send(), send(), async {
        let result = send().await;
        (result, started.elapsed())
    });
    assert_eq!(outcomes(&first.0), [O::Unknown]);
    assert_eq!(outcomes(&second.0), [O::Unknown]);
    assert_eq!(outcomes(&third.0.0), [O::Accepted]);
    assert!(third.1 >= Duration::from_secs(600), "{:?}", third.1);
}

#[tokio::test]
async fn many_recipients_are_sent_in_groups_with_every_reply_matched() {
    let upstream = Upstream::new(Security::ImplicitTls, |now, _| {
        let number: usize = now
            .strip_prefix("RCPT TO:<r")?
            .split('@')
            .next()?
            .parse()
            .ok()?;
        number.is_multiple_of(7).then(|| say("550 no"))
    });
    let to: Vec<String> = (0..350).map(|i| format!("r{i}@example.net")).collect();
    let to: Vec<&str> = to.iter().map(String::as_str).collect();
    let transport = upstream.transport();
    let (report, _) = send(&upstream, &transport, &to, &body(), OnCommit::Succeed).await;
    for (i, outcome) in outcomes(&report).into_iter().enumerate() {
        let expected = if i % 7 == 0 {
            O::PermanentRejection
        } else {
            O::Accepted
        };
        assert_eq!(outcome, expected, "{i}");
    }
}
