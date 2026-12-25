//! What leaves the gateway, and how each answer is read.

use std::sync::Arc;

use aws_lc_rs::hmac;
use mailculvert_crypto::Secret;
use mailculvert_domain::{error::ErrorCode, id::NoticeId, permission::Scope};
use serde_json::{Map, Value, json};
use url::Url;

use super::support::*;
use crate::{
    channel::{Ready, Settings, http::Endpoint},
    *,
};

/// Tries to be a mention, a link and markup in every format.
const EVIL: &str = "<b>x</b> @everyone <@123> <!here> <!channel|x> `**b** [a](https://evil.example) &amp; \u{202e}\r\nBcc: v@example.com";

fn notice(name: &str) -> Notice {
    let mut notice = Notice::plain(
        NoticeId::new(at(0), [7; 10]),
        NoticeKind::Opened,
        Severity::Critical,
        at(5),
        0,
    );
    notice.condition = Some(ConditionKind::AccountUnhealthy);
    notice.rule = Some("rule 1".to_owned());
    notice.subjects.push(Line {
        subject: broken_account(1, Scope::Instance, name).about.subject,
        name: name.to_owned(),
        detail: "unhealthy".to_owned(),
    });
    notice
}

fn parse(
    kind: ChannelKind,
    settings: Value,
    secrets: &[(&str, &str)],
) -> Result<Settings, Vec<String>> {
    let secrets = secrets.iter();
    let secrets = secrets.map(|(n, v)| ((*n).to_owned(), Secret::new((*v).to_owned())));
    let settings: Map<String, Value> = serde_json::from_value(settings).unwrap();
    Settings::parse(kind, &settings, secrets.collect()).map_err(|errors| {
        errors
            .into_iter()
            .map(|e| {
                assert!(!format!("{e:?}").contains(CANARY));
                e.path
            })
            .collect()
    })
}

fn endpoint(kind: ChannelKind) -> Endpoint {
    let url = format!("https://discord.com/api/webhooks/123/{CANARY}");
    let slack = format!("https://hooks.slack.com/services/T0/B0/{CANARY}");
    let token = format!("42:{CANARY}");
    let secret = format!("{CANARY}-signing-secret");
    let settings = match kind {
        ChannelKind::Telegram => parse(
            kind,
            json!({ "chat_id": "-100123" }),
            &[("bot_token", &token)],
        ),
        ChannelKind::Discord => parse(kind, json!({}), &[("webhook_url", &url)]),
        ChannelKind::Slack => parse(kind, json!({}), &[("webhook_url", &slack)]),
        _ => parse(
            kind,
            json!({ "url": "https://hooks.example.com/alerts?x=1" }),
            &[("signing_secret", &secret)],
        ),
    };
    match settings {
        Ok(Settings::Http(endpoint)) => endpoint,
        _ => panic!("not an HTTP channel"),
    }
}

/// The same endpoint at the local server. Returns the address that it had.
fn redirected(endpoint: Endpoint, server: &Server) -> (Endpoint, String) {
    let moved = |url: &str| {
        let url: Url = url.parse().unwrap();
        let origin = url.origin().ascii_serialization();
        let local = server.url(&url[url::Position::BeforePath..]);
        (local, origin)
    };
    match endpoint {
        Endpoint::Telegram { url, chat } => {
            let (url, origin) = moved(url.expose());
            (
                Endpoint::Telegram {
                    url: Secret::new(url),
                    chat,
                },
                origin,
            )
        }
        Endpoint::Discord { url } => {
            let (url, origin) = moved(url.expose());
            (
                Endpoint::Discord {
                    url: Secret::new(url),
                },
                origin,
            )
        }
        Endpoint::Slack { url } => {
            let (url, origin) = moved(url.expose());
            (
                Endpoint::Slack {
                    url: Secret::new(url),
                },
                origin,
            )
        }
        Endpoint::Webhook {
            url,
            key,
            allows_internal,
        } => {
            let (url, origin) = moved(url.as_str());
            let url = url.parse().unwrap();
            (
                Endpoint::Webhook {
                    url,
                    key,
                    allows_internal,
                },
                origin,
            )
        }
    }
}

struct Post {
    origin: String,
    request: Request,
    result: Result<(), Trouble>,
}

async fn post(kind: ChannelKind, notice: &Notice, reply: Answer) -> Post {
    let server = Server::start().await;
    server.script([reply]);
    let (endpoint, origin) = redirected(endpoint(kind), &server);
    let outbound = server.outbound(Arc::default());
    let ready = Ready::connect(Settings::Http(endpoint), &outbound).unwrap();
    let result = ready.send(notice, None, at(10)).await;
    let request = server.requests().remove(0);
    Post {
        origin,
        request,
        result,
    }
}

#[tokio::test]
async fn telegram_gets_the_documented_request() {
    let reply = answer(200, "", r#"{"ok":true,"result":{}}"#);
    let post = post(ChannelKind::Telegram, &notice("main <1>"), reply).await;
    assert_eq!(post.result, Ok(()));
    assert_eq!(post.origin, "https://api.telegram.org");
    assert_eq!(
        post.request.line,
        format!("POST /bot42:{CANARY}/sendMessage")
    );
    assert_eq!(
        post.request.header("content-type"),
        Some("application/json")
    );
    let text = "<b>Critical: A sending account is not healthy</b>\n\
                <code>main &lt;1&gt;</code>: unhealthy\n\
                Rule: <code>rule 1</code>\n\
                2026-01-01 00:00:05 (UTC)";
    let expected = json!({
        "chat_id": -100123, "text": text, "parse_mode": "HTML",
        "link_preview_options": { "is_disabled": true },
    });
    assert_eq!(post.request.json(), expected);
}

#[tokio::test]
async fn discord_gets_the_documented_request() {
    let post = post(ChannelKind::Discord, &notice("main"), answer(200, "", "{}")).await;
    assert_eq!(post.result, Ok(()));
    assert_eq!(post.origin, "https://discord.com");
    assert_eq!(
        post.request.line,
        format!("POST /api/v10/webhooks/123/{CANARY}?wait=true")
    );
    let agent = post.request.header("user-agent").unwrap();
    assert!(agent.starts_with("DiscordBot (") && agent.ends_with(')'));
    let text = "**Critical: A sending account is not healthy**\n`main`: unhealthy\nRule: `rule 1`\n\
                2026-01-01 00:00:05 (UTC)";
    let expected = json!({ "content": text, "allowed_mentions": { "parse": [] } });
    assert_eq!(post.request.json(), expected);
}

#[tokio::test]
async fn slack_gets_the_documented_request() {
    let post = post(ChannelKind::Slack, &notice("a & b"), answer(200, "", "ok")).await;
    assert_eq!(post.result, Ok(()));
    assert_eq!(post.origin, "https://hooks.slack.com");
    assert_eq!(post.request.line, format!("POST /services/T0/B0/{CANARY}"));
    let text = "*Critical: A sending account is not healthy*\n`a &amp; b`: unhealthy\n\
                Rule: `rule 1`\n2026-01-01 00:00:05 (UTC)";
    assert_eq!(post.request.json(), json!({ "text": text }));
}

#[tokio::test]
async fn a_webhook_gets_signed_json() {
    let sent = notice("main");
    let post = post(ChannelKind::Webhook, &sent, answer(204, "", "")).await;
    assert_eq!(post.result, Ok(()));
    assert_eq!(post.request.line, "POST /alerts?x=1");
    let seconds = post.request.header("mailculvert-timestamp").unwrap();
    assert_eq!(seconds, (START + 10).to_string());
    assert_eq!(
        post.request.header("mailculvert-notice-id"),
        Some(&*sent.id.to_string())
    );
    // As docs/alerts.md tells a receiver to check it.
    let secret = format!("{CANARY}-signing-secret");
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let signature = post.request.header("mailculvert-signature").unwrap();
    let hex = signature.strip_prefix("v1=").unwrap().as_bytes().chunks(2);
    let tag: Vec<u8> = hex
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let signed = format!("{seconds}.{}", post.request.body);
    hmac::verify(&key, signed.as_bytes(), &tag).unwrap();
    let subject = sent.subjects[0].subject;
    let expected = json!({ "version": 1, "notice": {
        "id": sent.id, "kind": "opened", "severity": "critical", "condition": "account_unhealthy",
        "rule": "rule 1", "at": "2026-01-01T00:00:05.000000Z",
        "subjects": [{ "subject": subject, "name": "main", "detail": "unhealthy" }],
        "more": 0, "unnamed": 0, "withheld": 0,
    }});
    assert_eq!(post.request.json(), expected);
}

#[tokio::test]
async fn each_reply_is_read_as_documented() {
    use ChannelKind::{Discord, Slack, Telegram, Webhook};
    use TroubleKind::{GiveUp, Retry, Wait};
    let echo = |status, body: &str| answer(status, "", &format!("{body}{CANARY}"));
    for (kind, reply, expected) in [
        (
            Telegram,
            answer(
                429,
                "",
                r#"{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 35","parameters":{"retry_after":35}}"#,
            ),
            Wait(35),
        ),
        (
            Telegram,
            answer(
                400,
                "",
                r#"{"ok":false,"error_code":400,"description":"Bad Request: group chat was upgraded to a supergroup chat","parameters":{"migrate_to_chat_id":-1001}}"#,
            ),
            GiveUp,
        ),
        (Telegram, echo(401, r#"{"ok":false}"#), GiveUp),
        (Telegram, echo(403, ""), GiveUp),
        (Telegram, echo(502, ""), Retry),
        (
            Discord,
            answer(
                429,
                "Retry-After: 65\r\n",
                r#"{"message":"You are being rate limited.","retry_after":64.57,"global":false}"#,
            ),
            Wait(65),
        ),
        (Discord, answer(429, "", r#"{"retry_after":0.3}"#), Wait(1)),
        (Discord, echo(404, ""), GiveUp),
        (Discord, echo(400, ""), GiveUp),
        (Discord, echo(500, ""), Retry),
        (Slack, answer(429, "Retry-After: 30\r\n", ""), Wait(30)),
        (Slack, echo(400, "invalid_payload"), GiveUp),
        (Slack, echo(403, "action_prohibited"), GiveUp),
        (Slack, echo(404, "no_service"), GiveUp),
        (Slack, echo(410, "channel_is_archived"), GiveUp),
        (Slack, echo(500, "rollup_error"), Retry),
        (Webhook, answer(429, "Retry-After: 7\r\n", ""), Wait(7)),
        (Webhook, answer(503, "Retry-After: 90\r\n", ""), Wait(90)),
        (Webhook, answer(429, "Retry-After: soon\r\n", ""), Retry),
        (Webhook, echo(408, ""), Retry),
        (Webhook, echo(422, ""), GiveUp),
        // Not followed: the notice would go to another place.
        (
            Webhook,
            answer(307, "Location: https://evil.example/\r\n", ""),
            GiveUp,
        ),
    ] {
        let status = reply.0;
        let trouble = post(kind, &notice("main"), reply).await.result.unwrap_err();
        assert_eq!(trouble.kind, expected, "{kind:?} {status}");
        assert!(!format!("{trouble:?} {trouble}").contains(CANARY));
    }
}

#[tokio::test]
async fn a_name_cannot_be_anything_but_text() {
    for kind in [
        ChannelKind::Telegram,
        ChannelKind::Discord,
        ChannelKind::Slack,
    ] {
        let mut evil = notice(EVIL);
        evil.rule = Some(EVIL.to_owned());
        let body = post(kind, &evil, answer(200, "", "{}"))
            .await
            .request
            .json();
        let text = body
            .get("text")
            .or(body.get("content"))
            .unwrap()
            .as_str()
            .unwrap();
        assert!(!text.contains(['\r', '\u{202e}']), "{text}");
        assert_eq!(text.lines().count(), 4, "{text}");
        let named: Vec<_> = text.lines().skip(1).take(2).collect();
        for line in named {
            let line = line
                .trim_start_matches("Rule: ")
                .trim_end_matches(": unhealthy");
            match kind {
                ChannelKind::Telegram => {
                    let inside = line.strip_prefix("<code>").unwrap();
                    let inside = inside.strip_suffix("</code>").unwrap();
                    assert!(!inside.contains(['<', '>']));
                    let escapes = ["&lt;", "&gt;", "&amp;"];
                    let rest = inside.split('&').skip(1);
                    let mut rest = rest.map(|part| format!("&{part}"));
                    assert!(rest.all(|part| escapes.iter().any(|e| part.starts_with(e))));
                }
                _ => {
                    let inside = line.strip_prefix('`').unwrap().strip_suffix('`').unwrap();
                    assert!(!inside.contains('`'));
                    if kind == ChannelKind::Slack {
                        assert!(!inside.contains(['<', '>']));
                    }
                }
            }
        }
    }
    // An empty name must not turn the marks around it into text that spans the next one.
    let blank = post(ChannelKind::Discord, &notice("```"), answer(200, "", "{}")).await;
    let content = blank.request.json()["content"].as_str().unwrap().to_owned();
    assert!(content.contains("`'''`: unhealthy"), "{content}");
}

#[tokio::test]
async fn long_notices_keep_the_limit_and_whole_lines() {
    let mut long = notice(&"<".repeat(100));
    let line = long.subjects[0].clone();
    long.subjects = vec![line; 10];
    long.more = 9_990;
    for (kind, limit) in [
        (ChannelKind::Telegram, 4096),
        (ChannelKind::Discord, 2000),
        (ChannelKind::Slack, 4000),
    ] {
        let body = post(kind, &long, answer(200, "", "{}"))
            .await
            .request
            .json();
        let text = body
            .get("text")
            .or(body.get("content"))
            .unwrap()
            .as_str()
            .unwrap();
        assert!(text.encode_utf16().count() <= limit);
        let listed = text.matches(": unhealthy\n").count();
        assert!(listed > 0);
        let rest = 10_000 - listed;
        assert!(
            text.contains(&format!("\nand {rest} more\n")),
            "{kind:?} {text}"
        );
    }
}

#[test]
fn settings_that_lead_elsewhere_are_refused() {
    use ChannelKind::{Discord, Slack, Smtp, Telegram, Webhook};
    let long = "0123456789abcdef";
    for (kind, settings, secrets, wrong) in [
        (
            Telegram,
            json!({ "chat_id": "1" }),
            vec![("bot_token", "1:a/../../x")],
            "secrets.bot_token",
        ),
        (
            Telegram,
            json!({ "chat_id": "someone" }),
            vec![("bot_token", "1:a")],
            "settings.chat_id",
        ),
        (
            Telegram,
            json!({ "chat_id": "1", "bot_token": CANARY }),
            vec![("bot_token", "1:a")],
            "settings",
        ),
        (
            Telegram,
            json!({ "chat_id": "1" }),
            vec![],
            "secrets.bot_token",
        ),
        (
            Discord,
            json!({}),
            vec![(
                "webhook_url",
                "https://discord.com.evil.example/api/webhooks/1/a",
            )],
            "secrets.webhook_url",
        ),
        (
            Discord,
            json!({}),
            vec![("webhook_url", "http://discord.com/api/webhooks/1/a")],
            "secrets.webhook_url",
        ),
        (
            Discord,
            json!({}),
            vec![("webhook_url", "https://discord.com/api/webhooks/1/a%2f..")],
            "secrets.webhook_url",
        ),
        (
            Slack,
            json!({}),
            vec![("webhook_url", "https://hooks.slack.com/workflows/a")],
            "secrets.webhook_url",
        ),
        (
            Slack,
            json!({}),
            vec![("webhook_url", CANARY)],
            "secrets.webhook_url",
        ),
        (
            Webhook,
            json!({ "url": "http://example.com/" }),
            vec![("signing_secret", long)],
            "settings.url",
        ),
        (
            Webhook,
            json!({ "url": "https://u:p@example.com/" }),
            vec![("signing_secret", long)],
            "settings.url",
        ),
        (
            Webhook,
            json!({ "url": "https://example.com/" }),
            vec![("signing_secret", "short")],
            "secrets.signing_secret",
        ),
        (
            Smtp,
            json!({ "host": "h", "port": 25, "tls": "none", "from": "a@example.com" }),
            vec![],
            "settings.tls",
        ),
        (
            Smtp,
            json!({ "host": "h", "port": 465, "tls": "implicit", "from": "a@example.com", "username": "u" }),
            vec![],
            "secrets.password",
        ),
        (
            Smtp,
            json!({ "host": "h", "port": 0, "tls": "implicit", "from": "a@example.com" }),
            vec![],
            "settings.port",
        ),
    ] {
        let errors = parse(kind, settings, &secrets).err().unwrap();
        assert_eq!(errors, [wrong], "{kind:?}");
    }
    for form in CHANNELS {
        assert_eq!(ChannelForm::find(form.kind).unwrap().name, form.name);
    }
}

fn smtp_channel(port: u16) -> Settings {
    let settings = json!({
        "host": "127.0.0.1", "port": port, "tls": "implicit", "username": "alerts",
        "from": "alerts@example.org", "allow_internal_destination": true,
    });
    parse(ChannelKind::Smtp, settings, &[("password", CANARY)])
        .ok()
        .unwrap()
}

async fn mail(replies: Replies) -> (Result<(), Trouble>, String) {
    let (address, authority, transcript) = mail_server(replies).await;
    let egress = mailculvert_providers::egress::Egress::from_system().unwrap();
    let hello = "gateway.example.com".parse().unwrap();
    let gateway = Arc::new(FakeGateway::default());
    let outbound = Outbound::trusting(egress, hello, gateway.clone(), vec![authority]).unwrap();
    let ready = Ready::connect(smtp_channel(address.port()), &outbound)
        .ok()
        .unwrap();
    let to = "ops@example.net".parse().unwrap();
    let result = ready.send(&notice(EVIL), Some(&to), at(10)).await;
    assert!(gateway.mails.lock().unwrap().is_empty());
    let heard = transcript.lock().unwrap().clone();
    (result, heard)
}

const GOOD: Replies = Replies {
    auth: "235 ok",
    recipient: "250 ok",
};

#[tokio::test]
async fn mail_goes_straight_to_its_own_server() {
    let (result, heard) = mail(GOOD).await;
    assert_eq!(result, Ok(()));
    assert!(heard.contains("MAIL FROM:<alerts@example.org>"), "{heard}");
    assert!(heard.contains("RCPT TO:<ops@example.net>"), "{heard}");
    let (_, message) = heard.split_once("DATA\r\n").unwrap();
    let message = message.split("\r\n.\r\n").next().unwrap();
    assert!(!message.contains(CANARY));
    let parsed = mail_parser::MessageParser::default()
        .parse(message.as_bytes())
        .unwrap();
    let title = "[Mailculvert] Critical: A sending account is not healthy";
    assert_eq!(parsed.subject(), Some(title));
    assert_eq!(
        parsed.from().unwrap().first().unwrap().address(),
        Some("alerts@example.org")
    );
    assert!(message.contains("Auto-Submitted: auto-generated\r\n"));
    let id = format!("{}@example.org", notice("x").id);
    assert_eq!(parsed.message_id(), Some(id.as_str()));
    assert!(parsed.bcc().is_none());
    // Plain text only, and the name is one line of it.
    assert!(message.contains("Content-Type: text/plain"));
    assert!(!message.contains("text/html") && !message.contains("multipart"));
    let text = parsed.body_text(0).unwrap();
    assert!(text.contains("<b>x</b> @everyone"), "{text}");
    assert_eq!(text.trim_end().lines().count(), 4, "{text}");
}

#[tokio::test]
async fn a_mail_server_can_refuse() {
    for (replies, kind) in [
        (
            Replies {
                auth: "535 5.7.8 canary7f3a",
                ..GOOD
            },
            TroubleKind::GiveUp,
        ),
        (
            Replies {
                recipient: "550 5.1.1 canary7f3a",
                ..GOOD
            },
            TroubleKind::GiveUp,
        ),
        (
            Replies {
                recipient: "450 4.2.1 canary7f3a",
                ..GOOD
            },
            TroubleKind::Retry,
        ),
    ] {
        let trouble = mail(replies).await.0.unwrap_err();
        assert_eq!(trouble.kind, kind, "{}", replies.recipient);
        assert!(!trouble.to_string().contains(CANARY));
        assert!(!trouble.to_string().contains('@'));
    }
}

#[tokio::test]
async fn gateway_mail_goes_into_the_queue() {
    let server = Server::start().await;
    let gateway = Arc::new(FakeGateway::default());
    let tenant = tenant(1, 1);
    let settings = json!({
        "workspace_id": tenant.workspace, "project_id": tenant.project,
        "environment": "production", "from": "alerts@example.com",
    });
    let settings = parse(ChannelKind::Gateway, settings, &[]).ok().unwrap();
    let ready = Ready::connect(settings, &server.outbound(gateway.clone()))
        .ok()
        .unwrap();
    let to = "ops@example.net".parse().unwrap();
    assert_eq!(ready.send(&notice("main"), Some(&to), at(10)).await, Ok(()));
    let (address, mime) = gateway.mails.lock().unwrap().remove(0);
    assert_eq!(address, "ops@example.net");
    assert!(mime.contains("Subject: [Mailculvert] Critical"), "{mime}");
    assert!(server.requests().is_empty());
    for (code, kind) in [
        (ErrorCode::StorageUnavailable, TroubleKind::Retry),
        (ErrorCode::SenderNotAuthorized, TroubleKind::GiveUp),
    ] {
        *gateway.refusal.lock().unwrap() = Some(code);
        let trouble = ready
            .send(&notice("main"), Some(&to), at(10))
            .await
            .unwrap_err();
        assert_eq!(trouble.kind, kind);
    }
}
