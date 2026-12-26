//! The MIME form of structured messages, read back with `mail-parser`.
#![allow(
    clippy::unwrap_used,
    reason = "clippy.toml allows it in test functions, but not in the helpers of a test crate"
)]

use bytes::Bytes;
use mail_parser::{AddressList, HeaderForm, MessageParser};
use mailculvert_app::{
    header::{HeaderScanner, LineCheck},
    ports::{BoxFuture, PayloadReader, PayloadSource, StoreError},
    render::{Rendering, message_id},
};
use mailculvert_domain::{
    id::{CredentialId, MessageId},
    submission::{
        Attachment, Attachments, BodyRef, Content, ContractVersion, DeliveryMode, EnvelopeSender,
        Header, HeaderMailbox, Headers, MessageClass, Origin, StructuredBody, StructuredContent,
        SubmissionParts,
    },
};
use mailculvert_testkit::fixture;
use proptest::{prelude::*, sample::select};

/// Hands out its bytes in pieces of any size.
struct Pieces {
    bytes: Bytes,
    size: usize,
}

impl PayloadSource for Pieces {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async {
            Ok(Box::new(Self {
                bytes: self.bytes.clone(),
                size: self.size,
            }) as Box<dyn PayloadReader>)
        })
    }

    fn plain_size(&self) -> u64 {
        self.bytes.len() as u64
    }
}

impl PayloadReader for Pieces {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async {
            let length = self.bytes.len().min(self.size);
            Ok((length > 0).then(|| self.bytes.split_to(length)))
        })
    }
}

#[derive(Clone, Debug)]
struct Message {
    from: HeaderMailbox,
    reply_to: Vec<HeaderMailbox>,
    to: Vec<HeaderMailbox>,
    cc: Vec<HeaderMailbox>,
    subject: String,
    headers: Vec<(String, String)>,
    text: Option<String>,
    html: Option<String>,
    /// Name, content ID and content.
    files: Vec<(String, Option<String>, Vec<u8>)>,
}

impl Message {
    /// In the order in which they are stored.
    fn sorted(&self) -> Vec<&(String, Option<String>, Vec<u8>)> {
        let mut files: Vec<_> = self.files.iter().collect();
        files.sort_by_key(|(_, id, _)| id.is_none());
        files
    }
}

fn mailbox(name: Option<&str>, address: &str) -> HeaderMailbox {
    HeaderMailbox {
        name: name.map(|name| name.parse().unwrap()),
        address: address.parse().unwrap(),
    }
}

fn simple(text: Option<&str>, html: Option<&str>) -> Message {
    Message {
        from: mailbox(Some("App"), "app@example.com"),
        reply_to: vec![],
        to: vec![mailbox(None, "ann@example.net")],
        cc: vec![],
        subject: "Hello".to_owned(),
        headers: vec![],
        text: text.map(str::to_owned),
        html: html.map(str::to_owned),
        files: vec![],
    }
}

fn id() -> MessageId {
    MessageId::new(fixture::START, [7; 10])
}

async fn plan(message: &Message, stored: &Pieces) -> Result<Rendering, StoreError> {
    let body = |text: &String| BodyRef {
        sha256: [0; 32],
        size: text.len() as u64,
    };
    let headers = message
        .headers
        .iter()
        .map(|(name, value)| Header::new(name.clone(), value.parse().unwrap()).unwrap());
    let content = StructuredContent {
        from: message.from.clone(),
        authors: message.from.address.clone().into(),
        reply_to: message.reply_to.clone(),
        to: message.to.clone(),
        cc: message.cc.clone(),
        subject: message.subject.parse().unwrap(),
        headers: Headers::try_from(headers.collect::<Vec<_>>()).unwrap(),
        body: match (&message.text, &message.html) {
            (Some(text), Some(html)) => StructuredBody::TextAndHtml {
                text: body(text),
                html: body(html),
            },
            (None, Some(html)) => StructuredBody::Html { html: body(html) },
            (text, None) => StructuredBody::Text {
                text: body(text.as_ref().unwrap()),
            },
        },
        attachments: attachments(message),
    };
    let parts = SubmissionParts {
        version: ContractVersion::V1,
        tenant: fixture::tenant(1),
        origin: Origin::Rest {
            credential: CredentialId::new(fixture::START, [1; 10]),
        },
        sender: EnvelopeSender::Mailbox(message.from.address.clone()),
        recipients: vec!["hidden@example.org".parse().unwrap()]
            .try_into()
            .unwrap(),
        class: MessageClass::Transactional,
        mode: DeliveryMode::Durable,
        received_at: fixture::START,
        send_at: None,
        expires_at: None,
        idempotency_key: None,
        content: Content::Structured(Box::new(content.clone())),
    };
    let host = "mx.example.com".parse().unwrap();
    Rendering::plan(id(), &parts, &content, &host, stored).await
}

fn attachments(message: &Message) -> Attachments {
    let files = message.files.iter().map(|(name, id, content)| Attachment {
        name: name.parse().unwrap(),
        media_type: "application/x-any".parse().unwrap(),
        content_id: id.as_ref().map(|id| id.parse().unwrap()),
        body: BodyRef {
            sha256: [0; 32],
            size: content.len() as u64,
        },
    });
    files.collect::<Vec<_>>().try_into().unwrap()
}

fn stored(message: &Message, size: usize) -> Pieces {
    let bodies = [&message.text, &message.html].map(|b| b.as_deref().unwrap_or(""));
    let mut bytes = bodies.concat().into_bytes();
    for (_, _, content) in message.sorted() {
        bytes.extend_from_slice(content);
    }
    Pieces {
        bytes: bytes.into(),
        size,
    }
}

/// The message as sent, checked against every rule that holds for all of them.
async fn render(message: &Message, size: usize) -> Vec<u8> {
    let stored = stored(message, size);
    let rendering = plan(message, &stored).await.unwrap();
    let source = rendering.source(&stored);
    let mut reader = source.open().await.unwrap();
    let mut bytes = Vec::new();
    while let Some(chunk) = reader.next_chunk().await.unwrap() {
        assert!(!chunk.is_empty());
        bytes.extend_from_slice(&chunk);
    }
    assert_eq!(bytes.len() as u64, source.plain_size());
    assert_eq!(rendering.size(), source.plain_size());
    assert!(bytes.is_ascii());
    assert!(bytes.ends_with(b"\r\n"));
    let mut lines = LineCheck::default();
    lines.push(&bytes).and_then(|()| lines.finish()).unwrap();
    // The same rules as for a message that a client wrote.
    let mut scanner = HeaderScanner::new(1024 * 1024, 100);
    let expected = format!("<{}>", message_id(id(), &message.from.address));
    match scanner.push(&bytes).and_then(|()| scanner.finish()) {
        Ok(scan) => {
            assert_eq!(scan.message_id(), Some(expected.as_str()));
            let authors = scan.authors().as_slice();
            assert!(authors.contains(&message.from.address));
        }
        // Acceptance refuses such a mailbox for the same reason.
        Err(fault) => {
            let name = message.from.name.as_ref().map_or("", |name| name.as_str());
            let address = message.from.address.as_str();
            let is_odd =
                |c: char| c.is_control() || "@\u{ff20}\u{fe6b}\u{202d}\u{202e}".contains(c);
            let is_encoded = [name, address].concat().contains("=?");
            assert!(
                name.contains(is_odd) || address.starts_with('"') || is_encoded,
                "{fault:?}"
            );
        }
    }
    bytes
}

fn canonical(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n")
}

type Named = (Option<String>, String);

fn expected(list: &[HeaderMailbox]) -> Vec<Named> {
    let name = |mailbox: &HeaderMailbox| {
        let name = mailbox.name.as_ref().map(|name| name.as_str().to_owned());
        name.filter(|name| !name.is_empty())
    };
    let one = |mailbox| (name(mailbox), mailbox.address.as_str().to_owned());
    list.iter().map(one).collect()
}

fn found(field: Option<AddressList<'_>>) -> Vec<Named> {
    let all = field.into_iter().flat_map(|field| field.mailboxes());
    all.map(|address| {
        let name = address.name().map(str::to_owned);
        (name, address.address().unwrap_or_default().to_owned())
    })
    .collect()
}

fn check(message: &Message, bytes: &[u8]) {
    let parsed = MessageParser::new().parse(bytes).unwrap();
    assert_eq!(parsed.subject().unwrap_or(""), message.subject);
    assert_eq!(
        found(parsed.from()),
        expected(std::slice::from_ref(&message.from))
    );
    assert_eq!(found(parsed.reply_to()), expected(&message.reply_to));
    assert_eq!(found(parsed.to()), expected(&message.to));
    assert_eq!(found(parsed.cc()), expected(&message.cc));
    assert!(parsed.bcc().is_none());
    for (name, value) in &message.headers {
        let header = parsed.headers().get(name.as_str()).unwrap();
        let header = header.parse_as(HeaderForm::Text);
        assert_eq!(header.value().as_text().unwrap_or(""), value, "{name}");
    }
    // What the client set and what the gateway adds, and nothing else.
    let lists = [&message.reply_to, &message.to, &message.cc];
    let lists = lists.into_iter().filter(|list| !list.is_empty()).count();
    let is_single = message.text.is_none() || message.html.is_none();
    let own = 7 + usize::from(is_single && message.files.is_empty());
    assert_eq!(parsed.headers().len(), own + lists + message.headers.len());

    let bodies = [("plain", &message.text), ("html", &message.html)];
    let bodies: Vec<_> = bodies
        .into_iter()
        .filter_map(|(kind, body)| Some((kind, body.as_ref()?)))
        .collect();
    let leaves: Vec<_> = parsed.parts().filter(|p| !p.is_multipart()).collect();
    assert_eq!(leaves.len(), bodies.len() + message.files.len());
    let (texts, files) = leaves.split_at(bodies.len());
    for (part, (name, id, content)) in files.iter().zip(message.sorted()) {
        let shown = part.content_disposition().unwrap();
        let kind = if id.is_some() { "inline" } else { "attachment" };
        assert_eq!(shown.ctype(), kind);
        assert_eq!(part.attachment_name(), Some(name.as_str()));
        assert_eq!(part.content_id(), id.as_deref());
        let (decoded, problems) = part.decoded_checked();
        assert!(problems.is_empty());
        assert_eq!(&*decoded, content);
    }
    // A picture is found next to the HTML that shows it, and never offered beside the texts.
    let is = |kind: &str| {
        let kinds = parsed.parts().filter_map(|p| p.content_type());
        kinds.filter(|t| t.subtype() == Some(kind)).count()
    };
    let shown = message.files.iter().filter(|(_, id, _)| id.is_some());
    let shown = shown.count();
    assert_eq!(is("related"), usize::from(shown > 0));
    assert_eq!(is("mixed"), usize::from(shown < message.files.len()));
    assert_eq!(is("alternative"), usize::from(!is_single));
    for (part, (kind, body)) in texts.iter().zip(bodies) {
        let content_type = part.content_type().unwrap();
        assert_eq!(content_type.subtype(), Some(kind));
        assert_eq!(content_type.attribute("charset"), Some("utf-8"));
        let (decoded, problems) = part.decoded_checked();
        assert!(problems.is_empty());
        assert_eq!(std::str::from_utf8(&decoded).unwrap(), canonical(body));
    }
    assert!(!String::from_utf8_lossy(bytes).contains("hidden@"));
}

/// Pieces that have a meaning somewhere in a mail, among any other Unicode text.
fn text(forbidden: &'static [char]) -> impl Strategy<Value = String> {
    let special = select(vec![
        "=?utf-8?Q?x?=",
        "=?utf-8?B?eA==?=",
        "=?",
        "?=",
        "=_",
        "--",
        "=",
        "=3D",
        "\"",
        "\\",
        "<",
        ">",
        "(",
        ")",
        ",",
        ";",
        ":",
        "@",
        " ",
        "  ",
        ".",
        "\r\n",
        "\n",
        "\r",
        "\t",
        "\0",
        "ü",
        "日本語",
        "👩‍👩‍👧",
        "\u{2028}",
        "\u{a0}",
        "\u{202e}",
        "\u{feff}",
        "_",
        "a",
        "\r\nBcc: x@example.org",
        "\r\n\r\n",
        "\r\n.\r\n",
        "From ",
        "https://example.com/a/very/long/link?token=0123456789012345678901234567890123456789",
    ]);
    let piece = prop_oneof![
        3 => special.prop_map(str::to_owned),
        2 => any::<char>().prop_map(String::from),
        2 => "[a-z]{1,30}",
        1 => "[ -~]{1,120}",
    ];
    prop::collection::vec(piece, 0..40)
        .prop_map(move |pieces| pieces.concat().replace(forbidden, ""))
}

fn header_text() -> impl Strategy<Value = String> {
    text(&[]).prop_map(|text| {
        let mut text: String = text.chars().filter(|c| !c.is_control()).collect();
        while text.len() > 998 {
            text.pop();
        }
        text
    })
}

fn mailboxes(count: std::ops::Range<usize>) -> impl Strategy<Value = Vec<HeaderMailbox>> {
    let quoted = select(vec![r#""a b""#, r#""a,b""#, r#""a\"b""#, r#""=?x?q?y?=.""#]);
    let local = prop_oneof![
        1 => quoted.prop_map(str::to_owned),
        3 =>
        "[a-zA-Z0-9!#$%&'*+/=?^_`{|}~-]{1,64}",
        1 => "[a-z]{1,8}\\.[a-z]{1,8}"
    ];
    let mailbox = (
        prop::option::of(header_text()),
        local,
        "[a-z]{1,20}\\.(com|xn--p1ai)",
    )
        .prop_map(|(name, local, domain)| mailbox(name.as_deref(), &format!("{local}@{domain}")));
    prop::collection::vec(mailbox, count)
}

fn files() -> impl Strategy<Value = Vec<(String, bool, Vec<u8>)>> {
    let piece = select(vec![
        "a",
        "ü",
        "日本語",
        "👩‍👩‍👧",
        " ",
        "'",
        "%",
        "%41",
        ";",
        "=",
        "(",
        ".",
        "=utf-8Q",
        "long-name-",
    ]);
    let name = prop::collection::vec(piece, 0..20).prop_map(|pieces| {
        let name: String = pieces
            .concat()
            .chars()
            .filter(|c| *c != '?')
            .take(40)
            .collect();
        format!("x{name}.pdf")
    });
    let content = prop::collection::vec(any::<u8>(), 0..300);
    prop::collection::vec((name, any::<bool>(), content), 0..4)
}

fn messages() -> impl Strategy<Value = Message> {
    let bodies = prop_oneof![
        (text(&[]), text(&[])).prop_map(|(text, html)| (Some(text), Some(html))),
        text(&[]).prop_map(|text| (Some(text), None)),
        text(&[]).prop_map(|html| (None, Some(html))),
    ];
    (
        mailboxes(1..2),
        mailboxes(0..3),
        mailboxes(0..5),
        mailboxes(0..3),
        header_text(),
        prop::collection::vec(header_text(), 0..4),
        bodies,
        files(),
    )
        .prop_map(
            |(mut from, reply_to, to, cc, subject, values, (text, html), files)| Message {
                files: files
                    .into_iter()
                    .enumerate()
                    .map(|(i, (name, is_shown, content))| {
                        let id = (is_shown && html.is_some()).then(|| format!("{i}@x"));
                        (name, id, content)
                    })
                    .collect(),
                from: from.remove(0),
                reply_to,
                to,
                cc,
                subject,
                headers: (0..).map(|i| format!("X-Field-{i}")).zip(values).collect(),
                text,
                html,
            },
        )
}

fn block_on<T>(future: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    runtime.unwrap().block_on(future)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn a_reader_gets_back_what_was_submitted(message in messages(), size in 1..200_usize) {
        let bytes = block_on(render(&message, size));
        check(&message, &bytes);
        // Neither the attempt nor how storage cuts the body changes a byte.
        prop_assert_eq!(&bytes, &block_on(render(&message, usize::MAX)));
    }
}

#[tokio::test]
async fn a_short_message_looks_like_this() {
    let message = Message {
        cc: vec![mailbox(Some("Bücher"), "b@example.net")],
        headers: vec![("X-Tag".to_owned(), "receipt".to_owned())],
        ..simple(Some("Größe 1\nend"), Some("<p>x</p>\n"))
    };
    let id = id();
    let expected = format!(
        "Received: by mx.example.com\r\n\
         \twith HTTP id {id};\r\n\
         \tThu, 1 Jan 2026 00:00:00 +0000\r\n\
         Date: Thu, 1 Jan 2026 00:00:00 +0000\r\n\
         Message-ID: <{id}@example.com>\r\n\
         From: \"App\" <app@example.com>\r\n\
         To: <ann@example.net>\r\n\
         Cc: =?utf-8?Q?B=C3=BCcher?= <b@example.net>\r\n\
         Subject: Hello\r\n\
         X-Tag: receipt\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative;\r\n\
         \x20boundary=\"=_{id}\"\r\n\
         \r\n\
         --=_{id}\r\n\
         Content-Type: text/plain; charset=\"utf-8\"\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\
         \r\n\
         Gr=C3=B6=C3=9Fe 1\r\n\
         end\r\n\
         --=_{id}\r\n\
         Content-Type: text/html; charset=\"utf-8\"\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\
         \r\n\
         <p>x</p>\r\n\
         \r\n\
         --=_{id}--\r\n"
    );
    let bytes = render(&message, 3).await;
    assert_eq!(String::from_utf8(bytes).unwrap(), expected);
}

#[tokio::test]
async fn files_look_like_this() {
    let message = Message {
        files: vec![
            ("Rechnung März.pdf".to_owned(), None, b"%PDF".to_vec()),
            (
                "logo.png".to_owned(),
                Some("logo@x".to_owned()),
                vec![0, 13, 10, 255],
            ),
        ],
        ..simple(None, Some("<img src=\"cid:logo@x\">\n"))
    };
    let id = id();
    let expected = format!(
        "Content-Type: multipart/mixed; boundary=\"=_m.{id}\"\r\n\
         \r\n\
         --=_m.{id}\r\n\
         Content-Type: multipart/related; type=\"text/html\";\r\n\
         \x20boundary=\"=_r.{id}\"\r\n\
         \r\n\
         --=_r.{id}\r\n\
         Content-Type: text/html; charset=\"utf-8\"\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\
         \r\n\
         <img src=3D\"cid:logo@x\">\r\n\
         \r\n\
         --=_r.{id}\r\n\
         Content-Type: application/x-any\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: inline; filename=\"logo.png\"\r\n\
         Content-ID: <logo@x>\r\n\
         \r\n\
         AA0K/w==\r\n\
         \r\n\
         --=_r.{id}--\r\n\
         \r\n\
         --=_m.{id}\r\n\
         Content-Type: application/x-any\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename*=UTF-8''Rechnung%20M%C3%A4rz.pdf\r\n\
         \r\n\
         JVBERg==\r\n\
         \r\n\
         --=_m.{id}--\r\n"
    );
    let bytes = String::from_utf8(render(&message, 3).await).unwrap();
    let (_, body) = bytes.split_once("MIME-Version: 1.0\r\n").unwrap();
    assert_eq!(body, expected);
}

#[tokio::test]
async fn a_long_link_in_a_field_is_not_encoded() {
    let link = format!("<https://example.com/u/{}>", "a1".repeat(200));
    let value = format!("<mailto:u@example.com>, {link}");
    let message = Message {
        headers: vec![("List-Unsubscribe".to_owned(), value)],
        ..simple(Some(""), None)
    };
    let text = String::from_utf8(render(&message, 100).await).unwrap();
    let field = format!("\r\nList-Unsubscribe: <mailto:u@example.com>,\r\n {link}\r\n");
    assert!(text.contains(&field), "{text}");
}

#[tokio::test]
async fn the_shorter_encoding_is_used() {
    for (text, encoding) in [
        ("plain text, mostly. ü ", "quoted-printable"),
        ("これは日本語の本文です。", "base64"),
    ] {
        let message = simple(Some(&text.repeat(50)), None);
        let bytes = render(&message, 10).await;
        check(&message, &bytes);
        let field = format!("Content-Transfer-Encoding: {encoding}\r\n");
        assert!(String::from_utf8(bytes).unwrap().contains(&field), "{text}");
    }
}

#[tokio::test]
async fn a_stored_body_of_another_size_is_damaged() {
    let message = simple(Some("text"), Some("<p>html</p>"));
    for bytes in [&b"text<p>html</p"[..], b"text<p>html</p>+", b""] {
        let bytes = Bytes::copy_from_slice(bytes);
        let stored = Pieces { bytes, size: 5 };
        let result = plan(&message, &stored).await;
        assert!(matches!(result, Err(StoreError::Corrupt(_))));

        // Also when it was right before.
        let good = self::stored(&message, 5);
        let rendering = plan(&message, &good).await.unwrap();
        let source = rendering.source(&stored);
        let mut reader = source.open().await.unwrap();
        let end = loop {
            match reader.next_chunk().await {
                Ok(Some(_)) => {}
                end => break end,
            }
        };
        assert!(matches!(end, Err(StoreError::Corrupt(_))));
    }
}

#[tokio::test]
async fn a_body_cannot_end_its_part() {
    let id = id();
    let forged = format!("a\r\n--=_{id}--\r\n--{id}\r\nBcc: x\r\n\r\n--=_{id}\r\n");
    for text in [forged.clone(), forged + &"日本語".repeat(100)] {
        let message = simple(Some(&text), Some(&text));
        check(&message, &render(&message, 7).await);
    }
}
