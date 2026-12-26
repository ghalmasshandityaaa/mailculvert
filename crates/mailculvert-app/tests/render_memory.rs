//! A large body streams through the renderer. A test binary of its own, because it counts every
//! allocation of the process.
#![allow(
    clippy::unwrap_used,
    reason = "clippy.toml allows it in test functions, but not in the helpers of a test crate"
)]

use std::alloc::System;

use bytes::Bytes;
use mailculvert_app::{
    ports::{BoxFuture, PayloadReader, PayloadSource, StoreError},
    render::Rendering,
};
use mailculvert_domain::{
    id::{CredentialId, MessageId},
    submission::{
        Attachments, BodyRef, Content, ContractVersion, DeliveryMode, EnvelopeSender,
        HeaderMailbox, Headers, MessageClass, Origin, StructuredBody, StructuredContent,
        SubmissionParts,
    },
};
use mailculvert_testkit::fixture;
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};

#[global_allocator]
static MEMORY: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const SIZE: usize = 25 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

/// Makes each chunk when it is asked for.
struct Generated {
    line: &'static str,
    left: usize,
}

impl PayloadSource for Generated {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        let Self { line, left } = *self;
        Box::pin(async move { Ok(Box::new(Self { line, left }) as Box<dyn PayloadReader>) })
    }

    fn plain_size(&self) -> u64 {
        self.left as u64
    }
}

impl PayloadReader for Generated {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async {
            let length = self.left.min(CHUNK);
            self.left -= length;
            let bytes = self.line.bytes().cycle().take(length);
            Ok((length > 0).then(|| bytes.collect::<Vec<u8>>().into()))
        })
    }
}

fn in_use() -> usize {
    let stats = MEMORY.stats();
    stats.bytes_allocated - stats.bytes_deallocated
}

#[tokio::test]
async fn a_body_of_25_mib_is_not_buffered() {
    for line in [
        "<p>Some usual HTML = markup</p>\n",
        "これは日本語の本文です。\n",
    ] {
        let from: HeaderMailbox = HeaderMailbox {
            name: None,
            address: "app@example.com".parse().unwrap(),
        };
        let html = BodyRef {
            sha256: [0; 32],
            size: SIZE as u64,
        };
        let content = StructuredContent {
            from: from.clone(),
            authors: from.address.clone().into(),
            reply_to: vec![],
            to: vec![],
            cc: vec![],
            subject: "Large".parse().unwrap(),
            headers: Headers::default(),
            body: StructuredBody::Html { html },
            attachments: Attachments::default(),
        };
        let parts = SubmissionParts {
            version: ContractVersion::V1,
            tenant: fixture::tenant(1),
            origin: Origin::Rest {
                credential: CredentialId::new(fixture::START, [1; 10]),
            },
            sender: EnvelopeSender::Mailbox(from.address.clone()),
            recipients: vec![from.address].try_into().unwrap(),
            class: MessageClass::Transactional,
            mode: DeliveryMode::Durable,
            received_at: fixture::START,
            send_at: None,
            expires_at: None,
            idempotency_key: None,
            content: Content::Structured(Box::new(content.clone())),
        };
        let stored = Generated { line, left: SIZE };
        let host = "mx.example.com".parse().unwrap();
        let id = MessageId::new(fixture::START, [1; 10]);

        let before = in_use();
        let started = std::time::Instant::now();
        let plan = Rendering::plan(id, &parts, &content, &host, &stored);
        let rendering = plan.await.unwrap();
        let planned = started.elapsed();
        let source = rendering.source(&stored);
        let mut reader = source.open().await.unwrap();
        let (mut sent, mut peak) = (0, 0);
        while let Some(chunk) = reader.next_chunk().await.unwrap() {
            sent += chunk.len() as u64;
            peak = peak.max(in_use().saturating_sub(before));
        }
        println!(
            "{SIZE} bytes became {sent}; planned in {planned:?}, all in {:?}, peak {peak} bytes",
            started.elapsed()
        );
        assert_eq!(sent, rendering.size());
        assert!(peak < 1024 * 1024, "{peak}");
    }
}
