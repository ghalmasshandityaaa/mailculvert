//! Memory use of a large upload. Alone in its file because the counter covers the whole process.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "clippy.toml allows them in test functions, but not in the helpers of a test crate"
)]

mod support;

use std::{
    alloc::System,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use bytes::Bytes;
use futures_util::stream;
use mailculvert_app::{
    ports::BoxFuture,
    submit::{Envelope, Structured, SubmitError, Submitted, Submitter},
};
use mailculvert_domain::{
    error::DomainError,
    id::{MessageId, SubmissionId},
};
use mailculvert_http::{Incoming, Intake};
use mailculvert_testkit::fixture;
use reqwest::{Body, Method};
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};
use support::site_with;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

const SIZE: usize = 25 * 1024 * 1024;
const LINE: usize = 1024;

fn live_bytes() -> usize {
    let stats = ALLOCATOR.stats();
    stats
        .bytes_allocated
        .saturating_sub(stats.bytes_deallocated)
}

/// Counts what arrives and keeps nothing. Looks at the heap of the whole process on every write.
#[derive(Default)]
struct Meter {
    received: AtomicU64,
    peak: AtomicUsize,
}

#[derive(Clone)]
struct Sink(Arc<Meter>);

impl Intake for Sink {
    fn begin<'a>(
        &'a self,
        _: Submitter,
        _: Envelope,
        _: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Incoming>, SubmitError>> {
        Box::pin(async { Ok(Box::new(self.clone()) as Box<dyn Incoming>) })
    }

    fn structured<'a>(
        &'a self,
        _: Submitter,
        _: Envelope,
        _: Structured<'a>,
    ) -> BoxFuture<'a, Result<Submitted, SubmitError>> {
        Box::pin(async { unreachable!("this test sends raw MIME") })
    }
}

impl Incoming for Sink {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), DomainError>> {
        let length = chunk.len() as u64;
        self.0.received.fetch_add(length, Ordering::Relaxed);
        self.0.peak.fetch_max(live_bytes(), Ordering::Relaxed);
        Box::pin(async { Ok(()) })
    }

    fn finish(
        self: Box<Self>,
        _: Option<String>,
    ) -> BoxFuture<'static, Result<Submitted, SubmitError>> {
        Box::pin(async {
            Ok(Submitted::Created {
                submission: SubmissionId::new(fixture::START, [1; 10]),
                message: MessageId::new(fixture::START, [1; 10]),
                delivery: None,
            })
        })
    }
}

#[tokio::test]
async fn twenty_five_megabytes_pass_through_without_being_collected() {
    let meter = Arc::new(Meter::default());
    let site = site_with(|_| {}, Some(Arc::new(Sink(meter.clone())))).await;
    let app = site.application(site.api_key(1, 1, |_| {}));

    let header = Bytes::from_static(b"From: app@example.com\r\n\r\n");
    let mut line = vec![b'x'; 510];
    line.extend_from_slice(b"\r\n");
    let block = Bytes::from(line.repeat(2 * 16));
    assert_eq!(block.len(), 16 * LINE);
    let blocks = std::iter::repeat_n(block, SIZE / (16 * LINE));
    let pieces = std::iter::once(header.clone()).chain(blocks);
    let body = Body::wrap_stream(stream::iter(pieces.map(Ok::<_, std::io::Error>)));

    let before = live_bytes();
    let request = app
        .request(Method::POST, "/v1/messages")
        .header("content-type", "message/rfc822")
        .header("x-envelope-from", "app@example.com")
        .header("x-envelope-to", "ann@example.net")
        .body(body);
    app.send(request).await.is(202);

    let received = meter.received.load(Ordering::Relaxed);
    assert_eq!(received, (SIZE + header.len()) as u64);
    let growth = meter.peak.load(Ordering::Relaxed).saturating_sub(before);
    println!("peak heap growth: {growth} bytes, client included");
    assert!(growth < 2 * 1024 * 1024, "{growth} bytes were held at once");
}
