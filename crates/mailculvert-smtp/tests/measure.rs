//! Measurements. The memory limit is checked in every run; throughput is only printed:
//! `cargo nextest run -p mailculvert-smtp --release --run-ignored only --no-capture`.

// The exemption in clippy.toml covers test functions, not their helpers.
#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/deliver.rs"]
mod deliver;
mod support;

use std::{
    alloc::System,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

use bytes::Bytes;
use deliver::*;
use mailculvert_app::ports::{BoxFuture, PayloadReader, PayloadSource, StoreError};
use mailculvert_domain::state::RecipientOutcome;
use mailculvert_smtp::server::TlsMode;
use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};
use support::*;

#[global_allocator]
static HEAP: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn live() -> usize {
    let stats = HEAP.stats();
    stats
        .bytes_allocated
        .saturating_sub(stats.bytes_deallocated)
}

/// Makes each chunk when asked, and notes how much memory is in use at that time.
struct Generated {
    chunk: usize,
    chunks: usize,
    peak: Arc<AtomicUsize>,
}
struct Generator {
    chunk: usize,
    left: usize,
    first: bool,
    peak: Arc<AtomicUsize>,
}
impl PayloadReader for Generator {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, StoreError>> {
        Box::pin(async move {
            self.peak.fetch_max(live(), Ordering::Relaxed);
            if self.left == 0 {
                return Ok(None);
            }
            self.left -= 1;
            let mut chunk = Vec::with_capacity(self.chunk);
            if std::mem::take(&mut self.first) {
                chunk.extend_from_slice(b"From: a@example.com\r\n\r\n");
            }
            while chunk.len() + 78 <= self.chunk {
                chunk.extend_from_slice(&[b'x'; 76]);
                chunk.extend_from_slice(b"\r\n");
            }
            Ok(Some(chunk.into()))
        })
    }
}
impl PayloadSource for Generated {
    fn open(&self) -> BoxFuture<'_, Result<Box<dyn PayloadReader>, StoreError>> {
        Box::pin(async move {
            Ok(Box::new(Generator {
                chunk: self.chunk,
                left: self.chunks,
                first: true,
                peak: Arc::clone(&self.peak),
            }) as Box<dyn PayloadReader>)
        })
    }
    fn plain_size(&self) -> u64 {
        (self.chunk * self.chunks) as u64
    }
}

fn measured() -> Fixture {
    let sink = Sink {
        keep_body: false,
        ..Sink::default()
    };
    build(sink, |_, _| {})
}

#[tokio::test]
async fn a_large_message_is_never_held_in_memory() {
    let fixture = measured();
    let transport = listen(&fixture, TlsMode::Implicit).await;
    let to = ["b@example.net".parse().unwrap()];
    let peak = Arc::<AtomicUsize>::default();
    let message = |chunks| Generated {
        chunk: 64 * 1024,
        chunks,
        peak: Arc::clone(&peak),
    };
    // Opens the connection and fills buffers that stay.
    deliver(&transport, &to, &message(1)).await;
    peak.store(0, Ordering::Relaxed);
    let before = live();
    let report = deliver(&transport, &to, &message(400)).await;
    assert_eq!(report.recipients[0].0, RecipientOutcome::Accepted);
    let size = fixture.accepted()[1].summary.as_ref().unwrap().size;
    assert!(size > 24 * 1024 * 1024, "{size}");
    let used = peak.load(Ordering::Relaxed).saturating_sub(before);
    println!(
        "{size} bytes sent and received with {} KiB of heap at the peak",
        used / 1024
    );
    assert!(used < 1024 * 1024, "{used} bytes in use");
}

#[tokio::test]
#[ignore = "a measurement, only meaningful in a release build"]
async fn throughput_of_small_messages_over_one_connection() {
    const COUNT: usize = 20_000;
    let fixture = measured();
    let transport = listen(&fixture, TlsMode::Implicit).await;
    let to = ["b@example.net".parse().unwrap()];
    let message = Generated {
        chunk: 2048,
        chunks: 1,
        peak: Arc::default(),
    };
    deliver(&transport, &to, &message).await;
    let started = Instant::now();
    for _ in 0..COUNT {
        let report = deliver(&transport, &to, &message).await;
        assert_eq!(report.recipients[0].0, RecipientOutcome::Accepted);
    }
    let seconds = started.elapsed().as_secs_f64();
    println!("{:.0} messages per second", COUNT as f64 / seconds);
    assert_eq!(fixture.accepted().len(), COUNT + 1);
}
