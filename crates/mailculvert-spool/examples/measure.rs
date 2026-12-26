//! Throughput and allocations per body: `cargo run --release -p mailculvert-spool --example measure -- <directory>`

#![allow(clippy::print_stdout, clippy::unwrap_used)]

use std::{alloc::System, collections::HashSet, path::PathBuf, sync::Arc, time::Instant};

use mailculvert_app::ports::{PayloadSource, PayloadStore, PayloadWriter};
use mailculvert_crypto::{Keyring, NoEncryptedData};
use mailculvert_domain::{
    id::{PayloadId, ProjectId, WorkspaceId},
    submission::{Environment, TenantScope},
    time::Timestamp,
};
use mailculvert_spool::{Placement, Spool, SpoolConfig};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[tokio::main]
async fn main() {
    let base = PathBuf::from(std::env::args().nth(1).unwrap());
    std::fs::create_dir_all(&base).unwrap();
    let ring = Keyring::create(&base.join("keys"), NoEncryptedData::attest(0).unwrap()).unwrap();
    let config = SpoolConfig {
        directory: base.join("spool"),
        placement: Placement::default(),
        settings: Default::default(),
    };
    let spool = Spool::open(
        config,
        Arc::new(ring),
        Box::new(|_| Box::pin(async { Ok(HashSet::new()) })),
    )
    .unwrap();
    let start = Timestamp::from_micros(0);
    let tenant = TenantScope {
        workspace: WorkspaceId::new(start, [1; 10]),
        project: ProjectId::new(start, [1; 10]),
        environment: Environment::Production,
    };
    println!(
        "size       bodies  write µs  write MiB/s  allocs  KiB alloc  read µs  read MiB/s  allocs  KiB alloc"
    );
    let piece = vec![7_u8; 16 * 1024];
    for (name, size, count) in [
        ("2 KiB", 2 << 10, 20_000_u32),
        ("32 KiB", 32 << 10, 10_000),
        ("10 MiB", 10 << 20, 40),
    ] {
        let mut payloads = Vec::with_capacity(count as usize);
        let region = Region::new(ALLOCATOR);
        let begun = Instant::now();
        for n in 0..count {
            let mut random = [0; 10];
            random[..4].copy_from_slice(&n.to_be_bytes());
            random[4..8].copy_from_slice(&(size as u32).to_be_bytes());
            let mut writer = spool
                .begin(PayloadId::new(start, random), tenant)
                .await
                .unwrap();
            let mut left = size;
            while left > 0 {
                let len = left.min(piece.len());
                writer.write(&piece[..len]).await.unwrap();
                left -= len;
            }
            payloads.push(writer.finish().await.unwrap());
        }
        let (write, written) = (begun.elapsed().as_secs_f64(), region.change());

        let region = Region::new(ALLOCATOR);
        let begun = Instant::now();
        for payload in &payloads {
            let mut reader = spool.source(payload.clone(), tenant).open().await.unwrap();
            while reader.next_chunk().await.unwrap().is_some() {}
        }
        let (read, loaded) = (begun.elapsed().as_secs_f64(), region.change());
        for payload in payloads {
            spool.delete(payload.id).await.unwrap();
        }
        let count = f64::from(count);
        let mib = size as f64 * count / f64::from(1 << 20);
        let allocations =
            |stats: stats_alloc::Stats| (stats.allocations + stats.reallocations) as f64 / count;
        let kib = |stats: stats_alloc::Stats| stats.bytes_allocated as f64 / 1024.0 / count;
        println!(
            "{name:<9} {count:>7} {:>9.1} {:>12.0} {:>7.1} {:>10.1} {:>8.1} {:>11.0} {:>7.1} {:>10.1}",
            write * 1e6 / count,
            mib / write,
            allocations(written),
            kib(written),
            read * 1e6 / count,
            mib / read,
            allocations(loaded),
            kib(loaded),
        );
    }
    drop(spool);
    std::fs::remove_dir_all(&base).unwrap();
}
