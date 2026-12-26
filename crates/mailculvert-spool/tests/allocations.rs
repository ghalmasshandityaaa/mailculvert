//! Memory use per body. Alone in its file because the counter covers the whole process.

use std::{alloc::System, collections::HashSet, fs, sync::Arc};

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

#[tokio::test]
async fn a_large_body_passes_through_one_reused_buffer() {
    let base = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("allocations-{}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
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
    let piece = [7_u8; 16 * 1024];
    let pieces = 640; // 10 MiB

    // The first body also starts the blocking thread.
    for (n, measured) in [(1, false), (2, true)] {
        let region = Region::new(ALLOCATOR);
        let mut writer = spool
            .begin(PayloadId::new(start, [n; 10]), tenant)
            .await
            .unwrap();
        for _ in 0..pieces {
            writer.write(&piece).await.unwrap();
        }
        let payload = writer.finish().await.unwrap();
        let written = region.change();

        let region = Region::new(ALLOCATOR);
        let mut reader = spool.source(payload, tenant).open().await.unwrap();
        let mut len = 0;
        while let Some(chunk) = reader.next_chunk().await.unwrap() {
            len += chunk.len();
        }
        let read = region.change();
        assert_eq!(len, pieces * piece.len());
        if measured {
            assert!(written.bytes_allocated < 512 * 1024, "{written:?}");
            assert!(read.bytes_allocated < 512 * 1024, "{read:?}");
        }
    }
    drop(spool);
    fs::remove_dir_all(&base).unwrap();
}
