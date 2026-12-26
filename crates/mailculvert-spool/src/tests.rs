use std::{
    fs::{self, File},
    future::Future,
    path::Path,
    process::Command,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use mailculvert_app::ports::{
    PayloadSource, PayloadStore, PayloadWriter, SealedPayload, StoreError,
};
use mailculvert_crypto::{KeyUnused, Keyring, ciphertext_len};
use mailculvert_domain::{
    id::{PayloadId, ProjectId, WorkspaceId},
    settings::Settings,
    submission::{Environment, TenantScope},
    time::Timestamp,
};

use crate::{
    BodyTooLarge, Placement, Spool, SpoolConfig,
    testing::{
        Referenced, TestDir, child_directory, config, files, finder, keyring, kill_at, open,
        reserve, run_in_namespace, spool,
    },
};

const KIB: usize = 1024;
const CHUNK: usize = 64 * KIB;

fn id(n: u8) -> PayloadId {
    PayloadId::new(Timestamp::from_micros(0), [n; 10])
}

fn tenant(workspace: u8, project: u8) -> TenantScope {
    let start = Timestamp::from_micros(0);
    TenantScope {
        workspace: WorkspaceId::new(start, [workspace; 10]),
        project: ProjectId::new(start, [project; 10]),
        environment: Environment::Production,
    }
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

async fn store(spool: &Spool, id: PayloadId, body: &[u8]) -> Result<SealedPayload, StoreError> {
    let mut writer = spool.begin(id, tenant(1, 1)).await?;
    for piece in body.chunks(10_000) {
        writer.write(piece).await?;
    }
    writer.finish().await
}

/// Reads to the end or to the first error. Returns what was released before it.
async fn load(
    spool: &Spool,
    payload: &SealedPayload,
    tenant: TenantScope,
) -> (Vec<u8>, Result<(), StoreError>) {
    let mut out = Vec::new();
    let source = spool.source(payload.clone(), tenant);
    let mut reader = match source.open().await {
        Ok(reader) => reader,
        Err(error) => return (out, Err(error)),
    };
    loop {
        match reader.next_chunk().await {
            Ok(Some(chunk)) => out.extend_from_slice(&chunk),
            Ok(None) => return (out, Ok(())),
            Err(error) => {
                // Asking again must not look like the end of the body.
                assert!(reader.next_chunk().await.is_err());
                return (out, Err(error));
            }
        }
    }
}

async fn assert_reads(spool: &Spool, payload: &SealedPayload, expected: &[u8]) {
    let (out, result) = load(spool, payload, tenant(1, 1)).await;
    result.unwrap();
    assert!(out == expected);
}

fn corrupt(result: Result<(), StoreError>) -> &'static str {
    match result {
        Err(StoreError::Corrupt(reason)) => reason,
        other => panic!("expected damage, got {other:?}"),
    }
}

fn path(base: &Path, id: PayloadId) -> std::path::PathBuf {
    let name = id.to_string();
    base.join("spool").join(&name[name.len() - 2..]).join(name)
}

#[tokio::test]
async fn places_bodies_by_size_and_reads_them_back() {
    let dir = TestDir::new("place");
    for (placement, limit) in [
        (Placement::default(), 32 * KIB),
        (Placement::Spool { inline_up_to: 0 }, 0),
        // Several chunks stay in memory before it is clear that the body needs a file.
        (
            Placement::Spool {
                inline_up_to: 2 * CHUNK as u64,
            },
            2 * CHUNK,
        ),
        (Placement::Database { max_bytes: 1 << 20 }, 1 << 20),
    ] {
        let spool = Spool::open(
            config(dir.path(), placement),
            keyring(dir.path()),
            finder(&Referenced::default()),
        )
        .unwrap();
        let sizes = [
            0,
            1,
            32 * KIB,
            32 * KIB + 1,
            CHUNK,
            CHUNK + 1,
            2 * CHUNK,
            2 * CHUNK + 1,
            5 * CHUNK + 3,
        ];
        for (n, len) in sizes.into_iter().enumerate() {
            let (id, body) = (id(n as u8), body(len));
            let payload = store(&spool, id, &body).await.unwrap();
            assert_eq!(
                (payload.id, payload.plain_size, payload.key_version),
                (id, len as u64, 1)
            );
            assert_eq!(
                payload.inline.is_some(),
                len <= limit,
                "{placement:?} {len}"
            );
            let stored = payload
                .inline
                .clone()
                .unwrap_or_else(|| fs::read(path(dir.path(), id)).unwrap().into());
            assert_eq!(stored.len() as u64, ciphertext_len(len as u64));
            // Nothing readable reaches the disk or the database.
            assert!(len < 64 || !stored.windows(32).any(|window| window == &body[..32]));
            assert_reads(&spool, &payload, &body).await;
            assert_reads(&spool, &payload, &body).await;
            spool.delete(id).await.unwrap();
            spool.delete(id).await.unwrap();
        }
        assert!(files(dir.path()).is_empty());
    }
}

#[tokio::test]
async fn each_damage_to_a_file_has_its_own_error_and_releases_no_damaged_chunk() {
    let dir = TestDir::new("damage");
    let spool = spool(dir.path());
    let body = body(3 * CHUNK + 10);
    let payload = store(&spool, id(1), &body).await.unwrap();
    let path = path(dir.path(), id(1));
    let good = fs::read(&path).unwrap();
    let frame = ciphertext_len(CHUNK as u64) as usize;

    let mut flipped = good.clone();
    flipped[frame + 1000] ^= 1;
    let mut swapped = good.clone();
    let (first, second) = swapped[frame..].split_at_mut(frame);
    first.swap_with_slice(&mut second[..frame]);
    let longer = [good.as_slice(), &[0]].concat();
    for (bytes, released, reason) in [
        (flipped, CHUNK, "a payload chunk is damaged"),
        (swapped, CHUNK, "a payload chunk is out of order"),
        (good[..3 * frame].to_vec(), 0, "the payload is truncated"),
        (
            good[..good.len() - 1].to_vec(),
            0,
            "the payload is truncated",
        ),
        (longer, 0, "the payload has data after its end"),
    ] {
        fs::write(&path, bytes).unwrap();
        let (out, result) = load(&spool, &payload, tenant(1, 1)).await;
        assert_eq!(corrupt(result), reason);
        assert!(out == body[..released], "{reason}: released {}", out.len());
    }
    fs::remove_file(&path).unwrap();
    assert_eq!(
        corrupt(load(&spool, &payload, tenant(1, 1)).await.1),
        "the payload file is missing"
    );
}

#[tokio::test]
async fn a_body_opens_only_for_its_own_row() {
    let dir = TestDir::new("tenant");
    let spool = spool(dir.path());
    for len in [100, 2 * CHUNK] {
        let payload = store(&spool, id(1), &body(len)).await.unwrap();
        let other = "the payload key belongs to another payload or tenant";
        for foreign in [tenant(2, 1), tenant(1, 2)] {
            let (out, result) = load(&spool, &payload, foreign).await;
            assert_eq!((out.len(), corrupt(result)), (0, other));
        }
        let moved = SealedPayload {
            id: id(2),
            ..payload.clone()
        };
        assert_eq!(corrupt(load(&spool, &moved, tenant(1, 1)).await.1), other);
        let wrong_version = SealedPayload {
            key_version: 2,
            ..payload.clone()
        };
        assert_eq!(
            corrupt(load(&spool, &wrong_version, tenant(1, 1)).await.1),
            "the payload key was sealed under another key version"
        );
        let mut key = payload.wrapped_key.to_vec();
        *key.last_mut().unwrap() ^= 1;
        let damaged = SealedPayload {
            wrapped_key: key.into(),
            ..payload.clone()
        };
        assert_eq!(
            corrupt(load(&spool, &damaged, tenant(1, 1)).await.1),
            "the payload key is damaged"
        );
        spool.delete(id(1)).await.unwrap();
    }
}

/// `Corrupt` ends a job for good, and an operator can still put the key back.
#[tokio::test]
async fn a_missing_or_foreign_key_is_not_reported_as_damage() {
    let (dir, other) = (TestDir::new("key"), TestDir::new("key-other"));
    let payload = store(&spool(dir.path()), id(1), b"hello").await.unwrap();
    let foreign = spool(other.path());
    assert!(matches!(
        load(&foreign, &payload, tenant(1, 1)).await.1,
        Err(StoreError::Unavailable(_))
    ));
}

#[tokio::test]
async fn rotation_keeps_bodies_readable_and_lets_the_old_key_go() {
    let dir = TestDir::new("rotate");
    let bodies = [body(500), body(3 * CHUNK)];
    let mut payloads = Vec::new();
    {
        let ring = keyring(dir.path());
        let spool = Spool::open(
            config(dir.path(), Placement::default()),
            ring.clone(),
            finder(&Referenced::default()),
        )
        .unwrap();
        for (n, body) in bodies.iter().enumerate() {
            payloads.push(store(&spool, id(n as u8), body).await.unwrap());
        }
        ring.add_version().unwrap();
        ring.activate(2).unwrap();
        for (payload, body) in payloads.iter_mut().zip(&bodies) {
            assert_reads(&spool, payload, body).await;
            let context = crate::body_context(payload.id, &tenant(1, 1));
            let (wrapped, version) = ring
                .rewrap_body_key(&context, &payload.wrapped_key)
                .unwrap()
                .unwrap();
            (payload.wrapped_key, payload.key_version) = (wrapped.into(), version);
        }
        assert_eq!(store(&spool, id(9), b"new").await.unwrap().key_version, 2);
    }
    let spool = spool(dir.path());
    spool
        .inner
        .keyring
        .retire(KeyUnused::attest(1, 0).unwrap())
        .unwrap();
    for (payload, body) in payloads.iter().zip(&bodies) {
        assert_reads(&spool, payload, body).await;
    }
}

#[test]
fn a_kill_at_any_step_leaves_a_whole_body_or_something_that_cleanup_removes() {
    const TEST: &str =
        "tests::a_kill_at_any_step_leaves_a_whole_body_or_something_that_cleanup_removes";
    let len = 2 * CHUNK + 5;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    if let Some(base) = child_directory() {
        runtime.block_on(async {
            let payload = store(&spool(&base), id(1), &body(len)).await.unwrap();
            println!(
                "\nsealed {} {:?}",
                payload.key_version,
                payload.wrapped_key.to_vec()
            );
            crate::testing::reached("accepted");
        });
        return;
    }
    let steps = [
        ("created", false),
        ("appended", false),
        ("written", false),
        ("file synced", false),
        ("renamed", true),
        ("shard synced", true),
        ("temporary directory synced", true),
        ("accepted", true),
    ];
    for (step, named) in steps {
        let dir = TestDir::new("kill");
        drop(keyring(dir.path()));
        let printed = kill_at(TEST, step, dir.path());

        let left = files(dir.path());
        assert_eq!(left.len(), 1, "{step}");
        assert_eq!(left[0] == path(dir.path(), id(1)), named, "{step}");
        // Opening removes the unfinished file. A file under its final name is always whole.
        let spool = spool(dir.path());
        assert_eq!(files(dir.path()).len(), usize::from(named), "{step}");
        if named {
            assert_eq!(
                fs::metadata(&left[0]).unwrap().len(),
                ciphertext_len(len as u64)
            );
        }
        runtime.block_on(async {
            if step == "accepted" {
                // The caller had its answer, so the body must be there.
                let line = printed
                    .iter()
                    .find_map(|line| line.strip_prefix("sealed "))
                    .unwrap();
                let (version, key) = line.split_once(' ').unwrap();
                let key: Vec<u8> = key
                    .trim_matches(['[', ']'])
                    .split(", ")
                    .map(|byte| byte.parse().unwrap())
                    .collect();
                let payload = SealedPayload {
                    id: id(1),
                    inline: None,
                    wrapped_key: key.into(),
                    key_version: version.parse().unwrap(),
                    ciphertext_sha256: [0; 32],
                    plain_size: len as u64,
                };
                assert_reads(&spool, &payload, &body(len)).await;
            }
            // Without a payload row the finished file is an orphan.
            let later = Timestamp::from_micros(i64::MAX);
            assert_eq!(
                spool.remove_orphans(later).await.unwrap(),
                u64::from(named),
                "{step}"
            );
        });
        assert!(files(dir.path()).is_empty(), "{step}");
    }
}

/// Uses a real full file system: a small tmpfs in a private mount namespace.
#[test]
fn a_full_disk_is_reported_as_full_and_leaves_nothing() {
    const TEST: &str = "tests::a_full_disk_is_reported_as_full_and_leaves_nothing";
    let Some(base) = child_directory() else {
        let dir = TestDir::new("full");
        run_in_namespace(TEST, dir.path());
        return;
    };
    let mounted = Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=4m", "tmpfs"])
        .arg(&base)
        .status();
    assert!(mounted.unwrap().success());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let with_reserve = |reserve_mb| {
            let config = SpoolConfig {
                settings: reserve(reserve_mb),
                ..config(&base, Placement::default())
            };
            Spool::open(config, keyring(&base), finder(&Referenced::default())).unwrap()
        };
        {
            let spool = with_reserve(0);
            assert!(matches!(
                store(&spool, id(1), &body(5 << 20)).await,
                Err(StoreError::Full)
            ));
            assert!(files(&base).is_empty(), "after ENOSPC");
            // The space is free again.
            store(&spool, id(2), &body(1 << 20)).await.unwrap();
            spool.delete(id(2)).await.unwrap();
        }
        let spool = with_reserve(2);
        assert!(matches!(
            store(&spool, id(3), &body(3 << 20)).await,
            Err(StoreError::Full)
        ));
        assert!(
            files(&base).is_empty(),
            "after the reserve was reached during a write"
        );
        store(&spool, id(4), &body(1 << 20)).await.unwrap();
        fs::write(base.join("ballast"), body(1 << 20)).unwrap();
        assert!(matches!(
            spool.begin(id(5), tenant(1, 1)).await.err(),
            Some(StoreError::Full)
        ));
        assert_eq!(files(&base), [path(&base, id(4))]);
    });
}

#[tokio::test]
async fn refuses_at_the_start_below_the_reserve() {
    let dir = TestDir::new("reserve");
    let settings = reserve(u32::MAX);
    let config = SpoolConfig {
        settings: settings.clone(),
        ..config(dir.path(), Placement::default())
    };
    let spool = Spool::open(config, keyring(dir.path()), finder(&Referenced::default())).unwrap();
    assert!(matches!(
        spool.begin(id(1), tenant(1, 1)).await.err(),
        Some(StoreError::Full)
    ));
    // A lower one counts at once.
    settings.set(Settings::clone(&reserve(0).get()));
    assert!(spool.begin(id(1), tenant(1, 1)).await.is_ok());
}

#[test]
fn dropping_an_unfinished_writer_discards_the_file() {
    let dir = TestDir::new("drop");
    // With one blocking thread, tasks run in order: the second starts after the first has deleted the file.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let spool = spool(dir.path());
        let mut writer = spool.begin(id(1), tenant(1, 1)).await.unwrap();
        writer.write(&body(3 * CHUNK)).await.unwrap();
        assert_eq!(files(dir.path()).len(), 1);
        drop(writer);
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(files(dir.path()).is_empty());
    });
}

/// A write that is cancelled halfway must not lead to a body with a hole in it.
#[test]
fn a_cancelled_write_cannot_be_continued() {
    let dir = TestDir::new("cancel");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let spool = spool(dir.path());
        let mut writer = spool.begin(id(1), tenant(1, 1)).await.unwrap();
        // Holds the only blocking thread, so that the write below cannot be ready when it is polled.
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || wait.recv());
        {
            let body = body(3 * CHUNK);
            let mut write = Box::pin(writer.write(&body));
            let poll = write.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(matches!(poll, Poll::Pending));
        }
        release.send(()).unwrap();
        blocker.await.unwrap().unwrap();
        assert!(writer.write(b"more").await.is_err());
        assert!(writer.finish().await.is_err());
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        assert!(files(dir.path()).is_empty());
    });
}

#[tokio::test]
async fn removes_only_old_files_without_a_row() {
    let dir = TestDir::new("orphans");
    let referenced = Referenced::default();
    let spool = Spool::open(
        config(dir.path(), Placement::default()),
        keyring(dir.path()),
        finder(&referenced),
    )
    .unwrap();
    let now = SystemTime::now();
    let hour = Duration::from_secs(3600);
    // (ID, has a row, age)
    for (n, row, age) in [
        (1, false, 2 * hour),
        (2, true, 2 * hour),
        (3, false, hour / 2),
        (4, true, hour / 2),
    ] {
        store(&spool, id(n), &body(40 * KIB)).await.unwrap();
        File::options()
            .write(true)
            .open(path(dir.path(), id(n)))
            .unwrap()
            .set_modified(now - age)
            .unwrap();
        if row {
            referenced.lock().unwrap().insert(id(n));
        }
    }
    let foreign = dir.path().join("spool/00/notes.txt");
    fs::write(&foreign, "not ours").unwrap();
    File::options()
        .write(true)
        .open(&foreign)
        .unwrap()
        .set_modified(now - 2 * hour)
        .unwrap();

    let limit = now.duration_since(SystemTime::UNIX_EPOCH).unwrap() - hour;
    let limit = Timestamp::from_micros(0).plus(limit);
    assert_eq!(spool.remove_orphans(limit).await.unwrap(), 1);
    assert!(!path(dir.path(), id(1)).exists());
    for kept in [
        path(dir.path(), id(2)),
        path(dir.path(), id(3)),
        path(dir.path(), id(4)),
        foreign,
    ] {
        assert!(kept.exists(), "{kept:?}");
    }
}

#[tokio::test]
async fn deletes_nothing_when_the_database_does_not_answer() {
    let dir = TestDir::new("orphans-error");
    let find = Box::new(|_| Box::pin(async { Err(StoreError::Retired) }) as _);
    let spool = Spool::open(
        config(dir.path(), Placement::default()),
        keyring(dir.path()),
        find,
    )
    .unwrap();
    store(&spool, id(1), &body(CHUNK)).await.unwrap();
    assert!(matches!(
        spool.remove_orphans(Timestamp::from_micros(i64::MAX)).await,
        Err(StoreError::Retired)
    ));
    assert_eq!(files(dir.path()).len(), 1);
}

#[tokio::test]
async fn a_second_process_cannot_remove_files_that_are_being_written() {
    let dir = TestDir::new("lock");
    let spool = spool(dir.path());
    let mut writer = spool.begin(id(1), tenant(1, 1)).await.unwrap();
    writer.write(&body(2 * CHUNK)).await.unwrap();
    assert!(matches!(open(dir.path()), Err(StoreError::Unavailable(_))));
    let payload = writer.finish().await.unwrap();
    assert_reads(&spool, &payload, &body(2 * CHUNK)).await;
}

#[tokio::test]
async fn the_database_backend_writes_no_file_and_has_a_limit() {
    let dir = TestDir::new("database");
    let limit = 3 * CHUNK as u64;
    let placement = Placement::Database { max_bytes: limit };
    let spool = Spool::open(
        config(dir.path(), placement),
        keyring(dir.path()),
        finder(&Referenced::default()),
    )
    .unwrap();
    let mut writer = spool.begin(id(1), tenant(1, 1)).await.unwrap();
    writer.write(&body(3 * CHUNK)).await.unwrap();
    assert!(files(dir.path()).is_empty());
    assert!(writer.finish().await.unwrap().inline.is_some());

    let error = store(&spool, id(2), &body(3 * CHUNK + 1))
        .await
        .unwrap_err();
    let StoreError::Unavailable(source) = error else {
        panic!("{error:?}")
    };
    assert_eq!(
        source.downcast_ref(),
        Some(&BodyTooLarge { max_bytes: limit })
    );
}

#[tokio::test]
async fn never_replaces_a_stored_body() {
    let dir = TestDir::new("duplicate");
    let spool = spool(dir.path());
    let first = store(&spool, id(1), &body(CHUNK)).await.unwrap();
    assert!(matches!(
        store(&spool, id(1), &body(2 * CHUNK)).await,
        Err(StoreError::Unavailable(_))
    ));
    assert_reads(&spool, &first, &body(CHUNK)).await;
    assert_eq!(files(dir.path()).len(), 1);
}

#[tokio::test]
async fn debug_output_shows_no_content() {
    const CANARY: &str = "canary-in-the-body";
    let dir = TestDir::new("debug");
    let spool = spool(dir.path());
    let mut writer = spool.begin(id(1), tenant(1, 1)).await.unwrap();
    writer.write(CANARY.as_bytes()).await.unwrap();
    let mut text = format!("{writer:?} {spool:?}");
    let payload = writer.finish().await.unwrap();
    let source = spool.source(payload.clone(), tenant(1, 1));
    let error = load(&spool, &payload, tenant(2, 1)).await.1.unwrap_err();
    text += &format!("{payload:?} {error:?} {error}");
    let _ = source.plain_size();
    assert!(!text.contains(CANARY));
    assert!(!text.contains(&format!("{:?}", CANARY.as_bytes()).replace(['[', ']'], "")));
}

/// The caller may keep a chunk while it reads on.
#[tokio::test]
async fn a_kept_chunk_is_not_overwritten_by_the_next() {
    let dir = TestDir::new("kept");
    let spool = spool(dir.path());
    let body = body(4 * CHUNK);
    let payload = store(&spool, id(1), &body).await.unwrap();
    let mut reader = spool.source(payload, tenant(1, 1)).open().await.unwrap();
    let mut kept: Vec<Bytes> = Vec::new();
    while let Some(chunk) = reader.next_chunk().await.unwrap() {
        kept.push(chunk);
    }
    assert!(kept.concat() == body);
}

fn assert_shareable<T: Send + Sync + 'static>() {}

#[test]
fn can_be_shared_between_tasks() {
    assert_shareable::<Spool>();
    assert_shareable::<Arc<Keyring>>();
}
