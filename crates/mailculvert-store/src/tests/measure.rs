//! How long moves and backups take. Run with `--release --features containers --run-ignored only measure`.

use std::time::{Duration, Instant};

use mailculvert_app::{
    ports::{Clock as _, DispatchStore as _, ReleaseJob},
    storage::{MoveState, StorageMoves as _},
};
use mailculvert_crypto::Keyring;
use mailculvert_domain::{
    id::*,
    state::{JobState, RecipientOutcome},
};
use tokio::time::sleep;

use super::{
    custody::{RealClock, connect, connect_url, genuine, installation, mover, new_move, no_files},
    support::{Backend, Directory, Site, entry, keyring, new_id, open},
};
use crate::{
    BackupPlace,
    catalog::{Catalog, Kind},
    dialect::args,
    dispatch::NEVER,
    restore, verify_backup,
};

const MESSAGES: usize = 100_000;
/// Accepted and delivered one by one. The others are copies of these.
const SEEDS: usize = 200;
const BODY: usize = 8 * 1024;

async fn deliver(site: &Site, count: usize) {
    for _ in 0..count {
        let now = RealClock.now();
        let jobs = site.claim(now, 1).await;
        let Some(job) = jobs.first() else { continue };
        let started = site.start(job, now).await;
        let marked = site.store.mark_committing(job.lease, started.attempt, now);
        marked.await.unwrap();
        let settlement = started.settlement(&[RecipientOutcome::Accepted; 2], now);
        site.store.settle_attempt(settlement).await.unwrap();
        let release = ReleaseJob {
            lease: job.lease,
            state: JobState::Done,
            reason: None,
            run_at: NEVER,
            failed_attempts: 0,
            recipients: Vec::new(),
            now,
        };
        site.store.release(release).await.unwrap();
    }
}

/// Copies the rows of each message, with new IDs that differ in five digits. They lie in the file as they do
/// after acceptance: the rows of all tables take turns, and each table is in the order of its IDs.
async fn multiply(site: &Site) {
    let catalog = Catalog::current().await.unwrap();
    let tables = catalog.tables.iter().filter(|table| {
        let copied = [
            "payloads",
            "submissions",
            "messages",
            "recipients",
            "jobs",
            "attempts",
            "attempt_recipients",
            "quota_reservations",
            "message_events",
            "outbox",
        ];
        copied.contains(&table.name.as_str())
    });
    let statements: Vec<String> = tables
        .map(|table| {
            let mut names: Vec<_> = table.columns.iter().map(|c| c.name.as_str()).collect();
            let mut values: Vec<_> = table.columns.iter().map(|column| {
                let name = &column.name;
                if column.kind != Kind::Text {
                    return format!("t.{name}");
                }
                format!(
                    "CASE WHEN length(t.{name}) = 30 AND substr(t.{name}, 1, 4) IN ('pay_', 'sub_', 'msg_',
                       'rcp_', 'job_', 'att_', 'rsv_', 'evt_', 'obx_')
                     THEN substr(t.{name}, 1, 18) || printf('%05d', c.n) || substr(t.{name}, 24)
                     ELSE t.{name} END"
                )
            }).collect();
            if table.is_payloads() {
                for name in ["location", "body_enc"] {
                    names.push(name);
                    values.push(format!("t.{name}"));
                }
            }
            let (name, key) = (&table.name, table.key_names().join(", "));
            format!(
                "WITH RECURSIVE copies (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM copies WHERE n < ?)
                 INSERT INTO {name} ({}) SELECT {} FROM
                   (SELECT * FROM seeds.{name} ORDER BY {key} LIMIT (SELECT COUNT(*) FROM seeds.{name}) / ?
                    OFFSET (SELECT COUNT(*) FROM seeds.{name}) / ? * ?) AS t CROSS JOIN copies AS c",
                names.join(", "),
                values.join(", ")
            )
        })
        .collect();
    let mut tx = site.store.db.begin().await.unwrap();
    // A part can come before the rows that it refers to.
    tx.execute("PRAGMA defer_foreign_keys = ON", &[])
        .await
        .unwrap();
    for table in &catalog.tables {
        let name = &table.name;
        let sql = format!("CREATE TEMP TABLE seed_{name} AS SELECT * FROM {name}");
        tx.execute(sql, &[]).await.unwrap();
    }
    let (copies, parts) = ((MESSAGES / SEEDS - 1) as i64, SEEDS as i64);
    for part in 0..parts {
        for sql in &statements {
            let sql = sql.replace("seeds.", "temp.seed_");
            tx.execute(sql, &args![copies, parts, parts, part])
                .await
                .unwrap();
        }
    }
    tx.commit().await.unwrap();
    assert_eq!(site.count("messages").await, MESSAGES as i64);
}

async fn prepare(site: &Site, keyring: &Keyring) {
    site.store.db.sync(false).await.unwrap();
    let started = Instant::now();
    for _ in 0..SEEDS {
        site.accept(genuine(site, keyring, &[7; BODY])).await;
    }
    deliver(site, SEEDS).await;
    multiply(site).await;
    site.store.db.sync(true).await.unwrap();
    println!("prepared in {:?}", started.elapsed());
    assert_eq!(site.count("jobs WHERE state = 'leased'").await, 0);
}

/// Reads everything from the disk, as the first backup after a start does.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn a_backup_of_a_cold_file() {
    let backend = Backend::sqlite();
    let (database, keyring, directory) = (backend.empty().await, keyring(), Directory::new());
    let site = installation(&database, &keyring).await;
    prepare(&site, &keyring).await;
    site.rows("PRAGMA wal_checkpoint(TRUNCATE)", &[]).await;
    let place = BackupPlace {
        directory: directory.path().to_owned(),
        bodies: no_files(),
        has_room: std::sync::Arc::new(|| true),
    };
    let url = database.url();
    let file = url.strip_prefix("sqlite://").unwrap();
    for _ in 0..3 {
        let forget = [
            format!("of={file}"),
            "oflag=nocache".to_owned(),
            "conv=notrunc,fdatasync".to_owned(),
            "count=0".to_owned(),
        ];
        let dd = std::process::Command::new("dd")
            .args(forget)
            .output()
            .unwrap();
        assert!(dd.status.success());
        let started = Instant::now();
        let id = new_id!(BackupId);
        let made = site
            .store
            .back_up(id, &place, &RealClock, entry("backup.create"));
        let (written, bytes) = made.await.unwrap();
        println!("cold backup: {:?}, {bytes} bytes", started.elapsed());
        std::fs::remove_file(written).unwrap();
    }
}

/// Every message has a body of 8 KB in the database, and is delivered.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn a_hundred_thousand_messages() {
    let (sqlite, postgres, mysql) = tokio::join!(
        async { Backend::sqlite() },
        Backend::postgres(),
        Backend::mysql()
    );
    let keyring = keyring();
    let first = sqlite.empty().await;
    let mut site = installation(&first, &keyring).await;
    prepare(&site, &keyring).await;
    let directory = Directory::new();
    let place = BackupPlace {
        directory: directory.path().to_owned(),
        bodies: no_files(),
        has_room: std::sync::Arc::new(|| true),
    };
    let targets = [
        postgres.empty().await,
        mysql.empty().await,
        sqlite.empty().await,
    ];
    let mut here = first.url();
    for target in &targets {
        let started = Instant::now();
        let id = new_id!(BackupId);
        let made = site
            .store
            .back_up(id, &place, &RealClock, entry("backup.create"));
        let (file, bytes) = made.await.unwrap();
        println!(
            "backup of {}: {:?}, {bytes} bytes",
            scheme(&here),
            started.elapsed()
        );
        let started = Instant::now();
        verify_backup(&file, &keyring).await.unwrap();
        println!("verified in {:?}", started.elapsed());
        std::fs::remove_file(file).unwrap();

        let mover = mover(&site.store, &here, connect(), no_files());
        let running = tokio::spawn({
            let mover = mover.clone();
            async move { mover.run().await }
        });
        let started = Instant::now();
        let new = new_move(&target.url());
        let id = new.id;
        mover.begin(new, entry("test.move")).await.unwrap();
        let record = loop {
            let record = mover.status().await.unwrap().moves[0].clone();
            assert_ne!(record.state, MoveState::Failed, "{record:?}");
            if record.state == MoveState::Ready {
                break record;
            }
            sleep(Duration::from_millis(100)).await;
        };
        let copied = started.elapsed();
        let confirmed = mover.confirm(id, RealClock.now(), entry("test.switch"));
        confirmed.await.unwrap();
        running.await.unwrap();
        let store = open(connect_url(&target.url()).await.unwrap(), &keyring).await;
        site.store = store;
        let status = super::custody::mover_status(&site.store, &target.url()).await;
        println!(
            "{} to {}: {} rows, copied in {copied:?}, pause {:?}, expected {:?}",
            scheme(&here),
            scheme(&target.url()),
            record.rows_total,
            status.pause.unwrap(),
            record.pause_expected.unwrap()
        );
        here = target.url();
    }

    let id = new_id!(BackupId);
    let made = site
        .store
        .back_up(id, &place, &RealClock, entry("backup.create"));
    let (file, _) = made.await.unwrap();
    for backend in [&sqlite, &postgres, &mysql] {
        let empty = backend.empty().await;
        let db = empty.connect().await;
        let started = Instant::now();
        let entropy = std::sync::Arc::new(super::support::SystemEntropy);
        let (id, now) = (new_id!(InstallationId), RealClock.now());
        let restored = restore(
            &file,
            &db,
            &keyring,
            entropy,
            id,
            now,
            entry("backup.restore"),
        );
        restored.await.unwrap();
        println!(
            "restored into {} in {:?}",
            scheme(&empty.url()),
            started.elapsed()
        );
    }
}

fn scheme(url: &str) -> &str {
    url.split(':').next().unwrap()
}
