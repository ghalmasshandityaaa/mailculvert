//! Backups that are written while mail flows, and what a restore makes of them.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    admin::AdminStore as _,
    backup::{BackupSettings, BackupStore as _, RestoredMail, UndecidedMail},
    identity::AuditEntry,
    ports::{Accepted, Clock as _, Prepared, SubmissionStore as _},
};
use mailculvert_crypto::{BodyContext, Keyring, NoEncryptedData};
use mailculvert_domain::{id::*, state::RecipientState, time::Timestamp};

use super::{
    custody::{RealClock, genuine, installation, no_files},
    support::{Backend, Directory, INSTANCE, Site, SystemEntropy, entry, keyring, new_id, pending},
};
use crate::{
    ArchiveError, AuditCheck, BackupPlace, Db, Keeper, ReadBody, RestoreError, Restored, Role,
    Store,
    dialect::args,
    keeper::back_up_with,
    migrate::{MIGRATIONS, Migration, upgrade},
    restore,
    restore::load,
    verify_backup,
};

fn place(directory: &Path, bodies: ReadBody) -> BackupPlace {
    BackupPlace {
        directory: directory.to_owned(),
        bodies,
        has_room: Arc::new(|| true),
    }
}

async fn back_up(store: &Store, place: &BackupPlace) -> PathBuf {
    let made = store.back_up(new_id!(BackupId), place, &RealClock, entry("backup.create"));
    made.await.unwrap().0
}

async fn restore_into(
    file: &Path,
    to: &Db,
    keyring: &Arc<Keyring>,
) -> Result<Restored, RestoreError> {
    let entropy = Arc::new(SystemEntropy);
    let id = new_id!(InstallationId);
    let audit = AuditEntry {
        at: RealClock.now(),
        ..entry("backup.restore")
    };
    restore(file, to, keyring, entropy, id, RealClock.now(), audit).await
}

async fn is_untouched(db: &Db) -> bool {
    db.role().await.unwrap().is_none()
}

async fn claimable(site: &Site) -> usize {
    let later = Timestamp::from_micros(RealClock.now().as_micros() + 7_200_000_000);
    site.store.recover_expired(later).await;
    site.claim(later, 50).await.len()
}

trait Recover {
    async fn recover_expired(&self, now: Timestamp);
}

impl Recover for Store {
    async fn recover_expired(&self, now: Timestamp) {
        use mailculvert_app::ports::DispatchStore;
        DispatchStore::recover_expired(self, now, 100)
            .await
            .unwrap();
    }
}

pub async fn a_backup_under_load_restores_everything_and_sends_nothing(
    from: &Backend,
    to: &Backend,
) {
    let (from, to) = (from.empty().await, to.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let files = Arc::new(Mutex::new(HashMap::new()));

    // One message in every state that is not final.
    let submit = async |body: &[u8]| {
        let request = genuine(&site, &keyring, body);
        let id = request.message_id;
        site.accept(request).await;
        id
    };
    let now = || RealClock.now();
    let prepared = submit(b"prepared").await;
    let committing = submit(b"committing").await;
    for job in site.claim(now(), 2).await {
        let started = site.start(&job, now()).await;
        if job.message_id == committing {
            let store = &site.store;
            use mailculvert_app::ports::DispatchStore as _;
            let marked = store.mark_committing(job.lease, started.attempt, now());
            marked.await.unwrap();
        }
    }
    let claimed = submit(b"claimed").await;
    assert_eq!(site.claim(now(), 1).await.len(), 1);
    let mut spooled = genuine(&site, &keyring, b"a body in a file");
    let body = spooled.payload.inline.take().unwrap().to_vec();
    let spooled_payload = spooled.payload.id;
    files.lock().unwrap().insert(spooled_payload, body);
    let spooled_message = spooled.message_id;
    site.accept(spooled).await;
    let before = submit(b"paused before").await;
    let sql = "UPDATE jobs SET state = 'paused' WHERE message_id = ?";
    site.run(sql, &args![before]).await;

    let bodies: ReadBody = {
        let files = Arc::clone(&files);
        Arc::new(move |id| {
            let found = files.lock().unwrap().get(&id).cloned();
            Box::pin(async move { Ok(found) })
        })
    };
    // Mail keeps coming in while the backup is written.
    let stop = Arc::new(AtomicBool::new(false));
    let load = tokio::spawn({
        let (site, keyring, stop) = (site.clone(), Arc::clone(&keyring), Arc::clone(&stop));
        async move {
            let mut accepted = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let request = genuine(&site, &keyring, b"meanwhile");
                accepted.push(request.message_id);
                let result = site.store.accept(request).await.unwrap();
                assert!(matches!(result, Accepted::Created { .. }));
            }
            accepted
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let directory = Directory::new();
    let place = place(directory.path(), bodies);
    let file = back_up(&site.store, &place).await;
    stop.store(true, Ordering::Relaxed);
    let meanwhile = load.await.unwrap();

    let (manifest, totals) = verify_backup(&file, &keyring).await.unwrap();
    assert_eq!((manifest.data_keys, totals.bodies_missing), (vec![1], 0));
    let messages = totals.rows("messages");
    assert!(messages > 5 && messages <= 5 + meanwhile.len() as u64);
    assert_eq!(totals.bodies, messages);

    let restored = restore_into(&file, &to.connect().await, &keyring)
        .await
        .unwrap();
    assert_eq!(restored.totals, totals);
    assert!(restored.audit_intact);
    let expected = UndecidedMail {
        paused: messages - 2,
        paused_before: 1,
        held: 1,
    };
    assert_eq!(restored.undecided, expected);

    let db = to.connect().await;
    db.migrate(now()).await.unwrap();
    let copy = Site {
        store: super::support::open(db, &keyring).await,
        ..site.clone()
    };
    assert_eq!(claimable(&copy).await, 0, "something would be sent");
    assert_eq!(copy.count("messages").await as u64, messages);
    assert_eq!(copy.count("sessions").await, 0);
    let chain = copy.store.verify_audit().await.unwrap();
    assert!(matches!(chain, AuditCheck::Intact { .. }), "{chain:?}");
    let states = copy.recipient_states(committing).await;
    assert_eq!(states, [RecipientState::Unknown; 2]);
    for id in [prepared, claimed, spooled_message] {
        assert_eq!(copy.job(id).await.0, "paused");
    }
    // Secrets, credentials and bodies open.
    let connection = copy.store.account_connection(copy.account, 3).await;
    let secrets = connection.unwrap().unwrap().secrets;
    assert_eq!(secrets[0].1.expose(), "correct horse");
    let login = copy
        .store
        .login(&format!("lookup-{}", copy.credential))
        .await;
    assert_eq!(login.unwrap().unwrap().1, [7; 32]);
    let sql =
        "SELECT id, body_enc, data_key_enc, key_version, plain_size FROM payloads WHERE id = ?";
    let row = &copy.rows(sql, &args![spooled_payload]).await[0];
    let context = BodyContext {
        payload: spooled_payload,
        workspace: copy.tenant.workspace,
        project: copy.tenant.project,
    };
    let opener = keyring.body_opener(
        &context,
        row.bytes("data_key_enc").unwrap(),
        1,
        row.number("plain_size").unwrap(),
    );
    let mut body = row.bytes("body_enc").unwrap().to_vec();
    let plain = opener.unwrap().open_chunk(&mut body).unwrap();
    assert_eq!(&body[plain], b"a body in a file");
    copy.assert_quota_sums().await;

    // One place decides about all of it.
    let keeper = Keeper::new(
        copy.store.clone(),
        new_id!(InstanceId),
        place.clone(),
        Arc::new(RealClock),
    );
    let found = keeper.restoration().await.unwrap().unwrap();
    assert_eq!((found.undecided, found.decided_at), (expected, None));
    let marked = keeper
        .mark_quotas_used(now(), entry("quota"))
        .await
        .unwrap();
    assert_eq!(marked, 1);
    let decided = keeper.decide_restored(RestoredMail::Release, now(), entry("release"));
    assert_eq!(decided.await.unwrap(), messages - 2);
    let found = keeper.restoration().await.unwrap().unwrap();
    assert!(found.decided_at.is_some() && found.quotas_marked_at.is_some());
    let left = UndecidedMail {
        paused: 0,
        ..expected
    };
    assert_eq!(found.undecided, left);
    let jobs = copy.claim(now(), 1).await;
    assert_eq!(jobs.len(), 1, "released mail is sent");
    let recipients = pending(&jobs[0]);
    let attempt = copy.prepare(jobs[0].lease, copy.account, &recipients, now());
    let (_, prepared) = attempt.await.unwrap();
    assert!(
        matches!(prepared, Prepared::QuotaExhausted(_)),
        "{prepared:?}"
    );
    let _ = copy.store.accounts(INSTANCE, None, 10).await.unwrap();
}

/// Cancelling is the other decision.
pub async fn restored_mail_can_be_cancelled(from: &Backend, to: &Backend) {
    let (from, to) = (from.empty().await, to.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let request = genuine(&site, &keyring, b"maybe sent");
        ids.push(request.message_id);
        site.accept(request).await;
    }
    let directory = Directory::new();
    let place = place(directory.path(), no_files());
    let file = back_up(&site.store, &place).await;
    let db = to.connect().await;
    restore_into(&file, &db, &keyring).await.unwrap();
    // The database now belongs to an installation.
    let again = restore_into(&file, &to.connect().await, &keyring).await;
    assert!(matches!(again, Err(RestoreError::NotEmpty)), "{again:?}");
    let copy = Site {
        store: super::support::open(db, &keyring).await,
        ..site
    };
    let keeper = Keeper::new(
        copy.store.clone(),
        new_id!(InstanceId),
        place,
        Arc::new(RealClock),
    );
    let decided = keeper.decide_restored(RestoredMail::Cancel, RealClock.now(), entry("cancel"));
    assert_eq!(decided.await.unwrap(), 3);
    for id in ids {
        assert_eq!(copy.job(id).await.0, "cancelled");
        assert_eq!(
            copy.recipient_states(id).await,
            [RecipientState::Cancelled; 2]
        );
    }
    assert_eq!(claimable(&copy).await, 0);
}

async fn small_backup(directory: &Directory, keyring: &Arc<Keyring>) -> PathBuf {
    let backend = Backend::sqlite();
    let database = backend.empty().await;
    let site = installation(&database, keyring).await;
    for _ in 0..3 {
        site.accept(genuine(&site, keyring, b"a body")).await;
    }
    back_up(&site.store, &place(directory.path(), no_files())).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_cut_or_foreign_backup_changes_nothing() {
    let (directory, keyring) = (Directory::new(), keyring());
    let file = small_backup(&directory, &keyring).await;
    let good = std::fs::read(&file).unwrap();
    let bad_file = directory.path().join("bad");
    let database = directory.path().join("target");
    let refused = async |bytes: &[u8], keyring: &Arc<Keyring>| {
        std::fs::write(&bad_file, bytes).unwrap();
        let db = Db::sqlite(&database).await.unwrap();
        let error = restore_into(&bad_file, &db, keyring).await.err();
        assert!(is_untouched(&db).await, "{error:?}");
        db.close().await;
        match error.expect("a bad backup was restored") {
            RestoreError::Archive(error) => {
                let verified = verify_backup(&bad_file, keyring).await;
                assert!(verified.is_err(), "verify sees what a restore sees");
                error
            }
            other => panic!("{other}"),
        }
    };
    // Every byte of the header and of the ends, and many in between.
    let len = good.len();
    let places = (0..200)
        .chain((200..len - 100).step_by(len / 300))
        .chain(len - 100..len);
    for at in places {
        let mut bad = good.clone();
        bad[at] ^= 1;
        refused(&bad, &keyring).await;
    }
    for cut in [0, 1, 100, 200, len / 2, len - 1] {
        refused(&good[..cut], &keyring).await;
    }
    let mut longer = good.clone();
    longer.push(0);
    refused(&longer, &keyring).await;
    let other = super::support::keyring();
    let error = refused(&good, &other).await;
    assert!(matches!(error, ArchiveError::WrongKey(1)), "{error}");
    assert!(error.to_string().contains("other keys"));

    let db = Db::sqlite(&database).await.unwrap();
    restore_into(&file, &db, &keyring).await.unwrap();
}

const RESTORE: &str = "MAILCULVERT_TEST_RESTORE";

#[tokio::test]
#[ignore = "the child process of `killed_at_every_step_of_a_restore`"]
async fn restoring_child() {
    let Ok(place) = std::env::var(RESTORE) else {
        return;
    };
    let parts: Vec<&str> = place.split('\n').collect();
    let keyring = Keyring::open(Path::new(parts[1]), Default::default()).unwrap();
    let db = Db::sqlite(Path::new(parts[2])).await.unwrap();
    super::crash::stop_after(parts[3].parse().unwrap());
    restore_into(Path::new(parts[0]), &db, &Arc::new(keyring))
        .await
        .unwrap();
    super::crash::say("end");
}

/// Until the last transaction no gateway takes the database, and a second restore gets to the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_at_every_step_of_a_restore() {
    let directory = Directory::new();
    let keys = directory.path().join("keys");
    let keyring = Keyring::create(&keys, NoEncryptedData::attest(0).unwrap()).unwrap();
    let keyring = Arc::new(keyring);
    let file = small_backup(&directory, &keyring).await;
    let (next, last) = (AtomicU32::new(1), AtomicU32::new(u32::MAX));
    let unfinished = AtomicU32::new(0);
    let work = async || {
        loop {
            let stop_at = next.fetch_add(1, Ordering::Relaxed);
            if stop_at > last.load(Ordering::Relaxed) {
                return;
            }
            let database = directory.path().join(format!("stop_{stop_at}"));
            let argument = format!(
                "{}\n{}\n{}\n{stop_at}",
                file.display(),
                keys.display(),
                database.display()
            );
            let child = "tests::backup::restoring_child";
            let reports = tokio::task::spawn_blocking(move || {
                super::crash::run_child(child, RESTORE, &argument)
            });
            if reports
                .await
                .unwrap()
                .last()
                .is_some_and(|report| report == "end")
            {
                last.fetch_min(stop_at, Ordering::Relaxed);
            }
            let db = Db::sqlite(&database).await.unwrap();
            let role = db.role().await.unwrap();
            let is_used =
                |role: &crate::RoleRow| role.role == Role::Active && role.installation.is_some();
            if role.as_ref().is_some_and(is_used) {
                let mut tx = db.read().await.unwrap();
                let left = "SELECT id FROM jobs WHERE state <> 'paused'";
                let left = tx.rows(left, &[]).await.unwrap();
                assert!(left.is_empty(), "stop {stop_at}");
            } else {
                unfinished.fetch_add(1, Ordering::Relaxed);
                let restored = restore_into(&file, &db, &keyring).await;
                let restored = restored.unwrap_or_else(|error| panic!("stop {stop_at}: {error}"));
                assert_eq!(restored.undecided.paused, 3, "stop {stop_at}");
            }
            db.close().await;
        }
    };
    tokio::join!(work(), work(), work(), work());
    let unfinished = unfinished.into_inner();
    println!("{} stops, {unfinished} before the end", last.into_inner());
    assert!(unfinished > 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_follow_the_schedule_and_old_files_go() {
    let backend = Backend::sqlite();
    let keyring = keyring();
    let database = backend.empty().await;
    let site = installation(&database, &keyring).await;
    let directory = Directory::new();
    let has_room = Arc::new(AtomicBool::new(true));
    let place = BackupPlace {
        directory: directory.path().join("backups"),
        bodies: no_files(),
        has_room: {
            let has_room = Arc::clone(&has_room);
            Arc::new(move || has_room.load(Ordering::Relaxed))
        },
    };
    let clock = Arc::new(super::custody::RealClock);
    // A process that died in the middle of a backup.
    let dead = new_id!(BackupId);
    let sql = "INSERT INTO backups (id, cause, state, runner, started_at) VALUES (?, 'schedule', 'running', 'x', 0)";
    let sql = sql.replace("'x'", "?");
    let mut tx = site.store.db.begin().await.unwrap();
    tx.execute(sql, &args![dead, new_id!(InstanceId)])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    std::fs::create_dir_all(&place.directory).unwrap();
    let leftover = crate::archive::partial(&place.directory, dead);
    std::fs::write(&leftover, "half").unwrap();
    std::fs::write(place.directory.join("notes.txt"), "of the operator").unwrap();

    let keeper = Keeper::new(
        site.store.clone(),
        new_id!(InstanceId),
        place.clone(),
        clock,
    );
    let settings = BackupSettings {
        every_hours: Some(24),
        keep: 2,
        version: 1,
    };
    keeper
        .change_settings(settings, entry("backup.settings"))
        .await
        .unwrap();
    let stale = keeper
        .change_settings(settings, entry("backup.settings"))
        .await;
    assert!(matches!(
        stale,
        Err(mailculvert_app::admin::ChangeError::Stale)
    ));
    let running = tokio::spawn({
        let keeper = keeper.clone();
        async move { keeper.run().await }
    });
    let done = async |wanted: usize| {
        for _ in 0..500 {
            let overview = keeper.overview(RealClock.now()).await.unwrap();
            if overview
                .backups
                .iter()
                .filter(|b| b.state != "running")
                .count()
                == wanted
            {
                return overview;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no backup number {wanted}");
    };
    // The abandoned one, and the first by schedule.
    let overview = done(2).await;
    assert!(!leftover.exists());
    assert_eq!(overview.backups[0].cause, "schedule");
    assert!(!overview.health.overdue && overview.health.failed.is_none());
    let abandoned = overview.backups.last().unwrap();
    assert_eq!(abandoned.problem.as_deref(), Some("interrupted"));
    for n in 0..3 {
        let id = new_id!(BackupId);
        let requested = keeper.request(id, RealClock.now(), entry("backup.create"));
        requested.await.unwrap();
        done(3 + n).await;
    }
    let files = || {
        let names = std::fs::read_dir(&place.directory).unwrap();
        let mut names: Vec<_> = names
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let mut kept = files();
    for _ in 0..100 {
        if kept.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        kept = files();
    }
    assert_eq!(kept.len(), 3, "two backups and the notes: {kept:?}");
    assert!(kept.contains(&"notes.txt".to_owned()));
    let newest = place.directory.join(&kept[1]);
    verify_backup(&newest, &keyring).await.unwrap();

    // A full disk is reported, and leaves nothing.
    has_room.store(false, Ordering::Relaxed);
    let requested = keeper.request(new_id!(BackupId), RealClock.now(), entry("backup.create"));
    requested.await.unwrap();
    let overview = done(6).await;
    assert_eq!(overview.health.failed.as_deref(), Some("disk_full"));
    assert_eq!(files(), kept);
    running.abort();
}

/// The gateway makes it before it changes the schema.
#[tokio::test]
async fn an_older_schema_is_restored_and_then_brought_up_to_date() {
    let mut newer = MIGRATIONS.to_vec();
    newer.push(Migration {
        version: MIGRATIONS.last().unwrap().version + 1,
        source: "ALTER TABLE accounts ADD COLUMN newer BIGINT NOT NULL DEFAULT 7;",
    });
    let newer: &'static [Migration] = newer.leak();
    let (directory, keyring, backend) = (Directory::new(), keyring(), Backend::sqlite());
    let (from, to) = (backend.empty().await, backend.empty().await);
    let site = installation(&from, &keyring).await;
    site.accept(genuine(&site, &keyring, b"a body")).await;
    let place = place(directory.path(), no_files());
    let (entropy, now) = (Arc::new(SystemEntropy), RealClock.now());
    let made = back_up_with(&site.store.db, keyring.clone(), entropy, &place, now, newer);
    let made = made.await.unwrap();
    let file = directory.path().join(made.file());
    // The older version of the gateway does not know what a newer one wrote, and says so.
    let unknown = crate::archive::Reader::open(&file, &keyring, &[]).await;
    assert!(matches!(
        unknown.err(),
        Some(ArchiveError::UnknownSchema(1))
    ));

    let db = to.connect().await;
    let id = new_id!(InstallationId);
    let loaded = load(&file, &db, &keyring, id, now, newer).await.unwrap();
    assert_eq!(upgrade(&db, newer).await.unwrap(), newer.len());
    assert_eq!(loaded.2.rows("messages"), 1);
    let sql = "SELECT newer FROM accounts";
    let rows = db.read().await.unwrap().rows(sql, &[]).await.unwrap();
    assert_eq!(rows[0].int("newer").unwrap(), 7);

    // The record comes once the new schema is there.
    site.store.note_upgrade(made).await.unwrap();
    assert_eq!(
        site.count("backups WHERE cause = 'upgrade' AND state = 'done'")
            .await,
        1
    );
}

macro_rules! pairs {
    ($($name:ident,)+) => {
        mod sqlite {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                let backend = super::Backend::sqlite();
                super::$name(&backend, &backend).await;
            })+
        }

        /// A backup of each database, restored into the next one, so that each is written and read.
        #[cfg(feature = "containers")]
        mod containers {
            use super::Backend;

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn around_the_three_databases() {
                let all = [Backend::sqlite(), Backend::postgres().await, Backend::mysql().await];
                for n in 0..3 {
                    $(println!("{} from {n}", stringify!($name));
                    super::$name(&all[n], &all[(n + 1) % 3]).await;)+
                }
            }
        }
    };
}

pairs! {
    a_backup_under_load_restores_everything_and_sends_nothing,
    restored_mail_can_be_cancelled,
}
