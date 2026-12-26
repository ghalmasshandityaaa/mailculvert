//! Moving everything to another database, for each pair of the three.

use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use mailculvert_app::{
    admin::AdminStore as _,
    ports::{
        AcceptRequest, Accepted, ClaimRequest, Clock, DispatchStore as _, LeaseError, LeaseRequest,
        ReleaseJob, SealedPayload, StoreError, SubmissionStore as _, TestStatus,
    },
    storage::{Address, MoveError, MoveState, NewMove, StorageMoves as _},
};
use mailculvert_crypto::{BodyContext, Keyring, Secret};
use mailculvert_domain::{
    id::*,
    permission::Principal,
    quota::{LimitOwner, Period, Unit},
    state::{JobState, RecipientOutcome},
    submission::MessageClass,
    time::Timestamp,
};
use tokio::time::sleep;

use super::support::{
    Backend, Database, Directory, NOW, Site, add_limit, add_site, entry, keyring, new_id, open,
    request,
};
use crate::{
    AuditCheck, Connect, ConnectError, Db, Located, Mover, MoverConfig, ReadBody, Role, Store,
    catalog::{Catalog, Kind, OWN},
    copy::{self, Copier},
    dialect::{Arg, args},
    locate, undo_switch,
};

/// The real time, because moves have leases.
pub struct RealClock;

impl Clock for RealClock {
    fn now(&self) -> Timestamp {
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        Timestamp::from_micros(0).plus(since.unwrap())
    }
}

pub async fn connect_url(url: &str) -> Result<Db, StoreError> {
    match url.split_once("://").unwrap() {
        ("sqlite", path) => Db::sqlite(Path::new(path)).await,
        ("mysql", _) => Db::mysql(url, 8).await,
        _ => Db::postgres(url, 8).await,
    }
}

pub fn connect() -> Connect {
    Arc::new(|address| {
        let Address::Url(url) = address else {
            panic!("only URLs here");
        };
        let url = url.expose().clone();
        Box::pin(async move {
            let db = connect_url(&url).await;
            db.map_err(|_| ConnectError::new("the database does not answer"))
        })
    })
}

pub fn address(url: &str) -> Address {
    Address::Url(Secret::new(url.to_owned()))
}

pub fn config() -> MoverConfig {
    MoverConfig {
        poll: Duration::from_millis(20),
        lease: Duration::from_secs(5),
        refresh: Duration::from_secs(5),
        drain: Duration::from_secs(20),
        settings: Default::default(),
    }
}

pub fn no_files() -> ReadBody {
    Arc::new(|_| Box::pin(async { Ok(None) }))
}

pub fn mover(store: &Store, url: &str, connect: Connect, bodies: ReadBody) -> Mover {
    Mover::new(
        store.clone(),
        new_id!(InstanceId),
        address(url),
        true,
        connect,
        bodies,
        Arc::new(RealClock),
        config(),
    )
}

pub fn new_move(url: &str) -> NewMove {
    NewMove {
        id: new_id!(MoveId),
        target: address(url),
        started_by: Principal::User(new_id!(UserId)),
        now: RealClock.now(),
    }
}

/// A request whose body can be opened again.
pub fn genuine(site: &Site, keyring: &Keyring, body: &[u8]) -> AcceptRequest {
    let mut parts = site.parts(2);
    parts.received_at = RealClock.now();
    let mut request = request(parts);
    let context = BodyContext {
        payload: request.payload.id,
        workspace: site.tenant.workspace,
        project: site.tenant.project,
    };
    let mut sealer = keyring.body_sealer(&context).unwrap();
    assert_eq!(sealer.push(body), body.len());
    let (frame, sealed) = sealer.finish().unwrap();
    request.payload = SealedPayload {
        id: request.payload.id,
        inline: Some(Bytes::from(frame)),
        wrapped_key: sealed.wrapped_key.into(),
        key_version: sealed.key_version,
        ciphertext_sha256: sealed.ciphertext_sha256,
        plain_size: sealed.plain_size,
    };
    request
}

/// One installation in an empty database.
pub async fn installation(database: &Database<'_>, keyring: &Arc<Keyring>) -> Site {
    let db = database.connect().await;
    db.migrate(NOW).await.unwrap();
    db.found(new_id!(InstallationId)).await.unwrap();
    let site = add_site(&open(db, keyring).await).await;
    let owner = LimitOwner::Account(site.account);
    add_limit(
        &site.store,
        owner,
        Unit::Recipients,
        1_000_000,
        Period::Hour,
    )
    .await;
    site
}

async fn start_again(url: &str, keyring: &Arc<Keyring>) -> (Store, bool) {
    let db = connect_url(url).await.unwrap();
    let found = locate(db, address(url), keyring, &connect(), RealClock.now()).await;
    let Located { db, is_first, .. } = found.unwrap();
    db.migrate(RealClock.now()).await.unwrap();
    (open(db, keyring).await, is_first)
}

fn at_store(site: &Site, store: &Store) -> Site {
    Site {
        store: store.clone(),
        ..site.clone()
    }
}

// Copy ------------------------------------------------------------------------------------------

/// Fills every table of the schema with rows, whatever tables there are, then copies and compares them. A
/// table that the copy does not know is empty in the target.
pub async fn every_table_is_copied(from: &Backend, to: &Backend) {
    let (from, to) = (from.empty().await, to.empty().await);
    let (source, target) = (from.connect().await, to.connect().await);
    source.migrate(NOW).await.unwrap();
    target.migrate(NOW).await.unwrap();
    let catalog = Catalog::current().await.unwrap();
    let keys = fill(&source, catalog).await;

    let mut copier = Copier::new(source.clone(), target.clone(), catalog, no_files());
    copier.round(false, &|_| {}).await.unwrap();
    equal(&source, &target).await;

    // Changed, added and removed rows, in a table with one key column and in one with several.
    let mut tx = source.begin().await.unwrap();
    for sql in [
        "UPDATE recipients SET state = 'changed' WHERE position = 1",
        "DELETE FROM idempotency_records",
        "UPDATE quota_buckets SET consumed = consumed + 5",
        "DELETE FROM attempt_recipients",
        "INSERT INTO selection_cursors (policy_id, pool_id, cursor_state) VALUES ('', 'z', 'x'), ('zz', '', 'y')",
    ] {
        assert!(tx.execute(sql, &[]).await.unwrap() > 0, "{sql}");
    }
    tx.commit().await.unwrap();
    copier.round(true, &|_| {}).await.unwrap();
    equal(&source, &target).await;
    assert_eq!(
        copy::tally(&source, catalog).await.unwrap(),
        copy::tally(&target, catalog).await.unwrap()
    );
    assert!(keys > 0);

    copy::clear_retired(&target.fenced(1), catalog)
        .await
        .unwrap();
    for table in &catalog.tables {
        let sql = format!("SELECT COUNT(*) AS n FROM {}", table.name);
        let rows = target.read().await.unwrap().rows(sql, &[]).await.unwrap();
        assert_eq!(rows[0].int("n").unwrap(), 0, "{}", table.name);
    }
}

async fn equal(source: &Db, target: &Db) {
    // Asked of the database, not of the catalog.
    let mut tx = source.read().await.unwrap();
    let sql = match source.dialect() {
        crate::dialect::Dialect::Sqlite => {
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        }
        crate::dialect::Dialect::Postgres => {
            "SELECT CAST(table_name AS TEXT) AS name FROM information_schema.tables
             WHERE table_schema = current_schema()"
        }
        crate::dialect::Dialect::MySql => {
            "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = DATABASE()"
        }
    };
    let names = tx.rows(sql, &[]).await.unwrap();
    let catalog = Catalog::current().await.unwrap();
    let mut other = target.read().await.unwrap();
    for name in names.iter().map(|row| row.text("name").unwrap()) {
        if OWN.contains(&name) || ["schema_migrations", "storage_moves"].contains(&name) {
            continue;
        }
        let table = catalog.tables.iter().find(|table| table.name == name);
        let table = table.unwrap_or_else(|| panic!("{name} is not copied"));
        let all = async |tx| {
            let found = copy::read(tx, table, (None, None), None).await.unwrap();
            found.rows
        };
        let (mine, theirs) = (all(&mut tx).await, all(&mut other).await);
        assert!(mine.bytes == theirs.bytes, "{name} differs");
    }
}

/// Two or more rows in every table that does not have its rows from the migration.
async fn fill(db: &Db, catalog: &Catalog) -> usize {
    use sqlx::{Connection as _, Row as _};
    // The parents by column, from the same schema in memory.
    let mut memory = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .unwrap();
    for migration in crate::migrate::MIGRATIONS {
        for sql in crate::dialect::Dialect::Sqlite.ddl(migration.source) {
            let sql = crate::dialect::Dialect::Sqlite.render(sql.into());
            sqlx::raw_sql(sql).execute(&mut memory).await.unwrap();
        }
    }
    let payload = |n: i64| PayloadId::new(NOW, [n as u8; 10]).to_string();
    let mut filled = 0;
    let mut tx = db.begin().await.unwrap();
    for table in &catalog.tables {
        let count = format!("SELECT COUNT(*) AS n FROM {}", table.name);
        let has_rows = tx.rows(count, &[]).await.unwrap()[0].int("n").unwrap() > 0;
        if has_rows {
            continue;
        }
        let sql = "SELECT \"from\", \"table\" FROM pragma_foreign_key_list(?)";
        let parents = sqlx::query(sql).bind(&table.name).fetch_all(&mut memory);
        let parents: BTreeMap<String, String> = parents
            .await
            .unwrap()
            .iter()
            .map(|row| (row.get(0), row.get(1)))
            .collect();
        for n in 1..=3_i64 {
            let texts: Vec<String> = table
                .columns
                .iter()
                .map(|column| match parents.get(&column.name) {
                    Some(parent) if parent == "payloads" => payload(n),
                    Some(parent) => format!("{parent}.id.{n}"),
                    None if table.is_payloads() && column.name == "id" => payload(n),
                    // Umlauts, quotes and the longest characters of UTF-8 in whatever is not a key.
                    None if column.name == "id" => format!("{}.id.{n}", table.name),
                    None => format!("ü'\"\\ \u{1f4e8} {}.{n}", column.name),
                })
                .collect();
            let bytes: Vec<u8> = (0..=255).chain([n as u8]).collect();
            let hash = [n as u8; 32];
            let cells: Vec<Arg<'_>> = table
                .columns
                .iter()
                .zip(&texts)
                .map(|(column, text)| match column.kind {
                    // Deleted, so that no body is expected.
                    Kind::Int if column.name == "deleted_at" => Arg::from(n),
                    Kind::Int if table.key.len() > 1 => Arg::from(n),
                    Kind::Int => Arg::from(if n == 3 { i64::MAX - 1 } else { n }),
                    Kind::Text => Arg::from(text),
                    Kind::Bytes if column.name.ends_with("sha256") => Arg::from(&hash[..]),
                    Kind::Bytes => Arg::from(&bytes),
                })
                .collect();
            let mut encoded = crate::catalog::Rows::default();
            for cell in &cells {
                crate::catalog::encode(cell, &mut encoded.bytes).unwrap();
            }
            copy::write(&mut tx, table, [&encoded.bytes[..]], false)
                .await
                .unwrap_or_else(|fault| panic!("{}: {fault:?}", table.name));
        }
        filled += 1;
    }
    tx.commit().await.unwrap();
    filled
}

// Moves -----------------------------------------------------------------------------------------

/// What the outside world saw: what was accepted, and how often each message was sent.
#[derive(Default)]
struct World {
    accepted: Mutex<Vec<MessageId>>,
    sent: Mutex<HashMap<MessageId, u32>>,
    refused: AtomicU64,
    stop: AtomicBool,
    site: tokio::sync::RwLock<Option<Site>>,
}

impl World {
    async fn site(&self) -> Site {
        self.site.read().await.clone().unwrap()
    }

    async fn submit(self: Arc<Self>, keyring: Arc<Keyring>) {
        while !self.stop.load(Ordering::Relaxed) {
            let site = self.site().await;
            let request = genuine(&site, &keyring, b"a body for the move");
            let id = request.message_id;
            match site.store.accept(request).await {
                Ok(Accepted::Created { .. }) => self.accepted.lock().unwrap().push(id),
                Ok(other) => panic!("{other:?}"),
                Err(StoreError::Paused | StoreError::Retired) => {
                    self.refused.fetch_add(1, Ordering::Relaxed);
                    sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("{error:?}"),
            }
            sleep(Duration::from_millis(3)).await;
        }
    }

    async fn deliver(self: Arc<Self>, owner: InstanceId) {
        let mut idle = 0;
        while idle < 50 {
            let site = self.site().await;
            let now = RealClock.now();
            let claim = ClaimRequest {
                lease: LeaseRequest {
                    owner,
                    until: now.plus(Duration::from_secs(60)),
                },
                now,
                quota: vec![(MessageClass::Transactional, 4)],
            };
            let jobs = match site.store.claim(claim).await {
                Ok(jobs) => jobs,
                Err(StoreError::Paused | StoreError::Retired) => Vec::new(),
                Err(error) => panic!("{error:?}"),
            };
            if jobs.is_empty() {
                idle += usize::from(self.stop.load(Ordering::Relaxed));
                sleep(Duration::from_millis(5)).await;
            }
            for job in jobs {
                let started = site.start(&job, now).await;
                let committed = site.store.mark_committing(job.lease, started.attempt, now);
                committed.await.unwrap();
                *self.sent.lock().unwrap().entry(job.message_id).or_default() += 1;
                sleep(Duration::from_millis(3)).await;
                let outcomes = vec![RecipientOutcome::Accepted; started.recipients.len()];
                let settled = started.settlement(&outcomes, RealClock.now());
                site.store.settle_attempt(settled).await.unwrap();
                let release = ReleaseJob {
                    lease: job.lease,
                    state: JobState::Done,
                    reason: None,
                    run_at: now,
                    failed_attempts: 0,
                    recipients: Vec::new(),
                    now: RealClock.now(),
                };
                site.store.release(release).await.unwrap();
            }
        }
    }
}

pub async fn a_move_under_load_loses_and_repeats_nothing(from: &Backend, to: &Backend) {
    let (from, to) = (from.empty().await, to.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    for _ in 0..50 {
        site.accept(genuine(&site, &keyring, b"before")).await;
    }
    let before = site.count("messages").await;
    let world = Arc::new(World::default());
    *world.site.write().await = Some(site.clone());
    let submitters: Vec<_> = (0..3)
        .map(|_| tokio::spawn(Arc::clone(&world).submit(Arc::clone(&keyring))))
        .collect();
    // The pause does not begin while a dead instance has jobs, so this one shows that it lives.
    let owner = new_id!(InstanceId);
    let instance = site.store.register(owner, RealClock.now()).await.unwrap();
    let beat = tokio::spawn(async move {
        while instance.heartbeat(RealClock.now()).await.is_ok() {
            sleep(Duration::from_secs(1)).await;
        }
    });
    let workers: Vec<_> = (0..3)
        .map(|_| tokio::spawn(Arc::clone(&world).deliver(owner)))
        .collect();

    let mover = mover(&site.store, &from.url(), connect(), no_files());
    let running = tokio::spawn({
        let mover = mover.clone();
        async move { mover.run().await }
    });
    let new = new_move(&to.url());
    let id = new.id;
    mover.begin(new, entry("test.move")).await.unwrap();
    let second = mover.begin(new_move(&to.url()), entry("test.move")).await;
    assert!(
        matches!(second, Err(MoveError::WrongState)),
        "one at a time"
    );
    let record = eventually("the copy", async || {
        let status = mover.status().await.unwrap();
        assert_ne!(status.moves[0].state, MoveState::Failed, "{status:?}");
        (status.moves[0].state == MoveState::Ready).then(|| status.moves[0].clone())
    })
    .await;
    assert!(record.pause_expected.unwrap() > Duration::ZERO);
    assert!(!record.target.contains("root"), "{}", record.target);
    mover
        .confirm(id, RealClock.now(), entry("test.switch"))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(60), running)
        .await
        .unwrap()
        .unwrap();

    beat.abort();
    // The old process is still there, with its connections.
    fenced(&site, &keyring).await;
    let (store, is_first) = start_again(&from.url(), &keyring).await;
    assert!(!is_first);
    let site = at_store(&site, &store);
    *world.site.write().await = Some(site.clone());
    sleep(Duration::from_millis(500)).await;
    world.stop.store(true, Ordering::Relaxed);
    for task in submitters.into_iter().chain(workers) {
        task.await.unwrap();
    }

    let accepted = world.accepted.lock().unwrap().clone();
    let sent = world.sent.lock().unwrap().clone();
    println!(
        "{} accepted, {} refused in the pause",
        accepted.len(),
        world.refused.load(Ordering::Relaxed)
    );
    let stored = site.count("messages").await;
    assert_eq!(stored, before + accepted.len() as i64);
    assert_eq!(sent.len() as i64, stored, "every message was sent");
    assert!(sent.values().all(|times| *times == 1), "sent twice");
    assert!(accepted.iter().all(|id| sent.contains_key(id)));
    assert_eq!(site.count("jobs WHERE state = 'done'").await, stored);
    site.assert_quota_sums().await;
    let consumed = site.rows("SELECT consumed FROM quota_buckets", &[]).await;
    let consumed: i64 = consumed
        .iter()
        .map(|row| row.int("consumed").unwrap())
        .sum();
    assert_eq!(consumed, stored * 2, "two recipients each");
    let chain = store.verify_audit().await.unwrap();
    assert!(matches!(chain, AuditCheck::Intact { .. }), "{chain:?}");
    let last = mover_status(&store, &to.url()).await;
    assert_eq!(last.state, MoveState::Done);
    assert!(last.pause.unwrap() < Duration::from_secs(20));
    assert_eq!(
        last.report.as_ref().unwrap()["bodies_missing"],
        0,
        "{last:?}"
    );
}

pub async fn mover_status(store: &Store, url: &str) -> mailculvert_app::storage::MoveRecord {
    let mover = mover(store, url, connect(), no_files());
    mover.status().await.unwrap().moves[0].clone()
}

/// A process that is still attached to the old database can do nothing there.
async fn fenced(old: &Site, keyring: &Keyring) {
    let accepted = old.store.accept(genuine(old, keyring, b"late")).await;
    assert!(matches!(accepted, Err(StoreError::Retired)), "{accepted:?}");
    let claim = ClaimRequest {
        lease: super::support::lease_until(60),
        now: RealClock.now(),
        quota: vec![(MessageClass::Transactional, 1)],
    };
    let claimed = old.store.claim(claim).await;
    assert!(matches!(claimed, Err(StoreError::Retired)), "{claimed:?}");
    let job = new_id!(JobId);
    let release = ReleaseJob {
        lease: mailculvert_app::ports::Lease { job, fence: 1 },
        state: JobState::Done,
        reason: None,
        run_at: NOW,
        failed_attempts: 0,
        recipients: Vec::new(),
        now: NOW,
    };
    for written in [
        old.store.release(release).await,
        old.store
            .mark_committing(
                mailculvert_app::ports::Lease { job, fence: 1 },
                new_id!(AttemptId),
                NOW,
            )
            .await,
    ] {
        let is_retired = matches!(written, Err(LeaseError::Store(StoreError::Retired)));
        assert!(is_retired, "{written:?}");
    }
    assert!(old.store.record(vec![entry("late")]).await.is_err());
}

async fn eventually<T>(what: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
    for _ in 0..3000 {
        if let Some(found) = check().await {
            return found;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("gave up waiting for {what}");
}

/// Runs one move to its end, whatever that is.
async fn move_to(mover: &Mover, url: &str) -> MoveId {
    let new = new_move(url);
    let id = new.id;
    mover.begin(new, entry("test.move")).await.unwrap();
    let confirmed = mover.confirm(id, RealClock.now(), entry("test.switch"));
    confirmed.await.unwrap();
    id
}

/// Forth, back, and forth again, with new mail in between; then the old copy is deleted.
pub async fn moving_back_is_a_move_and_the_source_is_kept(from: &Backend, to: &Backend) {
    let (from, to) = (from.empty().await, to.empty().await);
    let keyring = keyring();
    let mut site = installation(&from, &keyring).await;
    let mut urls = [from.url(), to.url()];
    let mut messages = 0;
    for turn in 0..3 {
        site.accept(genuine(&site, &keyring, b"between")).await;
        messages += 1;
        let mover = mover(&site.store, &urls[0], connect(), no_files());
        let id = move_to(&mover, &urls[1]).await;
        mover.run().await;
        let (store, _) = start_again(&from.url(), &keyring).await;
        site = at_store(&site, &store);
        assert_eq!(site.count("messages").await, messages, "turn {turn}");
        urls.swap(0, 1);

        // The database it left is complete and closed.
        let old = connect_url(&urls[1]).await.unwrap();
        assert_eq!(old.role().await.unwrap().unwrap().role, Role::Retired);
        let refused = Store::open(
            old.clone(),
            keyring.clone(),
            Arc::new(super::support::SystemEntropy),
        );
        assert!(matches!(refused.await.err(), Some(StoreError::Retired)));
        let mut tx = old.read().await.unwrap();
        let kept = tx.rows("SELECT id FROM messages", &[]).await.unwrap();
        assert_eq!(kept.len() as i64, messages);
        drop(tx);
        // Nothing takes a switch back once a gateway may have used the new database.
        let undone = undo_switch(&old, &site.store.db, RealClock.now()).await;
        assert!(!undone.unwrap());

        if turn == 2 {
            let mover = self::mover(&store, &urls[0], connect(), no_files());
            let audit = entry("test.delete");
            mover
                .delete_previous(id, RealClock.now(), audit)
                .await
                .unwrap();
            let mut tx = old.read().await.unwrap();
            assert!(
                tx.rows("SELECT id FROM messages", &[])
                    .await
                    .unwrap()
                    .is_empty()
            );
            drop(tx);
            let again = mover.delete_previous(id, RealClock.now(), entry("test.delete"));
            assert!(matches!(again.await, Err(MoveError::NotFound)));
            // It still leads to the database in use.
            let first = connect_url(&from.url()).await.unwrap();
            let found = locate(first, address(&from.url()), &keyring, &connect(), NOW).await;
            assert_eq!(
                found.unwrap().address.to_string(),
                address(&to.url()).to_string()
            );
        }
        old.close().await;
    }
}

pub async fn a_target_that_does_not_fit_is_refused(from: &Backend, to: &Backend) {
    let (from, to) = (from.empty().await, to.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let mover = mover(&site.store, &from.url(), connect(), no_files());
    let steps = mover.check(&address(&to.url())).await;
    let failed = steps.iter().find(|step| step.status != TestStatus::Passed);
    assert!(failed.is_none(), "{steps:?}");
    assert!(steps.len() >= 5, "{steps:?}");

    // The check leaves nothing behind, or this would not be empty.
    let steps = mover.check(&address(&to.url())).await;
    assert_eq!(steps[1].detail, "The database is empty.");
    let same = mover.check(&address(&from.url())).await;
    assert_eq!(same[0].detail, "This is the database in use.");

    let other = installation(&to, &keyring).await;
    let steps = mover.check(&address(&to.url())).await;
    let last = steps.last().unwrap();
    assert_eq!((last.name, last.status), ("content", TestStatus::Failed));
    let begun = mover.begin(new_move(&to.url()), entry("test.move")).await;
    assert!(matches!(begun, Err(MoveError::Unsuitable(_))));
    assert_eq!(site.count("storage_moves").await, 0);
    assert_eq!(other.count("accounts").await, 1);
}

/// The target goes away in the middle. The source stays in use and takes mail again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_target_leaves_the_source_in_use() {
    let backend = Backend::sqlite();
    let (from, to) = (backend.empty().await, backend.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    site.accept(genuine(&site, &keyring, b"before")).await;
    let reachable = Arc::new(AtomicBool::new(true));
    let connect: Connect = {
        let (reachable, connect) = (Arc::clone(&reachable), connect());
        Arc::new(move |address| {
            if reachable.load(Ordering::Relaxed) {
                connect(address)
            } else {
                Box::pin(async { Err(ConnectError::new("the database does not answer")) })
            }
        })
    };
    let mover = mover(&site.store, &from.url(), connect, no_files());
    let id = {
        let new = new_move(&to.url());
        let id = new.id;
        mover.begin(new, entry("test.move")).await.unwrap();
        id
    };
    reachable.store(false, Ordering::Relaxed);
    let running = tokio::spawn({
        let mover = mover.clone();
        async move { mover.run().await }
    });
    let failed = eventually("the failure", async || {
        let record = mover.status().await.unwrap().moves[0].clone();
        (!record.state.is_active()).then_some(record)
    })
    .await;
    assert_eq!(failed.state, MoveState::Failed);
    assert_eq!(failed.problem.as_deref(), Some("target_unavailable"));
    site.accept(genuine(&site, &keyring, b"after")).await;

    // The same target works later, with what an earlier try left there.
    reachable.store(true, Ordering::Relaxed);
    let again = move_to(&mover, &to.url()).await;
    assert_ne!(again, id);
    running.await.unwrap();
    let (store, _) = start_again(&from.url(), &keyring).await;
    assert_eq!(at_store(&site, &store).count("messages").await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_move_and_a_busy_queue_open_the_gate_again() {
    let backend = Backend::sqlite();
    let (from, to) = (backend.empty().await, backend.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let mut leased = genuine(&site, &keyring, b"on its way");
    let owner = new_id!(InstanceId);
    // One that lives: a pause does not even begin for the jobs of one that died.
    let instance = site.store.register(owner, RealClock.now());
    let _instance = instance.await.unwrap();
    leased.lease = Some(LeaseRequest {
        owner,
        until: RealClock.now().plus(Duration::from_secs(600)),
    });
    site.accept(leased).await;
    let config = MoverConfig {
        drain: Duration::from_millis(200),
        ..config()
    };
    let mover = Mover::new(
        site.store.clone(),
        new_id!(InstanceId),
        address(&from.url()),
        true,
        connect(),
        no_files(),
        Arc::new(RealClock),
        config,
    );
    let running = tokio::spawn({
        let mover = mover.clone();
        async move { mover.run().await }
    });
    let id = move_to(&mover, &to.url()).await;
    let record = eventually("the pause to be given up", async || {
        let record = mover.status().await.unwrap().moves[0].clone();
        (record.problem.as_deref() == Some("still_sending")).then_some(record)
    })
    .await;
    assert!(
        record.state.is_active() && record.confirmed_at.is_none(),
        "{record:?}"
    );
    site.accept(genuine(&site, &keyring, b"mail flows")).await;

    let cancelled = mover.cancel(id, RealClock.now(), entry("test.cancel"));
    cancelled.await.unwrap();
    eventually("the end", async || {
        let state = mover.status().await.unwrap().moves[0].state;
        (state == MoveState::Cancelled).then_some(())
    })
    .await;
    site.accept(genuine(&site, &keyring, b"still")).await;
    assert!(!running.is_finished());
    running.abort();
}

async fn with_an_abandoned_job(
    lease: Duration,
    config: MoverConfig,
) -> (Backend, Site, Mover, tokio::task::JoinHandle<()>, String) {
    let backend = Backend::sqlite();
    let (from, to) = (backend.empty().await, backend.empty().await);
    let (from_url, to_url) = (from.url(), to.url());
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let mut leased = genuine(&site, &keyring, b"nobody has it");
    leased.lease = Some(LeaseRequest {
        owner: new_id!(InstanceId),
        until: RealClock.now().plus(lease),
    });
    site.accept(leased).await;
    let mover = Mover::new(
        site.store.clone(),
        new_id!(InstanceId),
        address(&from_url),
        true,
        connect(),
        no_files(),
        Arc::new(RealClock),
        config,
    );
    let running = tokio::spawn({
        let mover = mover.clone();
        async move { mover.run().await }
    });
    move_to(&mover, &to_url).await;
    drop((from, to));
    (backend, site, mover, running, to_url)
}

/// The mover ends the lease itself, because nothing else here does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_job_of_a_dead_instance_is_recovered_before_the_switch() {
    let lease = Duration::from_secs(2);
    let (_backend, _, _, running, to) = with_an_abandoned_job(lease, config()).await;
    let ended = tokio::time::timeout(Duration::from_secs(20), running).await;
    ended.expect("the switch").unwrap();
    let db = connect_url(&to).await.unwrap();
    let mut tx = db.read().await.unwrap();
    let sql = "SELECT state FROM jobs";
    let rows = tx.rows(sql, &[]).await.unwrap();
    assert_eq!(rows[0].text("state").unwrap(), "queued");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_switch_does_not_wait_for_ever_and_says_why() {
    let config = MoverConfig {
        drain: Duration::from_millis(300),
        ..config()
    };
    let lease = Duration::from_secs(600);
    let (_backend, site, mover, running, _) = with_an_abandoned_job(lease, config).await;
    let record = eventually("the switch to be given up", async || {
        let record = mover.status().await.unwrap().moves[0].clone();
        let given_up = record.confirmed_at.is_none() && record.problem.is_some();
        given_up.then_some(record)
    })
    .await;
    assert_eq!(record.problem.as_deref(), Some("abandoned_jobs"));
    assert_eq!(record.state, MoveState::Ready);
    assert!(record.pause_started_at.is_none(), "there was no pause");
    assert!(!running.is_finished());
    let role = site.store.db.role().await.unwrap().unwrap();
    assert_eq!(role.role, Role::Active);
    running.abort();
}

/// Comparing a large database takes longer than its copy stays fresh. The switch must happen all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_that_is_never_fresh_still_switches() {
    let backend = Backend::sqlite();
    let (from, to) = (backend.empty().await, backend.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let config = MoverConfig {
        refresh: Duration::ZERO,
        ..config()
    };
    let mover = Mover::new(
        site.store.clone(),
        new_id!(InstanceId),
        address(&from.url()),
        true,
        connect(),
        no_files(),
        Arc::new(RealClock),
        config,
    );
    let running = tokio::spawn({
        let mover = mover.clone();
        async move { mover.run().await }
    });
    move_to(&mover, &to.url()).await;
    let ended = tokio::time::timeout(Duration::from_secs(20), running).await;
    ended.expect("the switch").unwrap();
}

/// A body from a file goes into the target, and one that is damaged is counted and not invented.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_from_files_move_into_the_database() {
    let backend = Backend::sqlite();
    let (from, to) = (backend.empty().await, backend.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    let files = Arc::new(Mutex::new(HashMap::new()));
    let mut ids = Vec::new();
    for n in 0..3 {
        let mut request = genuine(&site, &keyring, b"a large body");
        let mut body = request.payload.inline.take().unwrap().to_vec();
        if n == 1 {
            body[10] ^= 1;
        }
        if n < 2 {
            files.lock().unwrap().insert(request.payload.id, body);
        }
        ids.push(request.payload.id);
        site.accept(request).await;
    }
    let read: ReadBody = {
        let files = Arc::clone(&files);
        Arc::new(move |id| {
            let found = files.lock().unwrap().get(&id).cloned();
            Box::pin(async move { Ok(found) })
        })
    };
    let mover = mover(&site.store, &from.url(), connect(), read);
    move_to(&mover, &to.url()).await;
    mover.run().await;
    let (store, _) = start_again(&from.url(), &keyring).await;
    let moved = at_store(&site, &store);
    let row = &moved
        .rows(
            "SELECT location, body_enc FROM payloads WHERE id = ?",
            &args![ids[0]],
        )
        .await[0];
    assert_eq!(row.text("location").unwrap(), "inline");
    assert_eq!(
        row.bytes("body_enc").unwrap(),
        files.lock().unwrap()[&ids[0]]
    );
    assert_eq!(moved.count("payloads WHERE body_enc IS NULL").await, 2);
    let last = mover_status(&store, &to.url()).await;
    assert_eq!(last.report.unwrap()["bodies_missing"], 2);
}

#[tokio::test]
async fn an_unfinished_copy_is_never_served() {
    let backend = Backend::sqlite();
    let keyring = keyring();
    let database = backend.empty().await;
    let db = database.connect().await;
    db.migrate(NOW).await.unwrap();
    db.found(new_id!(InstallationId)).await.unwrap();
    let mut tx = db.begin().await.unwrap();
    tx.execute("UPDATE storage_role SET role = 'copy'", &[])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let found = locate(db, address(&database.url()), &keyring, &connect(), NOW).await;
    assert!(matches!(
        found.err(),
        Some(crate::LocateError::Unfinished(_))
    ));
}

/// Runs every case for each pair. A pair has its own containers, so that a slow one hides no other.
macro_rules! pairs {
    ($($name:ident,)+) => {
        mod sqlite {
            $(#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn $name() {
                let backend = super::Backend::sqlite();
                super::$name(&backend, &backend).await;
            })+
        }

        #[cfg(feature = "containers")]
        async fn run_pair(from: Backend, to: Backend) {
            $(println!("case {}", stringify!($name));
            $name(&from, &to).await;)+
        }
    };
}

pairs! {
    every_table_is_copied,
    a_move_under_load_loses_and_repeats_nothing,
    moving_back_is_a_move_and_the_source_is_kept,
    a_target_that_does_not_fit_is_refused,
}

#[cfg(feature = "containers")]
mod containers {
    use super::*;

    /// The disk of the target is full in the middle of the copy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_target_leaves_the_source_in_use() {
        use testcontainers::{
            ImageExt as _,
            core::{ExecCommand, Mount},
            runners::AsyncRunner as _,
        };
        let small = Mount::tmpfs_mount("/small").with_size("30m");
        let container = testcontainers_modules::postgres::Postgres::default()
            .with_tag("18")
            .with_mount(small)
            .start()
            .await
            .unwrap();
        let owned = ExecCommand::new(["chown", "postgres", "/small"]);
        let mut done = container.exec(owned).await.unwrap();
        done.stdout_to_vec().await.unwrap();
        let port = container.get_host_port_ipv4(5432).await.unwrap();
        let server = format!("postgres://postgres:postgres@127.0.0.1:{port}");
        let url = format!("{server}/postgres");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        for sql in [
            "CREATE TABLESPACE small LOCATION '/small'",
            "CREATE DATABASE small TABLESPACE small",
        ] {
            sqlx::query(sql).execute(&admin).await.unwrap();
        }

        let backend = Backend::sqlite();
        let from = backend.empty().await;
        let keyring = keyring();
        let site = installation(&from, &keyring).await;
        // The bodies are encrypted, so nothing makes them smaller.
        for _ in 0..700 {
            let body = vec![7; 60_000];
            site.accept(genuine(&site, &keyring, &body)).await;
        }
        let mover = mover(&site.store, &from.url(), connect(), no_files());
        let begun = mover.begin(new_move(&format!("{server}/small")), entry("test.move"));
        begun.await.unwrap();
        let running = tokio::spawn({
            let mover = mover.clone();
            async move { mover.run().await }
        });
        let failed = eventually("the failure", async || {
            let record = mover.status().await.unwrap().moves[0].clone();
            (!record.state.is_active()).then_some(record)
        })
        .await;
        println!("{failed:?}");
        assert_eq!(failed.state, MoveState::Failed);
        assert!(!running.is_finished());
        site.accept(genuine(&site, &keyring, b"after")).await;
        let role = site.store.db.role().await.unwrap().unwrap();
        assert_eq!(role.role, Role::Active);
        running.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_to_postgres() {
        run_pair(Backend::sqlite(), Backend::postgres().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_to_sqlite() {
        run_pair(Backend::postgres().await, Backend::sqlite()).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_to_mysql() {
        run_pair(Backend::sqlite(), Backend::mysql().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_to_sqlite() {
        run_pair(Backend::mysql().await, Backend::sqlite()).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_to_mysql() {
        run_pair(Backend::postgres().await, Backend::mysql().await).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mysql_to_postgres() {
        run_pair(Backend::mysql().await, Backend::postgres().await).await;
    }
}

// Killed --------------------------------------------------------------------------------------------

const MOVE: &str = "MAILCULVERT_TEST_MOVE";

/// Goes on with the move that is in the database, until it ends or this process is killed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "the child process of `killed_at_every_step_of_a_move`"]
async fn moving_child() {
    let Ok(place) = std::env::var(MOVE) else {
        return;
    };
    let (directory, stop_at) = place.split_once('\n').unwrap();
    let directory = Path::new(directory);
    let keyring = Keyring::open(&directory.join("keys"), Default::default()).unwrap();
    let url = format!("sqlite://{}", directory.join("from").display());
    let (store, is_first) = start_again(&url, &Arc::new(keyring)).await;
    assert!(is_first);
    super::crash::stop_after(stop_at.parse().unwrap());
    let quick = MoverConfig {
        poll: Duration::from_millis(5),
        ..config()
    };
    let mover = Mover::new(
        store,
        new_id!(InstanceId),
        address(&url),
        true,
        connect(),
        no_files(),
        Arc::new(RealClock),
        quick,
    );
    mover.run().await;
    super::crash::say("end");
}

/// Kills the process at every write, commit and state of the move. After each, exactly one database is in
/// use, nothing is lost, and the move goes on to its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn killed_at_every_step_of_a_move() {
    let backend = Backend::sqlite();
    let root = Directory::new();
    let template = root.path().join("template");
    std::fs::create_dir(&template).unwrap();
    let to_url = |directory: &Path| format!("sqlite://{}", directory.join("to").display());
    let keys = Keyring::create(
        &template.join("keys"),
        mailculvert_crypto::NoEncryptedData::attest(0).unwrap(),
    );
    let keyring = Arc::new(keys.unwrap());
    drop(backend);
    {
        let db = Db::sqlite(&template.join("from")).await.unwrap();
        db.migrate(NOW).await.unwrap();
        db.found(new_id!(InstallationId)).await.unwrap();
        let site = add_site(&open(db.clone(), &keyring).await).await;
        for _ in 0..3 {
            site.accept(genuine(&site, &keyring, b"before")).await;
        }
        db.close().await;
    }
    drop(keyring);

    let next = std::sync::atomic::AtomicU32::new(1);
    let last = std::sync::atomic::AtomicU32::new(u32::MAX);
    let outcomes = Mutex::new(BTreeMap::<String, u32>::new());
    let work = async || {
        loop {
            let stop_at = next.fetch_add(1, Ordering::Relaxed);
            if stop_at > last.load(Ordering::Relaxed) {
                return;
            }
            let directory = root.path().join(format!("stop_{stop_at}"));
            std::fs::create_dir(&directory).unwrap();
            std::fs::create_dir(directory.join("keys")).unwrap();
            for file in ["from", "keys/key-1", "keys/active"] {
                std::fs::copy(template.join(file), directory.join(file)).unwrap();
            }
            private(&directory.join("keys"));
            let from = format!("sqlite://{}", directory.join("from").display());
            // The addresses are sealed, so each copy begins its own move.
            {
                let keyring = Keyring::open(&directory.join("keys"), Default::default()).unwrap();
                let (store, _) = start_again(&from, &Arc::new(keyring)).await;
                let mover = mover(&store, &from, connect(), no_files());
                move_to(&mover, &to_url(&directory)).await;
                store.db.close().await;
            }
            let argument = format!("{}\n{stop_at}", directory.display());
            let reports = tokio::task::spawn_blocking(move || {
                super::crash::run_child("tests::custody::moving_child", MOVE, &argument)
            });
            let reports = reports.await.unwrap();
            let is_done = reports.last().is_some_and(|report| report == "end");
            if is_done {
                last.fetch_min(stop_at, Ordering::Relaxed);
            }
            let outcome = resumed(&directory, &from, &to_url(&directory), stop_at).await;
            *outcomes.lock().unwrap().entry(outcome).or_default() += 1;
            std::fs::remove_dir_all(&directory).unwrap();
        }
    };
    tokio::join!(work(), work(), work(), work());
    let outcomes = outcomes.into_inner().unwrap();
    println!("{} stops: {outcomes:?}", last.load(Ordering::Relaxed));
    for state in [
        "still in the old database",
        "switched, new one not told",
        "moved",
    ] {
        assert!(outcomes.contains_key(state), "never {state}: {outcomes:?}");
    }
}

pub fn private(directory: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(directory, mode).unwrap();
}

/// Looks at what a killed process left, starts again from the configured database, and lets the move end.
async fn resumed(directory: &Path, from: &str, to: &str, stop_at: u32) -> String {
    let role = async |url: &str| {
        let db = connect_url(url).await.unwrap();
        let role = db.role().await;
        db.close().await;
        // A schema that no gateway has used yet belongs to nobody.
        let role = role
            .ok()
            .flatten()
            .filter(|role| role.installation.is_some());
        role.map(|role| role.role)
    };
    let before = (role(from).await.unwrap(), role(to).await);
    let outcome = match before {
        (Role::Active, Some(Role::Active)) => panic!("stop {stop_at}: two databases in use"),
        (Role::Active, _) => "still in the old database",
        (Role::Retired, Some(Role::Copy)) => "switched, new one not told",
        (Role::Retired, Some(Role::Active)) => "moved",
        other => panic!("stop {stop_at}: {other:?}"),
    };
    let keyring = Keyring::open(&directory.join("keys"), Default::default()).unwrap();
    let keyring = Arc::new(keyring);
    let (store, is_first) = start_again(from, &keyring).await;
    let after = (role(from).await.unwrap(), role(to).await);
    let active = [Some(after.0), after.1];
    let active = active.iter().filter(|role| **role == Some(Role::Active));
    assert_eq!(active.count(), 1, "stop {stop_at}: {after:?}");
    if is_first {
        let mover = mover(&store, from, connect(), no_files());
        tokio::time::timeout(Duration::from_secs(30), mover.run())
            .await
            .unwrap_or_else(|_| panic!("stop {stop_at}: the move does not end"));
        drop(mover);
    }
    store.db.close().await;
    drop(store);
    let (store, is_first) = start_again(from, &keyring).await;
    assert!(!is_first, "stop {stop_at}");
    let mut tx = store.db.read().await.unwrap();
    let messages = tx.rows("SELECT id FROM messages", &[]).await.unwrap();
    assert_eq!(messages.len(), 3, "stop {stop_at}");
    let gate = tx.rows("SELECT gate FROM storage_role", &[]).await.unwrap();
    assert_eq!(gate[0].text("gate").unwrap(), "open", "stop {stop_at}");
    let moves = tx
        .rows("SELECT state FROM storage_moves", &[])
        .await
        .unwrap();
    assert_eq!(moves[0].text("state").unwrap(), "done", "stop {stop_at}");
    drop(tx);
    let chain = store.verify_audit().await.unwrap();
    assert!(matches!(chain, AuditCheck::Intact { .. }), "stop {stop_at}");
    outcome.to_owned()
}

/// The switch happened, and the new database was never used: it can be taken back, also after an
/// interruption in the middle of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unused_switch_is_taken_back() {
    let backend = Backend::sqlite();
    let (from, to) = (backend.empty().await, backend.empty().await);
    let keyring = keyring();
    let site = installation(&from, &keyring).await;
    site.accept(genuine(&site, &keyring, b"before")).await;
    let mover = mover(&site.store, &from.url(), connect(), no_files());
    move_to(&mover, &to.url()).await;
    mover.run().await;
    let (old, new) = (from.connect().await, to.connect().await);
    // As if the process had ended before it told the new database.
    let mut tx = new.begin().await.unwrap();
    let sql = "UPDATE storage_role SET role = 'copy', verified = 1";
    tx.execute(sql, &[]).await.unwrap();
    tx.commit().await.unwrap();
    assert!(undo_switch(&old, &new, RealClock.now()).await.unwrap());
    drop((mover, site));
    let (store, is_first) = start_again(&from.url(), &keyring).await;
    assert!(is_first);
    assert_eq!(
        mover_status(&store, &from.url()).await.state,
        MoveState::Undone
    );
    assert!(!undo_switch(&old, &new, RealClock.now()).await.unwrap());
}
