//! The move to another database as a state machine that any process can go on with after a crash.
//!
//! | State | Mail | What happens | After a crash |
//! |---|---|---|---|
//! | `copying` | flows | the target is prepared, and rounds of [`crate::copy`] fill it | copies again what differs |
//! | `ready` | flows | the copy is refreshed until somebody starts the pause | the same |
//! | `draining` | refused | attempts end, and nobody claims a job | mail flows, and it copies again |
//! | `finishing` | refused | nothing can be written; the last round proves that both are equal | the same |
//!
//! One transaction in the old database then ends the move: the switch (see [`crate::role`]). A failure before
//! it opens the gate again. Whether it was committed is read from the old database, never assumed.
//!
//! The instance in `runner` does the work and says so every few seconds. Another one takes over when it stops
//! doing that, and raises the epoch of the target, so that the first one cannot write there any more.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use mailculvert_app::{
    identity::AuditEntry,
    ports::{BoxFuture, Clock, StoreError, TestStatus, TestStep},
    settings::LiveSettings,
    storage::{Address, MoveError, MoveRecord, Moving, NewMove, StorageMoves, StorageStatus},
};
use mailculvert_crypto::{FieldContext, Keyring, Tenant};
use mailculvert_domain::{
    id::{InstallationId, InstanceId, MoveId},
    time::Timestamp,
};
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use crate::{
    AuditCheck, ReadBody, Store,
    audit::audited,
    catalog::{Catalog, MOVES},
    copy::{self, Copier, CopyFault},
    db::{ConnectError, Db, End, transact},
    dialect::{Dialect, Row, Tx, args},
    error::Fault,
    probe::{self, Content},
    role::{Gate, Next, Role, RoleRow, next, seal_peer},
};

/// Opens the database at an address, after the checks of the egress policy.
pub type Connect = Arc<dyn Fn(&Address) -> BoxFuture<'_, Result<Db, ConnectError>> + Send + Sync>;

#[derive(Clone, Debug)]
pub struct MoverConfig {
    /// How often to look for a move and for orders.
    pub poll: Duration,
    /// How long a runner may be silent before another one takes over.
    pub lease: Duration,
    /// How often a finished copy is brought up to date while it waits for the switch.
    pub refresh: Duration,
    /// How long attempts may take to end before the pause is given up.
    pub drain: Duration,
    /// With the size of the largest body that the target has to take.
    pub settings: LiveSettings,
}

struct Inner {
    store: Store,
    instance: InstanceId,
    /// The database in use.
    here: Address,
    /// The configuration names it.
    is_configured: bool,
    connect: Connect,
    bodies: ReadBody,
    clock: Arc<dyn Clock>,
    config: MoverConfig,
}

/// Clones share everything.
#[derive(Clone)]
pub struct Mover(Arc<Inner>);

/// Why the work on a move ended.
enum Stop {
    /// Cancelled, or taken over by another instance. Whoever has it now goes on.
    Lost,
    Cancelled,
    /// A code for `storage_moves.problem`.
    Failed(&'static str),
    /// Worth another try.
    Interrupted(&'static str),
}

impl Stop {
    fn at_target(fault: &Fault) -> Self {
        match fault {
            Fault::Store(StoreError::Full) => Self::Failed("target_full"),
            Fault::Store(StoreError::Retired) => Self::Lost,
            Fault::Store(StoreError::Corrupt(_)) => Self::Failed("target_damaged"),
            Fault::Duplicate(_) => Self::Failed("target_conflict"),
            _ => Self::Interrupted("target_unavailable"),
        }
    }

    fn at_source(fault: &Fault) -> Self {
        match fault {
            Fault::Store(StoreError::Retired) | Fault::Lost => Self::Lost,
            Fault::Store(StoreError::Corrupt(_)) => Self::Failed("source_damaged"),
            Fault::Store(StoreError::Full) => Self::Failed("source_full"),
            _ => Self::Interrupted("source_unavailable"),
        }
    }
}

fn source(fault: Fault) -> Stop {
    log("source", &fault);
    Stop::at_source(&fault)
}

fn target(fault: Fault) -> Stop {
    log("target", &fault);
    Stop::at_target(&fault)
}

fn log(side: &'static str, fault: &Fault) {
    if !matches!(fault, Fault::Lost | Fault::Store(StoreError::Retired)) {
        tracing::warn!(event = "storage.move_error", side, error = ?fault);
    }
}

impl From<CopyFault> for Stop {
    fn from(fault: CopyFault) -> Self {
        match fault {
            CopyFault::Source(fault) => source(fault),
            CopyFault::Target(fault) => target(fault),
            CopyFault::Differs(table) => {
                tracing::error!(event = "storage.copy_differs", table);
                Self::Failed("copy_differs")
            }
        }
    }
}

fn address_place<'a>(column: &'static str, id: &'a MoveId) -> FieldContext<'a> {
    FieldContext {
        table: MOVES,
        column,
        row: id,
        tenant: Tenant::Instance,
    }
}

fn seal(
    keyring: &Keyring,
    column: &'static str,
    id: MoveId,
    address: &Address,
) -> Result<Vec<u8>, Fault> {
    let place = address_place(column, &id);
    Ok(keyring.seal_field(&place, address.to_bytes()?.expose())?)
}

fn open(keyring: &Keyring, column: &'static str, id: MoveId, row: &Row) -> Result<Address, Fault> {
    let plain = keyring.open_field(&address_place(column, &id), row.bytes(column)?)?;
    Ok(Address::from_bytes(plain.expose())?)
}

fn micros(value: Option<i64>) -> Option<Duration> {
    value.map(|value| Duration::from_micros(value.unsigned_abs()))
}

fn as_micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn record(row: &Row) -> Result<MoveRecord, Fault> {
    Ok(MoveRecord {
        id: row.parse("id")?,
        state: row.parse("state")?,
        source: row.text("source_label")?.to_owned(),
        target: row.text("target_label")?.to_owned(),
        started_by: row.text("started_by")?.to_owned(),
        started_at: row.time("started_at")?,
        confirmed_at: row.opt_time("confirmed_at")?,
        cancelled_at: row.opt_time("cancelled_at")?,
        switched_at: row.opt_time("switched_at")?,
        finished_at: row.opt_time("finished_at")?,
        source_deleted_at: row.opt_time("source_deleted_at")?,
        rows_total: row.number("rows_total")?,
        rows_done: row.number("rows_done")?,
        pause_expected: micros(row.opt_int("pause_expected")?),
        pause_started_at: row.opt_time("pause_started_at")?,
        pause: micros(row.opt_int("pause_micros")?),
        problem: row.opt_text("problem")?.map(str::to_owned),
        report: row
            .opt_text("report")?
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| Fault::corrupt("report"))?
            .filter(|report: &Value| *report != json!({ "target": "empty" })),
    })
}

/// The move that has not ended. There is at most one.
const ACTIVE: &str = "state IN ('copying', 'ready', 'draining', 'finishing')";
const SHOWN: i64 = 50;

/// The runner's view of the move it works on.
struct Work {
    id: MoveId,
    target: Address,
    /// Of the source.
    installation: InstallationId,
}

impl Mover {
    #[expect(
        clippy::too_many_arguments,
        reason = "called once, by the composition root"
    )]
    pub fn new(
        store: Store,
        instance: InstanceId,
        here: Address,
        is_configured: bool,
        connect: Connect,
        bodies: ReadBody,
        clock: Arc<dyn Clock>,
        config: MoverConfig,
    ) -> Self {
        Self(Arc::new(Inner {
            store,
            instance,
            here,
            is_configured,
            connect,
            bodies,
            clock,
            config,
        }))
    }

    /// Works on moves until this database is not the one in use any more, whoever replaced it.
    pub async fn run(&self) {
        loop {
            match self.0.claim().await {
                Ok(Some(work)) => {
                    if self.0.work(&work).await {
                        return;
                    }
                }
                Ok(None) => {}
                Err(Fault::Store(StoreError::Retired)) => return,
                Err(fault) => log("source", &fault),
            }
            sleep(self.0.config.poll).await;
        }
    }
}

impl Inner {
    fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// The source also while it is frozen. Every transaction checks the epoch by itself.
    fn source(&self) -> Db {
        self.store.db.unfenced()
    }

    /// Takes a move that nobody works on. Whatever pause an earlier runner left behind ends here.
    async fn claim(&self) -> Result<Option<Work>, Fault> {
        let mut tx = self.store.db.read().await?;
        if RoleRow::load(&mut tx).await?.role != Role::Active {
            return Err(StoreError::Retired.into());
        }
        let sql =
            format!("SELECT id FROM storage_moves WHERE {ACTIVE} AND (runner_until <= ? OR ?)");
        // Nobody else can be alive on SQLite.
        let alone = self.store.db.dialect() == Dialect::Sqlite;
        let now = self.now();
        // PostgreSQL has no number as a condition.
        let sql = sql.replace("OR ?", if alone { "OR 1 = 1" } else { "OR 1 = 0" });
        let found = tx.row(sql.clone(), &args![now]).await?;
        drop(tx);
        if found.is_none() {
            return Ok(None);
        }
        let db = self.source();
        transact!(db, |tx| {
            let role = self.lock_source(tx).await?;
            let Some(row) = tx.row(sql.clone(), &args![now]).await? else {
                return Ok(End::Rollback(None));
            };
            let id: MoveId = row.parse("id")?;
            if role.gate != Gate::Open {
                set_gate(tx, Gate::Open).await?;
            }
            tx.execute(
                "UPDATE storage_moves SET state = 'copying', runner = ?, runner_until = ?, runs = runs + 1,
                   pause_started_at = NULL WHERE id = ?",
                &args![self.instance, self.lease_end(), id],
            )
            .await?;
            let sql = "SELECT target_enc FROM storage_moves WHERE id = ?";
            let row = tx.row(sql, &args![id]).await?;
            let row = row.ok_or(Fault::NotFound)?;
            Ok(End::Commit(Some(Work {
                id,
                target: open(&self.store.keyring, "target_enc", id, &row)?,
                installation: role.installation.ok_or(Fault::corrupt("installation"))?,
            })))
        })
    }

    fn lease_end(&self) -> Timestamp {
        self.now().plus(self.config.lease)
    }

    /// Keeps every writer of the source out for the rest of the transaction.
    async fn lock_source(&self, tx: &mut Tx) -> Result<RoleRow, Fault> {
        let role = RoleRow::lock(tx).await?;
        self.store.db.check_epoch(tx).await?;
        Ok(role)
    }

    /// A step of this runner. Fails with `Lost` when it is not the runner any more, or the move has ended.
    async fn step(
        &self,
        id: MoveId,
        change: &'static str,
        values: &[crate::dialect::Arg<'_>],
        gate: Option<Gate>,
    ) -> Result<(), Stop> {
        let db = self.source();
        let stepped: Result<bool, Fault> = transact!(db, |tx| {
            if let Some(gate) = gate {
                self.lock_source(tx).await?;
                set_gate(tx, gate).await?;
            } else {
                self.store.db.check_epoch(tx).await?;
            }
            let sql = format!(
                "UPDATE storage_moves SET {change}, runner_until = ? WHERE id = ? AND runner = ? AND {ACTIVE}"
            );
            let mut arguments = values.to_vec();
            arguments.extend(args![self.lease_end(), id, self.instance]);
            if tx.execute(sql, &arguments).await? == 0 {
                return Err(Fault::Lost);
            }
            let sql = "SELECT cancelled_at FROM storage_moves WHERE id = ?";
            let row = tx.row(sql, &args![id]).await?.ok_or(Fault::Lost)?;
            let is_cancelled = row.opt_int("cancelled_at")?.is_some();
            Ok(if is_cancelled {
                End::Rollback(true)
            } else {
                End::Commit(false)
            })
        });
        match stepped {
            Ok(false) => Ok(()),
            Ok(true) => Err(Stop::Cancelled),
            Err(fault) => Err(source(fault)),
        }
    }

    /// Runs `work` and meanwhile shows its progress and that this runner is alive.
    async fn alive<T>(
        &self,
        id: MoveId,
        done: &AtomicU64,
        work: impl Future<Output = Result<T, Stop>>,
    ) -> Result<T, Stop> {
        let report = async {
            let every = (self.config.lease / 6).min(Duration::from_secs(2));
            let mut last = Instant::now();
            loop {
                sleep(every).await;
                let rows = i64::try_from(done.load(Ordering::Relaxed)).unwrap_or(i64::MAX);
                let sql = "rows_done = CASE WHEN rows_total < ? THEN rows_total ELSE ? END";
                match self.step(id, sql, &args![rows, rows], None).await {
                    Ok(()) => last = Instant::now(),
                    // Another runner may start when the lease is over, so this one has to end before.
                    Err(Stop::Interrupted(_)) if last.elapsed() < self.config.lease / 2 => {}
                    Err(stop) => return stop,
                }
            }
        };
        tokio::select! {
            result = work => result,
            stop = report => Err(stop),
        }
    }

    /// Returns true when the database of this process is not the one in use any more.
    async fn work(&self, work: &Work) -> bool {
        const TRIES: u32 = 5;
        let mut tries = 0;
        let stop = loop {
            match self.attempt(work).await {
                Ok(()) => return true,
                Err(Stop::Interrupted(problem)) if tries < TRIES => {
                    tries += 1;
                    tracing::warn!(event = "storage.move_interrupted", move_id = %work.id, problem, tries);
                    // Mail must not wait for the next try.
                    if self.reopen(work.id, None).await {
                        return true;
                    }
                    sleep(self.config.poll * 2_u32.pow(tries)).await;
                }
                Err(stop) => break stop,
            }
        };
        match stop {
            Stop::Lost => self.is_replaced().await,
            Stop::Cancelled => self.reopen(work.id, Some(("cancelled", None))).await,
            Stop::Failed(problem) | Stop::Interrupted(problem) => {
                tracing::error!(event = "storage.move_failed", move_id = %work.id, problem);
                self.reopen(work.id, Some(("failed", Some(problem)))).await
            }
        }
    }

    async fn is_replaced(&self) -> bool {
        let role = self.store.db.role().await;
        role.is_ok_and(|role| role.is_none_or(|role| role.role != Role::Active))
    }

    /// Ends the pause, and the move if `end` says how. Goes on until the source has answered, because only the
    /// source knows whether the switch happened. Returns true when it did.
    async fn reopen(&self, id: MoveId, end: Option<(&'static str, Option<&'static str>)>) -> bool {
        loop {
            let db = self.source();
            let reopened: Result<(), Fault> = transact!(db, |tx| {
                self.lock_source(tx).await?;
                // Another runner may be in the middle of its own pause.
                let own = "SELECT id FROM storage_moves WHERE id = ? AND runner = ?";
                if tx.row(own, &args![id, self.instance]).await?.is_none() {
                    return Ok(End::Rollback(()));
                }
                set_gate(tx, Gate::Open).await?;
                if let Some((state, problem)) = end {
                    let sql = "UPDATE storage_moves SET state = ?, problem = ?, finished_at = ?, runner = NULL
                               WHERE id = ?";
                    tx.execute(sql, &args![state, problem, self.now(), id])
                        .await?;
                } else {
                    let sql = "UPDATE storage_moves SET state = 'copying', runner_until = ?,
                                 pause_started_at = NULL WHERE id = ?";
                    tx.execute(sql, &args![self.lease_end(), id]).await?;
                }
                Ok(End::Commit(()))
            });
            match reopened {
                Ok(()) => return false,
                Err(Fault::Store(StoreError::Retired)) => return true,
                Err(fault) => log("source", &fault),
            }
            sleep(self.config.poll).await;
        }
    }

    async fn attempt(&self, work: &Work) -> Result<(), Stop> {
        let id = work.id;
        let opened = (self.connect)(&work.target).await;
        let to = opened.map_err(|error| {
            tracing::warn!(event = "storage.target_not_reached", %error);
            Stop::Interrupted("target_unavailable")
        })?;
        let result = self.fill(work, &to).await;
        if let Err(Stop::Failed(_) | Stop::Interrupted(_) | Stop::Cancelled) = &result {
            tracing::debug!(event = "storage.target_closed", move_id = %id);
        }
        to.close().await;
        result
    }

    async fn fill(&self, work: &Work, to: &Db) -> Result<(), Stop> {
        let id = work.id;
        let to = self.prepare(work, to).await?;
        let catalog = Catalog::current().await.map_err(source)?;
        let from = self.source();
        let total = copy::count(&from, catalog).await.map_err(source)?;
        let total = crate::signed(total).map_err(source)?;
        let sql = "state = 'copying', rows_total = ?, rows_done = 0, problem = NULL";
        self.step(id, sql, &args![total], None).await?;

        let mut copier = Copier::new(from, to.clone(), catalog, Arc::clone(&self.bodies));
        self.round(id, &mut copier, false).await?;
        boundary().await;
        // Catches up with what changed during the long first round.
        let mut compared = Instant::now();
        let mut changes = self.round(id, &mut copier, false).await?;
        let rehearsed = self.rehearse(id, &copier).await?;
        let rows = copier.known.rows().max(1);
        let mut rest = self.config.refresh;
        loop {
            // The pause also copies what changed last. The round before says how long that takes under this load.
            let expected = rehearsed.mul_f64(copier.known.rows() as f64 / rows as f64)
                + changes.unwrap_or_default();
            let sql = "state = 'ready', rows_done = rows_total, pause_expected = ?";
            self.step(id, sql, &args![as_micros(expected)], None)
                .await?;
            boundary().await;
            let rested = Instant::now();
            // Asks at least once in each round, however long a round takes.
            loop {
                if self.is_confirmed(id).await? && self.recovered(id).await? {
                    if compared.elapsed() > self.config.poll * 10 {
                        compared = Instant::now();
                        self.round(id, &mut copier, false).await?;
                    }
                    match self.pause(work, &to, &mut copier).await {
                        Err(Stop::Failed(STILL_SENDING)) => {}
                        ended => return ended,
                    }
                }
                if rested.elapsed() >= rest {
                    break;
                }
                sleep(self.config.poll).await;
            }
            compared = Instant::now();
            changes = self.round(id, &mut copier, false).await?;
            // Comparing everything is work for the database in use, so a quiet one is left alone for longer.
            rest = if changes.is_some() {
                self.config.refresh
            } else {
                (rest * 2).min(self.config.refresh * LONGEST_REST)
            };
            rest = rest.max(compared.elapsed() * 4);
        }
    }

    /// Waits for the jobs of an instance that died, before the pause and not in it. They stay leased for a
    /// while, and this ends the leases that are over, so that it depends on nobody else. False when it takes
    /// too long: then the switch has to be asked for again.
    async fn recovered(&self, id: MoveId) -> Result<bool, Stop> {
        let began = Instant::now();
        while self.abandoned().await? > 0 {
            if began.elapsed() > self.config.drain {
                self.step(id, "confirmed_at = NULL", &[], None).await?;
                tracing::warn!(event = "storage.switch_given_up", move_id = %id);
                return Ok(false);
            }
            let sql = "problem = 'abandoned_jobs'";
            self.step(id, sql, &[], None).await?;
            let recovered = self.store.recover(self.now(), RECOVERED_AT_ONCE).await;
            recovered.map_err(source)?;
            sleep(self.config.poll).await;
        }
        Ok(true)
    }

    /// Returns how long the changes took, if there were any.
    async fn round(
        &self,
        id: MoveId,
        copier: &mut Copier,
        frozen: bool,
    ) -> Result<Option<Duration>, Stop> {
        let done = AtomicU64::new(0);
        let progress = |rows| {
            done.fetch_add(rows, Ordering::Relaxed);
        };
        let round = async { Ok(copier.round(frozen, &progress).await?) };
        self.alive(id, &done, round).await
    }

    /// Does everything that takes time in the pause, without the pause.
    async fn rehearse(&self, id: MoveId, copier: &Copier) -> Result<Duration, Stop> {
        let began = Instant::now();
        let done = AtomicU64::new(copier.known.rows());
        let rehearse = async {
            copier.unchanged(&|_| {}).await?;
            self.compare(copier, false).await.map(|_| ())
        };
        self.alive(id, &done, rehearse).await?;
        // What follows the switch: the process starts again on the new database.
        Ok(began.elapsed() + Duration::from_secs(1))
    }

    /// Also asks for the cancellation, by a step that changes nothing.
    async fn is_confirmed(&self, id: MoveId) -> Result<bool, Stop> {
        self.step(id, "runs = runs", &[], None).await?;
        let read = async {
            let mut tx = self.store.db.read().await?;
            let sql = "SELECT confirmed_at FROM storage_moves WHERE id = ?";
            let row = tx.row(sql, &args![id]).await?.ok_or(Fault::Lost)?;
            Ok(row.opt_int("confirmed_at")?.is_some())
        };
        read.await.map_err(source)
    }

    /// Makes sure that the target has the schema and is a copy that belongs to this run.
    async fn prepare(&self, work: &Work, to: &Db) -> Result<Db, Stop> {
        // SQLite: nobody may serve this file, and nobody may start to.
        let unusable = |_| Stop::Failed("target_in_use");
        to.hold().await.map_err(unusable)?;
        let ours = Some(work.installation);
        match probe::content(to, ours).await.map_err(target)? {
            Content::Ours => {}
            Content::Empty => self.install(work, to).await?,
            // MySQL cannot undo a migration that was interrupted. The tables are ours to drop, because the
            // source says that this move began to create them in an empty database.
            Content::Foreign if self.was_empty(work.id).await? && unclaimed(to).await? => {
                drop_all(to).await.map_err(target)?;
                self.install(work, to).await?;
            }
            Content::Same => return Err(Stop::Failed("target_in_use")),
            Content::Foreign => return Err(Stop::Failed("target_not_empty")),
        }
        boundary().await;
        let migrated = to.migrate(self.now()).await;
        migrated.map_err(|error| {
            tracing::error!(event = "storage.target_not_migrated", %error);
            Stop::Failed("target_schema")
        })?;
        let label = self.here.to_string();
        let claimed = transact!(to, |tx| {
            let role = RoleRow::lock(tx).await?;
            if role.role == Role::Active || role.installation != ours {
                return Err(Fault::corrupt("storage_role changed"));
            }
            let peer = seal_peer(&self.store.keyring, &self.here)?;
            tx.execute(
                "UPDATE storage_role SET role = 'copy', gate = 'open', epoch = epoch + 1, verified = 0,
                   move_id = ?, peer_label = ?, peer_enc = ? WHERE id = 1",
                &args![work.id, &label, &peer],
            )
            .await?;
            Ok(End::Commit(role.epoch + 1))
        });
        boundary().await;
        Ok(to.fenced(claimed.map_err(target)?))
    }

    /// Creates the schema in an empty database. In between, the target must not look like a new gateway.
    async fn install(&self, work: &Work, to: &Db) -> Result<(), Stop> {
        let sql = "report = '{\"target\":\"empty\"}'";
        self.step(work.id, sql, &[], None).await?;
        boundary().await;
        let migrated = to.migrate(self.now()).await;
        migrated.map_err(|error| {
            tracing::error!(event = "storage.target_not_migrated", %error);
            Stop::Interrupted("target_schema")
        })?;
        boundary().await;
        let marked = transact!(to, |tx| {
            let sql = "UPDATE storage_role SET role = 'copy', installation = ? WHERE id = 1 AND installation IS NULL";
            tx.execute(sql, &args![work.installation]).await?;
            Ok(End::Commit(()))
        });
        marked.map_err(target)
    }

    async fn was_empty(&self, id: MoveId) -> Result<bool, Stop> {
        let read = async {
            let mut tx = self.store.db.read().await?;
            let sql = "SELECT report FROM storage_moves WHERE id = ?";
            let row = tx.row(sql, &args![id]).await?.ok_or(Fault::Lost)?;
            Ok(row.opt_text("report")?.is_some())
        };
        read.await.map_err(source)
    }

    /// From here to the switch nothing is accepted.
    async fn pause(&self, work: &Work, to: &Db, copier: &mut Copier) -> Result<(), Stop> {
        let id = work.id;
        let began = Instant::now();
        tracing::info!(event = "storage.pause_started", move_id = %id);
        let sql = "state = 'draining', pause_started_at = ?, problem = NULL";
        self.step(id, sql, &args![self.now()], Some(Gate::Draining))
            .await?;
        boundary().await;
        while self.leased().await? > 0 {
            if began.elapsed() > self.config.drain {
                let sql = "state = 'ready', confirmed_at = NULL, pause_started_at = NULL, problem = 'still_sending'";
                self.step(id, sql, &[], Some(Gate::Open)).await?;
                tracing::warn!(event = "storage.pause_given_up", move_id = %id);
                return Err(Stop::Failed(STILL_SENDING));
            }
            sleep(self.config.poll / 10).await;
            self.step(id, "runs = runs", &[], None).await?;
        }
        let drained = began.elapsed();
        // Waits for every transaction that passed the gate before.
        self.step(id, "state = 'finishing'", &[], Some(Gate::Frozen))
            .await?;
        boundary().await;
        self.round(id, copier, true).await?;
        let copied = began.elapsed();
        boundary().await;
        let done = AtomicU64::new(copier.known.rows());
        let report = self.alive(id, &done, self.compare(copier, true)).await?;
        let report = report.to_string();
        self.step(id, "report = ?", &args![&report], None).await?;
        boundary().await;

        // The history, and with it this move, which `activate` ends.
        let table = copier.catalog.tables.iter();
        let table = table.clone().find(|table| table.name == MOVES);
        let table = table.ok_or(Stop::Failed("source_damaged"))?;
        let mut history = self.store.db.read().await.map_err(source)?;
        let verified = transact!(to, |tx| {
            to.admit(tx).await?;
            copy::replace_all(&mut history, tx, table).await?;
            let sql = "UPDATE storage_role SET verified = 1 WHERE id = 1 AND role = 'copy' AND move_id = ?";
            if tx.execute(sql, &args![id]).await? == 0 {
                return Err(Fault::Lost);
            }
            Ok(End::Commit(()))
        });
        verified.map_err(target)?;
        drop(history);
        boundary().await;

        self.switch(work).await?;
        boundary().await;
        // A start of any instance does this too, when this process ends right here.
        self.activate(to).await;
        boundary().await;
        let pause = began.elapsed();
        tracing::info!(
            event = "storage.switched",
            move_id = %id,
            pause_ms = pause.as_millis(),
            drained_ms = drained.as_millis(),
            copied_ms = (copied - drained).as_millis()
        );
        Ok(())
    }

    async fn leased(&self) -> Result<i64, Stop> {
        let sql = "SELECT COUNT(*) AS n FROM jobs WHERE state = 'leased'";
        self.jobs(sql, &[]).await
    }

    /// Jobs of an instance that died. They stay leased for a while, and a pause would wait for them.
    async fn abandoned(&self) -> Result<i64, Stop> {
        let alive = self.now().as_micros() - as_micros(self.config.lease);
        let sql = "SELECT COUNT(*) AS n FROM jobs WHERE state = 'leased' AND lease_owner NOT IN
                     (SELECT id FROM instances WHERE heartbeat_at >= ?)";
        self.jobs(sql, &args![alive]).await
    }

    async fn jobs(&self, sql: &'static str, args: &[crate::dialect::Arg<'_>]) -> Result<i64, Stop> {
        let count = async {
            let mut tx = self.store.db.read().await?;
            let row = tx.row(sql, args).await?;
            row.ok_or(Fault::corrupt("jobs"))?.int("n")
        };
        count.await.map_err(source)
    }

    /// The digests have proven equality. This says it in numbers, and that the audit chain still verifies.
    async fn compare(&self, copier: &Copier, frozen: bool) -> Result<Value, Stop> {
        let (from, to) = tokio::join!(
            copy::tally(&copier.source, copier.catalog),
            copy::tally(&copier.target, copier.catalog)
        );
        let (from, to) = (from.map_err(source)?, to.map_err(target)?);
        if frozen && from != to {
            tracing::error!(event = "storage.sums_differ");
            return Err(Stop::Failed("copy_differs"));
        }
        let copied = Store {
            db: copier.target.clone(),
            keyring: Arc::clone(&self.store.keyring),
            entropy: Arc::clone(&self.store.entropy),
            last_served: Arc::default(),
        };
        let chain = copied.walk_audit().await.map_err(target)?;
        let mut is_intact = matches!(chain, AuditCheck::Intact { .. });
        if frozen && !is_intact {
            // Damage that was there before must not keep the installation where it is.
            let before = self.store.walk_audit().await.map_err(source)?;
            if before != chain {
                return Err(Stop::Failed("audit_chain"));
            }
            is_intact = false;
        }
        Ok(json!({
            "sums": from,
            "audit_intact": is_intact,
            "bodies_missing": copier.missing.len(),
        }))
    }

    async fn switch(&self, work: &Work) -> Result<(), Stop> {
        let db = self.source();
        let label = work.target.to_string();
        let switched: Result<bool, Fault> = transact!(db, |tx| {
            let role = self.lock_source(tx).await?;
            let sql = "SELECT cancelled_at FROM storage_moves WHERE id = ? AND runner = ? AND state = 'finishing'";
            let own = tx.row(sql, &args![work.id, self.instance]).await?;
            let own = own.ok_or(Fault::Lost)?;
            if own.opt_int("cancelled_at")?.is_some() {
                return Ok(End::Rollback(false));
            }
            if role.gate != Gate::Frozen {
                return Err(Fault::Lost);
            }
            let now = self.now();
            tx.execute(
                "UPDATE storage_moves SET state = 'done', switched_at = ?, finished_at = ?, runner = NULL,
                   pause_micros = ? - pause_started_at WHERE id = ?",
                &args![now, now, now, work.id],
            )
            .await?;
            let peer = seal_peer(&self.store.keyring, &work.target)?;
            tx.execute(
                "UPDATE storage_role SET role = 'retired', epoch = epoch + 1, move_id = ?, peer_label = ?,
                   peer_enc = ? WHERE id = 1",
                &args![work.id, &label, &peer],
            )
            .await?;
            Ok(End::Commit(true))
        });
        match switched {
            Ok(true) => Ok(()),
            Ok(false) => Err(Stop::Cancelled),
            // The commit may have gone through: `reopen` asks the source before anything else happens.
            Err(fault) => Err(source(fault)),
        }
    }

    async fn activate(&self, to: &Db) {
        let db = to.unfenced();
        let activated = async {
            let seen = db
                .role()
                .await?
                .ok_or(StoreError::Corrupt("storage_role"))?;
            db.activate(&seen, self.now()).await
        };
        if let Err(error) = activated.await {
            tracing::warn!(event = "storage.activation_left_to_the_start", %error);
        }
    }
}

const STILL_SENDING: &str = "still_sending";
/// How many times `refresh` a quiet database is left alone.
const LONGEST_REST: u32 = 16;
const RECOVERED_AT_ONCE: u32 = 100;

async fn set_gate(tx: &mut Tx, gate: Gate) -> Result<(), Fault> {
    let sql = "UPDATE storage_role SET gate = ? WHERE id = 1";
    tx.execute(sql, &args![gate.as_str()]).await?;
    Ok(())
}

/// No gateway and no other move has put its name into this database.
async fn unclaimed(db: &Db) -> Result<bool, Stop> {
    let role = db.role().await;
    // The row itself may be missing.
    Ok(match role {
        Ok(role) => role.is_none_or(|role| role.installation.is_none() && !role.has_peer()),
        Err(StoreError::Corrupt(_)) => true,
        Err(error) => return Err(target(error.into())),
    })
}

async fn drop_all(db: &Db) -> Result<(), Fault> {
    let catalog = Catalog::current().await?;
    let mut tx = db.begin().await?;
    let own = ["schema_migrations", "storage_role", "instances"];
    let names = catalog.tables.iter().rev().map(|table| table.name.as_str());
    // The history of the schema goes last: while it is there, another try finds its way back here.
    for name in names.chain(own.into_iter().rev()) {
        tx.raw(format!("DROP TABLE IF EXISTS {name}")).await?;
    }
    tx.commit().await
}

#[cfg(not(test))]
async fn boundary() {}
#[cfg(test)]
use crate::tests::crash::boundary;

impl Inner {
    async fn installation(&self) -> Result<InstallationId, StoreError> {
        let role = self.store.db.role().await?;
        let installation = role.and_then(|role| role.installation);
        installation.ok_or(StoreError::Corrupt("installation"))
    }

    async fn check(&self, address: &Address) -> Vec<TestStep> {
        let mut steps = Vec::new();
        let began = std::time::Instant::now();
        let step = |status, detail: &str| TestStep {
            name: "connection",
            status,
            detail: detail.to_owned(),
            duration: began.elapsed(),
        };
        if matches!(address, Address::Sqlite) && self.others().await != Ok(0) {
            let detail =
                "SQLite serves one instance, and several are running. Stop the others first.";
            return vec![step(TestStatus::Failed, detail)];
        }
        if address.to_string() == self.here.to_string() {
            return vec![step(TestStatus::Failed, "This is the database in use.")];
        }
        let db = match (self.connect)(address).await {
            Ok(db) => db,
            Err(error) => {
                let text = error.to_string();
                return vec![step(TestStatus::Failed, &format!("Not connected: {text}."))];
            }
        };
        steps.push(step(TestStatus::Passed, "Connected and signed in."));
        let ours = self.installation().await.ok();
        let largest = self.config.settings.get().delivery.largest_body();
        probe::check(&db, ours, largest, self.now(), &mut steps).await;
        db.close().await;
        steps
    }

    async fn others(&self) -> Result<usize, ()> {
        let since = Timestamp::from_micros(self.now().as_micros() - 60_000_000);
        let alive = self.store.instances(since).await.map_err(|_| ())?;
        Ok(alive.iter().filter(|(id, _)| *id != self.instance).count())
    }

    async fn status(&self) -> Result<StorageStatus, Fault> {
        let mut tx = self.store.db.read().await?;
        let sql = "SELECT * FROM storage_moves ORDER BY started_at DESC, id DESC LIMIT ?";
        let rows = tx.rows(sql, &args![SHOWN]).await?;
        Ok(StorageStatus {
            active: self.here.to_string(),
            is_configured: self.is_configured,
            moves: rows.iter().map(record).collect::<Result<_, _>>()?,
        })
    }

    async fn begin(&self, new: NewMove, audit: AuditEntry) -> Result<(), MoveError> {
        let steps = self.check(&new.target).await;
        if steps.iter().any(|step| step.status == TestStatus::Failed) {
            return Err(MoveError::Unsuitable(steps));
        }
        let keyring = &self.store.keyring;
        let begun: Result<bool, Fault> = audited!(self.store, std::slice::from_ref(&audit), |tx| {
            let active = format!("SELECT id FROM storage_moves WHERE {ACTIVE}");
            if tx.row(active, &[]).await?.is_some() {
                return Ok(End::Rollback(false));
            }
            tx.execute(
                "INSERT INTO storage_moves (id, state, source_label, source_enc, target_label, target_enc,
                   started_by, started_at, runner_until, runs, rows_total, rows_done)
                 VALUES (?, 'copying', ?, ?, ?, ?, ?, ?, 0, 0, 0, 0)",
                &args![
                    new.id,
                    self.here.to_string(),
                    &seal(keyring, "source_enc", new.id, &self.here)?,
                    new.target.to_string(),
                    &seal(keyring, "target_enc", new.id, &new.target)?,
                    new.started_by.to_string(),
                    new.now
                ],
            )
            .await?;
            End::Commit(true)
        });
        settled(begun)
    }

    /// Sets a time on the active move, once.
    async fn order(
        &self,
        id: MoveId,
        sql: &'static str,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Result<(), MoveError> {
        let ordered: Result<bool, Fault> =
            audited!(self.store, std::slice::from_ref(&audit), |tx| {
                if tx.execute(sql, &args![now, id]).await? == 0 {
                    return Ok(End::Rollback(false));
                }
                End::Commit(true)
            });
        settled(ordered)
    }

    /// A move that has switched, and the address of the database that it left.
    async fn left(&self, id: MoveId) -> Result<Address, MoveError> {
        let load = async {
            let mut tx = self.store.db.read().await?;
            let sql = "SELECT source_enc FROM storage_moves
                       WHERE id = ? AND state = 'done' AND source_deleted_at IS NULL";
            tx.row(sql, &args![id]).await
        };
        let row = load.await.map_err(StoreError::from)?;
        let row = row.ok_or(MoveError::NotFound)?;
        let address = open(&self.store.keyring, "source_enc", id, &row);
        Ok(address.map_err(StoreError::from)?)
    }

    async fn delete_left(
        &self,
        id: MoveId,
        now: Timestamp,
        audit: AuditEntry,
    ) -> Result<(), MoveError> {
        let address = self.left(id).await?;
        let db = (self.connect)(&address).await;
        let db = db.map_err(|error| StoreError::Unavailable(Box::new(error)))?;
        let ours = self.installation().await?;
        let deleted = async {
            let role = db.role().await?;
            let role = role.filter(|role| {
                (role.role, role.move_id, role.installation)
                    == (Role::Retired, Some(id), Some(ours))
            });
            // Used again by a later move, or replaced by something else.
            let role = role.ok_or(MoveError::WrongState)?;
            let catalog = Catalog::current().await.map_err(StoreError::from)?;
            // Frozen for its old users, but not for this. The epoch still notices a move back.
            let fenced = db.fenced(role.epoch);
            let cleared = copy::clear_retired(&fenced, catalog).await;
            cleared.map_err(StoreError::from)?;
            Ok::<_, MoveError>(())
        };
        let deleted = deleted.await;
        db.close().await;
        deleted?;
        let sql = "UPDATE storage_moves SET source_deleted_at = ? WHERE id = ? AND source_deleted_at IS NULL";
        self.order(id, sql, now, audit).await
    }
}

fn settled(result: Result<bool, Fault>) -> Result<(), MoveError> {
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(MoveError::WrongState),
        Err(fault) => Err(MoveError::Store(fault.into())),
    }
}

impl StorageMoves for Mover {
    fn check<'a>(&'a self, target: &'a Address) -> BoxFuture<'a, Vec<TestStep>> {
        Box::pin(self.0.check(target))
    }

    fn status(&self) -> mailculvert_app::admin::Reading<'_, StorageStatus> {
        Box::pin(async { Ok(self.0.status().await?) })
    }

    fn begin(&self, new: NewMove, audit: AuditEntry) -> Moving<'_, ()> {
        Box::pin(self.0.begin(new, audit))
    }

    fn confirm(&self, id: MoveId, now: Timestamp, audit: AuditEntry) -> Moving<'_, ()> {
        let sql = "UPDATE storage_moves SET confirmed_at = ?, problem = NULL
                   WHERE id = ? AND confirmed_at IS NULL AND state IN ('copying', 'ready')";
        Box::pin(self.0.order(id, sql, now, audit))
    }

    fn cancel(&self, id: MoveId, now: Timestamp, audit: AuditEntry) -> Moving<'_, ()> {
        let sql = "UPDATE storage_moves SET cancelled_at = ? WHERE id = ? AND cancelled_at IS NULL
                     AND state IN ('copying', 'ready', 'draining')";
        Box::pin(self.0.order(id, sql, now, audit))
    }

    fn previous(&self, id: MoveId) -> Moving<'_, Address> {
        Box::pin(self.0.left(id))
    }

    fn delete_previous(&self, id: MoveId, now: Timestamp, audit: AuditEntry) -> Moving<'_, ()> {
        Box::pin(self.0.delete_left(id, now, audit))
    }
}

/// Takes the switch back. Possible only until a gateway has used the new database, because from then on
/// the old one lacks what the new one accepted. Returns false then.
pub async fn undo_switch(old: &Db, new: &Db, now: Timestamp) -> Result<bool, StoreError> {
    let missing = StoreError::Corrupt("storage_role");
    let (Some(from), Some(to)) = (old.role().await?, new.role().await?) else {
        return Err(missing);
    };
    // After an interruption the copy may be declared incomplete already.
    if !matches!(next(&from, &to), Next::ActivatePeer | Next::ActivateThis) {
        return Ok(false);
    }
    let withdrawn: Result<bool, Fault> = transact!(new, |tx| {
        let role = RoleRow::lock(tx).await?;
        if role.role != Role::Copy || role.move_id != from.move_id {
            return Ok(End::Rollback(false));
        }
        let sql = "UPDATE storage_role SET verified = 0, epoch = epoch + 1 WHERE id = 1";
        tx.execute(sql, &[]).await?;
        Ok(End::Commit(true))
    });
    if !withdrawn? {
        return Ok(false);
    }
    old.activate(&from, now).await?;
    Ok(true)
}
