//! The audit chain (architecture section 11).
//!
//! The MAC of an entry covers all its columns and the MAC of the entry before. `audit_head` names the last
//! entry under a seal of its own, so entries missing at the end are noticed too. `audit_start` does the same for
//! the beginning, where retention removes old entries. What nobody can notice
//! with the database alone is that all of it was replaced by an older copy.

use mailculvert_app::{
    identity::{Actor, AuditEntry},
    ports::StoreError,
};
use mailculvert_crypto::{AuditMac, CryptoError, Keyring};
use mailculvert_domain::{
    permission::{Principal, ScopeColumns},
    time::Timestamp,
};

use crate::{
    Store,
    db::{End, transact},
    dialect::{Arg, Row, Tx, args},
    error::Fault,
    history::{ENTRIES, last_removable},
};

const PAGE: i64 = 500;
/// In the order in which the MAC covers them, after `seq` and `at`.
const TEXTS: [&str; 12] = [
    "id",
    "actor_kind",
    "actor_id",
    "workspace_id",
    "project_id",
    "action",
    "resource",
    "before_value",
    "after_value",
    "result",
    "source_ip",
    "request_id",
];

/// Runs a change in one transaction that also writes its audit entries. If the change is rolled back, there
/// is no entry; if it is committed, there always is.
///
/// Every such transaction locks the end of the chain first. So they run one after the other, in the order of
/// the chain, and cannot deadlock with each other.
macro_rules! audited {
    ($store:expr, $entries:expr, |$tx:ident| $body:expr) => {
        $crate::db::transact!($store.db, |$tx| {
            let head = $crate::audit::Head::lock($tx, &$store.keyring).await?;
            let end = $body;
            if matches!(end, $crate::db::End::Commit(_)) {
                head.append($tx, &$store.keyring, $entries).await?;
            }
            Ok(end)
        })
    };
}
pub(crate) use audited;

/// The columns of one entry that its MAC covers.
struct Columns {
    seq: i64,
    at: i64,
    texts: [Option<String>; 12],
}

/// The kind and the identifier.
pub(crate) fn actor_parts(actor: Actor) -> (&'static str, String) {
    match actor {
        Actor::Console => ("console", "console".to_owned()),
        Actor::Principal(principal) => {
            let kind = match principal {
                Principal::User(_) => "user",
                Principal::ServiceAccount(_) => "service_account",
                Principal::Credential(_) => "credential",
            };
            (kind, principal.to_string())
        }
    }
}

impl Columns {
    fn new(seq: i64, entry: &AuditEntry) -> Self {
        let (kind, actor) = actor_parts(entry.actor);
        let place = ScopeColumns::from(entry.scope);
        Self {
            seq,
            at: entry.at.as_micros(),
            texts: [
                Some(entry.id.to_string()),
                Some(kind.to_owned()),
                Some(actor),
                place.workspace.map(|id| id.to_string()),
                place.project.map(|id| id.to_string()),
                Some(entry.action.to_owned()),
                Some(entry.resource.clone()),
                entry.before.as_ref().map(ToString::to_string),
                entry.after.as_ref().map(ToString::to_string),
                // The entry commits only together with the change it describes.
                Some("success".to_owned()),
                entry.source.map(|address| address.to_string()),
                entry.request.map(|id| id.to_string()),
            ],
        }
    }

    fn read(row: &Row) -> Result<Self, Fault> {
        let mut texts = [const { None }; 12];
        for (text, column) in texts.iter_mut().zip(TEXTS) {
            *text = row.opt_text(column)?.map(str::to_owned);
        }
        Ok(Self {
            seq: row.int("seq")?,
            at: row.int("at")?,
            texts,
        })
    }

    fn with_fields<T>(&self, use_fields: impl FnOnce(&[Option<&[u8]>]) -> T) -> T {
        let (seq, at) = (self.seq.to_be_bytes(), self.at.to_be_bytes());
        let mut fields = [None; 14];
        fields[0] = Some(&seq[..]);
        fields[1] = Some(&at[..]);
        for (field, text) in fields[2..].iter_mut().zip(&self.texts) {
            *field = text.as_deref().map(str::as_bytes);
        }
        use_fields(&fields)
    }
}

fn stored_mac(row: &Row, mac: &'static str) -> Result<AuditMac, Fault> {
    Ok(AuditMac {
        key_version: row.number("key_version")?,
        mac: row
            .bytes(mac)?
            .try_into()
            .map_err(|_| Fault::corrupt(mac))?,
    })
}

/// The end of the chain, locked until the transaction ends.
pub(crate) struct Head {
    seq: i64,
    mac: [u8; 32],
}

/// Says that the head was not made by an entry: those begin with 8 bytes, this with 10.
const HEAD: &[u8] = b"audit_head";

impl Head {
    /// Refuses to go on from an end that is not genuine. A new seal would hide the manipulation for good.
    pub async fn lock(tx: &mut Tx, keyring: &Keyring) -> Result<Self, Fault> {
        tx.execute("UPDATE audit_head SET seq = seq WHERE id = 1", &[])
            .await?;
        let row = tx
            .row(
                "SELECT seq, mac, key_version, seal FROM audit_head WHERE id = 1",
                &[],
            )
            .await?;
        match row {
            Some(row) => Self::open(tx, keyring, &row).await?,
            None => None,
        }
        .ok_or_else(|| {
            tracing::error!(event = "audit.chain_broken");
            Fault::corrupt("audit chain")
        })
    }

    /// `None` when the seal does not fit.
    async fn open(tx: &mut Tx, keyring: &Keyring, row: &Row) -> Result<Option<Self>, Fault> {
        let seq = row.int("seq")?;
        if seq == 0 {
            // Creating the first user is audited, so an empty chain is genuine only without users.
            let users = tx.row("SELECT id FROM users LIMIT 1", &[]).await?;
            return Ok(users.is_none().then_some(Self { seq, mac: [0; 32] }));
        }
        let (Ok(seal), Some(Ok(mac))) = (
            stored_mac(row, "seal"),
            row.opt_bytes("mac")?.map(<[u8; 32]>::try_from),
        ) else {
            return Ok(None);
        };
        let fields = [Some(HEAD), Some(&seq.to_be_bytes()[..])];
        Ok(match keyring.verify_audit_mac(&mac, &fields, &seal) {
            Ok(()) => Some(Self { seq, mac }),
            Err(CryptoError::AuditMismatch) => None,
            Err(error) => return Err(error.into()),
        })
    }

    pub async fn append(
        mut self,
        tx: &mut Tx,
        keyring: &Keyring,
        entries: &[AuditEntry],
    ) -> Result<(), Fault> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut rows = Vec::with_capacity(entries.len());
        for entry in entries {
            self.seq += 1;
            let columns = Columns::new(self.seq, entry);
            let mac = columns.with_fields(|fields| keyring.audit_mac(&self.mac, fields));
            self.mac = mac.mac;
            rows.push((columns, mac));
        }
        let rows: Vec<[Arg<'_>; 16]> = rows
            .iter()
            .map(|(columns, mac)| {
                let numbers = args![columns.seq, columns.at, i64::from(mac.key_version)];
                let mut texts = columns.texts.iter().map(|text| Arg::from(text.as_deref()));
                std::array::from_fn(|i| match i {
                    0..3 => numbers[i].clone(),
                    3 => Arg::from(&mac.mac[..]),
                    _ => texts.next().unwrap_or(Arg::Text(None)),
                })
            })
            .collect();
        tx.insert(
            "audit_entries (seq, at, key_version, mac, id, actor_kind, actor_id, workspace_id, project_id, action,
               resource, before_value, after_value, result, source_ip, request_id)",
            &rows,
        )
        .await?;
        let fields = [Some(HEAD), Some(&self.seq.to_be_bytes()[..])];
        let seal = keyring.audit_mac(&self.mac, &fields);
        tx.execute(
            "UPDATE audit_head SET seq = ?, mac = ?, key_version = ?, seal = ? WHERE id = 1",
            &args![
                self.seq,
                &self.mac[..],
                i64::from(seal.key_version),
                &seal.mac[..]
            ],
        )
        .await?;
        Ok(())
    }
}

/// Where the chain begins. Retention moves it forward, and seals it as the end is sealed.
struct Start {
    seq: i64,
    mac: [u8; 32],
}

const START: &[u8] = b"audit_start";

impl Start {
    /// `None` when the seal does not fit: then somebody else removed entries.
    async fn load(tx: &mut Tx, keyring: &Keyring) -> Result<Option<Self>, Fault> {
        let sql = "SELECT seq, mac, removed_until, key_version, seal FROM audit_start WHERE id = 1";
        let Some(row) = tx.row(sql, &[]).await? else {
            return Ok(None);
        };
        let seq = row.int("seq")?;
        if seq == 0 {
            return Ok(Some(Self { seq, mac: [0; 32] }));
        }
        let (Some(Ok(mac)), Some(until), Some(_)) = (
            row.opt_bytes("mac")?.map(<[u8; 32]>::try_from),
            row.opt_int("removed_until")?,
            row.opt_bytes("seal")?,
        ) else {
            return Ok(None);
        };
        let seal = stored_mac(&row, "seal")?;
        let (at, until) = (seq.to_be_bytes(), until.to_be_bytes());
        let fields = [Some(START), Some(&at[..]), Some(&until[..])];
        Ok(match keyring.verify_audit_mac(&mac, &fields, &seal) {
            Ok(()) => Some(Self { seq, mac }),
            Err(CryptoError::AuditMismatch) => None,
            Err(error) => return Err(error.into()),
        })
    }

    async fn move_to(tx: &mut Tx, keyring: &Keyring, last: &Row) -> Result<(), Fault> {
        let (seq, until) = (last.int("seq")?, last.int("at")?);
        let mac = stored_mac(last, "mac")?.mac;
        let (at, removed) = (seq.to_be_bytes(), until.to_be_bytes());
        let seal = keyring.audit_mac(&mac, &[Some(START), Some(&at[..]), Some(&removed[..])]);
        tx.execute(
            "UPDATE audit_start SET seq = ?, mac = ?, removed_until = ?, key_version = ?, seal = ? WHERE id = 1",
            &args![seq, &mac[..], until, i64::from(seal.key_version), &seal.mac[..]],
        )
        .await?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditCheck {
    /// Those that retention has removed do not count.
    Intact { entries: u64 },
    /// The first place where the chain does not hold: an entry that was changed, or one that is missing,
    /// moved or added.
    Broken { seq: i64 },
}

impl Store {
    /// Walks the whole chain. Entries that are written meanwhile are left out.
    pub async fn verify_audit(&self) -> Result<AuditCheck, StoreError> {
        Ok(self.walk_audit().await?)
    }

    /// Removes the entries up to `until` from the beginning of the chain. The start is sealed again in the same
    /// transaction, so what is left can be checked as before. Returns how many are gone.
    pub(crate) async fn trim_audit(&self, until: Timestamp) -> Result<u64, Fault> {
        let mut trimmed = 0;
        loop {
            let gone = transact!(self.db, |tx| {
                // The lock of the chain. Its end must be genuine, or a removal would hide the trouble.
                Head::lock(tx, &self.keyring).await?;
                let start = Start::load(tx, &self.keyring).await?.ok_or_else(|| {
                    tracing::error!(event = "audit.chain_broken");
                    Fault::corrupt("audit chain")
                })?;
                let last = last_removable(tx, until).await?.min(start.seq + ENTRIES);
                if last <= start.seq {
                    return Ok(End::Rollback(0));
                }
                let sql = "SELECT seq, at, mac, key_version FROM audit_entries WHERE seq = ?";
                let last = tx.row(sql, &args![last]).await?;
                // A gap is for the check to find.
                let last = last.ok_or(Fault::corrupt("audit chain"))?;
                Start::move_to(tx, &self.keyring, &last).await?;
                let sql = "DELETE FROM audit_entries WHERE seq <= ?";
                Ok(End::Commit(
                    tx.execute(sql, &args![last.int("seq")?]).await?,
                ))
            })?;
            trimmed += gone;
            if gone < ENTRIES.unsigned_abs() {
                return Ok(trimmed);
            }
        }
    }

    pub(crate) async fn walk_audit(&self) -> Result<AuditCheck, Fault> {
        // Of one moment, so that start, entries and end belong together also while retention removes some.
        let mut tx = self.db.snapshot().await?;
        let row = tx
            .row(
                "SELECT h.seq, h.mac, h.key_version, h.seal,
                   (SELECT MAX(e.seq) FROM audit_entries e) AS last_seq
                 FROM audit_head h WHERE h.id = 1",
                &[],
            )
            .await?;
        let (mut head, mut last_seq) = (None, None);
        if let Some(row) = row {
            head = Head::open(&mut tx, &self.keyring, &row).await?;
            last_seq = row.opt_int("last_seq")?;
        }

        let Some(start) = Start::load(&mut tx, &self.keyring).await? else {
            return Ok(AuditCheck::Broken { seq: 1 });
        };
        let (mut seq, mut mac) = (start.seq, start.mac);
        let mut below = i64::MIN;
        let end = head.as_ref().map_or(i64::MAX, |head| head.seq);
        loop {
            let rows = tx
                .rows(
                    "SELECT * FROM audit_entries WHERE seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
                    &args![below, end, PAGE],
                )
                .await?;
            for row in &rows {
                let columns = Columns::read(row)?;
                let expected = seq + 1;
                if columns.seq != expected {
                    return Ok(AuditCheck::Broken {
                        seq: expected.min(columns.seq),
                    });
                }
                let Ok(stored) = stored_mac(row, "mac") else {
                    return Ok(AuditCheck::Broken { seq: expected });
                };
                let genuine =
                    columns.with_fields(|f| self.keyring.verify_audit_mac(&mac, f, &stored));
                if genuine.is_err() {
                    return Ok(AuditCheck::Broken { seq: expected });
                }
                (seq, mac, below) = (expected, stored.mac, expected);
            }
            if rows.len() < PAGE as usize {
                break;
            }
        }
        let ends_well = head.is_some_and(|head| head.seq == seq && head.mac == mac)
            && last_seq.unwrap_or(start.seq) == seq;
        Ok(if ends_well {
            AuditCheck::Intact {
                entries: (seq - start.seq).unsigned_abs(),
            }
        } else {
            AuditCheck::Broken { seq: seq + 1 }
        })
    }
}
