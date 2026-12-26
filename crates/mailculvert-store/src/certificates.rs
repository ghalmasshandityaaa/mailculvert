//! The certificate that an authority issues, shared by all gateways.
//!
//! One instance orders at a time: the one named in `runner`, until it has finished or its row in `instances` is
//! gone or old. Everything it writes on the way depends on still being that one.

use std::time::Duration;

use mailculvert_app::{
    admin::{Changing, Reading},
    certificate::{CertificatePlan, CertificateStore, ManagedCertificate},
    identity::AuditEntry,
    ports::{LeaseError, StoreError},
};
use mailculvert_crypto::{FieldContext, Secret, Tenant};
use mailculvert_domain::{id::InstanceId, time::Timestamp};

use crate::{
    Store,
    audit::audited,
    db::{End, transact},
    dialect::{Row, args},
    error::Fault,
};

/// Without a heartbeat for this long an instance has died.
const DEAD_AFTER: Duration = Duration::from_secs(60);
/// An authority looks within minutes.
const ANSWER_LASTS: Duration = Duration::from_secs(3600);

const ROW: &str = "acme";
const TABLE: &str = "managed_certificate";

/// What the instance that orders begins with. The texts are its own; the store only keeps them.
pub struct CertificateOrder {
    pub account: Option<Secret<String>>,
    /// Of an attempt that did not get to its end.
    pub order: Option<Secret<String>>,
    pub certificate: Option<Secret<String>>,
}

/// How an attempt ended.
pub enum CertificateAttempt {
    Issued {
        /// Certificate and private key.
        certificate: Secret<String>,
        issued_at: Timestamp,
        expires_at: Timestamp,
        attempt_at: Timestamp,
    },
    Failed {
        problem: String,
        attempt_at: Timestamp,
        blocked_until: Timestamp,
        /// The authority still knows the order.
        keeps_order: bool,
    },
}

const fn place<'a>(
    table: &'static str,
    column: &'static str,
    row: &'a &'a str,
) -> FieldContext<'a> {
    FieldContext {
        table,
        column,
        row,
        tenant: Tenant::Instance,
    }
}

impl Store {
    fn seal_text(
        &self,
        table: &'static str,
        column: &'static str,
        row: &str,
        text: &Secret<String>,
    ) -> Result<Vec<u8>, Fault> {
        let place = place(table, column, &row);
        Ok(self.keyring.seal_field(&place, text.expose().as_bytes())?)
    }

    fn open_text(
        &self,
        table: &'static str,
        column: &'static str,
        id: &str,
        row: &Row,
    ) -> Result<Option<Secret<String>>, Fault> {
        let Some(sealed) = row.opt_bytes(column)? else {
            return Ok(None);
        };
        let plain = self
            .keyring
            .open_field(&place(table, column, &id), sealed)?;
        let text = std::str::from_utf8(plain.expose()).map_err(|_| Fault::corrupt(column))?;
        Ok(Some(Secret::new(text.to_owned())))
    }

    /// Call it once at the start of a gateway. With several gateways that ask for different things, the one
    /// that started last decides. A certificate from before stays in use until there is another one.
    pub async fn adopt_certificate_plan(
        &self,
        plan: &CertificatePlan,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let text = serde_json::to_string(plan).map_err(|_| StoreError::Corrupt("plan"))?;
        let adopted: Result<(), Fault> = transact!(self.db, |tx| {
            let sql = "UPDATE managed_certificate SET plan = ?, order_enc = NULL, attempt_at = ?, info_at = ?,
                         blocked_until = 0, failures = 0, failed_at = NULL, problem = NULL, runner = NULL
                       WHERE id = 'acme' AND (plan IS NULL OR plan <> ?)";
            tx.execute(sql, &args![&text, now, now, &text]).await?;
            Ok(End::Commit(()))
        });
        Ok(adopted?)
    }

    pub async fn managed_certificate(&self) -> Result<Option<ManagedCertificate>, StoreError> {
        let load = async {
            let sql = "SELECT plan, version, issued_at, expires_at, attempt_at, info_at, blocked_until,
                         failures, failed_at, problem, runner FROM managed_certificate WHERE id = 'acme'";
            let row = self.db.read().await?.row(sql, &[]).await?;
            let row = row.ok_or(Fault::corrupt(TABLE))?;
            if row.opt_text("plan")?.is_none() {
                return Ok(None);
            }
            Ok::<_, Fault>(Some(ManagedCertificate {
                plan: row.json("plan")?,
                version: row.int("version")?,
                issued_at: row.opt_time("issued_at")?,
                expires_at: row.opt_time("expires_at")?,
                is_ordering: row.opt_text("runner")?.is_some(),
                failures: row.number("failures")?,
                problem: row.opt_text("problem")?.map(str::to_owned),
                failed_at: row.opt_time("failed_at")?,
                attempt_at: row.time("attempt_at")?,
                info_at: row.time("info_at")?,
                blocked_until: row.time("blocked_until")?,
            }))
        };
        Ok(load.await?)
    }

    /// Certificate and private key as they were stored, and their version.
    pub async fn issued_certificate(&self) -> Result<Option<(i64, Secret<String>)>, StoreError> {
        let load = async {
            let sql = "SELECT version, certificate_enc FROM managed_certificate WHERE id = 'acme'";
            let row = self.db.read().await?.row(sql, &[]).await?;
            let row = row.ok_or(Fault::corrupt(TABLE))?;
            let text = self.open_text(TABLE, "certificate_enc", ROW, &row)?;
            let version = row.int("version")?;
            Ok::<_, Fault>(text.map(|text| (version, text)))
        };
        Ok(load.await?)
    }

    pub async fn acme_account(&self) -> Result<Option<Secret<String>>, StoreError> {
        let load = async {
            let sql = "SELECT account_enc FROM managed_certificate WHERE id = 'acme'";
            let row = self.db.read().await?.row(sql, &[]).await?;
            let row = row.ok_or(Fault::corrupt(TABLE))?;
            self.open_text(TABLE, "account_enc", ROW, &row)
        };
        Ok(load.await?)
    }

    /// Makes `instance` the one that orders. `None` when nothing is due, the plan is another one by now, or
    /// somebody else is at it.
    pub async fn take_certificate_order(
        &self,
        instance: InstanceId,
        plan: &CertificatePlan,
        now: Timestamp,
    ) -> Result<Option<CertificateOrder>, StoreError> {
        let text = serde_json::to_string(plan).map_err(|_| StoreError::Corrupt("plan"))?;
        let dead = now.as_micros() - i64::try_from(DEAD_AFTER.as_micros()).unwrap_or(0);
        let taken: Result<bool, Fault> = transact!(self.db, |tx| {
            // MySQL allows no subquery on the table that is changed, but this is another one.
            let sql = "UPDATE managed_certificate SET runner = ?
                       WHERE id = 'acme' AND plan = ? AND attempt_at <= ? AND blocked_until <= ?
                         AND (runner IS NULL OR runner = ? OR NOT EXISTS (SELECT 1 FROM instances i
                           WHERE i.id = managed_certificate.runner AND i.heartbeat_at >= ?))";
            let values = args![instance, &text, now, now, instance, dead];
            let is_taken = tx.execute(sql, &values).await? > 0;
            if is_taken {
                let old = "DELETE FROM acme_challenges WHERE expires_at <= ?";
                tx.execute(old, &args![now]).await?;
            }
            Ok(End::Commit(is_taken))
        });
        if !taken? {
            return Ok(None);
        }
        let load = async {
            let sql = "SELECT account_enc, order_enc, certificate_enc FROM managed_certificate WHERE id = 'acme'";
            let row = self.db.read().await?.row(sql, &[]).await?;
            let row = row.ok_or(Fault::corrupt(TABLE))?;
            Ok::<_, Fault>(CertificateOrder {
                account: self.open_text(TABLE, "account_enc", ROW, &row)?,
                order: self.open_text(TABLE, "order_enc", ROW, &row)?,
                certificate: self.open_text(TABLE, "certificate_enc", ROW, &row)?,
            })
        };
        Ok(Some(load.await?))
    }

    /// Fails with `Lost` when another instance orders by now.
    async fn keep_sealed(
        &self,
        instance: InstanceId,
        column: &'static str,
        sql: &'static str,
        text: Option<&Secret<String>>,
    ) -> Result<(), LeaseError> {
        let sealed = text.map(|text| self.seal_text(TABLE, column, ROW, text));
        let sealed = sealed.transpose()?;
        let kept: Result<(), Fault> = transact!(self.db, |tx| {
            if tx.execute(sql, &args![sealed.as_deref(), instance]).await? == 0 {
                return Err(Fault::Lost);
            }
            Ok(End::Commit(()))
        });
        Ok(kept?)
    }

    /// `None` when the authority does not know it any more.
    pub async fn keep_acme_account(
        &self,
        instance: InstanceId,
        account: Option<&Secret<String>>,
    ) -> Result<(), LeaseError> {
        let sql = "UPDATE managed_certificate SET account_enc = ? WHERE id = 'acme' AND runner = ?";
        self.keep_sealed(instance, "account_enc", sql, account)
            .await
    }

    pub async fn keep_acme_order(
        &self,
        instance: InstanceId,
        order: &Secret<String>,
    ) -> Result<(), LeaseError> {
        let sql = "UPDATE managed_certificate SET order_enc = ? WHERE id = 'acme' AND runner = ?";
        self.keep_sealed(instance, "order_enc", sql, Some(order))
            .await
    }

    /// Any gateway may be asked for it, so it has to be stored before the authority is told to look.
    pub async fn keep_challenge_answer(
        &self,
        token: &str,
        answer: &Secret<String>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let sealed = self.seal_text("acme_challenges", "answer_enc", token, answer)?;
        let kept: Result<(), Fault> = transact!(self.db, |tx| {
            let old = "DELETE FROM acme_challenges WHERE id = ?";
            tx.execute(old, &args![token]).await?;
            let sql = "INSERT INTO acme_challenges (id, answer_enc, expires_at) VALUES (?, ?, ?)";
            tx.execute(sql, &args![token, &sealed, now.plus(ANSWER_LASTS)])
                .await?;
            Ok(End::Commit(()))
        });
        Ok(kept?)
    }

    /// Fails with `Lost` when another instance orders by now; then its result counts.
    pub async fn finish_certificate_order(
        &self,
        instance: InstanceId,
        attempt: CertificateAttempt,
        now: Timestamp,
    ) -> Result<(), LeaseError> {
        let sealed = match &attempt {
            CertificateAttempt::Issued { certificate, .. } => {
                Some(self.seal_text(TABLE, "certificate_enc", ROW, certificate)?)
            }
            CertificateAttempt::Failed { .. } => None,
        };
        let finished: Result<(), Fault> = transact!(self.db, |tx| {
            let changed = match &attempt {
                CertificateAttempt::Issued {
                    issued_at,
                    expires_at,
                    attempt_at,
                    ..
                } => {
                    let sql = "UPDATE managed_certificate SET certificate_enc = ?, version = version + 1,
                                 issued_at = ?, expires_at = ?, attempt_at = ?, info_at = ?, order_enc = NULL,
                                 blocked_until = 0, failures = 0, failed_at = NULL, problem = NULL, runner = NULL
                               WHERE id = 'acme' AND runner = ?";
                    let values = args![
                        sealed.as_deref(),
                        *issued_at,
                        *expires_at,
                        *attempt_at,
                        now,
                        instance
                    ];
                    tx.execute(sql, &values).await?
                }
                CertificateAttempt::Failed {
                    problem,
                    attempt_at,
                    blocked_until,
                    keeps_order,
                } => {
                    let sql = "UPDATE managed_certificate SET failures = failures + 1, failed_at = ?, problem = ?,
                                 attempt_at = ?, blocked_until = ?, runner = NULL,
                                 order_enc = CASE WHEN ? = 1 THEN order_enc ELSE NULL END
                               WHERE id = 'acme' AND runner = ?";
                    let keeps = i64::from(*keeps_order);
                    let values = args![now, problem, *attempt_at, *blocked_until, keeps, instance];
                    tx.execute(sql, &values).await?
                }
            };
            if changed == 0 {
                return Err(Fault::Lost);
            }
            Ok(End::Commit(()))
        });
        Ok(finished?)
    }

    /// Whether this gateway is the one to ask the authority when it wants the renewal. The next one asks at
    /// `next`.
    pub async fn claim_renewal_info(
        &self,
        now: Timestamp,
        next: Timestamp,
    ) -> Result<bool, StoreError> {
        let claimed: Result<bool, Fault> = transact!(self.db, |tx| {
            let sql =
                "UPDATE managed_certificate SET info_at = ? WHERE id = 'acme' AND info_at <= ?";
            let claimed = tx.execute(sql, &args![next, now]).await?;
            Ok(End::Commit(claimed > 0))
        });
        Ok(claimed?)
    }

    /// For the certificate of this version, unless an attempt has failed since: then the wait after it counts.
    pub async fn plan_renewal(
        &self,
        version: i64,
        attempt_at: Timestamp,
        info_at: Timestamp,
    ) -> Result<(), StoreError> {
        let planned: Result<(), Fault> = transact!(self.db, |tx| {
            let sql = "UPDATE managed_certificate SET attempt_at = ?, info_at = ?
                       WHERE id = 'acme' AND version = ? AND failures = 0 AND runner IS NULL";
            tx.execute(sql, &args![attempt_at, info_at, version])
                .await?;
            Ok(End::Commit(()))
        });
        Ok(planned?)
    }
}

impl CertificateStore for Store {
    fn managed(&self) -> Reading<'_, Option<ManagedCertificate>> {
        Box::pin(self.managed_certificate())
    }

    fn renew_now(&self, now: Timestamp, audit: AuditEntry) -> Changing<'_, ()> {
        Box::pin(async move {
            let renewed: Result<(), Fault> = audited!(self, std::slice::from_ref(&audit), |tx| {
                let sql = "UPDATE managed_certificate SET attempt_at = ? WHERE id = 'acme'";
                tx.execute(sql, &args![now]).await?;
                End::Commit(())
            });
            Ok(renewed?)
        })
    }

    fn challenge_answer<'a>(
        &'a self,
        token: &'a str,
        now: Timestamp,
    ) -> Reading<'a, Option<Secret<String>>> {
        Box::pin(async move {
            let load = async {
                let sql = "SELECT answer_enc FROM acme_challenges WHERE id = ? AND expires_at > ?";
                let row = self.db.read().await?.row(sql, &args![token, now]).await?;
                let Some(row) = row else { return Ok(None) };
                self.open_text("acme_challenges", "answer_enc", token, &row)
            };
            Ok(load.await?)
        })
    }
}
