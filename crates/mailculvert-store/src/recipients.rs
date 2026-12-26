//! The only place where a stored recipient changes its state. [`change`] also tells the timeline and the metrics,
//! so nobody who changes a recipient can forget them.

use std::collections::BTreeMap;

use mailculvert_domain::{
    id::{AttemptId, MessageId, RecipientId},
    state::RecipientState,
    time::Timestamp,
};

use crate::{
    dialect::{Arg, Row, Tx, args, marks},
    error::Fault,
    journal::{Journal, ReplyCodes, Subject, Through},
};

/// A provider took recipients in this attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Acceptance {
    pub attempt: AttemptId,
    pub through: Through,
    pub at: Timestamp,
}

impl Acceptance {
    fn read(row: &Row) -> Result<Self, Fault> {
        Ok(Self {
            attempt: row.parse("id")?,
            through: Through::read(row)?,
            at: row.time("finished_at")?,
        })
    }

    pub async fn load(tx: &mut Tx, attempt: AttemptId) -> Result<Self, Fault> {
        let sql = "SELECT a.id, a.account_id, c.provider, a.reports_delivery, a.finished_at
                   FROM attempts a JOIN accounts c ON c.id = a.account_id WHERE a.id = ?";
        let row = tx.row(sql, &args![attempt]).await?;
        Self::read(&row.ok_or(Fault::corrupt("accepted attempt"))?)
    }

    /// For every recipient with an unknown outcome the last attempt that ended this way. If a provider has the
    /// message, it is from there.
    pub async fn assumed(
        tx: &mut Tx,
        message: MessageId,
    ) -> Result<BTreeMap<RecipientId, Self>, Fault> {
        let sql = "SELECT x.recipient_id, a.id, a.account_id, c.provider, a.reports_delivery, a.finished_at
                   FROM attempts a JOIN accounts c ON c.id = a.account_id
                   JOIN attempt_recipients x ON x.attempt_id = a.id
                   WHERE a.message_id = ? AND x.outcome = 'unknown' ORDER BY a.ordinal";
        let rows = tx.rows(sql, &args![message]).await?;
        rows.iter()
            .map(|row| Ok((row.parse("recipient_id")?, Self::read(row)?)))
            .collect()
    }
}

/// Recipients of one message that change in the same way.
pub(crate) struct Change<'a> {
    /// With the state they leave. One that has the new state already gets only the reason and the codes.
    pub recipients: &'a [(RecipientId, RecipientState)],
    pub to: RecipientState,
    pub reason: Option<&'a str>,
    /// `None` leaves those of the last attempt.
    pub codes: Option<&'a ReplyCodes>,
    /// The attempt that caused it.
    pub attempt: Option<AttemptId>,
    /// Required for `provider_accepted` and everything after it.
    pub accepted: Option<&'a Acceptance>,
    /// The provider's own time, for a change that it reported.
    pub occurred_at: Option<Timestamp>,
}

impl<'a> Change<'a> {
    /// Without an attempt behind it.
    pub const fn new(
        recipients: &'a [(RecipientId, RecipientState)],
        to: RecipientState,
        reason: Option<&'a str>,
    ) -> Self {
        Self {
            recipients,
            to,
            reason,
            codes: None,
            attempt: None,
            accepted: None,
            occurred_at: None,
        }
    }
}

pub(crate) async fn change(
    tx: &mut Tx,
    journal: &mut Journal,
    subject: &Subject,
    change: Change<'_>,
    now: Timestamp,
) -> Result<(), Fault> {
    if change.to.is_accepted() && change.accepted.is_none() {
        return Err(Fault::corrupt("acceptance without an attempt"));
    }
    for recipients in change.recipients.chunks(500) {
        let mut arguments = args![
            change.to.as_str(),
            change.reason,
            change.accepted.map(|accepted| accepted.attempt),
            now
        ]
        .to_vec();
        let mut codes = "";
        if let Some(new) = change.codes {
            codes = ", smtp_code = ?, enhanced_code = ?";
            arguments.extend(args![new.smtp, new.enhanced.as_deref()]);
        }
        arguments.extend(recipients.iter().map(|(id, _)| Arg::from(*id)));
        let sql = format!(
            "UPDATE recipients SET state = ?, reason = ?,
               accepted_attempt_id = COALESCE(accepted_attempt_id, ?), updated_at = ?{codes}
             WHERE id IN ({})",
            marks(recipients.len())
        );
        tx.execute(sql, &arguments).await?;
    }
    journal.recipients(subject, &change, now);
    Ok(())
}

/// All recipients of a message, in the order of the envelope.
pub(crate) async fn load(
    tx: &mut Tx,
    message: MessageId,
) -> Result<Vec<(RecipientId, RecipientState)>, Fault> {
    let sql = "SELECT id, state FROM recipients WHERE message_id = ? ORDER BY position";
    let rows = tx.rows(sql, &args![message]).await?;
    rows.iter()
        .map(|row| Ok((row.parse("id")?, row.parse("state")?)))
        .collect()
}
