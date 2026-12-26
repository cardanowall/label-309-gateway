//! Replacing a transaction that does not land.
//!
//! Transactions carry no validity interval, so one that is missing from the chain is
//! never known to be dead: it may land as long as its inputs are unspent. What settles
//! the matter is a second transaction of the same record that spends one of the same
//! inputs, since the ledger lets only one of the two land. The record is published
//! whichever it is, and no money moves.
//!
//! Two parties ask for one. The confirm authority does so for a transaction a
//! reorganisation dropped, by itself. For a transaction that never got on chain the
//! operator does: [`list_stuck`] shows them, [`replace_stuck_in_tx`] acts on one.
//!
//! Both only hand the record over, in `hand_over_in_tx`. The submit path builds the
//! replacement, and supersedes the original in the transaction that records it. Until
//! then the original is as live as before, and if no replacement can be made the record
//! goes back to it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::chain::attempt::{self, ChainAttempt};
use crate::chain::submit::{
    forced_inputs_from_attempt, SubmitJob, SUBMIT_QUEUE, WALLET_WAIT_LIMIT,
};
use crate::page::{Listed, Page};
use crate::runtime::enqueue::{enqueue_dedupe, EnqueueOptions};
use crate::Result;

/// How long a recorded transaction may go unsent before it counts as stuck. Until then
/// the submit job and the recovery sweep are still at it.
pub const UNSENT_AFTER: Duration = Duration::from_secs(10 * 60);

/// A transaction that is not on chain and shows no sign of getting there: it was sent
/// and has been in the mempool past the alert threshold, or it could not be sent.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StuckTransaction {
    /// The attempt the transaction belongs to, which [`replace_stuck_in_tx`] takes.
    pub attempt_id: Uuid,
    /// The record the transaction publishes; `None` for a wallet's own split.
    pub record_id: Option<Uuid>,
    /// What the transaction is for: `publish`, `replacement` or `split`.
    pub kind: String,
    /// `stuck` for a transaction that was sent, `recorded` for one that was not.
    pub status: String,
    /// The wallet whose inputs the transaction holds.
    pub wallet_id: Uuid,
    /// The 32-byte transaction hash.
    pub tx_hash: Vec<u8>,
    /// The fee the transaction pays.
    pub fee_lovelace: i64,
    /// When the transaction was made.
    pub created_at: DateTime<Utc>,
    /// When a node first took the transaction.
    pub mempool_entered_at: Option<DateTime<Utc>>,
    /// Whether a replacement has been asked for and not made yet.
    pub replacement_pending: bool,
}

/// The query behind both [`list_stuck`] and [`replace_stuck_in_tx`], so that whatever is
/// listed can be acted on. Binds the operator and [`UNSENT_AFTER`].
macro_rules! select_stuck {
    ($tail:literal) => {
        concat!(
            "SELECT a.id AS attempt_id, a.record_id, a.kind, a.status, a.wallet_id, a.tx_hash, \
                    a.fee_lovelace, a.created_at, a.mempool_entered_at, \
                    a.record_id IS NOT NULL AND r.current_attempt_id IS DISTINCT FROM a.id \
                        AS replacement_pending \
             FROM cw_core.chain_attempt a \
             JOIN cw_core.operator_wallet w ON w.id = a.wallet_id \
             LEFT JOIN cw_core.poe_record r ON r.id = a.record_id \
             WHERE w.registrar_operator_id = $1 AND a.block_height IS NULL \
               AND (a.status = 'stuck' \
                    OR (a.status = 'recorded' \
                        AND a.created_at < now() - make_interval(secs => $2))) ",
            $tail
        )
    };
}

/// The stuck transactions of an operator's wallets, oldest first.
pub async fn list_stuck(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    page: Page,
) -> Result<Listed<StuckTransaction>> {
    let stuck = sqlx::query_as(select_stuck!(
        "AND ($4::uuid IS NULL OR a.id > $4) ORDER BY a.id LIMIT $3"
    ))
    .bind(operator_id)
    .bind(UNSENT_AFTER.as_secs_f64())
    .bind(page.probe())
    .bind(page.after)
    .fetch_all(pool)
    .await?;
    Ok(page.cut(stuck, |stuck: &StuckTransaction| stuck.attempt_id))
}

/// What came of asking to replace a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceOutcome {
    /// A replacement of the record's transaction is on its way.
    Enqueued {
        /// The record it publishes.
        record_id: Uuid,
    },
    /// A replacement had been asked for already.
    AlreadyPending,
    /// The transaction publishes no record, so there is nothing to send in its place.
    NoRecord,
    /// The operator has no stuck transaction under this id. It may have landed since.
    NotStuck,
}

/// Replace a stuck transaction of one of the operator's wallets, within the caller's
/// transaction.
pub async fn replace_stuck_in_tx(
    tx: &mut sqlx::PgConnection,
    operator_id: Uuid,
    attempt_id: Uuid,
) -> Result<ReplaceOutcome> {
    // The lock keeps the attempt as it is until the handover commits: whatever would
    // settle it meanwhile waits.
    let stuck: Option<StuckTransaction> =
        sqlx::query_as(select_stuck!("AND a.id = $3 FOR NO KEY UPDATE OF a"))
            .bind(operator_id)
            .bind(UNSENT_AFTER.as_secs_f64())
            .bind(attempt_id)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(stuck) = stuck else {
        return Ok(ReplaceOutcome::NotStuck);
    };
    let Some(record_id) = stuck.record_id else {
        return Ok(ReplaceOutcome::NoRecord);
    };
    let Some(original) = attempt::load_attempt(&mut *tx, attempt_id).await? else {
        return Ok(ReplaceOutcome::NotStuck);
    };
    if hand_over_in_tx(tx, &original, record_id, Timing::Now).await? {
        Ok(ReplaceOutcome::Enqueued { record_id })
    } else {
        Ok(ReplaceOutcome::AlreadyPending)
    }
}

/// When a replacement is to be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Timing {
    /// At once.
    Now,
    /// After a delay that grows with every replacement of the record.
    BackedOff,
}

/// Hand a record over from its live attempt to a cancelling replacement: let go of the
/// original, append the `retrying` event, and enqueue the submit that must spend the
/// original's inputs, all in the caller's transaction. No money moves and no input is
/// restored.
///
/// The original itself stays an active broadcaster. The submit path supersedes it in the
/// transaction that records the replacement, and can do so only while it is active.
///
/// Returns `false`, with nothing written, when the record no longer rides this original:
/// another pass handed it over first, or it was settled. The guard on the pointer is what
/// makes concurrent callers enqueue one replacement between them.
pub(crate) async fn hand_over_in_tx(
    tx: &mut sqlx::PgConnection,
    original: &ChainAttempt,
    record_id: Uuid,
    timing: Timing,
) -> Result<bool> {
    if !original.status.is_active_broadcaster() {
        return Ok(false);
    }

    // The replacement claims a `submitted` record with no attempt. A record that is
    // still `submitting` rides an original that was never sent.
    let handed_over: Option<(i32, Option<String>)> = sqlx::query_as(
        "UPDATE cw_core.poe_record \
         SET rollback_retry_count = rollback_retry_count + 1, \
             current_attempt_id = NULL, \
             status = 'submitted' \
         WHERE id = $1 AND current_attempt_id = $2 \
           AND status IN ('submitting', 'submitted', 'confirmed') \
         RETURNING rollback_retry_count, request_id",
    )
    .bind(record_id)
    .bind(original.id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((count, request_id)) = handed_over else {
        return Ok(false);
    };

    crate::events::append_subject_event(
        &mut *tx,
        "poe_record",
        &record_id.to_string(),
        "retrying",
        &serde_json::json!({
            "reason": "rollback_retry",
            "rollback_retry_count": count,
            "prior_block_height": original.block_height,
        }),
    )
    .await?;

    let run_at = match timing {
        Timing::Now => None,
        Timing::BackedOff => {
            let earlier = u32::try_from(count - 1).unwrap_or(0);
            let delay = chrono::Duration::seconds(i64::from(backoff_secs(earlier)));
            Some(Utc::now() + delay)
        }
    };
    let job = SubmitJob {
        request_id: request_id.unwrap_or_default(),
        record_id,
        replacement_for: Some(hex::encode(original.tx_hash)),
        forced_inputs: forced_inputs_from_attempt(&original.spent_inputs),
    };
    // The key carries the count, so that a later replacement of the same record is not
    // taken for this one.
    enqueue_dedupe(
        &mut *tx,
        SUBMIT_QUEUE,
        &job,
        EnqueueOptions {
            run_at,
            // Nobody sends the original again while its replacement is on the way, so one
            // that finds no wallet must give up for the original to have its chance.
            deadline: Some(run_at.unwrap_or_else(Utc::now) + WALLET_WAIT_LIMIT),
            singleton_key: Some(format!("rollback:{record_id}:{count}")),
            ..Default::default()
        },
    )
    .await?;
    Ok(true)
}

/// The base of the replacement backoff.
const BACKOFF_BASE_SECS: u32 = 20;

/// The ceiling on the replacement backoff.
const BACKOFF_CAP_SECS: u32 = 300;

/// How long to wait before replacing a record's transaction when that has been done
/// `earlier` times already: `20 * 2^earlier` seconds, up to [`BACKOFF_CAP_SECS`].
fn backoff_secs(earlier: u32) -> u32 {
    BACKOFF_BASE_SECS
        .saturating_mul(1u32.checked_shl(earlier).unwrap_or(u32::MAX))
        .min(BACKOFF_CAP_SECS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_up_to_its_cap() {
        let first: Vec<u32> = (0..6).map(backoff_secs).collect();
        assert_eq!(first, [20, 40, 80, 160, 300, 300]);
        assert_eq!(backoff_secs(u32::MAX), 300);
    }
}
