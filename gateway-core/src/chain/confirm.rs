//! The confirmation and reorg-reconciliation loop.
//!
//! A singleton loop ([`CONFIRM_QUEUE`]) drives every live record toward a
//! terminal state. The on-chain index is none of its business: the forward scan reads a
//! confirmed record out of its block like any other.
//!
//! # One pass
//!
//! Each iteration takes the attempts still to be watched and asks the provider about all of
//! them in one batched [`crate::chain::gateway::ChainGateway::get_tx_confirmations`] call:
//!
//! - those that have not landed yet;
//! - those that landed and are not settled;
//! - the `confirmed` ones still within the settlement window, so that a reorg after the
//!   confirmation is caught.
//!
//! What happens to an attempt follows from that answer alone. The height stored with it is
//! where it was seen last: if the block has been replaced since, counting confirmations from
//! it would settle a transaction that is no longer on chain. So a transaction is settled
//! only when the provider has it on chain now, at the threshold or deeper; below it, the
//! coordinates are brought up to date.
//!
//! A transaction gone from chain is rolled back only under a TWO-SOURCE gate: the
//! materialised tip has advanced past the rollback window since it was seen (the arithmetic
//! source) AND the fresh answer has it gone (the observation source).
//!
//! One that never lands is surfaced for the operator. It is never refunded on age or
//! absence alone, because a transaction with no validity interval can still land later.
//!
//! # Rollback
//!
//! A confirmed reorg resubmits a cancelling replacement that spends an input of
//! the rolled-back transaction, so at most one of the two can ever land; the state
//! clear and the resubmit enqueue happen in one transaction. A record is refunded
//! and marked `permanent_failure` only on proof of death: a conflicting spend of
//! one of its inputs that has itself reached settlement depth, so the original can
//! never re-land and settle an already-refunded record. Elapsed time or a bare
//! "absent from this block" is never sufficient.
//!
//! # Rate-limit storm
//!
//! When every gateway attempt in an iteration returned 429 the handler returns
//! [`JobOutcome::Defer`] for the rate-limit backoff window, which does NOT consume
//! the single attempt the queue allows: a sustained storm parks the loop instead
//! of failing it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::chain::attempt::{self, AttemptInput};
use crate::chain::gateway::{observed, TxConfirmation};
use crate::chain::replace::{hand_over_in_tx, Timing};
use crate::ledger::journal::{insert_ledger_entry, LedgerEntry};
use crate::runtime::locks::AdvisoryLock;
use crate::runtime::{Backoff, JobContext, JobHandler, JobOutcome};
use crate::wallet::utxo::{self, UtxoRef};
use crate::Result;

/// The ledger kind the publish route debited the account's balance under: the
/// network+service charge keyed on the record id (storage is debited separately
/// at upload). The permanent-failure auto-refund reads the debit back under this
/// kind and credits the same magnitude.
const PUBLISH_DEBIT_KIND: &str = "poe_publish";

/// The ledger kind the permanent-failure auto-refund credits the network+service
/// charge back under, keyed on the record id. Reusing the failure cause is fine:
/// both a submit-permanent-failure and a reorg-cap exhaustion credit the same
/// reversal of the same debit, and the precise cause is recorded on the
/// `refund_intent.reason` row that rides the same transaction.
const PUBLISH_REFUND_KIND: &str = "refund_rollback";

/// The queue the confirmation loop runs on.
pub const CONFIRM_QUEUE: &str = "cardano_confirm";

/// The advisory lock a confirm pass holds from its chain lookup to its last change.
pub const CONFIRM_ADVISORY_LOCK: &str = "cw_core_chain_confirm";

/// Steady-state loop cadence, matched to Cardano's block time so the loop sees
/// roughly one new block per iteration.
pub const CONFIRM_REENQUEUE_SECS: u32 = 20;

/// The maximum number of attempts each pass of an iteration takes up.
pub const CONFIRM_BATCH_LIMIT: i64 = 500;

/// The number of confirmations a record must accrue to be settled. (A deployment
/// may override this; the loader reads it from config.)
pub const DEFAULT_CONFIRMATION_THRESHOLD: u64 = 15;

/// How far past a record's block height the tip must advance before a missing
/// transaction is treated as a reorg candidate (the arithmetic half of the
/// two-source gate).
pub const DEFAULT_ROLLBACK_WINDOW_BLOCKS: u64 = 15;

/// The post-confirmation window, in blocks, a `confirmed` record is re-verified
/// over so a reorg shortly after settlement is still caught (~2x the threshold).
pub const DEFAULT_SETTLEMENT_REVERIFY_BLOCKS: u64 = 30;

/// The maximum number of times a reorg may roll a record back and resubmit a
/// cancelling replacement before the loop stops issuing replacements.
pub const DEFAULT_MAX_ROLLBACK_RETRIES: u32 = 5;

/// How long an attempt may sit in the mempool past its `mempool_entered_at` before
/// it is marked `stuck` and surfaced as an operator-reconcile alert. This gates
/// only alerting; under the no-validity-interval model a stuck attempt is never
/// refunded or restored on age, only on a settlement-deep conflicting spend.
pub const DEFAULT_MEMPOOL_ALERT_AFTER: Duration = Duration::from_secs(1800);

/// How long an attempt may sit in the mempool before, on a fresh "not found"
/// lookup, its alert is escalated to "long-stuck, presumed dead". This too gates
/// only alerting: a not-found transaction can still be rebroadcast and land while
/// its inputs are unspent, so absence is never a proof of death.
pub const DEFAULT_MEMPOOL_PROOF_OF_DEATH_AFTER: Duration = Duration::from_secs(7200);

/// The number of times a confirm/abandon wallet mutation may yield on wallet-lock
/// contention before it escalates from a non-blocking try-acquire to a
/// bounded-deadline fair acquire, so a persistently-contended record's mutation is
/// applied in bounded time rather than only eventually. A `yield_count` past this
/// threshold is also surfaced as an operator-reconcile anomaly.
pub const DEFAULT_MAX_LOCK_YIELDS: u32 = 5;

/// The bounded deadline the escalated fair acquire waits for the wallet lock, once
/// a mutation has yielded past [`DEFAULT_MAX_LOCK_YIELDS`].
pub const DEFAULT_FAIR_LOCK_DEADLINE: Duration = Duration::from_secs(5);

/// The backoff a yielded confirm/abandon mutation stamps as `next_attempt_after`,
/// so the next pass retries it after the wait rather than busy-spinning.
pub const LOCK_YIELD_BACKOFF: Duration = Duration::from_secs(2);

/// The confirmation loop's tuning, read from config so a deployment can override
/// the thresholds without a code change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmConfig {
    /// Confirmations required to settle a record.
    pub confirmation_threshold: u64,
    /// Blocks past a record's height before a missing transaction is a reorg
    /// candidate.
    pub rollback_window_blocks: u64,
    /// Blocks past settlement a `confirmed` record is re-verified over.
    pub settlement_reverify_blocks: u64,
    /// The rollback-retry budget: how many cancelling replacements a record may be
    /// rolled forward with before the loop stops issuing them.
    pub max_rollback_retries: u32,
    /// How long an attempt may sit in the mempool before it is marked `stuck` and
    /// alerted (gates alerting only, never a refund).
    pub mempool_alert_after: Duration,
    /// How long an attempt may sit in the mempool before a fresh not-found lookup
    /// escalates its alert (gates alerting only, never a refund).
    pub mempool_proof_of_death_after: Duration,
    /// How many wallet-lock yields a confirm/abandon mutation may take before it
    /// escalates to a bounded-fair acquire.
    pub max_lock_yields: u32,
    /// The bounded deadline the escalated fair acquire waits for the wallet lock.
    pub fair_lock_deadline: Duration,
}

impl ConfirmConfig {
    /// The settlement depth a conflicting spend must reach to count as proof of
    /// death: the same confirmation threshold a normal record settles at, so a
    /// conflicting spend that is itself reorged out before this depth cannot
    /// un-prove the death of the attempt it conflicts with.
    #[must_use]
    pub fn settlement_depth(&self) -> u64 {
        self.confirmation_threshold
    }

    /// How many blocks behind the tip a landed attempt is still re-verified: the
    /// configured window, but never less than the confirmation threshold. A reorg can
    /// move a `confirmed` attempt to a newer block, where it is below the threshold
    /// again, and only this lookup watches it until it is as deep as a settled one.
    #[must_use]
    pub fn reverify_window(&self) -> u64 {
        self.settlement_reverify_blocks
            .max(self.confirmation_threshold)
    }
}

impl Default for ConfirmConfig {
    fn default() -> Self {
        Self {
            confirmation_threshold: DEFAULT_CONFIRMATION_THRESHOLD,
            rollback_window_blocks: DEFAULT_ROLLBACK_WINDOW_BLOCKS,
            settlement_reverify_blocks: DEFAULT_SETTLEMENT_REVERIFY_BLOCKS,
            max_rollback_retries: DEFAULT_MAX_ROLLBACK_RETRIES,
            mempool_alert_after: DEFAULT_MEMPOOL_ALERT_AFTER,
            mempool_proof_of_death_after: DEFAULT_MEMPOOL_PROOF_OF_DEATH_AFTER,
            max_lock_yields: DEFAULT_MAX_LOCK_YIELDS,
            fair_lock_deadline: DEFAULT_FAIR_LOCK_DEADLINE,
        }
    }
}

/// The policy for the confirm queue: a singleton loop (one in-flight iteration
/// across the deployment), a single attempt (the handler defers on a storm rather
/// than failing, so it never needs the runtime's retry), a fixed re-enqueue
/// cadence matched to block time, and a long lease covering a full batched pass.
#[must_use]
pub fn confirm_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        CONFIRM_QUEUE,
        1,
        Backoff::Fixed {
            base_secs: CONFIRM_REENQUEUE_SECS,
        },
        600,
    )
}

/// A schedule that fires the confirmation loop every 20 seconds. The
/// singleton-loop policy keeps a single iteration in flight; the cron tick is the
/// steady wake-up between handler-driven re-enqueues.
#[must_use]
pub fn confirm_schedule() -> crate::runtime::scheduler::CronSchedule {
    // croner supports seconds-resolution; every 20 seconds is "*/20 * * * * *".
    crate::runtime::scheduler::CronSchedule::new(
        "*/20 * * * * *",
        CONFIRM_QUEUE,
        serde_json::Value::Null,
    )
}

/// The materialised-tip upsert: monotonic per network via GREATEST.
///
/// The indexer is the single owner of the `/tip` HTTP read and writes this row;
/// the confirm loop measures its windows from it and the protocol-parameter populate loop
/// reads its epoch. GREATEST guarantees a behind-the-times observation can never
/// regress a higher tip already known.
///
/// The epoch is adopted only when the observation carried a STRICTLY higher tip
/// height (and that height itself carried an epoch). The strict comparison is
/// deliberate: an equal-height observation must never swap the recorded epoch,
/// since two replicas (or a delayed retry) can report the same height with
/// epoch readings from different instants, and the later-arriving one could be
/// the stale one. So the epoch always belongs to the highest height ever
/// observed, and an equal-height race can never corrupt it. A strictly-higher
/// observation carries its OWN epoch onto the new height (no COALESCE with the
/// prior): the stored `(height, epoch)` pair is always coherent, describing one
/// tip. If that observation omitted the epoch the stored epoch becomes NULL,
/// which makes the populate loop do a single `/tip` fallback to recover the real
/// epoch rather than serve the prior (older-height) epoch as if it were current.
/// Every real provider returns the epoch with the tip (Koios `epoch_no`,
/// Blockfrost `epoch`), so that fallback is effectively unreachable; the NULL
/// path exists only so a height can never advance while the stored epoch silently
/// belongs to an older height.
/// Returns the materialised (monotonic) tip height AFTER the upsert: GREATEST of
/// the new observation and any height already recorded. A behind-the-times
/// observation (a stale fallback `/tip`, a provider whose tip regressed) therefore
/// yields the higher stored height, never the regressed value — so a caller that
/// compares the scan cursor against this height can never be fooled into looking
/// caught-up (and stalling, or jumping past records) by a momentary tip
/// regression.
pub async fn upsert_tip(
    pool: &sqlx::PgPool,
    network: &str,
    tip_block_height: u64,
    tip_epoch: Option<u64>,
) -> Result<u64> {
    let height = i64::try_from(tip_block_height)
        .map_err(|_| crate::Error::Config("tip block height overflow".into()))?;
    let epoch = tip_epoch
        .map(|e| i32::try_from(e).map_err(|_| crate::Error::Config("tip epoch overflow".into())))
        .transpose()?;
    let materialised: i64 = sqlx::query_scalar(
        "INSERT INTO cw_core.cardano_tip (network, tip_block_height, tip_epoch, tip_observed_at) \
         VALUES ($1, $2, $3, now()) \
         ON CONFLICT (network) DO UPDATE SET \
           tip_block_height = GREATEST(cw_core.cardano_tip.tip_block_height, EXCLUDED.tip_block_height), \
           tip_epoch = CASE \
             WHEN EXCLUDED.tip_block_height > cw_core.cardano_tip.tip_block_height \
               THEN EXCLUDED.tip_epoch \
             ELSE cw_core.cardano_tip.tip_epoch \
           END, \
           tip_observed_at = EXCLUDED.tip_observed_at \
         RETURNING tip_block_height",
    )
    .bind(network)
    .bind(height)
    .bind(epoch)
    .fetch_one(pool)
    .await?;
    u64::try_from(materialised)
        .map_err(|_| crate::Error::Config("materialised tip height is negative".into()))
}

/// Read the materialised tip height for a network, or `None` when the indexer has
/// not yet recorded one.
pub async fn read_tip(pool: &sqlx::PgPool, network: &str) -> Result<Option<u64>> {
    let height: Option<i64> =
        sqlx::query_scalar("SELECT tip_block_height FROM cw_core.cardano_tip WHERE network = $1")
            .bind(network)
            .fetch_optional(pool)
            .await?;
    match height {
        Some(h) => Ok(Some(u64::try_from(h).map_err(|_| {
            crate::Error::Config("stored tip height is negative".into())
        })?)),
        None => Ok(None),
    }
}

/// Read the materialised tip epoch for a network: `None` when no tip row exists
/// yet (cold start) and `None` when a row exists but carries no epoch (a provider
/// that omitted it, or a row written before the epoch was materialised). The
/// protocol-parameter populate loop reads this to learn the current epoch without
/// its own `/tip` call, and falls back to a single provider tip read on `None`.
pub async fn read_tip_epoch(pool: &sqlx::PgPool, network: &str) -> Result<Option<u64>> {
    let epoch: Option<i32> =
        sqlx::query_scalar("SELECT tip_epoch FROM cw_core.cardano_tip WHERE network = $1")
            .bind(network)
            .fetch_optional(pool)
            .await?
            .flatten();
    match epoch {
        Some(e) => Ok(Some(u64::try_from(e).map_err(|_| {
            crate::Error::Config("stored tip epoch is negative".into())
        })?)),
        None => Ok(None),
    }
}

/// A terminal-failure reason, stored on the refund intent and the
/// permanent-failure event. The full taxonomy spans the submit terminal arms and
/// the confirm-side give-up paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefundReason {
    /// The transaction could not be built after the attempt budget (submit).
    TxBuildFailed,
    /// The record exceeded the protocol byte budget (submit, immediate).
    ByteBudgetExceeded,
    /// A reorg rolled the record back more times than the retry budget allows.
    RollbackRetriesExhausted,
    /// A cancelling replacement could not be built because its forced-input set
    /// was empty or malformed (submit, immediate). Without forced inputs the
    /// replacement cannot guarantee it cancels the rolled-back transaction, so the
    /// record is refunded rather than resubmitted as a non-cancelling (and thus
    /// double-publishing) submit.
    ReplacementInputsMissing,
    /// A cancelling replacement's recorded inputs did not intersect the superseded
    /// original's, so it would not have cancelled the transaction it replaced
    /// (submit, immediate). Rejected at record time before any broadcast.
    ReplacementDoesNotConflict,
    /// The node rejected the transaction body deterministically (a ledger-invalid
    /// or already-spent submit). The recorded attempt was abandoned with its inputs
    /// restored, and the record refunded (submit, immediate).
    NodeRejected,
}

impl RefundReason {
    /// The stable string stored in `refund_intent.reason`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            RefundReason::TxBuildFailed => "tx_build_failed",
            RefundReason::ByteBudgetExceeded => "byte_budget_exceeded",
            RefundReason::RollbackRetriesExhausted => "rollback_retries_exhausted",
            RefundReason::ReplacementInputsMissing => "replacement_inputs_missing",
            RefundReason::ReplacementDoesNotConflict => "replacement_does_not_conflict",
            RefundReason::NodeRejected => "node_rejected",
        }
    }
}

/// The outbox event type emitted alongside a refund intent. The host's billing
/// hook consumes it; the engine never moves money.
pub const REFUND_INTENT_EVENT_TYPE: &str = "poe.refund-intent";

/// The subject kind the mempool-reconcile alerts are appended under, keyed by the
/// stuck attempt's id so an operator can list and act on the exact attempt.
pub const CHAIN_ATTEMPT_SUBJECT_KIND: &str = "chain_attempt";

/// The operator-facing alert raised when a broadcast attempt has sat in the
/// mempool past the alert threshold. It is a queryable reconcile state, NOT a
/// refund: the attempt's inputs stay reserved and it can still land. The operator
/// resolution is to replace the transaction ([`crate::chain::replace`]); only the
/// settlement-deep confirmation of the replacement restores inputs.
pub const MEMPOOL_STUCK_EVENT: &str = "chain.attempt.stuck";

/// The operator-facing alert escalation raised when a stuck attempt is past the
/// long horizon AND a fresh gateway lookup reports it not found. Under the
/// no-validity-interval model a not-found transaction can still be rebroadcast and
/// land while its inputs are unspent, so this is still alert-only: it never
/// abandons, restores inputs, or refunds.
pub const MEMPOOL_PRESUMED_DEAD_EVENT: &str = "chain.attempt.presumed-dead";

/// The operator-facing alert raised when the cancelling replacement of an attempt
/// could not be made. The attempt stays live and its record rides it again.
pub const REPLACEMENT_FAILED_EVENT: &str = "chain.attempt.replacement-failed";

/// Flip a record to `permanent_failure`, insert its single refund intent, and
/// emit the refund-intent outbox event, all in one transaction.
///
/// The insert is `ON CONFLICT (record_id) DO NOTHING`, so single-refund is a
/// by-construction property: no matter how many terminal arms (submit build/
/// gateway/byte-budget, the rollback cap, the mempool give-up) converge on a
/// record, at most one intent and one billing event ever exist. The flip is
/// guarded on the record still being in a non-terminal state so a path that lost
/// a race does not re-emit, and on no transaction of it being able to land.
/// Returns `true` when this call performed the flip (it owned the refund), `false`
/// when another path had already terminated the record or one of its transactions
/// is not dead.
pub async fn record_permanent_failure(
    pool: &sqlx::PgPool,
    record_id: Uuid,
    reason: RefundReason,
    detail: &serde_json::Value,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let flipped = record_permanent_failure_in_tx(&mut tx, record_id, reason, detail).await?;
    if flipped {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(flipped)
}

/// Flip a record to `permanent_failure`, insert its single refund intent,
/// auto-credit the network+service publish debit back to the account's balance,
/// and emit the refund-intent + permanent_failure events within a caller-owned
/// transaction.
///
/// Same single-refund-by-construction discipline as [`record_permanent_failure`],
/// but the writes ride the caller's transaction so a terminal flip commits
/// atomically with whatever else the caller is doing. The submit path's
/// deterministic-node-reject arm uses this to abandon the recorded attempt, restore
/// its inputs, AND refund the record in ONE transaction, so a crash can never leave
/// a record abandoned-but-unrefunded (which a redelivery could not recover, since
/// the abandoned attempt's deterministic tx_hash would collide on rebuild).
///
/// # The auto-refund
///
/// The engine credits the publish debit back to `cw_core.balance` itself rather
/// than leaving the operator to compute and apply it: a service that permanently
/// failed must not bill the account. The credit is the exact negated magnitude of
/// the record's `poe_publish` debit (network+service), keyed on the record id, in
/// THIS transaction. It is storage-EXCLUDED on purpose: storage is charged
/// separately at upload against the funding source, and once the ciphertext is
/// durably on Arweave the bytes exist forever, so a publish failure never reverses
/// the storage charge — it reverses only the on-chain publish the account paid for
/// and never received. The auto-refund mirrors the storage `storage_hold_release`
/// pattern exactly (a positive `LedgerEntry` keyed on the failing unit's id, in the
/// same transaction as the state change) so the two failure-refund paths read as
/// one pattern.
///
/// A record with NO publish debit (an operator-direct, free-window, or deduped
/// publish that was never debited) is credited nothing: the lookup finds no row and
/// the refund is skipped cleanly.
///
/// # Never while a transaction can land
///
/// A record is refunded only when every attempt of it is `abandoned`, whatever the
/// caller knew when it decided to give up. An attempt in any other state, a
/// superseded one included, may still anchor the record, and the account would then
/// have the publish and the money.
///
/// Returns `true` when this call performed the flip (it owned the refund), `false`
/// when the record was already terminal (a converging arm writes nothing twice) or
/// has an attempt that is not dead.
pub async fn record_permanent_failure_in_tx(
    tx: &mut sqlx::PgConnection,
    record_id: Uuid,
    reason: RefundReason,
    detail: &serde_json::Value,
) -> Result<bool> {
    // Lock the record first, so that the check below sees every attempt committed
    // before the flip: recording one claims the record under this same lock.
    sqlx::query("SELECT 1 FROM cw_core.poe_record WHERE id = $1 FOR UPDATE")
        .bind(record_id)
        .execute(&mut *tx)
        .await?;

    // Flip the record to permanent_failure, guarded on it still being in a
    // non-terminal state with no attempt that may land. A path that lost the race to another terminal arm
    // (a rollback cap, a concurrent submit failure) updates zero rows and returns
    // false WITHOUT writing the refund intent or the events a second time, so a
    // converging arm never double-emits.
    let flipped = sqlx::query(
        "UPDATE cw_core.poe_record \
         SET status = 'permanent_failure', block_height = NULL, block_time = NULL \
         WHERE id = $1 AND status IN ('submitting', 'submitted', 'confirmed') \
           AND NOT EXISTS (SELECT 1 FROM cw_core.chain_attempt \
                           WHERE record_id = $1 AND status <> 'abandoned')",
    )
    .bind(record_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;

    if !flipped {
        return Ok(false);
    }

    // The refund intent is the durable single-refund hook: PK on record_id makes
    // a second insert (a crash-replay, or a different terminal arm) a no-op, so
    // at most one refund intent ever exists for a record regardless of how many
    // terminal paths converge.
    sqlx::query(
        "INSERT INTO cw_core.refund_intent (record_id, reason, detail) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (record_id) DO NOTHING",
    )
    .bind(record_id)
    .bind(reason.as_str())
    .bind(detail)
    .execute(&mut *tx)
    .await?;

    // Credit the network+service publish debit back to the account, in this same
    // transaction. Idempotent on (kind, ref): a re-run of the permanent-failure
    // path, or two terminal arms (a reorg cap and a submit failure) converging on
    // one record, nets exactly ONE refund credit. The returned amount is woven into
    // the refund-intent event so an operator can display "refunded X" directly.
    let refunded_micros = refund_publish_debit_in_tx(&mut *tx, record_id).await?;

    // Two events ride the same transaction: the refund-intent the host's billing
    // hook consumes, then the permanent_failure status the SSE consumer sees. Both
    // append inside this transaction so they commit or roll back with the flip. The
    // refund-intent carries the auto-credited amount so a consumer need not
    // reconstruct it from the ledger; the permanent_failure event keeps the caller's
    // raw detail (its projection reads `reason` for the submit-failed wire name).
    let subject_id = record_id.to_string();
    let refund_event_detail = with_refund_amount(detail, refunded_micros);
    crate::events::append_subject_event(
        &mut *tx,
        "poe_record",
        &subject_id,
        REFUND_INTENT_EVENT_TYPE,
        &refund_event_detail,
    )
    .await?;
    crate::events::append_subject_event(
        &mut *tx,
        "poe_record",
        &subject_id,
        "permanent_failure",
        detail,
    )
    .await?;

    Ok(true)
}

/// Credit the record's network+service publish debit back to the owning account's
/// balance, idempotently, within the caller's transaction. Returns the magnitude
/// credited (`0` when the record had no publish debit to reverse).
///
/// The debit and the account both come from the record's `poe_publish` ledger
/// entries: the credit is the exact negated sum of those rows, applied to the same
/// account they debited, so the reversal cancels the charge precisely and can never
/// credit an account the record never debited. Storage is never read here, so the
/// refund is network+service-only by construction — there is no storage row to
/// exclude because storage was charged on a different kind against a funding source.
///
/// A retried permanent-failure path (or a second converging terminal arm) re-runs
/// this and collides on the `(kind, ref)` unique index (and the cross-kind refund
/// unique index), so [`insert_ledger_entry`] is an idempotent no-op the second time
/// and the net effect is exactly one credit.
async fn refund_publish_debit_in_tx(tx: &mut sqlx::PgConnection, record_id: Uuid) -> Result<i64> {
    // Read the publish debit and the account it was charged to off the ledger
    // itself, so the credit matches the debit's account and magnitude exactly. An
    // operator-direct / free-window / deduped publish has no such row.
    let debit: Option<(Uuid, i64)> = sqlx::query_as(
        "SELECT account_id, SUM(amount_micros)::bigint \
         FROM cw_core.balance_ledger \
         WHERE kind = $1 AND ref = $2 \
         GROUP BY account_id",
    )
    .bind(PUBLISH_DEBIT_KIND)
    .bind(record_id.to_string())
    .fetch_optional(&mut *tx)
    .await?;

    let Some((account_id, debit_micros)) = debit else {
        // No publish debit for this record: nothing to refund. (Free-window, deduped,
        // or operator-direct publish that was never billed.)
        return Ok(0);
    };

    // The debit is signed-negative; the credit is its positive reversal. A
    // non-negative debit (a malformed or already-zeroed row) leaves nothing to
    // refund.
    let refund_micros = debit_micros.saturating_neg();
    if refund_micros <= 0 {
        return Ok(0);
    }

    let credit = LedgerEntry {
        account_id,
        kind: PUBLISH_REFUND_KIND.to_string(),
        amount_micros: refund_micros,
        r#ref: Some(record_id.to_string()),
        quote_id: None,
        metadata: serde_json::json!({}),
        request_id: None,
    };
    // insert_ledger_entry is idempotent on (kind, ref): a converging or replayed
    // call collides and is a no-op, so the record is credited exactly once.
    insert_ledger_entry(&mut *tx, &credit).await?;
    Ok(refund_micros)
}

/// Merge the auto-credited refund magnitude into a copy of the caller's refund
/// detail, so the `poe.refund-intent` event carries `refund_usd_micros` alongside
/// the caller's existing fields. A non-object detail is replaced by an object
/// carrying the original detail under `detail` plus the amount.
fn with_refund_amount(detail: &serde_json::Value, refund_usd_micros: i64) -> serde_json::Value {
    match detail {
        serde_json::Value::Object(map) => {
            let mut merged = map.clone();
            merged.insert(
                "refund_usd_micros".to_string(),
                serde_json::Value::from(refund_usd_micros),
            );
            serde_json::Value::Object(merged)
        }
        other => serde_json::json!({
            "detail": other,
            "refund_usd_micros": refund_usd_micros,
        }),
    }
}

/// The outcome of reconciling one attempt in an iteration, aggregated into the
/// per-iteration summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// Crossed the threshold; the attempt is `confirmed` and (for a publish/
    /// replacement) its record is flipped.
    Confirmed,
    /// On chain below threshold and inside the window; live progress (coordinates
    /// re-pinned, no terminal transition).
    Progress,
    /// A reorged-out attempt with budget remaining; superseded by a cancelling
    /// replacement (the original stays reconcilable until provably dead).
    RollbackRetry,
    /// A reorged-out attempt with the rollback budget exhausted; left in the
    /// operator-reconcile state (no automatic refund under the no-validity-interval
    /// model).
    RollbackBudgetExhausted,
    /// A reorg candidate not yet past the safety window; left unchanged.
    RollbackPendingWindow,
    /// A loser abandoned by a settlement-deep conflicting spend: exclusive inputs
    /// restored, outputs tombstoned, refund written only on a never-confirmed
    /// record.
    AbandonedByConflict,
    /// Not landed yet; left in place. Never abandoned on age or absence.
    Mempool,
    /// Not landed for longer than the alert threshold: marked `stuck`, and the operator
    /// told. Never refunded, restored, or abandoned for it.
    Stuck,
    /// Stuck past the long horizon and not found: the operator told so. Nothing else.
    PresumedDead,
    /// The provider gave no clear answer about it; left unchanged and asked again.
    Unanswered,
    /// A wallet-mutating arm yielded on wallet-lock contention; re-queued with a
    /// bounded backoff and retried on a later pass.
    Yielded,
}

/// The aggregate result of one confirmation iteration, for the summary log and
/// the handler's outcome.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IterationSummary {
    /// Attempts that crossed the threshold this iteration.
    pub confirmed: u64,
    /// Live-progress re-pins.
    pub progress: u64,
    /// Reorged-out attempts superseded by a cancelling replacement.
    pub rollback_retry: u64,
    /// Reorged-out attempts left in the reconcile state at the rollback budget.
    pub rollback_budget_exhausted: u64,
    /// Reorg candidates still inside the safety window.
    pub rollback_pending_window: u64,
    /// Losers abandoned by a settlement-deep conflicting spend.
    pub abandoned_by_conflict: u64,
    /// Attempts that have not landed yet, and are not worth an alert this time.
    pub mempool: u64,
    /// Attempts the provider gave no clear answer about.
    pub unanswered: u64,
    /// Attempts marked `stuck` this iteration, each alerted once.
    pub stuck: u64,
    /// Stuck attempts the operator was told are not to be found, each once.
    pub presumed_dead: u64,
    /// Wallet-mutating arms that yielded on wallet-lock contention and were
    /// re-queued.
    pub yielded: u64,
    /// When every provider in the failover pair was rate-limited this iteration,
    /// the instant the cooldown lifts; `None` otherwise. The handler defers until
    /// this instant rather than failing the iteration.
    pub rate_limited_until: Option<DateTime<Utc>>,
}

/// The confirmation-loop job handler.
///
/// Register it on the runtime against [`CONFIRM_QUEUE`] with [`confirm_policy`]
/// and [`confirm_schedule`]. It owns its pool, the chain gateway it asks, the network it
/// reconciles, the tuning config, and the wallet config a `confirmed` flip promotes the
/// record's spends against.
pub struct ConfirmHandler<G: crate::chain::gateway::ChainGateway> {
    pool: sqlx::PgPool,
    gateway: G,
    network: String,
    config: ConfirmConfig,
    wallet_config: crate::wallet::config::WalletConfig,
}

impl<G: crate::chain::gateway::ChainGateway> ConfirmHandler<G> {
    /// Build a confirmation handler.
    ///
    /// `wallet_config` supplies the lovelace band a confirmed record's change is
    /// re-evaluated against and is the source of the wallet network: the
    /// `confirmed` flip advances the record's spent inputs to `confirmed_spent`
    /// and promotes its change in the same transaction.
    pub fn new(
        pool: sqlx::PgPool,
        gateway: G,
        network: impl Into<String>,
        config: ConfirmConfig,
        wallet_config: crate::wallet::config::WalletConfig,
    ) -> Self {
        Self {
            pool,
            gateway,
            network: network.into(),
            config,
            wallet_config,
        }
    }

    /// Run one confirmation iteration and return what it did. Used by the handler and by
    /// integration tests that drive the loop directly.
    ///
    /// An attempt that fails to reconcile does not keep the others waiting: the first such
    /// error is returned once all have had their turn. A rate-limit storm changes nothing
    /// and is reported for the handler to defer on.
    pub async fn run_iteration(&self) -> Result<IterationSummary> {
        let tip = read_tip(&self.pool, &self.network).await?.ok_or_else(|| {
            crate::Error::Config(format!("no materialised tip for {}", self.network))
        })?;
        let mut summary = IterationSummary::default();

        let attempts = self.watched_attempts(tip).await?;
        if attempts.is_empty() {
            return Ok(summary);
        }
        // Stamped before the lookup, not after it: a batch the providers keep failing
        // on goes to the back of the order like any other instead of blocking the rest.
        let ids: Vec<Uuid> = attempts.iter().map(|a| a.attempt_id).collect();
        attempt::mark_polled(&self.pool, &ids).await?;

        let hashes: Vec<[u8; 32]> = attempts.iter().map(|a| a.tx_hash).collect();
        let answers = match self.gateway.get_tx_confirmations(&hashes).await {
            Ok(answers) => answers,
            // Every provider returned 429: the handler defers until the cooldown lifts,
            // which does NOT burn the single attempt the queue allows.
            Err(err) => match rate_limit_storm_until(&err) {
                Some(until) => {
                    summary.rate_limited_until = Some(until);
                    return Ok(summary);
                }
                None => return Err(err),
            },
        };

        let mut failure = None;
        for live in &attempts {
            let answer = observed(&answers, &live.tx_hash);
            match self.reconcile_attempt(live, answer, tip).await {
                Ok(outcome) => tally(&mut summary, outcome),
                Err(error) => {
                    tracing::error!(
                        attempt_id = %live.attempt_id,
                        error = %error,
                        "an attempt could not be reconciled with the chain"
                    );
                    failure.get_or_insert(error);
                }
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(summary),
        }
    }

    /// The attempts this iteration asks the chain about, those that have not landed first.
    ///
    /// The two sets are batched apart, so that attempts which never land cannot crowd out
    /// the ones to be settled. A settled attempt past [`ConfirmConfig::reverify_window`]
    /// is past any reorg and is never asked about again.
    async fn watched_attempts(&self, tip: u64) -> Result<Vec<LiveAttempt>> {
        let mut attempts = attempt::load_unlanded_attempts(&self.pool, CONFIRM_BATCH_LIMIT).await?;
        attempts.extend(
            attempt::load_landed_attempts(
                &self.pool,
                tip,
                self.config.reverify_window(),
                CONFIRM_BATCH_LIMIT,
            )
            .await?,
        );
        Ok(attempts.into_iter().map(LiveAttempt::from).collect())
    }

    /// Reconcile one attempt against a fresh gateway observation, running the
    /// reorg decision tree when the attempt was on chain and is now gone.
    ///
    /// The TWO-SOURCE gate is enforced here: a rollback runs only when the attempt
    /// was previously on chain (`first_seen_on_chain_at` set) AND the fresh
    /// observation reports it gone AND the tip is past the safety window. An attempt
    /// is never abandoned on age or absence: one that is gone without a conflicting spend
    /// stays watched, and the operator is told.
    async fn reconcile_attempt(
        &self,
        live: &LiveAttempt,
        answer: TxConfirmation,
        tip: u64,
    ) -> Result<ReconcileOutcome> {
        let (counted, block_height, block_time) = match answer {
            // The observed coordinates count, not the stored ones: a reorg can
            // re-include the transaction at a new height.
            TxConfirmation::OnChain {
                num_confirmations,
                block_height,
                block_time,
            } => (num_confirmations, block_height, block_time),
            // Never seen on chain, so still in a mempool for all we know.
            TxConfirmation::NotOnChain if live.first_seen_on_chain_at.is_none() => {
                // One that has been waiting for long may have lost its input already, to a
                // transaction that settled when this one was not among its rivals.
                if matches!(
                    live.status,
                    attempt::AttemptStatus::Stuck | attempt::AttemptStatus::Superseded
                ) {
                    if let Some(conflict) = self.settled_conflict(live, tip).await? {
                        return self.abandon_by_conflict(live, &conflict).await;
                    }
                }
                return self
                    .alert_unlanded(live, answer)
                    .await
                    .map(|alerted| alerted.unwrap_or(ReconcileOutcome::Mempool));
            }
            // It WAS on chain: this is the second source of the reorg gate.
            TxConfirmation::NotOnChain => return self.decide_rollback(live, tip).await,
            // Nothing learnt of where it is. For one that has not been seen on chain that is
            // worth an alert all the same, if it lasts.
            TxConfirmation::Inconclusive if live.block_height.is_some() => {
                return Ok(ReconcileOutcome::Unanswered);
            }
            TxConfirmation::Inconclusive => {
                return self
                    .alert_unlanded(live, answer)
                    .await
                    .map(|alerted| alerted.unwrap_or(ReconcileOutcome::Unanswered));
            }
        };
        // Nobody has said that a node took it: the answer to its send was lost.
        if live.status == attempt::AttemptStatus::Recorded {
            attempt::mark_sent(&self.pool, live.attempt_id).await?;
        }
        // The count and the height can come from two requests, with a reorg in between that
        // moved the transaction to a newer block. The depth that settles it is one the
        // height bears out as well.
        let depth = counted.min((tip + 1).saturating_sub(block_height));
        if depth >= self.config.confirmation_threshold {
            self.confirm_attempt(live, block_height, block_time, tip)
                .await
        } else {
            self.repin_attempt(live, block_height, block_time).await?;
            Ok(ReconcileOutcome::Progress)
        }
    }

    /// The reorg decision for an attempt the two-source gate has confirmed gone:
    /// not past the safety window yet -> pending; past it with budget remaining ->
    /// supersede with a cancelling replacement (the original stays reconcilable);
    /// past it with the budget exhausted -> leave it in the reconcile state (no
    /// automatic refund under the no-validity-interval model).
    async fn decide_rollback(&self, live: &LiveAttempt, tip: u64) -> Result<ReconcileOutcome> {
        // Absence alone proves nothing yet: a brief one, a few blocks deep, is a hiccup of
        // the provider or a reorg that takes the transaction in again. It counts only under
        // one of the two proofs that drive a rollback: a settlement-deep conflicting spend,
        // or the tip past the rollback window since the transaction was last seen (the
        // arithmetic half of the two-source gate). `Confirmed` is not terminal here: the
        // settlement window re-checks confirmed attempts for exactly this.
        let past_window = match live.block_height {
            Some(height) => tip.saturating_sub(height) >= self.config.rollback_window_blocks,
            None => true,
        };
        let conflict = self.settled_conflict(live, tip).await?;
        if !past_window && conflict.is_none() {
            return Ok(ReconcileOutcome::RollbackPendingWindow);
        }
        // The transaction is in no block, so the ledger must stop saying that it is, and the
        // attempt must be live again: a confirmed one can be neither abandoned nor replaced.
        if live.block_height.is_some() && !self.take_off_chain(live).await? {
            // Another pass moved it first, or a submit holds the wallet. The next pass
            // observes it again.
            return Ok(ReconcileOutcome::RollbackPendingWindow);
        }

        // The single money-moving proof: a confirmed transaction has spent one of
        // this attempt's inputs AND that conflicting spend has itself reached the
        // settlement depth. Only then is the attempt provably dead and its inputs
        // restored / its record refunded. This is gated on the CONFLICTING spend's
        // own settlement depth, not on this attempt's window, so it is checked first:
        // a reorged-out original (whose own coordinates are cleared) is still
        // abandoned the instant a settlement-deep conflicting spend exists. A
        // gone-but-no-settlement-deep-conflict attempt is NEVER abandoned, restored,
        // or refunded: a shallow conflicting spend can be reorged out and the
        // original re-land, and an absent transaction can be rebroadcast and land
        // while its inputs are unspent.
        if let Some(conflict) = conflict {
            return self.abandon_by_conflict(live, &conflict).await;
        }

        // No proof of death: the only automatic action is a cancelling replacement.
        // The rollback retry budget is read from the record's prior rollbacks.
        let Some(record_id) = live.record_id else {
            // A split has no record to roll a replacement forward for; a reorged-out
            // split is reconciled only by a settlement-deep conflict (handled above).
            self.alert_stuck(live).await?;
            return Ok(ReconcileOutcome::RollbackBudgetExhausted);
        };
        let retry_count = self.record_rollback_retry_count(record_id).await?;
        if retry_count + 1 > self.config.max_rollback_retries {
            // Budget exhausted: what to do with the attempt is the operator's to decide.
            // Under the no-validity-interval model there is no automatic refund here;
            // input restore and refund move only on a settlement-deep conflicting
            // spend (handled above), which a confirmed cancelling replacement supplies.
            self.alert_stuck(live).await?;
            Ok(ReconcileOutcome::RollbackBudgetExhausted)
        } else {
            self.rollback_retry(live, record_id).await
        }
    }

    /// The settled transaction that has spent an input of the attempt, if there is one.
    async fn settled_conflict(
        &self,
        live: &LiveAttempt,
        tip: u64,
    ) -> Result<Option<attempt::Conflict>> {
        attempt::settled_conflict(
            &self.pool,
            live.wallet_id,
            &live.tx_hash,
            &live.spent_inputs,
            tip,
            self.config.settlement_depth(),
        )
        .await
    }

    /// Abandon an absent attempt whose input a settled transaction has spent, under the
    /// wallet lock (yielding rather than blocking on a live submit).
    async fn abandon_by_conflict(
        &self,
        live: &LiveAttempt,
        conflict: &attempt::Conflict,
    ) -> Result<ReconcileOutcome> {
        let Some(lock) = self.acquire_wallet_for_mutation(live).await? else {
            return Ok(ReconcileOutcome::Yielded);
        };
        let mut tx = self.pool.begin().await?;
        if let Some(record_id) = live.record_id {
            attempt::lock_record_attempts_in_tx(&mut tx, record_id).await?;
        }
        if let Some(attempt) = attempt::load_attempt(&mut *tx, live.attempt_id).await? {
            abandon_in_tx(&mut tx, attempt, conflict).await?;
        }
        tx.commit().await?;
        let _ = lock.release().await;
        Ok(ReconcileOutcome::AbandonedByConflict)
    }

    /// Take note that a transaction is no longer in the block it was seen in, in ONE
    /// transaction under the wallet advisory lock. Returns whether that was done.
    ///
    /// The attempt loses its coordinates and, if it was `confirmed`, is live again. It goes
    /// back to `broadcast`, not `recorded`, because it did reach the wire;
    /// `first_seen_on_chain_at` stays, so that the reorg gate still knows it has been on
    /// chain. The record follows, and a `reorg_reverted` event tells of a confirmation taken
    /// back. If the transaction had been settled, the record's other ones were given up on its
    /// account, and are watched again: on the chain that took its place, one of them may be
    /// there instead.
    ///
    /// The outputs the transaction made are withdrawn from the pool, since nothing can spend
    /// them until it lands again. Its inputs stay reserved in their spent state, held by the
    /// live attempt; both the abandon's restore and a replacement's re-lease take them from
    /// there.
    ///
    /// Bound to the very height the transaction was seen gone from. The observation may be
    /// stale: another pass may have found the transaction in a new block meanwhile, and that
    /// real coordinate must not be undone.
    async fn take_off_chain(&self, live: &LiveAttempt) -> Result<bool> {
        let Some(gone_from) = live.block_height else {
            return Ok(false);
        };
        let gone_from = i64::try_from(gone_from)
            .map_err(|_| crate::Error::Config("block height overflow".into()))?;
        let Some(lock) = self.acquire_wallet_for_mutation(live).await? else {
            return Ok(false);
        };

        let mut tx = self.pool.begin().await?;
        if let Some(record_id) = live.record_id {
            attempt::lock_record_attempts_in_tx(&mut tx, record_id).await?;
        }
        let taken_off = sqlx::query(
            "UPDATE cw_core.chain_attempt \
             SET status = CASE WHEN status = 'confirmed' THEN 'broadcast' ELSE status END, \
                 block_height = NULL, block_time = NULL, \
                 next_attempt_after = NULL, updated_at = now() \
             WHERE id = $1 AND status = $2 AND block_height = $3",
        )
        .bind(live.attempt_id)
        .bind(live.status.as_str())
        .bind(gone_from)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if !taken_off {
            tx.rollback().await?;
            let _ = lock.release().await;
            return Ok(false);
        }
        utxo::withdraw_outputs_in_tx(&mut tx, live.wallet_id, live.tx_hash).await?;

        if let Some(record_id) = live.record_id {
            let was_confirmed = live.status == attempt::AttemptStatus::Confirmed;
            attempt::revive_losers_in_tx(&mut tx, record_id, &live.tx_hash).await?;
            sqlx::query(
                "UPDATE cw_core.poe_record \
                 SET status = 'submitted' \
                 WHERE id = $1 AND status = 'confirmed' AND $3 AND current_attempt_id = $2",
            )
            .bind(record_id)
            .bind(live.attempt_id)
            .bind(was_confirmed)
            .execute(&mut *tx)
            .await?;
            attempt::project_record_in_tx(&mut tx, record_id).await?;

            if was_confirmed {
                let detail = serde_json::json!({
                    "reason": "reorg_reverted",
                    "tx_hash": hex::encode(live.tx_hash),
                    "prior_block_height": live.block_height,
                });
                crate::events::append_subject_event(
                    &mut *tx,
                    "poe_record",
                    &record_id.to_string(),
                    "reorg_reverted",
                    &detail,
                )
                .await?;
            }
        }

        tx.commit().await?;
        let _ = lock.release().await;
        Ok(true)
    }

    /// Confirm an attempt at/above the settlement threshold, in ONE transaction
    /// under the wallet advisory lock (lock order: wallet lock -> chain_attempt ->
    /// poe_record -> wallet_utxo).
    ///
    /// Marks the attempt `confirmed`, promotes its spent inputs to `confirmed_spent`
    /// and its produced outputs to spendable/canonical, and (for a publish or
    /// replacement) flips its record to `confirmed`, copies the projection onto the
    /// record, and appends the `confirmed` event.
    /// Every other attempt that shares an input with the winner is abandoned by a
    /// settlement-deep conflict in the SAME transaction: its exclusive inputs are
    /// restored and its outputs tombstoned. NO refund is written for a sibling (the record
    /// is confirmed-success); a record of its own that is left without a transaction is
    /// refunded. Because the winner is only confirmed at/above the
    /// settlement threshold, the conflicting spend that terminalises a loser is
    /// itself settlement-deep, so the abandon cannot be un-proven by a shallow reorg.
    async fn confirm_attempt(
        &self,
        live: &LiveAttempt,
        block_height: u64,
        block_time: DateTime<Utc>,
        tip: u64,
    ) -> Result<ReconcileOutcome> {
        // A deeper re-confirmation of an already-confirmed attempt at the SAME height
        // is a pure no-op that touches no wallet rows (the settlement-window
        // re-verification re-observes a confirmed attempt every iteration). Short out
        // BEFORE acquiring the wallet lock, so a steady-state re-observation never
        // takes the lock and never yields/escalates against a live submit on the same
        // wallet (the lock-order rule: a confirm arm that touches no wallet rows needs
        // no wallet lock and is never yielded).
        if live.status == attempt::AttemptStatus::Confirmed
            && live.block_height == Some(block_height)
        {
            if live.yielded {
                attempt::clear_yield(&self.pool, live.attempt_id).await?;
            }
            return Ok(ReconcileOutcome::Confirmed);
        }

        // Acquire the wallet advisory lock yield-not-block: confirm mutates
        // wallet_utxo, so it must serialize with a live submit on the same wallet and
        // must never block on the lock submit holds. On contention it yields and the
        // attempt is re-queued for the next pass with a bounded backoff.
        let Some(lock) = self.acquire_wallet_for_mutation(live).await? else {
            return Ok(ReconcileOutcome::Yielded);
        };

        let mut tx = self.pool.begin().await?;
        if let Some(record_id) = live.record_id {
            attempt::lock_record_attempts_in_tx(&mut tx, record_id).await?;
        }

        let flipped =
            attempt::mark_confirmed_in_tx(&mut tx, live.attempt_id, block_height, block_time)
                .await?;
        if !flipped {
            // Already confirmed at this same height (a deeper confirmation count over
            // an already-settled attempt): a true no-op. Nothing to commit.
            tx.rollback().await?;
            let _ = lock.release().await;
            return Ok(ReconcileOutcome::Confirmed);
        }

        // For a publish/replacement attempt, flip the record; a split has none.
        if let Some(record_id) = live.record_id {
            self.flip_record_confirmed(&mut tx, live, record_id, block_height, block_time)
                .await?;
        }

        // Promote the winner's wallet state: its spent inputs become confirmed_spent
        // and its produced change/minted outputs become spendable and canonical.
        let input_refs: Vec<UtxoRef> = live
            .spent_inputs
            .iter()
            .map(AttemptInput::utxo_ref)
            .collect::<Result<_>>()?;
        if !input_refs.is_empty() {
            let confirmed = [utxo::ConfirmedSpend {
                spend_tx_hash: live.tx_hash,
                inputs: input_refs.clone(),
            }];
            utxo::apply_confirmed_in_tx(&mut tx, live.wallet_id, &confirmed, &self.wallet_config)
                .await?;
        }

        // Whatever else spends an input of the winner is dead now, and goes in this same
        // transaction: the other one of an original and its replacement, or a transaction
        // that was built on what a split had let go of. The winner is settlement-deep at this
        // instant, so no shallow reorg un-proves that.
        let conflict = attempt::Conflict {
            tx_hash: live.tx_hash,
            block_height,
            depth: (tip + 1).saturating_sub(block_height),
        };
        let rivals = attempt::live_rivals_in_tx(
            &mut tx,
            live.wallet_id,
            live.attempt_id,
            &live.spent_inputs,
        )
        .await?;
        for rival in rivals {
            abandon_in_tx(&mut tx, rival, &conflict).await?;
        }

        tx.commit().await?;
        let _ = lock.release().await;
        Ok(ReconcileOutcome::Confirmed)
    }

    /// Flip a publish/replacement attempt's record to `confirmed`, copying the
    /// attempt's coordinates/tx_hash/fee/spent_inputs projection onto the record and
    /// appending the `confirmed` event, within the caller's transaction.
    ///
    /// The record is made to ride the attempt that landed, whichever of its attempts that
    /// is: a record handed to a replacement, or waiting for one, may be published by the
    /// original after all, and a later reorg must find the record by it.
    ///
    /// Guarded so it fires only on a genuine transition: a live record -> `confirmed`, or
    /// a `confirmed` record at DIFFERENT coordinates (a reorg moved the transaction, or
    /// put the record's other one in its place). A repeated confirmation matches zero rows
    /// (a true no-op), and a failed record is never resurrected.
    async fn flip_record_confirmed(
        &self,
        tx: &mut sqlx::PgConnection,
        live: &LiveAttempt,
        record_id: Uuid,
        block_height: u64,
        block_time: DateTime<Utc>,
    ) -> Result<()> {
        let height = i64::try_from(block_height)
            .map_err(|_| crate::Error::Config("block height overflow".into()))?;
        let attempt = attempt::load_attempt_in_tx(tx, &live.tx_hash).await?;
        let (fee, spent_json) =
            match &attempt {
                Some(a) => (
                    Some(i64::try_from(a.fee_lovelace).map_err(|_| {
                        crate::Error::Config("attempt fee does not fit in i64".into())
                    })?),
                    serde_json::to_value(&a.spent_inputs)?,
                ),
                None => (None, serde_json::to_value(&live.spent_inputs)?),
            };

        let flipped = sqlx::query(
            "UPDATE cw_core.poe_record \
             SET status = 'confirmed', tx_hash = $2, block_height = $3, block_time = $4, \
                 current_attempt_id = $7, \
                 actual_fee_lovelace = COALESCE($5, actual_fee_lovelace), \
                 spent_inputs = $6, \
                 first_seen_on_chain_at = COALESCE(first_seen_on_chain_at, now()) \
             WHERE id = $1 \
               AND (status IN ('submitting', 'submitted') \
                    OR (status = 'confirmed' \
                        AND (block_height, tx_hash) IS DISTINCT FROM ($3, $2)))",
        )
        .bind(record_id)
        .bind(live.tx_hash.as_slice())
        .bind(height)
        .bind(block_time)
        .bind(fee)
        .bind(spent_json)
        .bind(live.attempt_id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;

        if flipped {
            let detail = serde_json::json!({
                "block_height": block_height,
                "tx_hash": hex::encode(live.tx_hash),
            });
            crate::events::append_subject_event(
                &mut *tx,
                "poe_record",
                &record_id.to_string(),
                "confirmed",
                &detail,
            )
            .await?;
        }
        Ok(())
    }

    /// Re-pin an on-chain non-terminal attempt's coordinates without confirming it,
    /// and (for a confirmed attempt re-included below threshold) re-pin the confirmed
    /// row under the confirmed guard with a row-count check.
    ///
    /// A landed-below-threshold attempt or a reorg suspect re-included at a new height
    /// re-pins via the non-terminal arm. A `confirmed` attempt re-observed at a new
    /// height inside the settlement window re-pins via the confirmed arm; an
    /// unexpected zero row there is a reconciliation anomaly the caller surfaces.
    async fn repin_attempt(
        &self,
        live: &LiveAttempt,
        block_height: u64,
        block_time: DateTime<Utc>,
    ) -> Result<()> {
        if live.block_height == Some(block_height) {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        if live.status == attempt::AttemptStatus::Confirmed {
            let affected = attempt::repin_confirmed_attempt_in_tx(
                &mut tx,
                live.attempt_id,
                block_height,
                block_time,
            )
            .await?;
            if affected == 0 {
                // Another path moved it since it was loaded; its coordinates are not this
                // observation's to change.
                tracing::warn!(
                    attempt_id = %live.attempt_id,
                    block_height,
                    "confirmed-attempt re-pin affected zero rows"
                );
            }
        } else {
            attempt::repin_attempt_in_tx(&mut tx, live.attempt_id, block_height, block_time)
                .await?;
        }
        if let Some(record_id) = live.record_id {
            attempt::project_record_in_tx(&mut tx, record_id).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Acquire the attempt's wallet advisory lock for a wallet-mutating arm, yielding
    /// (re-queuing) rather than blocking when a live submit holds it, and escalating
    /// to a bounded-fair acquire after the attempt has yielded too many times.
    ///
    /// Returns `Ok(Some(lock))` when the lock is held (the caller may mutate
    /// wallet_utxo), or `Ok(None)` when the arm yielded: in the yield case the
    /// attempt is stamped with a bounded backoff and its yield counter bumped so the
    /// next pass retries it (starvation-free), and a yield_count past the anomaly
    /// threshold is surfaced as an operator-reconcile anomaly. The escalation still
    /// takes the wallet advisory lock before any row lock, so the lock-order
    /// invariant holds.
    async fn acquire_wallet_for_mutation(
        &self,
        live: &LiveAttempt,
    ) -> Result<Option<AdvisoryLock>> {
        // Fast path: a non-blocking try-acquire. The common case is uncontended.
        if let Some(lock) = crate::wallet::pool::try_lock_wallet(&self.pool, live.wallet_id).await?
        {
            return Ok(Some(lock));
        }

        // Contended. How many times has this attempt's mutation already yielded?
        let yields = attempt::load_attempt(&self.pool, live.attempt_id)
            .await?
            .map_or(0, |a| a.yield_count);

        if yields >= self.config.max_lock_yields {
            // Escalate to a bounded-fair acquire so a persistently-contended record's
            // mutation is applied in bounded time rather than only eventually. Still
            // acquires the advisory lock before any wallet_utxo row lock.
            if let Some(lock) = crate::wallet::pool::try_lock_wallet_with_deadline(
                &self.pool,
                live.wallet_id,
                self.config.fair_lock_deadline,
            )
            .await?
            {
                return Ok(Some(lock));
            }
        }

        // Still could not acquire: yield. Stamp a bounded backoff and bump the yield
        // counter; the next pass retries this attempt after the backoff.
        let new_count =
            attempt::stamp_yield(&self.pool, live.attempt_id, LOCK_YIELD_BACKOFF).await?;
        if new_count >= self.config.max_lock_yields {
            tracing::warn!(
                attempt_id = %live.attempt_id,
                wallet_id = %live.wallet_id,
                yield_count = new_count,
                "confirm wallet mutation has yielded past the anomaly threshold (wallet is pathologically contended)"
            );
        }
        Ok(None)
    }

    /// Read a record's current rollback-retry count.
    async fn record_rollback_retry_count(&self, record_id: Uuid) -> Result<u32> {
        let count: i32 =
            sqlx::query_scalar("SELECT rollback_retry_count FROM cw_core.poe_record WHERE id = $1")
                .bind(record_id)
                .fetch_one(&self.pool)
                .await?;
        Ok(u32::try_from(count.max(0)).unwrap_or(0))
    }

    /// Hand a reorged-out original's record over to a cancelling replacement.
    ///
    /// The original stays an active broadcaster that can still land, and is terminalised
    /// only when the replacement confirms to settlement depth. There is no refund here.
    async fn rollback_retry(
        &self,
        live: &LiveAttempt,
        record_id: Uuid,
    ) -> Result<ReconcileOutcome> {
        let mut tx = self.pool.begin().await?;
        let Some(original) = attempt::load_attempt(&mut *tx, live.attempt_id).await? else {
            return Ok(ReconcileOutcome::RollbackPendingWindow);
        };
        if !hand_over_in_tx(&mut tx, &original, record_id, Timing::BackedOff).await? {
            return Ok(ReconcileOutcome::RollbackPendingWindow);
        }
        tx.commit().await?;
        Ok(ReconcileOutcome::RollbackRetry)
    }

    /// Tell the operator about a transaction that is taking too long to land, once at each
    /// of two points, counted from when a node first took it: past the alert threshold it
    /// is marked `stuck`, and past the long horizon, if the chain does not know it, it is
    /// said to be gone. Returns what was done, `None` when there is nothing (new) to say.
    ///
    /// It NEVER moves money or inputs, and abandons nothing: under the no-validity-interval
    /// model a not-found transaction can still be sent again and land while its inputs are
    /// unspent, so absence is no proof of death at any age. The inputs stay reserved until
    /// a conflicting spend is settlement-deep, which is what replacing the transaction
    /// ([`crate::chain::replace`]) brings about. One that has been replaced is expected not
    /// to land, so nothing is said of it.
    async fn alert_unlanded(
        &self,
        live: &LiveAttempt,
        answer: TxConfirmation,
    ) -> Result<Option<ReconcileOutcome>> {
        let waited = live
            .mempool_entered_at
            .and_then(|entered| (Utc::now() - entered).to_std().ok())
            .unwrap_or_default();
        match live.status {
            attempt::AttemptStatus::Broadcast if waited >= self.config.mempool_alert_after => {
                Ok(self
                    .alert_stuck(live)
                    .await?
                    .then_some(ReconcileOutcome::Stuck))
            }
            attempt::AttemptStatus::Stuck
                if answer == TxConfirmation::NotOnChain
                    && waited >= self.config.mempool_proof_of_death_after =>
            {
                Ok(self
                    .alert_presumed_dead(live)
                    .await?
                    .then_some(ReconcileOutcome::PresumedDead))
            }
            _ => Ok(None),
        }
    }

    /// Mark a broadcast attempt `stuck` and raise the operator's alert, together: marked
    /// first, a failure in between would leave the attempt stuck and nobody told. Returns
    /// whether it was not marked yet.
    async fn alert_stuck(&self, live: &LiveAttempt) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if !attempt::mark_stuck(&mut *tx, live.attempt_id).await? {
            return Ok(false);
        }
        self.append_alert(&mut tx, live, MEMPOOL_STUCK_EVENT)
            .await?;
        tx.commit().await?;
        tracing::warn!(
            attempt_id = %live.attempt_id,
            wallet_id = %live.wallet_id,
            tx_hash = %hex::encode(live.tx_hash),
            "a transaction is not landing; the operator can have it replaced"
        );
        Ok(true)
    }

    /// Raise the louder alert for a stuck attempt the chain does not know, once. Returns
    /// whether it had not been raised yet.
    async fn alert_presumed_dead(&self, live: &LiveAttempt) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        if !attempt::mark_presumed_dead(&mut *tx, live.attempt_id).await? {
            return Ok(false);
        }
        self.append_alert(&mut tx, live, MEMPOOL_PRESUMED_DEAD_EVENT)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Append an operator-facing event on the attempt's subject, so that an operator can
    /// find and act on the exact attempt.
    async fn append_alert(
        &self,
        tx: &mut sqlx::PgConnection,
        live: &LiveAttempt,
        event_type: &str,
    ) -> Result<()> {
        crate::events::append_subject_event(
            tx,
            CHAIN_ATTEMPT_SUBJECT_KIND,
            &live.attempt_id.to_string(),
            event_type,
            &serde_json::json!({
                "attempt_id": live.attempt_id,
                "record_id": live.record_id,
                "wallet_id": live.wallet_id,
                "tx_hash": hex::encode(live.tx_hash),
                "mempool_entered_at": live.mempool_entered_at,
            }),
        )
        .await?;
        Ok(())
    }
}

impl<G: crate::chain::gateway::ChainGateway + 'static> JobHandler for ConfirmHandler<G> {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        // One pass at a time across all replicas. A pass acts on what the chain answered
        // when it asked; were two to overlap, the slower one could settle a transaction
        // that the other has just seen rolled back. A tick that finds a pass under way has
        // nothing to add to it.
        let lock = match AdvisoryLock::try_acquire(&self.pool, CONFIRM_ADVISORY_LOCK).await {
            Ok(Some(lock)) => lock,
            Ok(None) => return JobOutcome::Complete,
            Err(e) => {
                return JobOutcome::Fail {
                    error: crate::runtime::JobError::new("confirm_lock_failed", e.to_string()),
                };
            }
        };
        let outcome = self.run_iteration().await;
        let _ = lock.release().await;
        // An all-provider 429 storm defers until the cooldown lifts (preserving the single
        // attempt); otherwise the iteration completes and the cron tick re-fires the loop
        // on its cadence.
        match outcome {
            Ok(summary) => match summary.rate_limited_until {
                Some(until) => JobOutcome::Defer { until },
                None => JobOutcome::Complete,
            },
            Err(e) => JobOutcome::Fail {
                error: crate::runtime::JobError::new("confirm_iteration_failed", e.to_string()),
            },
        }
    }
}

/// Abandon an attempt that a settled transaction conflicts with, and every attempt that
/// spends an output of one abandoned here: that output will never exist. Runs within the
/// caller's transaction and under the wallet lock.
///
/// The inputs nothing else spends return to the pool, the outputs go, and the event names the
/// conflicting transaction. The public index is the scan's, which reads the blocks again when
/// they were rolled back. A record left without its transaction rides
/// another of its own that can still land, if there is one. If none can, and none has
/// settled, the record is refunded.
async fn abandon_in_tx(
    tx: &mut sqlx::PgConnection,
    attempt: attempt::ChainAttempt,
    conflict: &attempt::Conflict,
) -> Result<()> {
    let conflicting_tx_hash = hex::encode(conflict.tx_hash);
    let mut dead = vec![attempt];
    while let Some(attempt) = dead.pop() {
        if !attempt::mark_abandoned_in_tx(tx, attempt.id, conflict).await? {
            // A converging path abandoned or confirmed it.
            continue;
        }
        crate::events::append_subject_event(
            &mut *tx,
            CHAIN_ATTEMPT_SUBJECT_KIND,
            &attempt.id.to_string(),
            "attempt_abandoned",
            &serde_json::json!({
                "reason": "pod_conflict",
                "conflicting_tx_hash": conflicting_tx_hash,
                "conflicting_depth": conflict.depth,
                "conflicting_block_height": conflict.block_height,
            }),
        )
        .await?;

        let inputs: Vec<UtxoRef> = attempt
            .spent_inputs
            .iter()
            .map(AttemptInput::utxo_ref)
            .collect::<Result<_>>()?;
        utxo::restore_inputs_in_tx(&mut *tx, attempt.wallet_id, &inputs).await?;
        utxo::tombstone_outputs_in_tx(&mut *tx, attempt.wallet_id, attempt.tx_hash).await?;
        dead.extend(
            attempt::live_spenders_in_tx(&mut *tx, attempt.wallet_id, &attempt.tx_hash).await?,
        );

        let Some(record_id) = attempt.record_id else {
            continue;
        };
        sqlx::query(
            "UPDATE cw_core.poe_record SET current_attempt_id = NULL \
             WHERE id = $1 AND current_attempt_id = $2",
        )
        .bind(record_id)
        .bind(attempt.id)
        .execute(&mut *tx)
        .await?;
        let handed_back = attempt::hand_back_in_tx(&mut *tx, record_id).await?;
        attempt::project_record_in_tx(&mut *tx, record_id).await?;
        if !handed_back {
            // Refunds nothing while the record has an attempt that is not abandoned.
            let detail = serde_json::json!({
                "reason": RefundReason::RollbackRetriesExhausted.as_str(),
                "conflicting_tx_hash": conflicting_tx_hash,
            });
            record_permanent_failure_in_tx(
                tx,
                record_id,
                RefundReason::RollbackRetriesExhausted,
                &detail,
            )
            .await?;
        }
    }
    Ok(())
}

/// A live attempt the confirm loop reconciles, loaded for a pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveAttempt {
    /// The attempt's id.
    pub attempt_id: Uuid,
    /// What kind of chain action this attempt is.
    pub kind: crate::chain::attempt::AttemptKind,
    /// The record this attempt serves (a publish/replacement); `None` for a split.
    pub record_id: Option<Uuid>,
    /// The wallet whose pool funds and tracks the spend.
    pub wallet_id: Uuid,
    /// The 32-byte transaction hash.
    pub tx_hash: [u8; 32],
    /// The block height the transaction landed in, if observed.
    pub block_height: Option<u64>,
    /// The block time the transaction landed in, if observed.
    pub block_time: Option<DateTime<Utc>>,
    /// When the transaction was first seen on chain, if ever (the prior-sighting
    /// half of the two-source reorg gate).
    pub first_seen_on_chain_at: Option<DateTime<Utc>>,
    /// When a node first took the transaction, if ever.
    pub mempool_entered_at: Option<DateTime<Utc>>,
    /// The attempt's lifecycle status (decides the re-pin arm: a `confirmed` attempt
    /// re-pins under the confirmed guard).
    pub status: crate::chain::attempt::AttemptStatus,
    /// The wallet inputs the transaction spends; promoted on confirm, used to detect
    /// a settlement-deep conflict on abandon.
    pub spent_inputs: Vec<AttemptInput>,
    /// Whether a change to the attempt had to yield the wallet and is still to be made.
    pub yielded: bool,
}

impl From<attempt::ChainAttempt> for LiveAttempt {
    fn from(a: attempt::ChainAttempt) -> Self {
        Self {
            attempt_id: a.id,
            kind: a.kind,
            record_id: a.record_id,
            wallet_id: a.wallet_id,
            tx_hash: a.tx_hash,
            block_height: a.block_height,
            block_time: a.block_time,
            first_seen_on_chain_at: a.first_seen_on_chain_at,
            mempool_entered_at: a.mempool_entered_at,
            status: a.status,
            spent_inputs: a.spent_inputs,
            yielded: a.next_attempt_after.is_some(),
        }
    }
}

/// The instant a rate-limit storm parks the confirm loop until, or `None` when
/// the error is not a storm.
///
/// A [`crate::Error::ChainRateLimitStorm`] (every provider in the failover pair
/// rate-limiting us) carries the instant the soonest provider cooldown lifts. The
/// confirm loop parks until exactly that instant with a defer, which never burns
/// the single attempt the queue allows. Any other error (a database failure, a
/// single-provider blip the failover already handled) is `None`: a real failure
/// that must surface, never be silently parked.
#[must_use]
fn rate_limit_storm_until(error: &crate::Error) -> Option<DateTime<Utc>> {
    match error {
        crate::Error::ChainRateLimitStorm { cooldown_until } => Some(*cooldown_until),
        _ => None,
    }
}

/// Add a single reconcile outcome to a running summary.
fn tally(summary: &mut IterationSummary, outcome: ReconcileOutcome) {
    match outcome {
        ReconcileOutcome::Confirmed => summary.confirmed += 1,
        ReconcileOutcome::Progress => summary.progress += 1,
        ReconcileOutcome::RollbackRetry => summary.rollback_retry += 1,
        ReconcileOutcome::RollbackBudgetExhausted => summary.rollback_budget_exhausted += 1,
        ReconcileOutcome::RollbackPendingWindow => summary.rollback_pending_window += 1,
        ReconcileOutcome::AbandonedByConflict => summary.abandoned_by_conflict += 1,
        ReconcileOutcome::Mempool => summary.mempool += 1,
        ReconcileOutcome::Stuck => summary.stuck += 1,
        ReconcileOutcome::PresumedDead => summary.presumed_dead += 1,
        ReconcileOutcome::Unanswered => summary.unanswered += 1,
        ReconcileOutcome::Yielded => summary.yielded += 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirm_policy_is_a_single_attempt_singleton_loop() {
        let policy = confirm_policy();
        assert_eq!(policy.queue, CONFIRM_QUEUE);
        assert_eq!(
            policy.policy,
            crate::runtime::policy::QueuePolicyKind::SingletonLoop
        );
        // One attempt: a 429 storm defers (which does not consume an attempt)
        // rather than failing the loop.
        assert_eq!(policy.max_attempts, 1);
        assert_eq!(policy.lease_secs, 600);
    }

    #[test]
    fn refund_reason_strings_are_stable() {
        assert_eq!(RefundReason::TxBuildFailed.as_str(), "tx_build_failed");
        assert_eq!(
            RefundReason::ByteBudgetExceeded.as_str(),
            "byte_budget_exceeded"
        );
        assert_eq!(
            RefundReason::RollbackRetriesExhausted.as_str(),
            "rollback_retries_exhausted"
        );
        assert_eq!(
            RefundReason::ReplacementInputsMissing.as_str(),
            "replacement_inputs_missing"
        );
        assert_eq!(
            RefundReason::ReplacementDoesNotConflict.as_str(),
            "replacement_does_not_conflict"
        );
        assert_eq!(RefundReason::NodeRejected.as_str(), "node_rejected");
    }

    #[test]
    fn default_config_uses_the_documented_thresholds() {
        let c = ConfirmConfig::default();
        assert_eq!(c.confirmation_threshold, 15);
        assert_eq!(c.settlement_reverify_blocks, 30);
        assert_eq!(c.max_rollback_retries, 5);
        assert_eq!(c.mempool_alert_after, Duration::from_secs(1800));
        assert_eq!(c.mempool_proof_of_death_after, Duration::from_secs(7200));
        assert_eq!(c.max_lock_yields, 5);
        // The settlement depth a conflicting spend must reach to count as proof of
        // death is the same threshold a normal record settles at.
        assert_eq!(c.settlement_depth(), c.confirmation_threshold);
    }
}
