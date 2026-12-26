//! The chain-effect ledger: durable rows that record an intended on-chain action
//! before it is broadcast.
//!
//! Every action that puts bytes on chain (a publish submit, a cancelling
//! replacement, a replenish split) inserts a [`ChainAttempt`] row inside the same
//! wallet-locked transaction that fences its UTxO inputs, and before it calls the
//! gateway's submit. The row carries everything a later path needs without a
//! chain read: the deterministically computed transaction id, the exact signed
//! bytes (so a retry re-broadcasts THIS transaction rather than building a fresh
//! one), the spent inputs and produced outputs, the fee and wallet, the action
//! kind and the subject it serves, a lifecycle status the confirm/reorg authority
//! drives, and the replacement linkage tying an original to its cancelling
//! replacement.
//!
//! This module owns the row type and its lifecycle transitions; it does not own
//! the broadcast or the wallet-state promotion (those live in the submit and
//! confirm paths, which call into here under the per-wallet advisory lock). The
//! lock-order invariant the whole engine upholds is wallet advisory lock ->
//! `chain_attempt` row write -> `poe_record` row write -> `wallet_utxo` row
//! write, so [`record_attempt_in_tx`] is written to run first inside a
//! caller-owned transaction that already holds the wallet lock.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::wallet::utxo::UtxoRef;
use crate::{Error, Result};

/// What kind of chain action an attempt is.
///
/// The kind discriminates the subject: a `Publish` or `Replacement` serves a
/// `poe_record`, a `Split` serves only its wallet (it mints canonical-candidate
/// outputs). The migration's `chain_attempt_subject` CHECK pins exactly one
/// subject shape per kind, so a malformed row can never reach this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptKind {
    /// A first publish submit for a record.
    Publish,
    /// A cancelling replacement that re-spends at least one input of the attempt
    /// it supersedes.
    Replacement,
    /// A replenish split that mints band-mid canonical-candidate outputs for a
    /// wallet.
    Split,
}

impl AttemptKind {
    /// The stored `text` value the `kind` column carries.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptKind::Publish => "publish",
            AttemptKind::Replacement => "replacement",
            AttemptKind::Split => "split",
        }
    }

    /// Parse a stored `kind` value, rejecting anything the column CHECK would not
    /// have admitted (so this only fails on a corrupt row).
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "publish" => Ok(AttemptKind::Publish),
            "replacement" => Ok(AttemptKind::Replacement),
            "split" => Ok(AttemptKind::Split),
            other => Err(Error::Config(format!(
                "unknown chain attempt kind: {other}"
            ))),
        }
    }
}

/// The lifecycle status the confirm/reorg authority drives an attempt through.
///
/// The active-broadcaster set is `{Recorded, Broadcast, Stuck}`: at most one such
/// attempt exists per record at a time (the `chain_attempt_one_active_per_record`
/// unique index). `Superseded` is the status of an original whose cancelling
/// replacement has taken over the active-broadcaster role: it is no longer the
/// active broadcaster but is still reconcilable, because the original transaction
/// can still land before the replacement does. Only `Confirmed` and `Abandoned`
/// are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    /// Durable; no node is known to have it, though a send whose answer was lost may have
    /// got through.
    Recorded,
    /// A node took it, or refused a later copy of it; the active broadcaster for its record.
    Broadcast,
    /// Broadcast and past the alert threshold, awaiting operator reconcile. Still
    /// reconcilable; NOT a refund.
    Stuck,
    /// Seen on chain at/above the confirm threshold. Terminal.
    Confirmed,
    /// Provably dead by a settlement-deep conflicting spend of one of this
    /// attempt's inputs. Terminal.
    Abandoned,
    /// A replacement has taken over the active-broadcaster role; still
    /// reconcilable until provably dead.
    Superseded,
}

impl AttemptStatus {
    /// The stored `text` value the `status` column carries.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptStatus::Recorded => "recorded",
            AttemptStatus::Broadcast => "broadcast",
            AttemptStatus::Stuck => "stuck",
            AttemptStatus::Confirmed => "confirmed",
            AttemptStatus::Abandoned => "abandoned",
            AttemptStatus::Superseded => "superseded",
        }
    }

    /// Parse a stored `status` value, rejecting anything the column CHECK would
    /// not have admitted (so this only fails on a corrupt row).
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "recorded" => Ok(AttemptStatus::Recorded),
            "broadcast" => Ok(AttemptStatus::Broadcast),
            "stuck" => Ok(AttemptStatus::Stuck),
            "confirmed" => Ok(AttemptStatus::Confirmed),
            "abandoned" => Ok(AttemptStatus::Abandoned),
            "superseded" => Ok(AttemptStatus::Superseded),
            other => Err(Error::Config(format!(
                "unknown chain attempt status: {other}"
            ))),
        }
    }

    /// Whether this status is terminal (`Confirmed` or `Abandoned`). A terminal
    /// attempt drops out of every reconcile and on-chain enumeration.
    #[must_use]
    pub fn is_terminal(self) -> bool {
        matches!(self, AttemptStatus::Confirmed | AttemptStatus::Abandoned)
    }

    /// Whether this status is in the active-broadcaster set (`Recorded`,
    /// `Broadcast`, or `Stuck`). At most one active-broadcaster attempt exists per
    /// record; a `Superseded` original is not in this set even though it is still
    /// reconcilable.
    #[must_use]
    pub fn is_active_broadcaster(self) -> bool {
        matches!(
            self,
            AttemptStatus::Recorded | AttemptStatus::Broadcast | AttemptStatus::Stuck
        )
    }
}

/// One wallet input an attempt's transaction spends, as carried in the
/// `spent_inputs` JSON array.
///
/// The serialised shape `{tx_hash, index, lovelace}` is the one every reader
/// decodes; `tx_hash` is hex-encoded so the JSON is a plain string the read API
/// can echo. The confirm authority restores these inputs on abandon and promotes
/// them on confirm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptInput {
    /// 32-byte transaction id, hex-encoded.
    pub tx_hash: String,
    /// Output index within that transaction.
    pub index: u32,
    /// Lovelace the output holds.
    pub lovelace: u64,
}

impl AttemptInput {
    /// The on-chain reference this input names, decoded from the hex `tx_hash`.
    pub fn utxo_ref(&self) -> Result<UtxoRef> {
        let raw = hex::decode(&self.tx_hash).map_err(|_| {
            Error::Config(format!(
                "attempt input tx_hash is not hex: {}",
                self.tx_hash
            ))
        })?;
        let tx_hash: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            Error::Config(format!(
                "attempt input tx_hash is not 32 bytes: {}",
                self.tx_hash
            ))
        })?;
        Ok(UtxoRef {
            tx_hash,
            output_index: self.index,
        })
    }
}

/// One output an attempt's transaction produces that the wallet tracks, as
/// carried in the `produced_outputs` JSON array.
///
/// The output's transaction id is the attempt's own `tx_hash` (the producing
/// transaction), so only the index and lovelace are stored per output. The
/// confirm authority promotes these on confirm and tombstones them on abandon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptOutput {
    /// Output index within the attempt's transaction.
    pub index: u32,
    /// Lovelace the output holds.
    pub lovelace: u64,
}

/// The fields a new attempt is recorded with, before broadcast.
///
/// `record_id` is set for a publish/replacement and `None` for a split (the
/// migration's subject CHECK enforces the pairing). `replaces_tx_hash` is set
/// only for a replacement, naming the original transaction it cancels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAttempt {
    /// The attempt id (UUIDv7), allocated by the caller so it can reference the
    /// attempt in the same transaction (for example to set
    /// `poe_record.current_attempt_id`).
    pub id: Uuid,
    /// What kind of chain action this is.
    pub kind: AttemptKind,
    /// The record this attempt serves, for a publish/replacement. `None` for a
    /// split.
    pub record_id: Option<Uuid>,
    /// The wallet whose pool funds and tracks the spend.
    pub wallet_id: Uuid,
    /// The deterministically computed 32-byte transaction id.
    pub tx_hash: [u8; 32],
    /// The exact signed transaction bytes a retry re-broadcasts.
    pub signed_tx: Vec<u8>,
    /// The fee the transaction pays.
    pub fee_lovelace: u64,
    /// The wallet inputs the transaction spends.
    pub spent_inputs: Vec<AttemptInput>,
    /// The outputs the transaction produces that the wallet tracks.
    pub produced_outputs: Vec<AttemptOutput>,
    /// The original transaction a replacement cancels. `None` for a publish or a
    /// split.
    pub replaces_tx_hash: Option<[u8; 32]>,
}

/// A `chain_attempt` row as read back from Postgres.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainAttempt {
    /// The attempt id.
    pub id: Uuid,
    /// What kind of chain action this attempt is.
    pub kind: AttemptKind,
    /// The record this attempt serves, for a publish/replacement.
    pub record_id: Option<Uuid>,
    /// The wallet whose pool funds and tracks the spend.
    pub wallet_id: Uuid,
    /// The 32-byte transaction id.
    pub tx_hash: [u8; 32],
    /// The exact signed transaction bytes.
    pub signed_tx: Vec<u8>,
    /// The fee the transaction pays.
    pub fee_lovelace: u64,
    /// The wallet inputs the transaction spends.
    pub spent_inputs: Vec<AttemptInput>,
    /// The outputs the transaction produces that the wallet tracks.
    pub produced_outputs: Vec<AttemptOutput>,
    /// The original transaction a replacement cancels.
    pub replaces_tx_hash: Option<[u8; 32]>,
    /// The attempt that supersedes this one.
    pub superseded_by: Option<Uuid>,
    /// The lifecycle status the confirm/reorg authority drives.
    pub status: AttemptStatus,
    /// When this attempt's transaction most recently (re-)entered the mempool.
    pub mempool_entered_at: Option<DateTime<Utc>>,
    /// When the transaction was first observed on chain.
    pub first_seen_on_chain_at: Option<DateTime<Utc>>,
    /// Observed block height once on chain.
    pub block_height: Option<u64>,
    /// Observed block time once on chain.
    pub block_time: Option<DateTime<Utc>>,
    /// The bounded-backoff retry hint a yielded confirm mutation stamps.
    pub next_attempt_after: Option<DateTime<Utc>>,
    /// How many times a confirm mutation for this attempt yielded on wallet-lock
    /// contention.
    pub yield_count: u32,
    /// How often the transaction has been handed to a node.
    pub sends: u32,
    /// When the attempt row was first recorded.
    pub created_at: DateTime<Utc>,
    /// When the attempt row was last updated.
    pub updated_at: DateTime<Utc>,
}

/// The raw row shape the loaders read back, before the typed decode.
#[derive(sqlx::FromRow)]
struct AttemptRow {
    id: Uuid,
    kind: String,
    record_id: Option<Uuid>,
    wallet_id: Uuid,
    tx_hash: Vec<u8>,
    signed_tx: Vec<u8>,
    fee_lovelace: i64,
    spent_inputs: serde_json::Value,
    produced_outputs: serde_json::Value,
    replaces_tx_hash: Option<Vec<u8>>,
    superseded_by: Option<Uuid>,
    status: String,
    mempool_entered_at: Option<DateTime<Utc>>,
    first_seen_on_chain_at: Option<DateTime<Utc>>,
    block_height: Option<i64>,
    block_time: Option<DateTime<Utc>>,
    next_attempt_after: Option<DateTime<Utc>>,
    yield_count: i32,
    sends: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl AttemptRow {
    fn into_attempt(self) -> Result<ChainAttempt> {
        Ok(ChainAttempt {
            id: self.id,
            kind: AttemptKind::parse(&self.kind)?,
            record_id: self.record_id,
            wallet_id: self.wallet_id,
            tx_hash: tx_hash_32(&self.tx_hash)?,
            signed_tx: self.signed_tx,
            fee_lovelace: u64::try_from(self.fee_lovelace).map_err(|_| {
                Error::Config(format!("stored fee is negative: {}", self.fee_lovelace))
            })?,
            spent_inputs: serde_json::from_value(self.spent_inputs)?,
            produced_outputs: serde_json::from_value(self.produced_outputs)?,
            replaces_tx_hash: self
                .replaces_tx_hash
                .as_deref()
                .map(tx_hash_32)
                .transpose()?,
            superseded_by: self.superseded_by,
            status: AttemptStatus::parse(&self.status)?,
            mempool_entered_at: self.mempool_entered_at,
            first_seen_on_chain_at: self.first_seen_on_chain_at,
            block_height: self
                .block_height
                .map(|h| {
                    u64::try_from(h)
                        .map_err(|_| Error::Config(format!("stored block height is negative: {h}")))
                })
                .transpose()?,
            block_time: self.block_time,
            next_attempt_after: self.next_attempt_after,
            yield_count: u32::try_from(self.yield_count).map_err(|_| {
                Error::Config(format!(
                    "stored yield_count is negative: {}",
                    self.yield_count
                ))
            })?,
            sends: u32::try_from(self.sends)
                .map_err(|_| Error::Config(format!("stored sends is negative: {}", self.sends)))?,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// The full `SELECT ... FROM cw_core.chain_attempt` projection every loader
/// shares, in the [`AttemptRow`] field order. A macro so each loader composes a
/// single `&'static str` query (via `concat!`) and no runtime-built query string
/// ever reaches the database, satisfying sqlx's SQL-injection guard.
macro_rules! select_attempt {
    ($tail:expr) => {
        concat!(
            "SELECT id, kind, record_id, wallet_id, tx_hash, signed_tx, fee_lovelace, ",
            "spent_inputs, produced_outputs, replaces_tx_hash, superseded_by, status, ",
            "mempool_entered_at, first_seen_on_chain_at, block_height, block_time, ",
            "next_attempt_after, yield_count, sends, created_at, updated_at ",
            "FROM cw_core.chain_attempt ",
            $tail
        )
    };
}

/// Holds for an attempt whose transaction may be recorded once more: an abandoned one, or a
/// split that has let go of its inputs and not landed.
macro_rules! may_be_recorded_again {
    () => {
        "(chain_attempt.status = 'abandoned' \
          OR (chain_attempt.kind = 'split' AND chain_attempt.status = 'superseded' \
              AND chain_attempt.block_height IS NULL))"
    };
}

/// The id to record a transaction under: a fresh one, or that of the attempt that carried
/// the very same transaction before and was let go of.
///
/// Building is deterministic, so a record or a split given an input again after a
/// refusal yields the transaction refused before, and a transaction has one row.
pub async fn attempt_id_for(pool: &sqlx::PgPool, tx_hash: &[u8; 32]) -> Result<Uuid> {
    let let_go: Option<Uuid> = sqlx::query_scalar(concat!(
        "SELECT id FROM cw_core.chain_attempt WHERE tx_hash = $1 AND ",
        may_be_recorded_again!()
    ))
    .bind(tx_hash.as_slice())
    .fetch_optional(pool)
    .await?;
    Ok(let_go.unwrap_or_else(Uuid::now_v7))
}

/// Record a new attempt inside the caller's transaction, in `status='recorded'`,
/// before its transaction is broadcast. One recorded again under its id
/// ([`attempt_id_for`]) starts over. It counts as never sent only when the single copy of
/// it was refused.
///
/// The caller must already hold the attempt's wallet advisory lock and run this
/// as the first write of the record-before-broadcast transaction (the lock-order
/// invariant: attempt row before record row before wallet row). The returned
/// attempt id is the one the caller allocated in [`NewAttempt`], so the caller
/// can reference it in the same transaction.
///
/// A unique-index violation on `chain_attempt_one_active_per_record` means a
/// concurrent generation already recorded an active-broadcaster attempt for this
/// record; the error surfaces as [`sqlx::Error::Database`] for the caller to map
/// to its lost-race outcome (the submit path rolls back and returns
/// `AlreadyResolved`). A violation on `chain_attempt_tx_hash_uk` means the exact
/// transaction was already recorded (an idempotent redelivery).
pub async fn record_attempt_in_tx(
    tx: &mut sqlx::PgConnection,
    attempt: &NewAttempt,
) -> Result<Uuid> {
    let fee = i64::try_from(attempt.fee_lovelace).map_err(|_| {
        Error::Config(format!(
            "attempt fee {} does not fit in i64",
            attempt.fee_lovelace
        ))
    })?;
    let spent = serde_json::to_value(&attempt.spent_inputs)?;
    let produced = serde_json::to_value(&attempt.produced_outputs)?;

    let id = sqlx::query_scalar(concat!(
        "INSERT INTO cw_core.chain_attempt \
           (id, kind, record_id, wallet_id, tx_hash, signed_tx, fee_lovelace, \
            spent_inputs, produced_outputs, replaces_tx_hash, status, sends) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'recorded', 0) \
         ON CONFLICT (id) DO UPDATE SET \
            kind = EXCLUDED.kind, record_id = EXCLUDED.record_id, \
            spent_inputs = EXCLUDED.spent_inputs, \
            produced_outputs = EXCLUDED.produced_outputs, \
            replaces_tx_hash = EXCLUDED.replaces_tx_hash, superseded_by = NULL, \
            sends = CASE WHEN chain_attempt.status = 'abandoned' \
                              AND chain_attempt.sends = 1 \
                              AND chain_attempt.conflicting_tx_hash IS NULL \
                         THEN 0 ELSE chain_attempt.sends END, \
            status = 'recorded', mempool_entered_at = NULL, first_seen_on_chain_at = NULL, \
            last_polled_at = NULL, presumed_dead_at = NULL, conflicting_tx_hash = NULL, \
            yield_count = 0, created_at = now(), \
            updated_at = now() \
         WHERE chain_attempt.tx_hash = EXCLUDED.tx_hash AND ",
        may_be_recorded_again!(),
        " RETURNING id",
    ))
    .bind(attempt.id)
    .bind(attempt.kind.as_str())
    .bind(attempt.record_id)
    .bind(attempt.wallet_id)
    .bind(attempt.tx_hash.as_slice())
    .bind(attempt.signed_tx.as_slice())
    .bind(fee)
    .bind(spent)
    .bind(produced)
    .bind(attempt.replaces_tx_hash.as_ref().map(|h| h.as_slice()))
    .fetch_one(&mut *tx)
    .await?;

    Ok(id)
}

/// Ask to send an attempt's transaction, and count the send. Done before the bytes are handed
/// to anyone, so that no copy is out there without being counted.
///
/// Returns `false` when the attempt is over, and then its bytes must not go out: a worker that
/// has lost its wallet lock may find it abandoned, with its inputs let go of and its record
/// built again, and an old copy that landed now would do so next to the new one.
pub async fn admit_send(pool: &sqlx::PgPool, attempt_id: Uuid) -> Result<bool> {
    let admitted = sqlx::query(
        "UPDATE cw_core.chain_attempt SET sends = sends + 1 \
         WHERE id = $1 AND status IN ('recorded', 'broadcast', 'stuck')",
    )
    .bind(attempt_id)
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    Ok(admitted)
}

/// Take back the count of a send that [`admit_send`] has admitted and no provider has taken.
pub async fn take_back_send(pool: &sqlx::PgPool, attempt_id: Uuid) -> Result<()> {
    sqlx::query("UPDATE cw_core.chain_attempt SET sends = sends - 1 WHERE id = $1 AND sends > 0")
        .bind(attempt_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Note that a node has, or has had, an attempt's transaction: advance the attempt to
/// `broadcast` and flip its record to `submitted` with the attempt's projection
/// (transaction id, fee, inputs) and one `submitted` event, in ONE transaction, so
/// that no crash can leave the one done without the other.
///
/// The record is flipped only while it rides this attempt and does not say so yet,
/// which makes the call idempotent: a redelivery neither re-stamps the attempt nor
/// repeats the event. A record handed to a replacement is `submitted` already, and is
/// flipped because the transaction it names is the original's, unless that one has been
/// seen on chain meanwhile. Returns whether the
/// record was flipped; `false` means a racing generation moved it, an earlier
/// delivery got this far, or the attempt serves none.
pub async fn mark_sent(pool: &sqlx::PgPool, attempt_id: Uuid) -> Result<bool> {
    let Some(attempt) = load_attempt(pool, attempt_id).await? else {
        return Ok(false);
    };
    let fee = i64::try_from(attempt.fee_lovelace)
        .map_err(|_| Error::Config(format!("fee {} does not fit in i64", attempt.fee_lovelace)))?;

    let mut tx = pool.begin().await?;
    mark_broadcast(&mut *tx, attempt_id).await?;
    let flipped: Option<Uuid> = sqlx::query_scalar(
        "UPDATE cw_core.poe_record \
         SET status = 'submitted', tx_hash = $2, actual_fee_lovelace = $3, spent_inputs = $4 \
         WHERE id = $1 AND current_attempt_id = $5 \
           AND (status = 'submitting' \
                OR (status = 'submitted' AND tx_hash IS DISTINCT FROM $2 \
                    AND block_height IS NULL)) \
         RETURNING id",
    )
    .bind(attempt.record_id)
    .bind(attempt.tx_hash.as_slice())
    .bind(fee)
    .bind(serde_json::to_value(&attempt.spent_inputs)?)
    .bind(attempt.id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(record_id) = flipped {
        crate::events::append_subject_event(
            &mut *tx,
            "poe_record",
            &record_id.to_string(),
            "submitted",
            &serde_json::json!({
                "tx_hash": hex::encode(attempt.tx_hash),
                "wallet_id": attempt.wallet_id,
                "fee_lovelace": attempt.fee_lovelace,
            }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(flipped.is_some())
}

/// Advance a recorded attempt to `broadcast`, stamping `mempool_entered_at` to
/// now, after its transaction reaches the node.
///
/// Guarded so only a `recorded` attempt advances: zero rows affected means a
/// concurrent path (a redelivery that re-broadcast) already advanced it, a benign
/// no-op the caller treats as success. Returns whether the row advanced.
pub async fn mark_broadcast<'e, E>(executor: E, attempt_id: Uuid) -> Result<bool>
where
    E: sqlx::PgExecutor<'e>,
{
    let advanced = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'broadcast', mempool_entered_at = now(), updated_at = now() \
         WHERE id = $1 AND status = 'recorded'",
    )
    .bind(attempt_id)
    .execute(executor)
    .await?
    .rows_affected()
        == 1;
    Ok(advanced)
}

/// Mark a broadcast attempt `stuck` because it has passed the alert threshold in
/// the mempool.
///
/// `stuck` is an operator-visible reconcile state, NOT a refund and NOT an input
/// restore: the attempt stays in the reconcile and on-chain enumerations and can
/// still land. Guarded so only a `broadcast` attempt transitions; zero rows means
/// it already landed or was superseded. Returns whether the row
/// transitioned.
pub async fn mark_stuck<'e, E>(executor: E, attempt_id: Uuid) -> Result<bool>
where
    E: sqlx::PgExecutor<'e>,
{
    let advanced = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'stuck', updated_at = now() \
         WHERE id = $1 AND status = 'broadcast'",
    )
    .bind(attempt_id)
    .execute(executor)
    .await?
    .rows_affected()
        == 1;
    Ok(advanced)
}

/// Note that the operator has been told a stuck attempt is not to be found. Returns
/// whether that was news.
pub async fn mark_presumed_dead<'e, E>(executor: E, attempt_id: Uuid) -> Result<bool>
where
    E: sqlx::PgExecutor<'e>,
{
    let noted = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET presumed_dead_at = now(), updated_at = now() \
         WHERE id = $1 AND status = 'stuck' AND presumed_dead_at IS NULL",
    )
    .bind(attempt_id)
    .execute(executor)
    .await?
    .rows_affected()
        == 1;
    Ok(noted)
}

/// Mark an original attempt `superseded` and link it to the replacement that
/// takes over, inside the caller's transaction.
///
/// This is one half of the atomic supersede-and-record handoff: it runs in the
/// same wallet-locked transaction that records the replacement, so the original
/// leaves the active-broadcaster set (`recorded`/`broadcast`/`stuck`) the instant
/// the replacement enters it and the `chain_attempt_one_active_per_record` index
/// is satisfied at every instant. The original is NOT made terminal here: it
/// cannot be, it is merely stuck, and `superseded` keeps it reconcilable so it is
/// still confirmed if it lands before the replacement.
///
/// Guarded to an active-broadcaster original so the handoff cannot supersede a
/// terminal or already-superseded attempt; zero rows affected means the original
/// is no longer the active broadcaster and the caller must abort the handoff.
/// Returns whether the original was superseded.
pub async fn mark_superseded(
    tx: &mut sqlx::PgConnection,
    original_id: Uuid,
    superseded_by: Uuid,
) -> Result<bool> {
    let advanced = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'superseded', superseded_by = $2, updated_at = now() \
         WHERE id = $1 AND status IN ('recorded', 'broadcast', 'stuck')",
    )
    .bind(original_id)
    .bind(superseded_by)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    Ok(advanced)
}

/// Let a split that nobody has said they took leave its inputs to others, within the caller's
/// transaction. It is `superseded` by whatever spends them next, and watched like any other
/// until that has settled, because it may be on its way to the chain all the same. Returns
/// whether it was still waiting.
pub async fn retire_split_in_tx(tx: &mut sqlx::PgConnection, attempt_id: Uuid) -> Result<bool> {
    let retired = sqlx::query(
        "UPDATE cw_core.chain_attempt SET status = 'superseded', updated_at = now() \
         WHERE id = $1 AND kind = 'split' AND status = 'recorded'",
    )
    .bind(attempt_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    Ok(retired)
}

/// Make a published record show the transaction that stands for it, within the caller's
/// transaction: its id, block, fee and inputs, all of the same one.
///
/// That is the one on chain, whichever of the record's it is. While none is, it is the one
/// the record rides, or the active one while a replacement is awaited, once a node has
/// taken it. A record with no such transaction keeps the last one it showed, in no block.
pub async fn project_record_in_tx(tx: &mut sqlx::PgConnection, record_id: Uuid) -> Result<()> {
    let projected = sqlx::query(
        "UPDATE cw_core.poe_record r \
         SET tx_hash = a.tx_hash, block_height = a.block_height, block_time = a.block_time, \
             actual_fee_lovelace = a.fee_lovelace, spent_inputs = a.spent_inputs, \
             first_seen_on_chain_at = COALESCE(r.first_seen_on_chain_at, a.first_seen_on_chain_at) \
         FROM (SELECT a.* FROM cw_core.chain_attempt a \
               JOIN cw_core.poe_record r ON r.id = a.record_id \
               WHERE a.record_id = $1 AND a.status <> 'abandoned' \
                 AND (a.block_height IS NOT NULL OR a.mempool_entered_at IS NOT NULL) \
               ORDER BY a.status = 'confirmed' DESC, a.block_height DESC NULLS LAST, \
                        a.id IS NOT DISTINCT FROM r.current_attempt_id DESC, \
                        a.status = 'superseded', a.created_at DESC \
               LIMIT 1) a \
         WHERE r.id = $1 AND r.status IN ('submitted', 'confirmed')",
    )
    .bind(record_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if projected == 0 {
        sqlx::query(
            "UPDATE cw_core.poe_record SET block_height = NULL, block_time = NULL \
             WHERE id = $1 AND status = 'submitted'",
        )
        .bind(record_id)
        .execute(&mut *tx)
        .await?;
    }
    Ok(())
}

/// Give a record whose active transaction has died to the newest of its others that can
/// still land, inside the caller's transaction. Returns whether there is one.
///
/// A replaced transaction stays valid, and may be on its way to the chain: it becomes the
/// active one again, to be sent, watched and replaced like any other. It returns to
/// `broadcast` if a node ever took it or it is on chain, and to `recorded` otherwise, which
/// the recovery sweep then sends. A record that still has an active transaction, or a settled one, is
/// left as it is.
pub async fn hand_back_in_tx(tx: &mut sqlx::PgConnection, record_id: Uuid) -> Result<bool> {
    let heir: Option<Uuid> = sqlx::query_scalar(
        "UPDATE cw_core.chain_attempt \
         SET status = CASE WHEN mempool_entered_at IS NULL AND block_height IS NULL \
                           THEN 'recorded' ELSE 'broadcast' END, \
             superseded_by = NULL, updated_at = now() \
         WHERE id = (SELECT id FROM cw_core.chain_attempt \
                     WHERE record_id = $1 AND status = 'superseded' \
                     ORDER BY created_at DESC LIMIT 1) \
           AND NOT EXISTS (SELECT 1 FROM cw_core.chain_attempt \
                           WHERE record_id = $1 \
                             AND status IN ('recorded', 'broadcast', 'stuck', 'confirmed')) \
         RETURNING id",
    )
    .bind(record_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(heir) = heir else {
        return Ok(false);
    };
    sqlx::query(
        "UPDATE cw_core.poe_record SET current_attempt_id = $2, status = 'submitted' \
         WHERE id = $1 AND current_attempt_id IS NULL AND status IN ('submitting', 'submitted')",
    )
    .bind(record_id)
    .bind(heir)
    .execute(&mut *tx)
    .await?;
    Ok(true)
}

/// Load one attempt by id, or `None` when no such row exists.
pub async fn load_attempt<'e, E>(executor: E, attempt_id: Uuid) -> Result<Option<ChainAttempt>>
where
    E: sqlx::PgExecutor<'e>,
{
    let row: Option<AttemptRow> = sqlx::query_as(select_attempt!("WHERE id = $1"))
        .bind(attempt_id)
        .fetch_optional(executor)
        .await?;
    row.map(AttemptRow::into_attempt).transpose()
}

/// Load one attempt by its transaction hash, or `None` when no such row exists.
///
/// The chain key is unique (`chain_attempt_tx_hash_uk`), so this matches the one
/// attempt that carries the transaction the confirm authority observed on chain.
pub async fn load_attempt_by_tx_hash(
    pool: &sqlx::PgPool,
    tx_hash: &[u8; 32],
) -> Result<Option<ChainAttempt>> {
    let row: Option<AttemptRow> = sqlx::query_as(select_attempt!("WHERE tx_hash = $1"))
        .bind(tx_hash.as_slice())
        .fetch_optional(pool)
        .await?;
    row.map(AttemptRow::into_attempt).transpose()
}

/// Load one attempt by its transaction hash within the caller's transaction, or
/// `None` when no such row exists.
///
/// The atomic supersede-and-record handoff loads the superseded original inside
/// the same record-before-broadcast transaction that records its replacement, so
/// the intersection check and the supersede run against a consistent snapshot.
pub async fn load_attempt_in_tx(
    tx: &mut sqlx::PgConnection,
    tx_hash: &[u8; 32],
) -> Result<Option<ChainAttempt>> {
    let row: Option<AttemptRow> = sqlx::query_as(select_attempt!("WHERE tx_hash = $1"))
        .bind(tx_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
    row.map(AttemptRow::into_attempt).transpose()
}

/// Load every non-terminal attempt for a record, oldest first, for the
/// replacement-watch enumeration.
///
/// "Non-terminal" is `{recorded, broadcast, stuck, superseded}`: a `superseded`
/// original is included because it is still reconcilable (it can land before its
/// replacement), so the confirm authority sees both the original and its
/// replacement and terminalises the loser once either lands. Only `confirmed` and
/// `abandoned` attempts drop out.
pub async fn load_record_attempts(
    pool: &sqlx::PgPool,
    record_id: Uuid,
) -> Result<Vec<ChainAttempt>> {
    let rows: Vec<AttemptRow> = sqlx::query_as(select_attempt!(
        "WHERE record_id = $1 \
         AND status IN ('recorded', 'broadcast', 'stuck', 'superseded') \
         ORDER BY created_at ASC"
    ))
    .bind(record_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(AttemptRow::into_attempt).collect()
}

/// Lock every attempt of a record, in one order, for a transaction that is going to
/// change more than one of them.
///
/// Every path locks an attempt before its record. One that locked an attempt, then the
/// record, then another attempt would deadlock with a path that holds that other attempt
/// and waits for the record. The lock is the one an update takes: a stronger one would also
/// hold up whoever holds the record and points it at an attempt.
pub async fn lock_record_attempts_in_tx(
    tx: &mut sqlx::PgConnection,
    record_id: Uuid,
) -> Result<()> {
    sqlx::query(
        "SELECT 1 FROM cw_core.chain_attempt WHERE record_id = $1 \
         ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(record_id)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Load every non-terminal attempt for a record within the caller's transaction,
/// oldest first. Same selection as [`load_record_attempts`].
pub async fn load_record_attempts_in_tx(
    tx: &mut sqlx::PgConnection,
    record_id: Uuid,
) -> Result<Vec<ChainAttempt>> {
    let rows: Vec<AttemptRow> = sqlx::query_as(select_attempt!(
        "WHERE record_id = $1 \
         AND status IN ('recorded', 'broadcast', 'stuck', 'superseded') \
         ORDER BY created_at ASC"
    ))
    .bind(record_id)
    .fetch_all(&mut *tx)
    .await?;
    rows.into_iter().map(AttemptRow::into_attempt).collect()
}

/// The attempts, not settled or abandoned, that spend an input of `winner` as well, within
/// the caller's transaction.
pub async fn live_rivals_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    winner: Uuid,
    inputs: &[AttemptInput],
) -> Result<Vec<ChainAttempt>> {
    let rows: Vec<AttemptRow> = sqlx::query_as(select_attempt!(
        "WHERE wallet_id = $1 AND id <> $2 \
           AND status IN ('recorded', 'broadcast', 'stuck', 'superseded') \
           AND EXISTS (SELECT 1 FROM jsonb_array_elements(spent_inputs) AS ours, \
                                     jsonb_array_elements($3::jsonb) AS theirs \
                       WHERE ours->'tx_hash' = theirs->'tx_hash' \
                         AND ours->'index' = theirs->'index') \
         ORDER BY created_at"
    ))
    .bind(wallet_id)
    .bind(winner)
    .bind(serde_json::to_value(inputs)?)
    .fetch_all(&mut *tx)
    .await?;
    rows.into_iter().map(AttemptRow::into_attempt).collect()
}

/// Load the landed attempts the confirm authority watches, longest waiting first: every
/// one still to be settled, and the settled ones within `window` blocks of `tip`.
///
/// A settled attempt older than the window is past any reorg. Those are the whole publish
/// history, so they are left out by the query and do not count towards its limit. An
/// unsettled one is watched at any height: whether its transaction is still on chain is
/// what is to be found out. A yielded mutation's attempt is skipped only while its
/// `next_attempt_after` is in the future, so a wallet-lock yield is retried on a later pass
/// rather than dropped. That holds outside the window too: a settled attempt whose rollback
/// had to yield is watched until it has been dealt with, however far the tip moves on.
pub async fn load_landed_attempts(
    pool: &sqlx::PgPool,
    tip: u64,
    window: u64,
    limit: i64,
) -> Result<Vec<ChainAttempt>> {
    let above_height = i64::try_from(tip.saturating_sub(window))
        .map_err(|_| Error::Config("tip block height overflow".into()))?;
    let rows: Vec<AttemptRow> = sqlx::query_as(select_attempt!(
        "WHERE block_height IS NOT NULL \
         AND (status IN ('broadcast', 'stuck', 'superseded') \
              OR (status = 'confirmed' \
                  AND (block_height > $1 OR next_attempt_after IS NOT NULL))) \
         AND (next_attempt_after IS NULL OR next_attempt_after <= now()) \
         ORDER BY COALESCE(last_polled_at, created_at) ASC, block_height ASC \
         LIMIT $2"
    ))
    .bind(above_height)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(AttemptRow::into_attempt).collect()
}

/// Load the attempts not on chain to our knowledge (no block height), longest waiting
/// first.
///
/// The set is `{recorded, broadcast, stuck, superseded}`. A `recorded` one belongs to it
/// because the answer to a send can be lost: such a transaction lands unannounced, and the
/// providers may take no other for as long as it goes unnoticed. A `superseded` original whose replacement
/// is now the active broadcaster stays here until it is provably dead, so it can still land
/// first. An attempt that never lands never leaves the set, which is why the batch rotates
/// instead of starting from the oldest every time. A yielded mutation's attempt is skipped
/// only while its `next_attempt_after` is in the future.
pub async fn load_unlanded_attempts(pool: &sqlx::PgPool, limit: i64) -> Result<Vec<ChainAttempt>> {
    let rows: Vec<AttemptRow> = sqlx::query_as(select_attempt!(
        "WHERE status IN ('recorded', 'broadcast', 'stuck', 'superseded') \
         AND block_height IS NULL \
         AND (next_attempt_after IS NULL OR next_attempt_after <= now()) \
         ORDER BY COALESCE(last_polled_at, created_at) ASC, mempool_entered_at ASC \
         LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(AttemptRow::into_attempt).collect()
}

/// Send attempts to the back of the polling order: they are taking their turn in a
/// chain lookup now. One that another path is changing at this moment keeps its place, so
/// that a pass over many attempts waits for none of them.
pub async fn mark_polled(pool: &sqlx::PgPool, ids: &[Uuid]) -> Result<()> {
    sqlx::query(
        "UPDATE cw_core.chain_attempt SET last_polled_at = now() \
         WHERE id IN (SELECT id FROM cw_core.chain_attempt WHERE id = ANY($1) \
                      FOR NO KEY UPDATE SKIP LOCKED)",
    )
    .bind(ids)
    .execute(pool)
    .await?;
    Ok(())
}

/// The settled transaction that proves another one dead: it spent an input of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conflict {
    /// The settled transaction.
    pub tx_hash: [u8; 32],
    /// The block it is in.
    pub block_height: u64,
    /// How many blocks deep that is.
    pub depth: u64,
}

/// Find a settled transaction of the wallet, other than `tx_hash` itself, that spends one
/// of `inputs`.
///
/// It counts only from `settlement_depth` on, the depth a record settles at, so that a
/// shallow reorg cannot un-prove what is concluded from it: the transaction with those
/// inputs can never land.
pub async fn settled_conflict(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    tx_hash: &[u8; 32],
    inputs: &[AttemptInput],
    tip: u64,
    settlement_depth: u64,
) -> Result<Option<Conflict>> {
    let settled_at = i64::try_from((tip + 1).saturating_sub(settlement_depth))
        .map_err(|_| Error::Config("tip block height overflow".into()))?;
    for input in inputs {
        let conflict: Option<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT tx_hash, block_height FROM cw_core.chain_attempt \
             WHERE wallet_id = $1 AND status = 'confirmed' AND tx_hash <> $2 \
               AND block_height <= $3 \
               AND spent_inputs @> jsonb_build_array(jsonb_build_object( \
                     'tx_hash', $4::text, 'index', $5::bigint)) \
             ORDER BY block_height \
             LIMIT 1",
        )
        .bind(wallet_id)
        .bind(tx_hash.as_slice())
        .bind(settled_at)
        .bind(&input.tx_hash)
        .bind(i64::from(input.index))
        .fetch_optional(pool)
        .await?;
        if let Some((winner, height)) = conflict {
            let block_height = u64::try_from(height)
                .map_err(|_| Error::Config("conflicting spend height is negative".into()))?;
            return Ok(Some(Conflict {
                tx_hash: tx_hash_32(&winner)?,
                block_height,
                depth: (tip + 1).saturating_sub(block_height),
            }));
        }
    }
    Ok(None)
}

/// The attempts, not settled or abandoned, that spend an output of the transaction
/// `producer`, within the caller's transaction.
pub async fn live_spenders_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    producer: &[u8; 32],
) -> Result<Vec<ChainAttempt>> {
    let rows: Vec<AttemptRow> = sqlx::query_as(select_attempt!(
        "WHERE wallet_id = $1 AND status IN ('recorded', 'broadcast', 'stuck', 'superseded') \
           AND spent_inputs @> jsonb_build_array(jsonb_build_object('tx_hash', $2::text)) \
         ORDER BY created_at"
    ))
    .bind(wallet_id)
    .bind(hex::encode(producer))
    .fetch_all(&mut *tx)
    .await?;
    rows.into_iter().map(AttemptRow::into_attempt).collect()
}

/// Watch again the attempts of a record that were abandoned because `winner` had settled
/// against them, now that it has been taken off the chain. Within the caller's transaction,
/// which holds the locks of [`lock_record_attempts_in_tx`].
pub async fn revive_losers_in_tx(
    tx: &mut sqlx::PgConnection,
    record_id: Uuid,
    winner: &[u8; 32],
) -> Result<()> {
    sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'superseded', conflicting_tx_hash = NULL, updated_at = now() \
         WHERE record_id = $1 AND status = 'abandoned' AND conflicting_tx_hash = $2",
    )
    .bind(record_id)
    .bind(winner.as_slice())
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Mark a landed attempt `confirmed`, pinning its coordinates, within the caller's
/// transaction.
///
/// Guarded so the flip fires only on a genuine transition: a `broadcast`/`stuck`/
/// `superseded` attempt that has landed, or a `confirmed` attempt re-observed at a
/// DIFFERENT block height (a reorg moved it). A `confirmed`
/// attempt re-observed at the SAME height matches zero rows, so a deeper
/// confirmation count is a true no-op. `first_seen_on_chain_at` is set once.
/// Returns whether the row transitioned.
pub async fn mark_confirmed_in_tx(
    tx: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    block_height: u64,
    block_time: DateTime<Utc>,
) -> Result<bool> {
    let height =
        i64::try_from(block_height).map_err(|_| Error::Config("block height overflow".into()))?;
    let flipped = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'confirmed', block_height = $2, block_time = $3, \
             first_seen_on_chain_at = COALESCE(first_seen_on_chain_at, now()), \
             next_attempt_after = NULL, updated_at = now() \
         WHERE id = $1 \
           AND (status IN ('broadcast', 'stuck', 'superseded') \
                OR (status = 'confirmed' AND block_height IS DISTINCT FROM $2))",
    )
    .bind(attempt_id)
    .bind(height)
    .bind(block_time)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    Ok(flipped)
}

/// Mark an attempt `abandoned` because a node refused the only copy of its transaction there
/// is, within the caller's transaction.
///
/// Bytes that no node has cannot land. Returns `false`, and changes nothing, when another copy
/// has been sent, or a node is known to have the transaction: the refusal then says nothing,
/// because a node that has a transaction refuses it for the inputs it has taken itself.
pub async fn mark_refused_in_tx(tx: &mut sqlx::PgConnection, attempt_id: Uuid) -> Result<bool> {
    let flipped = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'abandoned', next_attempt_after = NULL, updated_at = now() \
         WHERE id = $1 AND status = 'recorded' AND sends = 1 AND block_height IS NULL",
    )
    .bind(attempt_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    Ok(flipped)
}

/// Mark an attempt `abandoned`, clearing its coordinates, within the caller's transaction,
/// because its transaction is dead: a settled one conflicts with it. That one is kept, so that
/// the attempt can be watched again if it is rolled back.
///
/// Guarded to a non-terminal attempt so a converging path cannot
/// abandon a `confirmed` or already-`abandoned` row. Returns whether the row transitioned.
pub async fn mark_abandoned_in_tx(
    tx: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    conflict: &Conflict,
) -> Result<bool> {
    let flipped = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = 'abandoned', block_height = NULL, block_time = NULL, \
             conflicting_tx_hash = $2, next_attempt_after = NULL, updated_at = now() \
         WHERE id = $1 AND status NOT IN ('confirmed', 'abandoned')",
    )
    .bind(attempt_id)
    .bind(conflict.tx_hash.as_slice())
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    Ok(flipped)
}

/// Re-pin an on-chain non-terminal attempt's coordinates without confirming it (a
/// landed-below-threshold attempt, or a reorg suspect re-included at a new height),
/// within the caller's transaction.
///
/// Sets `first_seen_on_chain_at` on the first sighting. Guarded to an
/// active-broadcaster-or-superseded attempt; returns the affected row count so a
/// caller that expected a row can treat an unexpected zero as a reconciliation
/// anomaly rather than a silent success.
pub async fn repin_attempt_in_tx(
    tx: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    block_height: u64,
    block_time: DateTime<Utc>,
) -> Result<u64> {
    let height =
        i64::try_from(block_height).map_err(|_| Error::Config("block height overflow".into()))?;
    let affected = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET block_height = $2, block_time = $3, \
             first_seen_on_chain_at = COALESCE(first_seen_on_chain_at, now()), \
             updated_at = now() \
         WHERE id = $1 AND status IN ('broadcast', 'stuck', 'superseded')",
    )
    .bind(attempt_id)
    .bind(height)
    .bind(block_time)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Re-pin a CONFIRMED attempt's coordinates on a below-threshold re-inclusion,
/// within the caller's transaction.
///
/// A `confirmed` attempt re-observed on chain at a new height inside the settlement
/// window keeps its `confirmed` status but must carry the fresh coordinates so the
/// projection and the index stay coordinate-accurate. Guarded on `status =
/// 'confirmed'` and on the height actually changing; returns the affected row count
/// so the caller can flag an unexpected zero (the row was not `confirmed` as
/// assumed) as a reconciliation anomaly.
pub async fn repin_confirmed_attempt_in_tx(
    tx: &mut sqlx::PgConnection,
    attempt_id: Uuid,
    block_height: u64,
    block_time: DateTime<Utc>,
) -> Result<u64> {
    let height =
        i64::try_from(block_height).map_err(|_| Error::Config("block height overflow".into()))?;
    let affected = sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET block_height = $2, block_time = $3, updated_at = now() \
         WHERE id = $1 AND status = 'confirmed' AND block_height IS DISTINCT FROM $2",
    )
    .bind(attempt_id)
    .bind(height)
    .bind(block_time)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Stamp a bounded-backoff retry hint on an attempt whose confirm/abandon mutation
/// yielded because the wallet advisory lock was held, and bump its yield counter.
///
/// The confirm pass re-enumerates this attempt every cycle and skips it only while
/// `next_attempt_after` is in the future, so a yielded mutation is retried after the
/// backoff and never permanently dropped (starvation-free). The incremented
/// `yield_count` surfaces a pathologically contended wallet as an operator anomaly
/// and drives the bounded-fair lock escalation after a threshold of yields. Returns
/// the new yield count.
pub async fn stamp_yield(
    pool: &sqlx::PgPool,
    attempt_id: Uuid,
    backoff: std::time::Duration,
) -> Result<u32> {
    let backoff_secs = i64::try_from(backoff.as_secs())
        .map_err(|_| Error::Config("yield backoff overflow".into()))?
        .max(1);
    let new_count: i32 = sqlx::query_scalar(
        "UPDATE cw_core.chain_attempt \
         SET next_attempt_after = now() + make_interval(secs => $2), \
             yield_count = yield_count + 1, updated_at = now() \
         WHERE id = $1 \
         RETURNING yield_count",
    )
    .bind(attempt_id)
    .bind(backoff_secs)
    .fetch_one(pool)
    .await?;
    u32::try_from(new_count.max(0)).map_err(|_| Error::Config("yield_count overflow".into()))
}

/// Withdraw the retry hint of [`stamp_yield`]: the chain says there is nothing to change
/// after all.
pub async fn clear_yield(pool: &sqlx::PgPool, attempt_id: Uuid) -> Result<()> {
    sqlx::query("UPDATE cw_core.chain_attempt SET next_attempt_after = NULL WHERE id = $1")
        .bind(attempt_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Decode a stored `bytea` transaction hash to its fixed 32-byte array, rejecting
/// a row whose hash is not 32 bytes (which the producers never write).
fn tx_hash_32(raw: &[u8]) -> Result<[u8; 32]> {
    raw.try_into().map_err(|_| {
        Error::Config(format!(
            "stored chain attempt tx_hash is not 32 bytes ({} bytes)",
            raw.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_round_trips_through_its_stored_value() {
        for kind in [
            AttemptKind::Publish,
            AttemptKind::Replacement,
            AttemptKind::Split,
        ] {
            assert_eq!(AttemptKind::parse(kind.as_str()).unwrap(), kind);
        }
        assert!(AttemptKind::parse("nope").is_err());
    }

    #[test]
    fn status_round_trips_and_classifies() {
        for status in [
            AttemptStatus::Recorded,
            AttemptStatus::Broadcast,
            AttemptStatus::Stuck,
            AttemptStatus::Confirmed,
            AttemptStatus::Abandoned,
            AttemptStatus::Superseded,
        ] {
            assert_eq!(AttemptStatus::parse(status.as_str()).unwrap(), status);
        }
        assert!(AttemptStatus::parse("nope").is_err());

        // Terminal set is exactly {confirmed, abandoned}.
        assert!(AttemptStatus::Confirmed.is_terminal());
        assert!(AttemptStatus::Abandoned.is_terminal());
        assert!(!AttemptStatus::Recorded.is_terminal());
        assert!(!AttemptStatus::Broadcast.is_terminal());
        assert!(!AttemptStatus::Stuck.is_terminal());
        assert!(!AttemptStatus::Superseded.is_terminal());

        // Active-broadcaster set is exactly {recorded, broadcast, stuck}: a
        // superseded original is reconcilable but NOT an active broadcaster, which
        // is what lets it coexist with its replacement under the one-active index.
        assert!(AttemptStatus::Recorded.is_active_broadcaster());
        assert!(AttemptStatus::Broadcast.is_active_broadcaster());
        assert!(AttemptStatus::Stuck.is_active_broadcaster());
        assert!(!AttemptStatus::Superseded.is_active_broadcaster());
        assert!(!AttemptStatus::Confirmed.is_active_broadcaster());
        assert!(!AttemptStatus::Abandoned.is_active_broadcaster());
    }

    #[test]
    fn attempt_input_decodes_to_its_utxo_ref() {
        let input = AttemptInput {
            tx_hash: hex::encode([0xab; 32]),
            index: 3,
            lovelace: 2_000_000,
        };
        let utxo = input.utxo_ref().unwrap();
        assert_eq!(utxo.tx_hash, [0xab; 32]);
        assert_eq!(utxo.output_index, 3);

        // A non-32-byte hash is a corrupt row, not a panic.
        let short = AttemptInput {
            tx_hash: hex::encode([0u8; 16]),
            index: 0,
            lovelace: 0,
        };
        assert!(short.utxo_ref().is_err());
    }

    #[test]
    fn spent_inputs_serialise_to_the_documented_shape() {
        // The on-chain-public shape every reader decodes: {tx_hash, index,
        // lovelace} with a hex-string tx_hash.
        let input = AttemptInput {
            tx_hash: "0a".repeat(32),
            index: 1,
            lovelace: 5,
        };
        let json = serde_json::to_value([&input]).unwrap();
        assert_eq!(json[0]["tx_hash"], "0a".repeat(32));
        assert_eq!(json[0]["index"], 1);
        assert_eq!(json[0]["lovelace"], 5);

        let back: Vec<AttemptInput> = serde_json::from_value(json).unwrap();
        assert_eq!(back, vec![input]);
    }

    #[test]
    fn produced_outputs_serialise_without_a_tx_hash() {
        // An output names only its index and lovelace; the producing transaction
        // is the attempt's own tx_hash, so the per-output shape omits it.
        let out = AttemptOutput {
            index: 0,
            lovelace: 1_500_000,
        };
        let json = serde_json::to_value([&out]).unwrap();
        assert_eq!(json[0]["index"], 0);
        assert_eq!(json[0]["lovelace"], 1_500_000);
        assert!(json[0].get("tx_hash").is_none());

        let back: Vec<AttemptOutput> = serde_json::from_value(json).unwrap();
        assert_eq!(back, vec![out]);
    }
}
