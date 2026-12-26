//! The durable, per-UTxO state machine.
//!
//! Each tracked output is one `cw_core.wallet_utxo` row moving through
//! `available -> in_flight -> pending_spent -> confirmed_spent`, with a fenced
//! `in_flight -> available` release/expiry. Replacing the old single-JSONB
//! snapshot, a per-row state machine lets concurrent submits lease distinct
//! outputs without clobbering each other.
//!
//! # Leasing and fencing
//!
//! [`claim`] flips one `available` canonical row to `in_flight`, stamping a fresh
//! `lease_token` and a short expiry. Every later transition ([`release`],
//! [`apply_submit_in_tx`]) fences on that token: a stale builder whose lease was
//! reaped cannot move a UTxO a fresh claimant now owns. [`reap_expired_leases`]
//! returns
//! `in_flight` rows past their expiry to `available`, but only for wallets whose
//! advisory lock it can take: a held lock means a live (possibly just slow) submit
//! still owns the wallet, so the reaper skips it and its lease survives. The lock,
//! not the expiry clock alone, is the authority on whether a builder is still live.
//!
//! # Apply-change-locally
//!
//! On an accepted submit, [`apply_submit_in_tx`] marks each spent input
//! `pending_spent` and inserts the expected change output as a new `available` row sourced from
//! the change, in the same transaction. The change is not canonical-eligible nor
//! spendable-unconfirmed by default; [`apply_confirmed`] (driven by the chain
//! confirmation path) promotes the spend to `confirmed_spent` and lets the change
//! become canonical-eligible once it is confirmed on chain.
//!
//! # Cancelling replacement
//!
//! When a reorg rolls a confirmed-or-pending transaction back, the confirm path
//! resubmits a *cancelling replacement* that must spend at least one input of the
//! rolled-back transaction so the old metadata-only transaction can never land
//! afterwards. [`claim_replacement`] re-leases those specific inputs (currently
//! `pending_spent` or `confirmed_spent` from the rolled-back transaction) back to
//! `in_flight` under a fresh lease token, so the replacement's build owns them and
//! no concurrent submit can also pick them. [`apply_submit_in_tx`] then advances
//! all of the replacement's inputs together.
//!
//! Crucially, re-leasing an input does NOT terminalise the original: the original
//! stays a live, reconcilable broadcaster whose inputs remain ITS reservation until
//! the replacement re-confirms to settlement depth. So a rollback of an
//! unrecorded/lost replacement lease must return the borrowed input to the spent
//! state it came from, NOT to `available` — returning it to `available` would hand
//! an input the live original still holds back to the free pool, where a fresh
//! claim could double-spend it. The `restore_state` column carries that rollback
//! target: `claim_replacement` records the prior spent state into it, and [`release`]
//! and [`reap_expired_leases`] roll a lease back to `COALESCE(restore_state,
//! 'available')`. An ordinary [`claim`]/[`claim_sources`] lease has no
//! `restore_state` and so rolls back to `available` as before. Only the
//! chain-truth-proven [`restore_inputs_in_tx`] returns a spent input to `available`,
//! and [`apply_submit_in_tx`] clears `restore_state` on a recorded spend.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::config::{LovelaceBand, WalletConfig, MAX_CANONICAL_OUTPUT_INDEX};
use crate::chain::egress::ProviderEgress;
use crate::{Error, Result};

/// A UTxO's lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum UtxoState {
    /// Unspent and free to be leased by a submit.
    Available,
    /// Leased by an in-flight build/submit, holding a fencing token + expiry.
    InFlight,
    /// The accepted submit's input: spent on chain but not yet confirmed.
    PendingSpent,
    /// The spend confirmed; the row is terminal.
    ConfirmedSpent,
    /// The node refused a transaction spending it. Offered to nobody until the chain
    /// says whether it is spent.
    Quarantined,
}

/// Where a tracked UTxO came from (the row's `source` column).
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum UtxoOrigin {
    /// Observed on chain by a snapshot ingest.
    Snapshot,
    /// The expected change output recorded locally on an accepted submit.
    Change,
}

/// An on-chain UTxO reference: the origin transaction id and output index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtxoRef {
    /// 32-byte origin transaction id.
    pub tx_hash: [u8; 32],
    /// Output index within that transaction.
    pub output_index: u32,
}

/// A tracked UTxO row as read back from Postgres.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletUtxo {
    /// The wallet that owns the output.
    pub wallet_id: Uuid,
    /// The on-chain reference.
    pub utxo: UtxoRef,
    /// Lovelace the output holds.
    pub lovelace: u64,
    /// Lifecycle state.
    pub state: UtxoState,
    /// Whether the output is canonical (plain, low index, value in band).
    pub canonical: bool,
    /// Whether unconfirmed change may be chained on (false unless policy opts in).
    pub spendable_unconfirmed: bool,
    /// The fencing token while `in_flight`; `None` otherwise.
    pub lease_token: Option<Uuid>,
    /// When the lease expires while `in_flight`; `None` otherwise.
    pub lease_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Where the row came from.
    pub source: UtxoOrigin,
}

/// An output observed on chain during a snapshot ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedUtxo {
    /// The on-chain reference.
    pub utxo: UtxoRef,
    /// Lovelace the output holds.
    pub lovelace: u64,
    /// Whether the source showed that the output carries nothing but ADA: no native
    /// tokens, which the builder would have to return in the change, and no reference
    /// script, which the ledger charges for. Anyone can send such an output to the
    /// wallet's address, and a transaction spending it is refused by the node, so an
    /// output is plain only on evidence: one the source said nothing about is not.
    pub plain: bool,
}

/// A successful lease over one canonical UTxO.
///
/// Carries the leased reference plus the fencing token every subsequent
/// transition must present. Holding this does not keep the lease alive on its
/// own; the durable expiry and the per-wallet advisory lock do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtxoLease {
    /// The wallet the UTxO belongs to.
    pub wallet_id: Uuid,
    /// The leased reference.
    pub utxo: UtxoRef,
    /// The lovelace the leased output holds.
    pub lovelace: u64,
    /// The fencing token to present on release / apply_submit_in_tx.
    pub lease_token: Uuid,
    /// When the lease expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// Whether an observed output is canonical under a band: plain, output index below
/// the cap, and value inside the band.
///
/// Canonicality is computed once at ingest and stored, because it is the
/// predicate the quote depends on: a canonical UTxO has a fixed CBOR width, so a
/// one-input transaction over any canonical UTxO charges the same fee.
#[must_use]
pub fn is_canonical(observed: &ObservedUtxo, band: &LovelaceBand) -> bool {
    observed.plain
        && observed.utxo.output_index < MAX_CANONICAL_OUTPUT_INDEX
        && band.contains(observed.lovelace)
}

/// Bring a wallet's tracked outputs in line with the chain, returning what the chain
/// lists at its address.
///
/// A listing alone moves no output out of the pool or back into it: a provider behind
/// the tip, or one that has just rolled back a block, lists too little or too much. An
/// output whose local state disagrees with the listing is asked about by name, and
/// only the answer moves it. One the chain does not know stays where it is: a provider
/// that is behind knows too little about every output at once. If the output really is
/// gone (its block was rolled back), the first transaction to spend it is refused, and
/// it then stays quarantined for as long as the chain does not know it. The caller
/// holds the wallet's advisory lock.
pub async fn reconcile_with_chain<U: UtxoSource>(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    address: &str,
    source: &U,
    config: &WalletConfig,
) -> Result<Vec<ObservedUtxo>> {
    let listed = source.address_utxos(address).await?;
    let disputed = disputed_outputs(pool, wallet_id, &listed).await?;
    if !disputed.is_empty() {
        let mut spent = source.spent_status(&disputed).await?;
        // Only what was asked about is settled, whatever else the answer names.
        spent.retain(|output, _| disputed.contains(output));
        settle_disputed(pool, wallet_id, &spent).await?;
    }
    ingest_snapshot(pool, wallet_id, &listed, config).await?;
    Ok(listed)
}

/// Holds for an attempt `a` that is not dead, has the output of the `wallet_utxo` row `u`
/// among its inputs, and is not a split that has left them to others.
const SPENDS_IT: &str = "a.wallet_id = u.wallet_id AND a.status <> 'abandoned' \
       AND NOT (a.kind = 'split' AND a.status = 'superseded') \
       AND a.spent_inputs @> jsonb_build_array(jsonb_build_object( \
             'tx_hash', encode(u.tx_hash, 'hex'), 'index', u.output_index))";

/// Holds for an attempt `a` whose word on its inputs stands against the chain's: one that
/// settled over a day ago is past any delay of the provider's, and a chain that still has
/// an output it is said to have spent is right.
const RECENT: &str = "(a.status <> 'confirmed' OR a.updated_at > now() - interval '1 day')";

/// Holds for an idle `wallet_utxo` row `u` whose output has been on chain: one a
/// listing showed, or change whose transaction has confirmed. Change that has not
/// landed yet is unknown to the chain, which says nothing about it.
const IDLE_ON_CHAIN: &str =
    "u.state = 'available' AND (u.source = 'snapshot' OR u.spendable_unconfirmed)";

/// The tracked outputs whose state only the chain can settle: spendable ones a listing
/// of the address lacks, retired ones it still has although this wallet did not spend
/// them, and quarantined ones. An output a live lease or an unconfirmed transaction of
/// ours holds is not in dispute.
async fn disputed_outputs(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    listed: &[ObservedUtxo],
) -> Result<Vec<UtxoRef>> {
    let (hashes, indexes) = ref_columns(listed.iter().map(|output| &output.utxo))?;
    let sql = format!(
        "WITH listed AS ( \
             SELECT * FROM unnest($2::bytea[], $3::int[]) AS l(tx_hash, output_index) \
         ) \
         SELECT u.tx_hash, u.output_index FROM cw_core.wallet_utxo u \
         WHERE u.wallet_id = $1 AND {IDLE_ON_CHAIN} \
           AND (u.tx_hash, u.output_index) NOT IN (SELECT tx_hash, output_index FROM listed) \
         UNION ALL \
         SELECT u.tx_hash, u.output_index FROM cw_core.wallet_utxo u \
         WHERE u.wallet_id = $1 AND u.state = 'quarantined' \
         UNION ALL \
         SELECT u.tx_hash, u.output_index \
         FROM listed JOIN cw_core.wallet_utxo u USING (tx_hash, output_index) \
         WHERE u.wallet_id = $1 AND u.state = 'confirmed_spent' \
           AND NOT EXISTS (SELECT 1 FROM cw_core.chain_attempt a WHERE {SPENDS_IT} AND {RECENT})"
    );
    let rows: Vec<(Vec<u8>, i32)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(wallet_id)
        .bind(&hashes)
        .bind(&indexes)
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|(tx_hash, output_index)| {
            Ok(UtxoRef {
                tx_hash: tx_hash_from_bytes(tx_hash)?,
                output_index: i32_to_output_index(*output_index)?,
            })
        })
        .collect()
}

/// How long an output stays quarantined before "unspent" returns it to the pool. The
/// chain also answers "unspent" while the spend that got it refused is still waiting in
/// a mempool or has not been indexed yet; both settle within a few blocks.
const QUARANTINE_HOLD: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Apply what the chain answered about disputed outputs: retire the spent ones, and
/// return the unspent ones to the pool.
///
/// A settled attempt that lists an unspent one among its inputs is wrong about it, and the
/// input is struck from the attempt. Left there, it would pass for proof that whichever
/// transaction spends the output next conflicts with a settled one.
async fn settle_disputed(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    spent: &HashMap<UtxoRef, bool>,
) -> Result<()> {
    let spendable = format!("({IDLE_ON_CHAIN} OR u.state = 'quarantined')");
    let withheld = format!(
        "((u.state = 'confirmed_spent' \
           AND NOT EXISTS (SELECT 1 FROM cw_core.chain_attempt a WHERE {SPENDS_IT} AND {RECENT})) \
          OR (u.state = 'quarantined' AND u.updated_at < now() - make_interval(secs => {})))",
        QUARANTINE_HOLD.as_secs()
    );
    let mut tx = pool.begin().await?;
    for (is_spent, state, only) in [
        (true, UtxoState::ConfirmedSpent, spendable),
        (false, UtxoState::Available, withheld),
    ] {
        let outputs = spent.iter().filter(|(_, spent)| **spent == is_spent);
        let (hashes, indexes) = ref_columns(outputs.map(|(output, _)| output))?;
        let sql = format!(
            "UPDATE cw_core.wallet_utxo u SET state = $4, updated_at = now() \
             FROM unnest($2::bytea[], $3::int[]) AS l(tx_hash, output_index) \
             WHERE u.wallet_id = $1 AND u.tx_hash = l.tx_hash \
               AND u.output_index = l.output_index AND {only}"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(wallet_id)
            .bind(&hashes)
            .bind(&indexes)
            .bind(state)
            .execute(&mut *tx)
            .await?;
        if state == UtxoState::Available {
            let sql = format!(
                "UPDATE cw_core.chain_attempt a \
                 SET spent_inputs = COALESCE( \
                       (SELECT jsonb_agg(i) FROM jsonb_array_elements(a.spent_inputs) i \
                        WHERE (i->>'tx_hash', (i->>'index')::int) NOT IN ( \
                              SELECT encode(l.tx_hash, 'hex'), l.output_index \
                              FROM unnest($2::bytea[], $3::int[]) AS l(tx_hash, output_index))), \
                       '[]') \
                 WHERE a.status = 'confirmed' AND EXISTS ( \
                       SELECT 1 FROM cw_core.wallet_utxo u \
                       JOIN unnest($2::bytea[], $3::int[]) AS l(tx_hash, output_index) \
                         USING (tx_hash, output_index) \
                       WHERE u.wallet_id = $1 AND u.state = 'available' AND {SPENDS_IT})"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(wallet_id)
                .bind(&hashes)
                .bind(&indexes)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Output references as the two array columns a query unnests.
fn ref_columns<'a>(outputs: impl Iterator<Item = &'a UtxoRef>) -> Result<(Vec<Vec<u8>>, Vec<i32>)> {
    let mut columns = (Vec::new(), Vec::new());
    for output in outputs {
        columns.0.push(output.tx_hash.to_vec());
        columns.1.push(output_index_to_i32(output.output_index)?);
    }
    Ok(columns)
}

/// Take a listing of the wallet's address into the tracked set.
///
/// Inserts newly observed outputs (computing `canonical` per [`is_canonical`]) and
/// brings the value and `canonical` of the tracked, still-`available` ones up to date with
/// what this listing verified. It changes no state: a listing that still has an input a
/// transaction of ours spends is merely behind. Returns how many rows were inserted.
pub async fn ingest_snapshot(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    observed: &[ObservedUtxo],
    config: &WalletConfig,
) -> Result<u64> {
    let mut tx = pool.begin().await?;

    let mut inserted = 0u64;
    for output in observed {
        // An output the chain still lists must never overwrite a local row that has
        // already advanced past `available`: the local pending/in-flight/confirmed
        // state is authoritative, so a stale snapshot that still lists a
        // `pending_spent` input cannot resurrect it to `available`. Only what an idle,
        // chain-sourced row says of its output follows the snapshot: an output never
        // changes, but an earlier listing can have been wrong about it. Local change
        // becomes canonical on confirmation, never on being listed.
        let canonical = is_canonical(output, &config.band);
        let newly_tracked: Option<bool> = sqlx::query_scalar(
            "INSERT INTO cw_core.wallet_utxo AS u \
               (wallet_id, tx_hash, output_index, lovelace, state, canonical, source) \
             VALUES ($1, $2, $3, $4, 'available', $5, 'snapshot') \
             ON CONFLICT (wallet_id, tx_hash, output_index) DO UPDATE \
               SET canonical = EXCLUDED.canonical, lovelace = EXCLUDED.lovelace, \
                   updated_at = now() \
               WHERE u.state = 'available' AND u.source = 'snapshot' \
                 AND (u.canonical, u.lovelace) <> (EXCLUDED.canonical, EXCLUDED.lovelace) \
             RETURNING (xmax = 0)",
        )
        .bind(wallet_id)
        .bind(output.utxo.tx_hash.as_slice())
        .bind(output_index_to_i32(output.utxo.output_index)?)
        .bind(lovelace_to_i64(output.lovelace)?)
        .bind(canonical)
        .fetch_optional(&mut *tx)
        .await?;
        inserted += u64::from(newly_tracked == Some(true));
    }

    tx.commit().await?;
    Ok(inserted)
}

/// Whether the wallet takes on new spends, held to that until the transaction ends: a
/// drain waits for it. So once the operator is told that the wallet is draining, no lease
/// for new work is taken any more, whatever a worker saw before.
async fn hold_active(tx: &mut sqlx::PgConnection, wallet_id: Uuid) -> Result<bool> {
    let active: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM cw_core.operator_wallet WHERE id = $1 AND status = 'active' FOR SHARE",
    )
    .bind(wallet_id)
    .fetch_optional(tx)
    .await?;
    Ok(active.is_some())
}

/// Claim one canonical, available UTxO of an active wallet for new work, flipping it to
/// `in_flight` with the given fencing token and the configured lease duration.
///
/// Returns `Ok(Some(lease))` on success or `Ok(None)` when the wallet is not active or has
/// no canonical available UTxO to lease (the caller routes to another wallet or
/// triggers a replenish). The `FOR UPDATE SKIP LOCKED` row pick means two
/// concurrent claims on the same wallet take different rows.
pub async fn claim(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    lease_token: Uuid,
    config: &WalletConfig,
) -> Result<Option<UtxoLease>> {
    let mut tx = pool.begin().await?;
    if !hold_active(&mut tx, wallet_id).await? {
        return Ok(None);
    }
    let lease = claim_in_tx(&mut tx, wallet_id, lease_token, config).await?;
    tx.commit().await?;
    Ok(lease)
}

/// Claim one canonical, available UTxO as [`claim`] does, for finishing what the wallet has
/// begun: whatever its status, it still settles its own transactions.
pub async fn claim_for_settlement(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    lease_token: Uuid,
    config: &WalletConfig,
) -> Result<Option<UtxoLease>> {
    let mut tx = pool.begin().await?;
    let lease = claim_in_tx(&mut tx, wallet_id, lease_token, config).await?;
    tx.commit().await?;
    Ok(lease)
}

async fn claim_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    lease_token: Uuid,
    config: &WalletConfig,
) -> Result<Option<UtxoLease>> {
    let lease_secs = duration_to_secs(config.lease)?;

    // Lock one canonical available row so a concurrent claim on the same wallet
    // skips it (SKIP LOCKED) and takes the next one, then flip the locked row to
    // in_flight inside the same transaction. The CTE keeps the pick and the flip
    // atomic: the row stays row-locked from SELECT through UPDATE, so no other
    // transaction can claim it in the gap.
    let row = sqlx::query_as::<_, ClaimedRow>(
        "WITH picked AS ( \
            SELECT tx_hash, output_index \
            FROM cw_core.wallet_utxo \
            WHERE wallet_id = $1 AND state = 'available' AND canonical \
            ORDER BY tx_hash, output_index \
            FOR UPDATE SKIP LOCKED \
            LIMIT 1 \
         ) \
         UPDATE cw_core.wallet_utxo u \
         SET state = 'in_flight', \
             restore_state = NULL, \
             lease_token = $2, \
             lease_expires_at = now() + make_interval(secs => $3), \
             updated_at = now() \
         FROM picked \
         WHERE u.wallet_id = $1 \
           AND u.tx_hash = picked.tx_hash \
           AND u.output_index = picked.output_index \
         RETURNING u.tx_hash, u.output_index, u.lovelace, u.lease_expires_at",
    )
    .bind(wallet_id)
    .bind(lease_token)
    .bind(lease_secs)
    .fetch_optional(tx)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    Ok(Some(UtxoLease {
        wallet_id,
        utxo: UtxoRef {
            tx_hash: tx_hash_from_bytes(&row.tx_hash)?,
            output_index: i32_to_output_index(row.output_index)?,
        },
        lovelace: i64_to_lovelace(row.lovelace)?,
        lease_token,
        expires_at: row.lease_expires_at.ok_or_else(|| {
            Error::Config("a claimed in_flight row must carry a lease expiry".to_string())
        })?,
    }))
}

/// Re-lease the specific inputs of a rolled-back transaction to a cancelling
/// replacement, flipping each from `pending_spent`/`confirmed_spent` back to
/// `in_flight` under a fresh `lease_token` with the configured expiry.
///
/// A reorg returns the rolled-back transaction's inputs to the chain, but the
/// wallet's view still has them as spent. The replacement must consume at least
/// one of them so the rolled-back transaction can never re-enter and double-
/// publish; re-leasing them here hands them to the replacement's build exclusively
/// (a fresh `in_flight` lease no concurrent submit can also claim), in one
/// transaction. Returns the leases for the inputs that were re-acquired; an input
/// already advanced past spent by another path (so not re-leasable) is omitted,
/// and the caller decides whether the inputs it did acquire suffice to cancel.
///
/// Unlike [`claim`], which picks any canonical available row, this targets named
/// references: the replacement is defined by the exact inputs it must cancel, so
/// the function leases those and only those.
pub async fn claim_replacement(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    inputs: &[UtxoRef],
    lease_token: Uuid,
    config: &WalletConfig,
) -> Result<Vec<UtxoLease>> {
    if inputs.is_empty() {
        return Ok(Vec::new());
    }

    let lease_secs = duration_to_secs(config.lease)?;
    let mut tx = pool.begin().await?;
    let mut leases = Vec::with_capacity(inputs.len());

    // Each input is re-leased under one transaction so the replacement's whole
    // input set is acquired atomically: either every input that is still
    // re-leasable flips to in_flight together, or the transaction rolls back and
    // none do. An input that has already advanced past spent by another path (so
    // is neither pending_spent nor confirmed_spent) simply does not flip and is
    // omitted from the returned leases; the caller decides whether the inputs it
    // did acquire suffice to cancel the rolled-back transaction.
    for input in inputs {
        let row = sqlx::query_as::<_, ClaimedRow>(
            // Capture the input's prior spent state into `restore_state` IN THE SAME
            // update that flips it to `in_flight`: a Postgres `SET` expression reads
            // the OLD row value, so `restore_state = state` records the
            // pending_spent/confirmed_spent the input came from. A later rollback of
            // this replacement lease (release, lease-reaper, or a lost-generation
            // record failure) then returns the input to that reserved spent state
            // rather than to `available`, so the still-live original keeps exclusive
            // hold of an input the replacement only borrowed.
            "UPDATE cw_core.wallet_utxo \
             SET restore_state = state, \
                 state = 'in_flight', \
                 lease_token = $4, \
                 lease_expires_at = now() + make_interval(secs => $5), \
                 updated_at = now() \
             WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = $3 \
               AND state IN ('pending_spent', 'confirmed_spent') \
             RETURNING tx_hash, output_index, lovelace, lease_expires_at",
        )
        .bind(wallet_id)
        .bind(input.tx_hash.as_slice())
        .bind(output_index_to_i32(input.output_index)?)
        .bind(lease_token)
        .bind(lease_secs)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            continue;
        };

        leases.push(UtxoLease {
            wallet_id,
            utxo: UtxoRef {
                tx_hash: tx_hash_from_bytes(&row.tx_hash)?,
                output_index: i32_to_output_index(row.output_index)?,
            },
            lovelace: i64_to_lovelace(row.lovelace)?,
            lease_token,
            expires_at: row.lease_expires_at.ok_or_else(|| {
                Error::Config("a re-leased in_flight row must carry a lease expiry".to_string())
            })?,
        });
    }

    tx.commit().await?;
    Ok(leases)
}

/// The settled, free outputs no publish can spend: outside the band, at an index past
/// the canonical cap, or not known to be plain. Grooming makes canonical ones of them.
pub async fn ungroomed_outputs(pool: &sqlx::PgPool, wallet_id: Uuid) -> Result<HashSet<UtxoRef>> {
    let sql = format!(
        "SELECT u.tx_hash, u.output_index FROM cw_core.wallet_utxo u \
         WHERE u.wallet_id = $1 AND {IDLE_ON_CHAIN} AND NOT u.canonical"
    );
    let rows: Vec<(Vec<u8>, i32)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(wallet_id)
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|(tx_hash, index)| {
            Ok(UtxoRef {
                tx_hash: tx_hash_from_bytes(tx_hash)?,
                output_index: i32_to_output_index(*index)?,
            })
        })
        .collect()
}

/// Lease the named free outputs to `in_flight` under one fencing token, all or none.
///
/// Unlike [`claim`], which picks any canonical output, this takes the ones the caller
/// names and does not ask for them to be canonical: grooming spends those that are not.
/// Returns `None` when the wallet is not active or one of them is not free any more.
pub async fn claim_sources(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    sources: &[UtxoRef],
    lease_token: Uuid,
    config: &WalletConfig,
) -> Result<Option<Vec<SpentInput>>> {
    let (hashes, indexes) = ref_columns(sources.iter())?;
    let mut tx = pool.begin().await?;
    if !hold_active(&mut tx, wallet_id).await? {
        return Ok(None);
    }
    let claimed = sqlx::query(
        "UPDATE cw_core.wallet_utxo \
         SET state = 'in_flight', \
             restore_state = NULL, \
             lease_token = $4, \
             lease_expires_at = now() + make_interval(secs => $5), \
             updated_at = now() \
         WHERE wallet_id = $1 AND state = 'available' \
           AND (tx_hash, output_index) IN (SELECT * FROM unnest($2::bytea[], $3::int[]))",
    )
    .bind(wallet_id)
    .bind(hashes)
    .bind(indexes)
    .bind(lease_token)
    .bind(duration_to_secs(config.lease)?)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if claimed != sources.len() as u64 {
        tx.rollback().await?;
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(
        sources
            .iter()
            .map(|&utxo| SpentInput { utxo, lease_token })
            .collect(),
    ))
}

/// Release a leased UTxO back to the state its lease must roll back to, fenced on
/// the lease token.
///
/// The lease holder calls this after an unambiguous submit failure once it has
/// confirmed the input is still unspent. An ordinary claim/claim_sources lease has
/// no `restore_state`, so it returns to `available`; a cancelling replacement's
/// re-leased input (`restore_state` recorded its prior spent state) returns to that
/// reserved spent state, so a released replacement input never re-enters the free
/// pool while the original it was borrowed from is still live. Returns `true` if
/// the row was the caller's lease (token matched and it was `in_flight`) and was
/// rolled back, `false` if the lease no longer matched (already reaped or
/// transitioned).
pub async fn release(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    utxo: UtxoRef,
    lease_token: Uuid,
) -> Result<bool> {
    let affected = sqlx::query(
        "UPDATE cw_core.wallet_utxo \
         SET state = COALESCE(restore_state, 'available'), \
             restore_state = NULL, lease_token = NULL, lease_expires_at = NULL, \
             updated_at = now() \
         WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = $3 \
           AND state = 'in_flight' AND lease_token = $4",
    )
    .bind(wallet_id)
    .bind(utxo.tx_hash.as_slice())
    .bind(output_index_to_i32(utxo.output_index)?)
    .bind(lease_token)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// The expected change output an accepted submit produces, recorded locally so
/// the wallet's balance is not understated between submit and confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeOutput {
    /// The change output's on-chain reference (the submit tx id + its index).
    pub utxo: UtxoRef,
    /// Lovelace returned to the wallet as change.
    pub lovelace: u64,
}

/// One input an accepted submit spent, with the fencing token its lease carried.
///
/// A submit spends one input in the common case and several when it is a
/// cancelling replacement (the freshly claimed canonical input plus the
/// rolled-back inputs it is forced to consume). Each input was leased
/// independently, so each carries its own token and is advanced under its own
/// fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpentInput {
    /// The leased input the submit consumed.
    pub utxo: UtxoRef,
    /// The fencing token from the lease that claimed it.
    pub lease_token: Uuid,
}

/// Apply an accepted submit's wallet-state effects within a caller-owned
/// transaction: mark each leased input `pending_spent` (fenced on its own lease
/// token) and insert the expected change output as an `available`,
/// `source = 'change'` row.
///
/// Every spent input is advanced atomically: only if ALL of them were still the
/// caller's lease does the call report success. The DML runs on the caller's
/// transaction so the wallet writes commit atomically with the rows the caller
/// wrote before them. The record-before-broadcast path uses this to advance the
/// leases and insert the change as the LAST writes of the one transaction that
/// already wrote the attempt and the record (the lock order is attempt -> record
/// -> wallet), so a crash can never leave the spend on chain but unrecorded. The
/// inserted change is NOT canonical and NOT spendable-unconfirmed, so the
/// scheduler and replenisher never build on it until a confirmation promotes it.
///
/// Returns `true` when every fenced input update applied; `false` when any lease
/// no longer matched, in which case the caller MUST roll the whole transaction
/// back (this helper does not roll back the caller's transaction, since it does
/// not own it). All-or-nothing is the safe rule for a multi-input replacement: a
/// partial apply (some inputs advanced, one stale) would leave the wallet's view
/// inconsistent with the transaction that landed. The fenced UPDATEs that did
/// apply before the stale one are reverted by the caller's rollback.
pub async fn apply_submit_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    spent: &[SpentInput],
    change: Option<ChangeOutput>,
) -> Result<bool> {
    if spent.is_empty() {
        return Err(Error::Config(
            "apply_submit_in_tx requires at least one spent input".to_string(),
        ));
    }

    // Fence every spend on its own lease token: only the lease holder may advance
    // its input. If any input is no longer ours (a reaped/re-claimed lease) the
    // caller rolls the whole transaction back, so a replacement never lands a
    // half-recorded spend.
    for input in spent {
        // The spend is now durably recorded by the attempt this transaction writes,
        // so the lease's rollback target is no longer meaningful: clear
        // `restore_state`. A replacement's borrowed input becomes a plain
        // `pending_spent` row exactly like a first-submit input; if THIS attempt
        // later dies, it is let go only if no other attempt spends it, so an input
        // shared with the original stays reserved.
        let advanced = sqlx::query(
            "UPDATE cw_core.wallet_utxo \
             SET state = 'pending_spent', restore_state = NULL, \
                 lease_token = NULL, lease_expires_at = NULL, updated_at = now() \
             WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = $3 \
               AND state = 'in_flight' AND lease_token = $4",
        )
        .bind(wallet_id)
        .bind(input.utxo.tx_hash.as_slice())
        .bind(output_index_to_i32(input.utxo.output_index)?)
        .bind(input.lease_token)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;

        if !advanced {
            // A lease was no longer ours; signal the caller to roll back rather
            // than record a partial submit.
            return Ok(false);
        }
    }

    if let Some(change) = change {
        // The change is spendable only after the spend confirms: it lands
        // non-canonical and not spendable-unconfirmed, so neither the scheduler
        // nor the replenisher builds on it before confirmation.
        sqlx::query(
            "INSERT INTO cw_core.wallet_utxo \
               (wallet_id, tx_hash, output_index, lovelace, state, canonical, spendable_unconfirmed, source) \
             VALUES ($1, $2, $3, $4, 'available', false, false, 'change')",
        )
        .bind(wallet_id)
        .bind(change.utxo.tx_hash.as_slice())
        .bind(output_index_to_i32(change.utxo.output_index)?)
        .bind(lovelace_to_i64(change.lovelace)?)
        .execute(&mut *tx)
        .await?;
    }

    Ok(true)
}

/// Apply a split's wallet-state effects within a caller-owned transaction: advance every
/// leased source to `pending_spent` (fenced on its lease token) and insert each minted
/// output as an `available`, `source = 'change'` row that confirmation later promotes to
/// canonical.
///
/// The writes commit with the `chain_attempt` row that records the split before it is
/// broadcast (the lock order is attempt -> wallet for a split, which has no record), so a
/// crash can never leave a split on chain but unrecorded.
///
/// Returns `false` when one of the leases was no longer the caller's, in which case the
/// caller MUST roll the whole transaction back. The minted outputs are neither canonical
/// nor spendable until the confirmation, so nothing builds on them before it.
pub async fn apply_split_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    spent: &[SpentInput],
    minted: &[ChangeOutput],
) -> Result<bool> {
    for source in spent {
        let advanced = sqlx::query(
            "UPDATE cw_core.wallet_utxo \
             SET state = 'pending_spent', restore_state = NULL, \
                 lease_token = NULL, lease_expires_at = NULL, updated_at = now() \
             WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = $3 \
               AND state = 'in_flight' AND lease_token = $4",
        )
        .bind(wallet_id)
        .bind(source.utxo.tx_hash.as_slice())
        .bind(output_index_to_i32(source.utxo.output_index)?)
        .bind(source.lease_token)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if advanced != 1 {
            return Ok(false);
        }
    }

    for output in minted {
        sqlx::query(
            "INSERT INTO cw_core.wallet_utxo \
               (wallet_id, tx_hash, output_index, lovelace, state, canonical, spendable_unconfirmed, source) \
             VALUES ($1, $2, $3, $4, 'available', false, false, 'change')",
        )
        .bind(wallet_id)
        .bind(output.utxo.tx_hash.as_slice())
        .bind(output_index_to_i32(output.utxo.output_index)?)
        .bind(lovelace_to_i64(output.lovelace)?)
        .execute(&mut *tx)
        .await?;
    }

    Ok(true)
}

/// A confirmed spending transaction: its id and the wallet inputs it consumed.
///
/// A confirmation is about a transaction, so the change it produced (recorded by
/// [`apply_submit_in_tx`] keyed on the spend tx id) can be promoted in lockstep with the
/// inputs the transaction spent. Carrying the spend tx id is what scopes the change
/// promotion to exactly this transaction's outputs rather than every pending change
/// in the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedSpend {
    /// The 32-byte id of the transaction that confirmed.
    pub spend_tx_hash: [u8; 32],
    /// The wallet inputs the transaction consumed (now terminal).
    pub inputs: Vec<UtxoRef>,
}

/// Promote confirmed spends in their own transaction.
///
/// Each transaction's `pending_spent` inputs become `confirmed_spent`, and the
/// change outputs that transaction produced (the `change`-sourced rows keyed on
/// its tx id) become canonical-eligible (re-evaluated against the band) and
/// spendable. Returns how many input rows were promoted across all the confirmed
/// transactions. Idempotent: a re-confirmation of an already-promoted transaction
/// promotes nothing and leaves its change as it is.
///
/// The chain confirmation path promotes in the SAME transaction as the record's
/// `confirmed` flip via [`apply_confirmed_in_tx`], so a record can never be
/// confirmed without its wallet spends advancing in lockstep. This own-transaction
/// wrapper exists for direct callers and tests.
pub async fn apply_confirmed(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    confirmed: &[ConfirmedSpend],
    config: &WalletConfig,
) -> Result<u64> {
    if confirmed.is_empty() {
        return Ok(0);
    }
    let mut tx = pool.begin().await?;
    let promoted = apply_confirmed_in_tx(&mut tx, wallet_id, confirmed, config).await?;
    tx.commit().await?;
    Ok(promoted)
}

/// Promote confirmed spends within a caller-owned transaction.
///
/// Same effect as [`apply_confirmed`], but the DML runs on the caller's
/// transaction so the wallet-state promotion commits atomically with whatever else
/// the caller is doing (the confirmation path flips the record to `confirmed` and
/// promotes the spends in one transaction, so neither can land without the other).
pub async fn apply_confirmed_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    confirmed: &[ConfirmedSpend],
    config: &WalletConfig,
) -> Result<u64> {
    if confirmed.is_empty() {
        return Ok(0);
    }

    let band_min = lovelace_to_i64(config.band.min)?;
    let band_max = lovelace_to_i64(config.band.max)?;
    let index_cap = output_index_to_i32(MAX_CANONICAL_OUTPUT_INDEX)?;

    let mut promoted = 0u64;

    for spend in confirmed {
        // Promote each input the transaction consumed to terminal.
        for input in &spend.inputs {
            promoted += sqlx::query(
                "UPDATE cw_core.wallet_utxo \
                 SET state = 'confirmed_spent', updated_at = now() \
                 WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = $3 \
                   AND state = 'pending_spent'",
            )
            .bind(wallet_id)
            .bind(input.tx_hash.as_slice())
            .bind(output_index_to_i32(input.output_index)?)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        }

        // The change this transaction produced becomes spendable; recompute its
        // canonical flag against the live band now that it is on chain. The change
        // rows are exactly the `change`-sourced rows whose tx id is the spend tx id,
        // so the promotion is scoped to this transaction's outputs only.
        sqlx::query(
            "UPDATE cw_core.wallet_utxo \
             SET spendable_unconfirmed = true, \
                 canonical = (output_index < $5 AND lovelace BETWEEN $3 AND $4), \
                 updated_at = now() \
             WHERE wallet_id = $1 \
               AND tx_hash = $2 \
               AND source = 'change'",
        )
        .bind(wallet_id)
        .bind(spend.spend_tx_hash.as_slice())
        .bind(band_min)
        .bind(band_max)
        .bind(index_cap)
        .execute(&mut *tx)
        .await?;
    }

    Ok(promoted)
}

/// Withdraw the unspent outputs a transaction made, when its block has been rolled back:
/// they exist again only once it lands again. The inverse of what [`apply_confirmed_in_tx`]
/// does for them, and like it for one that is leased at the moment too: the lease may be
/// given back. Returns how many outputs were withdrawn.
pub async fn withdraw_outputs_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    spend_tx_hash: [u8; 32],
) -> Result<u64> {
    let withdrawn = sqlx::query(
        "UPDATE cw_core.wallet_utxo \
         SET spendable_unconfirmed = false, canonical = false, updated_at = now() \
         WHERE wallet_id = $1 AND tx_hash = $2 AND source = 'change'",
    )
    .bind(wallet_id)
    .bind(spend_tx_hash.as_slice())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(withdrawn)
}

/// Whether the wallet has outputs waiting for the chain to say if they are spent.
pub async fn has_quarantined(pool: &sqlx::PgPool, wallet_id: Uuid) -> Result<bool> {
    let quarantined: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cw_core.wallet_utxo \
                        WHERE wallet_id = $1 AND state = 'quarantined')",
    )
    .bind(wallet_id)
    .fetch_one(pool)
    .await?;
    Ok(quarantined)
}

/// Let go of the inputs of a transaction the node refused, within a caller-owned
/// transaction: they become `quarantined`, and [`reconcile_with_chain`] settles what
/// they are. The refusal itself does not say which input was at fault, if any was.
///
/// Like [`restore_inputs_in_tx`], it leaves those that another transaction spends.
pub async fn quarantine_inputs_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    refs: &[UtxoRef],
) -> Result<u64> {
    free_inputs_in_tx(tx, wallet_id, refs, UtxoState::Quarantined).await
}

/// Return the inputs of a dead transaction to the pool, within a caller-owned transaction.
///
/// For one that a settled transaction conflicts with: the inputs the two do not share are
/// unspent on chain. The caller has already marked its attempt `abandoned`. An input that
/// is among those of any other attempt stays reserved: the settled transaction has spent
/// it, or one that can still land will. So does one that is not in a spent state, which
/// makes a second call free nothing. Returns how many inputs were freed.
pub async fn restore_inputs_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    refs: &[UtxoRef],
) -> Result<u64> {
    free_inputs_in_tx(tx, wallet_id, refs, UtxoState::Available).await
}

/// Move the named inputs out of their spent state, clearing any lease fields, unless an
/// attempt that is not dead spends them. Returns how many rows moved.
async fn free_inputs_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    refs: &[UtxoRef],
    state: UtxoState,
) -> Result<u64> {
    let (hashes, indexes) = ref_columns(refs.iter())?;
    let sql = format!(
        "UPDATE cw_core.wallet_utxo u \
         SET state = $4, restore_state = NULL, \
             lease_token = NULL, lease_expires_at = NULL, updated_at = now() \
         FROM unnest($2::bytea[], $3::int[]) AS l(tx_hash, output_index) \
         WHERE u.wallet_id = $1 AND u.tx_hash = l.tx_hash AND u.output_index = l.output_index \
           AND u.state IN ('pending_spent', 'confirmed_spent') \
           AND NOT EXISTS (SELECT 1 FROM cw_core.chain_attempt a WHERE {SPENDS_IT})"
    );
    let freed = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(wallet_id)
        .bind(&hashes)
        .bind(&indexes)
        .bind(state)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    Ok(freed)
}

/// Tombstone the change/minted outputs a reorged-out transaction produced, within
/// a caller-owned transaction.
///
/// When an attempt is abandoned its outputs never existed on the canonical chain,
/// so a `change`-sourced row keyed on the abandoned transaction's id must not stay
/// in the wallet: leaving it would let the scheduler or replenisher build on an
/// output that was rolled back. Every `change`-sourced row whose `tx_hash` is the
/// abandoned transaction's id is deleted. Snapshot-sourced rows are never touched:
/// only the locally recorded change/minted outputs this transaction produced are
/// removed, and only those keyed on its tx id.
///
/// Returns how many rows were deleted. Idempotent: a second call over the same
/// transaction id finds no remaining `change`-sourced rows and deletes nothing.
pub async fn tombstone_outputs_in_tx(
    tx: &mut sqlx::PgConnection,
    wallet_id: Uuid,
    spend_tx_hash: [u8; 32],
) -> Result<u64> {
    let deleted = sqlx::query(
        "DELETE FROM cw_core.wallet_utxo \
         WHERE wallet_id = $1 AND tx_hash = $2 AND source = 'change'",
    )
    .bind(wallet_id)
    .bind(spend_tx_hash.as_slice())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    Ok(deleted)
}

/// Return `in_flight` UTxOs whose lease has expired to `available`, per wallet,
/// each under that wallet's advisory lock.
///
/// Run by the lease-reaper job. A lease expiry alone does NOT prove the builder
/// is gone: a slow build/sign/submit can outlive the lease while still holding
/// the per-wallet advisory lock and still racing to record its spend. The lock,
/// not the expiry clock, is the authority on liveness. So the reaper, per wallet
/// with an expired lease, tries to acquire that wallet's advisory lock:
///
/// - **Lock held** — a live submit is mid-flight on the wallet (it holds the lock
///   across claim -> build -> sign -> submit -> apply_submit_in_tx). The wallet is
///   alive by definition; the reaper skips it, leaving the lease intact so the live
///   submit's `apply_submit_in_tx` still fences on its own token and records the spend.
/// - **Lock free** — no builder is on the wallet, so an expired lease is genuinely
///   abandoned. The reaper takes the lock, returns the wallet's expired in-flight
///   rows to `available`, and releases.
///
/// Reaping under the same lock the submit path holds is what makes "an expired
/// lease whose builder is gone" sound: a live (merely slow) submit can never have
/// its lease reaped out from under it, so its on-wire transaction is always
/// recorded locally. Returns how many rows were reaped across all wallets.
pub async fn reap_expired_leases(pool: &sqlx::PgPool) -> Result<u64> {
    // The wallets that currently have at least one expired in-flight lease. We
    // resolve the set first, then lock-and-reap each one independently, so one
    // live (locked) wallet never blocks reaping abandoned leases on the others.
    let wallet_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT wallet_id FROM cw_core.wallet_utxo \
         WHERE state = 'in_flight' AND lease_expires_at < now()",
    )
    .fetch_all(pool)
    .await?;

    let mut reaped = 0u64;
    for wallet_id in wallet_ids {
        // A held lock means a live submit owns this wallet; skip it (it is alive
        // by definition) rather than reap a lease that is merely slow, not dead.
        let Some(lock) = super::pool::try_lock_wallet(pool, wallet_id).await? else {
            continue;
        };

        // Under the lock, re-evaluate `lease_expires_at < now()` so we never reap
        // a lease a just-finished submit replaced or a fresh claim renewed in the
        // window between the scan and the lock. An expired lease returns to its
        // rollback target, COALESCE(restore_state, 'available'): an ordinary lease to
        // `available`, a cancelling replacement's borrowed input to the reserved
        // spent state it came from, so a reaped replacement lease never frees an
        // input the still-live original holds.
        let affected = sqlx::query(
            "UPDATE cw_core.wallet_utxo \
             SET state = COALESCE(restore_state, 'available'), \
                 restore_state = NULL, lease_token = NULL, lease_expires_at = NULL, \
                 updated_at = now() \
             WHERE wallet_id = $1 AND state = 'in_flight' AND lease_expires_at < now()",
        )
        .bind(wallet_id)
        .execute(pool)
        .await?
        .rows_affected();
        reaped += affected;

        lock.release().await?;
    }
    Ok(reaped)
}

/// Count a wallet's canonical, available UTxOs.
///
/// The scheduler reads this to rank wallets and the replenisher reads it to decide
/// whether a wallet has fallen below its minimum canonical count.
pub async fn canonical_ready_count(pool: &sqlx::PgPool, wallet_id: Uuid) -> Result<i64> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.wallet_utxo \
         WHERE wallet_id = $1 AND state = 'available' AND canonical",
    )
    .bind(wallet_id)
    .fetch_one(pool)
    .await?;
    Ok(count)
}

/// The queue the lease-reaper job runs on.
pub const LEASE_REAPER_QUEUE: &str = "wallet_lease_reaper";

/// The default policy for the lease-reaper queue: a singleton loop so a single
/// reaper pass runs across the deployment, on a short fixed backoff.
#[must_use]
pub fn lease_reaper_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        LEASE_REAPER_QUEUE,
        3,
        crate::runtime::Backoff::Fixed { base_secs: 15 },
        60,
    )
}

/// A source of a wallet's on-chain UTxOs, used by snapshot ingest.
///
/// Mirrors the protocol-parameter source pattern: the production case talks to a
/// keyless public provider, tests substitute an in-memory implementation so
/// ingest is exercised with no HTTP. The address it queries is the wallet's
/// stable payment address.
pub trait UtxoSource: Send + Sync {
    /// The current set of unspent outputs at `address`.
    fn address_utxos(
        &self,
        address: &str,
    ) -> impl std::future::Future<Output = Result<Vec<ObservedUtxo>>> + Send;

    /// Whether each named output has been spent. One the chain does not know is absent
    /// from the answer: that is not evidence of anything.
    fn spent_status(
        &self,
        outputs: &[UtxoRef],
    ) -> impl std::future::Future<Output = Result<HashMap<UtxoRef, bool>>> + Send;
}

/// The Koios address-UTxO source.
///
/// Reads `/address_utxos` from a Koios gateway, decoding each output into an
/// [`ObservedUtxo`] (including whether it is plain). The base URL is supplied
/// by the caller so network selection (and any operator base-URL override)
/// stays in one place; the optional API key authenticates every request as
/// `Authorization: Bearer`, matching the chain gateway and the
/// protocol-parameter source.
pub struct KoiosUtxoSource {
    client: reqwest::Client,
    base_url: String,
    /// The optional API key, a deploy-time secret wiped on drop.
    api_key: Option<Zeroizing<String>>,
    /// The request budget of the provider, which every caller of it shares.
    egress: Arc<ProviderEgress>,
}

impl KoiosUtxoSource {
    /// Build a source over a Koios base URL, an optional API key (`None` stays on the
    /// keyless public tier) and the budget its requests are taken from.
    ///
    /// Returns [`Error::ChainProvider`] if the TLS-backed client cannot be built
    /// (which only fails on a broken platform crypto backend).
    pub fn new(
        base_url: impl Into<String>,
        api_key: Option<Zeroizing<String>>,
        egress: Arc<ProviderEgress>,
    ) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(|e| Error::ChainProvider(format!("building HTTP client: {e}")))?;
        Ok(Self::with_client(client, base_url, api_key, egress))
    }

    /// [`Self::new`] over a caller-provided client.
    #[must_use]
    pub fn with_client(
        client: reqwest::Client,
        base_url: impl Into<String>,
        api_key: Option<Zeroizing<String>>,
        egress: Arc<ProviderEgress>,
    ) -> Self {
        Self {
            client,
            base_url: base_url.into(),
            api_key,
            egress,
        }
    }
}

/// Rows asked for per listing request: under the 1000 the public Koios instance caps
/// an answer at, so a page shorter than this is the last one.
const LISTING_PAGE: usize = 500;

/// The Koios filter that keeps only outputs shown to carry nothing but ADA.
const PLAIN_ONLY: &str = "&asset_list=eq.%5B%5D&reference_script=is.null";

impl KoiosUtxoSource {
    /// Every output at `address` that passes `filter`, page by page.
    ///
    /// Anyone can send outputs to the address, as many and as heavy as they pay for,
    /// so a listing must not depend on either: it runs until a short page, and each
    /// page starts after the last row of the one before, which an output spent in the
    /// meantime does not shift. `_extended` makes Koios report the assets and the
    /// script of an output; without it both are `null` whether or not the output has
    /// them, and a row has a fixed size.
    async fn list(&self, address: &str, extended: bool, filter: &str) -> Result<Vec<ObservedUtxo>> {
        let body = serde_json::json!({ "_addresses": [address], "_extended": extended });
        let listing = format!(
            "/address_utxos?select=tx_hash,tx_index,value,asset_list,reference_script\
             &order=tx_hash.asc,tx_index.asc&limit={LISTING_PAGE}{filter}"
        );
        let mut listed: Vec<ObservedUtxo> = Vec::new();
        loop {
            let last = listed.last().map(|output| output.utxo);
            let after = last.map_or_else(String::new, |last| {
                let hash = hex::encode(last.tx_hash);
                let index = last.output_index;
                format!("&or=(tx_hash.gt.{hash},and(tx_hash.eq.{hash},tx_index.gt.{index}))")
            });
            let rows: Vec<KoiosAddressUtxo> =
                self.post(&format!("{listing}{after}"), &body).await?;
            let is_last_page = rows.len() < LISTING_PAGE;
            for row in rows {
                let output = ObservedUtxo::try_from(row)?;
                if last.is_some_and(|last| output.utxo <= last) {
                    return Err(Error::ChainProvider(
                        "Koios /address_utxos answered a page from its beginning again".into(),
                    ));
                }
                listed.push(output);
            }
            if is_last_page {
                return Ok(listed);
            }
        }
    }

    /// The lovelace held by every output at `address`, whatever else they carry.
    pub async fn address_lovelace(&self, address: &str) -> Result<u128> {
        let listed = self.list(address, false, "").await?;
        Ok(listed.iter().map(|o| u128::from(o.lovelace)).sum())
    }

    /// POST a JSON body to a Koios path and decode the answer.
    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<T> {
        self.egress.admit().await?;
        let url = format!("{}{path}", self.base_url);
        let mut request = self.client.post(&url).json(body);
        if let Some(key) = self.api_key.as_deref() {
            request = request.bearer_auth(key);
        }
        let resp = request
            .send()
            .await
            .map_err(|e| Error::ChainProvider(format!("POST {url}: {e}")))?
            .error_for_status()
            .map_err(|e| Error::ChainProvider(format!("POST {url}: {e}")))?;
        crate::http::read_capped_json(resp, crate::http::JSON_BODY_CEILING)
            .await
            .map_err(|e| Error::ChainProvider(format!("decoding {url}: {e}")))
    }
}

impl UtxoSource for KoiosUtxoSource {
    async fn address_utxos(&self, address: &str) -> Result<Vec<ObservedUtxo>> {
        // Koios sorts out the plain outputs itself, so what the others carry is never
        // downloaded. An output that appears between the two listings waits for the
        // next snapshot.
        let mut listed = self.list(address, false, "").await?;
        let plain: HashSet<UtxoRef> = self
            .list(address, true, PLAIN_ONLY)
            .await?
            .into_iter()
            .filter(|output| output.plain)
            .map(|output| output.utxo)
            .collect();
        for output in &mut listed {
            output.plain = plain.contains(&output.utxo);
        }
        Ok(listed)
    }

    async fn spent_status(&self, outputs: &[UtxoRef]) -> Result<HashMap<UtxoRef, bool>> {
        #[derive(serde::Deserialize)]
        struct Row {
            tx_hash: String,
            tx_index: u32,
            is_spent: bool,
        }
        let mut status = HashMap::new();
        for chunk in outputs.chunks(UTXO_REF_CHUNK) {
            let names: Vec<String> = chunk
                .iter()
                .map(|output| format!("{}#{}", hex::encode(output.tx_hash), output.output_index))
                .collect();
            let body = serde_json::json!({ "_utxo_refs": names });
            let path = "/utxo_info?select=tx_hash,tx_index,is_spent";
            let rows: Vec<Row> = self.post(path, &body).await?;
            for row in rows {
                let output = UtxoRef {
                    tx_hash: tx_hash_from_hex(&row.tx_hash)?,
                    output_index: row.tx_index,
                };
                status.insert(output, row.is_spent);
            }
        }
        Ok(status)
    }
}

/// Output names per `/utxo_info` request: the most of up to 73 characters each that
/// fit the 1 KiB body the keyless tier of Koios takes.
const UTXO_REF_CHUNK: usize = 13;

/// Decode a transaction id as Koios writes it.
fn tx_hash_from_hex(tx_hash: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(tx_hash)
        .map_err(|_| Error::ChainProvider(format!("invalid utxo tx_hash: {tx_hash}")))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| Error::ChainProvider(format!("utxo tx_hash is not 32 bytes: {tx_hash}")))
}

/// One row of a Koios `/address_utxos` response, limited to the fields the state
/// machine needs.
#[derive(serde::Deserialize)]
struct KoiosAddressUtxo {
    tx_hash: String,
    tx_index: u32,
    #[serde(deserialize_with = "de_u64_lenient")]
    value: u64,
    /// The output's native assets: `[]` when it has none. A `null` or an absent field
    /// says only that Koios did not look them up.
    #[serde(default)]
    asset_list: Option<Vec<serde_json::Value>>,
    /// The output's reference script: an explicit `null` when it has none, kept apart
    /// from an absent field (`None`), which says nothing.
    #[serde(default, deserialize_with = "de_present")]
    reference_script: Option<serde_json::Value>,
}

impl TryFrom<KoiosAddressUtxo> for ObservedUtxo {
    type Error = Error;

    fn try_from(row: KoiosAddressUtxo) -> Result<Self> {
        let no_assets = row.asset_list.is_some_and(|assets| assets.is_empty());
        let no_script = row.reference_script.is_some_and(|script| script.is_null());
        Ok(ObservedUtxo {
            utxo: UtxoRef {
                tx_hash: tx_hash_from_hex(&row.tx_hash)?,
                output_index: row.tx_index,
            },
            lovelace: row.value,
            plain: no_assets && no_script,
        })
    }
}

/// Deserialize a `u64` the provider may encode as a number or a quoted string.
/// Koios renders lovelace values as quoted strings to keep precision for clients
/// whose native numbers are doubles, so both forms are accepted.
fn de_u64_lenient<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error as _;
    use serde::Deserialize as _;
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| D::Error::custom(format!("not a u64: {n}"))),
        serde_json::Value::String(s) => s
            .parse::<u64>()
            .map_err(|e| D::Error::custom(format!("not a u64 string: {s}: {e}"))),
        other => Err(D::Error::custom(format!(
            "expected a u64 number or string, got {other}"
        ))),
    }
}

/// Deserialize a field that is there, an explicit `null` included, as `Some`; an
/// absent one is left to `#[serde(default)]`.
fn de_present<'de, D>(deserializer: D) -> std::result::Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize as _;
    serde_json::Value::deserialize(deserializer).map(Some)
}

/// The row shape `claim`'s `UPDATE ... RETURNING` reads back.
#[derive(sqlx::FromRow)]
struct ClaimedRow {
    tx_hash: Vec<u8>,
    output_index: i32,
    lovelace: i64,
    lease_expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Convert a lovelace `u64` to the `i64` the `bigint` column binds expect,
/// rejecting a value too large to represent rather than wrapping it negative.
fn lovelace_to_i64(value: u64) -> Result<i64> {
    i64::try_from(value)
        .map_err(|_| Error::Config(format!("lovelace value {value} does not fit in i64")))
}

/// Convert a stored `bigint` lovelace back to `u64`, rejecting a negative value
/// (the column CHECK forbids one, so this only fails on a corrupt row).
fn i64_to_lovelace(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::Config(format!("stored lovelace is negative: {value}")))
}

/// Convert an output index `u32` to the `integer` column's `i32`, rejecting a
/// value past the 32-bit signed ceiling (a real index never approaches it).
fn output_index_to_i32(index: u32) -> Result<i32> {
    i32::try_from(index)
        .map_err(|_| Error::Config(format!("output index {index} does not fit in i32")))
}

/// Convert a stored `integer` output index back to `u32`, rejecting a negative
/// value (the column CHECK forbids one).
fn i32_to_output_index(value: i32) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| Error::Config(format!("stored output index is negative: {value}")))
}

/// Convert a stored 32-byte `tx_hash` column to the fixed array, rejecting a
/// wrong length (the writers always store 32 bytes).
fn tx_hash_from_bytes(bytes: &[u8]) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| {
        Error::Config(format!(
            "stored tx_hash is not 32 bytes: {} bytes",
            bytes.len()
        ))
    })
}

/// Convert a lease duration to whole seconds for `make_interval`, rejecting a
/// value past the signed-64-bit ceiling (a real lease is minutes-scale).
fn duration_to_secs(lease: std::time::Duration) -> Result<f64> {
    let secs = lease.as_secs();
    if secs == 0 {
        return Err(Error::Config(
            "the submit lease duration must be non-zero".to_string(),
        ));
    }
    // make_interval takes a double `secs`; a minutes-scale lease is far below the
    // precision boundary of f64 for whole seconds.
    Ok(secs as f64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::config::{LovelaceBand, Network};

    fn band() -> LovelaceBand {
        LovelaceBand {
            min: 4_000_000,
            max: 8_000_000,
            mid: 6_000_000,
        }
    }

    fn config() -> WalletConfig {
        WalletConfig {
            network: Network::Preprod,
            band: band(),
            lease: std::time::Duration::from_secs(120),
            min_canonical_count: 4,
        }
    }

    #[test]
    fn canonical_predicate_honours_band_and_index() {
        let band = band();
        let cfg = config();
        let _ = cfg;
        let at = |lovelace: u64, output_index: u32, plain: bool| ObservedUtxo {
            utxo: UtxoRef {
                tx_hash: [0u8; 32],
                output_index,
            },
            lovelace,
            plain,
        };
        assert!(is_canonical(&at(band.mid, 0, true), &band));
        assert!(is_canonical(&at(band.min, 23, true), &band));
        assert!(!is_canonical(
            &at(band.min, MAX_CANONICAL_OUTPUT_INDEX, true),
            &band
        ));
        assert!(!is_canonical(&at(band.min - 1, 0, true), &band));
        assert!(!is_canonical(&at(band.max + 1, 0, true), &band));
        assert!(!is_canonical(&at(band.mid, 0, false), &band));
    }

    #[test]
    fn lease_duration_rejects_zero() {
        let err =
            duration_to_secs(std::time::Duration::ZERO).expect_err("a zero lease must be rejected");
        assert!(matches!(err, Error::Config(_)), "got {err:?}");
    }

    #[test]
    fn tx_hash_conversion_round_trips_and_rejects_wrong_length() {
        let bytes = [0x11u8; 32];
        assert_eq!(tx_hash_from_bytes(&bytes).unwrap(), bytes);
        assert!(tx_hash_from_bytes(&[0u8; 31]).is_err());
    }

    /// A Koios row, in the shape `_extended` answers for an output that carries
    /// nothing but ADA, with some of its fields replaced or (with `None`) left out.
    fn koios_row(changes: &[(&str, Option<serde_json::Value>)]) -> ObservedUtxo {
        let mut row = serde_json::json!({
            "tx_hash": "55c5274ba6fe2f3317a0ad604c2f0e6e219341de8287bee2b4360124ae80eb0e",
            "tx_index": 1,
            "value": "6000000",
            "asset_list": [],
            "reference_script": null,
        });
        let fields = row.as_object_mut().expect("object");
        for (field, value) in changes {
            match value {
                Some(value) => fields.insert((*field).to_string(), value.clone()),
                None => fields.remove(*field),
            };
        }
        let row: KoiosAddressUtxo = serde_json::from_value(row).expect("decode the row");
        ObservedUtxo::try_from(row).expect("convert the row")
    }

    #[test]
    fn an_output_shown_to_carry_only_ada_is_plain() {
        let observed = koios_row(&[]);
        assert_eq!(observed.lovelace, 6_000_000, "the quoted value decodes");
        assert_eq!(observed.utxo.output_index, 1);
        assert!(observed.plain);
    }

    /// Tokens would have to be returned in the change, and a reference script costs an
    /// extra fee; the builder accounts for neither.
    #[test]
    fn an_output_with_tokens_or_a_reference_script_is_not_plain() {
        let tokens = serde_json::json!([{ "policy_id": "ab", "quantity": "1" }]);
        let script = serde_json::json!({ "hash": "cd", "size": 5951, "type": "plutusV2" });
        assert!(!koios_row(&[("asset_list", Some(tokens))]).plain);
        assert!(!koios_row(&[("reference_script", Some(script))]).plain);
    }

    /// Koios answers `null` for the assets of every output, token-bearing ones too,
    /// when it did not look them up, so only an explicit empty list clears an output.
    #[test]
    fn an_output_whose_contents_were_not_reported_is_not_plain() {
        assert!(!koios_row(&[("asset_list", Some(serde_json::Value::Null))]).plain);
        assert!(!koios_row(&[("asset_list", None)]).plain);
        assert!(!koios_row(&[("reference_script", None)]).plain);
    }
}
