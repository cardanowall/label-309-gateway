//! Keeping each wallet stocked with canonical UTxOs.
//!
//! A submit consumes one canonical UTxO and (once confirmed) produces one change output,
//! canonical while its value stays in the band. Two kinds of output are left that no
//! submit can spend: a deposit above the band, and change that shrank below it. The
//! replenish job watches each active wallet's canonical available count and, when it
//! falls below the configured minimum, makes band-sized outputs of those: it splits the
//! large ones and merges the small ones, in one transaction.
//!
//! # The split, and the index-cap invariant
//!
//! A split transaction pays the wallet's own address with several band-mid outputs
//! (plus a change output for the remainder). Every minted output lands at an output
//! index below the canonical cap so it is canonical by construction, which bounds a
//! single split to at most `MAX_CANONICAL_OUTPUT_INDEX - 1` self-outputs (the
//! change output takes the next slot). The job signs the split with the wallet's
//! key, then records it as a `kind='split'` chain attempt BEFORE it broadcasts: the
//! signed bytes and the minted outputs are durable the instant the spend could
//! exist on chain, so a crash can never leave the split on the wire but unrecorded.
//! The confirm authority then loads the split attempt alongside publishes and, on
//! settlement, promotes the minted outputs to canonical through the same wallet
//! promotion a publish uses. A split is thus a first-class confirmable attempt, not
//! a fire-and-forget mint, so its minted outputs are always eventually promoted (or,
//! on a settlement-deep conflicting spend, its sources are restored).
//!
//! The single-change-output Proof-of-Existence builder cannot emit several
//! self-outputs, so the split transaction is assembled here directly with the
//! Conway transaction builder, reusing the Proof-of-Existence crate's linear-fee
//! and minimum-ADA helpers so its fee math matches the rest of the engine.

use pallas_addresses::Address;
use pallas_codec::minicbor;
use pallas_crypto::hash::Hasher;
use pallas_primitives::conway::Tx as ConwayTx;
use pallas_primitives::Fragment;
use pallas_txbuilder::{BuildConway, Input, Output, StagingTransaction};
use uuid::Uuid;

use cardano_poe_tx::fee::{linear_fee, min_ada_for_output};
use cardano_poe_tx::ProtocolParams;

use super::config::{Network, WalletConfig, MAX_CANONICAL_OUTPUT_INDEX};
use super::keyring::WalletSigner;
use super::pool::try_lock_wallet;
use super::submitter::{SubmitOutcome, Submitter};
use super::utxo::{self, ChangeOutput, ObservedUtxo, SpentInput, UtxoRef, UtxoSource};
use crate::chain::attempt::{self, AttemptInput, AttemptKind, AttemptOutput, NewAttempt};
use crate::{Error, Result};

/// The most band-mid self-outputs one split transaction may mint.
///
/// Every minted output must sit at an index below the canonical cap to be
/// canonical by construction; reserving the slot below the cap for the change
/// output caps the self-output count at one below the index ceiling.
pub const MAX_SPLIT_OUTPUTS: u32 = MAX_CANONICAL_OUTPUT_INDEX - 1;

/// The most outputs one split may spend. It keeps the transaction far below the size
/// limit of the ledger whatever a stranger sends to the wallet's address.
const MAX_SPLIT_INPUTS: usize = 100;

/// A planned split: which of the wallet's outputs to spend, and how many band-mid ones
/// to make of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPlan {
    /// The outputs to spend. At most `MAX_SPLIT_INPUTS`.
    pub sources: Vec<ObservedUtxo>,
    /// How many band-mid outputs to mint (each at a distinct index below the
    /// canonical cap). Bounded by [`MAX_SPLIT_OUTPUTS`].
    pub output_count: u32,
    /// The lovelace value of each minted output (the band midpoint).
    pub per_output_lovelace: u64,
}

impl SplitPlan {
    /// The lovelace the sources hold together.
    fn source_lovelace(&self) -> u64 {
        self.sources.iter().map(|source| source.lovelace).sum()
    }
}

/// Plan a split for a wallet that has fallen below its canonical minimum, from its
/// `ungroomed` outputs: the plain, free ones no submit can spend.
///
/// The largest are taken until they fund what the wallet lacks, which leaves the rest of
/// its deposits out of a transaction that may be slow to land. Change below the band is
/// taken along always: an input costs a fraction of a cent, and left alone such change
/// would pile up at the address.
///
/// The number of outputs is the smallest of what the wallet lacks, what the output index
/// cap allows ([`MAX_SPLIT_OUTPUTS`]), and what the sources fund once the fee and a
/// minimum-ADA change output are set aside, both by the live protocol parameters.
/// Returns `None` when the wallet lacks nothing or its outputs do not fund even one.
#[must_use]
pub fn plan_split(
    mut ungroomed: Vec<ObservedUtxo>,
    current_canonical_count: i64,
    params: &ProtocolParams,
    config: &WalletConfig,
) -> Option<SplitPlan> {
    let per_output = config.band.mid;
    let have = u64::try_from(current_canonical_count).unwrap_or(0);
    let wanted = u64::from(config.min_canonical_count)
        .saturating_sub(have)
        .min(u64::from(MAX_SPLIT_OUTPUTS));

    let reserve = linear_fee(params, params.max_tx_size)
        .saturating_add(min_ada_for_output(params, CHANGE_OUTPUT_SIZE_FLOOR));
    let funded = |lovelace: u64| {
        lovelace
            .saturating_sub(reserve)
            .checked_div(per_output)
            .unwrap_or(0)
    };

    ungroomed.sort_by_key(|output| std::cmp::Reverse(output.lovelace));
    let mut total = 0u64;
    let mut sources = Vec::new();
    for output in ungroomed {
        let needed = funded(total) < wanted || output.lovelace < config.band.min;
        if needed && sources.len() < MAX_SPLIT_INPUTS {
            total = total.saturating_add(output.lovelace);
            sources.push(output);
        }
    }

    let output_count = u32::try_from(funded(total).min(wanted)).ok()?;
    (output_count > 0).then_some(SplitPlan {
        sources,
        output_count,
        per_output_lovelace: per_output,
    })
}

/// Run one replenish pass for a single wallet, under the wallet's advisory lock:
/// ingest its chain UTxOs, and if it is below the canonical minimum, plan a split, lease
/// its sources, build + sign it, record the split as a `kind='split'` chain attempt
/// before broadcast, and broadcast the recorded bytes.
///
/// Generic over the [`UtxoSource`] (for ingest) and the [`Submitter`] (for the
/// split tx) so tests drive it with a mock source and the stub submitter. The
/// wallet's [`WalletSigner`] signs the split body; its key never leaves the
/// signer. Returns the outcome of the pass.
///
/// The whole plan -> lease -> build -> sign -> record -> broadcast window runs under
/// the same per-wallet session advisory lock the submit path holds, and the sources
/// are leased through the [`utxo`] state machine exactly like a publish leases its
/// inputs. That is what stops two concurrent replenish passes (or a replenish racing a
/// submit) from building against the same source: a source moves
/// `available -> in_flight -> pending_spent` fenced on a token, so a second pass finds
/// it already leased and cannot double-spend it.
pub async fn replenish_wallet<S, U>(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    signer: &WalletSigner,
    utxo_source: &U,
    submitter: &S,
    config: &WalletConfig,
) -> Result<ReplenishOutcome>
where
    S: Submitter,
    U: UtxoSource,
{
    // Serialise replenishment on this wallet with the same lock submits take. If
    // another worker already holds it (a concurrent replenish or a live submit),
    // skip this pass rather than race on the wallet's UTxOs; the singleton-loop
    // schedule retries shortly.
    let Some(lock) = try_lock_wallet(pool, wallet_id).await? else {
        return Ok(ReplenishOutcome::WalletBusy);
    };
    let outcome = replenish_locked(pool, wallet_id, signer, utxo_source, submitter, config).await;
    // Release the lock (closing its detached connection) on every arm.
    let _ = lock.release().await;
    outcome
}

/// The body of one replenish pass with the per-wallet advisory lock already held.
async fn replenish_locked<S, U>(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    signer: &WalletSigner,
    utxo_source: &U,
    submitter: &S,
    config: &WalletConfig,
) -> Result<ReplenishOutcome>
where
    S: Submitter,
    U: UtxoSource,
{
    // Idle gate: decide whether there is any work from the durable canonical count
    // alone (a Postgres read, zero chain calls) BEFORE touching the provider. A
    // wallet already at or above its canonical minimum needs no split, so it must
    // not spend a chain `/address_utxos` call every tick just to confirm it is
    // stocked. The confirm loop promotes a landed split's change to canonical in
    // Postgres, so this cached count already reflects the wallet's groomed state.
    //
    // The cached count is only trustworthy while the local view is FRESH. A wallet
    // spent out of band (a shared keyring across replicas, or a manual operator
    // spend) leaves a canonical `available` row that is gone from the chain still
    // counted locally, so a genuinely-understocked wallet can read at/above its
    // minimum. The only code that retires such a row is the reconciliation below, so
    // the idle short-circuit is taken ONLY when the count is high AND the local view
    // was reconciled against the chain recently. A stale (or never-ingested) wallet
    // falls through to it before the AlreadyStocked decision, so an out-of-band
    // deficit is always discovered. So does a wallet with quarantined outputs, which
    // only the chain can clear. A freshly-ingested stocked wallet
    // still short-circuits, so the idle efficiency win holds for the common
    // single-spender case; only a stale wallet pays a bounded periodic snapshot.
    let canonical_count = utxo::canonical_ready_count(pool, wallet_id).await?;
    if canonical_count >= i64::from(config.min_canonical_count)
        && canonical_view_is_fresh(pool, wallet_id).await?
        && !utxo::has_quarantined(pool, wallet_id).await?
    {
        return Ok(ReplenishOutcome::AlreadyStocked { canonical_count });
    }

    // Below the minimum, or the local view is stale: bring local state in line with
    // the chain. A split that already landed since the last tick shows up here as
    // canonical change, which can lift the wallet above its minimum and skip a
    // needless second split; an out-of-band spend shows up as an `available` row the
    // chain reports spent, and retiring it lowers the count to the real deficit. The
    // gate is re-checked after the fresh ingest, and the ingest stamps
    // `last_ingest_at` so a now-fresh stocked wallet short-circuits on later ticks.
    let observed =
        utxo::reconcile_with_chain(pool, wallet_id, signer.address(), utxo_source, config).await?;
    mark_ingested(pool, wallet_id).await?;

    let canonical_count = utxo::canonical_ready_count(pool, wallet_id).await?;
    if canonical_count >= i64::from(config.min_canonical_count) {
        return Ok(ReplenishOutcome::AlreadyStocked { canonical_count });
    }

    // The split fee is metered against the live cached protocol parameters, never a
    // hardcoded fee. They are read from Postgres with no network call.
    let params = load_split_params(pool, config.network).await?;

    let ungroomed = utxo::ungroomed_outputs(pool, wallet_id).await?;
    let sources = observed
        .into_iter()
        .filter(|output| output.plain && ungroomed.contains(&output.utxo))
        .collect();
    let Some(plan) = plan_split(sources, canonical_count, &params, config) else {
        return Ok(ReplenishOutcome::NoFundableSource);
    };
    execute_split(pool, wallet_id, signer, submitter, &plan, &params, config).await
}

/// Build and sign a planned split, lease its sources, record it, and broadcast the
/// recorded bytes, under the wallet lock the caller holds.
async fn execute_split<S>(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    signer: &WalletSigner,
    submitter: &S,
    plan: &SplitPlan,
    params: &ProtocolParams,
    config: &WalletConfig,
) -> Result<ReplenishOutcome>
where
    S: Submitter,
{
    let built = build_split_tx(
        plan,
        signer.address(),
        signer.verification_key(),
        params,
        config,
    )?;
    let (signed_tx, tx_hash) = built.sign(signer);
    let attempt_id = attempt::attempt_id_for(pool, &tx_hash).await?;

    // Fenced on a token before the spend is recorded, exactly like a publish.
    let refs: Vec<UtxoRef> = plan.sources.iter().map(|source| source.utxo).collect();
    let lease_token = Uuid::now_v7();
    let Some(leases) = utxo::claim_sources(pool, wallet_id, &refs, lease_token, config).await?
    else {
        return Ok(ReplenishOutcome::WalletBusy);
    };

    // RECORD-BEFORE-BROADCAST: in ONE transaction (attempt -> wallet, the lock order
    // for a split, which has no record), insert the chain_attempt row carrying the
    // signed bytes and advance the leased sources to pending_spent with the
    // transaction's outputs as the attempt's produced outputs. The signed bytes are
    // durable BEFORE they ever reach the wire, so a crash after this commit leaves a
    // recorded split the confirm authority reconciles, and a crash before it leaves
    // nothing on chain to lose.
    let recorded = record_split_attempt(
        pool, wallet_id, attempt_id, plan, &leases, &signed_tx, &built,
    )
    .await?;
    if !recorded {
        // A source lease was reaped between claim and record (only possible if the
        // lock fencing was violated); nothing was recorded and nothing is on the
        // wire. Report contention so the pass reruns once the lease state settles.
        return Ok(ReplenishOutcome::WalletBusy);
    }
    tracing::info!(
        wallet_id = %wallet_id,
        tx_hash = %hex::encode(tx_hash),
        inputs = plan.sources.len(),
        input_lovelace = plan.source_lovelace(),
        minted = plan.output_count,
        fee_lovelace = built.fee,
        "the wallet's funds are regrouped into outputs a publish can spend"
    );

    // BROADCAST the recorded bytes. A deterministic rejection of the only copy is the ONE
    // abandon not gated on a settlement-deep conflicting spend: no node has the
    // transaction, so it can never land, and its sources are let go of immediately. An
    // ambiguous submit or a transport error leaves the recorded attempt in-flight for the
    // recovery sweep and the confirm authority.
    if !attempt::admit_send(pool, attempt_id).await? {
        return Ok(ReplenishOutcome::WalletBusy);
    }
    match submitter.submit(&signed_tx, tx_hash).await {
        Ok(SubmitOutcome::Accepted { tx_hash: echoed }) => {
            // The node must echo the id the builder computed; a mismatch means a
            // different transaction than the one recorded, so the recorded spend
            // would not match what landed. Leave the attempt `recorded` for the
            // confirm authority in that case (the recorded bytes are correct; this is
            // a provider anomaly), and on a matching echo mark it `broadcast` so the
            // mempool/alert clock starts.
            if echoed == built.tx_hash {
                let _ = attempt::mark_broadcast(pool, attempt_id).await?;
            }
            Ok(ReplenishOutcome::Split {
                minted: plan.output_count,
            })
        }
        Ok(SubmitOutcome::Rejected { reason }) => {
            let_go_of_split(pool, attempt_id, &reason, false).await?;
            Err(Error::WalletBuild(format!(
                "the split transaction was rejected: {reason}"
            )))
        }
        Ok(SubmitOutcome::NotTaken { detail }) => {
            // The recovery sweep sends the recorded bytes. Counted as a copy, this send
            // would keep a later refusal of the only one from letting go of the sources.
            attempt::take_back_send(pool, attempt_id).await?;
            Err(Error::WalletBuild(format!(
                "no provider took the split transaction: {detail}"
            )))
        }
        Ok(SubmitOutcome::Ambiguous { detail }) => {
            // The submit may or may not have landed; do NOT abandon and do NOT
            // restore the sources. Leave the recorded attempt for the confirm
            // authority to reconcile against chain truth.
            Err(Error::WalletBuild(format!(
                "the split transaction submit was ambiguous: {detail}"
            )))
        }
        Err(e) => {
            // Transport/setup error before any acceptance signal: the body may
            // already be on the wire, so the recorded attempt stays in-flight for the
            // confirm authority. Never restore the sources on a transport error.
            Err(e)
        }
    }
}

/// Record a split as a `kind='split'` chain attempt before broadcast, in ONE
/// transaction in the lock order attempt -> wallet (a split has no record).
///
/// Inserts the attempt row (status='recorded') carrying the signed bytes, the sources
/// as the spent inputs, and every output, the remainder included, as the attempt's
/// produced outputs; then advances the leased sources to `pending_spent` and inserts
/// the outputs as `change`-sourced rows, which nothing spends until the confirm
/// authority promotes them. An output left out would come in with the next listing as
/// if it were a deposit, spendable while a rollback can still take it away. Returns
/// `false` when a source lease was reaped out from under the
/// commit (the whole transaction rolls back so nothing is half-recorded), in which
/// case the caller treats it as wallet contention.
async fn record_split_attempt(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    attempt_id: Uuid,
    plan: &SplitPlan,
    leases: &[SpentInput],
    signed_tx: &[u8],
    built: &BuiltSplitTx,
) -> Result<bool> {
    let spent_inputs = plan
        .sources
        .iter()
        .map(|source| AttemptInput {
            tx_hash: hex::encode(source.utxo.tx_hash),
            index: source.utxo.output_index,
            lovelace: source.lovelace,
        })
        .collect();
    let outputs = built.outputs();
    let produced_outputs: Vec<AttemptOutput> = outputs
        .iter()
        .map(|output| AttemptOutput {
            index: output.utxo.output_index,
            lovelace: output.lovelace,
        })
        .collect();

    let new_attempt = NewAttempt {
        id: attempt_id,
        kind: AttemptKind::Split,
        record_id: None,
        wallet_id,
        tx_hash: built.tx_hash,
        // The recorded bytes ARE the bytes that go on the wire; a retry re-broadcasts
        // exactly these.
        signed_tx: signed_tx.to_vec(),
        fee_lovelace: built.fee,
        spent_inputs,
        produced_outputs,
        replaces_tx_hash: None,
    };

    let mut tx = pool.begin().await?;
    attempt::record_attempt_in_tx(&mut tx, &new_attempt).await?;
    let applied = utxo::apply_split_in_tx(&mut tx, wallet_id, leases, &outputs).await?;
    if !applied {
        tx.rollback().await?;
        return Ok(false);
    }
    tx.commit().await?;
    Ok(true)
}

/// Let go of the sources of a split that a node refused, and take back its outputs, in one
/// transaction. A split has no record, so there is no refund.
///
/// When the refused copy was the only one, the split is dead and is abandoned. Otherwise
/// another copy may have got through, and the split keeps its sources until it is `given_up`.
/// From then on others may spend them, and the split is watched until one of the two has
/// settled. The sources are checked against the chain before anything spends them.
pub(crate) async fn let_go_of_split(
    pool: &sqlx::PgPool,
    attempt_id: Uuid,
    reason: &str,
    given_up: bool,
) -> Result<()> {
    let Some(attempt) = attempt::load_attempt(pool, attempt_id).await? else {
        return Ok(());
    };

    let mut tx = pool.begin().await?;
    if attempt::mark_refused_in_tx(&mut tx, attempt_id).await? {
        crate::events::append_subject_event(
            &mut tx,
            "chain_attempt",
            &attempt_id.to_string(),
            "attempt_abandoned",
            &serde_json::json!({ "reason": "node_rejected", "detail": reason }),
        )
        .await?;
    } else if !(given_up && attempt::retire_split_in_tx(&mut tx, attempt_id).await?) {
        tx.rollback().await?;
        return Ok(());
    }

    let refs: Vec<UtxoRef> = attempt
        .spent_inputs
        .iter()
        .map(AttemptInput::utxo_ref)
        .collect::<Result<_>>()?;
    utxo::quarantine_inputs_in_tx(&mut tx, attempt.wallet_id, &refs).await?;
    utxo::tombstone_outputs_in_tx(&mut tx, attempt.wallet_id, attempt.tx_hash).await?;
    tx.commit().await?;
    Ok(())
}

/// What one [`replenish_wallet`] pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplenishOutcome {
    /// The wallet was already at or above its canonical minimum; no split.
    AlreadyStocked {
        /// The wallet's canonical available count.
        canonical_count: i64,
    },
    /// A split transaction was submitted and accepted.
    Split {
        /// How many band-mid outputs the split minted.
        minted: u32,
    },
    /// The wallet was below the minimum but its outputs could not fund a split.
    NoFundableSource,
    /// The wallet's advisory lock was already held (a concurrent replenish or a
    /// live submit), so this pass yielded without touching the wallet's UTxOs.
    /// The singleton-loop schedule retries it shortly.
    WalletBusy,
}

/// A built, unsigned split transaction plus the facts the apply-change path needs.
struct BuiltSplitTx {
    /// CBOR bytes of the complete unsigned transaction (empty witness set).
    unsigned_tx_bytes: Vec<u8>,
    /// 32-byte Blake2b-256 hash of the transaction body (the transaction id).
    tx_hash: [u8; 32],
    /// The fee the transaction body encodes, recorded on the attempt.
    fee: u64,
    /// The lovelace of each output, in the body's order: the minted ones, then the
    /// remainder if there is one.
    output_lovelace: Vec<u64>,
}

impl BuiltSplitTx {
    /// Every output of the transaction. All of them pay the wallet.
    fn outputs(&self) -> Vec<ChangeOutput> {
        (0..)
            .zip(&self.output_lovelace)
            .map(|(output_index, &lovelace)| ChangeOutput {
                utxo: UtxoRef {
                    tx_hash: self.tx_hash,
                    output_index,
                },
                lovelace,
            })
            .collect()
    }

    /// Sign the split body with the wallet's signer, returning the complete signed
    /// transaction bytes and the transaction id (unchanged by signing).
    fn sign(&self, signer: &WalletSigner) -> (Vec<u8>, [u8; 32]) {
        let signature = signer.sign_tx_body(&self.tx_hash);
        let signed = witness_tx(
            &self.unsigned_tx_bytes,
            signer.verification_key(),
            &signature,
        );
        (signed, self.tx_hash)
    }
}

/// Build the unsigned split transaction for a plan: its sources as the inputs, the
/// `output_count` band-mid self-outputs at indexes `0..count`, and a change output
/// at the next index for the remainder.
///
/// The fee is balanced to an exact fixed point over the signed transaction size,
/// reusing the Proof-of-Existence crate's linear-fee formula so the fee math
/// matches the rest of the engine. The minted outputs precede the change output in
/// insertion order, and the Conway builder preserves output order, so every minted
/// output lands at an index below the canonical cap.
fn build_split_tx(
    plan: &SplitPlan,
    self_address: &str,
    verification_key: [u8; 32],
    params: &ProtocolParams,
    config: &WalletConfig,
) -> Result<BuiltSplitTx> {
    let address = Address::from_bech32(self_address)
        .map_err(|e| Error::WalletBuild(format!("invalid wallet address: {e}")))?;
    let assemble = |fee| assemble_split_at_fee(&address, plan, params, config, fee);
    let required_fee = |body: &BuiltSplitTx| {
        linear_fee(
            params,
            signed_size(&body.unsigned_tx_bytes, verification_key),
        )
    };

    // Change moves opposite the fee as both CBOR widths shift, so iterate until the
    // fee the size implies matches the fee the body encoded.
    let mut fee = linear_fee(params, 0);
    for _ in 0..FEE_FIXPOINT_STEPS {
        let built = assemble(fee)?;
        let required = required_fee(&built);
        if required == fee {
            return Ok(built);
        }
        fee = required;
    }

    // The fixpoint did not converge within the step bound (a coin-width
    // oscillation across a CBOR boundary). Settle on a shape whose ENCODED fee is at
    // least the fee its signed size implies, so the body is never underfunded: meter
    // one more shape at the last fee, then re-assemble paying the larger of that fee
    // and the size-implied fee.
    let metered = assemble(fee)?;
    assemble(fee.max(required_fee(&metered)))
}

/// Assemble one split shape at a fixed fee: the source inputs, the band-mid self-outputs
/// first (indexes `0..count`), then the change output with what is left of the sources.
///
/// A plan sets aside enough for the fee and a change output above the minimum-ADA floor,
/// so a remainder that falls short of it means that the plan is not to be built.
fn assemble_split_at_fee(
    address: &Address,
    plan: &SplitPlan,
    params: &ProtocolParams,
    config: &WalletConfig,
    fee: u64,
) -> Result<BuiltSplitTx> {
    let source_lovelace = plan.source_lovelace();
    let change = plan
        .per_output_lovelace
        .checked_mul(u64::from(plan.output_count))
        .and_then(|minted| source_lovelace.checked_sub(minted))
        .and_then(|left| left.checked_sub(fee))
        .filter(|change| *change >= min_change_value(params, address, *change))
        .ok_or_else(|| {
            Error::WalletBuild(format!(
                "sources of {source_lovelace} lovelace do not fund {} outputs of {}, the fee \
                 {fee} and a change output",
                plan.output_count, plan.per_output_lovelace
            ))
        })?;
    let mut output_lovelace = vec![plan.per_output_lovelace; plan.output_count as usize];
    output_lovelace.push(change);

    let mut staging = StagingTransaction::new()
        .network_id(config.network.network_id())
        .fee(fee);
    for source in &plan.sources {
        staging = staging.input(Input::new(
            source.utxo.tx_hash.into(),
            u64::from(source.utxo.output_index),
        ));
    }
    for lovelace in &output_lovelace {
        staging = staging.output(Output::new(address.clone(), *lovelace));
    }
    let unsigned_tx_bytes = staging
        .build_conway_raw()
        .map_err(|e| Error::WalletBuild(format!("assembling the split transaction: {e}")))?
        .tx_bytes
        .0;
    Ok(BuiltSplitTx {
        tx_hash: body_hash(&unsigned_tx_bytes),
        unsigned_tx_bytes,
        fee,
        output_lovelace,
    })
}

/// The minimum-ADA value a change output carrying `change` lovelace must hold,
/// computed over the exact serialised size of that output.
fn min_change_value(params: &ProtocolParams, address: &Address, change: u64) -> u64 {
    let output = Output::new(address.clone(), change.max(1));
    let built = output
        .build_babbage_raw()
        .expect("change output is always encodable");
    let size = minicbor::to_vec(&built)
        .expect("change output always serialises")
        .len() as u64;
    min_ada_for_output(params, size)
}

/// The signed-form size, in bytes, of an unsigned transaction once one vkey
/// witness is added. The placeholder occupies exactly the byte budget the real
/// signature will, so the size measured here is the size the fee pays for.
fn signed_size(unsigned_tx_bytes: &[u8], verification_key: [u8; 32]) -> u64 {
    witness_tx(unsigned_tx_bytes, verification_key, &[0u8; 64]).len() as u64
}

/// Re-encode an unsigned transaction with a single vkey witness (the given key and
/// signature), returning the signed-form bytes.
fn witness_tx(
    unsigned_tx_bytes: &[u8],
    verification_key: [u8; 32],
    signature: &[u8; 64],
) -> Vec<u8> {
    let mut tx = ConwayTx::decode_fragment(unsigned_tx_bytes)
        .expect("a builder-produced transaction always re-decodes");
    let witness = pallas_primitives::conway::VKeyWitness {
        vkey: verification_key.to_vec().into(),
        signature: signature.to_vec().into(),
    };
    tx.transaction_witness_set.vkeywitness = Some(
        pallas_primitives::NonEmptySet::from_vec(vec![witness])
            .expect("a one-element witness set is never empty"),
    );
    tx.encode_fragment()
        .expect("a witnessed transaction always re-encodes")
}

/// The Blake2b-256 hash of the transaction body (the transaction id).
fn body_hash(unsigned_tx_bytes: &[u8]) -> [u8; 32] {
    let tx = ConwayTx::decode_fragment(unsigned_tx_bytes)
        .expect("a builder-produced transaction always re-decodes");
    *Hasher::<256>::hash(tx.transaction_body.raw_cbor())
}

/// Load the live cached protocol parameters for the split's network from
/// Postgres, with no network call, and project them into the builder's
/// [`ProtocolParams`]. The fee is metered against these live values, never a
/// hardcoded fee. Each wallet network maps one-to-one to its own provider/cache
/// network via [`Network::to_params_network`], so a preview deployment reads the
/// preview cache the populate loop filled, never preprod's.
async fn load_split_params(pool: &sqlx::PgPool, network: Network) -> Result<ProtocolParams> {
    let chain_network = network.to_params_network();
    let stored = crate::chain::params::load_params(pool, chain_network).await?;
    Ok(ProtocolParams {
        min_fee_a: stored.min_fee_a,
        min_fee_b: stored.min_fee_b,
        coins_per_utxo_byte: stored.coins_per_utxo_byte,
        max_tx_size: stored.max_tx_size,
    })
}

/// How long the durable canonical count is trusted as proof of stock before the
/// idle gate forces a fresh chain snapshot.
///
/// The replenish cron runs every 15 minutes; a window comfortably larger than one
/// tick keeps a stocked, single-spender wallet on the cheap cached-count path for
/// most ticks while bounding how long an out-of-band spend (shared keyring across
/// replicas, or a manual operator spend) can leave a wallet understocked-but-stale
/// before the next snapshot retires its spent UTxOs. One hour caps the
/// blind spot while still skipping ~3 of every 4 ticks' chain calls for an idle
/// stocked wallet.
const CANONICAL_VIEW_STALENESS: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Whether the wallet's local UTxO view was reconciled against the chain recently
/// enough to trust the cached canonical count without a fresh snapshot.
///
/// `last_ingest_at` is stamped by [`mark_ingested`] on every snapshot ingest. A
/// NULL (never ingested) is treated as stale, so a wallet's first replenish pass
/// always reconciles before trusting its count.
async fn canonical_view_is_fresh(pool: &sqlx::PgPool, wallet_id: Uuid) -> Result<bool> {
    let staleness_secs = CANONICAL_VIEW_STALENESS.as_secs() as f64;
    let fresh: bool = sqlx::query_scalar(
        "SELECT last_ingest_at IS NOT NULL \
                AND last_ingest_at > now() - make_interval(secs => $2) \
         FROM cw_core.operator_wallet \
         WHERE id = $1",
    )
    .bind(wallet_id)
    .bind(staleness_secs)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false);
    Ok(fresh)
}

/// Stamp the wallet's `last_ingest_at` to now after a snapshot ingest, so the idle
/// gate can trust the freshly-reconciled canonical count on later ticks.
async fn mark_ingested(pool: &sqlx::PgPool, wallet_id: Uuid) -> Result<()> {
    sqlx::query("UPDATE cw_core.operator_wallet SET last_ingest_at = now() WHERE id = $1")
        .bind(wallet_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// A conservative serialised-output-size floor for the planner's change reserve.
const CHANGE_OUTPUT_SIZE_FLOOR: u64 = 80;

/// Upper bound on the split fee fixpoint iterations. The fee changes by a few
/// bytes' worth between steps, so it settles quickly; this
/// caps a pathological coin-width oscillation.
const FEE_FIXPOINT_STEPS: usize = 8;

/// How soon a targeted groom looks again at a wallet a submit was holding.
const BUSY_WALLET_RETRY: chrono::Duration = chrono::Duration::seconds(5);

/// The queue the replenish job runs on.
pub const REPLENISH_QUEUE: &str = "wallet_replenish";

/// What a replenish job is asked to groom.
///
/// The periodic cron enqueues a [`Null`](serde_json::Value::Null) payload and
/// grooms every wallet. Wallet registration enqueues a [`Targeted`] payload
/// naming the just-registered wallet so it is stocked on the next worker tick
/// rather than waiting for the periodic pass. Both run the same per-wallet body, so
/// a targeted pass racing the periodic one is idempotent (the per-wallet lock and
/// the already-stocked short-circuit make a redundant pass a no-op).
///
/// [`Null`]: ReplenishPayload::AllWallets
/// [`Targeted`]: ReplenishPayload::Wallet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplenishPayload {
    /// Groom every wallet (the periodic cron pass).
    AllWallets,
    /// Groom only the named wallet (enqueued at registration).
    Wallet(Uuid),
}

impl ReplenishPayload {
    /// The singleton dedupe key for a targeted pass on `wallet_id`.
    ///
    /// A re-register or a periodic enqueue that races the targeted one collides on
    /// this key, so the enqueue is a no-op rather than a duplicate groom.
    #[must_use]
    pub fn singleton_key(wallet_id: Uuid) -> String {
        format!("wallet_replenish:{wallet_id}")
    }

    /// Parse a job payload into the groom target.
    ///
    /// A JSON null (the cron payload) is the all-wallets pass; an object carrying a
    /// `wallet_id` uuid is a targeted pass. Any other shape is a malformed payload
    /// and is reported as a config error rather than silently grooming everything.
    pub fn parse(payload: &serde_json::Value) -> Result<Self> {
        if payload.is_null() {
            return Ok(Self::AllWallets);
        }
        let wallet_id = payload
            .get("wallet_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| {
                Error::Config(format!(
                    "replenish payload is neither null nor a {{\"wallet_id\": <uuid>}} object: \
                     {payload}"
                ))
            })?;
        Ok(Self::Wallet(wallet_id))
    }
}

/// Ask for a groom of one wallet as soon as possible, visible when the caller's
/// transaction commits. One request per wallet waits at a time; another changes nothing.
pub async fn enqueue_groom(tx: &mut sqlx::PgConnection, wallet_id: Uuid) -> Result<()> {
    let opts = crate::runtime::enqueue::EnqueueOptions {
        singleton_key: Some(ReplenishPayload::singleton_key(wallet_id)),
        ..Default::default()
    };
    let payload = TargetedReplenish { wallet_id };
    crate::runtime::enqueue::enqueue_dedupe(tx, REPLENISH_QUEUE, &payload, opts).await?;
    Ok(())
}

/// The serializable form of a targeted replenish payload, the JSON the register
/// route enqueues: `{ "wallet_id": <uuid> }`. The periodic cron enqueues a bare
/// `serde_json::Value::Null` instead, which [`ReplenishPayload::parse`] reads as
/// the all-wallets pass.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct TargetedReplenish {
    /// The wallet the targeted pass grooms.
    pub wallet_id: Uuid,
}

/// The default policy for the replenish queue: a singleton loop so at most one
/// replenish pass is in flight across the deployment.
#[must_use]
pub fn replenish_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        REPLENISH_QUEUE,
        3,
        crate::runtime::Backoff::Fixed { base_secs: 30 },
        300,
    )
}

/// A periodic schedule for the replenish job: groom every wallet's
/// canonical band a few times an hour. The pass is idempotent (an already-stocked
/// wallet short-circuits; the per-wallet lock and lease fencing make a re-run
/// safe), so a coarse cadence that keeps wallets ahead of a submit burst is
/// enough. Tunable; this is a sensible default for the singleton-loop policy.
#[must_use]
pub fn replenish_schedule() -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new(
        "*/15 * * * *",
        REPLENISH_QUEUE,
        serde_json::Value::Null,
    )
}

/// What one [`ReplenishHandler`] pass did across the wallets it groomed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplenishPassOutcome {
    /// How many wallets were inspected this pass.
    pub wallets_seen: u64,
    /// How many wallets were split (restocked) this pass.
    pub wallets_split: u64,
    /// How many band-mid outputs were minted across all the splits.
    pub outputs_minted: u64,
}

/// The replenish job handler: groom the wallets on the configured network.
///
/// Register it on the runtime against [`REPLENISH_QUEUE`] with [`replenish_policy`]
/// and [`replenish_schedule`], mirroring the wallet-maintenance handler. Each pass
/// resolves each active wallet to its keyring signer, and runs one
/// [`replenish_wallet`] pass per wallet under that wallet's advisory lock; a wallet
/// whose key is not loaded, or whose lock is held by a live submit, is skipped this
/// pass and retried on the next tick. A wallet out of service that still has a live
/// transaction only has its outputs followed.
///
/// Generic over the [`UtxoSource`] (chain ingest) and [`Submitter`] (split tx) so
/// production wires the keyless chain source and the real submitter while tests
/// drive it through the runtime with a mock source and the stub submitter. The
/// unlocked keyring is shared (`Arc`) and never exposes a raw key.
pub struct ReplenishHandler<S, U> {
    pool: sqlx::PgPool,
    keyring: std::sync::Arc<super::keyring::UnlockedKeyring>,
    utxo_source: U,
    submitter: S,
    config: WalletConfig,
}

impl<S, U> ReplenishHandler<S, U>
where
    S: Submitter,
    U: UtxoSource,
{
    /// Build a replenish handler over a pool, the unlocked operator keyring, the
    /// chain UTxO source, the split submitter, and the wallet config.
    #[must_use]
    pub fn new(
        pool: sqlx::PgPool,
        keyring: std::sync::Arc<super::keyring::UnlockedKeyring>,
        utxo_source: U,
        submitter: S,
        config: WalletConfig,
    ) -> Self {
        Self {
            pool,
            keyring,
            utxo_source,
            submitter,
            config,
        }
    }

    /// Run one replenish pass over every wallet there is something to do for on the
    /// configured network.
    ///
    /// One wallet's failure (a build error, a rejected split) is logged and does
    /// not abort the pass; the remaining wallets are still groomed. A pass that
    /// touched no wallet is a successful no-op.
    pub async fn run_once(&self) -> Result<ReplenishPassOutcome> {
        let wallets =
            super::operator::wallets_to_tend(&self.pool, self.config.network, None).await?;

        let mut outcome = ReplenishPassOutcome::default();
        for wallet in wallets {
            outcome.wallets_seen += 1;
            match self.groom_one(&wallet).await {
                Ok(GroomOutcome::Split { minted }) => {
                    outcome.wallets_split += 1;
                    outcome.outputs_minted += u64::from(minted);
                }
                Ok(_) => {}
                Err(e) => {
                    // One wallet's groom failed; keep grooming the rest.
                    tracing::warn!(
                        wallet_id = %wallet.id,
                        error = %e,
                        "replenish pass failed for one wallet"
                    );
                }
            }
        }

        Ok(outcome)
    }

    /// Groom a single wallet by id, the targeted pass a registration enqueues.
    ///
    /// Runs the same per-wallet body the all-wallets pass runs in its loop, so a
    /// targeted pass and the periodic pass are interchangeable and idempotent
    /// against each other. A wallet whose signing key is not held by this
    /// deployment is a skipped no-op ([`GroomOutcome::Skipped`]); another replica
    /// may hold its key. The pass is bounded by the wallet's advisory lock, so a
    /// targeted pass racing the periodic one (or a live submit) yields rather than
    /// double-builds.
    pub async fn run_once_for(&self, wallet_id: Uuid) -> Result<GroomOutcome> {
        let network = self.config.network;
        match super::operator::wallets_to_tend(&self.pool, network, Some(wallet_id))
            .await?
            .first()
        {
            Some(wallet) => self.groom_one(wallet).await,
            None => Ok(GroomOutcome::Skipped),
        }
    }

    /// One wallet's groom: authorize the system spend, resolve the signer, and run
    /// a replenish pass. Shared by the all-wallets loop and the targeted pass so
    /// there is exactly one per-wallet body.
    async fn groom_one(&self, wallet: &super::operator::TendedWallet) -> Result<GroomOutcome> {
        let wallet_id = wallet.id;
        if !wallet.active {
            return self.follow_outputs(wallet).await;
        }

        // Replenish is a system action: it consolidates a wallet's OWN funds, not a
        // cross-tenant spend, so its authority is physical key possession rather
        // than a grant. The system principal is always entitled, so authorize_spend
        // here only mints the capability the keyring lookup requires (no signer is
        // reachable from a bare address). A wallet whose key is not in this
        // deployment's keyring is skipped (another replica may hold its key).
        let Some(authorized) = super::grant::authorize_spend(
            &self.pool,
            wallet_id,
            super::grant::SpendPrincipal::System,
        )
        .await?
        else {
            return Ok(GroomOutcome::Skipped);
        };
        let Some(signer) = self.keyring.signer_for(&authorized) else {
            return Ok(GroomOutcome::Skipped);
        };

        let outcome = replenish_wallet(
            &self.pool,
            wallet_id,
            signer,
            &self.utxo_source,
            &self.submitter,
            &self.config,
        )
        .await?;
        Ok(match outcome {
            ReplenishOutcome::Split { minted } => GroomOutcome::Split { minted },
            ReplenishOutcome::AlreadyStocked { .. } | ReplenishOutcome::NoFundableSource => {
                GroomOutcome::NotSplit
            }
            ReplenishOutcome::WalletBusy => GroomOutcome::WalletBusy,
        })
    }

    /// Follow the outputs of a wallet out of service on chain, and spend none of them.
    async fn follow_outputs(&self, wallet: &super::operator::TendedWallet) -> Result<GroomOutcome> {
        let Some(lock) = try_lock_wallet(&self.pool, wallet.id).await? else {
            return Ok(GroomOutcome::WalletBusy);
        };
        let followed = utxo::reconcile_with_chain(
            &self.pool,
            wallet.id,
            &wallet.address,
            &self.utxo_source,
            &self.config,
        )
        .await;
        let _ = lock.release().await;
        followed?;
        Ok(GroomOutcome::NotSplit)
    }
}

/// What grooming a single wallet did, the result of [`ReplenishHandler::run_once_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroomOutcome {
    /// A split transaction was submitted and accepted, minting `minted` outputs.
    Split {
        /// How many band-mid outputs the split minted.
        minted: u32,
    },
    /// The wallet was inspected but no split was needed or possible this pass
    /// (already stocked, no fundable source, or not a wallet to be stocked).
    NotSplit,
    /// A submit held the wallet, so nothing was looked at.
    WalletBusy,
    /// The wallet is out of service with nothing left to finish, or its signing key is not
    /// held by this deployment (another replica may hold it), so the pass was a no-op.
    Skipped,
}

impl<S, U> crate::runtime::JobHandler for ReplenishHandler<S, U>
where
    S: Submitter + 'static,
    U: UtxoSource + 'static,
{
    async fn handle(&self, ctx: crate::runtime::JobContext) -> crate::runtime::JobOutcome {
        // A null payload (the periodic cron) grooms every wallet; a
        // `{ "wallet_id": <uuid> }` payload (enqueued at registration) grooms only
        // that wallet so it is stocked on the next tick rather than waiting for the
        // periodic pass. A malformed payload is a hard fail, not a silent
        // all-wallets fallback.
        let target = match ReplenishPayload::parse(&ctx.payload) {
            Ok(target) => target,
            Err(e) => {
                tracing::warn!(error = %e, "replenish payload was malformed");
                return crate::runtime::JobOutcome::Fail {
                    error: crate::runtime::JobError::new("replenish_bad_payload", e.to_string()),
                };
            }
        };

        let result = match target {
            ReplenishPayload::AllWallets => self.run_once().await.map(|outcome| {
                tracing::info!(
                    wallets_seen = outcome.wallets_seen,
                    wallets_split = outcome.wallets_split,
                    outputs_minted = outcome.outputs_minted,
                    "replenish pass complete"
                );
            }),
            ReplenishPayload::Wallet(wallet_id) => match self.run_once_for(wallet_id).await {
                // Asked for this wallet by name, so wait for the submit to finish
                // rather than leave it to the next periodic pass.
                Ok(GroomOutcome::WalletBusy) => {
                    let until = chrono::Utc::now() + BUSY_WALLET_RETRY;
                    return crate::runtime::JobOutcome::Defer { until };
                }
                Ok(outcome) => {
                    tracing::info!(
                        wallet_id = %wallet_id,
                        outcome = ?outcome,
                        "targeted replenish complete"
                    );
                    Ok(())
                }
                Err(e) => Err(e),
            },
        };

        match result {
            Ok(()) => crate::runtime::JobOutcome::Complete,
            Err(e) => {
                tracing::warn!(error = %e, "replenish pass failed");
                crate::runtime::JobOutcome::Fail {
                    error: crate::runtime::JobError::new("replenish_failed", e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::config::{LovelaceBand, Network};
    use pallas_crypto::key::ed25519::SecretKey;

    fn band() -> LovelaceBand {
        LovelaceBand {
            min: 4_000_000,
            max: 8_000_000,
            mid: 6_000_000,
        }
    }

    fn config_with_min(min_canonical_count: u32) -> WalletConfig {
        WalletConfig {
            network: Network::Preprod,
            band: band(),
            lease: std::time::Duration::from_secs(120),
            min_canonical_count,
        }
    }

    fn source_ref(byte: u8, index: u32) -> UtxoRef {
        UtxoRef {
            tx_hash: [byte; 32],
            output_index: index,
        }
    }

    /// Post-Conway preprod fee parameters, used to drive the pure planner and
    /// builder tests without a database. The real path reads these from the cache.
    fn test_params() -> ProtocolParams {
        ProtocolParams {
            min_fee_a: 44,
            min_fee_b: 155_381,
            coins_per_utxo_byte: 4_310,
            max_tx_size: 16_384,
        }
    }

    #[test]
    fn null_payload_is_the_all_wallets_pass() {
        // The periodic cron enqueues a JSON null; it must groom every wallet.
        let parsed = ReplenishPayload::parse(&serde_json::Value::Null).expect("null parses");
        assert_eq!(parsed, ReplenishPayload::AllWallets);
    }

    #[test]
    fn wallet_id_payload_is_a_targeted_pass() {
        // The register route enqueues `{ "wallet_id": <uuid> }`; it must groom only
        // that wallet, and the serializable form must round-trip to that target.
        let wallet_id = Uuid::now_v7();
        let payload = serde_json::to_value(TargetedReplenish { wallet_id }).expect("serialize");
        let parsed = ReplenishPayload::parse(&payload).expect("targeted parses");
        assert_eq!(parsed, ReplenishPayload::Wallet(wallet_id));
    }

    #[test]
    fn malformed_payload_is_an_error_not_a_silent_all_wallets_pass() {
        // A payload that is neither null nor a wallet_id object must surface as an
        // error: silently grooming every wallet on a malformed targeted enqueue
        // would be a worse failure than failing the job.
        assert!(
            ReplenishPayload::parse(&serde_json::json!({ "wallet_id": "not-a-uuid" })).is_err(),
            "a non-uuid wallet_id is rejected"
        );
        assert!(
            ReplenishPayload::parse(&serde_json::json!({ "other": "field" })).is_err(),
            "an object without wallet_id is rejected"
        );
        assert!(
            ReplenishPayload::parse(&serde_json::json!("just-a-string")).is_err(),
            "a bare string is rejected"
        );
    }

    #[test]
    fn singleton_key_is_per_wallet() {
        // The dedupe key must be distinct per wallet (so two wallets' targeted
        // enqueues do not collide) and stable for one wallet (so a re-register
        // dedupes to a no-op).
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        assert_eq!(
            ReplenishPayload::singleton_key(a),
            ReplenishPayload::singleton_key(a),
            "the key is stable for one wallet"
        );
        assert_ne!(
            ReplenishPayload::singleton_key(a),
            ReplenishPayload::singleton_key(b),
            "the key is distinct per wallet"
        );
        assert_eq!(
            ReplenishPayload::singleton_key(a),
            format!("wallet_replenish:{a}")
        );
    }

    fn plain(byte: u8, lovelace: u64) -> ObservedUtxo {
        ObservedUtxo {
            utxo: source_ref(byte, 0),
            lovelace,
            plain: true,
        }
    }

    /// What the planner sets aside for the fee and the change output.
    fn reserve() -> u64 {
        let params = test_params();
        linear_fee(&params, params.max_tx_size)
            + min_ada_for_output(&params, CHANGE_OUTPUT_SIZE_FLOOR)
    }

    /// How many outputs a plan makes of the given amounts.
    fn planned(amounts: &[u64], have: i64, min_canonical_count: u32) -> Option<u32> {
        let outputs = amounts.iter().map(|&lovelace| plain(1, lovelace)).collect();
        let config = config_with_min(min_canonical_count);
        plan_split(outputs, have, &test_params(), &config).map(|plan| plan.output_count)
    }

    #[test]
    fn the_split_count_is_the_smallest_of_its_bounds() {
        let mid = band().mid;
        // Any number of outputs a huge source funds still fits below the index cap.
        assert_eq!(planned(&[mid * 2_000], 0, 1_000), Some(MAX_SPLIT_OUTPUTS));
        // What the wallet lacks.
        assert_eq!(planned(&[mid * 50], 1, 4), Some(3));
        assert_eq!(planned(&[mid * 50], 4, 4), None);
        assert_eq!(planned(&[mid * 50], 5, 4), None);
        // What the sources fund, together.
        assert_eq!(planned(&[mid * 2 + reserve()], 0, 10), Some(2));
        assert_eq!(planned(&[mid * 2 + reserve() - 1], 0, 10), Some(1));
        assert_eq!(planned(&[mid], 0, 4), None);
        assert_eq!(planned(&[mid, reserve()], 0, 4), Some(1));
        assert_eq!(planned(&[], 0, 4), None);
    }

    #[test]
    fn a_split_takes_the_largest_sources_it_needs_and_all_small_change() {
        let config = config_with_min(4);
        let outputs = vec![
            plain(1, 3_900_000),
            plain(2, 20_000_000),
            plain(3, 100_000_000),
            plain(4, 1_000_000),
        ];
        let plan = plan_split(outputs, 0, &test_params(), &config).expect("a plan");
        let taken: Vec<u8> = plan
            .sources
            .iter()
            .map(|source| source.utxo.tx_hash[0])
            .collect();
        assert_eq!(taken, [3, 1, 4], "the second deposit is not needed");
    }

    #[test]
    fn a_split_spends_a_bounded_number_of_outputs() {
        let config = config_with_min(4);
        let outputs = (0..MAX_SPLIT_INPUTS as u32 + 50)
            .map(|index| ObservedUtxo {
                utxo: source_ref(7, index),
                lovelace: 1_000_000,
                plain: true,
            })
            .collect();
        let params = test_params();
        let plan = plan_split(outputs, 0, &params, &config).expect("a plan");
        assert_eq!(plan.sources.len(), MAX_SPLIT_INPUTS);

        let vk = test_key().1;
        let built = build_split_tx(&plan, &enterprise_addr_preprod(&vk), vk, &params, &config)
            .expect("build the split");
        assert!(signed_size(&built.unsigned_tx_bytes, vk) < params.max_tx_size / 2);
    }

    /// A signing key and its verification key.
    fn test_key() -> (SecretKey, [u8; 32]) {
        let secret = SecretKey::from([9u8; 32]);
        let mut vk = [0u8; 32];
        vk.copy_from_slice(secret.public_key().as_ref());
        (secret, vk)
    }

    /// The builder produces a signable transaction that spends every source, pays
    /// exactly the fee its signed size implies, and loses no value.
    #[test]
    fn split_builder_emits_a_balanced_tx() {
        let config = config_with_min(4);
        let params = test_params();
        let (secret, vk) = test_key();
        let sources = vec![plain(0x42, config.band.mid * 6), plain(0x43, 3_000_000)];
        let plan = plan_split(sources, 0, &params, &config).expect("plan a split");
        assert_eq!(plan.output_count, 4);

        let built = build_split_tx(&plan, &enterprise_addr_preprod(&vk), vk, &params, &config)
            .expect("build the split");

        let signature = secret.sign(built.tx_hash);
        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(signature.as_ref());
        let signed = witness_tx(&built.unsigned_tx_bytes, vk, &sig64);
        let tx = ConwayTx::decode_fragment(&signed).expect("the signed split decodes");
        assert_eq!(tx.transaction_body.inputs.len(), 2);
        assert_eq!(tx.transaction_body.fee, built.fee);
        assert_eq!(built.fee, linear_fee(&params, signed.len() as u64));
        let values: Vec<u64> = tx
            .transaction_body
            .outputs
            .iter()
            .map(output_lovelace)
            .collect();
        let minted = [config.band.mid; 4];
        assert_eq!(values[..4], minted, "the minted outputs come first");
        assert_eq!(values.len(), 5, "and one change output after them");
        let journalled: Vec<u64> = built.outputs().iter().map(|o| o.lovelace).collect();
        assert_eq!(journalled, values, "the journal names every output");
        assert_eq!(
            values.iter().sum::<u64>() + built.fee,
            plan.source_lovelace()
        );
    }

    fn output_lovelace(output: &pallas_primitives::conway::TransactionOutput) -> u64 {
        use pallas_primitives::conway::{TransactionOutput, Value};
        let value = match output {
            TransactionOutput::PostAlonzo(output) => &output.value,
            TransactionOutput::Legacy(_) => panic!("a split makes no legacy output"),
        };
        match value {
            Value::Coin(lovelace) | Value::Multiasset(lovelace, _) => *lovelace,
        }
    }

    /// Whatever the remainder comes to, and however wide it is in CBOR, the fee covers the
    /// signed size and the body balances.
    #[test]
    fn a_split_is_never_underfunded() {
        let config = config_with_min(4);
        let params = test_params();
        let (_, vk) = test_key();
        let address = enterprise_addr_preprod(&vk);
        let least = config.band.mid * 4 + reserve();
        let widest_u32 = config.band.mid * 4 + u64::from(u32::MAX) + 170_000;
        for from in [least, widest_u32] {
            for source in (from..from + 20_000).step_by(97) {
                let plan = plan_split(vec![plain(0x42, source)], 0, &params, &config)
                    .expect("plan a split");
                let built = build_split_tx(&plan, &address, vk, &params, &config).expect("build");
                let size = signed_size(&built.unsigned_tx_bytes, vk);
                assert!(built.fee >= linear_fee(&params, size), "source of {source}");
                let paid: u64 = built.output_lovelace.iter().sum();
                assert_eq!(paid + built.fee, source);
            }
        }
    }

    /// Derive a preprod enterprise bech32 address from a verification key for the
    /// builder test (the address only needs to be network-matching bech32).
    fn enterprise_addr_preprod(vk: &[u8; 32]) -> String {
        use pallas_addresses::{
            Network as AddrNetwork, ShelleyAddress, ShelleyDelegationPart, ShelleyPaymentPart,
        };
        let key_hash = Hasher::<224>::hash(vk);
        let addr = ShelleyAddress::new(
            AddrNetwork::Testnet,
            ShelleyPaymentPart::key_hash(key_hash),
            ShelleyDelegationPart::Null,
        );
        addr.to_bech32().expect("enterprise address encodes")
    }
}
