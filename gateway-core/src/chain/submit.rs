//! The submission pipeline.
//!
//! One job per record moves it from `submitting` to `submitted` (or to a
//! terminal `permanent_failure` with a refund). The whole claim -> build -> sign
//! -> submit window runs under a per-wallet session advisory lock so two
//! in-flight transactions on one wallet can never select the same UTxO.
//!
//! # Flow
//!
//! 1. Resolve the wallet. A first submit picks the record's entitled pinned
//!    wallet or a pool pick; a cancelling replacement (a rollback resubmit)
//!    settles strictly by the wallet the original submit pinned, since its forced
//!    inputs belong to that wallet and that spend was already authorized.
//! 2. Take the per-wallet advisory lock on a dedicated connection.
//! 3. Claim a canonical UTxO. For a cancelling replacement (a rollback resubmit)
//!    the rolled-back inputs are also claimed and passed to the builder as forced
//!    spends, so the replacement consumes an input of the transaction it
//!    replaces and the old metadata-only transaction can never land afterwards.
//! 4. Build via the deterministic builder with the cached protocol parameters.
//!    A record that exceeds the byte budget is an immediate `permanent_failure`
//!    plus refund (it can never succeed on retry).
//! 5. Sign and submit through the failover gateway.
//! 6. On success: apply the submit locally (mark the spent inputs `pending_spent`
//!    and record the change), flip the record to `submitted`, record the
//!    wallet's submission counter, trace the quote variance, and nudge the
//!    confirm loop.
//!
//! # Cooldown vs. terminal
//!
//! An outbound-cooldown signal (the failover gateway is parked behind a provider
//! 429) releases the UTxO lease and returns [`JobOutcome::Defer`], which does NOT
//! consume a retry attempt. The terminal arms (a pre-broadcast build failure at
//! the final attempt, an over-budget record at any attempt, a malformed or
//! non-conflicting replacement, or a node refusing the very first copy of a
//! transaction once too often) flip the record to
//! `permanent_failure` and write the single refund intent. A transient or
//! ambiguous broadcast failure is NOT terminal: a copy may have reached a node, so
//! the broadcast is retried, and from then on even a refusal proves nothing. The
//! transaction is the confirm authority's, which abandons it only on a
//! settlement-deep conflicting spend. The transaction carries no validity interval, so it can land at any
//! later block and is never refunded merely for failing to broadcast.

use std::sync::Arc;
use std::time::Duration;

use pallas_primitives::conway::Tx as ConwayTx;
use pallas_primitives::Fragment;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::chain::attempt::{self, AttemptInput, AttemptKind, AttemptOutput, NewAttempt};
use crate::chain::confirm::{record_permanent_failure, RefundReason, CONFIRM_QUEUE};
use crate::chain::gateway::is_deterministic_node_reject;
use crate::error::violates_constraint;
use crate::runtime::enqueue::{enqueue_dedupe, EnqueueOptions};
use crate::runtime::locks::AdvisoryLock;
use crate::runtime::{Backoff, JobContext, JobHandler, JobOutcome};
use crate::wallet::grant::{authorize_spend, AuthorizedWallet, SpendPrincipal};
use crate::wallet::keyring::UnlockedKeyring;
use crate::wallet::pool::{
    record_submission, spendable_wallets, try_lock_wallet, try_lock_wallet_with_deadline,
};
use crate::wallet::utxo::{self, ChangeOutput, SpentInput, UtxoLease, UtxoRef};
use crate::{Error, Result};

/// The queue the submission pipeline runs on.
pub const SUBMIT_QUEUE: &str = "cardano_submit";

/// The submit attempt budget. Attempts 1..=5; on the final attempt a build
/// failure refunds rather than retries, while a recorded-but-unbroadcast attempt
/// is left in-flight for the confirm authority rather than refunded.
pub const SUBMIT_MAX_ATTEMPTS: i32 = 5;

/// The fixed delay between submit retries.
pub const SUBMIT_BACKOFF_SECS: u32 = 30;

/// How old a split that was never seen to land must be for a refusal to end it.
///
/// Until then the node may be refusing it because it has an earlier copy. After it that is
/// still possible, but no harm: a split carries no record and no money, its sources are
/// checked against the chain before anything spends them again, and if it lands after all
/// its outputs come in with the next listing of the wallet.
pub const SPLIT_GIVE_UP_AFTER: chrono::Duration = chrono::Duration::minutes(30);

/// How long a record waits after each transaction of it the node refused before it is
/// built again on other inputs. The refusal after the last wait is refunded.
///
/// Two things make the node refuse a well-formed transaction: an input spent elsewhere,
/// and fee parameters that changed under us. The first wait leaves time to check the
/// wallet against the chain, which retires every such input at once. The rest outlast
/// an epoch boundary: a provider may report the new parameters minutes later.
const NODE_REJECT_RETRY_DELAYS: [chrono::Duration; 3] = [
    chrono::Duration::seconds(30),
    chrono::Duration::minutes(2),
    chrono::Duration::minutes(8),
];

/// How long a submit whose every wallet is busy queues for one before it gives its
/// place in the batch to another record. A submit holds its wallet for one broadcast,
/// so a batch of eight on a single wallet normally drains well within this.
const BUSY_WALLET_WAIT: Duration = Duration::from_secs(20);

/// When a record that queued for a busy wallet in vain is tried again.
const BUSY_WALLET_RETRY: chrono::Duration = chrono::Duration::seconds(2);

/// When a record is tried again after no wallet was ready. Change becomes spendable
/// only after confirmations, so there is no point in asking sooner.
const NO_WALLET_RETRY: chrono::Duration = chrono::Duration::seconds(30);

/// How long a record waits for a wallet before it is refunded, or before its replacement
/// transaction is given up. Change confirming, a groom and a prompt top-up all fit; past
/// that the customer is better served by an answer.
pub const WALLET_WAIT_LIMIT: Duration = Duration::from_secs(60 * 60);

/// The policy for the submit queue: standard worker-pool concurrency (many
/// records submit in parallel across wallets), the five-attempt budget, and a
/// fixed backoff so retry timing is predictable. The per-wallet advisory lock,
/// not the queue, is what serialises two submits on the same wallet.
#[must_use]
pub fn submit_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::standard(
        SUBMIT_QUEUE,
        SUBMIT_MAX_ATTEMPTS,
        Backoff::Fixed {
            base_secs: SUBMIT_BACKOFF_SECS,
        },
        // The lease covers build -> sign -> submit, which is a handful of HTTP
        // calls; two minutes is ample and reclaims promptly on a dead replica.
        120,
        // Advisory worker-pool fan-out; the wallet lock bounds real parallelism
        // per wallet.
        8,
    )
}

/// The payload of a [`SUBMIT_QUEUE`] job.
///
/// `replacement_for` and `forced_inputs` are set only when the confirm loop
/// enqueued this as a cancelling replacement for a rolled-back transaction; for a
/// first submit they are absent and the builder selects inputs freely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitJob {
    /// The originating request id, propagated onto refund/events for tracing.
    pub request_id: String,
    /// The record to submit.
    pub record_id: Uuid,
    /// The transaction this submit replaces (a rollback resubmit), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_for: Option<String>,
    /// Inputs the replacement MUST spend so the rolled-back transaction can never
    /// land. Empty for a first submit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forced_inputs: Vec<ForcedInput>,
}

/// The payload of a split-recovery re-broadcast, enqueued by the recovery sweep for
/// a stranded `kind='split'` attempt that recorded before broadcast but never
/// reached the wire.
///
/// A split serves only its wallet (it has no record), so it cannot ride the
/// record-keyed [`SubmitJob`]. It rides [`SUBMIT_QUEUE`] alongside record submits so
/// it shares the already-registered submit handler (which holds the gateway and the
/// wallet lock the re-broadcast needs), but it is keyed by the split's attempt id
/// and the submit handler dispatches it to a split-resume path. The `split_attempt_id`
/// field is the discriminant: a [`SubmitJob`] never carries it, so the handler
/// distinguishes the two payload shapes on the one queue. `deny_unknown_fields`
/// makes the discrimination total: a [`SubmitJob`] payload (which carries
/// `request_id`/`record_id`) fails this parse outright rather than being mistaken for
/// a split resume that drops the real submit, so a split payload is the ONLY thing
/// that parses here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitResumeJob {
    /// The `kind='split'` attempt to re-broadcast from its durable recorded bytes.
    pub split_attempt_id: Uuid,
}

/// A reference to an input a cancelling replacement must spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForcedInput {
    /// 32-byte transaction id, hex-encoded.
    pub tx_hash: String,
    /// Output index within that transaction.
    pub index: u32,
    /// Lovelace the output holds (so the builder can fee-balance without a chain
    /// read).
    pub lovelace: u64,
}

/// The reason a submit attempt could not complete, classified so the handler can
/// branch between defer (no attempt consumed), retry (attempt consumed), and a
/// terminal refund.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitError {
    /// A provider is in cooldown (a recent 429). Release the lease and defer; do
    /// NOT consume an attempt.
    OutboundCooldown {
        /// When the cooldown lifts; the defer targets this instant.
        until: chrono::DateTime<chrono::Utc>,
    },
    /// The transaction could not be built or signed (a pre-broadcast failure, so
    /// nothing is durably recorded). Retried until the final attempt, then terminal
    /// with [`RefundReason::TxBuildFailed`]. A broadcast failure is NOT this variant:
    /// once an attempt is recorded the spend is durable and a transient/ambiguous
    /// broadcast failure becomes [`SubmitOutcome::RecordedInFlight`] (never a refund).
    TxBuildFailed {
        /// Diagnostic detail.
        detail: String,
    },
    /// The record exceeds the protocol byte budget. Immediately terminal with
    /// [`RefundReason::ByteBudgetExceeded`]; never retried.
    ByteBudgetExceeded {
        /// The record's serialised size.
        size: u64,
        /// The protocol maximum it exceeded.
        max: u64,
    },
    /// A cancelling replacement job carried no usable forced inputs (the set was
    /// empty or malformed), so it cannot guarantee it cancels the rolled-back
    /// transaction. Immediately terminal with
    /// [`RefundReason::ReplacementInputsMissing`]; never retried, and never
    /// downgraded to a non-cancelling normal submit.
    ReplacementInputsMissing {
        /// Why the forced-input set was unusable.
        detail: String,
    },
    /// A cancelling replacement's recorded inputs do not intersect the superseded
    /// original's on any `(tx_hash, index)` reference, so the replacement does not
    /// actually conflict with the transaction it claims to cancel. The
    /// at-most-one-of-original-or-replacement-can-land invariant rests on the
    /// replacement re-spending an original input, so a non-conflicting replacement
    /// is rejected at record time (never recorded, never broadcast) and is
    /// immediately terminal: rebuilding could not reconstruct the lost conflict.
    ReplacementDoesNotConflict {
        /// What the intersection check found.
        detail: String,
    },
    /// The node rejected the transaction body deterministically (a ledger-invalid
    /// or already-spent submit a non-transient HTTP status reports) the first time it was
    /// sent it, so no copy of the transaction can land. The recorded attempt is abandoned
    /// and its inputs are let go. This is the only abandon of a record's transaction not
    /// gated on a settlement-deep conflicting spend.
    NodeRejected {
        /// The provider's diagnostic detail.
        detail: String,
        /// When the record is built again on other inputs, if it is.
        retry_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Every wallet that could take the record stayed busy with other submits. The
    /// record waits.
    WalletBusy,
    /// No wallet the record may spend from has a canonical UTxO ready. The record waits
    /// for change to confirm, for a groom, for funds, or for a grant.
    NoWalletReady,
}

/// The submission-pipeline job handler.
///
/// Register it on the runtime against [`SUBMIT_QUEUE`] with [`submit_policy`]. It
/// owns its pool, the wallet keyring (for signing), the failover chain gateway,
/// and the wallet config.
pub struct SubmitHandler<G: crate::chain::gateway::ChainGateway> {
    pool: sqlx::PgPool,
    gateway: G,
    config: crate::wallet::config::WalletConfig,
    keyring: Arc<UnlockedKeyring>,
}

impl<G: crate::chain::gateway::ChainGateway> SubmitHandler<G> {
    /// Build a submit handler over a pool, a failover chain gateway, the wallet
    /// config (network, band, lease, canonical count), and the unlocked operator
    /// keyring the build step signs with.
    ///
    /// The keyring is shared (`Arc`) because the same unlocked signers serve every
    /// submit and the replenisher; it is never cloned per job and never exposes a
    /// raw key.
    pub fn new(
        pool: sqlx::PgPool,
        gateway: G,
        config: crate::wallet::config::WalletConfig,
        keyring: Arc<UnlockedKeyring>,
    ) -> Self {
        Self {
            pool,
            gateway,
            config,
            keyring,
        }
    }

    /// Run one submit attempt for a job, returning the resulting record state
    /// transition or the classified failure. The per-wallet advisory lock is held
    /// across the whole call. Used by the handler and by integration tests.
    ///
    /// The lock is taken with [`try_lock_wallet`] and held in a binding for the
    /// whole window (claim -> build -> sign -> submit -> apply), then dropped on
    /// the way out of every arm, so two in-flight transactions on one wallet can
    /// never select the same UTxO. A failure that leaves a UTxO leased
    /// (a cooldown defer, a build/sign/submit failure) releases the lease before
    /// returning so the next attempt does not strand it until the reaper.
    pub async fn submit_once(&self, job: &SubmitJob, _attempt: i32) -> Result<SubmitOutcome> {
        let record = match self.load_record(job.record_id).await? {
            Some(record) => record,
            // A record that is no longer submittable (already terminal, or
            // already submitted by a racing path) is not a failure to refund: the
            // job is simply done. Treat it as a cooldown-free completion by
            // reporting it submitted with no inputs.
            None => {
                return Ok(SubmitOutcome::AlreadyResolved);
            }
        };

        let mut busy = Vec::new();
        for wallet_id in self.wallets_for(job, &record).await? {
            let Some(lock) = try_lock_wallet(&self.pool, wallet_id).await? else {
                busy.push(wallet_id);
                continue;
            };
            let outcome = self.submit_from(job, &record, wallet_id, lock).await?;
            if !matches!(
                outcome,
                SubmitOutcome::Failed {
                    error: SubmitError::NoWalletReady
                }
            ) {
                return Ok(outcome);
            }
        }

        if busy.is_empty() {
            return Ok(SubmitOutcome::Failed {
                error: SubmitError::NoWalletReady,
            });
        }
        // Every wallet that could take the record is busy: queue for one of them. The
        // record's id picks it, so a batch spreads over the wallets.
        let wallet_id = busy[record.id.as_u128() as usize % busy.len()];
        match try_lock_wallet_with_deadline(&self.pool, wallet_id, BUSY_WALLET_WAIT).await? {
            Some(lock) => self.submit_from(job, &record, wallet_id, lock).await,
            None => Ok(SubmitOutcome::Failed {
                error: SubmitError::WalletBusy,
            }),
        }
    }

    /// Run the submit from one wallet under its advisory lock, and release the lock.
    async fn submit_from(
        &self,
        job: &SubmitJob,
        record: &PoeRecordRow,
        wallet_id: Uuid,
        lock: AdvisoryLock,
    ) -> Result<SubmitOutcome> {
        let outcome = self.submit_locked(job, record, wallet_id).await;
        // Release the lock explicitly (closing its detached connection) before
        // returning, rather than relying on the Drop spawn, so the connection is
        // reclaimed promptly under load.
        let _ = lock.release().await;
        outcome
    }

    /// The body of one submit attempt with the per-wallet advisory lock already
    /// held: re-broadcast an already-recorded attempt idempotently, or authorize,
    /// claim, build, sign, RECORD-BEFORE-BROADCAST, broadcast, and flip.
    async fn submit_locked(
        &self,
        job: &SubmitJob,
        record: &PoeRecordRow,
        wallet_id: Uuid,
    ) -> Result<SubmitOutcome> {
        // Idempotent retry preamble. If the record is already riding an attempt
        // THIS job owns, this is a redelivery (a lease lapse, a Fail requeue, a crash
        // between record-before-broadcast and the submitted flip): it must NEVER mint
        // a second transaction. Re-broadcast the EXACT recorded bytes (the node
        // dedupes by tx id) and repair the projection, rather than rebuilding.
        //
        // A FIRST submit owns any current attempt for the record. A cancelling
        // REPLACEMENT owns only the one it recorded itself, which names the same original
        // as the job does. Any other attempt the record rides is the original the job is
        // to supersede (itself a replacement, perhaps, that got stuck in its turn): it
        // falls through to the build path, where the atomic supersede-and-record handoff
        // runs.
        if let Some(attempt_id) = record.current_attempt_id {
            let resume = match parse_replacement_tx_hash(job)? {
                Some(original) => attempt::load_attempt(&self.pool, attempt_id)
                    .await?
                    .is_some_and(|a| a.replaces_tx_hash == Some(original)),
                None => true,
            };
            if resume {
                return self.resume_recorded_attempt(record, attempt_id).await;
            }
        }

        // Mint the capability a signer is reached through, now that the lock is held.
        //
        //   - A NEW spend runs authorize_spend here, so a grant revoked since the
        //     wallet was listed cannot leak one last signature. This check under the
        //     lock is what makes revocation forward-looking: revoke is a plain
        //     committed UPDATE that takes no lock, so a spend authorizing here AFTER
        //     the revoke commits reads the stamped revoked_at and is refused, while an
        //     already-authorized in-flight spend (this lock bounds them to at most one
        //     per wallet) completes because it was entitled when checked.
        //   - An IN-FLIGHT settlement (a cancelling replacement) resolves by wallet id
        //     only. It must NOT run the entitlement check: that spend was authorized
        //     at submit time and the replacement can only be built against this
        //     wallet's UTxOs, so a grant revoked (or the wallet set draining) after
        //     submit must still settle rather than strand the transaction.
        let authorized = if job.replacement_for.is_some() {
            crate::wallet::grant::resolve_inflight_wallet(
                &self.pool,
                wallet_id,
                self.config.network.as_str(),
            )
            .await?
        } else {
            authorize_spend(&self.pool, wallet_id, spend_principal(record)).await?
        };
        let Some(wallet) = authorized else {
            return Ok(SubmitOutcome::Failed {
                error: SubmitError::NoWalletReady,
            });
        };

        // Claim a fresh canonical UTxO. A replacement also re-leases the
        // rolled-back transaction's inputs so it spends at least one of them, which
        // is what prevents the old metadata-only transaction from ever landing.
        let canonical_token = Uuid::now_v7();
        let claimed = if job.replacement_for.is_some() {
            utxo::claim_for_settlement(
                &self.pool,
                wallet.wallet_id(),
                canonical_token,
                &self.config,
            )
            .await?
        } else {
            utxo::claim(
                &self.pool,
                wallet.wallet_id(),
                canonical_token,
                &self.config,
            )
            .await?
        };
        let Some(canonical_lease) = claimed else {
            return Ok(SubmitOutcome::Failed {
                error: SubmitError::NoWalletReady,
            });
        };

        let mut leases: Vec<UtxoLease> = vec![canonical_lease];
        // A job marked as a cancelling replacement MUST carry usable forced
        // inputs. An empty or malformed set means the rolled-back transaction's
        // inputs are not known, so this submit could not cancel it: rather than
        // silently fall through to a normal submit (which would double-publish the
        // record under a new tx while the old metadata-only tx can still land),
        // the replacement is refunded outright.
        if job.replacement_for.is_some() {
            if job.forced_inputs.is_empty() {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::Failed {
                    error: SubmitError::ReplacementInputsMissing {
                        detail: "a cancelling replacement carried no forced inputs; \
                                 it cannot cancel the rolled-back transaction"
                            .to_string(),
                    },
                });
            }
            let forced_refs = match forced_input_refs(&job.forced_inputs) {
                Ok(refs) => refs,
                Err(e) => {
                    self.release_leases(wallet.wallet_id(), &leases).await;
                    return Ok(SubmitOutcome::Failed {
                        error: SubmitError::ReplacementInputsMissing {
                            detail: format!("malformed forced inputs on a replacement: {e}"),
                        },
                    });
                }
            };
            let replacement_token = Uuid::now_v7();
            let replacement_leases = utxo::claim_replacement(
                &self.pool,
                wallet.wallet_id(),
                &forced_refs,
                replacement_token,
                &self.config,
            )
            .await;
            let mut replacement_leases = match replacement_leases {
                Ok(leased) => leased,
                Err(e) => {
                    self.release_leases(wallet.wallet_id(), &leases).await;
                    return Err(e);
                }
            };
            // A replacement that cannot re-lease ANY of the rolled-back inputs
            // right now cannot guarantee it cancels the old transaction; release
            // what we hold and retry (the inputs may be momentarily unavailable)
            // rather than submit a non-cancelling replacement.
            if replacement_leases.is_empty() {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::Failed {
                    error: SubmitError::TxBuildFailed {
                        detail: "no rolled-back input could be re-leased for the cancelling \
                                 replacement"
                            .to_string(),
                    },
                });
            }
            leases.append(&mut replacement_leases);
        }

        // Build under the live cached protocol parameters. Every step from here to
        // the submit can fail and must release the leases it holds.
        let params = match self.load_protocol_params().await {
            Ok(params) => params,
            Err(e) => {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Err(e);
            }
        };

        let build = self.build_request(record, &wallet, &leases, &params);
        let built = match cardano_poe_tx::build_poe_tx(&build) {
            Ok(built) => built,
            // Neither the record nor the assembled (signed, change-bearing)
            // transaction can shrink on a retry, so a size over the protocol maximum
            // is terminal: it is refunded with the actual and maximum sizes.
            Err(cardano_poe_tx::BuildError::TxTooLarge { size, max }) => {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::Failed {
                    error: SubmitError::ByteBudgetExceeded { size, max },
                });
            }
            Err(e) => {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::Failed {
                    error: SubmitError::TxBuildFailed {
                        detail: e.to_string(),
                    },
                });
            }
        };

        // Sign with the keyring signer for the wallet's address. The signer never
        // exposes its key; it returns the raw signature over the body hash, which
        // is attached as the single vkey witness the fee already paid for.
        let signed_tx = match self.sign_built(&built, &wallet) {
            Ok(signed) => signed,
            Err(e) => {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::Failed {
                    error: SubmitError::TxBuildFailed {
                        detail: e.to_string(),
                    },
                });
            }
        };

        // RECORD-BEFORE-BROADCAST. In ONE transaction, in the lock order
        // attempt -> record -> wallet (so two transactions never take the same row
        // locks in opposite order): for a replacement, atomically supersede the
        // original and run the intersection check; insert the attempt; claim the
        // record's chain generation; advance the leased inputs and insert the
        // change. The signed bytes are durable BEFORE they ever reach the wire, so a
        // crash after this commit leaves a recorded attempt a retry re-broadcasts,
        // and a crash before it leaves nothing on chain to lose. The leases are
        // released only on a failure that does not record; on success they are
        // consumed by the recorded spend.
        let spent_inputs: Vec<SpentInput> = leases
            .iter()
            .map(|lease| SpentInput {
                utxo: lease.utxo,
                lease_token: lease.lease_token,
            })
            .collect();
        let built_tx = BuiltTransaction {
            built: &built,
            signed_tx: &signed_tx,
            leases: &leases,
            spent_inputs: &spent_inputs,
        };
        let attempt_id = match self
            .record_attempt_locked(record, &wallet, &built_tx, job)
            .await
        {
            Ok(RecordedAttempt::Recorded(attempt_id)) => attempt_id,
            Ok(RecordedAttempt::LostGeneration) => {
                // A concurrent generation already recorded the active-broadcaster
                // attempt for this record (the record guard or the one-active unique
                // index rejected this one). Release our leases and report the record
                // already resolved; we must NOT broadcast a second transaction.
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::AlreadyResolved);
            }
            Ok(RecordedAttempt::ReplacementDoesNotConflict { detail }) => {
                // The replacement's inputs do not intersect the original's, so it
                // would not cancel it: never recorded, never broadcast. Terminal.
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Ok(SubmitOutcome::Failed {
                    error: SubmitError::ReplacementDoesNotConflict { detail },
                });
            }
            Err(e) => {
                self.release_leases(wallet.wallet_id(), &leases).await;
                return Err(e);
            }
        };

        // BROADCAST the recorded bytes through the failover gateway. A provider
        // cooldown is a defer (no attempt consumed); a refusal ends the
        // transaction; any other gateway error leaves the recorded attempt
        // in-flight (it is ambiguous whether the body reached a node, so the
        // inputs stay reserved).
        let Some(answer) = self.send(attempt_id, &signed_tx).await? else {
            return Ok(SubmitOutcome::AlreadyResolved);
        };
        let accepted = match answer {
            Ok(hash) => hash,
            Err(e) => {
                return self
                    .classify_broadcast_failure(record, attempt_id, &e)
                    .await;
            }
        };

        // The node must echo the id the builder computed; a mismatch means the
        // submission was for a different transaction than the one we recorded, so
        // the recorded spend would not match what landed. Leave the attempt
        // in-flight (the recorded bytes are correct; this is a provider anomaly the
        // confirm authority reconciles).
        if accepted != built.tx_hash {
            return Ok(SubmitOutcome::RecordedInFlight);
        }

        // The broadcast landed: mark the attempt `broadcast` (stamping its mempool
        // entry time) and flip the record to `submitted` from the attempt
        // projection, appending exactly one `submitted` event. A zero-row flip
        // means a racing generation already moved the record; it is AlreadyResolved
        // and emits no duplicate event.
        let flipped = attempt::mark_sent(&self.pool, attempt_id).await?;
        if !flipped {
            return Ok(SubmitOutcome::AlreadyResolved);
        }

        // Best-effort load-spreading counter; a failure here must not fail a
        // landed submit.
        let _ = record_submission(&self.pool, wallet.wallet_id()).await;
        self.nudge_confirm().await?;

        Ok(SubmitOutcome::Submitted {
            tx_hash: built.tx_hash,
            spent_inputs: spent_inputs.iter().map(|s| s.utxo).collect(),
            fee_lovelace: Some(built.fee),
        })
    }

    /// Load the submittable fields of a record, or `None` when it is not in a
    /// state a submit may act on (already terminal, draft, or already submitted by
    /// a racing path that this attempt should not redo).
    async fn load_record(&self, record_id: Uuid) -> Result<Option<PoeRecordRow>> {
        let row = sqlx::query_as::<_, RecordRow>(
            "SELECT id, operator_id, account_id, record_bytes, wallet_id, status, \
                    current_attempt_id \
             FROM cw_core.poe_record WHERE id = $1",
        )
        .bind(record_id)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else { return Ok(None) };
        // A first submit's record is `submitting`; a rollback resubmit's record is
        // `submitted` with cleared coordinates. Both are submittable. Any other
        // state (draft, confirmed, permanent_failure) is not this job's to act on.
        if row.status != "submitting" && row.status != "submitted" {
            return Ok(None);
        }
        Ok(Some(PoeRecordRow {
            id: row.id,
            operator_id: row.operator_id,
            account_id: row.account_id,
            record_bytes: row.record_bytes,
            wallet_id: row.wallet_id,
            current_attempt_id: row.current_attempt_id,
        }))
    }

    /// The wallets to try for a submit, best first.
    ///
    ///   - An **in-flight settlement** (a cancelling replacement, or a transaction
    ///     already recorded) belongs to the wallet whose UTxOs it spends, and to no
    ///     other. A grant revoked, or the wallet set `draining`, after that spend was
    ///     authorized must not strand it.
    ///   - A **new spend** may come from any wallet the record's principal is entitled
    ///     to that has a canonical UTxO ready and whose key this instance holds; for
    ///     another's, another instance has to take the job. The one the record is bound
    ///     to, if any, goes first.
    async fn wallets_for(&self, job: &SubmitJob, record: &PoeRecordRow) -> Result<Vec<Uuid>> {
        if job.replacement_for.is_some() || record.current_attempt_id.is_some() {
            return Ok(record.wallet_id.into_iter().collect());
        }
        let candidates =
            spendable_wallets(&self.pool, record.operator_id, self.config.network).await?;
        let mut wallets: Vec<Uuid> = candidates
            .iter()
            .filter(|wallet| self.keyring.holds_wallet(&wallet.address))
            .map(|wallet| wallet.wallet_id)
            .collect();
        wallets.sort_by_key(|wallet_id| Some(*wallet_id) != record.wallet_id);
        Ok(wallets)
    }

    /// Load the live cached protocol parameters for the submit's network, with no
    /// network call, projected into the builder's [`cardano_poe_tx::ProtocolParams`].
    async fn load_protocol_params(&self) -> Result<cardano_poe_tx::ProtocolParams> {
        let network = self.config.network.to_params_network();
        let stored = crate::chain::params::load_params(&self.pool, network).await?;
        Ok(cardano_poe_tx::ProtocolParams {
            min_fee_a: stored.min_fee_a,
            min_fee_b: stored.min_fee_b,
            coins_per_utxo_byte: stored.coins_per_utxo_byte,
            max_tx_size: stored.max_tx_size,
        })
    }

    /// Assemble the build request: the transaction spends every leased input, no more and
    /// no fewer, and the change returns to the wallet's own address.
    ///
    /// The leases are what the attempt is accounted by, so an input left to the builder's
    /// choice could be recorded as spent without being so. A cancelling replacement also
    /// needs its fresh input for its own sake: on the original's inputs alone it would be
    /// the original again, under the same hash.
    fn build_request(
        &self,
        record: &PoeRecordRow,
        wallet: &AuthorizedWallet,
        leases: &[UtxoLease],
        params: &cardano_poe_tx::ProtocolParams,
    ) -> cardano_poe_tx::BuildRequest {
        // The signer for this authorized wallet supplies the vkey the fee sizes the
        // single witness against.
        let verification_key = self
            .keyring
            .signer_for(wallet)
            .map(|s| s.verification_key())
            .unwrap_or([0u8; 32]);
        let must_spend = leases
            .iter()
            .map(|lease| cardano_poe_tx::Utxo {
                tx_hash: hex::encode(lease.utxo.tx_hash),
                index: lease.utxo.output_index,
                lovelace: lease.lovelace,
            })
            .collect();
        cardano_poe_tx::BuildRequest {
            record_bytes: record.record_bytes.clone(),
            metadata_label: cardano_poe_tx::POE_METADATA_LABEL,
            utxos: Vec::new(),
            must_spend,
            protocol: *params,
            change_address: wallet.address().to_string(),
            network_id: self.config.network.network_id(),
            payment_verification_key: verification_key,
            validity: None,
        }
    }

    /// Sign a built transaction with the keyring signer for an authorized wallet,
    /// attaching the single vkey witness the fee already accounts for. Errors when
    /// the keyring holds no signer for the wallet (its key was not loaded on this
    /// instance), so a wallet the principal is authorized to spend but whose key
    /// is held elsewhere fails to sign rather than producing a bad witness.
    fn sign_built(
        &self,
        built: &cardano_poe_tx::BuiltPoeTx,
        wallet: &AuthorizedWallet,
    ) -> Result<Vec<u8>> {
        let signer = self.keyring.signer_for(wallet).ok_or_else(|| {
            Error::WalletBuild(
                "no keyring signer for the authorized wallet; the wallet's key is not loaded"
                    .to_string(),
            )
        })?;
        // The builder signs the 32-byte body hash; the signer returns the raw
        // signature over it without ever exposing the key.
        let signature = signer.sign_tx_body(&built.tx_hash);
        Ok(witness_tx(
            &built.unsigned_tx_bytes,
            signer.verification_key(),
            &signature,
        ))
    }

    /// Record the attempt before broadcast, in ONE transaction in the lock order
    /// attempt -> record -> wallet, under the wallet advisory lock the caller holds.
    ///
    /// For a cancelling replacement this is the atomic supersede-and-record handoff:
    /// the superseded original is marked `superseded` (it leaves the
    /// active-broadcaster set the instant the replacement enters it, so the
    /// one-active unique index is satisfied at every instant), its
    /// `current_attempt_id` is cleared so the replacement's generation guard can
    /// claim the record, and the replacement is verified to re-spend at least one of
    /// the original's inputs (the intersection check) before it is recorded.
    ///
    /// Returns the recorded attempt id, or a [`RecordedAttempt`] variant for a lost
    /// generation race (the record guard or the one-active index rejected this job)
    /// or a non-conflicting replacement. The leases are left as the caller claimed
    /// them; on a recorded success they are consumed as the attempt's spend, and the
    /// caller releases them on any failure variant.
    async fn record_attempt_locked(
        &self,
        record: &PoeRecordRow,
        wallet: &AuthorizedWallet,
        built_tx: &BuiltTransaction<'_>,
        job: &SubmitJob,
    ) -> Result<RecordedAttempt> {
        let built = built_tx.built;
        let is_replacement = job.replacement_for.is_some();
        let attempt_spent: Vec<AttemptInput> = built_tx
            .leases
            .iter()
            .map(|lease| AttemptInput {
                tx_hash: hex::encode(lease.utxo.tx_hash),
                index: lease.utxo.output_index,
                lovelace: lease.lovelace,
            })
            .collect();
        let produced_outputs: Vec<AttemptOutput> = built
            .change
            .map(|lovelace| vec![AttemptOutput { index: 0, lovelace }])
            .unwrap_or_default();

        let attempt_id = attempt::attempt_id_for(&self.pool, &built.tx_hash).await?;
        let new_attempt = NewAttempt {
            id: attempt_id,
            kind: if is_replacement {
                AttemptKind::Replacement
            } else {
                AttemptKind::Publish
            },
            record_id: Some(record.id),
            wallet_id: wallet.wallet_id(),
            tx_hash: built.tx_hash,
            // The recorded bytes ARE the bytes that go on the wire: the broadcaster
            // sends only an already-recorded transaction, and a retry re-broadcasts
            // exactly these.
            signed_tx: built_tx.signed_tx.to_vec(),
            fee_lovelace: built.fee,
            spent_inputs: attempt_spent.clone(),
            produced_outputs,
            replaces_tx_hash: parse_replacement_tx_hash(job)?,
        };

        let mut tx = self.pool.begin().await?;

        // (a) For a replacement, supersede the original atomically and enforce the
        //     intersection check, so the active-broadcaster set never contains two
        //     attempts sharing an input and a non-conflicting replacement is
        //     rejected before any spend or broadcast.
        if let Some(original_tx_hash) = new_attempt.replaces_tx_hash {
            match self
                .supersede_original_in_tx(
                    &mut tx,
                    &original_tx_hash,
                    attempt_id,
                    record.id,
                    &attempt_spent,
                )
                .await?
            {
                SupersedeOutcome::Superseded => {}
                SupersedeOutcome::NoLiveOriginal => {
                    tx.rollback().await?;
                    return Ok(RecordedAttempt::LostGeneration);
                }
                SupersedeOutcome::DoesNotConflict { detail } => {
                    tx.rollback().await?;
                    return Ok(RecordedAttempt::ReplacementDoesNotConflict { detail });
                }
            }
        }

        // (b) Insert the attempt row (status='recorded'). A violation of the
        //     one-active-per-record index means a concurrent generation already
        //     recorded the active broadcaster: this job lost the race. Any other
        //     failure, a hash that a live attempt already has among them, is an error:
        //     this record's transaction has not been sent.
        if let Err(e) = attempt::record_attempt_in_tx(&mut tx, &new_attempt).await {
            tx.rollback().await?;
            if is_one_active_violation(&e) {
                return Ok(RecordedAttempt::LostGeneration);
            }
            return Err(e);
        }

        // (c) Claim the record's chain generation: set current_attempt_id under the
        //     generation guard. A first submit may act only on a `submitting` record
        //     with no current attempt; a replacement only on a `submitted` record
        //     whose prior attempt the supersede above cleared. A zero-row update
        //     means another generation won the record: roll back and lose the race.
        let claimed = self
            .claim_generation_in_tx(&mut tx, record, &new_attempt)
            .await?;
        if !claimed {
            tx.rollback().await?;
            return Ok(RecordedAttempt::LostGeneration);
        }

        // (d) Advance the leased inputs to pending_spent (fenced on their tokens) and
        //     insert the change as the attempt's produced output. The wallet writes
        //     are LAST, completing the attempt -> record -> wallet lock order. If a
        //     lease was reaped out from under us, the whole transaction rolls back so
        //     nothing is half-recorded.
        let change = change_output(built);
        let applied =
            utxo::apply_submit_in_tx(&mut tx, wallet.wallet_id(), built_tx.spent_inputs, change)
                .await?;
        if !applied {
            tx.rollback().await?;
            return Ok(RecordedAttempt::LostGeneration);
        }

        tx.commit().await?;
        Ok(RecordedAttempt::Recorded(attempt_id))
    }

    /// The supersede half of the atomic replacement handoff, inside the caller's
    /// record-before-broadcast transaction: load the superseded original by its
    /// transaction hash, verify the replacement conflicts with it and with every earlier
    /// transaction of the record that can still land, mark it `superseded`, and clear the
    /// record's `current_attempt_id` so the replacement's generation guard can claim the
    /// record.
    async fn supersede_original_in_tx(
        &self,
        tx: &mut sqlx::PgConnection,
        original_tx_hash: &[u8; 32],
        replacement_id: Uuid,
        record_id: Uuid,
        replacement_spent: &[AttemptInput],
    ) -> Result<SupersedeOutcome> {
        let original = attempt::load_attempt_in_tx(tx, original_tx_hash).await?;
        let Some(original) = original else {
            // The original attempt is gone (already terminalised, or never
            // recorded): there is nothing live to supersede. Treat as a lost race.
            return Ok(SupersedeOutcome::NoLiveOriginal);
        };

        // The replacement must re-spend an input of every transaction of the record that can
        // still land, or both could: one that conflicts with the original alone need not
        // conflict with what the original itself replaced. Abort the whole
        // record-before-broadcast before any spend or broadcast.
        for live in attempt::load_record_attempts_in_tx(tx, record_id).await? {
            if !inputs_intersect(replacement_spent, &live.spent_inputs) {
                return Ok(SupersedeOutcome::DoesNotConflict {
                    detail: format!(
                        "the replacement re-spends none of the {} input(s) of {}",
                        live.spent_inputs.len(),
                        hex::encode(live.tx_hash)
                    ),
                });
            }
        }

        // Mark the original superseded (guarded to an active broadcaster). Zero rows
        // means it is no longer the active broadcaster (already superseded/terminal):
        // a lost race.
        let superseded = attempt::mark_superseded(tx, original.id, replacement_id).await?;
        if !superseded {
            return Ok(SupersedeOutcome::NoLiveOriginal);
        }

        // Clear the record's pointer to the original so the replacement's generation
        // guard (current_attempt_id IS NULL) can claim it in step (c).
        sqlx::query(
            "UPDATE cw_core.poe_record SET current_attempt_id = NULL \
             WHERE id = $1 AND current_attempt_id = $2",
        )
        .bind(record_id)
        .bind(original.id)
        .execute(&mut *tx)
        .await?;

        Ok(SupersedeOutcome::Superseded)
    }

    /// Claim the record's chain generation by setting `current_attempt_id`, and the
    /// wallet the attempt spends from, under the generation guard, inside the caller's
    /// transaction. Returns whether the guard matched (a zero-row update means another
    /// generation won the record).
    ///
    /// A first submit may act only on a `submitting` record with no current attempt;
    /// a cancelling replacement only on a `submitted` record with no current attempt
    /// (the supersede in this same transaction cleared the original's pointer). This
    /// makes a non-replacement job structurally unable to act on a `submitted`
    /// record and vice versa.
    async fn claim_generation_in_tx(
        &self,
        tx: &mut sqlx::PgConnection,
        record: &PoeRecordRow,
        attempt: &NewAttempt,
    ) -> Result<bool> {
        let guard_status = if attempt.kind == AttemptKind::Replacement {
            "submitted"
        } else {
            "submitting"
        };
        let claimed = sqlx::query(
            "UPDATE cw_core.poe_record SET current_attempt_id = $2, wallet_id = $4 \
             WHERE id = $1 AND status = $3 AND current_attempt_id IS NULL",
        )
        .bind(record.id)
        .bind(attempt.id)
        .bind(guard_status)
        .bind(attempt.wallet_id)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        Ok(claimed)
    }

    /// Resume an already-recorded attempt idempotently (the redelivery / crash-window
    /// path): re-broadcast the exact recorded bytes and repair the record projection,
    /// never rebuilding a fresh transaction.
    async fn resume_recorded_attempt(
        &self,
        record: &PoeRecordRow,
        attempt_id: Uuid,
    ) -> Result<SubmitOutcome> {
        let Some(attempt) = attempt::load_attempt(&self.pool, attempt_id).await? else {
            // The record points at an attempt that no longer exists; nothing this
            // job can resume. The record is left for the confirm authority.
            return Ok(SubmitOutcome::AlreadyResolved);
        };

        use crate::chain::attempt::AttemptStatus;
        match attempt.status {
            // An attempt that already reached the wire: send the same bytes again, in case
            // the nodes that had them dropped them. Whatever the answer, a transaction once
            // taken stays the confirm authority's: a refusal most often means that the node
            // still has it, and only a settlement-deep conflicting spend proves it dead.
            AttemptStatus::Broadcast | AttemptStatus::Stuck => {
                let _ = self.send(attempt_id, &attempt.signed_tx).await?;
                attempt::mark_sent(&self.pool, attempt_id).await?;
                self.nudge_confirm().await?;
                Ok(SubmitOutcome::AlreadyResolved)
            }
            // A `recorded` attempt never reached the wire (a crash between
            // record-before-broadcast and the broadcast, or a prior broadcast that
            // failed transiently). The record flips to `submitted` once a node has the
            // transaction: it takes it now, or refuses it, most likely for having it
            // already. Any other failure leaves the record `submitting` for the next
            // attempt.
            AttemptStatus::Recorded => {
                let Some(answer) = self.send(attempt_id, &attempt.signed_tx).await? else {
                    return Ok(SubmitOutcome::AlreadyResolved);
                };
                match answer {
                    Ok(accepted) if accepted == attempt.tx_hash => {
                        let flipped = attempt::mark_sent(&self.pool, attempt_id).await?;
                        if !flipped {
                            return Ok(SubmitOutcome::AlreadyResolved);
                        }
                        self.nudge_confirm().await?;
                        Ok(SubmitOutcome::Submitted {
                            tx_hash: attempt.tx_hash,
                            spent_inputs: attempt
                                .spent_inputs
                                .iter()
                                .map(AttemptInput::utxo_ref)
                                .collect::<Result<_>>()?,
                            fee_lovelace: Some(attempt.fee_lovelace),
                        })
                    }
                    // A mismatched echoed id is a provider anomaly, not a body
                    // problem: the recorded bytes are correct, so leave the attempt
                    // in-flight for the confirm authority rather than refunding.
                    Ok(_) => Ok(SubmitOutcome::RecordedInFlight),
                    Err(e) => {
                        self.classify_broadcast_failure(record, attempt_id, &e)
                            .await
                    }
                }
            }
            // A terminal or superseded attempt: this generation is done.
            AttemptStatus::Confirmed | AttemptStatus::Abandoned | AttemptStatus::Superseded => {
                Ok(SubmitOutcome::AlreadyResolved)
            }
        }
    }

    /// Hand the bytes of a recorded attempt to the gateway, and count it. `None` is that the
    /// attempt is over and nothing was sent, and the outer error that it could not be counted.
    async fn send(
        &self,
        attempt_id: Uuid,
        signed_tx: &[u8],
    ) -> Result<Option<std::result::Result<[u8; 32], Error>>> {
        if !attempt::admit_send(&self.pool, attempt_id).await? {
            return Ok(None);
        }
        let answer = self.gateway.submit_tx(signed_tx).await;
        // Every provider was over its rate or not even asked, so no node has the bytes. Counted
        // as a copy, they would keep a later refusal of the only one from ending the attempt.
        if answer.as_ref().is_err_and(|e| cooldown_until(e).is_some()) {
            attempt::take_back_send(&self.pool, attempt_id).await?;
        }
        Ok(Some(answer))
    }

    /// Classify a broadcast failure for a recorded attempt.
    ///
    /// Bytes that were never on the wire cannot land, so a node that refuses the only copy
    /// of a transaction ends it: the attempt is abandoned, its inputs are let go, and the
    /// record is built again or refunded. That holds under the failover gateway too, which
    /// downgrades a secondary's refusal that followed a failed (ambiguous) primary to a
    /// transient class.
    ///
    /// A refusal proves nothing once there are more. An earlier send whose answer was lost may
    /// have got through, and a node that has a transaction, in its mempool or in a block,
    /// refuses it for the inputs it has taken itself. That copy may wait for a block for any
    /// length of time, so the attempt counts as sent and is the confirm authority's.
    ///
    /// A provider cooldown is a defer. Any other failure leaves the attempt recorded, to be
    /// sent again. Whether it has landed meanwhile is for the confirm authority to find out,
    /// which asks the chain about every attempt.
    async fn classify_broadcast_failure(
        &self,
        record: &PoeRecordRow,
        attempt_id: Uuid,
        error: &Error,
    ) -> Result<SubmitOutcome> {
        if let Some(until) = cooldown_until(error) {
            // The recorded attempt stays `recorded`; a retry re-broadcasts it. A
            // cooldown defer consumes no attempt.
            return Ok(SubmitOutcome::Failed {
                error: SubmitError::OutboundCooldown { until },
            });
        }
        if !is_deterministic_node_reject(error) {
            return Ok(SubmitOutcome::RecordedInFlight);
        }
        let Some(attempt) = attempt::load_attempt(&self.pool, attempt_id).await? else {
            return Ok(SubmitOutcome::AlreadyResolved);
        };
        // A dead REPLACEMENT must NOT refund: the superseded original it cancels is
        // still a live, reconcilable broadcaster that can confirm, and an "input
        // already spent" refusal is in fact the EXPECTED signal when the original is
        // sitting in a mempool or has re-landed (the replacement re-spends the
        // original's input by construction). Refunding here would pay the customer back
        // AND still let the original anchor the PoE. Instead, abandon the replacement,
        // let go of only ITS exclusive inputs, and hand the record back to the original
        // so the confirm authority can carry it to confirmed or terminalise it through
        // the real proof-gated path.
        //
        // A dead FIRST transaction takes nothing else with it: no superseded sibling can
        // still land, so the record is built again, or refunded.
        let refused = match attempt.replaces_tx_hash {
            Some(_) => self.abandon_replacement(record, &attempt, error).await?,
            None => {
                self.abandon_recorded_attempt(record, &attempt, error)
                    .await?
            }
        };
        match refused {
            Refused::Dead { retry_at } => Ok(SubmitOutcome::Failed {
                error: SubmitError::NodeRejected {
                    detail: error.to_string(),
                    retry_at,
                },
            }),
            Refused::MayBeSent => {
                attempt::mark_sent(&self.pool, attempt_id).await?;
                self.nudge_confirm().await?;
                Ok(SubmitOutcome::AlreadyResolved)
            }
        }
    }

    /// Abandon a recorded attempt the node rejected deterministically, in ONE
    /// transaction under the wallet advisory lock the caller already holds (lock order
    /// attempt -> record -> wallet): mark the attempt `abandoned` with the reject
    /// evidence, clear the record's pointer to it, quarantine its inputs, and tombstone
    /// its (uncreated) change output.
    ///
    /// The refusal kills the transaction, not the record: the record is built again on
    /// other inputs, and only one refused as often as [`NODE_REJECT_RETRY_DELAYS`]
    /// allows is terminalised with its single refund, in the same transaction.
    async fn abandon_recorded_attempt(
        &self,
        record: &PoeRecordRow,
        attempt: &attempt::ChainAttempt,
        error: &Error,
    ) -> Result<Refused> {
        let attempt_id = attempt.id;
        let mut tx = self.pool.begin().await?;

        // Decided on the row itself. The wallet lock is a session's, and the session can be
        // lost while this worker goes on: another one may have sent the transaction since,
        // and then this refusal must not take it for dead.
        if !attempt::mark_refused_in_tx(&mut tx, attempt_id).await? {
            tx.rollback().await?;
            return Ok(Refused::MayBeSent);
        }
        // Stamp the deterministic-reject evidence so the transition is auditable:
        // it rides the attempt's subject events so an operator can trace the
        // node-reject abandon distinctly from an abandon driven by a confirmed
        // conflicting spend.
        let evidence = serde_json::json!({
            "reason": "node_rejected",
            "detail": error.to_string(),
        });
        crate::events::append_subject_event(
            &mut tx,
            "chain_attempt",
            &attempt_id.to_string(),
            "attempt_abandoned",
            &evidence,
        )
        .await?;

        // Clear the record's pointer to the dead attempt and count the refusal. Only a
        // record still `submitting` is built again; one that had been on chain and was
        // rolled back is past that, and is refunded.
        let refused: Option<(i32, bool)> = sqlx::query_as(
            "UPDATE cw_core.poe_record \
             SET current_attempt_id = NULL, node_reject_count = node_reject_count + 1 \
             WHERE id = $1 AND current_attempt_id = $2 \
             RETURNING node_reject_count, status = 'submitting'",
        )
        .bind(record.id)
        .bind(attempt_id)
        .fetch_optional(&mut *tx)
        .await?;

        let refs: Vec<UtxoRef> = attempt
            .spent_inputs
            .iter()
            .map(AttemptInput::utxo_ref)
            .collect::<Result<_>>()?;
        utxo::quarantine_inputs_in_tx(&mut tx, attempt.wallet_id, &refs).await?;
        utxo::tombstone_outputs_in_tx(&mut tx, attempt.wallet_id, attempt.tx_hash).await?;

        // Check what a refusal puts in doubt: the wallet's outputs and the fee
        // parameters.
        crate::wallet::replenish::enqueue_groom(&mut tx, attempt.wallet_id).await?;
        crate::runtime::enqueue::wake(&mut *tx, crate::chain::params::PARAMS_POPULATE_QUEUE)
            .await?;

        let retry_at = match refused {
            Some((count, true)) => usize::try_from(count - 1)
                .ok()
                .and_then(|refusals| NODE_REJECT_RETRY_DELAYS.get(refusals))
                .map(|delay| chrono::Utc::now() + *delay),
            _ => None,
        };
        if retry_at.is_none() {
            let refund_detail = serde_json::json!({ "detail": error.to_string() });
            crate::chain::confirm::record_permanent_failure_in_tx(
                &mut tx,
                record.id,
                RefundReason::NodeRejected,
                &refund_detail,
            )
            .await?;
        }

        tx.commit().await?;
        Ok(Refused::Dead { retry_at })
    }

    /// Abandon a refused replacement and give its record back to the transaction it was to
    /// cancel, in ONE transaction under the wallet advisory lock the caller holds.
    ///
    /// No refund is written: the original can still land, and the refusal is even what to
    /// expect if it already has. The replacement's own inputs are quarantined, to be checked
    /// against the chain; those it shares with the original stay the original's. If the
    /// original has moved on meanwhile, the record is left without an attempt for the
    /// confirm authority.
    async fn abandon_replacement(
        &self,
        record: &PoeRecordRow,
        replacement: &attempt::ChainAttempt,
        error: &Error,
    ) -> Result<Refused> {
        let mut tx = self.pool.begin().await?;
        attempt::lock_record_attempts_in_tx(&mut tx, record.id).await?;
        if !attempt::mark_refused_in_tx(&mut tx, replacement.id).await? {
            tx.rollback().await?;
            return Ok(Refused::MayBeSent);
        }
        crate::events::append_subject_event(
            &mut tx,
            "chain_attempt",
            &replacement.id.to_string(),
            "attempt_abandoned",
            &serde_json::json!({
                "reason": "node_rejected_replacement",
                "detail": error.to_string(),
            }),
        )
        .await?;
        sqlx::query(
            "UPDATE cw_core.poe_record SET current_attempt_id = NULL \
             WHERE id = $1 AND current_attempt_id = $2",
        )
        .bind(record.id)
        .bind(replacement.id)
        .execute(&mut *tx)
        .await?;
        if !attempt::hand_back_in_tx(&mut tx, record.id).await? {
            // Everything it replaced is dead as well, so this was the last transaction that
            // could publish the record. Refunds nothing while one is not abandoned.
            crate::chain::confirm::record_permanent_failure_in_tx(
                &mut tx,
                record.id,
                RefundReason::NodeRejected,
                &serde_json::json!({ "detail": error.to_string() }),
            )
            .await?;
        }

        let inputs: Vec<UtxoRef> = replacement
            .spent_inputs
            .iter()
            .map(AttemptInput::utxo_ref)
            .collect::<Result<_>>()?;
        utxo::quarantine_inputs_in_tx(&mut tx, replacement.wallet_id, &inputs).await?;
        utxo::tombstone_outputs_in_tx(&mut tx, replacement.wallet_id, replacement.tx_hash).await?;
        crate::wallet::replenish::enqueue_groom(&mut tx, replacement.wallet_id).await?;
        tx.commit().await?;
        Ok(Refused::Dead { retry_at: None })
    }

    /// Resume a stranded `kind='split'` attempt by re-broadcasting its durable
    /// recorded bytes, under the wallet advisory lock, never minting a second
    /// transaction.
    ///
    /// A split records before broadcast exactly like a publish, so a broadcast that
    /// never reached the wire (a crash, a transport error, an ambiguous submit, an
    /// echo mismatch) leaves it `recorded` with `mempool_entered_at` NULL. A split has
    /// no record and so no record-keyed
    /// recovery — its source would sit `pending_spent` forever, shrinking the wallet.
    /// The recovery sweep re-enqueues this resume, which re-sends the recorded bytes
    /// (the node dedupes by tx id): on a matching echo it marks the attempt
    /// `broadcast`; on a refusal it lets go of the sources, at once when the refused
    /// copy was the only one, and otherwise once the split is
    /// [`SPLIT_GIVE_UP_AFTER`] old, because the same refusal answers a re-broadcast of
    /// bytes the node already has. After any other answer it leaves the attempt
    /// recorded for the next sweep. One that lands all the same is found by the confirm
    /// authority.
    async fn handle_split_resume(&self, job: &SplitResumeJob) -> JobOutcome {
        match self.resume_split_attempt(job.split_attempt_id).await {
            Ok(()) => JobOutcome::Complete,
            Err(e) => JobOutcome::Fail {
                error: crate::runtime::JobError::new("split_resume_error", e.to_string()),
            },
        }
    }

    async fn resume_split_attempt(&self, attempt_id: Uuid) -> Result<()> {
        use crate::chain::attempt::{AttemptKind, AttemptStatus};

        // A cheap pre-load only to find the wallet to lock; the authoritative re-check
        // happens AFTER the lock so a racing worker that already advanced this attempt
        // (marked it broadcast, abandoned it) cannot drive a re-broadcast/abandon from
        // stale state.
        let Some(pre) = attempt::load_attempt(&self.pool, attempt_id).await? else {
            return Ok(());
        };
        if pre.kind != AttemptKind::Split {
            // A non-split id is a payload bug the sweep never produces.
            return Ok(());
        }

        // Take the wallet advisory lock so the re-broadcast and any abandon-with-
        // restore serialise with live submits/splits on the same wallet (the abandon
        // restores the source through the same fenced state machine a submit uses).
        let Some(lock) = try_lock_wallet(&self.pool, pre.wallet_id).await? else {
            // Another worker holds the wallet; the next sweep pass retries.
            return Ok(());
        };

        // Re-load UNDER the lock and re-validate: a split a concurrent worker abandoned or
        // the confirm authority settled between the pre-load and the lock is theirs, and
        // acting on the stale snapshot would send or abandon from a state that no longer
        // holds. One already on the wire is sent again and otherwise left as it is.
        let result = match attempt::load_attempt(&self.pool, attempt_id).await? {
            Some(attempt) if attempt.status == AttemptStatus::Recorded => {
                self.resume_split_locked(&attempt).await
            }
            Some(attempt) if attempt.status.is_active_broadcaster() => {
                let _ = self.send(attempt.id, &attempt.signed_tx).await?;
                Ok(())
            }
            _ => Ok(()),
        };
        let _ = lock.release().await;
        result
    }

    /// Re-broadcast a recorded split's bytes with the wallet lock held, classifying
    /// the broadcast outcome exactly as the replenish split path does on its first
    /// broadcast.
    async fn resume_split_locked(
        &self,
        attempt: &crate::chain::attempt::ChainAttempt,
    ) -> Result<()> {
        let Some(answer) = self.send(attempt.id, &attempt.signed_tx).await? else {
            return Ok(());
        };
        match answer {
            // A matching echo: the body is on the wire. Mark it `broadcast` so the
            // confirm authority's mempool reconcile owns it from here.
            Ok(accepted) if accepted == attempt.tx_hash => {
                attempt::mark_sent(&self.pool, attempt.id).await?;
                self.nudge_confirm().await?;
            }
            Err(e) if is_deterministic_node_reject(&e) => {
                let given_up = attempt.created_at + SPLIT_GIVE_UP_AFTER < chrono::Utc::now();
                crate::wallet::replenish::let_go_of_split(
                    &self.pool,
                    attempt.id,
                    &e.to_string(),
                    given_up,
                )
                .await?;
            }
            // A mismatched echoed id is a provider anomaly, not a body problem, and after
            // any other failure the body may have reached a node: leave the split
            // recorded, its sources reserved, for the next sweep.
            Ok(_) | Err(_) => {}
        }
        Ok(())
    }

    /// Nudge the confirmation loop so a freshly submitted record is reconciled
    /// promptly, deduped so a flood of submits does not pile up redundant wakeups.
    async fn nudge_confirm(&self) -> Result<()> {
        let opts = EnqueueOptions {
            singleton_key: Some(CONFIRM_QUEUE.to_string()),
            ..EnqueueOptions::default()
        };
        // A dedupe collision (the loop is already scheduled) is a successful no-op.
        let _ = enqueue_dedupe(&self.pool, CONFIRM_QUEUE, &serde_json::Value::Null, opts).await?;
        Ok(())
    }

    /// Release every lease back to `available`, fenced on each token. Best-effort:
    /// a release that no longer matches (the lease was reaped) is a harmless no-op.
    async fn release_leases(&self, wallet_id: Uuid, leases: &[UtxoLease]) {
        for lease in leases {
            let _ = utxo::release(&self.pool, wallet_id, lease.utxo, lease.lease_token).await;
        }
    }
}

/// A built, signed transaction and the leases it spends, computed once in the
/// build path and recorded verbatim: the recorded `signed_tx` is the exact bytes
/// broadcast and re-broadcast, so the broadcaster never sends an un-recorded
/// transaction.
struct BuiltTransaction<'a> {
    /// The deterministic build result (tx id, fee, change).
    built: &'a cardano_poe_tx::BuiltPoeTx,
    /// The signed bytes that go on the wire and are recorded on the attempt.
    signed_tx: &'a [u8],
    /// The wallet leases the transaction spends (the canonical input plus any
    /// forced replacement inputs).
    leases: &'a [UtxoLease],
    /// The leased inputs with their fencing tokens, for the wallet-state apply.
    spent_inputs: &'a [SpentInput],
}

/// The outcome of the record-before-broadcast transaction.
enum RecordedAttempt {
    /// The attempt was recorded; broadcast may proceed against this id.
    Recorded(Uuid),
    /// This job lost the chain-generation race for the record (the record guard or
    /// the one-active unique index rejected it). The record is already resolved by
    /// another generation; do NOT broadcast.
    LostGeneration,
    /// A cancelling replacement's inputs do not intersect the superseded original's,
    /// so it would not cancel it. Never recorded, never broadcast; terminal.
    ReplacementDoesNotConflict {
        /// What the intersection check found.
        detail: String,
    },
}

/// What a node's refusal of a transaction comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// The refused copy was the only one, so the attempt is abandoned.
    Dead {
        /// When to build the record again, or `None` when there is nothing left to build.
        retry_at: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Another copy may have got through. Nothing has changed.
    MayBeSent,
}

/// The outcome of the supersede half of the atomic replacement handoff.
enum SupersedeOutcome {
    /// The original was superseded and the record pointer cleared; record the
    /// replacement.
    Superseded,
    /// No live original to supersede (already terminalised or never recorded): a
    /// lost race.
    NoLiveOriginal,
    /// The replacement re-spends none of the original's inputs.
    DoesNotConflict {
        /// What the intersection check found.
        detail: String,
    },
}

/// Whether two attempt input sets intersect on at least one `(tx_hash, index)`
/// reference. The cancelling-replacement invariant rests on the replacement
/// re-spending an original input, so this is the gateway-enforced verification of
/// it (rather than trusting the build path produced a conflict).
fn inputs_intersect(left: &[AttemptInput], right: &[AttemptInput]) -> bool {
    left.iter().any(|l| {
        right
            .iter()
            .any(|r| r.index == l.index && r.tx_hash == l.tx_hash)
    })
}

/// Parse the `replacement_for` transaction hash a cancelling replacement carries
/// into the attempt's `replaces_tx_hash`. `None` for a first submit.
fn parse_replacement_tx_hash(job: &SubmitJob) -> Result<Option<[u8; 32]>> {
    let Some(hex_hash) = job.replacement_for.as_deref() else {
        return Ok(None);
    };
    let raw = hex::decode(hex_hash)
        .map_err(|_| Error::Config(format!("replacement_for is not hex: {hex_hash}")))?;
    let hash: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| Error::Config(format!("replacement_for is not 32 bytes: {hex_hash}")))?;
    Ok(Some(hash))
}

/// Whether a database error means a concurrent generation already holds the record's
/// single active-broadcaster slot.
fn is_one_active_violation(err: &Error) -> bool {
    matches!(
        err,
        Error::Database(e) if violates_constraint(e, "chain_attempt_one_active_per_record")
    )
}

/// The submittable fields of a `poe_record`, loaded for one attempt.
#[derive(Debug, Clone)]
struct PoeRecordRow {
    /// The record's id.
    id: Uuid,
    /// The operator the record publishes under (the spend principal's operator).
    operator_id: Uuid,
    /// The tenant the record belongs to (the account anchor id). Carried onto
    /// events for tracing AND used to build the spend principal so an account
    /// grant can entitle the wallet. `None` for an operator-direct submit.
    account_id: Option<Uuid>,
    /// The canonical Label 309 record bytes.
    record_bytes: Vec<u8>,
    /// The wallet the record last spent from, if any.
    wallet_id: Option<Uuid>,
    /// The attempt the record is currently riding, if any. A non-NULL value means
    /// an attempt is already recorded for this record: the idempotent retry path
    /// re-broadcasts it rather than building a fresh transaction.
    current_attempt_id: Option<Uuid>,
}

/// The spend principal a record submits as: an account principal when the record
/// carries an account (so an account grant can entitle the wallet), else an
/// operator-direct principal. Either way the principal's operator is the record's
/// operator, which the registrar match keys on.
fn spend_principal(record: &PoeRecordRow) -> SpendPrincipal {
    match record.account_id {
        Some(account_id) => SpendPrincipal::Account {
            operator_id: record.operator_id,
            account_id,
        },
        None => SpendPrincipal::Operator {
            operator_id: record.operator_id,
        },
    }
}

/// The row shape [`SubmitHandler::load_record`] reads back.
#[derive(sqlx::FromRow)]
struct RecordRow {
    id: Uuid,
    operator_id: Uuid,
    account_id: Option<Uuid>,
    record_bytes: Vec<u8>,
    wallet_id: Option<Uuid>,
    status: String,
    current_attempt_id: Option<Uuid>,
}

/// Build the cancelling replacement's forced-input set from a superseded original
/// attempt's recorded spent inputs, so the replacement is forced to re-spend at
/// least one of them (the conflict the at-most-one-lands invariant rests on). An
/// empty original input set yields an empty forced set; the submit handler treats
/// that as a degenerate replacement and surfaces the failure through its own
/// terminal path rather than silently double-publishing. Both the confirm loop's
/// rollback resubmit and the recovery sweep's replacement re-enqueue build their
/// `SubmitJob` forced inputs through this one helper.
pub(crate) fn forced_inputs_from_attempt(inputs: &[AttemptInput]) -> Vec<ForcedInput> {
    inputs
        .iter()
        .map(|i| ForcedInput {
            tx_hash: i.tx_hash.clone(),
            index: i.index,
            lovelace: i.lovelace,
        })
        .collect()
}

/// Decode the forced-input references a cancelling replacement must spend.
fn forced_input_refs(forced: &[ForcedInput]) -> Result<Vec<UtxoRef>> {
    forced
        .iter()
        .map(|f| {
            let raw = hex::decode(&f.tx_hash).map_err(|_| {
                Error::Config(format!("forced-input tx_hash is not hex: {}", f.tx_hash))
            })?;
            let tx_hash: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                Error::Config(format!(
                    "forced-input tx_hash is not 32 bytes: {}",
                    f.tx_hash
                ))
            })?;
            Ok(UtxoRef {
                tx_hash,
                output_index: f.index,
            })
        })
        .collect()
}

/// The change output a built transaction produced, recorded locally so the
/// wallet's balance is not understated between submit and confirmation. `None`
/// when the build folded all change into the fee.
fn change_output(built: &cardano_poe_tx::BuiltPoeTx) -> Option<ChangeOutput> {
    built.change.map(|lovelace| ChangeOutput {
        // The change output is the change index of the submit transaction; the
        // builder emits change at index 0 of its own outputs.
        utxo: UtxoRef {
            tx_hash: built.tx_hash,
            output_index: 0,
        },
        lovelace,
    })
}

/// Re-encode an unsigned transaction with a single vkey witness, returning the
/// signed-form bytes. The placeholder/real signature occupies the exact byte
/// budget the fee paid for, so the witnessed bytes are the bytes that go on the
/// wire.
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

/// Classify a chain-provider error as a cooldown defer, returning the instant the
/// cooldown lifts when it is one.
///
/// An all-provider rate-limit storm (every provider in the failover pair returned
/// 429, surfaced as [`Error::ChainRateLimitStorm`]) is a defer to exactly the
/// carried instant, without consuming an attempt. Every other error (a single
/// transport blip the failover already handled, a genuine exhaustion) is not a
/// cooldown and is classified as an exhausted gateway by the caller.
fn cooldown_until(error: &Error) -> Option<chrono::DateTime<chrono::Utc>> {
    match error {
        Error::ChainRateLimitStorm { cooldown_until } => Some(*cooldown_until),
        _ => None,
    }
}

impl<G: crate::chain::gateway::ChainGateway + 'static> JobHandler for SubmitHandler<G> {
    async fn handle(&self, ctx: JobContext) -> JobOutcome {
        // Two payload shapes ride this one queue. A split-recovery re-broadcast
        // carries `split_attempt_id` (which a record submit never has), so it parses
        // as a SplitResumeJob first; a record submit (publish/first or cancelling
        // replacement) parses as a SubmitJob. The discriminant is a required field on
        // SplitResumeJob, so a SubmitJob payload fails that parse and falls through.
        if let Ok(split) = serde_json::from_value::<SplitResumeJob>(ctx.payload.clone()) {
            return self.handle_split_resume(&split).await;
        }

        let job: SubmitJob = match serde_json::from_value(ctx.payload) {
            Ok(job) => job,
            Err(e) => {
                return JobOutcome::Fail {
                    error: crate::runtime::JobError::new(
                        "submit_payload_invalid",
                        format!("could not parse submit job payload: {e}"),
                    ),
                };
            }
        };

        match self.submit_once(&job, ctx.attempt).await {
            // The submit landed; the record is now `submitted`.
            Ok(SubmitOutcome::Submitted { .. }) => JobOutcome::Complete,

            // Nothing to do: the record was already resolved by a racing path.
            Ok(SubmitOutcome::AlreadyResolved) => JobOutcome::Complete,

            // The attempt is durably recorded but its broadcast failed transiently or
            // ambiguously. The recorded spend is never refunded here: retry the
            // re-broadcast while attempts remain, and once they are exhausted leave
            // the recorded attempt for the confirm authority (the body may be in a
            // mempool, so only a settlement-deep conflicting spend can abandon it).
            Ok(SubmitOutcome::RecordedInFlight) => {
                if ctx.is_final_attempt {
                    JobOutcome::Complete
                } else {
                    JobOutcome::Fail {
                        error: crate::runtime::JobError::new(
                            "submit_broadcast_in_flight",
                            "the attempt is recorded; the broadcast failed transiently, retry",
                        ),
                    }
                }
            }

            // A provider cooldown: the recorded attempt stays in-flight and a retry
            // re-broadcasts it. Defer to the cooldown instant WITHOUT consuming an
            // attempt.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::OutboundCooldown { until },
            }) => JobOutcome::Defer { until },

            // Over-budget is immediately terminal: it can never succeed on retry.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::ByteBudgetExceeded { size, max },
            }) => {
                self.terminate(
                    &job,
                    RefundReason::ByteBudgetExceeded,
                    byte_budget_detail(size, max),
                )
                .await
            }

            // A replacement with no usable forced inputs is immediately terminal:
            // it can never cancel the rolled-back transaction, and retrying would
            // never reconstruct the lost inputs.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::ReplacementInputsMissing { detail },
            }) => {
                self.terminate(
                    &job,
                    RefundReason::ReplacementInputsMissing,
                    serde_json::json!({ "detail": detail }),
                )
                .await
            }

            // A non-conflicting replacement is immediately terminal: it was never
            // recorded or broadcast (the intersection check aborted it), so it can
            // never cancel its original and retrying would not change that.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::ReplacementDoesNotConflict { detail },
            }) => {
                self.terminate(
                    &job,
                    RefundReason::ReplacementDoesNotConflict,
                    serde_json::json!({ "detail": detail }),
                )
                .await
            }

            // A deterministic node reject already abandoned the recorded attempt and let
            // go of its inputs, and either left the record to be built again at the given
            // time (its own count bounds that, not this job's attempts) or refunded it.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::NodeRejected { retry_at, .. },
            }) => match retry_at {
                Some(until) => JobOutcome::Defer { until },
                None => JobOutcome::Complete,
            },

            // Build/gateway failures refund only at the final attempt; earlier
            // attempts retry via the queue policy.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::TxBuildFailed { detail },
            }) => {
                self.retry_or_terminate(
                    &job,
                    ctx.is_final_attempt,
                    RefundReason::TxBuildFailed,
                    detail,
                )
                .await
            }
            // Both are raised BEFORE any attempt is recorded, so nothing is on chain
            // and the record can simply wait.
            Ok(SubmitOutcome::Failed {
                error: SubmitError::WalletBusy,
            }) => self.wait_for_wallet(&job, BUSY_WALLET_RETRY).await,
            Ok(SubmitOutcome::Failed {
                error: SubmitError::NoWalletReady,
            }) => self.wait_for_wallet(&job, NO_WALLET_RETRY).await,

            Err(e) => JobOutcome::Fail {
                error: crate::runtime::JobError::new("submit_error", e.to_string()),
            },
        }
    }
}

impl<G: crate::chain::gateway::ChainGateway + 'static> SubmitHandler<G> {
    /// A retryable failure that becomes terminal (refund) only on the final
    /// attempt: earlier attempts fail back to the queue to retry, the last one
    /// flips the record to `permanent_failure` and writes the refund intent.
    async fn retry_or_terminate(
        &self,
        job: &SubmitJob,
        is_final_attempt: bool,
        reason: RefundReason,
        detail: String,
    ) -> JobOutcome {
        if is_final_attempt {
            self.terminate(job, reason, serde_json::json!({ "detail": detail }))
                .await
        } else {
            JobOutcome::Fail {
                error: crate::runtime::JobError::new(reason.as_str(), detail),
            }
        }
    }

    /// Put a record no wallet can take right now back in the queue, without using up
    /// an attempt of the job: a burst of publishes and an empty wallet are waits, not
    /// failures. A first submit that has waited [`WALLET_WAIT_LIMIT`] is refunded; the
    /// job of a replacement has that limit for its deadline.
    async fn wait_for_wallet(&self, job: &SubmitJob, retry_in: chrono::Duration) -> JobOutcome {
        match refund_if_waited_out(&self.pool, job.record_id).await {
            Ok(true) => JobOutcome::Complete,
            Ok(false) => JobOutcome::Defer {
                until: chrono::Utc::now() + retry_in,
            },
            Err(e) => JobOutcome::Fail {
                error: crate::runtime::JobError::new("refund_write_failed", e.to_string()),
            },
        }
    }

    /// End a submit that cannot succeed, and complete the job (the outcome is recorded
    /// durably, so the job itself is done).
    ///
    /// The record is refunded, unless a transaction of it can still land. That is so when
    /// a cancelling replacement could not be made: its original is as live as before, and
    /// gets its record back.
    async fn terminate(
        &self,
        job: &SubmitJob,
        reason: RefundReason,
        detail: serde_json::Value,
    ) -> JobOutcome {
        let ended = async {
            if !record_permanent_failure(&self.pool, job.record_id, reason, &detail).await? {
                self.hand_back_to_live_attempt(job.record_id, reason, &detail)
                    .await?;
            }
            Ok::<_, Error>(())
        };
        match ended.await {
            Ok(()) => JobOutcome::Complete,
            Err(e) => JobOutcome::Fail {
                error: crate::runtime::JobError::new("refund_write_failed", e.to_string()),
            },
        }
    }

    /// Point a `submitted` record that rides no attempt at the one of its attempts that
    /// is still live, and tell the operator that its replacement was not made. The record
    /// can then be confirmed by that attempt, or have it replaced again.
    async fn hand_back_to_live_attempt(
        &self,
        record_id: Uuid,
        reason: RefundReason,
        detail: &serde_json::Value,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        attempt::lock_record_attempts_in_tx(&mut tx, record_id).await?;
        // At most one attempt of a record is in these states: a unique index sees to it.
        let live: Option<Uuid> = sqlx::query_scalar(
            "UPDATE cw_core.poe_record r SET current_attempt_id = a.id \
             FROM cw_core.chain_attempt a \
             WHERE r.id = $1 AND r.status = 'submitted' AND r.current_attempt_id IS NULL \
               AND a.record_id = r.id AND a.status IN ('recorded', 'broadcast', 'stuck') \
             RETURNING a.id",
        )
        .bind(record_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(attempt_id) = live else {
            tx.rollback().await?;
            return Ok(());
        };
        tracing::warn!(
            attempt_id = %attempt_id,
            record_id = %record_id,
            reason = reason.as_str(),
            detail = %detail,
            "a transaction could not be replaced; it stays live"
        );
        crate::events::append_subject_event(
            &mut *tx,
            crate::chain::confirm::CHAIN_ATTEMPT_SUBJECT_KIND,
            &attempt_id.to_string(),
            crate::chain::confirm::REPLACEMENT_FAILED_EVENT,
            &serde_json::json!({ "reason": reason.as_str(), "detail": detail }),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// Refund a record that has waited [`WALLET_WAIT_LIMIT`] for a wallet, returning
/// whether it was refunded.
///
/// Only a `submitting` record all of whose attempts are dead waits: nothing of it is on
/// chain. The wait starts over when an attempt of it dies, since the record was riding
/// that attempt until then. A cancelling replacement's record is `submitted`, so it is
/// never refunded here: its original can still confirm.
///
/// The record row stays locked from the check to the refund. A concurrent submit's
/// generation claim blocks on it, so it runs either BEFORE (the record then rides an
/// attempt, and nothing is refunded) or AFTER (the claim's guard fails, and no
/// transaction is recorded for a refunded record).
pub(crate) async fn refund_if_waited_out(pool: &sqlx::PgPool, record_id: Uuid) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let waited_out: Option<bool> = sqlx::query_scalar(
        "SELECT r.status = 'submitting' AND r.current_attempt_id IS NULL \
                AND greatest(r.created_at, (SELECT max(a.updated_at) FROM cw_core.chain_attempt a \
                                            WHERE a.record_id = r.id)) \
                    < now() - make_interval(secs => $2) \
         FROM cw_core.poe_record r WHERE r.id = $1 FOR UPDATE OF r",
    )
    .bind(record_id)
    .bind(WALLET_WAIT_LIMIT.as_secs_f64())
    .fetch_optional(&mut *tx)
    .await?;
    if waited_out != Some(true) {
        tx.rollback().await?;
        return Ok(false);
    }

    let detail = serde_json::json!({
        "detail": "no wallet could take the publish in time",
        "cause": "no_wallet_ready",
    });
    let refunded = crate::chain::confirm::record_permanent_failure_in_tx(
        &mut tx,
        record_id,
        RefundReason::TxBuildFailed,
        &detail,
    )
    .await?;
    if refunded {
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(refunded)
}

/// The refund-intent detail for an over-budget record.
fn byte_budget_detail(size: u64, max: u64) -> serde_json::Value {
    serde_json::json!({ "size": size, "max": max })
}

/// The result of one submit attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// The network accepted the transaction; the record is now `submitted`.
    Submitted {
        /// The accepted transaction id.
        tx_hash: [u8; 32],
        /// The wallet inputs the transaction spent (one or more; a replacement
        /// spends the forced inputs too).
        spent_inputs: Vec<UtxoRef>,
        /// The fee the transaction paid, if it could be extracted.
        fee_lovelace: Option<u64>,
    },
    /// The attempt could not complete; the classified reason drives the handler's
    /// outcome.
    Failed {
        /// The classified failure.
        error: SubmitError,
    },
    /// The record was no longer submittable (already terminal, or already
    /// submitted by a racing path), so this attempt has nothing to do. The job is
    /// complete without a state transition.
    AlreadyResolved,
    /// The attempt is durably recorded but its broadcast failed transiently or
    /// ambiguously (a provider 5xx/429, a transport error, an id-mismatch anomaly):
    /// the body may have reached a node, so the recorded attempt stays in-flight and
    /// is NEVER refunded here. The job retries the re-broadcast; once its attempts
    /// are exhausted, the recorded attempt persists for the confirm authority and the
    /// operator-reconcile path. This is the durability the no-TTL model relies on: a
    /// recorded spend is never abandoned without a settlement-deep conflicting spend.
    RecordedInFlight,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submit_policy_is_a_standard_five_attempt_queue() {
        let policy = submit_policy();
        assert_eq!(policy.queue, SUBMIT_QUEUE);
        assert_eq!(
            policy.policy,
            crate::runtime::policy::QueuePolicyKind::Standard
        );
        assert_eq!(policy.max_attempts, SUBMIT_MAX_ATTEMPTS);
        assert!(matches!(
            policy.backoff,
            Backoff::Fixed {
                base_secs: SUBMIT_BACKOFF_SECS
            }
        ));
    }

    #[test]
    fn submit_job_omits_replacement_fields_for_a_first_submit() {
        let job = SubmitJob {
            request_id: "req-1".to_string(),
            record_id: Uuid::now_v7(),
            replacement_for: None,
            forced_inputs: Vec::new(),
        };
        let json = serde_json::to_string(&job).expect("serialise");
        // A first submit's payload carries neither replacement field.
        assert!(!json.contains("replacement_for"));
        assert!(!json.contains("forced_inputs"));
        let back: SubmitJob = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back, job);
    }

    #[test]
    fn submit_job_round_trips_a_cancelling_replacement() {
        let job = SubmitJob {
            request_id: "req-2".to_string(),
            record_id: Uuid::now_v7(),
            replacement_for: Some("ab".repeat(32)),
            forced_inputs: vec![ForcedInput {
                tx_hash: "cd".repeat(32),
                index: 1,
                lovelace: 6_000_000,
            }],
        };
        let json = serde_json::to_string(&job).expect("serialise");
        let back: SubmitJob = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back, job);
    }
}
