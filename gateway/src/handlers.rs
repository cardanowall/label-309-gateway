//! Binary-side handler adapters.
//!
//! Two pieces of wiring live here rather than in the engine library because they
//! only make sense once a concrete provider is chosen at deploy time:
//!
//! - [`GatewaySubmitter`] adapts a [`ChainGateway`] into the narrower
//!   [`Submitter`] seam the wallet replenisher builds against, so the replenish
//!   split transaction is submitted through the very same provider the publish
//!   path submits through (one network endpoint, one credential, one failover
//!   policy), instead of needing a second submission client.
//! - [`LeaseReaperHandler`] turns the engine's expired-lease reclaim function
//!   into a scheduled job so stale submit leases are returned to the available
//!   pool on a cadence rather than only when a caller happens to invoke the
//!   reaper.

use std::sync::Arc;

use gateway_core::chain::gateway::{is_deterministic_node_reject, ChainGateway};
use gateway_core::runtime::{JobContext, JobError, JobHandler, JobOutcome};
use gateway_core::wallet::submitter::{SubmitOutcome, Submitter};
use gateway_core::wallet::utxo::reap_expired_leases;
use gateway_core::Error;

/// Adapts a [`ChainGateway`] into a [`Submitter`].
///
/// The wallet replenisher submits its split transaction through a [`Submitter`];
/// the publish path submits through a [`ChainGateway`]. Both go to the same
/// provider, so rather than maintain two submission clients this wraps the
/// gateway and forwards [`Submitter::submit`] to [`ChainGateway::submit_tx`].
///
/// The two seams differ only in how they report a failure. The gateway
/// returns a flat error; the [`Submitter`] contract distinguishes a definitive
/// rejection (a node refused the bytes, and nobody else was given them) from an
/// ambiguous outcome (somebody may have them), and from bytes that nobody took because every
/// provider was over its rate. A transport error cannot prove that the
/// transaction never reached a mempool, so it is mapped to the conservative
/// [`SubmitOutcome::Ambiguous`]: never release a lease on a maybe.
pub struct GatewaySubmitter<G> {
    gateway: Arc<G>,
}

impl<G> GatewaySubmitter<G> {
    /// Wrap a shared gateway as a submitter.
    #[must_use]
    pub fn new(gateway: Arc<G>) -> Self {
        Self { gateway }
    }
}

impl<G: ChainGateway> Submitter for GatewaySubmitter<G> {
    async fn submit(
        &self,
        signed_tx: &[u8],
        tx_hash: [u8; 32],
    ) -> gateway_core::Result<SubmitOutcome> {
        match self.gateway.submit_tx(signed_tx).await {
            Ok(accepted) => {
                // The builder-computed id is the authority for the local apply
                // step; the node's echoed id only cross-checks it. A mismatch is
                // ambiguous, not a clean acceptance, so the holder re-queries.
                if accepted == tx_hash {
                    Ok(SubmitOutcome::Accepted { tx_hash })
                } else {
                    Ok(SubmitOutcome::Ambiguous {
                        detail: "provider echoed a different transaction id than the builder \
                                 computed; the on-chain outcome is unknown"
                            .to_string(),
                    })
                }
            }
            Err(err) if is_deterministic_node_reject(&err) => Ok(SubmitOutcome::Rejected {
                reason: err.to_string(),
            }),
            Err(err @ Error::ChainRateLimitStorm { .. }) => Ok(SubmitOutcome::NotTaken {
                detail: err.to_string(),
            }),
            // A transport/provider error cannot prove the input was not consumed,
            // so the lease holder must re-query rather than release blindly.
            Err(err) => Ok(SubmitOutcome::Ambiguous {
                detail: format!("submit through chain gateway failed: {err}"),
            }),
        }
    }
}

/// The scheduled job that reclaims expired submit leases.
///
/// One pass returns every UTxO whose submit lease lapsed to the available pool so
/// a builder that died mid-submit does not strand its canonical UTxO. The pass is
/// idempotent (a lease that is no longer expired is left alone), so the runtime's
/// at-least-once delivery is harmless.
pub struct LeaseReaperHandler {
    pool: sqlx::PgPool,
}

impl LeaseReaperHandler {
    /// Build a reaper handler against a pool.
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

impl JobHandler for LeaseReaperHandler {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        match reap_expired_leases(&self.pool).await {
            Ok(reaped) => {
                if reaped > 0 {
                    tracing::info!(reaped, "reclaimed expired submit leases");
                }
                JobOutcome::Complete
            }
            Err(e) => {
                tracing::warn!(error = %e, "lease reaper pass failed");
                JobOutcome::Fail {
                    error: JobError::new("lease_reaper_failed", e.to_string()),
                }
            }
        }
    }
}

/// The queue the lease reaper runs on, re-exported from the engine so the
/// schedule and policy registration name a single constant.
pub use gateway_core::wallet::utxo::LEASE_REAPER_QUEUE;

/// A schedule that fires the lease reaper every 30 seconds. The lease lifetime is
/// the real bound on how long a stale UTxO is held; a sub-minute cadence just
/// decides how promptly an expired lease is noticed.
#[must_use]
pub fn lease_reaper_schedule() -> gateway_core::runtime::scheduler::CronSchedule {
    gateway_core::runtime::scheduler::CronSchedule::new(
        "*/30 * * * * *",
        LEASE_REAPER_QUEUE,
        serde_json::Value::Null,
    )
}

#[cfg(test)]
mod tests {
    use gateway_core::chain::gateway::{
        chain_error, BlockInfo, ChainErrorClass, ChainTip, Label309Page, TxCborMap,
        TxConfirmationMap,
    };

    use super::*;

    /// A gateway whose submit always fails with the given error, or finds every provider
    /// over its rate; the read methods are never reached by [`GatewaySubmitter`].
    struct RejectingGateway {
        error_class: Option<ChainErrorClass>,
    }

    impl ChainGateway for RejectingGateway {
        async fn submit_tx(&self, _signed_tx: &[u8]) -> gateway_core::Result<[u8; 32]> {
            Err(match self.error_class {
                Some(class) => chain_error(class, "node rejected the body"),
                None => Error::ChainRateLimitStorm {
                    cooldown_until: chrono::Utc::now(),
                },
            })
        }
        async fn get_tx_confirmations(
            &self,
            _h: &[[u8; 32]],
        ) -> gateway_core::Result<TxConfirmationMap> {
            Ok(TxConfirmationMap::new())
        }
        async fn get_block_info(&self, _b: u64) -> gateway_core::Result<BlockInfo> {
            unreachable!("nothing here reads a block")
        }
        async fn get_tip(&self) -> gateway_core::Result<ChainTip> {
            Ok(ChainTip {
                block_height: 0,
                epoch: None,
            })
        }
        async fn fetch_tx_cbor_by_hashes(
            &self,
            _h: &[[u8; 32]],
        ) -> gateway_core::Result<TxCborMap> {
            Ok(TxCborMap::new())
        }
        async fn fetch_label309_page(
            &self,
            _after: u64,
            _up_to: u64,
            _max_records: usize,
        ) -> gateway_core::Result<Label309Page> {
            unreachable!("nothing here scans the chain")
        }
    }

    /// A node's refusal proves the split dead only when nobody else may have the bytes.
    #[tokio::test]
    async fn only_a_refusal_of_the_single_contact_is_a_rejection() {
        let after_another = ChainErrorClass::NodeRejectAfterAmbiguousBroadcast { status: 400 };
        for (error_class, expected) in [
            (
                Some(ChainErrorClass::NodeReject { status: 400 }),
                "Rejected",
            ),
            (Some(after_another), "Ambiguous"),
            (Some(ChainErrorClass::Http { status: 503 }), "Ambiguous"),
            (Some(ChainErrorClass::Transport), "Ambiguous"),
            (None, "NotTaken"),
        ] {
            let submitter = GatewaySubmitter::new(Arc::new(RejectingGateway { error_class }));
            let outcome = submitter
                .submit(&[0x84, 0xa0], [0x11; 32])
                .await
                .expect("the adapter reports an outcome, not an error");
            let came_out_as = match outcome {
                SubmitOutcome::Accepted { .. } => "Accepted",
                SubmitOutcome::Rejected { .. } => "Rejected",
                SubmitOutcome::NotTaken { .. } => "NotTaken",
                SubmitOutcome::Ambiguous { .. } => "Ambiguous",
            };
            assert_eq!(came_out_as, expected, "{error_class:?}");
        }
    }
}
