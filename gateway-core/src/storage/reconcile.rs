//! The recovery of interrupted upload attempts.
//!
//! A paid upload reserves a `storage_upload_attempt` row (the USD hold + the
//! believed winc charge) BEFORE the provider is paid, and settles it with a
//! compare-and-set on `state` once the provider answers. If the live handler dies
//! between the reservation and the settlement, or returns an ambiguous transport
//! failure (the POST may have been accepted before the connection dropped), the
//! attempt is left `reserved` with a persisted signed envelope and a durable staged
//! file. The recovery owns every such attempt and converges it to a terminal state.
//!
//! # The sweep and the passes
//!
//! [`AttemptSweepHandler`] looks once a minute for the attempts that are due and gives each
//! a job of its own, which [`AttemptRecoveryHandler`] runs. A send has no time limit, so one
//! large file must not keep the others waiting. An attempt is due when
//!
//!   - the [`PostLease`] on it has lapsed, so whoever was sending it is gone,
//!   - a send was put off and its wait is over, or
//!   - nobody has taken the lease yet and the attempt is older than the horizon. The handler
//!     takes it moments after it reserves, so past the horizon it is gone.
//!
//! # The decision
//!
//! A pass asks the provider whether the data item landed
//! ([`crate::storage::StorageBackend::lookup_data_item`]) and, only when it matters,
//! whether the durable staged file still exists:
//!
//!   - **`Present`** (the bytes are stored): commit the reservation under the CAS.
//!     No re-POST, so no lease is taken; the staged file is not needed.
//!   - **`Absent`**, the content is here and has been sent fewer than [`MAX_SENDS`] times:
//!     take the lease and send the byte-identical reconstruction (no re-sign, streamed),
//!     then commit once it is stored. After a send that says nothing against the content the
//!     attempt is due again later, each time after a longer wait.
//!   - **`Absent`** otherwise: release the hold, refund the believed winc, and tell the
//!     client by a `storage.upload.failed` event. Nothing is re-signed without the original
//!     content.
//!   - **`Unavailable`** (nobody knows): leave the attempt `reserved`, with the hold and the
//!     content in place, for the next sweep. This never ends by itself: the provider may
//!     hold the bytes, and only an operator can decide not to wait
//!     ([`crate::storage::close_unsettled`]).
//!
//! An attempt a configured number of passes left unsettled raises a
//! `storage.attempt.stuck` alert, so an operator sees a persistently-down provider rather
//! than a silently held hold.
//!
//! Every settlement is the same single-winner compare-and-set the live handler
//! uses, so a pass and the live handler can never both settle one attempt; and
//! every send is fenced by the same lease, so no two of them can send one data item at
//! once. The user's USD ledger is single-settlement by
//! construction, so even a provider that, in a crash tail, charged twice for one
//! byte-identical POST charges the USER exactly once; the duplicate provider cost
//! lands only on the operator's winc rail, where the credit reconcile loop measures
//! it against the actual provider balance and self-corrects.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::runtime::enqueue::{enqueue_dedupe, EnqueueOptions};
use crate::runtime::policy::QueuePolicy;
use crate::runtime::{Backoff, JobContext, JobError, JobHandler, JobOutcome};
use crate::storage::attempt::{commit_attempt, ReleaseReason, SettleOutcome};
use crate::storage::backend::{DataItemStatus, StorageBackend, StorageError, StorageReceipt};
use crate::storage::funding::{resolve_committed_upload, AuthorizedFunding};
use crate::storage::send::{PostLease, Sent};
use crate::storage::staging::is_own_content;
use crate::wallet::keyring::UnlockedKeyring;
use crate::{Error, Result};

/// The operator-facing event raised when an attempt stays `reserved` for a configured number
/// of passes. It rides the funding-source subject (the same operator-facing channel the
/// credit-reconcile signals use), and is logged.
pub const ATTEMPT_STUCK_EVENT: &str = "storage.attempt.stuck";

/// The queue of the sweep that finds the attempts to recover.
pub const ATTEMPT_SWEEP_QUEUE: &str = "storage_attempt_reconcile";

/// The queue of the recovery passes, a job for each attempt.
pub const ATTEMPT_RECOVERY_QUEUE: &str = "storage_attempt_recovery";

/// The default sweep cadence: every minute.
pub const DEFAULT_ATTEMPT_SWEEP_SCHEDULE: &str = "0 * * * * *";

/// How many times the content of an upload is sent before it is given up on. With the waits
/// between them the sends span some four hours.
pub const MAX_SENDS: i32 = 10;

/// What a recovery pass made of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// The provider held the bytes already, and the attempt is committed.
    Committed,
    /// The content was sent again and stored, and the attempt is committed.
    Resent,
    /// The attempt was released, and the client told.
    Released(ReleaseReason),
    /// Nothing could be settled. The attempt stays `reserved` for a later pass.
    Unsettled,
    /// Someone else settled the attempt or is sending its content.
    NotOurs,
}

/// Find the attempts that are due for a recovery pass, oldest first.
///
/// All times are compared in the database, on the clock that wrote them. The partial index
/// on `created_at WHERE state='reserved'` serves this scan.
pub async fn due_attempts(pool: &sqlx::PgPool, horizon: Duration) -> Result<Vec<Uuid>> {
    let due = sqlx::query_scalar(
        "SELECT id FROM cw_core.storage_upload_attempt \
         WHERE state = 'reserved' \
           AND coalesce(upload_claim_expires_at, next_send_at, \
                        created_at + make_interval(secs => $1)) <= now() \
         ORDER BY created_at",
    )
    .bind(horizon.as_secs_f64())
    .fetch_all(pool)
    .await?;
    Ok(due)
}

/// The payload of a recovery job.
#[derive(Debug, Serialize, Deserialize)]
struct RecoverAttempt {
    attempt_id: Uuid,
}

/// The cron handler that gives every due attempt a recovery job.
pub struct AttemptSweepHandler {
    pool: sqlx::PgPool,
    /// How long an attempt that has not been sent yet is left to its handler, which still has
    /// to take the lease on sending.
    horizon: Duration,
}

impl AttemptSweepHandler {
    /// Build the sweep handler.
    #[must_use]
    pub fn new(pool: sqlx::PgPool, horizon: Duration) -> Self {
        Self { pool, horizon }
    }

    async fn enqueue_due(&self) -> Result<()> {
        for attempt_id in due_attempts(&self.pool, self.horizon).await? {
            // An attempt whose job is still waiting or running needs no second one.
            let opts = EnqueueOptions {
                singleton_key: Some(attempt_id.to_string()),
                ..EnqueueOptions::default()
            };
            let payload = RecoverAttempt { attempt_id };
            enqueue_dedupe(&self.pool, ATTEMPT_RECOVERY_QUEUE, &payload, opts).await?;
        }
        Ok(())
    }
}

impl JobHandler for AttemptSweepHandler {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        match self.enqueue_due().await {
            Ok(()) => JobOutcome::Complete,
            Err(e) => {
                tracing::warn!(error = %e, "the search for interrupted uploads failed");
                JobOutcome::Fail {
                    error: JobError::new("storage_attempt_sweep_failed", e.to_string()),
                }
            }
        }
    }
}

/// A `reserved` attempt as a recovery pass reads it, with the once-signed item.
struct UnsettledAttempt {
    id: Uuid,
    funding_source_id: Uuid,
    backend: String,
    sends: i32,
    /// The process that was sending the content is gone without having said how it ended.
    interrupted: bool,
    envelope: ans104::SignedEnvelope,
    staged_path: PathBuf,
}

/// The columns behind [`UnsettledAttempt`]. Every `reserved` attempt has them.
#[derive(sqlx::FromRow)]
struct UnsettledRow {
    funding_source_id: Uuid,
    backend: String,
    sends: i32,
    interrupted: bool,
    data_item_id: String,
    data_item_signature: Vec<u8>,
    data_item_anchor: Option<Vec<u8>>,
    data_item_tag_bytes: Vec<u8>,
    staged_path: String,
}

impl UnsettledAttempt {
    /// Load an attempt, or `None` when it is settled or not due any more: the sweep that
    /// asked for this pass may have seen the attempt before the last one put it off.
    async fn load(pool: &sqlx::PgPool, id: Uuid) -> Result<Option<Self>> {
        let row: Option<UnsettledRow> = sqlx::query_as(
            "SELECT funding_source_id, backend, sends, \
                    sends > 0 AND upload_claim_token IS NOT NULL AS interrupted, \
                    data_item_id, data_item_signature, data_item_anchor, data_item_tag_bytes, \
                    staged_path \
             FROM cw_core.storage_upload_attempt \
             WHERE id = $1 AND state = 'reserved' \
               AND (next_send_at IS NULL OR next_send_at <= now())",
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        // The signature and the tag block are taken as they were signed, so the item sent
        // is byte for byte the one the id belongs to.
        let item_id = ans104::base64url::decode(&row.data_item_id)
            .map_err(|e| Error::Config(format!("persisted data-item id is not base64url: {e}")))?;
        let envelope = ans104::SignedEnvelope {
            signature_type: ans104::SIGNATURE_TYPE_ARWEAVE,
            signature: row.data_item_signature,
            id: digest(&item_id, "data-item id")?,
            id_b64url: row.data_item_id,
            target: None,
            anchor: row
                .data_item_anchor
                .map(|anchor| digest(&anchor, "anchor"))
                .transpose()?,
            tag_bytes: row.data_item_tag_bytes,
        };
        Ok(Some(Self {
            id,
            funding_source_id: row.funding_source_id,
            backend: row.backend,
            sends: row.sends,
            interrupted: row.interrupted,
            envelope,
            staged_path: row.staged_path.into(),
        }))
    }
}

fn digest(bytes: &[u8], what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| Error::Config(format!("persisted {what} is not 32 bytes")))
}

/// Runs the recovery passes.
///
/// It owns the upload backend it asks for the status of an item and sends through, and the
/// unlocked keyring it resolves the owner key from. Every settlement is idempotent on the
/// attempt id, so the at-least-once delivery the runtime guarantees is harmless.
pub struct AttemptRecoveryHandler<B: StorageBackend + ?Sized> {
    pool: sqlx::PgPool,
    backend: Arc<B>,
    keyring: Arc<UnlockedKeyring>,
    lease_ttl: Duration,
    stuck_passes: u32,
}

impl<B: StorageBackend + ?Sized> AttemptRecoveryHandler<B> {
    /// Build the handler. `lease_ttl` is how long the lease on sending lasts unless renewed,
    /// and `stuck_passes` how many passes may leave an attempt unsettled before
    /// `storage.attempt.stuck` alerts.
    pub fn new(
        pool: sqlx::PgPool,
        backend: Arc<B>,
        keyring: Arc<UnlockedKeyring>,
        lease_ttl: Duration,
        stuck_passes: u32,
    ) -> Self {
        Self {
            pool,
            backend,
            keyring,
            lease_ttl,
            stuck_passes,
        }
    }

    /// Run one pass over an attempt.
    pub async fn recover(&self, attempt_id: Uuid) -> Result<Recovery> {
        let Some(attempt) = UnsettledAttempt::load(&self.pool, attempt_id).await? else {
            return Ok(Recovery::NotOurs);
        };
        // The content goes nowhere but where the upload was made to, and only that backend
        // knows whether it is stored.
        if attempt.backend != self.backend.name() {
            tracing::warn!(attempt_id = %attempt.id, backend = attempt.backend, "an interrupted upload belongs to another storage backend than the configured one");
            return self.leave_unsettled(&attempt).await;
        }
        // Settle by the pinned funding source id with no entitlement re-check: the
        // charge was authorized at reserve time, so a grant revoked or the source set
        // draining afterwards must not strand the in-flight upload.
        let funding =
            resolve_committed_upload(&self.pool, attempt.funding_source_id, &attempt.backend)
                .await?;
        let Some(funding) = funding else {
            return self.leave_unsettled(&attempt).await;
        };
        let item_id = &attempt.envelope.id_b64url;
        match self.backend.lookup_data_item(&funding, item_id).await {
            Ok(DataItemStatus::Present) => self.commit_stored(&attempt).await,
            Ok(DataItemStatus::Absent) => self.send_again(&attempt, &funding).await,
            // Never read as absent: that would return the money for bytes the provider may
            // hold.
            Ok(DataItemStatus::Unavailable) | Err(_) => self.leave_unsettled(&attempt).await,
        }
    }

    /// Commit an attempt whose bytes the provider already holds.
    async fn commit_stored(&self, attempt: &UnsettledAttempt) -> Result<Recovery> {
        let item_id = &attempt.envelope.id_b64url;
        let receipt = StorageReceipt {
            uri: format!("ar://{item_id}"),
            data_item_id: item_id.clone(),
            raw_receipt: serde_json::json!({ "recovered": true, "source": "lookup" }),
            root_tx_id: None,
            winc: None,
        };
        match commit_attempt(&self.pool, attempt.id, &receipt, None).await? {
            SettleOutcome::Settled { .. } => {
                self.discard_content(attempt).await;
                Ok(Recovery::Committed)
            }
            SettleOutcome::AlreadySettled => Ok(Recovery::NotOurs),
        }
    }

    /// Send the content the provider does not hold, or give the attempt up when that cannot
    /// or should not be done again.
    async fn send_again(
        &self,
        attempt: &UnsettledAttempt,
        funding: &AuthorizedFunding,
    ) -> Result<Recovery> {
        // Claim the right to send before judging the content. Its holder may be moving the
        // file into place right now, so without the claim an absent file proves nothing.
        let Some(lease) = PostLease::claim(&self.pool, attempt.id, self.lease_ttl).await? else {
            return Ok(Recovery::NotOurs);
        };
        // The provider may have been told everything and still be putting the item together,
        // which it does not count as holding it. So this send gets the wait of any other that
        // ended without a clear answer, before it is repeated or given up on.
        if attempt.interrupted {
            let error = StorageError::Unavailable("the send was interrupted".into());
            lease.put_off(&error).await?;
            return self.leave_unsettled(attempt).await;
        }
        match tokio::fs::try_exists(&attempt.staged_path).await {
            Ok(true) => {}
            Ok(false) => {
                let reason = ReleaseReason::UnrecoverableStagedContentLost;
                return self.give_up(attempt, lease, reason).await;
            }
            // Not being able to look is no proof that the content is lost.
            Err(e) => {
                tracing::warn!(attempt_id = %attempt.id, error = %e, "the content of an interrupted upload could not be looked at");
                lease.release().await?;
                return self.leave_unsettled(attempt).await;
            }
        }
        if attempt.sends >= MAX_SENDS {
            return self
                .give_up(attempt, lease, ReleaseReason::SendsExhausted)
                .await;
        }
        // The owner key the byte-identical reconstruction prepends. An instance that does not
        // hold the funding key cannot send, which says nothing against the content.
        let Some(signer) = self.keyring.arweave_signer_for(funding) else {
            tracing::warn!(attempt_id = %attempt.id, "this instance does not hold the key an interrupted upload was signed with");
            lease.release().await?;
            return self.leave_unsettled(attempt).await;
        };

        let sent = lease
            .send(
                &*self.backend,
                funding,
                &attempt.envelope,
                &signer.owner(),
                &attempt.staged_path,
            )
            .await?;
        match sent {
            Sent::Committed { .. } => {
                self.discard_content(attempt).await;
                Ok(Recovery::Resent)
            }
            Sent::TakenOver => Ok(Recovery::NotOurs),
            // The content may have been accepted, or this instance could not send it at all.
            // Neither says anything against it.
            Sent::Failed(
                e @ (StorageError::Unavailable(_)
                | StorageError::Io(_)
                | StorageError::Misconfigured(_)),
            ) => {
                tracing::warn!(attempt_id = %attempt.id, error = %e, "an interrupted upload could not be sent again");
                lease.put_off(&e).await?;
                self.leave_unsettled(attempt).await
            }
            Sent::Failed(
                e @ (StorageError::Rejected(_)
                | StorageError::InsufficientCredit
                | StorageError::Build(_)),
            ) => {
                tracing::warn!(attempt_id = %attempt.id, error = %e, "an interrupted upload was refused");
                self.give_up(attempt, lease, ReleaseReason::ProviderRejected)
                    .await
            }
        }
    }

    async fn give_up(
        &self,
        attempt: &UnsettledAttempt,
        lease: PostLease,
        reason: ReleaseReason,
    ) -> Result<Recovery> {
        if !lease.give_up_and_tell(reason).await? {
            return Ok(Recovery::NotOurs);
        }
        tracing::warn!(attempt_id = %attempt.id, reason = reason.as_str(), "an interrupted upload was given up on");
        // A session that lent the file may be open again for its client to complete. If it is
        // not, its janitor deletes the file.
        if is_own_content(&attempt.staged_path, attempt.id) {
            self.discard_content(attempt).await;
        }
        Ok(Recovery::Released(reason))
    }

    /// Delete the content of a settled attempt. The staging janitor deletes what stays behind.
    async fn discard_content(&self, attempt: &UnsettledAttempt) {
        let _ = crate::storage::delete_durable(&attempt.staged_path).await;
    }

    /// Count a pass that settled nothing, and tell the operator when that has gone on for the
    /// configured number of them.
    async fn leave_unsettled(&self, attempt: &UnsettledAttempt) -> Result<Recovery> {
        let mut tx = self.pool.begin().await?;
        let counted: Option<(i32, i32, Option<String>)> = sqlx::query_as(
            "UPDATE cw_core.storage_upload_attempt \
                SET unresolved_passes = unresolved_passes + 1 \
              WHERE id = $1 AND state = 'reserved' \
              RETURNING unresolved_passes, sends, last_error",
        )
        .bind(attempt.id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((passes, sends, last_error)) = counted else {
            return Ok(Recovery::NotOurs);
        };
        if i64::from(passes) == i64::from(self.stuck_passes) {
            tracing::warn!(
                attempt_id = %attempt.id,
                passes,
                sends,
                last_error,
                "an interrupted upload is still not settled"
            );
            crate::events::append_subject_event(
                &mut tx,
                crate::storage::credit::FUNDING_SOURCE_SUBJECT_KIND,
                &attempt.funding_source_id.to_string(),
                ATTEMPT_STUCK_EVENT,
                &serde_json::json!({
                    "attempt_id": attempt.id,
                    "funding_source_id": attempt.funding_source_id,
                    "backend": attempt.backend,
                    "data_item_id": attempt.envelope.id_b64url,
                    "unresolved_passes": passes,
                    "sends": sends,
                    "last_error": last_error,
                }),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(Recovery::Unsettled)
    }
}

impl<B: StorageBackend + ?Sized + 'static> JobHandler for AttemptRecoveryHandler<B> {
    async fn handle(&self, ctx: JobContext) -> JobOutcome {
        let failed = |e: String| JobOutcome::Fail {
            error: JobError::new("storage_attempt_recovery_failed", e),
        };
        let attempt_id = match serde_json::from_value(ctx.payload) {
            Ok(RecoverAttempt { attempt_id }) => attempt_id,
            Err(e) => return failed(e.to_string()),
        };
        match self.recover(attempt_id).await {
            Ok(outcome) => {
                tracing::info!(%attempt_id, ?outcome, "recovery pass over an interrupted upload");
                JobOutcome::Complete
            }
            Err(e) => {
                tracing::warn!(%attempt_id, error = %e, "a recovery pass over an interrupted upload failed");
                failed(e.to_string())
            }
        }
    }

    /// The backend gives up on a send that makes no progress. One that does may take hours.
    fn time_limit(&self) -> Duration {
        Duration::from_secs(24 * 60 * 60)
    }
}

/// The policy of the sweep queue: at most one search at a time across the deployment.
#[must_use]
pub fn attempt_sweep_policy() -> QueuePolicy {
    QueuePolicy::singleton_loop(
        ATTEMPT_SWEEP_QUEUE,
        3,
        Backoff::Fixed { base_secs: 30 },
        // The search is a query and a few inserts.
        60,
    )
}

/// The policy of the recovery queue: four attempts at a time.
#[must_use]
pub fn attempt_recovery_policy() -> QueuePolicy {
    QueuePolicy::standard(
        ATTEMPT_RECOVERY_QUEUE,
        // The next sweep gives an attempt whose pass failed a new job.
        1,
        Backoff::Fixed { base_secs: 30 },
        // The runtime renews this for as long as a pass runs.
        120,
        4,
    )
}

/// The schedule that fires the sweep on the given cadence. The scheduler's `cron_tick` gate
/// ensures exactly one replica enqueues each occurrence.
#[must_use]
pub fn attempt_sweep_schedule(cron: impl Into<String>) -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new(
        cron.into(),
        ATTEMPT_SWEEP_QUEUE,
        serde_json::Value::Null,
    )
}
