//! The recovery sweep over chain attempts that have not landed.
//!
//! The submission pipeline records a `chain_attempt` row (`status='recorded'`)
//! BEFORE it broadcasts, so a crashed or never-delivered broadcast can be sent
//! again from durable bytes rather than lost. The submit job that owns the attempt
//! tries for a few minutes and is done, and the confirm authority only watches the
//! chain. This sweep does the rest of the sending, so that no attempt is left to
//! chance:
//!
//! - a `recorded` attempt, whose transaction no node is known to have taken (a
//!   provider 429 storm, a transport error, a crash before the broadcast), is sent
//!   again until a node takes it;
//! - a `broadcast` or `stuck` one, which a node took, is sent again now and then
//!   until it lands. Mempools forget transactions (a restart, a rollback, a full
//!   pool), and nobody else would tell them.
//!
//! It also owns the record that no attempt or submit job sees to. One whose submit job
//! died on the last try (a crash, a database error) before a transaction was recorded has
//! nothing on chain, so it is given a new submit job, or refunded once it has waited out
//! [`crate::chain::submit::WALLET_WAIT_LIMIT`]. One that was to be replaced and never was
//! goes back to its original transaction.
//!
//! # Why the sweep never refunds an attempt on age
//!
//! A Proof-of-Existence transaction carries NO validity interval, so it can land
//! at any later block. The submit path classifies a transport failure, a malformed
//! provider response, or a 5xx/429 as AMBIGUOUS: the body may already have reached
//! a node and be sitting in a mempool, so it is never abandoned on age or absence
//! (only the refusal of its very first copy or a settlement-deep conflicting spend proves
//! death). So the sweep MUST NOT abandon an attempt, restore its inputs, or refund the
//! record on age — doing so would double-spend the restored inputs and double-pay the
//! account if the transaction later lands.
//!
//! # The horizons
//!
//! - **grace** — how long nothing must have happened to a `recorded` attempt before the
//!   sweep has it sent again. A submit job that is still trying is never raced: an attempt
//!   with a live job is left to it whatever its age.
//! - **resend** ([`RESEND_AFTER`]) — the same for an attempt a node has taken.
//! - Both grow with the age of the attempt, to at most [`RESEND_AT_LEAST_EVERY`]: what has
//!   not landed for hours is unlikely to for being sent once more, and each send takes the
//!   lock of its wallet and a request to the provider from those that can.
//! - **alert** — the horizon past which a still-`recorded` attempt raises a ONE-SHOT
//!   operator alert ([`CHAIN_RECOVER_STRANDED_EVENT`]) so a genuinely wedged record
//!   is never SILENTLY stuck. The alert is the operator's signal to resolve the
//!   record with a cancelling replacement ([`crate::chain::replace`]), which
//!   publishes it by another transaction on the stranded attempt's inputs. The
//!   alert NEVER moves money or inputs itself, and the sending goes on past it.
//!
//! # The terminal guarantee
//!
//! A stranded record always reaches a terminal state through a REAL proof, never an
//! age timer: it lands (confirm), or an operator (cued by the alert) has it replaced
//! by a transaction that lands. "Never infinite limbo" is delivered as
//! "never SILENT limbo": a wedged record is always either recovering or
//! operator-alerted, and every refund is gated on proof.
//!
//! The sweep is a few bounded, indexed queries with no per-tick external calls: it
//! enqueues submit jobs, refunds records that never got an attempt, and appends
//! operator alerts. The re-broadcast itself
//! happens on the submit queue, not here.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use uuid::Uuid;

use crate::chain::attempt::{AttemptInput, AttemptKind};
use crate::chain::confirm::CHAIN_ATTEMPT_SUBJECT_KIND;
use crate::chain::submit::{
    forced_inputs_from_attempt, refund_if_waited_out, SplitResumeJob, SubmitJob, SUBMIT_QUEUE,
};
use crate::runtime::enqueue::{enqueue, EnqueueOptions};
use crate::runtime::{Backoff, JobContext, JobHandler, JobOutcome};
use crate::Result;

/// The queue the chain-attempt recovery sweep runs on.
pub const CHAIN_RECOVER_QUEUE: &str = "cardano_recover";

/// The default sweep cadence: every minute. The grace and alert horizons (not the
/// cadence) bound how long a stranded attempt waits before the sweep acts on it; a
/// deployment overrides the cadence via the chain configuration.
pub const DEFAULT_CHAIN_RECOVER_SCHEDULE: &str = "0 * * * * *";

/// How long nothing must have happened to a `recorded` attempt (never on the wire)
/// before the sweep has it sent again. Set ABOVE the submit job's own retry window: the
/// job runs five attempts at the fixed 30s backoff (~2.5 minutes of broadcast retries),
/// so three minutes leaves margin for the last attempt to finish before the sweep adopts
/// the attempt.
pub const DEFAULT_RECOVER_GRACE: Duration = Duration::from_secs(180);

/// How long after the last send a transaction that a node took, and that has not landed,
/// is sent again. Many blocks, so one on its way to the chain is hardly ever sent twice;
/// yet several times over before it counts as stuck and an operator is asked to act.
pub const RESEND_AFTER: Duration = Duration::from_secs(10 * 60);

/// The longest a transaction that has not landed is left alone, however old it is.
pub const RESEND_AT_LEAST_EVERY: Duration = Duration::from_secs(60 * 60);

/// The horizon past which a still-stranded `recorded` attempt raises a one-shot
/// operator alert. Well beyond the grace and the mempool proof-of-death (two
/// hours), so a transaction that could still land via a recovered re-broadcast is
/// given ample time first; only an attempt that has resisted recovery for this long
/// is surfaced for operator resolution. The alert does NOT refund or restore
/// anything — it cues the operator to issue a cancelling replacement, which
/// terminalises through the existing settlement-deep-conflict proof.
pub const DEFAULT_RECOVER_ALERT_AFTER: Duration = Duration::from_secs(6 * 60 * 60);

/// The maximum number of stranded attempts processed per sweep pass.
pub const RECOVER_BATCH_LIMIT: i64 = 500;

/// The operator-facing reconcile alert raised on the attempt subject when a
/// `recorded` attempt has been stranded (never on the wire) past the alert horizon.
/// It is a queryable reconcile state, NOT a refund: the attempt's inputs stay
/// reserved and the transaction can still land. The operator resolution is to have it
/// replaced ([`crate::chain::replace`]). Mirrors the confirm loop's mempool presumed-dead alert for an attempt
/// that DID reach the wire.
pub const CHAIN_RECOVER_STRANDED_EVENT: &str = "chain.attempt.stranded";

/// The operator-facing alert raised on the operator subject when publishes have been
/// accepted and paid for but not sent for [`WAITING_ALERT_AFTER`]: no wallet can take
/// them, which most often means the wallets need funds. The records keep waiting, and
/// are refunded if nothing changes ([`crate::chain::submit::WALLET_WAIT_LIMIT`]).
pub const CHAIN_PUBLISH_WAITING_EVENT: &str = "chain.publish.waiting";

/// How long a publish may wait to be sent before the operator is alerted. Longer than
/// the change of a transaction takes to confirm, which frees a drained wallet by itself.
pub const WAITING_ALERT_AFTER: Duration = Duration::from_secs(10 * 60);

/// The sweep's tuning, read from config so a deployment can override the horizons
/// without a code change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainRecoverConfig {
    /// How long nothing must have happened to a `recorded` attempt (never on the wire)
    /// before the sweep has it sent again. Set above the submit job's retry window.
    pub grace: Duration,
    /// The horizon past which a still-stranded `recorded` attempt raises a one-shot
    /// operator alert.
    pub alert_after: Duration,
}

impl Default for ChainRecoverConfig {
    fn default() -> Self {
        Self {
            grace: DEFAULT_RECOVER_GRACE,
            alert_after: DEFAULT_RECOVER_ALERT_AFTER,
        }
    }
}

/// The aggregate result of one sweep pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainRecoverSummary {
    /// Stranded attempts and records for which a submit was re-enqueued this pass.
    pub re_enqueued: usize,
    /// Records with neither an attempt nor a submit job that were refunded this pass.
    pub refunded: usize,
    /// Stranded attempts that raised a one-shot operator alert this pass (past the
    /// alert horizon, not previously alerted in this process).
    pub alerted: usize,
}

/// An attempt whose transaction is to be sent again.
#[derive(sqlx::FromRow)]
struct UnlandedAttempt {
    id: Uuid,
    /// The record a publish/replacement serves; `None` for a split (which serves
    /// only its wallet and has no record).
    record_id: Option<Uuid>,
    kind: String,
    replaces_tx_hash: Option<Vec<u8>>,
    spent_inputs: serde_json::Value,
    request_id: Option<String>,
}

/// An attempt that has gone unsent past the alert horizon.
#[derive(sqlx::FromRow)]
struct StrandedAttempt {
    id: Uuid,
    record_id: Option<Uuid>,
    kind: String,
    wallet_id: Uuid,
    tx_hash: Vec<u8>,
}

/// An SQL condition: no submit job names `$id` under `$key`. The submit queue is bound
/// to `$queue`.
macro_rules! no_live_submit_job {
    ($key:literal, $id:literal, $queue:literal) => {
        concat!(
            "NOT EXISTS (SELECT 1 FROM cw_core.job j \
                         WHERE j.queue = ",
            $queue,
            " AND j.state IN ('available', 'running') AND j.payload->>'",
            $key,
            "' = ",
            $id,
            "::text)"
        )
    };
}

/// Give every record whose replacement never came back to its live original.
///
/// A handover ([`crate::chain::replace`]) takes the record off its original and leaves it
/// to the submit job that is to record the replacement. When that job dies first (it
/// waited out a busy wallet, a wallet without funds, a provider that was down), nobody
/// owns the record: the original can still land, but is neither sent again nor
/// replaceable, since a replacement appears to be on its way. A record has at most one
/// active attempt, so the one to return it to is never in question. A record with a
/// submit job is left to that job, and one whose original is being settled right now to the
/// next pass.
///
/// The operator is told of each.
async fn return_unreplaced(pool: &sqlx::PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    let returned: Vec<(Uuid, Uuid)> = sqlx::query_as(concat!(
        "WITH original AS ( \
            SELECT a.id, a.record_id FROM cw_core.chain_attempt a \
            JOIN cw_core.poe_record r ON r.id = a.record_id \
            WHERE a.status IN ('recorded', 'broadcast', 'stuck') \
              AND r.current_attempt_id IS NULL AND r.status IN ('submitting', 'submitted') \
              AND ",
        no_live_submit_job!("record_id", "r.id", "$1"),
        " FOR NO KEY UPDATE OF a SKIP LOCKED) \
         UPDATE cw_core.poe_record r SET current_attempt_id = original.id FROM original \
         WHERE r.id = original.record_id AND r.current_attempt_id IS NULL \
           AND r.status IN ('submitting', 'submitted') \
         RETURNING original.id, r.id",
    ))
    .bind(SUBMIT_QUEUE)
    .fetch_all(&mut *tx)
    .await?;
    for (attempt_id, record_id) in returned {
        tracing::warn!(
            attempt_id = %attempt_id,
            record_id = %record_id,
            "a replacement was never made; the transaction stays live"
        );
        crate::events::append_subject_event(
            &mut *tx,
            crate::chain::confirm::CHAIN_ATTEMPT_SUBJECT_KIND,
            &attempt_id.to_string(),
            crate::chain::confirm::REPLACEMENT_FAILED_EVENT,
            &serde_json::json!({ "reason": "replacement_never_made" }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Take up to `limit` attempts to send again: the active ones that are not on chain, that
/// no submit job is seeing to, and that nothing has happened to for `grace` (never on the
/// wire) or [`RESEND_AFTER`] (taken by a node), and for a tenth of their age, though never
/// for longer than [`RESEND_AT_LEAST_EVERY`]. One that serves a record is among them only
/// while the live record rides it; a split has no record and is included on its own state.
///
/// Taking an attempt counts as something happening to it. So the longest neglected come
/// first, and one that cannot be sent goes to the back instead of keeping the rest waiting.
async fn take_unlanded_attempts(
    pool: &sqlx::PgPool,
    grace: Duration,
    limit: i64,
) -> Result<Vec<UnlandedAttempt>> {
    let unlanded = sqlx::query_as(concat!(
        "WITH due AS ( \
            SELECT a.id, r.request_id \
            FROM cw_core.chain_attempt a \
            LEFT JOIN cw_core.poe_record r ON r.id = a.record_id \
            WHERE a.status IN ('recorded', 'broadcast', 'stuck') \
              AND a.block_height IS NULL \
              AND a.updated_at < now() - greatest( \
                    make_interval(secs => CASE a.status WHEN 'recorded' THEN $1 ELSE $2 END), \
                    least((now() - a.created_at) / 10, make_interval(secs => $5))) \
              AND ((r.current_attempt_id = a.id \
                    AND r.status IN ('submitting', 'submitted') AND ",
        no_live_submit_job!("record_id", "r.id", "$4"),
        ") OR (a.kind = 'split' AND ",
        no_live_submit_job!("split_attempt_id", "a.id", "$4"),
        ")) \
            ORDER BY a.updated_at \
            LIMIT $3 \
            FOR NO KEY UPDATE OF a SKIP LOCKED) \
         UPDATE cw_core.chain_attempt a SET updated_at = now() \
         FROM due WHERE a.id = due.id \
         RETURNING a.id, a.record_id, a.kind, a.replaces_tx_hash, a.spent_inputs, \
                   due.request_id",
    ))
    .bind(grace.as_secs_f64())
    .bind(RESEND_AFTER.as_secs_f64())
    .bind(limit)
    .bind(SUBMIT_QUEUE)
    .bind(RESEND_AT_LEAST_EVERY.as_secs_f64())
    .fetch_all(pool)
    .await?;
    Ok(unlanded)
}

/// The attempts that have stayed `recorded` past the alert horizon, whether or not one is
/// being sent again at the moment.
async fn stranded_attempts(
    pool: &sqlx::PgPool,
    alert_after: Duration,
    limit: i64,
) -> Result<Vec<StrandedAttempt>> {
    let stranded = sqlx::query_as(
        "SELECT a.id, a.record_id, a.kind, a.wallet_id, a.tx_hash \
         FROM cw_core.chain_attempt a \
         LEFT JOIN cw_core.poe_record r ON r.id = a.record_id \
         WHERE a.status = 'recorded' \
           AND a.mempool_entered_at IS NULL \
           AND a.created_at < now() - make_interval(secs => $1) \
           AND (a.kind = 'split' \
                OR (r.current_attempt_id = a.id AND r.status IN ('submitting', 'submitted'))) \
         ORDER BY a.created_at \
         LIMIT $2",
    )
    .bind(alert_after.as_secs_f64())
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(stranded)
}

/// The records past the grace that wait to be sent with no submit job to send them, and
/// their request ids. One with an attempt that is not dead is not among them: that
/// attempt may land.
async fn jobless_records(
    pool: &sqlx::PgPool,
    grace: Duration,
    limit: i64,
) -> Result<Vec<(Uuid, Option<String>)>> {
    let records = sqlx::query_as(concat!(
        "SELECT r.id, r.request_id FROM cw_core.poe_record r \
         WHERE r.status = 'submitting' AND r.current_attempt_id IS NULL \
           AND r.created_at < now() - make_interval(secs => $1) \
           AND NOT EXISTS ( \
                 SELECT 1 FROM cw_core.chain_attempt a \
                 WHERE a.record_id = r.id AND a.status <> 'abandoned') \
           AND ",
        no_live_submit_job!("record_id", "r.id", "$2"),
        " ORDER BY r.created_at \
         LIMIT $3",
    ))
    .bind(grace.as_secs_f64())
    .bind(SUBMIT_QUEUE)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(records)
}

/// The chain-attempt recovery sweep handler.
///
/// Register it on the runtime against [`CHAIN_RECOVER_QUEUE`] with
/// [`chain_recover_policy`] and [`chain_recover_schedule`]. It owns its pool and the
/// two horizons; it takes no gateway (the re-broadcast happens on the submit queue)
/// and no keyring (it moves no chain bytes). Every action is idempotent
/// on the record id, so the runtime's at-least-once delivery is harmless.
///
/// The one-shot stranded-alert is deduped in memory on the handler. The sweep is a
/// singleton loop (one in-flight pass across the deployment), so the set never
/// races; a process restart re-alerts a still-stranded attempt once (which only
/// delays, never suppresses, the alert), and an attempt that resolves (lands,
/// terminalises, or is superseded by an operator replacement) leaves the stranded
/// scan and is dropped from the set. This keeps the alert bookkeeping off the
/// durable schema, matching the storage recovery sweep's stuck-alert counter.
pub struct ChainRecoverHandler {
    pool: sqlx::PgPool,
    config: ChainRecoverConfig,
    /// The attempts and operators already alerted this process, so an alert fires once
    /// rather than every pass.
    alerted: Mutex<HashSet<Uuid>>,
}

impl ChainRecoverHandler {
    /// Build a recovery sweep handler over a pool and the horizon config.
    #[must_use]
    pub fn new(pool: sqlx::PgPool, config: ChainRecoverConfig) -> Self {
        Self {
            pool,
            config,
            alerted: Mutex::new(HashSet::new()),
        }
    }

    /// Run one sweep pass and return its summary. Used by the handler and by integration
    /// tests that drive the sweep directly. A single attempt's error does not abort the
    /// pass: it is logged and the sweep moves on, so one bad attempt never starves the
    /// rest.
    pub async fn run_once(&self) -> Result<ChainRecoverSummary> {
        let mut summary = ChainRecoverSummary::default();
        return_unreplaced(&self.pool).await?;
        for attempt in
            take_unlanded_attempts(&self.pool, self.config.grace, RECOVER_BATCH_LIMIT).await?
        {
            if let Err(e) = self.send_again(&attempt, &mut summary).await {
                tracing::warn!(
                    attempt_id = %attempt.id,
                    record_id = ?attempt.record_id,
                    kind = %attempt.kind,
                    error = %e,
                    "chain recovery sweep skipped a stranded attempt after an error"
                );
            }
        }
        for (record_id, request_id) in
            jobless_records(&self.pool, self.config.grace, RECOVER_BATCH_LIMIT).await?
        {
            if let Err(e) = self
                .revive_record(record_id, request_id, &mut summary)
                .await
            {
                tracing::warn!(
                    record_id = %record_id,
                    error = %e,
                    "chain recovery sweep skipped a record without a submit job after an error"
                );
            }
        }
        let mut seen = self.alert_stranded(&mut summary).await?;
        self.alert_waiting(&mut seen, &mut summary).await?;
        // Drop the alerted markers of what is no longer wrong (an attempt landed,
        // terminalised, or was superseded; an operator's publishes went out), so the
        // set does not grow without bound and a recurrence after a genuine resolution
        // re-alerts.
        self.retain_alerted(&seen);
        Ok(summary)
    }

    /// Give a record without a submit job a new one, or refund it if its time is up.
    async fn revive_record(
        &self,
        record_id: Uuid,
        request_id: Option<String>,
        summary: &mut ChainRecoverSummary,
    ) -> Result<()> {
        if refund_if_waited_out(&self.pool, record_id).await? {
            summary.refunded += 1;
            return Ok(());
        }
        let job = SubmitJob {
            request_id: request_id.unwrap_or_default(),
            record_id,
            replacement_for: None,
            forced_inputs: Vec::new(),
        };
        self.enqueue_submit(&job, summary).await
    }

    /// Enqueue a job on the submit queue, whose handler holds the gateway and takes the
    /// wallet lock a send needs.
    async fn enqueue_submit(
        &self,
        job: &(impl serde::Serialize + Sync),
        summary: &mut ChainRecoverSummary,
    ) -> Result<()> {
        enqueue(&self.pool, SUBMIT_QUEUE, job, EnqueueOptions::default()).await?;
        summary.re_enqueued += 1;
        Ok(())
    }

    /// Have an attempt's recorded bytes sent again, never a second transaction made. The
    /// job matches the attempt's kind, so that the submit path resumes THIS attempt:
    ///
    ///   - a publish/replacement gets a record-keyed [`SubmitJob`], which resumes the
    ///     attempt the record rides (a replacement carries its `replacement_for` + forced
    ///     inputs; a publish carries neither);
    ///   - a split has no record, so it gets an attempt-keyed [`SplitResumeJob`].
    async fn send_again(
        &self,
        attempt: &UnlandedAttempt,
        summary: &mut ChainRecoverSummary,
    ) -> Result<()> {
        match AttemptKind::parse(&attempt.kind)? {
            AttemptKind::Split => {
                let job = SplitResumeJob {
                    split_attempt_id: attempt.id,
                };
                self.enqueue_submit(&job, summary).await
            }
            kind => {
                let job = self.record_submit_job_for(kind, attempt)?;
                self.enqueue_submit(&job, summary).await
            }
        }
    }

    /// Reconstruct the record-keyed submit job a stranded publish/replacement
    /// attempt's resume needs, matching the kind so the resume preamble adopts THIS
    /// attempt. A split is never passed here (it has no record); the caller routes a
    /// split to a [`SplitResumeJob`].
    fn record_submit_job_for(
        &self,
        kind: AttemptKind,
        attempt: &UnlandedAttempt,
    ) -> Result<SubmitJob> {
        let request_id = attempt.request_id.clone().unwrap_or_default();
        let record_id = attempt.record_id.ok_or_else(|| {
            crate::Error::Config(
                "a publish/replacement stranded attempt must carry a record".into(),
            )
        })?;
        let job = match kind {
            // A first-publish stranded attempt: a plain submit, whose resume preamble
            // resumes any current attempt the record rides (this one).
            AttemptKind::Publish => SubmitJob {
                request_id,
                record_id,
                replacement_for: None,
                forced_inputs: Vec::new(),
            },
            // A cancelling-replacement stranded attempt: the resume preamble only
            // resumes its own recorded replacement when the job is marked as a
            // replacement, so reconstruct that marking. `replaces_tx_hash` names the
            // original it cancels, and its own recorded inputs are the forced inputs a
            // rebuild (if the resume ever fell through) would re-spend.
            AttemptKind::Replacement => {
                let replaces = attempt.replaces_tx_hash.as_deref().map(hex::encode);
                let spent: Vec<AttemptInput> =
                    serde_json::from_value(attempt.spent_inputs.clone())?;
                SubmitJob {
                    request_id,
                    record_id,
                    replacement_for: replaces,
                    forced_inputs: forced_inputs_from_attempt(&spent),
                }
            }
            AttemptKind::Split => {
                return Err(crate::Error::Config(
                    "a split has no record-keyed submit job".into(),
                ));
            }
        };
        Ok(job)
    }

    /// Alert the operator of each attempt stranded past the alert horizon, once per
    /// attempt per process, and return the attempts. The alert moves NO money and NO
    /// inputs: it surfaces the wedged record so an operator can resolve it with a
    /// cancelling replacement.
    async fn alert_stranded(&self, summary: &mut ChainRecoverSummary) -> Result<Vec<Uuid>> {
        let stranded =
            stranded_attempts(&self.pool, self.config.alert_after, RECOVER_BATCH_LIMIT).await?;
        for attempt in &stranded {
            if !self.is_news(attempt.id) {
                continue;
            }
            crate::events::append_subject_event(
                &self.pool,
                CHAIN_ATTEMPT_SUBJECT_KIND,
                &attempt.id.to_string(),
                CHAIN_RECOVER_STRANDED_EVENT,
                &serde_json::json!({
                    "attempt_id": attempt.id,
                    "kind": attempt.kind,
                    // A split carries no record; the field is null for it.
                    "record_id": attempt.record_id,
                    "wallet_id": attempt.wallet_id,
                    "tx_hash": hex::encode(&attempt.tx_hash),
                }),
            )
            .await?;
            summary.alerted += 1;
        }
        Ok(stranded.iter().map(|attempt| attempt.id).collect())
    }

    /// Whether an attempt or operator has not been alerted about yet; it counts as alerted
    /// from here on. The singleton-loop policy keeps one pass in flight, so the set is
    /// never raced.
    fn is_news(&self, id: Uuid) -> bool {
        self.alerted.lock().expect("alerted lock").insert(id)
    }

    /// Alert each operator whose publishes have been waiting to be sent for too long,
    /// once until none is. Adds the operators to `seen`.
    async fn alert_waiting(
        &self,
        seen: &mut Vec<Uuid>,
        summary: &mut ChainRecoverSummary,
    ) -> Result<()> {
        let waiting: Vec<(Uuid, i64, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
            "SELECT operator_id, count(*), min(created_at) FROM cw_core.poe_record \
             WHERE status = 'submitting' AND current_attempt_id IS NULL \
               AND created_at < now() - make_interval(secs => $1) \
             GROUP BY operator_id",
        )
        .bind(WAITING_ALERT_AFTER.as_secs_f64())
        .fetch_all(&self.pool)
        .await?;
        for (operator_id, records, oldest) in waiting {
            seen.push(operator_id);
            if !self.is_news(operator_id) {
                continue;
            }
            tracing::warn!(
                operator_id = %operator_id,
                records,
                oldest = %oldest,
                "publishes are waiting for a wallet that can take them"
            );
            crate::events::append_subject_event(
                &self.pool,
                crate::webhook::owner::kind::OPERATOR,
                &operator_id.to_string(),
                CHAIN_PUBLISH_WAITING_EVENT,
                &serde_json::json!({ "records": records, "oldest": oldest }),
            )
            .await?;
            summary.alerted += 1;
        }
        Ok(())
    }

    /// Drop the alerted markers of everything not in `still_wrong`, so the set does not
    /// accumulate resolved entries and a genuine recurrence re-alerts.
    fn retain_alerted(&self, still_wrong: &[Uuid]) {
        let live: HashSet<Uuid> = still_wrong.iter().copied().collect();
        self.alerted
            .lock()
            .expect("alerted lock")
            .retain(|id| live.contains(id));
    }
}

/// The policy for the recovery-sweep queue: a singleton loop so at most one sweep
/// pass runs across the deployment at a time (which keeps the in-memory alert set
/// race-free), a small attempt budget and a short fixed backoff to ride out a
/// transient database blip (the pass is idempotent on the record id, so a retry is
/// cheap), and a lease ample for a bounded indexed scan plus a handful of enqueues.
#[must_use]
pub fn chain_recover_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        CHAIN_RECOVER_QUEUE,
        3,
        Backoff::Fixed { base_secs: 30 },
        120,
    )
}

/// The schedule that fires the recovery sweep on the configured cadence.
///
/// The `cron` expression comes from config, defaulting to
/// [`DEFAULT_CHAIN_RECOVER_SCHEDULE`]. The scheduler's `cron_tick` gate ensures
/// exactly one replica enqueues each occurrence.
#[must_use]
pub fn chain_recover_schedule(cron: impl Into<String>) -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new(
        cron.into(),
        CHAIN_RECOVER_QUEUE,
        serde_json::Value::Null,
    )
}

impl JobHandler for ChainRecoverHandler {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        match self.run_once().await {
            Ok(summary) => {
                tracing::info!(
                    re_enqueued = summary.re_enqueued,
                    refunded = summary.refunded,
                    alerted = summary.alerted,
                    "chain attempt-recovery sweep pass complete"
                );
                JobOutcome::Complete
            }
            Err(e) => {
                tracing::warn!(error = %e, "chain attempt-recovery sweep pass failed");
                JobOutcome::Fail {
                    error: crate::runtime::JobError::new("chain_recover_failed", e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_is_a_single_in_flight_singleton_loop() {
        let policy = chain_recover_policy();
        assert_eq!(policy.queue, CHAIN_RECOVER_QUEUE);
        assert_eq!(policy.concurrency, 1);
    }

    #[test]
    fn the_grace_sits_above_the_submit_retry_window() {
        // The submit job runs SUBMIT_MAX_ATTEMPTS attempts at the fixed backoff, so
        // the grace must exceed that window or the sweep would race a live submit.
        let submit_window = crate::chain::submit::SUBMIT_BACKOFF_SECS
            * (crate::chain::submit::SUBMIT_MAX_ATTEMPTS as u32);
        assert!(
            DEFAULT_RECOVER_GRACE.as_secs() > u64::from(submit_window),
            "the recovery grace ({}s) must exceed the submit retry window ({}s)",
            DEFAULT_RECOVER_GRACE.as_secs(),
            submit_window,
        );
    }

    #[test]
    fn the_alert_horizon_sits_well_beyond_the_grace_and_proof_of_death() {
        // The stranded alert fires only for an attempt that resisted recovery for far
        // longer than the grace and the mempool proof-of-death, so a recoverable
        // re-broadcast is given ample time first.
        assert!(DEFAULT_RECOVER_ALERT_AFTER > DEFAULT_RECOVER_GRACE);
        assert!(
            DEFAULT_RECOVER_ALERT_AFTER
                > crate::chain::confirm::DEFAULT_MEMPOOL_PROOF_OF_DEATH_AFTER
        );
    }
}
