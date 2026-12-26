//! The two runtime handlers that drive webhook delivery.
//!
//! - The **fan-out drain** ([`FanoutHandler`]) is a singleton loop. Each pass
//!   claims un-fanned `delivery_outbox` rows as a set and, one transaction per
//!   row, explodes the row into per-subscription `webhook_delivery` rows and
//!   stamps it fanned-out. There is no cursor to advance: the mid-stream cutoff is
//!   "which subscriptions exist when this row is exploded".
//! - The **delivery worker** ([`DeliveryHandler`]) is standard-concurrency. Each
//!   pass leases the endpoints that have something due and serves them side by side: it
//!   unwraps the endpoint secret(s), signs (dual-signing inside a rotation window), and
//!   POSTs through the hardened egress, one delivery after another, so an endpoint that
//!   does not answer holds up only itself. The worker paces itself with
//!   [`JobOutcome::Defer`] to the soonest pending due instant rather than busy-looping.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures_util::stream::{FuturesUnordered, StreamExt};
use zeroize::Zeroizing;

use crate::runtime::{JobContext, JobError, JobHandler, JobOutcome};
use crate::wallet::keyring::UnlockedKeyring;
use crate::webhook::delivery::{self, ClaimedDelivery, DeliveryPolicy, EndpointLease};
use crate::webhook::egress::{self, EgressConfig};
use crate::webhook::fanout::claim_unfanned;
use crate::webhook::signer::sign_delivery;
use crate::{Error, Result};

/// The queue the fan-out drain runs on.
pub const FANOUT_QUEUE: &str = "webhook_fanout";

/// The queue the delivery worker runs on.
pub const DELIVERY_QUEUE: &str = "webhook_delivery";

/// How many outbox rows one fan-out pass claims before yielding the loop.
const FANOUT_BATCH: i64 = 64;

/// How many endpoints one delivery pass serves at once.
const ENDPOINTS_AT_ONCE: usize = 16;

/// How many deliveries an endpoint gets before it is somebody else's turn.
const SENDS_PER_TURN: usize = 32;

/// How long a pass takes up endpoints. There may always be another one that is due, and the
/// job of the pass has to end some time.
const PASS: Duration = Duration::from_secs(10 * 60);

/// How often a pass looks for endpoints that have become due while it is sending.
const LOOK_AGAIN: Duration = Duration::from_secs(1);

/// The singleton-loop policy for the fan-out drain: at most one drain in flight, a
/// short fixed infrastructure-retry backoff (a transient DB error re-runs the
/// pass), and a lease comfortably above a pass duration.
#[must_use]
pub fn fanout_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        FANOUT_QUEUE,
        5,
        crate::runtime::Backoff::Fixed { base_secs: 5 },
        120,
    )
}

/// The standard-concurrency policy for the delivery worker. The `max_attempts` and
/// `backoff` here govern only the worker job's INFRASTRUCTURE retries (a transient
/// DB error re-running the handler); the per-delivery retry envelope is the
/// `webhook_delivery.next_attempt_at` the handler computes itself.
#[must_use]
pub fn delivery_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::standard(
        DELIVERY_QUEUE,
        5,
        crate::runtime::Backoff::Fixed { base_secs: 5 },
        120,
        4,
    )
}

/// A fallback schedule that wakes the fan-out drain periodically.
///
/// The PRIMARY wake is event-driven: appending a subject event enqueues a
/// fan-out wake inside the same transaction as the outbox row (see
/// [`wake_fanout`]), so fan-out normally runs at NOTIFY latency. This cron only
/// bounds the worst case when that wake is lost (a crash between an outbox
/// commit and the worker observing it). Correctness never depends on the
/// cadence (the drain is a set-scan).
#[must_use]
pub fn fanout_schedule() -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new("* * * * *", FANOUT_QUEUE, serde_json::Value::Null)
}

/// A fallback schedule that wakes the delivery worker periodically.
///
/// The PRIMARY wake is event-driven: a fan-out pass that materialised delivery
/// rows enqueues a delivery wake in the same transaction, so a fresh delivery
/// normally POSTs at NOTIFY latency. The handler drains everything due and
/// defers to the soonest pending instant; this cron only bounds the worst case
/// on a lost wake or a missed defer.
#[must_use]
pub fn delivery_schedule() -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new(
        "* * * * *",
        DELIVERY_QUEUE,
        serde_json::Value::Null,
    )
}

/// Wake the fan-out drain as soon as possible.
///
/// Producers call this on the connection of the SAME transaction that inserts a
/// `delivery_outbox` row (`&mut *txn`), so the wake job and the outbox row
/// become visible together and the job table's NOTIFY trigger fires the worker
/// at commit — collapsing outbox-to-fanout latency from the cron interval to
/// NOTIFY latency.
pub async fn wake_fanout(conn: &mut sqlx::PgConnection) -> Result<()> {
    crate::runtime::enqueue::wake(conn, FANOUT_QUEUE).await
}

/// Wake the delivery worker as soon as possible. The fan-out drain calls this
/// on the transaction connection that materialises a batch's `webhook_delivery`
/// rows.
pub async fn wake_delivery(conn: &mut sqlx::PgConnection) -> Result<()> {
    crate::runtime::enqueue::wake(conn, DELIVERY_QUEUE).await
}

/// The fan-out drain handler.
///
/// Holds only the pool: fan-out is a pure database operation (resolve owner, match
/// subscriptions, insert delivery rows, stamp). Register it against [`FANOUT_QUEUE`]
/// with [`fanout_policy`] and [`fanout_schedule`].
pub struct FanoutHandler {
    pool: sqlx::PgPool,
}

impl FanoutHandler {
    /// Build a fan-out handler over a pool.
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }

    /// Drain the un-fanned outbox once: repeatedly claim a batch and explode each
    /// claimed row in the same transaction that holds its claim lock, stamping it
    /// fanned-out. Returns how many outbox rows were processed.
    ///
    /// One transaction spans the claim, the per-subscription inserts, and the
    /// `fanned_out_at` stamp for the whole batch. The claim takes a
    /// `FOR UPDATE` lock that is held until this transaction commits, so
    /// the row is exploded and stamped under the same lock and the same snapshot —
    /// which is exactly what makes the mid-stream cutoff "the subscriptions live
    /// when this row is exploded". A crash before the commit rolls back both the
    /// inserts and the stamp, leaving the row un-fanned and re-claimable; the
    /// per-delivery `ON CONFLICT DO NOTHING` makes the replay idempotent.
    ///
    /// The loop terminates because every claimed row is stamped in the same
    /// transaction it is claimed in: once committed it leaves the un-fanned set, so
    /// the next claim returns a strictly smaller set and eventually empties.
    pub async fn run_once(&self) -> Result<u64> {
        let mut processed = 0u64;
        loop {
            let mut tx = self.pool.begin().await?;
            let claimed = claim_unfanned(&mut tx, FANOUT_BATCH).await?;
            if claimed.is_empty() {
                // Nothing left to fan out; end the empty transaction and stop.
                tx.rollback().await?;
                break;
            }

            for row in &claimed {
                delivery::explode_outbox_row(&self.pool, &mut tx, row).await?;
                processed += 1;
            }

            // Wake the delivery worker in the same transaction that materialises
            // the batch's delivery rows, so a fresh delivery POSTs at NOTIFY
            // latency instead of waiting for the delivery cron. A batch whose
            // rows all matched zero subscriptions wakes a no-op pass, which is
            // cheaper than detecting that case here.
            wake_delivery(&mut tx).await?;

            // Commit the whole batch's inserts and stamps together, releasing the
            // claim locks. A claimed-but-uncommitted batch (a crash here) rolls back
            // to un-fanned and is re-claimed on the next pass.
            tx.commit().await?;
        }
        Ok(processed)
    }
}

impl JobHandler for FanoutHandler {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        match self.run_once().await {
            Ok(processed) => {
                if processed > 0 {
                    tracing::debug!(processed, "webhook fan-out drained");
                }
                JobOutcome::Complete
            }
            Err(e) => {
                tracing::warn!(error = %e, "webhook fan-out pass failed");
                JobOutcome::Fail {
                    error: JobError::new("webhook_fanout_failed", e.to_string()),
                }
            }
        }
    }
}

/// The delivery worker handler.
///
/// Holds the pool, the unlocked keyring (to unwrap an endpoint secret just before
/// signing, never persisting the plaintext), the egress config (the self-host/test
/// toggles), and the delivery policy (backoff, pause, auto-disable budget). Register
/// it against [`DELIVERY_QUEUE`] with [`delivery_policy`] and [`delivery_schedule`].
pub struct DeliveryHandler {
    pool: sqlx::PgPool,
    keyring: Arc<UnlockedKeyring>,
    egress: EgressConfig,
    policy: DeliveryPolicy,
}

impl DeliveryHandler {
    /// Build a delivery handler.
    #[must_use]
    pub fn new(
        pool: sqlx::PgPool,
        keyring: Arc<UnlockedKeyring>,
        egress: EgressConfig,
        policy: DeliveryPolicy,
    ) -> Self {
        Self {
            pool,
            keyring,
            egress,
            policy,
        }
    }

    /// Send what is due, and return the soonest instant at which more will be (so the worker
    /// can defer to it rather than waiting for the next cron tick), or `None` when nothing is
    /// pending.
    pub async fn run_once(&self) -> Result<Option<DateTime<Utc>>> {
        let begun = Instant::now();
        let mut serving = FuturesUnordered::new();
        let mut broken = None;
        loop {
            // An error is as good as certain to meet the next endpoint too, so what is being
            // sent is seen through and nothing more is begun.
            let free = ENDPOINTS_AT_ONCE - serving.len();
            if broken.is_none() && free > 0 && begun.elapsed() < PASS {
                let (limit, lease) = (free as i64, self.policy.claim_lease);
                match delivery::claim_endpoints(&self.pool, limit, lease).await {
                    Ok(claimed) => serving.extend(claimed.into_iter().map(|e| self.serve(e))),
                    Err(e) => broken = Some(e),
                }
            }
            match tokio::time::timeout(LOOK_AGAIN, serving.next()).await {
                Ok(Some(served)) => broken = broken.or(served.err()),
                Ok(None) => break,
                Err(_) => {}
            }
        }
        match broken {
            Some(e) => Err(e),
            None => delivery::next_due(&self.pool).await,
        }
    }

    /// Send an endpoint what is due to it, up to a full turn.
    async fn serve(&self, endpoint: EndpointLease) -> Result<()> {
        for _ in 0..SENDS_PER_TURN {
            let next = endpoint.next(&self.pool, self.policy.claim_lease).await?;
            let Some(delivery) = next else { break };
            self.deliver(&endpoint, &delivery).await?;
        }
        endpoint.release(&self.pool).await
    }

    /// Sign one delivery, POST it, and record the outcome.
    async fn deliver(&self, endpoint: &EndpointLease, delivery: &ClaimedDelivery) -> Result<()> {
        let secrets = match self.unwrap_secrets(delivery) {
            Ok(secrets) => secrets,
            Err(e) => {
                tracing::error!(
                    endpoint_id = %endpoint.endpoint_id,
                    wrap_key_id = %delivery.wrap_key_id,
                    error = %e,
                    "a webhook delivery cannot be signed"
                );
                return endpoint
                    .record_unsigned(&self.pool, delivery, &self.policy)
                    .await;
            }
        };

        let body = serde_json::to_vec(&delivery.body)?;
        let timestamp = Utc::now().timestamp();
        let headers = sign_delivery(&delivery.dedupe_key, timestamp, &body, &secrets).to_pairs();

        // The egress is blocking (it drives the SDK's blocking pinned transport), so
        // run it on a blocking task to keep the async worker loop free.
        let url = delivery.url.clone();
        let egress_config = self.egress;
        let result = tokio::task::spawn_blocking(move || {
            egress::deliver(&url, &body, &headers, egress_config)
        })
        .await
        .map_err(|e| Error::Config(format!("webhook delivery task join error: {e}")))?;

        let (status, error) = match result {
            Ok(response) if response.is_success() => {
                return endpoint
                    .record_success(&self.pool, delivery, response.status)
                    .await;
            }
            Ok(response) => (Some(response.status), "non-2xx delivery status"),
            // The URL was validated at registration; a refusal here means its
            // resolution changed (DNS now points at a blocked range) or the
            // scheme is no longer allowed, and either may change back.
            Err(e) => {
                // The error itself names the URL, and what is in that can be a secret.
                let reason = e.told_to_the_owner();
                tracing::info!(
                    endpoint_id = %endpoint.endpoint_id,
                    delivery_id = %delivery.id,
                    reason,
                    "a webhook delivery failed"
                );
                (None, reason)
            }
        };
        endpoint
            .record_failure(&self.pool, delivery, status, error, &self.policy)
            .await
    }

    /// Unwrap the active (and rotation-successor, when present) endpoint secret(s)
    /// into plaintext signing keys, resolving the wrap key by the row's
    /// `wrap_key_id`.
    ///
    /// Fails when this instance does not hold the wrap key, which another one may, and when
    /// a ciphertext does not open under it. Each plaintext stays in the
    /// zeroizing buffer `SecretWrap::open` decrypted it into for its whole
    /// lifetime — the signer only borrows the bytes — so the secret is wiped when
    /// the delivery drops it and never lingers in an ordinary heap allocation.
    fn unwrap_secrets(&self, claimed: &ClaimedDelivery) -> Result<Vec<Zeroizing<Vec<u8>>>> {
        let wrap_key = self
            .keyring
            .webhook_wrap_key(&claimed.wrap_key_id)
            .ok_or_else(|| Error::Config("the keyring does not hold the wrap key".into()))?;
        let wrap = wrap_key.secret_wrap();

        let mut secrets = Vec::with_capacity(2);
        // The primary always signs.
        secrets.push(wrap.open(&claimed.secret_enc)?);
        // The rotation successor signs too while a window is open, so a receiver
        // that has deployed either secret validates the delivery.
        if let Some(next_enc) = &claimed.secret_next_enc {
            secrets.push(wrap.open(next_enc)?);
        }
        Ok(secrets)
    }
}

impl JobHandler for DeliveryHandler {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        match self.run_once().await {
            Ok(Some(next_due)) => {
                // Pending work remains: defer to the soonest due instant so the
                // worker wakes exactly when the next delivery is ready, without
                // consuming a job attempt. A due-in-the-past instant (a row already
                // due this pass that another loop is handling) clamps to a short
                // delay so the defer always moves forward.
                let until = next_due.max(Utc::now() + chrono::Duration::seconds(1));
                JobOutcome::Defer { until }
            }
            // Nothing pending: complete this job; the next NOTIFY/cron tick re-arms
            // the worker when a fresh delivery is fanned out.
            Ok(None) => JobOutcome::Complete,
            Err(e) => {
                tracing::warn!(error = %e, "webhook delivery pass failed");
                JobOutcome::Fail {
                    error: JobError::new("webhook_delivery_failed", e.to_string()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fanout_policy_is_a_singleton_loop() {
        let policy = fanout_policy();
        assert_eq!(policy.queue, FANOUT_QUEUE);
        assert_eq!(
            policy.policy,
            crate::runtime::policy::QueuePolicyKind::SingletonLoop
        );
    }

    #[test]
    fn delivery_policy_is_standard_concurrency() {
        let policy = delivery_policy();
        assert_eq!(policy.queue, DELIVERY_QUEUE);
        assert_eq!(
            policy.policy,
            crate::runtime::policy::QueuePolicyKind::Standard
        );
        assert!(policy.concurrency >= 1);
    }

    #[test]
    fn schedules_target_their_queues() {
        assert_eq!(fanout_schedule().queue, FANOUT_QUEUE);
        assert_eq!(delivery_schedule().queue, DELIVERY_QUEUE);
    }
}
