//! Per-(event, subscription) delivery state: fan-out explode, the ordered due
//! claim, and the attempt-recording transitions.
//!
//! The fan-out reader explodes one un-fanned `delivery_outbox` row into one
//! [`webhook_delivery`] row per matching subscription, then stamps the outbox row,
//! all in one transaction so a crash mid-explode self-heals. The delivery worker
//! leases an endpoint that has something due, sends it what is due one delivery after
//! another, and records the outcome under the lease. The events of a subject reach a
//! subscription in order; a delivery that is waiting for its next try holds up only its
//! own subject. An endpoint that fails several sends in a row is left alone for a while,
//! and one that has failed for long enough is disabled.
//!
//! [`webhook_delivery`]: crate::webhook

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::webhook::fanout::ClaimedOutboxRow;
use crate::webhook::owner::{resolve_owner, OwnerResolution, SubjectOwner};
use crate::webhook::projection::{
    build_envelope, delivery_id, project_wire_event, WireEvent, WireVisibility,
};
use crate::{Error, Result};

/// The thresholds the delivery path reads.
///
/// Carried as a value (not read from a config table per call) so the worker is
/// driven by its constructed config and a test can drive a fast budget.
#[derive(Debug, Clone, Copy)]
pub struct DeliveryPolicy {
    /// The first retry delay (doubles each attempt up to `backoff_cap`).
    pub backoff_base: Duration,
    /// The ceiling a backoff interval is clamped to.
    pub backoff_cap: Duration,
    /// Consecutive fully-exhausted deliveries that auto-disable the endpoint.
    pub auto_disable_consecutive: i32,
    /// An endpoint that nothing has got through to for this long is disabled when a
    /// delivery to it is exhausted.
    pub auto_disable_stale: Duration,
    /// Failed sends in a row after which an endpoint is paused. The first ones may be
    /// about the events and not about the endpoint.
    pub pause_after: i32,
    /// The ceiling the pause is clamped to. It bounds how late an endpoint that is back
    /// learns of what it missed.
    pub pause_cap: Duration,
    /// How long an endpoint is leased for each send. It must exceed the egress timeout, so
    /// that a healthy worker always settles a send within the lease; after a crash another
    /// worker takes the endpoint over this much later.
    pub claim_lease: Duration,
}

impl Default for DeliveryPolicy {
    fn default() -> Self {
        Self {
            backoff_base: Duration::seconds(10),
            backoff_cap: Duration::hours(6),
            auto_disable_consecutive: 20,
            auto_disable_stale: Duration::hours(72),
            pause_after: 3,
            pause_cap: Duration::minutes(5),
            // Comfortably above the 10s egress timeout, and short enough that the
            // endpoint of a crashed worker is served again soon.
            claim_lease: Duration::seconds(60),
        }
    }
}

/// A delivery to make now, with what it takes to sign and POST it.
///
/// The secrets are still encrypted here; the worker unwraps them through the keyring just
/// before signing and never persists the plaintext.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ClaimedDelivery {
    /// The delivery row id.
    pub id: Uuid,
    /// The per-delivery `Webhook-Id`.
    pub dedupe_key: String,
    /// The frozen wire envelope bytes, signed verbatim on every attempt.
    pub body: serde_json::Value,
    /// Attempts consumed so far.
    pub attempts: i32,
    /// The per-delivery attempt budget.
    pub max_attempts: i32,
    /// The delivery target URL.
    pub url: String,
    /// The active secret ciphertext (`secret_enc`).
    pub secret_enc: Vec<u8>,
    /// The rotation-successor ciphertext, present while a rotation window is open.
    pub secret_next_enc: Option<Vec<u8>>,
    /// The wrap key id the secrets were sealed under.
    pub wrap_key_id: String,
}

/// The owner subject the auto-disable event is appended to, resolved once when a
/// terminal failure may flip the endpoint.
#[derive(Debug, Clone, Copy)]
struct EndpointOwner {
    subject_kind: &'static str,
    subject_id: Uuid,
}

/// Explode one claimed outbox row into per-subscription delivery rows and stamp it
/// fanned-out, all inside the caller's transaction.
///
/// Resolves the row's owner, projects its wire event name + visibility, matches
/// every live subscription (account-scoped for an account-owned subject, operator-
/// scoped firehose for the operator owner) that passes the `enabled_events`
/// filter, inserts one delivery row per match with `ON CONFLICT (dedupe_key) DO
/// NOTHING`, and stamps `fanned_out_at`. The match query and the stamp share the
/// caller's snapshot, so the mid-stream cutoff is "did the subscription exist when
/// this row was exploded?". A row whose owner is not deliverable by design (the
/// subject was hard-removed, or its kind has no resolver) or whose event has no
/// wire form is stamped with an empty match set rather than retried forever.
///
/// A *transient* owner-lookup failure (a database error) is not a poison row: it
/// propagates so the caller's transaction rolls back and the still-un-fanned row
/// is re-claimed and retried on the next pass, never terminally dropped on a blip.
///
/// Returns how many delivery rows were inserted this call (a re-fan after a crash
/// inserts only the rows that did not already land).
pub async fn explode_outbox_row(
    pool: &sqlx::PgPool,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &ClaimedOutboxRow,
) -> Result<u64> {
    // A row whose event has no wire form (an unknown subject kind) is stamped with
    // no deliveries: there is nothing to deliver, and leaving it un-fanned would
    // wedge the drain on it forever.
    let Some(wire) = project_wire_event(row) else {
        crate::webhook::fanout::stamp_fanned_out(tx, row.id).await?;
        return Ok(0);
    };

    // Resolve the owner on the pool (a read that does not need the fan-out
    // transaction's row lock). The resolver draws a typed line between the two
    // outcomes the backstop must treat differently:
    //
    //   - NotDeliverable: the subject was hard-removed (or its id is unknown), or
    //     its kind has no resolver (a producer/consumer mismatch). Either is by
    //     design not deliverable and never will be, so stamp it past with an empty
    //     match set and warn — a propagated error here would re-claim and re-fail
    //     the row forever (a wedge).
    //   - Err: a transient/operational failure (a database error). This is NOT a
    //     poison row, so it is propagated: the fan-out transaction rolls back and
    //     the still-un-fanned row is retried on the next pass rather than being
    //     terminally stamped with zero deliveries on a momentary blip.
    let owner = match resolve_owner(pool, &row.subject_kind, &row.subject_id).await? {
        OwnerResolution::Resolved(owner) => owner,
        OwnerResolution::NotDeliverable => {
            tracing::warn!(
                outbox_id = %row.id,
                subject_kind = %row.subject_kind,
                "webhook fan-out: subject owner not deliverable; stamping past with no deliveries"
            );
            crate::webhook::fanout::stamp_fanned_out(tx, row.id).await?;
            return Ok(0);
        }
    };

    let endpoints = match_subscriptions(tx, &owner, &wire).await?;

    let mut inserted = 0u64;
    for endpoint_id in endpoints {
        let webhook_id = delivery_id(
            &row.subject_kind,
            &row.subject_id,
            row.subject_seq,
            endpoint_id,
        );
        // Reuse the owner already resolved above (with full error propagation) for
        // the envelope's account_id routing field, rather than a second best-effort
        // lookup: a transient lookup error has already aborted this fan-out via `?`,
        // so we never sign a body with a wrongly-null account_id for an account-owned
        // subject. A subject with no owning account legitimately carries null. The
        // envelope's own snapshot reads propagate too: a DB blip while projecting the
        // body aborts the fan-out (rolling back and retrying) rather than freezing a
        // wrong projection that is later signed byte-for-byte.
        let body = build_envelope(pool, row, &webhook_id, &wire.name, owner.account_id).await?;
        inserted += insert_delivery(tx, row, endpoint_id, &webhook_id, &body).await?;
    }

    crate::webhook::fanout::stamp_fanned_out(tx, row.id).await?;
    Ok(inserted)
}

/// Match the live subscriptions that should receive this event.
///
/// An account-scoped subscription matches only when the subject names an account
/// and the event is account-visible; the operator firehose matches every event
/// under the operator. Both arms apply the `enabled_events` filter on the projected
/// wire name (an empty filter means all). Disabled, paused, and soft-deleted
/// endpoints are excluded. The match runs under the caller's snapshot, which is
/// what makes the mid-stream cutoff "live when this row was exploded".
async fn match_subscriptions(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: &SubjectOwner,
    wire: &WireEvent,
) -> Result<Vec<Uuid>> {
    let mut endpoints = Vec::new();

    // The account arm: only when the subject has an account owner AND the event is
    // account-visible (a billing-hook event is operator-only even on an account
    // subject).
    if let (Some(account_id), WireVisibility::AccountAndOperator) =
        (owner.account_id, wire.visibility)
    {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM cw_core.webhook_endpoint \
             WHERE scope_kind = 'account' AND account_id = $1 \
               AND status = 'active' AND deleted_at IS NULL \
               AND (cardinality(enabled_events) = 0 OR $2 = ANY(enabled_events))",
        )
        .bind(account_id)
        .bind(&wire.name)
        .fetch_all(&mut **tx)
        .await?;
        endpoints.extend(rows.into_iter().map(|(id,)| id));
    }

    // The operator firehose arm: every event under the operator, including the
    // operator-only billing-hook events.
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM cw_core.webhook_endpoint \
         WHERE scope_kind = 'operator' AND operator_id = $1 \
           AND status = 'active' AND deleted_at IS NULL \
           AND (cardinality(enabled_events) = 0 OR $2 = ANY(enabled_events))",
    )
    .bind(owner.operator_id)
    .bind(&wire.name)
    .fetch_all(&mut **tx)
    .await?;
    endpoints.extend(rows.into_iter().map(|(id,)| id));

    Ok(endpoints)
}

/// Insert one delivery row for an endpoint, returning 1 if it landed and 0 if a
/// prior fan-out of the same `(outbox_id, endpoint)` already created it.
///
/// `ON CONFLICT (dedupe_key) DO NOTHING` makes a crash-replayed fan-out idempotent:
/// the same `dedupe_key` no-ops rather than aborting the transaction with a unique
/// violation, so only the rows that did not already land are inserted before the
/// stamp commits.
async fn insert_delivery(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &ClaimedOutboxRow,
    endpoint_id: Uuid,
    dedupe_key: &str,
    body: &serde_json::Value,
) -> Result<u64> {
    let affected = sqlx::query(
        "INSERT INTO cw_core.webhook_delivery \
           (id, endpoint_id, subject_kind, subject_id, subject_seq, event_type, body, \
            dedupe_key, outbox_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (dedupe_key) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(endpoint_id)
    .bind(&row.subject_kind)
    .bind(&row.subject_id)
    .bind(row.subject_seq)
    .bind(&row.event_type)
    .bind(body)
    .bind(dedupe_key)
    .bind(row.id)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(affected)
}

/// SQL: whether a delivery `d` is the first one its subject still owes its endpoint. The
/// events of a subject go out in order, so the later ones wait. One that has been delivered,
/// or has used up its attempts, is waited for no longer.
macro_rules! first_in_line {
    () => {
        "d.state = 'pending' AND NOT EXISTS ( \
             SELECT 1 FROM cw_core.webhook_delivery b \
              WHERE b.endpoint_id = d.endpoint_id AND b.subject_kind = d.subject_kind \
                AND b.subject_id = d.subject_id AND b.state = 'pending' \
                AND b.subject_seq < d.subject_seq)"
    };
}

/// The right to send to an endpoint, which one worker has at a time.
///
/// It keeps the events of a subject in order, and it keeps an endpoint that does not answer
/// from holding more than one sender. What a worker records counts only while it has the
/// lease: after a pause longer than that another one may be sending the same delivery.
#[derive(Debug, Clone, Copy)]
pub struct EndpointLease {
    /// The endpoint.
    pub endpoint_id: Uuid,
    token: Uuid,
}

/// How many endpoints of one account, or of an operator, are served at once. One owner may
/// have more than a pass has room for, and if they all answer slowly, nobody else would get
/// their events.
const ENDPOINTS_PER_OWNER: i64 = 4;

/// SQL: whether an endpoint `e` may be sent to now, and nobody has it.
macro_rules! free_to_send {
    () => {
        "e.status = 'active' AND e.deleted_at IS NULL \
         AND (e.next_send_at IS NULL OR e.next_send_at <= now()) \
         AND (e.claim_expires_at IS NULL OR e.claim_expires_at <= now())"
    };
}

/// Lease up to `limit` endpoints that have a delivery due, those served longest ago first, and
/// no more than `ENDPOINTS_PER_OWNER` for each owner.
pub async fn claim_endpoints(
    pool: &sqlx::PgPool,
    limit: i64,
    lease: Duration,
) -> Result<Vec<EndpointLease>> {
    let mut tx = pool.begin().await?;
    // One worker chooses at a time. Two at once would each count only what the other had
    // before, and together give an owner more than their share.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('webhook_endpoint_claim')::bigint)")
        .execute(&mut *tx)
        .await?;
    // The conditions stand twice: `due` is of the snapshot, and an endpoint that has been
    // paused or moved since is recognised only on the row that is locked.
    let claimed: Vec<(Uuid, Uuid)> = sqlx::query_as(concat!(
        "WITH due AS ( \
             SELECT e.id, \
                    row_number() OVER (PARTITION BY e.account_id, e.operator_id \
                                       ORDER BY e.claim_expires_at NULLS FIRST) \
                    + (SELECT count(*) FROM cw_core.webhook_endpoint o \
                        WHERE (o.account_id = e.account_id OR o.operator_id = e.operator_id) \
                          AND o.claim_token IS NOT NULL AND o.claim_expires_at > now()) \
                    AS place \
               FROM cw_core.webhook_endpoint e \
              WHERE ",
        free_to_send!(),
        "       AND EXISTS (SELECT 1 FROM cw_core.webhook_delivery d \
                             WHERE d.endpoint_id = e.id AND d.next_attempt_at <= now() AND ",
        first_in_line!(),
        ")) \
         UPDATE cw_core.webhook_endpoint \
            SET claim_token = gen_random_uuid(), \
                claim_expires_at = now() + make_interval(secs => $2) \
          WHERE id IN ( \
             SELECT e.id FROM cw_core.webhook_endpoint e JOIN due ON due.id = e.id \
              WHERE due.place <= $3 AND ",
        free_to_send!(),
        "     ORDER BY e.claim_expires_at NULLS FIRST LIMIT $1 \
                FOR UPDATE OF e SKIP LOCKED) \
         RETURNING id, claim_token"
    ))
    .bind(limit)
    .bind(lease.as_seconds_f64())
    .bind(ENDPOINTS_PER_OWNER)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(claimed
        .into_iter()
        .map(|(endpoint_id, token)| EndpointLease { endpoint_id, token })
        .collect())
}

/// When a delivery becomes due that nobody is sending now, or `None` when none is waiting.
pub async fn next_due(pool: &sqlx::PgPool) -> Result<Option<DateTime<Utc>>> {
    let due = sqlx::query_scalar(concat!(
        "SELECT min(greatest(d.next_attempt_at, e.next_send_at, \
                    CASE WHEN e.claim_token IS NOT NULL THEN e.claim_expires_at END)) \
           FROM cw_core.webhook_delivery d \
           JOIN cw_core.webhook_endpoint e ON e.id = d.endpoint_id \
          WHERE e.status = 'active' AND e.deleted_at IS NULL AND ",
        first_in_line!()
    ))
    .fetch_one(pool)
    .await?;
    Ok(due)
}

impl EndpointLease {
    /// Renew the lease and get the oldest delivery that is due. `None` when there is none, when
    /// the endpoint is not to be sent to any more, and when the lease is lost or has run out:
    /// it does not count against the owner any more, who may have others served instead.
    pub async fn next(
        &self,
        pool: &sqlx::PgPool,
        lease: Duration,
    ) -> Result<Option<ClaimedDelivery>> {
        let delivery = sqlx::query_as(concat!(
            "WITH endpoint AS ( \
                 UPDATE cw_core.webhook_endpoint \
                    SET claim_expires_at = now() + make_interval(secs => $3) \
                  WHERE id = $1 AND claim_token = $2 AND claim_expires_at > now() \
                    AND status = 'active' AND deleted_at IS NULL \
                    AND (next_send_at IS NULL OR next_send_at <= now()) \
                 RETURNING url, secret_enc, secret_next_enc, wrap_key_id) \
             SELECT d.id, d.dedupe_key, d.body, d.attempts, d.max_attempts, \
                    e.url, e.secret_enc, e.secret_next_enc, e.wrap_key_id \
               FROM endpoint e CROSS JOIN cw_core.webhook_delivery d \
              WHERE d.endpoint_id = $1 AND d.next_attempt_at <= now() AND ",
            first_in_line!(),
            " ORDER BY d.id LIMIT 1"
        ))
        .bind(self.endpoint_id)
        .bind(self.token)
        .bind(lease.as_seconds_f64())
        .fetch_optional(pool)
        .await?;
        Ok(delivery)
    }

    /// Record a delivery the endpoint has acknowledged. With that it is healthy.
    pub async fn record_success(
        &self,
        pool: &sqlx::PgPool,
        delivery: &ClaimedDelivery,
        status: u16,
    ) -> Result<()> {
        let mut tx = pool.begin().await?;
        let endpoint = sqlx::query(
            "UPDATE cw_core.webhook_endpoint \
                SET last_success_at = now(), consecutive_failures = 0, failed_sends = 0, \
                    failing_since = NULL, unsigned_since = NULL, next_send_at = NULL, \
                    updated_at = now() \
              WHERE id = $1 AND claim_token = $2",
        )
        .bind(self.endpoint_id)
        .bind(self.token)
        .execute(&mut *tx)
        .await?;
        if endpoint.rows_affected() == 1 {
            sqlx::query(
                "UPDATE cw_core.webhook_delivery \
                    SET state = 'delivered', delivered_at = now(), attempts = attempts + 1, \
                        last_status = $2, last_error = NULL \
                  WHERE id = $1 AND state = 'pending'",
            )
            .bind(delivery.id)
            .bind(i32::from(status))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Record a send that failed: a status other than 2xx, or none at all when the request
    /// did not get that far.
    ///
    /// The delivery is due again after a backoff of its own, or it is a dead letter when this
    /// was its last attempt. The endpoint is paused when it keeps failing, and disabled when a
    /// dead letter shows that it has for long enough.
    pub async fn record_failure(
        &self,
        pool: &sqlx::PgPool,
        delivery: &ClaimedDelivery,
        status: Option<u16>,
        error: &str,
        policy: &DeliveryPolicy,
    ) -> Result<()> {
        let mut tx = pool.begin().await?;
        let endpoint: Option<(i32, i32, bool)> = sqlx::query_as(
            "SELECT failed_sends, consecutive_failures, \
                    coalesce(failing_since <= now() - make_interval(secs => $3), false) \
               FROM cw_core.webhook_endpoint \
              WHERE id = $1 AND claim_token = $2 FOR UPDATE",
        )
        .bind(self.endpoint_id)
        .bind(self.token)
        .bind(policy.auto_disable_stale.as_seconds_f64())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((failed_sends, exhausted_before, stale)) = endpoint else {
            return Ok(());
        };

        let attempts = delivery.attempts + 1;
        let exhausted = attempts >= delivery.max_attempts;
        sqlx::query(
            "UPDATE cw_core.webhook_delivery \
                SET state = $2, attempts = $3, last_status = $4, last_error = $5, \
                    next_attempt_at = $6 \
              WHERE id = $1 AND state = 'pending'",
        )
        .bind(delivery.id)
        .bind(if exhausted { "failed" } else { "pending" })
        .bind(attempts)
        .bind(status.map(i32::from))
        .bind(error)
        .bind(next_attempt_at(attempts, policy))
        .execute(&mut *tx)
        .await?;

        let failed_sends = failed_sends.saturating_add(1);
        let consecutive = exhausted_before + i32::from(exhausted);
        let paused_until = (failed_sends >= policy.pause_after)
            .then(|| Utc::now() + pause(failed_sends - policy.pause_after + 1, policy));
        sqlx::query(
            "UPDATE cw_core.webhook_endpoint \
                SET failed_sends = $2, consecutive_failures = $3, next_send_at = $4, \
                    failing_since = coalesce(failing_since, now()), unsigned_since = NULL, \
                    updated_at = now() \
              WHERE id = $1",
        )
        .bind(self.endpoint_id)
        .bind(failed_sends)
        .bind(consecutive)
        .bind(paused_until)
        .execute(&mut *tx)
        .await?;

        if exhausted {
            tracing::info!(delivery_id = %delivery.id, "a webhook delivery is a dead letter");
            if consecutive >= policy.auto_disable_consecutive {
                disable_endpoint(&mut tx, self.endpoint_id, "consecutive_failures").await?;
            } else if stale {
                disable_endpoint(&mut tx, self.endpoint_id, "stale").await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// Leave the endpoint for a moment, because this instance cannot sign for it: another one
    /// may hold the key. That says nothing about the receiver, so no attempt is counted.
    ///
    /// When none has signed for as long as an endpoint may keep failing, no instance can sign
    /// for it, and it is disabled so that its owner hears of it.
    pub async fn record_unsigned(
        &self,
        pool: &sqlx::PgPool,
        delivery: &ClaimedDelivery,
        policy: &DeliveryPolicy,
    ) -> Result<()> {
        let mut tx = pool.begin().await?;
        let hopeless: Option<bool> = sqlx::query_scalar(
            "UPDATE cw_core.webhook_endpoint \
                SET next_send_at = now() + make_interval(secs => $3), \
                    unsigned_since = coalesce(unsigned_since, now()) \
              WHERE id = $1 AND claim_token = $2 \
             RETURNING unsigned_since <= now() - make_interval(secs => $4)",
        )
        .bind(self.endpoint_id)
        .bind(self.token)
        .bind(policy.backoff_base.as_seconds_f64())
        .bind(policy.auto_disable_stale.as_seconds_f64())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(hopeless) = hopeless else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE cw_core.webhook_delivery SET last_error = 'signing-unavailable' \
              WHERE id = $1 AND state = 'pending'",
        )
        .bind(delivery.id)
        .execute(&mut *tx)
        .await?;
        if hopeless {
            disable_endpoint(&mut tx, self.endpoint_id, "signing_unavailable").await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Give the endpoint back. `claim_expires_at` stays to say when it was last served.
    pub async fn release(self, pool: &sqlx::PgPool) -> Result<()> {
        sqlx::query(
            "UPDATE cw_core.webhook_endpoint \
                SET claim_token = NULL, claim_expires_at = now() \
              WHERE id = $1 AND claim_token = $2",
        )
        .bind(self.endpoint_id)
        .bind(self.token)
        .execute(pool)
        .await?;
        Ok(())
    }
}

/// Flip an endpoint to `disabled`, recording the reason and emitting the
/// `webhook.endpoint_disabled` event on its owner subject.
///
/// A disabled endpoint is excluded from fan-out matching (the active filter) and
/// from the delivery claim, so it stops costing egress and outbox growth. The
/// emitted event rides the endpoint owner's subject so an operator's own
/// firehose/SSE consumer is told the moment an endpoint is auto-disabled. One that its
/// owner has disabled in the meantime is left as it is.
async fn disable_endpoint(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    endpoint_id: Uuid,
    reason: &str,
) -> Result<()> {
    let flipped = sqlx::query(
        "UPDATE cw_core.webhook_endpoint \
         SET status = 'disabled', disabled_reason = $2, updated_at = now() \
         WHERE id = $1 AND status <> 'disabled'",
    )
    .bind(endpoint_id)
    .bind(reason)
    .execute(&mut **tx)
    .await?
    .rows_affected();

    if flipped == 0 {
        return Ok(());
    }

    // Resolve the owner subject the alert event rides. The endpoint owner is its
    // account (account-scoped) or operator (operator-scoped); the event is appended
    // to that subject so the owner's own firehose hears the disable.
    let owner = endpoint_owner(tx, endpoint_id).await?;
    let payload = serde_json::json!({
        "endpoint_id": endpoint_id.to_string(),
        "reason": reason,
    });
    crate::events::append_subject_event(
        &mut **tx,
        owner.subject_kind,
        &owner.subject_id.to_string(),
        crate::webhook::projection::WEBHOOK_ENDPOINT_DISABLED_EVENT,
        &payload,
    )
    .await?;
    Ok(())
}

/// Resolve the subject an endpoint's auto-disable event rides: the endpoint's
/// account (account-scoped) or operator (operator-scoped).
async fn endpoint_owner(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    endpoint_id: Uuid,
) -> Result<EndpointOwner> {
    let (scope_kind, account_id, operator_id): (String, Option<Uuid>, Option<Uuid>) =
        sqlx::query_as(
            "SELECT scope_kind, account_id, operator_id FROM cw_core.webhook_endpoint \
             WHERE id = $1",
        )
        .bind(endpoint_id)
        .fetch_one(&mut **tx)
        .await?;

    match scope_kind.as_str() {
        "account" => account_id
            .map(|id| EndpointOwner {
                subject_kind: crate::webhook::owner::kind::ACCOUNT,
                subject_id: id,
            })
            .ok_or_else(|| {
                Error::Config(format!(
                    "account-scoped endpoint {endpoint_id} has no account_id"
                ))
            }),
        "operator" => operator_id
            .map(|id| EndpointOwner {
                // An operator-scoped endpoint's alert rides the operator as a
                // first-class subject so the firehose hears its own disable.
                subject_kind: crate::webhook::owner::kind::OPERATOR,
                subject_id: id,
            })
            .ok_or_else(|| {
                Error::Config(format!(
                    "operator-scoped endpoint {endpoint_id} has no operator_id"
                ))
            }),
        other => Err(Error::Config(format!(
            "endpoint {endpoint_id} has an unknown scope_kind {other:?}"
        ))),
    }
}

/// When a delivery is tried again after `attempts` of them: the doubled base, clamped to the
/// cap, of which a random half is taken off. That spreads the retries of receivers that all
/// failed at once, and leaves a receiver that is restarting the time to do so.
fn next_attempt_at(attempts: i32, policy: &DeliveryPolicy) -> DateTime<Utc> {
    let interval = doubling(attempts, policy.backoff_base, policy.backoff_cap).num_seconds();
    Utc::now() + Duration::seconds(interval - jitter_secs(interval / 2))
}

/// How long an endpoint is left alone after `failures` sends that were each one too many.
fn pause(failures: i32, policy: &DeliveryPolicy) -> Duration {
    doubling(failures, policy.backoff_base, policy.pause_cap)
}

/// `base`, doubled for each of `times` after the first, and clamped to `cap`.
fn doubling(times: i32, base: Duration, cap: Duration) -> Duration {
    let base = base.num_seconds().max(0);
    // Saturated so a large count never overflows.
    let shift = u32::try_from(times.max(1) - 1).unwrap_or(u32::MAX).min(62);
    let raw = base.saturating_mul(1i64 << shift);
    Duration::seconds(raw.min(cap.num_seconds().max(0)))
}

/// A uniform random integer in `[0, max]` (inclusive).
fn jitter_secs(max: i64) -> i64 {
    let mut buf = [0u8; 8];
    // A jitter draw need not be cryptographically strong, but the keyring already
    // depends on getrandom, so use it rather than pulling another RNG crate.
    if getrandom::fill(&mut buf).is_err() {
        // On the practically-impossible entropy failure, fall back to the full cap
        // (still a valid, bounded delay) rather than panicking in the worker loop.
        return max;
    }
    let n = u64::from_le_bytes(buf);
    // Map into [0, max] inclusive. max+1 fits in i64 here because max is a seconds
    // count bounded by the 6h cap.
    let span = u64::try_from(max).unwrap_or(0).saturating_add(1);
    i64::try_from(n % span).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> DeliveryPolicy {
        DeliveryPolicy::default()
    }

    #[test]
    fn backoff_doubles_then_caps() {
        let p = policy();
        // 10s, 20s, 40s, ... doubling.
        let backoff_interval = |attempts| doubling(attempts, p.backoff_base, p.backoff_cap);
        assert_eq!(backoff_interval(1), Duration::seconds(10));
        assert_eq!(backoff_interval(2), Duration::seconds(20));
        assert_eq!(backoff_interval(3), Duration::seconds(40));
        // The tail clamps at the 6h cap rather than growing unbounded.
        assert_eq!(backoff_interval(30), Duration::hours(6));
        assert_eq!(backoff_interval(62), Duration::hours(6));
    }

    #[test]
    fn a_retry_is_spread_over_the_later_half_of_its_interval() {
        let p = policy();
        let delays: std::collections::BTreeSet<i64> = (0..200)
            .map(|_| (next_attempt_at(10, &p) - Utc::now()).num_seconds())
            .collect();
        // 10 s doubled nine times.
        let interval = 5120;
        assert!(delays.first().unwrap() >= &(interval / 2 - 1), "{delays:?}");
        assert!(delays.last().unwrap() <= &interval, "{delays:?}");
        assert!(delays.len() > 100, "the retries do not come all at once");
    }
}
