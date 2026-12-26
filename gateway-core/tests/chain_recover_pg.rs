//! Integration coverage for the chain-attempt recovery sweep.
//!
//! The submission pipeline records a `chain_attempt` (`status='recorded'`) BEFORE
//! it broadcasts. If the broadcast fails before the projection learns it reached a
//! node (a provider 429 storm, a transport error, a malformed provider response, a
//! crash before the broadcast) the attempt stays `recorded` with
//! `mempool_entered_at IS NULL`, the submit job that owned it completes after its
//! retry budget, and nothing recovers it: the confirm authority's mempool reconcile
//! keys on `mempool_entered_at` (NULL here) and the publish-time submit enqueue is
//! gone. The record is stranded in `submitting` (balance debited, no tx on chain).
//!
//! These suites seed exactly that stranded state and drive the real
//! `ChainRecoverHandler` directly. The assertions are behavioural: the re-enqueued
//! `cardano_submit` job rows, the one-shot stranded alert, and the UNCHANGED
//! `chain_attempt`/`poe_record`/`wallet_utxo`/`refund_intent` end-states. The
//! through-lines are the locked recovery semantics:
//!
//!   - a stranded attempt past the grace gets a submit re-enqueued (the safe
//!     idempotent re-broadcast); a fresh recorded attempt within the grace is left
//!     alone;
//!   - the re-enqueue is idempotent (sweeping twice nets one job);
//!   - past the alert horizon the sweep raises a ONE-SHOT operator alert AND keeps
//!     re-enqueuing, but NEVER refunds, abandons, or restores inputs on age (a
//!     no-validity-interval tx may yet be in a mempool); the record stays live and
//!     the inputs stay reserved;
//!   - a confirmed/already-terminal record, or one that moved to a fresher
//!     generation, is untouched.
//!
//! The operator resolution lever for a stranded recorded attempt (the cancelling
//! replacement that produces the settlement-deep conflict proof) is covered in
//! `chain_confirm_pg.rs`.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use std::time::Duration;

use gateway_core::chain::attempt::{
    self, AttemptInput, AttemptKind, AttemptOutput, AttemptStatus, NewAttempt,
};
use gateway_core::chain::confirm::REPLACEMENT_FAILED_EVENT;
use gateway_core::chain::recover::{
    ChainRecoverConfig, ChainRecoverHandler, CHAIN_PUBLISH_WAITING_EVENT, CHAIN_RECOVER_QUEUE,
    CHAIN_RECOVER_STRANDED_EVENT, RECOVER_BATCH_LIMIT, RESEND_AFTER,
};
use gateway_core::chain::replace::{replace_stuck_in_tx, ReplaceOutcome};
use gateway_core::chain::submit::{submit_policy, SUBMIT_QUEUE, WALLET_WAIT_LIMIT};
use gateway_core::runtime::claim::claim_batch;
use gateway_core::runtime::enqueue::{enqueue, EnqueueOptions};
use gateway_core::testsupport::TestDb;
use uuid::Uuid;

const NETWORK: &str = "preprod";

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

/// A grace/alert config whose horizons a test can outrun by aging a row, so a suite
/// never sleeps: the grace is one second and the alert horizon one hour, and the
/// tests age `created_at` directly to land a row in the wanted window.
fn config() -> ChainRecoverConfig {
    ChainRecoverConfig {
        grace: Duration::from_secs(1),
        alert_after: Duration::from_secs(3600),
    }
}

async fn seed_operator(pool: &sqlx::PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_core.operator (id, label) VALUES ($1, 'test-op')")
        .bind(id)
        .execute(pool)
        .await
        .expect("insert operator");
    id
}

async fn seed_wallet(pool: &sqlx::PgPool, operator_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.operator_wallet (id, registrar_operator_id, label, address, network) \
         VALUES ($1, $2, 'w', $3, $4)",
    )
    .bind(id)
    .bind(operator_id)
    .bind(format!("addr_test_{id}"))
    .bind(NETWORK)
    .execute(pool)
    .await
    .expect("insert wallet");
    id
}

/// Insert a `submitting` record under an operator, returning its id.
async fn seed_record(pool: &sqlx::PgPool, operator_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.poe_record \
           (id, operator_id, record_bytes, status, request_id) \
         VALUES ($1, $2, $3, 'submitting', 'req-1')",
    )
    .bind(id)
    .bind(operator_id)
    .bind(vec![0xa1_u8, 0x01, 0x82])
    .execute(pool)
    .await
    .expect("insert poe_record");
    id
}

/// Seed one `pending_spent` canonical UTxO for a wallet at `(tx_hash, index)`, the
/// state an attempt's recorded spend leaves its input in, so a test can assert the
/// sweep leaves it reserved (never restores it on age).
async fn seed_pending_spent_input(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    tx_hash: [u8; 32],
    output_index: i32,
    lovelace: i64,
) {
    sqlx::query(
        "INSERT INTO cw_core.wallet_utxo \
           (wallet_id, tx_hash, output_index, lovelace, state, canonical, source) \
         VALUES ($1, $2, $3, $4, 'pending_spent', true, 'snapshot')",
    )
    .bind(wallet_id)
    .bind(tx_hash.as_slice())
    .bind(output_index)
    .bind(lovelace)
    .execute(pool)
    .await
    .expect("insert pending_spent utxo");
}

/// Record a `recorded` attempt for a record and point the record at it
/// (`current_attempt_id`), the exact record-before-broadcast end-state a submit that
/// never reached the wire leaves behind. The attempt's single input is the
/// `(input_marker, 0)` reference, seeded `pending_spent`.
async fn seed_recorded_attempt(
    pool: &sqlx::PgPool,
    record_id: Uuid,
    wallet_id: Uuid,
    tx_marker: u8,
    input_marker: u8,
) -> Uuid {
    let attempt_id = Uuid::now_v7();
    let input_tx_hash = [input_marker; 32];
    seed_pending_spent_input(pool, wallet_id, input_tx_hash, 0, 5_000_000).await;

    let new_attempt = NewAttempt {
        id: attempt_id,
        kind: AttemptKind::Publish,
        record_id: Some(record_id),
        wallet_id,
        tx_hash: [tx_marker; 32],
        signed_tx: vec![tx_marker, 0x01, 0x02],
        fee_lovelace: 169_197,
        spent_inputs: vec![AttemptInput {
            tx_hash: hex::encode(input_tx_hash),
            index: 0,
            lovelace: 5_000_000,
        }],
        produced_outputs: vec![AttemptOutput {
            index: 0,
            lovelace: 4_800_000,
        }],
        replaces_tx_hash: None,
    };

    let mut tx = pool.begin().await.expect("begin");
    attempt::record_attempt_in_tx(&mut tx, &new_attempt)
        .await
        .expect("record attempt");
    tx.commit().await.expect("commit");

    sqlx::query("UPDATE cw_core.poe_record SET current_attempt_id = $2 WHERE id = $1")
        .bind(record_id)
        .bind(attempt_id)
        .execute(pool)
        .await
        .expect("point record at attempt");

    attempt_id
}

/// Record a `recorded` cancelling REPLACEMENT attempt naming `replaces_tx_hash`,
/// WITHOUT pointing the record at it. Returns the replacement's id. Used to build a
/// replacement chain: a `superseded` original plus its recorded replacement, the
/// state a rollback handoff leaves whose replacement recorded but the record pointer
/// was then cleared (here set up directly so a test can drive the sweep over it).
async fn seed_recorded_replacement(
    pool: &sqlx::PgPool,
    record_id: Uuid,
    wallet_id: Uuid,
    tx_marker: u8,
    input_marker: u8,
    replaces_tx_hash: [u8; 32],
) -> Uuid {
    let attempt_id = Uuid::now_v7();
    let input_tx_hash = [input_marker; 32];
    seed_pending_spent_input(pool, wallet_id, input_tx_hash, 0, 5_000_000).await;

    let new_attempt = NewAttempt {
        id: attempt_id,
        kind: AttemptKind::Replacement,
        record_id: Some(record_id),
        wallet_id,
        tx_hash: [tx_marker; 32],
        signed_tx: vec![tx_marker, 0x01, 0x02],
        fee_lovelace: 169_197,
        spent_inputs: vec![AttemptInput {
            tx_hash: hex::encode(input_tx_hash),
            index: 0,
            lovelace: 5_000_000,
        }],
        produced_outputs: vec![AttemptOutput {
            index: 0,
            lovelace: 4_800_000,
        }],
        replaces_tx_hash: Some(replaces_tx_hash),
    };

    let mut tx = pool.begin().await.expect("begin");
    attempt::record_attempt_in_tx(&mut tx, &new_attempt)
        .await
        .expect("record replacement");
    tx.commit().await.expect("commit");
    attempt_id
}

/// Record a stranded `kind='split'` attempt: a split records before broadcast and
/// advances its source to `pending_spent`, but the broadcast never reached the wire
/// (ambiguous submit / echo mismatch / crash), so it sits `recorded` with
/// `mempool_entered_at` NULL and NO record. Returns the attempt id.
async fn seed_recorded_split_attempt(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    tx_marker: u8,
    source_marker: u8,
) -> Uuid {
    let attempt_id = Uuid::now_v7();
    let source_tx_hash = [source_marker; 32];
    seed_pending_spent_input(pool, wallet_id, source_tx_hash, 0, 20_000_000).await;

    let new_attempt = NewAttempt {
        id: attempt_id,
        kind: AttemptKind::Split,
        record_id: None,
        wallet_id,
        tx_hash: [tx_marker; 32],
        signed_tx: vec![tx_marker, 0x01, 0x02],
        fee_lovelace: 180_000,
        spent_inputs: vec![AttemptInput {
            tx_hash: hex::encode(source_tx_hash),
            index: 0,
            lovelace: 20_000_000,
        }],
        produced_outputs: vec![AttemptOutput {
            index: 0,
            lovelace: 6_000_000,
        }],
        replaces_tx_hash: None,
    };

    let mut tx = pool.begin().await.expect("begin");
    attempt::record_attempt_in_tx(&mut tx, &new_attempt)
        .await
        .expect("record split attempt");
    tx.commit().await.expect("commit");
    attempt_id
}

/// Count available `cardano_submit` split-resume jobs for a split attempt (its
/// payload carries `split_attempt_id`), the side effect a split recovery produces.
async fn count_split_resume_jobs(pool: &sqlx::PgPool, attempt_id: Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM cw_core.job \
         WHERE queue = $1 AND payload->>'split_attempt_id' = $2",
    )
    .bind(SUBMIT_QUEUE)
    .bind(attempt_id.to_string())
    .fetch_one(pool)
    .await
    .expect("count split resume jobs")
}

/// Shift an attempt back by `age`, as if it had been recorded then and nothing had
/// happened to it since.
async fn age_attempt(pool: &sqlx::PgPool, attempt_id: Uuid, age: Duration) {
    sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET created_at = now() - make_interval(secs => $2), \
             updated_at = now() - make_interval(secs => $2) \
         WHERE id = $1",
    )
    .bind(attempt_id)
    .bind(age.as_secs_f64())
    .execute(pool)
    .await
    .expect("age attempt");
}

/// Register the submit queue policy so the recovery re-enqueue resolves a policy.
async fn register_submit_policy(pool: &sqlx::PgPool) {
    gateway_core::runtime::policy::reconcile(pool, &submit_policy())
        .await
        .expect("reconcile submit policy");
}

/// Ask for a stuck transaction to be replaced, as the control plane does.
async fn replace(pool: &sqlx::PgPool, operator_id: Uuid, attempt_id: Uuid) -> ReplaceOutcome {
    let mut tx = pool.begin().await.expect("begin");
    let outcome = replace_stuck_in_tx(&mut tx, operator_id, attempt_id)
        .await
        .expect("replace");
    tx.commit().await.expect("commit");
    outcome
}

/// Bring every submit job to an end.
async fn finish_submit_jobs(pool: &sqlx::PgPool, state: &str) {
    sqlx::query(
        "UPDATE cw_core.job SET state = $2, finished_at = now() \
         WHERE queue = $1 AND state IN ('available', 'running')",
    )
    .bind(SUBMIT_QUEUE)
    .bind(state)
    .execute(pool)
    .await
    .expect("finish jobs");
}

/// Mark an attempt superseded.
async fn supersede(pool: &sqlx::PgPool, attempt_id: Uuid) {
    sqlx::query("UPDATE cw_core.chain_attempt SET status = 'superseded' WHERE id = $1")
        .bind(attempt_id)
        .execute(pool)
        .await
        .expect("supersede");
}

/// Count available `cardano_submit` jobs for a record (its payload carries the
/// record id), the side effect a recovery re-enqueue produces.
async fn count_submit_jobs(pool: &sqlx::PgPool, record_id: Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM cw_core.job \
         WHERE queue = $1 AND payload->>'record_id' = $2",
    )
    .bind(SUBMIT_QUEUE)
    .bind(record_id.to_string())
    .fetch_one(pool)
    .await
    .expect("count submit jobs")
}

/// A record's `(status, current_attempt_id)`.
async fn read_record(pool: &sqlx::PgPool, record_id: Uuid) -> (String, Option<Uuid>) {
    sqlx::query_as::<_, (String, Option<Uuid>)>(
        "SELECT status, current_attempt_id FROM cw_core.poe_record WHERE id = $1",
    )
    .bind(record_id)
    .fetch_one(pool)
    .await
    .expect("read record")
}

/// Count `refund_intent` rows for a record.
async fn count_refunds(pool: &sqlx::PgPool, record_id: Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM cw_core.refund_intent WHERE record_id = $1")
        .bind(record_id)
        .fetch_one(pool)
        .await
        .expect("count refunds")
}

/// The state of a wallet UTxO, or `None` when no row exists.
async fn utxo_state(pool: &sqlx::PgPool, wallet_id: Uuid, input_marker: u8) -> Option<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT state FROM cw_core.wallet_utxo \
         WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = 0",
    )
    .bind(wallet_id)
    .bind([input_marker; 32].as_slice())
    .fetch_optional(pool)
    .await
    .expect("read utxo state")
}

/// An attempt's status string.
async fn attempt_status(pool: &sqlx::PgPool, attempt_id: Uuid) -> String {
    sqlx::query_scalar::<_, String>("SELECT status FROM cw_core.chain_attempt WHERE id = $1")
        .bind(attempt_id)
        .fetch_one(pool)
        .await
        .expect("read attempt status")
}

/// Count `chain.attempt.stranded` events on an attempt subject.
async fn count_stranded_alerts(pool: &sqlx::PgPool, attempt_id: Uuid) -> i64 {
    count_attempt_events(pool, attempt_id, CHAIN_RECOVER_STRANDED_EVENT).await
}

/// Count the events of one type on an attempt subject.
async fn count_attempt_events(pool: &sqlx::PgPool, attempt_id: Uuid, event_type: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM cw_core.subject_event \
         WHERE subject_kind = 'chain_attempt' AND subject_id = $1 AND event_type = $2",
    )
    .bind(attempt_id.to_string())
    .bind(event_type)
    .fetch_one(pool)
    .await
    .expect("count attempt events")
}

// ---------------------------------------------------------------------------
// Migration shape.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn migration_0022_creates_the_stranded_recovery_index() {
    let db = TestDb::fresh().await.expect("test database");
    let found: Option<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes \
         WHERE schemaname = 'cw_core' AND indexname = 'chain_attempt_stranded_idx'",
    )
    .fetch_optional(&db.pool)
    .await
    .expect("read index catalogue");
    assert!(
        found.is_some(),
        "the stranded-attempt recovery index must exist on a freshly migrated database"
    );
}

// ---------------------------------------------------------------------------
// (a) Re-enqueue past the grace; a fresh attempt within the grace is left alone.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_stranded_attempt_past_the_grace_gets_a_submit_re_enqueued() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let attempt_id = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x11, 0x22).await;
    // Age it past the one-second grace but well inside the one-hour alert horizon.
    age_attempt(&db.pool, attempt_id, Duration::from_secs(120)).await;

    assert_eq!(count_submit_jobs(&db.pool, record_id).await, 0);

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");

    assert_eq!(summary.re_enqueued, 1, "one stranded attempt re-enqueued");
    assert_eq!(summary.alerted, 0, "not yet past the alert horizon");
    assert_eq!(
        count_submit_jobs(&db.pool, record_id).await,
        1,
        "a cardano_submit job is now available for the record"
    );
    // The record, its recorded attempt, and its reserved input are untouched: the
    // re-broadcast happens on the submit queue, not here.
    let (status, current) = read_record(&db.pool, record_id).await;
    assert_eq!(status, "submitting");
    assert_eq!(current, Some(attempt_id));
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "recorded");
    assert_eq!(
        utxo_state(&db.pool, wallet_id, 0x22).await.as_deref(),
        Some("pending_spent"),
        "the input stays reserved"
    );
    assert_eq!(count_refunds(&db.pool, record_id).await, 0);
}

#[tokio::test]
async fn a_fresh_recorded_attempt_within_the_grace_is_left_alone() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    // No ageing: the attempt was just recorded, well inside the grace. This is the
    // normal record-before-broadcast window a live submit owns; the sweep must never
    // race it.
    let _attempt_id = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x33, 0x44).await;

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");

    assert_eq!(
        summary.re_enqueued, 0,
        "a within-grace attempt is not swept"
    );
    assert_eq!(summary.alerted, 0);
    assert_eq!(
        count_submit_jobs(&db.pool, record_id).await,
        0,
        "no submit job is enqueued for a within-grace attempt"
    );
}

// ---------------------------------------------------------------------------
// (b) The re-enqueue is idempotent: sweeping twice nets one job.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn re_enqueue_is_idempotent_across_two_sweep_passes() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let attempt_id = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x55, 0x66).await;
    age_attempt(&db.pool, attempt_id, Duration::from_secs(120)).await;

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());

    let first = handler.run_once().await.expect("first sweep");
    assert_eq!(first.re_enqueued, 1);

    // The first job is still `available` (nothing drained it).
    let second = handler.run_once().await.expect("second sweep");
    assert_eq!(
        second.re_enqueued, 0,
        "the second sweep enqueues nothing new"
    );

    assert_eq!(
        count_submit_jobs(&db.pool, record_id).await,
        1,
        "exactly one submit job exists across two sweeps"
    );
}

// ---------------------------------------------------------------------------
// (c) Past the alert horizon: a one-shot alert is raised AND the re-enqueue still
//     applies, but NOTHING is refunded/abandoned/restored on age.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn past_the_alert_horizon_the_sweep_alerts_once_and_never_refunds_on_age() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let attempt_id = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x77, 0x88).await;
    // Age it well past the one-hour alert horizon.
    age_attempt(&db.pool, attempt_id, Duration::from_secs(7200)).await;

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());

    let first = handler.run_once().await.expect("first sweep");
    assert_eq!(first.alerted, 1, "the stranded alert fired once");
    assert_eq!(
        first.re_enqueued, 1,
        "the re-enqueue still applies past the alert horizon"
    );

    // The alert is one-shot: a second pass does NOT re-alert, although the attempt is
    // not sent again while the first job is in the queue.
    let second = handler.run_once().await.expect("second sweep");
    assert_eq!(second.alerted, 0, "the alert does not re-fire");
    assert_eq!(second.re_enqueued, 0);
    let third = handler.run_once().await.expect("third sweep");
    assert_eq!(third.alerted, 0);

    assert_eq!(
        count_stranded_alerts(&db.pool, attempt_id).await,
        1,
        "exactly one stranded alert exists across two passes"
    );

    // CRITICAL: age never moves money or inputs. The attempt is still recorded, the
    // record still live, the input still reserved, and NO refund exists. A
    // no-validity-interval tx may still be in a mempool, so an age-based abandon would
    // be a double-spend + double-pay.
    assert_eq!(
        attempt_status(&db.pool, attempt_id).await,
        "recorded",
        "the stranded attempt is NOT abandoned on age"
    );
    let (status, current) = read_record(&db.pool, record_id).await;
    assert_eq!(status, "submitting", "the record stays live (not refunded)");
    assert_eq!(current, Some(attempt_id));
    assert_eq!(
        utxo_state(&db.pool, wallet_id, 0x88).await.as_deref(),
        Some("pending_spent"),
        "the input stays reserved (never restored on age)"
    );
    assert_eq!(
        count_refunds(&db.pool, record_id).await,
        0,
        "NO refund is written on age"
    );
}

// ---------------------------------------------------------------------------
// (d) A confirmed / terminal record, or one riding a fresher generation, is
//     untouched.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_confirmed_record_is_never_swept() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let attempt_id = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0xbb, 0xcc).await;
    age_attempt(&db.pool, attempt_id, Duration::from_secs(7200)).await;

    // Flip the record terminal (a confirmed record whose stranded attempt is a stale
    // generation the confirm authority already left behind). The sweep must skip it.
    sqlx::query("UPDATE cw_core.poe_record SET status = 'confirmed' WHERE id = $1")
        .bind(record_id)
        .execute(&db.pool)
        .await
        .expect("flip record confirmed");

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");

    assert_eq!(summary.re_enqueued, 0);
    assert_eq!(summary.alerted, 0);
    assert_eq!(count_refunds(&db.pool, record_id).await, 0);
    assert_eq!(count_submit_jobs(&db.pool, record_id).await, 0);
    let (status, _) = read_record(&db.pool, record_id).await;
    assert_eq!(status, "confirmed", "a confirmed record is left untouched");
}

#[tokio::test]
async fn a_record_no_longer_riding_the_stranded_attempt_is_not_swept() {
    // A stranded recorded attempt the record NO LONGER rides (current_attempt_id
    // points at a different generation) must not be re-enqueued or alerted: acting on
    // the stale one would double-submit. The guard is `r.current_attempt_id = a.id`,
    // so a record whose pointer has moved on never matches the stranded scan.
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let stale_attempt = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0xab, 0xcd).await;
    age_attempt(&db.pool, stale_attempt, Duration::from_secs(7200)).await;

    // Point the record's current_attempt_id at a DIFFERENT live generation. The FK
    // only requires a chain_attempt row to exist (its record_id need not match), so a
    // separate record's broadcast attempt is a valid, clearly-distinct pointer. The
    // one-active-per-record index is per record_id, so a second record's attempt does
    // not collide with the stale one.
    let other_record = seed_record(&db.pool, operator_id).await;
    let fresher = Uuid::now_v7();
    let mut tx = db.pool.begin().await.expect("begin");
    attempt::record_attempt_in_tx(
        &mut tx,
        &NewAttempt {
            id: fresher,
            kind: AttemptKind::Publish,
            record_id: Some(other_record),
            wallet_id,
            tx_hash: [0xef; 32],
            signed_tx: vec![0xef],
            fee_lovelace: 169_197,
            spent_inputs: vec![AttemptInput {
                tx_hash: hex::encode([0x01; 32]),
                index: 0,
                lovelace: 5_000_000,
            }],
            produced_outputs: vec![],
            replaces_tx_hash: None,
        },
    )
    .await
    .expect("record fresher attempt");
    tx.commit().await.expect("commit");
    sqlx::query("UPDATE cw_core.poe_record SET current_attempt_id = $2 WHERE id = $1")
        .bind(record_id)
        .bind(fresher)
        .execute(&db.pool)
        .await
        .expect("re-point record at a different generation");

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");

    assert_eq!(
        summary.re_enqueued, 0,
        "a stale attempt the record no longer rides is not re-enqueued"
    );
    assert_eq!(summary.alerted, 0, "and not alerted");
    assert_eq!(count_submit_jobs(&db.pool, record_id).await, 0);
    assert_eq!(count_refunds(&db.pool, record_id).await, 0);
    // The stale attempt is untouched (still recorded).
    assert_eq!(attempt_status(&db.pool, stale_attempt).await, "recorded");
}

// ---------------------------------------------------------------------------
// Stranded split recovery. A split records before broadcast and advances its source
// to `pending_spent`, but has no record and no confirm loader sees a recorded+NULL
// attempt, so a broadcast that never reached the wire would leave the source spent
// forever, shrinking the wallet. The sweep must include splits and re-enqueue an
// idempotent re-broadcast, so the source can recover (land -> confirm) or be
// abandoned-and-restored on a deterministic reject.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_stranded_split_past_the_grace_gets_a_split_resume_re_enqueued() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let attempt_id = seed_recorded_split_attempt(&db.pool, wallet_id, 0x31, 0x32).await;
    age_attempt(&db.pool, attempt_id, Duration::from_secs(120)).await;

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");

    assert_eq!(
        summary.re_enqueued, 1,
        "a stranded split past the grace gets a split-resume re-enqueued"
    );
    assert_eq!(
        count_split_resume_jobs(&db.pool, attempt_id).await,
        1,
        "a split-resume job keyed by the split's attempt id is enqueued"
    );

    // The sweep itself never moves money or inputs: the split stays recorded and its
    // source stays reserved (the re-broadcast and any abandon happen on the submit
    // queue, on a real proof, not on age).
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "recorded");
    assert_eq!(
        utxo_state(&db.pool, wallet_id, 0x32).await,
        Some("pending_spent".to_string()),
        "the sweep leaves the split source reserved, never restored on age"
    );

    // Idempotent: a second sweep nets one split-resume job, not two.
    let again = handler.run_once().await.expect("second sweep");
    assert_eq!(again.re_enqueued, 0, "one split-resume job at a time");
    assert_eq!(count_split_resume_jobs(&db.pool, attempt_id).await, 1);
}

/// A replacement that was asked for and never made leaves the record to nobody: it cannot
/// be replaced again, because a replacement seems to be on its way. The sweep gives it
/// back to its original once the submit job is gone, whether or not the original was sent.
#[tokio::test]
async fn a_record_whose_replacement_was_never_made_returns_to_its_original() {
    for status in ["recorded", "stuck"] {
        let db = TestDb::fresh().await.expect("test database");
        register_submit_policy(&db.pool).await;
        let operator_id = seed_operator(&db.pool).await;
        let wallet_id = seed_wallet(&db.pool, operator_id).await;
        let record_id = seed_record(&db.pool, operator_id).await;
        let original = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x51, 0x52).await;
        age_attempt(&db.pool, original, Duration::from_secs(1800)).await;
        sqlx::query(
            "UPDATE cw_core.chain_attempt SET status = $2, \
                 mempool_entered_at = CASE WHEN $2 = 'stuck' THEN created_at END \
             WHERE id = $1",
        )
        .bind(original)
        .bind(status)
        .execute(&db.pool)
        .await
        .expect("set status");
        let enqueued = ReplaceOutcome::Enqueued { record_id };
        assert_eq!(replace(&db.pool, operator_id, original).await, enqueued);
        let handler = ChainRecoverHandler::new(db.pool.clone(), config());

        handler.run_once().await.expect("sweep runs");
        assert_eq!(
            read_record(&db.pool, record_id).await.1,
            None,
            "{status}: the submit job is still to make the replacement"
        );

        finish_submit_jobs(&db.pool, "failed").await;
        handler.run_once().await.expect("sweep runs");
        let (record_status, riding) = read_record(&db.pool, record_id).await;
        assert_eq!(record_status, "submitted", "{status}");
        assert_eq!(riding, Some(original), "{status}");
        assert_eq!(count_refunds(&db.pool, record_id).await, 0, "{status}");
        assert_eq!(
            utxo_state(&db.pool, wallet_id, 0x52).await,
            Some("pending_spent".to_string()),
            "{status}"
        );
        assert_eq!(
            replace(&db.pool, operator_id, original).await,
            enqueued,
            "{status}: and it can be replaced again"
        );
    }
}

/// The original can be settled at the moment its record is to be given back. The one that
/// settles it has it locked and goes on to its record, so the sweep, which holds the record,
/// must not wait for it.
#[tokio::test]
async fn an_original_that_is_being_settled_does_not_take_its_record_back() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let original = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x55, 0x56).await;
    age_attempt(&db.pool, original, Duration::from_secs(1800)).await;
    replace(&db.pool, operator_id, original).await;
    finish_submit_jobs(&db.pool, "failed").await;

    let mut settling = db.pool.begin().await.expect("begin");
    sqlx::query("UPDATE cw_core.chain_attempt SET status = 'stuck' WHERE id = $1")
        .bind(original)
        .execute(&mut *settling)
        .await
        .expect("settle the original");
    gateway_core::events::append_subject_event(
        &mut settling,
        "chain_attempt",
        &original.to_string(),
        "attempt_abandoned",
        &serde_json::json!({}),
    )
    .await
    .expect("tell of it");
    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    tokio::time::timeout(Duration::from_secs(10), handler.run_once())
        .await
        .expect("the sweep waits for nobody")
        .expect("sweep runs");
    assert_eq!(read_record(&db.pool, record_id).await.1, None);
    settling.rollback().await.expect("nothing came of it");

    handler.run_once().await.expect("sweep runs");
    assert_eq!(read_record(&db.pool, record_id).await.1, Some(original));
}

/// A replacement that finds no wallet is not waited for without end: nobody sends the
/// original again meanwhile. Past the limit the original has its record back and is sent,
/// and the operator is told.
#[tokio::test]
async fn a_replacement_that_waits_too_long_is_given_up() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let original = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x53, 0x54).await;
    age_attempt(&db.pool, original, Duration::from_secs(1800)).await;
    assert_eq!(
        replace(&db.pool, operator_id, original).await,
        ReplaceOutcome::Enqueued { record_id }
    );
    sqlx::query("UPDATE cw_core.job SET deadline = deadline - $1::interval")
        .bind(WALLET_WAIT_LIMIT)
        .execute(&db.pool)
        .await
        .expect("let the time pass");

    let queues = [SUBMIT_QUEUE.to_string()];
    let runnable = claim_batch(&db.pool, "worker", &queues, 1)
        .await
        .expect("claim");
    assert!(runnable.is_empty(), "the replacement is no longer tried");
    let summary = ChainRecoverHandler::new(db.pool.clone(), config())
        .run_once()
        .await
        .expect("sweep runs");
    assert_eq!(read_record(&db.pool, record_id).await.1, Some(original));
    assert_eq!(summary.re_enqueued, 1, "the original is sent again");
    assert_eq!(
        count_attempt_events(&db.pool, original, REPLACEMENT_FAILED_EVENT).await,
        1
    );
}

/// The attempts a record has been through do not keep it from its live one: the second
/// replacement of a record always has two superseded transactions behind it.
#[tokio::test]
async fn a_record_returns_to_its_live_attempt_past_every_superseded_one() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let original = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x81, 0x82).await;
    supersede(&db.pool, original).await;
    let first =
        seed_recorded_replacement(&db.pool, record_id, wallet_id, 0x83, 0x84, [0x81; 32]).await;
    supersede(&db.pool, first).await;
    let second =
        seed_recorded_replacement(&db.pool, record_id, wallet_id, 0x85, 0x86, [0x83; 32]).await;
    sqlx::query(
        "UPDATE cw_core.poe_record SET status = 'submitted', current_attempt_id = NULL \
         WHERE id = $1",
    )
    .bind(record_id)
    .execute(&db.pool)
    .await
    .expect("take the record off its attempt");
    age_attempt(&db.pool, second, Duration::from_secs(120)).await;

    let summary = ChainRecoverHandler::new(db.pool.clone(), config())
        .run_once()
        .await
        .expect("sweep runs");
    assert_eq!(read_record(&db.pool, record_id).await.1, Some(second));
    assert_eq!(summary.re_enqueued, 1, "and it is sent again");
}

/// Mempools forget transactions, so one that a node took and that has not landed is sent
/// again now and then. One that is on chain, or was sent a moment ago, is not.
#[tokio::test]
async fn a_transaction_that_does_not_land_is_sent_again() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let mut attempts = Vec::new();
    for (marker, status, block_height) in [
        (0xA0, "broadcast", None),
        (0xA2, "stuck", None),
        (0xA4, "broadcast", Some(100_i64)),
    ] {
        let record_id = seed_record(&db.pool, operator_id).await;
        let attempt_id =
            seed_recorded_attempt(&db.pool, record_id, wallet_id, marker, marker + 1).await;
        attempts.push((attempt_id, status, block_height));
    }
    let split = seed_recorded_split_attempt(&db.pool, wallet_id, 0xA6, 0xA7).await;
    attempts.push((split, "stuck", None));
    for (attempt_id, status, block_height) in attempts {
        sqlx::query(
            "UPDATE cw_core.chain_attempt \
             SET status = $2, block_height = $3, mempool_entered_at = now() WHERE id = $1",
        )
        .bind(attempt_id)
        .bind(status)
        .bind(block_height)
        .execute(&db.pool)
        .await
        .expect("put on the wire");
        age_attempt(&db.pool, attempt_id, RESEND_AFTER / 2).await;
    }
    let handler = ChainRecoverHandler::new(db.pool.clone(), config());

    let summary = handler.run_once().await.expect("sweep runs");
    assert_eq!(summary.re_enqueued, 0, "sent a moment ago");

    sqlx::query("UPDATE cw_core.chain_attempt SET updated_at = updated_at - $1::interval")
        .bind(format!("{} seconds", RESEND_AFTER.as_secs()))
        .execute(&db.pool)
        .await
        .expect("wait");
    let summary = handler.run_once().await.expect("sweep runs");
    assert_eq!(summary.re_enqueued, 3, "all but the one on chain");
    assert_eq!(count_split_resume_jobs(&db.pool, split).await, 1);
}

/// The older a transaction that does not land, the longer it is left alone between two sends,
/// up to an hour. It is never given up.
#[tokio::test]
async fn an_old_transaction_is_sent_again_less_often() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let hour = Duration::from_secs(3600);
    for (marker, age, pause) in [
        (0xA0, hour, Duration::from_secs(6 * 60)),
        (0xA2, 5 * hour, hour / 2),
        (0xA4, 1000 * hour, hour),
    ] {
        let attempt = seed_recorded_split_attempt(&db.pool, wallet_id, marker, marker + 1).await;
        for (quiet, expected) in [(pause * 9 / 10, 0), (pause * 11 / 10, 1)] {
            age_attempt(&db.pool, attempt, age).await;
            sqlx::query(
                "UPDATE cw_core.chain_attempt \
                    SET updated_at = now() - make_interval(secs => $2) WHERE id = $1",
            )
            .bind(attempt)
            .bind(quiet.as_secs_f64())
            .execute(&db.pool)
            .await
            .expect("last sent");
            let summary = handler.run_once().await.expect("sweep runs");
            assert_eq!(
                summary.re_enqueued, expected,
                "{age:?} old, quiet for {quiet:?}"
            );
        }
        finish_submit_jobs(&db.pool, "failed").await;
    }
}

/// Attempts that cannot be sent do not keep the others waiting, however many they are.
#[tokio::test]
async fn attempts_that_keep_failing_do_not_starve_the_rest() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    sqlx::query(
        "INSERT INTO cw_core.chain_attempt \
           (id, kind, wallet_id, tx_hash, signed_tx, fee_lovelace, spent_inputs, \
            produced_outputs, status, created_at, updated_at) \
         SELECT gen_random_uuid(), 'split', $1, sha256(n::text::bytea), '\\x00', 1, '[]', '[]', \
                'recorded', now() - interval '1 day', now() - interval '1 day' \
         FROM generate_series(1, $2) n",
    )
    .bind(wallet_id)
    .bind(RECOVER_BATCH_LIMIT)
    .execute(&db.pool)
    .await
    .expect("seed a full batch");
    let latest = seed_recorded_split_attempt(&db.pool, wallet_id, 0xB1, 0xB2).await;
    age_attempt(&db.pool, latest, Duration::from_secs(3600)).await;
    let handler = ChainRecoverHandler::new(db.pool.clone(), config());

    for _ in 0..2 {
        handler.run_once().await.expect("sweep runs");
        finish_submit_jobs(&db.pool, "failed").await;
    }
    assert_eq!(count_split_resume_jobs(&db.pool, latest).await, 1);
}

/// A submit job that has not run yet, or runs now, is not doubled by the sweep.
#[tokio::test]
async fn an_attempt_a_submit_job_is_seeing_to_is_left_to_it() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let record_id = seed_record(&db.pool, operator_id).await;
    let publish = seed_recorded_attempt(&db.pool, record_id, wallet_id, 0x91, 0x92).await;
    let split = seed_recorded_split_attempt(&db.pool, wallet_id, 0x93, 0x94).await;
    for attempt in [publish, split] {
        age_attempt(&db.pool, attempt, Duration::from_secs(120)).await;
    }
    for payload in [
        serde_json::json!({ "request_id": "req", "record_id": record_id }),
        serde_json::json!({ "split_attempt_id": split }),
    ] {
        enqueue(&db.pool, SUBMIT_QUEUE, &payload, EnqueueOptions::default())
            .await
            .expect("enqueue");
    }

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");
    assert_eq!(summary.re_enqueued, 0);

    finish_submit_jobs(&db.pool, "completed").await;
    let summary = handler.run_once().await.expect("sweep runs");
    assert_eq!(summary.re_enqueued, 2);
}

#[tokio::test]
async fn a_fresh_split_within_the_grace_is_left_alone() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;

    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    // A freshly recorded split (its created_at is now) is within the grace, so the
    // sweep must not race the submit that may still be broadcasting it.
    let attempt_id = seed_recorded_split_attempt(&db.pool, wallet_id, 0x41, 0x42).await;

    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let summary = handler.run_once().await.expect("sweep runs");

    assert_eq!(
        summary.re_enqueued, 0,
        "a fresh split within the grace is left alone"
    );
    assert_eq!(count_split_resume_jobs(&db.pool, attempt_id).await, 0);
}

/// A paid record whose submit job died on its last attempt, before any transaction was
/// recorded, leaves nothing for the rest of the recovery to hold on to.
#[tokio::test]
async fn a_record_whose_submit_job_died_is_enqueued_again_or_refunded() {
    let db = TestDb::fresh().await.expect("test database");
    register_submit_policy(&db.pool).await;
    let operator_id = seed_operator(&db.pool).await;
    let wallet_id = seed_wallet(&db.pool, operator_id).await;
    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let end_jobs = |state: &'static str| {
        sqlx::query("UPDATE cw_core.job SET state = $1, finished_at = now()")
            .bind(state)
            .execute(&db.pool)
    };
    let set_age = |minutes: i32| {
        sqlx::query("UPDATE cw_core.poe_record SET created_at = now() - make_interval(mins => $1)")
            .bind(minutes)
            .execute(&db.pool)
    };
    // Riding a recorded transaction, which may be on the wire.
    let riding = seed_record(&db.pool, operator_id).await;
    seed_recorded_attempt(&db.pool, riding, wallet_id, 0x31, 0x32).await;
    let stranded = seed_record(&db.pool, operator_id).await;

    set_age(5).await.expect("age the records");
    for _ in 0..2 {
        handler.run_once().await.expect("sweep");
    }
    assert_eq!(count_submit_jobs(&db.pool, stranded).await, 1);
    assert_eq!(read_record(&db.pool, stranded).await.0, "submitting");

    end_jobs("failed").await.expect("the job dies again");
    set_age(61).await.expect("age the records");
    for _ in 0..2 {
        handler.run_once().await.expect("sweep");
    }
    assert_eq!(count_submit_jobs(&db.pool, stranded).await, 1);
    assert_eq!(read_record(&db.pool, stranded).await.0, "permanent_failure");
    assert_eq!(count_refunds(&db.pool, stranded).await, 1);
    assert_eq!(read_record(&db.pool, riding).await.0, "submitting");
    assert_eq!(count_refunds(&db.pool, riding).await, 0);
}

/// Publishes nobody can send are the operator's to know about, once per episode.
#[tokio::test]
async fn publishes_waiting_too_long_alert_the_operator_once() {
    let db = TestDb::fresh().await.expect("test database");
    let operator_id = seed_operator(&db.pool).await;
    for _ in 0..3 {
        seed_record(&db.pool, operator_id).await;
    }
    let handler = ChainRecoverHandler::new(db.pool.clone(), config());
    let set_age = |minutes: i32| {
        sqlx::query("UPDATE cw_core.poe_record SET created_at = now() - make_interval(mins => $1)")
            .bind(minutes)
            .execute(&db.pool)
    };

    set_age(5).await.expect("age the records");
    assert_eq!(handler.run_once().await.expect("sweep").alerted, 0);
    set_age(11).await.expect("age the records");
    assert_eq!(handler.run_once().await.expect("sweep").alerted, 1);
    assert_eq!(handler.run_once().await.expect("sweep").alerted, 0);

    let alerts: Vec<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT subject_id, payload->'records' FROM cw_core.subject_event WHERE event_type = $1",
    )
    .bind(CHAIN_PUBLISH_WAITING_EVENT)
    .fetch_all(&db.pool)
    .await
    .expect("read alerts");
    assert_eq!(alerts, [(operator_id.to_string(), serde_json::json!(3))]);
}

// ---------------------------------------------------------------------------
// Queue identity.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_recover_queue_name_is_stable() {
    assert_eq!(CHAIN_RECOVER_QUEUE, "cardano_recover");
    assert_eq!(AttemptStatus::Recorded.as_str(), "recorded");
}
