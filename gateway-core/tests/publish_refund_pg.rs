//! A publish that fails for good gives the account back what the publish took, the network
//! and the service fee, and nothing of what its uploads took: those bytes are stored.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.

#![cfg(feature = "pg-tests")]

use gateway_core::chain::confirm::{
    record_permanent_failure, RefundReason, REFUND_INTENT_EVENT_TYPE,
};
use gateway_core::ledger::journal::{
    insert_ledger_entry, load_balance_micros, register_kind, LedgerEntry,
};
use gateway_core::testsupport::TestDb;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------

/// Seed an operator + account and return both ids.
async fn seed_account(pool: &sqlx::PgPool) -> (Uuid, Uuid) {
    let operator_id = Uuid::now_v7();
    let account_id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_core.operator (id, label) VALUES ($1, 'test')")
        .bind(operator_id)
        .execute(pool)
        .await
        .expect("insert operator");
    sqlx::query("INSERT INTO cw_api.account (id) VALUES ($1)")
        .bind(account_id)
        .execute(pool)
        .await
        .expect("insert account anchor");
    sqlx::query(
        "INSERT INTO cw_core.account_detail (account_id, operator_id, status) \
         VALUES ($1, $2, 'active')",
    )
    .bind(account_id)
    .bind(operator_id)
    .execute(pool)
    .await
    .expect("insert account detail");
    (operator_id, account_id)
}

// ---------------------------------------------------------------------------
// Assertion helpers.
// ---------------------------------------------------------------------------

async fn cardano_refund_intent_count(pool: &sqlx::PgPool, record_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cw_core.refund_intent WHERE record_id = $1")
        .bind(record_id)
        .fetch_one(pool)
        .await
        .expect("count cardano intents")
}

/// Seed a `submitting` PoE record owned by `account_id`, returning its id. The
/// account ownership is what links the auto-refund credit back to the right balance.
async fn seed_record_for_account(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    account_id: Uuid,
) -> (Uuid, Uuid) {
    let wallet_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.operator_wallet (id, registrar_operator_id, label, address, network) \
         VALUES ($1, $2, 'w', $3, 'preprod')",
    )
    .bind(wallet_id)
    .bind(operator_id)
    .bind(format!("addr_test_{wallet_id}"))
    .execute(pool)
    .await
    .expect("insert wallet");

    let record_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.poe_record \
           (id, operator_id, wallet_id, account_id, record_bytes, status, request_id) \
         VALUES ($1, $2, $3, $4, $5, 'submitting', $6)",
    )
    .bind(record_id)
    .bind(operator_id)
    .bind(wallet_id)
    .bind(account_id)
    .bind(vec![0xa1u8; 16])
    .bind(format!("req-{record_id}"))
    .execute(pool)
    .await
    .expect("insert poe_record");
    (record_id, wallet_id)
}

/// Fund an account with a vendor `topup` credit so a publish debit does not overdraw.
async fn fund_account(pool: &sqlx::PgPool, account_id: Uuid, micros: i64) {
    register_kind(pool, "topup", false, "vendor")
        .await
        .expect("register topup");
    insert_ledger_entry(
        pool,
        &LedgerEntry {
            account_id,
            kind: "topup".to_string(),
            amount_micros: micros,
            r#ref: Some(format!("fund-{account_id}")),
            quote_id: None,
            metadata: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .expect("fund account");
}

/// Write the network+service publish debit the publish route would have written for
/// `record_id` (`kind = poe_publish`, `ref = record id`, signed negative).
async fn seed_publish_debit(pool: &sqlx::PgPool, account_id: Uuid, record_id: Uuid, micros: i64) {
    insert_ledger_entry(
        pool,
        &LedgerEntry {
            account_id,
            kind: "poe_publish".to_string(),
            amount_micros: -micros,
            r#ref: Some(record_id.to_string()),
            quote_id: None,
            metadata: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .expect("seed publish debit");
}

/// Write a separate storage debit (`kind = storage_upload`) keyed on an upload, the
/// charge the publish-failure refund must NEVER reverse (the bytes are on Arweave).
async fn seed_storage_debit(pool: &sqlx::PgPool, account_id: Uuid, micros: i64) {
    insert_ledger_entry(
        pool,
        &LedgerEntry {
            account_id,
            kind: "storage_upload".to_string(),
            amount_micros: -micros,
            r#ref: Some(format!("upload-{account_id}")),
            quote_id: None,
            metadata: serde_json::json!({}),
            request_id: None,
        },
    )
    .await
    .expect("seed storage debit");
}

/// Sum the auto-refund credit (`kind = refund_rollback`) the engine wrote for a
/// record, in micro-USD (positive).
async fn publish_refund_credit_micros(pool: &sqlx::PgPool, record_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COALESCE(SUM(amount_micros), 0)::bigint FROM cw_core.balance_ledger \
         WHERE kind = 'refund_rollback' AND ref = $1",
    )
    .bind(record_id.to_string())
    .fetch_one(pool)
    .await
    .expect("sum refund credit")
}

/// Read the single `poe.refund-intent` event payload on the record's subject.
async fn cardano_refund_event_payload(pool: &sqlx::PgPool, record_id: Uuid) -> serde_json::Value {
    sqlx::query_scalar(
        "SELECT payload FROM cw_core.subject_event \
         WHERE subject_kind = 'poe_record' AND subject_id = $1 AND event_type = $2",
    )
    .bind(record_id.to_string())
    .bind(REFUND_INTENT_EVENT_TYPE)
    .fetch_one(pool)
    .await
    .expect("read refund-intent payload")
}

// ---------------------------------------------------------------------------
// The auto-refund: a permanent failure credits the network+service publish debit
// back to the account itself, idempotently, storage excluded.
// ---------------------------------------------------------------------------

/// A permanent publish failure auto-credits the exact network+service publish debit
/// back to `cw_core.balance`, carries the amount on the `poe.refund-intent` event,
/// is idempotent across a re-run, and never reverses the separate storage charge.
#[tokio::test]
async fn a_permanent_failure_auto_credits_the_publish_debit_storage_excluded() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (operator_id, account_id) = seed_account(&db.pool).await;
    let (record_id, _wallet_id) = seed_record_for_account(&db.pool, operator_id, account_id).await;

    // Fund the account, then write the publish debit (network+service) and a SEPARATE
    // storage debit (the upload charge that is sunk once the bytes are on Arweave).
    let publish_micros: i64 = 7_000_000;
    let storage_micros: i64 = 3_000_000;
    fund_account(&db.pool, account_id, 20_000_000).await;
    seed_publish_debit(&db.pool, account_id, record_id, publish_micros).await;
    seed_storage_debit(&db.pool, account_id, storage_micros).await;

    let balance_before = load_balance_micros(&db.pool, account_id)
        .await
        .expect("balance before");
    assert_eq!(
        balance_before,
        20_000_000 - publish_micros - storage_micros,
        "the account paid both the publish and the storage charge"
    );

    // Drive the record to permanent failure.
    let owned = record_permanent_failure(
        &db.pool,
        record_id,
        RefundReason::RollbackRetriesExhausted,
        &serde_json::json!({ "reason": "rollback_retries_exhausted" }),
    )
    .await
    .expect("permanent failure");
    assert!(owned, "this call owns the refund");

    // (a) The balance was credited by exactly the publish debit (network+service);
    // the storage charge is untouched.
    assert_eq!(
        publish_refund_credit_micros(&db.pool, record_id).await,
        publish_micros,
        "the auto-refund credit equals the network+service publish debit"
    );
    assert_eq!(
        load_balance_micros(&db.pool, account_id)
            .await
            .expect("balance after"),
        balance_before + publish_micros,
        "the balance recovered exactly the publish charge, storage still spent"
    );

    // (b) The refund-intent event carries the auto-credited amount so the operator
    // can display it without summing the ledger.
    let payload = cardano_refund_event_payload(&db.pool, record_id).await;
    assert_eq!(
        payload["refund_usd_micros"],
        serde_json::json!(publish_micros),
        "the refund-intent event carries the credited amount"
    );
}

/// Re-running the permanent-failure path nets exactly ONE refund credit: the first
/// run owns the flip and writes the credit; a converging or replayed run finds the
/// record already terminal (or collides on the (kind, ref) idempotency index) and
/// adds nothing.
#[tokio::test]
async fn the_auto_refund_credit_is_idempotent() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (operator_id, account_id) = seed_account(&db.pool).await;
    let (record_id, _wallet_id) = seed_record_for_account(&db.pool, operator_id, account_id).await;

    let publish_micros: i64 = 4_500_000;
    fund_account(&db.pool, account_id, 10_000_000).await;
    seed_publish_debit(&db.pool, account_id, record_id, publish_micros).await;

    // First run owns the refund.
    let first = record_permanent_failure(
        &db.pool,
        record_id,
        RefundReason::RollbackRetriesExhausted,
        &serde_json::json!({}),
    )
    .await
    .expect("first permanent failure");
    assert!(first, "the first run owns the flip and the credit");

    let balance_after_first = load_balance_micros(&db.pool, account_id)
        .await
        .expect("balance after first");

    // A second converging run (the record is already terminal) writes nothing more.
    let second = record_permanent_failure(
        &db.pool,
        record_id,
        RefundReason::NodeRejected,
        &serde_json::json!({}),
    )
    .await
    .expect("second permanent failure");
    assert!(
        !second,
        "a converging run does not re-own a terminated record"
    );

    // Exactly one credit, exactly one credit's worth of balance recovery.
    assert_eq!(
        publish_refund_credit_micros(&db.pool, record_id).await,
        publish_micros,
        "two runs net exactly one refund credit"
    );
    assert_eq!(
        load_balance_micros(&db.pool, account_id)
            .await
            .expect("balance after second"),
        balance_after_first,
        "the second run moved no money"
    );
    let credit_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.balance_ledger \
         WHERE kind = 'refund_rollback' AND ref = $1",
    )
    .bind(record_id.to_string())
    .fetch_one(&db.pool)
    .await
    .expect("count credit rows");
    assert_eq!(credit_rows, 1, "exactly one refund_rollback row exists");
}

/// A record with NO publish debit (an operator-direct / free-window / deduped
/// publish that was never billed) is credited nothing: the refund intent and the
/// terminal flip still happen, but the auto-refund skips cleanly and the event
/// reports a zero amount.
#[tokio::test]
async fn a_record_with_no_publish_debit_credits_nothing() {
    let db = TestDb::fresh().await.expect("fresh db");
    let (operator_id, account_id) = seed_account(&db.pool).await;
    let (record_id, _wallet_id) = seed_record_for_account(&db.pool, operator_id, account_id).await;

    let owned = record_permanent_failure(
        &db.pool,
        record_id,
        RefundReason::TxBuildFailed,
        &serde_json::json!({ "reason": "tx_build_failed" }),
    )
    .await
    .expect("permanent failure");
    assert!(owned, "the flip and the intent still happen");

    assert_eq!(
        cardano_refund_intent_count(&db.pool, record_id).await,
        1,
        "the durable refund intent is still written"
    );
    assert_eq!(
        publish_refund_credit_micros(&db.pool, record_id).await,
        0,
        "no publish debit means no auto-refund credit"
    );
    let payload = cardano_refund_event_payload(&db.pool, record_id).await;
    assert_eq!(
        payload["refund_usd_micros"],
        serde_json::json!(0),
        "the event reports a zero refund when nothing was billed"
    );
}
