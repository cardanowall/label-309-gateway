//! Integration coverage for the confirmation / reorg-reconciliation loop as the
//! single chain-truth authority over the `chain_attempt` ledger.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.
//! Each test stands up an isolated, freshly migrated database, seeds an operator,
//! a wallet, the materialised tip, a `poe_record` and the `chain_attempt` row(s) it
//! rides, then drives the real `ConfirmHandler` against a SCRIPTED chain gateway
//! with programmable per-tick responses.
//!
//! The assertions are behavioural: the resulting `chain_attempt` / `poe_record` /
//! `chain_records` / `wallet_utxo` / `refund_intent` / `subject_event` / `job`
//! rows and the iteration summary, never log strings. The through-lines are the
//! locked confirm semantics:
//!
//! - An ATTEMPT the provider has on chain at the threshold is settled: its record
//!   flips and its wallet state is promoted in one transaction.
//! - The replacement-watch set keeps a superseded original reconcilable; whichever
//!   of an original/replacement pair lands first is confirmed and the loser is
//!   abandoned by a SETTLEMENT-DEEP conflict (shared inputs stay confirmed_spent by
//!   the winner, exclusive inputs are restored, outputs tombstoned), with NO refund.
//! - Input restore and refund move ONLY on a settlement-deep proof-of-death
//!   conflict. A gone-but-no-conflicting-spend attempt past the horizon is NEVER
//!   abandoned, restored, or refunded. A conflicting spend that is still shallow
//!   does NOT fire the abandon, and reorging it out before depth leaves nothing to
//!   claw back.
//! - A different-height re-confirmation re-pins coordinates everywhere; a confirmed
//!   below-threshold re-inclusion re-pins under the confirmed guard.
//! - The wallet-mutating arms take the wallet lock yield-not-block: a held lock
//!   yields and re-queues (starvation-free), escalating to a bounded-fair acquire
//!   after the yield threshold.

#![cfg(feature = "pg-tests")]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cardanowall::cbor::{encode_canonical_cbor, CborValue};
use cardanowall::cose::{cose_sign1_label309_build, CoseHeader, Label309Signer};
use cardanowall::poe_standard::{
    encode_poe_record, encode_record_body_for_signing, EncodeRecordOptions, ItemEntry, PoeRecord,
    SigEntry,
};
use chrono::{DateTime, Utc};
use gateway_core::chain::attempt::{
    self, AttemptInput, AttemptKind, AttemptOutput, AttemptStatus, NewAttempt,
};
use gateway_core::chain::confirm::{
    read_tip, read_tip_epoch, upsert_tip, ConfirmConfig, ConfirmHandler, CONFIRM_ADVISORY_LOCK,
    CONFIRM_BATCH_LIMIT, CONFIRM_QUEUE, MEMPOOL_PRESUMED_DEAD_EVENT, MEMPOOL_STUCK_EVENT,
};
use gateway_core::chain::gateway::{
    BlockInfo, ChainGateway, ChainTip, Label309Page, TxCborMap, TxConfirmation, TxConfirmationMap,
};
use gateway_core::chain::replace::{list_stuck, replace_stuck_in_tx, ReplaceOutcome};
use gateway_core::chain::submit::{submit_policy, SUBMIT_QUEUE};
use gateway_core::page::Page;
use gateway_core::runtime::locks::AdvisoryLock;
use gateway_core::runtime::{JobContext, JobHandler, JobOutcome};
use gateway_core::testsupport::TestDb;
use gateway_core::wallet::config::{LovelaceBand, Network as WalletNetwork, WalletConfig};
use sqlx::Row;
use uuid::Uuid;

const NETWORK: &str = "preprod";

// ---------------------------------------------------------------------------
// Scripted chain gateway: per-call programmable confirmation responses.
// ---------------------------------------------------------------------------

/// A chain gateway whose `get_tx_confirmations` answers from a script. An unseeded
/// hash answers `not_on_chain`.
#[derive(Default, Clone)]
struct ScriptedGateway {
    confirmations: Arc<Mutex<HashMap<[u8; 32], TxConfirmation>>>,
    /// What another pass does while the next lookup is under way.
    meanwhile: Arc<Mutex<Option<(sqlx::PgPool, &'static str)>>>,
}

impl ScriptedGateway {
    fn new() -> Self {
        Self::default()
    }

    fn set_confirmation(&self, hash: [u8; 32], confirmation: TxConfirmation) {
        self.confirmations
            .lock()
            .unwrap()
            .insert(hash, confirmation);
    }

    fn set_gone(&self, hash: [u8; 32]) {
        self.confirmations
            .lock()
            .unwrap()
            .insert(hash, TxConfirmation::NotOnChain);
    }

    fn meanwhile(&self, pool: &sqlx::PgPool, sql: &'static str) {
        *self.meanwhile.lock().unwrap() = Some((pool.clone(), sql));
    }
}

impl ChainGateway for ScriptedGateway {
    async fn submit_tx(&self, _signed_tx: &[u8]) -> gateway_core::Result<[u8; 32]> {
        Ok([0u8; 32])
    }

    async fn get_tx_confirmations(
        &self,
        tx_hashes: &[[u8; 32]],
    ) -> gateway_core::Result<TxConfirmationMap> {
        let meanwhile = self.meanwhile.lock().unwrap().take();
        if let Some((pool, sql)) = meanwhile {
            sqlx::raw_sql(sql).execute(&pool).await?;
        }
        let script = self.confirmations.lock().unwrap();
        let mut out = TxConfirmationMap::new();
        for hash in tx_hashes {
            let confirmation = script
                .get(hash)
                .copied()
                .unwrap_or(TxConfirmation::NotOnChain);
            out.insert(*hash, confirmation);
        }
        Ok(out)
    }

    async fn get_block_info(&self, _block_height: u64) -> gateway_core::Result<BlockInfo> {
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
        _tx_hashes: &[[u8; 32]],
    ) -> gateway_core::Result<TxCborMap> {
        unreachable!("nothing here reads a transaction")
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

// ---------------------------------------------------------------------------
// Record bytes: a minimal valid Label 309 record, optionally signed.
// ---------------------------------------------------------------------------

fn open_record_bytes() -> Vec<u8> {
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0xab; 32])],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    encode_poe_record(&record, &EncodeRecordOptions::default()).expect("encode record")
}

fn signed_record_bytes(seed: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let pubkey = cardanowall::cose::ed25519_public_key_from_seed(seed);
    let mut record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0xcd; 32])],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    let body = encode_record_body_for_signing(&record, &EncodeRecordOptions::default())
        .expect("encode body");
    let protected = CoseHeader::new()
        .with_int(1, CborValue::int(-8))
        .with_int(4, CborValue::bytes(pubkey.to_vec()));
    let sign1 = cose_sign1_label309_build(
        &protected,
        &CoseHeader::new(),
        &body,
        Label309Signer::Seed(seed),
    )
    .expect("build cose_sign1");
    record.sigs = Some(vec![SigEntry {
        cose_sign1: sign1,
        cose_key: None,
    }]);
    let bytes =
        encode_poe_record(&record, &EncodeRecordOptions::default()).expect("encode signed record");
    let _ = encode_canonical_cbor;
    (bytes, pubkey)
}

// ---------------------------------------------------------------------------
// Seeding helpers.
// ---------------------------------------------------------------------------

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

/// A `wallet_utxo` row to seed for the wallet-state tests.
struct SeedUtxo {
    tx_hash: [u8; 32],
    output_index: i32,
    lovelace: i64,
    state: &'static str,
    source: &'static str,
    canonical: bool,
    spendable_unconfirmed: bool,
}

async fn seed_wallet_utxo(pool: &sqlx::PgPool, wallet_id: Uuid, utxo: SeedUtxo) {
    sqlx::query(
        "INSERT INTO cw_core.wallet_utxo \
           (wallet_id, tx_hash, output_index, lovelace, state, canonical, \
            spendable_unconfirmed, source) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(wallet_id)
    .bind(utxo.tx_hash.to_vec())
    .bind(utxo.output_index)
    .bind(utxo.lovelace)
    .bind(utxo.state)
    .bind(utxo.canonical)
    .bind(utxo.spendable_unconfirmed)
    .bind(utxo.source)
    .execute(pool)
    .await
    .expect("insert wallet_utxo");
}

async fn wallet_utxo_state(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    tx_hash: [u8; 32],
    output_index: i32,
) -> Option<(String, bool, bool)> {
    let row = sqlx::query(
        "SELECT state, canonical, spendable_unconfirmed FROM cw_core.wallet_utxo \
         WHERE wallet_id = $1 AND tx_hash = $2 AND output_index = $3",
    )
    .bind(wallet_id)
    .bind(tx_hash.to_vec())
    .bind(output_index)
    .fetch_optional(pool)
    .await
    .expect("read wallet_utxo");
    row.map(|row| {
        (
            row.get::<String, _>("state"),
            row.get::<bool, _>("canonical"),
            row.get::<bool, _>("spendable_unconfirmed"),
        )
    })
}

async fn register_policies(pool: &sqlx::PgPool) {
    gateway_core::runtime::policy::reconcile(pool, &submit_policy())
        .await
        .expect("submit policy");
}

/// Insert a `poe_record` in a chosen status, returning its id. The record's
/// chain-effect state lives on its attempt; the record carries the customer status
/// and the projection columns the confirm authority writes.
struct SeedRecord {
    status: &'static str,
    record_bytes: Vec<u8>,
    rollback_retry_count: i32,
}

impl SeedRecord {
    fn new(status: &'static str) -> Self {
        Self {
            status,
            record_bytes: open_record_bytes(),
            rollback_retry_count: 0,
        }
    }
}

async fn seed_record(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    wallet_id: Uuid,
    spec: SeedRecord,
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.poe_record \
           (id, operator_id, wallet_id, record_bytes, status, rollback_retry_count, request_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(operator_id)
    .bind(wallet_id)
    .bind(&spec.record_bytes)
    .bind(spec.status)
    .bind(spec.rollback_retry_count)
    .bind(format!("req-{id}"))
    .execute(pool)
    .await
    .expect("insert poe_record");
    id
}

/// The fields a seeded attempt carries.
struct SeedAttempt {
    kind: AttemptKind,
    record_id: Option<Uuid>,
    wallet_id: Uuid,
    tx_hash: [u8; 32],
    spent_inputs: Vec<AttemptInput>,
    produced_outputs: Vec<AttemptOutput>,
    replaces_tx_hash: Option<[u8; 32]>,
    status: AttemptStatus,
    block_height: Option<i64>,
    first_seen_on_chain_at: Option<DateTime<Utc>>,
    mempool_entered_at: Option<DateTime<Utc>>,
    point_record_at: bool,
}

impl SeedAttempt {
    fn publish(record_id: Uuid, wallet_id: Uuid, tx_hash: [u8; 32]) -> Self {
        Self {
            kind: AttemptKind::Publish,
            record_id: Some(record_id),
            wallet_id,
            tx_hash,
            spent_inputs: Vec::new(),
            produced_outputs: Vec::new(),
            replaces_tx_hash: None,
            status: AttemptStatus::Broadcast,
            block_height: None,
            first_seen_on_chain_at: None,
            mempool_entered_at: Some(Utc::now()),
            point_record_at: true,
        }
    }
}

/// Ask for a stuck transaction to be replaced, as the control plane does.
async fn replace(
    pool: &sqlx::PgPool,
    operator_id: Uuid,
    attempt_id: Uuid,
) -> gateway_core::Result<ReplaceOutcome> {
    let mut tx = pool.begin().await?;
    let outcome = replace_stuck_in_tx(&mut tx, operator_id, attempt_id).await?;
    tx.commit().await?;
    Ok(outcome)
}

/// Record an attempt and (optionally) point its record's `current_attempt_id` at
/// it, plus stamp the seeded on-chain coordinates the constructors do not set.
async fn seed_attempt(pool: &sqlx::PgPool, spec: SeedAttempt) -> Uuid {
    let id = Uuid::now_v7();
    let new = NewAttempt {
        id,
        kind: spec.kind,
        record_id: spec.record_id,
        wallet_id: spec.wallet_id,
        tx_hash: spec.tx_hash,
        signed_tx: vec![0xa1, 0x01, 0x82],
        fee_lovelace: 169_197,
        spent_inputs: spec.spent_inputs,
        produced_outputs: spec.produced_outputs,
        replaces_tx_hash: spec.replaces_tx_hash,
    };
    let mut tx = pool.begin().await.expect("begin");
    attempt::record_attempt_in_tx(&mut tx, &new)
        .await
        .expect("record attempt");
    tx.commit().await.expect("commit");

    // Drive the seeded lifecycle/coords directly so a test can place an attempt in
    // any state without re-deriving the production transition path.
    sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET status = $2, block_height = $3, \
             block_time = CASE WHEN $3 IS NULL THEN NULL ELSE now() END, \
             first_seen_on_chain_at = $4, mempool_entered_at = $5 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(spec.status.as_str())
    .bind(spec.block_height)
    .bind(spec.first_seen_on_chain_at)
    .bind(spec.mempool_entered_at)
    .execute(pool)
    .await
    .expect("stamp attempt coords");

    if spec.point_record_at {
        if let Some(record_id) = spec.record_id {
            sqlx::query("UPDATE cw_core.poe_record SET current_attempt_id = $2 WHERE id = $1")
                .bind(record_id)
                .bind(id)
                .execute(pool)
                .await
                .expect("point record at attempt");
        }
    }
    id
}

fn input(hash: [u8; 32], index: u32, lovelace: u64) -> AttemptInput {
    AttemptInput {
        tx_hash: hex::encode(hash),
        index,
        lovelace,
    }
}

async fn set_tip(pool: &sqlx::PgPool, height: u64) {
    upsert_tip(pool, NETWORK, height, None)
        .await
        .expect("upsert tip");
}

/// The materialised tip epoch is governed by STRICTLY-higher height: an
/// equal-height observation can never swap the recorded epoch (a delayed replica
/// reporting the same height with a stale epoch must not corrupt it), a
/// strictly-higher observation that omits the epoch keeps the prior one (never
/// wiping it to NULL), and a strictly-higher observation that carries an epoch
/// adopts it. A behind (lower) observation never touches the epoch.
#[tokio::test]
async fn materialised_tip_epoch_only_advances_on_a_strictly_higher_height() {
    let db = TestDb::fresh().await.expect("test database");

    // First observation: height 1000 in epoch 214.
    upsert_tip(&db.pool, NETWORK, 1000, Some(214))
        .await
        .expect("first tip");
    assert_eq!(read_tip_epoch(&db.pool, NETWORK).await.unwrap(), Some(214));

    // A delayed equal-height observation carrying a STALE epoch (213) must not
    // overwrite the recorded epoch: the epoch belongs to the highest height seen,
    // and an equal-height race never swaps it.
    upsert_tip(&db.pool, NETWORK, 1000, Some(213))
        .await
        .expect("equal-height stale");
    assert_eq!(
        read_tip_epoch(&db.pool, NETWORK).await.unwrap(),
        Some(214),
        "an equal-height observation must never swap the recorded epoch"
    );

    // A behind (lower) observation never regresses the height or the epoch.
    upsert_tip(&db.pool, NETWORK, 900, Some(213))
        .await
        .expect("behind observation");
    assert_eq!(read_tip(&db.pool, NETWORK).await.unwrap(), Some(1000));
    assert_eq!(read_tip_epoch(&db.pool, NETWORK).await.unwrap(), Some(214));

    // A strictly-higher observation that OMITS the epoch carries its own (NULL)
    // epoch onto the new height, so the stored (height, epoch) pair stays
    // coherent: the populate loop sees NULL and does a single /tip fallback to
    // recover the real epoch, rather than serving the prior (older-height) epoch
    // as if it were current. Real providers always carry the epoch, so this NULL
    // path is effectively unreachable in production.
    upsert_tip(&db.pool, NETWORK, 1001, None)
        .await
        .expect("higher, no epoch");
    assert_eq!(
        read_tip_epoch(&db.pool, NETWORK).await.unwrap(),
        None,
        "a higher observation with no epoch nulls the stored epoch (height and epoch stay coherent), forcing a one-shot fallback"
    );

    // A strictly-higher observation that carries a new epoch adopts it.
    upsert_tip(&db.pool, NETWORK, 1100, Some(215))
        .await
        .expect("higher, new epoch");
    assert_eq!(
        read_tip_epoch(&db.pool, NETWORK).await.unwrap(),
        Some(215),
        "a strictly-higher observation adopts its epoch"
    );
}

// ---------------------------------------------------------------------------
// Assertion helpers.
// ---------------------------------------------------------------------------

async fn record_status(pool: &sqlx::PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM cw_core.poe_record WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read status")
}

async fn attempt_status(pool: &sqlx::PgPool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM cw_core.chain_attempt WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read attempt status")
}

async fn record_block_height(pool: &sqlx::PgPool, id: Uuid) -> Option<i64> {
    sqlx::query_scalar("SELECT block_height FROM cw_core.poe_record WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read block height")
}

async fn record_yield_count(pool: &sqlx::PgPool, attempt_id: Uuid) -> i32 {
    sqlx::query_scalar("SELECT yield_count FROM cw_core.chain_attempt WHERE id = $1")
        .bind(attempt_id)
        .fetch_one(pool)
        .await
        .expect("read yield_count")
}

async fn attempt_next_after(pool: &sqlx::PgPool, attempt_id: Uuid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT next_attempt_after FROM cw_core.chain_attempt WHERE id = $1")
        .bind(attempt_id)
        .fetch_one(pool)
        .await
        .expect("read next_attempt_after")
}

async fn refund_intent_count(pool: &sqlx::PgPool, id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cw_core.refund_intent WHERE record_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("count refund intents")
}

async fn job_count(pool: &sqlx::PgPool, queue: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cw_core.job WHERE queue = $1")
        .bind(queue)
        .fetch_one(pool)
        .await
        .expect("count jobs")
}

async fn single_job_payload(pool: &sqlx::PgPool, queue: &str) -> serde_json::Value {
    let row = sqlx::query("SELECT payload FROM cw_core.job WHERE queue = $1")
        .bind(queue)
        .fetch_all(pool)
        .await
        .expect("fetch jobs");
    assert_eq!(row.len(), 1, "expected exactly one {queue} job");
    row[0].get::<serde_json::Value, _>("payload")
}

async fn subject_event_count_of(pool: &sqlx::PgPool, id: Uuid, event_type: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.subject_event \
         WHERE subject_kind = 'poe_record' AND subject_id = $1 AND event_type = $2",
    )
    .bind(id.to_string())
    .bind(event_type)
    .fetch_one(pool)
    .await
    .expect("count events of type")
}

/// Count subject events of a type raised on a `chain_attempt` subject (the channel
/// the mempool-reconcile stuck/escalated alerts are appended under).
async fn attempt_event_count(pool: &sqlx::PgPool, attempt_id: Uuid, event_type: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.subject_event \
         WHERE subject_kind = 'chain_attempt' AND subject_id = $1 AND event_type = $2",
    )
    .bind(attempt_id.to_string())
    .bind(event_type)
    .fetch_one(pool)
    .await
    .expect("count attempt events of type")
}

async fn chain_record_exists(pool: &sqlx::PgPool, tx_hash: [u8; 32]) -> bool {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cw_core.chain_records WHERE tx_hash = $1")
            .bind(tx_hash.to_vec())
            .fetch_one(pool)
            .await
            .expect("count chain records");
    count > 0
}

/// Index a transaction, as the scan would have.
async fn index_record(pool: &sqlx::PgPool, tx_hash: [u8; 32], block_height: u64) {
    let columns = gateway_core::chain::records::derive_chain_record_columns(
        &open_record_bytes(),
        gateway_core::chain::params::Network::Preprod,
    )
    .expect("derive columns");
    gateway_core::chain::records::insert_chain_record(
        pool,
        tx_hash,
        block_height,
        Utc::now(),
        &open_record_bytes(),
        &columns,
    )
    .await
    .expect("insert chain record");
}

fn confirm_config() -> ConfirmConfig {
    ConfirmConfig {
        confirmation_threshold: 5,
        rollback_window_blocks: 5,
        settlement_reverify_blocks: 10,
        max_rollback_retries: 2,
        mempool_alert_after: Duration::from_secs(1800),
        mempool_proof_of_death_after: Duration::from_secs(7200),
        max_lock_yields: 3,
        fair_lock_deadline: Duration::from_millis(500),
    }
}

fn wallet_config() -> WalletConfig {
    WalletConfig::new(
        WalletNetwork::Preprod,
        LovelaceBand::new(4_000_000, 8_000_000, 6_000_000).expect("band"),
        Duration::from_secs(120),
        4,
    )
    .expect("wallet config")
}

/// A chain that has one transaction, so many confirmations deep.
fn on_chain(tx_hash: [u8; 32], num_confirmations: u64, block_height: u64) -> ScriptedGateway {
    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(
        tx_hash,
        TxConfirmation::on_chain(num_confirmations, block_height, Utc::now()),
    );
    gateway
}

fn handler(pool: sqlx::PgPool, gateway: ScriptedGateway) -> ConfirmHandler<ScriptedGateway> {
    ConfirmHandler::new(pool, gateway, NETWORK, confirm_config(), wallet_config())
}

// ===========================================================================
// Settlement over the attempt ledger.
// ===========================================================================

/// A publish attempt at/above the threshold settles: the attempt flips `confirmed`, its
/// record flips `confirmed`, and exactly one `confirmed` event is appended.
#[tokio::test]
async fn an_attempt_at_the_threshold_settles_with_its_record() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x11u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;

    set_tip(&db.pool, 110).await;
    let summary = handler(db.pool.clone(), on_chain(tx_hash, 11, 100))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.confirmed, 1, "the attempt crossed the threshold");
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
    assert_eq!(
        record_block_height(&db.pool, record).await,
        Some(100),
        "the confirm authority projects the attempt's coordinates onto the record"
    );
    assert_eq!(
        subject_event_count_of(&db.pool, record, "confirmed").await,
        1,
        "exactly one confirmed event"
    );
}

/// A confirming attempt drives the wallet state in the SAME transaction: its spent
/// input moves pending_spent -> confirmed_spent and its change output becomes
/// spendable and canonical.
#[tokio::test]
async fn confirm_attempt_promotes_spent_inputs_and_change() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x55u8; 32];
    let spent_origin = [0x66u8; 32];

    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash,
            output_index: 0,
            lovelace: 5_000_000,
            state: "available",
            source: "change",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    spec.produced_outputs = vec![AttemptOutput {
        index: 0,
        lovelace: 5_000_000,
    }];
    seed_attempt(&db.pool, spec).await;

    set_tip(&db.pool, 110).await;
    let summary = handler(db.pool.clone(), on_chain(tx_hash, 11, 100))
        .run_iteration()
        .await
        .expect("iteration");
    assert_eq!(summary.confirmed, 1);

    let (input_state, _, _) = wallet_utxo_state(&db.pool, wallet, spent_origin, 0)
        .await
        .expect("input row");
    assert_eq!(input_state, "confirmed_spent");
    let (change_state, change_canonical, change_spendable) =
        wallet_utxo_state(&db.pool, wallet, tx_hash, 0)
            .await
            .expect("change row");
    assert_eq!(change_state, "available");
    assert!(change_spendable);
    assert!(change_canonical);
}

/// An attempt on chain below the threshold is live progress: no terminal transition.
#[tokio::test]
async fn an_attempt_below_the_threshold_is_progress_only() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, [0x22u8; 32]);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;

    set_tip(&db.pool, 102).await;
    let summary = handler(db.pool.clone(), on_chain([0x22u8; 32], 3, 100))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.progress, 1);
    assert_eq!(summary.confirmed, 0);
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
}

/// The height stored with an attempt is where it was last seen. When a reorg has taken its
/// block away since, counting from that height still says "deep enough", and must not
/// settle the record: the transaction is not on chain.
#[tokio::test]
async fn a_transaction_gone_from_chain_is_not_settled_by_its_old_height() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x33u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;

    // The loop did not run for a hundred blocks, and the lookup no longer finds it.
    set_tip(&db.pool, 200).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.confirmed, 0);
    assert_eq!(summary.rollback_retry, 1, "it is replaced instead");
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
    assert_eq!(
        subject_event_count_of(&db.pool, record, "confirmed").await,
        0
    );
}

// ===========================================================================
// Batch selection: rows that never leave a set cannot crowd out the others.
// ===========================================================================

/// Seed one more split attempt than a batch holds, all in the same state, with
/// ascending mempool entry times starting a day ago. Returns the hash of the one
/// that entered last.
async fn seed_more_than_a_batch(
    pool: &sqlx::PgPool,
    wallet_id: Uuid,
    status: AttemptStatus,
    block_height: Option<i64>,
) -> [u8; 32] {
    let count = CONFIRM_BATCH_LIMIT + 1;
    sqlx::query(
        "INSERT INTO cw_core.chain_attempt \
           (id, kind, wallet_id, tx_hash, signed_tx, fee_lovelace, spent_inputs, status, \
            block_height, block_time, first_seen_on_chain_at, mempool_entered_at) \
         SELECT gen_random_uuid(), 'split', $1, decode(lpad(to_hex(n), 64, '0'), 'hex'), \
                '\\x00', 0, '[]', $2, $3, \
                CASE WHEN $3::bigint IS NULL THEN NULL ELSE now() END, \
                CASE WHEN $3::bigint IS NULL THEN NULL ELSE now() END, \
                now() - interval '1 day' + make_interval(secs => n) \
         FROM generate_series(1, $4) AS n",
    )
    .bind(wallet_id)
    .bind(status.as_str())
    .bind(block_height)
    .bind(count)
    .execute(pool)
    .await
    .expect("seed attempts");
    nth_hash(count)
}

/// The transaction hash [`seed_more_than_a_batch`] gives its `n`th attempt.
fn nth_hash(n: i64) -> [u8; 32] {
    let mut hash = [0u8; 32];
    hash[24..].copy_from_slice(&n.to_be_bytes());
    hash
}

async fn attempt_height(pool: &sqlx::PgPool, tx_hash: [u8; 32]) -> Option<i64> {
    sqlx::query_scalar("SELECT block_height FROM cw_core.chain_attempt WHERE tx_hash = $1")
        .bind(tx_hash.as_slice())
        .fetch_one(pool)
        .await
        .expect("read attempt height")
}

/// A new publish lands and settles however many settled attempts the ledger holds.
#[tokio::test]
async fn a_new_attempt_settles_behind_more_than_a_batch_of_settled_ones() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    seed_more_than_a_batch(&db.pool, wallet, AttemptStatus::Confirmed, Some(100)).await;

    let tx_hash = [0xE1u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let attempt_id = seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;
    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(1, 1_000, Utc::now()));
    let handler = handler(db.pool.clone(), gateway.clone());

    set_tip(&db.pool, 1_000).await;
    handler.run_iteration().await.expect("landing iteration");
    assert_eq!(attempt_height(&db.pool, tx_hash).await, Some(1_000));

    set_tip(&db.pool, 1_010).await;
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(11, 1_000, Utc::now()));
    let summary = handler.run_iteration().await.expect("settling iteration");
    assert_eq!(summary.confirmed, 1, "only the new attempt is settled");
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
}

/// A reorg right after settlement is caught however many other settled attempts there
/// are: older than the reverify window, or competing for a lookup inside it.
#[tokio::test]
async fn a_reorged_confirmation_is_caught_among_more_than_a_batch_of_settled_ones() {
    for others_height in [100, 1_000] {
        let db = TestDb::fresh().await.expect("db");
        register_policies(&db.pool).await;
        let op = seed_operator(&db.pool).await;
        let wallet = seed_wallet(&db.pool, op).await;
        seed_more_than_a_batch(
            &db.pool,
            wallet,
            AttemptStatus::Confirmed,
            Some(others_height),
        )
        .await;
        let gateway = ScriptedGateway::new();
        for n in 1..=CONFIRM_BATCH_LIMIT + 1 {
            gateway.set_confirmation(
                nth_hash(n),
                TxConfirmation::on_chain(7, others_height as u64, Utc::now()),
            );
        }

        let tx_hash = [0xE2u8; 32];
        let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
        let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
        spec.status = AttemptStatus::Confirmed;
        spec.block_height = Some(1_001);
        spec.first_seen_on_chain_at = Some(Utc::now());
        let attempt_id = seed_attempt(&db.pool, spec).await;
        gateway.set_gone(tx_hash);

        // Past the rollback window (5) and inside the reverify window (10).
        set_tip(&db.pool, 1_007).await;
        let handler = handler(db.pool.clone(), gateway);
        for _ in 0..2 {
            handler.run_iteration().await.expect("iteration");
        }

        assert_eq!(
            attempt_status(&db.pool, attempt_id).await,
            "broadcast",
            "others at {others_height}"
        );
        assert_eq!(record_status(&db.pool, record).await, "submitted");
    }
}

/// A confirmed attempt a reorg moved to a newer block is watched at least until it is
/// as deep as a settled one, even when the reverify window is configured shorter.
#[tokio::test]
async fn a_repinned_confirmation_is_watched_up_to_the_threshold() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xE5u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.status = AttemptStatus::Confirmed;
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);

    // Eleven confirmations deep: past the reverify window (10), short of the threshold.
    set_tip(&db.pool, 110).await;
    let config = ConfirmConfig {
        confirmation_threshold: 20,
        ..confirm_config()
    };
    ConfirmHandler::new(db.pool.clone(), gateway, NETWORK, config, wallet_config())
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
}

/// The count of confirmations and the block height come from two requests. A reorg between
/// them pairs the depth of the old block with the height of the new one, and a transaction
/// in the newest block is not settled.
#[tokio::test]
async fn a_depth_its_own_height_contradicts_settles_nothing() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let tx_hash = [0xE6u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let attempt_id = seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;

    set_tip(&db.pool, 110).await;
    let summary = handler(db.pool.clone(), on_chain(tx_hash, 11, 110))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!((summary.confirmed, summary.progress), (0, 1));
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
}

/// A rollback that had to wait for the wallet is carried out even if the transaction's old
/// block has left the reverify window by then; and one the chain has taken back in is not
/// watched any longer.
#[tokio::test]
async fn a_rollback_that_yielded_is_not_forgotten_when_the_window_closes() {
    for comes_back in [false, true] {
        let db = TestDb::fresh().await.expect("db");
        register_policies(&db.pool).await;
        let op = seed_operator(&db.pool).await;
        let wallet = seed_wallet(&db.pool, op).await;
        let tx_hash = [0xE7u8; 32];
        let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
        let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
        spec.status = AttemptStatus::Confirmed;
        spec.block_height = Some(100);
        spec.first_seen_on_chain_at = Some(Utc::now());
        let attempt_id = seed_attempt(&db.pool, spec).await;
        let gateway = ScriptedGateway::new();
        gateway.set_gone(tx_hash);
        let handler = handler(db.pool.clone(), gateway.clone());

        // The last height that still has the transaction inside the window (10).
        set_tip(&db.pool, 109).await;
        let submit = gateway_core::wallet::pool::try_lock_wallet(&db.pool, wallet)
            .await
            .expect("lock")
            .expect("free");
        handler.run_iteration().await.expect("yields");
        submit.release().await.expect("release");
        assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");

        set_tip(&db.pool, 115).await;
        sqlx::query("UPDATE cw_core.chain_attempt SET next_attempt_after = now()")
            .execute(&db.pool)
            .await
            .expect("the backoff passes");
        if comes_back {
            gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(16, 100, Utc::now()));
        }
        handler.run_iteration().await.expect("iteration");

        let status = attempt_status(&db.pool, attempt_id).await;
        assert_eq!(status, if comes_back { "confirmed" } else { "broadcast" });
        assert_eq!(attempt_next_after(&db.pool, attempt_id).await, None);
    }
}

/// Only one confirm pass runs at a time, whichever replica or trigger started it: a pass
/// that overlapped another would act on answers the other has overtaken.
#[tokio::test]
async fn a_confirm_pass_leaves_the_field_to_one_already_under_way() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let tx_hash = [0xE8u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let attempt_id = seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;
    set_tip(&db.pool, 110).await;
    let handler = handler(db.pool.clone(), on_chain(tx_hash, 11, 100));

    let other = AdvisoryLock::try_acquire(&db.pool, CONFIRM_ADVISORY_LOCK)
        .await
        .expect("lock")
        .expect("free");
    let tick = || JobContext {
        job_id: Uuid::now_v7(),
        queue: CONFIRM_QUEUE.to_string(),
        payload: serde_json::Value::Null,
        attempt: 1,
        is_final_attempt: true,
        defer_count: 0,
    };
    assert!(matches!(handler.handle(tick()).await, JobOutcome::Complete));
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");

    other.release().await.expect("release");
    handler.handle(tick()).await;
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
}

/// Attempts that never land stay in the mempool watch set for good. Every member
/// still gets its lookup in turn, the newest and the oldest alike.
#[tokio::test]
async fn every_mempool_attempt_is_looked_up_when_more_than_a_batch_never_lands() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let last_stuck = seed_more_than_a_batch(&db.pool, wallet, AttemptStatus::Stuck, None).await;

    let fresh = [0xE3u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, fresh)).await;
    let gateway = ScriptedGateway::new();
    for hash in [fresh, last_stuck] {
        gateway.set_confirmation(hash, TxConfirmation::on_chain(1, 1_000, Utc::now()));
    }
    let handler = handler(db.pool.clone(), gateway);

    set_tip(&db.pool, 1_000).await;
    for _ in 0..2 {
        handler.run_iteration().await.expect("iteration");
    }

    assert_eq!(attempt_height(&db.pool, fresh).await, Some(1_000));
    assert_eq!(attempt_height(&db.pool, last_stuck).await, Some(1_000));
    let never_polled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.chain_attempt WHERE last_polled_at IS NULL",
    )
    .fetch_one(&db.pool)
    .await
    .expect("count unpolled");
    assert_eq!(never_polled, 0, "two batches cover the whole set");
}

/// A newly stuck attempt is alerted however many older ones are stuck already.
#[tokio::test]
async fn a_newly_stuck_attempt_is_alerted_behind_more_than_a_batch_of_stuck_ones() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    seed_more_than_a_batch(&db.pool, wallet, AttemptStatus::Stuck, None).await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, [0xE4u8; 32]);
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::hours(1));
    let attempt_id = seed_attempt(&db.pool, spec).await;

    set_tip(&db.pool, 1_000).await;
    let handler = handler(db.pool.clone(), ScriptedGateway::new());
    for _ in 0..2 {
        handler.run_iteration().await.expect("iteration");
    }

    assert_eq!(attempt_status(&db.pool, attempt_id).await, "stuck");
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_STUCK_EVENT).await,
        1
    );
}

// ===========================================================================
// Landing, and never abandoning on absence.
// ===========================================================================

/// A mempool-only attempt the gateway now reports on chain (below threshold) is
/// re-pinned to its observed coordinates and counted as progress.
#[tokio::test]
async fn a_landed_attempt_is_discovered() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x44u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let attempt_id = seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;
    set_tip(&db.pool, 300).await;

    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(2, 299, Utc::now()));
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.progress, 1);
    let height: Option<i64> =
        sqlx::query_scalar("SELECT block_height FROM cw_core.chain_attempt WHERE id = $1")
            .bind(attempt_id)
            .fetch_one(&db.pool)
            .await
            .expect("read attempt height");
    assert_eq!(
        height,
        Some(299),
        "the observed height is pinned on the attempt"
    );
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
}

/// The answer to a send can be lost, and the providers may take no other for hours, so a
/// transaction nobody has seen a node take is looked for like any other.
#[tokio::test]
async fn a_transaction_that_landed_unannounced_is_discovered() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let publish_tx = [0x45u8; 32];
    let split_tx = [0x46u8; 32];
    let unsent = |attempt| SeedAttempt {
        status: AttemptStatus::Recorded,
        mempool_entered_at: None,
        ..attempt
    };
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitting")).await;
    let publish = SeedAttempt::publish(record, wallet, publish_tx);
    let publish = seed_attempt(&db.pool, unsent(publish)).await;
    let split = SeedAttempt {
        kind: AttemptKind::Split,
        record_id: None,
        ..SeedAttempt::publish(record, wallet, split_tx)
    };
    let split = seed_attempt(&db.pool, unsent(split)).await;

    let gateway = ScriptedGateway::new();
    gateway.set_gone(publish_tx);
    gateway.set_gone(split_tx);
    let handler = handler(db.pool.clone(), gateway.clone());
    set_tip(&db.pool, 300).await;
    handler.run_iteration().await.expect("not there yet");
    assert_eq!(record_status(&db.pool, record).await, "submitting");
    assert_eq!(attempt_status(&db.pool, publish).await, "recorded");

    for tx_hash in [publish_tx, split_tx] {
        gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(2, 299, Utc::now()));
    }
    handler.run_iteration().await.expect("landed");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
    assert_eq!(record_block_height(&db.pool, record).await, Some(299));
    assert_eq!(
        subject_event_count_of(&db.pool, record, "submitted").await,
        1
    );
    for attempt in [publish, split] {
        assert_eq!(attempt_status(&db.pool, attempt).await, "broadcast");
    }

    set_tip(&db.pool, 350).await;
    for tx_hash in [publish_tx, split_tx] {
        gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(52, 299, Utc::now()));
    }
    handler.run_iteration().await.expect("settled");
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
    assert_eq!(attempt_status(&db.pool, split).await, "confirmed");
}

/// A split that has left its source to others is settled like any other when it lands after
/// all. The transaction that spent the source instead is dead then, and its record is refunded.
#[tokio::test]
async fn a_split_that_was_given_up_on_settles_when_it_lands() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let (source, split_tx, publish_tx) = ([0x5au8; 32], [0x5bu8; 32], [0x5cu8; 32]);
    let input = AttemptInput {
        tx_hash: hex::encode(source),
        index: 0,
        lovelace: 5_000_000,
    };
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: source,
            output_index: 0,
            lovelace: 5_000_000,
            state: "pending_spent",
            canonical: false,
            spendable_unconfirmed: false,
            source: "snapshot",
        },
    )
    .await;
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let split = SeedAttempt {
        kind: AttemptKind::Split,
        record_id: None,
        spent_inputs: vec![input.clone()],
        status: AttemptStatus::Superseded,
        mempool_entered_at: None,
        point_record_at: false,
        ..SeedAttempt::publish(record, wallet, split_tx)
    };
    let split = seed_attempt(&db.pool, split).await;
    let publish = SeedAttempt {
        spent_inputs: vec![input],
        ..SeedAttempt::publish(record, wallet, publish_tx)
    };
    let publish = seed_attempt(&db.pool, publish).await;

    let gateway = ScriptedGateway::new();
    gateway.set_gone(publish_tx);
    gateway.set_confirmation(split_tx, TxConfirmation::on_chain(20, 100, Utc::now()));
    let handler = handler(db.pool.clone(), gateway);
    set_tip(&db.pool, 119).await;
    handler.run_iteration().await.expect("the split lands");

    assert_eq!(attempt_status(&db.pool, split).await, "confirmed");
    assert_eq!(attempt_status(&db.pool, publish).await, "abandoned");
    assert_eq!(record_status(&db.pool, record).await, "permanent_failure");
    assert_eq!(refund_intent_count(&db.pool, record).await, 1);
    let (state, ..) = wallet_utxo_state(&db.pool, wallet, source, 0)
        .await
        .expect("the source");
    assert_eq!(state, "confirmed_spent");
}

/// A mempool-only attempt still not on chain stays in the mempool: no state change,
/// no refund. Absence is never a death proof.
#[tokio::test]
async fn an_absent_attempt_stays_and_is_never_refunded() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x56u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let attempt_id = seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;
    set_tip(&db.pool, 300).await;

    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.mempool, 1);
    assert_eq!(summary.abandoned_by_conflict, 0);
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
    assert_eq!(refund_intent_count(&db.pool, record).await, 0);
}

/// A provider that cannot tell where a transaction is has said nothing of it. Taking that
/// for absence would roll back a confirmed record, or announce a transaction as dead, over
/// one lagging endpoint.
#[tokio::test]
async fn an_unclear_answer_changes_nothing() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    set_tip(&db.pool, 300).await;
    let gateway = ScriptedGateway::new();

    // A confirmed attempt the tip is a whole rollback window past.
    let landed_tx = [0x57u8; 32];
    let landed_record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let landed = seed_attempt(
        &db.pool,
        SeedAttempt {
            status: AttemptStatus::Confirmed,
            block_height: Some(295),
            first_seen_on_chain_at: Some(Utc::now()),
            ..SeedAttempt::publish(landed_record, wallet, landed_tx)
        },
    )
    .await;
    gateway.set_confirmation(landed_tx, TxConfirmation::Inconclusive);

    // One that never landed, past the horizon where its absence is announced.
    let waiting_tx = [0x58u8; 32];
    let waiting_record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let waiting = seed_attempt(
        &db.pool,
        SeedAttempt {
            status: AttemptStatus::Stuck,
            mempool_entered_at: Some(Utc::now() - chrono::Duration::days(30)),
            ..SeedAttempt::publish(waiting_record, wallet, waiting_tx)
        },
    )
    .await;
    gateway.set_confirmation(waiting_tx, TxConfirmation::Inconclusive);

    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.unanswered, 2);
    assert_eq!(attempt_status(&db.pool, landed).await, "confirmed");
    assert_eq!(record_status(&db.pool, landed_record).await, "confirmed");
    assert_eq!(job_count(&db.pool, SUBMIT_QUEUE).await, 0);
    assert_eq!(attempt_status(&db.pool, waiting).await, "stuck");
    assert_eq!(record_status(&db.pool, waiting_record).await, "submitted");
    assert_eq!(
        attempt_event_count(&db.pool, waiting, MEMPOOL_PRESUMED_DEAD_EVENT).await,
        0
    );
}

// ===========================================================================
// NEGATIVE: gone past the horizon but NO conflicting spend is never abandoned.
// ===========================================================================

/// An attempt that was on chain, is now GONE to a fresh lookup, with the tip past
/// the rollback window, but for which NO settlement-deep conflicting spend exists,
/// is NEVER abandoned, restored, or refunded. Its reorged-out spend is left
/// reserved; the only automatic action is the supersede control (a cancelling
/// replacement), with the original kept reconcilable.
#[tokio::test]
async fn gone_past_window_without_conflicting_spend_is_never_abandoned() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x77u8; 32];
    let spent_origin = [0x88u8; 32];
    // The reorged-out attempt's input is still reserved (pending_spent): nothing
    // ever restores it without a settlement-deep conflicting spend.
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    let attempt_id = seed_attempt(&db.pool, spec).await;

    // Tip 110: advance 10 >= window 5, so the two-source gate can fire; the fresh
    // lookup reports GONE. But no confirmed conflicting spend exists for the input.
    set_tip(&db.pool, 110).await;
    let config = ConfirmConfig {
        confirmation_threshold: 50,
        ..confirm_config()
    };
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    let summary = ConfirmHandler::new(db.pool.clone(), gateway, NETWORK, config, wallet_config())
        .run_iteration()
        .await
        .expect("iteration");

    // The reorged-out original is superseded by a cancelling replacement (the
    // operator-resolution control action), NOT abandoned.
    assert_eq!(
        summary.abandoned_by_conflict, 0,
        "no conflicting spend, no abandon"
    );
    assert_eq!(
        summary.rollback_retry, 1,
        "a cancelling replacement is enqueued"
    );
    assert_eq!(
        attempt_status(&db.pool, attempt_id).await,
        "broadcast",
        "the original stays an active broadcaster until the enqueued replacement \
         submits and supersedes it atomically; never abandoned here"
    );
    // The input is NOT restored and NO refund is written.
    let (state, _, _) = wallet_utxo_state(&db.pool, wallet, spent_origin, 0)
        .await
        .expect("input row");
    assert_eq!(
        state, "pending_spent",
        "the input stays reserved (not restored)"
    );
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund on absence"
    );
    assert_eq!(record_status(&db.pool, record).await, "submitted");
}

// ===========================================================================
// Replacement watch: original/replacement pair, whichever lands wins.
// ===========================================================================

/// Set up an original (superseded) and its cancelling replacement (active
/// broadcaster) sharing one input, plus an exclusive input on the loser. Returns
/// (record, original_id, original_tx, replacement_id, replacement_tx,
/// shared_input_origin, loser_exclusive_origin).
struct PairFixture {
    record: Uuid,
    original_id: Uuid,
    original_tx: [u8; 32],
    replacement_id: Uuid,
    replacement_tx: [u8; 32],
    shared_origin: [u8; 32],
}

async fn seed_original_replacement_pair(
    pool: &sqlx::PgPool,
    op: Uuid,
    wallet: Uuid,
) -> PairFixture {
    let original_tx = [0xa1u8; 32];
    let replacement_tx = [0xb2u8; 32];
    let shared_origin = [0xc3u8; 32];
    let original_exclusive = [0xd4u8; 32];

    let record = seed_record(pool, op, wallet, SeedRecord::new("submitted")).await;

    // The shared input both spend (the conflict), and the original's exclusive
    // input the winner does not spend (restored on the loser's abandon). Both
    // pending_spent at the start.
    for origin in [shared_origin, original_exclusive] {
        seed_wallet_utxo(
            pool,
            wallet,
            SeedUtxo {
                tx_hash: origin,
                output_index: 0,
                lovelace: 6_000_000,
                state: "pending_spent",
                source: "snapshot",
                canonical: false,
                spendable_unconfirmed: false,
            },
        )
        .await;
    }
    // The original's change output (tombstoned if the original loses).
    seed_wallet_utxo(
        pool,
        wallet,
        SeedUtxo {
            tx_hash: original_tx,
            output_index: 0,
            lovelace: 5_000_000,
            state: "available",
            source: "change",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;
    // The replacement's change output (tombstoned if the replacement loses).
    seed_wallet_utxo(
        pool,
        wallet,
        SeedUtxo {
            tx_hash: replacement_tx,
            output_index: 0,
            lovelace: 5_000_000,
            state: "available",
            source: "change",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    // The original spends shared + its exclusive input. It is recorded first as the
    // active broadcaster, then moved to `superseded` BEFORE the replacement records
    // (so the one-active-broadcaster index admits the replacement, exactly as the
    // atomic handoff does).
    let mut original = SeedAttempt::publish(record, wallet, original_tx);
    original.spent_inputs = vec![
        input(shared_origin, 0, 6_000_000),
        input(original_exclusive, 0, 6_000_000),
    ];
    original.produced_outputs = vec![AttemptOutput {
        index: 0,
        lovelace: 5_000_000,
    }];
    original.status = AttemptStatus::Superseded;
    original.point_record_at = false;
    let original_id = seed_attempt(pool, original).await;

    // The replacement spends only the shared input (the forced conflict).
    let mut replacement = SeedAttempt::publish(record, wallet, replacement_tx);
    replacement.kind = AttemptKind::Replacement;
    replacement.replaces_tx_hash = Some(original_tx);
    replacement.spent_inputs = vec![input(shared_origin, 0, 6_000_000)];
    replacement.produced_outputs = vec![AttemptOutput {
        index: 0,
        lovelace: 5_000_000,
    }];
    replacement.point_record_at = true;
    let replacement_id = seed_attempt(pool, replacement).await;

    // Link the superseded original to its replacement.
    sqlx::query("UPDATE cw_core.chain_attempt SET superseded_by = $2 WHERE id = $1")
        .bind(original_id)
        .bind(replacement_id)
        .execute(pool)
        .await
        .expect("link superseded_by");

    PairFixture {
        record,
        original_id,
        original_tx,
        replacement_id,
        replacement_tx,
        shared_origin,
    }
}

/// The REPLACEMENT lands first: it is confirmed, the superseded original is
/// abandoned by a settlement-deep conflict, the record is confirmed exactly once
/// with NO refund, the shared input stays confirmed_spent by the winner, the
/// loser's exclusive input is restored, and the loser's change output is tombstoned.
#[tokio::test]
async fn replacement_lands_first_abandons_original_by_settlement_deep_conflict() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    let original_exclusive = [0xd4u8; 32];

    // The replacement is on chain at height 100; tip 110 -> 11 confirmations >= 5,
    // so the winner is confirmed AT settlement depth.
    sqlx::query("UPDATE cw_core.chain_attempt SET block_height = 100, first_seen_on_chain_at = now() WHERE id = $1")
        .bind(fx.replacement_id)
        .execute(&db.pool)
        .await
        .expect("place replacement on chain");
    set_tip(&db.pool, 110).await;

    let summary = handler(db.pool.clone(), on_chain(fx.replacement_tx, 11, 100))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.confirmed, 1, "the replacement confirmed");
    assert_eq!(
        attempt_status(&db.pool, fx.replacement_id).await,
        "confirmed"
    );
    assert_eq!(
        attempt_status(&db.pool, fx.original_id).await,
        "abandoned",
        "the loser original is abandoned by settlement-deep conflict"
    );
    assert_eq!(record_status(&db.pool, fx.record).await, "confirmed");
    assert_eq!(
        subject_event_count_of(&db.pool, fx.record, "confirmed").await,
        1,
        "the record is confirmed exactly once"
    );
    assert_eq!(
        refund_intent_count(&db.pool, fx.record).await,
        0,
        "no refund: the PoE landed"
    );

    // The shared input the winner spent stays confirmed_spent by the winner (NOT
    // restored to the loser).
    let (shared_state, _, _) = wallet_utxo_state(&db.pool, wallet, fx.shared_origin, 0)
        .await
        .expect("shared input row");
    assert_eq!(shared_state, "confirmed_spent");
    // The loser's exclusive input is restored to available.
    let (exclusive_state, _, _) = wallet_utxo_state(&db.pool, wallet, original_exclusive, 0)
        .await
        .expect("exclusive input row");
    assert_eq!(
        exclusive_state, "available",
        "the loser's exclusive input is restored"
    );
    // The loser's change output is tombstoned (gone).
    assert!(
        wallet_utxo_state(&db.pool, wallet, fx.original_tx, 0)
            .await
            .is_none(),
        "the loser's change output is tombstoned"
    );
    // The winner's change output is promoted (spendable, canonical).
    let (_, win_canonical, win_spendable) =
        wallet_utxo_state(&db.pool, wallet, fx.replacement_tx, 0)
            .await
            .expect("winner change row");
    assert!(win_spendable && win_canonical);
}

/// The ORIGINAL lands first (a superseded original can still land before its
/// replacement). It is confirmed and the replacement loser is abandoned by a
/// settlement-deep conflict, with the same input/output discipline and no refund.
#[tokio::test]
async fn original_lands_first_after_handoff_confirms_and_abandons_replacement() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;

    // The superseded ORIGINAL is on chain at height 100 (it landed first); tip 110.
    sqlx::query("UPDATE cw_core.chain_attempt SET block_height = 100, first_seen_on_chain_at = now() WHERE id = $1")
        .bind(fx.original_id)
        .execute(&db.pool)
        .await
        .expect("place original on chain");
    set_tip(&db.pool, 110).await;

    let summary = handler(db.pool.clone(), on_chain(fx.original_tx, 11, 100))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.confirmed, 1, "the original confirmed");
    assert_eq!(attempt_status(&db.pool, fx.original_id).await, "confirmed");
    assert_eq!(
        attempt_status(&db.pool, fx.replacement_id).await,
        "abandoned",
        "the replacement loser is abandoned by settlement-deep conflict"
    );
    assert_eq!(record_status(&db.pool, fx.record).await, "confirmed");
    assert_eq!(refund_intent_count(&db.pool, fx.record).await, 0);

    // The shared input stays confirmed_spent by the winning original.
    let (shared_state, _, _) = wallet_utxo_state(&db.pool, wallet, fx.shared_origin, 0)
        .await
        .expect("shared input row");
    assert_eq!(shared_state, "confirmed_spent");
    // The replacement's change output is tombstoned.
    assert!(
        wallet_utxo_state(&db.pool, wallet, fx.replacement_tx, 0)
            .await
            .is_none(),
        "the loser replacement's change output is tombstoned"
    );
}

/// The transaction that published a record is the one a later reorg takes away, whichever
/// of the record's transactions it was. The original wins over its replacement, then
/// disappears: the record must not stay `confirmed` by a transaction that is gone.
#[tokio::test]
async fn a_reorg_of_the_original_that_won_reopens_its_record() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    let gateway = ScriptedGateway::new();
    let handler = handler(db.pool.clone(), gateway.clone());

    set_tip(&db.pool, 105).await;
    gateway.set_confirmation(fx.original_tx, TxConfirmation::on_chain(6, 100, Utc::now()));
    handler.run_iteration().await.expect("the original lands");
    assert_eq!(record_status(&db.pool, fx.record).await, "confirmed");
    let riding: Option<Uuid> =
        sqlx::query_scalar("SELECT current_attempt_id FROM cw_core.poe_record WHERE id = $1")
            .bind(fx.record)
            .fetch_one(&db.pool)
            .await
            .expect("read pointer");
    assert_eq!(riding, Some(fx.original_id));

    set_tip(&db.pool, 108).await;
    gateway.set_gone(fx.original_tx);
    handler.run_iteration().await.expect("the original is gone");
    assert_eq!(attempt_status(&db.pool, fx.original_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, fx.record).await, "submitted");
}

/// A database from before a settled transaction always settled its record has records left
/// behind by theirs. The migration hands them to the confirm loop, which settles them like
/// any other, event included, whether or not another transaction of the record is active.
#[tokio::test]
async fn records_left_behind_by_their_settled_transactions_catch_up() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let gateway = ScriptedGateway::new();
    let mut records = Vec::new();
    for (tx, status) in [
        (0x31, "submitting"),
        (0x32, "submitted"),
        (0x33, "confirmed"),
    ] {
        let record = seed_record(&db.pool, op, wallet, SeedRecord::new(status)).await;
        let mut settled = SeedAttempt::publish(record, wallet, [tx; 32]);
        settled.status = AttemptStatus::Confirmed;
        settled.block_height = Some(100);
        settled.first_seen_on_chain_at = Some(Utc::now());
        settled.point_record_at = status == "submitting";
        let settled = seed_attempt(&db.pool, settled).await;
        gateway.set_confirmation([tx; 32], TxConfirmation::on_chain(11, 100, Utc::now()));
        records.push((record, settled, [tx; 32]));
    }
    let replaced = records[1].0;
    let replacement = SeedAttempt::publish(replaced, wallet, [0x34; 32]);
    seed_attempt(&db.pool, replacement).await;
    sqlx::query("UPDATE cw_core.poe_record SET tx_hash = $2 WHERE id = $1")
        .bind(records[2].0)
        .bind(records[2].2.as_slice())
        .execute(&db.pool)
        .await
        .expect("a settled record shows its transaction");

    sqlx::raw_sql(include_str!(
        "../migrations/0011_reconcile_settled_records.sql"
    ))
    .execute(&db.pool)
    .await
    .expect("migrate");
    set_tip(&db.pool, 110).await;
    handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    for (record, settled, tx_hash) in records {
        let row: (String, Option<Uuid>, Vec<u8>) = sqlx::query_as(
            "SELECT status, current_attempt_id, tx_hash FROM cw_core.poe_record WHERE id = $1",
        )
        .bind(record)
        .fetch_one(&db.pool)
        .await
        .expect("read the record");
        assert_eq!(row, ("confirmed".into(), Some(settled), tx_hash.to_vec()));
    }
    let told: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.subject_event \
         WHERE subject_kind = 'poe_record' AND event_type = 'confirmed'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("count events");
    assert_eq!(told, 2, "the customers of the two hear of it");
}

/// A record shows the transaction that is on chain, with that one's block, even while it
/// rides another; and the one it rides again when that block is gone.
#[tokio::test]
async fn a_record_never_shows_one_transaction_in_the_block_of_another() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    sqlx::query("UPDATE cw_core.poe_record SET tx_hash = $2 WHERE id = $1")
        .bind(fx.record)
        .bind(fx.replacement_tx.as_slice())
        .execute(&db.pool)
        .await
        .expect("the replacement was sent");
    let gateway = ScriptedGateway::new();
    let handler = handler(db.pool.clone(), gateway.clone());
    let shown = || async {
        sqlx::query_as::<_, (Vec<u8>, Option<i64>)>(
            "SELECT tx_hash, block_height FROM cw_core.poe_record WHERE id = $1",
        )
        .bind(fx.record)
        .fetch_one(&db.pool)
        .await
        .expect("read the record")
    };

    set_tip(&db.pool, 101).await;
    gateway.set_confirmation(fx.original_tx, TxConfirmation::on_chain(2, 100, Utc::now()));
    handler.run_iteration().await.expect("a shallow sighting");
    assert_eq!(shown().await, (fx.original_tx.to_vec(), Some(100)));

    set_tip(&db.pool, 105).await;
    gateway.set_gone(fx.original_tx);
    handler.run_iteration().await.expect("and it is gone");
    assert_eq!(shown().await, (fx.replacement_tx.to_vec(), None));
}

/// And no block at all when none of its transactions has been taken by a node: the block it
/// showed is gone.
#[tokio::test]
async fn a_record_leaves_the_block_its_transaction_left() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    sqlx::query(
        "UPDATE cw_core.chain_attempt \
            SET mempool_entered_at = NULL, \
                status = CASE WHEN id = $1 THEN 'recorded' ELSE status END",
    )
    .bind(fx.replacement_id)
    .execute(&db.pool)
    .await
    .expect("neither send was answered");
    let gateway = ScriptedGateway::new();
    let handler = handler(db.pool.clone(), gateway.clone());
    let block = || async {
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT block_height FROM cw_core.poe_record WHERE id = $1",
        )
        .bind(fx.record)
        .fetch_one(&db.pool)
        .await
        .expect("read the record")
    };

    set_tip(&db.pool, 101).await;
    gateway.set_confirmation(fx.original_tx, TxConfirmation::on_chain(2, 100, Utc::now()));
    handler.run_iteration().await.expect("a shallow sighting");
    assert_eq!(block().await, Some(100));

    set_tip(&db.pool, 105).await;
    gateway.set_gone(fx.original_tx);
    handler.run_iteration().await.expect("and it is gone");
    assert_eq!(block().await, None);
}

/// The transaction given up on for a record's settled one is the record's hope again once
/// that one is rolled back: on the chain that took over, it may be the one that landed.
#[tokio::test]
async fn the_loser_can_still_win_after_the_winner_is_rolled_back() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    let gateway = ScriptedGateway::new();
    let handler = handler(db.pool.clone(), gateway.clone());

    set_tip(&db.pool, 105).await;
    gateway.set_confirmation(fx.original_tx, TxConfirmation::on_chain(6, 100, Utc::now()));
    handler.run_iteration().await.expect("the original settles");
    assert_eq!(
        attempt_status(&db.pool, fx.replacement_id).await,
        "abandoned"
    );

    set_tip(&db.pool, 109).await;
    gateway.set_gone(fx.original_tx);
    gateway.set_confirmation(
        fx.replacement_tx,
        TxConfirmation::on_chain(6, 104, Utc::now()),
    );
    for _ in 0..2 {
        handler.run_iteration().await.expect("on the other chain");
    }
    assert_eq!(
        attempt_status(&db.pool, fx.replacement_id).await,
        "confirmed"
    );
    assert_eq!(attempt_status(&db.pool, fx.original_id).await, "abandoned");
    let (status, tx_hash): (String, Vec<u8>) =
        sqlx::query_as("SELECT status, tx_hash FROM cw_core.poe_record WHERE id = $1")
            .bind(fx.record)
            .fetch_one(&db.pool)
            .await
            .expect("record");
    assert_eq!(
        (status.as_str(), tx_hash.as_slice()),
        ("confirmed", fx.replacement_tx.as_slice())
    );
    assert_eq!(refund_intent_count(&db.pool, fx.record).await, 0);
}

/// A publish built on the change of a transaction that turns out dead can never land
/// either. No conflict of its own will ever prove it, so it goes with its parent and its
/// record is refunded.
#[tokio::test]
async fn a_publish_on_the_change_of_a_dead_transaction_dies_with_it() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    let child_record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut child = SeedAttempt::publish(child_record, wallet, [0xc4; 32]);
    child.spent_inputs = vec![input(fx.original_tx, 0, 5_000_000)];
    child.block_height = Some(101);
    let child_id = seed_attempt(&db.pool, child).await;
    sqlx::query("UPDATE cw_core.poe_record SET block_height = 101 WHERE id = $1")
        .bind(child_record)
        .execute(&db.pool)
        .await
        .expect("seen on the branch that lost");
    let other_record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut other = SeedAttempt::publish(other_record, wallet, [0xc5; 32]);
    other.spent_inputs = vec![input([0xc6; 32], 0, 5_000_000)];
    let other_id = seed_attempt(&db.pool, other).await;

    set_tip(&db.pool, 110).await;
    handler(db.pool.clone(), on_chain(fx.replacement_tx, 11, 100))
        .run_iteration()
        .await
        .expect("the replacement settles");

    assert_eq!(attempt_status(&db.pool, fx.original_id).await, "abandoned");
    assert_eq!(attempt_status(&db.pool, child_id).await, "abandoned");
    assert_eq!(
        record_status(&db.pool, child_record).await,
        "permanent_failure"
    );
    assert_eq!(refund_intent_count(&db.pool, child_record).await, 1);
    let height: Option<i64> =
        sqlx::query_scalar("SELECT block_height FROM cw_core.poe_record WHERE id = $1")
            .bind(child_record)
            .fetch_one(&db.pool)
            .await
            .expect("read the record");
    assert_eq!(height, None, "a failed publish is in no block");
    assert_eq!(attempt_status(&db.pool, other_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, other_record).await, "submitted");
}

/// A replacement proven dead leaves the original where it was before: active, riding its
/// record, and in sole possession of the input the two shared.
#[tokio::test]
async fn a_dead_replacement_gives_record_and_input_back_to_the_original() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    // The replacement has an input of its own as well, which another record's settled
    // transaction spends. It was on chain once, and is gone.
    let contested = [0xe9u8; 32];
    sqlx::query(
        "UPDATE cw_core.chain_attempt \
         SET first_seen_on_chain_at = now(), \
             spent_inputs = spent_inputs || jsonb_build_array(jsonb_build_object( \
                 'tx_hash', $2::text, 'index', 0, 'lovelace', 6000000)) \
         WHERE id = $1",
    )
    .bind(fx.replacement_id)
    .bind(hex::encode(contested))
    .execute(&db.pool)
    .await
    .expect("give it a second input");
    let other_record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut winner = SeedAttempt::publish(other_record, wallet, [0xea; 32]);
    winner.spent_inputs = vec![input(contested, 0, 6_000_000)];
    winner.status = AttemptStatus::Confirmed;
    winner.block_height = Some(100);
    winner.first_seen_on_chain_at = Some(Utc::now());
    seed_attempt(&db.pool, winner).await;

    set_tip(&db.pool, 110).await;
    let summary = handler(db.pool.clone(), on_chain([0xea; 32], 11, 100))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.abandoned_by_conflict, 1);
    assert_eq!(
        attempt_status(&db.pool, fx.replacement_id).await,
        "abandoned"
    );
    assert_eq!(attempt_status(&db.pool, fx.original_id).await, "broadcast");
    let riding: Option<Uuid> =
        sqlx::query_scalar("SELECT current_attempt_id FROM cw_core.poe_record WHERE id = $1")
            .bind(fx.record)
            .fetch_one(&db.pool)
            .await
            .expect("read pointer");
    assert_eq!(riding, Some(fx.original_id));
    assert_eq!(refund_intent_count(&db.pool, fx.record).await, 0);
    let (shared, _, _) = wallet_utxo_state(&db.pool, wallet, fx.shared_origin, 0)
        .await
        .expect("shared input");
    assert_eq!(shared, "pending_spent");
}

/// The change of a rolled-back transaction stays out of the pool even if a worker had
/// leased it at that moment and died: the lease returns it, but not to spending.
#[tokio::test]
async fn change_leased_during_a_rollback_does_not_come_back_spendable() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let tx_hash = [0xebu8; 32];
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash,
            output_index: 0,
            lovelace: 6_000_000,
            state: "available",
            source: "change",
            canonical: true,
            spendable_unconfirmed: true,
        },
    )
    .await;
    sqlx::query(
        "UPDATE cw_core.wallet_utxo SET state = 'in_flight', lease_token = gen_random_uuid(), \
             lease_expires_at = now() - interval '1 minute'",
    )
    .execute(&db.pool)
    .await
    .expect("a dead worker's lease");
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.status = AttemptStatus::Confirmed;
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    seed_attempt(&db.pool, spec).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);

    set_tip(&db.pool, 107).await;
    let handler = handler(db.pool.clone(), gateway);
    handler.run_iteration().await.expect("rolled back");
    let reaped = gateway_core::wallet::utxo::reap_expired_leases(&db.pool)
        .await
        .expect("reap");
    assert_eq!(reaped, 1);
    assert_eq!(
        wallet_utxo_state(&db.pool, wallet, tx_hash, 0).await,
        Some(("available".to_string(), false, false))
    );
}

/// A record still marked `submitting` is confirmed by its transaction like any other:
/// what the chain shows does not depend on a note the submit path failed to make.
#[tokio::test]
async fn a_landed_transaction_confirms_a_record_still_marked_submitting() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let tx_hash = [0x7Au8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitting")).await;
    seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;

    set_tip(&db.pool, 105).await;
    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(6, 100, Utc::now()));
    handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
    assert_eq!(record_block_height(&db.pool, record).await, Some(100));
}

// ===========================================================================
// PoD-conflict only: a confirmed conflicting spend at settlement depth abandons.
// ===========================================================================

/// An original is abandoned ONLY by a settlement-deep conflicting spend: another
/// record's transaction spends one of its inputs and confirms TO settlement depth. The
/// original's exclusive inputs return to available, and, its record having no other
/// transaction, the refund is written exactly once. What the public index holds of it is the
/// scan's to judge.
#[tokio::test]
async fn a_settlement_deep_conflicting_spend_abandons_and_refunds_a_dead_record() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let original_tx = [0xe1u8; 32];
    let conflict_tx = [0xf2u8; 32];
    let shared_origin = [0x1au8; 32];
    let original_exclusive = [0x2bu8; 32];

    // The reorged-out original's inputs: shared + exclusive, both confirmed_spent
    // (the original had confirmed before the reorg).
    for origin in [shared_origin, original_exclusive] {
        seed_wallet_utxo(
            &db.pool,
            wallet,
            SeedUtxo {
                tx_hash: origin,
                output_index: 0,
                lovelace: 6_000_000,
                state: "confirmed_spent",
                source: "snapshot",
                canonical: false,
                spendable_unconfirmed: false,
            },
        )
        .await;
    }

    // The record that never landed, in `submitted` after the rollback.
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;

    // The reorged-out original attempt, superseded, still reconcilable, no block
    // height (it was reorged out). It spent shared + exclusive.
    let mut original = SeedAttempt::publish(record, wallet, original_tx);
    original.spent_inputs = vec![
        input(shared_origin, 0, 6_000_000),
        input(original_exclusive, 0, 6_000_000),
    ];
    original.status = AttemptStatus::Superseded;
    original.first_seen_on_chain_at = Some(Utc::now());
    original.point_record_at = false;
    let original_id = seed_attempt(&db.pool, original).await;
    index_record(&db.pool, original_tx, 100).await;
    assert!(chain_record_exists(&db.pool, original_tx).await);

    // Another record's transaction that spends the shared input, ON CHAIN at height
    // 100; tip 110 -> 11 confirmations >= 5, so it is settlement-deep.
    let other = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut conflict = SeedAttempt::publish(other, wallet, conflict_tx);
    conflict.spent_inputs = vec![input(shared_origin, 0, 6_000_000)];
    conflict.status = AttemptStatus::Confirmed;
    conflict.block_height = Some(100);
    conflict.first_seen_on_chain_at = Some(Utc::now());
    conflict.point_record_at = false;
    seed_attempt(&db.pool, conflict).await;
    // The shared input is confirmed_spent by the winner.
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: conflict_tx,
            output_index: 0,
            lovelace: 5_000_000,
            state: "available",
            source: "change",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    set_tip(&db.pool, 110).await;
    // The original's fresh lookup reports it GONE (reorged out).
    let gateway = ScriptedGateway::new();
    gateway.set_gone(original_tx);
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(
        summary.abandoned_by_conflict, 1,
        "the original is abandoned by the settlement-deep conflicting spend"
    );
    assert_eq!(attempt_status(&db.pool, original_id).await, "abandoned");
    // The original's exclusive input (the conflict did NOT spend it) is restored.
    let (exclusive_state, _, _) = wallet_utxo_state(&db.pool, wallet, original_exclusive, 0)
        .await
        .expect("exclusive input row");
    assert_eq!(
        exclusive_state, "available",
        "the exclusive input is restored"
    );
    // The shared input stays confirmed_spent by the winner.
    let (shared_state, _, _) = wallet_utxo_state(&db.pool, wallet, shared_origin, 0)
        .await
        .expect("shared input row");
    assert_eq!(shared_state, "confirmed_spent");
    assert!(chain_record_exists(&db.pool, original_tx).await);
    // The record never landed, so exactly one refund is written.
    assert_eq!(record_status(&db.pool, record).await, "permanent_failure");
    assert_eq!(refund_intent_count(&db.pool, record).await, 1);
}

// ===========================================================================
// Post-confirmation reorg: a CONFIRMED attempt the settlement-window reverify
// pass finds gone is un-confirmed and rolled back, never left stuck `confirmed`
// pointing at a vanished tx.
// ===========================================================================

/// A literal `confirmed` attempt + record that the reverify pass observes GONE,
/// with NO settlement-deep conflicting spend, is reversed back to a broadcaster
/// and its record back to `submitted`, then rolled forward with EXACTLY ONE forced
/// cancelling replacement. No refund is written (absence alone is not death).
#[tokio::test]
async fn confirmed_then_reorged_out_no_conflict_rolls_back_with_one_replacement() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xc7u8; 32];
    let spent_origin = [0xc8u8; 32];
    // The confirmed attempt's input is confirmed_spent (it had settled).
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "confirmed_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    // Its change output is ready to fund the next publish.
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash,
            output_index: 0,
            lovelace: 5_000_000,
            state: "available",
            source: "change",
            canonical: true,
            spendable_unconfirmed: true,
        },
    )
    .await;

    // A record + attempt that genuinely CONFIRMED (not superseded): the bug is that
    // a confirmed source state is treated as terminal by the rollback guards.
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.status = AttemptStatus::Confirmed;
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    let attempt_id = seed_attempt(&db.pool, spec).await;
    // Project the confirmed coordinates onto the record (as confirm would have).
    sqlx::query("UPDATE cw_core.poe_record SET block_height = 100, tx_hash = $2 WHERE id = $1")
        .bind(record)
        .bind(tx_hash.to_vec())
        .execute(&db.pool)
        .await
        .expect("project record coords");

    // Tip 108: inside the settlement-reverify window (108 - 100 = 8 < 10) AND past
    // the rollback window (8 >= 5), so the reverify pass re-checks the confirmed
    // attempt and a gone observation is a genuine deep reorg.
    set_tip(&db.pool, 108).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    // Exactly one rollback, exactly one forced replacement job.
    assert_eq!(
        summary.rollback_retry, 1,
        "a confirmed-then-reorged record rolls back exactly once"
    );
    assert_eq!(
        attempt_status(&db.pool, attempt_id).await,
        "broadcast",
        "the reorged-out confirmed attempt is un-confirmed back to an active broadcaster"
    );
    assert_eq!(
        record_status(&db.pool, record).await,
        "submitted",
        "the record is reverted out of confirmed so the rollback can carry it"
    );
    assert_eq!(
        record_block_height(&db.pool, record).await,
        None,
        "the stale confirmed coordinates are cleared on reversal"
    );
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "absence alone never refunds"
    );
    // The output went with the transaction: a publish that spent it now would be refused.
    let (_, canonical, spendable) = wallet_utxo_state(&db.pool, wallet, tx_hash, 0)
        .await
        .expect("change row");
    assert!(!canonical && !spendable, "the output is out of the pool");
    // A reorg_reverted audit event was appended.
    assert_eq!(
        subject_event_count_of(&db.pool, record, "reorg_reverted").await,
        1
    );

    // Exactly one cancelling replacement, forced to spend the original's input.
    let payload = single_job_payload(&db.pool, SUBMIT_QUEUE).await;
    assert_eq!(
        payload["replacement_for"],
        serde_json::json!(hex::encode(tx_hash))
    );
    let forced = payload["forced_inputs"].as_array().expect("forced array");
    assert_eq!(
        forced.len(),
        1,
        "the replacement is forced to spend one input"
    );
    assert_eq!(
        forced[0]["tx_hash"],
        serde_json::json!(hex::encode(spent_origin))
    );
}

/// A transaction that landed, was reorged out and has used up its replacements stays with
/// the operator: it is no longer said to be in a block, and is alerted once and listed among
/// the stuck ones, where it can be replaced by hand.
#[tokio::test]
async fn a_vanished_transaction_out_of_replacements_is_handed_to_the_operator() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xcbu8; 32];
    let record = seed_record(
        &db.pool,
        op,
        wallet,
        SeedRecord {
            rollback_retry_count: 2,
            ..SeedRecord::new("submitted")
        },
    )
    .await;
    let attempt_id = seed_attempt(&db.pool, SeedAttempt::publish(record, wallet, tx_hash)).await;
    set_tip(&db.pool, 100).await;
    let gateway = on_chain(tx_hash, 1, 100);
    let handler = handler(db.pool.clone(), gateway.clone());
    handler.run_iteration().await.expect("landing iteration");
    assert_eq!(record_block_height(&db.pool, record).await, Some(100));

    set_tip(&db.pool, 110).await;
    gateway.set_gone(tx_hash);
    for _ in 0..2 {
        let summary = handler.run_iteration().await.expect("iteration");
        assert_eq!(summary.rollback_budget_exhausted, 1);
    }
    assert_eq!(attempt_height(&db.pool, tx_hash).await, None);
    assert_eq!(record_block_height(&db.pool, record).await, None);
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_STUCK_EVENT).await,
        1
    );
    let listed = list_stuck(&db.pool, op, Page::first(10))
        .await
        .expect("list")
        .rows;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].attempt_id, attempt_id);
}

/// Settling a replacement also changes the original it beats. Whoever holds the original at
/// that moment, as the operator's replace does, goes on to the record: settling must not
/// hold the record while it waits for the original.
#[tokio::test]
async fn settling_does_not_deadlock_with_a_handover_of_the_other_attempt() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let fx = seed_original_replacement_pair(&db.pool, op, wallet).await;
    set_tip(&db.pool, 110).await;

    let mut handover = db.pool.begin().await.expect("begin");
    sqlx::query("UPDATE cw_core.chain_attempt SET updated_at = now() WHERE id = $1")
        .bind(fx.original_id)
        .execute(&mut *handover)
        .await
        .expect("hold the original");
    let handler = handler(db.pool.clone(), on_chain(fx.replacement_tx, 11, 100));
    let settling = tokio::spawn(async move { handler.run_iteration().await });
    db.until_a_query_waits().await;

    sqlx::query("UPDATE cw_core.poe_record SET request_id = request_id WHERE id = $1")
        .bind(fx.record)
        .execute(&mut *handover)
        .await
        .expect("the record is free");
    handover.commit().await.expect("commit");
    let summary = settling.await.expect("join").expect("iteration");
    assert_eq!(summary.confirmed, 1);
    assert_eq!(attempt_status(&db.pool, fx.original_id).await, "abandoned");
}

/// A stale "gone at the old height" observation must NEVER un-confirm a record that
/// a concurrent pass already re-confirmed at a NEW height. The reorg-reversal is
/// CAS-bound to the exact (tx_hash, block_height) it observed gone, so a
/// re-inclusion at a different height is never undone by a stale gone-observation:
/// the revert matches zero rows and the fresh real coordinates survive. A genuine
/// reorg of the SAME observed coordinates still reverts.
#[tokio::test]
async fn stale_gone_observation_never_reverts_a_reconfirmed_attempt() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xd1u8; 32];
    let spent_origin = [0xd2u8; 32];
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "confirmed_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.status = AttemptStatus::Confirmed;
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    let attempt_id = seed_attempt(&db.pool, spec).await;

    // This pass loads the attempt at 100 and is told it is gone, past the rollback window.
    // While it was asking, another pass re-confirmed the transaction at 105.
    set_tip(&db.pool, 109).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    gateway.meanwhile(
        &db.pool,
        "UPDATE cw_core.chain_attempt SET block_height = 105; \
         UPDATE cw_core.poe_record SET block_height = 105;",
    );
    let handler = handler(db.pool.clone(), gateway);
    let summary = handler.run_iteration().await.expect("stale iteration");

    assert_eq!(summary.rollback_retry, 0);
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
    assert_eq!(attempt_height(&db.pool, tx_hash).await, Some(105));
    assert_eq!(record_status(&db.pool, record).await, "confirmed");

    // A genuine reorg of the current coordinates still reverts, once the tip is past the
    // rollback window (5) from them.
    set_tip(&db.pool, 113).await;
    let summary = handler.run_iteration().await.expect("iteration");
    assert_eq!(
        summary.rollback_retry, 1,
        "a real reorg of the current coordinates still reverts and rolls back"
    );
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    assert_eq!(record_status(&db.pool, record).await, "submitted");
}

/// A literal `confirmed` attempt the reverify pass finds gone, WITH a
/// settlement-deep conflicting spend, is reversed then abandoned by the conflict:
/// its exclusive input returns to available, and because the winner did not carry the record forward the un-confirmed record is refunded
/// exactly once. The confirmed source state must NOT block the abandon.
#[tokio::test]
async fn confirmed_then_reorged_out_with_conflict_abandons_and_refunds() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let original_tx = [0xe3u8; 32];
    let conflict_tx = [0xf4u8; 32];
    let shared_origin = [0x3au8; 32];
    let original_exclusive = [0x4bu8; 32];

    // Both inputs confirmed_spent (the original had confirmed).
    for origin in [shared_origin, original_exclusive] {
        seed_wallet_utxo(
            &db.pool,
            wallet,
            SeedUtxo {
                tx_hash: origin,
                output_index: 0,
                lovelace: 6_000_000,
                state: "confirmed_spent",
                source: "snapshot",
                canonical: false,
                spendable_unconfirmed: false,
            },
        )
        .await;
    }

    // The record that genuinely CONFIRMED, then was reorged out.
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut original = SeedAttempt::publish(record, wallet, original_tx);
    original.status = AttemptStatus::Confirmed;
    original.block_height = Some(100);
    original.first_seen_on_chain_at = Some(Utc::now());
    original.spent_inputs = vec![
        input(shared_origin, 0, 6_000_000),
        input(original_exclusive, 0, 6_000_000),
    ];
    let original_id = seed_attempt(&db.pool, original).await;

    // A foreign confirmed transaction that re-spends the shared input, settlement-
    // deep (at height 100, tip 108 -> 9 confirmations >= settlement depth 5).
    let other = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut conflict = SeedAttempt::publish(other, wallet, conflict_tx);
    conflict.spent_inputs = vec![input(shared_origin, 0, 6_000_000)];
    conflict.status = AttemptStatus::Confirmed;
    conflict.block_height = Some(100);
    conflict.first_seen_on_chain_at = Some(Utc::now());
    conflict.point_record_at = false;
    seed_attempt(&db.pool, conflict).await;

    set_tip(&db.pool, 108).await;
    let gateway = ScriptedGateway::new();
    // The original is gone (reorged out); the conflict stays on chain settlement-deep.
    gateway.set_gone(original_tx);
    gateway.set_confirmation(conflict_tx, TxConfirmation::on_chain(9, 100, Utc::now()));
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(
        summary.abandoned_by_conflict, 1,
        "the reorged-out confirmed original is abandoned by the settlement-deep conflict"
    );
    assert_eq!(
        attempt_status(&db.pool, original_id).await,
        "abandoned",
        "the confirmed source state must not block the abandon"
    );
    // The exclusive input (the conflict did not spend it) is restored.
    let (exclusive_state, _, _) = wallet_utxo_state(&db.pool, wallet, original_exclusive, 0)
        .await
        .expect("exclusive input row");
    assert_eq!(
        exclusive_state, "available",
        "the exclusive input is restored"
    );
    // The shared input stays confirmed_spent by the winner.
    let (shared_state, _, _) = wallet_utxo_state(&db.pool, wallet, shared_origin, 0)
        .await
        .expect("shared input row");
    assert_eq!(shared_state, "confirmed_spent");
    // The record never landed via the conflict, so it is un-confirmed and refunded once.
    assert_eq!(record_status(&db.pool, record).await, "permanent_failure");
    assert_eq!(refund_intent_count(&db.pool, record).await, 1);
}

/// An attempt that never landed is given up as soon as a settled transaction is known to have
/// spent its input, even if that one settled long ago and is not looked at any more.
#[tokio::test]
async fn a_waiting_attempt_whose_input_was_settled_long_ago_is_given_up() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let spent_inputs = vec![input([0x3a; 32], 0, 6_000_000)];

    let other = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut settled = SeedAttempt::publish(other, wallet, [0xf4; 32]);
    settled.spent_inputs.clone_from(&spent_inputs);
    settled.status = AttemptStatus::Confirmed;
    settled.block_height = Some(100);
    settled.first_seen_on_chain_at = Some(Utc::now());
    seed_attempt(&db.pool, settled).await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut waiting = SeedAttempt::publish(record, wallet, [0xe3; 32]);
    waiting.spent_inputs = spent_inputs;
    waiting.status = AttemptStatus::Stuck;
    let waiting = seed_attempt(&db.pool, waiting).await;

    set_tip(&db.pool, 100_000).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone([0xe3; 32]);
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.abandoned_by_conflict, 1);
    assert_eq!(attempt_status(&db.pool, waiting).await, "abandoned");
    assert_eq!(record_status(&db.pool, record).await, "permanent_failure");
    assert_eq!(refund_intent_count(&db.pool, record).await, 1);
}

// ===========================================================================
// A SHALLOW conflicting spend (below settlement depth) never fires the abandon.
// ===========================================================================

/// A conflicting spend that is on chain but still SHALLOW (below the settlement
/// depth) does NOT fire `abandon_attempt`: the original stays in the watch state
/// with its inputs reserved and NO refund or restore written. When that shallow
/// conflicting spend is then reorged out before reaching depth, the original
/// reverts cleanly to the watch state with NOTHING to claw back, and can still be
/// confirmed if it subsequently lands. This proves the refund transition never
/// fires before settlement depth.
#[tokio::test]
async fn shallow_conflicting_spend_never_refunds_and_reverts_cleanly() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let original_tx = [0x3cu8; 32];
    let conflict_tx = [0x4du8; 32];
    let shared_origin = [0x5eu8; 32];
    let original_exclusive = [0x6fu8; 32];

    for origin in [shared_origin, original_exclusive] {
        seed_wallet_utxo(
            &db.pool,
            wallet,
            SeedUtxo {
                tx_hash: origin,
                output_index: 0,
                lovelace: 6_000_000,
                state: "confirmed_spent",
                source: "snapshot",
                canonical: false,
                spendable_unconfirmed: false,
            },
        )
        .await;
    }

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;

    // The reorged-out original, superseded, reconcilable, no block height.
    let mut original = SeedAttempt::publish(record, wallet, original_tx);
    original.spent_inputs = vec![
        input(shared_origin, 0, 6_000_000),
        input(original_exclusive, 0, 6_000_000),
    ];
    original.status = AttemptStatus::Superseded;
    original.first_seen_on_chain_at = Some(Utc::now());
    original.point_record_at = false;
    let original_id = seed_attempt(&db.pool, original).await;

    // The conflicting spend re-spends the shared input but is CONFIRMED only
    // SHALLOW: at height 108 with tip 110 -> 3 confirmations < settlement depth 5.
    let mut conflict = SeedAttempt::publish(record, wallet, conflict_tx);
    conflict.kind = AttemptKind::Replacement;
    conflict.replaces_tx_hash = Some(original_tx);
    conflict.spent_inputs = vec![input(shared_origin, 0, 6_000_000)];
    conflict.status = AttemptStatus::Confirmed;
    conflict.block_height = Some(108);
    conflict.first_seen_on_chain_at = Some(Utc::now());
    conflict.point_record_at = false;
    let conflict_id = seed_attempt(&db.pool, conflict).await;

    set_tip(&db.pool, 110).await;
    let gateway = ScriptedGateway::new();
    gateway.set_gone(original_tx);
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration with shallow conflict");

    // The shallow conflict does NOT abandon the original: no refund, no restore.
    assert_eq!(
        summary.abandoned_by_conflict, 0,
        "a shallow conflicting spend never fires the abandon"
    );
    assert_ne!(
        attempt_status(&db.pool, original_id).await,
        "abandoned",
        "the original is not abandoned while the conflict is shallow"
    );
    let (exclusive_state, _, _) = wallet_utxo_state(&db.pool, wallet, original_exclusive, 0)
        .await
        .expect("exclusive input row");
    assert_eq!(
        exclusive_state, "confirmed_spent",
        "no restore: the input state is unchanged while the conflict is shallow"
    );
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund before settlement depth"
    );
    assert_eq!(record_status(&db.pool, record).await, "submitted");

    // Now reorg the shallow conflict OUT before it reached depth: it is abandoned
    // (gone, no settlement-deep conflict of its own). The original reverts cleanly
    // to the watch state with nothing to claw back.
    sqlx::query("UPDATE cw_core.chain_attempt SET status = 'abandoned', block_height = NULL, block_time = NULL WHERE id = $1")
        .bind(conflict_id)
        .execute(&db.pool)
        .await
        .expect("reorg the shallow conflict out");

    // The original is still reconcilable and can confirm if it subsequently lands:
    // re-place it on chain at settlement depth and confirm it.
    sqlx::query("UPDATE cw_core.chain_attempt SET status = 'broadcast', block_height = 100, block_time = now() WHERE id = $1")
        .bind(original_id)
        .execute(&db.pool)
        .await
        .expect("re-land the original");
    let summary2 = handler(db.pool.clone(), on_chain(original_tx, 11, 100))
        .run_iteration()
        .await
        .expect("iteration after the conflict reorged out");

    assert_eq!(
        summary2.confirmed, 1,
        "the original can still confirm after a shallow conflict was reorged out"
    );
    assert_eq!(attempt_status(&db.pool, original_id).await, "confirmed");
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
    // Across the whole envelope NO refund was ever written (no refunded-yet-settleable
    // record), and no input-state churn left a stranded restore.
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund was ever written: nothing to claw back"
    );
}

// ===========================================================================
// Coordinate-aware re-confirmation and confirmed below-threshold re-pin.
// ===========================================================================

/// A different-height re-confirmation updates the attempt and the record projection.
#[tokio::test]
async fn different_height_reconfirmation_repins_the_attempt_and_the_record() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xa5u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;

    // Tip 105: 6 confirmations >= 5 (confirm) AND inside the settlement window
    // (105 - 100 = 5 < 10). Phase 1: confirm at block 100.
    set_tip(&db.pool, 105).await;
    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(6, 100, Utc::now()));
    handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration 1");
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");

    // Phase 2: a reorg moved the transaction to a DIFFERENT block 101. The fresh
    // lookup reports it on chain at 101 above the threshold. The attempt re-pins, and the
    // record projection does.
    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(6, 101, Utc::now()));
    handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration 2");

    let attempt_height: Option<i64> =
        sqlx::query_scalar("SELECT block_height FROM cw_core.chain_attempt WHERE id = $1")
            .bind(attempt_id)
            .fetch_one(&db.pool)
            .await
            .expect("read attempt height");
    assert_eq!(
        attempt_height,
        Some(101),
        "the attempt re-pins to the moved block"
    );
    assert_eq!(
        record_block_height(&db.pool, record).await,
        Some(101),
        "the record projection re-pins"
    );
}

/// A settled transaction a shallow reorg has moved to a newer block stays settled. The
/// attempt and the record follow it to the new block.
#[tokio::test]
async fn a_settled_transaction_is_followed_to_a_newer_block() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    let tx_hash = [0xb6u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("confirmed")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.status = AttemptStatus::Confirmed;
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 105).await;
    handler(db.pool.clone(), on_chain(tx_hash, 2, 104))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
    let heights: (Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT a.block_height, r.block_height \
         FROM cw_core.chain_attempt a JOIN cw_core.poe_record r ON r.id = a.record_id",
    )
    .fetch_one(&db.pool)
    .await
    .expect("read heights");
    assert_eq!(heights, (Some(104), Some(104)));
}

// ===========================================================================
// Lock-order, starvation-freedom, and bounded-fair lock escalation.
// ===========================================================================

/// A submit holding the wallet advisory lock while the confirm loop tries to confirm
/// (a wallet-mutating arm) on the same wallet does NOT deadlock: the confirm arm
/// takes the lock yield-not-block, yields, stamps a bounded backoff + bumps the
/// yield counter, and the attempt is re-queued (its confirm side effects are
/// withheld this pass, never applied while the submit holds the lock).
#[tokio::test]
async fn confirm_yields_when_a_submit_holds_the_wallet_lock_no_deadlock() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xc7u8; 32];
    let spent_origin = [0xd8u8; 32];
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    let attempt_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 110).await;

    // A live submit holds the wallet advisory lock for the whole iteration.
    let lock = gateway_core::wallet::pool::lock_wallet(&db.pool, wallet)
        .await
        .expect("hold the wallet lock");

    // The confirm iteration must NOT deadlock; the wallet-mutating confirm arm
    // yields rather than blocks on the held lock.
    let summary = tokio::time::timeout(
        Duration::from_secs(10),
        handler(db.pool.clone(), on_chain(tx_hash, 11, 100)).run_iteration(),
    )
    .await
    .expect("the confirm iteration must not deadlock on the held wallet lock")
    .expect("iteration");

    assert_eq!(
        summary.yielded, 1,
        "the confirm arm yielded on the held lock"
    );
    assert_eq!(
        summary.confirmed, 0,
        "no confirmation applied while the lock is held"
    );
    // The attempt is NOT confirmed (its side effects were withheld) and the spent
    // input was NOT touched while the submit holds the lock.
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "broadcast");
    let (state, _, _) = wallet_utxo_state(&db.pool, wallet, spent_origin, 0)
        .await
        .expect("input row");
    assert_eq!(
        state, "pending_spent",
        "no wallet mutation while the lock is held"
    );
    // The yield stamped a bounded backoff and bumped the yield counter, so the next
    // pass retries it (starvation-free).
    assert!(record_yield_count(&db.pool, attempt_id).await >= 1);
    assert!(
        attempt_next_after(&db.pool, attempt_id).await.is_some(),
        "a bounded next_attempt_after retry hint is stamped"
    );

    // Release the lock; a subsequent pass (the next_attempt_after is sub-second)
    // acquires the lock and applies the confirmation: the yielded mutation is never
    // permanently skipped.
    lock.release().await.expect("release the wallet lock");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let summary2 = handler(db.pool.clone(), on_chain(tx_hash, 11, 100))
        .run_iteration()
        .await
        .expect("iteration after lock release");
    assert_eq!(
        summary2.confirmed, 1,
        "the yielded confirmation eventually commits"
    );
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
}

/// After the attempt has yielded past the `max_lock_yields` threshold the next
/// acquisition escalates to a bounded-fair acquire: once the holding lock is
/// released the escalated acquire commits the mutation within its bounded deadline
/// rather than only eventually, and a yield_count past the anomaly threshold is
/// surfaced (recorded on the attempt).
#[tokio::test]
async fn bounded_fair_escalation_commits_a_persistently_contended_mutation() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xe9u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 110).await;

    // Pre-stamp the attempt with a yield count past the escalation threshold (3) and
    // a due next_attempt_after, simulating a record that has already yielded several
    // passes under sustained contention.
    sqlx::query(
        "UPDATE cw_core.chain_attempt SET yield_count = 4, next_attempt_after = now() - interval '1 second' WHERE id = $1",
    )
    .bind(attempt_id)
    .execute(&db.pool)
    .await
    .expect("pre-stamp yields");
    assert!(record_yield_count(&db.pool, attempt_id).await >= 3);

    // No submit holds the lock now, so the escalated bounded-fair acquire succeeds
    // immediately and the mutation commits within the bounded budget (not just
    // eventually).
    let summary = tokio::time::timeout(
        Duration::from_secs(5),
        handler(db.pool.clone(), on_chain(tx_hash, 11, 100)).run_iteration(),
    )
    .await
    .expect("the bounded-fair acquire must complete within the budget")
    .expect("iteration");

    assert_eq!(
        summary.confirmed, 1,
        "the persistently-contended mutation commits via the bounded-fair acquire"
    );
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "confirmed");
}

// ===========================================================================
// The single chain_records writer.
// ===========================================================================

/// The writer stores a record with the columns derived from its bytes.
#[tokio::test]
async fn a_record_is_indexed_with_its_derived_columns() {
    let db = TestDb::fresh().await.expect("db");
    let (record_bytes, pubkey) = signed_record_bytes(&[0x42u8; 32]);
    let tx_hash = [0xbbu8; 32];
    let columns = gateway_core::chain::records::derive_chain_record_columns(
        &record_bytes,
        gateway_core::chain::params::Network::Preprod,
    )
    .expect("a valid record");

    let inserted = gateway_core::chain::records::insert_chain_record(
        &db.pool,
        tx_hash,
        500,
        Utc::now(),
        &record_bytes,
        &columns,
    )
    .await
    .expect("index");

    assert!(inserted);
    let row = sqlx::query(
        "SELECT block_height, item_count, scheme, signer_ed25519, metadata_cbor \
         FROM cw_core.chain_records WHERE tx_hash = $1",
    )
    .bind(tx_hash.to_vec())
    .fetch_one(&db.pool)
    .await
    .expect("read chain_record");
    assert_eq!(row.get::<i64, _>("block_height"), 500);
    assert_eq!(row.get::<i32, _>("item_count"), 1);
    assert_eq!(row.get::<i16, _>("scheme"), 0);
    assert_eq!(
        row.get::<Option<Vec<u8>>, _>("signer_ed25519"),
        Some(pubkey.to_vec())
    );
    assert_eq!(row.get::<Vec<u8>, _>("metadata_cbor"), record_bytes);
}

// ===========================================================================
// Monotonic tip upsert.
// ===========================================================================

/// The tip upsert is monotonic: a higher observation advances it, a lower one never
/// regresses it.
#[tokio::test]
async fn tip_upsert_is_monotonic() {
    let db = TestDb::fresh().await.expect("db");
    set_tip(&db.pool, 100).await;
    set_tip(&db.pool, 150).await;
    set_tip(&db.pool, 120).await;

    let height: i64 =
        sqlx::query_scalar("SELECT tip_block_height FROM cw_core.cardano_tip WHERE network = $1")
            .bind(NETWORK)
            .fetch_one(&db.pool)
            .await
            .expect("read tip");
    assert_eq!(height, 150);
}

/// A cancelling-replacement rollback supersedes the reorged-out original (keeps it
/// reconcilable) and enqueues exactly one replacement submit job forced to spend the
/// original's input.
#[tokio::test]
async fn rollback_supersedes_original_and_enqueues_a_forced_replacement() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xeeu8; 32];
    let spent_origin = [0x91u8; 32];
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.block_height = Some(100);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.spent_inputs = vec![input(spent_origin, 0, 5_000_000)];
    let attempt_id = seed_attempt(&db.pool, spec).await;

    set_tip(&db.pool, 110).await;
    let config = ConfirmConfig {
        confirmation_threshold: 50,
        max_rollback_retries: 3,
        ..confirm_config()
    };
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    let summary = ConfirmHandler::new(db.pool.clone(), gateway, NETWORK, config, wallet_config())
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.rollback_retry, 1);
    assert_eq!(
        attempt_status(&db.pool, attempt_id).await,
        "broadcast",
        "the reorged-out original stays an active broadcaster until the enqueued \
         replacement submits and supersedes it; kept reconcilable, not refunded"
    );
    assert_eq!(record_status(&db.pool, record).await, "submitted");
    assert_eq!(refund_intent_count(&db.pool, record).await, 0);

    let payload = single_job_payload(&db.pool, SUBMIT_QUEUE).await;
    assert_eq!(
        payload["replacement_for"],
        serde_json::json!(hex::encode(tx_hash))
    );
    let forced = payload["forced_inputs"].as_array().expect("forced array");
    assert_eq!(
        forced.len(),
        1,
        "the replacement is forced to spend one input"
    );
    assert_eq!(
        forced[0]["tx_hash"],
        serde_json::json!(hex::encode(spent_origin))
    );
}

// ===========================================================================
// Mempool reconcile: alert-only. A stuck transaction is an operator-visible
// reconcile state, NEVER an automatic refund. Money and inputs move ONLY on a
// settlement-deep conflicting spend, via an operator-issued cancelling replacement.
// ===========================================================================

/// (a) A broadcast attempt past the alert threshold transitions to `stuck` and
/// raises an operator alert, and is NOT refunded, restored, or abandoned. Its input
/// stays reserved; the record stays in its customer state.
#[tokio::test]
async fn stuck_alert_past_threshold_never_refunds_or_restores() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0x91u8; 32];
    let spent_origin = [0x92u8; 32];
    // The attempt's input is reserved (pending_spent): the alert pass must NOT
    // restore it.
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    // Entered the mempool well past the 1800s alert threshold, but inside the 7200s
    // long horizon, so it alerts but does not escalate.
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::seconds(3600));
    let attempt_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 300).await;

    let summary = handler(db.pool.clone(), ScriptedGateway::new())
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.stuck, 1, "the attempt is marked stuck + alerted");
    assert_eq!(summary.presumed_dead, 0, "not yet past the long horizon");
    assert_eq!(
        summary.abandoned_by_conflict, 0,
        "alert is never an abandon"
    );
    assert_eq!(attempt_status(&db.pool, attempt_id).await, "stuck");
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_STUCK_EVENT).await,
        1,
        "exactly one stuck alert is raised"
    );
    // The input stays reserved; nothing is restored.
    let (state, _, _) = wallet_utxo_state(&db.pool, wallet, spent_origin, 0)
        .await
        .expect("input row");
    assert_eq!(
        state, "pending_spent",
        "the input is never restored on alert"
    );
    // No refund; the record stays in its customer state.
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund on age"
    );
    assert_eq!(record_status(&db.pool, record).await, "submitted");

    // Idempotent: a second pass does not re-alert (the attempt is already stuck, and
    // mark_stuck no-ops a non-broadcast row).
    let summary2 = handler(db.pool.clone(), ScriptedGateway::new())
        .run_iteration()
        .await
        .expect("second iteration");
    assert_eq!(summary2.stuck, 0, "no duplicate stuck transition");
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_STUCK_EVENT).await,
        1,
        "no duplicate stuck alert"
    );
}

/// (b) A rolled-back record whose live replacement attempt has a FRESH
/// `mempool_entered_at` is never reconciled-to-stuck: the alert pass keys on the
/// attempt's `mempool_entered_at`, not the record's `created_at`, so the fresh
/// replacement is not mistaken for the stale rolled-back original.
#[tokio::test]
async fn fresh_replacement_after_rollback_is_not_reconciled_as_stale() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    // The record itself is OLD (it was created long ago and rolled back once), so a
    // created_at-keyed predicate would wrongly flag its live attempt.
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    sqlx::query(
        "UPDATE cw_core.poe_record SET created_at = now() - make_interval(hours => 6) WHERE id = $1",
    )
    .bind(record)
    .execute(&db.pool)
    .await
    .expect("age the record");

    // The fresh replacement attempt: just (re-)broadcast, so its mempool entry is
    // recent and it is a healthy in-flight transaction, NOT stuck.
    let tx_hash = [0xa3u8; 32];
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.mempool_entered_at = Some(Utc::now());
    let attempt_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 300).await;

    let summary = handler(db.pool.clone(), ScriptedGateway::new())
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(
        summary.stuck, 0,
        "a fresh replacement is never marked stuck on the record's age"
    );
    assert_eq!(summary.abandoned_by_conflict, 0);
    assert_eq!(
        attempt_status(&db.pool, attempt_id).await,
        "broadcast",
        "the fresh replacement stays a healthy broadcaster"
    );
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_STUCK_EVENT).await,
        0,
        "no stuck alert on a fresh replacement"
    );
    assert_eq!(refund_intent_count(&db.pool, record).await, 0);
}

/// (c) An attempt past the LONG horizon whose fresh lookup reports it GONE has its
/// alert ESCALATED, but is still NOT abandoned, restored, or refunded. Under the
/// no-validity-interval model absence + horizon is not a proof of death.
#[tokio::test]
async fn presumed_dead_escalates_alert_but_never_refunds() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xb4u8; 32];
    let spent_origin = [0xb5u8; 32];
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    // Already `stuck` from a prior pass, and past the 7200s long horizon.
    spec.status = AttemptStatus::Stuck;
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::seconds(10_800));
    let attempt_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 300).await;

    // The fresh per-candidate lookup reports the transaction GONE (not found).
    let gateway = ScriptedGateway::new();
    gateway.set_gone(tx_hash);
    let handler = handler(db.pool.clone(), gateway);
    let summary = handler.run_iteration().await.expect("iteration");

    assert_eq!(
        summary.presumed_dead, 1,
        "the long-horizon not-found attempt escalates its alert"
    );
    assert_eq!(summary.stuck, 0, "already stuck: no new stuck transition");
    assert_eq!(
        summary.abandoned_by_conflict, 0,
        "absence + horizon is never a death proof"
    );
    assert_eq!(
        attempt_status(&db.pool, attempt_id).await,
        "stuck",
        "still stuck; never abandoned on absence"
    );
    // The loop comes by every twenty seconds, and says it once.
    let again = handler.run_iteration().await.expect("second iteration");
    assert_eq!(again.presumed_dead, 0);
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_PRESUMED_DEAD_EVENT).await,
        1,
        "exactly one escalation alert is raised"
    );
    // The input is NOT restored and NO refund is written.
    let (state, _, _) = wallet_utxo_state(&db.pool, wallet, spent_origin, 0)
        .await
        .expect("input row");
    assert_eq!(state, "pending_spent", "absence never restores inputs");
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund on absence"
    );
    assert_eq!(record_status(&db.pool, record).await, "submitted");
}

/// An attempt is marked `stuck` and its alert written together, so an alert that cannot be
/// written is raised by the next pass rather than lost. Meanwhile the other attempts of the
/// pass are served.
#[tokio::test]
async fn an_alert_that_failed_is_raised_again_and_holds_up_nobody() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;
    set_tip(&db.pool, 300).await;

    let late_record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(late_record, wallet, [0xb8u8; 32]);
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::hours(1));
    let late = seed_attempt(&db.pool, spec).await;
    let landed_tx = [0xb9u8; 32];
    let landed_record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let landed = seed_attempt(
        &db.pool,
        SeedAttempt::publish(landed_record, wallet, landed_tx),
    )
    .await;

    sqlx::raw_sql(
        "CREATE FUNCTION refuse_alert() RETURNS trigger LANGUAGE plpgsql AS \
           $$ BEGIN RAISE EXCEPTION 'no alerts today'; END $$; \
         CREATE TRIGGER refuse_alert BEFORE INSERT ON cw_core.subject_event \
           FOR EACH ROW WHEN (NEW.event_type = 'chain.attempt.stuck') \
           EXECUTE FUNCTION refuse_alert();",
    )
    .execute(&db.pool)
    .await
    .expect("refuse alerts");
    let handler = handler(db.pool.clone(), on_chain(landed_tx, 11, 290));
    handler
        .run_iteration()
        .await
        .expect_err("the failure is reported");
    assert_eq!(attempt_status(&db.pool, late).await, "broadcast");
    assert_eq!(attempt_status(&db.pool, landed).await, "confirmed");

    sqlx::raw_sql("DROP TRIGGER refuse_alert ON cw_core.subject_event")
        .execute(&db.pool)
        .await
        .expect("take alerts again");
    let summary = handler.run_iteration().await.expect("iteration");
    assert_eq!(summary.stuck, 1);
    assert_eq!(
        attempt_event_count(&db.pool, late, MEMPOOL_STUCK_EVENT).await,
        1
    );
}

/// (d) The canonical resolution of a stuck attempt: an operator issues a cancelling
/// replacement (which re-spends one of the stuck transaction's inputs), and when
/// that replacement confirms TO SETTLEMENT DEPTH the confirm authority abandons the
/// stuck original by a settlement-deep PoD-conflict, restoring its exclusive inputs.
/// Here the operator-issued replacement carries the record's PoE forward, so the
/// record LANDS (confirmed) and no refund is written; the refund clause fires only
/// when the record never landed, the complementary branch covered by
/// `settlement_deep_conflicting_replacement_abandons_a_confirmed_original`. Either
/// way the inputs and refund move ONLY on the settlement-deep conflict, never on the
/// stuck/alert state.
#[tokio::test]
async fn issuing_replacement_then_confirming_it_abandons_the_stuck_original() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let original_tx = [0xc6u8; 32];
    let shared_origin = [0xc7u8; 32];
    let original_exclusive = [0xc8u8; 32];

    // The stuck original's inputs, both reserved to it (pending_spent).
    for origin in [shared_origin, original_exclusive] {
        seed_wallet_utxo(
            &db.pool,
            wallet,
            SeedUtxo {
                tx_hash: origin,
                output_index: 0,
                lovelace: 6_000_000,
                state: "pending_spent",
                source: "snapshot",
                canonical: false,
                spendable_unconfirmed: false,
            },
        )
        .await;
    }

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, original_tx);
    spec.spent_inputs = vec![
        input(shared_origin, 0, 6_000_000),
        input(original_exclusive, 0, 6_000_000),
    ];
    // Stuck in the mempool, no block height.
    spec.status = AttemptStatus::Stuck;
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::seconds(3600));
    let original_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 300).await;

    // The operator control action: issue a cancelling replacement for the stuck
    // attempt. It enqueues a replacement submit job forced to spend the original's
    // inputs (the conflict); the submit path supersedes the still-active original when
    // the replacement records. It moves no money.
    let issued = replace(&db.pool, op, original_id)
        .await
        .expect("issue replacement");
    assert_eq!(issued, ReplaceOutcome::Enqueued { record_id: record });
    assert_eq!(
        attempt_status(&db.pool, original_id).await,
        "stuck",
        "the stuck original stays an active broadcaster until the enqueued replacement \
         submits and supersedes it atomically; not abandoned on issuance"
    );
    // The replacement submit job carries the forced inputs (the conflict).
    let payload = single_job_payload(&db.pool, SUBMIT_QUEUE).await;
    assert_eq!(
        payload["replacement_for"],
        serde_json::json!(hex::encode(original_tx))
    );
    let forced = payload["forced_inputs"].as_array().expect("forced array");
    assert!(
        forced
            .iter()
            .any(|f| f["tx_hash"] == serde_json::json!(hex::encode(shared_origin))),
        "the replacement re-spends a shared input of the original"
    );
    // No money moved yet: nothing restored, nothing refunded.
    let (exclusive_before, _, _) = wallet_utxo_state(&db.pool, wallet, original_exclusive, 0)
        .await
        .expect("exclusive input row");
    assert_eq!(exclusive_before, "pending_spent", "no restore on issuance");
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund on issuance"
    );

    // Simulate the replacement landing and confirming TO SETTLEMENT DEPTH (the submit
    // path that builds and broadcasts it is exercised elsewhere; here we drive its
    // confirmed terminal state so the settlement-deep PoD-conflict closure is what is
    // under test). The submit path's atomic handoff supersedes the still-active stuck
    // original the instant it records the replacement (so the one-active index holds);
    // mirror that here by superseding the original before seeding the replacement,
    // since this test injects the replacement directly rather than through the submit
    // path. The replacement re-spends ONLY the shared input.
    sqlx::query("UPDATE cw_core.chain_attempt SET status = 'superseded' WHERE id = $1")
        .bind(original_id)
        .execute(&db.pool)
        .await
        .expect("supersede the original (the submit handoff does this atomically)");
    let replacement_tx = [0xd9u8; 32];
    let mut rspec = SeedAttempt::publish(record, wallet, replacement_tx);
    rspec.kind = AttemptKind::Replacement;
    rspec.replaces_tx_hash = Some(original_tx);
    rspec.spent_inputs = vec![input(shared_origin, 0, 6_000_000)];
    rspec.produced_outputs = vec![AttemptOutput {
        index: 0,
        lovelace: 5_000_000,
    }];
    // On chain at height 100 but not yet confirmed: the pass confirms it THIS iteration
    // and, in the same transaction, abandons the superseded stuck original by the
    // settlement-deep conflict (the winner-confirmation path).
    rspec.status = AttemptStatus::Broadcast;
    rspec.block_height = Some(100);
    rspec.first_seen_on_chain_at = Some(Utc::now());
    rspec.point_record_at = true;
    let replacement_id = seed_attempt(&db.pool, rspec).await;
    // Link the superseded original to its replacement so the confirm authority walks
    // the pair (the submit path sets this when the replacement records its attempt).
    sqlx::query("UPDATE cw_core.chain_attempt SET superseded_by = $2 WHERE id = $1")
        .bind(original_id)
        .bind(replacement_id)
        .execute(&db.pool)
        .await
        .expect("link superseded_by");
    // The replacement's change output (promoted on its confirmation).
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: replacement_tx,
            output_index: 0,
            lovelace: 5_000_000,
            state: "available",
            source: "change",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    // 11 confirmations on the replacement >= 5, so it is confirmed AT
    // settlement depth. The winner's confirmation promotes the shared input to
    // confirmed_spent and, in the SAME transaction, abandons the stuck original by
    // the settlement-deep conflict (a side effect of the confirm, so it is counted in
    // `confirmed`, and proven by the original's resulting `abandoned` status below).
    set_tip(&db.pool, 110).await;
    let summary = handler(db.pool.clone(), on_chain(replacement_tx, 11, 100))
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(summary.confirmed, 1, "the replacement confirmed");
    assert_eq!(
        attempt_status(&db.pool, replacement_id).await,
        "confirmed",
        "the operator-issued replacement confirmed at settlement depth"
    );
    assert_eq!(
        attempt_status(&db.pool, original_id).await,
        "abandoned",
        "the stuck original is terminalised by the settlement-deep conflict"
    );
    // The original's exclusive input (the replacement did NOT spend it) is restored.
    let (exclusive_after, _, _) = wallet_utxo_state(&db.pool, wallet, original_exclusive, 0)
        .await
        .expect("exclusive input row");
    assert_eq!(
        exclusive_after, "available",
        "the stuck original's exclusive input is restored on the settlement-deep abandon"
    );
    // The shared input is confirmed_spent by the winning replacement (NOT restored).
    let (shared_state, _, _) = wallet_utxo_state(&db.pool, wallet, shared_origin, 0)
        .await
        .expect("shared input row");
    assert_eq!(shared_state, "confirmed_spent");
    // The operator-issued replacement carried the record's PoE forward, so the record
    // LANDED (confirmed) and NO refund is written: the refund clause fires only when
    // the record never landed, and the single-refund discipline is preserved either
    // way. The complementary bare-cancel refund branch is covered by
    // `settlement_deep_conflicting_replacement_abandons_a_confirmed_original`.
    assert_eq!(record_status(&db.pool, record).await, "confirmed");
    assert_eq!(
        subject_event_count_of(&db.pool, record, "confirmed").await,
        1,
        "the record is confirmed exactly once"
    );
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund: the operator-issued replacement carried the PoE forward and it landed"
    );
}

/// The rollback handoff is idempotent: two passes (e.g. two concurrent confirm
/// passes, or a confirm pass racing an operator call) that both observe the same
/// reorged-out original enqueue AT MOST ONE cancelling replacement and bump the
/// rollback count exactly once. The first pass clears `current_attempt_id`, so the
/// second pass's `current_attempt_id = $original` guard matches zero rows and the
/// handoff is a no-op. Models the race sequentially: the second call starts from
/// the post-first-handoff state exactly as a slower concurrent pass would commit.
#[tokio::test]
async fn rollback_handoff_is_idempotent_under_a_second_pass() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let original_tx = [0xa7u8; 32];
    let spent_origin = [0xa8u8; 32];
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, original_tx);
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    spec.status = AttemptStatus::Stuck;
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::seconds(3600));
    let original_id = seed_attempt(&db.pool, spec).await;
    set_tip(&db.pool, 300).await;

    // First handoff: enqueues exactly one replacement and clears current_attempt_id.
    let first = replace(&db.pool, op, original_id)
        .await
        .expect("first issue");
    assert_eq!(first, ReplaceOutcome::Enqueued { record_id: record });

    // Second handoff (the racing pass): the original is still a stuck active
    // broadcaster (the submit-side supersede has not run), so the operator path loads
    // it and attempts the handoff again. The current_attempt_id guard now matches zero
    // rows, so it returns false and enqueues nothing.
    let second = replace(&db.pool, op, original_id)
        .await
        .expect("second issue");
    assert_eq!(second, ReplaceOutcome::AlreadyPending);

    // Exactly one replacement submit job, one rollback bump, one retrying event.
    assert_eq!(
        job_count(&db.pool, SUBMIT_QUEUE).await,
        1,
        "concurrent handoffs enqueue at most one cancelling replacement"
    );
    let rollback_count: i32 =
        sqlx::query_scalar("SELECT rollback_retry_count FROM cw_core.poe_record WHERE id = $1")
            .bind(record)
            .fetch_one(&db.pool)
            .await
            .expect("read rollback count");
    assert_eq!(
        rollback_count, 1,
        "the rollback count is bumped exactly once, never double-counted"
    );
    assert_eq!(
        subject_event_count_of(&db.pool, record, "retrying").await,
        1,
        "exactly one retrying event"
    );
}

/// The operator resolution for a STRANDED `recorded` attempt (one whose broadcast
/// never reached the wire, surfaced by the recovery sweep's stranded alert): the
/// same control action hands the record over from the recorded original and enqueues a cancelling replacement, even though the original never
/// reached the mempool and its record is still `submitting`. A blind age-refund is
/// never safe for a `recorded` attempt (the body may yet be in a mempool), so this
/// proof-producing replacement is the resolution. No money moves on issuance.
#[tokio::test]
async fn issuing_a_cancelling_replacement_resolves_a_stranded_recorded_attempt() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let stranded_tx = [0x5au8; 32];
    let reserved_input = [0x5bu8; 32];

    // The stranded recorded attempt's input, reserved to it (pending_spent) exactly
    // as record-before-broadcast left it. It must stay reserved: a stranded recorded
    // attempt's bytes may yet be in a mempool, so its inputs are never restored on age.
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: reserved_input,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    // A FIRST-publish record still `submitting`: its original never broadcast, so it
    // never reached `submitted`. This is the stranded first-publish case the recovery
    // alert surfaces and the operator lever must resolve.
    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitting")).await;
    let mut spec = SeedAttempt::publish(record, wallet, stranded_tx);
    spec.spent_inputs = vec![input(reserved_input, 0, 6_000_000)];
    // Stranded: recorded, never on the wire (NULL mempool entry), no block height.
    spec.status = AttemptStatus::Recorded;
    spec.mempool_entered_at = None;
    let stranded_id = seed_attempt(&db.pool, spec).await;
    sqlx::query("UPDATE cw_core.chain_attempt SET created_at = now() - interval '11 minutes'")
        .execute(&db.pool)
        .await
        .expect("age the attempt");
    set_tip(&db.pool, 300).await;

    // The same operator control action resolves the stranded recorded attempt.
    let issued = replace(&db.pool, op, stranded_id)
        .await
        .expect("issue replacement for a stranded recorded attempt");
    assert_eq!(issued, ReplaceOutcome::Enqueued { record_id: record });

    // The stranded original stays an active broadcaster (`recorded`): the supersede is
    // the submit path's atomic handoff when the enqueued replacement records, NOT this
    // enqueue step. It is never abandoned/refunded on age.
    assert_eq!(
        attempt_status(&db.pool, stranded_id).await,
        "recorded",
        "the stranded recorded original stays active until the replacement submits"
    );
    // The record was normalised `submitting` -> `submitted` so the replacement's
    // generation guard can claim it, with its attempt pointer cleared.
    assert_eq!(record_status(&db.pool, record).await, "submitted");

    // The replacement submit job carries the forced inputs (the conflict the
    // at-most-one-lands invariant rests on).
    let payload = single_job_payload(&db.pool, SUBMIT_QUEUE).await;
    assert_eq!(
        payload["replacement_for"],
        serde_json::json!(hex::encode(stranded_tx))
    );
    let forced = payload["forced_inputs"].as_array().expect("forced array");
    assert!(
        forced
            .iter()
            .any(|f| f["tx_hash"] == serde_json::json!(hex::encode(reserved_input))),
        "the replacement re-spends the stranded original's reserved input"
    );

    // No money moved and the input stays reserved: nothing restored, nothing refunded.
    let (input_state, _, _) = wallet_utxo_state(&db.pool, wallet, reserved_input, 0)
        .await
        .expect("reserved input row");
    assert_eq!(
        input_state, "pending_spent",
        "the stranded original's input stays reserved on issuance (never restored on age)"
    );
    assert_eq!(
        refund_intent_count(&db.pool, record).await,
        0,
        "no refund on issuance: termination waits for the settlement-deep conflict proof"
    );
}

/// (e) An attempt whose fresh lookup STILL FINDS it on chain is NEVER abandoned,
/// regardless of how long it has been in the mempool: a transaction that is on chain
/// is alive, so age is irrelevant.
#[tokio::test]
async fn on_chain_attempt_is_never_abandoned_regardless_of_age() {
    let db = TestDb::fresh().await.expect("db");
    register_policies(&db.pool).await;
    let op = seed_operator(&db.pool).await;
    let wallet = seed_wallet(&db.pool, op).await;

    let tx_hash = [0xeau8; 32];
    let spent_origin = [0xebu8; 32];
    seed_wallet_utxo(
        &db.pool,
        wallet,
        SeedUtxo {
            tx_hash: spent_origin,
            output_index: 0,
            lovelace: 6_000_000,
            state: "pending_spent",
            source: "snapshot",
            canonical: false,
            spendable_unconfirmed: false,
        },
    )
    .await;

    let record = seed_record(&db.pool, op, wallet, SeedRecord::new("submitted")).await;
    let mut spec = SeedAttempt::publish(record, wallet, tx_hash);
    spec.spent_inputs = vec![input(spent_origin, 0, 6_000_000)];
    // On chain below threshold for a long time: very old mempool entry, but landed.
    spec.block_height = Some(98);
    spec.first_seen_on_chain_at = Some(Utc::now());
    spec.mempool_entered_at = Some(Utc::now() - chrono::Duration::seconds(10_800));
    let attempt_id = seed_attempt(&db.pool, spec).await;

    // tip 100 -> 3 confirmations < threshold 5, so it is on chain below threshold.
    set_tip(&db.pool, 100).await;
    // The fresh lookup STILL FINDS it on chain (3 confirmations).
    let gateway = ScriptedGateway::new();
    gateway.set_confirmation(tx_hash, TxConfirmation::on_chain(3, 98, Utc::now()));
    let summary = handler(db.pool.clone(), gateway)
        .run_iteration()
        .await
        .expect("iteration");

    assert_eq!(
        summary.abandoned_by_conflict, 0,
        "an on-chain attempt is never abandoned, regardless of age"
    );
    assert_eq!(
        summary.stuck, 0,
        "an on-chain attempt is not a mempool candidate"
    );
    assert_eq!(summary.presumed_dead, 0);
    assert_ne!(
        attempt_status(&db.pool, attempt_id).await,
        "abandoned",
        "the on-chain attempt is never abandoned"
    );
    // The input stays reserved; nothing restored, no refund.
    let (state, _, _) = wallet_utxo_state(&db.pool, wallet, spent_origin, 0)
        .await
        .expect("input row");
    assert_eq!(state, "pending_spent");
    assert_eq!(refund_intent_count(&db.pool, record).await, 0);
    assert_eq!(
        attempt_event_count(&db.pool, attempt_id, MEMPOOL_STUCK_EVENT).await,
        0,
        "no stuck alert for an on-chain attempt"
    );
}
