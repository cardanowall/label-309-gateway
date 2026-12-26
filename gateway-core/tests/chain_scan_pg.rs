//! Postgres-backed coverage for the forward scan (`ScanHandler`) and the on-chain record
//! index it fills.
//!
//! Gated behind `pg-tests` so the default `cargo test` never needs a database.
//!
//! The scan runs against [`FakeChain`]: a chain of blocks that grows, rolls back, and is
//! told of by a provider that can lag, leave a transaction out of its listing or refuse to
//! answer. The tests look at what the index and the cursor hold afterwards.

#![cfg(feature = "pg-tests")]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex};

use cardanowall::cose::{cose_sign1_label309_build, CoseHeader, Label309Signer};
use cardanowall::hash::blake2b256;
use cardanowall::poe_standard::{
    encode_poe_record, encode_record_body_for_signing, EncodeRecordOptions, EncryptionEnvelope,
    ItemEntry, PoeRecord, SigEntry, Slot,
};
use chrono::{DateTime, TimeZone, Utc};
use gateway_core::chain::confirm::read_tip_epoch;
use gateway_core::chain::gateway::{
    chain_error, keep_first_blocks, label309_page, BlockInfo, ChainErrorClass, ChainGateway,
    ChainTip, FailoverGateway, Label309Page, ListedContents, ListedTx, ProviderCooldown,
    ProviderKind, TxCborMap, TxConfirmation, TxConfirmationMap,
};
use gateway_core::chain::params::Network as ParamsNetwork;
use gateway_core::chain::scan::{
    ScanConfig, ScanHandler, ScanOutcome, SCAN_ACTIVE_POLL_SECS, SCAN_ADVISORY_LOCK,
    SCAN_IDLE_POLL_SECS, SCAN_QUEUE, SCAN_REWIND_BLOCKS,
};
use gateway_core::runtime::locks::AdvisoryLock;
use gateway_core::runtime::{JobContext, JobHandler, JobOutcome};
use gateway_core::testsupport::TestDb;
use uuid::Uuid;

/// The network every test scans (always a test network).
const NETWORK: &str = "preprod";

/// How many blocks at the tip are not settled yet.
const UNSETTLED: u64 = gateway_core::chain::confirm::DEFAULT_CONFIRMATION_THRESHOLD - 1;

// ---------------------------------------------------------------------------
// The schema
// ---------------------------------------------------------------------------

/// The set of column names on a `cw_core` table.
async fn columns_of(pool: &sqlx::PgPool, table: &str) -> BTreeSet<String> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = 'cw_core' AND table_name = $1",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .expect("read column manifest");
    rows.into_iter().collect()
}

/// Whether a named index exists on a `cw_core` table.
async fn index_exists(pool: &sqlx::PgPool, index: &str) -> bool {
    let found: Option<String> = sqlx::query_scalar(
        "SELECT indexname FROM pg_indexes WHERE schemaname = 'cw_core' AND indexname = $1",
    )
    .bind(index)
    .fetch_optional(pool)
    .await
    .expect("read index catalogue");
    found.is_some()
}

/// The access paths the scan and the read feed depend on exist: the ascending
/// range/keyset index, the sealed-record partial fast-path, and the signer index.
#[tokio::test]
async fn migration_creates_the_read_feed_indexes() {
    let db = TestDb::fresh().await.expect("test database");
    for index in [
        "chain_records_block_asc_idx",
        "chain_records_sealed_idx",
        "chain_records_signer_idx",
    ] {
        assert!(
            index_exists(&db.pool, index).await,
            "expected index {index} to exist after the migration corpus applies"
        );
    }

    // The sealed fast-path's predicate must be the read feed's sealed predicate
    // verbatim: `scheme <> 0` (recipient-sealed AND passphrase). A narrower
    // predicate cannot serve the sealed filter and silently degrades it to
    // wider scans.
    let sealed_def: String = sqlx::query_scalar(
        "SELECT pg_get_indexdef(i.indexrelid) \
         FROM pg_index i \
         JOIN pg_class c ON c.oid = i.indexrelid \
         WHERE c.relname = 'chain_records_sealed_idx'",
    )
    .fetch_one(&db.pool)
    .await
    .expect("read the sealed index definition");
    assert!(
        sealed_def.contains("scheme <> 0"),
        "the sealed partial index must cover every sealed scheme (scheme <> 0); \
         definition was: {sealed_def}"
    );
}

/// Zero-knowledge guard (schema half): each indexer table's column manifest is
/// exactly the public, derived set. No recipient pubkey, account/identity
/// reference, or per-user correlator column ever appears on the on-chain index.
#[tokio::test]
async fn indexer_table_column_manifests_carry_no_recipient_or_identity_columns() {
    let db = TestDb::fresh().await.expect("test database");

    let chain_records = columns_of(&db.pool, "chain_records").await;
    assert_eq!(
        chain_records,
        BTreeSet::from([
            "tx_hash".to_string(),
            "block_height".to_string(),
            "block_time".to_string(),
            "metadata_cbor".to_string(),
            "tx_cbor".to_string(),
            "signer_ed25519".to_string(),
            "item_count".to_string(),
            "scheme".to_string(),
            "indexed_at".to_string(),
        ]),
        "chain_records carries only the public, derived columns"
    );

    let cursor = columns_of(&db.pool, "indexer_cursor").await;
    assert_eq!(
        cursor,
        BTreeSet::from([
            "network".to_string(),
            "last_processed_block_height".to_string(),
            "last_processed_block_hash".to_string(),
            "updated_at".to_string(),
            // Since when the scan has got nowhere, and when the operator was told.
            "stalled_since".to_string(),
            "stall_alerted_at".to_string(),
        ]),
        "indexer_cursor carries only the state of the scan, never a recipient/account reference"
    );

    let signer_set = columns_of(&db.pool, "chain_record_signer").await;
    assert_eq!(
        signer_set,
        BTreeSet::from([
            // A verified signer's chain-public Ed25519 key, the transaction it
            // signed, and that transaction's block height (denormalized for the
            // signer-scoped list ordering). No recipient/account/identity column.
            "signer_ed25519".to_string(),
            "tx_hash".to_string(),
            "block_height".to_string(),
        ]),
        "chain_record_signer carries only the public verified-signer set columns"
    );
}

// ---------------------------------------------------------------------------
// The chain
// ---------------------------------------------------------------------------

/// A transaction of the chain: its hash and what it carries under label 309, `None` when
/// that is no record.
type Tx = ([u8; 32], Option<Vec<u8>>);

#[derive(Default)]
struct Chain {
    tip: u64,
    epoch: Option<u64>,
    /// The blocks that carry transactions under the label.
    blocks: BTreeMap<u64, Vec<Tx>>,
    /// How often the chain has been rolled back and from which block, which every hash of a
    /// later block depends on.
    forks: Vec<u64>,
    /// How far the provider that answers has come, when that is less than the tip.
    provider_tip: Option<u64>,
    /// Transactions the provider leaves out of its listing.
    unlisted: HashSet<[u8; 32]>,
    /// Transactions the provider lists without being able to show them.
    unreadable: HashSet<[u8; 32]>,
    /// The full bytes of the transactions the provider has them of.
    cbor: TxCborMap,
    /// How the provider fails at everything it is asked.
    failure: Option<ChainErrorClass>,
    /// The calls that were made, by name.
    calls: Vec<&'static str>,
    /// What happens to the database while the provider lists a page.
    meanwhile: Option<(sqlx::PgPool, &'static str)>,
}

impl Chain {
    fn hash_at(&self, height: u64) -> [u8; 32] {
        let forks = self.forks.iter().filter(|fork| **fork <= height).count();
        let mut hash = [0xb0; 32];
        hash[..8].copy_from_slice(&height.to_be_bytes());
        hash[8] = u8::try_from(forks).expect("a few forks");
        hash
    }

    fn block(&self, height: u64) -> BlockInfo {
        BlockInfo {
            block_height: height,
            block_hash: self.hash_at(height),
            block_time: block_time(),
        }
    }

    fn call(&mut self, name: &'static str) -> gateway_core::Result<()> {
        self.calls.push(name);
        match self.failure {
            Some(class) => Err(chain_error(class, "the provider does not answer")),
            None => Ok(()),
        }
    }
}

/// The chain as a provider tells of it. Clones share it.
#[derive(Clone, Default)]
struct FakeChain(Arc<Mutex<Chain>>);

impl FakeChain {
    fn at(tip: u64) -> Self {
        let chain = Self::default();
        chain.lock().tip = tip;
        chain
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Chain> {
        self.0.lock().expect("the chain")
    }

    /// Put a transaction with an open record into a block.
    fn publish(&self, height: u64, tx: u8) {
        self.put(height, tx, Some(open_record_cbor()));
    }

    /// Put a transaction carrying something under the label into a block.
    fn put(&self, height: u64, tx: u8, content: Option<Vec<u8>>) {
        self.put_tx(height, fill(tx), content);
    }

    fn put_tx(&self, height: u64, tx_hash: [u8; 32], content: Option<Vec<u8>>) {
        let mut chain = self.lock();
        let block = chain.blocks.entry(height).or_default();
        block.push((tx_hash, content));
    }

    /// Replace the blocks from `height` on by others, with none of the transactions.
    fn roll_back_from(&self, height: u64) {
        let mut chain = self.lock();
        chain.blocks.split_off(&height);
        chain.forks.push(height);
    }

    fn calls(&self) -> Vec<&'static str> {
        self.lock().calls.clone()
    }
}

impl ChainGateway for FakeChain {
    async fn submit_tx(&self, _signed_tx: &[u8]) -> gateway_core::Result<[u8; 32]> {
        unreachable!("the scan sends nothing")
    }

    async fn get_tx_confirmations(
        &self,
        tx_hashes: &[[u8; 32]],
    ) -> gateway_core::Result<TxConfirmationMap> {
        let mut chain = self.lock();
        chain.call("get_tx_confirmations")?;
        let find = |tx_hash: &[u8; 32]| {
            let (height, _) = chain
                .blocks
                .iter()
                .find(|(_, txs)| txs.iter().any(|(hash, _)| hash == tx_hash))?;
            Some(TxConfirmation::on_chain(
                chain.tip - height + 1,
                *height,
                block_time(),
            ))
        };
        Ok(tx_hashes
            .iter()
            .map(|tx_hash| {
                (
                    *tx_hash,
                    find(tx_hash).unwrap_or(TxConfirmation::NotOnChain),
                )
            })
            .collect())
    }

    async fn get_block_info(&self, block_height: u64) -> gateway_core::Result<BlockInfo> {
        let mut chain = self.lock();
        chain.call("get_block_info")?;
        if block_height > chain.provider_tip.unwrap_or(chain.tip) {
            return Err(chain_error(ChainErrorClass::BadResponse, "no such block"));
        }
        Ok(chain.block(block_height))
    }

    async fn get_tip(&self) -> gateway_core::Result<ChainTip> {
        let mut chain = self.lock();
        chain.call("get_tip")?;
        Ok(ChainTip {
            block_height: chain.tip,
            epoch: chain.epoch,
        })
    }

    async fn fetch_tx_cbor_by_hashes(
        &self,
        tx_hashes: &[[u8; 32]],
    ) -> gateway_core::Result<TxCborMap> {
        let mut chain = self.lock();
        chain.call("fetch_tx_cbor_by_hashes")?;
        let known = |tx_hash: &[u8; 32]| Some((*tx_hash, chain.cbor.get(tx_hash)?.clone()));
        Ok(tx_hashes.iter().filter_map(known).collect())
    }

    async fn fetch_label309_page(
        &self,
        after: u64,
        up_to: u64,
        max_records: usize,
    ) -> gateway_core::Result<Label309Page> {
        self.get_block_info(up_to).await?;
        let meanwhile = self.lock().meanwhile.take();
        if let Some((pool, sql)) = meanwhile {
            sqlx::query(sql).execute(&pool).await.expect("meanwhile");
        }
        let mut chain = self.lock();
        chain.call("fetch_label309_page")?;
        let mut listed = Vec::new();
        let mut contents = ListedContents::new();
        for (height, txs) in chain.blocks.range(after + 1..=up_to) {
            for (tx_hash, content) in txs {
                if chain.unlisted.contains(tx_hash) {
                    continue;
                }
                listed.push(ListedTx {
                    tx_hash: *tx_hash,
                    block_hash: chain.hash_at(*height),
                    block_height: *height,
                    block_time: block_time(),
                });
                if !chain.unreadable.contains(tx_hash) {
                    contents.insert(*tx_hash, content.clone());
                }
            }
        }
        let end = keep_first_blocks(&mut listed, max_records).unwrap_or(chain.block(up_to));
        label309_page(&listed, &contents, end)
    }
}

/// A provider that answers every call with HTTP 429, so that a failover pair of two of them
/// runs into a storm.
struct RateLimitedGateway;

impl ChainGateway for RateLimitedGateway {
    async fn submit_tx(&self, _signed_tx: &[u8]) -> gateway_core::Result<[u8; 32]> {
        Err(chain_error(ChainErrorClass::Http { status: 429 }, "429"))
    }

    async fn get_tx_confirmations(
        &self,
        _tx_hashes: &[[u8; 32]],
    ) -> gateway_core::Result<TxConfirmationMap> {
        Err(chain_error(ChainErrorClass::Http { status: 429 }, "429"))
    }

    async fn get_block_info(&self, _block_height: u64) -> gateway_core::Result<BlockInfo> {
        Err(chain_error(ChainErrorClass::Http { status: 429 }, "429"))
    }

    async fn get_tip(&self) -> gateway_core::Result<ChainTip> {
        Err(chain_error(ChainErrorClass::Http { status: 429 }, "429"))
    }

    async fn fetch_tx_cbor_by_hashes(
        &self,
        _tx_hashes: &[[u8; 32]],
    ) -> gateway_core::Result<TxCborMap> {
        Err(chain_error(ChainErrorClass::Http { status: 429 }, "429"))
    }

    async fn fetch_label309_page(
        &self,
        _after: u64,
        _up_to: u64,
        _max_records: usize,
    ) -> gateway_core::Result<Label309Page> {
        Err(chain_error(ChainErrorClass::Http { status: 429 }, "429"))
    }
}

/// A fixed block time so every fixture record carries a stable, comparable
/// timestamp.
fn block_time() -> DateTime<Utc> {
    Utc.timestamp_opt(1_700_000_000, 0).single().expect("time")
}

/// A 32-byte value filled with one repeated byte.
fn fill(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// A transaction with this value under the label: its hash and its bytes. The fee tells
/// transactions with the same value apart.
fn transaction(fee: u8, value: &[u8]) -> ([u8; 32], Vec<u8>) {
    let aux = [&[0xa1, 0x19, 0x01, 0x35], value].concat();
    let body = [&[0xa2, 0x02, fee, 0x07, 0x58, 0x20], &blake2b256(&aux)[..]].concat();
    let tx_cbor = [&[0x84], &body[..], &[0xa0, 0xf5], &aux].concat();
    (blake2b256(&body), tx_cbor)
}

/// A record as the chain carries it: in chunks of bytes.
fn chunked(record: &[u8]) -> Vec<u8> {
    let chunks = record.chunks(64);
    let mut value = vec![0x80 + u8::try_from(chunks.len()).expect("a few chunks")];
    for chunk in chunks {
        value.extend([0x58, u8::try_from(chunk.len()).expect("a short chunk")]);
        value.extend(chunk);
    }
    value
}

/// The same record written out as text, the way one of the providers shows bytes.
fn as_text(record: &[u8]) -> Vec<u8> {
    let chunks = record.chunks(31);
    let mut value = vec![0x80 + u8::try_from(chunks.len()).expect("a few chunks")];
    for chunk in chunks {
        let text = format!("0x{}", hex::encode(chunk));
        value.extend([0x78, u8::try_from(text.len()).expect("a short text")]);
        value.extend(text.as_bytes());
    }
    value
}

/// The canonical bytes of a minimal valid open record carrying one content item.
fn open_record_cbor() -> Vec<u8> {
    let record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0xab; 32])],
            uris: None,
            enc: None,
        }]),
        ..PoeRecord::default()
    };
    encode_poe_record(&record, &EncodeRecordOptions::default()).expect("encode open record")
}

/// The canonical bytes of a record whose first item is recipient-sealed
/// (slots), and a path-1 signature so the derived signer column is populated.
fn sealed_signed_record_cbor(seed: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let pubkey = cardanowall::cose::ed25519_public_key_from_seed(seed);
    let mut record = PoeRecord {
        v: 1,
        items: Some(vec![ItemEntry {
            hashes: vec![("sha2-256".to_string(), vec![0xcd; 32])],
            uris: None,
            enc: Some(EncryptionEnvelope::Scheme1(
                cardanowall::poe_standard::EncScheme1 {
                    scheme: 1,
                    aead: "chacha20-poly1305-stream64k".to_string(),
                    nonce: vec![0x05; 24],
                    kem: Some("x25519".to_string()),
                    slots: Some(vec![Slot {
                        epk: Some(vec![0x01; 32]),
                        kem_ct: None,
                        wrap: Some(vec![0x09; 48]),
                    }]),
                    slots_mac: Some(vec![0x07; 32]),
                    passphrase: None,
                },
            )),
        }]),
        ..PoeRecord::default()
    };
    let body = encode_record_body_for_signing(&record, &EncodeRecordOptions::default())
        .expect("encode body");
    let protected = CoseHeader::new()
        .with_int(1, cardanowall::cbor::CborValue::int(-8)) // alg: EdDSA
        .with_int(4, cardanowall::cbor::CborValue::bytes(pubkey.to_vec())); // kid: raw pubkey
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
    let bytes = encode_poe_record(&record, &EncodeRecordOptions::default())
        .expect("encode sealed signed record");
    (bytes, pubkey)
}

// ---------------------------------------------------------------------------
// The index and the cursor
// ---------------------------------------------------------------------------

/// The scan of a chain, as a process that has just started runs it.
fn scan_of(db: &TestDb, chain: &FakeChain, config: ScanConfig) -> ScanHandler<FakeChain> {
    ScanHandler::new(
        db.pool.clone(),
        chain.clone(),
        ParamsNetwork::Preprod,
        config,
    )
}

/// Run passes until there is nothing more to read, and return them.
async fn read_all(scan: &ScanHandler<FakeChain>) -> Vec<ScanOutcome> {
    let mut passes = Vec::new();
    loop {
        let pass = scan.run_iteration().await.expect("a pass of the scan");
        passes.push(pass);
        if pass.caught_up() {
            return passes;
        }
        assert!(passes.len() < 100, "the scan does not come to an end");
    }
}

/// The index as it stands: the blocks and the first bytes of the transactions in them, in
/// the order the feed gives them out.
async fn indexed(pool: &sqlx::PgPool) -> Vec<(i64, u8)> {
    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT block_height, tx_hash FROM cw_core.chain_records ORDER BY block_height, tx_hash",
    )
    .fetch_all(pool)
    .await
    .expect("read the index");
    rows.into_iter()
        .map(|(height, tx_hash)| (height, tx_hash[0]))
        .collect()
}

/// The cursor `(height, hash)`, or `None` when the scan has not begun.
async fn cursor(pool: &sqlx::PgPool) -> Option<(i64, Option<String>)> {
    sqlx::query_as(
        "SELECT last_processed_block_height, last_processed_block_hash \
         FROM cw_core.indexer_cursor WHERE network = $1",
    )
    .bind(NETWORK)
    .fetch_optional(pool)
    .await
    .expect("read cursor")
}

/// Since when the scan has got nowhere, and when the operator was told.
async fn stall(pool: &sqlx::PgPool) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    sqlx::query_as(
        "SELECT stalled_since, stall_alerted_at FROM cw_core.indexer_cursor WHERE network = $1",
    )
    .bind(NETWORK)
    .fetch_one(pool)
    .await
    .expect("read the stall")
}

/// Run one job of the scan queue and return in how many seconds the next one is due.
async fn next_pass_in(scan: &ScanHandler<FakeChain>) -> i64 {
    let before = Utc::now();
    match scan.handle(scan_ctx()).await {
        JobOutcome::Defer { until } => (until - before).num_seconds(),
        outcome => panic!("the scan paces itself, got {outcome:?}"),
    }
}

/// One persisted `chain_records` row, projected to the columns the behavioural
/// assertions read. The `signer_ed25519` bytea is read raw; assertions only ask
/// whether it is present (`signer_present`), never the key itself.
#[derive(sqlx::FromRow)]
struct PersistedRow {
    scheme: i16,
    item_count: i32,
    signer_ed25519: Option<Vec<u8>>,
    metadata_cbor: Vec<u8>,
    tx_cbor: Option<Vec<u8>>,
}

impl PersistedRow {
    /// Whether the derived signer column is populated.
    fn signer_present(&self) -> bool {
        self.signer_ed25519.is_some()
    }
}

/// The persisted projection of one transaction, or `None` when it is not in
/// `chain_records`.
async fn persisted_row(pool: &sqlx::PgPool, tx_hash: [u8; 32]) -> Option<PersistedRow> {
    sqlx::query_as(
        "SELECT scheme, item_count, signer_ed25519, metadata_cbor, tx_cbor \
         FROM cw_core.chain_records WHERE tx_hash = $1",
    )
    .bind(tx_hash.as_slice())
    .fetch_optional(pool)
    .await
    .expect("read chain_records row")
}

/// Seed an operator and a draft/confirmed `poe_record` directly in SQL, returning
/// the record id.
async fn seed_confirmed_record(pool: &sqlx::PgPool, tx_hash: [u8; 32], block_height: i64) -> Uuid {
    let operator_id = Uuid::now_v7();
    sqlx::query("INSERT INTO cw_core.operator (id, label) VALUES ($1, 'scan-test-op')")
        .bind(operator_id)
        .execute(pool)
        .await
        .expect("insert operator");
    let record_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO cw_core.poe_record \
           (id, operator_id, record_bytes, status, tx_hash, block_height, block_time) \
         VALUES ($1, $2, $3, 'confirmed', $4, $5, now())",
    )
    .bind(record_id)
    .bind(operator_id)
    .bind(open_record_cbor())
    .bind(tx_hash.as_slice())
    .bind(block_height)
    .execute(pool)
    .await
    .expect("insert confirmed poe_record");
    record_id
}

/// A job context for invoking the scan handler directly (the values the runtime
/// would supply for a singleton-loop attempt).
fn scan_ctx() -> JobContext {
    JobContext {
        job_id: Uuid::now_v7(),
        queue: SCAN_QUEUE.to_string(),
        payload: serde_json::Value::Null,
        attempt: 1,
        is_final_attempt: true,
        defer_count: 0,
    }
}

// ---------------------------------------------------------------------------
// Reading the chain
// ---------------------------------------------------------------------------

/// The scan reads the chain from its start up to the last settled block, a page of whole
/// blocks at a time, and then follows it.
#[tokio::test]
async fn the_scan_reads_every_settled_block_in_order() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    for (height, tx) in [(100, 1), (200, 2), (200, 3), (300, 4), (900, 5)] {
        chain.publish(height, tx);
    }
    let (sealed, _) = sealed_signed_record_cbor(&[0x11; 32]);
    chain.put(950, 6, Some(sealed));
    let config = ScanConfig {
        max_records_per_page: 2,
        ..ScanConfig::default()
    };
    let scan = scan_of(&db, &chain, config);

    let passes = read_all(&scan).await;

    let settled = 1000 - UNSETTLED;
    assert_eq!(
        passes
            .iter()
            .map(|pass| (pass.scanned_through, pass.records))
            .collect::<Vec<_>>(),
        [(100, 1), (200, 2), (900, 2), (settled, 1)],
        "a page ends with a whole block"
    );
    assert_eq!(
        indexed(&db.pool).await,
        [(100, 1), (200, 2), (200, 3), (300, 4), (900, 5), (950, 6)]
    );
    let hash = chain.lock().hash_at(settled);
    assert_eq!(
        cursor(&db.pool).await,
        Some((settled as i64, Some(hex::encode(hash)))),
        "the cursor stands on the last settled block"
    );
    let row = persisted_row(&db.pool, fill(6)).await.expect("indexed");
    assert_eq!((row.scheme, row.item_count), (1, 1));
    assert!(row.signer_present(), "the signature was verified");

    chain.publish(1001, 7);
    chain.lock().tip = 1001 + UNSETTLED;
    read_all(&scan).await;
    assert_eq!(indexed(&db.pool).await.last(), Some(&(1001, 7)));
}

/// A block that holds more records than a page is read whole.
#[tokio::test]
async fn a_block_larger_than_a_page_is_read_at_once() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    for tx in 1..=5 {
        chain.publish(500, tx);
    }
    chain.publish(501, 6);
    let config = ScanConfig {
        max_records_per_page: 2,
        ..ScanConfig::default()
    };
    let scan = scan_of(&db, &chain, config);

    let first = scan.run_iteration().await.expect("the first pass");

    assert_eq!((first.scanned_through, first.records), (500, 5));
    read_all(&scan).await;
    assert_eq!(indexed(&db.pool).await.len(), 6);
}

/// A record is not in the index before its block is settled, so that a rollback at the tip
/// never touches the index, and no record comes to lie below one a client has already seen.
#[tokio::test]
async fn a_block_is_read_only_once_it_is_settled() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    chain.publish(1000, 1);

    for tip in 1000..1000 + UNSETTLED {
        chain.lock().tip = tip;
        read_all(&scan).await;
        assert_eq!(indexed(&db.pool).await, [], "at tip {tip}");
    }
    chain.lock().tip = 1000 + UNSETTLED;
    read_all(&scan).await;

    assert_eq!(indexed(&db.pool).await, [(1000, 1)]);
}

/// What is under the label without being a record is passed over, and what comes with it in
/// the same block is not.
#[tokio::test]
async fn what_is_not_a_record_is_not_indexed() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    chain.put(100, 1, Some(vec![0x00, 0x01, 0x02]));
    chain.put(100, 2, None);
    chain.publish(100, 3);

    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;

    assert_eq!(indexed(&db.pool).await, [(100, 3)]);
}

/// The scan's single `/tip` read carries the epoch, and one pass materialises it into
/// `cw_core.cardano_tip`, so that the protocol-parameter populate loop reads the current
/// epoch from Postgres rather than making its own `/tip` call.
#[tokio::test]
async fn the_scan_materialises_the_tip_epoch_for_the_populate_loop() {
    let db = TestDb::fresh().await.expect("db");
    let epoch = || async { read_tip_epoch(&db.pool, NETWORK).await.expect("read epoch") };
    assert_eq!(epoch().await, None);

    let chain = FakeChain::at(200);
    chain.lock().epoch = Some(213);
    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;

    assert_eq!(epoch().await, Some(213));
}

// ---------------------------------------------------------------------------
// A rollback below the settled depth
// ---------------------------------------------------------------------------

/// When the block under the cursor has been replaced, the blocks a rollback can reach are
/// read again. The index gives up what is no longer on the chain, takes in what came
/// instead, and has a record that has moved in its new block. Until the blocks are read it
/// answers with what it has.
#[tokio::test]
async fn a_deep_rollback_is_read_again() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(10_000);
    for (height, tx) in [(500, 1), (9000, 2), (9100, 3), (9200, 4), (9300, 5)] {
        chain.publish(height, tx);
    }
    let scan = scan_of(&db, &chain, ScanConfig::default());
    read_all(&scan).await;

    chain.roll_back_from(9050);
    chain.publish(9150, 3);
    chain.publish(9200, 4);
    chain.publish(9250, 6);
    chain.lock().tip = 10_001;

    let back = scan.run_iteration().await.expect("the rollback is noticed");
    let before = 10_000 - UNSETTLED;
    assert_eq!(back.scanned_through, before - SCAN_REWIND_BLOCKS);
    assert_eq!(cursor(&db.pool).await.expect("cursor").1, None);
    assert_eq!(indexed(&db.pool).await.len(), 5, "the index still answers");

    read_all(&scan).await;
    assert_eq!(
        indexed(&db.pool).await,
        [(500, 1), (9000, 2), (9150, 3), (9200, 4), (9250, 6)]
    );
}

/// A rollback is noticed as soon as there is one more block to read.
#[tokio::test]
async fn a_rollback_is_noticed_while_the_scan_follows_the_tip() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(5000);
    chain.publish(4980, 1);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    read_all(&scan).await;

    chain.roll_back_from(4980);
    chain.lock().tip = 5001;
    read_all(&scan).await;

    assert_eq!(indexed(&db.pool).await, []);
}

/// A listing that leaves out a record the index has, and that the chain has too when asked
/// about it by name, is incomplete. The pass fails and changes nothing.
#[tokio::test]
async fn an_incomplete_listing_does_not_take_a_record_out_of_the_index() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(5000);
    chain.publish(4000, 1);
    chain.publish(4100, 2);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    read_all(&scan).await;
    chain.roll_back_from(4900);
    chain.lock().tip = 5001;
    scan.run_iteration().await.expect("the rollback is noticed");
    let before = cursor(&db.pool).await;

    chain.lock().unlisted.insert(fill(1));
    scan.run_iteration()
        .await
        .expect_err("the listing is incomplete");
    assert_eq!(indexed(&db.pool).await, [(4000, 1), (4100, 2)]);
    assert_eq!(cursor(&db.pool).await, before);

    chain.lock().unlisted.clear();
    read_all(&scan).await;
    assert_eq!(indexed(&db.pool).await, [(4000, 1), (4100, 2)]);
}

// ---------------------------------------------------------------------------
// A provider that cannot answer for the next block
// ---------------------------------------------------------------------------

/// A provider that has not seen the last settled block does not make the scan pass it: what
/// is in it would be lost.
#[tokio::test]
async fn the_scan_waits_for_a_provider_that_lags() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    read_all(&scan).await;
    let before = cursor(&db.pool).await;

    chain.publish(1010, 1);
    chain.lock().tip = 1100;
    chain.lock().provider_tip = Some(1005);
    scan.run_iteration().await.expect_err("the provider lags");
    assert_eq!(cursor(&db.pool).await, before);

    chain.lock().provider_tip = None;
    read_all(&scan).await;
    assert_eq!(indexed(&db.pool).await, [(1010, 1)]);
}

/// A transaction that is listed and cannot be shown holds the scan below its block, and
/// what comes before it is read.
#[tokio::test]
async fn a_transaction_that_cannot_be_shown_is_not_passed() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    for (height, tx) in [(100, 1), (200, 2), (200, 3), (300, 4)] {
        chain.publish(height, tx);
    }
    chain.lock().unreadable.insert(fill(3));
    let scan = scan_of(&db, &chain, ScanConfig::default());

    let first = scan.run_iteration().await.expect("the block below it");
    assert_eq!(first.scanned_through, 100);
    scan.run_iteration().await.expect_err("nothing below it");
    assert_eq!(indexed(&db.pool).await, [(100, 1)]);

    chain.lock().unreadable.clear();
    read_all(&scan).await;
    assert_eq!(indexed(&db.pool).await.len(), 4);
}

/// A pass that waited for a provider while another replica took over the scan writes nothing
/// over what that one has done.
#[tokio::test]
async fn a_page_is_not_written_when_the_cursor_has_moved_meanwhile() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    chain.publish(900, 1);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    read_all(&scan).await;

    chain.lock().tip = 1100;
    chain.publish(1010, 2);
    chain.lock().meanwhile = Some((
        db.pool.clone(),
        "UPDATE cw_core.indexer_cursor \
         SET last_processed_block_height = 800, last_processed_block_hash = NULL",
    ));
    let outcome = scan.run_iteration().await.expect("the pass");
    assert_eq!((outcome.scanned_through, outcome.records), (986, 0));
    let height: i64 =
        sqlx::query_scalar("SELECT last_processed_block_height FROM cw_core.indexer_cursor")
            .fetch_one(&db.pool)
            .await
            .expect("the cursor");
    assert_eq!(height, 800);
    assert_eq!(indexed(&db.pool).await, [(900, 1)]);

    read_all(&scan).await;
    assert_eq!(indexed(&db.pool).await, [(900, 1), (1010, 2)]);
}

/// A scan that gets nowhere says so once, whatever stops it: the feed itself looks the same
/// as on a day without new records. A pass that gets on ends the stall.
#[tokio::test]
async fn the_operator_is_told_once_when_the_scan_is_stuck() {
    for failure in [
        ChainErrorClass::BadResponse,
        ChainErrorClass::Http { status: 404 },
    ] {
        let db = TestDb::fresh().await.expect("db");
        let chain = FakeChain::at(1000);
        let scan = scan_of(&db, &chain, ScanConfig::default());
        read_all(&scan).await;
        chain.lock().tip = 1100;
        chain.lock().failure = Some(failure);

        let delay = next_pass_in(&scan).await;
        assert!(delay <= i64::from(SCAN_ACTIVE_POLL_SECS), "{delay} s");
        let (since, alerted) = stall(&db.pool).await;
        assert!(since.is_some());
        assert_eq!(alerted, None, "a passing failure is no alarm");

        sqlx::query(
            "UPDATE cw_core.indexer_cursor SET stalled_since = stalled_since - interval '1 hour'",
        )
        .execute(&db.pool)
        .await
        .expect("an hour goes by");
        next_pass_in(&scan).await;
        let (since, alerted) = stall(&db.pool).await;
        assert!(alerted.is_some());
        next_pass_in(&scan).await;
        assert_eq!(stall(&db.pool).await, (since, alerted), "told once");

        chain.lock().failure = None;
        next_pass_in(&scan).await;
        assert_eq!(stall(&db.pool).await, (None, None));
    }
}

/// When every provider answers 429, the scan waits until the pause they were given is over,
/// and changes nothing.
#[tokio::test]
async fn a_rate_limit_storm_parks_the_scan_until_the_pause_is_over() {
    let db = TestDb::fresh().await.expect("db");
    let cooldown = ProviderCooldown::new(db.pool.clone());
    let gateway = FailoverGateway::new(
        RateLimitedGateway,
        RateLimitedGateway,
        ProviderKind::Koios,
        ProviderKind::Blockfrost,
        cooldown.clone(),
        ParamsNetwork::Preprod,
    );
    let scan = ScanHandler::new(
        db.pool.clone(),
        gateway,
        ParamsNetwork::Preprod,
        ScanConfig::default(),
    );

    let outcome = scan.handle(scan_ctx()).await;

    let paused_until = cooldown
        .active_until(ProviderKind::Koios, ParamsNetwork::Preprod)
        .await
        .expect("read the pause")
        .expect("the provider was given a pause");
    let JobOutcome::Defer { until } = outcome else {
        panic!("a storm is waited out, got {outcome:?}");
    };
    assert!((until - paused_until).num_seconds().abs() <= 1);
    assert_eq!(indexed(&db.pool).await, []);
    assert_eq!(cursor(&db.pool).await, Some((0, None)));
}

// ---------------------------------------------------------------------------
// The pace
// ---------------------------------------------------------------------------

/// With nothing new to read a pass costs one request and the next is a long way off, which
/// keeps the daily request budget of the providers. While there is more to read the next
/// pass follows at once.
#[tokio::test]
async fn an_idle_scan_costs_one_request() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    for fee in [1, 2] {
        let (tx_hash, tx_cbor) = transaction(fee, &chunked(&open_record_cbor()));
        chain.put_tx(u64::from(fee) * 100, tx_hash, Some(open_record_cbor()));
        chain.lock().cbor.insert(tx_hash, tx_cbor);
    }
    let config = ScanConfig {
        max_records_per_page: 1,
        ..ScanConfig::default()
    };
    let scan = scan_of(&db, &chain, config);

    assert_eq!(next_pass_in(&scan).await, 0, "there is more to read");
    read_all(&scan).await;
    chain.lock().calls.clear();

    assert!(next_pass_in(&scan).await >= SCAN_IDLE_POLL_SECS - 1);
    assert_eq!(chain.calls(), ["get_tip"]);
}

/// While a record of this gateway is on its way the scan keeps the tip fresh, and it does so
/// until the record is in the index.
#[tokio::test]
async fn the_scan_keeps_pace_while_a_record_is_on_its_way() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    read_all(&scan).await;
    let active = i64::from(SCAN_ACTIVE_POLL_SECS);

    let record = seed_confirmed_record(&db.pool, fill(1), 1000).await;
    assert!(next_pass_in(&scan).await <= active, "not indexed yet");

    sqlx::query("UPDATE cw_core.poe_record SET status = 'submitted' WHERE id = $1")
        .bind(record)
        .execute(&db.pool)
        .await
        .expect("the record is sent again");
    assert!(next_pass_in(&scan).await <= active, "not confirmed yet");

    sqlx::query("UPDATE cw_core.poe_record SET status = 'confirmed' WHERE id = $1")
        .bind(record)
        .execute(&db.pool)
        .await
        .expect("the record is confirmed");
    chain.publish(1000, 1);
    chain.lock().tip = 1000 + UNSETTLED;
    assert!(next_pass_in(&scan).await > active, "indexed");
}

// ---------------------------------------------------------------------------
// Gaps found at the start of a process
// ---------------------------------------------------------------------------

/// A process that starts with an empty index behind the cursor reads the chain again, which
/// is how an operator has the index built anew.
#[tokio::test]
async fn an_emptied_index_is_built_again() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    chain.publish(100, 1);
    chain.publish(200, 2);
    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;
    sqlx::query("DELETE FROM cw_core.chain_records")
        .execute(&db.pool)
        .await
        .expect("clear the index");

    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;

    assert_eq!(indexed(&db.pool).await, [(100, 1), (200, 2)]);
}

/// A process that starts with a confirmed record of its own missing from the index reads
/// the chain again from that block.
#[tokio::test]
async fn a_confirmed_record_missing_from_the_index_is_read_again() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    chain.publish(100, 1);
    chain.publish(200, 2);
    chain.lock().unlisted.insert(fill(2));
    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;
    assert_eq!(indexed(&db.pool).await, [(100, 1)]);

    chain.lock().unlisted.clear();
    seed_confirmed_record(&db.pool, fill(2), 200).await;
    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;

    assert_eq!(indexed(&db.pool).await, [(100, 1), (200, 2)]);
}

// ---------------------------------------------------------------------------
// The full transaction bytes, the lock
// ---------------------------------------------------------------------------

/// A record is indexed without the full bytes of its transaction when the provider does not
/// have them, or gives others, and a later pass adds them.
#[tokio::test]
async fn missing_transaction_bytes_are_added_later() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let (tx_hash, bytes) = transaction(1, &chunked(&open_record_cbor()));
    let (_, of_another) = transaction(2, &chunked(&open_record_cbor()));
    chain.put_tx(100, tx_hash, Some(open_record_cbor()));
    let scan = scan_of(&db, &chain, ScanConfig::default());
    let tx_cbor = || async {
        persisted_row(&db.pool, tx_hash)
            .await
            .expect("indexed")
            .tx_cbor
    };

    read_all(&scan).await;
    assert_eq!(tx_cbor().await, None);

    chain.lock().cbor.insert(tx_hash, of_another);
    read_all(&scan).await;
    assert_eq!(tx_cbor().await, None);

    chain.lock().cbor.insert(tx_hash, bytes.clone());
    read_all(&scan).await;
    assert_eq!(tx_cbor().await, Some(bytes));
}

/// A provider can show text as if it were the bytes of a record. The transaction itself says
/// what it carries, whether its bytes come with the page or later.
#[tokio::test]
async fn text_that_looks_like_a_record_does_not_stay_in_the_index() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let [at_once, later] = [1, 2].map(|fee| transaction(fee, &as_text(&open_record_cbor())));
    chain.put_tx(100, at_once.0, Some(open_record_cbor()));
    chain.put_tx(200, later.0, Some(open_record_cbor()));
    chain.lock().cbor.insert(at_once.0, at_once.1);
    let scan = scan_of(&db, &chain, ScanConfig::default());

    read_all(&scan).await;
    assert!(persisted_row(&db.pool, at_once.0).await.is_none());
    assert!(persisted_row(&db.pool, later.0).await.is_some());

    chain.lock().cbor.insert(later.0, later.1);
    read_all(&scan).await;
    assert!(persisted_row(&db.pool, later.0).await.is_none());
}

/// The record a transaction carries is the one indexed, whatever the listing shows for it and
/// however often: at once if the bytes of the transaction come with the page, else when they do.
#[tokio::test]
async fn the_transaction_says_which_record_it_carries() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let (record, signer) = sealed_signed_record_cbor(&[0x51; 32]);
    let txs = [1, 2, 3].map(|fee| transaction(fee, &chunked(&record)));
    let [at_once, later, illegible] = &txs;
    chain.put_tx(100, at_once.0, Some(open_record_cbor()));
    chain.put_tx(100, at_once.0, Some(open_record_cbor()));
    chain.put_tx(200, later.0, Some(open_record_cbor()));
    chain.put_tx(300, illegible.0, None);
    let [first, _, third] = txs.clone();
    chain.lock().cbor.extend([first, third]);
    let scan = scan_of(&db, &chain, ScanConfig::default());

    read_all(&scan).await;
    let row = persisted_row(&db.pool, later.0).await.expect("indexed");
    assert_eq!((row.scheme, row.signer_present()), (0, false));

    chain.lock().cbor.insert(later.0, later.1.clone());
    read_all(&scan).await;
    for (tx_hash, tx_cbor) in txs {
        let row = persisted_row(&db.pool, tx_hash).await.expect("indexed");
        assert_eq!((row.scheme, &row.metadata_cbor), (1, &record));
        assert_eq!(row.signer_ed25519.as_deref(), Some(&signer[..]));
        assert_eq!(row.tx_cbor, Some(tx_cbor));
    }
    let by_signer: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cw_core.chain_record_signer WHERE signer_ed25519 = $1",
    )
    .bind(signer.as_slice())
    .fetch_one(&db.pool)
    .await
    .expect("count the records of the signer");
    assert_eq!(by_signer, 3);
}

/// Reading the chain again asks for no transaction whose bytes the index has. They show that a
/// record is one although the listing does not have it as such this time, and that a row written
/// before there was such a check is none.
#[tokio::test]
async fn transaction_bytes_in_the_index_are_not_asked_for_again() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let genuine = transaction(1, &chunked(&open_record_cbor()));
    let text = transaction(2, &as_text(&open_record_cbor()));
    chain.put_tx(100, genuine.0, Some(open_record_cbor()));
    chain.put_tx(200, text.0, Some(open_record_cbor()));
    chain.lock().cbor.extend([genuine.clone()]);
    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;
    sqlx::query("UPDATE cw_core.chain_records SET tx_cbor = $2 WHERE tx_hash = $1")
        .bind(text.0.as_slice())
        .bind(&text.1)
        .execute(&db.pool)
        .await
        .expect("store the bytes unchecked");
    sqlx::query(
        "UPDATE cw_core.indexer_cursor \
         SET last_processed_block_height = 0, last_processed_block_hash = NULL",
    )
    .execute(&db.pool)
    .await
    .expect("start again");
    {
        let mut chain = chain.lock();
        chain.blocks.insert(100, vec![(genuine.0, None)]);
        chain.cbor.clear();
        chain.calls.clear();
    }

    read_all(&scan_of(&db, &chain, ScanConfig::default())).await;

    let row = persisted_row(&db.pool, genuine.0).await.expect("indexed");
    assert_eq!(row.tx_cbor, Some(genuine.1));
    assert!(persisted_row(&db.pool, text.0).await.is_none());
    assert!(!chain.calls().contains(&"fetch_tx_cbor_by_hashes"));
}

/// Transactions that no provider has the bytes of do not keep the others from being asked
/// for.
#[tokio::test]
async fn bytes_that_never_come_do_not_hold_up_the_others() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    let txs = [1, 2, 3].map(|fee| transaction(fee, &chunked(&open_record_cbor())));
    for (height, tx) in [100, 200, 300].into_iter().zip(&txs) {
        chain.put_tx(height, tx.0, Some(open_record_cbor()));
    }
    let [_, known, _] = txs;
    let one_at_a_time = ScanConfig {
        tx_cbor_backfill_per_tick: 1,
        ..ScanConfig::default()
    };
    let scan = scan_of(&db, &chain, one_at_a_time);
    read_all(&scan).await;
    chain.lock().cbor.insert(known.0, known.1.clone());

    for _ in 0..64 {
        read_all(&scan).await;
    }

    let row = persisted_row(&db.pool, known.0).await.expect("indexed");
    assert_eq!(row.tx_cbor, Some(known.1));
}

/// While another replica is reading, a pass does nothing at all.
#[tokio::test]
async fn a_pass_is_skipped_while_another_replica_is_reading() {
    let db = TestDb::fresh().await.expect("db");
    let chain = FakeChain::at(1000);
    chain.publish(100, 1);
    let scan = scan_of(&db, &chain, ScanConfig::default());
    let held = AdvisoryLock::try_acquire(&db.pool, SCAN_ADVISORY_LOCK)
        .await
        .expect("acquire lock")
        .expect("the lock is free");

    let outcome = scan.handle(scan_ctx()).await;

    assert!(matches!(outcome, JobOutcome::Complete), "got {outcome:?}");
    assert_eq!(chain.calls(), [] as [&str; 0]);
    assert_eq!(cursor(&db.pool).await, None);

    held.release().await.expect("release lock");
    next_pass_in(&scan).await;
    assert_eq!(indexed(&db.pool).await, [(100, 1)]);
}

// ---------------------------------------------------------------------------
// Query plans of the read feed
// ---------------------------------------------------------------------------

/// The text plan for a query, as a single string for substring assertions.
async fn explain(pool: &sqlx::PgPool, query: &str) -> String {
    let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("EXPLAIN {query}")))
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| panic!("EXPLAIN failed for {query}: {e}"));
    rows.join("\n")
}

/// Seed enough `chain_records` rows that the planner prefers an index over a
/// sequential scan on the read-feed query shapes. A mix of schemes and a handful
/// of distinct signers exercises the sealed partial index and the signer index.
async fn seed_chain_records_for_explain(pool: &sqlx::PgPool, count: i64) {
    // Each chain_records row references its cw_api.records anchor, so seed the
    // anchors first over the same key range.
    sqlx::query(
        "INSERT INTO cw_api.records (tx_hash) \
         SELECT decode(lpad(to_hex(g), 64, '0'), 'hex') \
         FROM generate_series(1, $1) AS g",
    )
    .bind(count)
    .execute(pool)
    .await
    .expect("seed record anchors for the explain corpus");
    sqlx::query(
        "INSERT INTO cw_core.chain_records \
           (tx_hash, block_height, block_time, metadata_cbor, signer_ed25519, item_count, scheme) \
         SELECT \
           decode(lpad(to_hex(g), 64, '0'), 'hex'), \
           g, \
           now() - (g || ' seconds')::interval, \
           '\\xa101'::bytea, \
           decode(lpad(to_hex(g % 7), 64, '0'), 'hex'), \
           1, \
           (g % 3)::smallint \
         FROM generate_series(1, $1) AS g",
    )
    .bind(count)
    .execute(pool)
    .await
    .expect("seed chain_records for EXPLAIN");
    // ANALYZE so the planner has real statistics and does not fall back to a
    // sequential scan on a table it believes is tiny.
    sqlx::query(sqlx::AssertSqlSafe("ANALYZE cw_core.chain_records"))
        .execute(pool)
        .await
        .expect("analyze chain_records");
}

/// Read-feed readiness: keyset pagination, the signer filter, and the sealed
/// fast-path each plan against an index on `chain_records`, never a sequential
/// scan of the whole table. Proves the migrated access paths actually serve the
/// read feed's hot queries.
#[tokio::test]
async fn read_feed_query_shapes_use_the_indexes_not_a_seq_scan() {
    let db = TestDb::fresh().await.expect("test database");
    seed_chain_records_for_explain(&db.pool, 5_000).await;

    // Keyset pagination, newest-first within a block: the `(block_height, tx_hash)`
    // boundary the read feed walks. The ascending index serves the ORDER BY + the
    // tuple comparison.
    let pagination = "SELECT tx_hash, block_height FROM cw_core.chain_records \
         WHERE (block_height, tx_hash) > (2500, '\\x00'::bytea) \
         ORDER BY block_height, tx_hash LIMIT 50";
    let plan = explain(&db.pool, pagination).await;
    assert!(
        plan.contains("Index") && !plan.contains("Seq Scan on chain_records"),
        "keyset pagination must use an index, not a chain_records seq scan; plan was:\n{plan}"
    );

    // A single signer's records, newest-first: served by the signer index.
    let signer = "SELECT tx_hash, block_height FROM cw_core.chain_records \
         WHERE signer_ed25519 = decode(lpad(to_hex(3), 64, '0'), 'hex') \
         ORDER BY block_height DESC LIMIT 50";
    let plan = explain(&db.pool, signer).await;
    assert!(
        plan.contains("Index") && !plan.contains("Seq Scan on chain_records"),
        "the signer filter must use the signer index, not a chain_records seq scan; plan was:\n{plan}"
    );

    // The sealed-only feed: `scheme <> 0` (recipient-sealed AND passphrase rows),
    // newest-first — exactly the predicate the read feed's sealed filter reduces
    // to. It must be served by the partial sealed index, whose predicate matches
    // it verbatim; a narrower index predicate (the original `scheme = 1`) could
    // not serve this query and would push passphrase records onto wider scans.
    let sealed = "SELECT tx_hash, block_height FROM cw_core.chain_records \
         WHERE scheme <> 0 ORDER BY block_height DESC, tx_hash DESC LIMIT 50";
    let plan = explain(&db.pool, sealed).await;
    assert!(
        plan.contains("chain_records_sealed_idx"),
        "the sealed-only feed must plan against the partial sealed index; plan was:\n{plan}"
    );
}
