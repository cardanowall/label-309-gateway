//! The forward scan: the single producer of the on-chain record index.
//!
//! A singleton loop ([`SCAN_QUEUE`]) walks the chain forward from a durable cursor and
//! mirrors every Label 309 record into the index, so that a verifier, the read feed and
//! third-party tooling can query it without going to the chain. It is also the single owner
//! of the `/tip` read: it writes the materialised tip, which the confirm loop reads with no
//! HTTP of its own.
//!
//! # Settled blocks only
//!
//! The scan reads no further than the newest block that has the confirmations a record of
//! this gateway needs to be `confirmed`. What it reads is therefore final but for a
//! rollback deeper than that, and it goes into the index at once. Reads only ever add
//! records above those already there, a whole block at a time, so a client that keeps the
//! position of the last record it has seen misses none.
//!
//! # One pass
//!
//! [`ScanHandler::run_iteration`] refreshes the tip, checks that the block under the cursor
//! is still the one it was, asks a provider for the next page of whole blocks, and in one
//! transaction makes the index hold exactly the records of those blocks and moves the
//! cursor behind them. After a rollback only the cursor goes back: the blocks are read
//! again, and what is no longer there is taken out as they are.
//!
//! A pass that gets nowhere is repeated, and one that has got nowhere for
//! [`ScanConfig::stall_alert_after`] raises an alert, whatever the reason.
//!
//! # What a record is taken from
//!
//! The listing of a page shows what is under the label as the provider renders it, and a
//! rendering can be ambiguous: in the JSON of one provider, text can look like bytes. The
//! bytes of the transaction itself are bound to its hash and settle it. As soon as a provider
//! gives them, a record the transaction does not carry is dropped or taken out.
//!
//! # Zero-knowledge
//!
//! The on-chain index is zero-knowledge about who a sealed record was addressed
//! to. The scan derives and stores only the chain-public first-signer Ed25519
//! key, the item count, the first item's scheme, and the verbatim public
//! transaction bytes. No recipient pubkey, account/identity reference, slot-match
//! hint, or any per-user correlator is ever read or written. A CI guard scans
//! this module and the migration for forbidden vocabulary.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

use cardanowall::verifier::{bind_transaction, extract_label_309_metadata, slice_tx};
use chrono::{DateTime, Utc};

use super::gateway::{
    chain_error, observed, BlockInfo, ChainErrorClass, ChainGateway, Label309Page, Label309Tx,
    TxCborMap, TxConfirmation,
};
use super::params::Network;
use super::records::{self, derive_chain_record_columns, ChainRecordColumns};
use crate::runtime::{Backoff, JobContext, JobError, JobHandler, JobOutcome};
use crate::Result;

/// The queue the forward-scan loop runs on.
pub const SCAN_QUEUE: &str = "chain_scan";

/// Seconds to the next pass while a record of this gateway is on its way, which needs the
/// materialised tip to be fresh, and after a pass that failed. Also the cron tick rate.
pub const SCAN_ACTIVE_POLL_SECS: u32 = 20;

/// Seconds to the next pass when nobody waits for one. It keeps the request budget of a
/// provider used without a key low.
pub const SCAN_IDLE_POLL_SECS: i64 = 150;

/// How far the cursor goes back when the block under it has been replaced: the most blocks
/// a Cardano node can roll back, since how many it was cannot be told.
pub const SCAN_REWIND_BLOCKS: u64 = 2160;

/// The forward-scan loop's tuning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanConfig {
    /// Confirmations a block must have to be read. The confirm loop's threshold, so that a
    /// record is `confirmed` and indexed at the same depth.
    pub confirmation_threshold: u64,
    /// About how many records one page holds.
    pub max_records_per_page: usize,
    /// The maximum rows the backfill pass repairs per pass.
    pub tx_cbor_backfill_per_tick: i64,
    /// How long the scan may get nowhere before the operator is told.
    pub stall_alert_after: chrono::Duration,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            confirmation_threshold: super::confirm::DEFAULT_CONFIRMATION_THRESHOLD,
            max_records_per_page: 200,
            tx_cbor_backfill_per_tick: 50,
            stall_alert_after: chrono::Duration::minutes(10),
        }
    }
}

/// The policy for the scan queue: a singleton loop (one in-flight iteration
/// across the deployment), a single attempt (the handler defers after a pass that failed,
/// so it never needs the runtime's retry), and a long lease covering a full page.
#[must_use]
pub fn scan_policy() -> crate::runtime::policy::QueuePolicy {
    crate::runtime::policy::QueuePolicy::singleton_loop(
        SCAN_QUEUE,
        1,
        Backoff::Fixed {
            base_secs: SCAN_ACTIVE_POLL_SECS,
        },
        600,
    )
}

/// A schedule that re-seeds the forward-scan loop at the active cadence.
///
/// The loop is self-pacing: the handler defers its own job, so while that job is alive
/// every cron tick dedupes against it and enqueues nothing. The tick is purely a liveness
/// guarantee for when the standing job reaches a terminal state.
#[must_use]
pub fn scan_schedule() -> crate::runtime::scheduler::CronSchedule {
    crate::runtime::scheduler::CronSchedule::new(
        "*/20 * * * * *",
        SCAN_QUEUE,
        serde_json::Value::Null,
    )
}

/// The advisory lock a pass holds, so that no two replicas ever move the cursor at once,
/// whatever the queue policy says. A replica that cannot take it skips the pass.
pub const SCAN_ADVISORY_LOCK: &str = "cw_core_chain_scan";

/// What one pass of the scan did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOutcome {
    /// The last block the index covers.
    pub scanned_through: u64,
    /// The last block that is deep enough to be read.
    pub settled_height: u64,
    /// How many records the pass read into the index.
    pub records: usize,
}

impl ScanOutcome {
    /// Whether every block that can be read has been.
    #[must_use]
    pub fn caught_up(&self) -> bool {
        self.scanned_through >= self.settled_height
    }
}

/// The forward-scan loop's job handler.
///
/// Register it on the runtime against [`SCAN_QUEUE`] with [`scan_policy`] and
/// [`scan_schedule`].
pub struct ScanHandler<G: ChainGateway> {
    pool: sqlx::PgPool,
    gateway: G,
    /// The single network this gateway instance scans: it keys the cursor and tip rows, and
    /// signatures are verified for it.
    network: Network,
    config: ScanConfig,
    /// Whether this process has looked for records the index lacks.
    index_checked: AtomicBool,
}

impl<G: ChainGateway> ScanHandler<G> {
    /// Build a scan handler.
    pub fn new(pool: sqlx::PgPool, gateway: G, network: Network, config: ScanConfig) -> Self {
        Self {
            pool,
            gateway,
            network,
            config,
            index_checked: AtomicBool::new(false),
        }
    }

    /// Run one pass: read the next page into the index, then fetch transaction bytes that
    /// are still missing. The first pass of a process also checks the index for gaps.
    ///
    /// # Errors
    ///
    /// When the cursor could not be moved although there are blocks to read, or the chain
    /// could not be asked. Nothing has been changed then.
    pub async fn run_iteration(&self) -> Result<ScanOutcome> {
        if !self.index_checked.load(Ordering::Relaxed) {
            self.rewind_below_gaps().await?;
            self.index_checked.store(true, Ordering::Relaxed);
        }
        let outcome = self.read_next_page().await?;
        self.backfill_tx_cbor().await?;
        Ok(outcome)
    }

    /// Send the cursor back below what the index should hold and does not: everything, if
    /// it is empty, or a confirmed record of this gateway. Neither comes of the scan itself,
    /// but a provider's listing can be incomplete, and an operator can clear the index to
    /// have it built again.
    async fn rewind_below_gaps(&self) -> Result<()> {
        let cursor = read_cursor(&self.pool, self.network).await?;
        let scanned = cursor.height;
        let Some(gap) = records::lowest_gap(&self.pool, scanned).await? else {
            return Ok(());
        };
        tracing::warn!(
            network = %self.network.as_str(),
            scanned_through = scanned,
            gap,
            "the record index has a gap; reading the chain again from there"
        );
        self.rewind(cursor, gap.saturating_sub(1)).await
    }

    /// Read the next page of settled blocks into the index.
    async fn read_next_page(&self) -> Result<ScanOutcome> {
        let tip = self.refresh_tip().await?;
        let settled_height = (tip + 1).saturating_sub(self.config.confirmation_threshold);
        let cursor = read_cursor(&self.pool, self.network).await?;
        let outcome = |scanned_through, records| ScanOutcome {
            scanned_through,
            settled_height,
            records,
        };
        if cursor.height >= settled_height {
            self.clear_stall().await?;
            return Ok(outcome(cursor.height, 0));
        }

        if let Some(hash) = cursor.hash {
            let block = self.gateway.get_block_info(cursor.height).await?;
            if block.block_hash != hash {
                let back_to = cursor.height.saturating_sub(SCAN_REWIND_BLOCKS);
                tracing::warn!(
                    network = %self.network.as_str(),
                    scanned_through = cursor.height,
                    back_to,
                    "the chain was rolled back below the settled depth; reading it again"
                );
                self.rewind(cursor, back_to).await?;
                return Ok(outcome(back_to, 0));
            }
        }

        let page = self
            .gateway
            .fetch_label309_page(
                cursor.height,
                settled_height,
                self.config.max_records_per_page,
            )
            .await?;
        let tx_cbor = self.tx_cbor_of(&page.txs).await?;
        let records: Vec<IndexedRecord> = page
            .txs
            .iter()
            .filter_map(|listed| self.record_to_index(listed, tx_cbor.get(&listed.tx_hash)))
            .collect();
        let vanished = self
            .vanished_records(cursor.height, &page, &records)
            .await?;
        let committed = self
            .commit_page(cursor, &records, &vanished, &page.through)
            .await?;
        if !committed {
            return Ok(outcome(cursor.height, 0));
        }
        Ok(outcome(page.through.block_height, records.len()))
    }

    /// Refresh the chain tip: read it once and upsert the materialised row, height and epoch,
    /// with a monotonic GREATEST. Returns the materialised height, so that a provider that
    /// lags cannot make the chain look shorter than it was seen to be.
    async fn refresh_tip(&self) -> Result<u64> {
        let tip = self.gateway.get_tip().await?;
        super::confirm::upsert_tip(
            &self.pool,
            self.network.as_str(),
            tip.block_height,
            tip.epoch,
        )
        .await
    }

    /// The transactions that are indexed in the page's blocks and do not belong there, which
    /// happens only when blocks are read again: a rollback has taken them out, or what they
    /// carry is not a record by the rules of today.
    ///
    /// One that the page does not list at all is given up only when the chain, asked about it
    /// by name, does not have it there either. Otherwise the listing is incomplete, and the
    /// page cannot be trusted.
    async fn vanished_records(
        &self,
        after: u64,
        page: &Label309Page,
        records: &[IndexedRecord],
    ) -> Result<Vec<[u8; 32]>> {
        let through = page.through.block_height;
        let kept: HashSet<[u8; 32]> = records.iter().map(|r| r.tx_hash).collect();
        let mut vanished = records::indexed_between(&self.pool, after, through).await?;
        vanished.retain(|tx_hash| !kept.contains(tx_hash));

        let listed: HashSet<&[u8; 32]> = page.txs.iter().map(|tx| &tx.tx_hash).collect();
        let unlisted: Vec<[u8; 32]> = vanished
            .iter()
            .filter(|tx_hash| !listed.contains(tx_hash))
            .copied()
            .collect();
        // In portions, so that a listing that is empty by mistake is found out by the first.
        for some in unlisted.chunks(50) {
            let answers = self.gateway.get_tx_confirmations(some).await?;
            for tx_hash in some {
                let elsewhere = match observed(&answers, tx_hash) {
                    TxConfirmation::NotOnChain => true,
                    TxConfirmation::OnChain { block_height, .. } => {
                        block_height <= after || block_height > through
                    }
                    TxConfirmation::Inconclusive => false,
                };
                if !elsewhere {
                    return Err(chain_error(
                        ChainErrorClass::BadResponse,
                        format!(
                            "the listing of blocks {after} to {through} leaves out the indexed \
                             transaction {}",
                            hex::encode(tx_hash)
                        ),
                    ));
                }
            }
        }
        Ok(vanished)
    }

    /// A listed transaction as the index stores it, or `None` when it carries no valid record.
    ///
    /// The transaction itself says which record it carries. What the listing makes of it
    /// counts only for as long as the bytes of the transaction are missing.
    fn record_to_index(
        &self,
        listed: &Label309Tx,
        tx_cbor: Option<&Vec<u8>>,
    ) -> Option<IndexedRecord> {
        let carried = match tx_cbor {
            Some(tx_cbor) => self.record_carried_by(tx_cbor),
            None => listed
                .metadata_cbor
                .clone()
                .and_then(|shown| self.valid_record(shown)),
        };
        let Some((metadata_cbor, columns)) = carried else {
            tracing::debug!(
                network = %self.network.as_str(),
                block_height = listed.block_height,
                "a transaction under label 309 carries no valid record"
            );
            return None;
        };
        Some(IndexedRecord {
            tx_hash: listed.tx_hash,
            block_height: listed.block_height,
            block_time: listed.block_time,
            metadata_cbor,
            tx_cbor: tx_cbor.cloned(),
            columns,
        })
    }

    /// The valid record in the bytes of a transaction, with its indexed columns.
    fn record_carried_by(&self, tx_cbor: &[u8]) -> Option<(Vec<u8>, ChainRecordColumns)> {
        let carried = extract_label_309_metadata(tx_cbor).ok().flatten()?;
        self.valid_record(carried)
    }

    /// The bytes with their indexed columns if they are a valid record.
    fn valid_record(&self, metadata_cbor: Vec<u8>) -> Option<(Vec<u8>, ChainRecordColumns)> {
        let columns = derive_chain_record_columns(&metadata_cbor, self.network).ok()?;
        Some((metadata_cbor, columns))
    }

    /// The full bytes of the listed transactions, as far as the index or the provider has
    /// them. The index can do without; [`Self::backfill_tx_cbor`] adds what is missing.
    async fn tx_cbor_of(&self, listed: &[Label309Tx]) -> Result<TxCborMap> {
        let hashes: Vec<[u8; 32]> = listed.iter().map(|tx| tx.tx_hash).collect();
        let mut found = records::stored_tx_cbor(&self.pool, &hashes).await?;
        found.retain(|tx_hash, tx_cbor| are_bytes_of(tx_hash, tx_cbor));
        let missing: Vec<[u8; 32]> = hashes
            .into_iter()
            .filter(|tx_hash| !found.contains_key(tx_hash))
            .collect();
        if !missing.is_empty() {
            found.extend(self.fetch_tx_cbor(&missing).await.unwrap_or_default());
        }
        Ok(found)
    }

    /// The full bytes of transactions, without any that are not those of the transaction they
    /// were given for.
    async fn fetch_tx_cbor(&self, tx_hashes: &[[u8; 32]]) -> Result<TxCborMap> {
        let mut found = self.gateway.fetch_tx_cbor_by_hashes(tx_hashes).await?;
        found.retain(|tx_hash, tx_cbor| are_bytes_of(tx_hash, tx_cbor));
        Ok(found)
    }

    /// Make the index hold exactly the page's records in the page's blocks, and move the
    /// cursor behind them, in one transaction. Returns `false`, and changes nothing, when the
    /// cursor is not where the page was read from any more.
    async fn commit_page(
        &self,
        from: Cursor,
        records: &[IndexedRecord],
        vanished: &[[u8; 32]],
        through: &BlockInfo,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let to = Cursor {
            height: through.block_height,
            hash: Some(through.block_hash),
        };
        if !move_cursor(&mut *tx, self.network, from, to).await? {
            return Ok(false);
        }
        for tx_hash in vanished {
            records::delete_chain_record_by_tx_hash(&mut *tx, *tx_hash).await?;
        }
        for record in records {
            records::insert_chain_record_in_tx(
                &mut tx,
                record.tx_hash,
                record.block_height,
                record.block_time,
                &record.metadata_cbor,
                record.tx_cbor.as_deref(),
                &record.columns,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Repair a bounded batch of `chain_records` rows that were inserted without
    /// their full transaction bytes. Returns how many it filled. With the bytes a row also
    /// gets the record that the transaction itself carries, or is taken out when that is none.
    /// A provider failure is no error: the next pass asks again.
    pub async fn backfill_tx_cbor(&self) -> Result<u64> {
        let pending =
            records::tx_cbor_backfill_candidates(&self.pool, self.config.tx_cbor_backfill_per_tick)
                .await?;
        if pending.is_empty() {
            return Ok(0);
        }
        let found = match self.fetch_tx_cbor(&pending).await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(
                    network = %self.network.as_str(),
                    candidate_count = pending.len(),
                    error = %e,
                    "tx_cbor backfill fetch failed; rows stay NULL for the next pass"
                );
                return Ok(0);
            }
        };
        let mut filled = 0u64;
        for (tx_hash, tx_cbor) in &found {
            match self.record_carried_by(tx_cbor) {
                Some((metadata_cbor, columns)) => {
                    let done = records::fill_tx_cbor(
                        &self.pool,
                        *tx_hash,
                        &metadata_cbor,
                        tx_cbor,
                        &columns,
                    )
                    .await?;
                    filled += u64::from(done);
                }
                None => {
                    records::delete_chain_record_by_tx_hash(&self.pool, *tx_hash).await?;
                }
            }
        }
        Ok(filled)
    }

    /// Send the cursor back to `height`. The index keeps what it holds above: the scan
    /// brings it up to date as it reads those blocks again.
    async fn rewind(&self, from: Cursor, height: u64) -> Result<()> {
        let to = Cursor { height, hash: None };
        move_cursor(&self.pool, self.network, from, to).await?;
        Ok(())
    }

    /// Forget a stall: there is nothing to read.
    async fn clear_stall(&self) -> Result<()> {
        sqlx::query(
            "UPDATE cw_core.indexer_cursor SET stalled_since = NULL, stall_alerted_at = NULL \
             WHERE network = $1 AND stalled_since IS NOT NULL",
        )
        .bind(self.network.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Note that a pass got nowhere, and tell the operator once that has gone on for long.
    ///
    /// The index lags behind the chain then and nobody else would say so: the feed goes on
    /// answering with what it has.
    async fn note_stall(&self, error: &crate::Error) -> Result<()> {
        let alert_since: Option<DateTime<Utc>> = sqlx::query_scalar(
            "WITH stall AS ( \
               INSERT INTO cw_core.indexer_cursor (network, stalled_since) VALUES ($1, now()) \
               ON CONFLICT (network) DO UPDATE \
                 SET stalled_since = COALESCE(indexer_cursor.stalled_since, now()) \
               RETURNING stalled_since, stall_alerted_at \
             ) \
             SELECT stalled_since FROM stall \
              WHERE stall_alerted_at IS NULL AND stalled_since <= now() - $2::interval",
        )
        .bind(self.network.as_str())
        .bind(self.config.stall_alert_after)
        .fetch_optional(&self.pool)
        .await?;
        let Some(stalled_since) = alert_since else {
            tracing::warn!(network = %self.network.as_str(), error = %error, "the chain scan failed");
            return Ok(());
        };
        tracing::error!(
            network = %self.network.as_str(),
            %stalled_since,
            error = %error,
            "the chain scan is stuck: new records do not reach the feed until a provider \
             answers for the next block"
        );
        sqlx::query(
            "UPDATE cw_core.indexer_cursor SET stall_alerted_at = now() WHERE network = $1",
        )
        .bind(self.network.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// When the next pass is due.
    async fn next_pass(&self, outcome: Result<ScanOutcome>) -> Result<DateTime<Utc>> {
        let delay_secs = match outcome {
            Ok(outcome) if !outcome.caught_up() => 0,
            Ok(outcome) => {
                if self.record_on_its_way(outcome.scanned_through).await? {
                    i64::from(SCAN_ACTIVE_POLL_SECS)
                } else {
                    SCAN_IDLE_POLL_SECS
                }
            }
            Err(error) => {
                self.note_stall(&error).await?;
                match error {
                    // Every provider has asked for a pause.
                    crate::Error::ChainRateLimitStorm { cooldown_until } => {
                        return Ok(cooldown_until)
                    }
                    _ => i64::from(SCAN_ACTIVE_POLL_SECS),
                }
            }
        };
        Ok(Utc::now() + chrono::Duration::seconds(delay_secs))
    }

    /// Whether a record of this gateway has been sent and is not in the index yet.
    async fn record_on_its_way(&self, scanned_through: u64) -> Result<bool> {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM cw_core.poe_record \
                             WHERE status = 'submitted' \
                                OR (status = 'confirmed' AND tx_hash IS NOT NULL \
                                    AND block_height > $1))",
        )
        .bind(height_to_db(scanned_through)?)
        .fetch_one(&self.pool)
        .await?;
        Ok(waiting)
    }
}

impl<G: ChainGateway + 'static> JobHandler for ScanHandler<G> {
    async fn handle(&self, _ctx: JobContext) -> JobOutcome {
        let lock =
            match crate::runtime::locks::AdvisoryLock::try_acquire(&self.pool, SCAN_ADVISORY_LOCK)
                .await
            {
                Ok(Some(lock)) => lock,
                // Another replica is at it. The cron re-fires the loop, so nothing is lost.
                Ok(None) => return JobOutcome::Complete,
                Err(e) => {
                    return JobOutcome::Fail {
                        error: JobError::new("scan_lock_failed", e.to_string()),
                    };
                }
            };
        let outcome = self.run_iteration().await;
        let next = self.next_pass(outcome).await;
        let _ = lock.release().await;
        match next {
            Ok(until) => JobOutcome::Defer { until },
            Err(e) => JobOutcome::Fail {
                error: JobError::new("scan_failed", e.to_string()),
            },
        }
    }
}

/// A record of a page as the index stores it.
struct IndexedRecord {
    tx_hash: [u8; 32],
    block_height: u64,
    block_time: DateTime<Utc>,
    metadata_cbor: Vec<u8>,
    tx_cbor: Option<Vec<u8>>,
    columns: ChainRecordColumns,
}

/// How far the scan has come: the index covers every block up to `height`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Cursor {
    height: u64,
    /// The hash of the block at `height`, by which a rollback of it is noticed. A cursor
    /// that was sent back has none.
    hash: Option<[u8; 32]>,
}

/// Whether these are the bytes of this transaction, with the metadata it was signed with.
fn are_bytes_of(tx_hash: &[u8; 32], tx_cbor: &[u8]) -> bool {
    slice_tx(tx_cbor)
        .is_ok_and(|tx| bind_transaction(tx_hash, &tx.tx_body, tx.aux_data.as_deref()).is_ok())
}

/// Read the cursor of a network. A scan that has not begun is at the start of the chain.
async fn read_cursor(pool: &sqlx::PgPool, network: Network) -> Result<Cursor> {
    let row: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT last_processed_block_height, last_processed_block_hash \
         FROM cw_core.indexer_cursor WHERE network = $1",
    )
    .bind(network.as_str())
    .fetch_optional(pool)
    .await?;
    let Some((height, hash)) = row else {
        return Ok(Cursor::default());
    };
    let hash = hash.map(|hash| parse_block_hash(&hash)).transpose()?;
    Ok(Cursor {
        height: u64::try_from(height)
            .map_err(|_| crate::Error::Config("the cursor height is negative".into()))?,
        hash,
    })
}

/// Move the cursor of a network, which also ends a stall. Returns `false`, and changes
/// nothing, when it is not at `from` any more: a pass can lose its lock and its job to another
/// replica while it waits for a provider, and what it has read says nothing about the blocks
/// that one has covered since.
async fn move_cursor<'e, E>(executor: E, network: Network, from: Cursor, to: Cursor) -> Result<bool>
where
    E: sqlx::PgExecutor<'e>,
{
    let moved = sqlx::query(
        "INSERT INTO cw_core.indexer_cursor \
           (network, last_processed_block_height, last_processed_block_hash, updated_at) \
         VALUES ($1, $2, $3, now()) \
         ON CONFLICT (network) DO UPDATE SET \
           last_processed_block_height = EXCLUDED.last_processed_block_height, \
           last_processed_block_hash = EXCLUDED.last_processed_block_hash, \
           stalled_since = NULL, \
           stall_alerted_at = NULL, \
           updated_at = now() \
         WHERE indexer_cursor.last_processed_block_height = $4 \
           AND indexer_cursor.last_processed_block_hash IS NOT DISTINCT FROM $5",
    )
    .bind(network.as_str())
    .bind(height_to_db(to.height)?)
    .bind(to.hash.map(hex::encode))
    .bind(height_to_db(from.height)?)
    .bind(from.hash.map(hex::encode))
    .execute(executor)
    .await?
    .rows_affected()
        == 1;
    Ok(moved)
}

/// A block height as the database stores it.
fn height_to_db(height: u64) -> Result<i64> {
    i64::try_from(height).map_err(|_| crate::Error::Config("block height overflow".into()))
}

/// Parse a lowercase-hex block hash from the cursor into 32 bytes.
fn parse_block_hash(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| crate::Error::Config(format!("cursor block hash is not hex: {e}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| crate::Error::Config("cursor block hash must be 32 bytes".into()))
}

#[cfg(test)]
mod tests {
    /// Zero-knowledge guard: the scan and single-writer sources, and the
    /// migration's indexer blocks, must never name a recipient/identity/secret
    /// concept. The on-chain index is zero-knowledge about who a sealed record was
    /// addressed to; a forbidden term in this executable code or its schema would
    /// be a privacy regression (a recipient or identity field leaking into the
    /// index). Scans the COMMENT-STRIPPED source so a word in prose (for example
    /// the doc-comment explaining what is forbidden) does not trip the guard;
    /// only code tokens count.
    #[test]
    fn scan_sources_and_migration_carry_no_recipient_or_identity_vocabulary() {
        use std::path::Path;

        // The recipient/identity/secret vocabulary the on-chain index must never
        // name. These are the genuine privacy-leak terms: a recipient pubkey, a
        // per-user/identity correlator, a sealed-envelope key, or seed material.
        // They are forbidden everywhere this guard scans (the indexer code AND the
        // schema that defines the index tables).
        const PRIVACY_LEAK_WORDS: &[&str] = &[
            "recipient",
            "user_id",
            "identity_id",
            "x25519_pubkey",
            "slot_match",
            "match_hint",
            "cek",
            "kek",
            "priv",
            "seed",
        ];

        // `account_id` and `wallet`/`wallet_id` are additionally forbidden in the
        // indexer SOURCE: the scan and single-writer code must stay zero-knowledge,
        // so they never touch account-tenancy or wallet-funding state even though
        // those columns legitimately exist elsewhere. They are NOT forbidden in the
        // chain-table migrations, where `poe_record.account_id` and the
        // `chain_attempt` wallet-funding columns are legitimate structural
        // references, so the migration scan checks only the privacy-leak words.
        const SOURCE_ONLY_FORBIDDEN_WORDS: &[&str] = &["account_id", "wallet"];

        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));

        // The indexer source files: privacy-leak words plus the source-only
        // tenancy/wallet words apply.
        let source_files = [
            manifest.join("src/chain/scan.rs"),
            manifest.join("src/chain/records.rs"),
        ];
        // Every migration that defines or alters the on-chain-index / chain-effect
        // tables. Globbed (not a fixed list) so a future migration touching these
        // tables is scanned automatically and cannot silently introduce
        // recipient/identity vocabulary into the index schema.
        let migration_files = chain_table_migrations(&manifest.join("migrations"));
        assert!(
            migration_files
                .iter()
                .any(|p| p.ends_with("0001_baseline_schema.sql")),
            "the chain-table migration glob must include the baseline schema that \
             defines chain_records / chain_scan / chain_attempt"
        );

        let scan_one = |path: &std::path::Path, words: &[&str]| {
            let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
                panic!(
                    "reading {} for the zero-knowledge guard: {e}",
                    path.display()
                )
            });
            // Scan only the production code: the `#[cfg(test)]` module (this very
            // guard, whose forbidden-words list is itself made of the words it
            // forbids) is test-only, never shipped, and must not self-trip.
            let production = raw.split("#[cfg(test)]").next().unwrap_or(&raw);
            let code = strip_comments(production, path);
            let lower = code.to_ascii_lowercase();

            for word in words {
                assert!(
                    !contains_whole_word(&lower, word),
                    "forbidden term {word:?} appears in the comment-stripped code of {}; the on-chain \
                     index must stay zero-knowledge about recipients and identities",
                    path.display()
                );
            }

            // An age1-prefixed bech32 recipient address literal (age1 followed by
            // bech32 characters). The on-chain index never stores or names one.
            assert!(
                !contains_age1_recipient(&lower),
                "an age1 recipient address literal appears in the comment-stripped code of {}",
                path.display()
            );
        };

        for path in &source_files {
            let mut words: Vec<&str> = PRIVACY_LEAK_WORDS.to_vec();
            words.extend_from_slice(SOURCE_ONLY_FORBIDDEN_WORDS);
            scan_one(path, &words);
        }
        for path in &migration_files {
            scan_one(path, PRIVACY_LEAK_WORDS);
        }
    }

    /// Every migration file that defines or alters an on-chain-index / chain-effect
    /// table the zero-knowledge guard must scan. Matched by name marker so a new
    /// migration touching these tables is picked up without editing the guard.
    ///
    /// The chain-effect ledger (`chain_attempt`) and the on-chain index
    /// (`chain_records`, the scan cursor/pool) are the tables that must stay
    /// recipient/identity-free. They are defined in the baseline schema, so its
    /// file is always matched; the additional markers keep any future
    /// chain-table migration whose name carries `chain_records`, `chain_scan`, or
    /// `chain_attempt` in scope automatically.
    #[cfg(test)]
    fn chain_table_migrations(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        const MARKERS: &[&str] = &[
            "baseline_schema",
            "chain_records",
            "chain_scan",
            "chain_attempt",
        ];
        let mut out: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("reading migrations dir {}: {e}", dir.display()))
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                name.ends_with(".sql") && MARKERS.iter().any(|m| name.contains(m))
            })
            .collect();
        out.sort();
        out
    }

    /// Strip line and block comments so the forbidden-vocab scan sees only code
    /// tokens. Rust sources use `//` and `/* */`; the SQL migration uses `--`.
    /// String contents are kept (a forbidden term in a SQL identifier or a Rust
    /// string literal must still trip the guard); only comment spans are removed.
    fn strip_comments(src: &str, path: &std::path::Path) -> String {
        let is_sql = path.extension().and_then(|e| e.to_str()) == Some("sql");
        let mut out = String::with_capacity(src.len());
        for line in src.lines() {
            let stripped = if is_sql {
                line.split("--").next().unwrap_or("")
            } else {
                // Drop a `//` line comment. Block comments in these files only ever
                // appear as the module-level doc banner (`//!`), already covered by
                // the `//` split, so a dedicated block-comment scanner is not needed.
                line.split("//").next().unwrap_or("")
            };
            out.push_str(stripped);
            out.push('\n');
        }
        out
    }

    /// Whether `haystack` contains `needle` as a whole word (delimited by a
    /// non-`[a-z0-9_]` boundary on each side), so a substring inside a larger
    /// identifier (for example `private` containing `priv`, or `keksomething`)
    /// does not falsely match.
    fn contains_whole_word(haystack: &str, needle: &str) -> bool {
        let bytes = haystack.as_bytes();
        let n = needle.as_bytes();
        if n.is_empty() {
            return false;
        }
        let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        let mut i = 0;
        while let Some(pos) = haystack[i..].find(needle) {
            let start = i + pos;
            let end = start + n.len();
            let before_ok = start == 0 || !is_word(bytes[start - 1]);
            let after_ok = end >= bytes.len() || !is_word(bytes[end]);
            if before_ok && after_ok {
                return true;
            }
            i = start + 1;
        }
        false
    }

    /// Whether the (lowercased) code contains an `age1`-prefixed bech32 recipient
    /// address literal: `age1` immediately followed by at least one bech32
    /// character. The literal word `age1` with no bech32 tail (it never appears)
    /// would not match.
    fn contains_age1_recipient(haystack: &str) -> bool {
        let bytes = haystack.as_bytes();
        let mut i = 0;
        while let Some(pos) = haystack[i..].find("age1") {
            let start = i + pos;
            let tail = start + 4;
            if bytes
                .get(tail)
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return true;
            }
            i = start + 1;
        }
        false
    }
}
