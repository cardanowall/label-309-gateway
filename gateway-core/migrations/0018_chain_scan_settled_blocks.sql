-- The scan reads only blocks deep enough to be final, a whole block at a time, and is alone
-- in writing the index. It keeps no records waiting for confirmations and no places inside a
-- block, and what the confirm loop had queued for the index is read from the chain instead.
DROP TABLE cw_core.confirmation_pool;

DELETE FROM cw_core.job WHERE queue = 'index_tx';
DELETE FROM cw_core.queue_policy WHERE queue = 'index_tx';

-- A scan that gets nowhere, whatever the reason, is known by the time it began to and by
-- whether the operator has been told.
ALTER TABLE cw_core.indexer_cursor
    DROP COLUMN stuck_gap_height,
    DROP COLUMN stuck_gap_first_seen_at,
    DROP COLUMN stuck_gap_tick_count,
    DROP COLUMN intra_block_done_tx_hashes,
    ADD COLUMN stalled_since    timestamptz,
    ADD COLUMN stall_alerted_at timestamptz;

-- The chain is read once more from its start, since the scan could pass a record by.
UPDATE cw_core.indexer_cursor
   SET last_processed_block_height = 0,
       last_processed_block_hash = NULL;
