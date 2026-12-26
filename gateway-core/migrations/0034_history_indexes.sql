-- What is under way is a small part of a history that only grows. These serve the reads that
-- ask for a part of it on every publish, status poll and scan.

-- The transactions of a record, whatever has become of them.
CREATE INDEX chain_attempt_record_idx
    ON cw_core.chain_attempt (record_id)
    WHERE record_id IS NOT NULL;

-- What an account, or the whole gateway, has on its way to the chain.
CREATE INDEX poe_record_under_way_idx
    ON cw_core.poe_record (account_id)
    WHERE status IN ('submitting', 'submitted');

-- Whether transactions of the index are an account's own.
CREATE INDEX poe_record_tx_hash_idx
    ON cw_core.poe_record (tx_hash)
    WHERE tx_hash IS NOT NULL;

-- The indexed records whose transaction bytes are still to be fetched.
CREATE INDEX chain_records_without_bytes_idx
    ON cw_core.chain_records (tx_hash)
    WHERE tx_cbor IS NULL;
