-- ===========================================================================
-- A quarantine for the inputs of a transaction the node refused.
--
-- A refusal says that something about the transaction is wrong, and most often
-- it is an input that is already spent. Such an input must not go straight back
-- to the pool, where the next publish would take it and be refused in turn; nor
-- is it known to be spent. It waits as `quarantined`, offered to nobody, until
-- the chain is asked about it by name.
-- ===========================================================================

ALTER TABLE cw_core.wallet_utxo
    DROP CONSTRAINT wallet_utxo_state_check,
    ADD CONSTRAINT wallet_utxo_state_check
        CHECK (state IN ('available', 'in_flight', 'pending_spent', 'confirmed_spent',
                         'quarantined'));

-- The grooming pass looks for a wallet's quarantined outputs on every tick.
CREATE INDEX wallet_utxo_quarantined_idx
    ON cw_core.wallet_utxo (wallet_id)
    WHERE state = 'quarantined';

-- How many transactions of this record the node has refused. The record is built
-- again on other inputs after each one, up to a bound, and then refunded.
ALTER TABLE cw_core.poe_record
    ADD COLUMN node_reject_count integer NOT NULL DEFAULT 0
        CHECK (node_reject_count >= 0);
