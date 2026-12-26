-- ===========================================================================
-- A fair queue for the confirm authority's bounded batches.
--
-- Each confirm pass takes a bounded batch of attempts. A batch ordered by age
-- alone fills up with rows that never leave its set (a transaction that never
-- lands stays in the mempool watch set for good), and every younger attempt
-- behind them is never looked at again.
--
-- `last_polled_at` records when an attempt last took its turn in a chain
-- lookup, NULL when it has not had one yet. The batches take the longest-
-- waiting attempts first (a never-polled one waits since it was recorded), so
-- every member gets its turn. It is deliberately not indexed: the sets it
-- orders are the live attempts, and an indexed column would make every stamp a
-- non-HOT update.
-- ===========================================================================

ALTER TABLE cw_core.chain_attempt
    ADD COLUMN last_polled_at timestamptz;

-- The landed attempts still to be settled, by height. The settled ones are the
-- whole publish history, so finding the few unsettled rows through
-- chain_attempt_onchain_idx would walk all of it on every pass.
CREATE INDEX chain_attempt_unsettled_idx
    ON cw_core.chain_attempt (block_height)
    WHERE status IN ('broadcast', 'stuck', 'superseded')
      AND block_height IS NOT NULL;
