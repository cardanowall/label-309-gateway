-- ===========================================================================
-- When an attempt's transaction was last given to a node.
--
-- A node that refuses a transaction it is sent again may be refusing it because
-- it already has it: the earlier copy sits in its mempool or in a block, and has
-- taken the inputs. A refusal is therefore a proof of death only once enough time
-- has passed for that copy to land and be indexed, and the time runs from the
-- last send that could have delivered one, not from when the row was made.
--
-- The attempts already recorded count as sent now, which only makes the wait for
-- that proof longer.
-- ===========================================================================

ALTER TABLE cw_core.chain_attempt
    ADD COLUMN last_sent_at timestamptz NOT NULL DEFAULT now();
