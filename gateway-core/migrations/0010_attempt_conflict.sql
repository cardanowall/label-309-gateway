-- Which settled transaction proved an abandoned one dead by spending an input of it. That
-- proof lasts as long as the settled transaction does: if a deep reorg takes it off the
-- chain, the abandoned one can land after all and is watched again.
ALTER TABLE cw_core.chain_attempt
    ADD COLUMN conflicting_tx_hash bytea;

-- The attempts with a change to be made as soon as their wallet is free, among them settled
-- ones whose block has left the watched window meanwhile.
CREATE INDEX chain_attempt_yielded_idx
    ON cw_core.chain_attempt (next_attempt_after)
    WHERE next_attempt_after IS NOT NULL;
