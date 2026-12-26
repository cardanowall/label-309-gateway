-- When the operator was told that a stuck transaction is not to be found any more. The
-- confirm loop looks at every unlanded transaction on every pass, and says so once.
ALTER TABLE cw_core.chain_attempt
    ADD COLUMN presumed_dead_at timestamptz;
