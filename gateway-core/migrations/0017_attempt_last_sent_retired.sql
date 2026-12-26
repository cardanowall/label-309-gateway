-- A transaction that may have reached a node is watched until the chain settles it, however
-- long ago it was sent, so nothing asks for the time any more.
ALTER TABLE cw_core.chain_attempt
    DROP COLUMN last_sent_at;
