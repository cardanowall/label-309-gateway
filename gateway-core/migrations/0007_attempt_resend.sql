-- An unlanded transaction is sent again from time to time, for as long as it may land. The
-- sweep that does so takes the attempts nothing has happened to for the longest, which
-- `updated_at` tells: every send moves it.
CREATE INDEX chain_attempt_active_idx
    ON cw_core.chain_attempt (updated_at)
    WHERE status IN ('recorded', 'broadcast', 'stuck');

COMMENT ON COLUMN cw_core.chain_attempt.mempool_entered_at IS
    'When a node first took the transaction. Sending it again does not move it: the alert for a transaction that is not landing counts from here.';
