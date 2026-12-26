-- An attempt written by a process that does not count its sends may have been sent any number
-- of times, and must not pass for one that was sent once. Who does count says zero itself.
ALTER TABLE cw_core.chain_attempt
    ALTER COLUMN sends SET DEFAULT 2;
