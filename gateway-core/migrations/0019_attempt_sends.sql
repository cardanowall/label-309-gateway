-- How often a transaction has been handed to a node, counted before each time. A refusal
-- proves it dead only when it answered the single copy there is.
--
-- Nobody counted before, so what is there already may have been sent any number of times.
ALTER TABLE cw_core.chain_attempt
    ADD COLUMN sends integer NOT NULL DEFAULT 2;
ALTER TABLE cw_core.chain_attempt
    ALTER COLUMN sends SET DEFAULT 0;
