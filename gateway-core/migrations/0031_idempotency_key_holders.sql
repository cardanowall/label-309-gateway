-- How many requests hold a key: those that are being worked on, and those that did only a
-- part of their work or died. The key is free for a different request when none is left. One
-- repetition that achieved nothing used to free it for all of them.
ALTER TABLE cw_core.idempotency_keys
    ADD COLUMN holders integer NOT NULL DEFAULT 1 CHECK (holders >= 0);
