-- A key is bound to its request before the work starts, so that a second, different request
-- under the same key is refused while the first is still running. Until that one is answered
-- the row has no response.
ALTER TABLE cw_core.idempotency_keys
    ALTER COLUMN response_status DROP NOT NULL,
    ALTER COLUMN response_body DROP NOT NULL,
    ADD CONSTRAINT idempotency_keys_response_is_whole
        CHECK ((response_status IS NULL) = (response_body IS NULL));
