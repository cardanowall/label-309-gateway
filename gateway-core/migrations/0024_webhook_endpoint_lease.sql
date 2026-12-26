-- One worker sends to an endpoint at a time, so the lease that kept a delivery to one worker
-- moves to the endpoint. `claim_expires_at` stays behind when the lease is given back and
-- says who was served last.
ALTER TABLE cw_core.webhook_delivery
    DROP COLUMN claim_token,
    DROP COLUMN claim_expires_at;

ALTER TABLE cw_core.webhook_endpoint
    ADD COLUMN claim_token      uuid,
    ADD COLUMN claim_expires_at timestamptz,
    -- An endpoint that keeps failing is left alone until then.
    ADD COLUMN next_send_at     timestamptz,
    -- Sends that have failed in a row, and since when nothing has got through.
    ADD COLUMN failed_sends     integer NOT NULL DEFAULT 0 CHECK (failed_sends >= 0),
    ADD COLUMN failing_since    timestamptz;

-- The next delivery of an endpoint, oldest first.
CREATE INDEX webhook_delivery_queue_idx
    ON cw_core.webhook_delivery (endpoint_id, id)
    WHERE state = 'pending';
