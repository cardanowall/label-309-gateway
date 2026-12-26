-- Since when no instance has been able to sign for the endpoint. It was read from failing_since,
-- which says how long the receiver has been failing: one attempt of an instance without the key
-- disabled an endpoint whose receiver had failed long before.
ALTER TABLE cw_core.webhook_endpoint
    ADD COLUMN unsigned_since timestamptz;
