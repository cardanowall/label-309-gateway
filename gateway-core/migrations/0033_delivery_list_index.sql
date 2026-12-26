-- The deliveries of an endpoint are listed page by page, and a page goes on from the id of
-- the last row of the one before.
CREATE INDEX webhook_delivery_list_idx
    ON cw_core.webhook_delivery (endpoint_id, id DESC);

DROP INDEX cw_core.webhook_delivery_endpoint_idx;
