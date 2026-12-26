-- What was charged for stored bytes is not given back, so nothing records an intent to do so.
-- The refunds that were made stay in the balance ledger.
DROP TABLE cw_core.storage_refund_intent;
DROP INDEX cw_core.storage_upload_charged_age_idx;

-- The alerts about a funding source were delivered under the name of that refund. A
-- subscription that asked for it goes on receiving them, under the names they have now. Taking
-- the name out alone could leave the list empty, which means every event.
UPDATE cw_core.webhook_endpoint
SET enabled_events = ARRAY(
    SELECT DISTINCT name
    FROM unnest(
        array_remove(enabled_events, 'storage_refund_intent')
        || ARRAY['storage_credit_low', 'storage_credit_drift', 'storage_upload_stuck']
    ) AS name
    ORDER BY name
)
WHERE 'storage_refund_intent' = ANY (enabled_events);
