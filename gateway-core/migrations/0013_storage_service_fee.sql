-- The upload charges the markup on the storage it paid for, so the row says how much of the
-- charge that is and the rate it was taken at. Uploads made until now were charged the cost
-- alone, which is what zero says.
ALTER TABLE cw_core.storage_upload_attempt
    ADD COLUMN service_usd_micros bigint NOT NULL DEFAULT 0
        CHECK (service_usd_micros >= 0 AND service_usd_micros <= charged_usd_micros),
    ADD COLUMN margin_pct numeric(6, 4) NOT NULL DEFAULT 0 CHECK (margin_pct >= 0);

-- A quote says what each step will charge. Until now the markup on the storage was part of
-- the service fee, which the publish charges; it moves to the storage, which the upload
-- charges. The quotes that can still be consumed are brought to the same meaning, so that
-- an upload made from here on is not followed by a publish that takes the markup again.
-- The total stays. LEAST: the rate on the row is rounded, and the fee may not grow by it.
UPDATE cw_core.publish_quote AS q
   SET service_usd_micros = split.on_network,
       storage_usd_micros = q.storage_usd_micros + q.service_usd_micros - split.on_network
  FROM (SELECT id,
               LEAST(service_usd_micros, ceil(network_usd_micros * margin_pct)::bigint)
                   AS on_network
          FROM cw_core.publish_quote
         WHERE status = 'pending') AS split
 WHERE q.id = split.id;
