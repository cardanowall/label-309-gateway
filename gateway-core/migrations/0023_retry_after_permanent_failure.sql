-- An account may publish the same bytes again once they have failed for good: that record was
-- refunded and none of its transactions can land.
DROP INDEX cw_core.poe_record_account_record_sha256_idx;
CREATE UNIQUE INDEX poe_record_account_record_sha256_idx
    ON cw_core.poe_record (account_id, record_sha256)
    WHERE account_id IS NOT NULL AND record_sha256 IS NOT NULL
      AND status <> 'permanent_failure';
