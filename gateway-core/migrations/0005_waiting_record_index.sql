-- ===========================================================================
-- An index over the records accepted for publishing but not sent yet.
--
-- The recovery sweep looks for the ones that have waited too long on every pass.
-- The table holds every record ever published, and those waiting are at most a
-- handful of it.
-- ===========================================================================

CREATE INDEX poe_record_waiting_idx
    ON cw_core.poe_record (created_at)
    WHERE status = 'submitting' AND current_attempt_id IS NULL;
