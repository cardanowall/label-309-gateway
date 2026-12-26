-- What has come of sending an upload so far. An upload that does not go through is sent
-- again after a growing wait and given up on after a number of sends, so the row carries the
-- count, when the next one is due, and what the last one ended with. `unresolved_passes`
-- counts the recovery passes that left it unsettled: the operator is told at a threshold.
ALTER TABLE cw_core.storage_upload_attempt
    ADD COLUMN sends             integer NOT NULL DEFAULT 0,
    ADD COLUMN next_send_at      timestamptz,
    ADD COLUMN last_error        text,
    ADD COLUMN unresolved_passes integer NOT NULL DEFAULT 0;

-- Two more ways for an upload to end without being stored: no send went through in all the
-- tries it gets, and an operator closed it.
ALTER TABLE cw_core.storage_upload_attempt
    DROP CONSTRAINT storage_upload_attempt_release_reason_check,
    ADD CONSTRAINT storage_upload_attempt_release_reason_check
        CHECK (release_reason IS NULL
               OR release_reason IN ('provider_rejected', 'unrecoverable_staged_content_lost',
                                     'sends_exhausted', 'closed_by_operator'));
