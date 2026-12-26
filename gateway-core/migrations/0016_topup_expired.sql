-- expired: the transfer never reached a block and no longer can, so the funds stayed in the
-- wallet.
ALTER TABLE cw_core.storage_topup
    DROP CONSTRAINT storage_topup_status_check,
    ADD CONSTRAINT storage_topup_status_check CHECK (status IN (
        'signed', 'submitted', 'submit_failed', 'registered', 'credited', 'expired'));
