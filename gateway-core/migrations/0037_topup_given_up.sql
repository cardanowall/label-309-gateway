-- When a top-up was given up on. From then on its credit, should it still come, reaches the
-- believed balance with a correction of the reconcile pass, and never as a top-up. The status
-- does not say so for long: a transfer that turns up after all is registered like any other.
ALTER TABLE cw_core.storage_topup ADD COLUMN given_up_at timestamptz;

UPDATE cw_core.storage_topup SET given_up_at = updated_at WHERE status = 'expired';
