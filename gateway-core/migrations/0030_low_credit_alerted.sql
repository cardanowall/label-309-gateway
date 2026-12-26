-- When the operator was last told that the credit of a source is low, and NULL while it is
-- not. The alert was repeated by every reconcile pass, twelve times an hour.
ALTER TABLE cw_core.storage_credit ADD COLUMN low_alerted_at timestamptz;
