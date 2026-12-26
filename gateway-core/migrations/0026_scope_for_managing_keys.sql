-- Issuing credentials and managing keys has a scope of its own: whatever else a credential may
-- do for an account, it does not outlive itself or shut the others out by that alone.
INSERT INTO cw_core.api_scope (scope, description, registered_by) VALUES
    ('keys:manage', 'Issue credentials for the account and manage its API keys.', 'core');

-- The credential a key was issued with: a root, an access token, or another key. Free of a
-- foreign key, like the lineage of a token. NULL for the keys there were before.
ALTER TABLE cw_core.api_key ADD COLUMN issued_by uuid;
