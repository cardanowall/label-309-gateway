-- The credential that the actor of an audit row presented: a root, an access token, or an API
-- key. `actor_id` names only who it acts for, and an operator has many tokens. Free of a
-- foreign key, like `actor_id`. NULL for a system action, and for the rows there were before.
ALTER TABLE cw_core.admin_audit ADD COLUMN credential_id uuid;
