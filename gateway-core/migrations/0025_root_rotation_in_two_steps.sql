-- A new root takes over only when it says so itself, which nobody can do who has not received
-- it. Until then the root it is to replace stays live. The column is empty again afterwards.
ALTER TABLE cw_core.control_credential
    ADD COLUMN takes_over_from uuid REFERENCES cw_core.control_credential (id);

-- A root has one successor in waiting. Another rotation withdraws the one before it.
CREATE UNIQUE INDEX control_credential_successor_idx
    ON cw_core.control_credential (takes_over_from)
    WHERE takes_over_from IS NOT NULL AND revoked_at IS NULL;
