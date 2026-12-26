-- A token that has minted others is kept for as long as they are, so the pass that deletes
-- expired tokens asks for each whether it has.
CREATE INDEX access_token_minted_by_idx
    ON cw_core.access_token (minted_by)
    WHERE minted_by IS NOT NULL;
