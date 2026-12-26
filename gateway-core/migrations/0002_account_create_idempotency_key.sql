-- ===========================================================================
-- Idempotent account creation.
--
-- `POST /control/v1/accounts` accepts an optional caller-supplied idempotency
-- key. A create carrying a key the operator already used returns the account
-- that key created instead of minting another, so a caller that retries after a
-- lost response, or crashes between the gateway's commit and recording the
-- returned id, converges on one account instead of leaving empty orphans.
--
-- The key is scoped by the owning operator, so it lives on the engine-internal
-- satellite next to `operator_id`; the vendor-facing `cw_api.account` anchor
-- keeps its frozen column set. NULL for an account created without a key. The
-- CHECK is a backstop for the API-level validation (non-blank, at most 200
-- bytes), not a substitute for it.
-- ===========================================================================

ALTER TABLE cw_core.account_detail
    ADD COLUMN idempotency_key text
        CHECK (idempotency_key IS NULL
               OR (btrim(idempotency_key) <> '' AND octet_length(idempotency_key) <= 200));

-- One account per (operator, key). A same-key create finds this row and replays
-- it; a concurrent duplicate loses the insert race here and falls back to
-- replaying the winner, so one key never yields two accounts.
CREATE UNIQUE INDEX account_detail_operator_idempotency_key
    ON cw_core.account_detail (operator_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
