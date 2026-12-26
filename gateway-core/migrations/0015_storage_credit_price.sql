-- What the provider asks for storing a GiB, read together with the balance. The number of
-- bytes the balance pays for follows from the two; no provider reports it.
ALTER TABLE cw_core.storage_credit
    DROP COLUMN fundable_bytes,
    ADD COLUMN winc_per_gib numeric(40, 0) CHECK (winc_per_gib > 0);

-- A 'settlement' (signed) brings the believed charge of an upload to the amount its receipt
-- names.
ALTER TABLE cw_core.storage_credit_ledger
    DROP CONSTRAINT storage_credit_ledger_kind_check,
    ADD CONSTRAINT storage_credit_ledger_kind_check
        CHECK (kind IN ('charge', 'settlement', 'reconcile', 'refund', 'topup'));
