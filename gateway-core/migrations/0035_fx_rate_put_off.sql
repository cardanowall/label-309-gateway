-- The last reading of the prices, if it was too far from the snapshot that quotes are priced
-- from to be taken. The next one is taken only if it says the same, so that a feed that is
-- wrong for once prices nothing.
CREATE TABLE cw_core.fx_rate_put_off (
    only_row              boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    -- As in cw_core.fx_rate.
    ada_usd_micros        bigint NOT NULL CHECK (ada_usd_micros > 0),
    ar_usd_per_byte_femto bigint NOT NULL CHECK (ar_usd_per_byte_femto > 0),
    read_at               timestamptz NOT NULL DEFAULT now()
);
