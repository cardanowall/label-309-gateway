-- One level for each subject in place of a count for each minute. The counts of two minutes
-- told a short burst apart from nothing: a subject that always spent twice its budget was
-- always within the burst. What is lost with the old rows is at most a minute of spending.
DROP TABLE cw_core.rate_limit_bucket;

CREATE TABLE cw_core.rate_limit_bucket (
    -- The throttled subject: a credential id, or a hashed client address. Opaque to the table.
    subject     text PRIMARY KEY,
    -- The tokens spent and not yet made good at `measured_at`. They are made good at the rate
    -- of the subject's budget.
    spent       double precision NOT NULL CHECK (spent >= 0),
    measured_at timestamptz NOT NULL
);

CREATE INDEX rate_limit_bucket_measured_idx ON cw_core.rate_limit_bucket (measured_at);
