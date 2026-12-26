-- Completing a session hashes, signs and sends its file, which takes the longer the larger the
-- file is. Whoever does it holds this lease and renews it, so that a session whose process died
-- is told from one still being completed. Sessions caught in the middle by this migration have
-- no holder any more, which is what NULL says.
ALTER TABLE cw_core.storage_upload_session
    ADD COLUMN completion_token uuid,
    ADD COLUMN completion_lapses_at timestamptz;
