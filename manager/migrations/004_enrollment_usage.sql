-- Rows issued before usage tracking have no successful use on record.
ALTER TABLE enroll_access_keys ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
