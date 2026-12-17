-- Enrollment issuance + PnP CA (synthetic-first slice).
-- Additive and idempotent: new tables only, never alters existing ones.
-- One access key per network; deleting the network revokes its key via
-- ON DELETE CASCADE. Secrets are never stored: only secret_sha256 (SHA-256
-- of the revealed secret) is persisted. Keys never expire by default.
-- pgstore.Open applies this file before the additive usage migration.

CREATE TABLE IF NOT EXISTS enroll_networks (
    network_id   TEXT NOT NULL PRIMARY KEY,
    network_name TEXT NOT NULL,
    org_id       TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS enroll_access_keys (
    key_id        TEXT NOT NULL PRIMARY KEY,
    network_id    TEXT NOT NULL REFERENCES enroll_networks (network_id) ON DELETE CASCADE,
    org_id        TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    secret_sha256 BYTEA NOT NULL,
    never_expires BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (network_id)
);

CREATE INDEX IF NOT EXISTS enroll_access_keys_network_idx
    ON enroll_access_keys (network_id);
