-- Claims survive manifest removal. A serial cannot silently move across sites.
CREATE TABLE IF NOT EXISTS fleet_claims (
    site_id TEXT NOT NULL REFERENCES enroll_networks(network_id),
    target_id TEXT NOT NULL,
    serial TEXT NOT NULL,
    model TEXT NOT NULL,
    ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    sample JSONB,
    PRIMARY KEY (site_id, target_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS fleet_serial_idx ON fleet_claims (upper(serial));

-- Receipts are independent of outbox cleanup. No raw poll or secrets.
CREATE TABLE IF NOT EXISTS fleet_receipts (
    site_id TEXT NOT NULL REFERENCES enroll_networks(network_id),
    run_id TEXT NOT NULL,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32),
    event_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (site_id, run_id)
);
CREATE INDEX IF NOT EXISTS fleet_expiry_idx ON fleet_receipts (site_id, created_at);
